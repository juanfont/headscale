package ha

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// HeaderForwarded marks requests forwarded by a standby replica to the active
// leader so redirect or routing misconfigurations cannot create proxy loops.
const HeaderForwarded = "X-Headscale-HA-Forwarded"

var (
	errEmptyPeerAddr       = errors.New("ha: empty peer_addr")
	errInvalidPeerScheme   = errors.New("ha: peer_addr scheme must be http or https")
	errInvalidPeerHost     = errors.New("ha: peer_addr must include a host")
	errPeerAddrHasUserinfo = errors.New("ha: peer_addr must not include userinfo")
	errPeerAddrHasExtra    = errors.New("ha: peer_addr must not include path, query, or fragment")
)

// ValidatePeerAddr parses and validates a leader advertise_addr read from
// ha_leases.peer_addr before a standby proxies traffic to it.
func ValidatePeerAddr(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errEmptyPeerAddr
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ha: parsing peer_addr: %w", err)
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: %q", errInvalidPeerScheme, u.Scheme)
	}

	if u.Hostname() == "" {
		return nil, errInvalidPeerHost
	}

	if u.User != nil {
		return nil, errPeerAddrHasUserinfo
	}

	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errPeerAddrHasExtra
	}

	return &url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   u.Host,
	}, nil
}

// StandbyProxy transparently reverse-proxies HTTP and Upgrade/WebSocket
// (including Tailscale /ts2021) requests from a standby replica to the active
// leader recorded in ha_leases.peer_addr.
type StandbyProxy struct {
	selfHolderID string
	selfAddr     string
	targetFn     func() (LeaseState, bool)
	transport    *http.Transport
}

// NewStandbyProxy builds a StandbyProxy that resolves the current leader target
// from targetFn on each request.
func NewStandbyProxy(selfHolderID, selfAdvertiseAddr string, targetFn func() (LeaseState, bool)) *StandbyProxy {
	var normalizedSelf string
	if u, err := ValidatePeerAddr(selfAdvertiseAddr); err == nil {
		normalizedSelf = u.String()
	}

	// Force HTTP/1.1 on internal replica-to-replica proxy connections so
	// 101 Switching Protocols upgrades (WebSocket and TS2021
	// "tailscale-control-protocol") succeed over both http:// and https://.
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}

	return &StandbyProxy{
		selfHolderID: selfHolderID,
		selfAddr:     normalizedSelf,
		targetFn:     targetFn,
		transport:    transport,
	}
}

func (p *StandbyProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(HeaderForwarded) != "" {
		log.Warn().
			Str("holder_id", p.selfHolderID).
			Str("forwarded_by", r.Header.Get(HeaderForwarded)).
			Str("path", r.URL.Path).
			Msg("ha: standby proxy loop detected, rejecting request")
		http.Error(w, "ha standby proxy loop detected", http.StatusServiceUnavailable)
		return
	}

	state, ok := p.targetFn()
	if !ok || state.HolderID == "" || state.HolderID == p.selfHolderID {
		http.Error(w, "headscale standby replica: no active leader available", http.StatusServiceUnavailable)
		return
	}

	target, err := ValidatePeerAddr(state.PeerAddr)
	if err != nil {
		log.Debug().
			Err(err).
			Str("leader_id", state.HolderID).
			Msg("ha: leader has no valid peer_addr for standby proxy")
		http.Error(w, "headscale standby replica: leader address unavailable", http.StatusServiceUnavailable)
		return
	}

	if p.selfAddr != "" && target.String() == p.selfAddr {
		log.Warn().
			Str("holder_id", p.selfHolderID).
			Str("target", target.String()).
			Msg("ha: refusing to standby-proxy to self")
		http.Error(w, "ha standby proxy self-target rejected", http.StatusServiceUnavailable)
		return
	}

	rp := &httputil.ReverseProxy{
		Transport:     p.transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			}
			// Preserve incoming X-Forwarded-For chain (e.g. from Caddy) before
			// SetXForwarded appends this standby's peer IP; ReverseProxy strips
			// X-Forwarded-For from pr.Out prior to calling Rewrite.
			if xff, ok := pr.In.Header["X-Forwarded-For"]; ok {
				pr.Out.Header["X-Forwarded-For"] = slices.Clone(xff)
			}
			pr.SetXForwarded()
			pr.Out.Header.Set(HeaderForwarded, p.selfHolderID)
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			if errors.Is(proxyErr, context.Canceled) || req.Context().Err() != nil {
				return
			}

			log.Warn().
				Err(proxyErr).
				Str("leader_id", state.HolderID).
				Str("target", target.String()).
				Str("path", req.URL.Path).
				Msg("ha: standby proxy failed to reach leader")
			http.Error(rw, "headscale standby proxy: leader unreachable", http.StatusServiceUnavailable)
		},
	}

	rp.ServeHTTP(w, r)
}

// Close releases idle connections held by the proxy transport.
func (p *StandbyProxy) Close() {
	if p != nil && p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}
