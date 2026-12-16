package hscontrol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog"
	"github.com/mholt/acmez/v3/acme"
	"github.com/rs/zerolog/log"
)

// Redirect to our TLS url.
func (h *Headscale) redirect(w http.ResponseWriter, req *http.Request) {
	target := h.cfg.ServerURL + req.URL.RequestURI()
	//nolint:gosec // G710: target prefixed by trusted ServerURL
	http.Redirect(w, req, target, http.StatusFound)
}

// tlsBundle carries the TLS settings produced by getTLSSettings. When
// HTTP-01 ACME is configured, ACMEServer and ACMEListener are populated
// so the caller can register the challenge listener with the errgroup
// and wire it into the shutdown path. Otherwise both are nil.
type tlsBundle struct {
	Config       *tls.Config
	ACMEServer   *http.Server
	ACMEListener net.Listener

	// Manage starts obtaining and renewing the certificate. It must run
	// after the listeners are bound: the ACME library binds a challenge
	// port itself when nothing serves it yet. Nil without ACME.
	Manage func(context.Context) error
	// Stop ends certificate maintenance. Nil without ACME.
	Stop func()
	// Reload swaps in the certificate now on disk for new connections. On
	// error the previous certificate keeps serving. Nil unless the
	// certificate comes from tls.cert_path and tls.key_path.
	Reload func() error
}

// acmeListener is the HTTP-01 challenge listener, nil unless that challenge
// is configured.
func (b *tlsBundle) acmeListener() *httpListener {
	if b.ACMEServer == nil {
		return nil
	}

	log.Info().
		Msgf("listening and serving ACME HTTP-01 challenge on: %s", b.ACMEListener.Addr())

	return &httpListener{
		name: "ACME HTTP-01 challenge server",
		srv:  b.ACMEServer,
		ln:   b.ACMEListener,
	}
}

// acmeTrustedRoots verifies the ACME directory; nil means the system roots.
// Tests point it at their CA.
var acmeTrustedRoots *x509.CertPool

// acmeTLSSettings gets headscale's own certificate with certmagic, which
// keeps it renewed. DNS-01 publishes the challenge through the same DNS
// provider as node certificates.
func (h *Headscale) acmeTLSSettings(ctx context.Context) (*tlsBundle, error) {
	acmeCfg := h.cfg.TLS.ACME
	logger := zlog.Zap(log.Logger).Named("acme")

	issuer := certmagic.ACMEIssuer{
		CA:           string(acmeCfg.URL),
		Email:        acmeCfg.Email,
		Agreed:       true,
		TrustedRoots: acmeTrustedRoots,
		Logger:       logger,
	}

	var err error

	switch acmeCfg.ChallengeType {
	case types.DNS01ChallengeType:
		resolvers := h.cfg.DNSConfig.Challenge.ResolverAddrs()
		issuer.DNS01Solver = dns01Solver{
			DNS01Solver: &certmagic.DNS01Solver{
				DNSProvider: h.cfg.DNSProvider(),
				TTL:         dns.ChallengeTTL,
				Resolvers:   resolvers,
				Logger:      logger,
			},
			wait: dns.AwaitTXT(resolvers, h.cfg.DNSConfig.Challenge.PropagationTimeout),
		}

	case types.TLSALPN01ChallengeType:
		// Validated on the main listener, which must be reachable on port 443.
		issuer.DisableHTTPChallenge = true
		issuer.ListenHost, _, _ = net.SplitHostPort(string(h.cfg.Addr))

		issuer.AltTLSALPNPort, err = types.PortFromAddr(string(h.cfg.Addr))
		if err != nil {
			return nil, fmt.Errorf("parsing listen_addr: %w", err)
		}

	case types.HTTP01ChallengeType:
		// TLS-ALPN-01 stays on, as with autocert: setups that only open
		// port 443 have always been validated that way.
		issuer.AltTLSALPNPort, err = types.PortFromAddr(string(h.cfg.Addr))
		if err != nil {
			return nil, fmt.Errorf("parsing listen_addr: %w", err)
		}

		issuer.ListenHost, _, _ = net.SplitHostPort(string(acmeCfg.HTTPListenAddr))

		issuer.AltHTTPPort, err = types.PortFromAddr(string(acmeCfg.HTTPListenAddr))
		if err != nil {
			return nil, fmt.Errorf("parsing tls.acme.http_listen_addr: %w", err)
		}

	default:
		return nil, errUnsupportedLetsEncryptChallengeType
	}

	var magic *certmagic.Config

	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil },
		Logger:           logger,
	})
	magic = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: h.cfg.AbsPath(acmeCfg.CacheDir)},
		Logger:  logger,
	})

	bundle := &tlsBundle{
		Manage: func(ctx context.Context) error { return magic.ManageAsync(ctx, []string{acmeCfg.Hostname}) },
		Stop:   cache.Stop,
	}

	acmeIssuer := certmagic.NewACMEIssuer(magic, issuer)
	// For Let's Encrypt, certmagic retries against Let's Encrypt staging,
	// registering an account there; retries stay on tls.acme.url.
	acmeIssuer.TestCA = ""
	magic.Issuers = []certmagic.Issuer{acmeIssuer}

	bundle.Config = magic.TLSConfig()
	bundle.Config.NextProtos = append(
		[]string{"h2", "http/1.1"},
		bundle.Config.NextProtos...)
	bundle.Config.MinVersion = tls.VersionTLS12

	if acmeCfg.ChallengeType == types.HTTP01ChallengeType {
		bundle.ACMEServer = &http.Server{
			Addr:        string(acmeCfg.HTTPListenAddr),
			Handler:     acmeIssuer.HTTPChallengeHandler(http.HandlerFunc(h.redirect)),
			ReadTimeout: types.HTTPTimeout,
		}

		bundle.ACMEListener, err = (&net.ListenConfig{}).Listen(
			ctx,
			"tcp",
			string(acmeCfg.HTTPListenAddr),
		)
		if err != nil {
			cache.Stop()

			return nil, &types.ListenerBindError{
				Listener: "ACME HTTP-01 challenge",
				YAMLKey:  "tls.acme.http_listen_addr",
				Addr:     string(acmeCfg.HTTPListenAddr),
				Err:      err,
			}
		}
	}

	return bundle, nil
}

// dns01Solver checks propagation as for node certificates instead of the
// way certmagic does: certmagic accepts the first nameserver serving the
// value and follows only the first CNAME of a delegated challenge.
type dns01Solver struct {
	*certmagic.DNS01Solver

	wait func(ctx context.Context, fqdn, value string) error
}

// Wait runs before the CA is asked to validate. When it fails, the ACME
// client cleans the challenge up.
func (s dns01Solver) Wait(ctx context.Context, ch acme.Challenge) error {
	return s.wait(ctx, ch.DNS01TXTRecordName()+".", ch.DNS01KeyAuthorization())
}

func (h *Headscale) getTLSSettings(ctx context.Context) (*tlsBundle, error) {
	tlsEnabled := h.cfg.TLS.ACME.Hostname != "" || h.cfg.TLS.CertPath != ""
	if tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "https://") {
		log.Warn().Msg("listening with TLS but ServerURL does not start with https://")
	} else if !tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "http://") {
		log.Warn().Msg("listening without TLS but ServerURL does not start with http://")
	}

	if h.cfg.TLS.ACME.Hostname != "" {
		return h.acmeTLSSettings(ctx)
	}

	if h.cfg.TLS.CertPath == "" {
		return &tlsBundle{}, nil
	}

	certPath, keyPath := h.cfg.AbsPath(
		h.cfg.TLS.CertPath,
	), h.cfg.AbsPath(
		h.cfg.TLS.KeyPath,
	)

	load := func() (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf(
				"loading TLS keypair (tls.cert_path=%q, tls.key_path=%q): %w",
				certPath,
				keyPath,
				err,
			)
		}

		return &cert, nil
	}

	cert, err := load()
	if err != nil {
		return nil, err
	}

	var current atomic.Pointer[tls.Certificate]

	current.Store(cert)

	tlsConfig := &tls.Config{
		NextProtos: []string{"http/1.1"},
		// Not Certificates: crypto/tls prefers those when a client sends no
		// SNI, so that client would never see a reload.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return current.Load(), nil },
		MinVersion:     tls.VersionTLS12,
	}

	reload := func() error {
		cert, err := load()
		if err != nil {
			return err
		}

		// Loading does not check validity. Swapping in a certificate no client
		// accepts would turn a bad deploy into an outage.
		now, leaf := time.Now(), cert.Leaf
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return fmt.Errorf(
				"%w (tls.cert_path=%q): valid from %s until %s",
				errTLSCertificateNotValidNow,
				certPath,
				leaf.NotBefore.Format(time.RFC3339),
				leaf.NotAfter.Format(time.RFC3339),
			)
		}

		current.Store(cert)

		log.Info().
			Str("cert_path", certPath).
			Str("not_after", leaf.NotAfter.Format(time.RFC3339)).
			Msg("TLS certificate reloaded")

		return nil
	}

	return &tlsBundle{Config: tlsConfig, Reload: reload}, nil
}

// selfSignedTLSConfig returns a TLS config with a fresh in-memory certificate.
// Its only clients skip verification (DERP InsecureForTests, and the noise
// dialer, which authenticates the server itself), so the subject and validity
// are arbitrary.
func selfSignedTLSConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "headscale"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&priv.PublicKey,
		priv,
	)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	}, nil
}
