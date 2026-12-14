package ha

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePeerAddr(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{"http://10.0.0.1:8080", "http://10.0.0.1:8080"},
		{"https://headscale-1.internal:8443/", "https://headscale-1.internal:8443"},
		{"HTTP://[::1]:8080", "http://[::1]:8080"},
	}
	for _, tt := range valid {
		u, err := ValidatePeerAddr(tt.in)
		require.NoError(t, err, tt.in)
		assert.Equal(t, tt.want, u.String())
	}

	invalid := []string{
		"",
		"   ",
		"ftp://10.0.0.1:8080",
		"10.0.0.1:8080",
		"http://",
		"http://user:pass@10.0.0.1:8080",
		"http://10.0.0.1:8080/prefix",
		"http://10.0.0.1:8080?x=1",
		"http://10.0.0.1:8080#frag",
	}
	for _, in := range invalid {
		_, err := ValidatePeerAddr(in)
		require.Error(t, err, "expected invalid: %q", in)
	}
}

func TestStandbyProxyHTTPAndSafety(t *testing.T) {
	t.Parallel()

	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Seen-Forwarded", r.Header.Get(HeaderForwarded))
			w.Header().Set("X-Seen-Host", r.Host)
			w.Header().Set("X-Seen-XFF", r.Header.Get("X-Forwarded-For"))
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(r.Method + ":" + r.URL.RawQuery + ":" + string(body)))
			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(leader.Close)

	state := LeaseState{
		Name:     DefaultLeaseName,
		HolderID: "leader-1",
		Epoch:    3,
		PeerAddr: leader.URL,
	}

	proxy := NewStandbyProxy("standby-1", "http://10.0.0.2:8080", func() (LeaseState, bool) {
		return state, true
	})
	t.Cleanup(proxy.Close)

	t.Run("forwards HTTP request, preserves XFF chain, and marks loop header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://control.example.com/echo?v=130", strings.NewReader("payload"))
		req.Header.Set("X-Forwarded-For", "203.0.113.42")
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		assert.Equal(t, "standby-1", rec.Header().Get("X-Seen-Forwarded"))
		assert.Equal(t, "control.example.com", rec.Header().Get("X-Seen-Host"))
		assert.True(t, strings.HasPrefix(rec.Header().Get("X-Seen-XFF"), "203.0.113.42, "),
			"expected incoming X-Forwarded-For chain preserved, got %q", rec.Header().Get("X-Seen-XFF"))
		assert.Equal(t, "POST:v=130:payload", rec.Body.String())
	})

	t.Run("does not follow 3xx redirects internally", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://control.example.com/redirect", nil)
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "http://169.254.169.254/latest/meta-data/", rec.Header().Get("Location"))
	})

	t.Run("rejects proxy loops", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://control.example.com/echo", nil)
		req.Header.Set(HeaderForwarded, "standby-2")
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("rejects self-target by holder or advertise addr", func(t *testing.T) {
		selfProxy := NewStandbyProxy("leader-1", leader.URL, func() (LeaseState, bool) {
			return state, true
		})
		t.Cleanup(selfProxy.Close)

		req := httptest.NewRequest(http.MethodGet, "http://control.example.com/echo", nil)
		rec := httptest.NewRecorder()
		selfProxy.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

		addrMatchProxy := NewStandbyProxy("standby-2", leader.URL, func() (LeaseState, bool) {
			return state, true
		})
		t.Cleanup(addrMatchProxy.Close)

		rec2 := httptest.NewRecorder()
		addrMatchProxy.ServeHTTP(rec2, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec2.Code)
	})

	t.Run("rejects invalid peer_addr", func(t *testing.T) {
		badProxy := NewStandbyProxy("standby-1", "", func() (LeaseState, bool) {
			return LeaseState{HolderID: "leader-1", PeerAddr: "http://user:pw@10.0.0.1:8080"}, true
		})
		t.Cleanup(badProxy.Close)

		req := httptest.NewRequest(http.MethodGet, "http://control.example.com/echo", nil)
		rec := httptest.NewRecorder()
		badProxy.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestStandbyProxyUpgradeTS2021(t *testing.T) {
	t.Parallel()

	// Mock leader implementing 101 Switching Protocols raw hijack like /ts2021.
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ts2021" || !strings.EqualFold(r.Header.Get("Upgrade"), "tailscale-control-protocol") {
			http.Error(w, "bad upgrade", http.StatusBadRequest)
			return
		}

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}

		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n")
		_ = rw.Flush()

		// Echo one line after a pause longer than the standby server's WriteTimeout.
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}

		time.Sleep(120 * time.Millisecond)
		_, _ = rw.WriteString("ACK:" + line)
		_ = rw.Flush()
	}))
	t.Cleanup(leader.Close)

	proxy := NewStandbyProxy("standby-1", "http://127.0.0.1:1", func() (LeaseState, bool) {
		return LeaseState{HolderID: "leader-1", Epoch: 1, PeerAddr: leader.URL}, true
	})
	t.Cleanup(proxy.Close)

	// Host StandbyProxy inside a real http.Server with a short WriteTimeout to
	// verify hijacked upgrades outlive WriteTimeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{
		Handler:      proxy,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 50 * time.Millisecond,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))

	_, err = conn.Write([]byte("POST /ts2021 HTTP/1.1\r\nHost: control.example.com\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n"))
	require.NoError(t, err)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	require.NoError(t, err)
	assert.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	assert.Equal(t, "tailscale-control-protocol", resp.Header.Get("Upgrade"))

	_, err = conn.Write([]byte("hello-noise\n"))
	require.NoError(t, err)

	reply, err := br.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "ACK:hello-noise\n", reply)
}
