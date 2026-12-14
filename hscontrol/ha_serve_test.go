package hscontrol

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/ha"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

type testHALease struct {
	holderID string
	epoch    int64
	ctx      context.Context //nolint:containedctx
	cancel   context.CancelCauseFunc
	lost     atomic.Bool
	released atomic.Bool
}

func newTestHALease(parent context.Context, holderID string, epoch int64) *testHALease {
	ctx, cancel := context.WithCancelCause(parent)
	return &testHALease{holderID: holderID, epoch: epoch, ctx: ctx, cancel: cancel}
}

func (l *testHALease) Name() string             { return ha.DefaultLeaseName }
func (l *testHALease) HolderID() string         { return l.holderID }
func (l *testHALease) Epoch() int64             { return l.epoch }
func (l *testHALease) Context() context.Context { return l.ctx }
func (l *testHALease) Lost() bool               { return l.lost.Load() }
func (l *testHALease) CheckLocal() error {
	if l.lost.Load() {
		return ha.ErrLeaseLost
	}
	return nil
}
func (l *testHALease) OnFenceViolation(err error) { l.triggerLoss(err) }
func (l *testHALease) triggerLoss(err error) {
	l.lost.Store(true)
	l.cancel(err)
}
func (l *testHALease) Release(context.Context) error {
	l.released.Store(true)
	return nil
}
func (l *testHALease) Close() { l.cancel(context.Canceled) }

type testHAManager struct {
	holderID  string
	acquireCh chan *testHALease
}

func (m *testHAManager) EnsureSchema(context.Context) error { return nil }
func (m *testHAManager) Ping(context.Context) error         { return nil }
func (m *testHAManager) HolderID() string                   { return m.holderID }
func (m *testHAManager) Close() error                       { return nil }
func (m *testHAManager) Current(context.Context) (ha.LeaseState, bool, error) {
	return ha.LeaseState{}, false, nil
}
func (m *testHAManager) TryAcquire(context.Context) (ha.Lease, bool, error) {
	select {
	case l := <-m.acquireCh:
		return l, true, nil
	default:
		return nil, false, nil
	}
}
func (m *testHAManager) AcquireOrWait(ctx context.Context, _ func(ha.LeaseState)) (ha.Lease, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case l := <-m.acquireCh:
		return l, nil
	}
}

// TestRunHAServerStandbyPromoteDemoteRepromote exercises the real Headscale
// NewHeadscale + Serve stack wired through runHAServerWithManager across a
// complete Standby -> Leader (epoch 1) -> Demoted -> Standby -> Leader (epoch 2)
// -> Graceful Shutdown cycle on a single outer TCP + unix_socket + metrics bind.
func TestRunHAServerStandbyPromoteDemoteRepromote(t *testing.T) {
	// Reserve free ephemeral ports cleanly by picking OS-assigned addresses.
	pickAddr := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())
		return addr
	}

	shortDir, err := os.MkdirTemp("", "hsha") //nolint:usetesting // unix socket path length limit
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	derpFile := filepath.Join(t.TempDir(), "derp.yaml")
	require.NoError(t, os.WriteFile(derpFile, []byte("regions:\n  900:\n    regionid: 900\n    regioncode: test\n    nodes:\n      - name: 900a\n        regionid: 900\n        hostname: derp.example.com\n"), 0o600))

	mainAddr := pickAddr(t)
	metricsAddr := pickAddr(t)
	sockPath := filepath.Join(shortDir, "s.sock")

	cfg := validConfig(t)
	cfg.Addr = types.ListenAddr(mainAddr)
	cfg.MetricsAddr = types.ListenAddr(metricsAddr)
	cfg.UnixSocket = sockPath
	cfg.DERP.URLs = nil
	cfg.DERP.Paths = []string{derpFile}
	cfg.CheckUpdates = false
	cfg.HA.RetryInterval = 20 * time.Millisecond

	mgr := &testHAManager{
		holderID:  "ha-test-node",
		acquireCh: make(chan *testHALease, 2),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var leaderRuns atomic.Int32

	done := make(chan error, 1)
	go func() {
		done <- runHAServerWithManager(ctx, &cfg, mgr, nil, func(leaseCtx context.Context, lease ha.Lease, hooks *ha.LeaderHooks) error {
			leaderRuns.Add(1)
			// Build real Headscale (without fencing plugin on SQLite in this
			// lifecycle test — fencing is verified in hscontrol/ha/fencing_test.go).
			epochCfg := cfg
			app, err := NewHeadscale(leaseCtx, &epochCfg)
			if err != nil {
				return err
			}
			app.haHooks = hooks
			return app.Serve(leaseCtx)
		})
	}()

	httpClient := &http.Client{Timeout: 2 * time.Second}
	unixClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// 1. Verify Standby HTTP, unix_socket health, and Prometheus metrics are up.
	require.Eventually(t, func() bool {
		resp, err := httpClient.Get("http://" + mainAddr + "/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 20*time.Millisecond, "standby /health should return 200")

	resp, err := httpClient.Get("http://" + mainAddr + "/ready")
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	_ = resp.Body.Close()

	// Standby unix_socket answers GET /api/headscale/v0/health with 200.
	resp, err = unixClient.Get("http://unix/api/headscale/v0/health")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Standby metrics endpoint serves Prometheus metrics.
	resp, err = httpClient.Get("http://" + metricsAddr + "/metrics")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// 2. Promote to Leader (epoch 1) and verify real Headscale /key and /ready=200.
	lease1 := newTestHALease(ctx, "ha-test-node", 1)
	mgr.acquireCh <- lease1

	require.Eventually(t, func() bool {
		resp, err := httpClient.Get("http://" + mainAddr + "/ready")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 20*time.Millisecond, "leader /ready should flip to 200")

	resp, err = httpClient.Get("http://" + mainAddr + "/key?v=130")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var keyResp tailcfg.OverTLSPublicKeyResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&keyResp))
	assert.False(t, keyResp.PublicKey.IsZero())
	_ = resp.Body.Close()

	// 3. Lose lease -> demote back to Standby (/ready=503) without releasing lost lease.
	lease1.triggerLoss(ha.ErrLeaseLost)

	require.Eventually(t, func() bool {
		resp, err := httpClient.Get("http://" + mainAddr + "/ready")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusServiceUnavailable
	}, 5*time.Second, 20*time.Millisecond, "demoted replica /ready should flip back to 503")
	assert.False(t, lease1.released.Load())

	// 4. Re-promote to Leader (epoch 2) on the exact same bound listeners!
	lease2 := newTestHALease(ctx, "ha-test-node", 2)
	mgr.acquireCh <- lease2

	require.Eventually(t, func() bool {
		resp, err := httpClient.Get("http://" + mainAddr + "/ready")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var body ha.HealthResponse
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return false
		}
		return body.Epoch == 2 && body.Role == ha.RoleLeader
	}, 10*time.Second, 20*time.Millisecond, "re-promoted leader /ready should return 200 with epoch=2")

	// Verify /key still works seamlessly on epoch 2.
	resp, err = httpClient.Get("http://" + mainAddr + "/key?v=130")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// 5. Graceful shutdown releases lease2 cleanly and returns nil.
	cancel()
	require.NoError(t, <-done)
	assert.True(t, lease2.released.Load(), "graceful shutdown must release active lease")
	assert.Equal(t, int32(2), leaderRuns.Load())
}
