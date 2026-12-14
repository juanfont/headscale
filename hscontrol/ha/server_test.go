package ha

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeLease struct {
	name     string
	holderID string
	epoch    int64

	ctx    context.Context //nolint:containedctx
	cancel context.CancelCauseFunc

	lost       atomic.Bool
	released   atomic.Bool
	closed     atomic.Bool
	releasedAt atomic.Int64
	onReleased func()
}

func newFakeLease(parent context.Context, holderID string, epoch int64, onReleased func()) *fakeLease {
	ctx, cancel := context.WithCancelCause(parent)
	return &fakeLease{
		name:       DefaultLeaseName,
		holderID:   holderID,
		epoch:      epoch,
		ctx:        ctx,
		cancel:     cancel,
		onReleased: onReleased,
	}
}

func (f *fakeLease) Name() string             { return f.name }
func (f *fakeLease) HolderID() string         { return f.holderID }
func (f *fakeLease) Epoch() int64             { return f.epoch }
func (f *fakeLease) Context() context.Context { return f.ctx }
func (f *fakeLease) Lost() bool               { return f.lost.Load() }

func (f *fakeLease) CheckLocal() error {
	if f.lost.Load() {
		return ErrLeaseLost
	}
	return nil
}

func (f *fakeLease) OnFenceViolation(err error) {
	f.TriggerLoss(err)
}

func (f *fakeLease) TriggerLoss(cause error) {
	f.lost.Store(true)
	f.cancel(cause)
}

func (f *fakeLease) Release(context.Context) error {
	f.released.Store(true)
	f.releasedAt.Store(time.Now().UnixNano())
	if f.onReleased != nil {
		f.onReleased()
	}
	return nil
}

func (f *fakeLease) Close() {
	f.closed.Store(true)
	f.cancel(context.Canceled)
}

type fakeManager struct {
	holderID string
	pingErr  atomic.Value // holds errBox

	acquireCh chan *fakeLease

	mu       sync.Mutex
	observed LeaseState
}

func newFakeManager(holderID string) *fakeManager {
	return &fakeManager{
		holderID:  holderID,
		acquireCh: make(chan *fakeLease, 4),
	}
}

func (m *fakeManager) EnsureSchema(context.Context) error { return nil }
func (m *fakeManager) HolderID() string                   { return m.holderID }
func (m *fakeManager) Close() error                       { return nil }

func (m *fakeManager) Ping(context.Context) error {
	if v := m.pingErr.Load(); v != nil {
		return v.(errBox).err
	}
	return nil
}

func (m *fakeManager) Current(context.Context) (LeaseState, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.observed.HolderID == "" {
		return LeaseState{}, false, nil
	}
	return m.observed, true, nil
}

func (m *fakeManager) TryAcquire(context.Context) (Lease, bool, error) {
	select {
	case l := <-m.acquireCh:
		return l, true, nil
	default:
		return nil, false, nil
	}
}

func (m *fakeManager) AcquireOrWait(ctx context.Context, onObserved func(LeaseState)) (Lease, error) {
	if st, ok, _ := m.Current(ctx); ok && onObserved != nil {
		onObserved(st)
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case l := <-m.acquireCh:
		return l, nil
	}
}

func TestHandlerSlotConcurrentSwapAndDrain(t *testing.T) {
	t.Parallel()

	slot := NewHandlerSlot(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})

	slot.Activate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inFlightStarted)
			<-releaseInFlight
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Launch one slow in-flight leader request.
	slowDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		slot.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/slow", nil))
		slowDone <- rec.Code
	}()

	<-inFlightStarted

	// Begin deactivation in background: it must wait for /slow to finish,
	// while new requests immediately go to standby (503).
	deactivateDone := make(chan struct{})
	go func() {
		slot.Deactivate(context.Background())
		close(deactivateDone)
	}()

	require.Eventually(t, func() bool {
		rec := httptest.NewRecorder()
		slot.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fast", nil))
		return rec.Code == http.StatusServiceUnavailable
	}, time.Second, 5*time.Millisecond)

	// Deactivate must still be waiting on /slow.
	select {
	case <-deactivateDone:
		t.Fatal("Deactivate returned while in-flight leader request was still running")
	default:
	}

	close(releaseInFlight)
	assert.Equal(t, http.StatusOK, <-slowDone)

	select {
	case <-deactivateDone:
	case <-time.After(time.Second):
		t.Fatal("Deactivate did not complete after in-flight request finished")
	}

	// Race stress: concurrent ServeHTTP + Activate/Deactivate cycles.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					rec := httptest.NewRecorder()
					slot.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probe", nil))
				}
			}
		}()
	}

	for range 20 {
		slot.Activate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		slot.Deactivate(context.Background())
	}

	close(stop)
	wg.Wait()
}

func TestRunnerLifecycleTransitionsAndGracefulHandoff(t *testing.T) {
	t.Parallel()

	mgr := newFakeManager("replica-a")
	mgr.observed = LeaseState{
		Name:     DefaultLeaseName,
		HolderID: "replica-b",
		Epoch:    5,
		PeerAddr: "http://10.0.0.2:8080",
	}

	runner := NewRunner(mgr, RunnerOptions{
		AdvertiseAddr:  "http://10.0.0.1:8080",
		StandbyProxy:   false,
		RetryInterval:  10 * time.Millisecond,
		ReleaseTimeout: time.Second,
	})

	mainH := runner.MainHandler()
	sockH := runner.SocketHandler()
	metH := runner.MetricsHandler()

	// 1. Standby state checks before Run starts or while waiting.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		leaderStarts   atomic.Int32
		leaderReadyCh  = make(chan int64, 4)
		leaderExitedAt atomic.Int64
	)

	runDone := make(chan error, 1)
	go func() {
		runDone <- runner.Run(ctx, func(leaseCtx context.Context, lease Lease, hooks *LeaderHooks) error {
			n := leaderStarts.Add(1)
			detachMain := hooks.AttachMain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Epoch", jsonNumber(lease.Epoch()))
				w.WriteHeader(http.StatusOK)
			}))
			defer detachMain(context.Background())

			detachSock := hooks.AttachSocket(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Leader-Socket", jsonNumber(int64(n)))
				w.WriteHeader(http.StatusOK)
			}))
			defer detachSock(context.Background())

			hooks.SetReady(true)
			defer hooks.SetReady(false)

			leaderReadyCh <- lease.Epoch()
			<-leaseCtx.Done()

			// Simulate brief leader drain work before exiting.
			time.Sleep(25 * time.Millisecond)
			leaderExitedAt.Store(time.Now().UnixNano())

			return nil
		})
	}()

	// Wait for Standby to observe replica-b.
	require.Eventually(t, func() bool {
		return runner.Status().LeaderID == "replica-b"
	}, time.Second, 5*time.Millisecond)

	// /ready = 503 while Standby.
	rec := httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var readyBody HealthResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &readyBody))
	assert.Equal(t, "fail", readyBody.Status)
	assert.Equal(t, RoleStandby, readyBody.Role)
	assert.Equal(t, "replica-a", readyBody.HolderID)
	assert.Equal(t, "replica-b", readyBody.LeaderID)
	assert.Equal(t, int64(5), readyBody.Epoch)

	// /health = 200 while Standby & DB healthy.
	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// Distroless healthcheck over unix_socket: GET /api/headscale/v0/health = 200!
	rec = httptest.NewRecorder()
	sockH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/headscale/v0/health", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, rec.Header().Get("Headscale-Version"))
	assert.Contains(t, rec.Body.String(), `"healthy":true`)
	assert.Contains(t, rec.Body.String(), `"databaseConnectivity":true`)

	// Non-health socket CLI operation returns 503 problem JSON while Standby.
	rec = httptest.NewRecorder()
	sockH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/headscale/v0/nodes", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))

	// Standby /metrics exposes headscale_ha_is_leader 0.
	rec = httptest.NewRecorder()
	metH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "headscale_ha_is_leader")

	// DB error makes /health=500 and /api/headscale/v0/health=503.
	mgr.pingErr.Store(errBox{err: errors.New("pg down")})
	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)

	rec = httptest.NewRecorder()
	sockH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/headscale/v0/health", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	mgr.pingErr.Store(errBox{err: nil})

	// 2. Promote to Leader (epoch 6).
	lease1 := newFakeLease(ctx, "replica-a", 6, nil)
	mgr.acquireCh <- lease1

	require.Equal(t, int64(6), <-leaderReadyCh)

	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &readyBody))
	assert.Equal(t, "pass", readyBody.Status)
	assert.Equal(t, RoleLeader, readyBody.Role)
	assert.Equal(t, int64(6), readyBody.Epoch)

	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/key?v=130", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "6", rec.Header().Get("X-Epoch"))

	// 3. Lease loss (self-fence) -> immediate /ready 503, demote WITHOUT Release, return to Standby.
	lease1.TriggerLoss(ErrLeaseLost)

	// Immediately reports 503 even before leader goroutine finishes draining.
	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	require.Eventually(t, func() bool {
		return lease1.closed.Load()
	}, time.Second, 5*time.Millisecond)
	assert.False(t, lease1.released.Load(), "lost lease must not be released")

	// 4. Re-promote to Leader (epoch 7) — verifies clean second epoch without state/sync.Once reuse bugs.
	releasedCh := make(chan struct{}, 1)
	lease2 := newFakeLease(ctx, "replica-a", 7, func() { releasedCh <- struct{}{} })
	mgr.acquireCh <- lease2

	require.Equal(t, int64(7), <-leaderReadyCh)

	rec = httptest.NewRecorder()
	mainH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// 5. Graceful shutdown (SIGTERM / parent ctx cancel): leader MUST fully exit BEFORE Release.
	cancel()
	require.NoError(t, <-runDone)

	select {
	case <-releasedCh:
	default:
		t.Fatal("graceful shutdown did not release active lease")
	}

	assert.GreaterOrEqual(t, lease2.releasedAt.Load(), leaderExitedAt.Load(),
		"lease must be released ONLY after leader has fully stopped and drained")
	assert.Equal(t, int32(2), leaderStarts.Load())
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
