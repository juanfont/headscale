package ha

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
)

// HandlerSlot dispatches HTTP requests to an active leader handler when one is
// attached, or falls back to a standby handler otherwise. Swapping is atomic
// and Deactivate waits for in-flight leader requests to finish within drain.
type HandlerSlot struct {
	standby http.Handler
	active  atomic.Pointer[activeSlot]
}

type activeSlot struct {
	handler http.Handler
	mu      sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// NewHandlerSlot creates a HandlerSlot initially serving standby.
func NewHandlerSlot(standby http.Handler) *HandlerSlot {
	return &HandlerSlot{standby: standby}
}

func (s *HandlerSlot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if slot := s.active.Load(); slot != nil {
		slot.mu.Lock()
		if !slot.closing {
			slot.wg.Add(1)
			slot.mu.Unlock()
			defer slot.wg.Done()

			slot.handler.ServeHTTP(w, r)
			return
		}
		slot.mu.Unlock()
	}

	s.standby.ServeHTTP(w, r)
}

// Activate swaps in h as the active leader handler.
func (s *HandlerSlot) Activate(h http.Handler) {
	if h == nil {
		s.active.Store(nil)
		return
	}

	s.active.Store(&activeSlot{handler: h})
}

// Deactivate immediately switches new requests back to the standby handler and
// waits for in-flight requests on the previous active handler until ctx ends.
func (s *HandlerSlot) Deactivate(ctx context.Context) {
	slot := s.active.Swap(nil)
	if slot == nil {
		return
	}

	slot.mu.Lock()
	slot.closing = true
	slot.mu.Unlock()

	done := make(chan struct{})
	go func() {
		slot.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		log.Warn().Msg("ha: in-flight requests did not finish before drain deadline")
	}
}

// StatusSnapshot captures the replica's current HA state for /health, /ready,
// and standby proxying.
type StatusSnapshot struct {
	Role     Role
	Ready    bool
	HolderID string
	LeaderID string
	Epoch    int64
	PeerAddr string
}

// HealthResponse is the JSON payload returned by /health and /ready in
// active_standby mode, extending Headscale's application/health+json format.
type HealthResponse struct {
	Status   string `json:"status"`
	Role     Role   `json:"role"`
	HolderID string `json:"holder_id"`
	LeaderID string `json:"leader_id,omitempty"`
	Epoch    int64  `json:"epoch,omitempty"`
}

// LeaderHooks allows Headscale.Serve to attach its routers to the long-lived
// outer HA listeners without re-binding ports across leadership transitions.
type LeaderHooks struct {
	AttachMain    func(h http.Handler) func(drainCtx context.Context)
	AttachSocket  func(h http.Handler) func(drainCtx context.Context)
	AttachMetrics func(h http.Handler) func(drainCtx context.Context)
	SetReady      func(ready bool)
	ReloadTLS     func() error
}

// LeaderFunc starts and runs a Headscale leader instance until leaseCtx is
// cancelled (on lease loss or process shutdown).
type LeaderFunc func(leaseCtx context.Context, lease Lease, hooks *LeaderHooks) error

// RunnerOptions configures [Runner].
type RunnerOptions struct {
	AdvertiseAddr  string
	StandbyProxy   bool
	RetryInterval  time.Duration
	ReleaseTimeout time.Duration
	ReloadTLS      func() error
}

// Runner owns the Active-Standby lifecycle loop, the outer hot-swappable HTTP,
// unix-socket, and metrics dispatchers, and graceful lease handoff.
type Runner struct {
	mgr            LeaseManager
	advertiseAddr  string
	retryInterval  time.Duration
	releaseTimeout time.Duration
	reloadTLS      func() error

	mu          sync.RWMutex
	status      StatusSnapshot
	activeLease Lease

	proxy       *StandbyProxy
	mainSlot    *HandlerSlot
	socketSlot  *HandlerSlot
	metricsSlot *HandlerSlot
}

// NewRunner creates an HA Runner initialized in Standby mode.
func NewRunner(mgr LeaseManager, opts RunnerOptions) *Runner {
	if opts.RetryInterval <= 0 {
		opts.RetryInterval = 2 * time.Second
	}

	if opts.ReleaseTimeout <= 0 {
		opts.ReleaseTimeout = 3 * time.Second
	}

	r := &Runner{
		mgr:            mgr,
		advertiseAddr:  opts.AdvertiseAddr,
		retryInterval:  opts.RetryInterval,
		releaseTimeout: opts.ReleaseTimeout,
		reloadTLS:      opts.ReloadTLS,
		status: StatusSnapshot{
			Role:     RoleStandby,
			Ready:    false,
			HolderID: mgr.HolderID(),
		},
	}

	if opts.StandbyProxy {
		r.proxy = NewStandbyProxy(mgr.HolderID(), opts.AdvertiseAddr, r.observedLeader)
	}

	r.mainSlot = NewHandlerSlot(r.standbyMainHandler())
	r.socketSlot = NewHandlerSlot(r.standbySocketHandler())
	r.metricsSlot = NewHandlerSlot(r.standbyMetricsHandler())

	return r
}

// Status returns a thread-safe copy of the replica's current HA status.
// If the active lease has self-fenced, Status immediately reports Ready=false
// even before the leader Serve goroutine observes context cancellation.
func (r *Runner) Status() StatusSnapshot {
	r.mu.RLock()
	st := r.status
	lease := r.activeLease
	r.mu.RUnlock()

	if lease != nil && lease.Lost() {
		st.Ready = false
		st.Role = RoleStandby
	}

	return st
}

func (r *Runner) observedLeader() (LeaseState, bool) {
	st := r.Status()
	if st.LeaderID == "" {
		return LeaseState{}, false
	}

	return LeaseState{
		Name:     DefaultLeaseName,
		HolderID: st.LeaderID,
		Epoch:    st.Epoch,
		PeerAddr: st.PeerAddr,
	}, true
}

func (r *Runner) setObserved(ls LeaseState) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.status.Role == RoleStandby {
		r.status.LeaderID = ls.HolderID
		r.status.Epoch = ls.Epoch
		r.status.PeerAddr = ls.PeerAddr
	}
}

func (r *Runner) setLeader(lease Lease) {
	epoch := lease.Epoch()

	r.mu.Lock()
	r.activeLease = lease
	r.status.Role = RoleLeader
	r.status.Ready = false
	r.status.LeaderID = r.mgr.HolderID()
	r.status.Epoch = epoch
	r.status.PeerAddr = r.advertiseAddr
	r.mu.Unlock()

	setEpochMetric(epoch)
}

func (r *Runner) setReady(ready bool) {
	r.mu.Lock()
	lease := r.activeLease
	isLeader := r.status.Role == RoleLeader && (lease == nil || !lease.Lost())
	r.status.Ready = isLeader && ready
	effective := r.status.Ready
	r.mu.Unlock()

	setIsLeaderMetricForLease(effective, lease)
}

func (r *Runner) setStandby() {
	r.mu.Lock()
	r.activeLease = nil
	r.status.Role = RoleStandby
	r.status.Ready = false
	if r.status.LeaderID == r.mgr.HolderID() {
		r.status.LeaderID = ""
		r.status.PeerAddr = ""
	}
	r.mu.Unlock()

	setIsLeaderMetric(false)
}

// MainHandler returns the outer HTTP handler for listen_addr. It serves /health
// and /ready continuously and dispatches all other paths to the active leader
// router or standby handler.
func (r *Runner) MainHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet || req.Method == http.MethodHead {
			switch req.URL.Path {
			case "/health":
				r.handleHealth(w, req)
				return
			case "/ready":
				r.handleReady(w, req)
				return
			}
		}

		r.mainSlot.ServeHTTP(w, req)
	})
}

// SocketHandler returns the outer HTTP handler for unix_socket. While standby,
// it answers health/version endpoints so `headscale debug health` succeeds in
// distroless containers while rejecting mutating/admin CLI operations with 503.
func (r *Runner) SocketHandler() http.Handler {
	return r.socketSlot
}

// MetricsHandler returns the outer HTTP handler for metrics_listen_addr. While
// standby, it exposes Prometheus /metrics so HA gauges are scrapeable before
// promotion.
func (r *Runner) MetricsHandler() http.Handler {
	return r.metricsSlot
}

func (r *Runner) handleHealth(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "application/health+json; charset=utf-8")

	st := r.Status()
	res := HealthResponse{
		Status:   "pass",
		Role:     st.Role,
		HolderID: st.HolderID,
		LeaderID: st.LeaderID,
		Epoch:    st.Epoch,
	}

	if err := r.mgr.Ping(req.Context()); err != nil {
		res.Status = "fail"
		w.WriteHeader(http.StatusInternalServerError)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if req.Method == http.MethodHead {
		return
	}

	if err := json.NewEncoder(w).Encode(res); err != nil {
		log.Error().Err(err).Msg("ha: encoding /health response")
	}
}

func (r *Runner) handleReady(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "application/health+json; charset=utf-8")

	st := r.Status()
	res := HealthResponse{
		Status:   "pass",
		Role:     st.Role,
		HolderID: st.HolderID,
		LeaderID: st.LeaderID,
		Epoch:    st.Epoch,
	}

	if !st.Ready {
		res.Status = "fail"
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if req.Method == http.MethodHead {
		return
	}

	if err := json.NewEncoder(w).Encode(res); err != nil {
		log.Error().Err(err).Msg("ha: encoding /ready response")
	}
}

func (r *Runner) standbyMainHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet || req.Method == http.MethodHead {
			switch req.URL.Path {
			case "/version":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if req.Method != http.MethodHead {
					_ = json.NewEncoder(w).Encode(types.GetVersionInfo())
				}
				return
			case "/robots.txt":
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				if req.Method != http.MethodHead {
					_, _ = w.Write([]byte("User-agent: *\nDisallow: /"))
				}
				return
			}
		}

		if r.proxy != nil {
			r.proxy.ServeHTTP(w, req)
			return
		}

		http.Error(w, "headscale standby replica: not leader", http.StatusServiceUnavailable)
	})
}

func (r *Runner) standbySocketHandler() http.Handler {
	const v0Prefix = "/api/headscale/v0"

	writeV0Headers := func(w http.ResponseWriter) {
		v := types.GetVersionInfo()
		w.Header().Set("Headscale-Version", v.Version)
		commit := v.Commit
		if commit == "unknown" {
			commit = ""
		}
		commit = commit[:min(len(commit), 7)]
		if commit != "" {
			w.Header().Set("Headscale-Commit", commit)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case v0Prefix + "/health":
			writeV0Headers(w)
			if err := r.mgr.Ping(req.Context()); err != nil {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code":   "unhealthy",
					"detail": "The server cannot reach its database.",
					"reasons": []map[string]any{{
						"code":    "database_unreachable",
						"message": "The database does not answer.",
						"details": map[string]any{},
					}},
				})
				return
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"healthy":              true,
				"databaseConnectivity": true,
				"warnings":             []any{},
			})
			return

		case v0Prefix + "/version":
			writeV0Headers(w)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(types.GetVersionInfo())
			return

		case "/api/v1/health":
			w.Header().Set("Content-Type", "application/json")
			if err := r.mgr.Ping(req.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"databaseConnectivity": false})
				return
			}

			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"databaseConnectivity": true})
			return
		}

		if req.URL.Path == v0Prefix || len(req.URL.Path) > len(v0Prefix) && req.URL.Path[:len(v0Prefix)+1] == v0Prefix+"/" {
			writeV0Headers(w)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":   "unhealthy",
				"detail": "This headscale replica is in standby mode and does not serve API operations.",
			})
			return
		}

		http.Error(w, "headscale standby replica: not leader", http.StatusServiceUnavailable)
	})
}

func (r *Runner) standbyMetricsHandler() http.Handler {
	promHandler := promhttp.Handler()

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/metrics" {
			promHandler.ServeHTTP(w, req)
			return
		}

		http.Error(w, "headscale standby replica: debug endpoints available on active leader only", http.StatusServiceUnavailable)
	})
}

func (r *Runner) leaderHooks() *LeaderHooks {
	attach := func(slot *HandlerSlot) func(http.Handler) func(context.Context) {
		return func(h http.Handler) func(context.Context) {
			slot.Activate(h)
			return slot.Deactivate
		}
	}

	return &LeaderHooks{
		AttachMain:    attach(r.mainSlot),
		AttachSocket:  attach(r.socketSlot),
		AttachMetrics: attach(r.metricsSlot),
		SetReady:      r.setReady,
		ReloadTLS:     r.reloadTLS,
	}
}

func (r *Runner) deactivateAll() {
	drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r.setReady(false)
	r.metricsSlot.Deactivate(drainCtx)
	r.mainSlot.Deactivate(drainCtx)
	r.socketSlot.Deactivate(drainCtx)
}

// Run executes the Standby <-> Leader lifecycle loop until ctx is cancelled or
// runLeader returns a fatal configuration error.
func (r *Runner) Run(ctx context.Context, runLeader LeaderFunc) error {
	defer r.Close()

	log.Info().
		Str("holder_id", r.mgr.HolderID()).
		Str("advertise_addr", r.advertiseAddr).
		Bool("standby_proxy", r.proxy != nil).
		Msg("ha: starting active-standby coordinator loop in standby mode")

	for ctx.Err() == nil {
		r.setStandby()

		lease, err := r.mgr.AcquireOrWait(ctx, r.setObserved)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			log.Warn().Err(err).Msg("ha: waiting for leader lease failed, retrying")
			if !sleepContext(ctx, r.retryInterval) {
				return nil
			}

			continue
		}

		r.setLeader(lease)
		recordTransition("leader")

		log.Info().
			Str("holder_id", lease.HolderID()).
			Int64("epoch", lease.Epoch()).
			Msg("ha: promoted to active leader")

		hooks := r.leaderHooks()
		leaderErr := runLeader(lease.Context(), lease, hooks)

		// Defensive cleanup in case runLeader returned before Serve detached slots.
		r.deactivateAll()

		// Headscale.Serve stops its SIGHUP handler on exit; re-ignore SIGHUP
		// while standby so a reload signal does not terminate a standby process.
		signal.Ignore(syscall.SIGHUP)

		switch {
		case ctx.Err() != nil:
			// Graceful process shutdown (SIGTERM/SIGINT): all leader writes and
			// sessions have now stopped, so release the lease immediately for
			// fast ~1-2s standby takeover.
			if !lease.Lost() {
				releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.releaseTimeout)
				if relErr := lease.Release(releaseCtx); relErr != nil {
					log.Warn().Err(relErr).Msg("ha: failed to release lease during graceful shutdown")
				}
				cancel()
			}
			lease.Close()
			r.setStandby()
			return nil

		case lease.Lost():
			// Leadership lost (watchdog, failed renewal, or DB fencing): do not
			// release; cleanly re-enter Standby wait loop.
			log.Warn().
				Err(context.Cause(lease.Context())).
				Str("holder_id", lease.HolderID()).
				Int64("epoch", lease.Epoch()).
				Msg("ha: demoted from leader to standby after lease loss")
			lease.Close()
			r.setStandby()
			recordTransition("standby")

		default:
			// Leader exited unexpectedly while still holding lease: release
			// immediately so another healthy standby can take over.
			log.Error().
				Err(leaderErr).
				Str("holder_id", lease.HolderID()).
				Int64("epoch", lease.Epoch()).
				Msg("ha: leader instance stopped unexpectedly, releasing lease")
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.releaseTimeout)
			if relErr := lease.Release(releaseCtx); relErr != nil {
				log.Warn().Err(relErr).Msg("ha: failed to release lease after leader error")
			}
			cancel()
			lease.Close()
			r.setStandby()
			recordTransition("standby")

			if errors.Is(leaderErr, types.ErrConfig) {
				return leaderErr
			}
		}

		if !sleepContext(ctx, r.retryInterval) {
			return nil
		}
	}

	return nil
}

// Close releases proxy resources held by Runner.
func (r *Runner) Close() {
	if r.proxy != nil {
		r.proxy.Close()
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
