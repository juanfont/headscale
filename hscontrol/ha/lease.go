package ha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// DefaultLeaseName is the lease key used by the Headscale control plane.
const DefaultLeaseName = "control"

var (
	// ErrLeaseLost is the cancellation cause of a leader lease context when
	// leadership is lost due to renewal failure, expiry, watchdog timeout, or
	// a database fencing violation.
	ErrLeaseLost = errors.New("ha: leader lease lost")

	// ErrFenced is returned when a database write is rejected because this
	// replica no longer holds the active leader lease epoch.
	ErrFenced = errors.New("ha: write rejected by lease fencing")
)

// Role describes a replica's current high-availability role.
type Role string

const (
	RoleStandby Role = "standby"
	RoleLeader  Role = "leader"
)

// LeaseState is a point-in-time snapshot of a lease row in the coordinator.
type LeaseState struct {
	Name       string    `json:"name"`
	HolderID   string    `json:"holder_id"`
	Epoch      int64     `json:"epoch"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	PeerAddr   string    `json:"peer_addr"`
}

// Fencer verifies that this replica still holds its active leader lease epoch.
// The GORM fencing plugin calls Fencer before every database write.
type Fencer interface {
	// Name returns the lease name (typically DefaultLeaseName).
	Name() string

	// HolderID returns the unique identifier of this replica.
	HolderID() string

	// Epoch returns the monotonically increasing fencing token for this lease.
	Epoch() int64

	// CheckLocal performs a fast in-memory check using the monotonic watchdog
	// clock to verify leadership has not already been lost.
	CheckLocal() error

	// OnFenceViolation is invoked when the backing database rejects a write
	// because (name, holder_id, epoch) is no longer active. Implementations
	// must immediately trigger local self-fencing.
	OnFenceViolation(err error)
}

// Lease represents an actively held leader lease backed by periodic renewal
// and a local monotonic-clock self-fencing watchdog.
type Lease interface {
	Fencer

	// Context returns a context cancelled with ErrLeaseLost if leadership is
	// lost, or with the parent context's cause on graceful shutdown.
	Context() context.Context

	// Lost reports whether leadership was lost (watchdog, failed renewal, or
	// fencing violation) rather than relinquished during graceful shutdown.
	Lost() bool

	// Release stops renewal and immediately expires the lease in the backing
	// store so a standby replica can take over quickly. Callers must stop all
	// leader writes and drain sessions before calling Release.
	Release(ctx context.Context) error

	// Close stops background renewal and watchdog goroutines without modifying
	// the backing store. Safe to call multiple times or after Release.
	Close()
}

// LeaseManager coordinates leader election across replicas. PostgreSQL
// (ha_leases) is the built-in production backend; alternative backends such as
// NATS or Redis can implement this interface cleanly.
type LeaseManager interface {
	// EnsureSchema creates any backend storage structures idempotently.
	EnsureSchema(ctx context.Context) error

	// TryAcquire attempts a single atomic lease acquisition. Returns
	// (lease, true, nil) on success, or (nil, false, nil) if another replica
	// currently holds an unexpired lease.
	TryAcquire(ctx context.Context) (Lease, bool, error)

	// AcquireOrWait blocks until this replica acquires leadership or ctx is
	// cancelled. While waiting, it observes the current holder state and
	// invokes onObserved (when non-nil) so readiness, metrics, and standby
	// proxying stay current.
	AcquireOrWait(ctx context.Context, onObserved func(LeaseState)) (Lease, error)

	// Current reads the current lease holder from the backing store.
	Current(ctx context.Context) (LeaseState, bool, error)

	// Ping checks connectivity to the backing coordination store.
	Ping(ctx context.Context) error

	// HolderID returns this replica's unique identifier.
	HolderID() string

	// Close releases the manager's underlying resources.
	Close() error
}

type fencerContextKey struct{}

// WithFencer returns a derived context carrying f so database initialization
// can attach transactional fencing without changing upstream signatures.
func WithFencer(ctx context.Context, f Fencer) context.Context {
	return context.WithValue(ctx, fencerContextKey{}, f)
}

// FencerFromContext extracts the active Fencer from ctx, or nil if absent.
func FencerFromContext(ctx context.Context) Fencer {
	if ctx == nil {
		return nil
	}

	f, _ := ctx.Value(fencerContextKey{}).(Fencer)

	return f
}

// ResolveHolderID returns configured if non-empty, or generates a unique
// identifier of the form "<hostname>-<random-hex>".
func ResolveHolderID(configured string) string {
	if s := strings.TrimSpace(configured); s != "" {
		return s
	}

	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "headscale"
	}

	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%s-%d", host, time.Now().UnixNano())
	}

	return fmt.Sprintf("%s-%s", host, hex.EncodeToString(buf[:]))
}

// computeSafetyMargin returns how far ahead of leaseTTL the local monotonic
// watchdog self-fences before PostgreSQL's expires_at can be reached.
func computeSafetyMargin(leaseTTL, renewInterval time.Duration) time.Duration {
	margin := min(renewInterval, leaseTTL/4)
	if margin < 50*time.Millisecond {
		margin = 50 * time.Millisecond
	}

	maxMargin := leaseTTL - renewInterval
	if maxMargin > 0 && margin >= maxMargin {
		margin = maxMargin / 2
	}

	if margin <= 0 {
		margin = leaseTTL / 5
	}

	return margin
}
