//go:generate go tool viewer --type=User,Node,PreAuthKey,Credential
package types

//go:generate go run tailscale.com/cmd/viewer --type=User,Node,PreAuthKey,Credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/util/rands"
)

const (
	SelfUpdateIdentifier = "self-update"

	// DatabasePostgres is PostgreSQL, at `database.postgres.host`.
	DatabasePostgres DatabaseType = "postgres"
	// DatabaseSqlite is the same as `sqlite`.
	DatabaseSqlite DatabaseType = "sqlite3"
	// DatabaseSqliteShort is SQLite, in the file `database.sqlite.path`.
	DatabaseSqliteShort DatabaseType = "sqlite"
)

// Common errors.
var (
	ErrCannotParsePrefix           = errors.New("cannot parse prefix")
	ErrInvalidAuthIDLength         = errors.New("auth ID has invalid length")
	ErrInvalidAuthIDPrefix         = errors.New("auth ID has invalid prefix")
	ErrInvalidAuthIDChars          = errors.New("auth ID has invalid characters")
	ErrRegistrationPayloadTooLarge = errors.New("registration payload exceeds size limit")
)

const (
	authIDPrefix       = "hskey-authreq-"
	authIDRandomLength = 24
	// AuthIDLength is the total length of an AuthID: 14 (prefix) + 24 (random).
	AuthIDLength = 38
)

type AuthID string

func NewAuthID() (AuthID, error) {
	return AuthID(authIDPrefix + rands.HexString(authIDRandomLength)), nil
}

func MustAuthID() AuthID {
	rid, err := NewAuthID()
	if err != nil {
		panic(err)
	}

	return rid
}

func AuthIDFromString(str string) (AuthID, error) {
	r := AuthID(str)

	err := r.Validate()
	if err != nil {
		return "", err
	}

	return r, nil
}

// Raw is the ID itself, for what must carry it: a URL, a page or an answer
// to the one who holds it. Whoever holds an auth ID may answer its request.
func (r AuthID) Raw() string {
	return string(r)
}

// Hidden is the ID as a log line or an error carries it: its kind and no
// more, as the request log writes a secret in a path.
func (AuthID) Hidden() string {
	return authIDPrefix + "***"
}

// String, GoString and MarshalText are [AuthID.Hidden], so that formatting,
// a struct dump and JSON never print the secret by default.
func (r AuthID) String() string { return r.Hidden() }

func (r AuthID) GoString() string { return strconv.Quote(r.Hidden()) }

func (r AuthID) MarshalText() ([]byte, error) { return []byte(r.Hidden()), nil }

func (r AuthID) Validate() error {
	if !strings.HasPrefix(string(r), authIDPrefix) {
		return fmt.Errorf("%w: expected prefix %q", ErrInvalidAuthIDPrefix, authIDPrefix)
	}

	if len(r) != AuthIDLength {
		return fmt.Errorf(
			"%w: expected %d, got %d",
			ErrInvalidAuthIDLength,
			AuthIDLength,
			len(r),
		)
	}

	for i := len(authIDPrefix); i < len(r); i++ {
		c := r[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ErrInvalidAuthIDChars
		}
	}

	return nil
}

// SSHCheckBinding identifies the (source, destination) node pair an SSH
// check-mode auth request is bound to. It is captured at HoldAndDelegate
// time so the follow-up request and OIDC callback can verify that no
// other (src, dst) pair has been substituted via tampered URL parameters.
type SSHCheckBinding struct {
	SrcNodeID NodeID
	DstNodeID NodeID

	// Src is the source node as the check was asked. State sets it when it
	// admits the request: the check is for the owner and login it had then.
	Src NodeView
	// SrcExpired is whether its node key had expired by then. Src cannot say:
	// it answers for the time it is read.
	SrcExpired bool
}

// PendingRegistrationConfirmation captures the server-side state needed
// to finalise a node registration or SSH check after the user confirms
// it on the OIDC interstitial. The callback resolves the user identity
// and optional node expiry, then stores them on the cached [AuthRequest].
// Only the confirmation POST registers the node or approves the SSH check.
//
// CSRF is a one-shot per-session token that the OIDC callback set
// both as a cookie and as a hidden form field. The confirm POST
// handler refuses to proceed unless the cookie and form values match.
type PendingRegistrationConfirmation struct {
	UserID     uint
	NodeExpiry *time.Time
	CSRF       string
}

// AuthRequest represents a pending authentication request from a user or a
// node. It carries the minimum data needed to either complete a node
// registration (regData or regDataJSON populated) or an SSH check-mode auth (sshBinding
// populated). One claim decides it, an answer's or its timeout's, and it
// holds that verdict for every reader.
//
// [AuthRequest] is always handled by pointer so the channels and the claim
// have a single canonical instance even when stored in caches that
// internally copy values.
type AuthRequest struct {
	// regData holds the caller's registration payload until PrepareForCache
	// replaces it with owned serialized data and releases the original pointer.
	regData *RegistrationData

	// regDataJSON is immutable and bounded by MaxRegistrationPayloadBytes.
	// RegistrationData decodes a fresh copy without retaining the decoded graph.
	regDataJSON string

	// sshBinding is populated for SSH check-mode flows. It captures the
	// (src, dst) node pair the request was minted for so the follow-up
	// and OIDC confirmation handler can refuse a verdict for any other
	// pair.
	//
	// nil for non-SSH-check flows. Use [AuthRequest.SSHCheckBinding] to read it
	// safely.
	sshBinding *SSHCheckBinding

	// pendingConfirmation is populated by the OIDC callback for the
	// registration or SSH check once the user identity has been resolved
	// but before the user has explicitly confirmed the request on
	// the interstitial. The /register/confirm POST handler reads it to
	// finalise the request without re-running the OIDC flow.
	pendingConfirmation *PendingRegistrationConfirmation

	// verdict is written once, before done is closed, so every reader,
	// early or late, sees the same one.
	verdict AuthVerdict
	done    chan struct{}

	// claim holds a token from a claim to its Deliver or Release.
	claim chan struct{}

	// expiry is the verdict of a timeout; see [AuthRequest.Expire]. expired
	// is closed as it is first set, and wakes a waiting claim.
	expiry  atomic.Pointer[AuthVerdict]
	expired chan struct{}

	// Test hooks: waiting runs as [AuthRequest.ClaimWait] starts to wait for
	// a held claim; releasing runs in Release between its first look at
	// expiry and its unlock, released between the unlock and its second look.
	waiting, releasing, released func()

	// waiter is closed once a newer request parks on this session; see
	// [AuthRequest.Park].
	waiter atomic.Pointer[chan struct{}]
}

// NewAuthRequest creates a pending auth request with no payload, suitable
// for non-registration flows that only need a verdict channel.
func NewAuthRequest() *AuthRequest {
	return &AuthRequest{
		done:    make(chan struct{}),
		claim:   make(chan struct{}, 1),
		expired: make(chan struct{}),
	}
}

// NewRegisterAuthRequest creates a pending auth request carrying the
// minimal [RegistrationData] for a node-registration flow. The data is
// stored by pointer until [AuthRequest.PrepareForCache] detaches it; callers
// must not mutate it until preparation finishes.
func NewRegisterAuthRequest(data *RegistrationData) *AuthRequest {
	return &AuthRequest{
		regData: data,
		done:    make(chan struct{}),
		claim:   make(chan struct{}, 1),
		expired: make(chan struct{}),
	}
}

// PrepareForCache replaces the registration payload with an owned serialized
// value of at most [MaxRegistrationPayloadBytes]. It must run before publishing
// the request to the cache. Serialization and size errors leave it unchanged;
// callers must reject admission on error. Repeated calls and non-registration
// requests are no-ops.
func (rn *AuthRequest) PrepareForCache() error {
	if rn.regData == nil {
		return nil
	}

	data, err := json.Marshal(rn.regData)
	if err != nil {
		return fmt.Errorf("serializing pending registration: %w", err)
	}

	if len(data) > MaxRegistrationPayloadBytes {
		return fmt.Errorf(
			"%w: limit %d bytes",
			ErrRegistrationPayloadTooLarge,
			MaxRegistrationPayloadBytes,
		)
	}

	rn.regDataJSON = string(data)
	rn.regData = nil

	return nil
}

// NewSSHCheckAuthRequest creates a pending auth request bound to a
// specific (src, dst) SSH check-mode pair. The follow-up handler and
// OIDC confirmation handler must verify the request matches this binding
// before recording any verdict.
func NewSSHCheckAuthRequest(src, dst NodeID) *AuthRequest {
	return &AuthRequest{
		sshBinding: &SSHCheckBinding{
			SrcNodeID: src,
			DstNodeID: dst,
		},
		done:    make(chan struct{}),
		claim:   make(chan struct{}, 1),
		expired: make(chan struct{}),
	}
}

// RegistrationData returns the original registration payload before preparation,
// or a fresh decoded copy after [AuthRequest.PrepareForCache]. It panics if
// called on an [AuthRequest] that was not created via
// [NewRegisterAuthRequest].
func (rn *AuthRequest) RegistrationData() *RegistrationData {
	if rn.regData != nil {
		return rn.regData
	}

	if rn.regDataJSON == "" {
		panic("RegistrationData can only be used in registration requests")
	}

	var data RegistrationData

	err := json.Unmarshal([]byte(rn.regDataJSON), &data)
	if err != nil {
		panic(fmt.Sprintf("decoding prepared registration: %v", err))
	}

	return &data
}

// SSHCheckBinding returns the (src, dst) node pair an SSH check-mode
// auth request is bound to. It panics if called on an [AuthRequest] that
// was not created via [NewSSHCheckAuthRequest].
func (rn *AuthRequest) SSHCheckBinding() *SSHCheckBinding {
	if rn.sshBinding == nil {
		panic("SSHCheckBinding can only be used in SSH check-mode requests")
	}

	return rn.sshBinding
}

// IsRegistration reports whether this auth request carries registration
// data (i.e. it was created via [NewRegisterAuthRequest]).
func (rn *AuthRequest) IsRegistration() bool {
	return rn.regData != nil || rn.regDataJSON != ""
}

// IsSSHCheck reports whether this auth request is bound to an SSH
// check-mode (src, dst) pair (i.e. it was created via
// [NewSSHCheckAuthRequest]).
func (rn *AuthRequest) IsSSHCheck() bool {
	return rn.sshBinding != nil
}

// IsFinished reports whether a verdict has already resolved this request.
func (rn *AuthRequest) IsFinished() bool {
	select {
	case <-rn.done:
		return true
	default:
		return false
	}
}

// SetPendingConfirmation marks this [AuthRequest] as having an
// OIDC-resolved user waiting to confirm registration or an SSH check.
// The callback stores this before redirecting to the confirmation page;
// the /register/confirm POST handler reads it to finish the request.
func (rn *AuthRequest) SetPendingConfirmation(p *PendingRegistrationConfirmation) {
	rn.pendingConfirmation = p
}

// PendingConfirmation returns the pending OIDC-resolved confirmation
// state captured by [AuthRequest.SetPendingConfirmation], or nil if no OIDC callback
// has yet resolved an identity for this [AuthRequest].
func (rn *AuthRequest) PendingConfirmation() *PendingRegistrationConfirmation {
	return rn.pendingConfirmation
}

// FinishAuth decides the request. Only the first verdict counts.
func (rn *AuthRequest) FinishAuth(verdict AuthVerdict) {
	if rn.Claim() {
		rn.Deliver(verdict)
	}
}

// Claim takes the request's verdict for the caller, who must then Deliver or
// Release it; FinishAuth from anyone else is dropped until then. It reports
// false when the request is decided or claimed, and when it timed out, which
// it then decides with the timeout's verdict: no claim after a recorded
// timeout wins.
func (rn *AuthRequest) Claim() bool {
	select {
	case rn.claim <- struct{}{}:
		return rn.claimed()
	default:
		return false
	}
}

// ClaimWait is [AuthRequest.Claim] that waits while another holds the
// request, so an answer that meets another learns how it ended: refused once
// it decided, the claim once it released. It stops waiting, refused, once
// the request times out, and with ctx's error once ctx ends; a ctx that ended
// while it waited is refused even if the claim came free with it.
func (rn *AuthRequest) ClaimWait(ctx context.Context) (bool, error) {
	select {
	case rn.claim <- struct{}{}:
	default:
		if rn.waiting != nil {
			rn.waiting()
		}

		select {
		case rn.claim <- struct{}{}:
		case <-rn.expired:
			return false, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}

	if !rn.claimed() {
		return false, nil
	}

	if err := ctx.Err(); err != nil { //nolint:noinlineerr
		rn.Release()

		return false, err
	}

	return true, nil
}

// claimed ends a claim that took the token.
func (rn *AuthRequest) claimed() bool {
	if rn.IsFinished() {
		rn.unlock()

		return false
	}

	if v := rn.expiry.Load(); v != nil {
		rn.Deliver(*v)

		return false
	}

	return true
}

// unlock gives the claim's token back. Without a claim to end it panics, as a
// misuse, where a blocking receive would hang.
func (rn *AuthRequest) unlock() {
	select {
	case <-rn.claim:
	default:
		panic("types: an auth request released or decided without its claim")
	}
}

// Deliver decides a request the caller claimed.
func (rn *AuthRequest) Deliver(verdict AuthVerdict) {
	rn.verdict = verdict

	close(rn.done)
	rn.unlock()
}

// Release ends a claim that gave no verdict, and returns the request to
// pending. When the request timed out first, the timeout's verdict is the
// request's, given here or by the claim that comes next.
func (rn *AuthRequest) Release() {
	if v := rn.expiry.Load(); v != nil {
		rn.Deliver(*v)

		return
	}

	if rn.releasing != nil {
		rn.releasing()
	}

	rn.unlock()

	if rn.released != nil {
		rn.released()
	}

	// A timeout after the look above found the request held and left its
	// verdict to this release, or to a claim that came in between.
	if v := rn.expiry.Load(); v != nil {
		rn.FinishAuth(*v)
	}
}

// Expire records the request's timeout and decides it with v. It never
// waits: while a claim holds the request, its Release gives v, and its
// Deliver wins.
func (rn *AuthRequest) Expire(v AuthVerdict) {
	if rn.expiry.CompareAndSwap(nil, &v) {
		close(rn.expired)
	}

	rn.FinishAuth(v)
}

// SetWaitHookForTesting runs fn as [AuthRequest.ClaimWait] starts to wait
// for a held claim.
func (rn *AuthRequest) SetWaitHookForTesting(fn func()) {
	rn.waiting = fn
}

// WaitForAuth returns a channel that is closed once the request is decided.
func (rn *AuthRequest) WaitForAuth() <-chan struct{} {
	return rn.done
}

// Verdict blocks until the request is decided and returns the verdict.
func (rn *AuthRequest) Verdict() AuthVerdict {
	<-rn.done

	return rn.verdict
}

// Park makes the caller the one request waiting on [AuthRequest.WaitForAuth]
// and returns a channel that is closed once a newer caller takes its place.
// The newest wins, so a client that reconnected is not kept out by its own
// dead request. Parked requests are then bounded by the sessions in the auth
// cache, not by how many requests clients send.
func (rn *AuthRequest) Park() <-chan struct{} {
	waiter := make(chan struct{})

	if prev := rn.waiter.Swap(&waiter); prev != nil {
		close(*prev)
	}

	return waiter
}

type AuthVerdict struct {
	// Err is the error that occurred during the authentication process, if any.
	// If Err is nil, the authentication process has succeeded.
	// If Err is not nil, the authentication process has failed and the node should not be authenticated.
	Err error

	// Node is the node that has been authenticated.
	// Node is only valid if the auth request was a registration request
	// and the authentication process has succeeded.
	Node NodeView
}

func (v AuthVerdict) Accept() bool {
	return v.Err == nil
}

// DefaultBatcherWorkers returns the default number of batcher workers.
// Default to 3/4 of CPU cores, minimum 1, no maximum.
func DefaultBatcherWorkers() int {
	return DefaultBatcherWorkersFor(runtime.NumCPU())
}

// DefaultBatcherWorkersFor returns the default number of batcher workers for a given CPU count.
// Default to 3/4 of CPU cores, minimum 1, no maximum.
func DefaultBatcherWorkersFor(cpuCount int) int {
	const (
		workerNumerator   = 3
		workerDenominator = 4
	)

	defaultWorkers := max((cpuCount*workerNumerator)/workerDenominator, 1)

	return defaultWorkers
}
