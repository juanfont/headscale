// Package state provides core state management for Headscale,
// coordinating between subsystems like database, IP allocation,
// policy management, and DERP routing.
//
// The central type [State] owns a copy-on-write [NodeStore]
// (node_store.go), a PrimaryRoutes HA ledger, the [policy.PolicyManager],
// and a [pingTracker] for [tailcfg.PingRequest] correlation.
// Cross-subsystem operations (node updates, policy evaluation, IP
// allocation) go through [State] rather than directly to the database.

package state

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/juanfont/headscale/hscontrol/config"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
	"tailscale.com/util/truncate"
)

// authCacheSSHReserve keeps registered nodes' SSH checks available when
// unauthenticated registrations have filled their allocation.
const authCacheSSHReserve = 64

// ErrUnsupportedPolicyMode is returned for invalid policy modes. Valid modes are "file" and "db".
var ErrUnsupportedPolicyMode = errors.New("unsupported policy mode")

// ErrNodeNotFound is returned when a node cannot be found by its ID.
var ErrNodeNotFound = errors.New("node not found")

// ErrInvalidNodeView is returned when an invalid node view is provided.
var ErrInvalidNodeView = errors.New("invalid node view provided")

// ErrInvalidLastControlAddress is returned for a non-IP control address.
var ErrInvalidLastControlAddress = errors.New("invalid last control address")

// ErrNodeNotInNodeStore is returned when a node no longer exists in the [NodeStore].
var ErrNodeNotInNodeStore = errors.New("node no longer exists in NodeStore")

// ErrNodeNameNotUnique is returned when a node name is not unique, wrapped
// as `name "X" is already taken`.
var ErrNodeNameNotUnique = errors.New("already taken")

// ErrNodeAddressShared refuses a database where two nodes hold one address.
var ErrNodeAddressShared = errors.New("nodes share a tailnet address")

// ErrNodeAddressMissing refuses a database with a node that has neither an
// IPv4 nor an IPv6 address.
var ErrNodeAddressMissing = errors.New("node has no tailnet address")

// ErrNodeAddressOutside refuses a database with a node address outside the
// Tailscale ranges.
var ErrNodeAddressOutside = errors.New("node address is outside the Tailscale ranges")

// nodeUpdateColumns lists all Node columns that should be written
// during a struct-based GORM Updates() call.  Listing them explicitly
// forces GORM to include nil/zero-value fields (e.g. UserID=nil when
// converting a user-owned node to tagged) that struct-based Updates()
// would otherwise silently skip.
//
// Excluded columns:
//   - AuthKeyID, AuthKey: prevents GORM from persisting stale
//     PreAuthKey references after a key has been deleted (#2862).
//   - Approved: only a device approval write sets it, for every node of
//     the device at once.
//   - NodeKey: only a login changes it, and names it; an ordinary persist
//     of a node whose key a login just parted must not write the old one
//     back.
//   - User: GORM association, not a real column.
//   - IsOnline: runtime-only field (gorm:"-").
var nodeUpdateColumns = []string{
	"MachineKey",
	"DiscoKey",
	"Endpoints",
	"Hostinfo",
	"IPv4",
	"IPv6",
	"LastControlAddress",
	"Hostname",
	"GivenName",
	"UserID",
	"RegisterMethod",
	"Tags",
	"Ephemeral",
	"Expiry",
	"KeyExpiryDisabled",
	"LastSeen",
	"ApprovedRoutes",
	"AutoApprovedRoutes",
	"UpdatedAt",
}

// SetLastControlAddress stores the source IP of a node's latest authenticated
// control connection. Every map request calls it, so it takes persistMu only
// for the database write, and an unchanged address writes nothing.
func (s *State) SetLastControlAddress(id types.NodeID, addr netip.Addr) error {
	// A zero address would be stored as text that no longer parses, failing
	// every later read of the node.
	if !addr.IsValid() {
		return ErrInvalidLastControlAddress
	}

	// The zone names the server's interface, or is header text from a proxy.
	addr = addr.Unmap().WithZone("")

	node, ok := s.nodeStore.GetNode(id)
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	if node.LastControlAddress().GetOr(netip.Addr{}) == addr {
		return nil
	}

	node, ok = s.nodeStore.UpdateNode(id, func(n *types.Node) {
		n.LastControlAddress = &addr
	})
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	_, err := s.persistNodeWith(node, []string{"LastControlAddress"}, nil)

	return err
}

// ErrRegistrationExpired is the verdict of an auth request that timed out.
var ErrRegistrationExpired = errors.New("registration expired")

// ErrAuthCacheFull is returned when pending authentication has reached capacity.
var ErrAuthCacheFull = errors.New("authentication capacity reached; retry later")

// ErrAuthCacheEntryExists prevents replacing an existing authentication binding.
var ErrAuthCacheEntryExists = errors.New("authentication request already exists")

// ErrAuthCacheClosed prevents admitting authentication after shutdown.
var ErrAuthCacheClosed = errors.New("authentication cache closed")

// ErrAuthRequestFinished prevents reusing an already resolved verdict channel.
var ErrAuthRequestFinished = errors.New("authentication request already finished")

// ErrAuthRequestKind is an answer for the other kind of auth request:
// register on an SSH check, or approve on a registration.
var ErrAuthRequestKind = errors.New("auth request is of another kind")

// ErrAuthRequestRejected is the verdict of a rejected auth request.
var ErrAuthRequestRejected = errors.New("auth request rejected")

// ErrNodeKeyExpired is returned when an expired node logs in again under its
// old node key; the client answers it by rotating the key.
var ErrNodeKeyExpired = errors.New("node key expired")

// ErrNodeKeyInUse is returned when a registration or re-auth claims a NodeKey
// already bound to a different machine, enforcing the 1:1 NodeKey<->MachineKey
// binding.
var ErrNodeKeyInUse = hsdb.ErrNodeKeyInUse

// ErrExpiryExtension is returned when a client asks for an expiry no earlier
// than its node's, or under a node key the node no longer holds.
var ErrExpiryExtension = errors.New("extending key is not allowed")

// ErrNodeKeyNotCurrent is returned when a map request uses a replaced node key.
var ErrNodeKeyNotCurrent = errors.New("node key is no longer current")

// ErrAmbiguousNodeOwnership is returned when a machine key maps to a set of
// nodes from which the correct one to update or convert cannot be determined:
// multiple user-owned candidates for a tagged conversion, or a tagged node and
// a user-owned node coexisting (impossible per validateNodeOwnership). The
// registration is rejected rather than mutating an arbitrarily-picked node.
var ErrAmbiguousNodeOwnership = errors.New("machine key maps to ambiguous node ownership")

// sshCheckPair identifies a (source, destination) node pair for
// SSH check auth tracking.
type sshCheckPair struct {
	Src types.NodeID
	Dst types.NodeID
}

type sshCheckAuthRecord struct {
	at  time.Time
	src types.NodeView
}

// State manages Headscale's core state, coordinating between database, policy management,
// IP allocation, and DERP routing. All methods are thread-safe.
//
// See [policy.PolicyManager] for policy evaluation and [NodeStore] for the
// in-memory node cache.
type State struct {
	// cfg holds the current Headscale configuration
	cfg *types.Config

	// nodeStore provides an in-memory cache for nodes.
	nodeStore *NodeStore

	// clientVersions is the newest stable Tailscale clients, nil until a
	// list is read; see [State.UpdateAvailable].
	clientVersions atomic.Pointer[ClientVersions]

	// clientUpdates keeps one client update in flight for a node.
	clientUpdates singleflight.Group

	// subsystem keeping state
	// db provides persistent storage and database operations
	db *hsdb.HSDatabase
	// ipAlloc manages IP address allocation for nodes
	ipAlloc *hsdb.IPAllocator
	// derpMap is configDERPMap with the policy's derpMap applied: the DERP
	// map every node gets. derpMu orders its writers.
	derpMap       atomic.Pointer[tailcfg.DERPMap]
	derpMu        sync.Mutex
	configDERPMap *tailcfg.DERPMap
	// polMan handles policy evaluation and management
	polMan policy.PolicyManager

	// policyMu makes storing, loading and installing a policy one step, so
	// policies land in the database in the order they are installed: a
	// change of the policy takes it exclusive. A check that reads the policy
	// and the write it guards take it shared, so no policy change comes
	// between them while checks and their writes run together. A login
	// takes it after the claim of its auth request, if it has one, and the
	// machine's registration lock, and before ownersMu; every other holder
	// takes it before any other lock. Never taken while holding it shared.
	policyMu sync.RWMutex

	// policyDoc is the policy in force; it changes only under policyMu.
	policyDoc atomic.Pointer[PolicyDocument]
	// policyFacts is what the server knows of the policy where it is kept,
	// under policyMu; the warnings below derive from it alone.
	policyFacts policyFacts
	// policySourceErr is why the policy kept now cannot be used, nil when it
	// can; see [State.PolicySourceError].
	policySourceErr atomic.Pointer[error]
	// policySourceRetry is whether the users can change that refusal.
	policySourceRetry atomic.Bool
	// policyUsers is the set of users the policy manager was last given, as
	// [usersKey] makes it, under policyUsersMu.
	policyUsers string
	// storePolicy writes the policy row; a field so that a test can make it
	// fail after it wrote.
	storePolicy func(ctx context.Context, data string) (*types.Policy, error)
	// policyNotStored is set while the policy in force is not the stored
	// one; see [State.PolicyNotStored].
	policyNotStored atomic.Bool
	// policyFileRetry is signalled when the users change while the policy
	// file is refused.
	policyFileRetry chan struct{}
	// updatePolicyHook, when set, runs inside a policy write; see
	// [State.SetUpdatePolicyHookForTesting].
	updatePolicyHook func()

	// preparePolicyHook, when set by a test, runs as every policy is
	// prepared, before it is read.
	preparePolicyHook func()
	// policyCheck is the one slot of [State.prepare].
	policyCheck chan struct{}

	// authCache holds Web, OIDC and SSH authentication requests. A decided
	// request stays until it expires or a new request needs its slot, so a
	// follow-up that comes late still reads its verdict. Admission preserves
	// pending entries at capacity.
	// Eviction records ErrRegistrationExpired on the request: it decides an
	// unclaimed request at once, and a claimed one when its answer fails.
	authCache               *expirable.LRU[types.AuthID, *types.AuthRequest]
	authCacheMu             sync.Mutex
	authCacheMaxEntries     int
	authCacheExpiration     time.Duration
	authCacheClosed         bool
	authCacheRegularEntries atomic.Int64

	// pings tracks pending ping requests and their response channels.
	pings *pingTracker

	// sshCheckAuth tracks when source nodes last completed SSH check auth.
	//
	// For rules without explicit checkPeriod (default 12h), auth covers any
	// destination — keyed by (src, Dst=0) where 0 is a sentinel meaning "any".
	// Ref: "Once re-authenticated to a destination, the user can access the
	// device and any other device in the tailnet without re-verification
	// for the next 12 hours." — https://tailscale.com/docs/features/tailscale-ssh
	//
	// For rules with explicit checkPeriod, auth covers only that specific
	// destination — keyed by (src, dst).
	// Ref: "If a different check period is specified for the connection,
	// then the user can access specifically this device without
	// re-verification for the duration of the check period."
	//
	// Ref: https://github.com/tailscale/tailscale/issues/10480
	// Ref: https://github.com/tailscale/tailscale/issues/7125
	sshCheckAuth map[sshCheckPair]sshCheckAuthRecord
	sshCheckMu   sync.RWMutex

	// publishing holds, under persistMu, the merge of a login whose row
	// committed and that the NodeStore does not have yet; a persist of the
	// node meanwhile writes it too. See [State.persistThenPublish].
	publishing map[types.NodeID]UpdateNodeFunc

	// persistMu serialises node-row persistence and deletion so the database
	// always converges on [NodeStore] rather than being clobbered by a stale
	// caller snapshot or resurrected by an update racing with deletion.
	// Every node's persist takes it, so paths a node can trigger must not
	// hold it across a NodeStore write. Node persists must stay UPDATE-only;
	// then a persist between the row delete and the NodeStore delete changes
	// nothing.
	persistMu sync.Mutex

	// userUpdateMu keeps committed user changes and cached copies in the same order.
	userUpdateMu sync.RWMutex

	// ownersMu orders every write that gives a user a node or takes one from
	// it (a registration, the delete of a node, a tag write) against the
	// delete of a user, which takes it exclusive for one transaction and one
	// NodeStore write: what the delete reads, removes from the database and
	// then from the NodeStore stays the user's whole while it runs, and no
	// node joins a user that is gone. Without it a tag write could commit
	// between the delete's read and its DELETE, answer success, and lose the
	// node it had just tagged. Taken after a machine's registration lock and
	// policyMu, before anything else, and never twice by one goroutine: a
	// delete queued between the two would hold the second for ever.
	ownersMu sync.RWMutex

	// nodeInserted, when set, runs after a new node's row commits and
	// before the node enters the NodeStore; see
	// [State.SetNodeInsertedHookForTesting].
	nodeInserted func()

	// deviceApproval is node.device_approval, held apart from cfg so a test
	// can change it under load; see [State.SetDeviceApprovalForTesting].
	deviceApproval atomic.Bool

	// authRequestClaimed, when set, runs in [State.HandleNodeFromAuthPath]
	// right after it claimed the request; see
	// [State.SetAuthRequestClaimedHookForTesting].
	authRequestClaimed func()

	// authEvicted, when set, runs in the auth cache's eviction callback
	// before it records the timeout; see
	// [State.SetAuthEvictionHookForTesting].
	authEvicted atomic.Pointer[func()]

	// policyUsersMu orders user-list reads with SetUsers, so a list read
	// before a commit cannot replace one read after it.
	policyUsersMu sync.Mutex

	// policyUsersStale is set while the policy manager may lack a user
	// write whose refresh failed; see [State.CatchUpPolicyUsers].
	policyUsersStale atomic.Bool

	// selfRefresh holds nodes whose own DNS config inputs changed (NextDNS
	// device metadata, given name), drained by [State.DrainSelfRefreshes].
	selfRefresh   []types.NodeID
	selfRefreshMu sync.Mutex

	// registerLocks serialises registration per machine key so concurrent
	// registrations of the same machine resolve to a single node instead of
	// racing the find-then-create section and each creating their own.
	// An entry lives only while a registration holds or waits for it: the
	// lock is taken before the request is authenticated, and the client
	// chooses the machine key.
	registerLocks *xsync.Map[key.MachinePublic, *registerLock]

	// singleUseKeyLocks orders first uses across machines without retaining
	// a lock for every key.
	singleUseKeyLocks [64]sync.Mutex
}

// registerLock is the registration lock of one machine key. refs counts the
// holder and the waiters, and is only changed inside [xsync.Map.Compute].
type registerLock struct {
	mu   sync.Mutex
	refs int
}

// lockRegistration serialises registration for a single machine key and
// returns the unlock function.
func (s *State) lockRegistration(machineKey key.MachinePublic) func() {
	// Count this registration before blocking on the mutex, so the entry
	// cannot be deleted and replaced while it waits.
	lock, _ := s.registerLocks.Compute(
		machineKey,
		func(existing *registerLock, loaded bool) (*registerLock, xsync.ComputeOp) {
			if !loaded {
				existing = &registerLock{}
			}

			existing.refs++

			return existing, xsync.UpdateOp
		},
	)
	lock.mu.Lock()

	return func() {
		lock.mu.Unlock()

		s.registerLocks.Compute(
			machineKey,
			func(existing *registerLock, _ bool) (*registerLock, xsync.ComputeOp) {
				existing.refs--
				if existing.refs == 0 {
					return existing, xsync.DeleteOp
				}

				return existing, xsync.CancelOp
			},
		)
	}
}

// checkNodeAddresses refuses address states the allocator never produces.
// Policy, routes and SSH find a node by its address, so a shared address
// serves one node's grants to the other, and a node without one cannot be
// served. The policy's * covers only the Tailscale ranges, so an address
// outside them would be read one way as a source and another as a
// destination.
func checkNodeAddresses(nodes types.Nodes) error {
	var errs []error

	holder := make(map[netip.Addr]*types.Node, 2*len(nodes))

	for _, node := range nodes {
		ips := node.IPs()
		if len(ips) == 0 {
			errs = append(errs, fmt.Errorf(
				"%w: node %d %q; set its ipv4 or ipv6 column in the nodes table to an unused address from the configured prefixes",
				ErrNodeAddressMissing,
				node.ID,
				node.Hostname,
			))
		}

		var outside []string

		for _, ip := range ips {
			if other, ok := holder[ip]; ok {
				errs = append(errs, fmt.Errorf(
					"%w: %s is held by node %d %q and node %d %q; give one of them an unused address from the configured prefixes in the nodes table",
					ErrNodeAddressShared,
					ip,
					other.ID,
					other.Hostname,
					node.ID,
					node.Hostname,
				))
			} else {
				holder[ip] = node
			}

			if !tsaddr.IsTailscaleIP(ip) {
				outside = append(outside, ip.String())
			}
		}

		if len(outside) > 0 {
			errs = append(errs, fmt.Errorf(
				"%w: node %d %q holds %s; give it addresses from the configured prefixes, inside 100.64.0.0/10 (less 100.115.92.0/23) and fd7a:115c:a1e0::/48, in the nodes table",
				ErrNodeAddressOutside,
				node.ID,
				node.Hostname,
				strings.Join(outside, ", "),
			))
		}
	}

	return errors.Join(errs...)
}

// NewState creates and initializes a new [State] instance, setting up the database,
// IP allocator, DERP map, policy manager, and loading existing users and nodes.
func NewState(ctx context.Context, cfg *types.Config) (_ *State, err error) {
	defaults := config.Default().Tuning

	cacheExpiration := cmp.Or(
		cfg.Tuning.RegisterCacheExpiration,
		defaults.RegisterCacheExpiration,
	)

	cacheMaxEntries := defaults.RegisterCacheMaxEntries
	if cfg.Tuning.RegisterCacheMaxEntries > 0 {
		cacheMaxEntries = cfg.Tuning.RegisterCacheMaxEntries
	}

	db, err := hsdb.NewHeadscaleDatabase(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("initializing database: %w", err)
	}

	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()

	ipAlloc, err := hsdb.NewIPAllocator(
		db,
		cfg.Prefixes.V4,
		cfg.Prefixes.V6,
		cfg.Prefixes.Allocation,
	)
	if err != nil {
		return nil, fmt.Errorf("initializing IP allocator: %w", err)
	}

	nodes, err := db.ListNodes()
	if err != nil {
		return nil, fmt.Errorf("loading nodes: %w", err)
	}

	err = partDoubledNodeKeys(db, nodes)
	if err != nil {
		return nil, fmt.Errorf("parting shared node keys: %w", err)
	}

	// On startup, all nodes should be marked as offline until they reconnect
	// This ensures we don't have stale online status from previous runs
	for _, node := range nodes {
		node.IsOnline = new(false)

		// PostgreSQL returns the server's zone, where the latest accepted
		// expiry is in the year 10000 and cannot be encoded.
		if node.Expiry != nil {
			node.Expiry = new(node.Expiry.UTC())
		}

		// Legacy reports must pass the same checks before entering the NodeStore.
		// The next persist rewrites trimmed or discarded metadata.
		if len(node.Hostname) > types.MaxHostnameLength {
			log.Warn().
				Uint64(zf.NodeID, node.ID.Uint64()).
				Msg("trimming oversized stored hostname")
			node.Hostname = strings.Clone(
				truncate.String(node.Hostname, types.MaxHostnameLength),
			)
		}

		node.Endpoints = slices.DeleteFunc(node.Endpoints, func(ep netip.AddrPort) bool {
			return ep.Addr().Zone() != ""
		})
		node.Endpoints = slices.Clone(
			node.Endpoints[:min(len(node.Endpoints), types.MaxEndpoints)],
		)

		if hi := node.Hostinfo; hi != nil {
			if hi.NetInfo != nil {
				hi.NetInfo.DERPLatency = nil
			}

			if len(hi.Hostname) > types.MaxHostnameLength {
				hi.Hostname = strings.Clone(
					truncate.String(hi.Hostname, types.MaxHostnameLength),
				)
			}

			if len(hi.RoutableIPs) > types.MaxRoutableIPs {
				log.Warn().Uint64(zf.NodeID, node.ID.Uint64()).Msgf(
					"too many stored routes, keeping the first %d",
					types.MaxRoutableIPs,
				)
				hi.RoutableIPs = slices.Clone(hi.RoutableIPs[:types.MaxRoutableIPs])
			}
		}

		err := types.ValidateHostinfo(node.Hostinfo)
		if err != nil {
			log.Warn().
				Uint64(zf.NodeID, node.ID.Uint64()).
				Err(err).
				Msg("discarding stored Hostinfo until the node reports again")
			node.Hostinfo = nil
		}
	}

	err = checkNodeAddresses(nodes)
	if err != nil {
		return nil, fmt.Errorf("checking node addresses: %w", err)
	}

	users, err := db.ListUsers(nil)
	if err != nil {
		return nil, fmt.Errorf("loading users: %w", err)
	}

	pol, polUpdated, err := loadPolicy(db.DB, cfg)
	if err != nil {
		return nil, fmt.Errorf("loading policy: %w", err)
	}

	// Start-up does what it always did with a text a reload refuses: one of
	// zero bytes, or null, is in force as no policy, now said; one
	// of only white space stops the server, which must not open the tailnet
	// because a deploy left a few newlines; one with a NUL byte is parsed as
	// it always was, and said.
	var refused error

	kept := pol

	if pol != nil {
		textErr := policyv2.CheckPolicyText(pol)
		if errors.Is(textErr, policyv2.ErrPolicyEmpty) && len(pol) > 0 {
			return nil, fmt.Errorf("initializing policy manager: %w", textErr)
		}

		if errors.Is(textErr, policyv2.ErrPolicyNUL) {
			log.Warn().
				Err(textErr).
				Msg("the policy where it is kept is refused by a reload; it is in force as before")

			refused = &InvalidPolicyError{Policy: pol, Err: textErr}
		} else if textErr != nil {
			// The decoder start-up always used decides which of these failed
			// it: a list or a scalar other than null still does.
			_, err := policyv2.ParsePolicy(pol)
			if err != nil {
				return nil, fmt.Errorf(
					"initializing policy manager: parsing policy: %w",
					err,
				)
			}

			log.Warn().
				Err(textErr).
				Msg("the policy where it is kept is refused; no policy is in force")

			refused = &InvalidPolicyError{Policy: pol, Err: textErr}
			pol, polUpdated = nil, time.Time{}
		}
	}

	polMan, err := policy.NewPolicyManager(pol, users, nodes.ViewSlice())
	if err != nil {
		return nil, fmt.Errorf("initializing policy manager: %w", err)
	}

	batchSize := cmp.Or(cfg.Tuning.NodeStoreBatchSize, defaults.NodeStoreBatchSize)

	batchTimeout := cmp.Or(
		cfg.Tuning.NodeStoreBatchTimeout,
		defaults.NodeStoreBatchTimeout,
	)

	nodeStore := NewNodeStore(nodes, policyPeersFunc(polMan), batchSize, batchTimeout)
	polMan.SetRouterSession(nodeStore.RouterSession)
	nodeStore.reservedLabel = func(label string) bool {
		return cfg.DNSConfig.BaseDomain != "" &&
			cfg.HasExtraRecord(label+"."+cfg.DNSConfig.BaseDomain)
	}
	nodeStore.Start()

	s := &State{
		cfg: cfg,

		db:                  db,
		ipAlloc:             ipAlloc,
		polMan:              polMan,
		authCacheMaxEntries: cacheMaxEntries,
		authCacheExpiration: cacheExpiration,
		nodeStore:           nodeStore,
		pings:               newPingTracker(),

		sshCheckAuth:  make(map[sshCheckPair]sshCheckAuthRecord),
		publishing:    make(map[types.NodeID]UpdateNodeFunc),
		registerLocks: xsync.NewMap[key.MachinePublic, *registerLock](),

		policyFileRetry: make(chan struct{}, 1),
		policyCheck:     make(chan struct{}, 1),
		policyUsers:     usersKey(users),
	}

	s.deviceApproval.Store(cfg.Node.DeviceApproval)
	s.storePolicy = db.SetPolicyContext
	s.policyDoc.Store(s.documentOf(pol, polUpdated))

	s.policyFacts = policyFacts{kept: kept, keptKnown: true, refused: refused}
	s.settleWarnings()

	// Last: NewLRU starts the TTL sweeper goroutine, which only Close stops.
	s.authCache = expirable.NewLRU[types.AuthID, *types.AuthRequest](
		cacheMaxEntries+authCacheSSHReserve,
		func(_ types.AuthID, rn *types.AuthRequest) {
			if !rn.IsSSHCheck() {
				s.authCacheRegularEntries.Add(-1)
			}

			if hook := s.authEvicted.Load(); hook != nil {
				(*hook)()
			}

			rn.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
		},
		cacheExpiration,
	)

	// Surface nodes whose stored data would break map generation (e.g. an
	// invalid given name from a legacy row) so an operator can fix them. This
	// only logs; it never mutates a node's stored name at boot.
	s.logNodeHealth()

	return s, nil
}

// policyPeersFunc is the [PeersFunc] [State] runs its [NodeStore] with.
// It feeds the nodes being built to the policy manager first, so the
// build already uses the matchers they imply; building with the old
// matchers would serve stale adjacency until a second full rebuild.
// [policy.PolicyManager.NodesGeneration] tells the writing caller the
// SetNodes happened here.
//
// It runs on the NodeStore writer goroutine and takes the policy
// manager's lock, which is safe only while the policy manager never
// waits on a NodeStore write while holding it.
func policyPeersFunc(pm policy.PolicyManager) PeersFunc {
	return func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		slice := views.SliceOf(nodes)

		// A failed recompile keeps the old nodes, so a caller that
		// refreshes the policy retries it and returns the error.
		_, err := pm.SetNodes(slice)
		if err != nil {
			log.Error().Err(err).Msg("refreshing policy nodes before peer map build")
		}

		// A device that waits for approval has no peers and is no one's peer.
		approved := slices.DeleteFunc(
			slices.Clone(nodes),
			func(n types.NodeView) bool { return !n.Approved() },
		)

		return pm.BuildPeerMap(views.SliceOf(approved))
	}
}

// Vacuum compacts the database; see [hsdb.HSDatabase.Vacuum].
func (s *State) Vacuum(ctx context.Context) error {
	return s.db.Vacuum(ctx)
}

// Close gracefully shuts down the [State] instance and releases all resources.
func (s *State) Close() error {
	s.authCacheMu.Lock()
	s.authCacheClosed = true
	s.authCacheMu.Unlock()

	s.pings.drain()
	s.nodeStore.Stop()
	// Purge before Close: Close stops the sweeper. Purge records every
	// request's timeout: one no answer holds is decided at once, one an
	// answer holds when that answer ends, and claims waiting for it stop.
	s.authCache.Purge()
	s.authCache.Close()

	err := s.db.Close()
	if err != nil {
		return fmt.Errorf("closing database: %w", err)
	}

	return nil
}

// SetDERPMap sets the DERP map built from the configuration; nodes get it
// with the policy's derpMap applied.
func (s *State) SetDERPMap(dm *tailcfg.DERPMap) {
	s.derpMu.Lock()
	defer s.derpMu.Unlock()

	s.configDERPMap = dm
	s.derpMap.Store(derp.ApplyPolicy(dm, s.polMan.DERPMap()))
}

// applyPolicyDERPMap applies the current policy's derpMap to the configured
// DERP map again and reports whether the map nodes get changed.
func (s *State) applyPolicyDERPMap() bool {
	s.derpMu.Lock()
	defer s.derpMu.Unlock()

	next := derp.ApplyPolicy(s.configDERPMap, s.polMan.DERPMap())
	if reflect.DeepEqual(next, s.derpMap.Load()) {
		return false
	}

	s.derpMap.Store(next)

	return true
}

// DERPMap returns the current DERP relay configuration for peer-to-peer connectivity.
func (s *State) DERPMap() tailcfg.DERPMapView {
	return s.derpMap.Load().View()
}

// CreateUser creates a new user and updates the policy manager.
// Returns the created user, change set, and any error. It is for a user of
// an identity provider and for /api/v1; a local user of API v0 is
// [State.CreateLocalUser], which checks its texts.
func (s *State) CreateUser(user types.User) (*types.User, change.Change, error) {
	s.userUpdateMu.Lock()
	err := s.db.DB.Save(&user).Error
	s.userUpdateMu.Unlock()

	if err != nil {
		return nil, change.Change{}, fmt.Errorf("creating user: %w", err)
	}

	return s.userCreated(user)
}

// CreateLocalUser creates a user that Headscale owns. Its name and email
// must not equal a text of another user ([hsdb.CheckLocalUserTexts]); the
// check and the insert run under the lock of every user write, as no unique
// index holds the rule.
func (s *State) CreateLocalUser(user types.User) (*types.User, change.Change, error) {
	s.userUpdateMu.Lock()
	defer s.userUpdateMu.Unlock()

	created, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (*types.User, error) {
		err := hsdb.CheckLocalUserTexts(tx, 0, user.Name, user.Email)
		if err != nil {
			return nil, err
		}

		return hsdb.CreateUser(tx, user)
	})
	if err != nil {
		return nil, change.Change{}, err
	}

	return s.userCreated(*created)
}

// userCreated brings the policy up to a user that was just stored.
func (s *State) userCreated(user types.User) (*types.User, change.Change, error) {
	// Check if policy manager needs updating
	c, err := s.updatePolicyManagerUsers()
	if err != nil {
		// The user is stored: peers get what a creation always sends.
		return &user, change.PolicyChange(), fmt.Errorf(
			"updating policy manager after user creation: %w",
			err,
		)
	}

	// Even if the policy manager doesn't detect a filter change, SSH policies
	// might now be resolvable when they weren't before. If there are existing
	// nodes, we should send a policy change to ensure they get updated SSH policies.
	// TODO(kradalby): detect this, or rebuild all SSH policies so we can determine
	// this upstream.
	if c.IsEmpty() {
		c = change.PolicyChange()
	}

	log.Info().Str(zf.UserName, user.Name).Msg("user created")

	return &user, c, nil
}

// UpdateUser modifies an existing user using the provided update function within a transaction.
// Returns the updated user, change set, and any error.
func (s *State) UpdateUser(
	userID types.UserID,
	updateFn func(*types.User) error,
) (*types.User, change.Change, error) {
	return s.updateUser(
		userID,
		func(_ *gorm.DB, u *types.User) error { return updateFn(u) },
	)
}

// updateUser is [State.UpdateUser], with the transaction for updateFn's own
// reads.
func (s *State) updateUser(
	userID types.UserID,
	updateFn func(*gorm.DB, *types.User) error,
) (*types.User, change.Change, error) {
	s.userUpdateMu.Lock()
	defer s.userUpdateMu.Unlock()

	var previous types.User

	user, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (*types.User, error) {
		user, err := hsdb.GetUserByID(tx, userID)
		if err != nil {
			return nil, err
		}

		previous = *user

		if err := updateFn(tx, user); err != nil { //nolint:noinlineerr
			return nil, err
		}

		// Select every column so cleared fields are written. Save would also
		// insert the row again if a delete removed it meanwhile.
		res := tx.Select("*").Updates(user) //nolint:unqueryvet // UPDATE, not a read
		if res.Error != nil {
			return nil, fmt.Errorf("updating user: %w", res.Error)
		}

		// A delete that committed after the read leaves nothing to update.
		if res.RowsAffected == 0 {
			return nil, hsdb.ErrUserNotFound
		}

		return user, nil
	})
	if err != nil {
		return nil, change.Change{}, err
	}

	var profileChanged bool

	previous.UpdatedAt = user.UpdatedAt
	if previous != *user {
		updates := make(map[types.NodeID]UpdateNodeFunc)

		var ownerRefreshed bool

		for _, node := range s.nodeStore.ListNodes().All() {
			owner := node.User()
			credential := node.AuthKey()
			owns := owner.Valid() && owner.ID() == user.ID
			createdKey := credentialCreatedByUser(credential, user.ID)

			if !owns && !createdKey {
				continue
			}

			updates[node.ID()] = func(n *types.Node) {
				// Recheck ownership after waiting in the writer queue, and replace
				// shared records so earlier snapshots keep their user data.
				if n.User != nil && n.User.ID == user.ID {
					n.User = user.Clone()
					ownerRefreshed = ownerRefreshed || !n.IsTagged()
				}

				if credentialCreatedByUser(n.AuthKey.View(), user.ID) {
					n.AuthKey = n.AuthKey.Clone()
					n.AuthKey.User = user.Clone()
				}
			}
		}

		s.nodeStore.UpdateNodes(updates)

		previousProfile := previous.TailscaleUserProfile()
		profile := user.TailscaleUserProfile()

		profileChanged = ownerRefreshed && !previousProfile.Equal(&profile)
	}

	// Check if policy manager needs updating
	c, err := s.updatePolicyManagerUsers()
	if profileChanged {
		c = change.UserAdded()
	}

	if err != nil {
		// The user is stored and the NodeStore has it: peers get the profile.
		return user, c, fmt.Errorf("updating policy manager after user update: %w", err)
	}

	return user, c, nil
}

func credentialCreatedByUser(credential types.CredentialView, userID uint) bool {
	return credential.Valid() && credential.User().Valid() &&
		credential.User().ID() == userID
}

// ErrUserChanged refuses the delete of a user whose nodes or keys are not
// those of the expect it was given.
var ErrUserChanged = errors.New("the user changed since the dry run")

// UserDeletion is what the delete of a user removes, or in a dry run would.
type UserDeletion struct {
	hsdb.UserContents

	// Expect stands for the user and what is removed with it: see
	// [hsdb.UserContents.Token].
	Expect string
}

// DeleteUser removes a user with the keys it owns, as [State.DeleteUserIf]
// without nodes, dry run or expect.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) DeleteUser(userID types.UserID) ([]change.Change, error) {
	_, changes, err := s.DeleteUserIf(userID, false, false, "")

	return changes, err
}

// DeleteUserIf removes a user, the auth keys and API keys it owns and, with
// withNodes, its nodes, in one transaction; tagged nodes and keys it made
// stay and forget it. A user that owns nodes without withNodes is
// [hsdb.ErrUserStillHasNodes]; a non-empty expect that is not the
// deletion's own is [ErrUserChanged]; both remove nothing. A dryRun answers
// what would be removed and removes nothing; it reads, and locks nothing.
//
// It runs under ownersMu and the user's rows ([hsdb.LockUserContents]), so
// what it reads is what it removes: a node or a key that comes for the user
// meanwhile waits, then finds the user gone. Once the transaction commits,
// the nodes leave the NodeStore in one write, their addresses are freed and
// their peers are told. ownersMu is held exclusive for one transaction and
// one NodeStore write, however many nodes the user has: every registration
// in the server waits for it. A failure after the commit is logged; the
// delete happened, and its answer says what it removed.
func (s *State) DeleteUserIf(
	userID types.UserID,
	withNodes, dryRun bool,
	expect string,
) (*UserDeletion, []change.Change, error) {
	if dryRun {
		var del *UserDeletion

		err := s.db.Read(func(rx *gorm.DB) error {
			c, err := hsdb.ReadUserContents(rx, userID)
			if err != nil {
				return err
			}

			del, err = deletionOf(c, withNodes, expect)

			return err
		})
		if err != nil {
			return nil, nil, err
		}

		return del, nil, nil
	}

	s.ownersMu.Lock()

	unlockOwners := sync.OnceFunc(s.ownersMu.Unlock)
	defer unlockOwners()

	genBefore := s.polMan.NodesGeneration()

	del, err := s.destroyUser(userID, withNodes, expect)
	if err != nil {
		return nil, nil, err
	}

	changes := s.forgetDeletedUser(del)

	unlockOwners()

	log.Info().Uint64(zf.UserID, uint64(del.User.ID)).Str(zf.UserName, del.User.Name).
		Int(zf.UserNodeCount, len(del.Nodes)).
		Int(zf.UserAuthKeyCount, len(del.AuthKeys)).
		Int(zf.UserAPIKeyCount, len(del.APIKeys)).
		Msg("user deleted")

	return del, append(changes, s.policyAfterUserDelete(genBefore)...), nil
}

// deletionOf is the deletion of c, or why it is refused.
func deletionOf(
	c *hsdb.UserContents,
	withNodes bool,
	expect string,
) (*UserDeletion, error) {
	del := &UserDeletion{UserContents: *c, Expect: c.Token()}

	switch {
	case len(c.Nodes) > 0 && !withNodes:
		return nil, &hsdb.UserHasNodesError{Nodes: c.Nodes}
	case expect != "" && expect != del.Expect:
		return nil, ErrUserChanged
	}

	return del, nil
}

// destroyUser is the transaction of [State.DeleteUserIf], under
// userUpdateMu, which keeps a user write from committing around it.
func (s *State) destroyUser(
	userID types.UserID,
	withNodes bool,
	expect string,
) (*UserDeletion, error) {
	s.userUpdateMu.Lock()
	defer s.userUpdateMu.Unlock()

	var del *UserDeletion

	err := s.db.Write(func(tx *gorm.DB) error {
		c, err := hsdb.LockUserContents(tx, userID)
		if err != nil {
			return err
		}

		del, err = deletionOf(c, withNodes, expect)
		if err != nil {
			return err
		}

		return hsdb.DestroyUserContents(tx, c)
	})

	return del, err
}

// forgetDeletedUser takes the nodes of a delete that committed out of the
// NodeStore, and makes the copies of what stays forget the user, as the
// database did, in one write; then frees their addresses.
func (s *State) forgetDeletedUser(del *UserDeletion) []change.Change {
	uid := del.User.ID
	gone := set.SetOf(del.AuthKeys)
	removed := nodeIDs(del.Nodes)
	isRemoved := set.SetOf(removed)

	updates := make(map[types.NodeID]UpdateNodeFunc)

	for _, n := range s.nodeStore.ListNodes().All() {
		if !isRemoved.Contains(n.ID()) && refersTo(n, uid, gone) {
			updates[n.ID()] = func(n *types.Node) { forgetUser(n, uid, gone) }
		}
	}

	changes := make([]change.Change, 0, len(del.Nodes)+2)

	if len(removed) == 0 && len(updates) == 0 {
		return changes
	}

	peers := s.nodeStore.DeleteNodes(removed, updates)

	for _, n := range del.Nodes {
		s.ipAlloc.FreeIPs(n.IPs())
		changes = append(changes, change.NodeRemoved(n.ID, peers[n.ID]...)...)
	}

	return changes
}

func nodeIDs(nodes types.Nodes) []types.NodeID {
	ids := make([]types.NodeID, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}

	return ids
}

// policyAfterUserDelete hands the policy manager the nodes and the users
// after a delete of a user. A failure is logged: the delete happened.
func (s *State) policyAfterUserDelete(genBefore uint64) []change.Change {
	policyNodes, err := s.updatePolicyManagerNodes(genBefore)

	policyUsers, usersErr := s.updatePolicyManagerUsers()
	if policyUsers.IsEmpty() {
		// Peer lists are refreshed even when the policy did not move.
		policyUsers = change.UserRemoved()
	}

	err = errors.Join(err, usersErr)
	if err != nil {
		log.Error().Err(err).Msg("updating the policy after a user was deleted")
	}

	return []change.Change{policyNodes, policyUsers}
}

// refersTo reports whether n names the user uid, other than as its owner,
// or one of the auth keys gone.
func refersTo(n types.NodeView, uid uint, gone set.Set[uint64]) bool {
	k := n.AuthKey()

	return n.CreatedByUserID().Get() == uid || gone.Contains(n.AuthKeyID().Get()) ||
		k.Valid() && (k.UserID().Get() == uid || k.CreatedByUserID().Get() == uid)
}

// forgetUser drops from n what [refersTo] finds. The key is replaced, not
// changed, so earlier snapshots keep theirs.
func forgetUser(n *types.Node, uid uint, gone set.Set[uint64]) {
	if n.CreatedByUserID != nil && *n.CreatedByUserID == uid {
		n.CreatedByUserID = nil
	}

	if n.AuthKeyID != nil && gone.Contains(*n.AuthKeyID) {
		n.AuthKeyID, n.AuthKey = nil, nil
	}

	if n.AuthKey == nil {
		return
	}

	key := *n.AuthKey
	if key.UserID != nil && *key.UserID == uid {
		key.UserID, key.User = nil, nil
	}

	if key.CreatedByUserID != nil && *key.CreatedByUserID == uid {
		key.CreatedByUserID = nil
	}

	n.AuthKey = &key
}

// RenameUser changes a user's name. The new name must be unique and a valid
// username. OIDC users are refused: their name comes from the identity provider.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) RenameUser(
	userID types.UserID,
	newName string,
) (*types.User, change.Change, error) {
	return s.UpdateUser(userID, func(user *types.User) error {
		err := types.ValidateUsername(newName)
		if err != nil {
			return err
		}

		if user.Provider == util.RegisterMethodOIDC {
			return hsdb.ErrCannotChangeOIDCUser
		}

		user.Name = newName

		return nil
	})
}

// UpdateLocalUser changes a user that Headscale owns, in one transaction.
// A user from an identity provider is refused: the provider owns its
// fields. A name or an email that changes must not equal a text of another
// user ([hsdb.CheckLocalUserTexts]).
func (s *State) UpdateLocalUser(
	userID types.UserID,
	updateFn func(*types.User),
) (*types.User, change.Change, error) {
	return s.updateUser(userID, func(tx *gorm.DB, user *types.User) error {
		if user.FromIdentityProvider() {
			return hsdb.ErrCannotChangeOIDCUser
		}

		before := *user
		updateFn(user)

		var name, email string
		if user.Name != before.Name {
			name = user.Name
		}

		if user.Email != before.Email {
			email = user.Email
		}

		return hsdb.CheckLocalUserTexts(tx, userID, name, email)
	})
}

// GetUserByID retrieves a user by ID.
func (s *State) GetUserByID(userID types.UserID) (*types.User, error) {
	return s.db.GetUserByID(userID)
}

// GetUserByIDContext is [State.GetUserByID] for a request: it gives up when
// ctx ends.
func (s *State) GetUserByIDContext(
	ctx context.Context,
	userID types.UserID,
) (*types.User, error) {
	return hsdb.GetUserByID(s.db.DB.WithContext(ctx), userID)
}

// GetUserByName retrieves a user by name.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) GetUserByName(name string) (*types.User, error) {
	return s.db.GetUserByName(name)
}

// GetUserByOIDCIdentifier retrieves a user by their OIDC identifier.
func (s *State) GetUserByOIDCIdentifier(id string) (*types.User, error) {
	return s.db.GetUserByOIDCIdentifier(id)
}

// ListUsersWithFilter retrieves users matching the specified filter criteria.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) ListUsersWithFilter(filter *types.User) ([]types.User, error) {
	return s.db.ListUsers(filter)
}

// ListNodesByUsers returns the nodes each user in ids owns, all from one
// snapshot of the NodeStore, so a page of users shows one moment.
func (s *State) ListNodesByUsers(
	ids []types.UserID,
) map[types.UserID]views.Slice[types.NodeView] {
	return s.nodeStore.ListNodesByUsers(ids)
}

// ListUsersPage retrieves at most limit users matching filter, in ID order,
// after the user with ID after.
func (s *State) ListUsersPage(
	ctx context.Context,
	filter *types.User,
	after types.UserID,
	limit int,
) ([]types.User, error) {
	return hsdb.ListUsersPage(s.db.DB.WithContext(ctx), filter, after, limit)
}

// UsersMoment holds off every write and delete of a user until the returned
// release runs, so the users a read takes from the database, the copies the
// NodeStore holds of them and the nodes they own are of one moment: that of
// the NodeStore snapshot it takes. Nodes may come and change meanwhile; they
// show in a later snapshot. A caller must not hold it twice.
func (s *State) UsersMoment() func() {
	s.ownersMu.RLock()
	s.userUpdateMu.RLock()

	return func() {
		s.userUpdateMu.RUnlock()
		s.ownersMu.RUnlock()
	}
}

// ListAllUsers retrieves all users in the system.
func (s *State) ListAllUsers() ([]types.User, error) {
	return s.db.ListUsers(nil)
}

// persistNode writes the node's database row, re-reading the
// authoritative copy from [NodeStore], without touching the policy manager.
func (s *State) persistNode(node types.NodeView) (types.NodeView, error) {
	return s.persistNodeWith(node, nodeUpdateColumns, nil)
}

// persistNodeWith writes the current node and any related change in one
// transaction. inTx runs inside it, with persistMu held.
func (s *State) persistNodeWith(
	node types.NodeView,
	columns []string,
	inTx func(*gorm.DB) error,
) (types.NodeView, error) {
	if !node.Valid() {
		return types.NodeView{}, ErrInvalidNodeView
	}

	// [NodeStore] is the source of truth and every caller updates it before
	// persisting. Re-read the authoritative node under persistMu and write
	// that, rather than the caller's `node` view which may have been captured
	// earlier (e.g. at the top of UpdateNodeFromMapRequest) and gone stale
	// behind a concurrent admin write such as SetNodeTags. Serialising the
	// read+write keeps the database row converging on [NodeStore] instead of
	// reverting it to an out-of-date column set.
	//
	// The same re-read also guards against the node having been deleted (e.g.
	// ephemeral logout) between the caller's update and this persist: a missing
	// node means we must not re-insert it.
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	fresh, exists := s.nodeStore.GetNode(node.ID())
	if !exists {
		log.Warn().
			EmbedObject(node).
			Bool("is_ephemeral", node.IsEphemeral()).
			Msg("Node no longer exists in NodeStore, skipping database persist to prevent race condition")

		return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, node.ID())
	}

	nodePtr := fresh.AsStruct()

	if merge, ok := s.publishing[node.ID()]; ok {
		merge(nodePtr)
	}

	// Explicitly select all node columns so GORM includes nil/zero-value
	// fields (e.g. UserID=nil when converting a user-owned node to tagged).
	err := s.db.Write(func(tx *gorm.DB) error {
		res := tx.Select(columns).Updates(nodePtr)
		if res.Error != nil {
			return res.Error
		}

		// The row was deleted after the NodeStore read: the node is gone,
		// whatever the NodeStore still holds until its delete lands.
		if res.RowsAffected == 0 {
			return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, node.ID())
		}

		if inTx != nil {
			return inTx(tx)
		}

		return nil
	})
	if err != nil {
		return types.NodeView{}, fmt.Errorf("saving node: %w", err)
	}

	return fresh, nil
}

// persistThenPublish writes node id the other way round from
// [State.persistNodeWith]: mutate builds the write on a private copy, the row
// and inTx commit, and only then does the NodeStore get it, so a write the
// database refuses is never seen by a reader or a peer. A login takes this
// path because it hands out a node key. persistMu is held for the read and
// the transaction only, as for any persist; a persist of the node between the
// commit and the publish writes the login too (publishing), and a NodeStore
// write that lands meanwhile keeps its fields (see [mergeWrite]). It returns
// the node the publish replaced and what it left.
func (s *State) persistThenPublish(
	id types.NodeID,
	mutate func(*types.Node) error,
	columns func(*types.Node) []string,
	inTx func(*gorm.DB, *types.Node) error,
) (types.NodeView, types.NodeView, error) {
	merge, err := s.commitLogin(id, mutate, columns, inTx)
	if err != nil {
		return types.NodeView{}, types.NodeView{}, err
	}

	// The row committed. A node deleted or a store stopped since cannot take
	// it; the next start loads the row.
	before, after, ok := s.nodeStore.UpdateNodeDiff(id, merge)

	s.persistMu.Lock()
	delete(s.publishing, id)
	s.persistMu.Unlock()

	if !ok || !before.Valid() {
		return types.NodeView{}, types.NodeView{}, fmt.Errorf(
			"%w: %d",
			ErrNodeNotInNodeStore,
			id,
		)
	}

	return before, after, nil
}

// commitLogin is the read and the transaction of [State.persistThenPublish],
// under persistMu. On success it returns the merge to publish, which it has
// left in publishing.
func (s *State) commitLogin(
	id types.NodeID,
	mutate func(*types.Node) error,
	columns func(*types.Node) []string,
	inTx func(*gorm.DB, *types.Node) error,
) (UpdateNodeFunc, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	// A stopped store still reads its last snapshot but publishes nothing.
	current, ok := s.nodeStore.GetNode(id)
	if !ok || s.nodeStore.isStopped() {
		return nil, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	prior, candidate := current.AsStruct(), current.AsStruct()

	err := mutate(candidate)
	if err != nil {
		return nil, err
	}

	err = s.db.Write(func(tx *gorm.DB) error {
		res := tx.Select(columns(candidate)).Updates(candidate)
		if res.Error != nil {
			return res.Error
		}

		// A delete took the row before persistMu was ours.
		if res.RowsAffected == 0 {
			return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
		}

		if inTx != nil {
			return inTx(tx, candidate)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("saving node: %w", err)
	}

	merge := func(n *types.Node) { mergeWrite(n, prior, candidate) }
	s.publishing[id] = merge

	return merge, nil
}

// mergeWrite applies to n each field candidate changed from prior, unless a
// later write changed it in n first. The owner (tags, user) and the auth key
// (its ID and record) each move as one, and each is compared by what it is,
// not by the user records it carries: a profile refresh replaces those and
// changes neither. Hostinfo is merged field by field: a login writes its host
// name and requested tags, a map request its NetInfo, and neither is the
// other's change.
func mergeWrite(n, prior, candidate *types.Node) {
	mergeFields(
		reflect.ValueOf(n).Elem(),
		reflect.ValueOf(prior).Elem(),
		reflect.ValueOf(candidate).Elem(),
		"Tags",
		"UserID",
		"User",
		"AuthKeyID",
		"AuthKey",
		"Hostinfo",
	)

	switch {
	case n.Hostinfo != nil && prior.Hostinfo != nil && candidate.Hostinfo != nil:
		hi := n.Hostinfo.Clone()
		mergeFields(
			reflect.ValueOf(hi).Elem(),
			reflect.ValueOf(prior.Hostinfo).Elem(),
			reflect.ValueOf(candidate.Hostinfo).Elem(),
		)
		n.Hostinfo = hi
	case !reflect.DeepEqual(prior.Hostinfo, candidate.Hostinfo) && reflect.DeepEqual(n.Hostinfo, prior.Hostinfo):
		n.Hostinfo = candidate.Hostinfo
	}

	if !registrationOwnershipStillMatches(candidate, prior) &&
		registrationOwnershipStillMatches(n, prior) {
		n.Tags, n.UserID, n.User = candidate.Tags, candidate.UserID, candidate.User
	}

	// Whether a later write replaced the key is a matter of which key the node
	// holds: a change to the state of the node's copy is no replacement and
	// does not undo the login.
	if !sameAuthKey(candidate, prior) && sameKeyRef(n, prior) {
		n.AuthKeyID, n.AuthKey = candidate.AuthKeyID, candidate.AuthKey
	}
}

// mergeFields sets each field of cur, but those named in skip, that want
// changed from was and cur still holds as was.
func mergeFields(cur, was, want reflect.Value, skip ...string) {
	for i := range cur.NumField() {
		if slices.Contains(skip, cur.Type().Field(i).Name) {
			continue
		}

		if !reflect.DeepEqual(was.Field(i).Interface(), want.Field(i).Interface()) &&
			reflect.DeepEqual(cur.Field(i).Interface(), was.Field(i).Interface()) {
			cur.Field(i).Set(want.Field(i))
		}
	}
}

// sameAuthKey says whether a and b hold the same auth key, in the same state,
// whatever the user records it carries say.
func sameAuthKey(a, b *types.Node) bool {
	if !reflect.DeepEqual(a.AuthKeyID, b.AuthKeyID) ||
		(a.AuthKey == nil) != (b.AuthKey == nil) {
		return false
	}

	if a.AuthKey == nil {
		return true
	}

	ka, kb := *a.AuthKey, *b.AuthKey
	ka.User, kb.User = nil, nil

	return reflect.DeepEqual(ka, kb)
}

// sameKeyRef says whether a and b refer to the same auth key, whatever the
// state of their copies.
func sameKeyRef(a, b *types.Node) bool {
	return reflect.DeepEqual(a.AuthKeyID, b.AuthKeyID) &&
		(a.AuthKey == nil) == (b.AuthKey == nil)
}

// persistNodeAndRefreshPolicy saves the given node state to the database and refreshes the
// policy manager. The exact row written comes from [NodeStore]; see
// [State.persistNode].
// genBefore is as for [State.updatePolicyManagerNodes].
func (s *State) persistNodeAndRefreshPolicy(
	node types.NodeView,
	genBefore uint64,
) (types.NodeView, change.Change, error) {
	fresh, err := s.persistNode(node)
	if err != nil {
		return types.NodeView{}, nodeWriteFailed(
			node.ID(),
			s.policyChangeSince(genBefore),
		), err
	}

	// Check if policy manager needs updating
	c, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return fresh, nodeWriteFailed(
				node.ID(),
				c,
			), fmt.Errorf(
				"updating policy manager after node save: %w",
				err,
			)
	}

	return fresh, c, nil
}

func (s *State) SaveNode(node types.NodeView) (types.NodeView, change.Change, error) {
	// Update [NodeStore] first
	nodePtr := node.AsStruct()

	genBefore := s.polMan.NodesGeneration()
	resultNode := s.nodeStore.PutNode(*nodePtr)

	// Then save to database using the result from [NodeStore.PutNode]
	return s.persistNodeAndRefreshPolicy(resultNode, genBefore)
}

// DeleteNode permanently removes a node and cleans up associated resources.
// Once the database deletion commits, the returned changes always start with
// the node-removal notification, even if a later policy refresh fails. Callers
// must publish the changes before handling the error so live sessions are
// still torn down after a committed deletion. Concurrent deletes of one node
// act once: a call that finds the row already gone returns no changes and
// [ErrNodeNotInNodeStore], and only the call that removed the row frees the
// addresses.
func (s *State) DeleteNode(node types.NodeView) ([]change.Change, error) {
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	genBefore := s.polMan.NodesGeneration()

	err := func() error {
		s.persistMu.Lock()
		defer s.persistMu.Unlock()

		return s.db.DeleteNode(node.AsStruct())
	}()
	if err != nil {
		if errors.Is(err, hsdb.ErrNodeNotFound) {
			return nil, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, node.ID())
		}

		return nil, err
	}

	// The database is the durable source of truth. Only remove the in-memory
	// node after its row is gone so a failed database write cannot make a live
	// node look deleted until the next restart. persistMu stays out of this
	// write: a persist that still finds the node updates no row, and holding
	// it would give every concurrent delete a NodeStore batch of its own.
	peers := s.nodeStore.DeleteNode(node.ID())

	s.ipAlloc.FreeIPs(node.IPs())

	// Explicit removals of their own, ahead of the policy refresh, so peers
	// learn of the deletion without depending on their sent-peers tracking,
	// and nodes the policy hid it from learn nothing.
	changes := change.NodeRemoved(node.ID(), peers...)

	policyChange, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return append(changes, policyChange),
			fmt.Errorf("updating policy manager after node deletion: %w", err)
	}

	return append(changes, policyChange), nil
}

// Connect acquires a control session and returns the resulting changes
// plus a session epoch identifying this poll session. Every Connect
// acquires one live session; the caller must release it with exactly
// one [State.Disconnect] call once the session ends (see poll.go).
// An expired key can keep polling control, but cannot make the node online.
func (s *State) Connect(id types.NodeID) ([]change.Change, uint64) {
	prevRoutes := s.nodeStore.PrimaryRoutes()

	// Reconnecting clears Unhealthy: the node just proved basic
	// connectivity by completing the Noise handshake.
	var (
		epoch     uint64
		wasOnline bool
	)

	node, ok := s.nodeStore.UpdateNode(id, func(n *types.Node) {
		// A stream that comes back within the reconnect grace finds the
		// node still online: peers saw no change, as on Tailscale SaaS.
		wasOnline = n.IsOnline != nil && *n.IsOnline

		n.SessionEpoch++
		epoch = n.SessionEpoch

		// A reconnect within poll.go's offline grace keeps the age: peers
		// never saw the node leave, so a blip does not move its routes.
		if n.ActiveSessions == 0 {
			n.SessionStart = time.Now()
		}

		n.ActiveSessions++
		n.IsOnline = new(n.ShouldBeOnline())
		n.Unhealthy = false
	})
	if !ok {
		return nil, 0
	}

	log.Info().EmbedObject(node).Msg("node connected")

	// A node coming online sends a lightweight online peer patch. Subnet
	// routers, relay targets, and via targets get their full peer recompute
	// from the gated PolicyChange below, so no full update is needed here.
	var c []change.Change

	switch {
	case !node.Online():
		c = append(c, change.NodeAdded(node.ID()))
	case !wasOnline:
		c = append(c, change.NodeOnline(node.ID()))
	}

	routesMoved := !maps.Equal(prevRoutes, s.nodeStore.PrimaryRoutes())
	if routesMoved {
		c = append(c, change.NodeAdded(id))
	}

	// Only a node whose online state changes what peers compute (a subnet
	// router, relay target, or via target) needs a full peer recompute.
	// An ordinary node coming online just sends the lightweight online
	// patch above; emitting a PolicyChange for it would force every peer
	// to rebuild its netmap on every reconnect.
	if (!wasOnline || routesMoved) && s.polMan.NodeNeedsPeerRecompute(node) {
		c = append(c, change.PolicyChange())
	}

	return c, epoch
}

// Disconnect releases one poll session previously acquired by
// [State.Connect] and marks the node offline when that was its
// last live session. Sessions are counted rather than compared by
// epoch: overlapping sessions for one node — a rapid reconnect, or a
// cancelled map request whose handler ran late — release in any order
// without stranding the node. An epoch-equality gate here loses when a
// dead-on-arrival session's Connect steals the latest epoch and its
// cleanup skips the release: the surviving session's Disconnect was
// then rejected as stale and the node stayed online forever.
// The count check and the IsOnline write share a
// [NodeStore.UpdateNode] closure, making them atomic against
// concurrent connects. epoch identifies the session for logging only.
func (s *State) Disconnect(id types.NodeID, epoch uint64) ([]change.Change, error) {
	var wentOffline bool

	node, ok := s.nodeStore.UpdateNode(id, func(n *types.Node) {
		if n.ActiveSessions > 0 {
			n.ActiveSessions--
		}

		if n.ActiveSessions > 0 {
			return
		}

		wentOffline = true

		now := time.Now()
		n.LastSeen = &now
		n.IsOnline = new(n.ShouldBeOnline())
		// Offline nodes are not HA candidates; drop any stale
		// Unhealthy bit so it does not surface in DebugRoutes.
		n.Unhealthy = false
	})

	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrNodeNotFound, id)
	}

	if !wentOffline {
		log.Debug().
			Uint64("disconnect_epoch", epoch).
			Int("active_sessions", node.ActiveSessions()).
			Msg("session released, other control sessions remain")

		return nil, nil
	}

	log.Info().EmbedObject(node).Msg("node disconnected")

	// Persist LastSeen best-effort: [NodeStore] already reflects offline
	// and peers still need the change notifications below. Going offline
	// changes nothing the policy reads, so the row write skips the policy
	// manager refresh.
	_, err := s.persistNode(node)
	if err != nil {
		log.Error().
			Err(err).
			EmbedObject(node).
			Msg("failed to update last seen in database")
	}

	// Subnet routers, relay targets, and via targets change what peers compute.
	// The recompute also carries the node's offline state, so one frame moves
	// its routes, as on SaaS.
	if s.polMan.NodeNeedsPeerRecompute(node) {
		return []change.Change{change.PolicyChange()}, nil
	}

	// An ordinary node going offline only needs the lightweight offline patch.
	return []change.Change{change.NodeOffline(node.ID(), node.LastSeen().Get())}, nil
}

// GetNodeByID retrieves a node by ID.
// GetNodeByID retrieves a node by its ID.
// The bool indicates if the node exists or is available (like "err not found").
// The NodeView might be invalid, so it must be checked with .Valid(), which must be used to ensure
// it isn't an invalid node (this is more of a node error or node is broken).
func (s *State) GetNodeByID(nodeID types.NodeID) (types.NodeView, bool) {
	return s.nodeStore.GetNode(nodeID)
}

// GetNodeByNodeKey retrieves a node by its Tailscale public key.
// The bool indicates if the node exists or is available (like "err not found").
// The NodeView might be invalid, so it must be checked with .Valid(), which must be used to ensure
// it isn't an invalid node (this is more of a node error or node is broken).
func (s *State) GetNodeByNodeKey(nodeKey key.NodePublic) (types.NodeView, bool) {
	return s.nodeStore.GetNodeByNodeKey(nodeKey)
}

// GetNodesByMachineKeyAllUsers returns every node sharing the machine key,
// keyed by owning UserID (tagged nodes under UserID(0)). See
// [NodeStore.GetNodesByMachineKeyAllUsers].
func (s *State) GetNodesByMachineKeyAllUsers(
	machineKey key.MachinePublic,
) map[types.UserID]types.NodeView {
	return s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey)
}

// ResolveNode looks up a node by numeric ID, IPv4/IPv6 address, given
// name, or hostname. It tries ID first, then IP, then GivenName
// (unique per tailnet), then Hostname (client-reported, may collide).
// Within the name passes, the lowest NodeID wins so repeated calls
// are deterministic across snapshot iterations.
func (s *State) ResolveNode(query string) (types.NodeView, bool) {
	// Try numeric ID first.
	id, idErr := types.ParseNodeID(query)
	if idErr == nil {
		return s.GetNodeByID(id)
	}

	// keepLowest returns whichever node has the lower ID, so repeated
	// calls resolve deterministically across snapshot iterations.
	keepLowest := func(cur, cand types.NodeView) types.NodeView {
		if !cur.Valid() || cand.ID() < cur.ID() {
			return cand
		}

		return cur
	}

	// Try IP address.
	addr, addrErr := netip.ParseAddr(query)
	if addrErr == nil {
		var match types.NodeView

		for _, n := range s.ListNodes().All() {
			if !slices.Contains(n.IPs(), addr) {
				continue
			}

			match = keepLowest(match, n)
		}

		return match, match.Valid()
	}

	// Try GivenName then Hostname, each with a stable tie-break on
	// lowest NodeID.
	var givenMatch, hostMatch types.NodeView

	for _, n := range s.ListNodes().All() {
		if n.GivenName() == query {
			givenMatch = keepLowest(givenMatch, n)
		} else if n.Hostname() == query {
			hostMatch = keepLowest(hostMatch, n)
		}
	}

	if givenMatch.Valid() {
		return givenMatch, true
	}

	return hostMatch, hostMatch.Valid()
}

// ListNodes retrieves specific nodes by ID, or all nodes if no IDs provided.
func (s *State) ListNodes(nodeIDs ...types.NodeID) views.Slice[types.NodeView] {
	if len(nodeIDs) == 0 {
		return s.nodeStore.ListNodes()
	}

	// Filter nodes by the requested IDs
	allNodes := s.nodeStore.ListNodes()

	nodeIDSet := make(map[types.NodeID]struct{}, len(nodeIDs))
	for _, id := range nodeIDs {
		nodeIDSet[id] = struct{}{}
	}

	var filteredNodes []types.NodeView

	for _, node := range allNodes.All() {
		if _, exists := nodeIDSet[node.ID()]; exists {
			filteredNodes = append(filteredNodes, node)
		}
	}

	return views.SliceOf(filteredNodes)
}

// ListNodesByUser retrieves all nodes belonging to a specific user.
func (s *State) ListNodesByUser(userID types.UserID) views.Slice[types.NodeView] {
	return s.nodeStore.ListNodesByUser(userID)
}

// ListPeers retrieves nodes that can communicate with the specified node based on policy.
func (s *State) ListPeers(
	nodeID types.NodeID,
	peerIDs ...types.NodeID,
) views.Slice[types.NodeView] {
	if len(peerIDs) == 0 {
		return s.nodeStore.ListPeers(nodeID)
	}

	// Incremental updates (NodeAdded, NodeChanged) name the peers involved.
	// Resolve them through the recipient's adjacency so a changed node the
	// policy hides from this recipient is never delivered; the mapper still
	// applies the live matchers on top.
	nodeIDSet := make(map[types.NodeID]struct{}, len(peerIDs))
	for _, id := range peerIDs {
		nodeIDSet[id] = struct{}{}
	}

	var filteredNodes []types.NodeView

	// Adjacency is built from node pairs, so it never contains the
	// recipient: a change batch naming it cannot return it as its own peer.
	for _, peer := range s.nodeStore.ListPeers(nodeID).All() {
		if _, exists := nodeIDSet[peer.ID()]; exists {
			filteredNodes = append(filteredNodes, peer)
		}
	}

	return views.SliceOf(filteredNodes)
}

// ListEphemeralNodes retrieves all ephemeral (temporary) nodes in the system.
func (s *State) ListEphemeralNodes() views.Slice[types.NodeView] {
	allNodes := s.nodeStore.ListNodes()

	var ephemeralNodes []types.NodeView

	for _, node := range allNodes.All() {
		if node.IsEphemeral() {
			ephemeralNodes = append(ephemeralNodes, node)
		}
	}

	return views.SliceOf(ephemeralNodes)
}

// SetNodeExpiry updates the expiration time for a node and leaves the key
// expiry switch as it is. A nil expiry never expires.
func (s *State) SetNodeExpiry(
	nodeID types.NodeID,
	expiry *time.Time,
) (types.NodeView, change.Change, error) {
	if expiry != nil {
		utc, err := types.ValidateExpiry(*expiry)
		if err != nil {
			return types.NodeView{}, change.Change{}, err
		}

		expiry = &utc
	}

	return s.updateNodeExpiry(nodeID, "", false, func(node *types.Node) error {
		node.Expiry = expiry

		return nil
	})
}

// ExpireNodeAt sets the node's expiry and turns key expiry on, so the node
// logs out at expiry whatever the switch held. `headscale nodes expire`
// does this; a client logout is [State.LogoutNode].
func (s *State) ExpireNodeAt(
	nodeID types.NodeID,
	expiry time.Time,
) (types.NodeView, change.Change, error) {
	expiry, err := types.ValidateExpiry(expiry)
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	return s.updateNodeExpiry(nodeID, "", false, func(node *types.Node) error {
		node.Expiry = &expiry
		node.KeyExpiryDisabled = false

		return nil
	})
}

// SetNodeKeyExpiryDisabled turns key expiry off or on and keeps the stored
// expiry, which counts again once expiry is on.
func (s *State) SetNodeKeyExpiryDisabled(
	nodeID types.NodeID,
	disabled bool,
) (types.NodeView, change.Change, error) {
	return s.updateNodeExpiry(nodeID, "", false, func(node *types.Node) error {
		node.KeyExpiryDisabled = disabled

		return nil
	})
}

// BringNodeExpiryForward stores the expiry a client asks for when the node
// still holds nodeKey and has no expiry or a later one. The NodeStore writer
// decides, so an expiry that lands meanwhile, such as an admin's, is never
// pushed back.
func (s *State) BringNodeExpiryForward(
	nodeID types.NodeID,
	nodeKey key.NodePublic,
	expiry time.Time,
) (types.NodeView, change.Change, error) {
	expiry, err := types.ValidateExpiry(expiry)
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	return s.updateNodeExpiry(nodeID, "", false, func(node *types.Node) error {
		if !canBringExpiryForward(node, nodeKey, expiry) {
			return ErrExpiryExtension
		}

		node.Expiry = &expiry

		return nil
	})
}

// LogoutNode logs out the node while it still holds the node key of the
// view the logout was read from: an ephemeral node is deleted, any other
// expired at expiry. The NodeStore writer checks the key, so a machine that
// registered again meanwhile keeps its new registration; the logout is then
// [ErrNodeKeyNotCurrent]. The returned view is invalid after a delete.
func (s *State) LogoutNode(
	node types.NodeView,
	expiry time.Time,
) (types.NodeView, []change.Change, error) {
	expiry, err := types.ValidateExpiry(expiry)
	if err != nil {
		return types.NodeView{}, nil, err
	}

	nodeKey := node.NodeKey()
	holdsKey := func(n *types.Node) error {
		if n.NodeKey != nodeKey {
			return ErrNodeKeyNotCurrent
		}

		return nil
	}

	if node.IsEphemeral() {
		changes, err := s.deleteClaimed(node.ID(), func() (types.NodeView, error) {
			return s.nodeStore.BeginDeleteWhen(node.ID(), holdsKey)
		})

		return types.NodeView{}, changes, err
	}

	updated, c, err := s.updateNodeExpiry(
		node.ID(),
		"",
		false,
		func(n *types.Node) error {
			err := holdsKey(n)
			if err != nil {
				return err
			}

			n.Expiry = &expiry
			n.KeyExpiryDisabled = false

			return nil
		},
	)

	return updated, []change.Change{c}, err
}

func canBringExpiryForward(
	node *types.Node,
	nodeKey key.NodePublic,
	expiry time.Time,
) bool {
	return node.NodeKey == nodeKey &&
		(node.Expiry == nil || node.Expiry.IsZero() || expiry.Before(*node.Expiry))
}

// updateNodeExpiry applies update to the node as the writer holds it, when
// it still has revision ("" guards nothing); an update that returns an error
// writes nothing and returns it. A name update sets is refused when taken,
// unless bumpName.
func (s *State) updateNodeExpiry(
	nodeID types.NodeID,
	revision string,
	bumpName bool,
	update func(*types.Node) error,
) (types.NodeView, change.Change, error) {
	var (
		onlineChanged, expired, expiryChanged, nameChanged bool
		wasName                                            string
	)

	genBefore := s.polMan.NodesGeneration()

	// Update [NodeStore] before database to ensure consistency. The [NodeStore] update
	// is blocking and will be the source of truth for the batcher. The database update
	// must make the exact same change. If the database update fails, the [NodeStore]
	// change will remain, and the change describing it is returned with the error.
	n, err := s.nodeStore.UpdateNodeIf(
		nodeID,
		revision,
		bumpName,
		func(node *types.Node) error {
			wasOnline := node.Online()
			wasExpiry, _ := node.View().KeyExpiry()
			wasName = node.GivenName

			err := update(node)
			if err != nil {
				return err
			}

			// Peers see only the expiry in force, as TailNode sends it: none and
			// a zero time are the same to them, and a time kept while key
			// expiry is off, or a switch write that changes nothing, is not news.
			nowExpiry, _ := node.View().KeyExpiry()
			expiryChanged = !wasExpiry.Equal(nowExpiry)
			// Control stays connected in NeedsLogin so an expiry extension can
			// recover the client, but an expired key is not online.
			node.IsOnline = new(node.ShouldBeOnline())
			onlineChanged = wasOnline != node.Online()
			// A relogin later in the batch can renew the node before n is read.
			expired = node.IsExpired()

			return nil
		},
	)
	if err != nil {
		return types.NodeView{}, change.Change{}, nodeWriteRefused(nodeID, err)
	}

	// A rename is peer visible, as RenameNode sends it; the name to compare
	// is the stored one, after the NodeStore resolved a collision, so a
	// reset that lands on the name the node has tells nobody.
	nameChanged = wasName != n.GivenName()

	if expired {
		// Expiry revokes the human check even if a pre-auth key renews the node.
		s.sshCheckMu.Lock()
		for pair := range s.sshCheckAuth {
			if pair.Src == nodeID {
				delete(s.sshCheckAuth, pair)
			}
		}
		s.sshCheckMu.Unlock()
	}

	// The online flip already re-elected primaries in the NodeStore, so
	// peers need it even when the database write below fails.
	var recompute change.Change
	if onlineChanged && s.polMan.NodeNeedsPeerRecompute(n) {
		recompute = change.PolicyChange()
	}

	_, err = s.persistNode(n)
	if err != nil {
		c := nodeWriteFailed(nodeID, s.policyChangeSince(genBefore).Merge(recompute))

		return types.NodeView{}, c, fmt.Errorf("setting node expiry in database: %w", err)
	}

	// Update policy manager and generate change notification.
	c, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return n, nodeWriteFailed(
				nodeID,
				c.Merge(recompute),
			), fmt.Errorf(
				"updating policy manager after setting expiry: %w",
				err,
			)
	}

	// Resolve expiry and online status together from the current snapshot
	// when the mapper sends the change, including after a rapid restoration.
	if expiryChanged || onlineChanged || nameChanged {
		c = c.Merge(change.NodeAdded(n.ID()))
	}

	c = c.Merge(recompute)

	return n, c, nil
}

// nodeWriteRefused is the error of a guarded NodeStore write that wrote
// nothing: a node that is gone reads as before guarded writes existed.
func nodeWriteRefused(nodeID types.NodeID, err error) error {
	if errors.Is(err, ErrNodeNotFound) {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
	}

	return err
}

// NodePatch is a change of a node's name and expiry, made together or not
// at all. A nil field is left as it is.
type NodePatch struct {
	// Name is the new name; "" resets it to the one made from the
	// hostname, bumped as at registration when another node has it.
	Name *string
	// Expiry is the new expiry, with key expiry turned on.
	Expiry *time.Time
	// NeverExpires turns key expiry off and keeps the stored time.
	NeverExpires bool
}

// ErrNodePatchExpiryAndNever refuses a patch that sets an expiry and says
// the node never expires.
var ErrNodePatchExpiryAndNever = errors.New("an expiry and never expires in one change")

// PatchNode changes the name and the expiry of a node in one NodeStore
// write, when the node still has revision ("" guards nothing). A name
// another node has is [ErrNodeNameNotUnique] and changes nothing; a name
// with a capital letter is [ErrGivenNameInvalid], never lowered on the quiet.
func (s *State) PatchNode(
	nodeID types.NodeID,
	revision string,
	p NodePatch,
) (types.NodeView, change.Change, error) {
	if p.Expiry != nil && p.NeverExpires {
		return types.NodeView{}, change.Change{}, ErrNodePatchExpiryAndNever
	}

	if p.Name != nil && *p.Name != "" {
		name := *p.Name
		if name != strings.ToLower(name) {
			return types.NodeView{}, change.Change{}, fmt.Errorf(
				"%w: %q has a capital letter",
				ErrGivenNameInvalid,
				name,
			)
		}

		err := types.ValidateGivenName(name, s.cfg.DNSConfig.BaseDomain)
		if err != nil {
			return types.NodeView{}, change.Change{}, fmt.Errorf(
				"%w: %w",
				ErrGivenNameInvalid,
				err,
			)
		}
	}

	var expiry time.Time

	if p.Expiry != nil {
		var err error

		expiry, err = types.ValidateExpiry(*p.Expiry)
		if err != nil {
			return types.NodeView{}, change.Change{}, err
		}

		// Stored as PostgreSQL keeps it, so SQLite holds what v0 answers.
		expiry = expiry.Truncate(time.Microsecond)
	}

	reset := p.Name != nil && *p.Name == ""

	var before string

	n, c, err := s.updateNodeExpiry(
		nodeID,
		revision,
		reset,
		func(node *types.Node) error {
			before = node.GivenName

			switch {
			case reset:
				node.GivenName = dnsname.SanitizeHostname(node.Hostname)
			case p.Name != nil:
				node.GivenName = *p.Name
			}

			switch {
			case p.Expiry != nil:
				node.Expiry = &expiry
				node.KeyExpiryDisabled = false
			case p.NeverExpires:
				node.KeyExpiryDisabled = true
			}

			return nil
		},
	)
	if errors.Is(err, ErrGivenNameTaken) {
		return types.NodeView{}, change.Change{}, fmt.Errorf(
			"name %q is %w",
			*p.Name,
			ErrNodeNameNotUnique,
		)
	}

	// The name as stored, after a reset was bumped.
	if err == nil && n.GivenName() != before {
		// As RenameNode: the node's own DNS config carries its name.
		s.selfRefreshMu.Lock()
		s.selfRefresh = append(s.selfRefresh, nodeID)
		s.selfRefreshMu.Unlock()
	}

	return n, c, err
}

// ExpireNodeIf expires the node now and turns key expiry on, so it must log
// in again whatever the switch held, when the node still has revision.
func (s *State) ExpireNodeIf(
	nodeID types.NodeID,
	revision string,
) (types.NodeView, change.Change, error) {
	now := time.Now()

	return s.PatchNode(nodeID, revision, NodePatch{Expiry: &now})
}

// DeleteNodeIf is [State.DeleteNode] when the node still has revision. The
// check claims the node in the NodeStore, which refuses every admin write
// to it from then on, so the check holds while the row is deleted first; a
// failed delete gives the node back untouched. When another delete removed
// the row first, that delete frees the addresses and this one answers that
// the node is gone.
func (s *State) DeleteNodeIf(
	nodeID types.NodeID,
	revision string,
) ([]change.Change, error) {
	return s.deleteClaimed(nodeID, func() (types.NodeView, error) {
		return s.nodeStore.BeginDeleteIf(nodeID, revision)
	})
}

// deleteClaimed deletes the node that claim claims in the NodeStore, as
// [State.DeleteNodeIf] describes.
func (s *State) deleteClaimed(
	nodeID types.NodeID,
	claim func() (types.NodeView, error),
) ([]change.Change, error) {
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	genBefore := s.polMan.NodesGeneration()

	node, err := claim()
	if err != nil {
		return nil, nodeWriteRefused(nodeID, err)
	}

	// The claim must not outlive the call on any exit, a panic included,
	// or every admin write to the node is refused for the life of the
	// process.
	removed := false

	defer func() {
		if !removed {
			s.nodeStore.CancelDelete(nodeID)
		}
	}()

	err = s.deleteNodeRow(node)
	if errors.Is(err, hsdb.ErrNodeNotFound) {
		return nil, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
	}

	if err != nil {
		return nil, err
	}

	peers := s.nodeStore.DeleteNode(nodeID)
	removed = true

	s.ipAlloc.FreeIPs(node.IPs())

	changes := change.NodeRemoved(nodeID, peers...)

	policyChange, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return append(changes, policyChange),
			fmt.Errorf("updating policy manager after node deletion: %w", err)
	}

	return append(changes, policyChange), nil
}

// deleteNodeRow deletes the node's row under persistMu; a node that is not
// there is [ErrNodeNotInNodeStore], whatever the caller was handed.
func (s *State) deleteNodeRow(node types.NodeView) error {
	if !node.Valid() {
		return ErrNodeNotInNodeStore
	}

	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	return s.db.DeleteNode(node.AsStruct())
}

// SetNodeTags assigns tags to a node, making it a "tagged node".
// Once a node is tagged, it cannot be un-tagged (only tags can be changed).
// Setting tags clears UserID since tagged nodes are owned by their tags.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) SetNodeTags(
	nodeID types.NodeID,
	tags []string,
) (types.NodeView, change.Change, error) {
	return s.SetNodeTagsIf(
		nodeID,
		tags,
		func(TagPolicy) (string, error) { return "", nil },
	)
}

// SetNodeTagsIf is [State.SetNodeTags] when check passes, and the node still
// has the revision check returns ("" guards nothing); else it writes nothing
// and returns check's error or [ErrNodeRevisionChanged]. check runs with the
// policy under the lock of every policy write, which the write holds too;
// see [underPolicy].
func (s *State) SetNodeTagsIf(
	nodeID types.NodeID,
	tags []string,
	check func(TagPolicy) (string, error),
) (types.NodeView, change.Change, error) {
	// The NodeStore's writer and persistMu are taken under policyMu here, as
	// a policy reload does; neither ever waits for policyMu. Shared, so tag
	// writes share a batch of the writer.
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	// A tag takes the node from its user; see ownersMu.
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	revision, err := check(TagPolicy{s.polMan})
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	return s.setNodeTags(nodeID, tags, revision)
}

func (s *State) setNodeTags(
	nodeID types.NodeID,
	tags []string,
	revision string,
) (types.NodeView, change.Change, error) {
	if len(tags) == 0 {
		return types.NodeView{}, change.Change{}, types.ErrCannotRemoveAllTags
	}

	// Get node for validation
	existingNode, exists := s.nodeStore.GetNode(nodeID)
	if !exists {
		return types.NodeView{}, change.Change{}, fmt.Errorf(
			"%w: %d",
			ErrNodeNotFound,
			nodeID,
		)
	}

	// Validate tags: must have correct format and exist in policy
	validatedTags := make([]string, 0, len(tags))
	invalidTags := make([]string, 0)

	for _, tag := range tags {
		if !strings.HasPrefix(tag, "tag:") || !s.polMan.TagExists(tag) {
			invalidTags = append(invalidTags, tag)

			continue
		}

		validatedTags = append(validatedTags, tag)
	}

	if len(invalidTags) > 0 {
		return types.NodeView{}, change.Change{}, fmt.Errorf(
			"%w %v are invalid or not permitted",
			ErrRequestedTagsInvalidOrNotPermitted,
			invalidTags,
		)
	}

	slices.Sort(validatedTags)
	validatedTags = slices.Compact(validatedTags)

	// Log the operation
	logTagOperation(existingNode, validatedTags)

	genBefore := s.polMan.NodesGeneration()

	// Update [NodeStore] before database to ensure consistency. The [NodeStore] update
	// is blocking and will be the source of truth for the batcher. The database update
	// must make the exact same change.
	n, err := s.nodeStore.UpdateNodeIf(
		nodeID,
		revision,
		false,
		func(node *types.Node) error {
			node.Tags = validatedTags
			// Tagged nodes are owned by their tags, not a user.
			node.UserID = nil
			node.User = nil

			return nil
		},
	)
	if err != nil {
		return types.NodeView{}, change.Change{}, nodeWriteRefused(nodeID, err)
	}

	nodeView, c, err := s.persistNodeAndRefreshPolicy(n, genBefore)
	if err != nil {
		return nodeView, c, err
	}

	if c.IsEmpty() {
		// Tags are peer visible (tag owner resolution, ACLs); resend the
		// whole node even when re-applying the same tags didn't move policy.
		c = change.NodeAdded(nodeID)
	}

	// Records the retagged node. Its new tags reach it either way: a policy
	// recompute always renders the node's own entry, and NodeAdded already
	// carries this origin.
	c.OriginNode = nodeID

	// The new tags may approve announced routes, as on Tailscale SaaS. This
	// runs after the policy refresh above, which teaches the policy manager
	// the node's new owner.
	routesChange, err := s.AutoApproveRoutes(nodeView)
	c = c.Merge(routesChange)

	if fresh, ok := s.nodeStore.GetNode(nodeID); ok {
		nodeView = fresh
	}

	if err != nil {
		return nodeView, c, fmt.Errorf("auto approving routes: %w", err)
	}

	return nodeView, c, nil
}

// SetApprovedRoutes sets the network routes that a node is approved to advertise.
// It returns a PolicyChange when a primary moved, the policy manager saw a
// policy input change, or the node's peers changed; otherwise NodeAdded.
func (s *State) SetApprovedRoutes(
	nodeID types.NodeID,
	routes []netip.Prefix,
) (types.NodeView, change.Change, error) {
	// Every route an admin sets is the admin's, even one autoApprovers
	// cover, so a withdrawal keeps it.
	return s.SetApprovedRoutesIf(nodeID, routes, "")
}

// SetApprovedRoutesIf is [State.SetApprovedRoutes] when the node still has
// revision; else it writes nothing and returns [ErrNodeRevisionChanged].
func (s *State) SetApprovedRoutesIf(
	nodeID types.NodeID,
	routes []netip.Prefix,
	revision string,
) (types.NodeView, change.Change, error) {
	return s.updateApprovedRoutes(nodeID, revision, func(node *types.Node) {
		node.ApprovedRoutes = routes
		node.AutoApprovedRoutes = nil
	})
}

func (s *State) updateApprovedRoutes(
	nodeID types.NodeID,
	revision string,
	set UpdateNodeFunc,
) (types.NodeView, change.Change, error) {
	prevRoutes := s.nodeStore.PrimaryRoutes()
	prevPeers := s.nodeStore.ListPeerIDs(nodeID)
	genBefore := s.polMan.NodesGeneration()

	n, err := s.nodeStore.UpdateNodeIf(
		nodeID,
		revision,
		false,
		func(node *types.Node) error {
			set(node)
			// A node with no approved routes is no longer an HA
			// candidate; drop any stale Unhealthy bit (mirrors the
			// legacy routes.SetRoutes(empty) auto-clear).
			if len(node.AllApprovedRoutes()) == 0 {
				node.Unhealthy = false
			}

			return nil
		},
	)
	if err != nil {
		return types.NodeView{}, change.Change{}, nodeWriteRefused(nodeID, err)
	}

	// Persist the node changes to the database
	nodeView, c, err := s.persistNodeAndRefreshPolicy(n, genBefore)

	// The reads around the write can also see concurrent writers; that
	// only turns a whole-peer update into a policy change, never back.
	routeChange := !maps.Equal(prevRoutes, s.nodeStore.PrimaryRoutes())
	peersChanged := !slices.Equal(prevPeers, s.nodeStore.ListPeerIDs(nodeID))

	if err != nil {
		// The NodeStore holds the new routes either way.
		if routeChange || peersChanged {
			c = c.Merge(change.PolicyChange())
		}

		return nodeView, c, err
	}

	if routeChange || peersChanged || !c.IsEmpty() {
		c = change.PolicyChange()
	} else {
		// No visibility or effective route moved; resend the node so
		// peers hold its current state.
		c = change.NodeAdded(nodeID)
	}

	return nodeView, c, nil
}

// RenameNode changes the display name of a node. The admin supplies
// the exact DNS label they want; malformed input is rejected (no
// auto-sanitisation) and collisions error out rather than silently
// bumping a user-facing label. See HOSTNAME.md for the CLI contract.
func (s *State) RenameNode(
	nodeID types.NodeID,
	newName string,
) (types.NodeView, change.Change, error) {
	asked := newName

	// DNS is case-insensitive but uniqueness and the client's certificate
	// name match are not, so "Foo" and "foo" would share one name.
	newName = strings.ToLower(newName)

	// Validate the label AND that the resulting FQDN fits MaxHostnameLength:
	// a valid 63-char label can still overflow under a long base_domain, and
	// an unmappable name would break this node and its peers (issue #3346).
	err := types.ValidateGivenName(newName, s.cfg.DNSConfig.BaseDomain)
	if err != nil {
		return types.NodeView{}, change.Change{}, fmt.Errorf(
			"%w: %w",
			ErrGivenNameInvalid,
			err,
		)
	}

	genBefore := s.polMan.NodesGeneration()

	view, err := s.nodeStore.SetGivenName(nodeID, newName)
	if err != nil {
		switch {
		case errors.Is(err, ErrGivenNameTaken):
			return types.NodeView{}, change.Change{}, fmt.Errorf(
				"name %q is %w",
				asked,
				ErrNodeNameNotUnique,
			)
		case errors.Is(err, ErrNodeNotFound):
			return types.NodeView{}, change.Change{}, fmt.Errorf(
				"%w: %d",
				ErrNodeNotInNodeStore,
				nodeID,
			)
		default:
			return types.NodeView{}, change.Change{}, fmt.Errorf("renaming node: %w", err)
		}
	}

	nodeView, c, err := s.persistNodeAndRefreshPolicy(view, genBefore)
	if err != nil {
		return nodeView, c, err
	}

	if c.IsEmpty() {
		// A rename is peer visible; resend the whole node.
		c = change.NodeAdded(nodeID)
	}

	// The node's own DNS config carries its name (CertDomains), and the
	// change above does not resend DNS config to the renamed node itself.
	s.selfRefreshMu.Lock()
	s.selfRefresh = append(s.selfRefresh, nodeID)
	s.selfRefreshMu.Unlock()

	return nodeView, c, nil
}

// WarnNodesHoldingExtraRecords logs, and returns, the nodes whose name is also
// an extra DNS record. They keep it: only an operator adding the record can
// cause this, so the operator picks which one to rename.
func (s *State) WarnNodesHoldingExtraRecords() []types.NodeID {
	var ids []types.NodeID

	for _, n := range s.nodeStore.ListNodes().All() {
		if !s.nodeStore.reservedLabel(n.GivenName()) {
			continue
		}

		ids = append(ids, n.ID())
		log.Warn().
			Uint64(zf.NodeID, n.ID().Uint64()).
			Str("record", n.GivenName()+"."+s.cfg.DNSConfig.BaseDomain).
			Msg("node keeps a name that is also an extra DNS record")
	}

	return ids
}

// BackfillNodeIPs assigns IP addresses to nodes that don't have them. The
// returned changes tell clients about the new addresses.
// Like the other writes, it returns the changes alongside an error once the
// NodeStore holds new addresses; callers publish them before handling it.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) BackfillNodeIPs() ([]string, []change.Change, error) {
	genBefore := s.polMan.NodesGeneration()

	changes, readdressed, err := s.backfillNodeIPsLocked()
	if err != nil {
		return changes, nil, err
	}

	// IPs are policy inputs: without this, clients only learned the new
	// addresses from whichever unrelated write next refreshed the policy.
	c, err := s.updatePolicyManagerNodes(genBefore)

	// A policy change carries no self node, so a readdressed node would
	// not learn its own new addresses from it.
	cs := make([]change.Change, 0, len(readdressed)+1)
	if !c.IsEmpty() {
		cs = append(cs, c)
	}

	for _, id := range readdressed {
		cs = append(cs, change.NodeAdded(id))
	}

	return changes, cs, err
}

// backfillNodeIPsLocked is the part of [State.BackfillNodeIPs] under
// persistMu, held until NodeStore has the new addresses, or a concurrent
// persist writes the old ones back from NodeStore in between.
//
// TODO(0.33): remove with /api/v1, with BackfillNodeIPs, its only caller.
func (s *State) backfillNodeIPsLocked() ([]string, []types.NodeID, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	changes, err := s.db.BackfillNodeIPs(s.ipAlloc)
	if err != nil {
		return nil, nil, err
	}

	var readdressed []types.NodeID

	// Copy only the IPs into [NodeStore]: the database rows lack
	// runtime-only state such as sessions and online status.
	if len(changes) > 0 {
		nodes, err := s.db.ListNodes()
		if err != nil {
			return changes, nil, fmt.Errorf(
				"refreshing NodeStore after IP backfill: %w",
				err,
			)
		}

		updates := make(map[types.NodeID]UpdateNodeFunc, len(nodes))
		for _, node := range nodes {
			existingNode, exists := s.nodeStore.GetNode(node.ID)
			if exists && !slices.Equal(existingNode.IPs(), node.IPs()) {
				readdressed = append(readdressed, node.ID)
			}

			updates[node.ID] = func(n *types.Node) {
				n.IPv4 = node.IPv4
				n.IPv6 = node.IPv6
			}
		}

		s.nodeStore.UpdateNodes(updates)
	}

	return changes, readdressed, nil
}

// ExpireExpiredNodes finds and processes expired nodes since the last check.
// Returns next check time, state update with expired nodes, and whether any were found.
func (s *State) ExpireExpiredNodes(
	lastCheck time.Time,
) (time.Time, []change.Change, bool) {
	// Why capture start time: We need to ensure we don't miss nodes that expire
	// while this function is running by using a consistent timestamp for the next check
	started := time.Now()

	nodeUpdates := make(map[types.NodeID]UpdateNodeFunc)
	expiredNodes := make(map[types.NodeID]bool)

	for _, node := range s.nodeStore.ListNodes().All() { //nolint:unqueryvet // NodeStore.ListNodes not a SQL query
		if !node.Valid() {
			continue
		}

		// Why check After(lastCheck): We only want to notify about nodes that
		// expired since the last check to avoid duplicate notifications
		if !node.IsExpired() || !node.Expiry().Get().After(lastCheck) {
			continue
		}

		nodeUpdates[node.ID()] = func(n *types.Node) {
			// The key may have been restored since the snapshot was read.
			if !n.IsExpired() || !n.Expiry.After(lastCheck) {
				return
			}

			expiredNodes[n.ID] = n.Online()
			n.IsOnline = new(n.ShouldBeOnline())
		}
	}

	// Publish simultaneous expirations together so route election sees all
	// unavailable nodes in one snapshot.
	s.nodeStore.UpdateNodes(nodeUpdates)

	updates := make([]change.Change, 0, len(expiredNodes))

	for id, wasOnline := range expiredNodes {
		c := change.NodeAdded(id)
		if current, ok := s.nodeStore.GetNode(
			id,
		); ok && wasOnline &&
			s.polMan.NodeNeedsPeerRecompute(current) {
			c = c.Merge(change.PolicyChange())
		}

		updates = append(updates, c)
	}

	if len(updates) > 0 {
		return started, updates, true
	}

	return started, nil, false
}

// SSHPolicy returns the SSH access policy for a node.
func (s *State) SSHPolicy(node types.NodeView) (*tailcfg.SSHPolicy, error) {
	if !node.Approved() {
		return &tailcfg.SSHPolicy{}, nil
	}

	return s.polMan.SSHPolicy(s.cfg.ServerURL, node)
}

// SSHCheckParams resolves the SSH check period for src logging in to dst
// as localUser from the current policy.
func (s *State) SSHCheckParams(
	srcNodeID, dstNodeID types.NodeID,
	localUser string,
) (time.Duration, bool) {
	return s.polMan.SSHCheckParams(srcNodeID, dstNodeID, localUser)
}

// Filter returns the current network filter rules and matches.
func (s *State) Filter() ([]tailcfg.FilterRule, []matcher.Match) {
	return s.polMan.Filter()
}

// FilterForNode returns filter rules for a specific node, handling autogroup:self per-node.
func (s *State) FilterForNode(node types.NodeView) ([]tailcfg.FilterRule, error) {
	if !node.Approved() {
		return []tailcfg.FilterRule{}, nil
	}

	return s.polMan.FilterForNode(node)
}

// MatchersForNode returns the unreduced matchers that filter the routes a node sees.
func (s *State) MatchersForNode(node types.NodeView) ([]matcher.Match, error) {
	return s.polMan.MatchersForNode(node)
}

// NodeCapMap returns the policy-derived CapMap for the given node, suitable
// for merging into [tailcfg.Node.CapMap] when the node is rendered as self or
// as someone else's peer.
func (s *State) NodeCapMap(id types.NodeID) tailcfg.NodeCapMap {
	return s.polMan.NodeCapMap(id)
}

// NodeCapMaps returns a snapshot of every node's policy CapMap so
// callers can amortise lock acquisition over a peer loop.
func (s *State) NodeCapMaps() map[types.NodeID]tailcfg.NodeCapMap {
	return s.polMan.NodeCapMaps()
}

// NodeCapMapsForPeers returns one policy snapshot containing the requested peer caps.
// It may include other entries; inner maps are shared and read-only.
func (s *State) NodeCapMapsForPeers(
	peers views.Slice[types.NodeView],
) map[types.NodeID]tailcfg.NodeCapMap {
	return s.polMan.NodeCapMapsForPeers(peers)
}

// NodeCanHaveTag checks if a node is allowed to have a specific tag.
func (s *State) NodeCanHaveTag(node types.NodeView, tag string) bool {
	return s.polMan.NodeCanHaveTag(node, tag)
}

// SetPolicy writes pol as [State.UpdatePolicy] does, and reports whether
// the policy in force changed; the caller sends the nodes no change.
func (s *State) SetPolicy(pol []byte) (bool, error) {
	_, changes, err := s.UpdatePolicy(pol)

	return slices.ContainsFunc(changes, change.Change.IsBroadcastPolicyChange), err
}

// AutoApproveRoutes approves the announced routes the policy lets a node
// approve, and drops the auto-approved routes it no longer announces.
func (s *State) AutoApproveRoutes(nv types.NodeView) (change.Change, error) {
	approved, changed := policy.ApproveRoutesWithPolicy(
		s.polMan,
		nv,
		nv.ApprovedRoutes().AsSlice(),
		nv.AnnouncedRoutes(),
	)
	withdrawn := nv.AutoApprovedRoutes().ContainsFunc(func(route netip.Prefix) bool {
		return !views.SliceContains(nv.AnnouncedRoutes(), route)
	})

	if changed || withdrawn {
		log.Debug().
			EmbedObject(nv).
			Strs("routes.announced", util.PrefixViewToString(nv.AnnouncedRoutes())).
			Strs("routes.approved.old", util.PrefixViewToString(nv.ApprovedRoutes())).
			Strs("routes.approved.new", util.PrefixesToString(approved)).
			Msg("Single node auto-approval detected route changes")

		// Recompute on the current node so an older view cannot undo an admin write.
		_, c, err := s.updateApprovedRoutes(nv.ID(), "", func(n *types.Node) {
			dropWithdrawnAutoApprovals(n)
			s.approveAnnouncedRoutes(n)
		})
		if err != nil {
			log.Error().
				EmbedObject(nv).
				Err(err).
				Msg("Failed to persist auto-approved routes")

			return c, err
		}

		return c, nil
	}

	return change.Change{}, nil
}

// approveAnnouncedRoutes approves the announced routes the policy lets n
// approve, and records the ones it adds as auto-approved.
func (s *State) approveAnnouncedRoutes(n *types.Node) bool {
	approved, changed := policy.ApproveRoutesWithPolicy(
		s.polMan,
		n.View(),
		n.ApprovedRoutes,
		views.SliceOf(n.AnnouncedRoutes()),
	)
	if !changed {
		return false
	}

	for _, route := range approved {
		if !slices.Contains(n.ApprovedRoutes, route) {
			n.AutoApprovedRoutes = append(n.AutoApprovedRoutes, route)
		}
	}

	n.ApprovedRoutes = approved

	return true
}

// dropWithdrawnAutoApprovals removes the auto-approved routes n no longer
// announces, as Tailscale SaaS does. Routes an admin approved stay.
func dropWithdrawnAutoApprovals(n *types.Node) bool {
	announced := n.AnnouncedRoutes()
	withdrawn := func(route netip.Prefix) bool {
		return slices.Contains(n.AutoApprovedRoutes, route) &&
			!slices.Contains(announced, route)
	}

	if !slices.ContainsFunc(n.ApprovedRoutes, withdrawn) {
		return false
	}

	n.ApprovedRoutes = slices.DeleteFunc(slices.Clone(n.ApprovedRoutes), withdrawn)
	n.AutoApprovedRoutes = slices.DeleteFunc(
		slices.Clone(n.AutoApprovedRoutes),
		func(route netip.Prefix) bool {
			return !slices.Contains(announced, route)
		},
	)

	return true
}

// GetPolicy retrieves the current policy from the database.
func (s *State) GetPolicy() (*types.Policy, error) {
	return s.db.GetPolicy()
}

// SetPolicyInDB stores policy data in the database.
func (s *State) SetPolicyInDB(data string) (*types.Policy, error) {
	return s.db.SetPolicy(data)
}

// GetNodePrimaryRoutes returns the primary routes for a node.
func (s *State) GetNodePrimaryRoutes(nodeID types.NodeID) []netip.Prefix {
	return s.nodeStore.PrimaryRoutesForNode(nodeID)
}

// RoutesForPeer computes the routes a peer should advertise in a viewer's
// AllowedIPs, combining primary routes (from HA election), approved exit
// routes, and via grant steering.
//
// Approved exit routes (0.0.0.0/0, ::/0) are reduced alongside subnet
// routes: a viewer gets them when its rules reach the internet.
func (s *State) RoutesForPeer(
	viewer, peer types.NodeView,
	matchers []matcher.Match,
) []netip.Prefix {
	if !viewer.Approved() || !peer.Approved() {
		return nil
	}

	viaResult := s.polMan.ViaRoutesForPeer(viewer, peer)
	globalPrimaries := s.nodeStore.PrimaryRoutesForNode(peer.ID())
	exitRoutes := peer.OfferedExitRoutes()

	var reduced []netip.Prefix

	// Fast path: no via grants affect this pair.
	if len(viaResult.Include) == 0 && len(viaResult.Exclude) == 0 {
		allRoutes := slices.Concat(globalPrimaries, exitRoutes)

		reduced = policy.ReduceRoutes(viewer, allRoutes, matchers)
	} else {
		// Slow path: drop excluded routes, reduce, append via-included.
		routes := make([]netip.Prefix, 0, len(globalPrimaries)+len(exitRoutes))
		for _, p := range slices.Concat(globalPrimaries, exitRoutes) {
			if !slices.Contains(viaResult.Exclude, p) {
				routes = append(routes, p)
			}
		}

		reduced = policy.ReduceRoutes(viewer, routes, matchers)

		// Append via-included routes. The via grant IS the authorization
		// (no matcher filter needed), but HA primary election applies
		// when a regular (non-via) grant also covers the same prefix.
		//
		// Rules:
		//   - Peer is HA primary → always include
		//   - Peer is NOT primary, no regular grant → include
		//     (per-viewer via steering)
		//   - Peer is NOT primary, regular grant exists → exclude
		//     (HA primary wins)
		for _, p := range viaResult.Include {
			if slices.Contains(reduced, p) {
				continue
			}

			if slices.Contains(globalPrimaries, p) {
				reduced = append(reduced, p)
			} else if !slices.Contains(viaResult.UsePrimary, p) {
				reduced = append(reduced, p)
			}
		}
	}

	// Co-router visibility: when the viewer advertises the same prefix
	// that the peer is HA primary for, the viewer must see that route
	// regardless of matcher authorization. HA secondaries need this to
	// know which peer is primary for their shared prefix.
	if len(globalPrimaries) > 0 {
		viewerSubnets := set.SetOf(viewer.SubnetRoutes())
		if len(viewerSubnets) > 0 {
			seen := set.SetOf(reduced)
			for _, p := range globalPrimaries {
				if viewerSubnets.Contains(p) && !seen.Contains(p) {
					reduced = append(reduced, p)
					seen.Add(p)
				}
			}
		}
	}

	// Via inclusions come from the peer's routes, not the election, so
	// the serving rule is applied here, to everything the viewer gets.
	return slices.DeleteFunc(reduced, func(p netip.Prefix) bool {
		return !s.cfg.ServesRoute(p)
	})
}

// PrimaryRoutesString renders the current prefix→primary assignment
// for diagnostics.
func (s *State) PrimaryRoutesString() string {
	return s.nodeStore.PrimaryRoutesString()
}

// IsNodeHealthy reports the HA prober's view of id. Unknown nodes
// report healthy.
func (s *State) IsNodeHealthy(id types.NodeID) bool {
	return s.nodeStore.IsNodeHealthy(id)
}

// SetNodeHealth flips the runtime health bit for one node and reports
// whether peers need to recompute global or via routes, so the HA
// prober can decide whether to fan out a PolicyChange. true means
// healthy; false means unhealthy. An unhealthy mark is dropped when
// the node is no longer an HA candidate (offline or no approved
// routes) — between probe dispatch and result the node may have left
// candidacy, and the bit would just be stale. The check happens
// inside the writer goroutine so it serialises against the
// SetApprovedRoutes / Disconnect that removed candidacy. Single-node
// convenience wrapper around [State.BatchSetNodeHealth].
func (s *State) SetNodeHealth(id types.NodeID, healthy bool) bool {
	return s.BatchSetNodeHealth(map[types.NodeID]HealthVerdict{id: {Healthy: healthy}})
}

// HealthVerdict is what a probe found of one node.
type HealthVerdict struct {
	Healthy bool
	// Session is the SessionEpoch the probe judged; zero judges any. A
	// verdict on a session that ended says nothing of the one after it.
	Session uint64
}

// BatchSetNodeHealth applies a set of health updates atomically: the
// election runs once after every flag has been flipped, so observers
// never see an intermediate snapshot. Returns true when the
// global primary routes or a via target's health changed, so callers
// can gate a single PolicyChange dispatch. Unhealthy verdicts are gated
// as in [State.SetNodeHealth], and any verdict is dropped when its node
// has started another session.
//
// Per-call publication would let a writer applying two flips
// back-to-back elect a node that the next snapshot demotes,
// momentarily pointing peers at the wrong primary; the batched form
// closes that window.
func (s *State) BatchSetNodeHealth(updates map[types.NodeID]HealthVerdict) bool {
	if len(updates) == 0 {
		return false
	}

	prevRoutes := s.nodeStore.PrimaryRoutes()

	// Skip writes that would not change anything so an all-unchanged
	// probe cycle publishes no snapshot. healthSetter stays authoritative
	// for the candidacy and race checks under the writer.
	fns := make(map[types.NodeID]UpdateNodeFunc, len(updates))

	for id, v := range updates {
		if nv, ok := s.nodeStore.GetNode(id); ok && nv.Unhealthy() == !v.Healthy {
			haHealthUpdates.WithLabelValues("unchanged").Inc()

			continue
		}

		fns[id] = healthSetter(v)
	}

	if len(fns) == 0 {
		return false
	}

	s.nodeStore.UpdateNodes(fns)

	if !maps.Equal(prevRoutes, s.nodeStore.PrimaryRoutes()) {
		return true
	}

	for id := range fns {
		nv, ok := s.nodeStore.GetNode(id)
		if ok && s.viaNodeHasHealth(nv, updates[id].Healthy) {
			return true
		}
	}

	return false
}

func (s *State) viaNodeHasHealth(node types.NodeView, healthy bool) bool {
	return node.Unhealthy() == !healthy && s.polMan.NodeIsViaTarget(node)
}

// healthSetter returns an UpdateNodeFunc that flips n.Unhealthy to
// the inverse of v.Healthy, with the same gate as [State.SetNodeHealth]:
// an unhealthy mark only sticks when the node is still online and
// still advertises approved routes, so a node that left HA candidacy
// between probe dispatch and result does not carry a stale bit. The
// session is checked here, in the writer, because a Connect can land
// between the prober's own check and this write.
// Bounded labels only: every requested health update lands in exactly one
// outcome, so the series can be summed to the probe request count.
var haHealthUpdates = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_health_updates_total",
		Help:      "HA health updates by outcome: unchanged and skipped, applied, or rejected because the node left candidacy or the judged session ended.",
	},
	[]string{"result"},
)

func healthSetter(v HealthVerdict) UpdateNodeFunc {
	return func(n *types.Node) {
		if v.Session != 0 && n.SessionEpoch != v.Session {
			haHealthUpdates.WithLabelValues("rejected").Inc()

			return
		}

		if !v.Healthy {
			if !n.Online() || len(n.AllApprovedRoutes()) == 0 {
				haHealthUpdates.WithLabelValues("rejected").Inc()

				return
			}
		}

		haHealthUpdates.WithLabelValues("changed").Inc()

		n.Unhealthy = !v.Healthy
	}
}

// ValidateAPIKey checks if an API key is valid and active.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) ValidateAPIKey(keyStr string) (bool, error) {
	return s.db.ValidateAPIKey(keyStr)
}

// AuthenticateAPIKey validates an API key and returns it (with its owning
// user), so callers like the v2 API can act as the key's owner.
func (s *State) AuthenticateAPIKey(keyStr string) (*types.APIKey, error) {
	return s.db.AuthenticateAPIKey(keyStr)
}

// SetAPIKeyUser sets the owning user of an API key by its database ID.
func (s *State) SetAPIKeyUser(keyID uint64, userID types.UserID) error {
	return s.db.SetAPIKeyUser(keyID, userID)
}

// CreateAPIKey generates a new API key with optional expiration.
func (s *State) CreateAPIKey(expiration *time.Time) (string, *types.APIKey, error) {
	return s.db.CreateAPIKey(expiration)
}

// GetAPIKey retrieves an API key by its prefix.
// Accepts both display format (hskey-api-{12chars}-***) and database format ({12chars}).
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) GetAPIKey(displayPrefix string) (*types.APIKey, error) {
	// Parse the display prefix to extract the database prefix
	prefix, err := hsdb.ParseAPIKeyPrefix(displayPrefix)
	if err != nil {
		return nil, err
	}

	return s.db.GetAPIKey(prefix)
}

// GetAPIKeyByID retrieves an API key by its database ID.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) GetAPIKeyByID(id uint64) (*types.APIKey, error) {
	return s.db.GetAPIKeyByID(id)
}

// ExpireAPIKey marks an API key as expired.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) ExpireAPIKey(key *types.APIKey) error {
	return s.db.ExpireAPIKey(key)
}

// ListAPIKeys returns all API keys in the system.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) ListAPIKeys() ([]types.APIKey, error) {
	return s.db.ListAPIKeys()
}

// RevokeAPIKey ends an API key from its next request on; its record stays,
// revoked, until the removal.
func (s *State) RevokeAPIKey(id uint64) error {
	return s.db.RevokeAPIKey(id)
}

// DestroyAPIKey permanently removes an API key.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) DestroyAPIKey(key types.APIKey) error {
	return s.db.DestroyAPIKey(key)
}

// CreatePreAuthKey generates a new pre-authentication key for a user.
// The userID parameter is now optional (can be nil) for system-created tagged keys.
func (s *State) CreatePreAuthKey(
	userID *types.UserID,
	reusable bool,
	ephemeral bool,
	expiration *time.Time,
	aclTags []string,
) (*types.PreAuthKeyNew, error) {
	return s.db.CreatePreAuthKey(userID, reusable, ephemeral, expiration, aclTags)
}

// CreateAuthKeyIf makes the key k describes when check passes, and returns
// it as stored and once with its secret. See [underPolicy].
func (s *State) CreateAuthKeyIf(
	k hsdb.NewPreAuthKey,
	check func(TagPolicy) error,
) (*types.PreAuthKey, *types.PreAuthKeyNew, error) {
	type made struct {
		stored *types.PreAuthKey
		new    *types.PreAuthKeyNew
	}

	m, err := underPolicy(s, check, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreatePreAuthKeyFrom(tx, k)

		return made{stored, secret}, err
	})

	return m.stored, m.new, err
}

// CreateOAuthClientIf makes the client c describes when check passes, and
// returns it as stored and once its secret. See [underPolicy].
func (s *State) CreateOAuthClientIf(
	c hsdb.NewOAuthClient,
	check func(TagPolicy) error,
) (*types.Credential, string, error) {
	type made struct {
		stored *types.Credential
		secret string
	}

	m, err := underPolicy(s, check, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreateOAuthClientFrom(tx, c)

		return made{stored, secret}, err
	})

	return m.stored, m.secret, err
}

// underPolicy runs check with the policy, then write in one transaction,
// under the lock that every policy write takes. What the check reads of the
// policy, such as which tags a token may give, then holds for the write: a
// policy that took a tag from the caller has either not been installed yet,
// or the check sees it.
func underPolicy[T any](
	s *State,
	check func(TagPolicy) error,
	write func(tx *gorm.DB) (T, error),
) (T, error) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	err := check(TagPolicy{s.polMan})
	if err != nil {
		var none T

		return none, err
	}

	return hsdb.Write(s.db.DB, write)
}

// CreateAPIKeyFrom makes the API key k describes, and returns it as stored
// and once its secret.
func (s *State) CreateAPIKeyFrom(k hsdb.NewAPIKey) (*types.Credential, string, error) {
	type made struct {
		stored *types.Credential
		secret string
	}

	m, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreateAPIKeyFrom(tx, k)

		return made{stored, secret}, err
	})

	return m.stored, m.secret, err
}

// ListAPIKeysPage is up to limit API keys with an ID above after, in ID
// order, expired and revoked too; owner 0 is every owner.
func (s *State) ListAPIKeysPage(
	ctx context.Context,
	after uint64,
	limit int,
	owner types.UserID,
) ([]types.Credential, error) {
	return s.db.ListAPIKeysPage(ctx, after, limit, owner)
}

// GetAPIKeyCredential is the API key with id, revoked or not.
func (s *State) GetAPIKeyCredential(id uint64) (*types.Credential, error) {
	return s.db.GetAPIKeyCredential(id)
}

// GetAPIKeyCredentialContext is [State.GetAPIKeyCredential] for a request:
// it gives up when ctx ends.
func (s *State) GetAPIKeyCredentialContext(
	ctx context.Context,
	id uint64,
) (*types.Credential, error) {
	return hsdb.GetAPIKeyCredential(s.db.DB.WithContext(ctx), id)
}

// ListOAuthClientsPage is up to limit OAuth clients made after the one with
// the row ID after, in the order they were made, revoked too.
func (s *State) ListOAuthClientsPage(
	ctx context.Context,
	after uint64,
	limit int,
) ([]types.Credential, error) {
	return s.db.ListOAuthClientsPage(ctx, after, limit)
}

// GetOAuthClientCredential is the OAuth client with clientID, revoked or not.
func (s *State) GetOAuthClientCredential(clientID string) (*types.Credential, error) {
	return s.db.GetOAuthClientCredential(clientID)
}

// GetOAuthClientCredentialContext is [State.GetOAuthClientCredential] for a
// request: it gives up when ctx ends.
func (s *State) GetOAuthClientCredentialContext(
	ctx context.Context,
	clientID string,
) (*types.Credential, error) {
	return hsdb.GetOAuthClientCredential(s.db.DB.WithContext(ctx), clientID)
}

// AuthenticateAPIKeyContext is [State.AuthenticateAPIKey] for a request: it
// gives up when ctx ends.
func (s *State) AuthenticateAPIKeyContext(
	ctx context.Context,
	keyStr string,
) (*types.APIKey, error) {
	return hsdb.AuthenticateAPIKey(s.db.DB.WithContext(ctx), keyStr)
}

// AuthenticateAccessTokenContext is [State.AuthenticateAccessToken] for a
// request: it gives up when ctx ends.
func (s *State) AuthenticateAccessTokenContext(
	ctx context.Context,
	token string,
) (*types.OAuthAccessToken, error) {
	return hsdb.AuthenticateAccessToken(s.db.DB.WithContext(ctx), token)
}

// ListAuthKeysPage is up to limit auth keys with an ID above after, in ID
// order, revoked ones too, that f matches; and the IDs among them that a
// node refers to. See [hsdb.HSDatabase.ListPreAuthKeysPage].
func (s *State) ListAuthKeysPage(
	ctx context.Context,
	after uint64,
	limit int,
	f hsdb.PreAuthKeyFilter,
) ([]types.PreAuthKey, set.Set[uint64], error) {
	return s.db.ListPreAuthKeysPage(ctx, after, limit, f)
}

// GetAuthKey is the auth key with id, revoked or not, and whether a node
// refers to it.
func (s *State) GetAuthKey(
	ctx context.Context,
	id uint64,
) (*types.PreAuthKey, bool, error) {
	return s.db.GetPreAuthKeyWithReference(ctx, id)
}

// Test helpers for the state layer

// CreateUserForTest creates a test user. This is a convenience wrapper around the database layer.
func (s *State) CreateUserForTest(name ...string) *types.User {
	return s.db.CreateUserForTest(name...)
}

// CreateNodeForTest creates a test node. This is a convenience wrapper around the database layer.
func (s *State) CreateNodeForTest(user *types.User, hostname ...string) *types.Node {
	return s.db.CreateNodeForTest(user, hostname...)
}

// PutNodeInStoreForTest writes a test node into the in-memory [NodeStore]
// so handlers backed by [NodeStore] lookups (e.g. [State.GetNodeByID]) can
// see it. [State.CreateNodeForTest] only saves to the database, which is
// fine for tests that exercise the DB layer directly but insufficient for
// handler tests that go through [State].
func (s *State) PutNodeInStoreForTest(node types.Node) types.NodeView {
	return s.nodeStore.PutNode(node)
}

// NodeStoreBatchesForTest is how many write batches the [NodeStore] has
// applied, so a test bounds the ticks a call waited, not its wall time.
func (s *State) NodeStoreBatchesForTest() uint64 {
	return s.nodeStore.batches.Load()
}

// DeleteNodeFromStoreForTest removes a node from the in-memory [NodeStore]
// without touching the database. Used to force [State.UpdateNodeFromMapRequest]
// failures in poll-session tests while keeping the DB row intact for later restore.
func (s *State) DeleteNodeFromStoreForTest(id types.NodeID) {
	s.nodeStore.DeleteNode(id)
}

// WrapPolicyManagerForTest replaces the policy manager with wrap(current) so
// tests can fail a single method. The [NodeStore] keeps the original manager,
// so wrap must delegate to its argument. Call before any map is served.
func (s *State) WrapPolicyManagerForTest(
	wrap func(policy.PolicyManager) policy.PolicyManager,
) {
	s.polMan = wrap(s.polMan)
}

// UpdatePolicyManagerNodesForTest syncs the policy manager with the
// [NodeStore], for tests that stage nodes with [State.PutNodeInStoreForTest].
func (s *State) UpdatePolicyManagerNodesForTest() error {
	_, err := s.polMan.SetNodes(s.ListNodes())

	return err
}

// SkipAddressForTest takes the next node address out of the pool, so a test
// can register its next node at an address of its choosing.
func (s *State) SkipAddressForTest() error {
	_, _, err := s.ipAlloc.Next()

	return err
}

// CreateRegisteredNodeForTest creates a test node with allocated IPs. This is a convenience wrapper around the database layer.
func (s *State) CreateRegisteredNodeForTest(
	user *types.User,
	hostname ...string,
) *types.Node {
	return s.db.CreateRegisteredNodeForTest(user, hostname...)
}

// CreateNodesForTest creates multiple test nodes. This is a convenience wrapper around the database layer.
func (s *State) CreateNodesForTest(
	user *types.User,
	count int,
	namePrefix ...string,
) []*types.Node {
	return s.db.CreateNodesForTest(user, count, namePrefix...)
}

// CreateUsersForTest creates multiple test users. This is a convenience wrapper around the database layer.
func (s *State) CreateUsersForTest(count int, namePrefix ...string) []*types.User {
	return s.db.CreateUsersForTest(count, namePrefix...)
}

// DB returns the underlying database for testing purposes.
func (s *State) DB() *hsdb.HSDatabase {
	return s.db
}

// GetPreAuthKey retrieves a pre-authentication key by its secret. The caller is
// responsible for checking whether the key is usable (expired or used).
func (s *State) GetPreAuthKey(keyStr string) (*types.PreAuthKey, error) {
	return s.db.GetPreAuthKey(keyStr)
}

// GetPreAuthKeyByID retrieves a pre-authentication key by its database id.
func (s *State) GetPreAuthKeyByID(id uint64) (*types.PreAuthKey, error) {
	return s.db.GetPreAuthKeyByID(id)
}

// RevokePreAuthKey soft-revokes a pre-authentication key: it is kept and stays
// retrievable (invalid) until the collector reaps it after the retention window.
func (s *State) RevokePreAuthKey(id uint64) error {
	return s.db.RevokePreAuthKey(id)
}

// DestroyRevokedCredentialsBefore removes the auth keys, API keys and OAuth
// clients revoked before cutoff, but an auth key a node refers to, and
// returns how many.
func (s *State) DestroyRevokedCredentialsBefore(cutoff time.Time) (int64, error) {
	return s.db.DestroyRevokedCredentialsBefore(cutoff)
}

// ListPreAuthKeys returns all pre-authentication keys for a user.
func (s *State) ListPreAuthKeys() ([]types.PreAuthKey, error) {
	return s.db.ListPreAuthKeys()
}

// ExpirePreAuthKey marks a pre-authentication key as expired.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) ExpirePreAuthKey(id uint64) error {
	return s.db.ExpirePreAuthKey(id)
}

// DeletePreAuthKey permanently deletes a pre-authentication key. The nodes
// that joined with it forget it in the NodeStore too, as their rows did; an
// ephemeral key a node refers to is kept, revoked, and so is the reference.
//
// TODO(0.33): remove with /api/v1, its only caller.
func (s *State) DeletePreAuthKey(id uint64) error {
	err := s.db.DeletePreAuthKey(id)
	if err != nil {
		return err
	}

	_, err = s.db.GetPreAuthKeyByID(id)
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}

	updates := make(map[types.NodeID]UpdateNodeFunc)

	for _, n := range s.nodeStore.ListNodes().All() {
		if n.AuthKeyID().Get() == id {
			updates[n.ID()] = func(n *types.Node) {
				if n.AuthKeyID != nil && *n.AuthKeyID == id {
					n.AuthKeyID, n.AuthKey = nil, nil
				}
			}
		}
	}

	s.nodeStore.UpdateNodes(updates)

	return nil
}

// CreateOAuthClient creates a new OAuth client-credentials client, returning the
// plaintext secret (shown once) and the stored client.
func (s *State) CreateOAuthClient(
	scopes, tags []string,
	description string,
	creatorUserID *uint,
) (string, *types.OAuthClient, error) {
	return s.db.CreateOAuthClient(scopes, tags, description, creatorUserID)
}

// AuthenticateOAuthClient validates a client secret and returns the client.
func (s *State) AuthenticateOAuthClient(secret string) (*types.OAuthClient, error) {
	return s.db.AuthenticateOAuthClient(secret)
}

// GetOAuthClientByClientID returns an OAuth client by its public client id.
func (s *State) GetOAuthClientByClientID(clientID string) (*types.OAuthClient, error) {
	return s.db.GetOAuthClientByClientID(clientID)
}

// ListOAuthClients returns every OAuth client.
func (s *State) ListOAuthClients() ([]types.OAuthClient, error) {
	return s.db.ListOAuthClients()
}

// RevokeOAuthClient revokes a client and deletes the access tokens it issued.
func (s *State) RevokeOAuthClient(clientID string) error {
	return s.db.RevokeOAuthClient(clientID)
}

// MintAccessToken stores a new scoped access token for an OAuth client.
func (s *State) MintAccessToken(
	clientID string,
	scopes, tags []string,
	expiration *time.Time,
) (string, *types.OAuthAccessToken, error) {
	return s.db.MintAccessToken(clientID, scopes, tags, expiration)
}

// AuthenticateAccessToken validates a bearer access token and returns it with
// its granted scopes and tags.
func (s *State) AuthenticateAccessToken(token string) (*types.OAuthAccessToken, error) {
	return s.db.AuthenticateAccessToken(token)
}

// TagPolicy is what a check reads of the policy. A State …If call hands it to
// its check under the lock of every policy write, and the write follows
// under the same lock, so the check and the write see one policy. State has
// no other way to read it but [State.TagsOwnedByTags], which is for answers.
//
// It is a struct, not the policy manager, so a check cannot reach more of
// the policy than these reads.
type TagPolicy struct {
	pm policy.PolicyManager
}

// TagExists reports whether tag is in the policy's tagOwners.
func (p TagPolicy) TagExists(tag string) bool { return p.pm.TagExists(tag) }

// TagOwnedByTags reports whether a credential holding ownerTags may apply
// tag, per the policy's tag-to-tag ownership.
func (p TagPolicy) TagOwnedByTags(tag string, ownerTags []string) bool {
	return p.pm.TagOwnedByTags(tag, ownerTags)
}

// TagsOwnedByTags is every tag a credential holding ownerTags may apply,
// sorted.
func (p TagPolicy) TagsOwnedByTags(ownerTags []string) []string {
	return p.pm.TagsOwnedByTags(ownerTags)
}

// TagsOwnedByTags returns every tag a credential holding ownerTags may apply,
// sorted, for an answer that shows them. A check before a write reads them
// from the [TagPolicy] its …If call hands it.
func (s *State) TagsOwnedByTags(ownerTags []string) []string {
	return s.polMan.TagsOwnedByTags(ownerTags)
}

// PolicyTags is every tag in the policy's tagOwners, sorted.
func (s *State) PolicyTags() []string {
	return s.polMan.PolicyTags()
}

// PolicyTagsAndIndex is [State.PolicyTags] and [State.NodeIndex] of one
// moment: no policy is installed between the two reads, and a tag a node
// takes meanwhile is one the policy has.
func (s *State) PolicyTagsAndIndex() ([]string, *SnapshotIndex) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	return s.polMan.PolicyTags(), s.nodeStore.Index()
}

// NodeSnapshot is the newest NodeStore snapshot, so that a page of nodes and
// the fields computed for it show one moment.
func (s *State) NodeSnapshot() *Snapshot {
	return s.nodeStore.Snapshot()
}

// NodeIndex is the newest NodeStore snapshot with its nodes in ID order and
// by tag, for the pages of a list; see [NodeStore.Index].
func (s *State) NodeIndex() *SnapshotIndex {
	return s.nodeStore.Index()
}

// GetUsersByIDs is the users with ids, by ID, read in one query; an ID no
// user has is missing.
func (s *State) GetUsersByIDs(
	ctx context.Context,
	ids []types.UserID,
) (map[types.UserID]types.UserView, error) {
	users, err := s.db.GetUsersByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make(map[types.UserID]types.UserView, len(users))
	for i := range users {
		out[types.UserID(users[i].ID)] = users[i].View()
	}

	return out, nil
}

// DeleteExpiredAccessTokens hard-deletes OAuth access tokens that expired before
// cutoff, returning how many were removed.
func (s *State) DeleteExpiredAccessTokens(cutoff time.Time) (int64, error) {
	return s.db.DeleteExpiredAccessTokens(cutoff)
}

// GetAuthCacheEntry retrieves an auth request still waiting for its verdict,
// so a decided login or SSH check is never decided again.
func (s *State) GetAuthCacheEntry(id types.AuthID) (*types.AuthRequest, bool) {
	rn, ok := s.GetAuthCacheEntryForFollowup(id)
	if !ok || rn.IsFinished() {
		return nil, false
	}

	return rn, true
}

// GetAuthCacheEntryForFollowup retrieves an auth request whether or not it
// has been decided, for the follow-up that waits for its verdict.
func (s *State) GetAuthCacheEntryForFollowup(id types.AuthID) (*types.AuthRequest, bool) {
	// Preserve insertion order so admission can reclaim expired entries from
	// the oldest end without scanning every pending authentication.
	return s.authCache.Peek(id)
}

// SetAuthCacheEntry admits a pending authentication without displacing existing
// transactions. Re-admitting the same request does not extend its lifetime.
func (s *State) SetAuthCacheEntry(id types.AuthID, entry *types.AuthRequest) error {
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()

	if s.authCacheClosed {
		return ErrAuthCacheClosed
	}

	if existing, ok := s.authCache.Peek(id); ok {
		if existing == entry {
			return nil
		}

		return ErrAuthCacheEntryExists
	}

	// Remove an expired entry with this ID before Add can overwrite its waiter.
	s.authCache.Remove(id)

	if entry.IsFinished() {
		return ErrAuthRequestFinished
	}

	for {
		oldest, _, ok := s.authCache.GetOldest()
		if !ok {
			break
		}

		if _, live := s.authCache.Peek(oldest); live {
			break
		}

		s.authCache.Remove(oldest)
	}

	if s.authCacheFullFor(entry) && !s.reclaimFinishedFor(entry) {
		return ErrAuthCacheFull
	}

	err := entry.PrepareForCache()
	if err != nil {
		return err
	}

	if !entry.IsSSHCheck() {
		s.authCacheRegularEntries.Add(1)
	}

	s.authCache.Add(id, entry)

	return nil
}

// authCacheFullFor is called with authCacheMu held.
func (s *State) authCacheFullFor(entry *types.AuthRequest) bool {
	return (!entry.IsSSHCheck() && s.authCacheRegularEntries.Load() >= int64(s.authCacheMaxEntries)) ||
		s.authCache.Len() >= s.authCacheMaxEntries+authCacheSSHReserve
}

// AuthRequest is the auth request id while it waits for an answer: it did
// not time out and nothing answered it.
func (s *State) AuthRequest(id types.AuthID) (*types.AuthRequest, bool) {
	req, ok := s.authCache.Peek(id)
	if !ok || req.IsFinished() {
		return nil, false
	}

	return req, true
}

// AnswerAuthRequest approves an SSH check, or rejects an auth request of
// either kind, under its claim; see [State.claimAuthRequest]. req is the
// request the caller read as id, or nil to read it here. Approve on a
// registration is [ErrAuthRequestKind]; a registration is answered with
// [State.HandleNodeFromAuthPath]. A request that timed out or was answered is
// [hsdb.ErrNodeNotFoundRegistrationCache]. An answer that fails returns its
// own error and leaves the verdict to another answer or to the timeout.
func (s *State) AnswerAuthRequest(
	ctx context.Context,
	id types.AuthID,
	req *types.AuthRequest,
	approve bool,
) error {
	req, err := s.claimAuthRequest(ctx, id, req)
	if err != nil {
		return err
	}

	if approve && !req.IsSSHCheck() {
		s.releaseAuthRequest(id, req)

		return ErrAuthRequestKind
	}

	verdict := types.AuthVerdict{}
	if !approve {
		verdict.Err = ErrAuthRequestRejected
	}

	req.Deliver(verdict)

	return nil
}

// claimAuthRequest claims req, the request id names, for one answer: of two
// answers one gives the verdict, and the other waits, then finds it answered,
// or claims it if the first failed. req nil is read from the cache. A request
// that is no longer id's in the cache timed out even when its eviction has
// not run yet: the claim records that, and is refused. A ctx that ends while
// it waits, or before it hands the claim over, is its error (see
// [types.AuthRequest.ClaimWait]): a caller that went away does not answer.
func (s *State) claimAuthRequest(
	ctx context.Context,
	id types.AuthID,
	req *types.AuthRequest,
) (*types.AuthRequest, error) {
	if req == nil {
		var ok bool

		req, ok = s.GetAuthCacheEntry(id)
		if !ok {
			return nil, hsdb.ErrNodeNotFoundRegistrationCache
		}
	}

	ok, err := req.ClaimWait(ctx)
	if err != nil {
		return nil, err
	}

	if !ok {
		return nil, hsdb.ErrNodeNotFoundRegistrationCache
	}

	if !s.authRequestLive(id, req) {
		req.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
		req.Release()

		return nil, hsdb.ErrNodeNotFoundRegistrationCache
	}

	return req, nil
}

// releaseAuthRequest ends a claim on req whose answer failed. A request that
// timed out meanwhile, whether or not its eviction has run, is decided with
// the timeout; otherwise it waits for another answer.
func (s *State) releaseAuthRequest(id types.AuthID, req *types.AuthRequest) {
	if !s.authRequestLive(id, req) {
		req.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
	}

	req.Release()
}

// authRequestLive reports whether req is still the request the cache holds
// as id. The cache hides an entry once it is due, before its eviction runs.
func (s *State) authRequestLive(id types.AuthID, req *types.AuthRequest) bool {
	cur, ok := s.authCache.Peek(id)

	return ok && cur == req
}

// reclaimFinishedFor removes decided requests, oldest first, until entry fits.
// A decided request only waits for a late follow-up, which must not cost a new
// login its admission. Called with authCacheMu held.
func (s *State) reclaimFinishedFor(entry *types.AuthRequest) bool {
	for _, id := range s.authCache.Keys() {
		if rn, ok := s.authCache.Peek(id); ok && rn.IsFinished() {
			s.authCache.Remove(id)

			if !s.authCacheFullFor(entry) {
				return true
			}
		}
	}

	return false
}

// DeleteAuthCacheEntry retires rn, the request the caller examined, and
// reports whether this call removed it. A different request admitted under id
// since is not the caller's to retire.
func (s *State) DeleteAuthCacheEntry(id types.AuthID, rn *types.AuthRequest) bool {
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()

	if !s.authRequestLive(id, rn) {
		return false
	}

	return s.authCache.Remove(id)
}

// DeleteAuthCacheEntryForTest drops a pending auth request from the cache,
// exposed for testing so a test can reproduce a session that was lost
// (expired, evicted, or dropped on a control-plane restart) without faking an
// auth_id.
func (s *State) DeleteAuthCacheEntryForTest(id types.AuthID) {
	s.authCache.Remove(id)
}

// SetLastSSHAuth records a successful SSH check authentication
// for the given (src, dst) node pair.
func (s *State) SetLastSSHAuth(src, dst types.NodeID) {
	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	node, ok := s.nodeStore.GetNode(src)
	if !ok {
		return
	}

	s.sshCheckAuth[sshCheckPair{Src: src, Dst: dst}] = sshCheckAuthRecord{
		at: time.Now(), src: node,
	}
}

// GetLastSSHAuth returns when src last authenticated for SSH check
// to dst, while the source still has the owner that authenticated.
func (s *State) GetLastSSHAuth(src, dst types.NodeID) (time.Time, bool) {
	s.sshCheckMu.RLock()
	defer s.sshCheckMu.RUnlock()

	record, ok := s.sshCheckAuth[sshCheckPair{Src: src, Dst: dst}]
	if !ok {
		return time.Time{}, false
	}

	node, exists := s.nodeStore.GetNode(src)
	if !exists || !sameOwner(record.src, node) {
		return time.Time{}, false
	}

	return record.at, true
}

// ClearSSHCheckAuth clears all recorded SSH check auth times.
// Called when the policy changes to ensure stale auth times don't grant access.
func (s *State) ClearSSHCheckAuth() {
	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	s.sshCheckAuth = make(map[sshCheckPair]sshCheckAuthRecord)
}

// preserveNetInfo preserves NetInfo from an existing node for faster DERP connectivity.
// If no existing node is provided, it creates new netinfo from the provided hostinfo.
func preserveNetInfo(
	existingNode types.NodeView,
	nodeID types.NodeID,
	validHostinfo *tailcfg.Hostinfo,
) *tailcfg.NetInfo {
	var existingHostinfo *tailcfg.Hostinfo
	if existingNode.Valid() {
		existingHostinfo = existingNode.Hostinfo().AsStruct()
	}

	return netInfoFromMapRequest(nodeID, existingHostinfo, validHostinfo)
}

// newNodeParams contains parameters for creating a new node.
type newNodeParams struct {
	// Approve approves the device whatever the setting says.
	Approve        bool
	User           types.User
	MachineKey     key.MachinePublic
	NodeKey        key.NodePublic
	DiscoKey       key.DiscoPublic
	Hostname       string
	Hostinfo       *tailcfg.Hostinfo
	Endpoints      []netip.AddrPort
	Expiry         *time.Time
	RegisterMethod string

	// Optional: Pre-auth key specific fields
	PreAuthKey *types.PreAuthKey
	// Tags the key login was allowed to request; they replace the key's.
	Tags []string

	// Optional: Existing node for netinfo preservation
	ExistingNodeForNetinfo types.NodeView

	// Parted, if set, takes the change of the nodes the login parted.
	Parted *change.Change
}

// authNodeUpdateParams contains parameters for updating an existing node during auth.
type authNodeUpdateParams struct {
	// Approve approves the device whatever the setting says.
	Approve bool
	// Node to update; must be valid and in [NodeStore].
	ExistingNode types.NodeView
	// Cached registration payload from the originating client request.
	RegData *types.RegistrationData
	// Hostname from hostinfo, or generated from keys if client omits it.
	Hostname string
	// Auth user; may differ from ExistingNode.User() on conversion.
	User *types.User
	// Overrides RegData.Expiry.
	Expiry *time.Time
	// Only used when IsConvertFromTag=true.
	RegisterMethod string
	// Set true for tagged->user conversion. Affects RegisterMethod and expiry.
	IsConvertFromTag bool
	// Parted, if set, takes the change of the nodes the login parted.
	Parted *change.Change
}

// sameOwner reports whether a and b have one owner: the same tag set for
// tagged nodes, the same user otherwise.
func sameOwner(a, b types.NodeView) bool {
	if !a.Valid() || !b.Valid() || a.IsTagged() != b.IsTagged() {
		return false
	}

	if a.IsTagged() {
		return views.SliceEqualAnyOrder(a.Tags(), b.Tags())
	}

	return a.UserID().Valid() && b.UserID().Valid() &&
		a.UserID().Get() == b.UserID().Get()
}

// applyAuthNodeUpdate applies common update logic for re-authenticating or converting
// an existing node. It updates the node in [NodeStore], processes RequestTags, and
// persists changes to the database. It also returns the node the NodeStore
// writer replaced.
func (s *State) applyAuthNodeUpdate(
	params authNodeUpdateParams,
) (types.NodeView, types.NodeView, error) {
	regData := params.RegData
	// Log the operation type
	if params.IsConvertFromTag {
		log.Info().
			EmbedObject(params.ExistingNode).
			Strs("old.tags", params.ExistingNode.Tags().AsSlice()).
			Msg("Converting tagged node to user-owned node")
	} else {
		log.Info().
			Object("existing", params.ExistingNode).
			Str("incoming.hostname", regData.Hostname).
			Str("incoming.machine_key", regData.MachineKey.ShortString()).
			Msg("Updating existing node registration via reauth")
	}

	// Process RequestTags during reauth (#2979).
	// Due to json:",omitempty", empty/nil from the cached Hostinfo
	// means "clear tags".
	var requestTags []string
	if regData.Hostinfo != nil {
		requestTags = regData.Hostinfo.RequestTags
	}

	oldTags := params.ExistingNode.Tags().AsSlice()

	// Validate tags BEFORE calling [NodeStore.UpdateNode] to ensure we don't modify
	// [NodeStore] if validation fails. This maintains consistency between [NodeStore]
	// and database.
	//
	// A tag-owned node carries no user and its IP is not in any tag owner's set,
	// so checking the node alone rejects every tag on re-auth (#3374). Authorise
	// against the authenticating user too: they are the one presenting the
	// credential and may own the requested tags.
	var authUser types.UserView
	if params.User != nil {
		authUser = params.User.View()
	}

	rejectedTags := s.validateRequestTagsForReauth(
		params.ExistingNode,
		authUser,
		requestTags,
	)
	if len(rejectedTags) > 0 {
		return types.NodeView{}, types.NodeView{}, &TagsNotPermittedError{
			Tags: rejectedTags,
		}
	}

	// Re-auth rotates the NodeKey to the client-supplied value. Enforce the
	// same 1:1 NodeKey<->MachineKey binding createAndSaveNewNode applies at
	// registration and getAndValidateNode enforces at poll time: a NodeKey
	// already bound to a different machine must not be claimed here, or a
	// re-authenticating node could rotate its key to a victim's and poison
	// the NodeStore NodeKey index (denying the victim service).
	if existing, ok := s.nodeStore.GetNodeByNodeKey(regData.NodeKey); ok &&
		existing.MachineKey() != regData.MachineKey {
		return types.NodeView{}, types.NodeView{}, ErrNodeKeyInUse
	}

	// The database first, then the NodeStore: a login that fails leaves the
	// node as it was, in memory as on disk.
	var (
		siblings []types.NodeID
		parted   map[types.NodeID]key.NodePublic
	)

	before, updatedNodeView, err := s.persistThenPublish(
		params.ExistingNode.ID(),
		func(node *types.Node) error {
			hostinfo := cmp.Or(node.Hostinfo.Clone(), &tailcfg.Hostinfo{})

			hostinfo.Hostname = params.Hostname
			hostinfo.RequestTags = slices.Clone(requestTags)

			err := types.ValidateHostinfo(hostinfo)
			if err != nil {
				return err
			}

			node.NodeKey = regData.NodeKey
			if !regData.DiscoKey.IsZero() {
				node.DiscoKey = regData.DiscoKey
			}

			setHostname(node, params.Hostname)
			node.Hostinfo = hostinfo

			// Preserve the node's live endpoints when the register request carried
			// none. Web/OIDC relogins report endpoints via MapRequest, not register,
			// so RegData.Endpoints is empty; clearing the stored set would advertise
			// the re-keyed node with no way for peers to reach it. The first
			// MapRequest restores the live set.
			if len(regData.Endpoints) > 0 {
				node.Endpoints = regData.Endpoints
			}
			// Preserve online state during re-registration so a live node does
			// not appear offline before the client restarts its map stream.
			node.LastSeen = new(time.Now())

			// On conversion (tagged → user) we set the new register method.
			// On plain reauth we preserve the existing node.RegisterMethod;
			// the cached RegistrationData no longer carries it because the
			// producer never populated it.
			if params.IsConvertFromTag {
				node.RegisterMethod = params.RegisterMethod
			}

			// Track tagged status BEFORE processing tags
			wasTagged := node.IsTagged()

			// Process tags - may change node.Tags and node.UserID
			// Tags were pre-validated, so this will always succeed (no rejected tags)
			_ = s.processReauthTags(node, requestTags, params.User, oldTags)

			// The login that keeps the device makes it its user's, as on
			// Tailscale (tag-claim).
			if params.User != nil {
				node.CreatedByUserID = new(params.User.ID)
			}

			// Handle expiry AFTER tag processing, based on transition
			// This ensures expiry is correctly set/cleared based on the NEW tagged status
			isTagged := node.IsTagged()

			// Becoming tagged turns key expiry off and keeps a time for when it
			// is turned on again, as on Tailscale SaaS.
			if isTagged != wasTagged {
				// A device a user takes back from its tags expires again.
				node.KeyExpiryDisabled = isTagged
			}

			// A tagged node that has not expired keeps its expiry; every other
			// node takes it from this authentication.
			if !isTagged || !wasTagged || node.IsExpired() {
				node.Expiry = cmp.Or(params.Expiry, regData.Expiry)
			}

			// Apply the default node expiry when the resolved expiry is still
			// nil or zero (e.g., CLI registration where the client did not
			// request a specific expiry).
			if s.needsDefaultNodeExpiry(node) {
				exp := time.Now().Add(s.cfg.Node.Expiry)
				node.Expiry = &exp
			}

			// Route approvals stay on an owner change, as on Tailscale SaaS;
			// autoApprovers only add.
			return nil
		},
		func(node *types.Node) []string {
			// Explicitly select all node columns so GORM includes nil/zero-value
			// fields (see nodeUpdateColumns comment).
			//
			// AuthKeyID is excluded from nodeUpdateColumns (#2862: never persist a
			// possibly-deleted key's stale reference on the shared update path).
			// But when a re-auth untags a node it clears AuthKeyID to nil (above),
			// and that must persist or the node reloads bound to the tagged key
			// after a restart. Writing NULL can never cause an FK error, so include
			// the column only in that clearing case; the other transitions keep
			// the #2862-safe column set untouched. The creator is written only
			// by the logins that set it: an ordinary save could write back a
			// user deleted since it read the node.
			cols := append(slices.Clone(nodeUpdateColumns), "NodeKey", "CreatedByUserID")
			if node.AuthKeyID == nil {
				cols = append(cols, "AuthKeyID")
			}

			return cols
		},
		func(tx *gorm.DB, node *types.Node) error {
			var err error

			parted, err = hsdb.PartNodeKey(
				tx,
				node.NodeKey,
				node.ID,
				node.MachineKey,
				s.nodesOnKey(node.NodeKey, node.MachineKey),
				false,
			)
			if err != nil || !params.Approve {
				return err
			}

			siblings, err = s.admit(tx, node, true)

			return err
		},
	)
	s.publishAdmitted(siblings, err)

	if err == nil {
		setParted(params.Parted, s.publishParted(regData.MachineKey, parted))
	}

	if err != nil {
		return types.NodeView{}, types.NodeView{}, err
	}

	// Log completion
	if params.IsConvertFromTag {
		log.Trace().
			EmbedObject(updatedNodeView).
			Msg("Tagged node converted to user-owned")
	} else {
		log.Trace().
			EmbedObject(updatedNodeView).
			Msg("Node re-authorized")
	}

	return updatedNodeView, before, nil
}

// publishParted gives the NodeStore the node keys a login's write gave the
// nodes it took a node key from, and returns their change: peers see the new
// key, and the nodes' sessions end as for a replaced key. Such a node comes
// back only by its own login. The change goes apart from the login's own: the
// taker's session takes a change it made itself as about itself alone.
func (s *State) publishParted(
	machineKey key.MachinePublic,
	parted map[types.NodeID]key.NodePublic,
) change.Change {
	if len(parted) == 0 {
		return change.Change{}
	}

	updates := make(map[types.NodeID]UpdateNodeFunc, len(parted))
	for id, k := range parted {
		updates[id] = func(n *types.Node) { n.NodeKey = k }
	}

	s.nodeStore.UpdateNodes(updates)

	c := change.Change{EndedSessions: slices.Sorted(maps.Keys(parted))}

	for id := range parted {
		if nv, ok := s.nodeStore.GetNode(id); ok {
			c = c.Merge(change.NodeKeyRotated(nv))
		}

		log.Info().
			Uint64(zf.NodeID, id.Uint64()).
			Str(zf.MachineKey, machineKey.ShortString()).
			Msg("a login took the node key of this node; it has a new one")
	}

	return c
}

// setParted stores c in dst, if dst is set.
func setParted(dst *change.Change, c change.Change) {
	if dst != nil {
		*dst = c
	}
}

// nodesOnKey returns the nodes of machineKey that memory has on nodeKey.
func (s *State) nodesOnKey(
	nodeKey key.NodePublic,
	machineKey key.MachinePublic,
) []types.NodeID {
	var ids []types.NodeID

	for _, n := range slices.Concat(
		slices.Collect(maps.Values(s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey))),
		s.nodeStore.GetTaggedNodesByMachineKey(machineKey),
	) {
		if n.NodeKey() == nodeKey {
			ids = append(ids, n.ID())
		}
	}

	return ids
}

// partDoubledNodeKeys gives every node that shares its node key with another,
// as older versions let a login make, a new random node key, stored, but one:
// of the machine that held the key first (no registration takes a node key
// another machine holds, so a later one can only have copied it), the node
// seen last, then the newest.
func partDoubledNodeKeys(db *hsdb.HSDatabase, nodes types.Nodes) error {
	byKey := make(map[key.NodePublic][]*types.Node)
	first := make(map[key.MachinePublic]types.NodeID)

	for _, n := range nodes {
		if !n.NodeKey.IsZero() {
			byKey[n.NodeKey] = append(byKey[n.NodeKey], n)
		}

		if id, ok := first[n.MachineKey]; !ok || n.ID < id {
			first[n.MachineKey] = n.ID
		}
	}

	for _, doubled := range byKey {
		if len(doubled) < 2 {
			continue
		}

		keep := slices.MaxFunc(doubled, func(a, b *types.Node) int {
			if fa, fb := first[a.MachineKey], first[b.MachineKey]; fa != fb {
				return cmp.Compare(fb, fa)
			}

			la, lb := cmp.Or(a.LastSeen, &time.Time{}), cmp.Or(b.LastSeen, &time.Time{})
			if c := la.Compare(*lb); c != 0 {
				return c
			}

			return cmp.Compare(a.ID, b.ID)
		})

		parted, err := hsdb.Write(
			db.DB,
			func(tx *gorm.DB) (map[types.NodeID]key.NodePublic, error) {
				return hsdb.PartNodeKey(
					tx,
					keep.NodeKey,
					keep.ID,
					keep.MachineKey,
					nil,
					true,
				)
			},
		)
		if err != nil {
			return err
		}

		for _, n := range doubled {
			k, ok := parted[n.ID]
			if !ok {
				continue
			}

			log.Warn().
				Uint64(zf.NodeID, n.ID.Uint64()).
				Uint64(zf.ExistingNodeID, keep.ID.Uint64()).
				Str(zf.NodeKey, keep.NodeKey.ShortString()).
				Msg("node shared its node key with another node, which keeps it; it has a new one")

			n.NodeKey = k
		}
	}

	return nil
}

// keyUser is a copy of the user a key speaks for, whom a node it registers
// records as its creator: the owner of a user's key, the maker of a tagged
// one, which the legacy APIs record as the owner and v0 apart; none for a
// key a token made.
func keyUser(k *types.PreAuthKey) *uint {
	uid := cmp.Or(k.UserID, k.CreatedByUserID)
	if uid == nil {
		return nil
	}

	return new(*uid)
}

// createAndSaveNewNode creates a new node, allocates IPs, saves to DB, and adds to [NodeStore].
// It preserves netinfo from an existing node if one is provided (for faster DERP connectivity).
func (s *State) createAndSaveNewNode(params newNodeParams) (types.NodeView, error) {
	// Preserve NetInfo from existing node if available
	if params.Hostinfo != nil {
		params.Hostinfo.NetInfo = preserveNetInfo(
			params.ExistingNodeForNetinfo,
			types.NodeID(0),
			params.Hostinfo,
		)
	}

	// Enforce NodeKey uniqueness across machines. NodeKeys are public
	// (peers learn them from the netmap), so an authenticated party could
	// otherwise register a node carrying a victim's NodeKey, poisoning the
	// NodeStore NodeKey index so the victim's MapRequest resolves to the
	// wrong node and is rejected by getAndValidateNode's MachineKey check
	// (a DoS). createAndSaveNewNode only runs for a machine that has no
	// existing node, so any current holder of this NodeKey is a different
	// machine; mirror the 1:1 binding getAndValidateNode enforces at poll
	// time and reject before allocating any resources.
	if existing, ok := s.nodeStore.GetNodeByNodeKey(params.NodeKey); ok &&
		existing.MachineKey() != params.MachineKey {
		return types.NodeView{}, ErrNodeKeyInUse
	}

	// Prepare the node for registration
	nodeToRegister := types.Node{
		Hostname:       params.Hostname,
		MachineKey:     params.MachineKey,
		NodeKey:        params.NodeKey,
		DiscoKey:       params.DiscoKey,
		Hostinfo:       params.Hostinfo,
		Endpoints:      params.Endpoints,
		LastSeen:       new(time.Now()),
		IsOnline:       new(false), // Explicitly offline until [State.Connect] is called
		RegisterMethod: params.RegisterMethod,
		Expiry:         params.Expiry,
	}

	// Assign ownership based on PreAuthKey
	if params.PreAuthKey != nil {
		tags := params.PreAuthKey.Tags
		if params.Tags != nil {
			tags = params.Tags
		}

		if len(tags) > 0 {
			// Tagged nodes are owned by their tags, not a user.
			// UserID is intentionally left nil.
			nodeToRegister.Tags = tags
			nodeToRegister.KeyExpiryDisabled = true
		} else {
			// USER-OWNED NODE
			nodeToRegister.UserID = &params.PreAuthKey.User.ID
			nodeToRegister.User = params.PreAuthKey.User
			nodeToRegister.Tags = nil
		}

		nodeToRegister.AuthKey = params.PreAuthKey.AsCredential()
		nodeToRegister.AuthKeyID = &params.PreAuthKey.ID
		nodeToRegister.Ephemeral = params.PreAuthKey.Ephemeral
		nodeToRegister.CreatedByUserID = keyUser(params.PreAuthKey)
	} else {
		// Non-PreAuthKey registration (OIDC, CLI) - always user-owned
		nodeToRegister.UserID = &params.User.ID
		nodeToRegister.User = &params.User
		nodeToRegister.Tags = nil
		nodeToRegister.CreatedByUserID = new(params.User.ID)
	}

	// Process RequestTags (from tailscale up --advertise-tags) ONLY for non-PreAuthKey registrations.
	// Validate early before IP allocation to avoid resource leaks on failure.
	if params.PreAuthKey == nil && params.Hostinfo != nil &&
		len(params.Hostinfo.RequestTags) > 0 {
		// Validate all tags before applying - reject if any tag is not permitted
		rejectedTags := s.validateRequestTags(
			nodeToRegister.View(),
			params.Hostinfo.RequestTags,
		)
		if len(rejectedTags) > 0 {
			return types.NodeView{}, &TagsNotPermittedError{Tags: rejectedTags}
		}

		// All tags are approved - apply them
		approvedTags := params.Hostinfo.RequestTags
		if len(approvedTags) > 0 {
			// Sort a copy: approvedTags is the node's reported Hostinfo.
			nodeToRegister.Tags = slices.Compact(
				slices.Sorted(slices.Values(approvedTags)),
			)

			// Node is now tagged, so clear user ownership.
			// Tagged nodes are owned by their tags, not a user.
			nodeToRegister.UserID = nil
			nodeToRegister.User = nil

			nodeToRegister.KeyExpiryDisabled = true

			log.Info().
				Str(zf.NodeName, nodeToRegister.Hostname).
				Strs(zf.NodeTags, nodeToRegister.Tags).
				Msg("approved advertise-tags during registration")
		}
	}

	// Apply the default node expiry when the client did not request a
	// specific expiry. A tagged node keeps it for when its expiry is turned
	// on, as on Tailscale SaaS.
	if s.needsDefaultNodeExpiry(&nodeToRegister) {
		exp := time.Now().Add(s.cfg.Node.Expiry)
		nodeToRegister.Expiry = &exp
	}

	// Validate before saving
	err := validateNodeOwnership(&nodeToRegister)
	if err != nil {
		return types.NodeView{}, err
	}

	// Allocate new IPs
	ipv4, ipv6, err := s.ipAlloc.Next()
	if err != nil {
		return types.NodeView{}, fmt.Errorf("allocating IPs: %w", err)
	}

	nodeToRegister.IPv4 = ipv4
	nodeToRegister.IPv6 = ipv6

	// Seed GivenName from the sanitised raw hostname. [NodeStore.PutNode]
	// bumps on collision and falls back to "node" if the sanitised
	// result is empty (pure non-ASCII / punctuation input).
	if nodeToRegister.GivenName == "" {
		nodeToRegister.GivenName = dnsname.SanitizeHostname(nodeToRegister.Hostname)
	}

	var parted map[types.NodeID]key.NodePublic

	// New node - database first to get ID, then [NodeStore]
	siblings, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
		approve := params.Approve ||
			(params.PreAuthKey != nil && params.PreAuthKey.Preapproved)

		siblings, err := s.admit(tx, &nodeToRegister, approve)
		if err != nil {
			return nil, fmt.Errorf("deciding device approval: %w", err)
		}

		// Omit the AuthKey association: only auth_key_id is persisted here, the
		// credential row is owned by the credential CRUD and must not be
		// upserted from this node's (possibly stale) in-memory copy (#2862).
		err = tx.Omit("AuthKey").Save(&nodeToRegister).Error
		if err != nil {
			return nil, fmt.Errorf("saving node: %w", err)
		}

		parted, err = hsdb.PartNodeKey(
			tx,
			nodeToRegister.NodeKey,
			nodeToRegister.ID,
			nodeToRegister.MachineKey,
			s.nodesOnKey(nodeToRegister.NodeKey, nodeToRegister.MachineKey),
			false,
		)
		if err != nil {
			return nil, err
		}

		if params.PreAuthKey != nil {
			err := hsdb.ClaimPreAuthKey(
				tx,
				params.PreAuthKey,
				!params.PreAuthKey.Reusable,
			)
			if err != nil {
				return nil, fmt.Errorf("using pre auth key: %w", err)
			}

			// A claim may mark the key used; refresh the node's in-memory
			// AuthKey so the NodeStore copy matches the database.
			nodeToRegister.AuthKey = params.PreAuthKey.AsCredential()
		}

		return siblings, nil
	})
	if err != nil {
		// The row rolled back and the NodeStore never had the node.
		s.ipAlloc.FreeIPs(nodeToRegister.IPs())

		return types.NodeView{}, err
	}

	if s.nodeInserted != nil {
		s.nodeInserted()
	}

	// Add to [NodeStore] after database creates the ID
	node := s.nodeStore.PutNode(nodeToRegister)
	s.publishApproval(siblings, true)
	setParted(params.Parted, s.publishParted(nodeToRegister.MachineKey, parted))

	if node.Valid() && node.GivenName() != nodeToRegister.GivenName {
		fresh, err := s.persistNode(node)
		if err != nil {
			// The node is already committed; callers still need to schedule cleanup.
			return node, err
		}

		return fresh, nil
	}

	return node, nil
}

// validateRequestTags validates that the requested tags are permitted for the node.
// This should be called BEFORE [NodeStore.UpdateNode] to ensure we don't modify [NodeStore]
// if validation fails. Returns the list of rejected tags (empty if all valid).
func (s *State) validateRequestTags(node types.NodeView, requestTags []string) []string {
	// Empty tags = clear tags, always permitted
	if len(requestTags) == 0 {
		return nil
	}

	var rejectedTags []string

	for _, tag := range requestTags {
		if !s.polMan.NodeCanHaveTag(node, tag) {
			rejectedTags = append(rejectedTags, tag)
		}
	}

	return rejectedTags
}

func (s *State) needsDefaultNodeExpiry(node *types.Node) bool {
	return (node.Expiry == nil || node.Expiry.IsZero()) && s.cfg.Node.Expiry > 0
}

func (s *State) canApplyReauthTag(
	node types.NodeView,
	authUser types.UserView,
	tag string,
) bool {
	return s.polMan.NodeCanHaveTag(node, tag) ||
		(authUser.Valid() && s.polMan.UserCanHaveTag(authUser, tag))
}

// validateRequestTagsForReauth authorises re-auth request tags against the
// existing node OR the authenticating user. A tagged device can match
// autogroup:tagged while the user owns other requested tags (#3374).
// Tags neither the node nor the user owns are still rejected, so this
// authorises the user, it does not skip authorisation.
func (s *State) validateRequestTagsForReauth(
	node types.NodeView,
	authUser types.UserView,
	requestTags []string,
) []string {
	if len(requestTags) == 0 {
		return nil
	}

	var rejectedTags []string

	for _, tag := range requestTags {
		if s.canApplyReauthTag(node, authUser, tag) {
			continue
		}

		rejectedTags = append(rejectedTags, tag)
	}

	return rejectedTags
}

// processReauthTags handles tag changes during node re-authentication.
// It processes RequestTags from the client and updates node tags accordingly.
// Returns rejected tags (if any) for post-validation error handling.
func (s *State) processReauthTags(
	node *types.Node,
	requestTags []string,
	user *types.User,
	oldTags []string,
) []string {
	wasAuthKeyTagged := node.AuthKey != nil && node.AuthKey.IsTagged()

	logEvent := log.Debug().
		Uint64(zf.NodeID, uint64(node.ID)).
		Str(zf.NodeName, node.Hostname).
		Strs(zf.RequestTags, requestTags).
		Strs(zf.CurrentTags, node.Tags).
		Bool(zf.IsTagged, node.IsTagged()).
		Bool(zf.WasAuthKeyTagged, wasAuthKeyTagged)
	logEvent.Msg("processing RequestTags during reauth")

	// Empty RequestTags means untag node (transition to user-owned)
	if len(requestTags) == 0 {
		if node.IsTagged() {
			log.Info().
				Uint64(zf.NodeID, uint64(node.ID)).
				Str(zf.NodeName, node.Hostname).
				Strs(zf.RemovedTags, node.Tags).
				Str(zf.UserName, user.Name).
				Bool(zf.WasAuthKeyTagged, wasAuthKeyTagged).
				Msg("Reauth: removing all tags, returning node ownership to user")

			node.Tags = nil
			node.UserID = &user.ID
			node.User = user

			// The node is no longer tagged, so it must not keep a reference to
			// the tagged auth key, nor its ephemeral flag: an ephemeral node is
			// garbage-collected on its next disconnect, silently deleting the
			// user's just-claimed device. Clearing the reference is persisted
			// via the AuthKeyID column added to this path's write below.
			node.AuthKey = nil
			node.AuthKeyID = nil
			node.Ephemeral = false
		}

		return nil
	}

	// Non-empty RequestTags: validate and apply. Authorise each tag against the
	// node OR the authenticating user, matching the pre-check in
	// validateRequestTagsForReauth. Without the user half, a tag-owned node
	// (#3374) has every tag rejected here even after the pre-check passed, so
	// this returns the tags as rejected and the re-advertised tag is silently
	// dropped despite a success response.
	authUser := user.View()

	var approvedTags, rejectedTags []string

	for _, tag := range requestTags {
		if s.canApplyReauthTag(node.View(), authUser, tag) {
			approvedTags = append(approvedTags, tag)
		} else {
			rejectedTags = append(rejectedTags, tag)
		}
	}

	if len(rejectedTags) > 0 {
		log.Warn().
			Uint64(zf.NodeID, uint64(node.ID)).
			Str(zf.NodeName, node.Hostname).
			Strs(zf.RejectedTags, rejectedTags).
			Msg("Reauth: requested tags are not permitted")

		return rejectedTags
	}

	if len(approvedTags) > 0 {
		slices.Sort(approvedTags)
		approvedTags = slices.Compact(approvedTags)

		wasTagged := node.IsTagged()
		node.Tags = approvedTags

		// Tagged nodes are owned by their tags, not a user.
		node.UserID = nil
		node.User = nil

		if !wasTagged {
			log.Info().
				Uint64(zf.NodeID, uint64(node.ID)).
				Str(zf.NodeName, node.Hostname).
				Strs(zf.NewTags, approvedTags).
				Str(zf.OldUser, user.Name).
				Msg("Reauth: applying tags, transferring node to tagged-devices")
		} else {
			log.Info().
				Uint64(zf.NodeID, uint64(node.ID)).
				Str(zf.NodeName, node.Hostname).
				Strs(zf.OldTags, oldTags).
				Strs(zf.NewTags, approvedTags).
				Msg("Reauth: updating tags on already-tagged node")
		}
	}

	return nil
}

// HandleNodeFromAuthPath handles node registration through authentication flow (like OIDC).
func (s *State) HandleNodeFromAuthPath(
	authID types.AuthID,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
) (types.NodeView, []change.Change, error) {
	nv, _, c, err := s.HandleNodeFromAuthPathBy(
		context.Background(),
		authID,
		nil,
		userID,
		expiry,
		registrationMethod,
	)

	return nv, c, err
}

// HandleNodeFromAuthPathBy is [State.HandleNodeFromAuthPath] that also
// returns the user it registered the node to, as the registration read it: the
// maker of a tagged node, which names no user of its own. It is invalid when
// the registration did not get as far as reading the user. req is the
// request the caller read as authID, or nil to read it here; ctx ends a wait
// for another answer's claim, see [State.claimAuthRequest]. A failure before
// the node is made is the registration's own error, and leaves the verdict to
// another answer or to the timeout; one after it returns the node with the
// error, and the machine is told the node.
func (s *State) HandleNodeFromAuthPathBy(
	ctx context.Context,
	authID types.AuthID,
	req *types.AuthRequest,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
) (types.NodeView, types.UserView, []change.Change, error) {
	// An OIDC token's expiry arrives here without passing handleRegister.
	if expiry != nil {
		utc, err := types.ValidateExpiry(*expiry)
		if err != nil {
			return types.NodeView{}, types.UserView{}, nil, err
		}

		expiry = &utc
	}

	// Claimed, the login is this approval's to decide: another approval
	// waits for how it ends, and expiry decides it only if it fails.
	regEntry, err := s.claimAuthRequest(ctx, authID, req)
	if err != nil {
		return types.NodeView{}, types.UserView{}, nil, err
	}

	var (
		by     *types.User
		parted change.Change
	)

	nv, c, err := s.registerAuthRequest(
		authID,
		regEntry,
		userID,
		expiry,
		registrationMethod,
		&by,
		&parted,
	)

	return nv, by.View(), nonEmpty(c, parted), err
}

// registerAuthRequest is [State.HandleNodeFromAuthPath] under the claim of
// regEntry: it delivers the verdict, or releases the claim when it fails. The
// change of the nodes it parted goes to parted.
func (s *State) registerAuthRequest(
	authID types.AuthID,
	regEntry *types.AuthRequest,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
	by **types.User,
	parted *change.Change,
) (types.NodeView, change.Change, error) {
	// An administrator who registers a device by hand has reviewed it.
	approve := registrationMethod == util.RegisterMethodCLI

	delivered := false

	defer func() {
		if !delivered {
			s.releaseAuthRequest(authID, regEntry)
		}
	}()

	// Read before any NodeStore write below; see updatePolicyManagerNodes.
	genBefore := s.polMan.NodesGeneration()

	if s.authRequestClaimed != nil {
		s.authRequestClaimed()
	}

	if !regEntry.IsRegistration() {
		return types.NodeView{}, s.policyChangeSince(genBefore), ErrAuthRequestKind
	}

	regData := regEntry.RegistrationData()

	// Hostname was already validated/normalised at producer time. Build
	// the initial Hostinfo from the cached client-supplied Hostinfo (or
	// an empty stub if the client did not send one).
	hostname := regData.Hostname

	hostinfo := &tailcfg.Hostinfo{}
	if regData.Hostinfo != nil {
		hostinfo = regData.Hostinfo.Clone()
	}

	hostinfo.Hostname = hostname

	// Lookup existing nodes
	machineKey := regData.MachineKey

	// Serialise registration for this machine so concurrent auth callbacks
	// resolve to a single node rather than racing the find-then-create section.
	defer s.lockRegistration(machineKey)()

	waited := s.deviceWaits(machineKey)

	// The tags a node asks for are checked against the policy, and written,
	// under the lock of every policy write.
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	// Before the user is read: a delete of the user then either finishes
	// first, or waits until the node is the user's to remove with it.
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	user, err := s.db.GetUserByID(userID)
	if err != nil {
		return types.NodeView{}, s.policyChangeSince(
				genBefore,
			), fmt.Errorf(
				"finding user: %w",
				err,
			)
	}

	*by = user

	all := s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey)
	tagged := s.nodeStore.GetTaggedNodesByMachineKey(machineKey)

	// Named conditions - describe WHAT we found, not HOW we check it.
	existingNode, nodeExists := loginNode(
		all,
		tagged,
		types.UserID(user.ID),
		regData.NodeKey,
		regData.OldNodeKey,
	)

	var existingNodeOtherUser types.NodeView

	existingNodeOwnedByOtherUser := false

	for uid, n := range all {
		if isOtherUserOwnedNode(n, uid, types.UserID(user.ID)) {
			existingNodeOtherUser = n
			existingNodeOwnedByOtherUser = true
		}
	}

	// Create logger with common fields for all auth operations
	logger := log.With().
		Str(zf.RegistrationID, authID.Hidden()).
		Str(zf.UserName, user.Name).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.Method, registrationMethod).
		Logger()

	// Common params for update operations
	updateParams := authNodeUpdateParams{
		Approve:        approve,
		RegData:        regData,
		Hostname:       hostname,
		User:           user,
		Expiry:         expiry,
		RegisterMethod: registrationMethod,
		Parted:         parted,
	}

	var (
		finalNode types.NodeView
		before    types.NodeView
		changed   relogin
		// committed is a failure after the node's row committed: the node
		// is made, so the machine is told it and the error comes back with it.
		committed error
	)

	if nodeExists && !existingNode.IsTagged() {
		updateParams.ExistingNode = existingNode

		finalNode, before, err = s.applyAuthNodeUpdate(updateParams)
		if err != nil {
			return types.NodeView{}, s.policyChangeSince(genBefore), err
		}

		changed = reloginChanged(before, finalNode, time.Now())
	} else if nodeExists {
		updateParams.ExistingNode = existingNode
		updateParams.IsConvertFromTag = true

		finalNode, before, err = s.applyAuthNodeUpdate(updateParams)
		if err != nil {
			return types.NodeView{}, s.policyChangeSince(genBefore), err
		}
	} else if existingNodeOwnedByOtherUser {
		oldUser := existingNodeOtherUser.User()

		oldUserName := ""
		if oldUser.Valid() {
			oldUserName = oldUser.Name()
		}

		logger.Info().
			Str(zf.ExistingNodeName, existingNodeOtherUser.Hostname()).
			Uint64(zf.ExistingNodeID, existingNodeOtherUser.ID().Uint64()).
			Str(zf.OldUser, oldUserName).
			Msg("Creating new node for different user (same machine key exists for another user)")

		finalNode, err = s.createNewNodeFromAuth(
			logger,
			user,
			regData,
			hostname,
			hostinfo,
			expiry,
			registrationMethod,
			approve,
			existingNodeOtherUser,
			parted,
		)
		if err != nil && !finalNode.Valid() {
			return types.NodeView{}, s.policyChangeSince(genBefore), err
		}

		committed = err
	} else {
		finalNode, err = s.createNewNodeFromAuth(
			logger,
			user,
			regData,
			hostname,
			hostinfo,
			expiry,
			registrationMethod,
			approve,
			types.NodeView{},
			parted,
		)
		if err != nil && !finalNode.Valid() {
			return types.NodeView{}, s.policyChangeSince(genBefore), err
		}

		committed = err
	}

	// The entry stays cached so a follow-up that looks it up after this
	// still reads the verdict.
	regEntry.Deliver(types.AuthVerdict{Node: finalNode})

	delivered = true

	// Update policy managers
	usersChange, err := s.updatePolicyManagerUsers()
	if err != nil {
		return finalNode, change.NodeAdded(finalNode.ID()).
				Merge(s.policyChangeSince(genBefore)),
			errors.Join(
				committed,
				fmt.Errorf("updating policy manager users: %w", err),
			)
	}

	nodesChange, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return finalNode, change.NodeAdded(finalNode.ID()).
				Merge(nodesChange),
			errors.Join(
				committed,
				fmt.Errorf("updating policy manager nodes: %w", err),
			)
	}

	policyChanged := !usersChange.IsEmpty() || !nodesChange.IsEmpty()

	// changed is set only for a same-user relogin; a tag->user conversion is
	// excluded, as it changes the peer's User — a structural change peers must
	// see in full, not a key-rotation patch.
	c := reauthChange(finalNode, changed, policyChanged)
	if waited && !s.deviceWaits(machineKey) {
		c = change.FullUpdate()
	}

	nv, c, err := s.approveRoutesAfterRegistration(before, finalNode, c)

	return nv, c, errors.Join(committed, err)
}

func sortedPrefixes(p views.Slice[netip.Prefix]) []netip.Prefix {
	s := p.AsSlice()
	slices.SortFunc(s, netip.Prefix.Compare)

	return s
}

// createNewNodeFromAuth creates a new node during auth callback.
// This is used for both new registrations and when a machine already has a node
// for a different user.
func (s *State) createNewNodeFromAuth(
	logger zerolog.Logger,
	user *types.User,
	regData *types.RegistrationData,
	hostname string,
	validHostinfo *tailcfg.Hostinfo,
	expiry *time.Time,
	registrationMethod string,
	approve bool,
	existingNodeForNetinfo types.NodeView,
	parted *change.Change,
) (types.NodeView, error) {
	logger.Debug().
		Interface("expiry", expiry).
		Msg("Registering new node from auth callback")

	return s.createAndSaveNewNode(newNodeParams{
		Approve:                approve,
		User:                   *user,
		MachineKey:             regData.MachineKey,
		NodeKey:                regData.NodeKey,
		DiscoKey:               regData.DiscoKey,
		Hostname:               hostname,
		Hostinfo:               validHostinfo,
		Endpoints:              regData.Endpoints,
		Expiry:                 cmp.Or(expiry, regData.Expiry),
		RegisterMethod:         registrationMethod,
		ExistingNodeForNetinfo: existingNodeForNetinfo,
		Parted:                 parted,
	})
}

// findExistingNodeForPAK takes the node whose live node key the client
// presents, whatever auth key it sends: as on Tailscale, a device stays what it
// is while its node key lives, and pakReregister lets the key only wake it.
// Otherwise the auth key determines which node can reauthenticate.
func (s *State) findExistingNodeForPAK(
	machineKey key.MachinePublic,
	pak *types.PreAuthKey,
	nodeKey, oldNodeKey key.NodePublic,
) (types.NodeView, bool, error) {
	if node, ok := s.restartingNode(machineKey, nodeKey); ok {
		return node, true, nil
	}

	all := s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey)
	tagged, hasTagged := machineTaggedNode(
		s.nodeStore.GetTaggedNodesByMachineKey(machineKey),
		nodeKey,
		oldNodeKey,
	)

	// A tagged key, whether or not it records its creator, re-registers the
	// same machine regardless of how it is currently owned. An existing tagged node is a plain re-registration. A
	// single user-owned node is converted to tagged in place (handled by the
	// caller). More than one user-owned node is ambiguous - we cannot know
	// which to convert - so reject rather than convert an arbitrary one and
	// orphan the rest.
	if pak.IsTagged() {
		if hasTagged {
			return tagged, true, nil
		}

		var userOwned types.NodeView

		count := 0

		for uid, node := range all {
			if uid != 0 && !node.IsTagged() {
				userOwned = node
				count++
			}
		}

		switch count {
		case 0:
			return types.NodeView{}, false, nil
		case 1:
			return userOwned, true, nil
		default:
			return types.NodeView{}, false, ErrAmbiguousNodeOwnership
		}
	}

	if pak.User != nil {
		node, ok := all[types.UserID(pak.User.ID)]
		if !ok {
			// The machine's tagged node, when the key speaks for it.
			node, ok = tagged, hasTagged && pak.CanReauthenticate(tagged)
		}

		return node, ok, nil
	}

	// The key is gone, so only a restart, handled above, can have a node.
	return types.NodeView{}, false, nil
}

// restartingNode is the node of machineKey that nodeKey is the current key of.
// The two keys prove which node the client is, whatever auth key it sends.
func (s *State) restartingNode(
	machineKey key.MachinePublic,
	nodeKey key.NodePublic,
) (types.NodeView, bool) {
	node, ok := s.nodeStore.GetNodeByNodeKey(nodeKey)
	if !ok || node.MachineKey() != machineKey {
		return types.NodeView{}, false
	}

	return node, true
}

// LoginNode returns the node that a login by userID on machineKey
// re-authenticates. False means the login adds a new device.
func (s *State) LoginNode(
	regData *types.RegistrationData,
	userID types.UserID,
) (types.NodeView, bool) {
	return loginNode(
		s.nodeStore.GetNodesByMachineKeyAllUsers(regData.MachineKey),
		s.nodeStore.GetTaggedNodesByMachineKey(regData.MachineKey),
		userID,
		regData.NodeKey,
		regData.OldNodeKey,
	)
}

// loginNode picks, from a machine's nodes, the one a login by userID
// re-authenticates: the user's own node, else the machine's tagged node when
// the user can claim it. A tagged node that joined by login records no former
// owner, so any login re-authenticates it, as before; the tags the login asks
// for decide whether it stays tagged. Otherwise another user's login on a
// tagged machine adds a device for that user beside it, as on Tailscale SaaS.
func loginNode(
	all map[types.UserID]types.NodeView,
	tagged []types.NodeView,
	userID types.UserID,
	presented ...key.NodePublic,
) (types.NodeView, bool) {
	if node, ok := all[userID]; ok {
		return node, true
	}

	if node, ok := machineTaggedNode(
		tagged,
		presented...); ok &&
		canClaimTaggedNode(node, userID) {
		return node, true
	}

	return types.NodeView{}, false
}

// machineTaggedNode picks, from a machine's tagged nodes, the one a client
// is: the node holding a key it presents, as node keys identify a node, or
// the machine's only tagged node. Several, none of them presented, name no
// node.
func machineTaggedNode(
	tagged []types.NodeView,
	presented ...key.NodePublic,
) (types.NodeView, bool) {
	for _, n := range tagged {
		for _, k := range presented {
			if !k.IsZero() && n.NodeKey() == k {
				return n, true
			}
		}
	}

	if len(tagged) == 1 {
		return tagged[0], true
	}

	return types.NodeView{}, false
}

func isOtherUserOwnedNode(node types.NodeView, ownerID, userID types.UserID) bool {
	return ownerID != 0 && ownerID != userID && !node.IsTagged()
}

func canClaimTaggedNode(node types.NodeView, userID types.UserID) bool {
	return node.IsTagged() &&
		(node.ClaimableBy(userID) || node.RegisterMethod() != util.RegisterMethodAuthKey)
}

// pakReregister reports whether re-registering n with pak at now logs it in
// (true) or only wakes it (false). As on Tailscale SaaS, the machine and node
// keys prove a node's identity and a pre-auth key only authorises a new node
// key. Under its own, unexpired node key the node only wakes, whatever key it
// sends: tsnet programs, containerboot and a --config auth key send theirs on
// every start, and it may be spent, expired, revoked, another node's or carry
// other tags. That key is not judged, not spent and changes nothing (see
// reregisterNodeWithPAK). A new node key needs a valid key that speaks for
// the node; an expired node is asked for one first.
//
// It is a pure function of the node so the NodeStore writer can decide again
// on the node it actually replaces.
func pakReregister(
	n types.NodeView,
	pak *types.PreAuthKey,
	nodeKey key.NodePublic,
	now time.Time,
) (bool, error) {
	if n.NodeKey() == nodeKey {
		if n.IsExpiredAt(now) {
			return false, ErrNodeKeyExpired
		}

		return false, nil
	}

	err := pak.ValidAt(now)
	if err != nil {
		return false, err
	}

	if !pak.CanReauthenticate(n) {
		return false, types.PAKError("authkey cannot re-authenticate this node")
	}

	return true, nil
}

// requestedTagsForPreAuthKey returns an authorised replacement set, or nil
// when the key's tags should be kept.
// Advertising a subset of the key's tags is redundant, not an escalation,
// and the tailscale client's OAuth authkey flow always does it. Other
// requested tags replace the key's when a tagged key's tags own each one,
// or a user's key's user owns it directly, as on Tailscale SaaS; otherwise
// they are refused, ahead of the key's own error, so new nodes and
// re-registrations are held to the same rule.
func (s *State) requestedTagsForPreAuthKey(
	hostinfo *tailcfg.Hostinfo,
	pak *types.PreAuthKey,
) ([]string, error) {
	if !requestsTagsOutsideKey(hostinfo, pak.Tags) {
		return nil, nil
	}

	var refused []string

	for _, tag := range hostinfo.RequestTags {
		if !s.preAuthKeyCanOwnTag(pak, tag) {
			refused = append(refused, tag)
		}
	}

	if len(refused) > 0 {
		return nil, fmt.Errorf(
			"%w %v are invalid or not permitted",
			ErrRequestedTagsInvalidOrNotPermitted,
			refused,
		)
	}

	// Sort a copy: RequestTags is the node's reported Hostinfo.
	return slices.Compact(slices.Sorted(slices.Values(hostinfo.RequestTags))), nil
}

func requestsTagsOutsideKey(hostinfo *tailcfg.Hostinfo, keyTags []string) bool {
	return hostinfo != nil &&
		slices.ContainsFunc(hostinfo.RequestTags, func(tag string) bool {
			return !slices.Contains(keyTags, tag)
		})
}

func (s *State) preAuthKeyCanOwnTag(pak *types.PreAuthKey, tag string) bool {
	return s.polMan.TagOwnedByTags(tag, pak.Tags) ||
		(!pak.IsTagged() && pak.User != nil && s.polMan.UserCanHaveTag(pak.User.View(), tag))
}

func requestedTagsErrorTakesPrecedence(tagsErr, keyErr error, reauth bool) bool {
	return tagsErr != nil && !errors.Is(keyErr, ErrNodeKeyExpired) &&
		(reauth || keyErr != nil)
}

// HandleNodeFromPreAuthKey registers or wakes the node of an auth key login.
// It returns the login's change, then that of the nodes it parted, if any.
func (s *State) HandleNodeFromPreAuthKey(
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (types.NodeView, []change.Change, error) {
	var parted change.Change

	nv, c, err := s.handleNodeFromPreAuthKey(regReq, machineKey, &parted)

	return nv, nonEmpty(c, parted), err
}

// nonEmpty returns the changes of cs that are not empty.
func nonEmpty(cs ...change.Change) []change.Change {
	return slices.DeleteFunc(cs, change.Change.IsEmpty)
}

// handleNodeFromPreAuthKey is [State.HandleNodeFromPreAuthKey] with the
// change of the nodes it parted stored in parted.
//
//nolint:gocyclo // one decision table, split it and its order hides
func (s *State) handleNodeFromPreAuthKey(
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
	parted *change.Change,
) (types.NodeView, change.Change, error) {
	// Serialise registration for this machine so concurrent restarts resolve
	// to a single node rather than racing the find-then-create section.
	defer s.lockRegistration(machineKey)()

	waited := s.deviceWaits(machineKey)

	// The tags a node asks for are checked against the policy, and written,
	// under the lock of every policy write.
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	// Before the key is read: a user deleted meanwhile has taken it along.
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	// Read before any NodeStore write below; see updatePolicyManagerNodes.
	genBefore := s.polMan.NodesGeneration()

	pak, err := s.GetPreAuthKey(regReq.Auth.AuthKey)
	if err == nil && shouldConsumePreAuthKey(pak) {
		mu := &s.singleUseKeyLocks[pak.ID%uint64(len(s.singleUseKeyLocks))]
		mu.Lock()
		defer mu.Unlock()

		// A different machine may have consumed the key while we waited.
		pak, err = s.GetPreAuthKeyByID(pak.ID)
	}

	// Only of a key that is not there: another error says nothing of the key.
	gone := errors.Is(err, hsdb.ErrPreAuthKeyFailedToParse) ||
		errors.Is(err, gorm.ErrRecordNotFound)
	if err != nil && !gone {
		return types.NodeView{}, s.policyChangeSince(genBefore), err
	}

	if gone {
		_, restarts := s.restartingNode(machineKey, regReq.NodeKey)
		if !restarts {
			return types.NodeView{}, s.policyChangeSince(genBefore), err
		}

		// A node that restarts needs no key, so one deleted since, as with
		// its user, does not stop it. This one is nobody's and logs nothing in.
		pak = &types.PreAuthKey{Reusable: true, Revoked: &time.Time{}}
	}

	// The node can go away or change its node key meanwhile, so that this is a
	// login. The key above is refused then, and the client is told of its own.
	keyErr := err
	told := func(err error) error {
		_, refused := errors.AsType[types.PAKError](err)
		if gone && (refused || errors.Is(err, ErrRequestedTagsInvalidOrNotPermitted)) {
			return keyErr
		}

		return err
	}

	requestedTags, tagsErr := s.requestedTagsForPreAuthKey(regReq.Hostinfo, pak)

	existingNodeSameUser, existsSameUser, err := s.findExistingNodeForPAK(
		machineKey,
		pak,
		regReq.NodeKey,
		regReq.OldNodeKey,
	)
	if err != nil {
		return types.NodeView{}, s.policyChangeSince(genBefore), err
	}

	// This decision is only an early reject that keeps a key error ahead of
	// ErrNodeKeyInUse. An in-place re-registration decides again in the
	// NodeStore writer, on the node it replaces; see reregisterNodeWithPAK.
	reauth := true
	if existsSameUser {
		reauth, err = pakReregister(existingNodeSameUser, pak, regReq.NodeKey, time.Now())
	} else {
		err = pak.Validate()
	}

	// As on Tailscale SaaS, a key is refused once one of its tags leaves the
	// policy; it stays valid, and the nodes that hold the tag keep it. A
	// wake-up does not use the key.
	if tag, undefined := s.polMan.UndefinedTag(
		pak.Tags,
	); err == nil && reauth &&
		undefined {
		err = types.PAKError("key tagged with non-existent tag: " + tag)
	}

	// A wake-up writes no tags, so the tags it asks for are not refused.
	if requestedTagsErrorTakesPrecedence(tagsErr, err, reauth) {
		return types.NodeView{}, s.policyChangeSince(genBefore), told(tagsErr)
	}

	if err != nil {
		return types.NodeView{}, s.policyChangeSince(genBefore), told(err)
	}

	// Preserve the raw hostname as reported by the client. Sanitisation
	// for the DNS label lives on node.GivenName, not on node.Hostname;
	// see HOSTNAME.md.
	var hostname string
	if regReq.Hostinfo != nil {
		hostname = regReq.Hostinfo.Hostname
	}

	// Ensure we have valid hostinfo
	validHostinfo := cmp.Or(regReq.Hostinfo.Clone(), &tailcfg.Hostinfo{})

	log.Debug().
		Caller().
		Str(zf.NodeName, hostname).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, regReq.NodeKey.ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Registering node with pre-auth key")

	var (
		finalNode types.NodeView
		changed   relogin
	)

	var before types.NodeView

	// A restart preserves the node's identity even when the auth key belongs
	// to a user who owns another node on this machine.
	if existsSameUser && existingNodeSameUser.Valid() {
		finalNode, before, err = s.reregisterNodeWithPAK(
			existingNodeSameUser,
			pak,
			requestedTags,
			regReq,
			machineKey,
			hostname,
			validHostinfo,
			parted,
		)
		if err != nil {
			return types.NodeView{}, s.policyChangeSince(genBefore), told(err)
		}

		changed = reloginChanged(before, finalNode, time.Now())
	} else {
		// Node does not exist for this user with this machine key.
		// For a user-owned key, check whether the machine key is already held
		// by a node belonging to a different user (tags-only keys skip this;
		// tagged nodes have no owning user). Any such node yields the same
		// outcome - create a new node for the new user, do not transfer - so a
		// single representative is enough.
		var differentUserNode types.NodeView

		belongsToDifferentUser := false

		if pak.User != nil {
			for uid, node := range s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey) {
				if isOtherUserOwnedNode(node, uid, types.UserID(pak.User.ID)) {
					differentUserNode = node
					belongsToDifferentUser = true
				}
			}
		}

		if belongsToDifferentUser {
			// Node exists but belongs to a different user.
			// Create a new node for the new user (do not transfer).
			oldUser := differentUserNode.User()

			oldUserName := ""
			if oldUser.Valid() {
				oldUserName = oldUser.Name()
			}

			log.Info().
				Caller().
				Str(zf.ExistingNodeName, differentUserNode.Hostname()).
				Uint64(zf.ExistingNodeID, differentUserNode.ID().Uint64()).
				Str(zf.MachineKey, machineKey.ShortString()).
				Str(zf.OldUser, oldUserName).
				Str(zf.NewUser, pak.Username()).
				Msg("Creating new node for different user (same machine key exists for another user)")
		}

		// This is a new node - create it
		// For user-owned keys: create for the user
		// For tags-only keys: create as tagged node (createAndSaveNewNode handles this via PreAuthKey)

		// Create and save new node
		// Note: For tags-only keys, User is empty but createAndSaveNewNode uses PreAuthKey for ownership
		var pakUser types.User
		if pak.User != nil {
			pakUser = *pak.User
		}

		// Only pass the client-requested expiry when it is actually set.
		// A pointer to a zero time.Time gets persisted as "0001-01-01 00:00:00"
		// rather than NULL, which breaks downstream consumers that distinguish
		// "no expiry" from "expires at year 1".
		var reqExpiry *time.Time
		if !regReq.Expiry.IsZero() {
			reqExpiry = &regReq.Expiry
		}

		var err error

		finalNode, err = s.createAndSaveNewNode(newNodeParams{
			User:                   pakUser,
			MachineKey:             machineKey,
			NodeKey:                regReq.NodeKey,
			DiscoKey:               key.DiscoPublic{}, // DiscoKey not available in RegisterRequest
			Hostname:               hostname,
			Hostinfo:               validHostinfo,
			Endpoints:              nil, // Endpoints not available in RegisterRequest
			Expiry:                 reqExpiry,
			RegisterMethod:         util.RegisterMethodAuthKey,
			PreAuthKey:             pak,
			Tags:                   requestedTags,
			ExistingNodeForNetinfo: differentUserNode,
			Parted:                 parted,
		})
		if err != nil {
			c := s.policyChangeSince(genBefore)
			if finalNode.Valid() {
				c = nodeWriteFailed(finalNode.ID(), c)
			}

			return finalNode, c, fmt.Errorf("creating new node: %w", err)
		}
	}

	// Update policy managers
	usersChange, err := s.updatePolicyManagerUsers()
	if err != nil {
		return finalNode, change.NodeAdded(finalNode.ID()).
				Merge(s.policyChangeSince(genBefore)),
			fmt.Errorf(
				"updating policy manager users: %w",
				err,
			)
	}

	nodesChange, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		return finalNode, change.NodeAdded(finalNode.ID()).
				Merge(nodesChange),
			fmt.Errorf(
				"updating policy manager nodes: %w",
				err,
			)
	}

	policyChanged := !usersChange.IsEmpty() || !nodesChange.IsEmpty()

	c := reauthChange(finalNode, changed, policyChanged)
	if waited && !s.deviceWaits(machineKey) {
		c = change.FullUpdate()
	}

	return s.approveRoutesAfterRegistration(before, finalNode, c)
}

// approveRoutesAfterRegistration runs route auto-approval after a
// registration whose NodeStore writer replaced before with node, merging its
// change into c. As on Tailscale SaaS it runs for a new node, a new node key
// or a change to the announced routes; a login that changes neither approves
// nothing. before is what the writer replaced, not the caller's lookup, so an
// announcement and an admin revoke landing in between do not count as a
// change. It waits for the registration: the policy manager must know the
// node's owner first.
func (s *State) approveRoutesAfterRegistration(
	before, node types.NodeView,
	c change.Change,
) (types.NodeView, change.Change, error) {
	if registrationPreservesRouteInputs(before, node) {
		return node, c, nil
	}

	routesChange, err := s.AutoApproveRoutes(node)
	c = c.Merge(routesChange)

	if err != nil {
		return node, c, fmt.Errorf("auto approving routes: %w", err)
	}

	return node, c, nil
}

func registrationPreservesRouteInputs(before, node types.NodeView) bool {
	return before.Valid() && before.NodeKey() == node.NodeKey() &&
		slices.Equal(
			sortedPrefixes(before.AnnouncedRoutes()),
			sortedPrefixes(node.AnnouncedRoutes()),
		)
}

func preAuthKeyClaimsTaggedNode(
	node *types.Node,
	pak *types.PreAuthKey,
	requestedTags []string,
	previousNodeKey key.NodePublic,
) bool {
	return requestedTags == nil && node.IsTagged() && !pak.IsTagged() &&
		previousNodeKey != node.NodeKey
}

func shouldConsumePreAuthKey(pak *types.PreAuthKey) bool {
	return !pak.Reusable && !pak.Used
}

// reregisterNodeWithPAK updates an existing node in place for a pre-auth key
// re-registration: the database first, then the NodeStore.
//
// The caller's lookup view goes stale before the write: an admin or logout
// expiry, a node key reconcile, a retag or a deletion can land in between, and
// the key or the node can expire. So the write decides whether the key must be
// valid on the node as it reads it under persistMu, at its own clock, and
// leaves the node untouched when it is not. existingNodeSameUser is used only
// for its ID and for logging. It also returns the node the publish replaced.
func (s *State) reregisterNodeWithPAK(
	existingNodeSameUser types.NodeView,
	pak *types.PreAuthKey,
	requestedTags []string,
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
	hostname string,
	validHostinfo *tailcfg.Hostinfo,
	partedChange *change.Change,
) (types.NodeView, types.NodeView, error) {
	log.Trace().
		Caller().
		Str(zf.NodeName, existingNodeSameUser.Hostname()).
		Uint64(zf.NodeID, existingNodeSameUser.ID().Uint64()).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, existingNodeSameUser.NodeKey().ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Node re-registering with existing machine key and user, updating in place")

	// Re-registration rotates the NodeKey to the client-supplied value.
	// Enforce the same 1:1 NodeKey<->MachineKey binding the auth path
	// (applyAuthNodeUpdate) and poll-time validation enforce: a NodeKey
	// already bound to a different machine must not be claimed here, or a
	// re-registering node could rotate its key to a victim's and poison the
	// NodeStore NodeKey index, denying the victim service.
	if existing, ok := s.nodeStore.GetNodeByNodeKey(regReq.NodeKey); ok &&
		existing.MachineKey() != machineKey {
		return types.NodeView{}, types.NodeView{}, ErrNodeKeyInUse
	}

	var (
		reauth  bool
		authErr error
		// written is the node the publish takes, so the claim can give its
		// key the first use it stored.
		written *types.Node
	)

	// The database first, then the NodeStore: a key the claim refuses must
	// never reach a peer, nor the row through another persist.
	var (
		siblings []types.NodeID
		parted   map[types.NodeID]key.NodePublic
	)

	before, updatedNodeView, err := s.persistThenPublish(
		existingNodeSameUser.ID(),
		func(node *types.Node) error {
			written = node

			// One clock read, so the whole mutation is decided at one instant.
			now := time.Now()

			prior := node.Clone()

			reauth, authErr = pakReregister(node.View(), pak, regReq.NodeKey, now)
			if authErr != nil {
				log.Debug().
					Caller().
					Uint64(zf.NodeID, existingNodeSameUser.ID().Uint64()).
					Str(zf.MachineKey, machineKey.ShortString()).
					Uint64(zf.AuthKeyID, pak.ID).
					Err(authErr).
					Msg("Re-registration needs a valid auth key when it applies, rejecting")

				return authErr
			}

			setHostname(node, hostname)

			// TODO(kradalby): We should ensure we use the same hostinfo and node merge semantics
			// when a node re-registers as we do when it sends a map request (UpdateNodeFromMapRequest).

			// Preserve NetInfo from existing node when re-registering
			node.Hostinfo = validHostinfo
			node.Hostinfo.NetInfo = preserveNetInfo(prior.View(), prior.ID, validHostinfo)

			// Preserve online state during re-registration so a live node does
			// not appear offline before the client restarts its map stream.
			node.LastSeen = new(now)

			if !reauth {
				return nil
			}

			node.NodeKey = regReq.NodeKey

			node.RegisterMethod = util.RegisterMethodAuthKey

			// Tags from a PreAuthKey are applied on initial registration and
			// re-applied when a login with a new node key (--force-reauth)
			// presents a *different* key: re-keying is Tailscale's documented way
			// to change an auth-key device's tags, replacing its existing ones.
			// Logging in with the SAME key again preserves the node's current
			// tags and any admin override. A tagged key presented for a
			// user-owned node also converts it, dropping user ownership.
			// See https://tailscale.com/kb/1068/tags#apply-a-tag-to-a-device-with-the-cli.
			//
			// node.AuthKeyID still holds the prior key's ID here (it is reassigned
			// below), and SetNodeTags leaves AuthKeyID intact, so an admin retag
			// cannot masquerade as a new key.
			//
			// Tags the login was allowed to request replace the node's instead.
			tags := pak.Tags
			retag := pak.ConvertsNodeToTagged(node.View()) || pak.RetagsNode(node.View())

			if requestedTags != nil {
				tags, retag = requestedTags, !slices.Equal(node.Tags, requestedTags)
			}

			// Read before the switch below can hide it.
			wasExpired := node.IsExpiredAt(now)
			becameTagged := retag && !node.IsTagged()
			claimedWithoutExpiry := false

			if retag {
				node.Tags = tags
				node.UserID = nil
				node.User = nil
			} else if preAuthKeyClaimsTaggedNode(node, pak, requestedTags, prior.NodeKey) {
				// A user key that speaks for a tagged node, with a new node key,
				// takes it back as that user's device, as on Tailscale SaaS. A
				// relogin under the same node key keeps it tagged. As at a login
				// that untags it, the claimed device is not ephemeral. Its key
				// expiry stays as it was, off for a tagged node (tag-claim).
				node.Tags = nil
				node.UserID = &pak.User.ID
				node.User = pak.User
				node.Ephemeral = false
				claimedWithoutExpiry = prior.KeyExpiryDisabled
			}

			// A login that tags the node, or with a tagged key, turns key expiry
			// off, as on Tailscale SaaS; an admin may turn it on again.
			if node.IsTagged() && (becameTagged || len(pak.Tags) > 0) {
				node.KeyExpiryDisabled = true
			}

			node.AuthKey = pak.AsCredential()
			node.AuthKeyID = &pak.ID

			// The node is the key's user's now, as Tailscale's device user
			// follows the login that keeps the device (tag-claim): see
			// createAndSaveNewNode.
			node.CreatedByUserID = keyUser(pak)

			// If this registration will consume a single-use key (the tx below
			// calls UsePreAuthKey under the same condition), reflect that in the
			// cached AuthKey so the NodeStore copy matches the database.
			if shouldConsumePreAuthKey(pak) {
				node.AuthKey.Used = true
			}

			s.setReloginExpiry(
				node,
				prior.NodeKey,
				regReq.Expiry,
				now,
				claimedWithoutExpiry,
				becameTagged,
				wasExpired,
			)

			// Route approvals stay on an owner change, as on Tailscale SaaS;
			// autoApprovers only add.
			return nil
		},
		func(*types.Node) []string {
			// Only re-authentication writes a newly loaded key's reference, and
			// the creator it sets. A wake-up keeps the prior key, which may have
			// been deleted (#2862).
			if reauth {
				return append(
					slices.Clone(nodeUpdateColumns),
					"NodeKey",
					"AuthKeyID",
					"CreatedByUserID",
				)
			}

			return nodeUpdateColumns
		},
		func(tx *gorm.DB, node *types.Node) error {
			// Only mark the key used on the *first* registration. On
			// re-registration the same key is already used and the
			// atomic compare-and-set in [hsdb.ClaimPreAuthKey] would otherwise
			// reject it as "authkey already used", locking out containers
			// that restart with the same one-shot key. A revoke since the
			// check holds either way.
			if reauth {
				err := hsdb.ClaimPreAuthKey(tx, pak, shouldConsumePreAuthKey(pak))
				if err != nil {
					return fmt.Errorf("using pre auth key: %w", err)
				}

				parted, err = hsdb.PartNodeKey(
					tx,
					node.NodeKey,
					node.ID,
					node.MachineKey,
					s.nodesOnKey(node.NodeKey, node.MachineKey),
					false,
				)
				if err != nil {
					return err
				}

				// The mutation copied the key before the claim stored its first use.
				if written.AuthKey != nil {
					written.AuthKey.FirstUsed = pak.FirstUsed
				}

				// As on Tailscale SaaS, a new login with a pre-approved key
				// approves the device again. A restart with the same node key
				// is not a login and keeps the decision.
				if pak.Preapproved {
					var err error

					siblings, err = s.admit(tx, node, true)

					return err
				}
			}

			return nil
		},
	)
	s.publishAdmitted(siblings, err)

	if err == nil {
		setParted(partedChange, s.publishParted(machineKey, parted))
	}

	if authErr != nil || errors.Is(err, ErrNodeNotInNodeStore) {
		return types.NodeView{}, types.NodeView{}, err
	}

	if err != nil {
		return types.NodeView{}, types.NodeView{}, fmt.Errorf(
			"writing node to database: %w",
			err,
		)
	}

	log.Trace().
		Caller().
		Str(zf.NodeName, updatedNodeView.Hostname()).
		Uint64(zf.NodeID, updatedNodeView.ID().Uint64()).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, updatedNodeView.NodeKey().ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Node re-authorized")

	return updatedNodeView, before, nil
}

// setReloginExpiry sets the expiry of node at an auth key relogin, read
// at now; priorKey is the node key it had before.
func (s *State) setReloginExpiry(
	node *types.Node,
	priorKey key.NodePublic,
	asked time.Time,
	now time.Time,
	claimedWithoutExpiry, becameTagged, wasExpired bool,
) {
	// User-owned nodes update expiry from the client request,
	// falling back to the configured default if the client
	// did not request a specific expiry. If neither is set,
	// clear the expiry so the database holds NULL instead of
	// a pointer to zero time.
	switch {
	case claimedWithoutExpiry:
		// Tailscale leaves a device taken back with key expiry off no
		// expiry time (tag-claim). A tagged node that stays tagged keeps
		// a stored time, which an admin may have set.
		node.Expiry = nil
	case node.IsTagged() && !becameTagged && !wasExpired:
		// A tagged node keeps its expiry: a future administrative one has
		// not taken effect. A valid key renews a past one below.
	case !node.IsTagged() && priorKey == node.NodeKey:
		// A node that keeps its node key keeps its expiry, as on Tailscale
		// SaaS: renewal comes with a new node key.
	case !asked.IsZero():
		node.Expiry = &asked
	case s.cfg.Node.Expiry > 0:
		exp := now.Add(s.cfg.Node.Expiry)
		node.Expiry = &exp
	default:
		node.Expiry = nil
	}
}

// registrationOwnershipStillMatches says whether node and written have one
// owner: the tags and the user ID, not the user's profile, which a refresh
// changes under the same owner.
func registrationOwnershipStillMatches(node, written *types.Node) bool {
	return slices.Equal(node.Tags, written.Tags) &&
		reflect.DeepEqual(node.UserID, written.UserID)
}

// relogin is what a same-user relogin changed that its peers read.
type relogin int

const (
	// reloginWhole: something [change.NodeKeyRotated] cannot patch.
	reloginWhole relogin = iota
	// reloginKeys: only what [change.NodeKeyRotated] patches.
	reloginKeys
	// reloginNone: nothing, as when a client logs in again on its node key;
	// Tailscale SaaS sends its peers nothing then.
	reloginNone
)

// reauthChange returns the [change.Change] to broadcast after an authentication
// that updated or created a node; r is [reloginWhole] for any but a same-user
// relogin.
//
// A keys-only relogin is sent as the minimal peer patch
// [change.NodeKeyRotated]. Anything else is a whole-node add, and a policy
// change forces a full recompute.
func reauthChange(node types.NodeView, r relogin, policyChanged bool) change.Change {
	switch {
	case policyChanged:
		return change.PolicyChange()
	case r == reloginNone:
		return change.Change{}
	case r == reloginKeys:
		return change.NodeKeyRotated(node)
	default:
		return change.NodeAdded(node.ID())
	}
}

// reloginChanged compares what peers read before and after a relogin.
// [tailcfg.PeerChange] carries neither [tailcfg.Node.Expired] nor Hostinfo:
// peers left holding an expired node drop its WireGuard handshakes, and the
// relogin stored the Hostinfo, so no later MapRequest shows the change. It
// cannot remove a key expiry either, as it omits a zero one, and peers would
// cut the node off when the old one passes.
func reloginChanged(before, after types.NodeView, now time.Time) relogin {
	expiry := func(n types.NodeView) time.Time {
		e, _ := n.KeyExpiry()

		return e
	}

	// What a peer patch cannot carry.
	expiredChanged := before.IsExpiredAt(now) != after.IsExpiredAt(now)
	hostinfoChanged := !peerHostinfoEqual(before.Hostinfo(), after.Hostinfo())
	_, hadExpiry := before.KeyExpiry()
	_, hasExpiry := after.KeyExpiry()
	expiryRemoved := hadExpiry && !hasExpiry

	// What a peer patch carries.
	keysSame := before.NodeKey() == after.NodeKey() &&
		before.DiscoKey() == after.DiscoKey()
	expirySame := expiry(before).Equal(expiry(after))
	endpointsSame := views.SliceEqual(before.Endpoints(), after.Endpoints())

	switch {
	case expiredChanged || hostinfoChanged || expiryRemoved:
		return reloginWhole
	case keysSame && expirySame && endpointsSame:
		return reloginNone
	default:
		return reloginKeys
	}
}

// CatchUpPolicyUsers hands the policy manager the users again after a
// refresh failed, so a committed user write does not wait for the next one to
// take effect. It returns what to send, empty when nothing was stale.
func (s *State) CatchUpPolicyUsers() change.Change {
	if !s.policyUsersStale.Load() {
		return change.Change{}
	}

	c, err := s.updatePolicyManagerUsers()
	if err != nil {
		log.Error().Err(err).Msg("updating the policy users after a failed refresh")
	}

	return c
}

// updatePolicyManagerUsers pushes the current user list into the policy
// manager, rebuilds peer adjacency when user identity changed, and returns
// a PolicyChange when clients need a refresh.
func (s *State) updatePolicyManagerUsers() (change.Change, error) {
	s.policyUsersMu.Lock()
	defer s.policyUsersMu.Unlock()

	users, err := s.ListAllUsers()
	if err != nil {
		s.policyUsersStale.Store(true)

		return change.Change{}, fmt.Errorf("listing users for policy update: %w", err)
	}

	log.Debug().
		Caller().
		Int("user.count", len(users)).
		Msg("policy manager user update initiated because user list modification detected")

	changed, peerMapChanged, err := s.polMan.SetUsers(users)
	if err != nil {
		s.policyUsersStale.Store(true)

		return change.Change{}, fmt.Errorf("updating policy manager users: %w", err)
	}

	// What an earlier failed refresh missed is not known: recompute all.
	changed = s.policyUsersStale.Swap(false) || changed

	log.Debug().
		Caller().
		Bool("policy.changed", changed).
		Msg("policy manager user update completed because SetUsers operation finished")

	key := usersKey(users)
	usersChanged := key != s.policyUsers
	s.policyUsers = key

	if usersChanged && s.PolicySourceError() != nil && s.policySourceRetry.Load() {
		select {
		case s.policyFileRetry <- struct{}{}:
		default:
		}
	}

	if peerMapChanged {
		// User-driven matcher state changed: rebuild candidate adjacency
		// so peer visibility reflects the new policy. Without this, the
		// cached peersByNode stays stale until the next node write.
		s.nodeStore.RebuildPeerMaps()
	}

	if changed {
		return change.PolicyChange(), nil
	}

	return change.Change{}, nil
}

// SetAuthEvictionHookForTesting runs fn in the auth cache's eviction
// callback, after the cache let the entry go and before the timeout is
// recorded on the request, so a test can hold the time in between; nil
// removes it.
func (s *State) SetAuthEvictionHookForTesting(fn func()) {
	if fn == nil {
		s.authEvicted.Store(nil)

		return
	}

	s.authEvicted.Store(&fn)
}

// SetAuthRequestClaimedHookForTesting runs fn in
// [State.HandleNodeFromAuthPath] right after it claimed its request; nil
// removes it.
func (s *State) SetAuthRequestClaimedHookForTesting(fn func()) {
	s.authRequestClaimed = fn
}

// SetNodeInsertedHookForTesting runs fn after each new node's row commits
// and before the node enters the NodeStore; nil removes it.
func (s *State) SetNodeInsertedHookForTesting(fn func()) {
	s.nodeInserted = fn
}

// UpdatePolicyManagerUsersForTest updates the policy manager's user cache.
// This is exposed for testing purposes to sync the policy manager after
// creating test users via CreateUserForTest().
func (s *State) UpdatePolicyManagerUsersForTest() error {
	_, err := s.updatePolicyManagerUsers()
	return err
}

// DrainSelfRefreshes returns a [change.SelfUpdate] for every node whose own
// entry or DNS config changed since the last call: its policy CapMap, from
// any policy, user or node update, or its NextDNS device metadata. Drained
// where changes are dispatched, so no path has to return the refresh itself.
func (s *State) DrainSelfRefreshes() []change.Change {
	ids := s.polMan.NodesWithChangedCapMap()

	s.selfRefreshMu.Lock()
	ids = append(ids, s.selfRefresh...)
	s.selfRefresh = nil
	s.selfRefreshMu.Unlock()

	slices.Sort(ids)
	ids = slices.Compact(ids)

	cs := make([]change.Change, 0, len(ids))
	for _, id := range ids {
		cs = append(cs, change.SelfUpdate(id))
	}

	return cs
}

// updatePolicyManagerNodes refreshes the policy manager with current node
// data and returns a PolicyChange when a node write since genBefore moved
// the policy. genBefore is [policy.PolicyManager.NodesGeneration] read
// before the caller's NodeStore write: the writer's [policyPeersFunc]
// usually applies the change, so the SetNodes here alone would miss it.
// On error the change is still returned; see [State.policyChangeSince].
// TODO(kradalby): This is a temporary stepping stone, ultimately we should
// have the list already available so it could go much quicker. Alternatively
// the policy manager could have a remove or add list for nodes.
func (s *State) updatePolicyManagerNodes(genBefore uint64) (change.Change, error) {
	// A move since genBefore is the writer applying this write's nodes or a
	// later batch's, which it hands the policy manager before publishing.
	// The published snapshot read here can then be older, and SetNodes with
	// it would recompile the policy back. What is left to do here is retry a
	// recompile the writer failed, which leaves the generation where it was.
	if s.polMan.NodesGeneration() != genBefore {
		return change.PolicyChange(), nil
	}

	nodes := s.ListNodes()

	changed, err := s.polMan.SetNodes(nodes)
	if err != nil {
		return s.policyChangeSince(
				genBefore,
			), fmt.Errorf(
				"updating policy manager nodes: %w",
				err,
			)
	}

	if changed {
		// The writer refreshes the policy before every relation build, so
		// a change here means this snapshot raced another writer and moved
		// the policy manager away from what adjacency was built with.
		s.nodeStore.RebuildPeerMaps()
	}

	return s.policyChangeSince(genBefore), nil
}

// nodeWriteFailed is the change a write returns with its error once its
// NodeStore write happened: the node's new state is live, so it goes out
// to the node itself and its peers even when the policy did not move.
func nodeWriteFailed(id types.NodeID, c change.Change) change.Change {
	if c.IsEmpty() {
		return change.NodeAdded(id)
	}

	c.OriginNode = id

	return c
}

// policyChangeSince returns a PolicyChange when a SetNodes since genBefore
// moved the policy. A caller whose NodeStore write already happened returns
// it even alongside an error, and callers publish it before handling the
// error: the writer applied the move to the policy manager, and no later
// caller will see it move again, so dropping it would leave clients on the
// filter and SSH policy the write replaced. Each caller reports its own
// window and never consumes another's, so a concurrent or failing caller
// can only add a report, not take one away.
func (s *State) policyChangeSince(genBefore uint64) change.Change {
	if s.polMan.NodesGeneration() != genBefore {
		return change.PolicyChange()
	}

	return change.Change{}
}

// PingDB checks if the database connection is healthy.
func (s *State) PingDB(ctx context.Context) error {
	return s.db.PingDB(ctx)
}

// setHostname stores a node's hostname, and its name follows, as on SaaS. An
// admin-set name stays: the name only follows while it is still what the old
// hostname gives (possibly with a "-N" collision bump). [NodeStore.UpdateNode]
// bumps a name that collides.
func setHostname(node *types.Node, hostname string) {
	if hostname == node.Hostname {
		return
	}

	autoDerived := isAutoDerivedGivenName(node.GivenName, node.Hostname)

	node.Hostname = hostname
	if autoDerived {
		node.GivenName = dnsname.SanitizeHostname(hostname)
	}
}

// isAutoDerivedGivenName reports whether given matches what
// dnsname.SanitizeHostname(hostname) would produce, optionally with a
// [NodeStore] collision-bump "-N" suffix ([bumpedLabel]). It is used to
// detect whether a GivenName has been admin-renamed (in which case it must
// not be overwritten by client-side hostname changes).
func isAutoDerivedGivenName(given, hostname string) bool {
	base := dnsname.SanitizeHostname(hostname)
	if given == base {
		return true
	}

	_, suffix, ok := strings.CutLast(given, "-")
	if !ok {
		return false
	}

	n, err := strconv.Atoi(suffix)
	if err != nil {
		return false
	}

	if given == bumpedLabel(base, n) {
		return true
	}

	// Keep following labels generated before cut-point hyphens were trimmed.
	suffix = "-" + strconv.Itoa(n)

	return given == base[:min(len(base), util.LabelHostnameLength-len(suffix))]+suffix
}

func dnsMetadataChanged(previous, reported *tailcfg.Hostinfo) bool {
	return reported != nil &&
		(previous == nil || previous.Hostname != reported.Hostname || previous.OS != reported.OS)
}

func hasReportedHostnameChange(hostname string, reported *tailcfg.Hostinfo) bool {
	return reported != nil && reported.Hostname != "" && reported.Hostname != hostname
}

// UpdateNodeFromMapRequest is the sync point where Hostinfo changes,
// endpoint updates, and route advertisements from a [tailcfg.MapRequest]
// land in the [NodeStore]. It produces a [change.Change] summarising
// what actually moved so downstream subsystems (mapper, policy, primary
// routes) can react accordingly.
//
// TODO(kradalby): This is essentially a patch update that could be sent directly to nodes,
// which means we could shortcut the whole change thing if there are no other important updates.
// When a field is added to a MapRequest that is stored on the node, also add
// it to [types.Node.PeerChangeFromMapRequest], [types.Node.ApplyPeerChange],
// the mapRequestDelta classification, and (if the policy reads it)
// [types.NodeView.HasPolicyChange].
//
//nolint:gocyclo // central map-request reconciliation; the sequential branch flow reads clearer as one function than split across helpers
func (s *State) UpdateNodeFromMapRequest(
	id types.NodeID,
	req tailcfg.MapRequest,
) (change.Change, error) {
	log.Trace().
		Caller().
		Uint64(zf.NodeID, id.Uint64()).
		EmbedObject(zlog.MapRequest(&req)).
		Msg("Processing MapRequest for node")

	var (
		delta        mapRequestDelta
		routeChange  bool
		staleNodeKey bool
	)
	// Snapshot the primary assignment so we can tell whether the
	// Hostinfo + auto-approval that follows shifted any prefix.
	prevRoutes := s.nodeStore.PrimaryRoutes()
	genBefore := s.polMan.NodesGeneration()

	// We need to ensure we update the node as it is in the [NodeStore] at
	// the time of the request.
	updatedNode, ok := s.nodeStore.UpdateNode(id, func(currentNode *types.Node) {
		if currentNode.NodeKey != req.NodeKey {
			staleNodeKey = true
			return
		}

		// Capture the raw wire-level peer change. LastSeen is always
		// stamped here, so classification tests must not rely on it.
		delta.peerChange = currentNode.PeerChangeFromMapRequest(req)
		delta.discoKeyChanged = delta.peerChange.DiscoKey != nil

		// Normalize before classifying. A nil req.Hostinfo means the client
		// did not send one (e.g., endpoint-only/lite requests); we must NOT
		// clobber the stored Hostinfo with a shell containing only NetInfo.
		// When Hostinfo is present but NetInfo is omitted (Tailscale >= 1.66
		// sends NetInfo only when it changed), the stored NetInfo is carried
		// over. Every comparison below runs against this normalized value,
		// otherwise an omitted NetInfo reads as a Hostinfo change and turns
		// a routine map request into a whole-peer broadcast.
		var newHostinfo *tailcfg.Hostinfo

		if req.Hostinfo != nil {
			// Copy so the classification never mutates the caller's request.
			hi := *req.Hostinfo
			hi.NetInfo = netInfoFromMapRequest(id, currentNode.Hostinfo, req.Hostinfo)
			newHostinfo = &hi
		}

		// DERP comparison is independent of the rest of Hostinfo:
		// PreferredDERP has its own wire patch representation, and
		// DERP zero on the wire means "unchanged", so a clear-to-zero
		// must be detected here and escalated to a whole-peer update
		// during classification. A request without Hostinfo says nothing
		// about DERP, so it compares equal.
		storedDERP := hostinfoDERP(currentNode.Hostinfo)
		requestedDERP := storedDERP

		if newHostinfo != nil {
			requestedDERP = hostinfoDERP(newHostinfo)
		}

		delta.oldDERP = storedDERP
		delta.newDERP = requestedDERP
		delta.derpChanged = requestedDERP != storedDERP

		// Endpoint broadcast-worthiness is gated separately from storage:
		// the new set is always stored via ApplyPeerChange below, but only
		// newly-added useful (non-STUN) endpoints justify a peer broadcast.
		// STUN-only churn and pure shrinks are suppressed to keep peers'
		// views stable. See endpointBroadcastWorthy.
		delta.endpointBroadcast = delta.peerChange.Endpoints != nil &&
			endpointBroadcastWorthy(
				currentNode.Endpoints,
				req.Endpoints,
				req.EndpointTypes,
			)

		// Routes are policy and election inputs, so they are compared on
		// their own. Any other Hostinfo change is stored, but only fields
		// peers read are worth resending the whole node for.
		delta.routesChanged = newHostinfo != nil &&
			routesChanged(currentNode.View(), newHostinfo)
		delta.hostinfoChanged = newHostinfo != nil &&
			!hostinfoEqual(currentNode.Hostinfo, newHostinfo)
		delta.peerHostinfoChanged = newHostinfo != nil &&
			!peerHostinfoEqual(currentNode.Hostinfo.View(), newHostinfo.View())
		delta.dnsMetadataChanged = dnsMetadataChanged(currentNode.Hostinfo, newHostinfo)
		delta.capVerChanged = currentNode.CapVer != req.Version
		currentNode.CapVer = req.Version

		// A change carrying only an updated LastSeen is not worth a
		// full-row database UPDATE plus the O(n) policy rescan
		// persistNodeAndRefreshPolicy triggers: LastSeen is best-effort and rides
		// along the next substantive write. DERP is called out because
		// peerChangePersistWorthy cannot see a clear-to-zero.
		delta.persistWorthy = peerChangePersistWorthy(delta.peerChange) ||
			delta.hostinfoChanged ||
			delta.derpChanged

		hostinfoToStore := delta.hostinfoChanged || delta.derpChanged

		oldAnnounced := currentNode.AnnouncedRoutes()

		currentNode.ApplyPeerChange(&delta.peerChange)

		if hostinfoToStore {
			// The snapshot outlives the request; deep-copy so its slices and NetInfo are never shared.
			currentNode.Hostinfo = newHostinfo.Clone()
		}

		// Only a real hostname change may re-derive GivenName: it is peer
		// visible, so the whole node is resent and peers learn the name.
		if hasReportedHostnameChange(currentNode.Hostname, newHostinfo) {
			setHostname(currentNode, newHostinfo.Hostname)
		}

		// Approval follows the announced set, only when it changes: any
		// other report would re-grant a route an admin revoked. Deciding in
		// this write keeps one request at one NodeStore write, one peer
		// build and one row update; persisting is already due, as the
		// Hostinfo changed.
		if delta.routesChanged {
			oldApproved := currentNode.ApprovedRoutes
			dropped := dropWithdrawnAutoApprovals(currentNode)
			routeChange = s.approveAnnouncedRoutes(currentNode) || dropped

			log.Debug().
				Caller().
				Uint64(zf.NodeID, id.Uint64()).
				Strs(zf.OldAnnouncedRoutes, util.PrefixesToString(oldAnnounced)).
				Strs(zf.NewAnnouncedRoutes, util.PrefixesToString(currentNode.AnnouncedRoutes())).
				Strs(zf.RoutesApprovedOld, util.PrefixesToString(oldApproved)).
				Strs(zf.RoutesApprovedNew, util.PrefixesToString(currentNode.ApprovedRoutes)).
				Bool(zf.RouteChanged, routeChange).
				Msg("announced routes changed")
		}

		// AllApprovedRoutes is announced ∩ approved; a Hostinfo
		// update that shrinks the announced set can drop the node
		// out of HA candidacy without touching ApprovedRoutes.
		// Clear any stale Unhealthy bit in that case.
		if currentNode.Unhealthy && len(currentNode.AllApprovedRoutes()) == 0 {
			currentNode.Unhealthy = false
		}
	})

	if !ok {
		return change.Change{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	if staleNodeKey {
		return change.Change{}, ErrNodeKeyNotCurrent
	}

	if delta.dnsMetadataChanged {
		s.selfRefreshMu.Lock()
		s.selfRefresh = append(s.selfRefresh, id)
		s.selfRefreshMu.Unlock()
	}

	// SubnetRoutes = announced ∩ approved, so a Hostinfo update can
	// move a primary without ever touching ApprovedRoutes. The pre/post
	// snapshot diff catches that.
	nodeRouteChange := change.Change{}

	if !maps.Equal(prevRoutes, s.nodeStore.PrimaryRoutes()) {
		log.Debug().
			Caller().
			Uint64(zf.NodeID, id.Uint64()).
			Strs(zf.RoutesAnnounced, util.PrefixViewToString(updatedNode.AnnouncedRoutes())).
			Strs(zf.ApprovedRoutes, util.PrefixViewToString(updatedNode.ApprovedRoutes())).
			Strs(zf.AllApprovedRoutes, util.PrefixesToString(updatedNode.AllApprovedRoutes())).
			Msg("primary route assignment shifted after MapRequest")

		nodeRouteChange = change.PolicyChange()
	}

	// A no-op MapRequest (identical re-send / reconnect with matching state)
	// leaves the node untouched, so skip the full-row UPDATE and the O(n)
	// policy SetNodes scan that persistNodeAndRefreshPolicy performs.
	//
	// Otherwise we persist the row directly and refresh the policy manager
	// only when node inputs visible to the policy actually changed
	// (structural Hostinfo or routes), letting updatePolicyManagerNodes
	// decide whether matchers changed.
	policyChange := change.Change{}

	if delta.persistWorthy {
		var err error

		updatedNode, err = s.persistNode(updatedNode)
		if err != nil {
			return nodeWriteFailed(
					id,
					s.policyChangeSince(genBefore).Merge(nodeRouteChange),
				), fmt.Errorf(
					"saving to database: %w",
					err,
				)
		}

		// Only refresh the policy manager when something it depends on
		// might have moved. Endpoint/key/DERP/LastSeen-only updates do not
		// affect policy evaluation and are deliberately skipped here.
		if delta.peerHostinfoChanged || delta.routesChanged || routeChange {
			policyChange, err = s.updatePolicyManagerNodes(genBefore)
			if err != nil {
				return nodeWriteFailed(
						id,
						policyChange.Merge(nodeRouteChange),
					), fmt.Errorf(
						"updating policy manager after node save: %w",
						err,
					)
			}
		}
	}

	if !policyChange.IsEmpty() {
		return policyChange, nil
	}

	if !nodeRouteChange.IsEmpty() {
		return nodeRouteChange, nil
	}

	// Determine the most specific change type from the classified delta.
	// This allows us to send lightweight patch updates instead of full
	// map responses.
	c := buildMapRequestChangeResponse(id, updatedNode, delta)

	// Approval moved no effective route; resend the node so peers hold
	// its current state.
	if routeChange {
		c = c.Merge(change.NodeAdded(id))
	}

	// One trace line per classified request so a "peer cannot reach me"
	// report can be matched to the classification that narrowed it.
	log.Trace().
		Uint64(zf.NodeID, id.Uint64()).
		Str(zf.Type, c.Type()).
		EmbedObject(delta).
		Msg("classified MapRequest")

	return c, nil
}

// endpointBroadcastWorthy reports whether an endpoint-only delta is worth
// fanning out to peers as an incremental PeersChangedPatch. A delta that only
// adds STUN-derived endpoints — or only removes endpoints — is suppressed:
// bare STUN endpoints are unlikely to be open and churn a lot (the client
// re-derives those paths over disco anyway), and a pure shrink is not worth
// telling peers about. Suppressing this churn keeps peers' views stable.
//
// The decision is intentionally conservative: it gates the broadcast only,
// not storage. A suppressed delta is never resent on its own, so suppression
// is only safe once peers already hold an endpoint set to fall back on; the
// first set a node announces is therefore always broadcast.
//
// Limitation: headscale stores bare []netip.AddrPort with no per-endpoint
// type, so we can only classify the *new* request's endpoints (via the
// parallel newTypes slice). We therefore gate on whether any newly-added
// endpoint (present in new, absent from stored) is useful (non-STUN). When
// newTypes is absent or shorter than newEPs (older clients), the unknown
// endpoints are treated as useful, preserving the pre-existing always-broadcast
// behaviour and never hiding a genuinely new endpoint.
func endpointBroadcastWorthy(
	stored, newEPs []netip.AddrPort,
	newTypes []tailcfg.EndpointType,
) bool {
	// Peers hold no endpoints for this node yet, so the first set announced
	// is the only one they would ever get. Type does not matter here.
	if len(stored) == 0 {
		return len(newEPs) > 0
	}

	storedSet := make(map[netip.AddrPort]struct{}, len(stored))
	for _, ep := range stored {
		storedSet[ep] = struct{}{}
	}

	for i, ep := range newEPs {
		if _, ok := storedSet[ep]; ok {
			// Already known to peers; not a newly-added endpoint.
			continue
		}

		// A newly-added endpoint with no type information (older client)
		// is treated as useful so we never hide a genuinely new endpoint.
		t := tailcfg.EndpointUnknownType
		if i < len(newTypes) {
			t = newTypes[i]
		}

		if isUsefulEndpointType(t) {
			return true
		}
	}

	return false
}

// isUsefulEndpointType reports whether an endpoint type is worth eagerly
// broadcasting to peers. STUN-derived endpoints are excluded because they are
// churny and unlikely to be directly reachable; magicsock's disco handles
// establishing those paths.
func isUsefulEndpointType(t tailcfg.EndpointType) bool {
	return t != tailcfg.EndpointSTUN && t != tailcfg.EndpointSTUN4LocalPort
}

// buildMapRequestChangeResponse picks the narrowest broadcast for a processed
// MapRequest delta. Policy and route changes are handled by the caller.
//
// Two wire constraints shape the order: a [tailcfg.PeerChange] omits a zero
// DERPRegion or DiscoKey, which then reads as "unchanged", so clearing either
// cannot ride a patch and needs a whole peer; and a key patch already carries
// endpoints, key expiry, and DERP, so a key change subsumes an endpoint or
// DERP patch in the same request.
// The delta decides which fields to send; their values come from the fresh
// node because concurrent requests may have superseded the captured values.
func buildMapRequestChangeResponse(
	id types.NodeID,
	node types.NodeView,
	delta mapRequestDelta,
) change.Change {
	if delta.peerHostinfoChanged || delta.capVerChanged {
		return change.NodeAdded(id)
	}

	// Peers get an expired node without its endpoints or home DERP region.
	if node.IsExpired() {
		delta.endpointBroadcast, delta.derpChanged = false, false
	}

	var currentDERP tailcfg.DERPRegionID

	if delta.derpChanged {
		if hi := node.Hostinfo(); hi.Valid() && hi.NetInfo().Valid() {
			currentDERP = hi.NetInfo().PreferredDERP()
		}

		if currentDERP == 0 {
			return change.NodeAdded(id)
		}
	}

	if delta.discoKeyChanged {
		if node.DiscoKey().IsZero() {
			return change.NodeAdded(id)
		}

		c := change.NodeKeyRotated(node)
		if delta.derpChanged {
			c.PeerPatches[0].DERPRegion = currentDERP
		}

		return c
	}

	if delta.endpointBroadcast || delta.derpChanged {
		patch := &tailcfg.PeerChange{NodeID: id.NodeID()}

		if delta.endpointBroadcast {
			patch.Endpoints = node.Endpoints().AsSlice()
		}

		if delta.derpChanged {
			patch.DERPRegion = currentDERP
		}

		return change.EndpointOrDERPUpdate(patch)
	}

	return change.Change{}
}

func routesChanged(oldNode types.NodeView, newHI *tailcfg.Hostinfo) bool {
	var oldRoutes []netip.Prefix
	if oldNode.Valid() && oldNode.AsStruct().Hostinfo != nil {
		oldRoutes = oldNode.AsStruct().Hostinfo.RoutableIPs
	}

	newRoutes := slices.Clone(newHI.RoutableIPs)
	if newRoutes == nil {
		newRoutes = []netip.Prefix{}
	}

	slices.SortFunc(oldRoutes, netip.Prefix.Compare)
	slices.SortFunc(newRoutes, netip.Prefix.Compare)

	return !slices.Equal(oldRoutes, newRoutes)
}

// peerChangePersistWorthy reports whether a peer change carries anything that
// warrants a database write. It deliberately ignores LastSeen, which
// [Node.PeerChangeFromMapRequest] always stamps: a keepalive that only bumps
// LastSeen should not trigger a full-row UPDATE and policy rescan.
func peerChangePersistWorthy(peerChange tailcfg.PeerChange) bool {
	return peerChange.DiscoKey != nil ||
		peerChange.Online != nil ||
		peerChange.Endpoints != nil ||
		peerChange.DERPRegion != 0 ||
		peerChange.KeyExpiry != nil
}

// usersKey is what the policy reads of users, as one text, to tell whether
// the set changed.
func usersKey(users []types.User) string {
	var b strings.Builder

	for _, u := range users {
		fmt.Fprintf(
			&b,
			"%d\x00%s\x00%s\x00%s\x00%t\n",
			u.ID,
			u.Name,
			u.Email,
			u.ProviderIdentifier.String,
			u.ProviderIdentifier.Valid,
		)
	}

	return b.String()
}
