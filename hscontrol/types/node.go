package types

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog"
	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"
	"tailscale.com/types/opt"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
)

var (
	ErrNodeAddressesInvalid = errors.New("parsing node addresses")
	ErrHostnameTooLong      = errors.New(
		"hostname too long, cannot accept more than 255 ASCII chars",
	)
	ErrNodeHasNoGivenName  = errors.New("node has no given name")
	ErrNodeUserHasNoName   = errors.New("node user has no name")
	ErrCannotRemoveAllTags = errors.New("cannot remove all tags from node")
	ErrInvalidNodeView     = errors.New(
		"cannot convert invalid NodeView to tailcfg.Node",
	)
	ErrExpiryOutOfRange = errors.New(
		"key expiry is outside the years 0 to 9999 in UTC",
	)
	ErrHostinfoTooLarge = errors.New("hostinfo too large")
)

// RouteFunc is a function that takes a node ID and returns a list of
// [netip.Prefix] values representing the routes for that node.
type RouteFunc func(id NodeID) []netip.Prefix

// NodeAttrDisableIPv4 is the policy nodeAttr key that suppresses the
// node's own IPv4 CGNAT prefix in [tailcfg.Node.Addresses] and
// [tailcfg.Node.AllowedIPs]. Subnet routes the node advertises remain.
// See https://tailscale.com/docs/reference/troubleshooting/network-configuration/cgnat-conflicts.
const NodeAttrDisableIPv4 nodecap.Cap = "disable-ipv4"

// filterIPv4 returns ps with every IPv4 prefix dropped. Used by
// [NodeView.TailNode] when the node carries the disable-ipv4 nodeAttr.
func filterIPv4(ps []netip.Prefix) []netip.Prefix {
	out := ps[:0:0]
	for _, p := range ps {
		if p.Addr().Is4() {
			continue
		}

		out = append(out, p)
	}

	return out
}

// ViaRouteResult describes via grant effects for a viewer-peer pair.
// [ViaRouteResult.UsePrimary] is always a subset of [ViaRouteResult.Include]: it marks which included
// prefixes must additionally defer to HA primary election.
type ViaRouteResult struct {
	// Include contains prefixes this peer should serve to this viewer (via-designated).
	Include []netip.Prefix
	// Exclude contains prefixes steered to OTHER peers (suppress from global primary).
	// Two via grants can list one prefix in both; Include wins.
	Exclude []netip.Prefix
	// UsePrimary contains prefixes from [ViaRouteResult.Include] where a regular
	// (non-via) grant also covers the prefix. In these cases HA
	// primary election wins — only the primary router should get
	// the route in [tailcfg.Node.AllowedIPs]. When a prefix is NOT in [ViaRouteResult.UsePrimary],
	// per-viewer via steering applies. Exit routes have no election, so
	// they are never here.
	UsePrimary []netip.Prefix
}

type (
	NodeID  uint64
	NodeIDs []NodeID
)

func (id NodeID) StableID() tailcfg.StableNodeID {
	return tailcfg.StableNodeID(strconv.FormatUint(uint64(id), util.Base10))
}

func (id NodeID) NodeID() tailcfg.NodeID {
	return tailcfg.NodeID(id) //nolint:gosec // NodeID is bounded
}

func (id NodeID) Uint64() uint64 {
	return uint64(id)
}

func (id NodeID) String() string {
	return strconv.FormatUint(id.Uint64(), util.Base10)
}

// StringID returns the node's id as a decimal string, the form the HTTP APIs
// render it as.
func (node *Node) StringID() string {
	if node == nil {
		return ""
	}

	return node.ID.String()
}

func ParseNodeID(s string) (NodeID, error) {
	id, err := strconv.ParseUint(s, util.Base10, 64)
	return NodeID(id), err
}

func MustParseNodeID(s string) NodeID {
	id, err := ParseNodeID(s)
	if err != nil {
		panic(err)
	}

	return id
}

// Node is a Headscale client.
type Node struct {
	ID NodeID `gorm:"primary_key"`

	MachineKey key.MachinePublic `gorm:"serializer:text"`
	NodeKey    key.NodePublic    `gorm:"serializer:text"`
	DiscoKey   key.DiscoPublic   `gorm:"serializer:text"`

	Endpoints AddrPorts `gorm:"serializer:json"`

	Hostinfo *tailcfg.Hostinfo `gorm:"column:host_info;serializer:json"`

	IPv4 *netip.Addr `gorm:"column:ipv4;serializer:text"`
	IPv6 *netip.Addr `gorm:"column:ipv6;serializer:text"`

	// LastControlAddress is the source IP most recently observed on an
	// authenticated control connection from this node.
	LastControlAddress *netip.Addr `gorm:"column:last_control_address;serializer:text"`

	// Hostname represents the name given by the Tailscale
	// client during registration
	Hostname string

	// Givenname represents either:
	// a DNS normalized version of [Node.Hostname]
	// a valid name set by the [User]
	//
	// GivenName is the name used in all DNS related
	// parts of headscale.
	GivenName string `gorm:"type:varchar(63);unique_index"`

	// UserID identifies the owning user for user-owned nodes.
	// Nil for tagged nodes, which are owned by their tags.
	UserID *uint
	User   *User `gorm:"constraint:OnDelete:CASCADE;"`

	RegisterMethod string

	// CreatedByUserID is the user whose key or login last registered the
	// node in place, as Tailscale keeps a device's user: the maker of a tagged
	// node's key, or the user who took the node back. An admin's tag change
	// keeps it. Nil when unknown: the node is older than the column, its key
	// was an OAuth client's, or that user was deleted.
	CreatedByUserID *uint `gorm:"column:created_by_user_id"`

	// Tags is the definitive owner for tagged nodes.
	// When non-empty, the node is "tagged" and tags define its identity.
	// Empty for user-owned nodes.
	// Tags cannot be removed once set (one-way transition).
	Tags Strings `gorm:"column:tags;serializer:json"`

	// When a node has been created with a pre-auth key, we keep the key
	// credential around: it can define the node's tags and must not be deleted
	// before the node. The association is to the unified [Credential] (kind
	// authkey), which is what auth_key_id references.
	AuthKeyID *uint64 `sql:"DEFAULT:NULL"`
	AuthKey   *Credential

	// Ephemeral is taken from the key the node was created with. Logging in
	// again with another key keeps it, as Tailscale does; a user claiming a
	// tagged node clears it.
	Ephemeral bool `gorm:"default:false"`

	Approved bool `gorm:"not null;default:false"`

	Expiry *time.Time

	// KeyExpiryDisabled keeps the node from expiring while it is set; Expiry
	// is kept, and counts again once it is cleared. Tailscale stores the two
	// apart the same way.
	KeyExpiryDisabled bool `gorm:"default:false"`

	// LastSeen is when the node was last in contact with
	// headscale. It is best effort and not persisted.
	LastSeen *time.Time `gorm:"column:last_seen"`

	// ApprovedRoutes is a list of routes that the node is allowed to announce
	// as a subnet router. They are not necessarily the routes that the node
	// announces at the moment.
	// See [Node.Hostinfo]
	ApprovedRoutes Prefixes `gorm:"column:approved_routes;serializer:json"`

	// AutoApprovedRoutes are the approved routes only auto-approval granted.
	// The node loses one when it stops announcing it; a route an admin
	// approved stays.
	AutoApprovedRoutes Prefixes `gorm:"column:auto_approved_routes;serializer:json"`

	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time

	// IsOnline caches [Node.ShouldBeOnline]; read it through [Node.Online].
	// Every writer must derive it, so online means the same thing everywhere.
	IsOnline *bool `gorm:"-"`

	// Unhealthy excludes the node from primary route election while
	// online. Written by the HA prober. Runtime-only.
	Unhealthy bool `gorm:"-"`

	// ActiveSessions counts live poll sessions for this node.
	// [State.Connect] increments it and every session release
	// ([State.Disconnect]) decrements it. Releasing the last session
	// takes the node offline; expiry can take it offline while sessions
	// remain. Never persisted, like SessionEpoch.
	ActiveSessions int `gorm:"-"`

	// SessionEpoch identifies a poll session generation; Connect bumps
	// it. It complements ActiveSessions rather than duplicating it:
	// the epoch is monotonic, which the HA prober needs to detect that
	// a probe target reconnected mid-cycle — a refcount can return to
	// its old value, a generation cannot. poll.go also uses the epoch
	// returned by Connect as a "Connect ran" sentinel for its cleanup,
	// and Disconnect logs it. Runtime-only.
	SessionEpoch uint64 `gorm:"-"`

	// SessionStart is when the node's current run of control sessions
	// began: [State.Connect] sets it as the first of them opens, and an
	// overlapping reconnect keeps it. Primary election prefers the
	// oldest. Runtime-only.
	SessionStart time.Time `gorm:"-"`

	// CapVer is the capability version from the node's latest MapRequest,
	// sent to peers as [tailcfg.Node.Cap]. Clients gate peer protocol
	// features on it (e.g. hybrid WireGuard handshakes), so peers must see
	// the node's own version, never the viewer's. 0 until the node sends a
	// MapRequest, which clients read as "nothing new supported".
	// Runtime-only.
	CapVer tailcfg.CapabilityVersion `gorm:"-"`
}

type Nodes []*Node

func (ns Nodes) ViewSlice() views.Slice[NodeView] {
	vs := make([]NodeView, len(ns))
	for i, n := range ns {
		vs[i] = n.View()
	}

	return views.SliceOf(vs)
}

// RenameNodeCommand and ExpireNodeCommand are the CLI commands the server
// names to fix a node; the CLI's tests check that they parse.
func RenameNodeCommand(id NodeID) string {
	return fmt.Sprintf("headscale nodes set %d --name <name>", id)
}

func ExpireNodeCommand(id NodeID) string {
	return fmt.Sprintf("headscale nodes expire %d", id)
}

// IsExpired returns whether the node registration has expired.
func (node *Node) IsExpired() bool {
	return node.IsExpiredAt(time.Now())
}

// IsExpiredAt reports whether the node registration has expired at now.
func (node *Node) IsExpiredAt(now time.Time) bool {
	if node.KeyExpiryDisabled {
		return false
	}

	// If Expiry is not set, the client has not indicated that
	// it wants an expiry time, it is therefore considered
	// to mean "not expired"
	if node.Expiry == nil || node.Expiry.IsZero() {
		return false
	}

	return now.After(*node.Expiry)
}

// Online reports the node's last known connectivity. Unknown counts as
// offline. Use [Node.ShouldBeOnline] to derive the value, not to read it.
func (node *Node) Online() bool {
	return node.IsOnline != nil && *node.IsOnline
}

// ShouldBeOnline derives what [Node.IsOnline] must hold from its two inputs:
// a live control session and an unexpired node key. An expired client keeps
// polling control to receive auth updates, so a session alone is not enough.
// Call it only from a NodeStore write closure, where ActiveSessions is
// stable; elsewhere read [Node.Online].
func (node *Node) ShouldBeOnline() bool {
	return node.ActiveSessions > 0 && !node.IsExpired()
}

// IsEphemeral returns if the node is registered as an Ephemeral node.
// https://tailscale.com/docs/features/ephemeral-nodes
func (node *Node) IsEphemeral() bool {
	return node.Ephemeral
}

// IPs returns the node's allocated Tailscale addresses. Order is
// deterministic: IPv4 (if allocated) first, IPv6 second. At most one
// of each family.
func (node *Node) IPs() []netip.Addr {
	var ret []netip.Addr

	if node.IPv4 != nil {
		ret = append(ret, *node.IPv4)
	}

	if node.IPv6 != nil {
		ret = append(ret, *node.IPv6)
	}

	return ret
}

// HasIP reports if a node has a given IP address.
func (node *Node) HasIP(i netip.Addr) bool {
	return slices.Contains(node.IPs(), i)
}

// IsTagged reports if a device is tagged and therefore should not be treated
// as a user-owned device.
// When a node has tags, the tags define its identity (not the user).
func (node *Node) IsTagged() bool {
	return len(node.Tags) > 0
}

// IsUserOwned returns true if node is owned by a user (not tagged).
// Tags own a tagged node, so it has no UserID; who registered it is
// CreatedByUserID, which never makes it the user's.
func (node *Node) IsUserOwned() bool {
	return !node.IsTagged()
}

// HasTag reports if a node has a given tag.
func (node *Node) HasTag(tag string) bool {
	return slices.Contains(node.Tags, tag)
}

// TypedUserID returns the [Node.UserID] as a typed [UserID] type.
// Returns 0 if [Node.UserID] is nil.
func (node *Node) TypedUserID() UserID {
	if node.UserID == nil {
		return 0
	}

	return UserID(*node.UserID)
}

func (node *Node) RequestTags() []string {
	if node.Hostinfo == nil {
		return []string{}
	}

	return node.Hostinfo.RequestTags
}

func (node *Node) Prefixes() []netip.Prefix {
	ips := node.IPs()
	if len(ips) == 0 {
		return nil
	}

	addrs := make([]netip.Prefix, 0, len(ips))

	for _, nodeAddress := range ips {
		ip := netip.PrefixFrom(nodeAddress, nodeAddress.BitLen())
		addrs = append(addrs, ip)
	}

	return addrs
}

// ExitRoutes returns the node's approved exit routes (0.0.0.0/0
// and/or ::/0). [Node.CanAccessRoutes] offers them only to a viewer whose
// rules reach the internet.
func (node *Node) ExitRoutes() []netip.Prefix {
	return node.approvedRoutes(true)
}

// OfferedExitRoutes returns the exit routes peers are given: both or none.
// Tailscale offers a node approved for one address family as an exit node to
// no one, though it still serves the rules its route covers.
func (node *Node) OfferedExitRoutes() []netip.Prefix {
	routes := node.ExitRoutes()
	if len(routes) != len(tsaddr.ExitRoutes()) {
		return nil
	}

	return routes
}

// IsExitNode reports whether the node has any approved exit routes.
// Approval is required: an advertised-but-unapproved exit route does
// not make the node an exit node.
func (node *Node) IsExitNode() bool {
	return len(node.ExitRoutes()) > 0
}

func (node *Node) IPsAsString() []string {
	ips := node.IPs()
	if len(ips) == 0 {
		return nil
	}

	ret := make([]string, 0, len(ips))

	for _, ip := range ips {
		ret = append(ret, ip.String())
	}

	return ret
}

func (node *Node) InIPSet(set *netipx.IPSet) bool {
	return slices.ContainsFunc(node.IPs(), set.Contains)
}

// AppendToIPSet adds all IP addresses of the node to the given
// [netipx.IPSetBuilder]. For identity-based aliases (tags, users,
// groups, autogroups), both IPv4 and IPv6 must be included to
// match Tailscale's behavior in the [tailcfg.FilterRule] wire format.
func (node *Node) AppendToIPSet(build *netipx.IPSetBuilder) {
	if node.IPv4 != nil {
		build.Add(*node.IPv4)
	}

	if node.IPv6 != nil {
		build.Add(*node.IPv6)
	}
}

// RouteRanges returns sorted, disjoint ranges covering valid route prefixes.
func RouteRanges(prefixes []netip.Prefix) []netipx.IPRange {
	if len(prefixes) == 0 {
		return nil
	}

	var builder netipx.IPSetBuilder

	for _, prefix := range prefixes {
		if prefix.IsValid() {
			builder.AddPrefix(prefix)
		}
	}

	set, _ := builder.IPSet()

	return set.Ranges()
}

// CanAccess reports whether node may reach node2 under the given
// matchers. A node owns two source identities for ACL purposes:
//   - its own IPs (regular peer membership)
//   - any approved subnet routes it advertises (subnet-router-as-src,
//     used for subnet-to-subnet ACLs)
//
// Either identity matching a rule's src — combined with the dst
// matching node2's IPs, node2's approved subnet routes, or "the
// internet" when node2 is an exit node — grants access.
func (node *Node) CanAccess(matchers []matcher.Match, node2 *Node) bool {
	return node.canAccess(
		matchers,
		node2,
		RouteRanges(node.SubnetRoutes()),
		RouteRanges(node2.SubnetRoutes()),
		node2.IsExitNode(),
	)
}

// canAccess is [Node.CanAccess] with the snapshot-stable route data supplied by
// the caller. The peer-map build precomputes each node's route ranges and
// exit-node status once and passes them here, so the O(n^2) pair scan does not
// recompute them for every pair.
func (node *Node) canAccess(
	matchers []matcher.Match,
	node2 *Node,
	srcRoutes, dstRoutes []netipx.IPRange,
	dstIsExit bool,
) bool {
	src := node.IPs()
	allowedIPs := node2.IPs()

	for _, m := range matchers {
		srcMatchesIP := m.SrcsContainsIPs(src...)
		srcMatchesRoutes := len(srcRoutes) > 0 && m.SrcsOverlapsRanges(srcRoutes)

		if !srcMatchesIP && !srcMatchesRoutes {
			continue
		}

		if m.DestsContainsIP(allowedIPs...) {
			return true
		}

		if len(dstRoutes) > 0 && m.DestsOverlapsRanges(dstRoutes) {
			return true
		}

		if dstIsExit && m.DestsIsTheInternet() {
			return true
		}
	}

	return false
}

// CanAccessRoute reports whether [Node.CanAccessRoutes] keeps route.
func (node *Node) CanAccessRoute(matchers []matcher.Match, route netip.Prefix) bool {
	return len(node.CanAccessRoutes(matchers, []netip.Prefix{route})) > 0
}

// CanAccessRoutes returns the authorized routes in input order, evaluating the
// node's matcher membership once for the whole list.
//
// Exit routes (0.0.0.0/0, ::/0) are kept only for a rule from the node to the
// internet ([matcher.Match.DestsIsTheInternet]), the test [Node.CanAccess]
// applies to exit nodes: every destination overlaps /0, so overlap would offer
// them for any rule.
func (node *Node) CanAccessRoutes(
	matchers []matcher.Match,
	routes []netip.Prefix,
) []netip.Prefix {
	if len(routes) == 0 || len(matchers) == 0 {
		return nil
	}

	ips := node.IPs()
	subnetRoutes := node.SubnetRoutes()
	isExit := node.IsExitNode()
	sides := make([]struct{ isSrc, isDst bool }, len(matchers))

	for i, m := range matchers {
		// A subnet router acts on behalf of its advertised subnets.
		// If the node's approved subnet routes overlap the source set
		// and the route overlaps the destination set, the router needs
		// this route to forward traffic from its local subnet.
		sides[i].isSrc = m.SrcsContainsIPs(ips...) ||
			m.SrcsOverlapsPrefixes(subnetRoutes...)

		// Reverse: traffic from the route's subnet is destined for
		// this node's subnets; the router needs the route for return
		// traffic. An exit node serves a rule's internet destinations,
		// so it is on that side too, as [Node.CanAccess] has it.
		sides[i].isDst = m.DestsContainsIP(ips...) ||
			m.DestsOverlapsPrefixes(subnetRoutes...) ||
			(isExit && m.DestsIsTheInternet())
	}

	var result []netip.Prefix

	for _, route := range routes {
		exit := tsaddr.IsExitRoute(route)

		for i, m := range matchers {
			if exit {
				if sides[i].isSrc && m.DestsIsTheInternet() {
					result = append(result, route)

					break
				}

				continue
			}

			if (sides[i].isSrc && m.DestsOverlapsPrefixes(route)) ||
				(sides[i].isDst && m.SrcsOverlapsPrefixes(route)) {
				result = append(result, route)

				break
			}
		}
	}

	return result
}

func (nodes Nodes) FilterByIP(ip netip.Addr) Nodes {
	var found Nodes

	for _, node := range nodes {
		if node.IPv4 != nil && ip == *node.IPv4 {
			found = append(found, node)
			continue
		}

		if node.IPv6 != nil && ip == *node.IPv6 {
			found = append(found, node)
		}
	}

	return found
}

func (node *Node) GetFQDN(baseDomain string) (string, error) {
	if node.GivenName == "" {
		return "", fmt.Errorf("creating valid FQDN: %w", ErrNodeHasNoGivenName)
	}

	hostname := node.GivenName

	if baseDomain != "" {
		hostname = fmt.Sprintf(
			"%s.%s.",
			node.GivenName,
			baseDomain,
		)
	}

	if len(hostname) > MaxHostnameLength {
		return "", fmt.Errorf(
			"creating valid FQDN (%s): %w",
			hostname,
			ErrHostnameTooLong,
		)
	}

	return hostname, nil
}

// ValidateGivenName reports whether givenName is usable as a node's DNS label:
// a valid DNS label that, combined with baseDomain, yields an FQDN within
// MaxHostnameLength. Admin-facing write paths (e.g. node rename) reject names
// that fail this, since the mapper cannot build a map for a node — or any of
// its peers — whose GetFQDN fails. Derived paths sanitise/coerce instead.
func ValidateGivenName(givenName, baseDomain string) error {
	err := dnsname.ValidLabel(givenName)
	if err != nil {
		return fmt.Errorf("%q is not a valid DNS label: %w", givenName, err)
	}

	// Reuse GetFQDN so the length bound stays identical to what the mapper
	// enforces; a valid 63-char label can still overflow under a long
	// base_domain.
	_, err = (&Node{GivenName: givenName}).GetFQDN(baseDomain)
	if err != nil {
		return err
	}

	return nil
}

// ValidateExpiry returns expiry in UTC, as [tailcfg.Node.KeyExpiry] carries it,
// or an error when it cannot be sent to clients. [time.Time.MarshalJSON] refuses
// a year outside [0,9999], failing every map response that carries it. A time
// that is in range in its own zone can still leave the range in UTC.
//
// Callers store the returned value: SQLite writes a time in its own zone and
// cannot read back a year outside [0,9999], which that zone can reach when UTC
// does not.
func ValidateExpiry(expiry time.Time) (time.Time, error) {
	utc := expiry.UTC()
	if year := utc.Year(); year < 0 || year > 9999 {
		return time.Time{}, fmt.Errorf(
			"%w: %s",
			ErrExpiryOutOfRange,
			expiry.Format(time.RFC3339),
		)
	}

	return utc, nil
}

// AnnouncedRoutes returns the list of routes the node announces, as
// reported by the client in [tailcfg.Hostinfo.RoutableIPs]. Announcement alone
// does not grant visibility — see [Node.SubnetRoutes] for approval-gated
// access.
func (node *Node) AnnouncedRoutes() []netip.Prefix {
	if node.Hostinfo == nil {
		return nil
	}

	return node.Hostinfo.RoutableIPs
}

// SubnetRoutes returns the list of routes (excluding exit routes) that the node
// announces and are approved. Also used by [Node.CanAccess] and [Node.CanAccessRoute] as part
// of the subnet-router-as-source identity.
//
// IMPORTANT: This method reflects announced-and-approved routes. API
// responses that need the routes actively served by the node must
// populate SubnetRoutes from the primary-route election instead.
func (node *Node) SubnetRoutes() []netip.Prefix {
	return node.approvedRoutes(false)
}

func (node *Node) approvedRoutes(exit bool) []netip.Prefix {
	// Only the requested kind goes in the set, so finding the exit routes of
	// a large subnet router stays cheap.
	var approved set.Set[netip.Prefix]

	for _, route := range node.ApprovedRoutes {
		if tsaddr.IsExitRoute(route) == exit {
			if approved == nil {
				approved = make(set.Set[netip.Prefix])
			}

			approved.Add(route)
		}
	}

	if len(approved) == 0 {
		return nil
	}

	var routes []netip.Prefix

	for _, route := range node.AnnouncedRoutes() {
		if approved.Contains(route) {
			routes = append(routes, route)
			approved.Delete(route)
		}
	}

	return routes
}

// IsSubnetRouter reports if the node has any subnet routes.
func (node *Node) IsSubnetRouter() bool {
	return len(node.SubnetRoutes()) > 0
}

// AllApprovedRoutes returns the combination of [Node.SubnetRoutes] and [Node.ExitRoutes].
func (node *Node) AllApprovedRoutes() []netip.Prefix {
	return append(node.SubnetRoutes(), node.ExitRoutes()...)
}

func (node *Node) String() string {
	return node.Hostname
}

// MarshalZerologObject implements [zerolog.LogObjectMarshaler] for safe logging.
// This method is used with [zerolog.Event.EmbedObject] for flat field embedding
// or [zerolog.Event.Object] for nested logging when multiple nodes are logged.
func (node *Node) MarshalZerologObject(e *zerolog.Event) {
	if node == nil {
		return
	}

	e.Uint64(zf.NodeID, node.ID.Uint64())
	e.Str(zf.NodeName, node.Hostname)
	e.Str(zf.MachineKey, node.MachineKey.ShortString())
	e.Str(zf.NodeKey, node.NodeKey.ShortString())
	e.Bool(zf.NodeIsTagged, node.IsTagged())
	e.Bool(zf.NodeExpired, node.IsExpired())

	if node.IsOnline != nil {
		e.Bool(zf.NodeOnline, *node.IsOnline)
	}

	if len(node.Tags) > 0 {
		e.Strs(zf.NodeTags, node.Tags)
	}

	if node.User != nil {
		e.Str(zf.UserName, node.User.Username())
	} else if node.UserID != nil {
		e.Uint(zf.UserID, *node.UserID)
	}
}

// ValidateHostinfo checks the report before it is retained or sent to peers.
// Routes have a count limit; their encoded size depends on the address family.
// NetInfo has a separate budget because omitted NetInfo preserves the old value.
func ValidateHostinfo(hi *tailcfg.Hostinfo) error {
	if hi == nil {
		return nil
	}

	if len(hi.Hostname) > MaxHostnameLength {
		return fmt.Errorf(
			"%w: hostname exceeds %d bytes",
			ErrHostinfoTooLarge,
			MaxHostnameLength,
		)
	}

	if len(hi.RoutableIPs) > MaxRoutableIPs {
		return fmt.Errorf("%w: more than %d routes", ErrHostinfoTooLarge, MaxRoutableIPs)
	}

	if len(hi.RequestTags) > MaxRequestTags {
		return fmt.Errorf(
			"%w: more than %d requested tags",
			ErrHostinfoTooLarge,
			MaxRequestTags,
		)
	}

	// Encoding also counts fields added upstream without a local field list.
	rest := *hi
	rest.RoutableIPs = nil
	rest.NetInfo = nil

	for _, part := range []any{&rest, hi.NetInfo} {
		encoded, err := json.Marshal(part)
		if err != nil {
			return fmt.Errorf("encoding hostinfo: %w", err)
		}

		if len(encoded) > MaxHostinfoSize {
			return fmt.Errorf(
				"%w: %d bytes, limit %d",
				ErrHostinfoTooLarge,
				len(encoded),
				MaxHostinfoSize,
			)
		}
	}

	return nil
}

// PeerChangeFromMapRequest takes a [tailcfg.MapRequest] and compares it to the node
// to produce a [tailcfg.PeerChange] struct that can be used to updated the node and
// inform peers about smaller changes to the node.
// When a field is added to this function, also add it to
// [Node.ApplyPeerChange].
func (node *Node) PeerChangeFromMapRequest(req tailcfg.MapRequest) tailcfg.PeerChange {
	ret := tailcfg.PeerChange{
		NodeID: tailcfg.NodeID(node.ID), //nolint:gosec // NodeID is bounded
	}

	if node.DiscoKey.String() != req.DiscoKey.String() {
		ret.DiscoKey = &req.DiscoKey
	}

	if req.Hostinfo != nil && req.Hostinfo.NetInfo != nil {
		// Use the new PreferredDERP when there is no stored Hostinfo or
		// NetInfo, or when the stored PreferredDERP has changed.
		if node.Hostinfo == nil || node.Hostinfo.NetInfo == nil ||
			node.Hostinfo.NetInfo.PreferredDERP != req.Hostinfo.NetInfo.PreferredDERP {
			ret.DERPRegion = req.Hostinfo.NetInfo.PreferredDERP
		}
	}

	// Compare endpoints using order-independent comparison
	if EndpointsChanged(node.Endpoints, req.Endpoints) {
		ret.Endpoints = slices.Clone(req.Endpoints)
	}

	now := time.Now()
	ret.LastSeen = &now

	return ret
}

// EndpointsChanged compares two endpoint slices and returns true if they differ.
// The comparison is order-independent - endpoints are sorted before comparison.
func EndpointsChanged(oldEndpoints, newEndpoints []netip.AddrPort) bool {
	return !equalUnordered(oldEndpoints, newEndpoints, netip.AddrPort.Compare)
}

// ApplyPeerChange takes a [tailcfg.PeerChange] struct and updates the node.
// Key is ignored: only registration rotates the node key.
func (node *Node) ApplyPeerChange(change *tailcfg.PeerChange) {
	if change.DiscoKey != nil {
		node.DiscoKey = *change.DiscoKey
	}

	if change.Online != nil {
		node.IsOnline = change.Online
	}

	if change.Endpoints != nil {
		node.Endpoints = change.Endpoints
	}

	// This might technically not be useful as we replace
	// the whole hostinfo blob when it has changed.
	if change.DERPRegion != 0 {
		// [NodeStore] publishes snapshots that share the *Hostinfo /
		// *NetInfo pointers, so writing PreferredDERP in place would race
		// readers of an already-published snapshot. Clone to fresh pointers
		// and assign, leaving the previous snapshot untouched.
		hi := node.Hostinfo.Clone()
		if hi == nil {
			hi = &tailcfg.Hostinfo{}
		}

		if hi.NetInfo == nil {
			hi.NetInfo = &tailcfg.NetInfo{}
		}

		hi.NetInfo.PreferredDERP = change.DERPRegion
		node.Hostinfo = hi
	}

	node.LastSeen = change.LastSeen
}

func (nodes Nodes) String() string {
	temp := make([]string, len(nodes))

	for index, node := range nodes {
		temp[index] = node.Hostname
	}

	return fmt.Sprintf("[ %s ](%d)", strings.Join(temp, ", "), len(temp))
}

func (nodes Nodes) IDMap() map[NodeID]*Node {
	ret := map[NodeID]*Node{}

	for _, node := range nodes {
		ret[node.ID] = node
	}

	return ret
}

func (nodes Nodes) DebugString() string {
	var sb strings.Builder
	sb.WriteString("Nodes:\n")

	for _, node := range nodes {
		sb.WriteString(node.DebugString())
		sb.WriteString("\n")
	}

	return sb.String()
}

func (node *Node) DebugString() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s(%s):\n", node.Hostname, node.ID)

	// Show ownership status
	if node.IsTagged() {
		fmt.Fprintf(&sb, "\tTagged: %v\n", node.Tags)

		if node.User != nil {
			fmt.Fprintf(
				&sb,
				"\tCreated by: %s (%d, %q)\n",
				node.User.Display(),
				node.User.ID,
				node.User.Username(),
			)
		}
	} else if node.User != nil {
		fmt.Fprintf(
			&sb,
			"\tUser-owned: %s (%d, %q)\n",
			node.User.Display(),
			node.User.ID,
			node.User.Username(),
		)
	} else {
		fmt.Fprintf(&sb, "\tOrphaned: no user or tags\n")
	}

	fmt.Fprintf(&sb, "\tIPs: %v\n", node.IPs())
	fmt.Fprintf(&sb, "\tApprovedRoutes: %v\n", node.ApprovedRoutes)
	fmt.Fprintf(&sb, "\tAnnouncedRoutes: %v\n", node.AnnouncedRoutes())
	fmt.Fprintf(&sb, "\tSubnetRoutes: %v\n", node.SubnetRoutes())
	fmt.Fprintf(&sb, "\tExitRoutes: %v\n", node.ExitRoutes())
	sb.WriteString("\n")

	return sb.String()
}

// MarshalZerologObject implements [zerolog.LogObjectMarshaler] for [NodeView].
// This delegates to the underlying [Node]'s implementation.
func (nv NodeView) MarshalZerologObject(e *zerolog.Event) {
	if !nv.Valid() {
		return
	}

	nv.ж.MarshalZerologObject(e)
}

// CertDomain returns the name the node may get a TLS certificate for with
// `tailscale cert`: its MagicDNS name without the trailing dot, exactly as
// the client matches it against its own name.
func (nv NodeView) CertDomain(cfg *Config) (string, bool) {
	// A device that waits for approval is not part of the tailnet, and a
	// certificate would outlive the wait.
	if !nv.Valid() || !nv.Approved() || !cfg.DNSConfig.Certificates.Enabled {
		return "", false
	}

	fqdn, err := nv.GetFQDN(cfg.DNSConfig.BaseDomain)
	if err != nil {
		return "", false
	}

	domain := strings.TrimSuffix(fqdn, ".")

	// Names from before renames were lowercased can differ from another
	// node's name by case only, while the challenge record cannot.
	if domain != strings.ToLower(domain) || len(ACMEChallengePrefix+domain) > 253 {
		return "", false
	}

	// A node names itself through its hostname, so it must not get a
	// certificate for a name the operator gave to a service. A wildcard
	// order shares its challenge record with the bare name, so names
	// below the node's are covered too.
	if cfg.extraRecordAt(domain, true) {
		return "", false
	}

	// A node may publish only its own name's challenge, which keeps it from
	// other names' certificates only where the provider answers each name's
	// challenge apart.
	if iso, ok := cfg.DNSProvider().(hsdns.Isolator); ok && !iso.Isolates(domain) {
		return "", false
	}

	return domain, true
}

// ACMEChallengePrefix is prepended to a certificate name to form the TXT
// record name of its ACME DNS-01 challenge.
const ACMEChallengePrefix = "_acme-challenge."

// Owner returns the owner for display purposes.
// For tagged nodes, returns [TaggedDevices]. For user-owned nodes, returns the user.
// Returns an invalid [UserView] if the node is in an orphaned state (no tags, no user).
// Callers should check .Valid() on the result before accessing fields.
func (nv NodeView) Owner() UserView {
	if nv.IsTagged() {
		return TaggedDevices.View()
	}

	if user := nv.User(); user.Valid() {
		return user
	}

	return UserView{}
}

func (nv NodeView) IPs() []netip.Addr {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.IPs()
}

func (nv NodeView) InIPSet(set *netipx.IPSet) bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.InIPSet(set)
}

func (nv NodeView) CanAccess(matchers []matcher.Match, node2 NodeView) bool {
	if !nv.Valid() || !node2.Valid() {
		return false
	}

	return nv.ж.CanAccess(matchers, node2.ж)
}

// CanAccessWithRoutes is [NodeView.CanAccess] with precomputed route ranges, used
// by the peer-map build to avoid recomputing each node's routes per pair.
// Callers must pass sorted, disjoint ranges, as returned by [RouteRanges].
func (nv NodeView) CanAccessWithRoutes(
	matchers []matcher.Match,
	node2 NodeView,
	srcRoutes, dstRoutes []netipx.IPRange,
	dstIsExit bool,
) bool {
	if !nv.Valid() || !node2.Valid() {
		return false
	}

	return nv.ж.canAccess(matchers, node2.ж, srcRoutes, dstRoutes, dstIsExit)
}

func (nv NodeView) CanAccessRoute(matchers []matcher.Match, route netip.Prefix) bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.CanAccessRoute(matchers, route)
}

// CanAccessRoutes is [Node.CanAccessRoutes] for a node view.
func (nv NodeView) CanAccessRoutes(
	matchers []matcher.Match,
	routes []netip.Prefix,
) []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.CanAccessRoutes(matchers, routes)
}

// AnnouncedRoutes is [Node.AnnouncedRoutes] as a read-only view: the slice
// belongs to the shared NodeStore snapshot.
func (nv NodeView) AnnouncedRoutes() views.Slice[netip.Prefix] {
	if !nv.Valid() {
		return views.Slice[netip.Prefix]{}
	}

	return views.SliceOf(nv.ж.AnnouncedRoutes())
}

func (nv NodeView) SubnetRoutes() []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.SubnetRoutes()
}

func (nv NodeView) IsSubnetRouter() bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.IsSubnetRouter()
}

func (nv NodeView) AllApprovedRoutes() []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.AllApprovedRoutes()
}

func (nv NodeView) AppendToIPSet(build *netipx.IPSetBuilder) {
	if !nv.Valid() {
		return
	}

	nv.ж.AppendToIPSet(build)
}

func (nv NodeView) RequestTagsSlice() views.Slice[string] {
	if !nv.Valid() || !nv.Hostinfo().Valid() {
		return views.Slice[string]{}
	}

	return nv.Hostinfo().RequestTags()
}

// StringID returns the node's id as a decimal string, the form the HTTP APIs
// render it as.
func (nv NodeView) StringID() string {
	if !nv.Valid() {
		return ""
	}

	return nv.ID().String()
}

// IsTagged reports if a device is tagged
// and therefore should not be treated as a
// user owned device.
// Currently, this function only handles tags set
// via CLI ("forced tags" and preauthkeys).
func (nv NodeView) IsTagged() bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.IsTagged()
}

// ClaimableBy reports whether a login by userID takes this tagged node back
// as that user's device, rather than adding a device beside it: userID owns
// the key it joined with, or made it when tags owned the key from the start.
// Tagging clears a node's user, so a node that joined by login records no
// former owner and nobody claims it.
func (nv NodeView) ClaimableBy(userID UserID) bool {
	if !nv.IsTagged() || nv.RegisterMethod() != util.RegisterMethodAuthKey {
		return false
	}

	k := nv.AuthKey()
	if !k.Valid() {
		return false
	}

	// A key with an owner speaks for its owner only, whoever made it: the
	// legacy APIs name the maker of a tagged key here, and a user's key made
	// by another user's API key must not let that user take the owner's node.
	if k.UserID().Valid() {
		return UserID(k.UserID().Get()) == userID
	}

	// A key that tags owned from the start, as /api/headscale/v0 makes it,
	// records its maker apart. A user's key whose owner was deleted has no
	// tags, and nobody claims its node.
	return k.Tags().Len() > 0 && k.CreatedByUserID().Valid() &&
		UserID(k.CreatedByUserID().Get()) == userID
}

// IsExpired returns whether the node registration has expired.
func (nv NodeView) IsExpired() bool {
	if !nv.Valid() {
		return true
	}

	return nv.ж.IsExpired()
}

// IsExpiredAt reports whether the node registration has expired at now.
func (nv NodeView) IsExpiredAt(now time.Time) bool {
	if !nv.Valid() {
		return true
	}

	return nv.ж.IsExpiredAt(now)
}

// KeyExpiry is the expiry clients are sent: none while expiry is disabled,
// whatever time is kept for when it is enabled again.
func (nv NodeView) KeyExpiry() (time.Time, bool) {
	if !nv.Valid() || nv.KeyExpiryDisabled() {
		return time.Time{}, false
	}

	return nv.Expiry().GetOk()
}

// Revision is a short opaque text that changes when what an admin decides
// about the node changes: its owner, tags, approved routes, name or key
// expiry. Nothing the node reports, nor its online state, moves it, so a
// write guarded by it fails only on a real conflict. It is computed, never
// stored; the expiry is [NodeView.KeyExpiry], what clients are sent.
func (nv NodeView) Revision() string {
	if !nv.Valid() {
		return ""
	}

	h := sha256.New()
	field := func(s string) {
		_ = binary.Write(h, binary.BigEndian, uint64(len(s)))
		h.Write([]byte(s))
	}

	if uid := nv.UserID(); uid.Valid() && !nv.IsTagged() {
		field(strconv.FormatUint(uint64(uid.Get()), util.Base10))
	} else {
		field("")
	}

	tags := nv.Tags().AsSlice()
	slices.Sort(tags)
	field(strings.Join(tags, ","))

	routes := nv.ApprovedRoutes().AsSlice()
	slices.SortFunc(routes, netip.Prefix.Compare)

	rs := make([]string, len(routes))
	for i, r := range routes {
		rs[i] = r.String()
	}

	field(strings.Join(rs, ","))
	field(nv.GivenName())

	// PostgreSQL keeps microseconds; a finer time would not survive a
	// restart, and the revision with it.
	if exp, ok := nv.KeyExpiry(); ok {
		exp = exp.Truncate(time.Microsecond)
		field(
			strconv.FormatInt(
				exp.Unix(),
				util.Base10,
			) + "." + strconv.Itoa(
				exp.Nanosecond(),
			),
		)
	} else {
		field("")
	}

	// The switch is shown even with no time stored.
	field(strconv.FormatBool(nv.KeyExpiryDisabled()))
	field(strconv.FormatBool(nv.Approved()))

	return hex.EncodeToString(h.Sum(nil)[:8])
}

// Online reports the node's last known connectivity.
func (nv NodeView) Online() bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.Online()
}

// IsEphemeral returns if the node is registered as an Ephemeral node.
// https://tailscale.com/docs/features/ephemeral-nodes
func (nv NodeView) IsEphemeral() bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.IsEphemeral()
}

// PeerChangeFromMapRequest takes a [tailcfg.MapRequest] and compares it to the node
// to produce a [tailcfg.PeerChange] struct that can be used to updated the node and
// inform peers about smaller changes to the node.
func (nv NodeView) PeerChangeFromMapRequest(req tailcfg.MapRequest) tailcfg.PeerChange {
	if !nv.Valid() {
		return tailcfg.PeerChange{}
	}

	return nv.ж.PeerChangeFromMapRequest(req)
}

// GetFQDN returns the fully qualified domain name for the node.
func (nv NodeView) GetFQDN(baseDomain string) (string, error) {
	if !nv.Valid() {
		return "", fmt.Errorf("creating valid FQDN: %w", ErrInvalidNodeView)
	}

	return nv.ж.GetFQDN(baseDomain)
}

// ExitRoutes returns a list of both exit routes if the
// node has any exit routes enabled.
// If none are enabled, it will return nil.
func (nv NodeView) ExitRoutes() []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.ExitRoutes()
}

func (nv NodeView) OfferedExitRoutes() []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.OfferedExitRoutes()
}

func (nv NodeView) IsExitNode() bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.IsExitNode()
}

// RequestTags returns the ACL tags that the node is requesting.
func (nv NodeView) RequestTags() []string {
	if !nv.Valid() || !nv.Hostinfo().Valid() {
		return []string{}
	}

	return nv.Hostinfo().RequestTags().AsSlice()
}

// HasIP reports if a node has a given IP address.
func (nv NodeView) HasIP(i netip.Addr) bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.HasIP(i)
}

// HasTag reports if a node has a given tag.
func (nv NodeView) HasTag(tag string) bool {
	if !nv.Valid() {
		return false
	}

	return nv.ж.HasTag(tag)
}

// TypedUserID returns the [Node.UserID] as a typed [UserID] type.
// Returns 0 if [Node.UserID] is nil or node is invalid.
func (nv NodeView) TypedUserID() UserID {
	if !nv.Valid() {
		return 0
	}

	return nv.ж.TypedUserID()
}

// TailscaleUserID returns the user ID to use in Tailscale protocol.
// Tagged nodes always return [TaggedDevices].ID, user-owned nodes return their actual [Node.UserID].
// Returns 0 for nodes in an orphaned state (no tags, no [Node.UserID]).
func (nv NodeView) TailscaleUserID() tailcfg.UserID {
	if !nv.Valid() {
		return 0
	}

	if nv.IsTagged() {
		//nolint:gosec // G115: TaggedDevices.ID is a constant that fits in int64
		return tailcfg.UserID(int64(TaggedDevices.ID))
	}

	if !nv.UserID().Valid() {
		return 0
	}

	//nolint:gosec // G115: UserID values are within int64 range
	return tailcfg.UserID(int64(nv.UserID().Get()))
}

// Prefixes returns the node IPs as [netip.Prefix].
func (nv NodeView) Prefixes() []netip.Prefix {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.Prefixes()
}

// IPsAsString returns the node IPs as strings.
func (nv NodeView) IPsAsString() []string {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.IPsAsString()
}

// equalPrefixesUnordered reports whether a and b contain the same
// prefixes, order-independent. Inputs are cloned before sorting so
// callers' slices are not mutated.
func equalPrefixesUnordered(a, b []netip.Prefix) bool {
	return equalUnordered(a, b, netip.Prefix.Compare)
}

// equalUnordered reports whether a and b contain the same elements,
// order-independent. Inputs are cloned before sorting so callers'
// slices are not mutated.
func equalUnordered[E comparable](a, b []E, cmp func(E, E) int) bool {
	if len(a) != len(b) {
		return false
	}

	ac := slices.Clone(a)
	bc := slices.Clone(b)

	slices.SortFunc(ac, cmp)
	slices.SortFunc(bc, cmp)

	return slices.Equal(ac, bc)
}

// Unchanged snapshots share immutable slices, so pointer equality avoids a scan.
func sameSlice[E comparable](a, b []E) bool {
	aView, bView := views.SliceOf(a), views.SliceOf(b)

	return aView.MapKey() == bView.MapKey() || views.SliceEqual(aView, bView)
}

// HasPolicyChange reports whether the node has changes that affect
// policy evaluation. Includes approved subnet routes because they act
// as source identity in [Node.CanAccess] for subnet-to-subnet ACLs,
// and enabled exit routes because autogroup:internet and exit-node
// reduction depend on which exit nodes are advertised-and-approved.
func (nv NodeView) HasPolicyChange(other NodeView) bool {
	if nv.Approved() != other.Approved() || nv.TypedUserID() != other.TypedUserID() {
		return true
	}

	// The policy resolves ownership through the loaded association, so
	// compare it as well as the raw foreign key.
	if nv.User().Valid() != other.User().Valid() ||
		(nv.User().Valid() && nv.User().ID() != other.User().ID()) {
		return true
	}

	if !views.SliceEqual(nv.Tags(), other.Tags()) {
		return true
	}

	if !slices.Equal(nv.IPs(), other.IPs()) {
		return true
	}

	if sameSlice(nv.ж.AnnouncedRoutes(), other.ж.AnnouncedRoutes()) &&
		sameSlice(nv.ж.ApprovedRoutes, other.ж.ApprovedRoutes) {
		return false
	}

	if !equalPrefixesUnordered(nv.SubnetRoutes(), other.SubnetRoutes()) {
		return true
	}

	if !equalPrefixesUnordered(nv.ExitRoutes(), other.ExitRoutes()) {
		return true
	}

	return false
}

// TailNode converts a [NodeView] into a Tailscale [tailcfg.Node].
//
// selfPolicyCaps is the per-node CapMap from [policy.PolicyManager.NodeCapMap]
// and is merged into the baseline. Pass it when building the self view of the
// requesting node; pass nil when building peer views (peer-side
// [tailcfg.Node.CapMap] is set by the caller from
// [policyv2.PeerCapMap]).
func (nv NodeView) TailNode(
	capVer tailcfg.CapabilityVersion,
	primaryRouteFunc RouteFunc,
	cfg *Config,
	selfPolicyCaps tailcfg.NodeCapMap,
) (*tailcfg.Node, error) {
	if !nv.Valid() {
		return nil, ErrInvalidNodeView
	}

	hostname, err := nv.GetFQDN(cfg.DNSConfig.BaseDomain)
	if err != nil {
		return nil, err
	}

	var derp tailcfg.DERPRegionID
	if nv.Hostinfo().Valid() && nv.Hostinfo().NetInfo().Valid() {
		derp = nv.Hostinfo().NetInfo().PreferredDERP()
	}

	keyExpiry, _ := nv.KeyExpiry()

	// Fail here, where the mapper drops just this peer, rather than in
	// json.Marshal, which fails the whole response.
	keyExpiry, err = ValidateExpiry(keyExpiry)
	if err != nil {
		return nil, err
	}

	// disable-ipv4 (https://tailscale.com/docs/reference/troubleshooting/network-configuration/cgnat-conflicts)
	// drops the node's own IPv4 CGNAT prefix from Addresses and from
	// the AllowedIPs slot the node's own /32 occupies. Advertised
	// subnet routes -- even IPv4 ones -- survive: routes belong to
	// the routing layer, not the node's identity. Mirrors the SaaS
	// captures in testdata/nodeattrs_results/nodeattrs-attr-c1{5,6}-disable-ipv4*.
	_, ipv4Disabled := selfPolicyCaps[NodeAttrDisableIPv4]

	addresses := nv.Prefixes()
	if ipv4Disabled {
		addresses = filterIPv4(addresses)
	}

	// routeFunc returns ALL routes (subnet + exit) for this node.
	allRoutes := primaryRouteFunc(nv.ID())

	// Own addresses lead, as on SaaS: `tailscale whois` prints AllowedIPs[2:]
	// as the peer's routes.
	allowedIPs := slices.Concat(
		addresses,
		slices.SortedFunc(slices.Values(allRoutes), netip.Prefix.Compare),
	)

	// PrimaryRoutes only includes non-exit subnet routes for HA tracking.
	var primaryRoutes []netip.Prefix

	for _, r := range allRoutes {
		if !tsaddr.IsExitRoute(r) {
			primaryRoutes = append(primaryRoutes, r)
		}
	}

	// Baseline caps every node receives, regardless of policy. Mirrors
	// what Tailscale SaaS emits for a default tailnet.
	// cfg.Taildrop.Enabled gates CapabilityFileSharing.
	// cfg.DNSConfig.Certificates.Enabled gates HTTPS, without which
	// `tailscale serve` refuses to serve HTTPS.
	capMap := tailcfg.NodeCapMap{
		nodecap.SSH:                     []tailcfg.RawMessage{},
		nodecap.SSHEnvironmentVariables: []tailcfg.RawMessage{},
	}

	// Headscale has no user roles, so every user counts as an admin. A tagged
	// node has no user to hold the role, and SaaS does not stamp it either.
	if !nv.IsTagged() {
		capMap[nodecap.Admin] = []tailcfg.RawMessage{}
	}

	if cfg.Taildrop.Enabled {
		capMap[nodecap.FileSharing] = []tailcfg.RawMessage{}
	}

	_, hasCertDomain := nv.CertDomain(cfg)
	if hasCertDomain {
		capMap[nodecap.HTTPS] = []tailcfg.RawMessage{}
	}

	// default-auto-update is always emitted; the value is a JSON bool
	// reflecting cfg.AutoUpdate.Enabled. Clients read this on first
	// netmap and store the default locally; subsequent control-plane
	// changes are ignored unless the client has not yet opted in or
	// out.
	autoUpdateVal := tailcfg.RawMessage("false")
	if cfg.AutoUpdate.Enabled {
		autoUpdateVal = tailcfg.RawMessage("true")
	}

	capMap[nodecap.DefaultAutoUpdate] = []tailcfg.RawMessage{autoUpdateVal}

	// Policy nodeAttrs overlay the baseline on the self view. Peers
	// pass nil; their CapMap is replaced downstream by [policyv2.PeerCapMap].
	maps.Copy(capMap, selfPolicyCaps)

	// The funnel attribute from the policy reaches the node only when the
	// server enables funnel and the node has a certificate name: funnel
	// connections arrive as TLS the node terminates itself. The ports it
	// may funnel on travel with it, or the client refuses every port.
	if _, ok := capMap[nodecap.Funnel]; ok {
		if cfg.Funnel.Enabled && hasCertDomain {
			capMap[FunnelPortsCap(cfg.Funnel.Ports)] = nil
		} else {
			delete(capMap, nodecap.Funnel)
		}
	}

	tNode := tailcfg.Node{
		//nolint:gosec // G115: NodeID values are within int64 range
		ID:       tailcfg.NodeID(nv.ID()),
		StableID: nv.ID().StableID(),
		Name:     hostname,
		Cap:      capVer,
		CapMap:   capMap,

		User: nv.TailscaleUserID(),

		Key:       nv.NodeKey(),
		KeyExpiry: keyExpiry,

		DiscoKey:      nv.DiscoKey(),
		Addresses:     addresses,
		PrimaryRoutes: primaryRoutes,
		AllowedIPs:    allowedIPs,
		Endpoints:     nv.Endpoints().AsSlice(),
		HomeDERP:      derp,
		Hostinfo:      nv.Hostinfo(),
		Created:       nv.CreatedAt().UTC(),

		Online: nv.IsOnline().Clone(),

		Tags: nv.Tags().AsSlice(),

		Expired: nv.IsExpired(),
	}

	// Only an offline entry has LastSeen, as on Tailscale SaaS. An online peer
	// can still show one on a client, which keeps it through an online patch.
	if nv.LastSeen().Valid() && nv.IsOnline().Valid() && !nv.IsOnline().Get() {
		lastSeen := nv.LastSeen().Get()
		tNode.LastSeen = &lastSeen
	}

	return &tNode, nil
}

// SelfHostinfo is the part of a node's reported Hostinfo that its own map
// entry carries, as on Tailscale SaaS.
func SelfHostinfo(hi tailcfg.HostinfoView) tailcfg.HostinfoView {
	if !hi.Valid() {
		return hi
	}

	return (&tailcfg.Hostinfo{
		Hostname:    hi.Hostname(),
		RequestTags: hi.RequestTags().AsSlice(),
		RoutableIPs: hi.RoutableIPs().AsSlice(),
		Services:    hi.Services().AsSlice(),
	}).View()
}

// PeerHostinfo is the part of a node's reported Hostinfo that its peers are
// sent, as on Tailscale SaaS. Clients find a peer's DNS proxy by its
// capability version, so the service announcing it is left out. Empty
// fields stay nil, so two results compare equal by content.
func PeerHostinfo(hi tailcfg.HostinfoView) tailcfg.HostinfoView {
	if !hi.Valid() {
		return hi
	}

	out := &tailcfg.Hostinfo{
		Hostname: hi.Hostname(),
		OS:       hi.OS(),
	}

	for _, s := range hi.Services().All() {
		if s.Proto != tailcfg.PeerAPIDNS {
			out.Services = append(out.Services, s)
		}
	}

	if hi.SSH_HostKeys().Len() > 0 {
		out.SSH_HostKeys = hi.SSH_HostKeys().AsSlice()
	}

	if hi.AppConnector().EqualBool(true) {
		out.AppConnector = opt.NewBool(true)
	}

	return out.View()
}

// FunnelPortsCap is the [nodecap.FunnelPorts] capability allowing ports,
// e.g. "https://tailscale.com/cap/funnel-ports?ports=443,8443".
func FunnelPortsCap(ports []int) nodecap.Cap {
	strs := make([]string, len(ports))
	for i, p := range ports {
		strs[i] = strconv.Itoa(p)
	}

	return nodecap.FunnelPorts + nodecap.Cap("?ports="+strings.Join(strs, ","))
}
