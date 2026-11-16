package policy

import (
	"net/netip"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

type PolicyManager interface {
	// Filter returns the current filter rules for the entire tailnet and the associated matchers.
	Filter() ([]tailcfg.FilterRule, []matcher.Match)
	// FilterForNode returns filter rules for a specific node, handling autogroup:self
	FilterForNode(node types.NodeView) ([]tailcfg.FilterRule, error)
	// MatchersForNode returns the unreduced matchers that filter the routes a node sees
	MatchersForNode(node types.NodeView) ([]matcher.Match, error)
	// BuildPeerMap constructs peer relationship maps for the given nodes
	BuildPeerMap(nodes views.Slice[types.NodeView]) map[types.NodeID][]types.NodeID
	SSHPolicy(baseURL string, node types.NodeView) (*tailcfg.SSHPolicy, error)
	// SSHCheckParams resolves the SSH check period for src logging in to
	// dst as localUser from the current policy, avoiding trust of
	// client-provided URL params.
	SSHCheckParams(
		srcNodeID, dstNodeID types.NodeID,
		localUser string,
	) (time.Duration, bool)
	SetPolicy(pol []byte) (bool, error)
	// PolicyInForce is the policy in force, for RestorePolicy.
	PolicyInForce() *policyv2.PreparedPolicy
	// InstallPolicy puts a policy from [PreparePolicy] in force; see
	// [policyv2.PolicyManager.InstallPolicy].
	InstallPolicy(p *policyv2.PreparedPolicy) (bool, error)
	// RestorePolicy puts back what PolicyInForce returned, unchecked.
	RestorePolicy(p *policyv2.PreparedPolicy) (bool, error)
	// DERPMap returns the policy's derpMap, nil without one.
	DERPMap() *tailcfg.DERPMap
	// SetUsers replaces the user list. policyChanged reports whether clients
	// need a policy refresh; peerMapChanged reports whether user-derived peer
	// adjacency may have changed. Both are false when the list is unchanged.
	SetUsers(users []types.User) (policyChanged, peerMapChanged bool, err error)
	SetNodes(nodes views.Slice[types.NodeView]) (bool, error)
	// NodesGeneration counts SetNodes calls that reported a change; see
	// [policyv2.PolicyManager.NodesGeneration].
	NodesGeneration() uint64
	// NodeCanHaveTag reports whether the given node can have the given tag.
	NodeCanHaveTag(node types.NodeView, tag string) bool

	// UserCanHaveTag reports whether the given user owns the given tag, i.e.
	// is listed directly, via a group or via autogroup:member. This is the
	// user half of NodeCanHaveTag, used to authorise re-auth tag changes
	// against the authenticating user rather than the node's stale ownership.
	UserCanHaveTag(user types.UserView, tag string) bool

	// TagExists reports whether the given tag is defined in the policy.
	TagExists(tag string) bool

	// PolicyTags returns every tag in tagOwners, sorted.
	PolicyTags() []string

	// UndefinedTag returns the first of tags the policy does not define.
	// Without a policy it returns none: such a server has always taken
	// tagged keys.
	UndefinedTag(tags []string) (string, bool)

	// TagOwnedByTags reports whether a credential holding ownerTags may apply
	// tag: a held tag, or one owned by a held tag or autogroup:tagged
	// (one hop). Authorises the tags an OAuth access token may set on the
	// auth keys it mints.
	TagOwnedByTags(tag string, ownerTags []string) bool

	// TagsOwnedByTags returns every tag TagOwnedByTags allows for ownerTags,
	// sorted.
	TagsOwnedByTags(ownerTags []string) []string

	// NodeCanApproveRoute reports whether the given node can approve the given route.
	NodeCanApproveRoute(node types.NodeView, route netip.Prefix) bool

	// NodeNeedsPeerRecompute reports whether peers must recompute their
	// netmap when the node's online state changes. True for subnet
	// routers, relay targets (tailscale.com/cap/relay), and via targets;
	// false for ordinary nodes, which only need a lightweight online or
	// offline peer patch. [State.Connect] and [State.Disconnect] use it to
	// avoid a tailnet-wide recompute on every ordinary reconnect.
	NodeNeedsPeerRecompute(node types.NodeView) bool

	// NodeIsViaTarget reports whether a grant steers traffic through the node.
	NodeIsViaTarget(node types.NodeView) bool

	// ViaRoutesForPeer computes via grant effects for a viewer-peer pair.
	// It returns which routes should be included (peer is via-designated for viewer)
	// and excluded (steered to a different peer). When no via grants apply,
	// both fields are empty and the caller falls back to existing behavior.
	ViaRoutesForPeer(viewer, peer types.NodeView) types.ViaRouteResult

	// SetRouterSession sets the via election's runtime check: when a
	// router's control session began and whether it may win.
	// The callback runs under the policy lock and must remain lock-free.
	SetRouterSession(session func(types.NodeID) (time.Time, bool))

	// NodeCapMap returns compiled policy capabilities for the given node,
	// or nil when none target it. The map is a defensive clone; its values
	// are shared and read-only. It describes the node's own capabilities,
	// not a per-viewer view.
	NodeCapMap(id types.NodeID) tailcfg.NodeCapMap

	// NodeCapMaps snapshots every node's policy CapMap. The outer map is
	// caller-owned; inner maps are shared with the manager and read-only.
	// NodeCapMapsForPeers limits copying when fewer peers are requested.
	NodeCapMaps() map[types.NodeID]tailcfg.NodeCapMap

	// NodeCapMapsForPeers snapshots requested peer caps under one lock. It may
	// include unselected entries when copying the whole compiled table is less work.
	// The outer map is caller-owned; inner maps are shared and read-only.
	// Empty selections or no compiled policy capabilities return nil; missing IDs read nil.
	NodeCapMapsForPeers(
		peers views.Slice[types.NodeView],
	) map[types.NodeID]tailcfg.NodeCapMap

	// NodesWithChangedCapMap returns the IDs of nodes whose nodeAttrs
	// CapMap shifted during recent updateLocked calls. The buffer
	// drains on read; callers consume it once per update cycle to
	// decide which nodes need a self-targeted MapResponse.
	// refreshNodeAttrsLocked appends to the buffer rather than
	// overwriting, so a SetUsers/SetNodes between SetPolicy and the
	// drain cannot lose the policy-reload diff.
	NodesWithChangedCapMap() []types.NodeID

	// AmbiguousUsers returns every user token of the policy that more than
	// one user matches, sorted. Such a token matches nobody.
	AmbiguousUsers() []string

	Version() int
	DebugString() string
}

// WithFunnelRelayTags names the tags of the funnel relay nodes; see
// [policyv2.WithFunnelRelayTags].
func WithFunnelRelayTags(tags []string) policyv2.Option {
	return policyv2.WithFunnelRelayTags(tags)
}

// NewPolicyManager returns a new [PolicyManager].
func NewPolicyManager(
	pol []byte,
	users []types.User,
	nodes views.Slice[types.NodeView],
	opts ...policyv2.Option,
) (PolicyManager, error) {
	var (
		polMan PolicyManager
		err    error
	)

	polMan, err = policyv2.NewPolicyManager(pol, users, nodes, opts...)
	if err != nil {
		return nil, err
	}

	return polMan, err
}

// ValidatePolicy reports whether a policy write of pol would be accepted
// against users and nodes; see [policyv2.ValidatePolicy].
func ValidatePolicy(
	pol []byte,
	users []types.User,
	nodes views.Slice[types.NodeView],
) error {
	return policyv2.ValidatePolicy(pol, users, nodes)
}

// PreparePolicy runs every check of a policy write of pol, tests included,
// for [PolicyManager.InstallPolicy]; see [policyv2.PreparePolicy].
func PreparePolicy(
	pol []byte,
	users []types.User,
	nodes views.Slice[types.NodeView],
) (*policyv2.PreparedPolicy, error) {
	return policyv2.PreparePolicy(pol, users, nodes)
}

// PolicyManagersForTest returns all available [PolicyManager] implementations to
// be used in tests to validate them in tests that try to determine that they
// behave the same.
func PolicyManagersForTest(
	pol []byte,
	users []types.User,
	nodes views.Slice[types.NodeView],
) ([]PolicyManager, error) {
	var polMans []PolicyManager

	for _, pmf := range PolicyManagerFuncsForTest(pol) {
		pm, err := pmf(users, nodes)
		if err != nil {
			return nil, err
		}

		polMans = append(polMans, pm)
	}

	return polMans, nil
}

func PolicyManagerFuncsForTest(
	pol []byte,
) []func([]types.User, views.Slice[types.NodeView]) (PolicyManager, error) {
	polmanFuncs := make(
		[]func([]types.User, views.Slice[types.NodeView]) (PolicyManager, error),
		0,
		1,
	)

	polmanFuncs = append(
		polmanFuncs,
		func(u []types.User, n views.Slice[types.NodeView]) (PolicyManager, error) {
			return policyv2.NewPolicyManager(pol, u, n)
		},
	)

	return polmanFuncs
}
