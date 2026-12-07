package v2

// This file enumerates [tailcfg.NodeCapability] values that the
// Tailscale-hosted control plane emits where headscale has no
// equivalent concept yet. The compat test in
// tailscale_nodeattrs_compat_test.go builds the self-view CapMap via
// [types.Node.TailNode] -- the same call the mapper makes -- and
// strips these from BOTH sides before [cmp.Diff]; every other cap is
// compared in full as it lands on the wire.
//
// Each entry documents its purpose (cross-referenced to Tailscale
// source), why headscale does not emit it, and a tracking issue where
// one exists.

import (
	"maps"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// PeerCapMap returns the subset of peerSelfCaps the Tailscale client
// reads from the peer view (rather than the self view) given the
// peer's state. Returns nil when no peer-consumed cap applies, matching
// the empirical wire shape where [tailcfg.Node.CapMap] is omitted for
// most peers.
//
// Caps the client reads from the peer view rather than the self view
// ([tailcfg.NodeAttrSuggestExitNode], read by
// [tailscale.com/ipn/ipnlocal.LocalBackend.SuggestExitNode], and
// [tailcfg.NodeAttrDNSSubdomainResolve]) are emitted only when the
// peer satisfies the cap's emission condition. This function encodes
// those conditions; the mapper calls it from
// [mapper.MapResponseBuilder.buildTailPeers] and the compat test calls
// it to compute the expected per-peer wire shape.
func PeerCapMap(peer types.NodeView, peerSelfCaps tailcfg.NodeCapMap) tailcfg.NodeCapMap {
	// suggest-exit-node — surfaced on Peer.CapMap when the peer
	// advertises exit routes AND those routes are approved, with or
	// without a nodeAttrs grant: SaaS stamps it by default, and Apple
	// clients hide the exit-node list without a suggestion. A policy
	// value, if any, wins. Approval gating prevents the suggestion from
	// following an advertised-but-not-yet-trusted node.
	if len(peer.OfferedExitRoutes()) == 0 {
		return nil
	}

	return tailcfg.NodeCapMap{
		nodecap.SuggestExitNode: peerSelfCaps[nodecap.SuggestExitNode],
	}
}

// unmodelledTailnetStateCaps lists [tailcfg.NodeCapability] values
// stripped on both sides of the compat diff. Order:
//
//  1. Caps gated on a user-role concept headscale does not model.
//  2. Caps gated on a tailnet feature headscale does not implement.
//  3. Caps that are tailnet-state metadata (display name, key
//     duration, etc.) where the values are not derivable from
//     headscale config in a way that round-trips through the
//     anonymized capture.
//  4. Caps that are internal magicsock or embedded-SSH tuning with no
//     headscale-side equivalent.
var unmodelledTailnetStateCaps = []nodecap.Cap{
	// --- 1. User-role gated ---

	// [tailcfg.CapabilityOwner]: conditional on the "owner" role, which
	// headscale does not model, so it does not emit this cap at all.
	// autogroup:owner support is tracked under NO_USER_ROLES — see the
	// compat skip list.
	nodecap.Owner,

	// --- 2. Feature not implemented ---

	// [tailcfg.CapabilityTailnetLock]: tailnet-lock signs node keys
	// with a tailnet-wide signing key so peers can detect silent
	// re-keying by the control plane. Client gates
	// [tailscale.com/ipn/ipnlocal.LocalBackend.NetworkLockStatus] on it.
	// Headscale has no tailnet-lock implementation.
	nodecap.TailnetLock,

	// [tailcfg.NodeAttrServiceHost]: marks a node as approved to host
	// VIP services (Tailscale Services). Client decodes it via
	// [tailcfg.UnmarshalNodeCapViewJSON] into [tailcfg.ServiceIPMappings].
	// Headscale does not implement Tailscale Services.
	nodecap.ServiceHost,

	// [tailcfg.NodeAttrStoreAppCRoutes]: tells an app-connector node
	// to persist learned routes across restarts. Client reads via
	// [tailscale.com/control/controlknobs.Knobs.UpdateFromNodeAttributes]. Headscale does not implement app
	// connectors.
	nodecap.StoreAppCRoutes,

	// [tailcfg.CapabilityWarnFunnelNoHTTPS]: deprecated in Tailscale
	// 2023-08-09. Should not appear in fresh captures — listed
	// defensively in case a stale tailnet still emits it.
	nodecap.WarnFunnelNoHTTPS,

	// --- 3. Tailnet-state metadata not derivable from headscale config ---

	// [tailcfg.NodeAttrTailnetDisplayName]: tailnet display name
	// surfaced in the client UI. The hosted control plane emits the
	// tailnet admin's email; headscale would have to invent a value
	// from cfg.Domain() that does not round-trip through the
	// anonymized capture string. Skip rather than diverge on a value
	// with no real-world equivalent.
	nodecap.TailnetDisplayName,

	// [tailcfg.NodeAttrMaxKeyDuration]: tailnet-wide max key duration
	// value. Headscale has cfg.Node.Expiry but does not surface it
	// as a cap today; the hosted control plane emits this only when
	// a non-default value is configured.
	nodecap.MaxKeyDuration,

	// [tailcfg.NodeAttrNativeIPV4]: peer-consumed cap conditional on
	// tailnet ipv4 reachability state. Out of scope for the current
	// peer-cap adoption (only suggest-exit-node is wired in this
	// PR).
	nodecap.NativeIPV4,

	// --- 4. Internal tuning, no headscale equivalent ---

	// [tailcfg.NodeAttrProbeUDPLifetime]: tunes magicsock's UDP
	// path-lifetime probe behavior. Internal performance knob; not
	// policy-driven. Client reads via
	// [tailscale.com/control/controlknobs.Knobs.UpdateFromNodeAttributes].
	nodecap.ProbeUDPLifetime,

	// [tailcfg.NodeAttrNeverGSOEqualTail]: has the Linux UDP send path
	// avoid GSO batches of equal-length fragments, which some kernels
	// mangle. A mitigation SaaS switches on tailnet-wide; not policy.
	nodecap.NeverGSOEqualTail,

	// [tailcfg.NodeAttrSSHBehaviorV1]: picks the embedded SSH server's
	// older path on a root-run Linux daemon: no su, in-process SFTP, no
	// PAM session or login environment. SaaS stamps it on every node;
	// headscale leaves it to a nodeAttr on purpose, as switching changes
	// existing users' login environment. It is more than tuning, so
	// TestSSHBehaviorIsAnAdminChoice pins it apart from this strip.
	nodecap.SSHBehaviorV1,
}

// strippedCapPrefixes lists URL/string prefixes for parameterized or
// pattern-named caps that should be stripped alongside
// [unmodelledTailnetStateCaps].
var strippedCapPrefixes = []string{
	// "https://tailscale.com/cap/funnel-ports?…": parameterized cap
	// (e.g. "?ports=80,443") issued when funnel is configured. headscale
	// emits it from funnel.ports, which the captures do not model.
	"https://tailscale.com/cap/funnel-ports?",
}

// stripUnmodelledTailnetStateCaps returns a copy of cm with
// [unmodelledTailnetStateCaps] and [strippedCapPrefixes] removed. Used
// by the compat test on both sides before [cmp.Diff].
func stripUnmodelledTailnetStateCaps(cm tailcfg.NodeCapMap) tailcfg.NodeCapMap {
	if len(cm) == 0 {
		return nil
	}

	out := maps.Clone(cm)
	maps.DeleteFunc(out, func(k nodecap.Cap, _ []tailcfg.RawMessage) bool {
		return isUnmodelledTailnetStateCap(k)
	})

	if len(out) == 0 {
		return nil
	}

	return out
}

func isUnmodelledTailnetStateCap(k nodecap.Cap) bool {
	if slices.Contains(unmodelledTailnetStateCaps, k) {
		return true
	}

	s := string(k)
	for _, p := range strippedCapPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}

	return false
}
