package v2

import (
	"errors"
	"fmt"
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// ErrTooManyResolvedDstPorts is returned for a policy whose destinations
// resolve to more than [maxResolvedDstPorts] entries on the current nodes.
var ErrTooManyResolvedDstPorts = errors.New(
	"destinations resolve to too many combinations of address and port range",
)

// maxResolvedDstPorts bounds the destination entries a policy write may
// compile to. [maxDstPorts] counts a tag, group, user or autogroup as one
// prefix, but each becomes every node it matches. A var so tests can lower it.
var maxResolvedDstPorts int64 = 10 * maxDstPorts

// checkResolvedDstPorts counts the destination entries pol compiles to on
// nodes without building them, so a policy over [maxResolvedDstPorts] is
// refused before its rules take memory. Each entry is one address or prefix,
// as the compile writes it, and one port range; an app capability counts as
// one more port range. The count stops once it is over the limit.
func (pol *Policy) checkResolvedDstPorts(
	users types.Users,
	nodes views.Slice[types.NodeView],
) error {
	grants := slices.Clip(pol.Grants)
	for _, acl := range pol.ACLs {
		grants = append(grants, aclToGrants(acl)...)
	}

	var selfIPs int64

	for _, n := range nodes.All() {
		if !n.IsTagged() {
			selfIPs += int64(len(n.IPs()))
		}
	}

	var total int64

	for _, grant := range grants {
		var ports int64
		for _, ipp := range grant.InternetProtocols {
			ports += int64(len(ipp.Ports))
		}

		if grant.App != nil {
			ports++
		}

		for _, dst := range grant.Destinations {
			ag, _ := dst.(*AutoGroup)

			switch {
			case dst == Wildcard:
				total += ports
			case ag != nil && ag.Is(AutoGroupSelf):
				// Each user's rule holds only that user's nodes.
				total += selfIPs * ports
			default:
				ips, _ := dst.Resolve(pol, users, nodes)
				if ips != nil {
					total += int64(len(ips.Strings())) * ports
				}
			}

			if total > maxResolvedDstPorts {
				return fmt.Errorf(
					"%w: over %d", ErrTooManyResolvedDstPorts, maxResolvedDstPorts,
				)
			}
		}
	}

	return nil
}

// compiledDstPorts counts the destination entries of compiled grants, as
// [Policy.checkResolvedDstPorts] estimates them, leaving out via rules,
// which compile per node.
func compiledDstPorts(grants []compiledGrant) int64 {
	var n int64

	count := func(rules []tailcfg.FilterRule) {
		for _, r := range rules {
			n += int64(len(r.DstPorts))
			for _, c := range r.CapGrant {
				n += int64(len(c.Dsts))
			}
		}
	}

	for _, g := range grants {
		count(g.rules)

		if g.self != nil {
			for _, kr := range g.self.byUser {
				count(kr.rules)
			}
		}
	}

	return n
}
