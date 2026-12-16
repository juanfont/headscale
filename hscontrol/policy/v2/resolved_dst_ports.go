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
// paired with a port range, or one app capability destination.
// The count stops once it is over the limit.
func (pol *Policy) checkResolvedDstPorts(
	users types.Users,
	nodes views.Slice[types.NodeView],
) error {
	grants := slices.Clip(pol.Grants)
	for _, acl := range pol.ACLs {
		grants = append(grants, aclToGrants(acl)...)
	}

	var (
		total  int64
		owners userNodeIndex
	)

	srcs := sourceCache{}

	for _, grant := range grants {
		if total > maxResolvedDstPorts {
			break
		}

		if len(grant.Sources) == 0 {
			continue
		}

		// Sources that name no address compile to no port rule, as in
		// [Policy.compileOtherDests] and [Policy.compileOneViaGrant];
		// capability rules still compile.
		sources := srcs.get(pol, grant.Sources, users, nodes)
		addressed := len(sources.strings(
			sourcesHaveWildcard(grant.Sources),
			sourcesHaveDangerAll(grant.Sources),
			nodes,
		)) > 0

		if grant.HasVia() {
			if addressed {
				dsts, internet := resolveViaDestinations(
					pol,
					users,
					nodes,
					grant.Destinations,
				)
				total += viaDstPorts(
					&compiledGrant{via: &viaGrantData{
						viaTags:              grant.Via,
						resolvedDsts:         dsts,
						hasAutoGroupInternet: internet,
						internetProtocols:    grant.InternetProtocols,
					}},
					nodes,
				)
			}

			app, ok := grant.appPart()
			if !ok {
				continue
			}

			grant = app
		}

		var ports int64

		if addressed {
			for _, ipp := range grant.InternetProtocols {
				ports += int64(len(ipp.Ports))
			}
		}

		count, self, app := pol.countDestinations(
			grant,
			users,
			nodes,
			ports,
			maxResolvedDstPorts-total,
		)
		total += count

		if total <= maxResolvedDstPorts {
			var companions int64

			for _, pair := range companionCaps {
				if _, ok := grant.App[pair.original]; ok {
					companions++
				}
			}

			if app && companions > 0 {
				for _, src := range sources.all {
					total += companions * int64(len(src.Prefixes()))
					if total > maxResolvedDstPorts {
						break
					}
				}
			}

			if self && total <= maxResolvedDstPorts {
				if owners == nil {
					owners = buildUserNodeIndex(nodes)
				}

				total += selfDstPorts(
					owners,
					sources.all,
					ports,
					grant.App != nil,
					companions,
					maxResolvedDstPorts-total,
				)
			}
		}
	}

	if total > maxResolvedDstPorts {
		return fmt.Errorf(
			"%w: over %d",
			ErrTooManyResolvedDstPorts,
			maxResolvedDstPorts,
		)
	}

	return nil
}

// Self and companion rules need sources, so the caller counts them separately.
func (pol *Policy) countDestinations(
	grant Grant,
	users types.Users,
	nodes views.Slice[types.NodeView],
	ports, remaining int64,
) (int64, bool, bool) {
	var (
		count int64
		self  bool
	)

	seen := make(map[string]bool)

	for _, dst := range grant.Destinations {
		if count > remaining {
			break
		}

		if ag, ok := dst.(*AutoGroup); ok && ag.Is(AutoGroupSelf) {
			self = true

			continue
		}

		if dst == Wildcard {
			count += ports

			if grant.App == nil {
				continue
			}
		}

		ips, err := dst.Resolve(pol, users, nodes)
		if ips == nil {
			continue
		}

		if dst != Wildcard {
			count += int64(len(ips.Strings())) * ports
		}

		// Only capability grants collapse repeated destinations.
		if grant.App == nil || err != nil || seen[dst.String()] {
			continue
		}

		seen[dst.String()] = true

		count += int64(len(ips.Prefixes()))
		if dst == Wildcard {
			count += int64(len(approvedSubnetRoutes(nodes)))
		}
	}

	return count, self, len(seen) > 0
}

// Self rules repeat per matching source alias, but app rules use their union.
func selfDstPorts(
	owners userNodeIndex,
	sources []ResolvedAddresses,
	ports int64,
	app bool,
	companions, remaining int64,
) int64 {
	var total int64

	for _, nodes := range owners {
		if total > remaining {
			break
		}

		perSrc, union := sameUserSources(sources, nodes)
		if len(perSrc) == 0 {
			continue
		}

		var addresses int64
		for _, n := range nodes {
			addresses += int64(len(n.IPs()))
		}

		total += addresses * ports * int64(len(perSrc))
		if app {
			total += addresses + companions*int64(len(union.Prefixes()))
		}
	}

	return total
}

// viaDstPorts counts the destination entries of a via grant's rules on
// every router, as [compileViaForNode] writes them.
func viaDstPorts(cg *compiledGrant, nodes views.Slice[types.NodeView]) int64 {
	var ports int64
	for _, ipp := range cg.via.internetProtocols {
		ports += int64(len(ipp.Ports))
	}

	var n int64

	for _, node := range nodes.All() {
		prefixes, internet := viaDstsForNode(cg, node)

		dsts := int64(len(prefixes))
		if internet {
			dsts += int64(len(internetStrings()))
		}

		n += dsts * ports
	}

	return n
}

// compiledDstPorts counts the destination entries of compiled grants on
// nodes, as [Policy.checkResolvedDstPorts] estimates them.
func compiledDstPorts(grants []compiledGrant, nodes views.Slice[types.NodeView]) int64 {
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

		if g.via != nil {
			n += viaDstPorts(&g, nodes)
		}

		if g.self != nil {
			for _, kr := range g.self.byUser {
				count(kr.rules)
			}
		}
	}

	return n
}
