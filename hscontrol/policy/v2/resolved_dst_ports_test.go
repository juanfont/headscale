package v2

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// maxDstPorts counts a destination alias as one prefix, but the compile
// expands autogroup:member, tags, groups, users and autogroup:self to every
// device they name, so a policy far under the declared limit could emit a
// filter that grows with the tailnet. A write is counted against the nodes.
func TestResolvedDstPortsBounded(t *testing.T) {
	prev := maxResolvedDstPorts
	maxResolvedDstPorts = 1000

	t.Cleanup(func() { maxResolvedDstPorts = prev })

	ports := strings.TrimSuffix(strings.Repeat(`"443",`, 20), ",")
	// The first grant fits any tailnet here; the second is 20 entries per
	// member, over the limit from 50 members.
	member := []byte(`{"grants": [
		{"src": ["*"], "dst": ["100.64.0.1"], "ip": ["22"]},
		{"src": ["*"], "dst": ["autogroup:member"], "ip": [` + ports + `]}]}`)
	self := []byte(`{"grants": [
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": [` + ports + `]}]}`)

	for _, pol := range [][]byte{member, self} {
		_, err := unmarshalPolicy(pol)
		require.NoError(t, err, "declared size is under maxDstPorts")
	}

	users, big := benchNodes(100)
	_, small := benchNodes(10)

	t.Run("write refuses", func(t *testing.T) {
		for _, pol := range [][]byte{member, self} {
			_, err := PreparePolicy(pol, users, big.ViewSlice())
			require.ErrorIs(t, err, ErrTooManyResolvedDstPorts)
		}
	})

	t.Run("write refused keeps the policy in force", func(t *testing.T) {
		pm, err := NewPolicyManager(nil, users, big.ViewSlice())
		require.NoError(t, err)

		before := pm.PolicyInForce()

		_, err = pm.SetPolicy(member)
		require.ErrorIs(t, err, ErrTooManyResolvedDstPorts)
		require.Equal(t, before, pm.PolicyInForce())
	})

	t.Run("growth applies in full", func(t *testing.T) {
		for _, pol := range [][]byte{member, self} {
			pm, err := NewPolicyManager(pol, users, small.ViewSlice())
			require.NoError(t, err)

			// A growing tailnet must not fail node writes or lose rules.
			_, err = pm.SetNodes(big.ViewSlice())
			require.NoError(t, err)
			require.Greater(
				t,
				compiledDstPorts(pm.compiledGrants, pm.nodes),
				maxResolvedDstPorts,
			)
		}
	})
}

func TestResolvedDstPortsMatchesCompiler(t *testing.T) {
	prev := maxResolvedDstPorts

	t.Cleanup(func() { maxResolvedDstPorts = prev })

	users, nodes := benchNodes(100)
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::2")
	nodes[1].IPv6 = &v6

	for _, policy := range []string{
		`{"acls":[{"action":"accept","src":["*"],"dst":["u2@:443"]}]}`,
		`{"grants":[{"src":["*"],"dst":["u2@"],"ip":["443"],"app":{"example.com/cap/test":[{}]}}]}`,
		`{"grants":[{"src":["u2@"],"dst":["autogroup:self"],"ip":["80"]}]}`,
		`{"grants":[{"src":["u2@","autogroup:member"],"dst":["autogroup:self"],"ip":["80"]}]}`,
		`{"grants":[{"src":["*"],"dst":["*"],"app":{"example.com/cap/test":[{}]}}]}`,
		`{"grants":[{"src":["autogroup:member"],"dst":["100.64.0.1"],"app":{"tailscale.com/cap/drive":[{}]}}]}`,
		// u1 holds no node, so these sources resolve to nothing and the
		// rules compile to no port entries; capabilities still compile.
		`{"acls":[{"action":"accept","src":["u1@"],"dst":["*:*"]}]}`,
		`{"groups":{"group:empty":["u1@"]},"grants":[{"src":["group:empty"],"dst":["autogroup:member"],"ip":["443"]}]}`,
		`{"tagOwners":{"tag:none":["u2@"]},"grants":[{"src":["tag:none"],"dst":["u2@"],"ip":["443"]}]}`,
		`{"grants":[{"src":["u1@"],"dst":["u2@"],"ip":["443"],"app":{"example.com/cap/test":[{}]}}]}`,
		// Via rules compile per router: the destinations its approved routes
		// overlap, per port range; nothing when no router holds the tag.
		`{"tagOwners":{"tag:router":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8","10.1.0.0/24","192.168.0.0/16"],"ip":["22","443"],"via":["tag:router"]}]}`,
		`{"tagOwners":{"tag:none":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8"],"ip":["*"],"via":["tag:none"]}]}`,
		`{"tagOwners":{"tag:router":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8"],"ip":["443"],"app":{"example.com/cap/test":[{}]},"via":["tag:router"]}]}`,
	} {
		pm, err := NewPolicyManager([]byte(policy), users, nodes.ViewSlice())
		require.NoError(t, err)

		maxResolvedDstPorts = compiledDstPorts(pm.compiledGrants, pm.nodes)

		_, err = PreparePolicy([]byte(policy), users, nodes.ViewSlice())
		require.NoError(t, err, policy)

		maxResolvedDstPorts--
		_, err = PreparePolicy([]byte(policy), users, nodes.ViewSlice())
		require.ErrorIs(t, err, ErrTooManyResolvedDstPorts, policy)
	}
}

func TestSelfDstPortsStopsOverBudget(t *testing.T) {
	users, nodes := benchNodes(100)
	owners := buildUserNodeIndex(nodes.ViewSlice())
	src, err := Wildcard.Resolve(nil, users, nodes.ViewSlice())
	require.NoError(t, err)

	// Stop at the first owner that exceeds the budget, even on an exact boundary.
	count := selfDstPorts(owners, []ResolvedAddresses{src}, 1, false, 0, 20)
	require.Equal(t, int64(30), count)
}
