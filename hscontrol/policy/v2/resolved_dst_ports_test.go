package v2

import (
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
			require.Greater(t, compiledDstPorts(pm.compiledGrants), maxResolvedDstPorts)
		}
	})
}
