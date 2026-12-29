package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestEarlierExpiryWithAnotherOwnersKey: a key of another user under a live
// node key logs in that user's node, as without an expiry; the live node
// keeps its expiry and the answer names the node the key logged in.
func TestEarlierExpiryWithAnotherOwnersKey(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Node.Expiry = 24 * time.Hour

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice := s.CreateUserForTest("alice")
	bob := s.CreateUserForTest("bob")

	alicesKey, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	bobsKey, err := s.CreatePreAuthKey(bob.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	mk := key.NewMachine().Public()
	nk := key.NewNode().Public()
	register := func(authKey string, expiry time.Time) types.NodeID {
		t.Helper()

		nv, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
				NodeKey:  nk,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				Expiry:   expiry,
			},
			mk,
		)
		require.NoError(t, err)

		return nv.ID()
	}

	alices := register(alicesKey.Key, time.Time{})

	before, ok := s.GetNodeByID(alices)
	require.True(t, ok)
	require.True(t, before.Expiry().Valid())

	got := register(bobsKey.Key, time.Now().Add(time.Hour))
	assert.NotEqual(t, alices, got, "the answer names the node bob's key logged in")

	after, ok := s.GetNodeByID(alices)
	require.True(t, ok)
	assert.True(
		t,
		before.Expiry().Get().Equal(after.Expiry().Get()),
		"alice's expiry stays",
	)
}
