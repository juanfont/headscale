package state

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func newTestStateForSSHCheck(t *testing.T) *State {
	t.Helper()

	s := newRetagTestState(t)

	user := s.CreateUserForTest("ssh-user")
	for i := range 10 {
		node := s.CreateRegisteredNodeForTest(user, fmt.Sprintf("ssh-node-%d", i))
		node.User = user
		s.nodeStore.PutNode(*node)
	}

	return s
}

func TestSSHCheckAuth(t *testing.T) {
	s := newTestStateForSSHCheck(t)

	src := types.NodeID(1)
	dst := types.NodeID(2)
	otherDst := types.NodeID(3)
	otherSrc := types.NodeID(4)

	// No record initially
	_, ok := s.GetLastSSHAuth(src, dst)
	require.False(t, ok)

	// Record auth for (src, dst)
	s.SetLastSSHAuth(src, dst)

	// Same src+dst: found
	authTime, ok := s.GetLastSSHAuth(src, dst)
	require.True(t, ok)
	assert.WithinDuration(t, time.Now(), authTime, time.Second)

	// Same src, different dst: not found (auth is per-pair)
	_, ok = s.GetLastSSHAuth(src, otherDst)
	require.False(t, ok)

	// Different src: not found
	_, ok = s.GetLastSSHAuth(otherSrc, dst)
	require.False(t, ok)
}

// TestSSHCheckAuthKeptUnderItsPolicy records an approval under the policy in
// force before the install that put it there tidies the approvals: it stays.
func TestSSHCheckAuthKeptUnderItsPolicy(t *testing.T) {
	s := newTestStateForSSHCheck(t)

	s.SetLastSSHAuth(types.NodeID(1), types.NodeID(2))
	s.policyInstalled()

	_, ok := s.GetLastSSHAuth(types.NodeID(1), types.NodeID(2))
	require.True(t, ok)
}

func TestSSHCheckAuthConcurrent(t *testing.T) {
	s := newTestStateForSSHCheck(t)

	var wg sync.WaitGroup

	for i := range 100 {
		wg.Go(func() {
			src := types.NodeID(uint64(i%10 + 1)) //nolint:gosec
			dst := types.NodeID(uint64(i%5 + 10)) //nolint:gosec

			s.SetLastSSHAuth(src, dst)
			s.GetLastSSHAuth(src, dst)
		})
	}

	wg.Wait()

	// Clear concurrently with reads
	wg.Go(func() {
		s.dropStaleSSHCheckAuth()
	})

	wg.Go(func() {
		s.GetLastSSHAuth(types.NodeID(1), types.NodeID(2))
	})

	wg.Wait()
}

func TestSSHCheckAuthFollowsSourceOwner(t *testing.T) {
	for _, tt := range []struct {
		name   string
		tagged bool
		kept   bool
	}{
		{"convert", false, false},
		{"retag", true, false},
		{"user_change", false, false},
		{"delete", false, false},
		{"destination_change", false, true},
		{"rekey", false, true},
		{"same_tags", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStateForSSHCheck(t)
			_, err := s.SetPolicy(
				[]byte(`{"tagOwners":{"tag:ci":["ssh-user@"],"tag:ops":["ssh-user@"]}}`),
			)
			require.NoError(t, err)

			src, dst := types.NodeID(1), types.NodeID(2)
			if tt.tagged {
				_, _, err = s.SetNodeTags(src, []string{"tag:ci", "tag:ops"})
				require.NoError(t, err)
			}

			s.SetLastSSHAuth(src, dst)
			at, ok := s.GetLastSSHAuth(src, dst)
			require.True(t, ok)

			switch tt.name {
			case "convert", "destination_change":
				id := src
				if tt.name == "destination_change" {
					id = dst
				}

				_, _, err = s.SetNodeTags(id, []string{"tag:ci"})
				require.NoError(t, err)
			case "retag":
				_, _, err = s.SetNodeTags(src, []string{"tag:ops"})
				require.NoError(t, err)
			case "user_change":
				other := s.CreateUserForTest("other-user")
				_, ok = s.nodeStore.UpdateNode(src, func(n *types.Node) {
					n.UserID = &other.ID
					n.User = other
				})
				require.True(t, ok)
			case "delete":
				node, ok := s.GetNodeByID(src)
				require.True(t, ok)

				_, err = s.DeleteNode(node)
				require.NoError(t, err)
			case "rekey":
				_, ok = s.nodeStore.UpdateNode(
					src,
					func(n *types.Node) { n.NodeKey = key.NewNode().Public() },
				)
				require.True(t, ok)
			case "same_tags":
				_, ok = s.nodeStore.UpdateNode(src, func(n *types.Node) {
					n.Tags = []string{"tag:ops", "tag:ci"}
				})
				require.True(t, ok)
			}

			last, ok := s.GetLastSSHAuth(src, dst)
			assert.Equal(t, tt.kept, ok)

			if tt.kept {
				assert.Equal(t, at, last)
			} else {
				assert.True(t, last.IsZero())
			}
		})
	}
}

func TestSSHCheckAuthExpiresWithSource(t *testing.T) {
	s := newTestStateForSSHCheck(t)
	src, dst, other := types.NodeID(1), types.NodeID(2), types.NodeID(3)
	s.SetLastSSHAuth(src, dst)
	s.SetLastSSHAuth(src, other)
	s.SetLastSSHAuth(dst, src)
	s.SetLastSSHAuth(dst, other)
	node, ok := s.GetNodeByID(src)
	require.True(t, ok)

	expiry := time.Now()
	_, _, err := s.SetNodeExpiry(src, &expiry)
	require.NoError(t, err)

	for _, destination := range []types.NodeID{dst, other} {
		_, ok = s.GetLastSSHAuth(src, destination)
		assert.False(t, ok)
	}

	for _, destination := range []types.NodeID{src, other} {
		_, ok = s.GetLastSSHAuth(dst, destination)
		assert.True(t, ok)
	}

	userID := types.UserID(node.UserID().Get())
	pak, err := s.CreatePreAuthKey(&userID, true, false, nil, nil)
	require.NoError(t, err)
	reauthenticated, _, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname()},
			Expiry:   time.Now().Add(24 * time.Hour),
		},
		node.MachineKey(),
	)
	require.NoError(t, err)
	require.Equal(t, src, reauthenticated.ID())
	require.False(t, reauthenticated.IsExpired())

	for _, destination := range []types.NodeID{dst, other} {
		_, ok = s.GetLastSSHAuth(src, destination)
		assert.False(t, ok, "pre-auth key relogin must require a new SSH check")
	}
}

func TestSSHCheckAuthKeepsApprovalOnExpiryExtension(t *testing.T) {
	future := time.Now().Add(24 * time.Hour)

	zero := time.Time{}
	for name, expiry := range map[string]*time.Time{
		"future": &future, "disabled": nil, "zero": &zero,
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestStateForSSHCheck(t)
			src, dst := types.NodeID(1), types.NodeID(2)
			s.SetLastSSHAuth(src, dst)
			before, ok := s.GetLastSSHAuth(src, dst)
			require.True(t, ok)

			_, _, err := s.SetNodeExpiry(src, expiry)
			require.NoError(t, err)

			after, ok := s.GetLastSSHAuth(src, dst)
			require.True(t, ok)
			assert.Equal(t, before, after)
		})
	}
}

// renewInStore renews the node's key expiry in the NodeStore, as a login did.
func renewInStore(s *State, id types.NodeID) {
	s.nodeStore.UpdateNode(id, func(n *types.Node) {
		n.Expiry = new(time.Now().Add(24 * time.Hour))
	})
}

// TestSSHCheckAuthExpiresWithinBatch: a write that shares the expiry's
// NodeStore batch renews the node before SetNodeExpiry sees it, so the expiry
// must forget approvals from what its own write saw. A login no longer does
// that (it publishes a committed write and keeps later fields), so the
// renewal here is a NodeStore write of its own.
func TestSSHCheckAuthExpiresWithinBatch(t *testing.T) {
	s := newTestStateForSSHCheck(t)
	src, dst := types.NodeID(1), types.NodeID(2)
	s.SetLastSSHAuth(src, dst)

	// Hold the writer so the expiry and the renewal land in one batch, in
	// this order.
	entered, release := make(chan struct{}), make(chan struct{})

	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()

	go s.nodeStore.UpdateNode(dst, func(*types.Node) {
		close(entered)
		<-release
	})

	<-entered

	expiry := time.Now()
	expiryDone := make(chan error, 1)

	go func() {
		_, _, err := s.SetNodeExpiry(src, &expiry)
		expiryDone <- err
	}()

	waitParkedOnWriteQueue(t, "SetNodeExpiry")

	renewDone := make(chan struct{})

	go func() {
		defer close(renewDone)

		renewInStore(s, src)
	}()

	waitParkedOnWriteQueue(t, "renewInStore")

	releaseOnce()
	require.NoError(t, <-expiryDone)
	<-renewDone

	renewed, ok := s.GetNodeByID(src)
	require.True(t, ok)
	require.False(t, renewed.IsExpired(), "precondition: the relogin renewed the node")

	_, ok = s.GetLastSSHAuth(src, dst)
	assert.False(t, ok, "expiry must forget the approval")
}

// TestSSHCheckAuthOlderNeverReplacesNewer: an approval of an older policy,
// recorded late, leaves one of a newer policy as it is.
func TestSSHCheckAuthOlderNeverReplacesNewer(t *testing.T) {
	s := newTestStateForSSHCheck(t)

	older := s.inForce(1, 2)
	newer := older
	newer.Policy++

	s.RecordSSHAuth(newer, 1, 2)
	s.RecordSSHAuth(older, 1, 2)

	_, ok := s.LastSSHAuth(newer, 1, 2)
	require.True(t, ok, "the newer approval stays")
}

// TestSSHCheckAuthTidyKeepsNewer: the tidy after an install drops approvals
// of older policies only; one of a policy newer than it reads stays.
func TestSSHCheckAuthTidyKeepsNewer(t *testing.T) {
	s := newTestStateForSSHCheck(t)

	newer := s.inForce(1, 2)
	newer.Policy++

	s.RecordSSHAuth(newer, 1, 2)
	s.dropStaleSSHCheckAuth()

	_, ok := s.LastSSHAuth(newer, 1, 2)
	require.True(t, ok, "the newer approval stays")
}
