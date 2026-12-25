package state

import (
	"fmt"
	"strings"
	"testing"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLiveNodeKeyKeepsItsNode: while its node key lives, a device stays the
// node it is, whatever auth key it sends, as on Tailscale: the key only wakes
// it, and an expired node must log in anew.
func TestLiveNodeKeyKeepsItsNode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		key     func(alice, bob *types.User) hsdb.NewPreAuthKey
		expired bool
	}{
		{
			name: "other user",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID()}
			},
		},
		{
			name: "other user's tagged key",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID(), Tags: []string{"tag:srv"}}
			},
		},
		{
			name: "oauth client",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{
					CreatedBy: bob.TypedID(),
					ByToken:   true,
					Tags:      []string{"tag:srv"},
				}
			},
		},
		{
			name: "own key, expired node",
			key: func(alice, _ *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: alice.TypedID()}
			},
			expired: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				alice := s.CreateUserForTest("alice")
				bob := s.CreateUserForTest("bob")
				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				_, err := s.SetPolicy(
					[]byte(`{"tagOwners": {"tag:srv": ["alice@", "bob@"]}}`),
				)
				require.NoError(t, err)

				register := func(k hsdb.NewPreAuthKey, nk key.NodePublic, mk key.MachinePublic) (types.NodeView, error) {
					_, secret, err := s.CreateAuthKeyIf(
						k,
						func(TagPolicy) error { return nil },
					)
					require.NoError(t, err)

					nv, _, err := s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret.Key},
							NodeKey:  nk,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
						},
						mk,
					)

					return nv, err
				}

				nk, mk := key.NewNode().Public(), key.NewMachine().Public()
				own, err := register(hsdb.NewPreAuthKey{User: alice.TypedID()}, nk, mk)
				require.NoError(t, err)

				if tc.expired {
					_, _, err := s.SetNodeExpiry(
						own.ID(),
						new(time.Now().Add(-time.Minute)),
					)
					require.NoError(t, err)
				}

				got, err := register(tc.key(alice, bob), nk, mk)
				if tc.expired {
					require.ErrorIs(t, err, ErrNodeKeyExpired)
				} else {
					require.NoError(t, err)
					assert.Equal(t, own.ID(), got.ID(), "the key wakes the node")
				}

				assert.Equal(t, 1, s.ListNodes().Len(), "no second node")

				now, ok := s.GetNodeByID(own.ID())
				require.True(t, ok)
				assert.False(t, now.IsTagged())
				assert.Equal(t, alice.ID, now.UserID().Get())
			})
		})
	}
}

// oldDouble stores the double an older version made: newer under the node and
// machine key of older, older seen last. observer peers with both.
func oldDouble(
	t *testing.T,
	cfg *types.Config,
) (*types.Config, types.NodeView, types.NodeView, types.NodeView) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	alice := s.CreateUserForTest("alice")
	bob := s.CreateUserForTest("bob")
	carol := s.CreateUserForTest("carol")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
	)
	require.NoError(t, err)

	register := func(u *types.User) types.NodeView {
		pak, err := s.CreatePreAuthKey(u.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		nv, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)

		return nv
	}

	observer := register(carol)
	older := register(alice)
	newer := register(bob)

	seen := time.Now().UTC()
	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, machine_key = ?, last_seen = ? WHERE id = ?",
		older.NodeKey().String(),
		older.MachineKey().String(),
		seen.Add(-time.Hour),
		newer.ID(),
	).Error
	require.NoError(t, err)

	err = s.db.DB.Exec(
		"UPDATE nodes SET last_seen = ? WHERE id = ?",
		seen,
		older.ID(),
	).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	return cfg, observer, older, newer
}

// onKey is the nodes that have nodeKey, in the NodeStore and in the database.
func onKey(
	t *testing.T,
	s *State,
	nodeKey key.NodePublic,
) ([]types.NodeID, []types.NodeID) {
	t.Helper()

	var live []types.NodeID

	for _, nv := range s.ListNodes().All() {
		if nv.NodeKey() == nodeKey {
			live = append(live, nv.ID())
		}
	}

	var stored []types.NodeID
	require.NoError(t, s.db.DB.Model(&types.Node{}).
		Where("node_key = ?", nodeKey.String()).
		Order("id").
		Pluck("id", &stored).Error)

	return live, stored
}

// requireOnKey holds that want alone has nodeKey, in the NodeStore, in the
// database and in observer's peers.
func requireOnKey(
	t *testing.T,
	s *State,
	observer types.NodeID,
	nodeKey key.NodePublic,
	want types.NodeID,
	when string,
) {
	t.Helper()

	live, stored := onKey(t, s, nodeKey)
	assert.Equal(t, []types.NodeID{want}, live, "%s: in the NodeStore", when)
	assert.Equal(t, []types.NodeID{want}, stored, "%s: in the database", when)

	var peers []types.NodeID

	for _, p := range s.ListPeers(observer).All() {
		if p.NodeKey() == nodeKey {
			peers = append(peers, p.ID())
		}
	}

	assert.Equal(t, []types.NodeID{want}, peers, "%s: in peers", when)
}

// TestOldDoubleIsPartedAtStart: of nodes an older version let take one node
// key, the one seen last keeps it at a start; the other gets a new one,
// stored, so no later start chooses again.
func TestOldDoubleIsPartedAtStart(
	t *testing.T,
) {
	eachConfig(t, oldDoubleIsPartedAtStart)
}

func oldDoubleIsPartedAtStart(t *testing.T, cfg *types.Config) {
	t.Helper()

	cfg, observer, older, newer := oldDouble(t, cfg)

	for i := range 3 {
		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)

		requireOnKey(
			t,
			s,
			observer.ID(),
			older.NodeKey(),
			older.ID(),
			fmt.Sprint("start ", i),
		)

		other, ok := s.GetNodeByID(newer.ID())
		require.True(t, ok)
		assert.False(t, other.NodeKey().IsZero())

		require.NoError(t, s.Close())
	}
}

// TestNodeKeyOfAnotherMachineIsRefused: node keys are public to every peer, so
// a register under a node key another machine holds is refused, and the
// holder keeps it.
func TestNodeKeyOfAnotherMachineIsRefused(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		victim := s.CreateUserForTest("victim")
		mallory := s.CreateUserForTest("mallory")

		register := func(u *types.User, nk key.NodePublic) (types.NodeView, error) {
			pak, err := s.CreatePreAuthKey(u.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			nv, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				},
				key.NewMachine().Public(),
			)

			return nv, err
		}

		held, err := register(victim, key.NewNode().Public())
		require.NoError(t, err)

		_, err = register(mallory, held.NodeKey())
		require.ErrorIs(t, err, ErrNodeKeyInUse)

		holder, ok := s.GetNodeByNodeKey(held.NodeKey())
		require.True(t, ok)
		assert.Equal(t, held.ID(), holder.ID())
		assert.Equal(t, 1, s.ListNodes().Len())
	})
}

// TestOldDoubleOfTwoMachinesIsPartedToTheFirst: a node key that a second
// machine copied stays with the machine that held it first, though the copy
// was seen last; zero node keys are no device's and are not parted.
func TestOldDoubleOfTwoMachinesIsPartedToTheFirst(t *testing.T) {
	eachConfig(t, oldDoubleOfTwoMachinesIsPartedToTheFirst)
}

func oldDoubleOfTwoMachinesIsPartedToTheFirst(t *testing.T, cfg *types.Config) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	user := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
	)
	require.NoError(t, err)

	register := func() types.NodeView {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		nv, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)

		return nv
	}

	observer, first, copied := register(), register(), register()
	blankA, blankB := register(), register()

	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, last_seen = ? WHERE id = ?",
		first.NodeKey().String(),
		time.Now().UTC(),
		copied.ID(),
	).Error
	require.NoError(t, err)

	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, machine_key = ? WHERE id IN ?",
		key.NodePublic{}.String(),
		blankA.MachineKey().String(),
		[]types.NodeID{blankA.ID(), blankB.ID()},
	).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	requireOnKey(t, s, observer.ID(), first.NodeKey(), first.ID(), "start")

	_, stored := onKey(t, s, key.NodePublic{})
	assert.ElementsMatch(t, []types.NodeID{blankA.ID(), blankB.ID()}, stored)
}

// TestLoginPartsTheNodeKey: a browser login under a node key that a node of the
// same machine has, as another user's login with no new node key makes, gives
// that node a new node key in the same write, which ends its sessions; also
// when the login's node had the key before. An auth key's login under the live
// key only wakes the node, and parts nothing.
func TestLoginPartsTheNodeKey(t *testing.T) {
	for _, method := range []string{util.RegisterMethodCLI, util.RegisterMethodOIDC} {
		for _, steps := range []string{"AB", "ABA", "AB+key"} {
			t.Run(method+"/"+steps, func(t *testing.T) {
				eachConfig(t, func(t *testing.T, cfg *types.Config) {
					t.Helper()
					loginsPartTheKey(t, cfg, method, steps)
				})
			})
		}
	}
}

// loginsPartTheKey runs steps on one machine under one node key: A or B a
// browser login by alice or bob, "+key" a login with an auth key of alice's.
func loginsPartTheKey(t *testing.T, cfg *types.Config, method, steps string) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	users := map[byte]*types.User{
		'A': s.CreateUserForTest("alice"),
		'B': s.CreateUserForTest("bob"),
	}
	carol := s.CreateUserForTest("carol")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
	)
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(carol.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	observer, err := registerWithKey(s, pak.Key)
	require.NoError(t, err)

	nk, mk := key.NewNode().Public(), key.NewMachine().Public()

	var holder types.NodeView

	keys := func() map[types.NodeID]key.NodePublic {
		out := make(map[types.NodeID]key.NodePublic)
		for _, nv := range s.ListNodes().All() {
			out[nv.ID()] = nv.NodeKey()
		}

		return out
	}

	for step := range strings.SplitSeq(strings.ReplaceAll(steps, "+", " +"), " ") {
		for i := range len(step) {
			if step[i] != '+' {
				nv, c := browserLogin(t, s, mk, nk, users[step[i]], method)
				if holder.Valid() && holder.ID() != nv.ID() {
					// Apart from the login's change: the taker's own session
					// takes that as about itself alone.
					require.Len(t, c, 2, "the parted nodes' change goes apart")
					assert.Contains(
						t,
						c[1].EndedSessions,
						holder.ID(),
						"the parted node's sessions end",
					)
					assert.NotEqual(t, nv.ID(), c[1].OriginNode)
				}

				holder = nv

				continue
			}

			alicesKey, err := s.CreatePreAuthKey(
				users['A'].TypedID(),
				true,
				false,
				nil,
				nil,
			)
			require.NoError(t, err)

			before := keys()

			woken, c, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: alicesKey.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				},
				mk,
			)
			require.NoError(t, err)
			require.Equal(t, holder.ID(), woken.ID(), "an auth key wakes the holder")

			for _, c := range c {
				assert.Empty(t, c.EndedSessions)
			}

			assert.Equal(t, before, keys(), "an auth key's wake parts nothing")

			break
		}
	}

	requireOnKey(t, s, observer.ID(), nk, holder.ID(), "running")
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	requireOnKey(t, s, observer.ID(), nk, holder.ID(), "after a restart")
}

// browserLogin logs user in on machine mk under node key nk.
func browserLogin(
	t *testing.T,
	s *State,
	mk key.MachinePublic,
	nk key.NodePublic,
	user *types.User,
	method string,
) (types.NodeView, []change.Change) {
	t.Helper()

	nv, c, err := tryBrowserLogin(t, s, mk, nk, user, method)
	require.NoError(t, err)

	return nv, c
}

func tryBrowserLogin(
	t *testing.T,
	s *State,
	mk key.MachinePublic,
	nk key.NodePublic,
	user *types.User,
	method string,
) (types.NodeView, []change.Change, error) {
	t.Helper()

	id := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(
		id,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: mk,
			NodeKey:    nk,
			Hostname:   "laptop",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
		}),
	))

	return s.HandleNodeFromAuthPath(id, types.UserID(user.ID), nil, method)
}

// TestHiddenNodeOfADoubleLogsIn: a browser login of the node a start parted
// from an old double gives it the key back and parts the other, running and
// after a restart.
func TestHiddenNodeOfADoubleLogsIn(
	t *testing.T,
) {
	eachConfig(t, hiddenNodeOfADoubleLogsIn)
}

func hiddenNodeOfADoubleLogsIn(t *testing.T, cfg *types.Config) {
	t.Helper()

	cfg, observer, older, newer := oldDouble(t, cfg)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	nv, _ := browserLogin(
		t,
		s,
		older.MachineKey(),
		older.NodeKey(),
		&types.User{ID: newer.User().ID()},
		util.RegisterMethodCLI,
	)
	require.Equal(t, newer.ID(), nv.ID(), "the login takes bob's node")

	requireOnKey(t, s, observer.ID(), older.NodeKey(), newer.ID(), "running")
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	requireOnKey(t, s, observer.ID(), older.NodeKey(), newer.ID(), "after a restart")
}

// TestDeletedTakerGivesTheKeyToNone: a node that lost its node key to a login
// does not get it back when the taker is deleted; only its own login brings
// it back.
func TestDeletedTakerGivesTheKeyToNone(
	t *testing.T,
) {
	eachConfig(t, deletedTakerGivesTheKeyToNone)
}

func deletedTakerGivesTheKeyToNone(t *testing.T, cfg *types.Config) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	nk, mk := key.NewNode().Public(), key.NewMachine().Public()

	first, _ := browserLogin(t, s, mk, nk, alice, util.RegisterMethodCLI)
	taker, _ := browserLogin(t, s, mk, nk, bob, util.RegisterMethodCLI)
	require.NotEqual(t, first.ID(), taker.ID())

	_, err = s.DeleteNode(taker)
	require.NoError(t, err)

	_, ok := s.GetNodeByNodeKey(nk)
	assert.False(t, ok, "the node key answers for no node")

	again, _ := browserLogin(t, s, mk, nk, alice, util.RegisterMethodCLI)
	assert.Equal(t, first.ID(), again.ID())

	got, ok := s.GetNodeByNodeKey(nk)
	require.True(t, ok)
	assert.Equal(t, first.ID(), got.ID())
}

// TestFailedLoginPartsNothing: the new node key of the node a login takes the
// key from is stored in the login's transaction, so a login that fails
// changes neither node.
func TestFailedLoginPartsNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		// again logs bob in a second time, so the failing login updates a node.
		again bool
	}{
		{name: "new-node"},
		{name: "existing-node", again: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachConfig(t, func(t *testing.T, cfg *types.Config) {
				t.Helper()
				failedLoginPartsNothing(t, cfg, tc.again)
			})
		})
	}
}

func failedLoginPartsNothing(t *testing.T, cfg *types.Config, again bool) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	mk := key.NewMachine().Public()

	var bobs types.NodeView
	if again {
		bobs, _ = browserLogin(
			t,
			s,
			mk,
			key.NewNode().Public(),
			bob,
			util.RegisterMethodCLI,
		)
	}

	nk := key.NewNode().Public()
	first, _ := browserLogin(t, s, mk, nk, alice, util.RegisterMethodCLI)
	nodes := s.ListNodes().Len()

	// The write that parts alice's node fails, after the login's own.
	refuseNodeKeyWrite(t, s, first.ID())

	_, _, err = tryBrowserLogin(t, s, mk, nk, bob, util.RegisterMethodCLI)
	require.Error(t, err)

	requireOnKeyAlone(t, s, nk, first.ID())
	assert.Equal(t, nodes, s.ListNodes().Len())

	if again {
		now, ok := s.GetNodeByID(bobs.ID())
		require.True(t, ok)
		assert.Equal(t, bobs.NodeKey(), now.NodeKey())

		stored, err := hsdb.GetNodeByID(s.db.DB, bobs.ID())
		require.NoError(t, err)
		assert.Equal(t, bobs.NodeKey(), stored.NodeKey)
	}
}

// requireOnKeyAlone holds that want alone has nodeKey, in the NodeStore and in
// the database.
func requireOnKeyAlone(
	t *testing.T,
	s *State,
	nodeKey key.NodePublic,
	want types.NodeID,
) {
	t.Helper()

	live, stored := onKey(t, s, nodeKey)
	assert.Equal(t, []types.NodeID{want}, live)
	assert.Equal(t, []types.NodeID{want}, stored)
}

// TestLoginRefusesANodeKeyAnotherMachineStored: a login under a node key that
// a node of another machine holds is refused, also when that node is stored
// but not yet published, and the holder keeps its key.
func TestLoginRefusesANodeKeyAnotherMachineStored(t *testing.T) {
	eachConfig(t, loginRefusesANodeKeyAnotherMachineStored)
}

func loginRefusesANodeKeyAnotherMachineStored(t *testing.T, cfg *types.Config) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	nk := key.NewNode().Public()

	held, _ := browserLogin(
		t,
		s,
		key.NewMachine().Public(),
		nk,
		alice,
		util.RegisterMethodCLI,
	)

	// Stored, not yet in the NodeStore.
	s.DeleteNodeFromStoreForTest(held.ID())

	_, _, err = tryBrowserLogin(
		t,
		s,
		key.NewMachine().Public(),
		nk,
		bob,
		util.RegisterMethodCLI,
	)
	require.ErrorIs(t, err, ErrNodeKeyInUse)

	_, stored := onKey(t, s, nk)
	assert.Equal(t, []types.NodeID{held.ID()}, stored)
}

// TestPersistKeepsAPartedNodeKey: between a login's COMMIT and its publish,
// the NodeStore still has the old node key of the node it parted; an ordinary
// persist of that node must not write the old key back.
func TestPersistKeepsAPartedNodeKey(
	t *testing.T,
) {
	eachConfig(t, persistKeepsAPartedNodeKey)
}

func persistKeepsAPartedNodeKey(t *testing.T, cfg *types.Config) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice := s.CreateUserForTest("alice")
	nk, mk := key.NewNode().Public(), key.NewMachine().Public()

	parted, _ := browserLogin(t, s, mk, nk, alice, util.RegisterMethodCLI)

	// The login's write, without its publish.
	fresh, err := hsdb.Write(
		s.db.DB,
		func(tx *gorm.DB) (map[types.NodeID]key.NodePublic, error) {
			return hsdb.PartNodeKey(tx, nk, 0, mk, nil, false)
		},
	)
	require.NoError(t, err)
	require.Contains(t, fresh, parted.ID())

	mem, ok := s.GetNodeByID(parted.ID())
	require.True(t, ok)
	require.Equal(t, nk, mem.NodeKey())

	_, err = s.persistNode(mem)
	require.NoError(t, err)

	stored, err := hsdb.GetNodeByID(s.db.DB, parted.ID())
	require.NoError(t, err)
	assert.Equal(t, fresh[parted.ID()], stored.NodeKey)
}

// TestRetriedLoginPartsTheKeyInMemory: a login whose write committed but whose
// answer was lost left the parted node on the key in memory only; the retry
// finds no other row on the key and must still part that node.
func TestRetriedLoginPartsTheKeyInMemory(t *testing.T) {
	eachConfig(t, retriedLoginPartsTheKeyInMemory)
}

func retriedLoginPartsTheKeyInMemory(t *testing.T, cfg *types.Config) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	nk, mk := key.NewNode().Public(), key.NewMachine().Public()

	bobs, _ := browserLogin(t, s, mk, key.NewNode().Public(), bob, util.RegisterMethodCLI)
	held, _ := browserLogin(t, s, mk, nk, alice, util.RegisterMethodCLI)

	// The write of bob's login under nk, without its publish.
	require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", held.ID()).
		Update("node_key", key.NewNode().Public().String()).Error)
	require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", bobs.ID()).
		Update("node_key", nk.String()).Error)

	again, _ := browserLogin(t, s, mk, nk, bob, util.RegisterMethodCLI)
	require.Equal(t, bobs.ID(), again.ID())

	requireOnKeyAlone(t, s, nk, bobs.ID())

	mem, ok := s.GetNodeByID(held.ID())
	require.True(t, ok)

	stored, err := hsdb.GetNodeByID(s.db.DB, held.ID())
	require.NoError(t, err)
	assert.Equal(t, stored.NodeKey, mem.NodeKey(), "memory and disk agree")
}

// eachConfig runs test on SQLite and on PostgreSQL.
func eachConfig(t *testing.T, test func(t *testing.T, cfg *types.Config)) {
	t.Helper()

	t.Run("sqlite", func(t *testing.T) {
		test(t, persistTestConfig(t.TempDir()+"/headscale.db"))
	})
	t.Run("postgres", func(t *testing.T) { test(t, postgresTestConfig(t)) })
}

// refuseNodeKeyWrite makes every write of node id's node key fail.
func refuseNodeKeyWrite(t *testing.T, s *State, id types.NodeID) {
	t.Helper()

	stmts := []string{fmt.Sprintf(
		`CREATE TRIGGER refuse BEFORE UPDATE OF node_key ON nodes
		WHEN OLD.id = %d BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		id,
	)}

	if s.cfg.Database.Type == types.DatabasePostgres {
		stmts = []string{
			`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
			AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`,
			fmt.Sprintf(
				`CREATE TRIGGER refuse BEFORE UPDATE OF node_key ON nodes
				FOR EACH ROW WHEN (OLD.id = %d) EXECUTE FUNCTION refuse()`,
				id,
			),
		}
	}

	for _, stmt := range stmts {
		require.NoError(t, s.db.DB.Exec(stmt).Error)
	}
}
