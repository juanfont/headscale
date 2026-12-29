package state

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestDeletesAndLoginsTakeRowsInOneOrder: the delete of a user, the deletes of
// its keys and logins with those keys, all at once, never wait on each other
// in a cycle on PostgreSQL.
func TestDeletesAndLoginsTakeRowsInOneOrder(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		userDelete, keys, logins bool
	}{
		{name: "user and key deletes", userDelete: true, keys: true},
		{name: "key deletes and logins", keys: true, logins: true},
		{name: "all", userDelete: true, keys: true, logins: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deletesAndLogins(t, tc.userDelete, tc.keys, tc.logins)
		})
	}
}

func deletesAndLogins(t *testing.T, userDelete, keys, logins bool) {
	t.Helper()

	cfg := postgresTestConfig(t)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {"tag:srv": []}}`))
	require.NoError(t, err)

	deadlocks := func(s *State) int64 {
		var n int64

		require.NoError(t, s.db.DB.Raw(
			"SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
		).Scan(&n).Error)

		return n
	}
	before := deadlocks(s)

	login := func(secret string, machine key.MachinePublic) error {
		_, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
			},
			machine,
		)

		return err
	}

	var (
		mu     sync.Mutex
		failed []string
	)

	const rounds = 100

	for i := range rounds {
		user := s.CreateUserForTest(fmt.Sprintf("user%d", i))
		require.NoError(t, s.UpdatePolicyManagerUsersForTest())

		// Every other round the user's key is ephemeral: its delete then
		// starts on the key, else on the nodes.
		own, ownSecret, err := s.CreateAuthKeyIf(hsdb.NewPreAuthKey{
			User:      user.TypedID(),
			Reusable:  true,
			Ephemeral: i%2 == 0,
		}, func(TagPolicy) error { return nil })
		require.NoError(t, err)

		made, madeSecret, err := s.CreateAuthKeyIf(hsdb.NewPreAuthKey{
			CreatedBy: user.TypedID(),
			Tags:      []string{"tag:srv"},
			Reusable:  true,
			Ephemeral: true,
		}, func(TagPolicy) error { return nil })
		require.NoError(t, err)

		ownMachine, madeMachine := key.NewMachine().Public(), key.NewMachine().Public()
		require.NoError(t, login(ownSecret.Key, ownMachine))
		require.NoError(t, login(madeSecret.Key, madeMachine))

		start := make(chan struct{})

		var wg sync.WaitGroup

		var ops []func() error
		if userDelete {
			ops = append(ops, func() error {
				_, _, err := s.DeleteUserIf(types.UserID(user.ID), true, false, "")

				return err
			})
		}

		if keys {
			ops = append(ops,
				func() error { return s.DeletePreAuthKey(own.ID) },
				func() error { return s.DeletePreAuthKey(made.ID) },
			)
		}

		if logins {
			ops = append(ops,
				func() error { return login(ownSecret.Key, ownMachine) },
				func() error { return login(madeSecret.Key, madeMachine) },
				func() error { return login(ownSecret.Key, key.NewMachine().Public()) },
			)
		}

		for _, op := range ops {
			wg.Go(func() {
				<-start

				err := op()
				if err != nil && strings.Contains(err.Error(), "deadlock") {
					mu.Lock()
					defer mu.Unlock()

					failed = append(failed, err.Error())
				}
			})
		}

		close(start)
		wg.Wait()
	}

	// A backend reports its counts when it goes; open the database again.
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)

	t.Cleanup(func() { s.Close() })

	assert.Empty(t, failed)
	assert.Zero(t, deadlocks(s)-before, "deadlocks in %d rounds", rounds)
}
