package state

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Each policy check compiles against every node, so checks run one at a
// time: one sent to the API gives up, a reload waits its turn.
func TestPolicyCheckOneAtATime(t *testing.T) {
	prev := policyCheckWait
	policyCheckWait = 10 * time.Millisecond

	t.Cleanup(func() { policyCheckWait = prev })

	s := newRetagTestState(t)

	_, _, err := s.UpdatePolicy([]byte(policyOpen))
	require.NoError(t, err)

	entered, release := make(chan struct{}), make(chan struct{})

	s.SetPreparePolicyHookForTesting(func() {
		entered <- struct{}{}

		<-release
	})

	first := make(chan error, 1)

	go func() { first <- s.ValidatePolicy([]byte(policyOpen)) }()

	<-entered
	s.SetPreparePolicyHookForTesting(nil)

	require.ErrorIs(t, s.ValidatePolicy([]byte(policyOpen)), ErrPolicyCheckBusy)

	_, _, err = s.UpdatePolicy([]byte(policyOpen))
	require.ErrorIs(t, err, ErrPolicyCheckBusy)

	reloaded := make(chan error, 1)

	go func() {
		_, err := s.ReloadPolicy()
		reloaded <- err
	}()

	select {
	case err := <-reloaded:
		t.Fatalf("reload did not wait for the check running: %v", err)
	case <-time.After(5 * policyCheckWait):
	}

	close(release)
	require.NoError(t, <-first)
	require.NoError(t, <-reloaded, "a reload waits its turn")
}
