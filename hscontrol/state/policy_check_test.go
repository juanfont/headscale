package state

import (
	"context"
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

	go func() { first <- s.ValidatePolicy(t.Context(), []byte(policyOpen)) }()

	<-entered
	s.SetPreparePolicyHookForTesting(nil)

	require.ErrorIs(
		t,
		s.ValidatePolicy(t.Context(), []byte(policyOpen)),
		ErrPolicyCheckBusy,
	)

	neverMatches := func(PolicyDocument) bool { return false }
	_, _, err = s.UpdatePolicyTextIf(t.Context(), []byte(policyOpen), neverMatches)
	require.ErrorIs(t, err, ErrPolicyCheckBusy)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, _, err = s.UpdatePolicyIf(ctx, []byte(policyOpen), neverMatches)
	require.ErrorIs(t, err, context.Canceled)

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

func TestPolicyCancelledDuringPreparation(t *testing.T) {
	s := newRetagTestState(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	s.SetPreparePolicyHookForTesting(cancel)
	before := s.Policy()
	_, changes, err := s.UpdatePolicyIf(ctx, []byte(policyOpen), nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, changes)
	require.Equal(t, before, s.Policy())
}
