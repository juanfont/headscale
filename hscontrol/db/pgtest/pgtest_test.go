package pgtest

import (
	"errors"
	"net"
	"net/url"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStartKnowsItsServer: a server lets any password in, so one that another test
// started on the port of ours is told apart by more than a login, and a port where
// nothing answers is no server of ours either.
func TestStartKnowsItsServer(t *testing.T) {
	t.Parallel()

	srv, err := Start(t.Context())
	if errors.Is(err, exec.ErrNotFound) {
		t.Skipf("no PostgreSQL here: %s", err)
	}

	require.NoError(t, err)
	t.Cleanup(srv.Cleanup)

	ours, err := url.Parse(srv.DefaultDatabase())
	require.NoError(t, err)
	require.NoError(t, checkOurs(t.Context(), ours.String()))

	other := *ours
	other.User = url.UserPassword(ours.User.Username(), "of another server")
	require.ErrorIs(t, checkOurs(t.Context(), other.String()), errNotOurs)

	// A port that was free a moment ago.
	var lc net.ListenConfig

	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	_, free, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	require.NoError(t, l.Close())

	none := *ours
	none.Host = net.JoinHostPort("localhost", free)
	require.ErrorIs(t, checkOurs(t.Context(), none.String()), errNotOurs)
}
