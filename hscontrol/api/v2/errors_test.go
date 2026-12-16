package apiv2

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMapErrorNodeGoneMidWrite pins that a write whose node was deleted after
// it was read is not-found, as in /api/v1 and the CLI API.
func TestMapErrorNodeGoneMidWrite(t *testing.T) {
	t.Parallel()

	err := mapError(
		"setting expiry",
		fmt.Errorf("%w: %d", state.ErrNodeNotInNodeStore, 1),
	)

	var statusErr huma.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusNotFound, statusErr.GetStatus())
}

// A policy check that waited out the one running is the server's to retry.
func TestMapErrorPolicyCheckBusy(t *testing.T) {
	t.Parallel()

	err := mapError(
		"setting policy",
		fmt.Errorf("checking: %w", state.ErrPolicyCheckBusy),
	)

	var statusErr huma.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusServiceUnavailable, statusErr.GetStatus())

	var headersErr huma.HeadersError
	require.ErrorAs(t, err, &headersErr)
	assert.Equal(t, "10", headersErr.GetHeaders().Get("Retry-After"))
}
