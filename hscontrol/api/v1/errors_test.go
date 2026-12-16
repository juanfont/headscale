// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
