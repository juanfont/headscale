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

	err := mapError("setting expiry", fmt.Errorf("%w: %d", state.ErrNodeNotInNodeStore, 1))

	var statusErr huma.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusNotFound, statusErr.GetStatus())
}
