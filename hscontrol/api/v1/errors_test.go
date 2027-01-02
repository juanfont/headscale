// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// An error answer says what was asked for and why it was not done.
func TestMapErrorSaysWhatAndWhy(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		why    error
		status int
	}{
		{types.ErrRegistrationPayloadTooLarge, http.StatusRequestEntityTooLarge},
		{state.ErrAuthCacheFull, http.StatusServiceUnavailable},
		{state.ErrAuthCacheClosed, http.StatusServiceUnavailable},
		{gorm.ErrRecordNotFound, http.StatusNotFound},
		{state.ErrNodeNotFound, http.StatusNotFound},
		{state.ErrRegistrationExpired, http.StatusNotFound},
		{state.ErrGivenNameTaken, http.StatusBadRequest},
		{types.ErrHostinfoTooLarge, http.StatusBadRequest},
		{gorm.ErrDuplicatedKey, http.StatusConflict},
		{state.ErrNodeKeyInUse, http.StatusConflict},
		{state.ErrAuthCacheEntryExists, http.StatusConflict},
		{io.ErrUnexpectedEOF, http.StatusInternalServerError},
	} {
		err := mapError("registering node", fmt.Errorf("laptop: %w", tt.why))

		var em *huma.ErrorModel
		require.ErrorAs(t, err, &em)
		assert.Equal(t, tt.status, em.Status)
		assert.Equal(t, "registering node: laptop: "+tt.why.Error(), statusMessage(em))
	}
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
