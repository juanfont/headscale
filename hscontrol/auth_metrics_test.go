package hscontrol

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"tailscale.com/tailcfg"
)

var errDB = errors.New("db")

func TestRegisterResult(t *testing.T) {
	for _, tt := range []struct {
		name string
		resp *tailcfg.RegisterResponse
		err  error
		want string
	}{
		{"answered", &tailcfg.RegisterResponse{}, nil, "ok"},
		{"refused in the response", &tailcfg.RegisterResponse{Error: "rejected"}, nil, "refused"},
		{"client error", nil, NewHTTPError(http.StatusUnauthorized, "no", nil), "refused"},
		{"server error", nil, NewHTTPError(http.StatusServiceUnavailable, "down", nil), "error"},
		{"HTTPError without code is a 500", nil, HTTPError{Msg: "x"}, "error"},
		{"plain error", nil, errDB, "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, registerResult(tt.resp, tt.err))
		})
	}
}
