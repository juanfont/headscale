package hscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/hashicorp/golang-lru/v2/expirable"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestDoOIDCAuthorization(t *testing.T) {
	testCases := []struct {
		name    string
		cfg     *types.OIDCConfig
		claims  *types.OIDCClaims
		wantErr bool
	}{
		{
			name:    "verified email domain",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{"test.com"},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{},
			},
			claims: &types.OIDCClaims{
				Email:         "user@test.com",
				EmailVerified: true,
			},
		},
		{
			name:    "verified email user",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{"user@test.com"},
				AllowedGroups:        []string{},
			},
			claims: &types.OIDCClaims{
				Email:         "user@test.com",
				EmailVerified: true,
			},
		},
		{
			name:    "unverified email domain",
			wantErr: true,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{"test.com"},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{},
			},
			claims: &types.OIDCClaims{
				Email:         "user@test.com",
				EmailVerified: false,
			},
		},
		{
			name:    "group member",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{"test"},
			},
			claims: &types.OIDCClaims{Groups: []string{"test"}},
		},
		{
			name:    "non group member",
			wantErr: true,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{"nope"},
			},
			claims: &types.OIDCClaims{Groups: []string{"testo"}},
		},
		{
			name:    "group member but bad domain",
			wantErr: true,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{"user@good.com"},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{"test group"},
			},
			claims: &types.OIDCClaims{
				Groups:        []string{"test group"},
				Email:         "bad@bad.com",
				EmailVerified: true,
			},
		},
		{
			name:    "all checks pass",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{"test.com"},
				AllowedEmails:        []string{"user@test.com"},
				AllowedGroups:        []string{"test group"},
			},
			claims: &types.OIDCClaims{
				Groups:        []string{"test group"},
				Email:         "user@test.com",
				EmailVerified: true,
			},
		},
		{
			name:    "all checks pass with unverified email",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: false,
				AllowedDomains:       []string{"test.com"},
				AllowedEmails:        []string{"user@test.com"},
				AllowedGroups:        []string{"test group"},
			},
			claims: &types.OIDCClaims{
				Groups:        []string{"test group"},
				Email:         "user@test.com",
				EmailVerified: false,
			},
		},
		{
			name:    "fail on unverified email",
			wantErr: true,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{"test.com"},
				AllowedEmails:        []string{"user@test.com"},
				AllowedGroups:        []string{"test group"},
			},
			claims: &types.OIDCClaims{
				Groups:        []string{"test group"},
				Email:         "user@test.com",
				EmailVerified: false,
			},
		},
		{
			name:    "unverified email user only",
			wantErr: true,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{"user@test.com"},
				AllowedGroups:        []string{},
			},
			claims: &types.OIDCClaims{
				Email:         "user@test.com",
				EmailVerified: false,
			},
		},
		{
			name:    "no filters configured",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{},
			},
			claims: &types.OIDCClaims{
				Email:         "anyone@anywhere.com",
				EmailVerified: false,
			},
		},
		{
			name:    "multiple allowed groups second matches",
			wantErr: false,
			cfg: &types.OIDCConfig{
				RequireVerifiedEmail: true,
				AllowedDomains:       []string{},
				AllowedEmails:        []string{},
				AllowedGroups:        []string{"group1", "group2", "group3"},
			},
			claims: &types.OIDCClaims{Groups: []string{"group2"}},
		},
	}

	for _, tC := range testCases {
		t.Run(tC.name, func(t *testing.T) {
			err := doOIDCAuthorization(tC.cfg, tC.claims)
			if ((err != nil) && !tC.wantErr) || ((err == nil) && tC.wantErr) {
				t.Errorf(
					"bad authorization: %s > want=%v | got=%v",
					tC.name,
					tC.wantErr,
					err,
				)
			}
		})
	}
}

// TestSetCSRFCookieSameSite verifies the OIDC state/nonce CSRF cookies carry an
// explicit SameSite=Lax attribute. Lax (not Strict) is required because the
// OIDC callback is a cross-site top-level GET navigation from the IdP that must
// still carry the cookie — Strict would drop it and break login. The cookie
// previously set no SameSite (despite a comment claiming it did), leaving
// browsers that do not default to Lax sending it on cross-site requests.
func TestSetCSRFCookieSameSite(t *testing.T) {
	a := &AuthProviderOIDC{serverURL: "http://hs.example.com"}
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"/auth/abcdef0123456789",
		nil,
	)

	a.setCSRFCookie(w, r, "state", "state-value")

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(
		t,
		http.SameSiteLaxMode,
		cookies[0].SameSite,
		"OIDC CSRF cookie must explicitly set SameSite=Lax",
	)
}

// TestExtractCodeAndStateParam covers the callback's first trust-boundary
// checks: a code or provider error is required, and a too-short state is rejected before
// getCookieName can slice out of range.
func TestExtractCodeAndStateParam(t *testing.T) {
	_, _, err := extractCodeAndStateParamFromRequest(
		httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/oidc/callback",
			nil,
		),
	)
	require.Error(t, err)

	_, _, err = extractCodeAndStateParamFromRequest(
		httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/oidc/callback?code=c&state=abc",
			nil,
		),
	)
	require.ErrorIs(t, err, errOIDCStateTooShort)

	code, state, err := extractCodeAndStateParamFromRequest(
		httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/oidc/callback?code=c&state=abcdef0123",
			nil,
		),
	)
	require.NoError(t, err)
	assert.Equal(t, "c", code)
	assert.Equal(t, "abcdef0123", state)
}

// TestGetAuthInfoFromStateSingleUse asserts a consumed OIDC state cannot be
// resolved twice, so a replayed callback cannot re-bind the same session.
func TestGetAuthInfoFromStateSingleUse(t *testing.T) {
	a := &AuthProviderOIDC{
		authCache: expirable.NewLRU[string, AuthInfo](16, nil, time.Minute),
	}
	t.Cleanup(a.authCache.Close)
	a.authCache.Add("state-x", AuthInfo{Registration: true})

	got := a.getAuthInfoFromState("state-x")
	require.NotNil(t, got)
	assert.True(t, got.Registration)

	assert.Nil(
		t,
		a.getAuthInfoFromState("state-x"),
		"a consumed state must not resolve again",
	)
}

func newOIDCPendingProvider(t *testing.T, capacity int) *AuthProviderOIDC {
	t.Helper()

	a := &AuthProviderOIDC{
		h:         createTestApp(t),
		serverURL: "https://headscale.example",
		cfg:       &types.OIDCConfig{},
		oauth2Config: &oauth2.Config{
			ClientID: "headscale-test",
			Endpoint: oauth2.Endpoint{
				AuthURL:   "https://issuer.example/authorize",
				AuthStyle: oauth2.AuthStyleInParams,
			},
		},
	}
	t.Cleanup(func() { require.NoError(t, a.h.state.Close()) })

	a.authCache = expirable.NewLRU[string, AuthInfo](
		capacity+authCacheSSHReserve,
		func(_ string, info AuthInfo) {
			if info.Registration {
				a.authCacheRegistrations.Add(-1)
			}
		},
		time.Minute,
	)
	t.Cleanup(a.authCache.Close)

	return a
}

func oidcPendingAuthRequest(t *testing.T, authID types.AuthID) *http.Request {
	t.Helper()

	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"/register/"+authID.Raw(),
		nil,
	)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("auth_id", authID.Raw())

	return req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
}

func startOIDCPendingAuth(
	t *testing.T,
	a *AuthProviderOIDC,
	registration bool,
) (*httptest.ResponseRecorder, types.AuthID) {
	t.Helper()

	authID := types.MustAuthID()

	authReq := types.NewSSHCheckAuthRequest(1, 2)
	if registration {
		authReq = types.NewRegisterAuthRequest(
			&types.RegistrationData{Hostname: "pending-oidc"},
		)
	}

	require.NoError(t, a.h.state.SetAuthCacheEntry(authID, authReq))

	rec := httptest.NewRecorder()
	a.authHandler(rec, oidcPendingAuthRequest(t, authID), registration)

	return rec, authID
}

func TestOIDCPendingAdmissionPreservesSessions(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	a.cfg.PKCE.Enabled = true
	a.cfg.PKCE.Method = types.PKCEMethodS256

	states := make(map[string]AuthInfo)

	for _, registration := range []bool{true, false} {
		rec, authID := startOIDCPendingAuth(t, a, registration)
		require.Equal(t, http.StatusFound, rec.Code)
		location, err := rec.Result().Location()
		require.NoError(t, err)

		state := location.Query().Get("state")
		info, ok := a.authCache.Peek(state)
		require.True(t, ok)
		require.NotNil(t, info.Verifier)
		assert.Equal(t, authID, info.AuthID)
		assert.Equal(t, registration, info.Registration)
		assert.Equal(t, "S256", location.Query().Get("code_challenge_method"))

		states[state] = info
	}

	rejected, _ := startOIDCPendingAuth(t, a, true)
	assert.Equal(
		t,
		http.StatusServiceUnavailable,
		rejected.Code,
		"a full pending-state cache must reject admission instead of evicting an in-flight login",
	)
	assert.Equal(
		t,
		"10",
		rejected.Header().Get("Retry-After"),
	)
	assert.Empty(t, rejected.Header().Get("Location"))
	assert.Empty(t, rejected.Header().Values("Set-Cookie"))

	for state, want := range states {
		assert.Equal(
			t,
			&want,
			a.getAuthInfoFromState(state),
			"an admitted session must survive a rejected admission",
		)
	}

	assert.Zero(t, a.authCache.Len())
}

func TestOIDCPendingAdmissionReservesSSHCapacity(t *testing.T) {
	a := newOIDCPendingProvider(t, 2)
	registrations := make(map[string]types.AuthID)

	for range 2 {
		rec, authID := startOIDCPendingAuth(t, a, true)
		require.Equal(t, http.StatusFound, rec.Code)
		location, err := rec.Result().Location()
		require.NoError(t, err)

		registrations[location.Query().Get("state")] = authID
	}

	rejected, _ := startOIDCPendingAuth(t, a, true)
	assert.Equal(t, http.StatusServiceUnavailable, rejected.Code)
	assert.Empty(t, rejected.Header().Values("Set-Cookie"))

	for range 64 {
		rec, authID := startOIDCPendingAuth(t, a, false)
		require.Equal(
			t,
			http.StatusFound,
			rec.Code,
			"registration load must leave the SSH reserve available",
		)
		location, err := rec.Result().Location()
		require.NoError(t, err)

		info, ok := a.authCache.Peek(location.Query().Get("state"))
		require.True(t, ok)
		assert.Equal(t, authID, info.AuthID)
		assert.False(t, info.Registration)
	}

	full, _ := startOIDCPendingAuth(t, a, false)
	assert.Equal(
		t,
		http.StatusServiceUnavailable,
		full.Code,
		"the SSH reserve must also be bounded",
	)
	assert.Empty(t, full.Header().Get("Location"))
	assert.Empty(t, full.Header().Values("Set-Cookie"))
	assert.Equal(t, 66, a.authCache.Len())

	for state, authID := range registrations {
		info := a.getAuthInfoFromState(state)
		require.NotNil(
			t,
			info,
			"admission at the total bound must not evict an earlier registration",
		)
		assert.Equal(t, authID, info.AuthID)
	}
}

func TestOIDCPendingAdmissionConcurrent(t *testing.T) {
	a := newOIDCPendingProvider(t, 2)

	type result struct {
		authID types.AuthID
		rec    *httptest.ResponseRecorder
	}

	results := make(chan result, 4)
	start := make(chan struct{})

	var workers sync.WaitGroup

	for range 4 {
		authID := types.MustAuthID()
		require.NoError(
			t,
			a.h.state.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(
					&types.RegistrationData{Hostname: "concurrent-oidc"},
				),
			),
		)
		req := oidcPendingAuthRequest(t, authID)

		workers.Go(func() {
			<-start

			rec := httptest.NewRecorder()
			a.RegisterHandler(rec, req)

			results <- result{authID: authID, rec: rec}
		})
	}

	close(start)
	workers.Wait()
	close(results)

	accepted := make(map[string]types.AuthID)
	rejected := 0

	for result := range results {
		if result.rec.Code == http.StatusFound {
			location, err := result.rec.Result().Location()
			require.NoError(t, err)

			accepted[location.Query().Get("state")] = result.authID
		} else {
			assert.Equal(t, http.StatusServiceUnavailable, result.rec.Code)
			assert.Empty(t, result.rec.Header().Get("Location"))
			assert.Empty(t, result.rec.Header().Values("Set-Cookie"))

			rejected++
		}
	}

	require.Len(
		t,
		accepted,
		2,
		"concurrent admission must respect the pending-state bound",
	)
	assert.Equal(t, 2, rejected)
	assert.Equal(t, 2, a.authCache.Len())

	for state, authID := range accepted {
		info := a.getAuthInfoFromState(state)
		require.NotNil(t, info, "every successful admission must remain usable")
		assert.Equal(t, authID, info.AuthID)
	}
}

func TestOIDCPendingAdmissionDuplicateState(t *testing.T) {
	a := newOIDCPendingProvider(t, 2)
	verifier := "original-verifier"
	info := AuthInfo{AuthID: types.MustAuthID(), Verifier: &verifier, Registration: true}
	require.True(t, a.addAuthInfoToState("same-state", info))
	assert.False(
		t,
		a.addAuthInfoToState("same-state", AuthInfo{AuthID: types.MustAuthID()}),
		"a duplicate state must not replace the auth ID, flow type, or PKCE verifier",
	)
	assert.Equal(t, &info, a.getAuthInfoFromState("same-state"))
	assert.Zero(t, a.authCacheRegistrations.Load())
}

func TestOIDCPendingAdmissionSSHUsesNormalSlots(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	for i := range 65 {
		require.True(
			t,
			a.addAuthInfoToState(
				fmt.Sprintf("ssh-state-%d", i),
				AuthInfo{AuthID: types.MustAuthID()},
			),
			"SSH checks may use the regular slots as well as their reserve",
		)
	}

	assert.False(
		t,
		a.addAuthInfoToState("one-too-many", AuthInfo{AuthID: types.MustAuthID()}),
	)
	assert.Equal(t, 65, a.authCache.Len())
	assert.Zero(t, a.authCacheRegistrations.Load())
}

func TestOIDCPendingAdmissionRequiresAuthRequest(t *testing.T) {
	for _, registration := range []bool{true, false} {
		for _, existing := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("registration=%t/existing=%t", registration, existing),
				func(t *testing.T) {
					a := newOIDCPendingProvider(t, 1)
					authID := types.MustAuthID()
					wantStatus := http.StatusGone

					if existing {
						// A registration cannot authorize an SSH check, or vice versa.
						authReq := types.NewRegisterAuthRequest(
							&types.RegistrationData{Hostname: "wrong-flow"},
						)
						if registration {
							authReq = types.NewSSHCheckAuthRequest(1, 2)
						}

						require.NoError(t, a.h.state.SetAuthCacheEntry(authID, authReq))

						wantStatus = http.StatusBadRequest
					}

					rec := httptest.NewRecorder()
					a.authHandler(rec, oidcPendingAuthRequest(t, authID), registration)
					assert.Equal(t, wantStatus, rec.Code)
					assert.Empty(t, rec.Header().Get("Location"))
					assert.Empty(t, rec.Header().Values("Set-Cookie"))
					assert.Zero(
						t,
						a.authCache.Len(),
						"invalid auth requests must not reserve OIDC capacity",
					)
				},
			)
		}
	}
}

func TestOIDCPendingAdmissionInvalidPKCE(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	a.cfg.PKCE.Enabled = true
	a.cfg.PKCE.Method = "invalid"

	rec, _ := startOIDCPendingAuth(t, a, true)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Empty(t, rec.Header().Values("Set-Cookie"))
	assert.Zero(t, a.authCache.Len())

	a.cfg.PKCE.Method = types.PKCEMethodPlain
	rec, _ = startOIDCPendingAuth(t, a, true)
	assert.Equal(
		t,
		http.StatusFound,
		rec.Code,
		"a preparation error must leave capacity available",
	)
}

func TestOIDCPendingAdmissionReclaimsExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newOIDCPendingProvider(t, 2)
		a.authCache.Close()

		a.authCache = expirable.NewLRU[string, AuthInfo](
			66,
			func(_ string, info AuthInfo) {
				if info.Registration {
					a.authCacheRegistrations.Add(-1)
				}
			},
			time.Second,
		)
		defer a.authCache.Close()

		old, _ := startOIDCPendingAuth(t, a, true)
		require.Equal(t, http.StatusFound, old.Code)
		oldURL, err := old.Result().Location()
		require.NoError(t, err)

		<-time.After(time.Millisecond)

		live, liveID := startOIDCPendingAuth(t, a, true)
		require.Equal(t, http.StatusFound, live.Code)
		liveURL, err := live.Result().Location()
		require.NoError(t, err)

		// Both entries share a cleanup bucket, which waits for the newer expiry.
		<-time.After(time.Second - time.Millisecond + time.Nanosecond)
		require.Equal(
			t,
			2,
			a.authCache.Len(),
			"exercise expired entries that the sweeper has not removed",
		)
		_, ok := a.authCache.Peek(oldURL.Query().Get("state"))
		require.False(t, ok)

		next, _ := startOIDCPendingAuth(t, a, true)
		assert.Equal(
			t,
			http.StatusFound,
			next.Code,
			"expired entries must not cause a false capacity rejection",
		)
		assert.Nil(t, a.getAuthInfoFromState(oldURL.Query().Get("state")))
		info := a.getAuthInfoFromState(liveURL.Query().Get("state"))
		require.NotNil(t, info, "reclaiming expiry must preserve the live session")
		assert.Equal(t, liveID, info.AuthID)
	})
}

func TestOIDCPendingAdmissionReclaimsSweptCapacity(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	a.authCache.Close()

	synctest.Test(t, func(t *testing.T) {
		a.authCache = expirable.NewLRU[string, AuthInfo](
			65,
			func(_ string, info AuthInfo) {
				if info.Registration {
					a.authCacheRegistrations.Add(-1)
				}
			},
			time.Second,
		)
		defer a.authCache.Close()

		require.True(t, a.addAuthInfoToState("expires", AuthInfo{Registration: true}))

		<-time.After(time.Second + 10*time.Millisecond)
		synctest.Wait()
		assert.Zero(
			t,
			a.authCache.Len(),
		)
		assert.Zero(
			t,
			a.authCacheRegistrations.Load(),
			"background expiry must return the registration budget",
		)
		assert.True(t, a.addAuthInfoToState("replacement", AuthInfo{Registration: true}))
	})
}

func TestOIDCPendingCallbackReleasesOnError(t *testing.T) {
	for _, pkce := range []bool{false, true} {
		for _, missingToken := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("pkce=%t/missingToken=%t", pkce, missingToken),
				func(t *testing.T) {
					a := newOIDCPendingProvider(t, 1)
					a.cfg.PKCE.Enabled = pkce
					a.cfg.PKCE.Method = types.PKCEMethodS256

					var exchanges atomic.Int32

					tokenServer := httptest.NewServer(
						http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							exchanges.Add(1)
							w.Header().Set("Content-Type", "application/json")

							if missingToken {
								_, _ = io.WriteString(
									w,
									`{"access_token":"test-token","token_type":"Bearer"}`,
								)
							} else {
								w.WriteHeader(http.StatusBadRequest)
								_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
							}
						}),
					)
					t.Cleanup(tokenServer.Close)
					a.oauth2Config.Endpoint.TokenURL = tokenServer.URL

					started, authID := startOIDCPendingAuth(t, a, true)
					require.Equal(t, http.StatusFound, started.Code)
					location, err := started.Result().Location()
					require.NoError(t, err)

					state := location.Query().Get("state")
					callbackURL := "/oidc/callback?code=test-code&state=" + state
					callback := httptest.NewRequestWithContext(
						t.Context(),
						http.MethodGet,
						callbackURL,
						nil,
					)
					//nolint:gosec // G124: request cookies carry only name and value on the wire.
					callback.AddCookie(
						&http.Cookie{Name: getCookieName("state", state), Value: state},
					)

					rec := httptest.NewRecorder()
					a.OIDCCallbackHandler(rec, callback)

					wantStatus := http.StatusForbidden
					if missingToken {
						wantStatus = http.StatusBadGateway
					}

					assert.Equal(t, wantStatus, rec.Code)
					assert.Zero(
						t,
						a.authCache.Len(),
						"a callback error must release its pending-state slot",
					)
					_, pending := a.h.state.GetAuthCacheEntry(authID)
					assert.True(
						t,
						pending,
						"consuming OIDC state must preserve the underlying auth request",
					)

					replay := httptest.NewRecorder()
					a.OIDCCallbackHandler(replay, callback)
					assert.Equal(
						t,
						http.StatusGone,
						replay.Code,
						"a failed callback must still consume its state",
					)
					assert.EqualValues(
						t,
						1,
						exchanges.Load(),
						"a consumed state must not reach token exchange again",
					)

					next := httptest.NewRecorder()
					a.RegisterHandler(next, oidcPendingAuthRequest(t, authID))
					assert.Equal(
						t,
						http.StatusFound,
						next.Code,
						"the original auth request must support a fresh browser flow",
					)
					nextURL, err := next.Result().Location()
					require.NoError(t, err)
					assert.NotEqual(t, state, nextURL.Query().Get("state"))
				},
			)
		}
	}
}

func TestOIDCPendingCallbackProviderError(t *testing.T) {
	for _, tc := range []struct {
		name          string
		providerError string
		code          string
	}{
		{name: "cancelled", providerError: "access_denied"},
		{name: "error with code", providerError: "access_denied", code: "unused-code"},
		{name: "unknown error", providerError: strings.Repeat("untrusted-provider-error-", 2048)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newOIDCPendingProvider(t, 1)
			a.cfg.PKCE.Enabled = true
			a.cfg.PKCE.Method = types.PKCEMethodS256

			var exchanges atomic.Int32

			tokenServer := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					exchanges.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
				}),
			)
			t.Cleanup(tokenServer.Close)
			a.oauth2Config.Endpoint.TokenURL = tokenServer.URL

			started, authID := startOIDCPendingAuth(t, a, true)
			require.Equal(t, http.StatusFound, started.Code)
			location, err := started.Result().Location()
			require.NoError(t, err)

			state := location.Query().Get("state")

			full := httptest.NewRecorder()
			a.RegisterHandler(full, oidcPendingAuthRequest(t, authID))
			require.Equal(t, http.StatusServiceUnavailable, full.Code)

			query := url.Values{
				"error": {
					tc.providerError,
				},
				"error_description": {
					strings.Repeat("untrusted-provider-description-", 2048),
				},
				"state": {
					state,
				},
				"code": {
					tc.code,
				},
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			callback := httptest.NewRequestWithContext(
				ctx,
				http.MethodGet,
				"/oidc/callback?"+query.Encode(),
				nil,
			)
			//nolint:gosec // G124: request cookies carry only name and value on the wire.
			callback.AddCookie(
				&http.Cookie{Name: getCookieName("state", state), Value: state},
			)

			rec := httptest.NewRecorder()
			a.OIDCCallbackHandler(rec, callback)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.NotContains(t, rec.Body.String(), "untrusted-provider-description")
			assert.NotContains(t, rec.Body.String(), "untrusted-provider-error")
			assert.Less(
				t,
				rec.Body.Len(),
				16*1024,
				"provider input must not inflate the error response",
			)
			assert.Zero(
				t,
				a.authCache.Len(),
				"provider cancellation must release its pending-state slot",
			)
			assert.Zero(
				t,
				a.authCacheRegistrations.Load(),
			)
			_, pending := a.h.state.GetAuthCacheEntry(authID)
			assert.True(
				t,
				pending,
				"provider cancellation must preserve the underlying auth request",
			)

			replay := httptest.NewRecorder()
			a.OIDCCallbackHandler(replay, callback)
			assert.Equal(
				t,
				http.StatusGone,
				replay.Code,
				"a provider-error callback must consume its state exactly once",
			)
			assert.Zero(
				t,
				exchanges.Load(),
				"provider-error callbacks must never exchange a code",
			)

			next := httptest.NewRecorder()
			a.RegisterHandler(next, oidcPendingAuthRequest(t, authID))
			require.Equal(
				t,
				http.StatusFound,
				next.Code,
				"cancellation must free capacity for a fresh login",
			)
			nextURL, err := next.Result().Location()
			require.NoError(t, err)
			assert.NotEqual(t, state, nextURL.Query().Get("state"))
		})
	}
}

func TestOIDCPendingCallbackProviderErrorValidation(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	started, authID := startOIDCPendingAuth(t, a, true)
	require.Equal(t, http.StatusFound, started.Code)
	location, err := started.Result().Location()
	require.NoError(t, err)

	state := location.Query().Get("state")
	cookieName := getCookieName("state", state)
	cookie := cookieName + "=" + state
	providerError := "error=access_denied&state=" + state

	for _, tc := range []struct {
		name   string
		query  string
		cookie string
		status int
	}{
		{name: "missing state", query: "error=access_denied", cookie: cookie, status: http.StatusBadRequest},
		{name: "short state", query: "error=access_denied&state=abc", cookie: "state_abc=abc", status: http.StatusBadRequest},
		{name: "missing code and error", query: "state=" + state, cookie: cookie, status: http.StatusBadRequest},
		{name: "empty error", query: "error=&state=" + state, cookie: cookie, status: http.StatusBadRequest},
		{name: "description only", query: "error_description=cancelled&state=" + state, cookie: cookie, status: http.StatusBadRequest},
		{name: "missing cookie", query: providerError, status: http.StatusBadRequest},
		{name: "invalid cookie", query: providerError, cookie: cookieName + "=\"unterminated", status: http.StatusBadRequest},
		{name: "empty cookie", query: providerError, cookie: cookieName + "=", status: http.StatusForbidden},
		{name: "wrong cookie value", query: providerError, cookie: cookieName + "=different-state", status: http.StatusForbidden},
		{name: "wrong cookie name", query: providerError, cookie: "state_other=" + state, status: http.StatusBadRequest},
		{name: "unknown state", query: "error=access_denied&state=unknown-state", cookie: "state_unknow=unknown-state", status: http.StatusGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			callback := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				"/oidc/callback?"+tc.query,
				nil,
			)
			callback.Header.Set("Cookie", tc.cookie)

			rec := httptest.NewRecorder()
			a.OIDCCallbackHandler(rec, callback)
			assert.Equal(t, tc.status, rec.Code)

			info, ok := a.authCache.Peek(state)
			require.True(t, ok, "invalid callbacks must preserve the pending state")
			assert.Equal(t, authID, info.AuthID)

			full := httptest.NewRecorder()
			a.RegisterHandler(full, oidcPendingAuthRequest(t, authID))
			assert.Equal(
				t,
				http.StatusServiceUnavailable,
				full.Code,
				"invalid callbacks must not free another browser's slot",
			)
		})
	}
}

func TestOIDCPendingCallbackRequiresState(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)

	var exchanges atomic.Int32

	tokenServer := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			exchanges.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}),
	)
	t.Cleanup(tokenServer.Close)
	a.oauth2Config.Endpoint.TokenURL = tokenServer.URL

	const state = "unknown-oidc-state"

	callback := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"/oidc/callback?code=test-code&state="+state,
		nil,
	)
	//nolint:gosec // G124: request cookies carry only name and value on the wire.
	callback.AddCookie(&http.Cookie{Name: getCookieName("state", state), Value: state})

	rec := httptest.NewRecorder()
	a.OIDCCallbackHandler(rec, callback)
	assert.Equal(t, http.StatusGone, rec.Code)
	assert.Zero(
		t,
		exchanges.Load(),
		"unknown state must be rejected before token exchange even without PKCE",
	)
}

func TestOIDCPendingCallbackConcurrent(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	a.cfg.PKCE.Enabled = true
	a.cfg.PKCE.Method = types.PKCEMethodS256
	entered := make(chan struct{}, 2)
	release := make(chan struct{})

	var releaseOnce sync.Once

	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	var exchanges atomic.Int32

	tokenServer := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			exchanges.Add(1)

			entered <- struct{}{}

			<-release
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		}),
	)
	t.Cleanup(tokenServer.Close)
	t.Cleanup(unblock)

	a.oauth2Config.Endpoint.TokenURL = tokenServer.URL

	started, _ := startOIDCPendingAuth(t, a, true)
	require.Equal(t, http.StatusFound, started.Code)
	location, err := started.Result().Location()
	require.NoError(t, err)

	state := location.Query().Get("state")
	callbackURL := "/oidc/callback?code=test-code&state=" + state
	first := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
	//nolint:gosec // G124: request cookies carry only name and value on the wire.
	first.AddCookie(&http.Cookie{Name: getCookieName("state", state), Value: state})
	second := first.Clone(t.Context())
	firstRec, secondRec := httptest.NewRecorder(), httptest.NewRecorder()
	firstDone, secondDone := make(chan struct{}), make(chan struct{})

	go func() {
		a.OIDCCallbackHandler(firstRec, first)
		close(firstDone)
	}()

	select {
	case <-entered:
	case <-firstDone:
		t.Fatal("the first callback must reach token exchange")
	case <-time.After(5 * time.Second):
		t.Fatal("the first callback did not reach token exchange")
	}

	go func() {
		a.OIDCCallbackHandler(secondRec, second)
		close(secondDone)
	}()

	select {
	case <-secondDone:
	case <-entered:
		// Release both requests before asserting the single-exchange invariant.
	case <-time.After(5 * time.Second):
		t.Fatal("the duplicate callback did not finish or reach token exchange")
	}

	unblock()
	<-firstDone
	<-secondDone
	assert.Equal(t, http.StatusForbidden, firstRec.Code)
	assert.Equal(t, http.StatusGone, secondRec.Code)
	assert.EqualValues(
		t,
		1,
		exchanges.Load(),
		"only one callback may claim a pending state",
	)
	assert.Zero(t, a.authCache.Len())
}

func TestOIDCPendingCallbackCookieBinding(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	started, _ := startOIDCPendingAuth(t, a, true)
	require.Equal(t, http.StatusFound, started.Code)
	location, err := started.Result().Location()
	require.NoError(t, err)

	state := location.Query().Get("state")

	for _, value := range []string{"", "different-state"} {
		callback := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/oidc/callback?code=test-code&state="+state,
			nil,
		)
		wantStatus := http.StatusBadRequest

		if value != "" {
			//nolint:gosec // G124: request cookies carry only name and value on the wire.
			callback.AddCookie(
				&http.Cookie{Name: getCookieName("state", state), Value: value},
			)

			wantStatus = http.StatusForbidden
		}

		rec := httptest.NewRecorder()
		a.OIDCCallbackHandler(rec, callback)
		assert.Equal(t, wantStatus, rec.Code)

		_, ok := a.authCache.Peek(state)
		assert.True(
			t,
			ok,
			"an unbound callback must not consume another browser's pending state",
		)
	}
}

func TestOIDCPendingCallbackPKCEFlow(t *testing.T) {
	for _, method := range []types.PKCEMethod{"", types.PKCEMethodPlain, types.PKCEMethodS256} {
		t.Run("method="+string(method), func(t *testing.T) {
			b := newOIDCBrowser(t)
			a, ok := b.app.authProvider.(*AuthProviderOIDC)
			require.True(t, ok)

			a.cfg.PKCE.Enabled = method != ""
			a.cfg.PKCE.Method = method
			a.authCache.Resize(65)

			authID, registerURL := b.pendingNode(t)

			status, _, body := b.get(t, registerURL)
			require.Equal(t, http.StatusOK, status)
			assert.Contains(t, body, "Confirm node registration")
			assert.Zero(
				t,
				a.authCache.Len(),
				"successful callbacks must release pending OIDC capacity",
			)

			authReq, ok := b.app.state.GetAuthCacheEntry(authID)
			require.True(
				t,
				ok,
				"consuming OIDC state must preserve the registration for confirmation",
			)
			assert.NotNil(t, authReq.PendingConfirmation())
		})
	}
}

func TestOIDCPendingCallbackPreservesSSHVerdict(t *testing.T) {
	b := newOIDCBrowser(t)
	a, ok := b.app.authProvider.(*AuthProviderOIDC)
	require.True(t, ok)

	principal := mockoidc.DefaultUser()
	user, _, err := a.createOrUpdateUserFromClaim(&types.OIDCClaims{
		Iss:           b.idp.Issuer(),
		Sub:           principal.Subject,
		Username:      principal.PreferredUsername,
		Email:         principal.Email,
		EmailVerified: true,
	})
	require.NoError(t, err)

	src := b.app.state.CreateNodeForTest(user, "oidc-ssh-source")
	b.app.state.PutNodeInStoreForTest(*src)

	dst := b.app.state.CreateNodeForTest(user, "oidc-ssh-destination")
	b.app.state.PutNodeInStoreForTest(*dst)

	authID := types.MustAuthID()
	authReq := types.NewSSHCheckAuthRequest(src.ID, dst.ID)
	require.NoError(t, b.app.state.SetAuthCacheEntry(authID, authReq))

	status, landed, body := b.get(t, a.AuthURL(authID))
	require.Equal(t, http.StatusOK, status)
	assert.Zero(t, a.authCache.Len())

	csrf := csrfInputRe.FindStringSubmatch(body)
	require.Len(t, csrf, 2)

	//nolint:noctx,bodyclose // test response closed below
	confirmed, err := b.client.PostForm(
		landed.String(),
		url.Values{registerConfirmCSRFCookie: {csrf[1]}},
	)
	require.NoError(t, err)

	confirmedBody, err := io.ReadAll(confirmed.Body)
	confirmed.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, confirmed.StatusCode)
	assert.Contains(t, string(confirmedBody), "You may return to your terminal.")

	cached, ok := b.app.state.GetAuthCacheEntryForFollowup(authID)
	require.True(
		t,
		ok,
		"completing OIDC must preserve the SSH verdict for its polling client",
	)
	assert.Same(t, authReq, cached)

	select {
	case <-cached.WaitForAuth():
		assert.True(t, cached.Verdict().Accept())
	default:
		t.Fatal("successful SSH authentication must make its verdict available")
	}
}

func TestOIDCPendingCallbackNonceBinding(t *testing.T) {
	b := newOIDCBrowser(t)
	a, ok := b.app.authProvider.(*AuthProviderOIDC)
	require.True(t, ok)

	b.client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Path == "/oidc/callback" {
			return http.ErrUseLastResponse
		}

		return nil
	}
	_, registerURL := b.pendingNode(t)
	//nolint:noctx,bodyclose // local test browser; closed below
	response, err := b.client.Get(registerURL)
	require.NoError(t, err)

	defer response.Body.Close()

	callbackURL, err := response.Location()
	require.NoError(t, err)
	require.Equal(t, "/oidc/callback", callbackURL.Path)

	callback := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		callbackURL.String(),
		nil,
	)
	for _, cookie := range b.client.Jar.Cookies(callbackURL) {
		if strings.HasPrefix(cookie.Name, "nonce_") {
			cookie.Value = "wrong-nonce"
		}

		callback.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	a.OIDCCallbackHandler(rec, callback)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Zero(
		t,
		a.authCache.Len(),
		"nonce rejection must release the consumed pending state",
	)
}

// TestClearOIDCCallbackCookie asserts the cookie is expired (negative MaxAge) on
// the same path it was set with, so the browser drops it.
func TestClearOIDCCallbackCookie(t *testing.T) {
	a := &AuthProviderOIDC{serverURL: "https://hs.example.com/prefix"}
	w := httptest.NewRecorder()
	a.clearOIDCCallbackCookie(w, "state_abcdef")

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, "state_abcdef", cookies[0].Name)
	assert.Equal(t, "/prefix/oidc/callback", cookies[0].Path)
	assert.Negative(t, cookies[0].MaxAge, "deletion cookie must have negative MaxAge")
}

// TestSetCSRFCookieSecure verifies the Secure flag is driven by the secure
// argument (derived from the configured https server_url), not only req.TLS, so
// cookies stay Secure behind a TLS-terminating reverse proxy where req.TLS is
// nil.
func TestSetCSRFCookieSecure(t *testing.T) {
	r := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"/auth/abcdef0123456789",
		nil,
	)

	secureRec := httptest.NewRecorder()
	secureProvider := &AuthProviderOIDC{serverURL: "https://hs.example.com"}
	secureProvider.setCSRFCookie(secureRec, r, "state", "state-value")
	require.Len(t, secureRec.Result().Cookies(), 1)
	assert.True(
		t,
		secureRec.Result().Cookies()[0].Secure,
		"https server_url must set Secure even when req.TLS is nil (proxy case)",
	)

	plainRec := httptest.NewRecorder()
	plainProvider := &AuthProviderOIDC{serverURL: "http://hs.example.com"}
	plainProvider.setCSRFCookie(plainRec, r, "state", "state-value")
	require.Len(t, plainRec.Result().Cookies(), 1)
	assert.False(
		t,
		plainRec.Result().Cookies()[0].Secure,
		"plain-http server_url without req.TLS must not set Secure",
	)
}

// oidcBrowser drives the interactive OIDC registration flow the way a
// browser does: over real HTTP against the real route table, through a
// cookie jar that honours Path and expiry, following redirects.
//
// Both halves matter for this bug. The route table is where the
// confirmation page's missing GET route lives, and cookie Path decides
// whether the state cookie the callback deletes is actually gone on the
// next hit.
type oidcBrowser struct {
	app       *Headscale
	idp       *mockoidc.MockOIDC
	srv       *httptest.Server
	publicURL string
	client    *http.Client
}

func newOIDCBrowser(t *testing.T) *oidcBrowser {
	t.Helper()

	return newOIDCBrowserWithPrefix(t, "")
}

func newOIDCBrowserWithPrefix(t *testing.T, prefix string) *oidcBrowser {
	t.Helper()

	idp, err := mockoidc.Run()
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = idp.Shutdown()
	})

	app := createTestApp(t)

	// The provider derives its OIDC redirect_uri from the server URL, and
	// the server serves the router the provider is registered on, so bind
	// the router late to break the cycle.
	var router http.Handler

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if prefix == "" {
				router.ServeHTTP(w, r)
				return
			}

			http.StripPrefix(prefix, router).ServeHTTP(w, r)
		}),
	)
	t.Cleanup(srv.Close)
	publicURL := srv.URL + prefix

	provider, err := NewAuthProviderOIDC(
		context.Background(),
		app,
		publicURL,
		&types.OIDCConfig{
			Issuer:   types.HTTPURL(idp.Issuer()),
			ClientID: idp.ClientID,
			Scope:    []string{"openid", "profile", "email"},
		},
		idp.ClientSecret,
	)
	require.NoError(t, err)
	t.Cleanup(provider.authCache.Close)

	app.authProvider = provider
	router = app.createRouter(nil, nil, nil)

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	return &oidcBrowser{
		app:       app,
		idp:       idp,
		srv:       srv,
		publicURL: publicURL,
		client:    &http.Client{Jar: jar},
	}
}

// get fetches a URL, follows redirects, and returns the status, the URL
// the browser ended up on, and the page body.
func (b *oidcBrowser) get(t *testing.T, rawURL string) (int, *url.URL, string) {
	t.Helper()

	//nolint:noctx,bodyclose // test client; closed below
	resp, err := b.client.Get(rawURL)
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, resp.Request.URL, string(body)
}

// pendingNode mints a pending node registration and returns the URL the
// tailscale client would print for the user to open.
func (b *oidcBrowser) pendingNode(t *testing.T) (types.AuthID, string) {
	t.Helper()

	authID := types.MustAuthID()
	require.NoError(
		t,
		b.app.state.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   "reload-victim",
			}),
		),
	)

	return authID, b.publicURL + "/register/" + authID.Raw()
}

var (
	csrfInputRe = regexp.MustCompile(
		`name="` + registerConfirmCSRFCookie + `"[^>]*value="([^"]+)"`,
	)
	formActionRe = regexp.MustCompile(`action="([^"]+)"`)
)

// TestOIDCLoginDoesNotParkTheBrowserOnTheCodeURL reproduces
// https://github.com/juanfont/headscale/issues/3365.
//
// Before this regression was fixed, the interactive OIDC flow wrote the
// confirmation interstitial as the body of the /oidc/callback response.
// The browser was therefore parked on the URL carrying the single-use
// OAuth authorization code. Reloading it re-entered the callback, which
// had already spent the code and deleted the state cookie, and the error
// page painted over the interstitial. The node was never registered.
//
// Adblock Plus is only the loudest trigger — it calls
// window.location.reload() to apply element-hiding filters. The back
// button, mobile pull-to-refresh and browser prerendering all aim at the
// same URL.
//
// The property asserted here is the one that fixes the whole class,
// stated without naming an implementation: wherever the flow leaves the
// browser, that URL must be free of the authorization code and safe to
// load again.
func TestOIDCLoginDoesNotParkTheBrowserOnTheCodeURL(t *testing.T) {
	b := newOIDCBrowser(t)

	_, registerURL := b.pendingNode(t)

	status, landed, body := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status, "the login flow must reach a page")
	require.Contains(
		t,
		body,
		"Confirm node registration",
		"the flow must end on the confirmation interstitial",
	)

	assert.Empty(
		t,
		landed.Query().Get("code"),
		"the browser must not be left parked on the URL carrying the one-time "+
			"OAuth code; any reload of it re-enters the spent callback",
	)

	reloadedStatus, _, reloadedBody := b.get(t, landed.String())

	require.Equal(
		t,
		http.StatusOK,
		reloadedStatus,
		"reloading the page the flow left the browser on must re-render it",
	)
	assert.Contains(
		t,
		reloadedBody,
		"Confirm node registration",
		"the reload must show the confirmation interstitial, not an error page",
	)
}

// TestOIDCLoginCompletesAfterReload is the reporters' scenario end to
// end: the confirmation page is reloaded before the user clicks, and the
// registration must still complete. One deployment measured login
// completion falling from 100% to 61-73% across this exact step.
func TestOIDCLoginCompletesAfterReload(t *testing.T) {
	b := newOIDCBrowser(t)

	authID, registerURL := b.pendingNode(t)

	status, landed, _ := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status)

	// The spurious reload, on whatever URL the flow parked the browser on.
	reloadedStatus, reloadedURL, body := b.get(t, landed.String())
	require.Equal(
		t,
		http.StatusOK,
		reloadedStatus,
		"the page the user is sitting on must survive a reload",
	)

	csrf := csrfInputRe.FindStringSubmatch(body)
	require.Len(t, csrf, 2, "the reloaded page must still carry a usable confirm form")

	action := formActionRe.FindStringSubmatch(body)
	require.Len(t, action, 2, "the reloaded page must still carry a form action")

	confirmURL, err := reloadedURL.Parse(action[1])
	require.NoError(t, err)

	//nolint:noctx,bodyclose // test client; closed below
	confirmed, err := b.client.PostForm(confirmURL.String(), url.Values{
		registerConfirmCSRFCookie: {csrf[1]},
	})
	require.NoError(t, err)

	defer confirmed.Body.Close()

	confirmedBody, err := io.ReadAll(confirmed.Body)
	require.NoError(t, err)

	require.Equal(
		t,
		http.StatusOK,
		confirmed.StatusCode,
		"confirming after a reload must register the node",
	)
	assert.Contains(
		t,
		string(confirmedBody),
		"Node registered",
		"the user must get the registration success page",
	)

	_, cached := b.app.state.GetAuthCacheEntry(authID)
	assert.False(t, cached, "a completed registration must consume the auth session")
	assert.True(
		t,
		b.app.state.ListNodes().ContainsFunc(func(node types.NodeView) bool {
			return node.Hostname() == "reload-victim"
		}),
		"the pending node must be persisted after confirmation",
	)
}

// TestOIDCRegistrationWaitsForApproval: an OIDC login approves nothing. With
// device approval on, the node it registers waits for an administrator and
// the page says so.
func TestOIDCRegistrationWaitsForApproval(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			b := newOIDCBrowser(t)
			b.app.state.SetDeviceApprovalForTesting(on)

			_, link := b.pendingNode(t)
			landed, form := b.confirmForm(t, link, "approval")

			//nolint:noctx // test client
			resp, err := b.client.PostForm(landed.String(), form)
			require.NoError(t, err)

			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, "%s", body)
			assert.Equal(
				t,
				on,
				strings.Contains(string(body), "Device approval required"),
			)

			nodes := b.app.state.ListNodes()
			require.Equal(t, 1, nodes.Len())
			assert.Equal(t, !on, nodes.At(0).Approved())
		})
	}
}

// TestRegisterConfirmGETIsNotADeadEnd covers the second, independent way
// a registration is lost, reported with no ad blocker involved: the
// confirmation endpoint used to be POST-only in the route table, so a
// user who refreshed or navigated back to it got a bare 405 from the
// router with no way to recover, while the pending registration sat in
// the cache unreachable until it expired.
//
// This is a route-table gap, so it can only be observed through the real
// router — calling the handler directly cannot see it.
func TestRegisterConfirmGETIsNotADeadEnd(t *testing.T) {
	b := newOIDCBrowser(t)

	authID, registerURL := b.pendingNode(t)

	// Complete the OIDC leg so there is a pending confirmation to render.
	status, _, _ := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status)

	confirmStatus, _, body := b.get(t, b.srv.URL+"/register/confirm/"+authID.Raw())

	require.NotEqual(
		t,
		http.StatusMethodNotAllowed,
		confirmStatus,
		"GET on the confirmation URL must not be a dead end for a user who "+
			"refreshes or goes back",
	)
	require.Equal(
		t,
		http.StatusOK,
		confirmStatus,
		"the confirmation page must be reachable by GET",
	)
	assert.Contains(t, body, "Confirm node registration")
}

// TestRegisterConfirmNeedsTheCallbackCookie locks the reason the
// confirmation step exists. The node being registered knows its own auth
// ID, so the auth ID alone must never be enough to view the device
// details or to finalise the registration — only the browser that
// completed the OIDC login holds the cookie the callback set, and holding
// it is what authorises the confirm.
//
// Without this, an attacker could hand a victim a /register/{auth_id}
// link for the attacker's own node, let the victim's IdP silently sign
// in, and then confirm the registration themselves under the victim's
// identity.
func TestRegisterConfirmNeedsTheCallbackCookie(t *testing.T) {
	b := newOIDCBrowser(t)

	authID, registerURL := b.pendingNode(t)

	status, _, body := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status)

	csrf := csrfInputRe.FindStringSubmatch(body)
	require.Len(t, csrf, 2)

	// A second browser that knows the auth ID, and even the token from the
	// rendered page, but never completed the OIDC login.
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	attacker := &http.Client{Jar: jar}
	confirmURL := b.srv.URL + "/register/confirm/" + authID.Raw()

	//nolint:noctx,bodyclose // test client; closed below
	viewed, err := attacker.Get(confirmURL)
	require.NoError(t, err)

	defer viewed.Body.Close()

	assert.Equal(
		t,
		http.StatusForbidden,
		viewed.StatusCode,
		"the confirmation page must not render without the callback cookie",
	)

	//nolint:noctx,bodyclose // test client; closed below
	submitted, err := attacker.PostForm(confirmURL, url.Values{
		registerConfirmCSRFCookie: {csrf[1]},
	})
	require.NoError(t, err)

	defer submitted.Body.Close()

	assert.Equal(
		t,
		http.StatusForbidden,
		submitted.StatusCode,
		"the registration must not finalise without the callback cookie",
	)

	cached, ok := b.app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "the pending registration must survive the attempt")
	assert.NotNil(
		t,
		cached.PendingConfirmation(),
		"the pending registration must still be waiting for the real user",
	)
}

// TestSetRegisterConfirmCookieSameSite pins SameSite=Lax. Strict is
// withheld by browsers that evaluate the whole redirect chain, and this
// cookie now has to survive the callback's redirect to the confirmation
// page — a chain that begins cross-site at the identity provider. Lax is
// still never attached to a cross-site POST, so the confirm submission
// keeps its protection.
func TestSetRegisterConfirmCookieSameSite(t *testing.T) {
	a := &AuthProviderOIDC{serverURL: "https://hs.example.com"}
	authID := types.MustAuthID()

	rec := httptest.NewRecorder()
	a.setRegisterConfirmCookie(
		rec,
		httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/oidc/callback",
			nil,
		),
		authID,
		"token",
		900,
	)

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(
		t,
		http.SameSiteLaxMode,
		cookies[0].SameSite,
		"the confirm cookie must survive the callback redirect",
	)
	assert.True(t, cookies[0].Secure, "https server_url must set Secure")
	assert.Equal(t, "/register/confirm/"+authID.Raw(), cookies[0].Path)
}

// TestRegisterConfirmURLFollowsServerURLPrefix covers the deployment
// where a reverse proxy serves Headscale under a path prefix. The
// redirect target, the form action and the cookie scope are all seen by
// the browser, so they carry the prefix even though the routed path does
// not.
func TestRegisterConfirmURLFollowsServerURLPrefix(t *testing.T) {
	b := newOIDCBrowserWithPrefix(t, "/hs")
	authID, registerURL := b.pendingNode(t)

	status, landed, body := b.get(t, registerURL)
	require.Equal(
		t,
		http.StatusOK,
		status,
		"the prefixed callback must receive its state and nonce cookies",
	)
	assert.Equal(t, "/hs/register/confirm/"+authID.Raw(), landed.Path)
	assert.Contains(t, body, "Confirm node registration")
}

func TestRouterMethodNotAllowedIncludesAllow(t *testing.T) {
	b := newOIDCBrowser(t)

	//nolint:noctx,bodyclose // test client; closed below
	resp, err := b.client.PostForm(b.srv.URL+"/health", nil)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	assert.Equal(t, []string{http.MethodGet}, resp.Header.Values("Allow"))
}

type oidcUserWithInfo struct {
	mockoidc.MockUser

	info types.OIDCUserInfo
}

func (u *oidcUserWithInfo) Userinfo(_ []string) ([]byte, error) {
	return json.Marshal(u.info)
}

func TestOIDCEmailClaims(t *testing.T) {
	for _, tt := range []struct {
		name          string
		tokenEmail    string
		tokenVerified bool
		infoEmail     string
		infoVerified  bool
		wantStatus    int
	}{
		{"different address", "guest@other.example", true, "boss@corp.example", false, http.StatusUnauthorized},
		{"flag without address", "boss@corp.example", false, "", true, http.StatusUnauthorized},
		{"same address token flag", "boss@corp.example", true, "boss@corp.example", false, http.StatusOK},
		{"same address userinfo flag", "boss@corp.example", false, "boss@corp.example", true, http.StatusOK},
		{"no userinfo email", "boss@corp.example", true, "", false, http.StatusOK},
		{"different verified address", "guest@other.example", false, "boss@corp.example", true, http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newOIDCBrowser(t)
			provider, ok := b.app.authProvider.(*AuthProviderOIDC)
			require.True(t, ok)

			provider.cfg.RequireVerifiedEmail = true
			provider.cfg.AllowedDomains = []string{"corp.example"}

			b.idp.QueueUser(&oidcUserWithInfo{
				Subject:       "email-pair",
				Email:         tt.tokenEmail,
				EmailVerified: tt.tokenVerified,
				info: types.OIDCUserInfo{
					Sub:           "email-pair",
					Email:         tt.infoEmail,
					EmailVerified: types.FlexibleBoolean(tt.infoVerified),
				},
			})
			_, registerURL := b.pendingNode(t)
			status, _, _ := b.get(t, registerURL)
			assert.Equal(t, tt.wantStatus, status)
		})
	}
}

func TestMergeEmailClaims(t *testing.T) {
	for _, tt := range []struct {
		name     string
		token    types.OIDCClaims
		info     types.OIDCUserInfo
		email    string
		verified types.FlexibleBoolean
	}{
		{"different address", types.OIDCClaims{Email: "old@example.com", EmailVerified: true}, types.OIDCUserInfo{Email: "new@example.com"}, "new@example.com", false},
		{"flag without address", types.OIDCClaims{Email: "old@example.com"}, types.OIDCUserInfo{EmailVerified: true}, "old@example.com", false},
		{"same address token flag", types.OIDCClaims{Email: "same@example.com", EmailVerified: true}, types.OIDCUserInfo{Email: "same@example.com"}, "same@example.com", true},
		{"same address userinfo flag", types.OIDCClaims{Email: "same@example.com"}, types.OIDCUserInfo{Email: "same@example.com", EmailVerified: true}, "same@example.com", true},
		{"no userinfo email", types.OIDCClaims{Email: "old@example.com", EmailVerified: true}, types.OIDCUserInfo{}, "old@example.com", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			email, verified := mergeEmailClaims(&tt.token, &tt.info)
			assert.Equal(t, tt.email, email)
			assert.Equal(t, tt.verified, verified)
		})
	}
}

func TestOIDCRefusesAlteredSubject(t *testing.T) {
	b := newOIDCBrowser(t)
	b.idp.QueueUser(&mockoidc.MockUser{Subject: "alice", PreferredUsername: "alice"})
	_, registerURL := b.pendingNode(t)
	status, _, _ := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status)

	before, err := b.app.state.GetUserByOIDCIdentifier(b.idp.Issuer() + "/alice")
	require.NoError(t, err)

	b.idp.QueueUser(&mockoidc.MockUser{Subject: "alice/", PreferredUsername: "renamed"})
	_, registerURL = b.pendingNode(t)
	status, _, _ = b.get(t, registerURL)
	assert.Equal(t, http.StatusForbidden, status)

	users, err := b.app.state.ListAllUsers()
	require.NoError(t, err)
	require.Len(t, users, 1)
	assert.Equal(
		t,
		*before,
		users[0],
		"a refused subject must not update an existing row",
	)
}

func TestOIDCLoginClearsUnverifiedEmail(t *testing.T) {
	app := createTestApp(t)
	provider := &AuthProviderOIDC{
		h: app,
		cfg: &types.OIDCConfig{
			RequireVerifiedEmail: true,
		},
	}
	claims := &types.OIDCClaims{
		Iss: "https://idp.example.com", Sub: "alice", Username: "alice",
		Email: "alice@example.com", EmailVerified: true,
	}
	first, _, err := provider.createOrUpdateUserFromClaim(claims)
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", first.Email)

	claims.EmailVerified = false
	second, _, err := provider.createOrUpdateUserFromClaim(claims)
	require.NoError(t, err)
	assert.Equal(t, first.ID, second.ID)
	assert.Empty(t, second.Email)

	stored, err := app.state.GetUserByID(types.UserID(first.ID))
	require.NoError(t, err)
	assert.Empty(t, stored.Email)
}

// Clients of a new OIDC user often log in at once; every callback must land
// on the one user instead of failing on the unique provider identifier.
func TestOIDCConcurrentFirstLoginCreatesOneUser(t *testing.T) {
	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app, cfg: &types.OIDCConfig{}}
	claims := types.OIDCClaims{
		Iss:      "https://idp.example.com",
		Sub:      "racer",
		Username: "racer",
	}

	const logins = 8

	var (
		start sync.WaitGroup
		done  sync.WaitGroup
		ids   [logins]uint
		errs  [logins]error
	)

	start.Add(1)

	for i := range logins {
		done.Go(func() {
			start.Wait()

			c := claims

			user, _, err := provider.createOrUpdateUserFromClaim(&c)
			if user != nil {
				ids[i] = user.ID
			}

			errs[i] = err
		})
	}

	start.Done()
	done.Wait()

	for i := range logins {
		require.NoError(t, errs[i], "login %d", i)
		assert.Equal(t, ids[0], ids[i], "login %d", i)
	}

	users, err := app.state.ListAllUsers()
	require.NoError(t, err)
	assert.Len(t, users, 1)
}

func TestOIDCCallbackDispatchesUserIdentityChange(t *testing.T) {
	b := newOIDCBrowser(t)
	provider, ok := b.app.authProvider.(*AuthProviderOIDC)
	require.True(t, ok)

	provider.cfg.RequireVerifiedEmail = true
	user, _, err := provider.createOrUpdateUserFromClaim(&types.OIDCClaims{
		Iss: b.idp.Issuer(), Sub: "identity-change", Username: "alice",
		Email: "alice@old.example", EmailVerified: true,
	})
	require.NoError(t, err)

	node := b.app.state.CreateRegisteredNodeForTest(user, "identity-node")
	node.User = user.Clone()
	b.app.state.PutNodeInStoreForTest(*node)
	require.NoError(t, b.app.state.UpdatePolicyManagerNodesForTest())
	_, err = b.app.state.SetPolicy([]byte(`{
		"acls": [{"action": "accept", "src": ["alice@old.example"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	responses := make(chan *tailcfg.MapResponse, 8)
	require.NoError(
		t,
		b.app.mapBatcher.AddNode(
			node.ID,
			responses,
			tailcfg.CurrentCapabilityVersion,
			nil,
		),
	)
	t.Cleanup(func() { b.app.mapBatcher.RemoveNode(node.ID, responses) })

	initial := <-responses
	require.NotEmpty(t, initial.PacketFilters["base"])

	b.idp.QueueUser(&mockoidc.MockUser{
		Subject: "identity-change", PreferredUsername: "alice",
		Email: "alice@new.example", EmailVerified: true,
	})
	_, registerURL := b.pendingNode(t)
	status, _, _ := b.get(t, registerURL)
	require.Equal(t, http.StatusOK, status)

	stored, err := b.app.state.GetUserByID(types.UserID(user.ID))
	require.NoError(t, err)
	require.Equal(t, "alice@new.example", stored.Email)

	assert.Eventually(t, func() bool {
		select {
		case response := <-responses:
			filters, present := response.PacketFilters["base"]
			return present && len(filters) == 0
		default:
			return false
		}
	}, 3*time.Second, 20*time.Millisecond, "the connected node must receive the updated filter before registration confirmation")
}

func (b *oidcBrowser) pendingSSHCheck(t *testing.T) (types.AuthID, types.Nodes) {
	t.Helper()

	provider, ok := b.app.authProvider.(*AuthProviderOIDC)
	require.True(t, ok)

	owner, _, err := provider.createOrUpdateUserFromClaim(&types.OIDCClaims{
		Iss: b.idp.Issuer(), Sub: "ssh-owner", Username: "ssh-owner",
	})
	require.NoError(t, err)

	nodes := make(types.Nodes, 0, 2)

	for _, name := range []string{"ssh-source", "ssh-destination"} {
		node := b.app.state.CreateRegisteredNodeForTest(owner, name)
		node.User = owner.Clone()
		b.app.state.PutNodeInStoreForTest(*node)
		nodes = append(nodes, node)
	}

	authID := types.MustAuthID()
	require.NoError(
		t,
		b.app.state.SetAuthCacheEntry(
			authID,
			types.NewSSHCheckAuthRequest(nodes[0].ID, nodes[1].ID),
		),
	)

	return authID, nodes
}

func TestSSHCheckNeedsConfirmation(t *testing.T) {
	for _, change := range []string{"approve", "reowned", "tagged"} {
		t.Run(change, func(t *testing.T) {
			b := newOIDCBrowser(t)
			authID, nodes := b.pendingSSHCheck(t)
			src, dst := nodes[0], nodes[1]
			auth, ok := b.app.state.GetAuthCacheEntry(authID)
			require.True(t, ok)
			b.idp.QueueUser(&mockoidc.MockUser{
				Subject: src.User.Name, PreferredUsername: src.User.Name,
			})

			status, landed, body := b.get(t, b.publicURL+"/auth/"+authID.Raw())
			require.Equal(t, http.StatusOK, status)

			select {
			case <-auth.WaitForAuth():
				t.Fatal("opening the check link must not approve the session")
			default:
			}

			require.Equal(t, "/register/confirm/"+authID.Raw(), landed.Path)
			require.Contains(t, body, "Confirm SSH session")
			require.Contains(t, body, src.GivenName)
			require.Contains(t, body, dst.GivenName)
			require.Contains(t, body, "Approved by")
			require.Contains(t, body, src.User.Display())
			require.Contains(t, body, "check period")

			csrf := csrfInputRe.FindStringSubmatch(body)
			require.Len(t, csrf, 2)

			form := url.Values{registerConfirmCSRFCookie: {csrf[1]}}
			withoutCookie := &http.Client{}
			//nolint:noctx,bodyclose // test response closed below
			refused, err := withoutCookie.PostForm(landed.String(), form)
			require.NoError(t, err)
			refused.Body.Close()
			require.Equal(t, http.StatusForbidden, refused.StatusCode)

			select {
			case <-auth.WaitForAuth():
				t.Fatal("a POST without the callback cookie must leave the check pending")
			default:
			}

			switch change {
			case "reowned":
				other := b.app.state.CreateUserForTest("other-owner")
				updated := src.Clone()
				updated.UserID, updated.User = new(other.ID), other.Clone()
				b.app.state.PutNodeInStoreForTest(*updated)
			case "tagged":
				updated := src.Clone()
				updated.Tags = []string{"tag:changed"}
				b.app.state.PutNodeInStoreForTest(*updated)
			}

			//nolint:noctx,bodyclose // test response closed below
			confirmed, err := b.client.PostForm(landed.String(), form)
			require.NoError(t, err)

			confirmedBody, err := io.ReadAll(confirmed.Body)
			confirmed.Body.Close()
			require.NoError(t, err)

			if change != "approve" {
				require.Equal(t, http.StatusForbidden, confirmed.StatusCode)

				select {
				case <-auth.WaitForAuth():
					t.Fatal("a changed source owner must leave the check pending")
				default:
				}

				status, _, _ = b.get(t, landed.String())
				require.Equal(t, http.StatusForbidden, status)

				return
			}

			require.Equal(t, http.StatusOK, confirmed.StatusCode)
			require.Contains(t, string(confirmedBody), "SSH session authorized")

			select {
			case <-auth.WaitForAuth():
				require.True(t, auth.Verdict().Accept())
			default:
				t.Fatal("confirmation must approve the SSH check")
			}
		})
	}
}

func TestSSHCheckRejectsOtherUser(t *testing.T) {
	b := newOIDCBrowser(t)
	authID, _ := b.pendingSSHCheck(t)
	auth, ok := b.app.state.GetAuthCacheEntry(authID)
	require.True(t, ok)
	b.idp.QueueUser(
		&mockoidc.MockUser{Subject: "other-ssh-user", PreferredUsername: "other"},
	)

	status, _, _ := b.get(t, b.publicURL+"/auth/"+authID.Raw())
	require.Equal(t, http.StatusForbidden, status)
	require.Nil(t, auth.PendingConfirmation())

	select {
	case <-auth.WaitForAuth():
		t.Fatal("a different user must not approve the SSH check")
	default:
	}
}

func TestOIDCConfirmationRejectsWrongRequestKind(t *testing.T) {
	for _, path := range []string{"auth", "register"} {
		t.Run(path, func(t *testing.T) {
			b := newOIDCBrowser(t)

			var authID types.AuthID
			if path == "auth" {
				authID, _ = b.pendingNode(t)
			} else {
				authID, _ = b.pendingSSHCheck(t)
			}

			status, _, _ := b.get(t, b.publicURL+"/"+path+"/"+authID.Raw())
			require.Equal(t, http.StatusBadRequest, status)

			auth, ok := b.app.state.GetAuthCacheEntry(authID)
			require.True(t, ok)
			require.Nil(t, auth.PendingConfirmation())
		})
	}
}

func TestRegisterConfirmShowsExistingNode(t *testing.T) {
	b := newOIDCBrowser(t)
	machineKey := key.NewMachine().Public()
	existingRow := regexp.MustCompile(`>Existing node</td><td[^>]*>([^<]*)</td>`)

	// A tagged node another credential made: a login on its machine adds a
	// device instead of taking it.
	taggedMachine := key.NewMachine().Public()
	tagKey, err := b.app.state.CreatePreAuthKey(
		nil,
		true,
		false,
		nil,
		[]string{"tag:server"},
	)
	require.NoError(t, err)
	_, _, err = b.app.state.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: tagKey.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "server"},
		},
		taggedMachine,
	)
	require.NoError(t, err)

	for _, tt := range []struct {
		name       string
		machineKey key.MachinePublic
		existing   string
		heading    string
		nodeCount  int
	}{
		{
			name:       "first login",
			machineKey: machineKey,
			existing:   "None, this is a new device",
			heading:    "Node registered",
			nodeCount:  2,
		},
		{
			name:       "same machine",
			machineKey: machineKey,
			existing:   "laptop",
			heading:    "Node reauthenticated",
			nodeCount:  2,
		},
		{
			name:       "copied hostname",
			machineKey: key.NewMachine().Public(),
			existing:   "None, this is a new device",
			heading:    "Node registered",
			nodeCount:  3,
		},
		{
			name:       "tagged machine",
			machineKey: taggedMachine,
			existing:   "None, this is a new device",
			heading:    "Node registered",
			nodeCount:  4,
		},
	} {
		authID := types.MustAuthID()
		require.NoError(
			t,
			b.app.state.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: tt.machineKey,
					NodeKey:    key.NewNode().Public(),
					Hostname:   "laptop",
				}),
			),
		)
		b.idp.QueueUser(&mockoidc.MockUser{
			Subject: "existing-device", PreferredUsername: "device-owner",
		})

		status, landed, body := b.get(t, b.publicURL+"/register/"+authID.Raw())
		require.Equal(t, http.StatusOK, status)

		row := existingRow.FindStringSubmatch(body)
		if assert.Len(
			t,
			row,
			2,
			"the page must distinguish an existing node from client-supplied details",
		) {
			assert.Equal(t, tt.existing, row[1], tt.name)
		}

		csrf := csrfInputRe.FindStringSubmatch(body)
		require.Len(t, csrf, 2)

		//nolint:noctx,bodyclose // test response closed below
		confirmed, err := b.client.PostForm(landed.String(), url.Values{
			registerConfirmCSRFCookie: {csrf[1]},
		})
		require.NoError(t, err)

		confirmedBody, err := io.ReadAll(confirmed.Body)
		confirmed.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, confirmed.StatusCode)
		assert.Contains(t, string(confirmedBody), tt.heading, tt.name)
		assert.Equal(t, tt.nodeCount, b.app.state.ListNodes().Len(), tt.name)
	}
}

func TestRegisterConfirmShowsRequestedTags(t *testing.T) {
	const ownerName = "tag-owner"

	b := newOIDCBrowser(t)
	_, err := b.app.state.SetPolicy([]byte(`{
		"tagOwners": {"tag:prod": ["tag-owner@"]},
		"acls": [{"action":"accept", "src":["*"], "dst":["*:*"]}]
	}`))
	require.NoError(t, err)

	machineKey := key.NewMachine().Public()
	authID := types.MustAuthID()
	require.NoError(
		t,
		b.app.state.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machineKey,
				NodeKey:    key.NewNode().Public(),
				Hostname:   "tagged-laptop",
				Hostinfo:   &tailcfg.Hostinfo{RequestTags: []string{"tag:prod"}},
			}),
		),
	)
	b.idp.QueueUser(&mockoidc.MockUser{Subject: ownerName, PreferredUsername: ownerName})

	status, landed, body := b.get(t, b.publicURL+"/register/"+authID.Raw())
	require.Equal(t, http.StatusOK, status)

	registered := regexp.MustCompile(`>Registered to</td><td[^>]*>([^<]*)</td>`).
		FindStringSubmatch(body)
	require.Len(t, registered, 2)
	assert.Equal(t, "tag:prod", registered[1])

	approved := regexp.MustCompile(`>Approved by</td><td[^>]*>([^<]*)</td>`).
		FindStringSubmatch(body)
	if assert.Len(t, approved, 2) {
		assert.Equal(t, ownerName, approved[1])
	}

	csrf := csrfInputRe.FindStringSubmatch(body)
	require.Len(t, csrf, 2)

	//nolint:noctx,bodyclose // test response closed below
	confirmed, err := b.client.PostForm(landed.String(), url.Values{
		registerConfirmCSRFCookie: {csrf[1]},
	})
	require.NoError(t, err)

	confirmedBody, err := io.ReadAll(confirmed.Body)
	confirmed.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, confirmed.StatusCode)

	success := regexp.MustCompile(`Registered as <strong>([^<]*)</strong>`).
		FindSubmatch(confirmedBody)
	require.Len(t, success, 2)
	assert.Equal(t, "tag:prod", string(success[1]))

	nodes := b.app.state.ListNodes()
	require.Equal(t, 1, nodes.Len())
	require.True(t, nodes.At(0).IsTagged())
	require.Equal(t, []string{"tag:prod"}, nodes.At(0).Tags().AsSlice())

	reloginID := types.MustAuthID()
	require.NoError(
		t,
		b.app.state.SetAuthCacheEntry(
			reloginID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machineKey,
				NodeKey:    key.NewNode().Public(),
				Hostname:   "different-client-name",
			}),
		),
	)
	b.idp.QueueUser(&mockoidc.MockUser{Subject: ownerName, PreferredUsername: ownerName})
	status, _, body = b.get(t, b.publicURL+"/register/"+reloginID.Raw())
	require.Equal(t, http.StatusOK, status)

	existing := regexp.MustCompile(`>Existing node</td><td[^>]*>([^<]*)</td>`).
		FindStringSubmatch(body)
	require.Len(t, existing, 2)
	require.Equal(t, "tagged-laptop", existing[1])
	require.True(
		t,
		b.app.state.ListNodes().At(0).IsTagged(),
		"viewing confirmation must not change ownership",
	)
}

func TestRegisterConfirmEscapesAndRejectsUnownedTags(t *testing.T) {
	for _, tt := range []struct {
		tag     string
		display string
	}{
		{tag: "tag:unowned", display: "tag:unowned"},
		{tag: "tag:<em>prod</em>", display: "tag:&lt;em&gt;prod&lt;/em&gt;"},
	} {
		t.Run(tt.tag, func(t *testing.T) {
			b := newOIDCBrowser(t)
			authID := types.MustAuthID()
			require.NoError(
				t,
				b.app.state.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: key.NewMachine().Public(),
						NodeKey:    key.NewNode().Public(),
						Hostname:   "unowned-tag-node",
						Hostinfo:   &tailcfg.Hostinfo{RequestTags: []string{tt.tag}},
					}),
				),
			)

			status, landed, body := b.get(t, b.publicURL+"/register/"+authID.Raw())
			require.Equal(t, http.StatusOK, status)

			row := regexp.MustCompile(`>Registered to</td><td[^>]*>(.*?)</td>`).
				FindStringSubmatch(body)
			require.Len(t, row, 2)
			assert.Equal(t, tt.display, row[1])

			csrf := csrfInputRe.FindStringSubmatch(body)
			require.Len(t, csrf, 2)

			//nolint:noctx,bodyclose // test response closed below
			confirmed, err := b.client.PostForm(landed.String(), url.Values{
				registerConfirmCSRFCookie: {csrf[1]},
			})
			require.NoError(t, err)
			confirmed.Body.Close()
			require.NotEqual(t, http.StatusOK, confirmed.StatusCode)
			require.Zero(t, b.app.state.ListNodes().Len())
		})
	}
}

func TestOIDCRegistrationRejectsOversizedMergedHostinfo(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("oidc-report-user")
	node := app.state.CreateNodeForTest(user, "oidc-report-node")
	node.Hostinfo = &tailcfg.Hostinfo{Hostname: node.Hostname, OSVersion: "v"}
	encoded, err := json.Marshal(node.Hostinfo)
	require.NoError(t, err)

	node.Hostinfo.OSVersion = strings.Repeat("v", types.MaxHostinfoSize-len(encoded))
	require.NoError(t, types.ValidateHostinfo(node.Hostinfo))
	before := app.state.PutNodeInStoreForTest(*node)

	hostname := strings.Repeat("h", types.MaxHostnameLength)
	authID := types.MustAuthID()
	require.NoError(
		t,
		app.state.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: node.MachineKey, NodeKey: key.NewNode().Public(),
				Hostname: hostname, Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
			}),
		),
	)

	provider := &AuthProviderOIDC{h: app}
	registered, err := provider.handleRegistration(t.Context(), user, authID, nil, nil)
	require.ErrorIs(t, err, types.ErrHostinfoTooLarge)

	var httpErr HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	assert.Contains(t, strings.ToLower(httpErr.UserMsg), "reduce")
	assert.Contains(t, httpErr.UserMsg, "metadata")
	assert.Contains(t, httpErr.UserMsg, "sign")
	assert.False(t, registered.Valid())

	after, ok := app.state.GetNodeByID(node.ID)
	require.True(t, ok)
	assert.Equal(t, before.NodeKey(), after.NodeKey())
	assert.Equal(t, before.Hostname(), after.Hostname())
	assert.True(t, before.Hostinfo().AsStruct().Equal(after.Hostinfo().AsStruct()))
}

func TestOIDCRegistrationAnswersRefusedTagsWithReason(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("oidc-tag-user")

	authID := types.MustAuthID()
	require.NoError(
		t,
		app.state.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   "oidc-tag-node",
				Hostinfo: &tailcfg.Hostinfo{
					Hostname:    "oidc-tag-node",
					RequestTags: []string{"tag:forbidden"},
				},
			}),
		),
	)

	provider := &AuthProviderOIDC{h: app}
	registered, err := provider.handleRegistration(t.Context(), user, authID, nil, nil)
	require.ErrorIs(t, err, state.ErrRequestedTagsInvalidOrNotPermitted)

	// The person who just authenticated is told the reason, not that the
	// server failed: as on Tailscale SaaS, the reason is the message.
	var httpErr HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	assert.Contains(t, httpErr.UserMsg, "tag:forbidden")
	assert.Contains(t, httpErr.UserMsg, "invalid or not permitted")
	assert.False(t, registered.Valid())
	assert.Zero(t, app.state.ListNodes().Len())
}

// confirmPage logs username in through the OIDC flow of link, and returns
// the POST of the confirmation page it lands on, which answers the request.
func (b *oidcBrowser) confirmPage(t *testing.T, link, username string) func() int {
	t.Helper()

	landed, form := b.confirmForm(t, link, username)

	return func() int {
		//nolint:noctx // test client
		resp, err := b.client.PostForm(landed.String(), form)
		if err != nil {
			return 0
		}

		resp.Body.Close()

		return resp.StatusCode
	}
}

// confirmForm logs username in through the OIDC flow of link, and returns
// the confirmation page it lands on and the form that answers it.
func (b *oidcBrowser) confirmForm(
	t *testing.T,
	link, username string,
) (*url.URL, url.Values) {
	t.Helper()

	b.idp.QueueUser(&mockoidc.MockUser{Subject: username, PreferredUsername: username})

	status, landed, body := b.get(t, link)
	require.Equal(t, http.StatusOK, status, body)

	csrf := csrfInputRe.FindStringSubmatch(body)
	require.Len(t, csrf, 2)

	return landed, url.Values{registerConfirmCSRFCookie: {csrf[1]}}
}

// confirmInProcess is the POST of the confirmation page of link, which
// username logs in to, served in this process with ctx: when ctx ends, the
// handler sees it at once.
func (b *oidcBrowser) confirmInProcess(
	t *testing.T,
	link, username string,
) func(ctx context.Context) *httptest.ResponseRecorder {
	t.Helper()

	landed, form := b.confirmForm(t, link, username)
	cookies := b.client.Jar.Cookies(landed)

	return func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(
			ctx,
			http.MethodPost,
			landed.String(),
			strings.NewReader(form.Encode()),
		)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		b.srv.Config.Handler.ServeHTTP(rec, req)

		return rec
	}
}

// answerPaths are the ways to answer an auth request, by name, each returning
// the HTTP status it answered; the timeout answers 0. The registers share one
// user, made here. Each API call is made with ctx to api, the app's socket
// handler; the OIDC page with its own.
func answerPaths(
	ctx context.Context,
	t *testing.T,
	b *oidcBrowser,
	api http.Handler,
	id types.AuthID,
	confirm func() int,
) map[string]func() int {
	t.Helper()

	call := func(path string, body []byte) int {
		req := httptest.NewRequestWithContext(
			ctx,
			http.MethodPost,
			path,
			bytes.NewReader(body),
		)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)

		return rec.Code
	}
	// TODO(0.33): remove with /api/v1.
	v1 := func(verb string) func() int {
		return func() int {
			return call(
				"/api/v1/auth/"+verb,
				fmt.Appendf(nil, `{"authId":%q}`, id.Raw()),
			)
		}
	}
	v0 := func(verb string) func() int {
		return func() int {
			return call(
				apiv0.Prefix+"/auth-requests/"+id.Raw()+"/"+verb,
				nil,
			)
		}
	}
	user := b.app.state.CreateUserForTest(
		"contender-" + strconv.Itoa(int(contenders.Add(1))),
	)

	return map[string]func() int{
		"v0 approve": v0("approve"),
		"v0 reject":  v0("reject"),
		"v0 register": func() int {
			return call(
				apiv0.Prefix+"/auth-requests/"+id.Raw()+"/register",
				fmt.Appendf(nil, `{"userId":"%d"}`, user.ID),
			)
		},
		"v1 approve": v1("approve"),
		"v1 reject":  v1("reject"),
		"v1 register": func() int {
			return call(
				"/api/v1/auth/register",
				fmt.Appendf(nil, `{"authId":%q,"user":%q}`, id.Raw(), user.Name),
			)
		},
		"v1 node register": func() int {
			return call(
				"/api/v1/node/register?user="+user.Name+"&key="+id.Raw(),
				nil,
			)
		},
		"oidc confirm": confirm,
		// The cache's eviction runs what its timeout runs.
		"timeout": func() int { b.app.state.DeleteAuthCacheEntryForTest(id); return 0 },
	}
}

// contenders names the users answerPaths makes.
var contenders atomic.Int32

// startInside runs answer while an answer to the same request holds it,
// and returns once answer waits for the claim: every path takes it. The
// timeout never waits, so it runs here and must leave no verdict.
func startInside(
	t *testing.T,
	name string,
	answer func() int,
	req *types.AuthRequest,
) <-chan int {
	t.Helper()

	done := make(chan int, 1)

	if name == "timeout" {
		done <- answer()

		if req.IsFinished() {
			t.Error("the timeout answered a request an answer held")
		}

		return done
	}

	waiting := make(chan struct{})

	req.SetWaitHookForTesting(func() { close(waiting) })

	go func() { done <- answer() }()

	select {
	case <-waiting:
	case status := <-done:
		t.Errorf("%s answered %d while another answer held the request", name, status)

		done <- status
	case <-time.After(10 * time.Second):
		t.Errorf("%s never came to wait", name)
	}

	return done
}

// TestAuthRequestAnsweredOnceByEveryPath: one answer, whoever gives it, and
// the machine is told that one. No sleep: the first answer is held at a
// point where it decided, and every other way to answer is started inside
// it; each waits, then is told the request is gone.
func TestAuthRequestAnsweredOnceByEveryPath(t *testing.T) {
	gone := map[string]int{
		"v0 approve":       http.StatusNotFound,
		"v0 reject":        http.StatusNotFound,
		"v0 register":      http.StatusNotFound,
		"v1 approve":       http.StatusNotFound,
		"v1 reject":        http.StatusNotFound,
		"v1 register":      http.StatusNotFound,
		"v1 node register": http.StatusNotFound,
		"oidc confirm":     http.StatusGone,
		"timeout":          0,
	}

	// The reviewer's first probe: a node for a machine told "rejected".
	t.Run("a v0 register held after its row committed", func(t *testing.T) {
		for _, other := range []string{"v0 reject", "v0 approve", "v0 register", "v1 reject", "v1 approve", "v1 register", "v1 node register", "oidc confirm", "timeout"} {
			t.Run(other, func(t *testing.T) {
				b := newOIDCBrowser(t)
				alice := b.app.state.CreateUserForTest("alice")
				id, link := b.pendingNode(t)
				req, ok := b.app.state.GetAuthCacheEntry(id)
				require.True(t, ok)

				var confirm func() int
				if other == "oidc confirm" {
					confirm = b.confirmPage(t, link, "registrant")
				}

				var done <-chan int

				answer := answerPaths(t.Context(), t, b, b.app.SocketHandler(), id, confirm)[other]

				b.app.state.SetNodeInsertedHookForTesting(func() {
					b.app.state.SetNodeInsertedHookForTesting(nil)

					done = startInside(t, other, answer, req)
				})

				res := callHandler(
					b.app.SocketHandler(),
					http.MethodPost,
					apiv0.Prefix+"/auth-requests/"+id.Raw()+"/register",
					fmt.Appendf(nil, `{"userId":"%d"}`, alice.ID),
				)
				require.Equal(
					t,
					http.StatusCreated,
					res.status,
					string(res.body),
				)
				require.Equal(
					t,
					gone[other],
					within(t, done),
					"the other answer is told the request is gone",
				)

				verdict := verdictWithin(t, req)
				require.True(
					t,
					verdict.Node.Valid(),
					"the machine is told its node: %v",
					verdict.Err,
				)
			})
		}
	})

	// A v0 register that fails while another answer waits: the waiting one is
	// the answer, and the machine is told it.
	t.Run("a v0 register that fails", func(t *testing.T) {
		for _, other := range []string{"v0 reject", "v0 register", "v1 reject", "v1 register", "v1 node register", "oidc confirm"} {
			t.Run(other, func(t *testing.T) {
				b := newOIDCBrowser(t)
				id, link := b.pendingNode(t)
				req, ok := b.app.state.GetAuthCacheEntry(id)
				require.True(t, ok)

				var confirm func() int
				if other == "oidc confirm" {
					confirm = b.confirmPage(t, link, "registrant")
				}

				var done <-chan int

				answer := answerPaths(t.Context(), t, b, b.app.SocketHandler(), id, confirm)[other]

				b.app.state.SetAuthRequestClaimedHookForTesting(func() {
					b.app.state.SetAuthRequestClaimedHookForTesting(nil)

					done = startInside(t, other, answer, req)
				})

				// No user has this ID: the register fails after its claim.
				res := callHandler(
					b.app.SocketHandler(),
					http.MethodPost,
					apiv0.Prefix+"/auth-requests/"+id.Raw()+"/register",
					[]byte(`{"userId":"999999"}`),
				)
				require.Equal(
					t,
					http.StatusUnprocessableEntity,
					res.status,
					string(res.body),
				)

				status := within(t, done)
				require.True(
					t,
					status >= 200 && status < 300,
					"the waiting answer is the one: %d",
					status,
				)

				verdict := verdictWithin(t, req)
				if strings.HasSuffix(other, "reject") {
					require.ErrorIs(t, verdict.Err, state.ErrAuthRequestRejected)
				} else {
					require.True(
						t,
						verdict.Node.Valid(),
						"the machine is told its node: %v",
						verdict.Err,
					)
				}
			})
		}
	})

	// An API answer whose caller goes away while another holds the request
	// ends, and does not answer when the holder lets go.
	t.Run("an answer whose caller is gone", func(t *testing.T) {
		for _, other := range []string{"v0 reject", "v0 approve", "v0 register", "v1 reject", "v1 approve", "v1 register", "v1 node register"} {
			t.Run(other, func(t *testing.T) {
				b := newOIDCBrowser(t)
				id, _ := b.pendingNode(t)
				req, ok := b.app.state.GetAuthCacheEntry(id)
				require.True(t, ok)

				before := b.app.state.ListNodes().Len()

				ctx, cancel := context.WithCancel(t.Context())
				answer := answerPaths(ctx, t, b, b.app.SocketHandler(), id, nil)[other]

				require.True(t, req.Claim())

				release := sync.OnceFunc(req.Release)
				t.Cleanup(release)
				t.Cleanup(cancel)

				done := startInside(t, other, answer, req)

				cancel()
				within(t, done)

				release()
				require.False(t, req.IsFinished(), "the gone caller did not answer")

				_, ok = b.app.state.AuthRequest(id)
				require.True(t, ok, "the request still waits")
				require.Equal(t, before, b.app.state.ListNodes().Len(), "no node")
			})
		}
	})

	// The reviewer's second probe: a session let in while a reject
	// answered success. The test holds the claim as a v0 reject does
	// between its check and its verdict.
	t.Run("an SSH check held by a reject", func(t *testing.T) {
		for _, other := range []string{"v0 approve", "v0 register", "v1 approve", "v1 reject", "v1 register", "v1 node register", "oidc confirm", "timeout"} {
			t.Run(other, func(t *testing.T) {
				b := newOIDCBrowser(t)
				id, nodes := b.pendingSSHCheck(t)
				req, ok := b.app.state.GetAuthCacheEntry(id)
				require.True(t, ok)

				var confirm func() int
				if other == "oidc confirm" {
					confirm = b.confirmPage(
						t,
						b.publicURL+"/auth/"+id.Raw(),
						nodes[0].User.Name,
					)
				}

				answer := answerPaths(t.Context(), t, b, b.app.SocketHandler(), id, confirm)[other]

				require.True(t, req.Claim())

				done := startInside(t, other, answer, req)

				req.Deliver(types.AuthVerdict{Err: state.ErrAuthRequestRejected})

				require.Equal(
					t,
					gone[other],
					within(t, done),
					"the other answer is told the request is gone",
				)
				require.False(t, verdictWithin(t, req).Accept(), "the machine is told no")
			})
		}
	})
}

// within is what done gives, failing t when it gives nothing soon.
func within[T any](t *testing.T, done <-chan T) T {
	t.Helper()

	select {
	case v := <-done:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("nothing came")

		var zero T

		return zero
	}
}

// verdictWithin is req's verdict, failing t when req is not decided soon.
func verdictWithin(t *testing.T, req *types.AuthRequest) types.AuthVerdict {
	t.Helper()

	select {
	case <-req.WaitForAuth():
		return req.Verdict()
	case <-time.After(10 * time.Second):
		t.Fatal("the request was never decided")

		return types.AuthVerdict{}
	}
}

// TestAuthRequestAnswersRace: every way to answer one SSH check at once,
// for many rounds. Exactly one answers; the machine is told that one; each
// other is told the request is gone.
func TestAuthRequestAnswersRace(t *testing.T) {
	b := newOIDCBrowser(t)

	for round := range 20 {
		id, nodes := b.pendingSSHCheck(t)
		req, ok := b.app.state.GetAuthCacheEntry(id)
		require.True(t, ok)

		paths := answerPaths(
			t.Context(),
			t,
			b,
			b.app.SocketHandler(),
			id,
			b.confirmPage(t, b.publicURL+"/auth/"+id.Raw(), nodes[0].User.Name),
		)
		// A register of an SSH check is refused as of another kind.
		for _, register := range []string{"v0 register", "v1 register", "v1 node register"} {
			delete(paths, register)
		}

		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			status = map[string]int{}
		)

		start := make(chan struct{})

		for name, answer := range paths {
			wg.Go(func() {
				<-start

				got := answer()

				mu.Lock()
				status[name] = got
				mu.Unlock()
			})
		}

		close(start)
		wg.Wait()

		var winners []string

		for name, got := range status {
			switch got {
			case http.StatusOK, http.StatusNoContent:
				winners = append(winners, name)
			case http.StatusNotFound, http.StatusGone, 0:
			default:
				t.Errorf("round %d: %s answered %d", round, name, got)
			}
		}

		require.LessOrEqual(t, len(winners), 1, "round %d: one answer: %v", round, status)

		verdict := req.Verdict()

		switch {
		case len(winners) == 0:
			require.ErrorIs(
				t,
				verdict.Err,
				state.ErrRegistrationExpired,
				"round %d: the timeout answered",
				round,
			)
		case strings.Contains(winners[0], "reject"):
			require.False(t, verdict.Accept(), "round %d: %s won", round, winners[0])
		default:
			require.True(t, verdict.Accept(), "round %d: %s won", round, winners[0])
		}
	}
}

// TestOIDCConfirmWhoseBrowserLeft: a confirmation waits for another answer
// that holds its request, and its browser leaves. The page ends with no
// answer, no error page and no server error in the log; the request still
// waits.
func TestOIDCConfirmWhoseBrowserLeft(t *testing.T) {
	for _, kind := range []string{"ssh check", "registration"} {
		t.Run(kind, func(t *testing.T) {
			// Before the app, whose goroutines read the logger.
			logged := captureLog(t, zerolog.ErrorLevel)
			b := newOIDCBrowser(t)

			var (
				id       types.AuthID
				link     string
				username string
			)

			if kind == "registration" {
				id, link = b.pendingNode(t)
				username = "registrant"
			} else {
				var nodes types.Nodes

				id, nodes = b.pendingSSHCheck(t)
				link = b.publicURL + "/auth/" + id.Raw()
				username = nodes[0].User.Name
			}

			req, ok := b.app.state.GetAuthCacheEntry(id)
			require.True(t, ok)

			confirm := b.confirmInProcess(t, link, username)

			require.True(t, req.Claim())

			release := sync.OnceFunc(req.Release)
			t.Cleanup(release)

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			waiting := make(chan struct{})

			req.SetWaitHookForTesting(func() { close(waiting) })

			done := make(chan *httptest.ResponseRecorder, 1)

			go func() { done <- confirm(ctx) }()

			within(t, waiting)
			cancel()

			rec := within(t, done)
			require.Empty(t, rec.Body.String(), "no page")
			require.NotContains(t, logged.String(), "http internal server error")

			release()
			require.False(t, req.IsFinished(), "the page that left did not answer")

			_, ok = b.app.state.AuthRequest(id)
			require.True(t, ok, "the request still waits")
		})
	}
}

// Only a code the provider refuses is the user's fault; the rest is a 5xx,
// which the alerts watch.
func TestOIDCTokenExchangeStatus(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"code refused", http.StatusBadRequest, `{"error":"invalid_grant"}`, http.StatusForbidden},
		{"client refused", http.StatusUnauthorized, `{"error":"invalid_client"}`, http.StatusBadGateway},
		{"provider down", http.StatusServiceUnavailable, "down", http.StatusBadGateway},
		{"provider unreachable", 0, "", http.StatusBadGateway},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tt.status)
					_, _ = io.WriteString(w, tt.body)
				}),
			)
			t.Cleanup(provider.Close)

			if tt.status == 0 {
				provider.Close()
			}

			a := newOIDCPendingProvider(t, 1)
			a.oauth2Config.Endpoint.TokenURL = provider.URL

			_, err := a.getOauth2Token(t.Context(), "code", &AuthInfo{})

			var httpErr HTTPError
			require.ErrorAs(t, err, &httpErr)
			assert.Equal(t, tt.want, httpErr.Code)
		})
	}
}

// Every step of an OIDC login in the browser counts its failures: the node
// only sees its login time out.
func TestOIDCLoginErrorsCounted(t *testing.T) {
	a := newOIDCPendingProvider(t, 1)
	a.h.authProvider = a
	// Nothing listens: the provider is down.
	a.oauth2Config.Endpoint.TokenURL = "http://127.0.0.1:1"

	notFound := http.NotFoundHandler()
	router := a.h.createRouter(notFound, notFound, notFound)

	serve := func(t *testing.T, req *http.Request) (int, float64) {
		t.Helper()

		before := counterValue(t, "headscale_oidc_login_errors_total")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		return rec.Code, counterValue(t, "headscale_oidc_login_errors_total") - before
	}

	const state = "state-long-enough"

	callback := func(ctx context.Context, cookie string) *http.Request {
		a.authCache.Add(state, AuthInfo{})

		req := httptest.NewRequestWithContext(
			ctx,
			http.MethodGet,
			"/oidc/callback?code=code&state="+state,
			nil,
		)
		//nolint:gosec // G124: request cookies carry only name and value on the wire.
		req.AddCookie(&http.Cookie{Name: getCookieName("state", state), Value: cookie})

		return req
	}

	t.Run("provider down", func(t *testing.T) {
		code, counted := serve(t, callback(t.Context(), state))
		require.Equal(t, http.StatusBadGateway, code)
		require.InDelta(t, 1, counted, 0)
	})

	t.Run("refused", func(t *testing.T) {
		code, counted := serve(t, callback(t.Context(), "forged"))
		require.Equal(t, http.StatusForbidden, code)
		require.Zero(t, counted)
	})

	t.Run("browser left", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, counted := serve(t, callback(ctx, state))
		require.Zero(t, counted)
	})

	for reason, want := range map[string]int{
		"access_denied":           http.StatusForbidden,
		"login_required":          http.StatusForbidden,
		"server_error":            http.StatusBadGateway,
		"temporarily_unavailable": http.StatusBadGateway,
	} {
		t.Run("provider answers "+reason, func(t *testing.T) {
			req := callback(t.Context(), state)
			req.URL.RawQuery = "error=" + reason + "&state=" + state

			code, counted := serve(t, req)
			require.Equal(t, want, code)
			require.Equal(t, want == http.StatusBadGateway, counted == 1)
		})
	}

	t.Run("no room for another login", func(t *testing.T) {
		a.authCacheRegistrations.Store(authCacheMaxEntries)
		defer a.authCacheRegistrations.Store(0)

		authID := types.MustAuthID()
		auth := types.NewRegisterAuthRequest(&types.RegistrationData{})
		require.NoError(t, a.h.state.SetAuthCacheEntry(authID, auth))

		code, counted := serve(t, httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/register/"+authID.Raw(),
			nil,
		))
		require.Equal(t, http.StatusServiceUnavailable, code)
		require.InDelta(t, 1, counted, 0)
	})

	// The user the login is for is gone, which only headscale can cause.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method+" confirm", func(t *testing.T) {
			authID := types.MustAuthID()
			auth := types.NewRegisterAuthRequest(&types.RegistrationData{})
			auth.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
				UserID: 9999,
				CSRF:   "csrf",
			})
			require.NoError(t, a.h.state.SetAuthCacheEntry(authID, auth))

			form := url.Values{registerConfirmCSRFCookie: {"csrf"}}
			req := httptest.NewRequestWithContext(
				t.Context(),
				method,
				"/register/confirm/"+authID.Raw(),
				strings.NewReader(form.Encode()),
			)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			//nolint:gosec // G124: request cookies carry only name and value on the wire.
			req.AddCookie(&http.Cookie{Name: registerConfirmCSRFCookie, Value: "csrf"})

			code, counted := serve(t, req)
			require.Equal(t, http.StatusInternalServerError, code)
			require.InDelta(t, 1, counted, 0)
		})
	}
}

var errOIDCProviderBroken = errors.New("provider broken")

// badUserinfoUser is a user whose provider answers every userinfo request
// with userinfo, or fails when it is empty.
type badUserinfoUser struct {
	mockoidc.MockUser

	userinfo string
}

func (u *badUserinfoUser) Userinfo([]string) ([]byte, error) {
	if u.userinfo == "" {
		return nil, errOIDCProviderBroken
	}

	return []byte(u.userinfo), nil
}

// nonceDropper loses the nonce on its way to the provider, which then leaves
// it out of the ID token.
type nonceDropper struct{}

func (nonceDropper) RoundTrip(req *http.Request) (*http.Response, error) {
	query := req.URL.Query()
	query.Del("nonce")

	req = req.Clone(req.Context())
	req.URL.RawQuery = query.Encode()

	return http.DefaultTransport.RoundTrip(req)
}

// A login the provider does not let Headscale decide on is the provider's
// failure, not a verdict on the user.
func TestOIDCBrokenProviderIsNoDenial(t *testing.T) {
	alice := mockoidc.MockUser{Subject: "alice", PreferredUsername: "alice"}
	staff := []string{"staff"}

	const secretGroup = "layoff-committee"

	for _, tt := range []struct {
		name          string
		user          mockoidc.User
		transport     http.RoundTripper
		allowedGroups []string
		status        int
		counted       float64
	}{
		{
			name:          "no userinfo, group needed",
			user:          &badUserinfoUser{MockUser: alice},
			allowedGroups: staff,
			status:        http.StatusBadGateway,
			counted:       1,
		},
		{
			name: "userinfo of the wrong shape",
			user: &badUserinfoUser{
				MockUser: alice,
				userinfo: `{"sub":"alice","groups":{"name":"` + secretGroup + `"}}`,
			},
			allowedGroups: staff,
			status:        http.StatusBadGateway,
			counted:       1,
		},
		{
			name: "userinfo of somebody else",
			user: &badUserinfoUser{
				MockUser: alice,
				userinfo: `{"sub":"bob","groups":["staff"]}`,
			},
			allowedGroups: staff,
			status:        http.StatusBadGateway,
			counted:       1,
		},
		{
			name:   "no userinfo, token is enough",
			user:   &badUserinfoUser{MockUser: alice},
			status: http.StatusOK,
		},
		{
			name:          "user not in the group",
			user:          &alice,
			allowedGroups: staff,
			status:        http.StatusUnauthorized,
		},
		{
			name:      "no nonce",
			user:      &alice,
			transport: nonceDropper{},
			status:    http.StatusBadGateway,
			counted:   1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// First, as the servers read the logger until their cleanup.
			logged := captureLog(t, zerolog.TraceLevel)
			b := newOIDCBrowser(t)
			b.client.Transport = tt.transport

			provider, ok := b.app.authProvider.(*AuthProviderOIDC)
			require.True(t, ok)

			provider.cfg.AllowedGroups = tt.allowedGroups

			b.idp.QueueUser(tt.user)

			before := counterValue(t, "headscale_oidc_login_errors_total")
			_, registerURL := b.pendingNode(t)
			status, _, body := b.get(t, registerURL)

			require.Equal(t, tt.status, status, body)
			require.NotContains(
				t,
				logged.String(),
				secretGroup,
				"the user's groups are not for the log",
			)
			require.InDelta(
				t,
				tt.counted,
				counterValue(t, "headscale_oidc_login_errors_total")-before,
				0,
			)
		})
	}
}
