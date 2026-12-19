// Package mockoidc runs a mock OpenID Connect server for the integration
// tests: `headscale debug mockoidc` runs it.
package mockoidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

var (
	errMockOidcClientIDNotDefined     = errors.New("MOCKOIDC_CLIENT_ID not defined")
	errMockOidcClientSecretNotDefined = errors.New("MOCKOIDC_CLIENT_SECRET not defined")
	errMockOidcPortNotDefined         = errors.New("MOCKOIDC_PORT not defined")
	errMockOidcUsersNotDefined        = errors.New("MOCKOIDC_USERS not defined")
)

const (
	refreshTTL       = 60 * time.Minute
	defaultAccessTTL = 2 * time.Minute
)

// Run serves the mock OIDC server that the MOCKOIDC_* variables of environ
// (os.Environ form) describe, until ctx ends.
func Run(ctx context.Context, environ []string) error {
	// A server logs what it serves; the new CLI starts every command with
	// the log off, which only it does.
	if zerolog.GlobalLevel() == zerolog.Disabled {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	err := run(ctx, environ)
	if err != nil {
		return fmt.Errorf("running mock OIDC server: %w", err)
	}

	return nil
}

func run(ctx context.Context, environ []string) error {
	getenv := func(name string) string {
		for _, kv := range slices.Backward(environ) {
			if v, ok := strings.CutPrefix(kv, name+"="); ok {
				return v
			}
		}

		return ""
	}

	clientID := getenv("MOCKOIDC_CLIENT_ID")
	if clientID == "" {
		return errMockOidcClientIDNotDefined
	}

	clientSecret := getenv("MOCKOIDC_CLIENT_SECRET")
	if clientSecret == "" {
		return errMockOidcClientSecretNotDefined
	}

	addrStr := getenv("MOCKOIDC_ADDR")
	if addrStr == "" {
		return errMockOidcPortNotDefined
	}

	portStr := getenv("MOCKOIDC_PORT")
	if portStr == "" {
		return errMockOidcPortNotDefined
	}

	accessTTL := defaultAccessTTL

	accessTTLOverride := getenv("MOCKOIDC_ACCESS_TTL")
	if accessTTLOverride != "" {
		newTTL, err := time.ParseDuration(accessTTLOverride)
		if err != nil {
			return err
		}

		accessTTL = newTTL
	}

	userStr := getenv("MOCKOIDC_USERS")
	if userStr == "" {
		return errMockOidcUsersNotDefined
	}

	var users []mockoidc.MockUser

	err := json.Unmarshal([]byte(userStr), &users)
	if err != nil {
		return fmt.Errorf("unmarshalling users: %w", err)
	}

	log.Info().Interface(zf.Users, users).Msg("loading users from JSON")

	log.Info().Msgf("access token TTL: %s", accessTTL)

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}

	mock, err := getMockOIDC(clientID, clientSecret, accessTTL, users)
	if err != nil {
		return err
	}

	listener, err := new(
		net.ListenConfig,
	).Listen(ctx, "tcp", fmt.Sprintf("%s:%d", addrStr, port))
	if err != nil {
		return err
	}

	serve(mock, listener)

	log.Info().Msgf("mock OIDC server listening on %s", listener.Addr().String())
	log.Info().Msgf("issuer: %s", mock.Issuer())

	<-ctx.Done()

	return mock.Shutdown()
}

func getMockOIDC(
	clientID string,
	clientSecret string,
	accessTTL time.Duration,
	users []mockoidc.MockUser,
) (*mockoidc.MockOIDC, error) {
	keypair, err := mockoidc.NewKeypair(nil)
	if err != nil {
		return nil, err
	}

	userQueue := mockoidc.UserQueue{}

	for _, user := range users {
		userQueue.Push(&user)
	}

	mock := mockoidc.MockOIDC{
		ClientID:                      clientID,
		ClientSecret:                  clientSecret,
		AccessTTL:                     accessTTL,
		RefreshTTL:                    refreshTTL,
		CodeChallengeMethodsSupported: []string{"plain", "S256"},
		Keypair:                       keypair,
		SessionStore:                  mockoidc.NewSessionStore(),
		UserQueue:                     &userQueue,
		ErrorQueue:                    &mockoidc.ErrorQueue{},
	}

	return &mock, nil
}

// serve serves mock on listener until mock.Shutdown. It is
// [mockoidc.MockOIDC.Start] with one more route, [workloadTokenPath], which
// Start's own mux cannot take, and every request logged.
func serve(mock *mockoidc.MockOIDC, listener net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc(mockoidc.AuthorizationEndpoint, mock.Authorize)
	mux.HandleFunc(mockoidc.TokenEndpoint, mock.Token)
	mux.HandleFunc(mockoidc.UserinfoEndpoint, mock.Userinfo)
	mux.HandleFunc(mockoidc.JWKSEndpoint, mock.JWKS)
	mux.HandleFunc(mockoidc.DiscoveryEndpoint, mock.Discovery)
	mux.Handle(workloadTokenPath, workloadTokens(mock))

	// Issuer, and so discovery, is read from the server's address.
	mock.Server = &http.Server{
		Addr: listener.Addr().String(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			log.Info().Msgf("request: %+v", r)
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		err := mock.Server.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error().Err(err).Msg("serving mock OIDC")
		}
	}()
}

// workloadTokenPath mints the ID tokens of workload identity federation:
// POST a JSON object of claims, and get back a token signed with the
// server's key, from its issuer, with a jti, iat and an exp five minutes
// away unless the claims set them. It stands in for a workload's platform
// (GitHub Actions, a cloud) in the integration tests.
const workloadTokenPath = "/oidc/workload-token" //nolint:gosec // G101: a path, not a credential

func workloadTokens(mock *mockoidc.MockOIDC) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST the claims", http.StatusMethodNotAllowed)

			return
		}

		claims := map[string]any{}

		err := json.NewDecoder(r.Body).Decode(&claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}

		now := time.Now()
		defaults := map[string]any{
			"iss": mock.Issuer(),
			"jti": rand.Text(),
			"iat": now.Unix(),
			"exp": now.Add(5 * time.Minute).Unix(),
		}

		for k, v := range defaults {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}

		token, err := signRS256(mock.Keypair, claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)

			return
		}

		_, _ = io.WriteString(w, token)
	})
}

// signRS256 is a JWT of claims signed with keypair's key, as the server
// signs its own ID tokens.
func signRS256(keypair *mockoidc.Keypair, claims map[string]any) (string, error) {
	kid, err := keypair.KeyID()
	if err != nil {
		return "", err
	}

	header, err := json.Marshal(
		map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid},
	)
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	b64 := base64.RawURLEncoding.EncodeToString
	signingInput := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(
		rand.Reader,
		keypair.PrivateKey,
		crypto.SHA256,
		digest[:],
	)
	if err != nil {
		return "", err
	}

	return signingInput + "." + b64(sig), nil
}
