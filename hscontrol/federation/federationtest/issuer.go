// Package federationtest is a fake OIDC issuer for the tests of workload
// identity federation: it serves discovery and its signing key over TLS,
// and signs ID tokens with that key.
package federationtest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Issuer is a fake OIDC issuer over TLS that signs ID tokens with one RSA
// key. Its Client trusts its certificate.
type Issuer struct {
	t      *testing.T
	server *httptest.Server

	// mu guards the signing key, which Rotate replaces.
	mu  sync.Mutex
	key *rsa.PrivateKey
	kid string

	// Discoveries counts the requests for the discovery document.
	Discoveries atomic.Int32
	// Failing makes discovery answer 500.
	Failing atomic.Bool
	// KeyFetches counts the requests for the signing keys.
	KeyFetches atomic.Int32
	// KeysFailing makes the key endpoint answer 503.
	KeysFailing atomic.Bool
	// Padding is a number of bytes added to the discovery document and
	// to the signing keys.
	Padding atomic.Int64
	// OtherKeys, when set, are keys (JWKs) the key set holds before the
	// signing key.
	OtherKeys atomic.Pointer[[]map[string]any]
	// NoSigningKey leaves the signing key out of the key set.
	NoSigningKey atomic.Bool
	// JWKSURI, when set, is the jwks_uri discovery names instead of the
	// issuer's own.
	JWKSURI atomic.Pointer[string]
}

// NewIssuer starts an issuer, stopped when t ends.
func NewIssuer(t *testing.T) *Issuer {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	iss := &Issuer{t: t, key: key, kid: "key-1"}

	mux := http.NewServeMux()
	mux.HandleFunc(
		"/.well-known/openid-configuration",
		func(w http.ResponseWriter, r *http.Request) {
			iss.Discoveries.Add(1)

			if iss.Failing.Load() {
				http.Error(w, "down", http.StatusInternalServerError)

				return
			}

			jwksURI := iss.URL() + "/jwks"
			if other := iss.JWKSURI.Load(); other != nil {
				jwksURI = *other
			}

			writeJSON(w, map[string]any{
				"padding":                               iss.padding(),
				"issuer":                                iss.URL(),
				"jwks_uri":                              jwksURI,
				"authorization_endpoint":                iss.URL() + "/authorize",
				"token_endpoint":                        iss.URL() + "/token",
				"response_types_supported":              []string{"id_token"},
				"subject_types_supported":               []string{"public"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		},
	)
	mux.HandleFunc("/jwks", iss.ServeJWKS)

	iss.server = httptest.NewTLSServer(mux)
	t.Cleanup(iss.server.Close)

	return iss
}

// ServeJWKS serves the issuer's signing key, as its jwks_uri does.
func (iss *Issuer) ServeJWKS(w http.ResponseWriter, _ *http.Request) {
	iss.KeyFetches.Add(1)

	if iss.KeysFailing.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)

		return
	}

	key, kid := iss.signingKey()

	var keys []map[string]any

	if other := iss.OtherKeys.Load(); other != nil {
		keys = append(keys, *other...)
	}

	if !iss.NoSigningKey.Load() {
		keys = append(keys, map[string]any{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   b64(key.N.Bytes()),
			"e":   b64(big.NewInt(int64(key.E)).Bytes()),
		})
	}

	writeJSON(w, map[string]any{"padding": iss.padding(), "keys": keys})
}

// Rotate replaces the issuer's signing key with a new one, under another
// key ID: the key before is its key no more, and gone from its key set.
func (iss *Issuer) Rotate() {
	iss.t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(iss.t, err)

	iss.mu.Lock()
	defer iss.mu.Unlock()

	iss.key, iss.kid = key, iss.kid+"+"
}

// signingKey is the issuer's signing key now, and its key ID.
func (iss *Issuer) signingKey() (*rsa.PrivateKey, string) {
	iss.mu.Lock()
	defer iss.mu.Unlock()

	return iss.key, iss.kid
}

func (iss *Issuer) padding() string {
	return strings.Repeat("x", int(iss.Padding.Load()))
}

// URL is the issuer's URL, its iss claim.
func (iss *Issuer) URL() string { return iss.server.URL }

// Certificate is the issuer's TLS certificate, for a client that is to
// trust more than one issuer.
func (iss *Issuer) Certificate() *x509.Certificate { return iss.server.Certificate() }

// Client is an HTTP client that trusts the issuer's certificate.
func (iss *Issuer) Client() *http.Client { return iss.server.Client() }

// Token is an ID token signed by the issuer with claims: iss, jti, iat
// and an exp five minutes away unless claims sets them; a nil value leaves
// a claim out.
func (iss *Issuer) Token(claims map[string]any) string {
	iss.t.Helper()

	now := time.Now()
	all := map[string]any{
		"iss": iss.URL(),
		"jti": rand.Text(),
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}

	for k, v := range claims {
		if v == nil {
			delete(all, k)
		} else {
			all[k] = v
		}
	}

	key, kid := iss.signingKey()

	return Sign(iss.t, key, kid, all)
}

// Sign is an RS256 JWT with claims, signed with key under kid.
func Sign(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()

	header, err := json.Marshal(
		map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid},
	)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signingInput := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)

	return signingInput + "." + b64(sig)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	//nolint:errchkjson // a test server: a failed write fails the test that reads it
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
