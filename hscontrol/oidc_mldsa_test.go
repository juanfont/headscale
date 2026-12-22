package hscontrol

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// ML-DSA support comes from go-oidc and the Go version, not from Headscale
// code, so a dependency change can remove it without a compile error. The RSA
// key is there because providers publish both kinds while they migrate.
//
// https://github.com/juanfont/headscale/issues/3907
func TestOIDCVerifyMLDSA(t *testing.T) {
	const clientID = "headscale-test"

	b64 := base64.RawURLEncoding.EncodeToString

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for alg, params := range map[string]mldsa.Parameters{
		"ML-DSA-44": mldsa.MLDSA44(),
		"ML-DSA-65": mldsa.MLDSA65(),
		"ML-DSA-87": mldsa.MLDSA87(),
	} {
		t.Run(alg, func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			require.NoError(t, err)

			var issuer string

			writeJSON := func(w http.ResponseWriter, v any) {
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(v))
			}

			mux := http.NewServeMux()
			mux.HandleFunc(
				"/.well-known/openid-configuration",
				func(w http.ResponseWriter, _ *http.Request) {
					writeJSON(w, map[string]any{
						"issuer":                                issuer,
						"authorization_endpoint":                issuer + "/authorize",
						"token_endpoint":                        issuer + "/token",
						"jwks_uri":                              issuer + "/jwks",
						"id_token_signing_alg_values_supported": []string{alg, "RS256"},
					})
				},
			)
			mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, map[string]any{"keys": []map[string]string{
					{
						"kty": "RSA",
						"kid": "rsa",
						"n":   b64(rsaKey.N.Bytes()),
						"e":   b64(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
					{
						"kty": "AKP",
						"kid": "mldsa",
						"alg": alg,
						"pub": b64(key.PublicKey().Bytes()),
					},
				}})
			})

			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)

			issuer = srv.URL

			a, err := NewAuthProviderOIDC(
				t.Context(),
				nil,
				"https://headscale.example",
				&types.OIDCConfig{
					Issuer:       issuer,
					ClientID:     clientID,
					ClientSecret: "secret",
				},
			)
			require.NoError(t, err)
			t.Cleanup(a.authCache.Close)

			header, err := json.Marshal(map[string]string{"alg": alg, "kid": "mldsa"})
			require.NoError(t, err)

			claims, err := json.Marshal(map[string]any{
				"iss": issuer,
				"sub": "user-1",
				"aud": clientID,
				"exp": time.Now().Add(time.Hour).Unix(),
			})
			require.NoError(t, err)

			signed := b64(header) + "." + b64(claims)
			sig, err := key.Sign(nil, []byte(signed), crypto.Hash(0))
			require.NoError(t, err)

			extract := func(sig []byte) (string, error) {
				token := (&oauth2.Token{}).WithExtra(
					map[string]any{"id_token": signed + "." + b64(sig)},
				)

				idToken, err := a.extractIDToken(t.Context(), token)
				if err != nil {
					return "", err
				}

				return idToken.Subject, nil
			}

			subject, err := extract(sig)
			require.NoError(t, err)
			assert.Equal(t, "user-1", subject)

			sig[0] ^= 0xff
			_, err = extract(sig)
			require.ErrorContains(t, err, "failed to verify signature")
		})
	}
}
