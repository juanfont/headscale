package federation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/federation/federationtest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/envknob"
)

const testAudience = "headscale.example.com/fed-abc"

// testToken is a valid ID token from iss for testIdentity, with extra
// claims set or (nil) removed.
func testToken(iss *federationtest.Issuer, extra map[string]any) string {
	claims := map[string]any{
		"aud":           testAudience,
		"sub":           "repo:org/repo:ref:refs/heads/main",
		"jti":           "jti-1",
		"repository_id": "123",
		"run":           map[string]any{"number": 7},
	}

	maps.Copy(claims, extra)

	return iss.Token(claims)
}

func testIdentity(iss *federationtest.Issuer) *types.FederatedIdentity {
	return &types.FederatedIdentity{
		ClientID:         "fed-abc",
		Issuer:           iss.URL(),
		Audience:         testAudience,
		Subject:          "repo:org/repo:*",
		CustomClaimRules: map[string]string{"repository_id": "123"},
	}
}

func TestVerify(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())
	identity := func() *types.FederatedIdentity { return testIdentity(iss) }

	got, err := v.Verify(t.Context(), identity(), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, "jti-1", got.JTI)
	assert.WithinDuration(t, time.Now().Add(5*time.Minute), got.Expiry, 5*time.Second)

	nested := identity()
	nested.CustomClaimRules = map[string]string{"run.number": "7"}

	_, err = v.Verify(t.Context(), nested, testToken(iss, nil))
	require.NoError(t, err, "a nested numeric claim matches its digits")

	// A token must have a sub, whatever the pattern.
	anySubject := identity()
	anySubject.Subject = "*"

	_, err = v.Verify(t.Context(), anySubject, testToken(iss, nil))
	require.NoError(t, err)

	for name, sub := range map[string]any{"missing": nil, "empty": "", "a number": 7} {
		_, err = v.Verify(
			t.Context(),
			anySubject,
			testToken(iss, map[string]any{"sub": sub, "jti": "sub-" + name}),
		)
		require.ErrorIs(t, err, ErrInvalidToken, "sub %s", name)
	}

	// A token without a jti is named by its claims: the same token twice
	// alike, another one otherwise.
	noJTI := testToken(iss, map[string]any{"jti": nil})

	first, err := v.Verify(t.Context(), identity(), noJTI)
	require.NoError(t, err)
	assert.Regexp(t, "^sha256:[0-9a-f]{64}$", first.JTI)

	again, err := v.Verify(t.Context(), identity(), noJTI)
	require.NoError(t, err)
	assert.Equal(t, first.JTI, again.JTI)

	other, err := v.Verify(
		t.Context(),
		identity(),
		testToken(iss, map[string]any{"jti": nil, "run": map[string]any{"number": 8}}),
	)
	require.NoError(t, err)
	assert.NotEqual(t, first.JTI, other.JTI)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, token := range map[string]string{
		"wrong audience": testToken(iss, map[string]any{"aud": "someone-else"}),
		"expired": testToken(iss, map[string]any{
			"exp": time.Now().Add(-time.Minute).Unix(),
		}),
		"wrong subject":  testToken(iss, map[string]any{"sub": "repo:org/other:ref"}),
		"claim mismatch": testToken(iss, map[string]any{"repository_id": "124"}),
		"claim missing":  testToken(iss, map[string]any{"repository_id": nil}),
		"claim not a scalar": testToken(iss, map[string]any{
			"repository_id": []string{"123"},
		}),
		"other issuer": testToken(iss, map[string]any{"iss": "https://evil.example.com"}),
		"other key": federationtest.Sign(t, otherKey, "key-1", map[string]any{
			"iss": iss.URL(), "aud": testAudience,
			"sub": "repo:org/repo:x", "jti": "j", "repository_id": "123",
			"exp": time.Now().Add(time.Minute).Unix(),
		}),
		"garbage": "not.a.jwt",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), identity(), token)
			require.ErrorIs(t, err, ErrInvalidToken)
		})
	}
}

// A failing issuer is asked again only after providerRetry, and then
// works.
func TestVerifyIssuerDown(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	iss.Failing.Store(true)

	for range 3 {
		_, err := v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
		require.ErrorIs(t, err, ErrIssuer)
	}

	assert.Equal(t, int32(1), iss.Discoveries.Load())

	iss.Failing.Store(false)

	now = now.Add(providerRetry + time.Second)

	_, err := v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(2), iss.Discoveries.Load())

	// The discovery is then cached.
	_, err = v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(2), iss.Discoveries.Load())
}

// A token that no key verifies has the keys fetched again only after
// keyRefetch: the exchange endpoint takes any token from anyone.
func TestVerifyKeyRefetch(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	forged := func() string {
		return federationtest.Sign(t, otherKey, "key-1", map[string]any{
			"iss": iss.URL(), "aud": testAudience,
			"sub": "repo:org/repo:x", "jti": "j", "repository_id": "123",
			"exp": now.Add(time.Minute).Unix(),
		})
	}

	_, err = v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(1), iss.KeyFetches.Load())

	for range 5 {
		_, err = v.Verify(t.Context(), testIdentity(iss), forged())
		require.ErrorIs(t, err, ErrInvalidToken)
	}

	assert.Equal(t, int32(1), iss.KeyFetches.Load(), "forged tokens fetched the keys")

	// A token the cached keys verify needs no fetch while they are not due.
	now = now.Add(keyRefetch + time.Second)

	_, err = v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(1), iss.KeyFetches.Load())

	// The keys may have changed since: one fetch, for all of these.
	for range 5 {
		_, err = v.Verify(t.Context(), testIdentity(iss), forged())
		require.ErrorIs(t, err, ErrInvalidToken)
	}

	assert.Equal(t, int32(2), iss.KeyFetches.Load())
}

// A key the issuer has taken away is trusted no longer than keyRefresh,
// though nothing but tokens it signed is presented and the issuer's
// discovery still names the same key URL.
func TestVerifyKeyRemoved(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	// Signed with the first key, and valid for days.
	old := func() string {
		return testToken(iss, map[string]any{"exp": now.Add(48 * time.Hour).Unix()})
	}
	oldToken := old()

	_, err := v.Verify(t.Context(), testIdentity(iss), oldToken)
	require.NoError(t, err)

	iss.Rotate()

	// Until the keys are due, the server cannot know.
	now = now.Add(keyRefresh - time.Minute)

	_, err = v.Verify(t.Context(), testIdentity(iss), oldToken)
	require.NoError(t, err)
	assert.Equal(t, int32(1), iss.KeyFetches.Load())

	for _, later := range []time.Duration{2 * time.Minute, 25 * time.Hour} {
		now = now.Add(later)

		_, err = v.Verify(t.Context(), testIdentity(iss), oldToken)
		require.ErrorIs(t, err, ErrInvalidToken, "after %s", later)
	}

	_, err = v.Verify(t.Context(), testIdentity(iss), old())
	require.NoError(t, err, "a token signed with the new key")
}

// While the issuer cannot be asked, its keys are used on until staleLimit,
// and no longer.
func TestVerifyKeysStale(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	start := now
	token := testToken(iss, map[string]any{"exp": now.Add(48 * time.Hour).Unix()})

	_, err := v.Verify(t.Context(), testIdentity(iss), token)
	require.NoError(t, err)

	iss.Failing.Store(true)
	iss.KeysFailing.Store(true)

	now = start.Add(staleLimit - time.Minute)

	_, err = v.Verify(t.Context(), testIdentity(iss), token)
	require.NoError(t, err, "within staleLimit")

	now = start.Add(staleLimit + time.Minute)

	_, err = v.Verify(t.Context(), testIdentity(iss), token)
	require.ErrorIs(t, err, ErrIssuer, "past staleLimit")

	iss.Failing.Store(false)
	iss.KeysFailing.Store(false)

	now = now.Add(providerRetry + keyRefetch)

	_, err = v.Verify(t.Context(), testIdentity(iss), token)
	require.NoError(t, err, "the issuer is back")
}

// Keys that cannot verify a token, of a kind go-jose does not know or not
// public, are left out of an issuer's key set; the others are used.
func TestVerifyMixedKeySet(t *testing.T) {
	iss := federationtest.NewIssuer(t)

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	b64 := base64.RawURLEncoding.EncodeToString
	other := []map[string]any{
		// An encryption key on a curve go-jose cannot read.
		{
			"kty": "OKP",
			"crv": "X448",
			"use": "enc",
			"kid": "enc-1",
			"x":   b64(make([]byte, 56)),
		},
		{
			"kty": "EC",
			"crv": "secp256k1",
			"kid": "k1",
			"x":   "AA",
			"y":   "AA",
		},
		{
			"kty": "oct",
			"kid": "secret",
			"k":   b64([]byte("a shared secret")),
		},
		// A private key, under the ID tokens name.
		{
			"kty": "RSA",
			"kid": "key-1",
			"n":   b64(private.N.Bytes()),
			"e":   b64(big.NewInt(int64(private.E)).Bytes()),
			"d":   b64(private.D.Bytes()),
		},
		{
			"kty": "RSA",
			"kid": "broken",
		},
	}
	iss.OtherKeys.Store(&other)

	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	_, err = v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)

	// Nothing signed with the private key in the set is trusted.
	forged := federationtest.Sign(t, private, "key-1", map[string]any{
		"iss": iss.URL(), "aud": testAudience,
		"sub": "repo:org/repo:x", "jti": "j", "repository_id": "123",
		"exp": now.Add(time.Minute).Unix(),
	})

	_, err = v.Verify(t.Context(), testIdentity(iss), forged)
	require.ErrorIs(t, err, ErrInvalidToken)

	// A set with no key to verify with says nothing of a token.
	iss.NoSigningKey.Store(true)

	cold := NewVerifierWithClient(iss.Client())

	_, err = cold.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.ErrorIs(t, err, ErrIssuer)
	require.ErrorIs(t, err, errNoSigningKeys)

	// Nor does it leave the keys the issuer had before trusted: it
	// answered, unlike one that cannot be asked.
	token := func() string {
		return testToken(iss, map[string]any{"exp": now.Add(48 * time.Hour).Unix()})
	}
	signedBefore := token()

	now = now.Add(keyRefresh + time.Minute)

	for range 2 {
		_, err = v.Verify(t.Context(), testIdentity(iss), signedBefore)
		require.ErrorIs(t, err, ErrIssuer)
		require.ErrorIs(t, err, errNoSigningKeys)
	}

	// Until it has a signing key again.
	iss.NoSigningKey.Store(false)
	iss.Rotate()

	now = now.Add(keyRefetch + time.Second)

	_, err = v.Verify(t.Context(), testIdentity(iss), signedBefore)
	require.ErrorIs(t, err, ErrInvalidToken, "the key taken away stays away")

	_, err = v.Verify(t.Context(), testIdentity(iss), token())
	require.NoError(t, err)
}

// Keys that cannot be fetched are the issuer's failure, not the token's,
// and are asked for again only after keyRefetch.
func TestVerifyKeysDown(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	iss.KeysFailing.Store(true)

	for range 3 {
		_, err := v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
		require.ErrorIs(t, err, ErrIssuer)
		require.NotErrorIs(t, err, ErrInvalidToken)
	}

	assert.Equal(t, int32(1), iss.KeyFetches.Load())

	iss.KeysFailing.Store(false)

	now = now.Add(keyRefetch + time.Second)

	_, err := v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(2), iss.KeyFetches.Load())
}

// An issuer whose discovery fails when it is due again keeps what it told
// before, and its keys.
func TestVerifyIssuerDownAfterDiscovery(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	verify := func() {
		t.Helper()

		token := testToken(iss, map[string]any{"exp": now.Add(time.Minute).Unix()})

		_, err := v.Verify(t.Context(), testIdentity(iss), token)
		require.NoError(t, err)
	}

	verify()

	iss.Failing.Store(true)

	now = now.Add(providerTTL + time.Second)

	verify()
	verify()
	assert.Equal(t, int32(2), iss.Discoveries.Load(), "asked again once, in vain")

	iss.Failing.Store(false)

	now = now.Add(providerRetry + time.Second)

	verify()
	assert.Equal(t, int32(3), iss.Discoveries.Load())
	assert.Equal(t, int32(2), iss.KeyFetches.Load(), "the keys were fetched when due")
}

// An issuer's answer is read only so far, the discovery document and the
// keys alike.
func TestVerifyOversizedResponse(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	v := NewVerifierWithClient(iss.Client())

	now := time.Now()
	v.now = func() time.Time { return now }

	verify := func() error {
		token := testToken(iss, map[string]any{"exp": now.Add(time.Minute).Unix()})
		_, err := v.Verify(t.Context(), testIdentity(iss), token)

		return err
	}

	iss.Padding.Store(maxResponseBytes)
	require.ErrorIs(t, verify(), ErrIssuer, "discovery")

	// Discovery of an ordinary size, then keys that are too large.
	iss.Padding.Store(0)

	now = now.Add(providerRetry + time.Second)

	iss.KeysFailing.Store(true)
	require.ErrorIs(t, verify(), ErrIssuer)

	iss.KeysFailing.Store(false)
	iss.Padding.Store(maxResponseBytes)

	now = now.Add(keyRefetch + time.Second)

	require.ErrorIs(t, verify(), ErrIssuer, "keys")

	iss.Padding.Store(0)

	now = now.Add(keyRefetch + time.Second)

	require.NoError(t, verify())
}

// An issuer no exchange asks for is forgotten when another is discovered.
func TestVerifyForgetsIdleIssuers(t *testing.T) {
	idle, used := federationtest.NewIssuer(t), federationtest.NewIssuer(t)

	// One client that trusts both.
	pool := x509.NewCertPool()
	pool.AddCert(idle.Certificate())
	pool.AddCert(used.Certificate())

	v := NewVerifierWithClient(&http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	})

	now := time.Now()
	v.now = func() time.Time { return now }

	verify := func(iss *federationtest.Issuer) {
		t.Helper()

		token := testToken(iss, map[string]any{"exp": now.Add(time.Minute).Unix()})

		_, err := v.Verify(t.Context(), testIdentity(iss), token)
		require.NoError(t, err)
	}

	verify(idle)
	verify(used)
	assert.Len(t, v.providers, 2)

	now = now.Add(providerTTL + providerIdle + time.Second)

	verify(used)
	assert.Len(t, v.providers, 1)
	assert.Contains(t, v.providers, used.URL())
}

func TestVerifyRedirectToHTTP(t *testing.T) {
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)

	redirector := httptest.NewTLSServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			//nolint:gosec // G710: a test server that redirects to another
			http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
		}),
	)
	t.Cleanup(redirector.Close)

	v := NewVerifierWithClient(redirector.Client())
	fi := &types.FederatedIdentity{Issuer: redirector.URL, Audience: "a", Subject: "*"}

	_, err := v.Verify(t.Context(), fi, "x.y.z")
	require.ErrorIs(t, err, ErrIssuer)
	require.ErrorContains(t, err, "https")
}

// The signing keys are not fetched from an http jwks_uri, though the
// issuer and its discovery are https: the keys served there are the
// issuer's own, so only the refused request fails the token.
func TestVerifyHTTPKeys(t *testing.T) {
	iss := federationtest.NewIssuer(t)

	var requests atomic.Int32

	plain := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			iss.ServeJWKS(w, r)
		}),
	)
	t.Cleanup(plain.Close)

	jwksURI := plain.URL + "/jwks"
	iss.JWKSURI.Store(&jwksURI)

	v := NewVerifierWithClient(iss.Client())

	_, err := v.Verify(t.Context(), testIdentity(iss), testToken(iss, nil))
	require.Error(t, err)
	assert.Zero(t, requests.Load(), "the http key endpoint was asked")
}

func TestValidateIssuer(t *testing.T) {
	for _, ok := range []string{
		"https://token.actions.githubusercontent.com",
		"https://example.com/realms/x",
	} {
		require.NoError(t, ValidateIssuer(ok), ok)
	}

	for _, bad := range []string{
		"http://example.com", "example.com", "", "https://", "ftp://example.com",
		"https://example.com?x=1", "https://example.com#f", "https://u:p@example.com",
	} {
		require.ErrorIs(t, ValidateIssuer(bad), ErrInvalidIssuer, bad)
	}

	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS", "true")
	require.NoError(t, ValidateIssuer("http://mockoidc:8080"))
}

func TestMatchPattern(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"abc", "abc", true},
		{"abc", "abcd", false},
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"*", "anything", true},
		{"repo:org/*", "repo:org/x:ref", true},
		{"repo:org/*", "repo:other/x", false},
		{"*:ref:refs/heads/main", "repo:a:ref:refs/heads/main", true},
		{"*:ref:refs/heads/main", "repo:a:ref:refs/heads/mainx", false},
		{"a*b*c", "abc", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXcYb", false},
		{"ab*ba", "aba", false},
		{"a**b", "ab", true},
	} {
		assert.Equal(
			t,
			tc.want,
			MatchPattern(tc.pattern, tc.s),
			"%q ~ %q",
			tc.pattern,
			tc.s,
		)
	}
}

// claimsOf reads the claims of a token as Verify does, numbers as written.
func claimsOf(t *testing.T, payload string) map[string]any {
	t.Helper()

	dec := json.NewDecoder(strings.NewReader(payload))
	dec.UseNumber()

	var claims map[string]any

	require.NoError(t, dec.Decode(&claims))

	return claims
}

// The examples of docs/ref/api.md, "Claim rules", "GitHub Actions" and
// "AWS": change them together.
func TestMatchDocumentedExamples(t *testing.T) {
	matches := func(
		claims map[string]any,
		subject string,
		rules map[string]string,
	) bool {
		sub, _ := claims["sub"].(string)
		fi := &types.FederatedIdentity{Subject: subject, CustomClaimRules: rules}

		return Match(fi, sub, claims) == nil
	}

	general := claimsOf(t, `{
		"sub": "s",
		"environment": "production",
		"attempt": 2,
		"protected": true,
		"groups": ["dev", "ops"],
		"kubernetes.io": {"namespace": "ci", "serviceaccount": {"name": "deployer"}}
	}`)

	for _, tc := range []struct {
		name, pattern string
		want          bool
	}{
		{"environment", "production", true},
		{"environment", "prod*", true},
		{"environment", "prod", false},
		{"environment", "Production", false},
		{"attempt", "2", true},
		{"attempt", "2.0", false},
		{"protected", "true", true},
		{"groups", "*", false},
		{"team", "*", false},
		{`"kubernetes.io".namespace`, "ci", true},
		{`"kubernetes.io".serviceaccount.name`, "deploy*", true},
		{"kubernetes.io.namespace", "ci", false},
	} {
		got := matches(general, "*", map[string]string{tc.name: tc.pattern})
		assert.Equal(t, tc.want, got, "%s: %s", tc.name, tc.pattern)
	}

	for pattern, want := range map[string]bool{"main": false, "*/main": true} {
		assert.Equal(t, want, MatchPattern(pattern, "refs/heads/main"), pattern)
	}

	const workflow = "example-org/workflows/.github/workflows/deploy.yml@refs/heads/main"

	github := func(change map[string]any) map[string]any {
		claims := claimsOf(t, `{
			"sub": "repo:example-org/example-repo:ref:refs/heads/main",
			"repository": "example-org/example-repo",
			"repository_id": "123456789",
			"repository_owner": "example-org",
			"repository_owner_id": "1234",
			"ref": "refs/heads/main",
			"ref_type": "branch",
			"ref_protected": "true",
			"event_name": "push",
			"job_workflow_ref": "`+workflow+`",
			"runner_environment": "github-hosted"
		}`)

		for k, v := range change {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}

		return claims
	}

	const repo, org = "repo:example-org/example-repo:*", "repo:example-org/*"

	id := func(more map[string]string) map[string]string {
		rules := map[string]string{"repository_id": "123456789"}
		maps.Copy(rules, more)

		return rules
	}

	tag := map[string]any{
		"sub": "repo:example-org/example-repo:ref:refs/tags/v1.2.3",
		"ref": "refs/tags/v1.2.3",
	}
	fork := map[string]any{
		"sub":           "repo:example-org/example-repo-fork:ref:refs/heads/main",
		"repository_id": "999",
	}
	immutable := map[string]any{
		"sub": "repo:example-org@1234/example-repo@123456789:ref:refs/heads/main",
	}

	onMain := id(map[string]string{"ref": "refs/heads/main"})
	onTags := id(map[string]string{"ref": "refs/tags/v*"})
	inProduction := id(map[string]string{"environment": "production"})
	ofOwner := map[string]string{"repository_owner_id": "1234"}
	viaWorkflow := map[string]string{"job_workflow_ref": workflow}
	// A job that names an environment has it in sub, in place of the ref.
	environment := map[string]any{
		"sub":         "repo:example-org/example-repo:environment:production",
		"environment": "production",
	}
	branchOnly := "repo:example-org/example-repo:ref:refs/heads/main"

	const immutableRepo = "repo:example-org@1234/example-repo@123456789:*"

	for name, tc := range map[string]struct {
		claims  map[string]any
		subject string
		rules   map[string]string
		want    bool
	}{
		"any job":            {github(nil), repo, id(nil), true},
		"any job, a tag":     {github(tag), repo, id(nil), true},
		"another repository": {github(fork), repo, id(nil), false},
		"main":               {github(nil), repo, onMain, true},
		"main, a tag":        {github(tag), repo, onMain, false},
		"tags":               {github(tag), repo, onTags, true},
		"tags, main":         {github(nil), repo, onTags, false},
		"environment":        {github(environment), repo, inProduction, true},
		"no environment":     {github(nil), repo, inProduction, false},
		"environment, main":  {github(environment), repo, onMain, true},
		"environment, ref":   {github(environment), branchOnly, id(nil), false},
		"main, ref":          {github(nil), branchOnly, id(nil), true},
		"organization":       {github(fork), org, ofOwner, true},
		"reusable workflow":  {github(fork), org, viaWorkflow, true},
		"immutable, old":     {github(immutable), repo, id(nil), false},
		"immutable":          {github(immutable), immutableRepo, id(nil), true},
	} {
		assert.Equal(t, tc.want, matches(tc.claims, tc.subject, tc.rules), name)
	}

	aws := claimsOf(t, `{
		"sub": "arn:aws:iam::123456789012:role/ci-runner",
		"https://sts.amazonaws.com/": {
			"aws_account": "123456789012",
			"source_region": "eu-north-1",
			"ec2_source_instance_arn": "arn:aws:ec2:eu-north-1:123456789012:instance/i-0abc123def456",
			"ec2_instance_source_vpc": "vpc-0abc123def456"
		}
	}`)

	const (
		role = "arn:aws:iam::123456789012:role/ci-runner"
		sts  = `"https://sts.amazonaws.com/".`
	)

	vpc := map[string]string{
		sts + "aws_account":             "123456789012",
		sts + "ec2_instance_source_vpc": "vpc-0abc123def456",
	}
	assert.True(t, matches(aws, role, vpc))

	instances := map[string]string{
		sts + "ec2_source_instance_arn": "arn:aws:ec2:eu-north-1:123456789012:instance/*",
	}
	assert.True(t, matches(aws, role, instances))

	lambda := claimsOf(t, `{
		"sub": "arn:aws:iam::123456789012:role/ci-runner",
		"https://sts.amazonaws.com/": {"aws_account": "123456789012"}
	}`)
	assert.False(t, matches(lambda, role, instances))
}

func TestParseClaimPath(t *testing.T) {
	for name, want := range map[string][]string{
		"repository_id":      {"repository_id"},
		"user.name":          {"user", "name"},
		`"open.id".username`: {"open.id", "username"},
		`a."b.c"`:            {"a", "b.c"},
		`"only.quoted"`:      {"only.quoted"},
		"a.b.c":              {"a", "b", "c"},
		`"with space".x`:     {"with space", "x"},
	} {
		got, err := ParseClaimPath(name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}

	for _, bad := range []string{"", ".", "a.", ".a", "a..b", `"unterminated`, `"a"b`, `""`} {
		_, err := ParseClaimPath(bad)
		require.ErrorIs(t, err, ErrInvalidPattern, bad)
	}
}
