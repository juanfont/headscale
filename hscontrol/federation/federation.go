// Package federation verifies the OIDC ID tokens of workload identity
// federation: a workload presents an ID token from its platform (GitHub
// Actions, a cloud provider, Kubernetes, ...) and, if it matches a
// [types.FederatedIdentity], exchanges it for an access token.
//
// An identity names its issuer, the audience the token must be for, and
// patterns for the token's sub claim and any other claims. The issuer's
// signing keys are found through OIDC discovery, over https.
package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/juanfont/headscale/hscontrol/types"
	"golang.org/x/sync/singleflight"
	"tailscale.com/envknob"
)

// insecureIssuers allows http issuers, for tests only: a token from an
// issuer whose keys are fetched over http can be forged by anyone on the
// path.
var insecureIssuers = envknob.RegisterBool("HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS")

const (
	// providerTTL is how long an issuer's discovery document is used before
	// it is fetched again. The signing keys it names are fetched by the
	// issuer's [keySet].
	providerTTL = time.Hour
	// providerRetry is how long a failed discovery answers every exchange
	// for its issuer (with what an earlier discovery told, if one worked
	// in the last [staleLimit]) before it is tried again, so that the exchange
	// endpoint, which anyone who knows an identity's client ID can call,
	// does not fetch from a failing issuer for each request.
	providerRetry = 10 * time.Second
	// fetchTimeout bounds one request to an issuer.
	fetchTimeout = 10 * time.Second
	// maxRedirects bounds the redirects of one request to an issuer.
	maxRedirects = 5
	// maxResponseBytes bounds the body of one response of an issuer, whom
	// anyone who may make a federated identity chooses. GitHub's discovery
	// document and keys are a few kilobytes each.
	maxResponseBytes = 1 << 20
	// staleLimit is how long what an issuer told last, its discovery
	// document or its signing keys, is used on while it cannot be asked
	// again: long enough to outlast an outage of the issuer, and a bound on
	// how long a key it has taken away stays trusted by a server that
	// cannot reach it.
	staleLimit = 4 * time.Hour
	// providerIdle is how long after its last discovery was due an issuer
	// that no exchange has asked for since is forgotten: that of a revoked
	// identity, or one never used.
	providerIdle = 24 * time.Hour
)

var (
	// ErrInvalidToken is an ID token that does not verify or does not match
	// the identity. The wrapped error says why, for the log; the workload
	// is told only that the token was refused.
	ErrInvalidToken = errors.New("ID token refused")
	// ErrIssuer is an issuer whose discovery document or signing keys
	// could not be fetched, so that nothing is known of its tokens.
	ErrIssuer = errors.New("issuer unavailable")
	// ErrInvalidIssuer is an issuer URL that is not an https URL.
	ErrInvalidIssuer = errors.New("issuer must be an https URL")
	// ErrInvalidPattern is a claim rule that names no claim.
	ErrInvalidPattern = errors.New("invalid claim rule")

	errNoJWKSURI = errors.New("discovery document names no jwks_uri")
)

// Verified is what a verified ID token tells: what names it, so that it is
// exchanged once, and its exp claim, until when it is valid.
type Verified struct {
	// JTI is the token's jti claim. A token without one (Google's and
	// Microsoft's have none) is named by a digest of its claims, which
	// its signature covers: "sha256:" and the digest in hex.
	JTI    string
	Expiry time.Time
}

// Verifier verifies ID tokens against federated identities. It caches each
// issuer's discovery document; the zero value is not usable, see
// [NewVerifier].
type Verifier struct {
	client *http.Client
	now    func() time.Time

	fetches singleflight.Group

	mu        sync.Mutex
	providers map[string]*cachedProvider
}

// cachedProvider is what discovery told of an issuer, or how it failed.
type cachedProvider struct {
	// keys are the issuer's signing keys, and algs the algorithms it
	// signs ID tokens with, as the discovery at discovered told.
	keys       *keySet
	algs       []string
	discovered time.Time
	err        error
	until      time.Time
}

// NewVerifier is a verifier that fetches from issuers over https only.
func NewVerifier() *Verifier {
	return NewVerifierWithClient(&http.Client{Timeout: fetchTimeout})
}

// NewVerifierWithClient is a verifier that fetches from issuers with a
// copy of client, every request of which must be for an https URL: in
// tests, a client that trusts a test issuer's certificate.
func NewVerifierWithClient(client *http.Client) *Verifier {
	c := *client
	c.CheckRedirect = checkRedirect

	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}

	c.Transport = &issuerTransport{base: base}

	return &Verifier{
		client:    &c,
		now:       time.Now,
		providers: map[string]*cachedProvider{},
	}
}

// checkRedirect follows only a few redirects of a discovery or key request.
// Where they lead is checked by [issuerTransport].
func checkRedirect(_ *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: stopped after %d redirects", ErrIssuer, maxRedirects)
	}

	return nil
}

// issuerTransport refuses every request to an issuer that is not for an
// https URL: the discovery document, the signing keys at the jwks_uri the
// document names, which no one else checks, and wherever either redirects.
// Signing keys fetched over http can be replaced by anyone on the path. An
// http URL is allowed only with HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS,
// for tests.
//
// Reading more than [maxResponseBytes] of a response fails: go-oidc reads
// a body whole, whatever its size.
type issuerTransport struct {
	base http.RoundTripper
}

func (t *issuerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case req.URL.Scheme == "https":
	case req.URL.Scheme == "http" && insecureIssuers():
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidIssuer, req.URL.Redacted())
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	resp.Body = http.MaxBytesReader(nil, resp.Body, maxResponseBytes)

	return resp, nil
}

// ValidateIssuer checks that issuer is an absolute https URL with no query
// or fragment, as OIDC discovery requires of an issuer. An http URL is
// allowed only with HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS, for tests.
func ValidateIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: %q", ErrInvalidIssuer, issuer)
	}

	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && insecureIssuers():
	default:
		return fmt.Errorf("%w: %q", ErrInvalidIssuer, issuer)
	}

	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf(
			"%w: %q has a query, fragment or user",
			ErrInvalidIssuer,
			issuer,
		)
	}

	return nil
}

// Verify verifies rawToken, an ID token, against fi: it must be signed by
// a key of fi's issuer, issued by it, be for fi's audience and not have
// expired, its sub claim must match fi's subject pattern and its other
// claims fi's claim rules, and it must have a sub claim. The error of a
// token that is refused wraps [ErrInvalidToken], and that of an issuer
// that cannot be reached [ErrIssuer].
func (v *Verifier) Verify(
	ctx context.Context,
	fi *types.FederatedIdentity,
	rawToken string,
) (*Verified, error) {
	provider, err := v.provider(ctx, fi.Issuer)
	if err != nil {
		return nil, err
	}

	failure := &keyFailure{}

	idToken, err := oidc.NewVerifier(fi.Issuer, provider.keys, &oidc.Config{
		ClientID:             fi.Audience,
		SupportedSigningAlgs: provider.algs,
		Now:                  v.now,
	}).Verify(context.WithValue(ctx, keyFailureKey{}, failure), rawToken)
	if failure.err != nil {
		return nil, failure.err
	}

	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	var raw json.RawMessage

	err = idToken.Claims(&raw)
	if err != nil {
		return nil, fmt.Errorf("%w: reading claims: %w", ErrInvalidToken, err)
	}

	// Numbers are kept as written: a numeric claim such as an ID is
	// compared by its digits, never as a float.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var claims map[string]any

	err = dec.Decode(&claims)
	if err != nil {
		return nil, fmt.Errorf("%w: reading claims: %w", ErrInvalidToken, err)
	}

	// A token must name its subject: go-oidc reads a missing sub as "",
	// which the pattern "*" matches.
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, fmt.Errorf("%w: no sub claim", ErrInvalidToken)
	}

	err = Match(fi, sub, claims)
	if err != nil {
		return nil, err
	}

	// The digest is of the claims as signed, not of the token: a second
	// encoding of a token's signature, which ECDSA allows, is the same
	// token.
	jti, _ := claims["jti"].(string)
	if jti == "" {
		sum := sha256.Sum256(raw)
		jti = "sha256:" + hex.EncodeToString(sum[:])
	}

	return &Verified{JTI: jti, Expiry: idToken.Expiry}, nil
}

// Match reports, as nil, whether a token with subject and claims matches
// fi's subject pattern and every claim rule of fi.
func Match(fi *types.FederatedIdentity, subject string, claims map[string]any) error {
	if !MatchPattern(fi.Subject, subject) {
		return fmt.Errorf(
			"%w: sub %q does not match %q",
			ErrInvalidToken,
			subject,
			fi.Subject,
		)
	}

	for name, pattern := range fi.CustomClaimRules {
		path, err := ParseClaimPath(name)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidToken, err)
		}

		value, ok := claimString(lookupClaim(claims, path))
		if !ok || !MatchPattern(pattern, value) {
			return fmt.Errorf(
				"%w: claim %s does not match %q",
				ErrInvalidToken,
				name,
				pattern,
			)
		}
	}

	return nil
}

// MatchPattern reports whether s matches pattern, in which '*' matches any
// run of characters, the empty one too, and every other character itself.
func MatchPattern(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}

	first, last := parts[0], parts[len(parts)-1]
	if len(s) < len(first)+len(last) ||
		!strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}

	// The middle parts in order, leftmost first, between the first and
	// the last.
	s = s[len(first) : len(s)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}

		s = s[i+len(part):]
	}

	return true
}

// ParseClaimPath reads the name of a claim rule: claim names separated by
// '.', each naming a claim in the object the one before names, as
// Tailscale's custom claim rules do. A name that holds a '.' is written in
// double quotes: "open.id".username.
func ParseClaimPath(name string) ([]string, error) {
	var path []string

	for rest := name; ; {
		var seg string

		if strings.HasPrefix(rest, `"`) {
			end := strings.Index(rest[1:], `"`)
			if end < 0 {
				return nil, fmt.Errorf(
					"%w: unterminated quote in %q",
					ErrInvalidPattern,
					name,
				)
			}

			seg, rest = rest[1:end+1], rest[end+2:]
		} else {
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				i = len(rest)
			}

			seg, rest = rest[:i], rest[i:]
		}

		if seg == "" {
			return nil, fmt.Errorf("%w: empty claim name in %q", ErrInvalidPattern, name)
		}

		path = append(path, seg)

		if rest == "" {
			return path, nil
		}

		if rest[0] != '.' {
			return nil, fmt.Errorf(
				"%w: expected '.' after a quoted name in %q",
				ErrInvalidPattern,
				name,
			)
		}

		rest = rest[1:]
		if rest == "" {
			return nil, fmt.Errorf("%w: empty claim name in %q", ErrInvalidPattern, name)
		}
	}
}

// lookupClaim is the claim path names in claims, or nil.
func lookupClaim(claims map[string]any, path []string) any {
	var v any = claims

	for _, name := range path {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}

		v = obj[name]
	}

	return v
}

// claimString is a scalar claim as text: a string as it is, a number as
// written, a boolean as true or false. An object, an array, null or no
// claim matches no pattern.
func claimString(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}

// provider is what discovery tells of issuer, from the cache or
// discovered. A failed discovery is cached for [providerRetry].
func (v *Verifier) provider(ctx context.Context, issuer string) (*cachedProvider, error) {
	err := ValidateIssuer(issuer)
	if err != nil {
		return nil, issuerError(err)
	}

	v.mu.Lock()
	cached, ok := v.providers[issuer]
	v.mu.Unlock()

	if ok && v.now().Before(cached.until) {
		return cached, cached.err
	}

	// One discovery per issuer at a time; it outlives the request that
	// started it, so that one caller leaving does not fail the others.
	ch := v.fetches.DoChan(issuer, func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()

		entry, err := v.discover(fetchCtx, issuer)

		v.mu.Lock()
		defer v.mu.Unlock()

		old := v.providers[issuer]
		working := old != nil && old.err == nil

		switch {
		// What an issuer's discovery tells rarely changes: when it cannot
		// be asked again, what it told before is used on for a while,
		// with the keys, which keep an age of their own.
		case err != nil && working && v.now().Sub(old.discovered) < staleLimit:
			entry = &cachedProvider{
				keys:       old.keys,
				algs:       old.algs,
				discovered: old.discovered,
				until:      v.now().Add(providerRetry),
			}
		case err != nil:
			entry = &cachedProvider{
				err:   fmt.Errorf("%w: %s: %w", ErrIssuer, issuer, err),
				until: v.now().Add(providerRetry),
			}
		// The keys fetched before are still the issuer's.
		case working && old.keys.url == entry.keys.url:
			entry.keys = old.keys
		}

		v.providers[issuer] = entry

		// Bound the cache by the issuers in use.
		for other, cached := range v.providers {
			if v.now().Sub(cached.until) > providerIdle {
				delete(v.providers, other)
			}
		}

		return entry, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		entry, _ := res.Val.(*cachedProvider)

		return entry, entry.err
	}
}

// discover fetches the discovery document of issuer, which go-oidc checks
// to be the issuer's own, and reads from it where the signing keys are
// and which algorithms sign ID tokens.
func (v *Verifier) discover(ctx context.Context, issuer string) (*cachedProvider, error) {
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, v.client), issuer)
	if err != nil {
		return nil, err
	}

	var meta struct {
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
	}

	err = p.Claims(&meta)
	if err != nil {
		return nil, fmt.Errorf("reading discovery document: %w", err)
	}

	if meta.JWKSURI == "" {
		return nil, errNoJWKSURI
	}

	// As go-oidc: of the algorithms the issuer names, those that sign with
	// a key of its key set; if none, RS256, the verifier's default.
	var algs []string

	for _, alg := range meta.Algs {
		if slices.Contains(signingAlgs, jose.SignatureAlgorithm(alg)) {
			algs = append(algs, alg)
		}
	}

	return &cachedProvider{
		keys: &keySet{
			url:    meta.JWKSURI,
			client: v.client,
			now:    func() time.Time { return v.now() },
		},
		algs:       algs,
		discovered: v.now(),
		until:      v.now().Add(providerTTL),
	}, nil
}
