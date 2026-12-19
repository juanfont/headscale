package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

// keyRefetch is how long an issuer's signing keys are used before a token
// that none of them verifies has them fetched again. A token signed with a
// key the issuer began to use since is refused for that long; in return
// the exchange endpoint, which anyone can call with any token, asks an
// issuer for its keys at most this often.
const keyRefetch = 10 * time.Second

// keyRefresh is how old an issuer's signing keys get before they are
// fetched again though they still verify its tokens: a key the issuer has
// taken away, a compromised one, is trusted no longer than this once the
// issuer can be asked.
const keyRefresh = time.Hour

var (
	// errNoKey is a token that no key of its issuer verifies.
	errNoKey = errors.New("no key of the issuer verifies the signature")
	// errNoSigningKeys is a key set with no key that can verify a token.
	errNoSigningKeys = errors.New("the issuer's key set holds no usable signing key")
)

// signingAlgs are the signature algorithms a key set reads a token with.
// go-oidc has by then refused a token signed with another than the issuer
// names in its discovery document.
var signingAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

// keySet is the signing keys of one issuer, fetched from its jwks_uri. It
// is an [oidc.KeySet] that, unlike go-oidc's own, does not fetch the keys
// for every token that fails to verify, and tells a failed fetch from a
// bad signature.
//
// [oidc.KeySet]: https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc#KeySet
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	fetches singleflight.Group

	mu sync.Mutex
	// keys are those of the last fetch that worked, which was at good.
	keys []jose.JSONWebKey
	good time.Time
	// fetched is when the last fetch ended, and err how, if it failed.
	fetched time.Time
	err     error
}

// keyState is what a [keySet] holds at one moment.
type keyState struct {
	// keys are the keys to verify with: none when there are none, or they
	// are older than [staleLimit].
	keys []jose.JSONWebKey
	// due is whether the keys are to be fetched again though they may
	// verify a token: there are none, or they are older than [keyRefresh].
	due bool
	// mayFetch is whether the last fetch is longer ago than [keyRefetch].
	mayFetch bool
	// err is the error of the last fetch, if it failed.
	err error
}

// state is what k holds now.
func (k *keySet) state() keyState {
	k.mu.Lock()
	defer k.mu.Unlock()

	now := k.now()
	st := keyState{
		due:      k.good.IsZero() || now.Sub(k.good) >= keyRefresh,
		mayFetch: k.fetched.IsZero() || now.Sub(k.fetched) >= keyRefetch,
		err:      k.err,
	}

	if !k.good.IsZero() && now.Sub(k.good) < staleLimit {
		st.keys = k.keys
	}

	return st
}

// keyFailure is where a [keySet] leaves the error of a failed fetch for
// [Verifier.Verify], which gets from go-oidc only the text of the error
// VerifySignature returns.
type keyFailure struct {
	err error
}

type keyFailureKey struct{}

// VerifySignature is the payload of jwt if a key of the issuer verifies
// its signature. The keys are fetched when they are older than
// [keyRefresh], or when none of them verifies jwt; either way at most
// every [keyRefetch]. While they cannot be fetched, the keys of the last
// fetch that worked are used until they are older than [staleLimit].
func (k *keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(jwt, signingAlgs)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}

	st := k.state()

	// Before the keys are tried: one of them may be the issuer's no more.
	if st.due && st.mayFetch {
		st, err = k.refetch(ctx)
		if err != nil {
			return nil, err
		}
	}

	payload, ok := verifyWith(jws, st.keys)
	if ok {
		return payload, nil
	}

	// The token may be signed with a key the issuer began to use since.
	if st.mayFetch {
		st, err = k.refetch(ctx)
		if err != nil {
			return nil, err
		}

		payload, ok = verifyWith(jws, st.keys)
		if ok {
			return payload, nil
		}
	}

	// The keys could not be fetched, so nothing is known of the token.
	if st.err != nil {
		if failure, ok := ctx.Value(keyFailureKey{}).(*keyFailure); ok {
			failure.err = st.err
		}

		return nil, st.err
	}

	return nil, errNoKey
}

// verifyWith is the payload of jws if one of keys verifies it: the key
// the token names, or any when it names none.
func verifyWith(jws *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	if len(jws.Signatures) != 1 {
		return nil, false
	}

	kid := jws.Signatures[0].Header.KeyID

	for i := range keys {
		if kid != "" && keys[i].KeyID != kid {
			continue
		}

		payload, err := jws.Verify(&keys[i])
		if err == nil {
			return payload, true
		}
	}

	return nil, false
}

// refetch fetches the keys, one fetch at a time, and returns what k
// holds after. The fetch outlives the request that started it; the error
// is the caller's own, of its context.
func (k *keySet) refetch(ctx context.Context) (keyState, error) {
	ch := k.fetches.DoChan("", func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()

		keys, err := k.fetch(fetchCtx)

		k.mu.Lock()
		defer k.mu.Unlock()

		k.fetched, k.err = k.now(), err

		switch {
		// All of them: a key the issuer left out is gone.
		case err == nil:
			k.keys, k.good = keys, k.fetched
		// The issuer answered, and has no signing key now: the keys it
		// had are gone too. Only an issuer that cannot be asked keeps
		// them, for [staleLimit].
		case errors.Is(err, errNoSigningKeys):
			k.keys, k.good = nil, time.Time{}
		}

		return nil, nil //nolint:nilnil // the result is read from k
	})

	select {
	case <-ctx.Done():
		return keyState{}, ctx.Err()
	case <-ch:
	}

	st := k.state()
	// This fetch was the one that may be made for now.
	st.mayFetch = false

	return st, nil
}

// issuerError is err as the issuer's fault: [ErrIssuer], and err.
func issuerError(err error) error {
	return fmt.Errorf("%w: %w", ErrIssuer, err)
}

// fetch requests the issuer's keys.
func (k *keySet) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, issuerError(err)
	}

	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetching keys: %w", ErrIssuer, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: fetching keys: %s", ErrIssuer, resp.Status)
	}

	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}

	err = json.NewDecoder(resp.Body).Decode(&set)
	if err != nil {
		return nil, fmt.Errorf("%w: reading keys: %w", ErrIssuer, err)
	}

	keys := publicKeys(set.Keys)
	if len(keys) == 0 {
		return nil, issuerError(errNoSigningKeys)
	}

	return keys, nil
}

// publicKeys reads the keys of a key set that can verify a signature, and
// leaves the others out, as RFC 7517 section 5 asks: a key of a type or
// curve go-jose does not know (issuers publish encryption keys too) is
// not the whole set's failure.
//
// A key with private or symmetric material is left out before it is
// read: a public key set holds none, and go-jose reads a key of
// untrusted input safely only when it is public.
func publicKeys(raw []json.RawMessage) []jose.JSONWebKey {
	var keys []jose.JSONWebKey

	for _, data := range raw {
		var members struct {
			Kty string           `json:"kty"`
			Use string           `json:"use"`
			D   *json.RawMessage `json:"d"`
			K   *json.RawMessage `json:"k"`
		}

		err := json.Unmarshal(data, &members)
		if err != nil || members.D != nil || members.K != nil || members.Kty == "oct" {
			continue
		}

		// A key for encryption signs no token.
		if members.Use != "" && members.Use != "sig" {
			continue
		}

		var key jose.JSONWebKey

		err = json.Unmarshal(data, &key)
		if err != nil || !key.IsPublic() || !key.Valid() {
			continue
		}

		keys = append(keys, key)
	}

	return keys
}
