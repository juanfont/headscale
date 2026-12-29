package dns

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/transip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type transIPEntry struct {
	Name    string `json:"name"`
	Expire  int    `json:"expire"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

// fakeTransIP is the DNS part of the TransIP API for example.com: POST
// adds an entry, DELETE removes the one matching in every field. Replacing
// the zone, a PUT, fails the test.
type fakeTransIP struct {
	t *testing.T

	mu      sync.Mutex
	entries []transIPEntry
}

func (f *fakeTransIP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	if r.URL.Path == "/v6/auth" {
		payload := fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix())
		token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
		assert.NoError(f.t, json.NewEncoder(w).Encode(map[string]string{"token": token}))

		return
	}

	assert.Equal(f.t, "/v6/domains/example.com/dns", r.URL.Path)

	if r.Method == http.MethodGet {
		assert.NoError(
			f.t,
			json.NewEncoder(w).Encode(map[string]any{"dnsEntries": f.entries}),
		)

		return
	}

	var body struct {
		Entry transIPEntry `json:"dnsEntry"`
	}

	assert.NoError(f.t, json.NewDecoder(r.Body).Decode(&body))

	switch r.Method {
	case http.MethodPost:
		f.entries = append(f.entries, body.Entry)

		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		i := slices.Index(f.entries, body.Entry)
		if !assert.GreaterOrEqual(f.t, i, 0, "deleting an unknown entry") {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		f.entries = slices.Delete(f.entries, i, i+1)

		w.WriteHeader(http.StatusNoContent)
	default:
		assert.Fail(f.t, "unexpected method", r.Method)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func transIPTestKey(t *testing.T) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func newTransIP(t *testing.T, key string) (*transIP, error) {
	t.Helper()

	p, err := NewProvider(
		"transip",
		map[string]any{"login": "user", "private_key": key},
		func(string) (any, bool) { return nil, false },
		unreadSecret,
	)
	if err != nil {
		return nil, err
	}

	tp, ok := p.(*transIP)
	require.True(t, ok)

	return tp, nil
}

// TestTransIPKeepsOtherRecords pins that challenges are added and removed
// one record at a time: the API can also replace the whole zone.
func TestTransIPKeepsOtherRecords(t *testing.T) {
	others := []transIPEntry{
		{Name: "@", Expire: 3600, Type: "A", Content: "192.0.2.1"},
		{Name: "_acme-challenge.a", Expire: 60, Type: "TXT", Content: "other"},
	}
	fake := &fakeTransIP{t: t, entries: slices.Clone(others)}

	srv := httptest.NewServer(fake)
	defer srv.Close()

	p, err := newTransIP(t, transIPTestKey(t))
	require.NoError(t, err)

	base, err := url.Parse(srv.URL + "/v6/")
	require.NoError(t, err)

	p.client().BaseUri = (*transip.ApiBaseUri)(base)

	add := func(value string) []libdns.Record {
		got, err := p.AppendRecords(
			t.Context(),
			"example.com.",
			[]libdns.Record{
				libdns.TXT{Name: "_acme-challenge.b", TTL: ChallengeTTL, Text: value},
			},
		)
		require.NoError(t, err)
		require.Len(t, got, 1)

		return got
	}

	// The two values of a wildcard order share a name.
	first, second := add("first"), add("second")

	_, err = p.DeleteRecords(t.Context(), "example.com.", first)
	require.NoError(t, err)
	assert.Equal(
		t,
		append(slices.Clone(others), transIPEntry{
			Name:    "_acme-challenge.b",
			Expire:  60,
			Type:    "TXT",
			Content: "second",
		}),
		fake.entries,
	)

	_, err = p.DeleteRecords(t.Context(), "example.com.", second)
	require.NoError(t, err)
	assert.Equal(t, others, fake.entries)
}

func TestTransIPChecksKeyAtStartup(t *testing.T) {
	_, err := newTransIP(t, "not a key")
	require.ErrorIs(t, err, ErrProviderConfig)
	require.ErrorIs(t, err, errTransIPKey)

	// A file: value left unread is not checked.
	_, err = newTransIP(t, "file:/run/secrets/transip")
	require.NoError(t, err)
}
