package apiv0

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PageQuery is the paging of every list. A list's input embeds it, and
// register then declares invalid_page_token; the guard fails a list
// operation without it. A query parameter that is empty or given twice is
// refused before any handler runs; see [requestChecks].
type PageQuery struct {
	PageSize  int    `default:"25"                                                                                                                                                                                                                                    doc:"Rows on one page." maximum:"1000" minimum:"1" query:"pageSize"`
	PageToken string `doc:"nextPageToken of the page before, unchanged, with the same filters. Leave it out for the first page. A row there for the whole walk comes on exactly one page, in the order of the list; a row made or removed meanwhile may come or not." query:"pageToken"`
}

// pageTokenVersion is the format of a token; a token of another format is
// refused, so the client starts again.
const pageTokenVersion = 1

// maxPageName is the longest name a token holds whole. A longer one, a tag
// say, which nothing bounds, is held as its first bytes and a digest; see
// [cutPageByName]. A token is as long as the start two names share, so
// nothing but the request's own limit bounds it.
const maxPageName = 32

// pageKey signs page tokens. It is made when the process starts: there is
// no default and no setting, and a restart refuses every older token.
var pageKey = func() []byte {
	k := make([]byte, sha256.Size)
	_, _ = rand.Read(k) // never fails, see crypto/rand.Read

	return k
}()

// pageToken is what a token holds. It is signed, so a client can neither
// read meaning into it nor change it.
type pageToken struct {
	Version int    `json:"v"`
	List    string `json:"l"`
	After   string `json:"a"`
	// Digest names a key longer than maxPageName, of which After is the
	// start; see [resumeByName].
	Digest  string `json:"d,omitempty"`
	Filters string `json:"f"`
}

// walkKey is the type of the key a list walks by: an ID, or a name such as
// a tag's, compared byte by byte.
type walkKey interface{ uint64 | string }

// page is one page of a list walked by a key: the rows after the key after,
// at most size of them.
type page[K walkKey] struct {
	list    string
	filters string
	size    int
	// started is false on the first page, where after means nothing.
	started bool
	after   K
	digest  string
}

// openPage reads the page asked for of the list named list. filters are the
// values of every filter of the list, in a fixed order, so a token works
// only with the filters it was made for. The error is an invalid_page_token
// problem.
func openPage[K walkKey](q PageQuery, list string, filters ...string) (page[K], error) {
	pg := page[K]{list: list, filters: filterHash(filters), size: q.PageSize}
	if q.PageToken == "" {
		return pg, nil
	}

	tok, ok := openPageToken(q.PageToken)
	if !ok || tok.Version != pageTokenVersion || tok.List != pg.list ||
		tok.Filters != pg.filters {
		return page[K]{}, invalidPageToken()
	}

	switch after := any(&pg.after).(type) {
	case *uint64:
		id, err := strconv.ParseUint(tok.After, 10, 64)
		if err != nil {
			return page[K]{}, invalidPageToken()
		}

		*after = id
	case *string:
		*after = tok.After
		pg.digest = tok.Digest
	}

	pg.started = true

	return pg, nil
}

// limit is the number of rows to read: one more than the page shows, to
// learn whether more follow.
func (pg page[K]) limit() int { return pg.size + 1 }

// cutPage returns the rows of pg from rows, which are in key order and all
// after the page's start, and the token of the next page, "" when none can
// follow.
func cutPage[T any, K walkKey](pg page[K], rows []T, key func(T) K) ([]T, string) {
	if len(rows) <= pg.size {
		return rows, ""
	}

	rows = rows[:pg.size]

	return rows, pg.token(fmt.Sprint(key(rows[len(rows)-1])), "")
}

func (pg page[K]) token(after, digest string) string {
	return sealPageToken(pageToken{
		Version: pageTokenVersion,
		List:    pg.list,
		After:   after,
		Digest:  digest,
		Filters: pg.filters,
	})
}

// cutPageByName is [cutPage] for a list walked by name: names is all of the
// list, in byte order. A token holds the last name of its page whole, or,
// when it is longer than maxPageName, as much of its start as tells it from
// both its neighbours, and a digest. No other name of the list then has that
// start, so the walk resumes after the name although it is gone since: a
// name that has the start now is new, and comes or not.
func cutPageByName(pg page[string], names []string) ([]string, string) {
	start := resumeByName(pg, names)

	rows := names[start:]
	if len(rows) <= pg.size {
		return rows, ""
	}

	last := start + pg.size - 1
	name := names[last]

	keep := maxPageName

	for _, n := range names[max(last-1, 0) : last+2] {
		if n != name {
			keep = max(keep, sharedStart(name, n)+1)
		}
	}

	if keep >= len(name) {
		return rows[:pg.size], pg.token(name, "")
	}

	// A token is JSON, which holds whole runes only.
	for keep < len(name) && !utf8.RuneStart(name[keep]) {
		keep++
	}

	return rows[:pg.size], pg.token(name[:keep], nameDigest(name))
}

// resumeByName is the index in names of the first name after pg's start.
func resumeByName(pg page[string], names []string) int {
	if !pg.started {
		return 0
	}

	start, found := slices.BinarySearch(names, pg.after)
	if pg.digest == "" {
		if found {
			start++
		}

		return start
	}

	// The names with the start: the one the token names, and new ones.
	for i := start; i < len(names) && strings.HasPrefix(names[i], pg.after); i++ {
		if nameDigest(names[i]) == pg.digest {
			return i + 1
		}
	}

	for start < len(names) && strings.HasPrefix(names[start], pg.after) {
		start++
	}

	return start
}

func sharedStart(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}

	return n
}

func nameDigest(name string) string {
	sum := sha256.Sum256([]byte(name))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// filterHash binds a token to the filters: each value is length-prefixed,
// so no two lists of values give the same input.
func filterHash(filters []string) string {
	h := sha256.New()
	for _, f := range filters {
		_ = binary.Write(h, binary.BigEndian, uint64(len(f)))
		h.Write([]byte(f))
	}

	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

func sealPageToken(t pageToken) string {
	payload, _ := json.Marshal(t) //nolint:errchkjson // strings and an int

	return base64.RawURLEncoding.EncodeToString(
		payload,
	) + "." + base64.RawURLEncoding.EncodeToString(
		pageMAC(payload),
	)
}

// openPageToken checks the signature before it reads anything, and reads
// strictly: an unknown member or a member of the wrong type fails.
func openPageToken(s string) (pageToken, bool) {
	enc, sig, ok := strings.Cut(s, ".")
	if !ok {
		return pageToken{}, false
	}

	// Strict: a set unused bit would be a token the server never made.
	b64 := base64.RawURLEncoding.Strict()

	payload, err := b64.DecodeString(enc)
	if err != nil {
		return pageToken{}, false
	}

	mac, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(mac, pageMAC(payload)) {
		return pageToken{}, false
	}

	var t pageToken

	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()

	if dec.Decode(&t) != nil || dec.More() {
		return pageToken{}, false
	}

	return t, true
}

func pageMAC(payload []byte) []byte {
	m := hmac.New(sha256.New, pageKey)
	m.Write(payload)

	return m.Sum(nil)
}

func invalidPageToken() *Problem {
	return newProblem(
		CodeInvalidPageToken,
		"The page token is not one this server made for this list and these filters; start again from the first page.",
	)
}
