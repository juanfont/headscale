package hscontrol

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIv2SetDeviceTagsKeepsUndefinedTag: a device holds a tag the policy
// no longer defines. Its own tags written back, as an API client writes the
// tags it read, change nothing and pass, as on Tailscale, for an API key and
// for any token. Any other set that keeps the tag is refused.
func TestAPIv2SetDeviceTagsKeepsUndefinedTag(t *testing.T) {
	app, baseURL, admin := newOAuthTestServer(t)

	user := app.state.CreateUserForTest("dut")
	node := app.state.CreateRegisteredNodeForTest(user, "dut")
	node.User = user
	view := app.state.PutNodeInStoreForTest(*node)
	devURL := baseURL + "/api/v2/device/" + view.StringID() + "/tags"

	_, ciSecret := createClient(
		t,
		baseURL,
		admin,
		[]string{"devices:core"},
		[]string{"tag:ci"},
	)
	_, aSecret := createClient(
		t,
		baseURL,
		admin,
		[]string{"devices:core"},
		[]string{"tag:a"},
	)
	ci := tokenFor(t, baseURL, ciSecret)
	a := tokenFor(t, baseURL, aSecret)

	st, body := apiPost(
		t,
		devURL,
		admin,
		map[string]any{"tags": []string{"tag:ci", "tag:other"}},
	)
	require.Equalf(t, http.StatusOK, st, "%s", body)

	_, _, err := app.state.ExpireNodeAt(view.ID(), time.Now().Add(-time.Hour))
	require.NoError(t, err)

	// tag:other leaves the policy.
	const policy = `{"tagOwners":{"tag:a":[],"tag:ci":[]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

	_, err = app.state.SetPolicy([]byte(policy))
	require.NoError(t, err)

	before, ok := app.state.GetNodeByID(view.ID())
	require.True(t, ok)

	for name, bearer := range map[string]string{"api key": admin, "token": ci, "other token": a} {
		st, body := apiPost(
			t,
			devURL,
			bearer,
			map[string]any{"tags": []string{"tag:other", "tag:ci"}},
		)
		assert.Equalf(t, http.StatusOK, st, "%s: %s", name, body)
	}

	_, _, err = app.state.SetNodeTags(view.ID(), []string{"tag:other", "tag:ci"})
	require.NoError(t, err, "the same set through the state")

	for name, tags := range map[string][]string{
		"a tag named twice": {"tag:ci", "tag:other", "tag:other"},
		"a tag less":        {"tag:other"},
		"a tag more":        {"tag:a", "tag:ci", "tag:other"},
	} {
		st, body := apiPost(t, devURL, admin, map[string]any{"tags": tags})
		assert.Equalf(t, http.StatusBadRequest, st, "%s: %s", name, body)
	}

	// The refusal names only the device's tags the policy defines.
	st, body = apiPost(t, devURL, ci, map[string]any{"tags": []string{"tag:ci"}})
	assert.Equal(t, http.StatusBadRequest, st)
	assert.Contains(
		t,
		string(body),
		"cannot remove current tags: requested tags [tag:ci] are invalid or not permitted",
	)

	got, ok := app.state.GetNodeByID(view.ID())
	require.True(t, ok)
	assert.Equal(t, []string{"tag:ci", "tag:other"}, got.Tags().AsSlice())
	assert.True(t, got.IsExpired(), "an expired device stays expired")
	assert.Equal(t, before.Expiry().Get(), got.Expiry().Get())
	assert.Equal(t, before.NodeKey(), got.NodeKey())
	assert.False(t, got.UserID().Valid())
}

// TestAPIv2SetDeviceTagsNoneDefined: when the policy defines none of the
// device's tags, the refusal to a token names them all, not an empty list.
func TestAPIv2SetDeviceTagsNoneDefined(t *testing.T) {
	app, baseURL, admin := newOAuthTestServer(t)

	node := app.state.CreateRegisteredNodeForTest(
		app.state.CreateUserForTest("dut"),
		"dut",
	)
	view := app.state.PutNodeInStoreForTest(*node)
	devURL := baseURL + "/api/v2/device/" + view.StringID() + "/tags"

	_, secret := createClient(
		t,
		baseURL,
		admin,
		[]string{"devices:core"},
		[]string{"tag:ci"},
	)
	tok := tokenFor(t, baseURL, secret)

	st, body := apiPost(t, devURL, admin, map[string]any{"tags": []string{"tag:other"}})
	require.Equalf(t, http.StatusOK, st, "%s", body)

	// tag:other leaves the policy.
	const policy = `{"tagOwners":{"tag:ci":[]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

	_, err := app.state.SetPolicy([]byte(policy))
	require.NoError(t, err)

	st, body = apiPost(t, devURL, tok, map[string]any{"tags": []string{"tag:ci"}})
	assert.Equal(t, http.StatusBadRequest, st)
	assert.Contains(
		t,
		string(body),
		"cannot remove current tags: requested tags [tag:other] are invalid or not permitted",
	)
}
