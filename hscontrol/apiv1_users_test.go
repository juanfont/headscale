// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedUsers(names ...string) func(t *testing.T, app *Headscale) {
	return func(t *testing.T, app *Headscale) {
		t.Helper()

		for _, n := range names {
			app.state.CreateUserForTest(n)
		}
	}
}

func TestAPIV1CreateUser(t *testing.T) {
	t.Run("huma response shape", func(t *testing.T) {
		h := newAPIV1Harness(t)

		res := h.callHuma(http.MethodPost, "/api/v1/user", []byte(`{"name":"test"}`))
		require.Equal(t, http.StatusOK, res.status)

		var got struct {
			User map[string]any `json:"user"`
		}
		require.NoError(t, json.Unmarshal(res.body, &got))

		assert.Equal(t, "1", got.User["id"])
		assert.Equal(t, "test", got.User["name"])
		assert.Contains(t, got.User, "createdAt")
		// Zero-value fields are emitted as empty strings (EmitUnpopulated parity).
		assert.Empty(t, got.User["email"])
		assert.Empty(t, got.User["displayName"])
	})

	t.Run("parity", func(t *testing.T) {
		assertParityIsolated(
			t,
			nil,
			http.MethodPost,
			"/api/v1/user",
			[]byte(`{"name":"test","displayName":"Test","email":"t@example.com"}`),
		)
	})

	t.Run("duplicate name parity", func(t *testing.T) {
		res := assertParityIsolated(
			t,
			seedUsers("dup"),
			http.MethodPost,
			"/api/v1/user",
			[]byte(`{"name":"dup"}`),
		)
		assertStatus(t, res, http.StatusConflict)
	})

	// Concurrent creates all pass the handler's pre-check; the losers must
	// still see a conflict when the unique index refuses their insert.
	t.Run("concurrent duplicate name conflicts", func(t *testing.T) {
		h := newAPIV1Harness(t)

		const n = 16

		var wg sync.WaitGroup

		start := make(chan struct{})
		statuses := make(chan int, n)

		for range n {
			wg.Go(func() {
				<-start

				statuses <- h.callHuma(http.MethodPost, "/api/v1/user", []byte(`{"name":"race"}`)).status
			})
		}

		close(start)
		wg.Wait()
		close(statuses)

		counts := map[int]int{}
		for s := range statuses {
			counts[s]++
		}

		assert.Equal(t, map[int]int{http.StatusOK: 1, http.StatusConflict: n - 1}, counts)
	})
}

func TestAPIV1RenameUser(t *testing.T) {
	t.Run("duplicate name conflicts", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedUsers("alice", "bob")(t, h.app)

		res := h.callHuma(http.MethodPost, "/api/v1/user/2/rename/alice", nil)
		assertStatus(t, res, http.StatusConflict)

		got, err := h.app.state.GetUserByID(2)
		require.NoError(t, err)
		assert.Equal(t, "bob", got.Name)
	})

	t.Run("parity", func(t *testing.T) {
		assertParityIsolated(
			t,
			seedUsers("alice"),
			http.MethodPost,
			"/api/v1/user/1/rename/bob",
			nil,
		)
	})

	t.Run("nonexistent parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		res := h.assertParity(t, http.MethodPost, "/api/v1/user/999/rename/bob", nil)
		assertStatus(t, res, http.StatusNotFound)
	})

	t.Run("invalid id parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		res := h.assertParity(t, http.MethodPost, "/api/v1/user/abc/rename/bob", nil)
		assertStatus(t, res, http.StatusBadRequest)
	})

	// Names are unique among local users only, so the rename commits.
	t.Run("name held by an oidc user", func(t *testing.T) {
		h := newAPIV1Harness(t)
		h.app.state.CreateUserForTest("alice")
		oidc := h.app.state.CreateUserForTest("bob")
		require.NoError(t, h.app.state.DB().DB.Model(oidc).Updates(map[string]any{
			"provider":            util.RegisterMethodOIDC,
			"provider_identifier": "https://idp.example.com/bob",
		}).Error)

		res := h.callHuma(http.MethodPost, "/api/v1/user/1/rename/bob", nil)
		require.Equal(t, http.StatusOK, res.status, string(res.body))

		var got struct {
			User map[string]any `json:"user"`
		}
		require.NoError(t, json.Unmarshal(res.body, &got))
		assert.Equal(t, "1", got.User["id"])
		assert.Equal(t, "bob", got.User["name"])
	})

	t.Run("oidc user refused", func(t *testing.T) {
		h := newAPIV1Harness(t)
		user := h.app.state.CreateUserForTest("alice")
		require.NoError(t, h.app.state.DB().DB.Model(user).
			Update("provider", util.RegisterMethodOIDC).Error)

		res := h.callHuma(http.MethodPost, "/api/v1/user/1/rename/bob", nil)
		assertStatus(t, res, http.StatusBadRequest)

		got, err := h.app.state.GetUserByID(types.UserID(user.ID))
		require.NoError(t, err)
		assert.Equal(t, "alice", got.Name)
	})

	for _, name := range []string{"b", "-bob", "bob!", "bob@@example.com"} {
		t.Run("invalid name "+name+" refused", func(t *testing.T) {
			h := newAPIV1Harness(t)
			seedUsers("alice")(t, h.app)

			res := h.callHuma(http.MethodPost, "/api/v1/user/1/rename/"+name, nil)
			assertStatus(t, res, http.StatusBadRequest)

			got, err := h.app.state.GetUserByID(1)
			require.NoError(t, err)
			assert.Equal(t, "alice", got.Name)
		})
	}
}

func TestAPIV1DeleteUser(t *testing.T) {
	t.Run("parity", func(t *testing.T) {
		assertParityIsolated(
			t,
			seedUsers("alice"),
			http.MethodDelete,
			"/api/v1/user/1",
			nil,
		)
	})

	t.Run("nonexistent parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		res := h.assertParity(t, http.MethodDelete, "/api/v1/user/999", nil)
		assertStatus(t, res, http.StatusNotFound)
	})

	t.Run("user with a node refused", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedNodes(newNodeSeed("alice", "node-a"))(t, h.app)

		res := h.callHuma(http.MethodDelete, "/api/v1/user/1", nil)
		assertStatus(t, res, http.StatusBadRequest)
		assert.Contains(t, string(res.body), "node-a")
	})
}

func TestAPIV1ListUsers(t *testing.T) {
	t.Run("empty returns empty array", func(t *testing.T) {
		h := newAPIV1Harness(t)

		res := h.callHuma(http.MethodGet, "/api/v1/user", nil)
		require.Equal(t, http.StatusOK, res.status)
		assert.JSONEq(t, `{"users":[]}`, string(res.body))
	})

	t.Run("empty parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		h.assertParity(t, http.MethodGet, "/api/v1/user", nil)
	})

	t.Run("all parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedUsers("alice", "bob", "carol")(t, h.app)
		h.assertParity(t, http.MethodGet, "/api/v1/user", nil)
	})

	t.Run("filter by name parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedUsers("alice", "bob")(t, h.app)
		h.assertParity(t, http.MethodGet, "/api/v1/user?name=alice", nil)
	})

	t.Run("filter by id parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedUsers("alice", "bob")(t, h.app)
		h.assertParity(t, http.MethodGet, "/api/v1/user?id=2", nil)
	})

	t.Run("invalid id parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedUsers("alice")(t, h.app)
		res := h.assertParity(t, http.MethodGet, "/api/v1/user?id=abc", nil)
		assertStatus(t, res, http.StatusBadRequest)
	})
}

// TestAPIV1UserIDBeyondUint: a user id beyond uint is refused, not wrapped
// onto another user. Only a 32-bit build can wrap; on 64-bit the id is beyond
// uint64 and refused either way.
func TestAPIV1UserIDBeyondUint(t *testing.T) {
	beyond := "4294967297" // 1<<32 + 1, user 1 once wrapped
	if strconv.IntSize == 64 {
		beyond = "18446744073709551617"
	}

	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/user?id=" + beyond},
		{http.MethodPost, "/api/v1/user/" + beyond + "/rename/bob"},
		{http.MethodDelete, "/api/v1/user/" + beyond},
	} {
		t.Run(call.method, func(t *testing.T) {
			h := newAPIV1Harness(t)
			seedUsers("alice")(t, h.app)

			res := h.callHuma(call.method, call.path, nil)
			assertStatus(t, res, http.StatusBadRequest)

			got, err := h.app.state.GetUserByID(1)
			require.NoError(t, err)
			assert.Equal(t, "alice", got.Name)
		})
	}
}

// TestAPIV1UserConflictDocumented pins the 409 of user create and rename in
// the OpenAPI document, so generated clients decode it.
func TestAPIV1UserConflictDocumented(t *testing.T) {
	app := createTestApp(t)
	_, api := apiv1.Handler(
		apiv1.Backend{State: app.state, Change: app.Change, Cfg: app.cfg},
	)
	paths := api.OpenAPI().Paths

	for path, op := range map[string]*huma.Operation{
		"/api/v1/user":                          paths["/api/v1/user"].Post,
		"/api/v1/user/{oldId}/rename/{newName}": paths["/api/v1/user/{oldId}/rename/{newName}"].Post,
	} {
		require.NotNil(t, op, path)
		assert.Contains(t, op.Responses, "409", path)
		assert.Contains(t, op.Responses, "default", path)
	}
}
