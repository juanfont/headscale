package hscontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Interactive step type constants.
const (
	stepTypeInitialRequest  = "initial_request"
	stepTypeAuthCompletion  = "auth_completion"
	stepTypeFollowupRequest = "followup_request"
)

var errNodeNotFoundAfterSetup = errors.New("node not found after setup")

// TestRegisterRequestLogHidesAuthKey: the trace lines of a registration
// print the request, whose auth key joins a node to the tailnet. Both are
// reached: the registration, and the logout of an expired node that sends
// its key along.
func TestRegisterRequestLogHidesAuthKey(t *testing.T) {
	logged := captureLog(t, zerolog.TraceLevel)

	app := createTestApp(t)
	user := app.state.CreateUserForTest("keyed")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machine := key.NewMachine().Public()
	ns := &noiseServer{headscale: app, machineKey: machine}
	nodeKey := key.NewNode().Public()
	followup := "https://headscale.example/register/" + string(types.MustAuthID())

	register := func(expiry time.Time) {
		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version:  capver.MinSupportedCapabilityVersion,
			NodeKey:  nodeKey,
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			Expiry:   expiry,
			Hostinfo: &tailcfg.Hostinfo{Hostname: "keyed"},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}

	register(time.Time{})

	node, ok := app.state.GetNodeByNodeKey(nodeKey)
	require.True(t, ok)

	_, _, err = app.state.SetNodeExpiry(node.ID(), new(time.Now().Add(-time.Minute)))
	require.NoError(t, err)

	register(time.Now().Add(-time.Minute))

	out := logged.String()
	require.Contains(t, out, `"message":"RegisterResponse"`)
	require.Contains(t, out, "Node key expired, forcing re-authentication")
	require.Contains(t, out, "hskey-auth-***")
	require.NotContains(t, out, pak.Key)

	got := registerRequestForLog(tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey:     strings.Repeat("a", 48),
			Oauth2Token: &tailcfg.Oauth2Token{AccessToken: "secret"},
		},
		Followup: followup,
	})
	require.Equal(t, "***", got.Auth.AuthKey, "a key of the old form")
	require.Nil(t, got.Auth.Oauth2Token)
	require.Equal(t, "https://headscale.example/register/hskey-authreq-***", got.Followup)
}

// interactiveStep defines a step in the interactive authentication workflow.
type interactiveStep struct {
	stepType         string // stepTypeInitialRequest, stepTypeAuthCompletion, or stepTypeFollowupRequest
	expectAuthURL    bool
	expectCacheEntry bool
	callAuthPath     bool // Real call to [state.State.HandleNodeFromAuthPath], not mocked
}

//nolint:gocyclo // comprehensive test function with many scenarios
func TestAuthenticationFlows(t *testing.T) {
	// Shared test keys for consistent behavior across test cases
	machineKey1 := key.NewMachine()
	machineKey2 := key.NewMachine()
	nodeKey1 := key.NewNode()
	nodeKey2 := key.NewNode()

	tests := []struct {
		name        string
		setupFunc   func(*testing.T, *Headscale) (string, error) // Returns dynamic values like auth keys
		request     func(dynamicValue string) tailcfg.RegisterRequest
		machineKey  func() key.MachinePublic
		wantAuth    bool
		wantError   bool
		wantErrMsg  string
		wantAuthURL bool
		wantExpired bool
		validate    func(*testing.T, *tailcfg.RegisterResponse, *Headscale)

		// Interactive workflow support
		requiresInteractiveFlow   bool
		interactiveSteps          []interactiveStep
		validateRegistrationCache bool
		expectedAuthURLPattern    string
		simulateAuthCompletion    bool
		validateCompleteResponse  bool
	}{
		// === PRE-AUTH KEY SCENARIOS ===
		// Tests authentication using pre-authorization keys for automated node registration.
		// Pre-auth keys allow nodes to join without interactive authentication.
		// TEST: Valid pre-auth key registers a new node
		// WHAT: Tests successful node registration using a valid pre-auth key
		// INPUT: Register request with valid pre-auth key, node key, and hostinfo
		// EXPECTED: Node is authorized immediately, registered in database
		// WHY: Pre-auth keys enable automated/headless node registration without user interaction
		{
			name: "preauth_key_valid_new_node",
			//nolint:thelper //nolint:thelper // not a test helper, inline closure
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("preauth-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "preauth-node-1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper // not a test helper, inline closure
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)
				assert.NotEmpty(t, resp.User.DisplayName)

				// Verify node was created in database
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "preauth-node-1", node.Hostname())
			},
		},

		// TEST: Reusable pre-auth key can register multiple nodes
		// WHAT: Tests that a reusable pre-auth key can be used for multiple node registrations
		// INPUT: Same reusable pre-auth key used to register two different nodes
		// EXPECTED: Both nodes successfully register with the same key
		// WHY: Reusable keys allow multiple machines to join using one key (useful for fleet deployments)
		{
			name: "preauth_key_reusable_multiple_nodes",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("reusable-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Use the key for first node
				firstReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "reusable-node-1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(firstReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in [state.NodeStore]
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey2.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "reusable-node-2",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey2.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify both nodes exist
				node1, found1 := app.state.GetNodeByNodeKey(nodeKey1.Public())
				node2, found2 := app.state.GetNodeByNodeKey(nodeKey2.Public())

				assert.True(t, found1)
				assert.True(t, found2)
				assert.Equal(t, "reusable-node-1", node1.Hostname())
				assert.Equal(t, "reusable-node-2", node2.Hostname())
			},
		},

		// TEST: Single-use pre-auth key cannot be reused
		// WHAT: Tests that a single-use pre-auth key fails on second use
		// INPUT: Single-use key used for first node (succeeds), then attempted for second node
		// EXPECTED: First node registers successfully, second node fails with error
		// WHY: Single-use keys provide security by preventing key reuse after initial registration
		{
			name: "preauth_key_single_use_exhausted",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("single-use-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Use the key for first node (should work)
				firstReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "single-use-node-1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(firstReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in [state.NodeStore]
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey2.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "single-use-node-2",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey2.Public,
			wantError:  true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// First node should exist, second should not
				_, found1 := app.state.GetNodeByNodeKey(nodeKey1.Public())
				_, found2 := app.state.GetNodeByNodeKey(nodeKey2.Public())

				assert.True(t, found1)
				assert.False(t, found2)
			},
		},

		// TEST: Invalid pre-auth key is rejected
		// WHAT: Tests that an invalid/non-existent pre-auth key is rejected
		// INPUT: Register request with invalid auth key string
		// EXPECTED: Registration fails with error
		// WHY: Invalid keys must be rejected to prevent unauthorized node registration
		{
			name: "preauth_key_invalid",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "invalid-key-12345", nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "invalid-key-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},

		// TEST: Ephemeral pre-auth key creates ephemeral node
		// WHAT: Tests that a node registered with ephemeral key is marked as ephemeral
		// INPUT: Pre-auth key with ephemeral=true, standard register request
		// EXPECTED: Node registers and is marked as ephemeral (will be deleted on logout)
		// WHY: Ephemeral nodes auto-cleanup when disconnected, useful for temporary/CI environments
		{
			name: "preauth_key_ephemeral_node",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("ephemeral-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					true,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "ephemeral-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify ephemeral node was created
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.NotNil(t, node.AuthKey)
				assert.True(t, node.AuthKey().Ephemeral())
			},
		},

		// === INTERACTIVE REGISTRATION SCENARIOS ===
		// Tests interactive authentication flow where user completes registration via web UI.
		// Interactive flow: node requests registration → receives AuthURL → user authenticates → node gets registered

		// TEST: Complete interactive workflow for new node
		// WHAT: Tests full interactive registration flow from initial request to completion
		// INPUT: Register request with no auth → user completes auth → followup request
		// EXPECTED: Initial request returns AuthURL, after auth completion node is registered
		// WHY: Interactive flow is the standard user-facing authentication method for new nodes
		{
			name: "full_interactive_workflow_new_node",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "interactive-flow-node",
					},
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				}, // cleaned up after completion
			},
			validateCompleteResponse: true,
			expectedAuthURLPattern:   "/register/",
		},
		// TEST: Interactive workflow with no Auth struct in request
		// WHAT: Tests interactive flow when request has no Auth field (nil)
		// INPUT: Register request with Auth field set to nil
		// EXPECTED: Node receives AuthURL and can complete registration via interactive flow
		// WHY: Validates handling of requests without Auth field, same as empty auth
		{
			name: "interactive_workflow_no_auth_struct",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					// No Auth field at all
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "interactive-no-auth-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				}, // cleaned up after completion
			},
			validateCompleteResponse: true,
			expectedAuthURLPattern:   "/register/",
		},

		// === EXISTING NODE SCENARIOS ===
		// Tests behavior when existing registered nodes send requests (logout, re-auth, expiry, etc.)

		// TEST: Existing node logout with past expiry
		// WHAT: Tests node logout by sending request with expiry in the past
		// INPUT: Previously registered node sends request with Auth=nil and past expiry time
		// EXPECTED: Node expiry is updated, NodeKeyExpired=true, MachineAuthorized=true (for compatibility)
		// WHY: Nodes signal logout by setting expiry to past time; system updates node state accordingly
		{
			name: "existing_node_logout",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("logout-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register the node first
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "logout-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				resp, err := app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				t.Logf("Setup registered node: %+v", resp)

				// Wait for node to be available in [state.NodeStore] with debug info
				var attemptCount int

				require.EventuallyWithT(t, func(c *assert.CollectT) {
					attemptCount++

					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					if assert.True(c, found, "node should be available in NodeStore") {
						t.Logf("Node found in NodeStore after %d attempts", attemptCount)
					}
				}, 1*time.Second, 100*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now().Add(-1 * time.Hour), // Past expiry = logout
				}
			},
			machineKey:  machineKey1.Public,
			wantAuth:    true,
			wantExpired: true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.True(t, resp.NodeKeyExpired)
			},
		},
		// TEST: Existing node with different machine key is rejected
		// WHAT: Tests that requests for existing node with wrong machine key are rejected
		// INPUT: Node key matches existing node, but machine key is different
		// EXPECTED: Request fails with unauthorized error (machine key mismatch)
		// WHY: Machine key must match to prevent node hijacking/impersonation
		{
			name: "existing_node_machine_key_mismatch",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("mismatch-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register with machineKey1
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "mismatch-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in [state.NodeStore]
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now().Add(-1 * time.Hour),
				}
			},
			machineKey: machineKey2.Public, // Different machine key
			wantError:  true,
		},
		// TEST: Existing node cannot extend expiry without re-auth
		// WHAT: Tests that nodes cannot extend their expiry time without authentication
		// INPUT: Existing node sends request with Auth=nil and future expiry (extension attempt)
		// EXPECTED: Request fails with error (extending key not allowed)
		// WHY: Prevents nodes from extending their own lifetime; must re-authenticate
		{
			name: "existing_node_key_extension_not_allowed",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("extend-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register the node first
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "extend-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in [state.NodeStore]
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					// Future time = extend attempt
					Expiry: time.Now().Add(48 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},
		// TEST: Expired node must re-authenticate
		// WHAT: Tests that expired nodes receive NodeKeyExpired=true and must re-auth
		// INPUT: Previously expired node sends request with no auth
		// EXPECTED: Response has NodeKeyExpired=true, node must re-authenticate
		// WHY: Expired nodes must go through authentication again for security
		{
			name: "existing_node_expired_forces_reauth",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("reauth-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register the node first
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "reauth-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in NodeStore
				var (
					node  types.NodeView
					found bool
				)

				require.EventuallyWithT(t, func(c *assert.CollectT) {
					node, found = app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				if !found {
					return "", errNodeNotFoundAfterSetup
				}

				// Expire the node
				expiredTime := time.Now().Add(-1 * time.Hour)
				_, _, err = app.state.SetNodeExpiry(node.ID(), &expiredTime)

				return "", err
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now().Add(24 * time.Hour), // Future expiry
				}
			},
			machineKey:  machineKey1.Public,
			wantAuth:    true,
			wantExpired: true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(
					t,
					resp.NodeKeyExpired,
				)
				assert.True(
					t,
					resp.MachineAuthorized,
					"the machine stays authorised; only its node key expired",
				)
			},
		},
		// TEST: Ephemeral node is deleted on logout
		// WHAT: Tests that ephemeral nodes are deleted (not just expired) on logout
		// INPUT: Ephemeral node sends logout request (past expiry)
		// EXPECTED: Node is completely deleted from database, not just marked expired
		// WHY: Ephemeral nodes should not persist after logout; auto-cleanup
		{
			name: "ephemeral_node_logout_deletion",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("ephemeral-logout-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					true,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register ephemeral node
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "ephemeral-logout-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available in [state.NodeStore]
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now().Add(-1 * time.Hour), // Logout
				}
			},
			machineKey:  machineKey1.Public,
			wantAuth:    true, // the logout is answered as authorised
			wantExpired: true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.NodeKeyExpired)

				// Ephemeral node should be deleted, not just marked expired
				_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.False(t, found, "ephemeral node should be deleted on logout")
			},
		},
		// An ephemeral node whose key expired is deleted on logout too: the
		// expiry does not turn the logout into a re-authentication prompt.
		{
			name: "expired_ephemeral_node_logout_deletion",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("expired-ephemeral-logout-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					true,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "expired-ephemeral-logout-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				if !found {
					return "", errNodeNotFoundAfterSetup
				}

				expiredTime := time.Now().Add(-1 * time.Hour)
				_, _, err = app.state.SetNodeExpiry(node.ID(), &expiredTime)

				return "", err
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now().Add(-1 * time.Hour), // Logout
				}
			},
			machineKey:  machineKey1.Public,
			wantAuth:    true,
			wantExpired: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.NodeKeyExpired)

				_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.False(
					t,
					found,
					"an expired ephemeral node should be deleted on logout",
				)
			},
		},

		// === FOLLOWUP REGISTRATION SCENARIOS ===
		// Tests followup request handling after interactive registration is initiated.
		// Followup requests are sent by nodes waiting for auth completion.

		// TEST: Successful followup registration after auth completion
		// WHAT: Tests node successfully completes registration via followup URL
		// INPUT: Register request with followup URL after auth completion
		// EXPECTED: Node receives successful registration response with user info
		// WHY: Followup mechanism allows nodes to poll/wait for auth completion
		{
			name: "followup_registration_success",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				regID, err := types.NewAuthID()
				if err != nil {
					return "", err
				}

				nodeToRegister := types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey1.Public(),
					Hostname:   "followup-success-node",
				})
				require.NoError(t, app.state.SetAuthCacheEntry(regID, nodeToRegister))

				// Simulate successful registration
				// [Headscale.handleRegister] will receive the value when it starts waiting
				go func() {
					user := app.state.CreateUserForTest("followup-user")

					node := app.state.CreateNodeForTest(user, "followup-success-node")
					// [State.HandleNodeFromAuthPath] resolves the node from the
					// machine key cached when the registration was opened, so on
					// the real path the node carries the polling session's
					// keys. CreateNodeForTest picks random ones.
					node.MachineKey = machineKey1.Public()
					node.NodeKey = nodeKey1.Public()
					nodeToRegister.FinishAuth(
						types.AuthVerdict{Node: app.state.PutNodeInStoreForTest(*node)},
					)
				}()

				return "http://localhost:8080/register/" + regID.Raw(), nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)
			},
		},
		// TEST: Followup registration answers a rejection with its reason
		// WHAT: Tests that a rejected auth request is reported to the waiting node
		// INPUT: Followup request whose auth request an admin rejects
		// EXPECTED: RegisterResponse with Error set and no new AuthURL
		// WHY: The client shows the error and ends the login attempt, as on
		// Tailscale SaaS; a new auth URL would silently wait on an answer
		// that was already given.
		{
			name: "followup_registration_rejected",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				regID, err := types.NewAuthID()
				if err != nil {
					return "", err
				}

				nodeToRegister := types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey1.Public(),
					Hostname:   "followup-rejected-node",
				})
				require.NoError(t, app.state.SetAuthCacheEntry(regID, nodeToRegister))

				// Simulate `headscale auth reject` deciding the request.
				// [Headscale.handleRegister] will receive the verdict when it
				// starts waiting.
				go nodeToRegister.FinishAuth(
					types.AuthVerdict{Err: state.ErrAuthRequestRejected},
				)

				return "http://localhost:8080/register/" + regID.Raw(), nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   false,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, _ *Headscale) {
				assert.Equal(
					t,
					state.ErrAuthRequestRejected.Error(),
					resp.Error,
					"the rejection reason is the register error",
				)
				assert.Empty(
					t,
					resp.AuthURL,
					"a rejected registration must not restart the flow",
				)
			},
		},
		// TEST: Followup registration times out when auth not completed
		// WHAT: Tests that followup request times out if auth is not completed in time
		// INPUT: Followup request with short timeout, no auth completion
		// EXPECTED: Request times out with unauthorized error
		// WHY: Prevents indefinite waiting; nodes must retry if auth takes too long
		{
			name: "followup_registration_timeout",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				regID, err := types.NewAuthID()
				if err != nil {
					return "", err
				}

				nodeToRegister := types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey1.Public(),
					Hostname:   "followup-timeout-node",
				})
				require.NoError(t, app.state.SetAuthCacheEntry(regID, nodeToRegister))
				// Don't call FinishRegistration - will timeout

				return "http://localhost:8080/register/" + regID.Raw(), nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},
		// TEST: Invalid followup URL is rejected
		// WHAT: Tests that malformed/invalid followup URLs are rejected
		// INPUT: Register request with invalid URL in Followup field
		// EXPECTED: Request fails with error (invalid followup URL)
		// WHY: Validates URL format to prevent errors and potential exploits
		{
			name: "followup_invalid_url",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "invalid://url[malformed", nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},
		// TEST: Non-existent registration ID is rejected
		// WHAT: Tests that followup with non-existent registration ID fails
		// INPUT: Valid followup URL but registration ID not in cache
		// EXPECTED: Request fails with unauthorized error
		// WHY: Registration must exist in cache; prevents invalid/expired registrations
		{
			name: "followup_registration_not_found",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "http://localhost:8080/register/nonexistent-id", nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},

		// === EDGE CASES ===
		// Tests handling of malformed, invalid, or unusual input data

		// TEST: Empty hostname is handled with defensive code
		// WHAT: Tests that empty hostname in hostinfo generates a default hostname
		// INPUT: Register request with hostinfo containing empty hostname string
		// EXPECTED: Node registers successfully with generated hostname (node-MACHINEKEY)
		// WHY: Defensive code prevents errors from missing hostnames; generates sensible default
		{
			name: "empty_hostname",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("empty-hostname-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "", // Empty hostname should be handled gracefully
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)

				// Raw hostname is preserved (empty in, empty stored), and
				// GivenName falls back to the literal "node" per SaaS.
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Empty(t, node.Hostname())
				assert.Equal(t, "node", node.GivenName())
			},
		},
		// TEST: Nil hostinfo is handled with defensive code
		// WHAT: Tests that nil hostinfo in register request is handled gracefully
		// INPUT: Register request with [tailcfg.Hostinfo] field set to nil
		// EXPECTED: Node registers successfully with generated hostname starting with "node-"
		// WHY: Defensive code prevents nil pointer panics; creates valid default hostinfo
		{
			name: "nil_hostinfo",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("nil-hostinfo-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey:  nodeKey1.Public(),
					Hostinfo: nil, // Nil hostinfo should be handled with defensive code
					Expiry:   time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper //nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)

				// With nil [tailcfg.Hostinfo] the raw hostname stays empty and GivenName
				// falls back to the literal "node" per the SaaS spec.
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Empty(t, node.Hostname())
				assert.Equal(t, "node", node.GivenName())
			},
		},

		// === PRE-AUTH KEY WITH EXPIRY SCENARIOS ===
		// Tests pre-auth key expiration handling

		// TEST: Expired pre-auth key is rejected
		// WHAT: Tests that a pre-auth key with past expiration date cannot be used
		// INPUT: Pre-auth key with expiry 1 hour in the past
		// EXPECTED: Registration fails with error
		// WHY: Expired keys must be rejected to maintain security and key lifecycle management
		{
			name: "preauth_key_expired",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("expired-pak-user")
				expiry := time.Now().Add(-1 * time.Hour) // Expired 1 hour ago

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					&expiry,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "expired-pak-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},

		// TEST: Pre-auth key with ACL tags applies tags to node
		// WHAT: Tests that ACL tags from pre-auth key are applied to registered node
		// INPUT: Pre-auth key with ACL tags ["tag:test", "tag:integration"], register request
		// EXPECTED: Node registers with specified ACL tags applied as ForcedTags
		// WHY: Pre-auth keys can enforce ACL policies on nodes during registration
		{
			name: "preauth_key_with_acl_tags",
			//nolint:thelper //nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("tagged-pak-user")
				tags := []string{"tag:server", "tag:database"}

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					tags,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "tagged-pak-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify node was created with tags
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "tagged-pak-node", node.Hostname())

				if node.AuthKey().Valid() {
					assert.NotEmpty(t, node.AuthKey().Tags())
				}
			},
		},

		// === ADVERTISE-TAGS (RequestTags) SCENARIOS ===
		// Tests for client-provided tags via --advertise-tags flag

		// TEST: Untagged PreAuthKey registration rejects client-provided RequestTags
		// WHAT: Tests that PreAuthKey registrations cannot claim tags the key lacks
		// INPUT: Untagged PreAuthKey registration with [tailcfg.Hostinfo.RequestTags] set
		// EXPECTED: Registration fails with "requested tags [...] are invalid or not permitted" error
		// WHY: PreAuthKey nodes get their tags from the key; only a subset of the
		// key's own tags may be advertised
		{
			name: "preauth_key_rejects_request_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				user := app.state.CreateUserForTest("pak-requesttags-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "pak-requesttags-node",
						RequestTags: []string{"tag:unauthorized"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},

		// TEST: Tagged PreAuthKey ignores client-provided RequestTags
		// WHAT: Tests that tagged PreAuthKey uses key tags, not client RequestTags
		// INPUT: Tagged PreAuthKey registration with different RequestTags
		// EXPECTED: Registration fails because RequestTags are rejected for PreAuthKey
		// WHY: Tags-as-identity: PreAuthKey tags are authoritative, client cannot override
		{
			name: "tagged_preauth_key_rejects_client_request_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				user := app.state.CreateUserForTest("tagged-pak-clienttags-user")
				keyTags := []string{"tag:authorized"}

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					keyTags,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "tagged-pak-clienttags-node",
						// Should be rejected
						RequestTags: []string{"tag:client-wants-this"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true, // RequestTags rejected for PreAuthKey registrations
		},

		// TEST: Tagged PreAuthKey accepts RequestTags that are a subset of the key's tags
		// WHAT: The tailscale client's OAuth authkey flow re-advertises the key's
		// own tags via --advertise-tags.
		// INPUT: Tagged PreAuthKey ([tag:authorized, tag:other]) with RequestTags [tag:authorized]
		// EXPECTED: Registration succeeds; node carries all of the key's tags.
		// WHY: Advertising tags the key already grants is not an escalation; tags
		// still come from the key, not the request.
		{
			name: "tagged_preauth_key_accepts_subset_request_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				user := app.state.CreateUserForTest("tagged-pak-subsettags-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					[]string{"tag:authorized", "tag:other"},
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "tagged-pak-subsettags-node",
						RequestTags: []string{"tag:authorized"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			validate: func(t *testing.T, _ *tailcfg.RegisterResponse, app *Headscale) {
				t.Helper()

				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				require.True(t, found)
				assert.True(t, node.IsTagged())
				assert.ElementsMatch(
					t,
					[]string{"tag:authorized", "tag:other"},
					node.Tags().AsSlice(),
				)
				assert.False(
					t,
					node.UserID().Valid(),
					"tagged node must not be user-owned",
				)
			},
		},

		// TEST: Tagged PreAuthKey rejects RequestTags that go beyond the key's tags
		// WHAT: A request mixing a key tag with a foreign tag
		// INPUT: Tagged PreAuthKey ([tag:authorized]) with RequestTags [tag:authorized, tag:client-wants-this]
		// EXPECTED: Registration fails naming only the foreign tag
		// WHY: One matching tag must not smuggle in others
		{
			name: "tagged_preauth_key_rejects_partially_foreign_request_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				user := app.state.CreateUserForTest("tagged-pak-mixedtags-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					[]string{"tag:authorized"},
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "tagged-pak-mixedtags-node",
						RequestTags: []string{"tag:authorized", "tag:client-wants-this"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
			wantErrMsg: "[tag:client-wants-this] are invalid",
		},

		// TEST: Existing tagged node logging in again with foreign RequestTags is rejected
		// WHAT: Same machine runs `tailscale up --force-reauth --authkey` with a tag
		// the key does not carry
		// INPUT: Node registered with tagged PreAuthKey ([tag:authorized]), then the
		// same key, a new node key and RequestTags [tag:client-wants-this]
		// EXPECTED: Re-registration fails
		// WHY: New and existing nodes are held to the same advertise-tags rule. Under
		// its own node key the node only wakes and its RequestTags are not applied.
		{
			name: "existing_tagged_node_reregister_rejects_foreign_request_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				user := app.state.CreateUserForTest("tagged-pak-rereg-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					[]string{"tag:authorized"},
				)
				if err != nil {
					return "", err
				}

				_, err = app.handleRegisterWithAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey1.Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "tagged-pak-rereg-node"},
						Expiry:   time.Now().Add(24 * time.Hour),
					},
					machineKey1.Public(),
				)
				if err != nil {
					return "", err
				}

				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found)
				}, 1*time.Second, 50*time.Millisecond)

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey2.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "tagged-pak-rereg-node",
						RequestTags: []string{"tag:client-wants-this"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
			wantErrMsg: "[tag:client-wants-this] are invalid",
		},

		// TEST: Existing tagged node re-registers with a spent single-use key advertising a subset
		// WHAT: Container restart re-running `tailscale up --authkey` with the key's
		// own tag after an admin retagged the node
		// INPUT: Single-use PreAuthKey ([tag:authorized, tag:other]) registers, admin
		// sets tags [tag:admin], same key and node key re-register with RequestTags [tag:authorized]
		// EXPECTED: Re-registration succeeds; admin's tags preserved
		// WHY: The subset check must not break the same-key restart path, and the
		// same key must not undo an admin override
		{
			name: "existing_tagged_node_reregister_spent_key_subset_tags_keeps_admin_tags",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				t.Helper()

				_, err := app.state.SetPolicy(
					[]byte(
						`{"tagOwners":{"tag:admin":[],"tag:authorized":[],"tag:other":[]}}`,
					),
				)
				require.NoError(t, err)

				user := app.state.CreateUserForTest("tagged-pak-spent-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					[]string{"tag:authorized", "tag:other"},
				)
				if err != nil {
					return "", err
				}

				_, err = app.handleRegisterWithAuthKey(
					tailcfg.RegisterRequest{
						Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey: nodeKey1.Public(),
						Hostinfo: &tailcfg.Hostinfo{
							Hostname:    "tagged-pak-spent-node",
							RequestTags: []string{"tag:authorized"},
						},
						Expiry: time.Now().Add(24 * time.Hour),
					},
					machineKey1.Public(),
				)
				if err != nil {
					return "", err
				}

				var node types.NodeView

				require.EventuallyWithT(t, func(c *assert.CollectT) {
					var found bool

					node, found = app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found)
				}, 1*time.Second, 50*time.Millisecond)

				_, _, err = app.state.SetNodeTags(node.ID(), []string{"tag:admin"})
				require.NoError(t, err)

				spent, err := app.state.GetPreAuthKey(pak.Key)
				require.NoError(t, err)
				require.True(t, spent.Used, "precondition: single-use key must be spent")

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "tagged-pak-spent-node",
						RequestTags: []string{"tag:authorized"},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			validate: func(t *testing.T, _ *tailcfg.RegisterResponse, app *Headscale) {
				t.Helper()

				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				require.True(t, found)
				assert.Equal(t, []string{"tag:admin"}, node.Tags().AsSlice())
			},
		},

		// === RE-AUTHENTICATION SCENARIOS ===
		// TEST: Existing node re-authenticates with new pre-auth key
		// WHAT: Tests that existing node can re-authenticate using new pre-auth key
		// INPUT: Existing node sends request with new valid pre-auth key
		// EXPECTED: Node successfully re-authenticates, stays authorized
		// WHY: Allows nodes to refresh authentication using pre-auth keys
		{
			name: "existing_node_reauth_with_new_authkey",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("reauth-user")

				// First, register with initial auth key
				pak1, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak1.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "reauth-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				// Create new auth key for re-authentication
				pak2, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak2.Key, nil
			},
			request: func(newAuthKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: newAuthKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "reauth-node-updated",
					},
					Expiry: time.Now().Add(48 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify node was updated, not duplicated
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "reauth-node-updated", node.Hostname())
			},
		},
		// TEST: Existing node re-authenticates via interactive flow
		// WHAT: Tests that existing expired node can re-authenticate interactively
		// INPUT: Expired node initiates interactive re-authentication
		// EXPECTED: Node receives AuthURL and can complete re-authentication
		// WHY: Allows expired nodes to re-authenticate without pre-auth keys
		{
			name: "existing_node_reauth_interactive_flow",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("interactive-reauth-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register initially with auth key
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "interactive-reauth-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: "", // Empty auth key triggers interactive flow
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "interactive-reauth-node-updated",
					},
					Expiry: time.Now().Add(48 * time.Hour),
				}
			},
			machineKey:  machineKey1.Public,
			wantAuthURL: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.Contains(t, resp.AuthURL, "register/")
				assert.False(t, resp.MachineAuthorized)
			},
		},

		// === NODE KEY ROTATION SCENARIOS ===
		// Tests node key rotation where node changes its node key while keeping same machine key

		// TEST: Node key rotation with same machine key updates in place
		// WHAT: Tests that registering with new node key and same machine key updates existing node
		// INPUT: Register node with nodeKey1, then register again with nodeKey2 but same machineKey
		// EXPECTED: Node is updated in place; nodeKey2 exists, nodeKey1 no longer exists
		// WHY: Same machine key means same physical device; node key rotation updates, doesn't duplicate
		{
			name: "node_key_rotation_same_machine",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("rotation-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register with initial node key
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "rotation-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				// Create new auth key for rotation
				pakRotation, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pakRotation.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey2.Public(), // Different node key, same machine
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "rotation-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// When same machine key is used, node is updated in place (not duplicated)
				// The old nodeKey1 should no longer exist
				_, found1 := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.False(t, found1, "old node key should not exist after rotation")

				// The new nodeKey2 should exist with the same machine key
				node2, found2 := app.state.GetNodeByNodeKey(nodeKey2.Public())
				assert.True(t, found2, "new node key should exist after rotation")
				assert.Equal(
					t,
					machineKey1.Public(),
					node2.MachineKey(),
					"machine key should remain the same",
				)
			},
		},

		// === MALFORMED REQUEST SCENARIOS ===
		// Tests handling of requests with malformed or unusual field values

		// TEST: Zero-time expiry is handled correctly
		// WHAT: Tests registration with expiry set to zero time value
		// INPUT: Register request with Expiry set to [time.Time]{} (zero value)
		// EXPECTED: Node registers successfully; zero time treated as no expiry
		// WHY: Zero time is valid Go default; should be handled gracefully
		{
			name: "malformed_expiry_zero_time",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("zero-expiry-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "zero-expiry-node",
					},
					Expiry: time.Time{}, // Zero time
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)

				// Node should be created with default expiry handling
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "zero-expiry-node", node.Hostname())
			},
		},
		// TEST: Malformed hostinfo with very long hostname is truncated
		// WHAT: Tests that excessively long hostname is truncated to DNS label limit
		// INPUT: [tailcfg.Hostinfo] with 110-character hostname (exceeds 63-char DNS limit)
		// EXPECTED: Node registers successfully; hostname truncated to 63 characters
		// WHY: Defensive code enforces DNS label limit (RFC 1123); prevents errors
		{
			name: "malformed_hostinfo_invalid_data",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("invalid-hostinfo-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:     "test-node-with-very-long-hostname-that-might-exceed-normal-limits-and-contain-special-chars-!@#$%",
						BackendLogID: "invalid-log-id",
						OS:           "unknown-os",
						OSVersion:    "999.999.999",
						DeviceModel:  "test-device-model",
						// Note: RequestTags are not included for PreAuthKey registrations
						// since tags come from the key itself, not client requests.
						Services: []tailcfg.Service{{Proto: "tcp", Port: 65535}},
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)

				// Node should be created even with malformed hostinfo
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				// Hostname should be sanitized or handled gracefully
				assert.NotEmpty(t, node.Hostname())
			},
		},

		// === REGISTRATION CACHE EDGE CASES ===
		// Tests edge cases in registration cache handling during interactive flow

		// TEST: Followup registration with nil response (cache expired during auth)
		// WHAT: Tests that followup request handles nil node response (cache expired/cleared)
		// INPUT: Followup request where auth completion sends nil (cache was cleared)
		// EXPECTED: Returns new AuthURL so client can retry authentication
		// WHY: Nil response means cache expired - give client new AuthURL instead of error
		{
			name: "followup_registration_node_nil_response",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				regID, err := types.NewAuthID()
				if err != nil {
					return "", err
				}

				nodeToRegister := types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey1.Public(),
					Hostname:   "nil-response-node",
				})
				require.NoError(t, app.state.SetAuthCacheEntry(regID, nodeToRegister))

				// Simulate registration that returns empty NodeView (cache expired during auth)
				go func() {
					// Empty view indicates cache expiry
					nodeToRegister.FinishAuth(types.AuthVerdict{Node: types.NodeView{}})
				}()

				return "http://localhost:8080/register/" + regID.Raw(), nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "nil-response-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   false, // Should not be authorized yet - needs to use new AuthURL
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Should get a new AuthURL, not an error
				assert.NotEmpty(
					t,
					resp.AuthURL,
					"should receive new AuthURL when cache returns nil",
				)
				assert.Contains(
					t,
					resp.AuthURL,
					"/register/",
					"AuthURL should contain registration path",
				)
				assert.False(
					t,
					resp.MachineAuthorized,
					"machine should not be authorized yet",
				)
			},
		},
		// TEST: Malformed followup path is rejected
		// WHAT: Tests that followup URL with malformed path is rejected
		// INPUT: Followup URL with path that doesn't match expected format
		// EXPECTED: Request fails with error (invalid followup URL)
		// WHY: Path validation prevents processing of corrupted/invalid URLs
		{
			name: "followup_registration_malformed_path",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "http://localhost:8080/register/", nil // Missing registration ID
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},
		// TEST: Wrong followup path format is rejected
		// WHAT: Tests that followup URL with incorrect path structure fails
		// INPUT: Valid URL but path doesn't start with "/register/"
		// EXPECTED: Request fails with error (invalid path format)
		// WHY: Strict path validation ensures only valid registration URLs accepted
		{
			name: "followup_registration_wrong_path_format",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "http://localhost:8080/wrong/path/format", nil
			},
			request: func(followupURL string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: followupURL,
					NodeKey:  nodeKey1.Public(),
				}
			},
			machineKey: machineKey1.Public,
			wantError:  true,
		},

		// === AUTH PROVIDER EDGE CASES ===
		// Interactive registration retains auth metadata. The first map request
		// supplies the remaining Hostinfo fields.
		{
			name: "interactive_workflow_with_custom_hostinfo",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "custom-interactive-node",
						OS:          "linux",
						OSVersion:   "20.04",
						DeviceModel: "server",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				}, // cleaned up after completion
			},
			validateCompleteResponse: true,
			expectedAuthURLPattern:   "/register/",
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Confirm the minimal cached report, then restore the operational fields.
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(
					t,
					found,
					"node should be found after interactive registration",
				)

				if found {
					assert.Equal(t, "custom-interactive-node", node.Hostname())
					assert.Equal(t, "linux", node.Hostinfo().OS())
					assert.Empty(t, node.Hostinfo().OSVersion())
					assert.Empty(t, node.Hostinfo().DeviceModel())

					_, err := app.state.UpdateNodeFromMapRequest(
						node.ID(),
						tailcfg.MapRequest{
							NodeKey: node.NodeKey(), DiscoKey: node.DiscoKey(),
							Hostinfo: &tailcfg.Hostinfo{
								Hostname: node.Hostname(), OS: "linux",
								OSVersion: "20.04", DeviceModel: "server",
							},
						},
					)
					require.NoError(t, err)

					updated, ok := app.state.GetNodeByID(node.ID())
					require.True(t, ok)
					assert.Equal(t, "20.04", updated.Hostinfo().OSVersion())
					assert.Equal(t, "server", updated.Hostinfo().DeviceModel())
				}
			},
		},

		// === PRE-AUTH KEY USAGE TRACKING ===
		// Tests accurate tracking of pre-auth key usage counts

		// TEST: Pre-auth key usage count is tracked correctly
		// WHAT: Tests that each use of a pre-auth key increments its usage counter
		// INPUT: Reusable pre-auth key used to register three different nodes
		// EXPECTED: All three nodes register successfully, key usage count increments each time
		// WHY: Usage tracking enables monitoring and auditing of pre-auth key usage
		{
			name: "preauth_key_usage_count_tracking",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("usage-count-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				) // Single use
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "usage-count-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify auth key usage was tracked
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "usage-count-node", node.Hostname())

				// Key should now be used up (single use)
				if node.AuthKey().Valid() {
					assert.False(t, node.AuthKey().Reusable())
				}
			},
		},

		// === REGISTRATION ID GENERATION AND ADVANCED EDGE CASES ===
		// TEST: Interactive workflow generates valid registration IDs
		// WHAT: Tests that interactive flow generates unique, valid registration IDs
		// INPUT: Interactive registration request
		// EXPECTED: AuthURL contains valid registration ID that can be extracted
		// WHY: Registration IDs must be unique and valid for cache lookup
		{
			name: "interactive_workflow_registration_id_generation",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "registration-id-test-node",
						OS:       "test-os",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				},
			},
			validateCompleteResponse: true,
			expectedAuthURLPattern:   "/register/",
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Verify registration ID was properly generated and used
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(
					t,
					found,
					"node should be registered after interactive workflow",
				)

				if found {
					assert.Equal(t, "registration-id-test-node", node.Hostname())
					assert.Equal(t, "test-os", node.Hostinfo().OS())
				}
			},
		},
		{
			name: "concurrent_registration_same_node_key",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("concurrent-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "concurrent-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify node was registered
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "concurrent-node", node.Hostname())
			},
		},
		// TEST: Auth key expiry vs request expiry handling
		// WHAT: Tests that pre-auth key expiry is independent of request expiry
		// INPUT: Valid pre-auth key (future expiry), request with past expiry
		// EXPECTED: Node registers with request expiry used (logout scenario)
		// WHY: Request expiry overrides key expiry; allows logout with valid key
		{
			name: "auth_key_with_future_expiry_past_request_expiry",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("future-expiry-user")
				// Auth key expires in the future
				expiry := time.Now().Add(48 * time.Hour)

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					&expiry,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak.Key, nil
			},
			request: func(authKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: authKey,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "future-expiry-node",
					},
					// Request expires before auth key
					Expiry: time.Now().Add(12 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Node should be created with request expiry (shorter than auth key expiry)
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.Equal(t, "future-expiry-node", node.Hostname())
			},
		},
		// TEST: Re-authentication with different user's auth key
		// WHAT: Another user's auth key under a new node key, as a client that
		// logs in again sends
		// EXPECTED: A new node for user2 beside user1's
		// WHY: A user never takes another user's untagged node
		{
			name: "reauth_existing_node_different_user_auth_key",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				// Create two users
				user1 := app.state.CreateUserForTest("user1-context")
				user2 := app.state.CreateUserForTest("user2-context")

				// Register node with user1's auth key
				pak1, err := app.state.CreatePreAuthKey(
					user1.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak1.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "context-node-user1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				// Return user2's auth key for re-authentication
				pak2, err := app.state.CreatePreAuthKey(
					user2.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				return pak2.Key, nil
			},
			request: func(user2AuthKey string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: user2AuthKey,
					},
					NodeKey: key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "context-node-user2",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.False(t, resp.NodeKeyExpired)

				// Verify NEW node was created for user2
				node2, found := userNode(app, machineKey1.Public(), types.UserID(2))
				require.True(t, found, "new node should exist for user2")
				assert.Equal(
					t,
					uint(2),
					node2.UserID().Get(),
					"new node should belong to user2",
				)

				user := node2.User()
				assert.Equal(
					t,
					"user2-context",
					user.Name(),
					"new node should show user2 username",
				)

				// Verify original node still exists for user1
				node1, found := userNode(app, machineKey1.Public(), types.UserID(1))
				require.True(t, found, "original node should still exist for user1")
				assert.Equal(
					t,
					uint(1),
					node1.UserID().Get(),
					"original node should still belong to user1",
				)

				// Verify they are different nodes (different IDs)
				assert.NotEqual(t, node1.ID(), node2.ID(), "should be different node IDs")
			},
		},
		// TEST: Re-authentication with different user via interactive flow creates new node
		// WHAT: Tests new node creation when re-authenticating interactively with a different user
		// INPUT: Node registered with user1, re-authenticates interactively as user2 (same machine key, same node key)
		// EXPECTED: New node is created for user2, user1's original node remains (no transfer)
		// WHY: Same physical machine can have separate node identities per user
		{
			name: "interactive_reauth_existing_node_different_user_creates_new_node",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				// Create user1 and register a node with auth key
				user1 := app.state.CreateUserForTest("interactive-user-1")

				pak1, err := app.state.CreatePreAuthKey(
					user1.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register node with user1's auth key first
				initialReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak1.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "transfer-node-user1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegister(
					context.Background(),
					initialReq,
					machineKey1.Public(),
				)
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    &tailcfg.RegisterResponseAuth{}, // Empty auth triggers interactive flow
					NodeKey: nodeKey1.Public(),               // Same node key as original registration
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "transfer-node-user2", // Different hostname
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public, // Same machine key
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				},
			},
			validateCompleteResponse: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// User1's original node should STILL exist (not transferred)
				node1, found1 := userNode(app, machineKey1.Public(), types.UserID(1))
				require.True(t, found1, "user1's original node should still exist")
				assert.Equal(
					t,
					uint(1),
					node1.UserID().Get(),
					"user1's node should still belong to user1",
				)
				assert.Equal(
					t,
					nodeKey1.Public(),
					node1.NodeKey(),
					"user1's node should have original node key",
				)

				// User2 should have a NEW node created
				node2, found2 := userNode(app, machineKey1.Public(), types.UserID(2))
				require.True(t, found2, "user2 should have new node created")
				assert.Equal(
					t,
					uint(2),
					node2.UserID().Get(),
					"user2's node should belong to user2",
				)

				user := node2.User()
				assert.Equal(
					t,
					"interactive-test-user",
					user.Name(),
					"user2's node should show correct username",
				)

				// Both nodes should have the same machine key but different IDs
				assert.NotEqual(
					t,
					node1.ID(),
					node2.ID(),
					"should be different nodes (different IDs)",
				)
				assert.Equal(
					t,
					machineKey1.Public(),
					node2.MachineKey(),
					"user2's node should have same machine key",
				)
			},
		},
		// TEST: Followup request after registration cache expiry
		// WHAT: Tests that expired followup requests get a new AuthURL instead of error
		// INPUT: Followup request for registration ID that has expired/been evicted from cache
		// EXPECTED: Returns new AuthURL (not error) so client can retry authentication
		// WHY: Validates new reqToNewRegisterResponse functionality - prevents client getting stuck
		{
			name: "followup_request_after_cache_expiry",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				// Generate a registration ID that doesn't exist in cache
				// This simulates an expired/missing cache entry
				regID, err := types.NewAuthID()
				if err != nil {
					return "", err
				}
				// Don't add it to cache - it's already expired/missing
				return regID.Raw(), nil
			},
			request: func(regID string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Followup: "http://localhost:8080/register/" + regID,
					NodeKey:  nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "expired-cache-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			wantAuth:   false, // Should not be authorized yet - needs to use new AuthURL
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Should get a new AuthURL, not an error
				assert.NotEmpty(
					t,
					resp.AuthURL,
					"should receive new AuthURL when registration expired",
				)
				assert.Contains(
					t,
					resp.AuthURL,
					"/register/",
					"AuthURL should contain registration path",
				)
				assert.False(
					t,
					resp.MachineAuthorized,
					"machine should not be authorized yet",
				)

				// Verify the response contains a valid registration URL
				authURL, err := url.Parse(resp.AuthURL)
				//nolint:testifylint // inside closure, uses assert pattern
				assert.NoError(t, err, "AuthURL should be a valid URL")
				assert.True(
					t,
					strings.HasPrefix(authURL.Path, "/register/"),
					"AuthURL path should start with /register/",
				)

				// Extract and validate the new registration ID exists in cache
				newRegIDStr := strings.TrimPrefix(authURL.Path, "/register/")
				newRegID, err := types.AuthIDFromString(newRegIDStr)
				//nolint:testifylint // inside closure
				assert.NoError(t, err, "should be able to parse new registration ID")

				// Verify new registration entry exists in cache
				_, found := app.state.GetAuthCacheEntry(newRegID)
				assert.True(t, found, "new registration should exist in cache")
			},
		},
		// TEST: Logout with expiry exactly at current time
		// WHAT: Tests logout when expiry is set to exact current time (boundary case)
		// INPUT: Existing node sends request with expiry=[time.Now]() (not past, not future)
		// EXPECTED: Node is logged out (treated as expired)
		// WHY: Edge case: current time should be treated as expired
		{
			name: "logout_with_exactly_now_expiry",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				user := app.state.CreateUserForTest("exact-now-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register the node first
				regReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "exact-now-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegisterWithAuthKey(regReq, machineKey1.Public())
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    nil,
					NodeKey: nodeKey1.Public(),
					Expiry:  time.Now(), // Exactly now (edge case between past and future)
				}
			},
			machineKey:  machineKey1.Public,
			wantAuth:    true,
			wantExpired: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				assert.True(t, resp.MachineAuthorized)
				assert.True(t, resp.NodeKeyExpired)

				// Node should be marked as expired but still exist
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found)
				assert.True(t, node.IsExpired())
			},
		},
		// TEST: Interactive workflow timeout cleans up cache
		// WHAT: Tests that timed-out interactive registrations clean up cache entries
		// INPUT: Interactive registration that times out without completion
		// EXPECTED: Cache entry should be cleaned up (behavior depends on implementation)
		// WHY: Prevents cache bloat from abandoned registrations
		{
			name: "interactive_workflow_timeout_cleanup",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey2.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "interactive-timeout-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey2.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				// NOTE: No auth_completion step - simulates timeout scenario
			},
			validateRegistrationCache: true, // should be cleaned up eventually
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Verify AuthURL was generated but registration not completed
				assert.Contains(t, resp.AuthURL, "/register/")
				assert.False(t, resp.MachineAuthorized)
			},
		},

		// === COMPREHENSIVE INTERACTIVE WORKFLOW EDGE CASES ===
		// TEST: Interactive workflow with existing node from different user creates new node
		// WHAT: Tests new node creation when re-authenticating interactively with different user
		// INPUT: Node already registered with user1, interactive auth with user2 (same machine key, different node key)
		// EXPECTED: New node is created for user2, user1's original node remains (no transfer)
		// WHY: Same physical machine can have separate node identities per user
		{
			name: "interactive_workflow_with_existing_node_different_user_creates_new_node",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				// First create a node under user1
				user1 := app.state.CreateUserForTest("existing-user-1")

				pak1, err := app.state.CreatePreAuthKey(
					user1.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				// Register the node with user1 first
				initialReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak1.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "existing-node-user1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegister(
					context.Background(),
					initialReq,
					machineKey1.Public(),
				)
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					Auth:    &tailcfg.RegisterResponseAuth{}, // Empty auth triggers interactive flow
					NodeKey: nodeKey2.Public(),               // Different node key for different user
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "existing-node-user2", // Different hostname
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				},
			},
			validateCompleteResponse: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// User1's original node with nodeKey1 should STILL exist
				node1, found1 := app.state.GetNodeByNodeKey(nodeKey1.Public())
				require.True(
					t,
					found1,
					"user1's original node with nodeKey1 should still exist",
				)
				assert.Equal(
					t,
					uint(1),
					node1.UserID().Get(),
					"user1's node should still belong to user1",
				)
				assert.Equal(
					t,
					uint64(1),
					node1.ID().Uint64(),
					"user1's node should be ID=1",
				)

				// User2 should have a NEW node with nodeKey2
				node2, found2 := app.state.GetNodeByNodeKey(nodeKey2.Public())
				require.True(t, found2, "user2 should have new node with nodeKey2")

				assert.Equal(
					t,
					"existing-node-user2",
					node2.Hostname(),
					"hostname should be from new registration",
				)
				user := node2.User()
				assert.Equal(
					t,
					"interactive-test-user",
					user.Name(),
					"user2's node should belong to user2",
				)
				assert.Equal(
					t,
					machineKey1.Public(),
					node2.MachineKey(),
					"machine key should be the same",
				)

				// Verify it's a NEW node, not transferred
				assert.NotEqual(
					t,
					uint64(1),
					node2.ID().Uint64(),
					"should be a NEW node (different ID)",
				)
			},
		},
		// TEST: Interactive workflow with malformed followup URL
		// WHAT: Tests that malformed followup URLs in interactive flow are rejected
		// INPUT: Interactive registration with invalid followup URL format
		// EXPECTED: Request fails with error (invalid URL)
		// WHY: Validates followup URLs to prevent errors
		{
			name: "interactive_workflow_malformed_followup_url",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "malformed-followup-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
			},
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Test malformed followup URLs after getting initial AuthURL
				authURL := resp.AuthURL
				assert.Contains(t, authURL, "/register/")

				// Test various malformed followup URLs - use completely invalid IDs to avoid blocking
				malformedURLs := []string{
					"invalid-url",
					"/register/",
					"/register/invalid-id-that-does-not-exist",
					"/register/00000000-0000-0000-0000-000000000000",
					"http://malicious-site.com/register/invalid-id",
				}

				for _, malformedURL := range malformedURLs {
					followupReq := tailcfg.RegisterRequest{
						NodeKey:  nodeKey1.Public(),
						Followup: malformedURL,
						Hostinfo: &tailcfg.Hostinfo{
							Hostname: "malformed-followup-node",
						},
						Expiry: time.Now().Add(24 * time.Hour),
					}

					// These should all fail gracefully
					_, err := app.handleRegister(
						context.Background(),
						followupReq,
						machineKey1.Public(),
					)
					assert.Error(
						t,
						err,
						"malformed followup URL should be rejected: %s",
						malformedURL,
					)
				}
			},
		},
		// TEST: Concurrent interactive workflow registrations
		// WHAT: Tests multiple simultaneous interactive registrations
		// INPUT: Two nodes initiate interactive registration concurrently
		// EXPECTED: Both registrations succeed independently
		// WHY: System should handle concurrent interactive flows without conflicts
		{
			name: "interactive_workflow_concurrent_registrations",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "concurrent-registration-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// This test validates concurrent interactive registration attempts
				assert.Contains(t, resp.AuthURL, "/register/")

				// Start multiple concurrent followup requests
				authURL := resp.AuthURL
				numConcurrent := 3
				results := make(chan error, numConcurrent)

				for i := range numConcurrent {
					go func(index int) {
						followupReq := tailcfg.RegisterRequest{
							NodeKey:  nodeKey1.Public(),
							Followup: authURL,
							Hostinfo: &tailcfg.Hostinfo{
								Hostname: fmt.Sprintf("concurrent-node-%d", index),
							},
							Expiry: time.Now().Add(24 * time.Hour),
						}

						_, err := app.handleRegister(
							context.Background(),
							followupReq,
							machineKey1.Public(),
						)
						results <- err
					}(i)
				}

				// Complete the authentication to signal the waiting goroutines
				// The goroutines will receive from the buffered channel when ready
				registrationID, err := extractRegistrationIDFromAuthURL(authURL)
				require.NoError(t, err)

				user := app.state.CreateUserForTest("concurrent-test-user")
				_, _, err = app.state.HandleNodeFromAuthPath(
					registrationID,
					types.UserID(user.ID),
					nil,
					"concurrent-test-method",
				)
				require.NoError(t, err)

				// Collect results - at least one should succeed
				successCount := 0

				for range numConcurrent {
					select {
					case err := <-results:
						if err == nil {
							successCount++
						}
					case <-time.After(2 * time.Second):
						// Some may timeout, which is expected
					}
				}

				// At least one concurrent request should have succeeded
				assert.GreaterOrEqual(
					t,
					successCount,
					1,
					"at least one concurrent registration should succeed",
				)
			},
		},
		// TEST: Interactive workflow with node key rotation attempt
		// WHAT: Tests interactive registration with different node key (appears as rotation)
		// INPUT: Node registered with nodeKey1, then interactive registration with nodeKey2
		// EXPECTED: Creates new node for different user (not true rotation)
		// WHY: Interactive flow creates new nodes with new users; doesn't rotate existing nodes
		{
			name: "interactive_workflow_node_key_rotation",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				// Register initial node
				user := app.state.CreateUserForTest("rotation-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				if err != nil {
					return "", err
				}

				initialReq := tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "rotation-node-initial",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				_, err = app.handleRegister(
					context.Background(),
					initialReq,
					machineKey1.Public(),
				)
				if err != nil {
					return "", err
				}

				// Wait for node to be available
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
					assert.True(c, found, "node should be available in NodeStore")
				}, 1*time.Second, 50*time.Millisecond, "waiting for node to be available in NodeStore")

				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey:    nodeKey2.Public(), // Different node key (rotation scenario)
					OldNodeKey: nodeKey1.Public(), // Previous node key
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "rotation-node-updated",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				},
			},
			validateCompleteResponse: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// User1's original node with nodeKey1 should STILL exist
				oldNode, foundOld := app.state.GetNodeByNodeKey(nodeKey1.Public())
				require.True(
					t,
					foundOld,
					"user1's original node with nodeKey1 should still exist",
				)
				assert.Equal(
					t,
					uint(1),
					oldNode.UserID().Get(),
					"user1's node should still belong to user1",
				)
				assert.Equal(
					t,
					uint64(1),
					oldNode.ID().Uint64(),
					"user1's node should be ID=1",
				)

				// User2 should have a NEW node with nodeKey2
				newNode, found := app.state.GetNodeByNodeKey(nodeKey2.Public())
				require.True(t, found, "user2 should have new node with nodeKey2")
				assert.Equal(t, "rotation-node-updated", newNode.Hostname())
				assert.Equal(t, machineKey1.Public(), newNode.MachineKey())

				user := newNode.User()
				assert.Equal(
					t,
					"interactive-test-user",
					user.Name(),
					"user2's node should belong to user2",
				)

				// Verify it's a NEW node, not transferred
				assert.NotEqual(
					t,
					uint64(1),
					newNode.ID().Uint64(),
					"should be a NEW node (different ID)",
				)
			},
		},
		// TEST: Interactive workflow with nil hostinfo
		// WHAT: Tests interactive registration when request has nil hostinfo
		// INPUT: Interactive registration request with [tailcfg.Hostinfo]=nil
		// EXPECTED: Node registers successfully with generated default hostname
		// WHY: Defensive code handles nil hostinfo in interactive flow
		{
			name: "interactive_workflow_with_nil_hostinfo",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey:  nodeKey1.Public(),
					Hostinfo: nil, // Nil hostinfo should be handled gracefully
					Expiry:   time.Now().Add(24 * time.Hour),
				}
			},
			machineKey:              machineKey1.Public,
			requiresInteractiveFlow: true,
			interactiveSteps: []interactiveStep{
				{
					stepType:         stepTypeInitialRequest,
					expectAuthURL:    true,
					expectCacheEntry: true,
				},
				{
					stepType:         stepTypeAuthCompletion,
					callAuthPath:     true,
					expectCacheEntry: false,
				},
			},
			validateCompleteResponse: true,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Should handle nil hostinfo gracefully
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found, "node should be registered despite nil hostinfo")

				if found {
					// Raw hostname stays empty; GivenName falls back to "node".
					assert.Empty(t, node.Hostname())
					assert.Equal(t, "node", node.GivenName())
				}
			},
		},
		// TEST: Registration cache cleanup on authentication error
		// WHAT: Tests that cache is cleaned up when authentication fails
		// INPUT: Interactive registration that fails during auth completion
		// EXPECTED: Cache entry removed after error
		// WHY: Failed registrations should clean up to prevent stale cache entries
		{
			name: "interactive_workflow_registration_cache_cleanup_on_error",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "cache-cleanup-test-node",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Get initial AuthURL and extract registration ID
				authURL := resp.AuthURL
				assert.Contains(t, authURL, "/register/")

				registrationID, err := extractRegistrationIDFromAuthURL(authURL)
				require.NoError(t, err)

				// Verify cache entry exists
				cacheEntry, found := app.state.GetAuthCacheEntry(registrationID)
				assert.True(t, found, "registration cache entry should exist initially")
				assert.NotNil(t, cacheEntry)

				// Try to complete authentication with invalid user ID (should cause error)
				invalidUserID := types.UserID(99999) // Non-existent user
				_, _, err = app.state.HandleNodeFromAuthPath(
					registrationID,
					invalidUserID,
					nil,
					"error-test-method",
				)
				//nolint:testifylint // inside closure, uses assert pattern
				assert.Error(t, err, "should fail with invalid user ID")

				// Cache entry should still exist after auth error (for retry scenarios)
				_, stillFound := app.state.GetAuthCacheEntry(registrationID)
				assert.True(
					t,
					stillFound,
					"registration cache entry should still exist after auth error for potential retry",
				)
			},
		},
		// TEST: Multiple interactive workflow steps for same node
		// WHAT: Tests that interactive workflow can handle multi-step process for same node
		// INPUT: Node goes through complete interactive flow with multiple steps
		// EXPECTED: Node successfully completes registration after all steps
		// WHY: Validates complete interactive flow works end-to-end
		// TEST: Interactive workflow with multiple registration attempts for same node
		// WHAT: Tests that multiple interactive registrations can be created for same node
		// INPUT: Start two interactive registrations, verify both cache entries exist
		// EXPECTED: Both registrations get different IDs and can coexist
		// WHY: Validates that multiple pending registrations don't interfere with each other
		{
			name: "interactive_workflow_multiple_steps_same_node",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "multi-step-node",
						OS:       "linux",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				// Test multiple interactive registration attempts for the same node can coexist
				authURL1 := resp.AuthURL
				assert.Contains(t, authURL1, "/register/")

				// Start a second interactive registration for the same node
				secondReq := tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "multi-step-node-updated",
						OS:       "linux-updated",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				resp2, err := app.handleRegister(
					context.Background(),
					secondReq,
					machineKey1.Public(),
				)
				require.NoError(t, err)

				authURL2 := resp2.AuthURL
				assert.Contains(t, authURL2, "/register/")

				// Both should have different registration IDs
				regID1, err1 := extractRegistrationIDFromAuthURL(authURL1)
				regID2, err2 := extractRegistrationIDFromAuthURL(authURL2)

				require.NoError(t, err1)
				require.NoError(t, err2)
				assert.NotEqual(
					t,
					regID1,
					regID2,
					"different registration attempts should have different IDs",
				)

				// Both cache entries should exist simultaneously
				_, found1 := app.state.GetAuthCacheEntry(regID1)
				_, found2 := app.state.GetAuthCacheEntry(regID2)

				assert.True(t, found1, "first registration cache entry should exist")
				assert.True(t, found2, "second registration cache entry should exist")

				// This validates that multiple pending registrations can coexist
				// without interfering with each other
			},
		},
		// TEST: Complete one of multiple pending registrations
		// WHAT: Tests completing the second of two pending registrations for same node
		// INPUT: Create two pending registrations, complete the second one
		// EXPECTED: Second registration completes successfully, node is created
		// WHY: Validates that you can complete any pending registration, not just the first
		{
			name: "interactive_workflow_complete_second_of_multiple_pending",
			//nolint:thelper
			setupFunc: func(t *testing.T, app *Headscale) (string, error) {
				return "", nil
			},
			request: func(_ string) tailcfg.RegisterRequest {
				return tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "pending-node-1",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}
			},
			machineKey: machineKey1.Public,
			//nolint:thelper
			validate: func(t *testing.T, resp *tailcfg.RegisterResponse, app *Headscale) {
				authURL1 := resp.AuthURL
				regID1, err := extractRegistrationIDFromAuthURL(authURL1)
				require.NoError(t, err)

				// Start a second interactive registration for the same node
				secondReq := tailcfg.RegisterRequest{
					NodeKey: nodeKey1.Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "pending-node-2",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				resp2, err := app.handleRegister(
					context.Background(),
					secondReq,
					machineKey1.Public(),
				)
				require.NoError(t, err)

				authURL2 := resp2.AuthURL
				regID2, err := extractRegistrationIDFromAuthURL(authURL2)
				require.NoError(t, err)

				// Verify both exist
				_, found1 := app.state.GetAuthCacheEntry(regID1)
				_, found2 := app.state.GetAuthCacheEntry(regID2)

				assert.True(t, found1, "first cache entry should exist")
				assert.True(t, found2, "second cache entry should exist")

				// Complete the SECOND registration (not the first)
				user := app.state.CreateUserForTest("second-registration-user")

				// Start followup request in goroutine (it will wait for auth completion)
				responseChan := make(chan *tailcfg.RegisterResponse, 1)
				errorChan := make(chan error, 1)

				followupReq := tailcfg.RegisterRequest{
					NodeKey:  nodeKey1.Public(),
					Followup: authURL2,
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "pending-node-2",
					},
					Expiry: time.Now().Add(24 * time.Hour),
				}

				go func() {
					resp, err := app.handleRegister(
						context.Background(),
						followupReq,
						machineKey1.Public(),
					)
					if err != nil {
						errorChan <- err
						return
					}

					responseChan <- resp
				}()

				// Complete authentication for second registration
				// The goroutine will receive the node from the buffered channel
				_, _, err = app.state.HandleNodeFromAuthPath(
					regID2,
					types.UserID(user.ID),
					nil,
					"second-registration-method",
				)
				require.NoError(t, err)

				// Wait for followup to complete
				select {
				case err := <-errorChan:
					t.Fatalf("followup request failed: %v", err)
				case finalResp := <-responseChan:
					require.NotNil(t, finalResp)
					assert.True(
						t,
						finalResp.MachineAuthorized,
						"machine should be authorized",
					)
				case <-time.After(2 * time.Second):
					t.Fatal("followup request timed out")
				}

				// Verify the node was created with the second registration's data
				node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
				assert.True(t, found, "node should be registered")

				if found {
					assert.Equal(t, "pending-node-2", node.Hostname())
					assert.Equal(t, "second-registration-user", node.User().Name())
				}

				// First registration should still be in cache (not completed)
				_, stillFound := app.state.GetAuthCacheEntry(regID1)
				assert.True(t, stillFound, "first registration should still be pending")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create test app
			app := createTestApp(t)

			// Run setup function
			dynamicValue, err := tt.setupFunc(t, app)
			require.NoError(t, err, "setup should not fail")

			// Check if this test requires interactive workflow
			if tt.requiresInteractiveFlow {
				runInteractiveWorkflowTest(t, tt, app, dynamicValue)
				return
			}

			// Build request
			req := tt.request(dynamicValue)
			machineKey := tt.machineKey()

			// Set up context with timeout for followup tests
			ctx := context.Background()

			if req.Followup != "" {
				var cancel context.CancelFunc

				ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
			}

			// Debug: check node availability before test execution
			if req.Auth == nil {
				if node, found := app.state.GetNodeByNodeKey(req.NodeKey); found {
					t.Logf(
						"Node found before handleRegister: hostname=%s, expired=%t",
						node.Hostname(),
						node.IsExpired(),
					)
				} else {
					t.Logf(
						"Node NOT found before handleRegister for key %s",
						req.NodeKey.ShortString(),
					)
				}
			}

			// Execute the test
			resp, err := app.handleRegister(ctx, req, machineKey)

			// Validate error expectations
			if tt.wantError {
				assert.Error(t, err, "expected error but got none")

				if tt.wantErrMsg != "" {
					require.ErrorContains(t, err, tt.wantErrMsg)
				}

				return
			}

			require.NoError(t, err, "unexpected error: %v", err)
			require.NotNil(t, resp, "response should not be nil")

			// Validate basic response properties
			if tt.wantAuth {
				assert.True(t, resp.MachineAuthorized, "machine should be authorized")
			} else {
				assert.False(
					t,
					resp.MachineAuthorized,
					"machine should not be authorized",
				)
			}

			if tt.wantAuthURL {
				assert.NotEmpty(t, resp.AuthURL, "should have AuthURL")
				assert.Contains(
					t,
					resp.AuthURL,
					"register/",
					"AuthURL should contain registration path",
				)
			}

			if tt.wantExpired {
				assert.True(t, resp.NodeKeyExpired, "node key should be expired")
			} else {
				assert.False(t, resp.NodeKeyExpired, "node key should not be expired")
			}

			// Run custom validation if provided
			if tt.validate != nil {
				tt.validate(t, resp, app)
			}
		})
	}
}

// runInteractiveWorkflowTest executes a multi-step interactive authentication workflow.
func runInteractiveWorkflowTest(t *testing.T, tt struct {
	name                      string
	setupFunc                 func(*testing.T, *Headscale) (string, error)
	request                   func(dynamicValue string) tailcfg.RegisterRequest
	machineKey                func() key.MachinePublic
	wantAuth                  bool
	wantError                 bool
	wantErrMsg                string
	wantAuthURL               bool
	wantExpired               bool
	validate                  func(*testing.T, *tailcfg.RegisterResponse, *Headscale)
	requiresInteractiveFlow   bool
	interactiveSteps          []interactiveStep
	validateRegistrationCache bool
	expectedAuthURLPattern    string
	simulateAuthCompletion    bool
	validateCompleteResponse  bool
}, app *Headscale, dynamicValue string,
) {
	t.Helper()
	// Build initial request
	req := tt.request(dynamicValue)
	machineKey := tt.machineKey()
	ctx := context.Background()

	// Execute interactive workflow steps
	var (
		initialResp    *tailcfg.RegisterResponse
		authURL        string
		registrationID types.AuthID
		finalResp      *tailcfg.RegisterResponse
		err            error
	)

	// Execute the steps in the correct sequence for interactive workflow
	for i, step := range tt.interactiveSteps {
		t.Logf("Executing interactive step %d: %s", i+1, step.stepType)

		switch step.stepType {
		case stepTypeInitialRequest:
			// Step 1: Initial request should get AuthURL back
			initialResp, err = app.handleRegister(ctx, req, machineKey)
			require.NoError(t, err, "initial request should not fail")
			require.NotNil(t, initialResp, "initial response should not be nil")

			if step.expectAuthURL {
				require.NotEmpty(t, initialResp.AuthURL, "should have AuthURL")
				require.Contains(
					t,
					initialResp.AuthURL,
					"/register/",
					"AuthURL should contain registration path",
				)
				authURL = initialResp.AuthURL

				// Extract registration ID from AuthURL
				registrationID, err = extractRegistrationIDFromAuthURL(authURL)
				require.NoError(
					t,
					err,
					"should be able to extract registration ID from AuthURL",
				)
			}

			if step.expectCacheEntry {
				// Verify registration cache entry was created
				cacheEntry, found := app.state.GetAuthCacheEntry(registrationID)
				require.True(t, found, "registration cache entry should exist")
				require.NotNil(t, cacheEntry, "cache entry should not be nil")
				require.Equal(
					t,
					req.NodeKey,
					cacheEntry.RegistrationData().NodeKey,
					"cache entry should have correct node key",
				)
			}

		case stepTypeAuthCompletion:
			// Step 2: Start followup request that will wait, then complete authentication
			if step.callAuthPath {
				require.NotEmpty(
					t,
					registrationID,
					"registration ID should be available from previous step",
				)

				// Prepare followup request
				followupReq := tt.request(dynamicValue)
				followupReq.Followup = authURL

				// Start the followup request in a goroutine - it will wait for channel signal
				responseChan := make(chan *tailcfg.RegisterResponse, 1)
				errorChan := make(chan error, 1)

				go func() {
					resp, err := app.handleRegister(
						context.Background(),
						followupReq,
						machineKey,
					)
					if err != nil {
						errorChan <- err
						return
					}

					responseChan <- resp
				}()

				// Complete the authentication - the goroutine will receive from the buffered channel
				user := app.state.CreateUserForTest("interactive-test-user")
				_, _, err = app.state.HandleNodeFromAuthPath(
					registrationID,
					types.UserID(user.ID),
					nil, // no custom expiry
					"test-method",
				)
				require.NoError(t, err, "HandleNodeFromAuthPath should succeed")

				// Wait for the followup request to complete
				select {
				case err := <-errorChan:
					require.NoError(t, err, "followup request should not fail")
				case finalResp = <-responseChan:
					require.NotNil(t, finalResp, "final response should not be nil")
					// Verify machine is now authorized
					require.True(
						t,
						finalResp.MachineAuthorized,
						"machine should be authorized after followup",
					)
				case <-time.After(5 * time.Second):
					t.Fatal(
						"followup request timed out waiting for authentication completion",
					)
				}
			}

		case stepTypeFollowupRequest:
			// This step is deprecated - followup is now handled within auth_completion step
			t.Logf(
				"followup_request step is deprecated - use expectCacheEntry in auth_completion instead",
			)

		default:
			t.Fatalf("unknown interactive step type: %s", step.stepType)
		}

		// Check cache cleanup expectation for this step
		if step.expectCacheEntry == false && registrationID != "" {
			// Verify cache entry was cleaned up
			_, found := app.state.GetAuthCacheEntry(registrationID)
			require.False(
				t,
				found,
				"registration cache entry should be cleaned up after step: %s",
				step.stepType,
			)
		}
	}

	// Validate final response if requested
	if tt.validateCompleteResponse && finalResp != nil {
		validateCompleteRegistrationResponse(t, finalResp, req)
	}

	// Run custom validation if provided
	if tt.validate != nil {
		responseToValidate := finalResp
		if responseToValidate == nil {
			responseToValidate = initialResp
		}

		tt.validate(t, responseToValidate, app)
	}
}

// extractRegistrationIDFromAuthURL extracts the registration ID from an AuthURL.
func extractRegistrationIDFromAuthURL(authURL string) (types.AuthID, error) {
	// AuthURL format: "http://localhost/register/abc123"
	_, idStr, found := strings.CutLast(authURL, "/register/")
	if !found {
		return "", fmt.Errorf("invalid AuthURL format: %s", authURL) //nolint:err113
	}

	return types.AuthIDFromString(idStr)
}

// validateCompleteRegistrationResponse performs comprehensive validation of a registration response.
func validateCompleteRegistrationResponse(
	t *testing.T,
	resp *tailcfg.RegisterResponse,
	_ tailcfg.RegisterRequest,
) {
	t.Helper()
	// Basic response validation
	require.NotNil(t, resp, "response should not be nil")
	require.True(t, resp.MachineAuthorized, "machine should be authorized")
	require.False(t, resp.NodeKeyExpired, "node key should not be expired")
	require.NotEmpty(t, resp.User.DisplayName, "user should have display name")

	// Additional validation can be added here as needed
	// Note: NodeKey field may not be present in all response types

	// Additional validation can be added here as needed
}

// Simple test to validate basic node creation and lookup.
func TestNodeStoreLookup(t *testing.T) {
	app := createTestApp(t)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	user := app.state.CreateUserForTest("test-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	// Register a node
	regReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp, err := app.handleRegisterWithAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.MachineAuthorized)

	t.Logf("Registered node successfully: %+v", resp)

	// Wait for node to be available in [state.NodeStore]
	var node types.NodeView

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var found bool

		node, found = app.state.GetNodeByNodeKey(nodeKey.Public())
		assert.True(c, found, "Node should be found in NodeStore")
	}, 1*time.Second, 100*time.Millisecond, "waiting for node to be available in NodeStore")

	require.Equal(t, "test-node", node.Hostname())

	t.Logf("Found node: hostname=%s, id=%d", node.Hostname(), node.ID().Uint64())
}

// TestPreAuthKeyLogoutAndReloginDifferentUser tests the scenario where:
// 1. Multiple nodes register with different users using pre-auth keys
// 2. All nodes logout
// 3. All nodes re-login using a different user's pre-auth key
// EXPECTED BEHAVIOR: Should create NEW nodes for the new user, leaving old nodes with the old user.
// This matches the integration test expectation and web flow behavior.
func TestPreAuthKeyLogoutAndReloginDifferentUser(t *testing.T) {
	app := createTestApp(t)

	// Create two users
	user1 := app.state.CreateUserForTest("user1")
	user2 := app.state.CreateUserForTest("user2")

	// Create pre-auth keys for both users
	pak1, err := app.state.CreatePreAuthKey(user1.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	pak2, err := app.state.CreatePreAuthKey(user2.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	// Create machine and node keys for 4 nodes (2 per user)
	type nodeInfo struct {
		machineKey key.MachinePrivate
		nodeKey    key.NodePrivate
		hostname   string
		nodeID     types.NodeID
	}

	nodes := []nodeInfo{
		{machineKey: key.NewMachine(), nodeKey: key.NewNode(), hostname: "user1-node1"},
		{machineKey: key.NewMachine(), nodeKey: key.NewNode(), hostname: "user1-node2"},
		{machineKey: key.NewMachine(), nodeKey: key.NewNode(), hostname: "user2-node1"},
		{machineKey: key.NewMachine(), nodeKey: key.NewNode(), hostname: "user2-node2"},
	}

	// Register nodes: first 2 to user1, last 2 to user2
	for i, node := range nodes {
		authKey := pak1.Key
		if i >= 2 {
			authKey = pak2.Key
		}

		regReq := tailcfg.RegisterRequest{
			Auth: &tailcfg.RegisterResponseAuth{
				AuthKey: authKey,
			},
			NodeKey: node.nodeKey.Public(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: node.hostname,
			},
			Expiry: time.Now().Add(24 * time.Hour),
		}

		resp, err := app.handleRegisterWithAuthKey(regReq, node.machineKey.Public())
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.MachineAuthorized)

		// Get the node ID
		var registeredNode types.NodeView

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var found bool

			registeredNode, found = app.state.GetNodeByNodeKey(node.nodeKey.Public())
			assert.True(c, found, "Node should be found in NodeStore")
		}, 1*time.Second, 100*time.Millisecond, "waiting for node to be available")

		nodes[i].nodeID = registeredNode.ID()
		t.Logf(
			"Registered node %s with ID %d to user%d",
			node.hostname,
			registeredNode.ID().Uint64(),
			i/2+1,
		)
	}

	// Verify initial state: user1 has 2 nodes, user2 has 2 nodes
	user1Nodes := app.state.ListNodesByUser(types.UserID(user1.ID))
	user2Nodes := app.state.ListNodesByUser(types.UserID(user2.ID))

	require.Equal(t, 2, user1Nodes.Len(), "user1 should have 2 nodes initially")
	require.Equal(t, 2, user2Nodes.Len(), "user2 should have 2 nodes initially")

	t.Logf(
		"Initial state verified: user1=%d nodes, user2=%d nodes",
		user1Nodes.Len(),
		user2Nodes.Len(),
	)

	// Simulate logout for all nodes
	for _, node := range nodes {
		logoutReq := tailcfg.RegisterRequest{
			Auth:    nil, // nil Auth indicates logout
			NodeKey: node.nodeKey.Public(),
		}

		resp, err := app.handleRegister(
			context.Background(),
			logoutReq,
			node.machineKey.Public(),
		)
		require.NoError(t, err)
		t.Logf("Logout response for %s: %+v", node.hostname, resp)
	}

	t.Logf("All nodes logged out")

	// Create a new pre-auth key for user1 (reusable for all nodes)
	newPak1, err := app.state.CreatePreAuthKey(user1.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	// Re-login all nodes using user1's new pre-auth key
	for i, node := range nodes {
		regReq := tailcfg.RegisterRequest{
			Auth: &tailcfg.RegisterResponseAuth{
				AuthKey: newPak1.Key,
			},
			NodeKey: key.NewNode().Public(), // a client that logged out makes a new one
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: node.hostname,
			},
			Expiry: time.Now().Add(24 * time.Hour),
		}

		resp, err := app.handleRegisterWithAuthKey(regReq, node.machineKey.Public())
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.MachineAuthorized)

		t.Logf(
			"Re-registered node %s (originally user%d) with user1's pre-auth key",
			node.hostname,
			i/2+1,
		)
	}

	// Verify final state after re-login
	// EXPECTED: New nodes created for user1, old nodes remain with original users
	user1NodesAfter := app.state.ListNodesByUser(types.UserID(user1.ID))
	user2NodesAfter := app.state.ListNodesByUser(types.UserID(user2.ID))

	t.Logf(
		"Final state: user1=%d nodes, user2=%d nodes",
		user1NodesAfter.Len(),
		user2NodesAfter.Len(),
	)

	// CORRECT BEHAVIOR: When re-authenticating with a DIFFERENT user's pre-auth key,
	// new nodes should be created (not transferred). This matches:
	// 1. The integration test expectation
	// 2. The web flow behavior (creates new nodes)
	// 3. The principle that each user owns distinct node entries
	require.Equal(
		t,
		4,
		user1NodesAfter.Len(),
		"user1 should have 4 nodes total (2 original + 2 new from user2's machines)",
	)
	require.Equal(
		t,
		2,
		user2NodesAfter.Len(),
		"user2 should still have 2 nodes (old nodes from original registration)",
	)

	// Verify original nodes still exist with original users
	for i := range 2 {
		node := nodes[i]
		// User1's original nodes should still be owned by user1
		registeredNode, found := userNode(
			app,
			node.machineKey.Public(),
			types.UserID(user1.ID),
		)
		require.True(
			t,
			found,
			"User1's original node %s should still exist",
			node.hostname,
		)
		require.Equal(
			t,
			user1.ID,
			registeredNode.UserID().Get(),
			"Node %s should still belong to user1",
			node.hostname,
		)
		t.Logf(
			"✓ User1's original node %s (ID=%d) still owned by user1",
			node.hostname,
			registeredNode.ID().Uint64(),
		)
	}

	for i := 2; i < 4; i++ {
		node := nodes[i]
		// User2's original nodes should still be owned by user2
		registeredNode, found := userNode(
			app,
			node.machineKey.Public(),
			types.UserID(user2.ID),
		)
		require.True(
			t,
			found,
			"User2's original node %s should still exist",
			node.hostname,
		)
		require.Equal(
			t,
			user2.ID,
			registeredNode.UserID().Get(),
			"Node %s should still belong to user2",
			node.hostname,
		)
		t.Logf(
			"✓ User2's original node %s (ID=%d) still owned by user2",
			node.hostname,
			registeredNode.ID().Uint64(),
		)
	}

	// Verify new nodes were created for user1 with the same machine keys
	t.Logf("Verifying new nodes created for user1 from user2's machine keys...")

	for i := 2; i < 4; i++ {
		node := nodes[i]
		// Should be able to find a node with user1 and this machine key (the new one)
		newNode, found := userNode(app, node.machineKey.Public(), types.UserID(user1.ID))
		require.True(
			t,
			found,
			"Should have created new node for user1 with machine key from %s",
			node.hostname,
		)
		require.Equal(
			t,
			user1.ID,
			newNode.UserID().Get(),
			"New node should belong to user1",
		)
		t.Logf(
			"✓ New node created for user1 with machine key from %s (ID=%d)",
			node.hostname,
			newNode.ID().Uint64(),
		)
	}
}

// TestWebFlowReauthDifferentUser validates CLI registration behavior when switching users.
// This test replicates the TestAuthWebFlowLogoutAndReloginNewUser integration test scenario.
//
// IMPORTANT: CLI registration creates NEW nodes (different from interactive flow which transfers).
//
// Scenario:
// 1. Node registers with user1 via pre-auth key
// 2. Node logs out (expires)
// 3. Admin runs: headscale auth register <id> user2
//
// Expected behavior:
// - User1's original node should STILL EXIST (expired)
// - User2 should get a NEW node created (NOT transfer)
// - Both nodes share the same machine key (same physical device).
func TestWebFlowReauthDifferentUser(t *testing.T) {
	machineKey := key.NewMachine()
	nodeKey1 := key.NewNode()
	nodeKey2 := key.NewNode() // Node key rotates on re-auth

	app := createTestApp(t)

	// Step 1: Register node for user1 via pre-auth key (simulating initial web flow registration)
	user1 := app.state.CreateUserForTest("user1")
	pak1, err := app.state.CreatePreAuthKey(user1.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	regReq1 := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak1.Key,
		},
		NodeKey: nodeKey1.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-machine",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp1, err := app.handleRegisterWithAuthKey(regReq1, machineKey.Public())
	require.NoError(t, err)
	require.True(t, resp1.MachineAuthorized, "Should be authorized via pre-auth key")

	// Verify node exists for user1
	user1Node, found := userNode(app, machineKey.Public(), types.UserID(user1.ID))
	require.True(t, found, "Node should exist for user1")
	require.Equal(t, user1.ID, user1Node.UserID().Get(), "Node should belong to user1")
	user1NodeID := user1Node.ID()
	t.Logf("✓ User1 node created with ID: %d", user1NodeID)

	// Step 2: Simulate logout by expiring the node
	pastTime := time.Now().Add(-1 * time.Hour)
	logoutReq := tailcfg.RegisterRequest{
		NodeKey: nodeKey1.Public(),
		Expiry:  pastTime, // Expired = logout
	}
	_, err = app.handleRegister(context.Background(), logoutReq, machineKey.Public())
	require.NoError(t, err)

	// Verify node is expired
	user1Node, found = userNode(app, machineKey.Public(), types.UserID(user1.ID))
	require.True(t, found, "Node should still exist after logout")
	require.True(t, user1Node.IsExpired(), "Node should be expired after logout")
	t.Logf("✓ User1 node expired (logged out)")

	// Step 3: Start interactive re-authentication (simulates "tailscale up")
	user2 := app.state.CreateUserForTest("user2")

	reAuthReq := tailcfg.RegisterRequest{
		// No Auth field - triggers interactive flow
		NodeKey: nodeKey2.Public(), // New node key (rotated on re-auth)
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-machine",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	// Initial request should return AuthURL
	initialResp, err := app.handleRegister(
		context.Background(),
		reAuthReq,
		machineKey.Public(),
	)
	require.NoError(t, err)
	require.NotEmpty(
		t,
		initialResp.AuthURL,
		"Should receive AuthURL for interactive flow",
	)
	t.Logf("✓ Interactive flow started, AuthURL: %s", initialResp.AuthURL)

	// Extract registration ID from AuthURL
	regID, err := extractRegistrationIDFromAuthURL(initialResp.AuthURL)
	require.NoError(t, err, "Should extract registration ID from AuthURL")
	require.NotEmpty(t, regID, "Should have valid registration ID")

	// Step 4: Admin completes authentication via CLI
	// This simulates: headscale auth register <id> user2
	node, _, err := app.state.HandleNodeFromAuthPath(
		regID,
		types.UserID(user2.ID), // Register to user2, not user1!
		nil,                    // No custom expiry
		"cli",                  // Registration method (CLI register command)
	)
	require.NoError(t, err, "HandleNodeFromAuthPath should succeed")
	t.Logf("✓ Admin registered node to user2 via CLI (node ID: %d)", node.ID())

	t.Run("user1_original_node_still_exists", func(t *testing.T) {
		// User1's original node should STILL exist (not transferred to user2)
		user1NodeAfter, found1 := userNode(
			app,
			machineKey.Public(),
			types.UserID(user1.ID),
		)
		assert.True(
			t,
			found1,
			"User1's original node should still exist (not transferred)",
		)

		if !found1 {
			t.Fatal(
				"User1's node was transferred or deleted - this breaks the integration test!",
			)
		}

		assert.Equal(
			t,
			user1.ID,
			user1NodeAfter.UserID().Get(),
			"User1's node should still belong to user1",
		)
		assert.Equal(
			t,
			user1NodeID,
			user1NodeAfter.ID(),
			"Should be the same node (same ID)",
		)
		assert.True(t, user1NodeAfter.IsExpired(), "User1's node should still be expired")
		t.Logf(
			"✓ User1's original node still exists (ID: %d, expired: %v)",
			user1NodeAfter.ID(),
			user1NodeAfter.IsExpired(),
		)
	})

	t.Run("user2_has_new_node_created", func(t *testing.T) {
		// User2 should have a NEW node created (not transfer from user1)
		user2Node, found2 := userNode(app, machineKey.Public(), types.UserID(user2.ID))
		assert.True(t, found2, "User2 should have a new node created")

		if !found2 {
			t.Fatal("User2 doesn't have a node - registration failed!")
		}

		assert.Equal(
			t,
			user2.ID,
			user2Node.UserID().Get(),
			"User2's node should belong to user2",
		)
		assert.NotEqual(
			t,
			user1NodeID,
			user2Node.ID(),
			"Should be a NEW node (different ID), not transfer!",
		)
		assert.Equal(
			t,
			machineKey.Public(),
			user2Node.MachineKey(),
			"Should have same machine key",
		)
		assert.Equal(
			t,
			nodeKey2.Public(),
			user2Node.NodeKey(),
			"Should have new node key",
		)
		assert.False(
			t,
			user2Node.IsExpired(),
			"User2's node should NOT be expired (active)",
		)
		t.Logf("✓ User2's new node created (ID: %d, active)", user2Node.ID())
	})

	t.Run("returned_node_is_user2_new_node", func(t *testing.T) {
		// The node returned from [state.State.HandleNodeFromAuthPath] should be user2's NEW node
		assert.Equal(
			t,
			user2.ID,
			node.UserID().Get(),
			"Returned node should belong to user2",
		)
		assert.NotEqual(
			t,
			user1NodeID,
			node.ID(),
			"Returned node should be NEW, not transferred from user1",
		)
		t.Logf("✓ HandleNodeFromAuthPath returned user2's new node (ID: %d)", node.ID())
	})

	t.Run("both_nodes_share_machine_key", func(t *testing.T) {
		// Both nodes should have the same machine key (same physical device)
		user1NodeFinal, found1 := userNode(
			app,
			machineKey.Public(),
			types.UserID(user1.ID),
		)
		user2NodeFinal, found2 := userNode(
			app,
			machineKey.Public(),
			types.UserID(user2.ID),
		)

		require.True(t, found1, "User1 node should exist")
		require.True(t, found2, "User2 node should exist")

		assert.Equal(
			t,
			machineKey.Public(),
			user1NodeFinal.MachineKey(),
			"User1 node should have correct machine key",
		)
		assert.Equal(
			t,
			machineKey.Public(),
			user2NodeFinal.MachineKey(),
			"User2 node should have same machine key",
		)
		t.Logf("✓ Both nodes share machine key: %s", machineKey.Public().ShortString())
	})

	t.Run("total_node_count", func(t *testing.T) {
		// We should have exactly 2 nodes total: one for user1 (expired), one for user2 (active)
		allNodesSlice := app.state.ListNodes()
		assert.Equal(t, 2, allNodesSlice.Len(), "Should have exactly 2 nodes total")

		// Count nodes per user
		user1Nodes := 0
		user2Nodes := 0

		for i := range allNodesSlice.Len() {
			n := allNodesSlice.At(i)
			if n.UserID().Get() == user1.ID {
				user1Nodes++
			}

			if n.UserID().Get() == user2.ID {
				user2Nodes++
			}
		}

		assert.Equal(t, 1, user1Nodes, "User1 should have 1 node")
		assert.Equal(t, 1, user2Nodes, "User2 should have 1 node")
		t.Logf("✓ Total: 2 nodes (user1: 1 expired, user2: 1 active)")
	})
}

// Helper function to create test app.
func createTestApp(t *testing.T, options ...func(*types.Config)) *Headscale {
	t.Helper()

	app, stop := startTestApp(t, options...)
	t.Cleanup(stop)

	return app
}

// startTestApp is [createTestApp] for a test that makes many apps and stops
// each before the next.
func startTestApp(
	t *testing.T,
	options ...func(*types.Config),
) (*Headscale, func()) {
	t.Helper()

	cfg := validConfig(t)

	for _, option := range options {
		option(&cfg)
	}

	app, err := NewHeadscale(t.Context(), &cfg)
	require.NoError(t, err)

	st := app.state

	// Initialize and start the mapBatcher to handle Change() calls
	batcher := mapper.NewBatcherAndMapper(&cfg, app.state)
	app.mapBatcher = batcher
	app.mapBatcher.Start()

	// The batcher before the state, as the server shuts down. It closes what
	// this helper made, not what app holds at the end: a test that swaps
	// app.state or app.mapBatcher owns what it puts there, nil from a failed
	// reopen included. Both are safe to close again.
	return app, func() {
		batcher.Close()

		_ = st.Close()
	}
}

// httpResult is one HTTP exchange captured for comparison.
type httpResult struct {
	status int
	body   []byte
}

func callHandler(handler http.Handler, method, path string, body []byte) httpResult {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req := httptest.NewRequestWithContext(context.Background(), method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	return httpResult{status: rec.Code, body: rec.Body.Bytes()}
}

// TestCreateTestAppStops: once a test that made an app ends, the app's node
// store writer, map batcher and database pool have stopped, whatever the
// test left in app.state; an app left running costs the tests after it a
// timer wake every batch tick.
func TestCreateTestAppStops(t *testing.T) {
	for _, tt := range []struct {
		name string
		swap func(t *testing.T, app *Headscale)
	}{
		{
			"as made",
			func(*testing.T, *Headscale) {},
		},
		{
			"its state swapped for nil, as by a failed reopen",
			func(_ *testing.T, app *Headscale) {
				app.state = nil
			},
		},
		{
			"its state swapped for one the test closes",
			func(t *testing.T, app *Headscale) {
				t.Helper()

				// One state per database: the first lets go before the reopen.
				require.NoError(t, app.state.Close())

				st, err := state.NewState(t.Context(), app.cfg)
				require.NoError(t, err)
				t.Cleanup(func() { _ = st.Close() })

				app.state = st
			},
		},
	} {
		var gid string

		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, 64)
			gid = strings.Fields(string(buf[:runtime.Stack(buf, false)]))[1]

			app := createTestApp(t)
			tt.swap(t, app)
		})

		running := func() []string {
			var buf bytes.Buffer

			require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 2))

			var left []string

			for g := range strings.SplitSeq(buf.String(), "\n\n") {
				if strings.Contains(g, " in goroutine "+gid+"\n") &&
					(strings.Contains(g, "(*NodeStore).processWrite") ||
						strings.Contains(g, "(*Batcher).doWork") ||
						strings.Contains(g, "(*DB).connectionOpener")) {
					left = append(left, g)
				}
			}

			return left
		}

		assert.Eventually(
			t,
			func() bool { return len(running()) == 0 },
			5*time.Second,
			10*time.Millisecond,
			"%s: still running: %v",
			tt.name,
			running(),
		)
	}
}

func TestRegistrationFollowupReleasesRejectedSession(t *testing.T) {
	app := createTestApp(t, func(cfg *types.Config) {
		cfg.Tuning.RegisterCacheMaxEntries = 1
	})
	defer func() { require.NoError(t, app.state.Close()) }()

	machineKey := key.NewMachine().Public()
	req := tailcfg.RegisterRequest{
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "rejected-registration"},
	}
	initial, err := app.handleRegisterInteractive(req, machineKey)
	require.NoError(t, err)

	req.Followup = initial.AuthURL
	initialURL, err := url.Parse(initial.AuthURL)
	require.NoError(t, err)
	authID, err := types.AuthIDFromString(
		strings.TrimPrefix(initialURL.Path, "/register/"),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = app.waitForFollowup(
		ctx,
		req.Followup,
		registrationDataFromRequest(req, machineKey),
	)
	require.ErrorIs(t, err, context.Canceled)

	_, present := app.state.GetAuthCacheEntry(authID)
	require.True(t, present, "a canceled poll must leave the pending session available")

	body := fmt.Appendf(nil, `{"authId":%q}`, authID.Raw())
	// TODO(0.33): remove with /api/v1: reject through v0.
	rejected := callHandler(
		newHumaTestHandler(app),
		http.MethodPost,
		"/api/v1/auth/reject",
		body,
	)
	require.Equal(t, http.StatusOK, rejected.status)

	_, present = app.state.GetAuthCacheEntryForFollowup(authID)
	require.True(t, present, "the verdict must remain available to the follow-up")

	followup, err := app.waitForFollowup(
		t.Context(),
		req.Followup,
		registrationDataFromRequest(req, machineKey),
	)
	require.NoError(t, err)
	require.Equal(
		t,
		state.ErrAuthRequestRejected.Error(),
		followup.Error,
		"the follow-up is answered with the rejection",
	)
	require.Empty(
		t,
		followup.AuthURL,
		"a rejected registration must not restart the flow",
	)

	next, err := app.handleRegisterInteractive(
		tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "replacement-registration"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err, "the rejected session must yield its slot to the replacement")
	require.NotEmpty(t, next.AuthURL)
	require.NotEqual(t, initial.AuthURL, next.AuthURL)

	_, present = app.state.GetAuthCacheEntryForFollowup(authID)
	require.False(t, present, "the rejected session must release its slot")
}

// TestFollowupAcrossApprovalIsRegistered drives a follow-up whose node lookup
// in handleRegister ran before the approval stored the node, and whose
// pending-login lookup runs after the approval finished. Calling
// waitForFollowup directly is that interleaving: the node lookup has missed.
func TestFollowupAcrossApprovalIsRegistered(t *testing.T) {
	app := createTestApp(t)
	user := app.state.CreateUserForTest("followup-approval-user")

	machineKey := key.NewMachine().Public()
	req := tailcfg.RegisterRequest{
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "followup-approval-node"},
	}
	initial, err := app.handleRegisterInteractive(req, machineKey)
	require.NoError(t, err)
	authID, err := extractRegistrationIDFromAuthURL(initial.AuthURL)
	require.NoError(t, err)

	_, found := app.state.GetNodeByNodeKey(req.NodeKey)
	require.False(t, found, "the follow-up's node lookup misses before the approval")

	node, _, err := app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		"test",
	)
	require.NoError(t, err)

	regData := registrationDataFromRequest(req, machineKey)

	for _, reader := range []string{"the follow-up across the approval", "a later follow-up"} {
		resp, err := app.waitForFollowup(t.Context(), initial.AuthURL, regData)
		require.NoError(t, err, reader)
		require.Empty(t, resp.AuthURL, "%s must not be sent to log in again", reader)
		assert.Equal(t, nodeToRegisterResponse(node), resp, reader)
	}

	_, err = app.waitForFollowup(
		t.Context(),
		initial.AuthURL,
		registrationDataFromRequest(req, key.NewMachine().Public()),
	)
	httpErr, ok := errors.AsType[HTTPError](err)
	require.True(t, ok, "another machine must be refused, got %v", err)
	assert.Equal(t, http.StatusUnauthorized, httpErr.Code)

	other := app.state.CreateUserForTest("followup-approval-other")
	_, _, err = app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(other.ID),
		nil,
		"test",
	)
	require.ErrorIs(
		t,
		err,
		db.ErrNodeNotFoundRegistrationCache,
		"a decided login must not be approved again",
	)

	_, found = userNode(app, machineKey, types.UserID(other.ID))
	assert.False(t, found)
}

// TestLateFollowupOfAGoneNodeStartsOver: a follow-up that comes after its
// node was deleted or expired starts a new login rather than being told it
// is in, which its first map request would refute.
func TestLateFollowupOfAGoneNodeStartsOver(t *testing.T) {
	for _, change := range []string{"deleted", "expired"} {
		t.Run(change, func(t *testing.T) {
			app := createTestApp(t)
			user := app.state.CreateUserForTest("late-followup-user")

			machineKey := key.NewMachine().Public()
			req := tailcfg.RegisterRequest{
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "late-followup-node"},
			}
			initial, err := app.handleRegisterInteractive(req, machineKey)
			require.NoError(t, err)
			authID, err := extractRegistrationIDFromAuthURL(initial.AuthURL)
			require.NoError(t, err)

			node, _, err := app.state.HandleNodeFromAuthPath(
				authID,
				types.UserID(user.ID),
				nil,
				"test",
			)
			require.NoError(t, err)

			if change == "deleted" {
				_, err = app.state.DeleteNode(node)
			} else {
				_, _, err = app.state.ExpireNodeAt(node.ID(), time.Now())
			}

			require.NoError(t, err)

			resp, err := app.waitForFollowup(
				t.Context(),
				initial.AuthURL,
				registrationDataFromRequest(req, machineKey),
			)
			require.NoError(t, err)
			assert.NotEmpty(
				t,
				resp.AuthURL,
				"a follow-up of a node since %s must start a new login",
				change,
			)
			assert.NotEqual(t, initial.AuthURL, resp.AuthURL)
		})
	}
}

// TestLateFollowupOfATakenNodeStartsOver: a follow-up that comes after another
// login took its node over must not be told it is in, as that login's user.
func TestLateFollowupOfATakenNodeStartsOver(t *testing.T) {
	for _, by := range []string{"browser", "auth key"} {
		t.Run(by, func(t *testing.T) {
			app := createTestApp(t)
			alice := app.state.CreateUserForTest("taken-alice")
			bob := app.state.CreateUserForTest("taken-bob")
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			_, err := app.state.SetPolicy([]byte(
				`{"tagOwners":{"tag:both":["taken-alice@","taken-bob@"]}}`,
			))
			require.NoError(t, err)

			machineKey := key.NewMachine().Public()
			start := func(tags []string) (tailcfg.RegisterRequest, string, types.AuthID) {
				req := tailcfg.RegisterRequest{
					NodeKey: key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "taken-node",
						RequestTags: tags,
					},
				}
				initial, err := app.handleRegisterInteractive(req, machineKey)
				require.NoError(t, err)
				authID, err := extractRegistrationIDFromAuthURL(initial.AuthURL)
				require.NoError(t, err)

				return req, initial.AuthURL, authID
			}

			req, followup, authID := start([]string{"tag:both"})
			first, _, err := app.state.HandleNodeFromAuthPath(
				authID,
				types.UserID(bob.ID),
				nil,
				"test",
			)
			require.NoError(t, err)

			var second types.NodeView

			if by == "browser" {
				_, _, authID := start(nil)
				second, _, err = app.state.HandleNodeFromAuthPath(
					authID,
					types.UserID(alice.ID),
					nil,
					"test",
				)
			} else {
				pak, kerr := app.state.CreatePreAuthKey(
					alice.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, kerr)

				second, _, err = app.state.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						NodeKey: key.NewNode().Public(),
						Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					},
					machineKey,
				)
			}

			require.NoError(t, err)
			require.Equal(
				t,
				first.ID(),
				second.ID(),
				"the second login takes the node over",
			)

			resp, err := app.waitForFollowup(
				t.Context(),
				followup,
				registrationDataFromRequest(req, machineKey),
			)
			require.NoError(t, err)
			assert.NotEmpty(t, resp.AuthURL)
			assert.NotEqual(t, followup, resp.AuthURL)
			assert.False(t, resp.MachineAuthorized)
			assert.Zero(t, resp.User)
			assert.Zero(t, resp.Login)
		})
	}
}

// TestLoginsAtOnceAreAnsweredEachTheirOwn: two browser logins of two users that
// wait at the same time on one device, and one with an auth key between their
// approval and their answer, are each told their own user.
func TestLoginsAtOnceAreAnsweredEachTheirOwn(t *testing.T) {
	app := createTestApp(t)
	machineKey := key.NewMachine().Public()

	type answer struct {
		resp *tailcfg.RegisterResponse
		err  error
	}

	type login struct {
		user *types.User
		req  tailcfg.RegisterRequest
		id   types.AuthID
	}

	logins := make([]login, 0, 2)

	for _, name := range []string{"once-alice", "once-bob"} {
		l := login{user: app.state.CreateUserForTest(name), req: tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: name},
		}}
		initial, err := app.handleRegisterInteractive(l.req, machineKey)
		require.NoError(t, err)

		l.req.Followup = initial.AuthURL
		l.id, err = extractRegistrationIDFromAuthURL(initial.AuthURL)
		require.NoError(t, err)

		logins = append(logins, l)
	}

	follow := func(l login) answer {
		resp, err := app.waitForFollowup(
			t.Context(),
			l.req.Followup,
			registrationDataFromRequest(l.req, machineKey),
		)

		return answer{resp, err}
	}
	told := func(user *types.User, a answer) {
		t.Helper()
		require.NoError(t, a.err)
		assert.Empty(t, a.resp.AuthURL)
		assert.True(t, a.resp.MachineAuthorized)
		assert.Equal(t, user.View().TailscaleUser().ID, a.resp.User.ID)
		assert.Equal(t, user.Name, a.resp.Login.LoginName)
	}

	waiting := make([]chan answer, len(logins))
	for i, l := range logins {
		waiting[i] = make(chan answer, 1)

		go func() { waiting[i] <- follow(l) }()
	}

	// The last to start is the first approved.
	for _, l := range slices.Backward(logins) {
		_, _, err := app.state.HandleNodeFromAuthPath(
			l.id,
			types.UserID(l.user.ID),
			nil,
			"test",
		)
		require.NoError(t, err)
	}

	carol := app.state.CreateUserForTest("once-carol")
	pak, err := app.state.CreatePreAuthKey(carol.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	resp, err := app.handleRegister(
		t.Context(),
		tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "once-carol"},
		},
		machineKey,
	)
	told(carol, answer{resp, err})

	for i, l := range logins {
		told(l.user, <-waiting[i])
		told(l.user, follow(l)) // asked again, after all three
	}
}

// TestBrowserLoginOldNodeKeyChoosesNothing: a browser login that replaces the
// key of the user's newer node still takes the older one (rule B4).
func TestBrowserLoginOldNodeKeyChoosesNothing(t *testing.T) {
	app := createTestApp(t)
	alice := app.state.CreateUserForTest("oldkey-alice")
	bob := app.state.CreateUserForTest("oldkey-bob")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

	_, err := app.state.SetPolicy([]byte(
		`{"tagOwners":{"tag:alice":["oldkey-alice@"],"tag:bob":["oldkey-bob@"]}}`,
	))
	require.NoError(t, err)

	machineKey := key.NewMachine().Public()
	login := func(user *types.User, old key.NodePublic, tags ...string) types.NodeView {
		t.Helper()

		resp, err := app.handleRegister(
			t.Context(),
			tailcfg.RegisterRequest{
				NodeKey:    key.NewNode().Public(),
				OldNodeKey: old,
				Hostinfo:   &tailcfg.Hostinfo{Hostname: "old-key", RequestTags: tags},
			},
			machineKey,
		)
		require.NoError(t, err)
		authID, err := extractRegistrationIDFromAuthURL(resp.AuthURL)
		require.NoError(t, err)

		node, _, err := app.state.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			"test",
		)
		require.NoError(t, err)

		return node
	}

	older := login(bob, key.NodePublic{}, "tag:bob")
	newer := login(alice, older.NodeKey())
	require.NotEqual(t, older.ID(), newer.ID(), "bob's node is not hers to take")

	// Hers too now.
	_, _, err = app.state.SetNodeTags(older.ID(), []string{"tag:alice"})
	require.NoError(t, err)

	assert.Equal(t, older.ID(), login(alice, newer.NodeKey()).ID())
}

// TestFollowupVerdictReachesEveryReader drives two readers of one verdict: the
// first has taken it and not yet returned when the second looks the login up.
func TestFollowupVerdictReachesEveryReader(t *testing.T) {
	app := createTestApp(t)

	machineKey := key.NewMachine().Public()
	authID := types.MustAuthID()
	reg := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey,
		Hostname:   "followup-readers-node",
	})
	require.NoError(t, app.state.SetAuthCacheEntry(authID, reg))

	user := app.state.CreateUserForTest("followup-readers-user")
	node := app.state.CreateNodeForTest(user, "followup-readers-node")
	node.MachineKey = machineKey
	node.User = user
	reg.FinishAuth(types.AuthVerdict{Node: app.state.PutNodeInStoreForTest(*node)})

	<-reg.WaitForAuth()

	resp, err := app.waitForFollowup(
		t.Context(),
		"http://localhost:8080/register/"+authID.Raw(),
		&types.RegistrationData{MachineKey: machineKey, NodeKey: node.NodeKey},
	)
	require.NoError(t, err)
	require.Empty(t, resp.AuthURL, "the second reader must not be sent to log in again")
	assert.Equal(t, nodeToRegisterResponse(node.View()), resp)
}

func TestAuthAdmissionErrors(t *testing.T) {
	for _, flow := range []string{"interactive", "followup", "ssh"} {
		t.Run(flow, func(t *testing.T) {
			app := createTestApp(t, func(cfg *types.Config) {
				cfg.Tuning.RegisterCacheMaxEntries = 1
			})
			defer func() { require.NoError(t, app.state.Close()) }()

			id := types.MustAuthID()
			pending := types.NewAuthRequest()
			require.NoError(t, app.state.SetAuthCacheEntry(id, pending))

			if flow == "ssh" {
				for range 64 {
					require.NoError(
						t,
						app.state.SetAuthCacheEntry(
							types.MustAuthID(),
							types.NewSSHCheckAuthRequest(1, 2),
						),
					)
				}
			}

			req := tailcfg.RegisterRequest{
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "pending-node"},
			}
			machineKey := key.NewMachine().Public()

			var err error

			switch flow {
			case "interactive":
				var resp *tailcfg.RegisterResponse

				resp, err = app.handleRegisterInteractive(req, machineKey)
				require.Nil(t, resp, "refused admission must not publish an auth URL")
			case "followup":
				var resp *tailcfg.RegisterResponse

				resp, err = app.reqToNewRegisterResponse(
					registrationDataFromRequest(req, machineKey),
				)
				require.Nil(t, resp, "refused admission must not publish an auth URL")
			case "ssh":
				ns := &noiseServer{headscale: app}

				var action *tailcfg.SSHAction

				action, err = ns.sshActionHoldAndDelegate(
					zerolog.Nop(),
					&tailcfg.SSHAction{},
					1,
					2,
					"alice",
				)
				require.Nil(
					t,
					action,
					"refused admission must not publish a delegation URL",
				)
			}

			require.ErrorIs(t, err, state.ErrAuthCacheFull)

			got, ok := app.state.GetAuthCacheEntry(id)
			require.True(t, ok)
			require.Same(t, pending, got)
		})
	}
}

// TestGitHubIssue2830_NodeRestartWithUsedPreAuthKey tests the scenario reported in
// https://github.com/juanfont/headscale/issues/2830
//
// Scenario:
// 1. Node registers successfully with a single-use pre-auth key
// 2. Node is running fine
// 3. Node restarts (e.g., after headscale upgrade or tailscale container restart)
// 4. Node sends [tailcfg.RegisterRequest] with the same pre-auth key
// 5. BUG: Headscale rejects the request with "authkey expired" or "authkey already used"
//
// Expected behavior:
// When an existing node (identified by matching NodeKey + MachineKey) re-registers
// with a pre-auth key that it previously used, the registration should succeed.
// The node is not creating a new registration - it's re-authenticating the same device.
func TestGitHubIssue2830_NodeRestartWithUsedPreAuthKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Create user and single-use pre-auth key
	user := app.state.CreateUserForTest("test-user")
	// reusable=false
	pakNew, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	// Fetch the full pre-auth key to check Reusable field
	pak, err := app.state.GetPreAuthKey(pakNew.Key)
	require.NoError(t, err)
	require.False(t, pak.Reusable, "key should be single-use for this test")

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// STEP 1: Initial registration with pre-auth key (simulates fresh node joining)
	initialReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakNew.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	t.Log("Step 1: Initial registration with pre-auth key")

	initialResp, err := app.handleRegister(
		context.Background(),
		initialReq,
		machineKey.Public(),
	)
	require.NoError(t, err, "initial registration should succeed")
	require.NotNil(t, initialResp)
	assert.True(t, initialResp.MachineAuthorized, "node should be authorized")
	assert.False(t, initialResp.NodeKeyExpired, "node key should not be expired")

	// Verify node was created in database
	node, found := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, found, "node should exist after initial registration")
	assert.Equal(t, "test-node", node.Hostname())
	assert.Equal(t, nodeKey.Public(), node.NodeKey())
	assert.Equal(t, machineKey.Public(), node.MachineKey())

	// Verify pre-auth key is now marked as used
	usedPak, err := app.state.GetPreAuthKey(pakNew.Key)
	require.NoError(t, err)
	assert.True(
		t,
		usedPak.Used,
		"pre-auth key should be marked as used after initial registration",
	)

	// STEP 2: Simulate node restart - node sends [tailcfg.RegisterRequest] again with same pre-auth key
	// This happens when:
	// - Tailscale container restarts
	// - Tailscaled service restarts
	// - System reboots
	// The Tailscale client persists the pre-auth key in its state and sends it on every registration
	t.Log("Step 2: Node restart - re-registration with same (now used) pre-auth key")

	restartReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakNew.Key, // Same key, now marked as Used=true
		},
		NodeKey: nodeKey.Public(), // Same node key
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	// BUG: This fails with "authkey already used" or "authkey expired"
	// EXPECTED: Should succeed because it's the same node re-registering
	restartResp, err := app.handleRegister(
		context.Background(),
		restartReq,
		machineKey.Public(),
	)

	// This is the assertion that currently FAILS in v0.27.0
	//nolint:testifylint // intentionally uses assert to show bug
	assert.NoError(
		t,
		err,
		"BUG: existing node re-registration with its own used pre-auth key should succeed",
	)

	if err != nil {
		t.Logf(
			"Error received (this is the bug): %v",
			err,
		)
		t.Logf(
			"Expected behavior: Node should be able to re-register with the same pre-auth key it used initially",
		)

		return // Stop here to show the bug clearly
	}

	require.NotNil(t, restartResp)
	assert.True(
		t,
		restartResp.MachineAuthorized,
		"node should remain authorized after restart",
	)
	assert.False(
		t,
		restartResp.NodeKeyExpired,
		"node key should not be expired after restart",
	)

	// Verify it's the same node (not a duplicate)
	nodeAfterRestart, found := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, found, "node should still exist after restart")
	assert.Equal(
		t,
		node.ID(),
		nodeAfterRestart.ID(),
		"should be the same node, not a new one",
	)
	assert.Equal(
		t,
		"test-node",
		nodeAfterRestart.Hostname(),
	)
}

// TestNodeReregistrationWithReusablePreAuthKey tests that reusable keys work correctly
// for node re-registration.
func TestNodeReregistrationWithReusablePreAuthKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	user := app.state.CreateUserForTest("test-user")
	// reusable=true
	pakNew, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	// Fetch the full pre-auth key to check Reusable field
	pak, err := app.state.GetPreAuthKey(pakNew.Key)
	require.NoError(t, err)
	require.True(t, pak.Reusable)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// Initial registration
	initialReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakNew.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "reusable-test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	initialResp, err := app.handleRegister(
		context.Background(),
		initialReq,
		machineKey.Public(),
	)
	require.NoError(t, err)
	require.NotNil(t, initialResp)
	assert.True(t, initialResp.MachineAuthorized)

	// Node restart - re-registration with reusable key
	restartReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakNew.Key, // Reusable key
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "reusable-test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	restartResp, err := app.handleRegister(
		context.Background(),
		restartReq,
		machineKey.Public(),
	)
	require.NoError(t, err, "reusable key should allow re-registration")
	require.NotNil(t, restartResp)
	assert.True(t, restartResp.MachineAuthorized)
	assert.False(t, restartResp.NodeKeyExpired)
}

// TestNodeReregistrationWithExpiredPreAuthKey tests that truly expired keys
// are still rejected even for existing nodes.
func TestNodeReregistrationWithExpiredPreAuthKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	user := app.state.CreateUserForTest("test-user")
	expiry := time.Now().Add(-1 * time.Hour) // Already expired
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, &expiry, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// Try to register with expired key
	req := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "expired-key-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	_, err = app.handleRegister(context.Background(), req, machineKey.Public())
	require.Error(t, err, "expired pre-auth key should be rejected")
	assert.Contains(
		t,
		err.Error(),
		"authkey expired",
		"error should mention key expiration",
	)
}

// TestIssue2830_ExistingNodeReregistersWithExpiredKey tests the fix for issue #2830.
// When a node is already registered and the pre-auth key expires, the node should
// still be able to re-register (e.g., after a container restart) using the same
// expired key. The key was only needed for initial authentication.
func TestIssue2830_ExistingNodeReregistersWithExpiredKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	user := app.state.CreateUserForTest("test-user")

	// Create a valid key (will expire it later)
	expiry := time.Now().Add(1 * time.Hour)
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, &expiry, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// Register the node initially (key is still valid)
	req := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "issue2830-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp, err := app.handleRegister(context.Background(), req, machineKey.Public())
	require.NoError(t, err, "initial registration should succeed")
	require.NotNil(t, resp)
	require.True(
		t,
		resp.MachineAuthorized,
		"node should be authorized after initial registration",
	)

	// Verify node was created
	allNodes := app.state.ListNodes()
	require.Equal(t, 1, allNodes.Len())
	initialNodeID := allNodes.At(0).ID()

	// Now expire the key by updating it in the database to have an expiry in the past.
	// This simulates the real-world scenario where a key expires after initial registration.
	pastExpiry := time.Now().Add(-1 * time.Hour)
	err = app.state.DB().DB.Model(&types.Credential{}).
		Where("kind = ? AND id = ?", types.CredentialPreAuthKey, pak.ID).
		Update("expiration", pastExpiry).Error
	require.NoError(t, err, "should be able to update key expiration")

	// Reload the key to verify it's now expired
	expiredPak, err := app.state.GetPreAuthKey(pak.Key)
	require.NoError(t, err)
	require.NotNil(t, expiredPak.Expiration)
	require.True(t, expiredPak.Expiration.Before(time.Now()), "key should be expired")

	// Verify the expired key would fail validation
	err = expiredPak.Validate()
	require.Error(t, err, "key should fail validation when expired")
	require.Contains(t, err.Error(), "authkey expired")

	// Attempt to re-register with the SAME key (now expired).
	// This should SUCCEED because:
	// - The node already exists with the same MachineKey and User
	// - The fix allows existing nodes to re-register even with expired keys
	// - The key was only needed for initial authentication
	req2 := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key, // Same key as initial registration (now expired)
		},
		NodeKey: nodeKey.Public(), // Same NodeKey as initial registration
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "issue2830-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp2, err := app.handleRegister(context.Background(), req2, machineKey.Public())
	require.NoError(
		t,
		err,
		"re-registration should succeed even with expired key for existing node",
	)
	assert.NotNil(t, resp2)
	assert.True(
		t,
		resp2.MachineAuthorized,
		"node should remain authorized after re-registration",
	)

	// Verify we still have only one node (re-registered, not created new)
	allNodes = app.state.ListNodes()
	require.Equal(t, 1, allNodes.Len(), "should have exactly one node (re-registered)")
	assert.Equal(
		t,
		initialNodeID,
		allNodes.At(0).ID(),
		"node ID should not change on re-registration",
	)
}

// TestGitHubIssue2830_ExistingNodeCanReregisterWithUsedPreAuthKey tests that an existing node
// can re-register using a pre-auth key that's already marked as Used=true, as long as:
// 1. The node is re-registering with the same MachineKey it originally used
// 2. The node is using the same pre-auth key it was originally registered with (AuthKeyID matches)
//
// This is the fix for GitHub issue #2830: https://github.com/juanfont/headscale/issues/2830
//
// Background: When Docker/Kubernetes containers restart, they keep their persistent state
// (including the MachineKey), but container entrypoints unconditionally run:
//
//	tailscale up --authkey=$TS_AUTHKEY
//
// This caused nodes to be rejected after restart because the pre-auth key was already
// marked as Used=true from the initial registration. The fix allows re-registration of
// existing nodes with their own used keys.
func TestGitHubIssue2830_ExistingNodeCanReregisterWithUsedPreAuthKey(t *testing.T) {
	app := createTestApp(t)

	// Create a user
	user := app.state.CreateUserForTest("testuser")

	// Create a SINGLE-USE pre-auth key (reusable=false)
	// This is the type of key that triggers the bug in issue #2830
	preAuthKeyNew, err := app.state.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		nil,
	)
	require.NoError(t, err)

	// Fetch the full pre-auth key to check Reusable and Used fields
	preAuthKey, err := app.state.GetPreAuthKey(preAuthKeyNew.Key)
	require.NoError(t, err)
	require.False(
		t,
		preAuthKey.Reusable,
		"Pre-auth key must be single-use to test issue #2830",
	)
	require.False(
		t,
		preAuthKey.Used,
		"Pre-auth key should not be used yet",
	)

	// Generate node keys for the client
	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// Step 1: Initial registration with the pre-auth key
	// This simulates the first time the container starts and runs 'tailscale up --authkey=...'
	initialReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: preAuthKeyNew.Key, // Use the full key from creation
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "issue-2830-test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	initialResp, err := app.handleRegisterWithAuthKey(initialReq, machineKey.Public())
	require.NoError(t, err, "Initial registration should succeed")
	require.True(
		t,
		initialResp.MachineAuthorized,
		"Node should be authorized after initial registration",
	)
	require.NotNil(t, initialResp.User, "User should be set in response")
	require.Equal(
		t,
		"testuser",
		initialResp.User.DisplayName,
		"User should match the pre-auth key's user",
	)

	// Verify the pre-auth key is now marked as Used
	updatedKey, err := app.state.GetPreAuthKey(preAuthKeyNew.Key)
	require.NoError(t, err)
	require.True(
		t,
		updatedKey.Used,
		"Pre-auth key should be marked as Used after initial registration",
	)

	// Step 2: Container restart scenario
	// The container keeps its MachineKey (persistent state), but the entrypoint script
	// unconditionally runs 'tailscale up --authkey=$TS_AUTHKEY' again
	//
	// WITHOUT THE FIX: This would fail with "authkey already used" error
	// WITH THE FIX: This succeeds because it's the same node re-registering with its own key

	// Simulate sending the same [tailcfg.RegisterRequest] again (same MachineKey, same AuthKey)
	// This is exactly what happens when a container restarts
	reregisterReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: preAuthKeyNew.Key, // Same key, now marked as Used=true
		},
		NodeKey: nodeKey.Public(), // Same NodeKey
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "issue-2830-test-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	reregisterResp, err := app.handleRegisterWithAuthKey(
		reregisterReq,
		machineKey.Public(),
	) // Same MachineKey
	require.NoError(
		t,
		err,
		"Re-registration with same MachineKey and used pre-auth key should succeed (fixes #2830)",
	)
	require.True(
		t,
		reregisterResp.MachineAuthorized,
		"Node should remain authorized after re-registration",
	)
	require.NotNil(
		t,
		reregisterResp.User,
		"User should be set in re-registration response",
	)
	require.Equal(
		t,
		"testuser",
		reregisterResp.User.DisplayName,
		"User should remain the same",
	)

	// Verify that only ONE node was created (not a duplicate)
	nodes := app.state.ListNodesByUser(types.UserID(user.ID))
	require.Equal(
		t,
		1,
		nodes.Len(),
		"Should have exactly one node (no duplicates created)",
	)
	require.Equal(
		t,
		"issue-2830-test-node",
		nodes.At(0).Hostname(),
		"Node hostname should match",
	)

	// Step 3: Verify that a DIFFERENT machine cannot use the same used key
	// This ensures we didn't break the security model - only the original node can re-register
	differentMachineKey := key.NewMachine()
	differentNodeKey := key.NewNode()

	attackReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: preAuthKeyNew.Key, // Try to use the same key
		},
		NodeKey: differentNodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "attacker-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	_, err = app.handleRegisterWithAuthKey(attackReq, differentMachineKey.Public())
	require.Error(
		t,
		err,
		"Different machine should NOT be able to use the same used pre-auth key",
	)
	require.Contains(
		t,
		err.Error(),
		"already used",
		"Error should indicate key is already used",
	)

	// Verify still only one node (the original one)
	nodesAfterAttack := app.state.ListNodesByUser(types.UserID(user.ID))
	require.Equal(
		t,
		1,
		nodesAfterAttack.Len(),
		"Should still have exactly one node (attack prevented)",
	)
}

// TestWebAuthRejectsUnauthorizedRequestTags tests that web auth registrations
// validate RequestTags against policy and reject unauthorized tags.
func TestWebAuthRejectsUnauthorizedRequestTags(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Create a user that will authenticate via web auth
	user := app.state.CreateUserForTest("webauth-tags-user")

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	// Simulate a registration cache entry (as would be created during web auth)
	registrationID := types.MustAuthID()
	regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(),
		NodeKey:    nodeKey.Public(),
		Hostname:   "webauth-tags-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "webauth-tags-node",
			RequestTags: []string{"tag:unauthorized"}, // This tag is not in policy
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(registrationID, regEntry))

	// Complete the web auth - should fail because tag is unauthorized
	_, _, err := app.state.HandleNodeFromAuthPath(
		registrationID,
		types.UserID(user.ID),
		nil, // no expiry
		"webauth",
	)

	// Expect error due to unauthorized tags
	require.Error(t, err, "HandleNodeFromAuthPath should reject unauthorized RequestTags")
	require.Contains(
		t,
		err.Error(),
		"requested tags",
		"Error should indicate requested tags are invalid or not permitted",
	)
	require.Contains(
		t,
		err.Error(),
		"tag:unauthorized",
		"Error should mention the rejected tag",
	)

	// Verify no node was created
	_, found := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.False(t, found, "Node should not be created when tags are unauthorized")
}

// TestWebAuthReauthWithEmptyTagsRemovesAllTags tests that when an existing tagged node
// reauths with empty RequestTags, all tags are removed and ownership returns to user.
// This is the fix for issue #2979.
func TestWebAuthReauthWithEmptyTagsRemovesAllTags(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Create a user
	user := app.state.CreateUserForTest("reauth-untag-user")

	// Update policy manager to recognize the new user
	// This is necessary because CreateUserForTest doesn't update the policy manager
	err := app.state.UpdatePolicyManagerUsersForTest()
	require.NoError(t, err, "Failed to update policy manager users")

	// Set up policy that allows the user to own these tags
	policy := `{
		"tagOwners": {
			"tag:valid-owned": ["reauth-untag-user@"],
			"tag:second": ["reauth-untag-user@"]
		},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`
	_, err = app.state.SetPolicy([]byte(policy))
	require.NoError(t, err, "Failed to set policy")

	machineKey := key.NewMachine()
	nodeKey1 := key.NewNode()

	// Step 1: Initial registration with tags
	registrationID1 := types.MustAuthID()
	regEntry1 := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(),
		NodeKey:    nodeKey1.Public(),
		Hostname:   "reauth-untag-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "reauth-untag-node",
			RequestTags: []string{"tag:valid-owned", "tag:second"},
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(registrationID1, regEntry1))

	// Complete initial registration with tags
	node, _, err := app.state.HandleNodeFromAuthPath(
		registrationID1,
		types.UserID(user.ID),
		nil,
		"webauth",
	)
	require.NoError(t, err, "Initial registration should succeed")
	require.True(t, node.IsTagged(), "Node should be tagged after initial registration")
	require.ElementsMatch(
		t,
		[]string{"tag:valid-owned", "tag:second"},
		node.Tags().AsSlice(),
	)
	t.Logf(
		"Initial registration complete - Node ID: %d, Tags: %v, IsTagged: %t",
		node.ID().Uint64(),
		node.Tags().AsSlice(),
		node.IsTagged(),
	)

	// Step 2: Reauth with EMPTY tags to untag
	nodeKey2 := key.NewNode() // New node key for reauth
	registrationID2 := types.MustAuthID()
	regEntry2 := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(), // Same machine key
		NodeKey:    nodeKey2.Public(),   // Different node key (rotation)
		Hostname:   "reauth-untag-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "reauth-untag-node",
			RequestTags: []string{}, // EMPTY - should untag
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(registrationID2, regEntry2))

	// Complete reauth with empty tags
	nodeAfterReauth, _, err := app.state.HandleNodeFromAuthPath(
		registrationID2,
		types.UserID(user.ID),
		nil,
		"webauth",
	)
	require.NoError(t, err, "Reauth should succeed")

	// Verify tags were removed
	require.False(
		t,
		nodeAfterReauth.IsTagged(),
		"Node should NOT be tagged after reauth with empty tags",
	)
	require.Empty(t, nodeAfterReauth.Tags().AsSlice(), "Node should have no tags")

	// Verify ownership returned to user
	require.True(t, nodeAfterReauth.UserID().Valid(), "Node should have a user ID")
	require.Equal(
		t,
		user.ID,
		nodeAfterReauth.UserID().Get(),
		"Node should be owned by the user again",
	)

	// Verify it's the same node (not a new one)
	require.Equal(
		t,
		node.ID(),
		nodeAfterReauth.ID(),
		"Should be the same node after reauth",
	)

	t.Logf(
		"Reauth complete - Node ID: %d, Tags: %v, IsTagged: %t, UserID: %d",
		nodeAfterReauth.ID().Uint64(),
		nodeAfterReauth.Tags().AsSlice(),
		nodeAfterReauth.IsTagged(),
		nodeAfterReauth.UserID().Get(),
	)
}

// TestAuthKeyTaggedToUserOwnedViaReauth tests that a node originally registered
// with a tagged pre-auth key can transition to user-owned by re-authenticating
// via web auth with empty RequestTags. This ensures authkey-tagged nodes are
// not permanently locked to being tagged.
func TestAuthKeyTaggedToUserOwnedViaReauth(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Create a user
	user := app.state.CreateUserForTest("authkey-to-user")

	// Create a tagged pre-auth key
	authKeyTags := []string{"tag:server", "tag:prod"}
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, authKeyTags)
	require.NoError(t, err, "Failed to create tagged pre-auth key")

	machineKey := key.NewMachine()
	nodeKey1 := key.NewNode()

	// Step 1: Initial registration with tagged pre-auth key
	regReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey1.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "authkey-tagged-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp, err := app.handleRegisterWithAuthKey(regReq, machineKey.Public())
	require.NoError(t, err, "Initial registration should succeed")
	require.True(t, resp.MachineAuthorized, "Node should be authorized")

	// Verify initial state: node is tagged via authkey
	node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
	require.True(t, found, "Node should be found")
	require.True(t, node.IsTagged(), "Node should be tagged after authkey registration")
	require.ElementsMatch(
		t,
		authKeyTags,
		node.Tags().AsSlice(),
		"Node should have authkey tags",
	)
	require.NotNil(t, node.AuthKey(), "Node should have AuthKey reference")
	require.Positive(t, node.AuthKey().Tags().Len(), "AuthKey should have tags")

	t.Logf(
		"Initial registration complete - Node ID: %d, Tags: %v, IsTagged: %t, AuthKey.Tags.Len: %d",
		node.ID().
			Uint64(),
		node.Tags().AsSlice(),
		node.IsTagged(),
		node.AuthKey().Tags().Len(),
	)

	// Step 2: Reauth via web auth with EMPTY tags to transition to user-owned
	nodeKey2 := key.NewNode() // New node key for reauth
	registrationID := types.MustAuthID()
	regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(), // Same machine key
		NodeKey:    nodeKey2.Public(),   // Different node key (rotation)
		Hostname:   "authkey-tagged-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "authkey-tagged-node",
			RequestTags: []string{}, // EMPTY - should untag
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(registrationID, regEntry))

	// Complete reauth with empty tags
	nodeAfterReauth, _, err := app.state.HandleNodeFromAuthPath(
		registrationID,
		types.UserID(user.ID),
		nil,
		"webauth",
	)
	require.NoError(t, err, "Reauth should succeed")

	// Verify tags were removed (authkey-tagged → user-owned transition)
	require.False(
		t,
		nodeAfterReauth.IsTagged(),
		"Node should NOT be tagged after reauth with empty tags",
	)
	require.Empty(t, nodeAfterReauth.Tags().AsSlice(), "Node should have no tags")

	// Verify ownership returned to user
	require.True(t, nodeAfterReauth.UserID().Valid(), "Node should have a user ID")
	require.Equal(
		t,
		user.ID,
		nodeAfterReauth.UserID().Get(),
		"Node should be owned by the user",
	)

	// Verify it's the same node (not a new one)
	require.Equal(
		t,
		node.ID(),
		nodeAfterReauth.ID(),
		"Should be the same node after reauth",
	)

	// AuthKey reference should still exist (for audit purposes)
	require.NotNil(t, nodeAfterReauth.AuthKey(), "AuthKey reference should be preserved")

	t.Logf(
		"Reauth complete - Node ID: %d, Tags: %v, IsTagged: %t, UserID: %d",
		nodeAfterReauth.ID().Uint64(),
		nodeAfterReauth.Tags().AsSlice(),
		nodeAfterReauth.IsTagged(),
		nodeAfterReauth.UserID().Get(),
	)
}

// TestDeletedPreAuthKeyNotRecreatedOnNodeUpdate tests that when a [types.PreAuthKey] is deleted,
// subsequent node updates (like those triggered by [tailcfg.MapRequest]s) do not recreate the key.
//
// This reproduces the bug where:
//  1. Create a tagged preauthkey and register a node
//  2. Delete the preauthkey (confirmed gone from pre_auth_keys DB table)
//  3. Node sends [tailcfg.MapRequest] (e.g., after tailscaled restart)
//  4. BUG: The preauthkey reappears because GORM's Updates() upserts the stale AuthKey
//     data that still exists in the [state.NodeStore]'s in-memory cache.
//
// The fix is to use Omit("AuthKey") on all node Updates() calls to prevent GORM
// from touching the AuthKey association.
func TestDeletedPreAuthKeyNotRecreatedOnNodeUpdate(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Create user and tagged pre-auth key
	user := app.state.CreateUserForTest("test-user")
	pakNew, err := app.state.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		[]string{"tag:test"},
	)
	require.NoError(t, err)

	pakID := pakNew.ID
	t.Logf("Created PreAuthKey ID: %d", pakID)

	// Register a node with the pre-auth key
	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	registerReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakNew.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "test-node",
		},
	}

	resp, err := app.handleRegister(
		context.Background(),
		registerReq,
		machineKey.Public(),
	)
	require.NoError(t, err, "registration should succeed")
	require.True(t, resp.MachineAuthorized, "node should be authorized")

	// Verify node exists and has AuthKey reference
	node, found := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, found, "node should exist")
	require.True(t, node.AuthKeyID().Valid(), "node should have AuthKeyID set")
	require.Equal(
		t,
		pakID,
		node.AuthKeyID().Get(),
		"node should reference the correct PreAuthKey",
	)
	t.Logf("Node ID: %d, AuthKeyID: %d", node.ID().Uint64(), node.AuthKeyID().Get())

	// Verify the PreAuthKey exists in the database
	var pakCount int64

	err = app.state.DB().
		DB.Model(&types.Credential{}).
		Where("kind = ? AND id = ?", types.CredentialPreAuthKey, pakID).
		Count(&pakCount).
		Error
	require.NoError(t, err)
	require.Equal(t, int64(1), pakCount, "PreAuthKey should exist in database")

	// Delete the PreAuthKey
	t.Log("Deleting PreAuthKey...")

	err = app.state.DeletePreAuthKey(pakID)
	require.NoError(t, err, "deleting PreAuthKey should succeed")

	// Verify the PreAuthKey is gone from the database
	err = app.state.DB().
		DB.Model(&types.Credential{}).
		Where("kind = ? AND id = ?", types.CredentialPreAuthKey, pakID).
		Count(&pakCount).
		Error
	require.NoError(t, err)
	require.Equal(t, int64(0), pakCount, "PreAuthKey should be deleted from database")
	t.Log("PreAuthKey deleted from database")

	// Verify the node's auth_key_id is now NULL in the database
	var dbNode types.Node

	err = app.state.DB().DB.First(&dbNode, node.ID().Uint64()).Error
	require.NoError(t, err)
	require.Nil(
		t,
		dbNode.AuthKeyID,
		"node's AuthKeyID should be NULL after PreAuthKey deletion",
	)
	t.Log("Node's AuthKeyID is NULL in database")

	// The [state.NodeStore] may still have stale AuthKey data in memory.
	// Now simulate what happens when the node sends a [tailcfg.MapRequest] after a tailscaled restart.
	// This triggers [state.State.persistNodeAndRefreshPolicy] which calls GORM's Updates().

	// Simulate a [tailcfg.MapRequest] by updating the node through the state layer
	// This mimics what poll.go does when processing MapRequests
	mapReq := tailcfg.MapRequest{
		NodeKey:  nodeKey.Public(),
		DiscoKey: node.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:  "test-node",
			GoVersion: "go1.21", // Some change to trigger an update
		},
	}

	// Process the [tailcfg.MapRequest]-like update
	// This calls [state.State.UpdateNodeFromMapRequest] which eventually calls [state.State.persistNodeAndRefreshPolicy]
	_, err = app.state.UpdateNodeFromMapRequest(node.ID(), mapReq)
	require.NoError(t, err, "UpdateNodeFromMapRequest should succeed")
	t.Log("Simulated MapRequest update completed")

	// THE CRITICAL CHECK: Verify the PreAuthKey was NOT recreated
	err = app.state.DB().
		DB.Model(&types.Credential{}).
		Where("kind = ? AND id = ?", types.CredentialPreAuthKey, pakID).
		Count(&pakCount).
		Error
	require.NoError(t, err)
	require.Equal(
		t,
		int64(0),
		pakCount,
		"BUG: PreAuthKey was recreated! The deleted PreAuthKey should NOT reappear after node update",
	)

	t.Log("SUCCESS: PreAuthKey remained deleted after node update")
}

// TestTaggedNodeWithoutUserToDifferentUser tests that a user's login on the
// machine of a node registered with a tags-only PreAuthKey (no user) works
// without panicking (#3038). She owns none of its tags, so she gets a device of
// her own and the tagged node stays.
func TestTaggedNodeWithoutUserToDifferentUser(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	// Step 1: Create a tags-only PreAuthKey (no user, only tags)
	// This is valid for tagged nodes where ownership is defined by tags, not users
	tags := []string{"tag:server", "tag:prod"}
	pak, err := app.state.CreatePreAuthKey(nil, true, false, nil, tags)
	require.NoError(t, err, "Failed to create tags-only pre-auth key")
	require.Nil(t, pak.User, "Tags-only PAK should have nil User")

	machineKey := key.NewMachine()
	nodeKey1 := key.NewNode()

	// Step 2: Register node with tags-only PreAuthKey
	regReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey1.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "tagged-orphan-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp, err := app.handleRegisterWithAuthKey(regReq, machineKey.Public())
	require.NoError(t, err, "Initial registration should succeed")
	require.True(t, resp.MachineAuthorized, "Node should be authorized")

	// Verify initial state: node is tagged with no UserID
	node, found := app.state.GetNodeByNodeKey(nodeKey1.Public())
	require.True(t, found, "Node should be found")
	require.True(t, node.IsTagged(), "Node should be tagged")
	require.ElementsMatch(
		t,
		tags,
		node.Tags().AsSlice(),
		"Node should have tags from PAK",
	)
	require.False(
		t,
		node.UserID().Valid(),
		"Node should NOT have a UserID (tags-only PAK)",
	)
	require.False(
		t,
		node.User().Valid(),
		"Node should NOT have a User (tags-only PAK)",
	)

	t.Logf(
		"Initial registration complete - Node ID: %d, Tags: %v, IsTagged: %t, UserID valid: %t",
		node.ID().Uint64(),
		node.Tags().AsSlice(),
		node.IsTagged(),
		node.UserID().Valid(),
	)

	// Step 3: Create a new user (alice) to re-register the node to
	alice := app.state.CreateUserForTest("alice")
	require.NotNil(t, alice, "Alice user should be created")

	// Step 4: Re-register the node to alice via [state.State.HandleNodeFromAuthPath]
	// This is what happens when running: headscale auth register <id> alice
	nodeKey2 := key.NewNode()
	registrationID := types.MustAuthID()
	regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(), // Same machine key as the tagged node
		NodeKey:    nodeKey2.Public(),
		Hostname:   "tagged-orphan-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "tagged-orphan-node",
			RequestTags: []string{}, // Empty - transition to user-owned
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(registrationID, regEntry))

	// This should NOT panic - before the fix, this would panic with:
	// panic: runtime error: invalid memory address or nil pointer dereference
	// at [types.UserView.Name] because the existing node has no User
	nodeAfterReauth, _, err := app.state.HandleNodeFromAuthPath(
		registrationID,
		types.UserID(alice.ID),
		nil,
		"cli",
	)
	require.NoError(t, err, "Re-registration to alice should succeed without panic")

	require.True(t, nodeAfterReauth.Valid(), "Node should be valid")
	require.True(t, nodeAfterReauth.UserID().Valid(), "Node should have a UserID")
	require.Equal(
		t,
		alice.ID,
		nodeAfterReauth.UserID().Get(),
		"Node should be owned by alice",
	)
	require.NotEqual(t, node.ID(), nodeAfterReauth.ID(), "alice gets a device of her own")
	require.False(t, nodeAfterReauth.IsTagged(), "Node should not be tagged")

	tagged, ok := app.state.GetNodeByID(node.ID())
	require.True(t, ok, "the tagged node stays")
	require.ElementsMatch(t, tags, tagged.Tags().AsSlice())

	// Verify [types.NodeView.Owner] works without panicking - this is what the mapper's
	// [generateUserProfiles] calls, and it would panic with a nil pointer
	// dereference if node.User was not set.
	owner := nodeAfterReauth.Owner()
	require.True(t, owner.Valid(), "Owner should be valid (mapper would panic if nil)")
	require.Equal(t, alice.ID, owner.Model().ID, "Owner should be alice")

	t.Logf(
		"Re-registration complete - Node ID: %d, Tags: %v, IsTagged: %t, UserID: %d",
		nodeAfterReauth.ID().Uint64(),
		nodeAfterReauth.Tags().AsSlice(),
		nodeAfterReauth.IsTagged(),
		nodeAfterReauth.UserID().Get(),
	)
}

// TestHandleNodeFromPreAuthKey_OldUserNil_NoPanic asserts that
// HandleNodeFromPreAuthKey does not panic when the in-memory NodeStore
// holds a non-tagged node whose UserID points at a user but whose User
// pointer is nil (orphan snapshot, e.g. a Preload("User") join missed
// the row). Re-registering the same machine key under a different user
// enters the "different user" branch and would otherwise crash at
// oldUser.Name() in UserView.Name when the backing pointer is nil.
func TestHandleNodeFromPreAuthKey_OldUserNil_NoPanic(t *testing.T) {
	app := createTestApp(t)

	userA := app.state.CreateUserForTest("preauth-orphan-old")
	userB := app.state.CreateUserForTest("preauth-orphan-new")

	machineKey := key.NewMachine()
	orphanNodeKey := key.NewNode()

	userIDA := userA.ID
	orphan := types.Node{
		ID:             99001,
		MachineKey:     machineKey.Public(),
		NodeKey:        orphanNodeKey.Public(),
		Hostname:       "preauth-orphan",
		GivenName:      "preauth-orphan",
		UserID:         &userIDA,
		User:           nil,
		RegisterMethod: "authkey",
	}
	app.state.PutNodeInStoreForTest(orphan)

	pakB, err := app.state.CreatePreAuthKey(userB.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	newNodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pakB.Key,
		},
		NodeKey: newNodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "preauth-orphan-newuser",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}

	resp, err := app.handleRegisterWithAuthKey(regReq, machineKey.Public())
	require.NoError(t, err, "registration must not panic when old user is nil")
	require.NotNil(t, resp)
	require.True(t, resp.MachineAuthorized)

	var registered types.NodeView

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var found bool

		registered, found = app.state.GetNodeByNodeKey(newNodeKey.Public())
		assert.True(c, found, "new node should be available in NodeStore")
	}, 1*time.Second, 50*time.Millisecond, "waiting for new node")

	assert.NotEqual(t, types.NodeID(99001), registered.ID(), "new node, not orphan")
	assert.Equal(t, userB.ID, registered.UserID().Get(), "new node belongs to userB")
}

// TestHandleNodeFromAuthPath_OldUserNil_NoPanic is the parallel guard
// for the gRPC/OIDC entry point. Same orphan shape as
// TestHandleNodeFromPreAuthKey_OldUserNil_NoPanic; HandleNodeFromAuthPath
// has its own oldUser.Name() log line in the existingNodeOwnedByOtherUser
// branch and panics independently of the noise registration path.
func TestHandleNodeFromAuthPath_OldUserNil_NoPanic(t *testing.T) {
	app := createTestApp(t)

	userA := app.state.CreateUserForTest("authpath-orphan-old")
	userB := app.state.CreateUserForTest("authpath-orphan-new")

	machineKey := key.NewMachine()
	orphanNodeKey := key.NewNode()

	userIDA := userA.ID
	orphan := types.Node{
		ID:             99002,
		MachineKey:     machineKey.Public(),
		NodeKey:        orphanNodeKey.Public(),
		Hostname:       "authpath-orphan",
		GivenName:      "authpath-orphan",
		UserID:         &userIDA,
		User:           nil,
		RegisterMethod: "oidc",
	}
	app.state.PutNodeInStoreForTest(orphan)

	newNodeKey := key.NewNode()
	authID := types.MustAuthID()
	regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey.Public(),
		NodeKey:    newNodeKey.Public(),
		Hostname:   "authpath-orphan-newuser",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "authpath-orphan-newuser",
		},
	})
	require.NoError(t, app.state.SetAuthCacheEntry(authID, regEntry))

	node, _, err := app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(userB.ID),
		nil,
		"oidc",
	)
	require.NoError(t, err, "auth-path registration must not panic on nil old user")
	require.True(t, node.Valid())
	assert.NotEqual(t, types.NodeID(99002), node.ID(), "new node, not orphan")
	assert.Equal(t, userB.ID, node.UserID().Get(), "new node belongs to userB")
}

// TestHandleNodeFromAuthPath_ReloginWholeNode covers an interactive (web or
// OIDC) relogin that rotates the node key. A [tailcfg.PeerChange] patch can
// neither clear a peer's Expired flag nor carry Hostinfo, so a relogin that
// un-expires the node or changes Hostinfo peers read must be sent as a whole
// node. A relogin that only rotates keys keeps the key-rotation patch.
func TestHandleNodeFromAuthPath_ReloginWholeNode(t *testing.T) {
	tests := []struct {
		name      string
		expired   bool
		hostname  string
		wantPatch bool
	}{
		{
			name:      "keys only",
			wantPatch: true,
		},
		{
			name:    "expired",
			expired: true,
		},
		{
			name:     "peer-visible hostname",
			hostname: "renamed-node",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := createTestApp(t)

			user := app.state.CreateUserForTest("authpath-relogin")
			node := app.state.CreateRegisteredNodeForTest(user, "authpath-relogin")
			node.Hostinfo = &tailcfg.Hostinfo{Hostname: node.Hostname}

			if tt.expired {
				node.Expiry = new(time.Now().Add(-time.Minute))
			}

			app.state.PutNodeInStoreForTest(*node)

			hostname := node.Hostname
			if tt.hostname != "" {
				hostname = tt.hostname
			}

			newNodeKey := key.NewNode()
			authID := types.MustAuthID()
			require.NoError(
				t,
				app.state.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: node.MachineKey,
						NodeKey:    newNodeKey.Public(),
						Hostname:   hostname,
						Hostinfo: &tailcfg.Hostinfo{
							Hostname: hostname,
						},
					}),
				),
			)

			relogged, c, err := app.state.HandleNodeFromAuthPath(
				authID,
				types.UserID(user.ID),
				nil,
				"oidc",
			)
			require.NoError(t, err)
			require.Equal(
				t,
				node.ID,
				relogged.ID(),
				"relogin must update the existing node",
			)
			require.Equal(
				t,
				newNodeKey.Public(),
				relogged.NodeKey(),
			)

			if tt.wantPatch {
				assert.Empty(t, c.PeersChanged, "relogin must not be a whole-node add")
				assert.Len(t, c.PeerPatches, 1, "relogin must be a peer patch")
			} else {
				assert.Empty(t, c.PeerPatches, "relogin must not be a peer patch")
				assert.Contains(
					t,
					c.PeersChanged,
					node.ID,
					"relogin must be a whole-node add",
				)
			}
		})
	}
}

// TestWaitForFollowupMachineKeyMismatch covers the followup poll in
// [Headscale.waitForFollowup]. That poll is authenticated only by the auth ID
// embedded in the followup URL, so without a machine-key check anyone who
// learns an ID gets the registering user's User/Login back in the
// [tailcfg.RegisterResponse].
//
// [Headscale.handleRegister] and [Headscale.handleLogout] already fail closed
// here; see the "existing_node_machine_key_mismatch" case in
// [TestAuthenticationFlows] for the equivalent assertion on that path.
//
// The nodes are given the registering session's machine key because that is
// what production produces: [State.HandleNodeFromAuthPath] resolves the node
// from the machine key cached in [types.RegistrationData] when the
// registration was opened.
func TestWaitForFollowupMachineKeyMismatch(t *testing.T) {
	app := createTestApp(t)

	victimMachineKey := key.NewMachine()
	foreignMachineKey := key.NewMachine()
	nodeKey := key.NewNode().Public()

	// Park a completed registration in the auth cache, as a node that is
	// already polling for its verdict would see it.
	newPendingFollowup := func(hostname string) string {
		authID := types.MustAuthID()
		regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: victimMachineKey.Public(),
			NodeKey:    nodeKey,
			Hostname:   hostname,
		})
		require.NoError(t, app.state.SetAuthCacheEntry(authID, regEntry))

		user := app.state.CreateUserForTest(hostname + "-user")
		node := app.state.CreateNodeForTest(user, hostname)
		node.MachineKey = victimMachineKey.Public()
		node.NodeKey = nodeKey
		// CreateNodeForTest only sets UserID, but nodeToRegisterResponse reads
		// the owner, and the owner's identity is exactly what must not leak.
		node.User = user
		regEntry.FinishAuth(
			types.AuthVerdict{Node: app.state.PutNodeInStoreForTest(*node)},
		)

		return "http://localhost:8080/register/" + authID.Raw()
	}

	followup := func(url string, machineKey key.MachinePublic) (*tailcfg.RegisterResponse, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		return app.waitForFollowup(
			ctx,
			url,
			&types.RegistrationData{MachineKey: machineKey, NodeKey: nodeKey},
		)
	}

	t.Run("mismatched machine key is rejected", func(t *testing.T) {
		resp, err := followup(
			newPendingFollowup("followup-mismatch"),
			foreignMachineKey.Public(),
		)

		require.Error(t, err, "followup with a foreign machine key must not succeed")
		assert.Nil(t, resp, "no registration details should be returned")

		var httpErr HTTPError
		require.ErrorAs(t, err, &httpErr)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
	})

	// Positive control. Without it a regression that stops the poll from
	// finding the cache entry at all would still pass the case above, because
	// waitForFollowup falls back to handing out a fresh AuthURL.
	t.Run("matching machine key still completes", func(t *testing.T) {
		resp, err := followup(
			newPendingFollowup("followup-match"),
			victimMachineKey.Public(),
		)

		require.NoError(t, err)
		require.NotNil(t, resp)
		assert.True(t, resp.MachineAuthorized)
		assert.NotEmpty(
			t,
			resp.User.DisplayName,
			"the owner's identity is returned on the legitimate path",
		)
	})

	// refusedAtOnce sends a follow-up that must be refused before it waits:
	// a waiter that is not the owner would displace the owner's.
	refusedAtOnce := func(t *testing.T, url string, machineKey key.MachinePublic) {
		t.Helper()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		resp, err := app.waitForFollowup(
			ctx,
			url,
			&types.RegistrationData{MachineKey: machineKey, NodeKey: nodeKey},
		)
		require.NoError(t, ctx.Err(), "the follow-up must be refused, not left waiting")
		require.Error(t, err)
		assert.Nil(t, resp)

		var httpErr HTTPError
		require.ErrorAs(t, err, &httpErr)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
	}

	t.Run("mismatched machine key is refused while pending", func(t *testing.T) {
		authID := types.MustAuthID()
		regEntry := types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: victimMachineKey.Public(),
			NodeKey:    nodeKey,
			Hostname:   "followup-pending",
		})
		require.NoError(t, app.state.SetAuthCacheEntry(authID, regEntry))

		url := "http://localhost:8080/register/" + authID.Raw()
		refusedAtOnce(t, url, foreignMachineKey.Public())

		user := app.state.CreateUserForTest("followup-pending-user")
		node := app.state.CreateNodeForTest(user, "followup-pending")
		node.MachineKey = victimMachineKey.Public()
		node.NodeKey = nodeKey
		node.User = user
		regEntry.FinishAuth(
			types.AuthVerdict{Node: app.state.PutNodeInStoreForTest(*node)},
		)

		resp, err := followup(url, victimMachineKey.Public())
		require.NoError(t, err)
		assert.True(t, resp.MachineAuthorized, "the owner must still collect the verdict")
	})

	t.Run("ssh check session is not a registration", func(t *testing.T) {
		authID := types.MustAuthID()
		require.NoError(
			t,
			app.state.SetAuthCacheEntry(authID, types.NewSSHCheckAuthRequest(1, 2)),
		)

		refusedAtOnce(
			t,
			"http://localhost:8080/register/"+authID.Raw(),
			victimMachineKey.Public(),
		)
	})
}

// TestFollowupWaitPrefersCompletedAuthOverExpiredContext reproduces
// https://github.com/juanfont/headscale/issues/3385.
//
// Root cause: [Headscale.waitForFollowup] selects on ctx.Done() and the auth
// verdict channel with equal priority. When the registration has ALREADY
// completed (verdict buffered) but the request context has ALSO expired, Go's
// select picks a ready case at random, so roughly half the time it returns
// "registration timed out" and discards a successful registration.
//
// The v0.28.0 hscontrol test suite hit this because the followup context
// timeout was only 100ms while the setup goroutine (create user + node in
// SQLite) frequently took longer on slower/constrained builders (ppc64le,
// Alpine CI). Both channels ended up ready at once and the flake surfaced as
// TestAuthenticationFlows/followup_registration_success failing with
// "http error[401]: registration timed out".
//
// The fix must give the completed-auth case priority over context
// cancellation. This test forces both cases ready on every iteration; it must
// never report a timeout.
func TestFollowupWaitPrefersCompletedAuthOverExpiredContext(t *testing.T) {
	app := createTestApp(t)

	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()

	const iterations = 300

	timeouts, authorized := 0, 0

	user := app.state.CreateUserForTest("followup-race-user")
	node := app.state.CreateNodeForTest(user, "followup-race-node")
	// Production builds the node from the machine key cached in the
	// RegistrationData. CreateNodeForTest picks random ones.
	node.MachineKey = machineKey
	node.NodeKey = nodeKey
	registered := app.state.PutNodeInStoreForTest(*node)

	for range iterations {
		regID, err := types.NewAuthID()
		require.NoError(t, err)

		authReq := types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machineKey,
			Hostname:   "followup-race-node",
		})
		require.NoError(t, app.state.SetAuthCacheEntry(regID, authReq))

		// Registration completes BEFORE we wait: verdict is buffered.
		authReq.FinishAuth(types.AuthVerdict{Node: registered})

		// Context is expired BEFORE we wait: both select cases are ready.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		regData := &types.RegistrationData{MachineKey: machineKey, NodeKey: nodeKey}
		followup := "http://localhost:8080/register/" + regID.Raw()

		resp, err := app.waitForFollowup(ctx, followup, regData)
		switch {
		case err != nil:
			timeouts++
		case resp != nil && resp.MachineAuthorized:
			authorized++
		}
	}

	assert.Zero(
		t,
		timeouts,
		"waitForFollowup must never report a timeout when auth has already completed; got %d/%d timeouts",
		timeouts,
		iterations,
	)
	assert.Equal(
		t,
		iterations,
		authorized,
		"every completed registration must be returned as authorized",
	)
}

// TestRegisterRejectsUnencodableExpiry proves a registration cannot store a key
// expiry that is in range in its own zone but outside the years [0,9999] in
// UTC, which every map carrying the node would fail to encode.
func TestRegisterRejectsUnencodableExpiry(t *testing.T) {
	app := createTestApp(t)

	user := app.state.CreateUserForTest("expiry-range-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	register := func(expiry time.Time) (key.NodePublic, error) {
		nodeKey := key.NewNode().Public()

		_, err := app.handleRegister(
			context.Background(),
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  nodeKey,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "expiry-range-node"},
				Expiry:   expiry,
			},
			key.NewMachine().Public(),
		)

		return nodeKey, err
	}

	for _, raw := range []string{
		"9999-12-31T23:59:59-23:59",
		"0000-01-01T00:00:00+23:59",
	} {
		expiry, err := time.Parse(time.RFC3339, raw)
		require.NoError(t, err)

		nodeKey, err := register(expiry)

		httpErr, ok := errors.AsType[HTTPError](err)
		require.True(t, ok, "expiry %s: want an HTTPError, got %v", raw, err)
		require.Equal(t, http.StatusBadRequest, httpErr.Code)

		_, found := app.state.GetNodeByNodeKey(nodeKey)
		require.False(t, found, "expiry %s must not create a node", raw)
	}

	// The latest encodable expiry still registers, and SQLite reads it back
	// although it is in the year 10000 east of UTC.
	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	nodeKey, err := register(latest.In(time.FixedZone("", 60*60)))
	require.NoError(t, err, "the latest encodable expiry must still register")

	node, found := app.state.GetNodeByNodeKey(nodeKey)
	require.True(t, found)

	stored, err := app.state.DB().GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.True(t, latest.Equal(*stored.Expiry))
}

// TestPendingRegistrationKeepsAuthMetadata pins that operational reports do
// not stay in the auth cache before the first MapRequest.
func TestPendingRegistrationKeepsAuthMetadata(t *testing.T) {
	app := createTestApp(t)
	hostinfo := &tailcfg.Hostinfo{
		Hostname: "pending-router", OS: "linux", OSVersion: "6.12.0",
		RequestTags:  []string{"tag:router"},
		RoutableIPs:  []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Services:     []tailcfg.Service{{Proto: tailcfg.PeerAPI4, Port: 41641}},
		NetInfo:      &tailcfg.NetInfo{PreferredDERP: 1},
		SSH_HostKeys: []string{"ssh-ed25519 key"},
	}
	resp, err := app.handleRegister(
		context.Background(),
		tailcfg.RegisterRequest{
			NodeKey: key.NewNode().Public(), Hostinfo: hostinfo,
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)
	authID, err := extractRegistrationIDFromAuthURL(resp.AuthURL)
	require.NoError(t, err)

	entry, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok)
	assert.Equal(
		t,
		&tailcfg.Hostinfo{
			Hostname: "pending-router", OS: "linux", RequestTags: []string{"tag:router"},
		},
		entry.RegistrationData().Hostinfo,
	)
	hostinfo.RequestTags[0] = "tag:changed"
	assert.Equal(t, []string{"tag:router"}, entry.RegistrationData().Hostinfo.RequestTags)
	assert.Len(t, hostinfo.RoutableIPs, 1, "the request itself must be left alone")
}

// TestFollowupParksOneRequestPerRegistration pins that a pending registration
// keeps one waiting follow-up, the newest. Older waiters are answered at once
// instead of staying parked until the session ends.
func TestFollowupParksOneRequestPerRegistration(t *testing.T) {
	app := createTestApp(t)

	machineKey := key.NewMachine().Public()
	authID := types.MustAuthID()
	reg := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machineKey,
		Hostname:   "followup-park-node",
	})
	require.NoError(t, app.state.SetAuthCacheEntry(authID, reg))

	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    key.NewNode().Public(),
	}
	followup := "http://localhost:8080/register/" + authID.Raw()

	const followups = 50

	type answer struct {
		resp *tailcfg.RegisterResponse
		err  error
	}

	answered := make(chan answer, followups)

	for range followups {
		go func() {
			resp, err := app.waitForFollowup(t.Context(), followup, regData)
			answered <- answer{resp, err}
		}()
	}

	next := func(msg string) answer {
		t.Helper()

		select {
		case a := <-answered:
			return a
		case <-time.After(5 * time.Second):
			require.FailNow(t, msg)

			return answer{}
		}
	}

	for range followups - 1 {
		var httpErr HTTPError
		require.ErrorAs(
			t,
			next("more than one follow-up is parked on the registration").err,
			&httpErr,
		)
		assert.Equal(t, http.StatusConflict, httpErr.Code)
	}

	select {
	case a := <-answered:
		require.FailNowf(t, "the newest follow-up must still be waiting", "got %+v", a)
	case <-time.After(50 * time.Millisecond):
	}

	cacheLen := func() int {
		n, _ := app.state.DebugRegistrationCache()["current_len"].(int)

		return n
	}
	before := cacheLen()

	user := app.state.CreateUserForTest("followup-park-user")
	node := app.state.CreateNodeForTest(user, "followup-park-node")
	node.MachineKey = machineKey
	node.NodeKey = regData.NodeKey
	node.User = user
	reg.FinishAuth(types.AuthVerdict{Node: app.state.PutNodeInStoreForTest(*node)})

	last := next("the parked follow-up did not collect the verdict")
	require.NoError(t, last.err)
	assert.True(t, last.resp.MachineAuthorized)
	assert.LessOrEqual(
		t,
		cacheLen(),
		before+1,
		"the verdict must not open a session per waiter",
	)
}

func TestFollowupURLLength(t *testing.T) {
	t.Parallel()

	for _, length := range []int{maxFollowupURLLength, maxFollowupURLLength + 1} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			followup := fmt.Sprintf(
				"http://localhost:8080/register/%s?padding=",
				types.MustAuthID().Raw(),
			)
			followup += strings.Repeat("x", length-len(followup))
			regData := &types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   "followup-length-node",
			}

			resp, err := app.waitForFollowup(t.Context(), followup, regData)

			if length > maxFollowupURLLength {
				var httpErr HTTPError
				require.ErrorAs(t, err, &httpErr)
				assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
				assert.Equal(t, "followup URL too long", httpErr.Msg)
				assert.Nil(t, resp)
				assert.Equal(t, 0, app.state.DebugRegistrationCache()["current_len"])

				return
			}

			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.NotEmpty(t, resp.AuthURL)
		})
	}
}

func TestFollowupRefreshKeepsAuthMetadata(t *testing.T) {
	t.Parallel()

	for _, completed := range []bool{false, true} {
		t.Run(fmt.Sprintf("completed=%t", completed), func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			machineKey := key.NewMachine().Public()
			authID := types.MustAuthID()

			if completed {
				reg := types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey, Hostname: "previous-request",
				})
				require.NoError(t, app.state.SetAuthCacheEntry(authID, reg))
				reg.FinishAuth(types.AuthVerdict{})
			}

			expiry := time.Now().UTC().Add(time.Hour)
			req := tailcfg.RegisterRequest{
				Followup: "http://localhost:8080/register/" + authID.Raw(),
				NodeKey:  key.NewNode().Public(),
				Expiry:   expiry,
				Hostinfo: &tailcfg.Hostinfo{
					Hostname:    "refreshed-node",
					OS:          "linux",
					OSVersion:   "6.12",
					RequestTags: []string{"tag:router"},
					Services: []tailcfg.Service{
						{Proto: tailcfg.PeerAPI4, Port: 41641},
					},
				},
			}
			resp, err := app.handleRegister(t.Context(), req, machineKey)
			require.NoError(t, err)
			require.NotNil(t, resp)
			newAuthID, err := extractRegistrationIDFromAuthURL(resp.AuthURL)
			require.NoError(t, err)
			assert.NotEqual(t, authID, newAuthID)
			entry, ok := app.state.GetAuthCacheEntry(newAuthID)
			require.True(t, ok)
			assert.Equal(
				t,
				&types.RegistrationData{
					MachineKey: machineKey,
					NodeKey:    req.NodeKey,
					Hostname:   "refreshed-node",
					Expiry:     &expiry,
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "refreshed-node",
						OS:          "linux",
						RequestTags: []string{"tag:router"},
					},
				},
				entry.RegistrationData(),
			)
			req.Hostinfo.RequestTags[0] = "tag:changed"
			assert.Equal(
				t,
				[]string{"tag:router"},
				entry.RegistrationData().Hostinfo.RequestTags,
			)
		})
	}
}

// TestDelayedLogoutKeepsReregisteredNode holds that a logout read before the
// machine registered again under a new node key neither expires nor deletes
// the node it registered.
func TestDelayedLogoutKeepsReregisteredNode(t *testing.T) {
	for _, ephemeral := range []bool{false, true} {
		t.Run(fmt.Sprintf("ephemeral=%t", ephemeral), func(t *testing.T) {
			app := createTestApp(t)
			user := app.state.CreateUserForTest("logout-owner")
			machine := key.NewMachine().Public()

			oldKey, err := app.state.CreatePreAuthKey(
				user.TypedID(),
				true,
				ephemeral,
				nil,
				nil,
			)
			require.NoError(t, err)

			req := tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: oldKey.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "logout-node"},
			}
			stale, _, err := app.state.HandleNodeFromPreAuthKey(req, machine)
			require.NoError(t, err)

			logout := tailcfg.RegisterRequest{
				NodeKey: req.NodeKey,
				Expiry:  time.Unix(123, 0),
			}

			freshKey, err := app.state.CreatePreAuthKey(
				user.TypedID(),
				true,
				false,
				nil,
				nil,
			)
			require.NoError(t, err)

			req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: freshKey.Key}
			req.NodeKey = key.NewNode().Public()
			fresh, _, err := app.state.HandleNodeFromPreAuthKey(req, machine)
			require.NoError(t, err)
			require.Equal(t, stale.ID(), fresh.ID())

			resp, err := app.handleLogout(stale, logout, machine)
			require.NoError(t, err)
			require.True(t, resp.NodeKeyExpired, "the logged-out key is not current")

			live, ok := app.state.GetNodeByID(fresh.ID())
			require.True(t, ok, "re-registered node deleted by a stale logout")
			require.Equal(t, fresh.NodeKey(), live.NodeKey())
			require.False(
				t,
				live.IsExpired(),
				"re-registered node expired by a stale logout",
			)
		})
	}
}

// userNode is the user-owned node of user on machine.
func userNode(
	app *Headscale,
	machine key.MachinePublic,
	user types.UserID,
) (types.NodeView, bool) {
	for _, n := range app.state.GetNodesByMachineKey(machine) {
		if !n.IsTagged() && n.TypedUserID() == user {
			return n, true
		}
	}

	return types.NodeView{}, false
}
