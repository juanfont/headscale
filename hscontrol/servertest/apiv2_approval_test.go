package servertest_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	tsclient "tailscale.com/client/tailscale/v2"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// TestAPIv2DeviceApproval drives approval through the Tailscale clients. The
// setting itself is configuration, which no client can write: the test hook
// flips it and the clients do keys, the device list and authorization.
func TestAPIv2DeviceApproval(t *testing.T) {
	setup := func(t *testing.T) (*servertest.TestServer, *types.User, string, *tsclient.Client) {
		t.Helper()
		srv := servertest.NewServer(t, servertest.WithRealListener())
		owner := srv.CreateUser(t, "approval")
		admin := srv.CreateAPIKey(t, owner)
		sdk := goClient(t, srv.URL, admin)

		requireApprovalMode(t, sdk, false)
		srv.State().SetDeviceApprovalForTesting(true)
		requireApprovalMode(t, sdk, true)

		return srv, owner, admin, sdk
	}

	t.Run("GoClient", func(t *testing.T) {
		srv, owner, _, sdk := setup(t)
		setBaselinePolicy(t, srv)
		ctx := t.Context()

		// The setting cannot change; a request for what it already is applies.
		var apiErr tsclient.APIError

		err := sdk.TailnetSettings().
			Update(ctx, tsclient.UpdateTailnetSettingsRequest{DevicesApprovalOn: new(false)})
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotImplemented, apiErr.Status)

		err = sdk.TailnetSettings().
			Update(ctx, tsclient.UpdateTailnetSettingsRequest{DevicesApprovalOn: new(true)})
		require.NoError(t, err)
		requireApprovalMode(t, sdk, true)

		pending := approvalSDKKey(t, sdk, false)
		admitted := approvalSDKKey(t, sdk, true)
		dut := approvalClient(t, srv, owner, sdk, "sdk-pending", pending.Key, false)
		approvalClient(t, srv, owner, sdk, "sdk-preapproved", admitted.Key, true)

		id := strconv.FormatInt(int64(dut.Netmap().SelfNode.ID()), 10)

		devices, err := sdk.Devices().
			List(ctx, tsclient.WithFilter("authorized", []string{"false"}))
		require.NoError(t, err)
		require.Len(t, devices, 1)
		require.Equal(t, id, devices[0].ID)

		for _, approved := range []bool{true, false, false, true} {
			require.NoError(t, sdk.Devices().SetAuthorized(ctx, id, approved))
			requireApprovalClient(t, sdk, dut, id, approved)
		}

		for _, scope := range []string{"devices:core:read", "devices:core"} {
			secret, c, err := srv.State().
				CreateOAuthClient([]string{scope}, []string{"tag:ci"}, "approval", &owner.ID)
			require.NoError(t, err)

			oauth := &tsclient.Client{
				BaseURL: sdk.BaseURL,
				Tailnet: "-",
				Auth:    &tsclient.OAuth{ClientID: c.ClientID, ClientSecret: secret},
			}
			err = oauth.Devices().SetAuthorized(ctx, id, false)

			if scope == "devices:core:read" {
				var apiErr tsclient.APIError
				require.ErrorAs(t, err, &apiErr)
				require.Equal(t, 403, apiErr.Status)
				requireApprovalClient(t, sdk, dut, id, true)

				continue
			}

			require.NoError(t, err)
			requireApprovalClient(t, sdk, dut, id, false)
		}

		secret, issuer, err := srv.State().CreateOAuthClient(
			[]string{"auth_keys"},
			[]string{"tag:ci"},
			"approval",
			&owner.ID,
		)
		require.NoError(t, err)

		oauth := &tsclient.Client{
			BaseURL: sdk.BaseURL,
			Tailnet: "-",
			Auth:    &tsclient.OAuth{ClientID: issuer.ClientID, ClientSecret: secret},
		}

		var taggedRequest tsclient.CreateKeyRequest

		taggedRequest.Capabilities.Devices.Create.Tags = []string{"tag:ci"}
		tagged, err := oauth.Keys().CreateAuthKey(ctx, taggedRequest)
		require.NoError(t, err)
		taggedDUT := approvalClient(
			t,
			srv,
			owner,
			sdk,
			"sdk-oauth-pending",
			tagged.Key,
			false,
		)
		taggedID := strconv.FormatInt(int64(taggedDUT.Netmap().SelfNode.ID()), 10)
		nodeKey := taggedDUT.Netmap().SelfNode.Key()

		taggedRequest.Capabilities.Devices.Create.Preauthorized = true
		preapproved, err := oauth.Keys().CreateAuthKey(ctx, taggedRequest)
		require.NoError(t, err)
		require.True(t, preapproved.Capabilities.Devices.Create.Preauthorized)
		require.NoError(
			t,
			taggedDUT.Relogin(ctx, preapproved.Key, true, &tailcfg.Hostinfo{
				BackendLogID: "servertest-" + taggedDUT.Name,
				Hostname:     taggedDUT.Name,
			}),
		)
		// A key of an OAuth client never takes a node, so this is another one of
		// the device, which the key approves whole.
		taggedDUT.WaitForCondition(t, "the new node", 10*time.Second,
			func(nm *netmap.NetworkMap) bool { return nm.SelfNode.Key() != nodeKey })

		newID := strconv.FormatInt(int64(taggedDUT.Netmap().SelfNode.ID()), 10)
		require.NotEqual(t, taggedID, newID)
		requireApprovalClient(t, sdk, taggedDUT, newID, true)

		device, err := sdk.Devices().Get(ctx, taggedID)
		require.NoError(t, err)
		require.True(t, device.Authorized)

		// With approval off an ordinary key admits at once and a
		// pre-approved key is still accepted and read back as one.
		srv.State().SetDeviceApprovalForTesting(false)
		requireApprovalMode(t, sdk, false)
		approvalClient(
			t,
			srv,
			owner,
			sdk,
			"sdk-review-off",
			pending.Key,
			true,
		)
		approvalClient(
			t,
			srv,
			owner,
			sdk,
			"sdk-review-off-preapproved",
			approvalSDKKey(t, sdk, true).Key,
			true,
		)
	})

	t.Run("TSCLI", func(t *testing.T) {
		srv, owner, admin, sdk := setup(t)
		run, runAllowErr := tscliRunner(t, srv.URL, admin)
		require.Error(t, runAllowErr("set", "settings", "--devices-approval=false"))
		requireApprovalMode(t, sdk, true)

		for _, preapproved := range []bool{false, true} {
			var k tsclient.Key
			require.NoError(
				t,
				json.Unmarshal(
					[]byte(run(
						"create",
						"key",
						"--type",
						"authkey",
						"--preauthorized="+strconv.FormatBool(
							preapproved,
						),
						"-o",
						"json",
					)),
					&k,
				),
			)
			stored, err := sdk.Keys().Get(t.Context(), k.ID)
			require.NoError(t, err)
			require.Equal(
				t,
				preapproved,
				stored.Capabilities.Devices.Create.Preauthorized,
			)
			dut := approvalClient(
				t,
				srv,
				owner,
				sdk,
				"tscli-"+strconv.FormatBool(preapproved),
				k.Key,
				preapproved,
			)
			id := strconv.FormatInt(int64(dut.Netmap().SelfNode.ID()), 10)

			var inventory []tsclient.Device
			require.NoError(
				t,
				json.Unmarshal(
					[]byte(run("list", "devices", "-o", "json")),
					&inventory,
				),
			)
			require.Contains(t, inventoryIDs(inventory), id)

			for _, approved := range []bool{true, false, true} {
				run(
					"set",
					"device",
					"authorization",
					"--device",
					id,
					"--approve="+strconv.FormatBool(approved),
				)
				requireApprovalClient(t, sdk, dut, id, approved)
			}
		}
	})

	t.Run("Terraform", func(t *testing.T) {
		forEachProvider(t, func(t *testing.T, version string) {
			t.Helper()
			srv, owner, admin, sdk := setup(t)
			tf := newTofu(t, version, srv.URL, admin, approvalTFKeys+approvalTFSettings)
			tf.run("init", "-no-color", "-input=false")
			// The provider cannot manage the setting.
			out, err := tf.cmd("apply", "-auto-approve", "-no-color", "-input=false", "-parallelism=1").
				CombinedOutput()
			require.Errorf(t, err, "%s", out)
			require.Contains(t, string(out), "501")
			requireApprovalMode(t, sdk, true)

			// A configuration that mirrors the server applies.
			approvalTFWrite(
				t,
				tf,
				approvalTFKeys+strings.Replace(approvalTFSettings, "false", "true", 1),
			)
			approvalTFApply(tf)
			tf.assertNoDrift()

			approvalTFWrite(t, tf, approvalTFKeys)
			approvalTFApply(tf)
			tf.assertNoDrift()

			keys := tf.outputs()
			ordinary := approvalClient(
				t,
				srv,
				owner,
				sdk,
				"tf-pending",
				keys.str(t, "ordinary"),
				false,
			)
			approvalClient(
				t,
				srv,
				owner,
				sdk,
				"tf-preapproved",
				keys.str(t, "preapproved"),
				true,
			)

			id := strconv.FormatInt(int64(ordinary.Netmap().SelfNode.ID()), 10)

			for _, approved := range []bool{true, false, true} {
				approvalTFWrite(t, tf, approvalTFKeys+fmt.Sprintf(
					`
resource "tailscale_device_authorization" "subject" {
  device_id  = %q
  authorized = %t
}
`,
					id,
					approved,
				))
				approvalTFApply(tf)
				tf.assertNoDrift()
				requireApprovalClient(t, sdk, ordinary, id, approved)
			}

			require.NoError(t, sdk.Devices().SetAuthorized(t.Context(), id, false))

			// A decision made behind the provider's back is drift it repairs.
			out, err = tf.cmd("plan", "-detailed-exitcode", "-no-color", "-input=false", "-parallelism=1").
				CombinedOutput()

			var exit *exec.ExitError
			require.ErrorAsf(t, err, &exit, "%s", out)
			require.Equal(t, 2, exit.ExitCode(), "%s", out)
			approvalTFApply(tf)
			tf.assertNoDrift()
			requireApprovalClient(t, sdk, ordinary, id, true)

			// Dropping the resource leaves the decision alone.
			approvalTFWrite(t, tf, approvalTFKeys)
			approvalTFApply(tf)
			requireApprovalClient(t, sdk, ordinary, id, true)
		})
	})
}

func inventoryIDs(devices []tsclient.Device) []string {
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.ID)
	}

	return ids
}

func requireApprovalMode(t *testing.T, sdk *tsclient.Client, want bool) {
	t.Helper()
	settings, err := sdk.TailnetSettings().Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, settings.DevicesApprovalOn)
}

func approvalSDKKey(
	t *testing.T,
	sdk *tsclient.Client,
	preapproved bool,
) *tsclient.Key {
	t.Helper()

	var req tsclient.CreateKeyRequest

	req.Capabilities.Devices.Create.Preauthorized = preapproved
	req.Capabilities.Devices.Create.Reusable = true
	key, err := sdk.Keys().CreateAuthKey(t.Context(), req)
	require.NoError(t, err)
	require.NotEmpty(t, key.Key)
	stored, err := sdk.Keys().Get(t.Context(), key.ID)
	require.NoError(t, err)
	require.Equal(t, preapproved, stored.Capabilities.Devices.Create.Preauthorized)
	require.Empty(t, stored.Key)

	return key
}

func approvalClient(
	t *testing.T,
	srv *servertest.TestServer,
	owner *types.User,
	sdk *tsclient.Client,
	name, authKey string,
	want bool,
) *servertest.TestClient {
	t.Helper()
	cl := servertest.NewClient(
		t,
		srv,
		name,
		servertest.WithUser(owner),
		servertest.WithAuthKey(authKey),
	)
	requireApprovalClient(
		t,
		sdk,
		cl,
		strconv.FormatInt(int64(cl.Netmap().SelfNode.ID()), 10),
		want,
	)

	return cl
}

func requireApprovalClient(
	t *testing.T,
	sdk *tsclient.Client,
	cl *servertest.TestClient,
	id string,
	want bool,
) {
	t.Helper()
	dev, err := sdk.Devices().Get(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, id, dev.ID)
	require.Equal(t, want, dev.Authorized)
	cl.WaitForCondition(
		t,
		"device approval on the same connection",
		5*time.Second,
		func(nm *netmap.NetworkMap) bool {
			return nm.SelfNode.Valid() &&
				strconv.FormatInt(int64(nm.SelfNode.ID()), 10) == id &&
				nm.SelfNode.MachineAuthorized() == want
		},
	)
}

const approvalTFSettings = `
resource "tailscale_tailnet_settings" "approval" {
  devices_approval_on = false
}
`

const approvalTFKeys = `
resource "tailscale_tailnet_key" "ordinary" {
  reusable = true
  preauthorized = false
  expiry = 3600
}
resource "tailscale_tailnet_key" "preapproved" {
  reusable = true
  preauthorized = true
  expiry = 3600
}
output "ordinary" {
  value = tailscale_tailnet_key.ordinary.key
  sensitive = true
}
output "preapproved" {
  value = tailscale_tailnet_key.preapproved.key
  sensitive = true
}
`

func approvalTFWrite(t *testing.T, tf *tofu, config string) {
	t.Helper()
	require.NoError(
		t,
		os.WriteFile(filepath.Join(tf.cmd().Dir, "main.tf"), []byte(config), 0o600),
	)
}

func approvalTFApply(tf *tofu) {
	tf.run("apply", "-auto-approve", "-no-color", "-input=false", "-parallelism=1")
}
