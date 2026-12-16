package servertest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

type approvalDeviationKind int

const (
	// settingsWrite: the recorded PATCH of the tailnet settings.
	settingsWrite approvalDeviationKind = iota
	// longDescription: a key description over Headscale's limit.
	longDescription
	// observerSeesAtOnce: a peer the recording hides from a connected node.
	observerSeesAtOnce
	// packetsDenied: a ping the policy drops between nodes that see each other.
	packetsDenied
)

// anyStep makes a deviation hold wherever its request is recorded.
const anyStep = ""

// approvalDeviations is every place the replay does not hold Headscale to
// the recording, and why. Nothing else in this file branches on the name of
// a capture or a step, and a row no step uses fails the replay.
var approvalDeviations = []struct {
	where string // "capture/step", or anyStep
	kind  approvalDeviationKind
	why   string
}{
	{
		anyStep,
		settingsWrite,
		"Tailscale switches approval through PATCH /tailnet/-/settings. " +
			"Headscale takes it from node.device_approval and answers 501, so " +
			"the replay asserts the 501, applies the recorded value with the " +
			"test hook and still compares every recorded GET.",
	},
	{
		anyStep,
		longDescription,
		"Tailscale truncates a key description to 50 characters. Headscale " +
			"refuses it with 422; the replay asserts that and creates the key " +
			"with the description Tailscale stored.",
	},
	{
		"device-approval-credentials/reauth-preapproved",
		observerSeesAtOnce,
		"Two pending devices log in again with a pre-approved key. Tailscale " +
			"approves them but does not tell the connected observer until it " +
			"reconnects, three steps later. Headscale tells it at once.",
	},
	{
		"device-approval-credentials/observe-live-peers",
		observerSeesAtOnce,
		"The same state 45 seconds on: Tailscale's observer still lacks them.",
	},
	{
		"device-approval-routes/deny-policy",
		packetsDenied,
		"Not a difference: the recorded pings time out because an empty " +
			"policy drops the packets, and the replay sends none. It asserts " +
			"the empty packet filter in their place.",
	},
}

// The capture and step name form the test name. A missing capture, changed
// step count, unknown action or action without readback fails the replay.
func TestDeviceApprovalCaptures(t *testing.T) {
	fixtures := map[string]int{
		"device-approval":             19,
		"device-approval-api":         6,
		"device-approval-credentials": 9,
		"device-approval-crossed":     12,
		"device-approval-ordered":     24,
		"device-approval-profiles":    5,
		"device-approval-retained":    16,
		"device-approval-routes":      6,
		"device-approval-siblings":    13,
	}
	files, err := filepath.Glob("testdata/steps/device-approval*.hujson")
	require.NoError(t, err)
	require.Len(t, files, len(fixtures))

	used := make(map[int]bool)

	for name, count := range fixtures {
		t.Run(name, func(t *testing.T) {
			replayApprovalCapture(t, "testdata/steps", name, count, used)
		})
	}

	for i, d := range approvalDeviations {
		require.True(t, used[i], "stale deviation %q: %s", d.where, d.why)
	}
}

func replayApprovalCapture(
	t *testing.T,
	dir, name string,
	count int,
	used map[int]bool,
) {
	t.Helper()

	capture, err := testcapture.Read(filepath.Join(dir, name+".hujson"))
	require.NoError(t, err)
	require.Equal(t, name, capture.TestID)
	require.Len(t, capture.Steps, count)

	r := newApprovalReplay(t)
	r.used = used

	for _, step := range capture.Steps {
		if !t.Run(step.Name, func(t *testing.T) {
			require.Equal(t, "observed", step.Result)

			r.where = name + "/" + step.Name
			r.step(t, step)
		}) {
			return
		}
	}
}

// approvalObserver is the node the captures keep approved and connected to
// watch what the others' approval does to a peer.
const approvalObserver = "existing-observer"

type replayApprovalMachine struct {
	client   *servertest.TestClient
	hostinfo *tailcfg.Hostinfo
	first    string
	active   string
	profiles map[string]persist.Persist
}

type replayApprovalKey struct {
	id, secret, owner string
}

type approvalReplay struct {
	t   *testing.T
	srv *servertest.TestServer
	api *http.Client

	credentials map[string]string
	keys        map[string]replayApprovalKey
	machines    map[string]*replayApprovalMachine
	ids         map[string]string
	nodeKeys    map[string]string
	machineKeys map[string]string
	addresses   map[string]string
	// interactive holds the nodes whose login stopped at its URL.
	interactive map[string]bool

	// where is the "capture/step" being replayed; used marks the rows of
	// approvalDeviations that applied.
	where string
	used  map[int]bool
}

// deviates reports whether the step being replayed is recorded in
// approvalDeviations as differing in kind.
func (r *approvalReplay) deviates(kind approvalDeviationKind) bool {
	for i, d := range approvalDeviations {
		if d.kind == kind && (d.where == anyStep || d.where == r.where) {
			r.used[i] = true

			return true
		}
	}

	return false
}

func newApprovalReplay(t *testing.T) *approvalReplay {
	t.Helper()

	srv := servertest.NewServer(
		t,
		servertest.WithEphemeralTimeout(5*time.Minute),
		servertest.WithNodeStoreBatchTimeout(10*time.Millisecond),
	)
	odin := srv.CreateUser(t, "odin")
	thor := srv.CreateUser(t, "thor")

	return &approvalReplay{
		t:   t,
		srv: srv,
		api: &http.Client{Transport: &http.Transport{DialContext: srv.MemNet().Dial}},
		credentials: map[string]string{
			"admin":     srv.CreateAPIKey(t, odin),
			"user:thor": srv.CreateAPIKey(t, thor),
		},
		keys:        make(map[string]replayApprovalKey),
		machines:    make(map[string]*replayApprovalMachine),
		ids:         make(map[string]string),
		nodeKeys:    make(map[string]string),
		machineKeys: make(map[string]string),
		addresses:   make(map[string]string),
		interactive: make(map[string]bool),
	}
}

func (r *approvalReplay) step(t *testing.T, step testcapture.Step) {
	t.Helper()

	assertions := 0
	// Read registration attempts generated by this step, including every
	// profile switch in the same step.
	previous := make(map[string]int, len(r.machines))
	for name, m := range r.machines {
		previous[name] = len(m.client.RegisterAttempts())
	}

	for _, a := range step.Actions {
		switch a.Kind {
		case "api":
			r.exchange(t, a)

			if a.Method == http.MethodGet ||
				(a.Method == http.MethodPost && a.Path == "/tailnet/-/keys") {
				assertions++
			}
		case "join",
			"login",
			"relogin",
			"switch_profile",
			"shutdown",
			"start",
			"restart":
			if r.clientAction(t, a) {
				assertions++
			}
		case "cli":
			require.Equal(t, "ping", a.Args[0])
			r.peerProbe(t, a)

			assertions++
		case "wait":
			// Live convergence is checked by assertions after the wait.
		default:
			t.Fatalf("unhandled capture action %q", a.Kind)
		}
	}

	for alias, observed := range step.Register {
		if r.machines[alias] == nil {
			// Interactive login deliberately ends before registration.
			require.True(t, r.interactive[alias], "unknown node %s", alias)
			continue
		}

		got := r.machines[alias].client.RegisterAttempts()[previous[alias]:]

		want := approvalRegisterDecisions(observed)
		if len(want) > 0 {
			require.Equal(
				t,
				want,
				approvalRegisterDecisions(got),
				"%s register decisions",
				alias,
			)

			assertions++
		}
	}

	for alias, observed := range step.Captures {
		m := r.machines[alias]

		switch observed.BackendState {
		case "Running", "NeedsMachineAuth":
			require.NotNil(t, m, "captured live client %s", alias)
			require.NotNil(t, observed.Netmap, "captured live map %s", alias)
			require.True(
				t,
				observed.Netmap.SelfNode.Valid(),
				"captured live self %s",
				alias,
			)

			id := r.addresses[observed.Netmap.SelfNode.Addresses().At(0).Addr().String()]
			require.NotEmpty(t, id, "captured self identity %s", alias)

			approved := observed.BackendState == "Running"

			m.client.WaitForCondition(
				t,
				"self authorization and active profile",
				5*time.Second,
				func(nm *netmap.NetworkMap) bool {
					return nm.SelfNode.Valid() &&
						strconv.FormatInt(int64(nm.SelfNode.ID()), 10) == id &&
						nm.SelfNode.MachineAuthorized() == approved &&
						(approved || len(nm.Peers) == 0)
				},
			)

			assertions++
		case "NeedsLogin", "Stopped":
			// A stopped or deleted profile can retain a cached self map.
			if m != nil && observed.Netmap != nil && observed.Netmap.SelfNode.Valid() {
				require.Empty(t, m.active)
			}
		}

		if alias == approvalObserver && observed.BackendState == "Running" {
			r.checkObserverPeers(t, step, m, observed.Netmap)
			r.checkOffers(t, m.client, observed.Netmap)
		}
	}

	require.Positive(t, assertions, "step must assert a captured observation")
}

func approvalRegisterDecisions(attempts []testcapture.RegisterAttempt) []bool {
	var decisions []bool

	for _, a := range attempts {
		if a.MachineAuthorized != nil {
			decisions = append(decisions, *a.MachineAuthorized)
		}
	}

	return decisions
}

var captureApprovalLabel = regexp.MustCompile(`\{(device|key):([^}]+)\}`)

func (r *approvalReplay) exchange(t *testing.T, a testcapture.Action) {
	t.Helper()

	path := captureApprovalLabel.ReplaceAllStringFunc(
		a.Path,
		func(label string) string {
			p := captureApprovalLabel.FindStringSubmatch(label)
			if p[1] == "key" {
				require.NotEmpty(t, r.keys[p[2]].id)
				return r.keys[p[2]].id
			}

			require.NotEmpty(t, r.ids[label], "unmapped device %s", label)

			return r.ids[label]
		},
	)

	req, err := http.NewRequestWithContext(
		t.Context(),
		a.Method,
		r.srv.URL+"/api/v2"+path,
		bytes.NewReader(a.Body),
	)
	require.NoError(t, err)

	apiKey := r.credentials[a.Principal]
	require.NotEmpty(t, apiKey, "unmapped principal %s", a.Principal)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.api.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	if a.Method == http.MethodPatch && a.Path == "/tailnet/-/settings" &&
		r.deviates(settingsWrite) {
		require.Equal(t, http.StatusOK, a.Status)
		require.Equal(t, http.StatusNotImplemented, resp.StatusCode, "%s", raw)

		var body struct {
			DevicesApprovalOn *bool `json:"devicesApprovalOn"`
		}
		readApprovalJSON(t, a.Body, &body)
		require.NotNil(t, body.DevicesApprovalOn)
		r.srv.State().SetDeviceApprovalForTesting(*body.DevicesApprovalOn)

		return
	}

	if a.Key != "" && resp.StatusCode == http.StatusUnprocessableEntity &&
		r.deviates(longDescription) {
		var body apiv2.CreateKeyRequest
		readApprovalJSON(t, a.Body, &body)
		require.Greater(t, len(body.Description), 50)
		require.Contains(t, string(raw), "expected length <= 50 (body.description)")
		// SaaS truncates this field. Use its recorded description to replay enrollment.
		var observed apiv2.Key
		readApprovalJSON(t, a.Response, &observed)
		body.Description = observed.Description
		a.Body, err = json.Marshal(body)
		require.NoError(t, err)
		r.exchange(t, a)

		return
	}

	require.Equal(t, a.Status, resp.StatusCode, "%s %s: %s", a.Method, a.Path, raw)

	switch {
	case strings.HasSuffix(a.Path, "/authorized"):
		require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		require.JSONEq(t, string(a.Response), string(raw))
	case a.Method == http.MethodDelete:
		for label, id := range r.ids {
			if path == "/device/"+id {
				for _, m := range r.machines {
					if m.active != "" && m.client.Netmap() != nil &&
						strconv.FormatInt(
							int64(m.client.Netmap().SelfNode.ID()),
							10,
						) == r.ids[label] {
						m.client.Disconnect(t)
						delete(m.profiles, m.active)
						m.active = ""
					}
				}
			}
		}
	case a.Path == "/tailnet/-/settings":
		var want, got apiv2.TailnetSettings
		readApprovalJSON(t, a.Response, &want)
		readApprovalJSON(t, raw, &got)
		require.Equal(t, want.DevicesApprovalOn, got.DevicesApprovalOn)
	case strings.HasPrefix(a.Path, "/tailnet/-/devices"):
		r.inventory(t, a.Response, raw, strings.Contains(a.Path, "fields=all"))
	case strings.HasPrefix(a.Path, "/tailnet/-/keys"):
		var want, got apiv2.Key
		readApprovalJSON(t, a.Response, &want)
		readApprovalJSON(t, raw, &got)
		require.Equal(
			t,
			want.Capabilities.Devices.Create.Preauthorized,
			got.Capabilities.Devices.Create.Preauthorized,
		)
		require.Equal(
			t,
			want.Capabilities.Devices.Create.Reusable,
			got.Capabilities.Devices.Create.Reusable,
		)
		require.Equal(
			t,
			want.Capabilities.Devices.Create.Ephemeral,
			got.Capabilities.Devices.Create.Ephemeral,
		)

		if a.Method == http.MethodPost {
			require.NotEmpty(t, got.Key)

			owner := strings.TrimPrefix(a.Principal, "user:")
			if a.Principal == "admin" {
				owner = "odin"
			}

			r.keys[a.Key] = replayApprovalKey{got.ID, got.Key, owner}
		} else {
			require.Empty(t, got.Key)
		}
	case strings.HasSuffix(a.Path, "/routes") && a.Method == http.MethodGet:
		var want, got apiv2.DeviceRoutes
		readApprovalJSON(t, a.Response, &want)
		readApprovalJSON(t, raw, &got)
		require.ElementsMatch(t, want.Enabled, got.Enabled)
		require.ElementsMatch(t, want.Advertised, got.Advertised)
	case a.Path == "/tailnet/-/acl" || strings.HasSuffix(a.Path, "/routes"):
		// The following netmap and route reads assert these writes.
	default:
		t.Fatalf("unhandled API observation %s %s", a.Method, a.Path)
	}
}

func readApprovalJSON(t *testing.T, raw []byte, dst any) {
	t.Helper()
	require.NoError(t, json.Unmarshal(raw, dst))
}

func (r *approvalReplay) inventory(t *testing.T, wantJSON, gotJSON []byte, full bool) {
	t.Helper()

	type inventory struct{ Devices []apiv2.Device }

	var want, got inventory
	readApprovalJSON(t, wantJSON, &want)
	readApprovalJSON(t, gotJSON, &got)
	require.Len(t, got.Devices, len(want.Devices))

	byID := make(map[string]apiv2.Device, len(got.Devices))
	for _, d := range got.Devices {
		byID[d.ID] = d
	}

	for _, d := range want.Devices {
		id := r.ids[d.ID]
		if id == "" {
			user, _, _ := strings.Cut(d.User, "@")
			for candidateID, candidate := range byID {
				if d.Hostname == candidate.Hostname && user == candidate.User &&
					!slices.Contains(slices.Collect(maps.Values(r.ids)), candidateID) {
					require.Empty(t, id, "ambiguous captured row %s", d.ID)
					id = candidateID
				}
			}

			require.NotEmpty(t, id, "missing captured row %v", d)
			r.ids[d.ID] = id
		}

		actual, present := byID[id]
		require.True(t, present, "missing %s", d.ID)
		delete(byID, id)
		require.Equal(t, d.Authorized, actual.Authorized, "%s authorization", d.ID)
		require.Equal(t, d.IsEphemeral, actual.IsEphemeral, "%s ephemeral", d.ID)
		require.ElementsMatch(t, d.Tags, actual.Tags)

		if full {
			require.NotNil(t, actual.AdvertisedRoutes)
			require.NotNil(t, actual.EnabledRoutes)
			require.ElementsMatch(t, d.AdvertisedRoutes, actual.AdvertisedRoutes)
			require.ElementsMatch(t, d.EnabledRoutes, actual.EnabledRoutes)
			require.Equal(t, d.SSHEnabled, actual.SSHEnabled)
		}

		bindApprovalIdentity(t, r.machineKeys, d.MachineKey, actual.MachineKey)
		bindApprovalIdentity(t, r.nodeKeys, d.NodeKey, actual.NodeKey)

		for _, addr := range d.Addresses {
			r.addresses[addr] = actual.ID
		}
	}

	require.Empty(t, byID)
}

func bindApprovalIdentity(t *testing.T, labels map[string]string, label, value string) {
	t.Helper()
	require.NotEmpty(t, label)

	if seen := labels[label]; seen != "" {
		require.Equal(t, seen, value, "stable %s", label)
		return
	}

	for other, seen := range labels {
		require.NotEqual(t, seen, value, "%s and %s must be distinct", label, other)
	}

	labels[label] = value
}

var errReplayLoginStart = errors.New("stop at recorded login start")

func (r *approvalReplay) clientAction(t *testing.T, a testcapture.Action) bool {
	t.Helper()

	m := r.machines[a.Node]
	k := r.keys[a.Key]
	opts := []servertest.ClientOption{
		servertest.WithUser(&types.User{}),
		servertest.WithoutNetmapHistory(),
		servertest.WithDeltaUpdates(),
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	switch a.Kind {
	case "join":
		hostinfo := &tailcfg.Hostinfo{
			Hostname:     a.Hostname,
			BackendLogID: "servertest-" + a.Node,
		}
		for _, p := range a.Routes {
			hostinfo.RoutableIPs = append(
				hostinfo.RoutableIPs,
				netip.MustParsePrefix(p),
			)
		}

		opts = append(opts, servertest.WithHostinfo(hostinfo))
		if a.Key == "" {
			c, err := servertest.TryNewClient(
				r.t,
				r.srv,
				a.Node,
				append(opts, servertest.WithInteractiveLogin(func(id string) error {
					require.NotEmpty(t, id)
					return errReplayLoginStart
				}))...)
			require.ErrorIs(t, err, errReplayLoginStart)
			require.NotEmpty(t, c.RegisterAttempts())
			require.NotEmpty(t, c.RegisterAttempts()[0].AuthURL)
			require.Nil(t, c.Netmap())

			r.interactive[a.Node] = true

			return true
		}

		require.NotEmpty(t, k.secret)
		c := servertest.NewClient(
			r.t,
			r.srv,
			a.Node,
			append(opts, servertest.WithAuthKey(k.secret))...)
		r.machines[a.Node] = &replayApprovalMachine{
			client: c, hostinfo: hostinfo, first: k.owner, active: k.owner,
			profiles: map[string]persist.Persist{k.owner: c.Persist()},
		}
	case "login":
		require.NotEmpty(t, k.secret)
		require.NoError(
			t,
			m.client.Login(
				ctx,
				persist.Persist{},
				k.secret,
				controlclient.LoginDefault,
				m.hostinfo,
				nil,
			),
		)
		m.profiles[k.owner], m.active = m.client.Persist(), k.owner
	case "relogin":
		require.NotEmpty(t, k.secret)
		require.NoError(t, m.client.Relogin(ctx, k.secret, a.Force, m.hostinfo))
		m.profiles[m.active] = m.client.Persist()
	case "switch_profile":
		var owner string

		switch a.Args[0] {
		case "new":
			m.client.Disconnect(t)
			m.active = ""

			return false
		case "back":
			owner = m.first
		case "a1", "a2":
			owner = "odin"
		case "b1", "b2":
			owner = "thor"
		default:
			t.Fatalf("unknown profile %q", a.Args[0])
		}

		profile, ok := m.profiles[owner]
		require.True(t, ok)
		require.NoError(
			t,
			m.client.Login(
				ctx,
				profile,
				"",
				controlclient.LoginDefault,
				m.hostinfo,
				nil,
			),
		)
		m.active = owner
	case "shutdown":
		m.client.Disconnect(t)
	case "restart", "start":
		require.NoError(t, m.client.Restart(ctx, m.hostinfo))
	}

	return false
}

// The capture's ICMP probes supply the expected adjacency in each direction.
// This replay checks control visibility. Stock clients exercise packets.
func (r *approvalReplay) peerProbe(t *testing.T, a testcapture.Action) {
	t.Helper()
	require.NotNil(t, a.Exit)
	id := r.addresses[a.Args[len(a.Args)-1]]
	require.NotEmpty(t, id, "unmapped ping target")

	m := r.machines[a.Node]
	require.NotNil(t, m)

	// A ping that timed out was sent: the client knew the peer and got no
	// answer. Every other failure is a peer the client did not have.
	timedOut := strings.Contains(a.Output, "timed out")
	want := *a.Exit == 0 || timedOut

	if a.Output == "Logged out." {
		require.Empty(t, m.active)
		require.False(t, want)

		return
	}

	if !want && a.Node == approvalObserver && r.deviates(observerSeesAtOnce) {
		want = true
	}

	if timedOut && r.deviates(packetsDenied) {
		self := m.client.Netmap().SelfNode
		node, ok := r.srv.State().GetNodeByNodeKey(self.Key())
		require.True(t, ok)

		filter, err := r.srv.State().FilterForNode(node)
		require.NoError(t, err)
		require.Empty(t, filter)
	}

	m.client.WaitForCondition(
		t,
		"captured reachability to node "+id,
		5*time.Second,
		func(nm *netmap.NetworkMap) bool {
			visible := slices.ContainsFunc(
				nm.Peers,
				func(peer tailcfg.NodeView) bool { return strconv.FormatInt(int64(peer.ID()), 10) == id },
			)

			return visible == want
		},
	)
}

func (r *approvalReplay) checkObserverPeers(
	t *testing.T,
	step testcapture.Step,
	observer *replayApprovalMachine,
	captured *netmap.NetworkMap,
) {
	t.Helper()

	want := make(map[string]bool, len(captured.Peers))
	for _, peer := range captured.Peers {
		require.Positive(t, peer.Addresses().Len())
		id := r.addresses[peer.Addresses().At(0).Addr().String()]
		require.NotEmpty(t, id, "unmapped captured observer peer %s", peer.ID())
		want[id] = true
	}

	// The observer's own pings name the peers the recording hides from it.
	if r.deviates(observerSeesAtOnce) {
		for _, action := range step.Actions {
			if action.Kind == "cli" && action.Node == approvalObserver {
				want[r.addresses[action.Args[len(action.Args)-1]]] = true
			}
		}
	}

	observer.client.WaitForCondition(
		t,
		"complete observer peer set",
		5*time.Second,
		func(nm *netmap.NetworkMap) bool {
			got := make(map[string]bool, len(nm.Peers))
			for _, peer := range nm.Peers {
				got[strconv.FormatInt(int64(peer.ID()), 10)] = true
			}

			if !maps.Equal(want, got) {
				t.Logf("observer peers = %v, want %v", got, want)

				return false
			}

			return true
		},
	)
}

func (r *approvalReplay) checkOffers(
	t *testing.T,
	c *servertest.TestClient,
	captured *netmap.NetworkMap,
) {
	t.Helper()

	want := make([]netip.Prefix, 0, len(captured.Peers))

	var primary []netip.Prefix

	for _, peer := range captured.Peers {
		want = append(want, approvalOfferedRoutes(peer)...)
		primary = append(primary, peer.PrimaryRoutes().AsSlice()...)
	}

	slices.SortFunc(want, netip.Prefix.Compare)
	slices.SortFunc(primary, netip.Prefix.Compare)
	c.WaitForCondition(
		t,
		"captured serving routes",
		5*time.Second,
		func(nm *netmap.NetworkMap) bool {
			got := make([]netip.Prefix, 0, len(nm.Peers))

			var gotPrimary []netip.Prefix

			for _, peer := range nm.Peers {
				got = append(got, approvalOfferedRoutes(peer)...)
				gotPrimary = append(gotPrimary, peer.PrimaryRoutes().AsSlice()...)
			}

			slices.SortFunc(got, netip.Prefix.Compare)
			slices.SortFunc(gotPrimary, netip.Prefix.Compare)

			if !slices.Equal(got, want) || !slices.Equal(gotPrimary, primary) {
				t.Logf(
					"routes %v, primary %v; want %v, primary %v",
					got,
					gotPrimary,
					want,
					primary,
				)

				return false
			}

			return true
		},
	)
}

func approvalOfferedRoutes(peer tailcfg.NodeView) []netip.Prefix {
	var routes []netip.Prefix

	for _, p := range peer.AllowedIPs().All() {
		if !slices.Contains(peer.Addresses().AsSlice(), p) {
			routes = append(routes, p)
		}
	}

	return routes
}
