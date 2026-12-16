// Package android runs the official Tailscale Android app against headscale.
//
// It lives in its own package so the arm64 integration matrix generator,
// which only scans integration/*_test.go, never schedules it: the emulator
// needs an x86_64 host with KVM.
package android

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/integration"
	"github.com/juanfont/headscale/integration/androidic"
	"github.com/juanfont/headscale/integration/dockertestutil"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

const user = "user1"

// authIDRe finds the auth ID in the command that headscale's register page
// shows; only its prefix is a promise.
var authIDRe = regexp.MustCompile(`hskey-authreq-\S+`)

// androidSkip skips unless running under hi with an APK to test, which
// also means the host was set up with KVM for it.
func androidSkip(t *testing.T) string {
	t.Helper()

	if !dockertestutil.IsRunningInContainer() || testing.Short() {
		t.Skip("not running in docker, skipping")
	}

	apk := os.Getenv("HEADSCALE_INTEGRATION_ANDROID_APK")
	if apk == "" {
		t.Skip("HEADSCALE_INTEGRATION_ANDROID_APK not set, skipping")
	}

	return apk
}

type env struct {
	scenario  *integration.Scenario
	headscale integration.ControlServer
	peer      integration.TailscaleClient
	android   *androidic.AndroidInContainer

	// controlURL is what a user would type into the app.
	controlURL string
}

// caStore is where the headscale CA is installed on the device; noTLS
// serves plain HTTP instead.
type caStore int

const (
	noTLS caStore = iota
	userCA
	systemCA
)

// setup starts headscale, one Linux peer serving HTTP on port 80 and the
// emulator with the app installed. Unless ca is noTLS, headscale serves
// HTTPS from a private CA installed in the given device store.
func setup(t *testing.T, apk string, ca caStore, extra ...hsic.Option) *env {
	t.Helper()

	hsOpts := append([]hsic.Option{
		hsic.WithTestName("android"),
		// The app always dials DERP over TLS; public relays keep the
		// data plane independent of which CA the device trusts.
		hsic.WithPublicDERP(),
	}, extra...)
	if ca == noTLS {
		hsOpts = append(hsOpts, hsic.WithoutTLS())
	}

	scenario, err := integration.NewScenario(integration.ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{user},
		Versions:     []string{"unstable"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { scenario.ShutdownAssertNoPanics(t) })

	err = scenario.CreateHeadscaleEnv([]tsic.Option{tsic.WithWebserver(80)}, hsOpts...)
	require.NoError(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	peers, err := scenario.ListTailscaleClients()
	require.NoError(t, err)
	require.Len(t, peers, 1)

	android, err := androidic.New(
		scenario.Pool(),
		androidic.WithNetwork(scenario.Networks()[0]),
	)
	if android != nil {
		// Registered after the scenario so it runs first: the container
		// must leave the network before the scenario removes it.
		t.Cleanup(func() {
			_, _, err := android.Shutdown()
			if err != nil {
				t.Logf("shutting down android container: %s", err)
			}
		})
	}

	require.NoError(t, err)

	// Runs before the shutdown above: any app crash fails the test.
	t.Cleanup(func() {
		crashes, err := android.Crashes()
		assert.NoError(t, err)
		assert.Empty(t, crashes, "Tailscale Android app crashed")
	})

	require.NoError(t, android.Install(apk))

	version, err := android.Version()
	require.NoError(t, err)
	t.Logf("Tailscale Android version: %s", version)

	e := &env{
		scenario:  scenario,
		headscale: headscale,
		peer:      peers[0],
		android:   android,
		// The TLS certificate only names the hostname; plain HTTP uses the
		// IP so it does not depend on the guest resolving container names.
		controlURL: headscale.GetIPEndpoint(),
	}

	// The TLS certificate only names the hostname.
	if ca != noTLS {
		require.NoError(
			t,
			android.AddHost(
				headscale.GetHostname(),
				headscale.GetIPInNetwork(scenario.Networks()[0]),
			),
		)
	}

	switch ca {
	case noTLS:
	case userCA:
		require.NoError(t, android.InstallUserCA(headscale.GetCert()))

		e.controlURL = headscale.GetEndpoint()
	case systemCA:
		require.NoError(t, android.InstallSystemCA(headscale.GetCert()))

		e.controlURL = headscale.GetEndpoint()
	}

	return e
}

// openAccountMenu navigates from a fresh install to the Accounts screen's
// overflow menu, where the alternate server and auth key entries live.
func (e *env) openAccountMenu(t *testing.T) {
	t.Helper()

	e.tapPast(t, "Open settings", "Accounts")
	e.tapPast(t, "Accounts", "menu")
	require.NoError(t, e.android.Tap("menu"))
}

// dismissIntro taps through the intro screen, if shown, until next is.
func (e *env) dismissIntro(t *testing.T, next string) {
	t.Helper()

	e.tapPast(t, "Get Started", next)
}

// tapPast taps label until one of next is on screen. Each step reads one
// screen: next wins, then the system's not-responding dialog ("Wait") and
// the intro ("Get Started") are answered, then label is tapped. The intro
// can appear over the main screen after its first frame, taps during its
// entry animation can be dropped, and overloaded emulators can drop the
// app to the launcher.
func (e *env) tapPast(t *testing.T, label string, next ...string) {
	t.Helper()

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		on, err := e.android.FirstVisible(next...)
		if !assert.NoError(c, err) || on != "" {
			return
		}

		tapped, err := e.android.TapAnyOf("Wait", "Get Started", label)
		if !assert.NoError(c, err) {
			return
		}

		if tapped == "" {
			if front, _ := e.android.InForeground(androidic.Package); !front {
				_ = e.android.Launch()
			}
		}

		assert.Fail(c, "still before "+strings.Join(next, "|"), "tapped %q", tapped)
	}, 2*time.Minute, 2*time.Second, "never got past %q to %v", label, next)
}

// leaveBrowser closes the login Custom Tab as a user would, until the app
// is back in front. Back does not close it on every Android release and a
// tap can land before the tab is ready, so it retries.
func (e *env) leaveBrowser(t *testing.T) {
	t.Helper()

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		inBrowser, err := e.android.InForeground("com.android.chrome")
		if !assert.NoError(c, err) || !inBrowser {
			return
		}

		closed, err := e.android.TapAnyOf("Close tab")
		if err == nil && closed == "" {
			err = e.android.Back()
		}

		assert.NoError(c, err)
		assert.Fail(c, "browser still in front")
	}, time.Minute, 2*time.Second, "could not leave the login browser")
}

// setControlURL drives the "Use an alternate server" dialog, the path users
// report as silently failing (tailscale/tailscale#15660).
func (e *env) setControlURL(t *testing.T) {
	t.Helper()

	e.openAccountMenu(t)
	require.NoError(t, e.android.Tap("Use an alternate server"))
	require.NoError(t, e.android.EnterText(e.controlURL))
	require.NoError(t, e.android.Tap("Add account"))
}

// androidNode waits for the Android node to be registered and online.
func (e *env) androidNode(t *testing.T) *clientv0.Node {
	t.Helper()

	var node *clientv0.Node

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := e.headscale.ListNodes()
		assert.NoError(c, err)

		node = nil

		for _, n := range nodes {
			// Linux peers are tsic containers, named ts-*.
			if !strings.HasPrefix(n.Hostname, "ts-") {
				node = n
			}
		}

		if assert.NotNil(c, node, "android node not registered") {
			assert.True(c, node.ConnectedToControl, "android node not online")
		}
	}, 2*time.Minute, 2*time.Second)

	require.NotNil(t, node)
	require.NotEmpty(t, node.Addresses)

	return node
}

// assertReachable checks the data plane end to end: the Linux peer pings
// the Android node through the tailnet.
func (e *env) assertReachable(t *testing.T, node *clientv0.Node) {
	t.Helper()

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		// Some versions leave the VPN off after login.
		if ok, _ := e.android.HasText("Connect"); ok {
			_ = e.android.Tap("Connect")
		}

		// The emulator sits behind NAT, so the path may be direct or
		// relayed; tsic's modes each reject the other, so try both.
		ip := node.Addresses[0]
		timeout := tsic.WithPingTimeout(5 * time.Second)

		err := e.peer.Ping(ip, timeout, tsic.WithPingUntilDirect(false))
		if err != nil {
			err = e.peer.Ping(ip, timeout)
		}

		assert.NoError(c, err)
	}, 2*time.Minute, 5*time.Second, "peer cannot reach android node")
}

func clientFor(
	t *testing.T,
	clients []integration.TailscaleClient,
	hostname string,
) integration.TailscaleClient {
	t.Helper()

	for _, c := range clients {
		if c.Hostname() == hostname {
			return c
		}
	}

	require.FailNow(t, "no client for "+hostname)

	return nil
}

func (e *env) authKey(t *testing.T) string {
	t.Helper()

	return e.newAuthKey(t).Key
}

func (e *env) newAuthKey(t *testing.T) *clientv0.CreatedAuthKey {
	t.Helper()

	users, err := e.headscale.ListUsers()
	require.NoError(t, err)
	require.Len(t, users, 1)

	userID, err := strconv.ParseUint(users[0].Id, 10, 64)
	require.NoError(t, err)

	key, err := e.headscale.CreateAuthKey(userID, false, false)
	require.NoError(t, err)

	return key
}

func TestAndroidLoginCustomControlURL(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	e.loginInteractive(t)
}

// loginInteractive logs in through the alternate server dialog and the
// interactive registration it starts, returning the registered node.
func (e *env) loginInteractive(t *testing.T) *clientv0.Node {
	t.Helper()

	require.NoError(t, e.android.Launch())
	e.setControlURL(t)

	// The app hands the register URL to a browser; read the command the
	// page shows there and run it, as the user does. The server's log
	// hides the ID.
	authID, err := e.android.WaitForMatch(authIDRe)
	require.NoError(t, err, "the register page never showed its command")

	_, err = e.headscale.Execute([]string{
		"headscale", "auth", "register", authID, user,
	})
	require.NoError(t, err)

	node := e.androidNode(t)
	e.assertReachable(t, node)

	return node
}

// twoNamedPeers adds a second Linux peer, gives both peers recognisable
// names and waits until the app lists them. It returns their nodes, the
// scenario's clients and the names, in the same order as the nodes.
func (e *env) twoNamedPeers(
	t *testing.T,
) ([]*clientv0.Node, []integration.TailscaleClient, []string) {
	t.Helper()

	require.NoError(t, e.scenario.CreateTailscaleNodesInUser(
		user,
		"unstable",
		1,
		tsic.WithNetwork(e.scenario.Networks()[0]),
	))

	clients, err := e.scenario.ListTailscaleClients(user)
	require.NoError(t, err)
	require.Len(t, clients, 2)

	for _, c := range clients {
		if c.Hostname() != e.peer.Hostname() {
			require.NoError(t, c.Login(e.headscale.GetEndpoint(), e.authKey(t)))
			require.NoError(t, c.WaitForRunning(time.Minute))
		}
	}

	nodes, err := e.headscale.ListNodes()
	require.NoError(t, err)

	var peers []*clientv0.Node

	for _, n := range nodes {
		if strings.HasPrefix(n.Hostname, "ts-") {
			peers = append(peers, n)
		}
	}

	require.Len(t, peers, 2)

	names := []string{"renamed-peer-a", "renamed-peer-b"}

	for i, p := range peers {
		_, err := e.headscale.Execute([]string{
			"headscale", "nodes", "set", p.Id, "--name", names[i],
		})
		require.NoError(t, err)
	}

	require.NoError(t, e.android.Launch())

	for _, name := range names {
		_, err = e.android.WaitForAny(name)
		require.NoError(t, err, "app does not show renamed peer %s", name)
	}

	return peers, clients, names
}

// TestAndroidPeerRemovedWhileOffline removes a peer while the device has
// no map session, so the removal can only reach it through the full map
// its next session starts with: what any control server, Tailscale SaaS
// included, sends a reconnecting client. The app must drop the peer.
func TestAndroidPeerRemovedWhileOffline(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	e.loginMDM(t)

	peers, _, names := e.twoNamedPeers(t)

	require.NoError(t, e.android.SetNetwork(false))

	// Losing the network does not close the device's control connection:
	// the emulator's NAT keeps it open, and some app versions do not close
	// it themselves, so headscale would see a live session for minutes.
	// Closing it on headscale's side ends the session the way a real
	// network drop eventually does.
	androidIP := e.android.IPInNetwork(e.scenario.Networks()[0])

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		_, _ = e.headscale.Execute([]string{"ss", "-K", "dst", androidIP})

		nodes, err := e.headscale.ListNodes()
		assert.NoError(c, err)

		for _, n := range nodes {
			if !strings.HasPrefix(n.Hostname, "ts-") {
				assert.False(c, n.ConnectedToControl, "device still has a map session")
			}
		}
	}, 3*time.Minute, 5*time.Second)

	id, err := strconv.ParseUint(peers[0].Id, 10, 64)
	require.NoError(t, err)
	require.NoError(t, e.headscale.DeleteNode(id))

	require.NoError(t, e.android.SetNetwork(true))

	// Back online with the remaining peer: the new session is live.
	_, err = e.android.WaitForAny(names[1])
	require.NoError(t, err)
	e.androidNode(t)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		ok, err := e.android.HasText(names[0])
		assert.NoError(c, err)
		assert.False(c, ok)
	}, time.Minute, 2*time.Second, "app still shows %s, removed while it was offline", names[0])
}

// TestAndroidPeerChanges pushes incremental netmap changes at a logged-in
// app and checks it renders them and survives: peer changes are where
// client-side parsing bugs have crashed the app before. Removing a peer
// while others remain and removing the last one take different paths in
// the client, so both are covered.
func TestAndroidPeerChanges(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	android := e.loginInteractive(t)

	peers, clients, names := e.twoNamedPeers(t)

	for i, p := range peers {
		id, err := strconv.ParseUint(p.Id, 10, 64)
		require.NoError(t, err)
		require.NoError(t, e.headscale.DeleteNode(id))

		// A Linux client on the same tailscale version as the app must
		// drop the peer too; if it does and the app does not, headscale
		// delivered the removal and the fault is in the app.
		if i == 0 {
			witness := clientFor(t, clients, peers[1].Hostname)

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				status, err := witness.Status()
				if !assert.NoError(c, err) {
					return
				}

				for _, k := range status.Peers() {
					assert.NotEqual(c, p.Hostname, status.Peer[k].HostName)
				}
			}, time.Minute, 2*time.Second, "Linux witness still has deleted peer %s", names[i])
		}

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			ok, err := e.android.HasText(names[i])
			assert.NoError(c, err)
			assert.False(c, ok)
		}, time.Minute, 2*time.Second,
			"app still shows deleted peer %s (%d peers left)", names[i], len(peers)-i-1)
	}

	assert.Equal(t, android.Id, e.androidNode(t).Id)
}

func TestAndroidLoginAuthKey(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)
	require.NoError(t, e.android.Launch())

	e.loginAuthKey(t)
}

// enterAuthKey submits key in the "Use an auth key" dialog. The app sends it
// to its current control server and keeps no copy: any later login is
// interactive.
func (e *env) enterAuthKey(t *testing.T, key string) {
	t.Helper()

	e.openAccountMenu(t)
	e.submitAuthKey(t, key)
}

// submitAuthKey fills in the auth key dialog from the open account menu.
func (e *env) submitAuthKey(t *testing.T, key string) {
	t.Helper()

	require.NoError(t, e.android.Tap("Use an auth key"))
	require.NoError(t, e.android.EnterText(key))
	require.NoError(t, e.android.Tap("Add account"))
}

// openProfile navigates a logged-in app to its Accounts screen. A profile
// replaces the settings icon with the avatar and the Accounts row with the
// login; hsic gives every user this email.
func (e *env) openProfile(t *testing.T) {
	t.Helper()

	const login = user + "@test.no"

	require.NoError(t, e.android.Launch())
	e.tapPast(t, "Settings", "DNS settings")
	e.tapPast(t, login, "Log out")
}

// useControlURL points the app at headscale and backs out of the browser
// the interactive login opens, as a user about to enter an auth key would.
func (e *env) useControlURL(t *testing.T) {
	t.Helper()

	e.setControlURL(t)
	require.NoError(
		t,
		e.android.WaitForBrowser(),
		"app did not start an interactive login",
	)
	e.leaveBrowser(t)
}

// loginAuthKey logs in with an auth key the documented way, alternate
// server first, returning the registered node. Nothing completes the
// interactive registration, so a node only appears if the key was used.
func (e *env) loginAuthKey(t *testing.T) *clientv0.Node {
	t.Helper()

	e.useControlURL(t)
	e.enterAuthKey(t, e.authKey(t))

	node := e.androidNode(t)
	e.assertReachable(t, node)

	return node
}

// TestAndroidLoginAuthKeyPadded logs in with a key carrying the trailing
// space a paste or a keyboard leaves. The app sends the field untrimmed and
// shows no error for a refused key.
func TestAndroidLoginAuthKeyPadded(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)
	require.NoError(t, e.android.Launch())

	e.useControlURL(t)
	e.enterAuthKey(t, e.authKey(t)+" ")

	e.assertReachable(t, e.androidNode(t))
}

// TestAndroidLoginAuthKeyBeforeControlURL enters an auth key before the
// alternate server. The app sends that key to its default control server
// and drops it, so setting the server afterwards starts an interactive
// login: what users report as the key being ignored
// (tailscale/tailscale#15660). The documented order must still work.
func TestAndroidLoginAuthKeyBeforeControlURL(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)
	require.NoError(t, e.android.Launch())

	e.enterAuthKey(t, e.authKey(t))

	e.loginAuthKey(t)
}

// TestAndroidLoginAuthKeyRejected enters a key headscale refuses. The app
// shows no error, and "Reauthenticate" does not retry with a key: it starts
// an interactive login. A good key must still log in afterwards.
func TestAndroidLoginAuthKeyRejected(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)
	require.NoError(t, e.android.Launch())

	revoked := e.newAuthKey(t)

	id, err := strconv.ParseUint(revoked.Id, 10, 64)
	require.NoError(t, err)
	require.NoError(t, e.headscale.DeleteAuthKey(id))

	e.useControlURL(t)
	e.enterAuthKey(t, revoked.Key)

	e.tapPast(t, "Open settings", "Accounts")
	e.tapPast(t, "Accounts", "Reauthenticate")
	require.NoError(
		t,
		e.android.Tap("Reauthenticate"),
	)
	require.NoError(
		t,
		e.android.WaitForBrowser(),
		"Reauthenticate did not start an interactive login",
	)
	e.leaveBrowser(t)

	e.enterAuthKey(t, e.authKey(t))
	e.assertReachable(t, e.androidNode(t))
}

// TestAndroidReloginAuthKey logs a registered device out and back in with
// an auth key, as a user re-authenticating a device does. Logging out
// returns the app to its default control server, so the alternate server is
// set again; the device must come back as the same node.
func TestAndroidReloginAuthKey(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	before := e.loginInteractive(t)

	e.openProfile(t)
	require.NoError(t, e.android.Tap("Log out"))

	_, err := e.android.WaitForAny("Log in")
	require.NoError(t, err, "app did not log out")

	after := e.loginAuthKey(t)
	assert.Equal(t, before.Id, after.Id, "re-login registered a new node")
}

// TestAndroidExpiredAuthKey re-authenticates a device whose node key expired
// with a single-use auth key, as a user whose device dropped off does. The
// app keeps its profile, so starting the backend with the key already logs
// in, and the interactive login the app always starts next rotates the node
// key and presents the key again. Control refuses a spent key, so the key
// must be sent once.
func TestAndroidExpiredAuthKey(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	before := e.loginInteractive(t)

	_, err := e.headscale.Execute([]string{"headscale", "nodes", "expire", before.Id})
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Error(
			c,
			e.peer.Ping(before.Addresses[0], tsic.WithPingTimeout(3*time.Second)),
		)
	}, time.Minute, 3*time.Second, "expired device still reachable")

	e.openProfile(t)
	require.NoError(t, e.android.Tap("menu"))
	e.submitAuthKey(t, e.authKey(t))

	after := e.androidNode(t)
	e.assertReachable(t, after)
	assert.Equal(t, before.Id, after.Id, "re-authentication registered a new node")

	stdout, stderr, err := e.headscale.ReadLog()
	require.NoError(t, err)
	assert.Zero(
		t,
		strings.Count(stdout+stderr, "authkey already used"),
		"app presented its auth key again after spending it",
	)
}

func TestAndroidLoginMDM(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	e.loginMDM(t)
}

// loginMDM logs in with a managed LoginURL and AuthKey, the way fleets
// enrol devices, returning the registered node.
func (e *env) loginMDM(t *testing.T) *clientv0.Node {
	t.Helper()

	key := e.authKey(t)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NoError(c, e.android.SetManagedConfig(map[string]string{
			"LoginURL":       e.controlURL,
			"AuthKey":        key,
			"OnboardingFlow": "hide",
		}))
	}, time.Minute, 2*time.Second, "setting managed config")
	require.NoError(t, e.android.Launch())

	// OnboardingFlow=hide predates some supported versions, and a managed
	// auth key still waits for the user to start the login.
	// One tap: repeating it while the login is in flight starts another.
	e.dismissIntro(t, "Log in")
	require.NoError(t, e.android.Tap("Log in"))

	node := e.androidNode(t)
	e.assertReachable(t, node)

	return node
}

// TestAndroidRestart kills a logged-in app and checks it comes back
// connected as the same node when reopened.
func TestAndroidRestart(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	before := e.loginMDM(t)

	_, err := e.android.Shell("am", "force-stop", androidic.Package)
	require.NoError(t, err)
	require.NoError(t, e.android.Launch())

	after := e.androidNode(t)
	assert.Equal(t, before.Id, after.Id, "restart re-registered the node")
	e.assertReachable(t, after)
}

// TestAndroidUpgrade upgrades a logged-in app in place from an older
// release and checks it stays the same connected node.
func TestAndroidUpgrade(t *testing.T) {
	apk := androidSkip(t)

	from := os.Getenv("HEADSCALE_INTEGRATION_ANDROID_UPGRADE_FROM")
	if from == "" {
		t.Skip("HEADSCALE_INTEGRATION_ANDROID_UPGRADE_FROM not set, skipping")
	}

	e := setup(t, from, noTLS)

	before := e.loginMDM(t)

	require.NoError(t, e.android.Install(apk))

	version, err := e.android.Version()
	require.NoError(t, err)
	t.Logf("Upgraded to Tailscale Android version: %s", version)

	require.NoError(t, e.android.Launch())

	after := e.androidNode(t)
	assert.Equal(t, before.Id, after.Id, "upgrade re-registered the node")
	e.assertReachable(t, after)
}

func TestAndroidLoginHook(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	debug, err := e.android.Debuggable()
	require.NoError(t, err)

	if !debug {
		t.Skip("release build has no integration login hook")
	}

	require.NoError(t, e.android.LoginHook(e.controlURL, e.authKey(t)))

	e.assertReachable(t, e.androidNode(t))
}

// TestAndroidLoginTLSSystemCA logs in to headscale behind a private CA in
// the system store, which all supported versions trust.
func TestAndroidLoginTLSSystemCA(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, systemCA)

	e.loginInteractive(t)
}

// TestAndroidLoginTLS logs in to headscale behind a private CA the user
// installed on the device, the usual self-hosted setup.
func TestAndroidLoginTLS(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, userCA)

	e.loginInteractive(t)
}

// peerNode returns e.peer's headscale node.
func (e *env) peerNode(t *testing.T) *clientv0.Node {
	t.Helper()

	nodes, err := e.headscale.ListNodes()
	require.NoError(t, err)

	for _, n := range nodes {
		if n.Hostname == e.peer.Hostname() {
			return n
		}
	}

	require.FailNow(t, "peer node not found")

	return nil
}

// routedTarget is an address only e.peer holds, on its loopback, so the
// device can reach it only through the tailnet. e.peer's web server
// answers on it.
const routedTarget = "10.99.0.1"

func (e *env) addRoutedTarget(t *testing.T) {
	t.Helper()

	_, _, err := e.peer.Execute(
		[]string{"ip", "addr", "add", routedTarget + "/32", "dev", "lo"},
	)
	require.NoError(t, err)
}

func (e *env) approveRoutes(t *testing.T, routes ...string) {
	t.Helper()

	id, err := strconv.ParseUint(e.peerNode(t).Id, 10, 64)
	require.NoError(t, err)

	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		prefixes = append(prefixes, netip.MustParsePrefix(r))
	}

	_, err = e.headscale.ApproveRoutes(id, prefixes)
	require.NoError(t, err)
}

// assertFetch checks an ordinary app on the device gets HTTP 200 from url.
func (e *env) assertFetch(t *testing.T, url string, msgAndArgs ...any) {
	t.Helper()

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		code, err := e.android.Fetch(url)
		assert.NoError(c, err)
		assert.Equal(c, 200, code)
	}, 2*time.Minute, 3*time.Second, msgAndArgs...)
}

// TestAndroidMagicDNS resolves tailnet names from an ordinary app on the
// device, through the app's DNS, and fetches a peer by its MagicDNS name:
// the Android-to-peer direction of the data plane.
func TestAndroidMagicDNS(t *testing.T) {
	apk := androidSkip(t)

	const (
		recordPath = "/tmp/extra_records.json"
		record     = "android-extra.example.com"
		recordIP   = "100.64.99.99"
	)

	records, err := json.Marshal(
		[]tailcfg.DNSRecord{{Name: record, Type: "A", Value: recordIP}},
	)
	require.NoError(t, err)

	e := setup(
		t,
		apk,
		noTLS,
		hsic.WithConfigEnv(
			map[string]string{"HEADSCALE_DNS_EXTRA_RECORDS_PATH": recordPath},
		),
		hsic.WithFileInContainer(recordPath, records),
	)

	e.loginMDM(t)

	fqdn, err := e.peer.FQDN()
	require.NoError(t, err)

	peerIPs, err := e.peer.IPs()
	require.NoError(t, err)

	name := strings.TrimSuffix(fqdn, ".")

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		addrs, err := e.android.Resolve(name)
		assert.NoError(c, err)
		assert.Contains(c, addrs, peerIPs[0].String())
	}, 2*time.Minute, 3*time.Second, "MagicDNS name %s does not resolve", name)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		addrs, err := e.android.Resolve(record)
		assert.NoError(c, err)
		assert.Contains(c, addrs, recordIP)
	}, 2*time.Minute, 3*time.Second, "extra record %s does not resolve", record)

	e.assertFetch(t, "http://"+name+"/", "cannot fetch peer by MagicDNS name")
}

// TestAndroidSubnetRoute reaches an address only a Linux subnet router can
// reach, once headscale approves the route.
func TestAndroidSubnetRoute(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	e.addRoutedTarget(t)
	e.loginMDM(t)

	url := "http://" + routedTarget + "/"

	_, err := e.android.Fetch(url)
	require.Error(t, err, "%s reachable before any route exists", routedTarget)

	_, _, err = e.peer.Execute(
		[]string{"tailscale", "set", "--advertise-routes=10.99.0.0/24"},
	)
	require.NoError(t, err)
	e.approveRoutes(t, "10.99.0.0/24")

	// The app rebuilds its VPN interface for the new route; the router's
	// own tailnet address tells a broken tunnel from broken forwarding.
	peerIP, err := e.peer.IPv4()
	require.NoError(t, err)
	e.assertFetch(
		t,
		"http://"+peerIP.String()+"/",
		"tunnel broken after the route was added",
	)

	e.assertFetch(t, url, "cannot reach %s through the subnet router", routedTarget)
}

// TestAndroidExitNode selects a Linux exit node through the app's
// USE_EXIT_NODE intent and reaches an address only the exit node can.
func TestAndroidExitNode(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	// Exit nodes drop traffic to their own addresses and connected
	// subnets, so the target is a TEST-NET address the exit node
	// forwards to its own web server.
	const target = "203.0.113.10"

	peerIP, err := e.peer.IPv4()
	require.NoError(t, err)

	_, _, err = e.peer.Execute([]string{
		"iptables",
		"-t",
		"nat",
		"-A",
		"PREROUTING",
		"-d",
		target,
		"-p",
		"tcp",
		"--dport",
		"80",
		"-j",
		"DNAT",
		"--to-destination",
		peerIP.String() + ":80",
	})
	require.NoError(t, err)

	e.loginMDM(t)

	_, _, err = e.peer.Execute([]string{"tailscale", "set", "--advertise-exit-node"})
	require.NoError(t, err)
	e.approveRoutes(t, "0.0.0.0/0", "::/0")

	url := "http://" + target + "/"

	_, err = e.android.Fetch(url)
	require.Error(t, err, "%s reachable without the exit node", target)

	// The intent matches peers by display name, the node's given name.
	// Sent once: each intent replaces the app's pending selection.
	name := e.peerNode(t).Name
	require.NoError(t, e.android.UseExitNode(name))

	e.assertFetch(t, url, "cannot reach %s through exit node %s", target, name)
}

// TestAndroidTaildrop sends a file from a Linux peer and checks it lands
// on the device, picking a Taildrop folder if the app asks for one.
func TestAndroidTaildrop(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	node := e.loginMDM(t)
	require.NoError(t, e.android.Launch())

	const file = "taildrop-from-linux.txt"

	body := "hello android " + e.peer.Hostname()

	_, _, err := e.peer.Execute(
		[]string{"sh", "-c", fmt.Sprintf("printf %%s %q > /tmp/%s", body, file)},
	)
	require.NoError(t, err)

	sent := make(chan error, 1)

	go func() {
		_, stderr, err := e.peer.Execute(
			[]string{"tailscale", "file", "cp", "/tmp/" + file, node.Addresses[0] + ":"},
			dockertestutil.ExecuteCommandTimeout(3*time.Minute),
		)
		if err != nil {
			err = fmt.Errorf("%w: %s", err, stderr)
		}

		sent <- err
	}()

	// Newer apps ask for a folder on the first incoming file: accept the
	// prompt and a folder in the system folder picker, as a user would.
	// Android 11+ refuses the storage root and Download there, so pick
	// Documents; Android 10 opens in Downloads and allows it.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		tapped, err := e.android.TapAnyOf(
			"Open Directory Picker",
			"USE THIS FOLDER",
			"Use this folder",
			`ALLOW ACCESS TO "DOWNLOADS"`,
			"ALLOW",
			"Allow",
			"Documents",
		)
		t.Logf("taildrop prompt: tapped %q, err %v", tapped, err)

		got, err := e.android.FindFile(file)
		assert.NoError(c, err)
		assert.Equal(c, body, strings.TrimSpace(got))
	}, 3*time.Minute, 3*time.Second, "file never arrived on the device")

	require.NoError(t, <-sent, "tailscale file cp failed")
}

// TestAndroidNetworkChange drops the device's network and checks the app
// reconnects, with working DNS, once it returns.
func TestAndroidNetworkChange(t *testing.T) {
	apk := androidSkip(t)
	e := setup(t, apk, noTLS)

	node := e.loginMDM(t)

	require.NoError(t, e.android.SetNetwork(false))

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Error(
			c,
			e.peer.Ping(node.Addresses[0], tsic.WithPingTimeout(3*time.Second)),
		)
	}, time.Minute, 3*time.Second, "device still reachable with its network off")

	require.NoError(t, e.android.SetNetwork(true))

	e.assertReachable(t, node)

	fqdn, err := e.peer.FQDN()
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		_, err := e.android.Resolve(strings.TrimSuffix(fqdn, "."))
		assert.NoError(c, err)
	}, 2*time.Minute, 3*time.Second, "MagicDNS broken after the network returned")
}
