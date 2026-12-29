package integration

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/integration/dockertestutil"
	"github.com/juanfont/headscale/integration/dsic"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xmaps "golang.org/x/exp/maps"
	"golang.org/x/sync/errgroup"
	"tailscale.com/envknob"
	"tailscale.com/util/mak"
	"tailscale.com/util/multierr"
	"tailscale.com/util/rands"
)

const (
	scenarioHashLength = 6
)

var usePostgresForTest = envknob.Bool("HEADSCALE_INTEGRATION_POSTGRES")

var (
	errNoHeadscaleAvailable        = errors.New("no headscale available")
	errNoUserAvailable             = errors.New("no user available")
	errNoClientFound               = errors.New("client not found")
	errInvalidHeadscaleImageFormat = errors.New(
		"invalid HEADSCALE_INTEGRATION_HEADSCALE_IMAGE format, expected repository:tag",
	)
	errInvalidMockOIDCImage = errors.New(
		"invalid HEADSCALE_INTEGRATION_HEADSCALE_IMAGE format, expected repository:tag",
	)
	errMockOIDCImageRequiredInCI = errors.New(
		"HEADSCALE_INTEGRATION_HEADSCALE_IMAGE must be set for mock OIDC in CI",
	)

	// AllVersions represents a list of Tailscale versions the suite
	// uses to test compatibility with the [ControlServer].
	//
	// The list contains two special cases, "head" and "unstable" which
	// points to the current tip of Tailscale's main branch and the latest
	// released unstable version.
	//
	// The rest of the version represents Tailscale versions that can be
	// found in Tailscale's apt repository.
	AllVersions = append(
		[]string{"head", "unstable"},
		capver.TailscaleLatestMajorMinor(capver.SupportedMajorMinorVersions, true)...)

	// MustTestVersions is the minimum set of versions we should test.
	// At the moment, this is arbitrarily chosen as:
	//
	// - Two unstable (HEAD and unstable)
	// - Two latest versions
	// - Two oldest supported version.
	MustTestVersions = append(
		AllVersions[0:4],
		AllVersions[len(AllVersions)-2:]...,
	)
)

// User represents a User in the [ControlServer] and a map of [TailscaleClient]'s
// associated with the User.
type User struct {
	Clients map[string]TailscaleClient

	createWaitGroup errgroup.Group
	joinWaitGroup   errgroup.Group
	syncWaitGroup   errgroup.Group
}

// Scenario is a representation of an environment with one [ControlServer] and
// one or more [User]'s and its associated [TailscaleClient]s.
// A Scenario is intended to simplify setting up a new testcase for testing
// a [ControlServer] with [TailscaleClient]s.
// TODO(kradalby): make control server configurable, test correctness with Tailscale SaaS.
type Scenario struct {
	// TODO(kradalby): support multiple headcales for later, currently only
	// use one.
	controlServers *xsync.Map[string, ControlServer]
	derpServers    []*dsic.DERPServerInContainer

	users map[string]*User

	pool          *dockertest.Pool
	networks      map[string]*dockertest.Network
	mockOIDC      scenarioOIDC
	extraServices map[string][]*dockertest.Resource

	mu sync.Mutex

	spec          ScenarioSpec
	userToNetwork map[string]*dockertest.Network

	testHashPrefix     string
	testDefaultNetwork string
}

// NetworkSpec describes a Docker network for the test scenario.
type NetworkSpec struct {
	// Users is the list of usernames whose nodes will be placed on this network.
	Users []string

	// Subnet, if set, is the CIDR for the Docker network (e.g. "198.51.100.0/24").
	// When empty, Docker auto-assigns a subnet from its default pool (RFC1918).
	// Use RFC 5737 TEST-NET ranges for networks that must be reachable through
	// Tailscale exit nodes, since Tailscale's shrinkDefaultRoute strips RFC1918
	// ranges from exit node forwarding filters.
	Subnet string
}

// ScenarioSpec describes the users, nodes, and network topology to
// set up for a given scenario.
type ScenarioSpec struct {
	// Users is a list of usernames that will be created.
	// Each created user will get nodes equivalent to NodesPerUser
	Users []string

	// NodesPerUser is how many nodes should be attached to each user.
	NodesPerUser int

	// Networks, if set, is the separate Docker networks that should be
	// created and a list of the users that should be placed in those networks.
	// If not set, a single network will be created and all users+nodes will be
	// added there.
	// Please note that Docker networks are not necessarily routable and
	// connections between them might fall back to DERP.
	Networks map[string]NetworkSpec

	// ExtraService, if set, is additional a map of network to additional
	// container services that should be set up. These container services
	// typically dont run Tailscale, e.g. web service to test subnet router.
	ExtraService map[string][]extraServiceFunc

	// Versions is specific list of versions to use for the test.
	Versions []string

	// OIDCSkipUserCreation, if true, skips creating users via headscale CLI
	// during environment setup. Useful for OIDC tests where the SSH policy
	// references users by name, since OIDC login creates users automatically
	// and pre-creating them via CLI causes duplicate user records.
	OIDCSkipUserCreation bool

	// OIDCUsers, if populated, will start a Mock OIDC server and populate
	// the user login stack with the given users.
	// If the NodesPerUser is set, it should align with this list to ensure
	// the correct users are logged in.
	// This is because the MockOIDC server can only serve login
	// requests based on a queue it has been given on startup.
	// We currently only populates it with one login request per user.
	OIDCUsers     []mockoidc.MockUser
	OIDCAccessTTL time.Duration

	MaxWait time.Duration
}

func (s *Scenario) prefixedNetworkName(name string) string {
	return s.testHashPrefix + "-" + name
}

// NewScenario creates a test [Scenario] which can be used to bootstraps a [ControlServer] with
// a set of [User]s and [TailscaleClient]s.
func NewScenario(spec ScenarioSpec) (*Scenario, error) {
	pool, err := dockertest.NewPool("")
	if err != nil {
		return nil, fmt.Errorf("connecting to docker: %w", err)
	}

	// dockertest's bundled go-dockerclient stamps image builds with API
	// v1.25 (the `ver` tag on BuildImageOptions.Dockerfile) whenever the
	// client has no pinned version. Docker Engine 29 raised the minimum API
	// version to 1.40 and rejects v1.25 with a 400, which surfaces mid-build
	// as a "write: broken pipe". Pin the client to the daemon's reported API
	// version so build (and every other) request uses an accepted path.
	version, err := pool.Client.Version()
	if err != nil {
		return nil, fmt.Errorf("querying docker API version: %w", err)
	}

	if api := version.Get("ApiVersion"); api != "" {
		client, err := docker.NewVersionedClientFromEnv(api)
		if err != nil {
			return nil, fmt.Errorf(
				"pinning docker client to API version %s: %w",
				api,
				err,
			)
		}

		pool.Client = client
	}

	// Opportunity to clean up unreferenced networks.
	// This might be a no op, but it is worth a try as we sometime
	// dont clean up nicely after ourselves.
	_ = dockertestutil.CleanUnreferencedNetworks(pool)
	_ = dockertestutil.CleanImagesInCI(pool)

	if spec.MaxWait == 0 {
		pool.MaxWait = dockertestMaxWait()
	} else {
		pool.MaxWait = spec.MaxWait
	}

	testHashPrefix := "hs-" + rands.HexString(scenarioHashLength)
	s := &Scenario{
		controlServers: xsync.NewMap[string, ControlServer](),
		users:          make(map[string]*User),

		pool: pool,
		spec: spec,

		testHashPrefix:     testHashPrefix,
		testDefaultNetwork: testHashPrefix + "-default",
	}

	var userToNetwork map[string]*dockertest.Network

	if spec.Networks != nil {
		for name, netSpec := range s.spec.Networks {
			networkName := testHashPrefix + "-" + name

			network, err := s.AddNetworkWithSubnet(networkName, netSpec.Subnet)
			if err != nil {
				return nil, err
			}

			for _, user := range netSpec.Users {
				if n2, ok := userToNetwork[user]; ok {
					//nolint:err113
					return nil, fmt.Errorf(
						"users can only have nodes placed in one network: %s into %s but already in %s",
						user,
						network.Network.Name,
						n2.Network.Name,
					)
				}

				mak.Set(&userToNetwork, user, network)
			}
		}
	} else {
		_, err := s.AddNetwork(s.testDefaultNetwork)
		if err != nil {
			return nil, err
		}
	}

	for network, extras := range spec.ExtraService {
		for _, extra := range extras {
			svc, err := extra(s, network)
			if err != nil {
				return nil, err
			}

			mak.Set(
				&s.extraServices,
				s.prefixedNetworkName(network),
				append(s.extraServices[s.prefixedNetworkName(network)], svc),
			)
		}
	}

	s.userToNetwork = userToNetwork

	if len(spec.OIDCUsers) != 0 {
		ttl := defaultAccessTTL
		if spec.OIDCAccessTTL != 0 {
			ttl = spec.OIDCAccessTTL
		}

		err = s.runMockOIDC(ttl, spec.OIDCUsers)
		if err != nil {
			return nil, err
		}
	}

	return s, nil
}

func (s *Scenario) AddNetwork(name string) (*dockertest.Network, error) {
	return s.AddNetworkWithSubnet(name, "")
}

func (s *Scenario) AddNetworkWithSubnet(
	name, subnet string,
) (*dockertest.Network, error) {
	network, err := dockertestutil.GetFirstOrCreateNetworkWithSubnet(s.pool, name, subnet)
	if err != nil {
		return nil, fmt.Errorf("creating or getting network: %w", err)
	}

	// We run the test suite in a docker container that calls a couple of endpoints for
	// readiness checks, this ensures that we can run the tests with individual networks
	// and have the client reach the different containers.
	// The container name includes the run ID to support multiple concurrent test runs.
	testSuiteName := "headscale-test-suite"
	if runID := dockertestutil.GetIntegrationRunID(); runID != "" {
		testSuiteName = "headscale-test-suite-" + runID
	}

	err = dockertestutil.AddContainerToNetwork(s.pool, network, testSuiteName)
	if err != nil {
		return nil, fmt.Errorf("adding test suite container to network: %w", err)
	}

	mak.Set(&s.networks, name, network)

	return network, nil
}

func (s *Scenario) Networks() []*dockertest.Network {
	if len(s.networks) == 0 {
		panic("Scenario.Networks called with empty network list")
	}

	return xmaps.Values(s.networks)
}

func (s *Scenario) Network(name string) (*dockertest.Network, error) {
	net, ok := s.networks[s.prefixedNetworkName(name)]
	if !ok {
		return nil, fmt.Errorf("no network named: %s", name) //nolint:err113
	}

	return net, nil
}

func (s *Scenario) SubnetOfNetwork(name string) (*netip.Prefix, error) {
	net, ok := s.networks[s.prefixedNetworkName(name)]
	if !ok {
		return nil, fmt.Errorf("no network named: %s", name) //nolint:err113
	}

	if len(net.Network.IPAM.Config) == 0 {
		//nolint:err113
		return nil, fmt.Errorf("no IPAM config found in network: %s", name)
	}

	pref, err := netip.ParsePrefix(net.Network.IPAM.Config[0].Subnet)
	if err != nil {
		return nil, err
	}

	return &pref, nil
}

func (s *Scenario) Services(name string) ([]*dockertest.Resource, error) {
	res, ok := s.extraServices[s.prefixedNetworkName(name)]
	if !ok {
		return nil, fmt.Errorf("no network named: %s", name) //nolint:err113
	}

	return res, nil
}

func (s *Scenario) ShutdownAssertNoPanics(t *testing.T) {
	t.Helper()

	defer func() { _ = dockertestutil.CleanUnreferencedNetworks(s.pool) }()
	defer func() { _ = dockertestutil.CleanImagesInCI(s.pool) }()

	s.controlServers.Range(func(_ string, control ControlServer) bool {
		stdoutPath, stderrPath, err := control.Shutdown()
		if err != nil {
			log.Printf(
				"shutting down control: %s",
				fmt.Errorf("tearing down control: %w", err),
			)
		}

		if t != nil {
			stdout, err := os.ReadFile(stdoutPath)
			require.NoError(t, err)
			assert.Empty(t, integrationutil.CrashIn(string(stdout)), stdoutPath)

			stderr, err := os.ReadFile(stderrPath)
			require.NoError(t, err)
			assert.Empty(t, integrationutil.CrashIn(string(stderr)), stderrPath)
		}

		return true
	})

	s.mu.Lock()

	for userName, user := range s.users {
		for _, client := range user.Clients {
			log.Printf("removing client %s in user %s", client.Hostname(), userName)

			stdoutPath, stderrPath, err := client.Shutdown()
			if err != nil {
				log.Printf("tearing down client: %s", err)
			}

			if t != nil {
				stdout, err := os.ReadFile(stdoutPath)
				require.NoError(t, err)
				assert.Empty(t, integrationutil.CrashIn(string(stdout)), stdoutPath)

				stderr, err := os.ReadFile(stderrPath)
				require.NoError(t, err)
				assert.Empty(t, integrationutil.CrashIn(string(stderr)), stderrPath)
			}
		}
	}

	s.mu.Unlock()

	for _, derp := range s.derpServers {
		err := derp.Shutdown()
		if err != nil {
			log.Printf("tearing down derp server: %s", err)
		}
	}

	for _, svcs := range s.extraServices {
		for _, svc := range svcs {
			err := svc.Close()
			if err != nil {
				log.Printf("tearing down service %q: %s", svc.Container.Name, err)
			}
		}
	}

	if s.mockOIDC.r != nil {
		err := s.mockOIDC.r.Close()
		if err != nil {
			log.Printf("tearing down oidc server: %s", err)
		}
	}

	for _, network := range s.networks {
		err := network.Close()
		if err != nil {
			log.Printf("tearing down network: %s", err)
		}
	}
}

// Shutdown shuts down and cleans up all the containers ([ControlServer], [TailscaleClient])
// and networks associated with it.
// In addition, it will save the logs of the [ControlServer] to `/tmp/control` in the
// environment running the tests.
func (s *Scenario) Shutdown() {
	s.ShutdownAssertNoPanics(nil)
}

// Users returns the name of all users associated with the [Scenario].
func (s *Scenario) Users() []string {
	users := make([]string, 0, len(s.users))
	for user := range s.users {
		users = append(users, user)
	}

	return users
}

/// Headscale related stuff
// Note: These functions assume that there is a _single_ headscale instance for now

// Headscale returns a [ControlServer] instance based on hsic ([hsic.HeadscaleInContainer]).
// If the [Scenario] already has an instance, the pointer to the running container
// will be return, otherwise a new instance will be created.
// TODO(kradalby): make port and headscale configurable, multiple instances support?
func (s *Scenario) Headscale(opts ...hsic.Option) (ControlServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if headscale, ok := s.controlServers.Load("headscale"); ok {
		return headscale, nil
	}

	if usePostgresForTest {
		opts = append(opts, hsic.WithPostgres())
	}

	headscale, err := hsic.New(s.pool, s.Networks(), opts...)
	if err != nil {
		return nil, fmt.Errorf("creating headscale container: %w", err)
	}

	err = headscale.WaitForRunning()
	if err != nil {
		return nil, fmt.Errorf("reaching headscale container: %w", err)
	}

	s.controlServers.Store("headscale", headscale)

	return headscale, nil
}

// Pool returns the [dockertest.Pool] for the scenario.
func (s *Scenario) Pool() *dockertest.Pool {
	return s.pool
}

// GetOrCreateUser gets or creates a user in the [Scenario].
func (s *Scenario) GetOrCreateUser(userStr string) *User {
	s.mu.Lock()
	defer s.mu.Unlock()

	if user, ok := s.users[userStr]; ok {
		return user
	}

	user := &User{
		Clients: make(map[string]TailscaleClient),
	}
	s.users[userStr] = user

	return user
}

// CreatePreAuthKey creates a "pre authentorised key" to be created in the
// Headscale instance on behalf of the [Scenario].
func (s *Scenario) CreatePreAuthKey(
	user uint64,
	reusable bool,
	ephemeral bool,
) (*clientv0.CreatedAuthKey, error) {
	if headscale, err := s.Headscale(); err == nil { //nolint:noinlineerr
		key, err := headscale.CreateAuthKey(user, reusable, ephemeral)
		if err != nil {
			return nil, fmt.Errorf("creating user: %w", err)
		}

		return key, nil
	}

	return nil, fmt.Errorf("creating user: %w", errNoHeadscaleAvailable)
}

// CreatePreAuthKeyWithOptions creates a "pre authorised key" with the specified options
// to be created in the Headscale instance on behalf of the [Scenario].
func (s *Scenario) CreatePreAuthKeyWithOptions(
	opts hsic.AuthKeyOptions,
) (*clientv0.CreatedAuthKey, error) {
	headscale, err := s.Headscale()
	if err != nil {
		return nil, fmt.Errorf(
			"creating preauth key with options: %w",
			errNoHeadscaleAvailable,
		)
	}

	key, err := headscale.CreateAuthKeyWithOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("creating preauth key with options: %w", err)
	}

	return key, nil
}

// CreatePreAuthKeyWithTags creates a "pre authorised key" with the specified tags
// to be created in the Headscale instance on behalf of the [Scenario].
func (s *Scenario) CreatePreAuthKeyWithTags(
	user uint64,
	reusable bool,
	ephemeral bool,
	tags []string,
) (*clientv0.CreatedAuthKey, error) {
	headscale, err := s.Headscale()
	if err != nil {
		return nil, fmt.Errorf(
			"creating preauth key with tags: %w",
			errNoHeadscaleAvailable,
		)
	}

	key, err := headscale.CreateAuthKeyWithTags(user, reusable, ephemeral, tags)
	if err != nil {
		return nil, fmt.Errorf("creating preauth key with tags: %w", err)
	}

	return key, nil
}

// CreateUser creates a [User] to be created in the
// Headscale instance on behalf of the [Scenario].
func (s *Scenario) CreateUser(user string) (*clientv0.User, error) {
	if headscale, err := s.Headscale(); err == nil { //nolint:noinlineerr
		u, err := headscale.CreateUser(user)
		if err != nil {
			return nil, fmt.Errorf("creating user: %w", err)
		}

		s.mu.Lock()
		s.users[user] = &User{
			Clients: make(map[string]TailscaleClient),
		}
		s.mu.Unlock()

		return u, nil
	}

	return nil, fmt.Errorf("creating user: %w", errNoHeadscaleAvailable)
}

/// Client related stuff

func (s *Scenario) CreateTailscaleNode(
	version string,
	opts ...tsic.Option,
) (TailscaleClient, error) {
	headscale, err := s.Headscale()
	if err != nil {
		return nil, fmt.Errorf("creating tailscale node (version: %s): %w", version, err)
	}

	cert := headscale.GetCert()
	hostname := headscale.GetHostname()

	s.mu.Lock()
	defer s.mu.Unlock()

	opts = append(
		opts,
		tsic.WithCACert(cert),
		tsic.WithHeadscaleName(hostname),
	)

	tsClient, err := tsic.New(
		s.pool,
		version,
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"creating tailscale node: %w",
			err,
		)
	}

	err = tsClient.WaitForNeedsLogin(integrationutil.PeerSyncTimeout())
	if err != nil {
		return nil, fmt.Errorf(
			"waiting for tailscaled (%s) to need login: %w",
			tsClient.Hostname(),
			err,
		)
	}

	return tsClient, nil
}

// CreateTailscaleNodesInUser creates and adds a new [TailscaleClient] to a
// [User] in the [Scenario].
func (s *Scenario) CreateTailscaleNodesInUser(
	userStr string,
	requestedVersion string,
	count int,
	opts ...tsic.Option,
) error {
	if user, ok := s.users[userStr]; ok {
		var versions []string

		for i := range count {
			version := requestedVersion
			if requestedVersion == "all" {
				if s.spec.Versions != nil {
					version = s.spec.Versions[i%len(s.spec.Versions)]
				} else {
					version = MustTestVersions[i%len(MustTestVersions)]
				}
			}

			versions = append(versions, version)

			headscale, err := s.Headscale()
			if err != nil {
				return fmt.Errorf(
					"creating tailscale node (version: %s): %w",
					version,
					err,
				)
			}

			cert := headscale.GetCert()
			hostname := headscale.GetHostname()

			// Determine which network this tailscale client will be in
			var network *dockertest.Network
			if s.userToNetwork != nil && s.userToNetwork[userStr] != nil {
				network = s.userToNetwork[userStr]
			} else {
				network = s.networks[s.testDefaultNetwork]
			}

			// Get headscale IP in this network for /etc/hosts fallback DNS
			headscaleIP := headscale.GetIPInNetwork(network)
			extraHosts := []string{hostname + ":" + headscaleIP}

			s.mu.Lock()

			clientOpts := append(
				slices.Clone(opts),
				tsic.WithCACert(cert),
				tsic.WithHeadscaleName(hostname),
				tsic.WithExtraHosts(extraHosts),
			)

			s.mu.Unlock()

			user.createWaitGroup.Go(func() error {
				s.mu.Lock()
				tsClient, err := tsic.New(
					s.pool,
					version,
					clientOpts...,
				)
				s.mu.Unlock()

				if err != nil {
					return fmt.Errorf(
						"creating tailscale node: %w",
						err,
					)
				}

				err = tsClient.WaitForNeedsLogin(integrationutil.PeerSyncTimeout())
				if err != nil {
					return fmt.Errorf(
						"waiting for tailscaled (%s) to need login: %w",
						tsClient.Hostname(),
						err,
					)
				}

				s.mu.Lock()

				user.Clients[tsClient.Hostname()] = tsClient

				s.mu.Unlock()

				return nil
			})
		}

		err := user.createWaitGroup.Wait()
		if err != nil {
			return err
		}

		log.Printf(
			"testing versions %v, MustTestVersions %v",
			lo.Uniq(versions),
			MustTestVersions,
		)

		return nil
	}

	return fmt.Errorf("adding tailscale node: %w", errNoUserAvailable)
}

// RunTailscaleUp will log in all of the [TailscaleClient]s associated with a
// [User] to the given [ControlServer] (by URL).
func (s *Scenario) RunTailscaleUp(
	userStr, loginServer, authKey string,
) error {
	if user, ok := s.users[userStr]; ok {
		for _, client := range user.Clients {
			c := client

			user.joinWaitGroup.Go(func() error {
				return c.Login(loginServer, authKey)
			})
		}

		err := user.joinWaitGroup.Wait()
		if err != nil {
			return err
		}

		for _, client := range user.Clients {
			err := client.WaitForRunning(integrationutil.PeerSyncTimeout())
			if err != nil {
				return fmt.Errorf(
					"%s bringing up tailscale node: %w",
					client.Hostname(),
					err,
				)
			}
		}

		return nil
	}

	return fmt.Errorf("bringing up tailscale node: %w", errNoUserAvailable)
}

// CountTailscale returns the total number of [TailscaleClient]s in a [Scenario].
// This is the sum of Users x TailscaleClients.
func (s *Scenario) CountTailscale() int {
	count := 0

	for _, user := range s.users {
		count += len(user.Clients)
	}

	return count
}

// WaitForTailscaleSync blocks execution until all the [TailscaleClient] reports
// to have all other [TailscaleClient]s present in their [netmap.NetworkMap].
func (s *Scenario) WaitForTailscaleSync() error {
	tsCount := s.CountTailscale()

	err := s.WaitForTailscaleSyncWithPeerCount(
		tsCount-1,
		integrationutil.PeerSyncTimeout(),
		integrationutil.PeerSyncRetryInterval(),
	)
	if err != nil {
		for _, user := range s.users {
			for _, client := range user.Clients {
				peers, allOnline, _ := client.FailingPeersAsString()
				if !allOnline {
					log.Println(peers)
				}
			}
		}
	}

	return err
}

// SyncOption configures [Scenario.WaitForTailscaleSyncPerUser].
type SyncOption func(*syncOptions)

type syncOptions struct {
	preBarrier func(context.Context) error
}

// WithPreBarrier runs a precondition check before per-user peer-count
// waits begin, sharing the outer timeout via context. Use to gate on
// a server-side signal (e.g. policy compile) that the peer-count
// alone cannot observe.
func WithPreBarrier(barrier func(context.Context) error) SyncOption {
	return func(o *syncOptions) { o.preBarrier = barrier }
}

// WaitForTailscaleSyncPerUser blocks until each [TailscaleClient] has
// the expected per-user peer count (necessary for policies like
// autogroup:self where cross-user peers are invisible).
func (s *Scenario) WaitForTailscaleSyncPerUser(
	timeout, retryInterval time.Duration,
	opts ...SyncOption,
) error {
	options := syncOptions{}
	for _, opt := range opts {
		opt(&options)
	}

	if options.preBarrier != nil {
		barrierCtx, cancel := context.WithTimeout(context.Background(), timeout)

		err := options.preBarrier(barrierCtx)

		cancel()

		if err != nil {
			return fmt.Errorf("pre-barrier: %w", err)
		}
	}

	// Calculate expected peer count: number of nodes in this user minus 1 (self)
	return s.waitPeers(
		func(u *User) int { return len(u.Clients) - 1 },
		timeout,
		retryInterval,
	)
}

// WaitForTailscaleSyncWithPeerCount blocks execution until all the [TailscaleClient] reports
// to have all other [TailscaleClient]s present in their [netmap.NetworkMap].
func (s *Scenario) WaitForTailscaleSyncWithPeerCount(
	peerCount int,
	timeout, retryInterval time.Duration,
) error {
	return s.waitPeers(func(*User) int { return peerCount }, timeout, retryInterval)
}

// waitPeers blocks until every [TailscaleClient] reports the expected peer
// count returned by perUser for its owning user, fanning out per user.
func (s *Scenario) waitPeers(
	perUser func(*User) int,
	timeout, retryInterval time.Duration,
) error {
	var allErrors []error

	for _, user := range s.users {
		expectedCount := perUser(user)

		for _, client := range user.Clients {
			c := client

			user.syncWaitGroup.Go(func() error {
				return c.WaitForPeers(expectedCount, timeout, retryInterval)
			})
		}

		err := user.syncWaitGroup.Wait()
		if err != nil {
			allErrors = append(allErrors, err)
		}
	}

	if len(allErrors) > 0 {
		return multierr.New(allErrors...)
	}

	return nil
}

func (s *Scenario) CreateHeadscaleEnvWithLoginURL(
	tsOpts []tsic.Option,
	opts ...hsic.Option,
) error {
	return s.createHeadscaleEnv(true, tsOpts, opts...)
}

func (s *Scenario) CreateHeadscaleEnv(
	tsOpts []tsic.Option,
	opts ...hsic.Option,
) error {
	return s.createHeadscaleEnv(false, tsOpts, opts...)
}

// CreateHeadscaleEnv starts the headscale environment and the clients
// according to the [ScenarioSpec] passed to the [Scenario].
func (s *Scenario) createHeadscaleEnv(
	withURL bool,
	tsOpts []tsic.Option,
	opts ...hsic.Option,
) error {
	return s.createHeadscaleEnvWithTags(withURL, tsOpts, nil, "", opts...)
}

// createHeadscaleEnvWithTags starts the headscale environment and the clients
// according to the [ScenarioSpec] passed to the [Scenario]. If preAuthKeyTags is
// non-empty and withURL is false, the tags will be applied to the PreAuthKey
// (tags-as-identity model).
//
// For webauth (withURL=true), if webauthTagUser is non-empty and preAuthKeyTags
// is non-empty, only nodes belonging to that user will request tags via
// --advertise-tags. This is necessary because tagOwners ACL controls which
// users can request specific tags.
func (s *Scenario) createHeadscaleEnvWithTags(
	withURL bool,
	tsOpts []tsic.Option,
	preAuthKeyTags []string,
	webauthTagUser string,
	opts ...hsic.Option,
) error {
	headscale, err := s.Headscale(opts...)
	if err != nil {
		return err
	}

	for _, user := range s.spec.Users {
		var u *clientv0.User

		if s.spec.OIDCSkipUserCreation {
			// Only register locally — OIDC login will create the headscale user.
			s.mu.Lock()
			s.users[user] = &User{Clients: make(map[string]TailscaleClient)}
			s.mu.Unlock()
		} else {
			u, err = s.CreateUser(user)
			if err != nil {
				return err
			}
		}

		var userOpts []tsic.Option
		if s.userToNetwork != nil {
			userOpts = append(tsOpts, tsic.WithNetwork(s.userToNetwork[user]))
		} else {
			userOpts = append(tsOpts, tsic.WithNetwork(s.networks[s.testDefaultNetwork]))
		}

		// For webauth with tags, only apply tags to the specified webauthTagUser
		// (other users may not be authorized via tagOwners)
		if withURL && webauthTagUser != "" && len(preAuthKeyTags) > 0 &&
			user == webauthTagUser {
			userOpts = append(userOpts, tsic.WithTags(preAuthKeyTags))
		}

		err = s.CreateTailscaleNodesInUser(user, "all", s.spec.NodesPerUser, userOpts...)
		if err != nil {
			return err
		}

		if withURL {
			err = s.RunTailscaleUpWithURL(user, headscale.GetEndpoint())
			if err != nil {
				return err
			}
		} else {
			// Use tagged PreAuthKey if tags are provided (tags-as-identity model)
			var key *clientv0.CreatedAuthKey
			if len(preAuthKeyTags) > 0 {
				key, err = s.CreatePreAuthKeyWithTags(
					mustParseID(u.Id),
					true,
					false,
					preAuthKeyTags,
				)
			} else {
				key, err = s.CreatePreAuthKey(mustParseID(u.Id), true, false)
			}

			if err != nil {
				return err
			}

			err = s.RunTailscaleUp(user, headscale.GetEndpoint(), key.Key)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *Scenario) RunTailscaleUpWithURL(userStr, loginServer string) error {
	log.Printf("running tailscale up for user %s", userStr)

	if user, ok := s.users[userStr]; ok {
		for _, client := range user.Clients {
			tsc := client

			user.joinWaitGroup.Go(func() error {
				loginURL, err := tsc.LoginWithURL(loginServer)
				if err != nil {
					log.Printf("%s running tailscale up: %s", tsc.Hostname(), err)
				}

				body, err := doLoginURL(tsc.Hostname(), loginURL)
				if err != nil {
					return err
				}

				// If the URL is not a OIDC URL, then we need to
				// run the register command to fully log in the client.
				if !strings.Contains(loginURL.String(), "/oidc/") {
					_ = s.runHeadscaleRegister(userStr, body)
				}

				return nil
			})

			log.Printf("client %s is ready", client.Hostname())
		}

		err := user.joinWaitGroup.Wait()
		if err != nil {
			return err
		}

		for _, client := range user.Clients {
			err := client.WaitForRunning(integrationutil.PeerSyncTimeout())
			if err != nil {
				return fmt.Errorf(
					"%s tailscale node has not reached running: %w",
					client.Hostname(),
					err,
				)
			}
		}

		return nil
	}

	return fmt.Errorf("bringing up tailscale node: %w", errNoUserAvailable)
}

type debugJar struct {
	inner *cookiejar.Jar
	mu    sync.RWMutex
	store map[string]map[string]map[string]*http.Cookie // domain -> path -> name -> cookie
}

func newDebugJar() (*debugJar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	return &debugJar{
		inner: jar,
		store: make(map[string]map[string]map[string]*http.Cookie),
	}, nil
}

func (j *debugJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.inner.SetCookies(u, cookies)

	j.mu.Lock()
	defer j.mu.Unlock()

	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}

		domain := c.Domain
		if domain == "" {
			domain = u.Hostname()
		}

		path := c.Path
		if path == "" {
			path = "/"
		}

		if _, ok := j.store[domain]; !ok {
			j.store[domain] = make(map[string]map[string]*http.Cookie)
		}

		if _, ok := j.store[domain][path]; !ok {
			j.store[domain][path] = make(map[string]*http.Cookie)
		}

		j.store[domain][path][c.Name] = copyCookie(c)
	}
}

func (j *debugJar) Cookies(u *url.URL) []*http.Cookie {
	return j.inner.Cookies(u)
}

func (j *debugJar) Dump(w io.Writer) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	for domain, paths := range j.store {
		fmt.Fprintf(w, "Domain: %s\n", domain)

		// A cookie's path can hold the auth ID (/register/confirm/<id>).
		for path, byName := range paths {
			fmt.Fprintf(w, "  Path: %s\n", dockertestutil.Redact(path))

			for _, c := range byName {
				fmt.Fprintf(
					w,
					"    %s=%s; Expires=%v; Secure=%v; HttpOnly=%v; SameSite=%v\n",
					c.Name,
					c.Value,
					c.Expires,
					c.Secure,
					c.HttpOnly,
					c.SameSite,
				)
			}
		}
	}
}

// registerConfirmCSRFField is the name of both the hidden CSRF form field
// and the cookie on the OIDC registration confirmation interstitial. It
// mirrors registerConfirmCSRFCookie in hscontrol, which is unexported.
const registerConfirmCSRFField = "headscale_register_confirm"

func copyCookie(c *http.Cookie) *http.Cookie {
	cc := *c
	return &cc
}

func newLoginHTTPClient(hostname string) (*http.Client, error) {
	hc := &http.Client{
		Transport: LoggingRoundTripper{Hostname: hostname},
	}

	jar, err := newDebugJar()
	if err != nil {
		return nil, fmt.Errorf("%s creating cookiejar: %w", hostname, err)
	}

	hc.Jar = jar

	return hc, nil
}

// doLoginURL visits the given login URL and returns the body as a string.
func doLoginURL(hostname string, loginURL *url.URL) (string, error) {
	log.Printf("%s login url: %s\n", hostname, dockertestutil.Redact(loginURL.String()))

	hc, err := newLoginHTTPClient(hostname)
	if err != nil {
		return "", err
	}

	body, _, err := doLoginURLWithClient(hostname, loginURL, hc, true)
	if err != nil {
		return "", err
	}

	return body, nil
}

// doLoginURLWithClient performs the login request using the provided HTTP client.
// When followRedirects is false, it will return the first redirect without following it.
func doLoginURLWithClient(
	hostname string,
	loginURL *url.URL,
	hc *http.Client,
	followRedirects bool,
) (
	string,
	*url.URL,
	error,
) {
	if hc == nil {
		return "", nil, fmt.Errorf("%s http client is nil", hostname) //nolint:err113
	}

	if loginURL == nil {
		return "", nil, fmt.Errorf("%s login url is nil", hostname) //nolint:err113
	}

	log.Printf(
		"%s logging in with url: %s",
		hostname,
		dockertestutil.Redact(loginURL.String()),
	)

	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL.String(), nil)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s creating http request: %v",
			hostname,
			err,
		)
	}

	originalRedirect := hc.CheckRedirect
	if !followRedirects {
		hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	defer func() {
		hc.CheckRedirect = originalRedirect
	}()

	resp, err := hc.Do(req)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s sending http request: %v",
			hostname,
			err,
		)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s reading response body: %v",
			hostname,
			err,
		)
	}

	body := string(bodyBytes)

	var redirectURL *url.URL
	if resp.StatusCode >= http.StatusMultipleChoices &&
		resp.StatusCode < http.StatusBadRequest {
		redirectURL, err = resp.Location()
		if err != nil {
			return body, nil, dockertestutil.Redactf(
				err,
				"%s resolving redirect location: %v",
				hostname,
				err,
			)
		}
	}

	if followRedirects && resp.StatusCode != http.StatusOK {
		log.Printf("body: %s", dockertestutil.Redact(body))

		//nolint:err113
		return body, redirectURL, fmt.Errorf(
			"%s unexpected status code %d",
			hostname,
			resp.StatusCode,
		)
	}

	if resp.StatusCode >= http.StatusBadRequest {
		log.Printf("body: %s", dockertestutil.Redact(body))

		//nolint:err113
		return body, redirectURL, fmt.Errorf(
			"%s unexpected status code %d",
			hostname,
			resp.StatusCode,
		)
	}

	if hc.Jar != nil {
		if jar, ok := hc.Jar.(*debugJar); ok {
			jar.Dump(os.Stdout)
		} else {
			log.Printf("cookies: %+v", hc.Jar.Cookies(loginURL))
		}
	}

	// The OIDC registration flow renders a confirmation interstitial
	// (POST form) instead of completing immediately. Detect the form by its
	// CSRF field, which does not move when the form action does, and
	// auto-submit it so integration tests behave like a real browser.
	if followRedirects && strings.Contains(body, `name="`+registerConfirmCSRFField+`"`) {
		confirmBody, confirmURL, confirmErr := submitConfirmForm(hostname, body, resp, hc)
		if confirmErr != nil {
			return body, redirectURL, confirmErr
		}

		return confirmBody, confirmURL, nil
	}

	return body, redirectURL, nil
}

// submitConfirmForm parses the OIDC registration confirmation
// interstitial HTML, extracts the form action and CSRF token, and
// POSTs the form using the same HTTP client (which carries the CSRF
// cookie set by the callback).
func submitConfirmForm(
	hostname string,
	htmlBody string,
	prevResp *http.Response,
	hc *http.Client,
) (string, *url.URL, error) {
	// Extract form action URL.
	actionIdx := strings.Index(htmlBody, `action="`)
	if actionIdx == -1 {
		//nolint:err113
		return "", nil, fmt.Errorf("%s confirm form: no action attribute", hostname)
	}

	actionStart := actionIdx + len(`action="`)

	actionEnd := strings.Index(htmlBody[actionStart:], `"`)
	if actionEnd == -1 {
		//nolint:err113
		return "", nil, fmt.Errorf(
			"%s confirm form: unterminated action attribute",
			hostname,
		)
	}

	formAction := htmlBody[actionStart : actionStart+actionEnd]

	// Extract hidden CSRF input value. The rendered <input> has
	// attributes in name-type-value order so we grab the whole tag.
	before, _, ok := strings.Cut(htmlBody, `name="`+registerConfirmCSRFField+`"`)
	if !ok {
		//nolint:err113
		return "", nil, fmt.Errorf("%s confirm form: no CSRF input", hostname)
	}

	tagStart := strings.LastIndex(before, "<input")
	if tagStart == -1 {
		//nolint:err113
		return "", nil, fmt.Errorf("%s confirm form: no input tag for CSRF", hostname)
	}

	tagEnd := strings.Index(htmlBody[tagStart:], ">")
	if tagEnd == -1 {
		//nolint:err113
		return "", nil, fmt.Errorf("%s confirm form: unterminated input tag", hostname)
	}

	inputTag := htmlBody[tagStart : tagStart+tagEnd+1]

	valIdx := strings.Index(inputTag, `value="`)
	if valIdx == -1 {
		//nolint:err113
		return "", nil, fmt.Errorf("%s confirm form: no value in CSRF input", hostname)
	}

	valStart := valIdx + len(`value="`)
	valEnd := strings.Index(inputTag[valStart:], `"`)
	csrfToken := inputTag[valStart : valStart+valEnd]

	// Resolve the form action against the page it was served from, so an
	// absolute and a relative action both work.
	confirmURL, err := prevResp.Request.URL.Parse(formAction)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s confirm form: resolving action %q: %v",
			hostname,
			formAction,
			err,
		)
	}

	log.Printf(
		"%s auto-submitting confirm form: %s",
		hostname,
		dockertestutil.Redact(confirmURL.String()),
	)

	formData := url.Values{
		registerConfirmCSRFField: {csrfToken},
	}

	ctx := context.Background()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		confirmURL.String(),
		strings.NewReader(formData.Encode()),
	)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s creating confirm request: %v",
			hostname,
			err,
		)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	confirmResp, err := hc.Do(req)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s sending confirm request: %v",
			hostname,
			err,
		)
	}
	defer confirmResp.Body.Close()

	confirmBytes, err := io.ReadAll(confirmResp.Body)
	if err != nil {
		return "", nil, dockertestutil.Redactf(
			err,
			"%s reading confirm response: %v",
			hostname,
			err,
		)
	}

	if confirmResp.StatusCode != http.StatusOK {
		return string(confirmBytes), nil, dockertestutil.Redactf(
			errConfirmStatus,
			"%s confirm returned status %d: %s",
			hostname,
			confirmResp.StatusCode,
			string(confirmBytes),
		)
	}

	return string(confirmBytes), nil, nil
}

var (
	errParseAuthPage = errors.New("parsing auth page")
	errConfirmStatus = errors.New("confirm form refused")
)

// authIDPattern is an auth ID, as the login and SSH-check pages print it.
var authIDPattern = regexp.MustCompile(`hskey-authreq-[0-9a-f]{24}`)

// runHeadscaleRegister answers the registration that a login page names, as
// an admin would, for userStr.
func (s *Scenario) runHeadscaleRegister(userStr string, body string) error {
	key := authIDPattern.FindString(body)
	if key == "" {
		return errParseAuthPage
	}

	log.Printf("registering node %s", dockertestutil.Redact(key))

	if headscale, err := s.Headscale(); err == nil { //nolint:noinlineerr
		_, err = headscale.Execute(
			[]string{"headscale", "auth", "register", key, userStr},
		)
		if err != nil {
			log.Printf("registering node: %s", err)

			return err
		}

		return nil
	}

	return fmt.Errorf("finding headscale: %w", errNoHeadscaleAvailable)
}

// pageCommand is the command a login or SSH-check page tells the admin to
// run, as words, with user in place of the page's placeholder for one.
func pageCommand(body, user string) ([]string, error) {
	_, rest, ok := strings.Cut(body, "<code>")
	if !ok {
		return nil, errParseAuthPage
	}

	code, _, ok := strings.Cut(rest, "</code>")
	if !ok {
		return nil, errParseAuthPage
	}

	code = strings.ReplaceAll(html.UnescapeString(code), "USERNAME", user)

	return strings.Fields(code), nil
}

type LoggingRoundTripper struct {
	Hostname string
}

func (t LoggingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	noTls := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // nolint
	}

	resp, err := noTls.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	// The URL and a cookie's path can hold the auth ID. The source check
	// cannot follow what net/http hands a RoundTripper, so this masks it all.
	//nolint:gosec // G706: integration-only log of trusted scenario state
	log.Print(dockertestutil.Redact(fmt.Sprintf(
		`
---
%s - method: %s | url: %s
%s - status: %d | cookies: %+v
---
`,
		t.Hostname,
		req.Method,
		req.URL.String(),
		t.Hostname,
		resp.StatusCode,
		resp.Cookies(),
	)))

	return resp, nil
}

// GetIPs returns all [netip.Addr] of [TailscaleClient]s associated with a [User]
// in a [Scenario].
func (s *Scenario) GetIPs(user string) ([]netip.Addr, error) {
	var ips []netip.Addr

	if ns, ok := s.users[user]; ok {
		for _, client := range ns.Clients {
			clientIps, err := client.IPs()
			if err != nil {
				return ips, fmt.Errorf("getting IPs: %w", err)
			}

			ips = append(ips, clientIps...)
		}

		return ips, nil
	}

	return ips, fmt.Errorf("getting IPs: %w", errNoUserAvailable)
}

// GetClients returns all [TailscaleClient]s associated with a [User] in a [Scenario].
func (s *Scenario) GetClients(user string) ([]TailscaleClient, error) {
	if ns, ok := s.users[user]; ok {
		return xmaps.Values(ns.Clients), nil
	}

	return nil, fmt.Errorf("getting clients: %w", errNoUserAvailable)
}

// ListTailscaleClients returns a list of [TailscaleClient]s given the [User]s
// passed as parameters.
func (s *Scenario) ListTailscaleClients(users ...string) ([]TailscaleClient, error) {
	var allClients []TailscaleClient

	if len(users) == 0 {
		users = s.Users()
	}

	for _, user := range users {
		clients, err := s.GetClients(user)
		if err != nil {
			return nil, err
		}

		allClients = append(allClients, clients...)
	}

	return allClients, nil
}

// FindTailscaleClientByIP returns a [TailscaleClient] associated with an IP address
// if it exists.
func (s *Scenario) FindTailscaleClientByIP(ip netip.Addr) (TailscaleClient, error) {
	clients, err := s.ListTailscaleClients()
	if err != nil {
		return nil, err
	}

	for _, client := range clients {
		ips, _ := client.IPs()
		if slices.Contains(ips, ip) {
			return client, nil
		}
	}

	return nil, errNoClientFound
}

// ListTailscaleClientsIPs returns a list of [netip.Addr] based on [User]s
// passed as parameters.
func (s *Scenario) ListTailscaleClientsIPs(users ...string) ([]netip.Addr, error) {
	var allIps []netip.Addr

	if len(users) == 0 {
		users = s.Users()
	}

	for _, user := range users {
		ips, err := s.GetIPs(user)
		if err != nil {
			return nil, err
		}

		allIps = append(allIps, ips...)
	}

	return allIps, nil
}

// ListTailscaleClientsFQDNs returns a list of FQDN based on [User]s
// passed as parameters.
func (s *Scenario) ListTailscaleClientsFQDNs(users ...string) ([]string, error) {
	allFQDNs := make([]string, 0)

	clients, err := s.ListTailscaleClients(users...)
	if err != nil {
		return nil, err
	}

	for _, client := range clients {
		fqdn, err := client.FQDN()
		if err != nil {
			return nil, err
		}

		allFQDNs = append(allFQDNs, fqdn)
	}

	return allFQDNs, nil
}

// WaitForTailscaleLogout blocks execution until all [TailscaleClient]s have
// logged out of the [ControlServer].
func (s *Scenario) WaitForTailscaleLogout() error {
	for _, user := range s.users {
		for _, client := range user.Clients {
			c := client

			user.syncWaitGroup.Go(func() error {
				return c.WaitForNeedsLogin(integrationutil.PeerSyncTimeout())
			})
		}

		err := user.syncWaitGroup.Wait()
		if err != nil {
			return err
		}
	}

	return nil
}

// CreateDERPServer creates a new DERP server in a container.
func (s *Scenario) CreateDERPServer(
	version string,
	opts ...dsic.Option,
) (*dsic.DERPServerInContainer, error) {
	derp, err := dsic.New(s.pool, version, s.Networks(), opts...)
	if err != nil {
		return nil, fmt.Errorf("creating DERP server: %w", err)
	}

	err = derp.WaitForRunning()
	if err != nil {
		return nil, fmt.Errorf("reaching DERP server: %w", err)
	}

	s.derpServers = append(s.derpServers, derp)

	return derp, nil
}

type scenarioOIDC struct {
	r   *dockertest.Resource
	cfg *types.OIDCConfig
}

func (o *scenarioOIDC) Issuer() string {
	if o.cfg == nil {
		panic("OIDC has not been created")
	}

	return string(o.cfg.Issuer)
}

func (o *scenarioOIDC) ClientSecret() string {
	if o.cfg == nil {
		panic("OIDC has not been created")
	}

	return string(o.cfg.ClientSecret)
}

func (o *scenarioOIDC) ClientID() string {
	if o.cfg == nil {
		panic("OIDC has not been created")
	}

	return o.cfg.ClientID
}

const (
	dockerContextPath      = "../."
	hsicOIDCMockHashLength = 6
	defaultAccessTTL       = 10 * time.Minute
)

var errStatusCodeNotOK = errors.New("status code not OK")

func (s *Scenario) runMockOIDC(accessTTL time.Duration, users []mockoidc.MockUser) error {
	port, err := dockertestutil.RandomFreeHostPort()
	if err != nil {
		log.Fatalf("finding open port: %s", err)
	}

	portNotation := fmt.Sprintf("%d/tcp", port)

	hash := rands.HexString(hsicOIDCMockHashLength)

	hostname := "hs-oidcmock-" + hash

	usersJSON, err := json.Marshal(users)
	if err != nil {
		return err
	}

	mockOidcOptions := &dockertest.RunOptions{
		Name:         hostname,
		Cmd:          []string{"headscale", "debug", "mockoidc"},
		ExposedPorts: []string{portNotation},
		PortBindings: map[docker.Port][]docker.PortBinding{
			docker.Port(portNotation): {{HostPort: strconv.Itoa(port)}},
		},
		Networks: s.Networks(),
		Env: []string{
			"MOCKOIDC_ADDR=" + hostname,
			fmt.Sprintf("MOCKOIDC_PORT=%d", port),
			"MOCKOIDC_CLIENT_ID=superclient",
			"MOCKOIDC_CLIENT_SECRET=supersecret",
			"MOCKOIDC_ACCESS_TTL=" + accessTTL.String(),
			"MOCKOIDC_USERS=" + string(usersJSON),
		},
	}

	headscaleBuildOptions := &dockertest.BuildOptions{
		Dockerfile: hsic.IntegrationTestDockerFileName,
		ContextDir: dockerContextPath,
	}

	err = s.pool.RemoveContainerByName(hostname)
	if err != nil {
		return err
	}

	s.mockOIDC = scenarioOIDC{}

	// Add integration test labels if running under hi tool
	dockertestutil.DockerAddIntegrationLabels(mockOidcOptions, "oidc")

	var container *dockertest.Resource

	// CI already built and loaded the Headscale image, including its mockoidc command.
	// Reuse it instead of downloading dependencies and rebuilding for every OIDC test.
	if prebuiltImage := os.Getenv(
		"HEADSCALE_INTEGRATION_HEADSCALE_IMAGE",
	); prebuiltImage != "" {
		repo, tag, ok := strings.Cut(prebuiltImage, ":")
		if !ok || repo == "" || tag == "" {
			return errInvalidMockOIDCImage
		}

		mockOidcOptions.Repository = repo
		mockOidcOptions.Tag = tag
		container, err = s.pool.RunWithOptions(
			mockOidcOptions,
			dockertestutil.DockerRestartPolicy,
		)
	} else if util.IsCI() {
		return errMockOIDCImageRequiredInCI
	} else {
		container, err = s.pool.BuildAndRunWithBuildOptions(
			headscaleBuildOptions,
			mockOidcOptions,
			dockertestutil.DockerRestartPolicy,
		)
	}

	if err != nil {
		return fmt.Errorf("starting mock OIDC container: %w", err)
	}

	s.mockOIDC.r = container

	// headscale needs to set up the provider with a specific
	// IP addr to ensure we get the correct config from the well-known
	// endpoint.
	network := s.Networks()[0]
	ipAddr := s.mockOIDC.r.GetIPInNetwork(network)

	log.Println("Waiting for headscale mock oidc to be ready for tests")

	hostEndpoint := net.JoinHostPort(ipAddr, strconv.Itoa(port))

	if err := s.pool.Retry(func() error { //nolint:noinlineerr
		oidcConfigURL := fmt.Sprintf(
			"http://%s/oidc/.well-known/openid-configuration",
			hostEndpoint,
		)
		httpClient := &http.Client{}
		ctx := context.Background()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, oidcConfigURL, nil)

		resp, err := httpClient.Do(req)
		if err != nil {
			log.Printf("headscale mock OIDC tests is not ready: %s\n", err)

			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return errStatusCodeNotOK
		}

		return nil
	}); err != nil {
		return err
	}

	s.mockOIDC.cfg = &types.OIDCConfig{
		Issuer: types.HTTPURL(fmt.Sprintf(
			"http://%s/oidc",
			hostEndpoint,
		)),
		ClientID:                 "superclient",
		ClientSecret:             "supersecret",
		RequireProviderAtStartup: true,
	}

	log.Printf("headscale mock oidc is ready for tests at %s", hostEndpoint)

	return nil
}

type extraServiceFunc func(*Scenario, string) (*dockertest.Resource, error)

func Webservice(s *Scenario, networkName string) (*dockertest.Resource, error) {
	// port, err := dockertestutil.RandomFreeHostPort()
	// if err != nil {
	// 	log.Fatalf("finding open port: %s", err)
	// }
	// portNotation := fmt.Sprintf("%d/tcp", port)
	hash := rands.HexString(hsicOIDCMockHashLength)

	hostname := "hs-webservice-" + hash

	network, ok := s.networks[s.prefixedNetworkName(networkName)]
	if !ok {
		return nil, fmt.Errorf("network does not exist: %s", networkName) //nolint:err113
	}

	webOpts := &dockertest.RunOptions{
		Name: hostname,
		Cmd:  []string{"/bin/sh", "-c", "cd / ; python3 -m http.server --bind :: 80"},
		// ExposedPorts: []string{portNotation},
		// PortBindings: map[docker.Port][]docker.PortBinding{
		// 	docker.Port(portNotation): {{HostPort: strconv.Itoa(port)}},
		// },
		Networks: []*dockertest.Network{network},
		Env:      []string{},
	}

	// Add integration test labels if running under hi tool
	dockertestutil.DockerAddIntegrationLabels(webOpts, "web")

	webBOpts := &dockertest.BuildOptions{
		Dockerfile: hsic.IntegrationTestDockerFileName,
		ContextDir: dockerContextPath,
	}

	var (
		web *dockertest.Resource
		err error
	)

	if prebuiltImage := os.Getenv(
		"HEADSCALE_INTEGRATION_HEADSCALE_IMAGE",
	); prebuiltImage != "" {
		repo, tag, ok := strings.Cut(prebuiltImage, ":")
		if !ok {
			return nil, errInvalidHeadscaleImageFormat
		}

		webOpts.Repository = repo
		webOpts.Tag = tag

		web, err = s.pool.RunWithOptions(
			webOpts,
			dockertestutil.DockerRestartPolicy,
		)
	} else {
		web, err = s.pool.BuildAndRunWithBuildOptions(
			webBOpts,
			webOpts,
			dockertestutil.DockerRestartPolicy,
		)
	}

	if err != nil {
		return nil, err
	}

	// headscale needs to set up the provider with a specific
	// IP addr to ensure we get the correct config from the well-known
	// endpoint.
	// ipAddr := web.GetIPInNetwork(network)

	// log.Println("Waiting for headscale mock oidc to be ready for tests")
	// hostEndpoint := net.JoinHostPort(ipAddr, strconv.Itoa(port))

	// if err := s.pool.Retry(func() error {
	// 	oidcConfigURL := fmt.Sprintf("http://%s/etc/hostname", hostEndpoint)
	// 	httpClient := &http.Client{}
	// 	ctx := context.Background()
	// 	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, oidcConfigURL, nil)
	// 	resp, err := httpClient.Do(req)
	// 	if err != nil {
	// 		log.Printf("headscale mock OIDC tests is not ready: %s\n", err)

	// 		return err
	// 	}
	// 	defer resp.Body.Close()

	// 	if resp.StatusCode != http.StatusOK {
	// 		return errStatusCodeNotOK
	// 	}

	// 	return nil
	// }); err != nil {
	// 	return err
	// }

	return web, nil
}
