package hscontrol

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/loginmodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"zombiezen.com/go/postgrestest"
)

// loginServer is a running Headscale as [loginmodel.Server]: what a client
// sends goes through the registration handler, what an admin does through
// [state.State].
type loginServer struct {
	t     *testing.T
	app   *Headscale
	api   http.Handler
	users map[loginmodel.Who]*types.User
	// stopGC ends the deletion timers a restart arms anew, stop the rest.
	stopGC, stop func()

	// name tells the host names of one history from another's.
	name      string
	histories int
	policy    loginPolicy
	keys      map[int]*types.PreAuthKeyNew
	nodes     map[int]types.NodeID

	// mu guards what operations at the same time add to.
	mu       sync.Mutex
	machines map[int]key.MachinePublic
	nodeKeys map[int]key.NodePublic
	numbers  map[key.NodePublic]int
}

type loginPolicy struct {
	Groups    map[string][]string `json:"groups"`
	TagOwners map[string][]string `json:"tagOwners"`
}

func newLoginServer(t *testing.T, options ...func(*types.Config)) *loginServer {
	t.Helper()

	app, stop := startTestApp(t, append(options, func(cfg *types.Config) {
		cfg.Node.Expiry = loginmodel.DefaultExpiry
		cfg.Tuning.NodeStoreBatchSize = 1
	})...)

	s := &loginServer{
		t: t, app: app, stop: stop, api: app.SocketHandler(),
		users: map[loginmodel.Who]*types.User{},
	}
	t.Cleanup(s.close)

	for _, who := range loginmodel.Users {
		s.users[who] = app.state.CreateUserForTest(string(who))
	}

	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

	s.stopGC = app.startEphemeralGC()

	return s
}

// close stops the server and lets go of it with its files. A test makes one
// after another, so keeping each until its end would keep them all.
func (s *loginServer) close() {
	if s.app == nil {
		return
	}

	if s.stopGC != nil {
		s.stopGC()
	}

	s.stop()

	_ = s.app.state.Close()
	_ = os.RemoveAll(filepath.Dir(s.app.cfg.Database.Sqlite.Path))
	s.app, s.api, s.stop, s.stopGC = nil, nil, nil, nil
}

// start begins the history of w on the server: every machine and key of an
// earlier one is another's to the model.
func (s *loginServer) start(t *testing.T, w *loginmodel.World) *loginmodel.Run {
	t.Helper()

	for _, who := range loginmodel.Users {
		if s.users[who].Name != string(who) {
			require.NoError(t, s.Rename(who, true))
		}
	}

	s.histories++
	s.name = fmt.Sprintf("r%d-", s.histories)
	s.app.state.SetDeviceApprovalForTesting(false)
	s.keys = map[int]*types.PreAuthKeyNew{}
	s.nodes = map[int]types.NodeID{}
	s.machines = map[int]key.MachinePublic{}
	s.nodeKeys = map[int]key.NodePublic{}
	s.numbers = map[key.NodePublic]int{}
	s.policy = loginPolicy{
		Groups:    map[string][]string{},
		TagOwners: map[string][]string{},
	}

	for group, members := range w.Groups {
		s.policy.Groups[group] = policyMembers(members)
	}

	for tag, owners := range w.Owners {
		s.policy.TagOwners[tag] = policyOwners(owners)
	}

	require.NoError(t, s.setPolicy())

	return loginmodel.NewRun(s, w)
}

func policyOwners(owners []string) []string {
	out := make([]string, 0, len(owners))

	for _, owner := range owners {
		if !strings.Contains(owner, ":") {
			owner += "@"
		}

		out = append(out, owner)
	}

	return out
}

func (s *loginServer) setPolicy() error {
	text, err := json.Marshal(s.policy)
	if err != nil {
		return err
	}

	_, err = s.app.state.SetPolicy(text)

	return err
}

func (s *loginServer) machine(n int) key.MachinePublic {
	s.mu.Lock()
	defer s.mu.Unlock()

	mk, ok := s.machines[n]
	if !ok {
		mk = key.NewMachine().Public()
		s.machines[n] = mk
	}

	return mk
}

func (s *loginServer) nodeKey(n int) key.NodePublic {
	if n == 0 {
		return key.NodePublic{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	nk, ok := s.nodeKeys[n]
	if !ok {
		nk = key.NewNode().Public()
		s.nodeKeys[n], s.numbers[nk] = nk, n
	}

	return nk
}

func (s *loginServer) SetOwners(o loginmodel.SetOwners) error {
	if o.Undefine {
		delete(s.policy.TagOwners, o.Tag)
	} else {
		s.policy.TagOwners[o.Tag] = policyOwners(o.Owners)
	}

	return s.setPolicy()
}

func (s *loginServer) Mint(k loginmodel.Key) error {
	made := db.NewPreAuthKey{
		Tags:      k.Tags,
		Reusable:  k.Reusable,
		Ephemeral: k.Ephemeral,
		ByToken:   k.Maker == loginmodel.OAuth,

		Preapproved: k.Preapproved,
	}

	if user, ok := s.users[k.Maker]; ok {
		if len(k.Tags) == 0 || k.Legacy {
			made.User = user.TypedID()
		} else {
			made.CreatedBy = user.TypedID()
		}
	}

	_, pak, err := s.app.state.CreateAuthKeyIf(
		made,
		func(state.TagPolicy) error { return nil },
	)
	s.keys[k.ID] = pak

	return err
}

func (s *loginServer) EndKey(k int, revoke bool) error {
	if revoke {
		return s.app.state.RevokePreAuthKey(s.keys[k].ID)
	}

	return s.app.state.ExpirePreAuthKey(s.keys[k].ID)
}

func (s *loginServer) Keys() (map[int]loginmodel.SeenKey, error) {
	stored, err := s.app.state.ListPreAuthKeys()
	if err != nil {
		return nil, err
	}

	byID := make(map[uint64]*types.PreAuthKey, len(stored))
	for i := range stored {
		byID[stored[i].ID] = &stored[i]
	}

	out := make(map[int]loginmodel.SeenKey, len(s.keys))

	for id, made := range s.keys {
		pak, ok := byID[made.ID]
		if !ok {
			continue
		}

		fixed, err := json.Marshal([]any{
			pak.ID,
			pak.Prefix,
			pak.Hash,
			pak.UserID,
			pak.Description,
			pak.Reusable,
			pak.Ephemeral,
			pak.Preapproved,
			pak.Tags,
			pak.CreatedByToken,
			pak.CreatedByUserID,
			pak.CreatedAt,
		})
		if err != nil {
			return nil, err
		}

		out[id] = loginmodel.SeenKey{
			Used:      pak.Used,
			Expired:   pak.Expiration != nil && pak.Expiration.Before(time.Now()),
			Revoked:   pak.Revoked != nil,
			FirstUsed: micro(pak.FirstUsed),
			Fixed:     string(fixed),
		}
	}

	return out, nil
}

func (s *loginServer) Total() int { return s.app.state.ListNodes().Len() }

func micro(at *time.Time) time.Time {
	if at == nil {
		return time.Time{}
	}

	return at.UTC().Truncate(time.Microsecond)
}

func (s *loginServer) Login(l loginmodel.Login) (loginmodel.Answer, error) {
	req := tailcfg.RegisterRequest{
		NodeKey:    s.nodeKey(l.NodeKey),
		OldNodeKey: s.nodeKey(l.OldNodeKey),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    s.name + l.Host(),
			RequestTags: l.Tags,
		},
	}

	if l.Key != 0 {
		req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: s.keys[l.Key].Key}
	}

	resp, err := s.app.handleRegister(s.t.Context(), req, s.machine(l.Machine))

	switch {
	case err != nil:
		return loginmodel.Answer{}, nil //nolint:nilerr // the refusal is the answer
	case resp.AuthURL == "":
		return s.answer(resp), nil
	}

	authID, err := types.AuthIDFromString(path.Base(resp.AuthURL))
	if err != nil {
		return loginmodel.Answer{}, err
	}

	node, c, err := s.app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(s.users[l.User].ID),
		nil,
		util.RegisterMethodOIDC,
	)
	s.app.Change(c)

	// An error that comes with the node came after the client was told of it.
	if err != nil && !node.Valid() {
		return loginmodel.Answer{}, nil //nolint:nilerr // the refusal is the answer
	}

	// The client waits for the answer at the link it was given.
	req.Followup = resp.AuthURL

	resp, err = s.app.handleRegister(s.t.Context(), req, s.machine(l.Machine))
	if err != nil {
		return loginmodel.Answer{}, err
	}

	return s.answer(resp), nil
}

func (s *loginServer) answer(resp *tailcfg.RegisterResponse) loginmodel.Answer {
	a := loginmodel.Answer{
		Verdict:    loginmodel.LoggedIn,
		Authorized: resp.MachineAuthorized,
	}
	if resp.AuthURL != "" {
		return loginmodel.Answer{Verdict: loginmodel.LogInAgain}
	}

	if resp.NodeKeyExpired {
		a.Verdict = loginmodel.NewNodeKey

		return a
	}

	for name, user := range s.users {
		if resp.User.ID == tailcfg.UserID(user.ID) && //nolint:gosec // a small ID
			resp.Login.LoginName == user.Name {
			a.User = name
		}
	}

	return a
}

func (s *loginServer) Logout(machine, nodeKey int) error {
	_, err := s.app.handleRegister(
		s.t.Context(),
		tailcfg.RegisterRequest{NodeKey: s.nodeKey(nodeKey), Expiry: time.Unix(123, 0)},
		s.machine(machine),
	)

	// Another machine's logout is refused.
	if _, ok := errors.AsType[HTTPError](err); ok {
		return nil
	}

	return err
}

func (s *loginServer) Retag(node int, tags []string) error {
	_, c, err := s.app.state.SetNodeTags(s.nodes[node], tags)
	s.app.Change(c)

	if errors.Is(err, state.ErrRequestedTagsInvalidOrNotPermitted) {
		return nil
	}

	return gone(err)
}

// gone is err but for a node that something at the same time deleted: whether
// it may be is the model's to say.
func gone(err error) error {
	if errors.Is(err, state.ErrNodeNotFound) ||
		errors.Is(err, state.ErrNodeNotInNodeStore) {
		return nil
	}

	return err
}

func (s *loginServer) Expire(node int, enforce bool) error {
	expire := func(id types.NodeID, at time.Time) (types.NodeView, change.Change, error) {
		return s.app.state.SetNodeExpiry(id, &at)
	}
	if enforce {
		expire = s.app.state.ExpireNodeAt
	}

	_, c, err := expire(s.nodes[node], time.Now().Add(-time.Hour))
	s.app.Change(c)

	return gone(err)
}

func (s *loginServer) SetApproval(on bool) error {
	s.app.state.SetDeviceApprovalForTesting(on)

	return nil
}

func (s *loginServer) Approve(node int, approved bool) error {
	_, c, err := s.app.state.SetNodeApproval(s.nodes[node], "", approved)
	s.app.Change(c)

	return gone(err)
}

func (s *loginServer) SetNoExpiry(node int, off bool) error {
	_, c, err := s.app.state.SetNodeKeyExpiryDisabled(s.nodes[node], off)
	s.app.Change(c)

	return gone(err)
}

func (s *loginServer) Delete(node int) error {
	nv, ok := s.app.state.GetNodeByID(s.nodes[node])
	if !ok {
		return nil
	}

	cs, err := s.app.state.DeleteNode(nv)
	s.app.Change(cs...)

	return gone(err)
}

func (s *loginServer) Reload() error {
	err := s.app.state.Close()
	if err != nil {
		return err
	}

	st, err := state.NewState(s.t.Context(), s.app.cfg)
	if err != nil {
		return err
	}

	st.SetDeviceApprovalForTesting(s.app.state.DeviceApproval())
	s.app.state = st
	s.stopGC()
	s.app.ephemeralGC = db.NewEphemeralGarbageCollector(func(types.NodeID) {})
	s.stopGC = s.app.startEphemeralGC()
	s.app.apisOnce = sync.Once{}
	s.api = s.app.SocketHandler()

	return nil
}

func (s *loginServer) SetGroup(members []loginmodel.Who) error {
	s.policy.Groups[loginmodel.GroupAlice] = policyMembers(members)

	return s.setPolicy()
}

func policyMembers(members []loginmodel.Who) []string {
	out := make([]string, 0, len(members))
	for _, who := range members {
		out = append(out, string(who)+"@")
	}

	return out
}

func (s *loginServer) Rename(user loginmodel.Who, back bool) error {
	name := string(user)
	if !back {
		name += "-renamed"
	}

	renamed, c, err := s.app.state.RenameUser(types.UserID(s.users[user].ID), name)
	if err != nil {
		return err
	}

	s.app.Change(c)
	s.users[user] = renamed

	return nil
}

func (s *loginServer) SetRoutes(node int, routes []int) error {
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		prefixes = append(prefixes, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", r)))
	}

	_, c, err := s.app.state.SetApprovedRoutes(s.nodes[node], prefixes)
	s.app.Change(c)

	return err
}

func (s *loginServer) Name(node int, id uint64) { s.nodes[node] = types.NodeID(id) }

func (s *loginServer) Machine(machine int) ([]loginmodel.Seen, error) {
	nodes := s.app.state.GetNodesByMachineKey(s.machine(machine))
	out := make([]loginmodel.Seen, 0, len(nodes))

	for _, nv := range nodes {
		seen, err := s.seen(nv.AsStruct())
		if err != nil {
			return nil, err
		}

		out = append(out, seen)
	}

	return out, nil
}

var errOwnedByTagsAndUser = errors.New("a tagged node has an owner")

func (s *loginServer) seen(n *types.Node) (loginmodel.Seen, error) {
	if n.IsTagged() && n.UserID != nil {
		return loginmodel.Seen{}, fmt.Errorf("%w: %d", errOwnedByTagsAndUser, n.ID)
	}

	who := func(id *uint) loginmodel.Who {
		for name, user := range s.users {
			if id != nil && user.ID == *id {
				return name
			}
		}

		return loginmodel.Nobody
	}

	out := loginmodel.Seen{
		ID:        n.ID.Uint64(),
		User:      who(n.CreatedByUserID),
		Tags:      n.Tags,
		Ephemeral: n.Ephemeral,
		NoExpiry:  n.KeyExpiryDisabled,
	}

	if !n.IsTagged() {
		out.User = who(n.UserID)
	}

	s.mu.Lock()
	out.NodeKey = s.numbers[n.NodeKey]
	s.mu.Unlock()

	out.Expires, out.Contact = micro(n.Expiry), micro(n.LastSeen)
	out.Approved = n.Approved

	for _, p := range n.ApprovedRoutes {
		out.Routes = append(out.Routes, int(p.Addr().As4()[1]))
	}

	out.Deletes = s.app.ephemeralGC.IsScheduled(n.ID)
	out.Method = map[string]loginmodel.Method{
		util.RegisterMethodAuthKey: loginmodel.WithKey,
		util.RegisterMethodOIDC:    loginmodel.InBrowser,
	}[n.RegisterMethod]
	out.Host = strings.TrimPrefix(n.Hostname, s.name)
	out.Name = strings.TrimPrefix(n.GivenName, s.name)

	for id, k := range s.keys {
		if n.AuthKeyID != nil && *n.AuthKeyID == k.ID {
			out.Key = id
		}
	}

	fixed, err := json.Marshal([]any{
		n.ID, n.MachineKey, n.DiscoKey, n.Endpoints, n.LastControlAddress, n.IPv4, n.IPv6,
		n.AutoApprovedRoutes, n.CreatedAt.UTC().Truncate(time.Microsecond),
		n.DeletedAt, n.Unhealthy, n.ActiveSessions, n.CapVer,
	})
	if err != nil {
		return out, err
	}

	raw, err := json.Marshal([]any{
		n.NodeKey,
		n.Hostname,
		n.GivenName,
		n.Hostinfo,
		n.UserID,
		n.CreatedByUserID,
		n.RegisterMethod,
		n.Tags,
		n.Ephemeral,
		n.AuthKeyID,
		out.Expires,
		n.KeyExpiryDisabled,
		n.Approved,
		out.Contact,
		n.ApprovedRoutes,
	})
	out.Fixed, out.Raw = string(fixed), string(fixed)+string(raw)

	return out, errors.Join(err, s.shown(n, out))
}

// who is the user with the name.
func (s *loginServer) who(name string) loginmodel.Who {
	for who, user := range s.users {
		if user.Name == name {
			return who
		}
	}

	return loginmodel.Who(name)
}

var errAPIDiffers = errors.New("an API shows another node than the server stores")

// shown holds what the APIs show of the node to what the server stores.
func (s *loginServer) shown(n *types.Node, stored loginmodel.Seen) error {
	var v0 struct {
		Hostname, Name, NodeKey string
		Owner                   struct {
			User *struct{ LoginName string }
			Tags []string
		}
		CreatedBy                    *struct{ LoginName string }
		Expiry                       *time.Time
		Ephemeral, Approved, Expired bool
	}

	var v2 struct {
		User, Hostname, NodeKey                    string
		Tags                                       []string
		Authorized, IsEphemeral, KeyExpiryDisabled bool
		Expires                                    *time.Time
	}

	for path, into := range map[string]any{
		fmt.Sprintf("/api/headscale/v0/nodes/%d", n.ID): &v0,
		fmt.Sprintf("/api/v2/device/%d", n.ID):          &v2,
	} {
		got := callHandler(s.api, http.MethodGet, path, nil)

		err := json.Unmarshal(got.body, into)
		if err != nil || got.status != http.StatusOK {
			return fmt.Errorf("%w: %s: %d %s", errAPIDiffers, path, got.status, got.body)
		}
	}

	owner, by, expires := loginmodel.Nobody, loginmodel.Nobody, time.Time{}

	if v0.Owner.User != nil {
		owner = s.who(v0.Owner.User.LoginName)
	}

	if v0.CreatedBy != nil {
		by = s.who(v0.CreatedBy.LoginName)
	}

	if !stored.NoExpiry {
		expires = stored.Expires
	}

	wantOwner := stored.User
	if len(stored.Tags) > 0 {
		wantOwner = loginmodel.Nobody
	}

	key := n.NodeKey.String()

	switch {
	case v0.Hostname != n.Hostname, v0.Name != n.GivenName, v0.NodeKey != key,
		owner != wantOwner, by != stored.User, !slices.Equal(v0.Owner.Tags, stored.Tags),
		!micro(v0.Expiry).Equal(expires), v0.Expired != n.IsExpired(),
		v0.Ephemeral != stored.Ephemeral, v0.Approved != stored.Approved:
		return fmt.Errorf("%w: v0 %+v, stored %+v", errAPIDiffers, v0, stored)
	case v2.Hostname != n.Hostname, v2.NodeKey != key,
		// The user of a tagged device is its key's owner here, not who last
		// logged it in as on Tailscale.
		len(stored.Tags) == 0 && s.who(v2.User) != wantOwner,
		!slices.Equal(v2.Tags, stored.Tags), v2.KeyExpiryDisabled != stored.NoExpiry,
		!micro(v2.Expires).Equal(stored.Expires),
		v2.IsEphemeral != stored.Ephemeral, v2.Authorized != stored.Approved:
		return fmt.Errorf("%w: v2 %+v, stored %+v", errAPIDiffers, v2, stored)
	}

	return nil
}

// TestEveryStoredFieldIsJudged fails for a node or key field that a login
// could change and nothing here would notice.
func TestEveryStoredFieldIsJudged(t *testing.T) {
	// By the model, or as one that may never change; the rest with the reason.
	judged := map[reflect.Type][]string{
		reflect.TypeFor[types.Node](): {
			"ID",
			"MachineKey",
			"NodeKey",
			"DiscoKey",
			"Endpoints",
			"IPv4",
			"IPv6",
			"LastControlAddress",
			"Hostname",
			"GivenName",
			"UserID",
			"RegisterMethod",
			"CreatedByUserID",
			"Tags",
			"AuthKeyID",
			"Ephemeral",
			"Approved",
			"Expiry",
			"KeyExpiryDisabled",
			"LastSeen",
			"ApprovedRoutes",
			"AutoApprovedRoutes",
			"CreatedAt",
			"DeletedAt",
			"Unhealthy",
			"ActiveSessions",
			"CapVer",
			"Hostinfo",     // unchanged when untouched; what a login stores of it has tests
			"User",         // the record of UserID
			"AuthKey",      // the record of AuthKeyID
			"UpdatedAt",    // the database's own
			"IsOnline",     // no session here
			"SessionEpoch", // the same
			"SessionStart", // the same
		},
		reflect.TypeFor[types.PreAuthKey](): {
			"ID",
			"Prefix",
			"Hash",
			"UserID",
			"Description",
			"Reusable",
			"Ephemeral",
			"Preapproved",
			"Used",
			"Tags",
			"CreatedByToken",
			"CreatedByUserID",
			"FirstUsed",
			"CreatedAt",
			"Expiration",
			"Revoked",
			"User", // the record of UserID
		},
	}

	for typ, names := range judged {
		var fields []string
		for field := range typ.Fields() {
			fields = append(fields, field.Name)
		}

		require.ElementsMatch(
			t,
			fields,
			names,
			"%s: judge the new field in loginServer",
			typ,
		)
	}
}

// machinesPerServer keeps the server small: every write costs what the nodes
// on it cost.
const machinesPerServer = 25

// TestLoginCells runs every login situation of [loginmodel.Cells] on a server
// and holds the whole result to the reference. It fails for a cell that did
// not run and is not listed as unreachable.
func TestLoginCells(t *testing.T) {
	t.Parallel()
	testLoginCells(t, loginmodel.Depth)
}

// TestPostgresLoginCells runs the fewer of them that need the database.
func TestPostgresLoginCells(t *testing.T) {
	t.Parallel()

	pg, err := postgrestest.Start(t.Context())
	if err != nil {
		t.Skipf("start postgres: %s", err)
	}

	t.Cleanup(pg.Cleanup)

	testLoginCells(t, []int{1, 0}, func(cfg *types.Config) {
		dsn, err := pg.CreateDatabase(t.Context())
		require.NoError(t, err)

		u, err := url.Parse(dsn)
		require.NoError(t, err)

		port, err := strconv.Atoi(u.Port())
		require.NoError(t, err)

		pass, _ := u.User.Password()
		cfg.Database = types.DatabaseConfig{
			Type: types.DatabasePostgres,
			Postgres: types.PostgresConfig{
				Host: u.Hostname(),
				Port: port,
				Name: strings.TrimLeft(u.Path, "/"),
				User: u.User.Username(),
				Pass: types.Secret(pass),
				Ssl:  "disable",
			},
		}
	})
}

// cellShards run at the same time, each on servers of its own.
const cellShards = 4

func testLoginCells(t *testing.T, depth []int, options ...func(*types.Config)) {
	t.Helper()

	// The logins on one machine, in turn for each shard.
	var (
		shards      [cellShards][][]loginmodel.Cell
		last        *loginmodel.Cell
		machines    int
		unreachable = map[string]int{}
	)

	for _, c := range slices.AppendSeq(
		slices.Collect(loginmodel.Cells(depth)),
		loginmodel.AskOnExpiring(),
	) {
		if why := c.Unreachable(); why != "" {
			unreachable[why]++

			continue
		}

		if last == nil || !last.SameMachine(c) {
			shards[machines%cellShards] = append(shards[machines%cellShards], nil)
			machines++
		}

		shard := shards[(machines-1)%cellShards]
		shard[len(shard)-1] = append(shard[len(shard)-1], c)
		last = &c
	}

	t.Logf("%d machines; unreachable: %v", machines, unreachable)

	for i, shard := range shards {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			runLoginCells(t, shard, options...)
		})
	}
}

func runLoginCells(
	t *testing.T,
	shard [][]loginmodel.Cell,
	options ...func(*types.Config),
) {
	t.Helper()

	var (
		s                    *loginServer
		run                  *loginmodel.Run
		machine, ran, writes int
	)

	do := func(c loginmodel.Cell, ops []loginmodel.Op) {
		t.Helper()

		for _, op := range ops {
			writes++

			require.NoError(t, run.Do(op), "%s", c)
		}
	}

	for _, cells := range shard {
		var ids []int

		for _, c := range cells {
			// A login that changed nothing leaves the machine for the next cell.
			if ids == nil {
				if run != nil {
					run.World.Forget(machine)
				}

				if machine%machinesPerServer == 0 {
					if s != nil {
						s.checkReload()
					}

					s = newLoginServer(t, options...)
					run = s.start(t, loginmodel.NewWorld())
				}

				machine++

				ops, made, err := c.Prepare(run.World, machine)
				require.NoError(t, err)
				do(c, ops)

				ids = append([]int{}, made...)
			}

			before := run.World
			do(c, c.Login(before, machine, ids))

			ran++

			if sameMachine(before, run.World, machine) {
				continue
			}

			ids = nil

			// What the login left wrong and did not show, the next one does.
			do(c, []loginmodel.Op{loginmodel.Login{
				Machine: machine,
				User:    loginmodel.Alice,
				NodeKey: run.World.FreshNodeKey(),
			}})
		}
	}

	s.checkReload()

	t.Logf("%d cells ran in %d operations on %d machines", ran, writes, machine)
}

func sameMachine(a, b *loginmodel.World, machine int) bool {
	return slices.EqualFunc(
		a.Machine(machine),
		b.Machine(machine),
		func(x, y *loginmodel.Node) bool { return x.String() == y.String() },
	)
}

// checkReload holds the database to the NodeStore: a restarted server knows
// every node as the running one did.
func (s *loginServer) checkReload() {
	s.t.Helper()

	before := map[int][]loginmodel.Seen{}

	for machine := range maps.Clone(s.machines) {
		nodes, err := s.Machine(machine)
		require.NoError(s.t, err)

		before[machine] = nodes
	}

	require.NoError(s.t, s.Reload())

	for machine, want := range before {
		got, err := s.Machine(machine)
		require.NoError(s.t, err)
		require.Equal(s.t, want, got)
	}

	s.close()
}

// TestRapidLogins holds random histories of logins, with everything around
// them that changes who may take which node, to the reference.
func TestRapidLogins(t *testing.T) {
	var (
		s      *loginServer
		checks int
		// cells are the login situations visited, with the nodes on the
		// machine: what the generator does not reach shows here.
		cells = map[string]int{}
	)

	defer func() {
		perSize := map[int]int{}
		for _, nodes := range cells {
			perSize[nodes]++
		}

		t.Logf("login cells visited, by nodes on the machine: %v", perSize)
	}()

	rapid.Check(t, func(rt *rapid.T) {
		if checks%10 == 0 {
			if s != nil {
				s.checkReload()
			}

			s = newLoginServer(t)
		}

		checks++

		run := s.start(t, loginmodel.NewWorld())

		rt.Repeat(map[string]func(*rapid.T){
			"": func(rt *rapid.T) {},
			"op": func(rt *rapid.T) {
				op := loginmodel.DrawOp(rt, run.World)
				if l, ok := op.(loginmodel.Login); ok {
					c := loginmodel.CellOf(run.World, l)
					cells[c.String()] = len(c.Nodes)
				}

				err := run.Do(op)
				if err != nil {
					rt.Fatal(err)
				}
			},
		})
	})
}

// TestBrowserTakeoverArmsDeletion: the client of an ephemeral node polls only
// after it was told of its login, so what is left of the old deletion timer
// must not end the node before.
func TestBrowserTakeoverArmsDeletion(t *testing.T) {
	s := newLoginServer(t)
	run := s.start(t, loginmodel.NewWorld())

	require.NoError(t, run.Do(loginmodel.Mint{Key: loginmodel.Key{
		ID:        1,
		Maker:     loginmodel.Alice,
		Ephemeral: true,
		Tags:      []string{loginmodel.TagAlice},
	}}))
	require.NoError(t, run.Do(loginmodel.Login{Machine: 1, Key: 1, NodeKey: 1}))

	id := s.nodes[1]
	require.True(t, s.app.ephemeralGC.IsScheduled(id))
	s.app.ephemeralGC.Cancel(id)

	require.NoError(
		t,
		run.Do(loginmodel.Login{Machine: 1, User: loginmodel.Alice, NodeKey: 2}),
	)
	require.True(t, s.app.ephemeralGC.IsScheduled(id))
}
