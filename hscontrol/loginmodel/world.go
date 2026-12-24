// Package loginmodel is a reference model of logins: which node of a machine a
// login takes over, and what it leaves behind. It is written from what
// Tailscale SaaS was seen to do and shares no code with the server. The rules,
// as comments and tests cite them:
//
//   - R1: a login looks at every node with its machine key.
//   - R2: a key logs in the user who made it, tagged or not.
//   - R3: a login may take the nodes its user was the last to log in, and those
//     of which its user owns every tag. A tag that owns a tag does not count.
//   - R4: of several it takes the one with the lowest ID; of none it adds one.
//   - R5: the node keeps its ID, addresses and ephemeral flag. User, tags, node
//     key and expiry become the login's.
//   - R6: an OAuth client's key takes no node, and always adds one.
//   - R7: OldNodeKey chooses nothing.
//   - R8: under its current node key a client is that node, and no key it sends
//     is used.
//   - R9: the node key of a deleted node is forgotten.
//   - R10: a logged out or expired node is taken like any other.
//   - R12: so a user can have several nodes on one machine.
//   - B1 to B5, B8: a login in a browser follows R1 to R5 and R10.
//   - B6: a user may give only the tags the user owns.
//   - B7: a node whose key expiry is off gets no expiry at a login, and key
//     expiry stays off. A login that gives tags turns it off.
//
// Headscale's own: a key without a user acts for the operator ([Operator]).
//
// Its parts stand alone, so a larger world can drive them:
//
//   - [World] is the abstract state and [Op] what happens to it: the rule.
//   - [Cell] names a login situation, [Cells] lists them, [Cell.Prepare] reaches
//     one and [CellOf] tells which one a history is in.
//   - [DrawOp] draws the next operation of a random history.
//   - [Run] does one operation on a World and on a [Server], and compares.
//
// The test harness that puts a real server behind [Server] is outside.
package loginmodel

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Who is a user, or one of the makers of an auth key that is no user.
type Who string

const (
	Nobody Who = ""
	Alice  Who = "alice"
	Bob    Who = "bob"
	// OAuth made a key with an OAuth client's token.
	OAuth Who = "oauth"
	// Operator made a key with no user, as over the socket.
	Operator Who = "operator"
)

// Users are the users of a world.
var Users = []Who{Alice, Bob}

// StampKind says what set an expiry.
type StampKind int

const (
	NoStamp StampKind = iota
	// LoginStamp is the default expiry counted from a login.
	LoginStamp
	// EndStamp is a past one: an admin expired the node.
	EndStamp
	// LogoutStamp is when the node logged out.
	LogoutStamp
	// ContactStamp is when the client last registered, logged in or with a key.
	ContactStamp
	// UseStamp is when a key was first used.
	UseStamp
)

// Stamp is an expiry: what set it, and by which step.
type Stamp struct {
	Kind StampKind
	Step int
}

// Node is what the model keeps of a node.
type Node struct {
	// ID grows with every node made; the server's IDs do too.
	ID      int
	Machine int
	NodeKey int
	// User is who last logged the node in: its owner when it has no tags,
	// [OAuth] or [Operator] for a node such a key made.
	User      Who
	Tags      []string
	Ephemeral bool
	// NoExpiry is key expiry turned off; Expires is then kept, unused.
	NoExpiry bool
	Expires  Stamp
	// Approved is the decision of its device: every node of a machine has the
	// same.
	Approved bool
	// Routes are the routes an admin approved, by number.
	Routes []int
	// Key is the auth key the node last logged in with, 0 for none.
	Key int
	// Method is how: with a key, or in a browser when it was made or untagged
	// there.
	Method Method
	// Host is the host name its client last sent, and Contact when.
	Host    string
	Contact Stamp
}

// Method is how a node was registered.
type Method string

// The methods.
const (
	WithKey   Method = "key"
	InBrowser Method = "browser"
)

// Expired reports whether the node's key has expired.
func (n *Node) Expired() bool {
	return !n.NoExpiry && (n.Expires.Kind == EndStamp || n.Expires.Kind == LogoutStamp)
}

// Tagged reports whether tags own the node.
func (n *Node) Tagged() bool { return len(n.Tags) > 0 }

// Key is an auth key.
type Key struct {
	ID int
	// Maker is who a login with the key acts for. A key without tags always
	// has a user.
	Maker     Who
	Tags      []string
	Reusable  bool
	Ephemeral bool
	// Preapproved approves the device that logs in with it.
	Preapproved bool
	// Legacy names Maker as the owner of a tagged key, as /api/v1 and v2 do.
	Legacy bool

	Used, Expired, Revoked bool
	// FirstUsed is when a node first logged in with it.
	FirstUsed Stamp
}

func (k *Key) usable() bool {
	return !k.Expired && !k.Revoked && (k.Reusable || !k.Used)
}

// World is the abstract state: the tag owners and members of the policy, the
// keys, and every node.
type World struct {
	// Approval makes a new device wait for an admin.
	Approval bool
	// Owners is tagOwners of the policy; a tag not in it is not defined.
	Owners map[string][]string
	Groups map[string][]Who
	// Renamed users no longer have the name the policy knows them by.
	Renamed map[Who]bool
	Keys    map[int]*Key
	Nodes   map[int]*Node

	// Touched are the nodes the last operation wrote or answered for, and
	// Answers what its clients were told.
	Touched map[int]bool
	Answers []Answer

	step, lastNode, lastKey, lastNodeKey int
}

// The tags of a world. Their first owners are in [NewWorld].
const (
	TagAlice = "tag:alice"
	TagBob   = "tag:bob"
	TagBoth  = "tag:both"
	TagGroup = "tag:group"
	TagTag   = "tag:tag"
	TagNone  = "tag:none"
	// TagMember and TagTagged are every user's, and every tagged credential's.
	TagMember = "tag:member"
	TagTagged = "tag:tagged"

	// GroupAlice is the group of the policy.
	GroupAlice   = "group:alice"
	memberOwners = "autogroup:member"
	taggedOwners = "autogroup:tagged"
)

// Tags are the tags of a world.
var Tags = []string{
	TagAlice, TagBob, TagBoth, TagGroup, TagTag, TagNone, TagMember, TagTagged,
}

// NewWorld is a world with a policy and no node.
func NewWorld() *World {
	return &World{
		Owners: map[string][]string{
			TagAlice:  {string(Alice)},
			TagBob:    {string(Bob)},
			TagBoth:   {string(Alice), string(Bob)},
			TagGroup:  {GroupAlice},
			TagTag:    {TagAlice},
			TagNone:   {},
			TagMember: {memberOwners},
			TagTagged: {taggedOwners},
		},
		Groups:  map[string][]Who{GroupAlice: {Alice}},
		Renamed: map[Who]bool{},
		Keys:    map[int]*Key{},
		Nodes:   map[int]*Node{},
		Touched: map[int]bool{},
	}
}

// Clone is a deep copy.
func (w *World) Clone() *World {
	c := *w
	c.Owners = make(map[string][]string, len(w.Owners))

	for tag, owners := range w.Owners {
		c.Owners[tag] = slices.Clone(owners)
	}

	c.Groups = maps.Clone(w.Groups)
	c.Renamed = maps.Clone(w.Renamed)

	c.Keys = make(map[int]*Key, len(w.Keys))
	for id, k := range w.Keys {
		c.Keys[id] = new(*k)
	}

	c.Nodes = make(map[int]*Node, len(w.Nodes))
	for id, n := range w.Nodes {
		c.Nodes[id] = new(*n)
	}

	c.Touched = maps.Clone(w.Touched)
	c.Answers = slices.Clone(w.Answers)

	return &c
}

// Machine is the nodes of machine, by ID.
func (w *World) Machine(machine int) []*Node {
	var out []*Node

	for _, id := range slices.Sorted(maps.Keys(w.Nodes)) {
		if w.Nodes[id].Machine == machine {
			out = append(out, w.Nodes[id])
		}
	}

	return out
}

// FreshNodeKey is a node key no client had before.
func (w *World) FreshNodeKey() int {
	w.lastNodeKey++

	return w.lastNodeKey
}

func (w *World) byNodeKey(nodeKey int) *Node {
	for _, n := range w.Nodes {
		if n.NodeKey == nodeKey {
			return n
		}
	}

	return nil
}

// Owns reports whether user is an owner of tag by name, group or membership.
// A tag that owns tag makes nobody its owner.
func (w *World) Owns(user Who, tag string) bool {
	return slices.ContainsFunc(w.Owners[tag], func(owner string) bool {
		return owner == memberOwners || !w.Renamed[user] &&
			(owner == string(user) || slices.Contains(w.Groups[owner], user))
	})
}

// tagOwnsTag reports whether one of held is, or directly owns, tag. Any tag
// owns what autogroup:tagged owns.
func (w *World) tagOwnsTag(held []string, tag string) bool {
	return slices.Contains(held, tag) ||
		slices.ContainsFunc(w.Owners[tag], func(owner string) bool {
			return slices.Contains(held, owner) || owner == taggedOwners && len(held) > 0
		})
}

// MayTake is rule R3: who may log node in.
func (w *World) MayTake(who Who, n *Node) bool {
	if who == Nobody || who == OAuth { // R6
		return false
	}

	if who == Operator {
		return n.User == Operator
	}

	if n.User == who {
		return true
	}

	return n.Tagged() &&
		!slices.ContainsFunc(n.Tags, func(tag string) bool { return !w.Owns(who, tag) })
}

// Choose is rules R1, R4 and R7: of the nodes on machine who may take, the
// oldest. Nil is a new node.
func (w *World) Choose(machine int, who Who) *Node {
	for _, n := range w.Machine(machine) {
		if w.MayTake(who, n) {
			return n
		}
	}

	return nil
}

// Login is one registration of a client: with auth key Key, or in a browser
// as User when Key is 0.
type Login struct {
	Machine int
	User    Who
	Key     int
	// NodeKey is the node key the client registers, OldNodeKey the one it
	// says it replaces, 0 for none.
	NodeKey, OldNodeKey int
	// Tags are the tags it advertises.
	Tags []string
}

// Host is the host name the client sends, one for each node key.
func (l Login) Host() string { return fmt.Sprintf("m%d-k%d", l.Machine, l.NodeKey) }

func sorted(tags []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(tags)))
}

// Verdict is the kind of an [Answer].
type Verdict int

const (
	// Refused is an error; nothing changed.
	Refused Verdict = iota
	// NewNodeKey asks an expired node for a new node key.
	NewNodeKey
	// LoggedIn is the node the client now is.
	LoggedIn
	// LogInAgain sends a client that waited for its browser login to another
	// one, as its node is gone already.
	LogInAgain
)

// Answer is what a client that registers is told.
type Answer struct {
	Verdict Verdict
	// Authorized is false while the device waits for an admin.
	Authorized bool
	// User is who the client shows as logged in, [Nobody] for tags. A client
	// that is not logged in shows nobody.
	User Who
}

func answer(n *Node) Answer {
	a := Answer{Verdict: LoggedIn, Authorized: n.Approved, User: n.User}
	if n.Tagged() {
		a.User = Nobody
	}

	if n.Expired() {
		return Answer{Verdict: NewNodeKey, Authorized: n.Approved}
	}

	return a
}

// login applies l. A login that is not [LoggedIn] changes nothing.
func (w *World) login(l Login) Answer {
	w.lastNodeKey = max(w.lastNodeKey, l.NodeKey, l.OldNodeKey)

	if n := w.byNodeKey(l.NodeKey); n != nil {
		// Under a node key in use the client is that node starting again
		// (R8). It is no login, whoever's key it sends. Another machine's
		// node key is refused, an expired one asked to be replaced.
		switch {
		case n.Machine != l.Machine:
			return Answer{}
		case n.Expired():
			return answer(n)
		}

		// Without a key it only asks how it stands.
		if l.Key != 0 {
			w.contact(n, l)
		}

		return answer(n)
	}

	if l.Key == 0 {
		return w.browserLogin(l)
	}

	return w.keyLogin(l, w.Keys[l.Key])
}

func (w *World) keyLogin(l Login, k *Key) Answer {
	undefined := func(tag string) bool { _, ok := w.Owners[tag]; return !ok }
	if !k.usable() || slices.ContainsFunc(k.Tags, undefined) {
		return Answer{}
	}

	// Tags beside the key's replace them, when the key's tags or its user
	// own each; tags of the key's own ask for nothing.
	var asked []string

	for _, tag := range l.Tags {
		if !slices.Contains(k.Tags, tag) {
			asked = sorted(l.Tags)
		}

		if !w.tagOwnsTag(k.Tags, tag) &&
			(len(k.Tags) > 0 || !w.Owns(k.Maker, tag)) {
			return Answer{}
		}
	}

	n := w.Choose(l.Machine, k.Maker)
	if n == nil {
		n = w.add(l)
		n.Ephemeral = k.Ephemeral
		n.Tags = k.Tags

		if asked != nil {
			n.Tags = asked
		}

		n.NoExpiry = n.Tagged()
		n.Expires = w.renewed()
	} else {
		w.takeWithKey(n, k, asked)
	}

	if k.Preapproved {
		w.approve(l.Machine, true)
	}

	n.NodeKey, n.User, n.Key, n.Method = l.NodeKey, k.Maker, k.ID, WithKey
	k.Used = !k.Reusable

	if k.FirstUsed.Kind == NoStamp {
		k.FirstUsed = Stamp{Kind: UseStamp, Step: w.step}
	}

	w.contact(n, l)

	return answer(n)
}

// takeWithKey is rule R5.
func (w *World) takeWithKey(n *Node, k *Key, asked []string) {
	tags := k.Tags
	if asked != nil {
		tags = asked
	}

	w.take(n, tags)
}

// take gives n its new tags and expiry. With key expiry off it loses its
// expiry time; tags turn key expiry off, untagged it stays as it was (B7). For
// a browser login onto a tagged node with key expiry on that is Headscale's
// own: Tailscale was not seen to do it.
func (w *World) take(n *Node, tags []string) {
	n.Expires = w.renewed()
	if n.NoExpiry {
		n.Expires = Stamp{}
	}

	n.NoExpiry = n.NoExpiry || len(tags) > 0
	n.Tags = tags
}

// browserLogin is rules B1 to B6 for a member, as every Headscale user is.
func (w *World) browserLogin(l Login) Answer {
	n := w.Choose(l.Machine, l.User)

	for _, tag := range l.Tags {
		if !w.Owns(l.User, tag) {
			return Answer{}
		}
	}

	if n == nil {
		n = w.add(l)
		n.Method = InBrowser
		n.Tags = sorted(l.Tags)
		n.NoExpiry = n.Tagged()
		n.Expires = w.renewed()
	} else {
		w.takeInBrowser(n, sorted(l.Tags))
	}

	n.NodeKey, n.User = l.NodeKey, l.User
	w.contact(n, l)

	return answer(n)
}

func (w *World) contact(n *Node, l Login) {
	w.Touched[n.ID] = true
	n.Host = l.Host()
	n.Contact = Stamp{Kind: ContactStamp, Step: w.step}
}

// takeInBrowser is rule B5.
func (w *World) takeInBrowser(n *Node, tags []string) {
	if n.Tagged() {
		n.Method = InBrowser

		if len(tags) == 0 {
			n.Key = 0
		}
	}

	w.take(n, tags)
}

// approve is an admin's decision on a device, or that of a key that brings
// one.
func (w *World) approve(machine int, approved bool) {
	for _, n := range w.Machine(machine) {
		if n.Approved != approved {
			n.Approved = approved
			w.Touched[n.ID] = true
		}
	}
}

func (w *World) renewed() Stamp { return Stamp{Kind: LoginStamp, Step: w.step} }

func (w *World) add(l Login) *Node {
	w.lastNode++
	n := &Node{ID: w.lastNode, Machine: l.Machine, Approved: !w.Approval}

	// A device is approved or waits once, for all its nodes.
	for _, sibling := range w.Machine(l.Machine) {
		n.Approved = sibling.Approved
	}

	w.Nodes[n.ID] = n

	return n
}

// String is the world as a failure shows it.
func (w *World) String() string {
	var sb strings.Builder

	for _, id := range slices.Sorted(maps.Keys(w.Nodes)) {
		sb.WriteString(w.Nodes[id].String() + "\n")
	}

	return sb.String()
}

// NextKey is the ID the next key must have.
func (w *World) NextKey() int { return w.lastKey + 1 }
