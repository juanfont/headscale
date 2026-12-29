package loginmodel

import (
	"errors"
	"fmt"
	"iter"
	"slices"
)

// Kind is what a node on the machine is to Alice, whose login a [Cell] is.
type Kind int

const (
	Own             Kind = iota // hers, untagged
	OwnHeld                     // tagged, she logged it in last, and owns the tag
	OwnNotHeld                  // the same, and she does not own the tag
	Other                       // Bob's, untagged
	OtherHeld                   // tagged, Bob's login, she owns the tag as he does
	OtherSome                   // the same, she owns one tag of two
	OtherNotHeld                // the same, she owns none
	OtherByTag                  // the same, the tag is owned by a tag of hers
	Former                      // as OtherNotHeld, and it was hers before
	OAuthHeld                   // an OAuth key's, her group owns the tag
	OAuthNotHeld                // an OAuth key's
	OperatorHeld                // the operator's key's, she owns the tag
	OperatorNotHeld             // the operator's key's
	numKinds
)

type kindSpec struct {
	name string
	user Who
	tags []string
}

var kinds = [numKinds]kindSpec{
	Own:             {"own", Alice, nil},
	OwnHeld:         {"own-held", Alice, []string{TagAlice}},
	OwnNotHeld:      {"own-not-held", Alice, []string{TagBob}},
	Other:           {"other", Bob, nil},
	OtherHeld:       {"other-held", Bob, []string{TagBoth}},
	OtherSome:       {"other-some", Bob, []string{TagAlice, TagBob}},
	OtherNotHeld:    {"other-not-held", Bob, []string{TagBob}},
	OtherByTag:      {"other-by-tag", Bob, []string{TagTag}},
	Former:          {"former", Bob, []string{TagBob}},
	OAuthHeld:       {"oauth-held", OAuth, []string{TagGroup}},
	OAuthNotHeld:    {"oauth-not-held", OAuth, []string{TagNone}},
	OperatorHeld:    {"operator-held", Operator, []string{TagAlice}},
	OperatorNotHeld: {"operator-not-held", Operator, []string{TagNone}},
}

// Life is where a node is in its life.
type Life int

const (
	Live         Life = iota // its key expires some day
	NeverExpires             // key expiry is off
	Expired                  // an admin ended it
	LoggedOut                // its client did
	numLives
)

// NodeCell is a node on the machine: its kind and where it is in its life.
type NodeCell struct {
	Kind      Kind
	Life      Life
	Ephemeral bool
}

// natural is the life a login gives a node of the kind.
func natural(k Kind) NodeCell {
	if len(kinds[k].tags) > 0 {
		return NodeCell{Kind: k, Life: NeverExpires}
	}

	return NodeCell{Kind: k}
}

// By is how the login comes.
type By int

const (
	ByUserKey By = iota
	ByTaggedKey
	ByOAuthKey
	ByOperatorKey
	ByBrowser
	numBys
)

// Validity is the state of the login's key.
type Validity int

const (
	SingleUse Validity = iota
	Reusable
	UsedUp
	ExpiredKey
	RevokedKey
	numValidities
)

// Ask is what the login advertises.
type Ask int

const (
	AskNothing Ask = iota
	AskOwned
	AskNotOwned
	numAsks
)

// Device is what the approval of devices says of the machine.
type Device int

const (
	// ApprovalOff: no device waits.
	ApprovalOff Device = iota
	// Waiting: new devices wait, and so does this one.
	Waiting
	// ApprovedDevice: new devices wait, this one no longer does.
	ApprovedDevice
	numDevices
)

// What a node key names when it is not the current key of the node in a
// place, counted from 1. Zero is no key at all.
const (
	// NoNode is a key no node has: fresh, or as an old one unknown.
	NoNode = -1
	// Elsewhere is the key of a node on another machine.
	Elsewhere = -2
)

// Cell is one login situation: every dimension the outcome may depend on.
type Cell struct {
	// Nodes are what the machine holds, the oldest first.
	Nodes  []NodeCell
	Device Device
	By     By
	Key    Validity
	// EphemeralKey and PreapprovedKey are the key's flags.
	EphemeralKey, PreapprovedKey bool
	Ask                          Ask
	// NodeKey and OldNodeKey are what the client sends.
	NodeKey, OldNodeKey int
}

// String is the name of the cell.
func (c Cell) String() string {
	nodes := make([]string, len(c.Nodes))

	for i, n := range c.Nodes {
		nodes[i] = kinds[n.Kind].name + "/" +
			[...]string{"live", "never-expires", "expired", "logged-out"}[n.Life]

		if n.Ephemeral {
			nodes[i] += "/ephemeral"
		}
	}

	return fmt.Sprintf(
		"%v %s %s key=%s ephemeral=%t preapproved=%t ask=%s nodekey=%d old=%d",
		nodes,
		[...]string{"approval-off", "waiting", "approved"}[c.Device],
		[...]string{"user-key", "tagged-key", "oauth-key", "operator-key", "browser"}[c.By],
		[...]string{"single-use", "reusable", "used", "expired", "revoked"}[c.Key],
		c.EphemeralKey,
		c.PreapprovedKey,
		[...]string{"nothing", "owned", "not-owned"}[c.Ask],
		c.NodeKey,
		c.OldNodeKey,
	)
}

// SameMachine reports whether both logins find the same.
func (c Cell) SameMachine(o Cell) bool {
	return c.Device == o.Device && slices.Equal(c.Nodes, o.Nodes)
}

// Unreachable says why no history leads to the cell's machine, "" when one
// does.
func (c Cell) Unreachable() string {
	operators := 0

	for _, n := range c.Nodes {
		if kinds[n.Kind].user == Operator {
			operators++
		}

		switch {
		case operators > 1:
			return "a key of the operator takes the operator's node, so a machine has one"
		case n.Ephemeral && n.Life == LoggedOut:
			return "an ephemeral node that logs out is deleted"
		}
	}

	return ""
}

// Depth is what the tests enumerate on a server for a machine of none, one and
// two nodes: how many dimensions may leave their usual value at once.
//
// Kinds of nodes, their order and the way of the login are always the full
// product. The rest has a usual value: nodes with the life a login gives
// them, no approval of devices, a good single-use key without flags, a fresh
// node key, nothing asked, and the newest node named as the one replaced,
// which is never the one rule R4 picks when it has a choice.
//
// It is what is cheap, not what is enough: [DrawOp] histories go further, and
// which node is chosen among three is held for every triple without a server.
var Depth = []int{2, 1, 0}

// Cells are the situations of depth, which has one entry for each number of
// nodes.
func Cells(depth []int) iter.Seq[Cell] {
	return func(yield func(Cell) bool) {
		for n, budget := range depth {
			e := enumerator{yield: yield}
			if !e.nodes(Cell{OldNodeKey: n, NodeKey: NoNode}, n, budget) {
				return
			}
		}
	}
}

// AskOnExpiring are the logins that ask for tags on a machine of one tagged
// node with key expiry on. [Depth] leaves them out as two unusual things at
// once, but what becomes of key expiry depends on both.
func AskOnExpiring() iter.Seq[Cell] {
	return func(yield func(Cell) bool) {
		for k := range numKinds {
			if len(kinds[k].tags) == 0 {
				continue
			}

			for by := range numBys {
				for ask := AskOwned; ask < numAsks; ask++ {
					if !yield(Cell{
						Nodes:      []NodeCell{{Kind: k, Life: Live}},
						By:         by,
						Ask:        ask,
						NodeKey:    NoNode,
						OldNodeKey: 1,
					}) {
						return
					}
				}
			}
		}
	}
}

type enumerator struct{ yield func(Cell) bool }

func (e enumerator) nodes(c Cell, n, budget int) bool {
	if n == 0 {
		return e.device(c, budget)
	}

	for k := range numKinds {
		usual := natural(k)

		for life := range numLives {
			for _, ephemeral := range []bool{false, true} {
				node := NodeCell{Kind: k, Life: life, Ephemeral: ephemeral}

				left := budget
				if node != usual {
					left--
				}

				with := c
				with.Nodes = append(slices.Clone(c.Nodes), node)

				if left >= 0 && !e.nodes(with, n-1, left) {
					return false
				}
			}
		}
	}

	return true
}

func (e enumerator) device(c Cell, budget int) bool {
	for device := range numDevices {
		if device == ApprovedDevice && len(c.Nodes) == 0 {
			continue // a machine without a node is no device
		}

		c.Device = device
		for by := range numBys {
			c.By = by
			if !e.login(c, budget-cost(device != ApprovalOff)) {
				return false
			}
		}
	}

	return true
}

func cost(unusual bool) int {
	if unusual {
		return 1
	}

	return 0
}

func (e enumerator) login(c Cell, budget int) bool {
	if budget < 0 {
		return true
	}

	n := len(c.Nodes)

	// A browser login has no key to vary.
	validities, flags := numValidities, []bool{false, true}
	if c.By == ByBrowser {
		validities, flags = 1, flags[:1]
	}

	for nodeKey := Elsewhere; nodeKey <= n; nodeKey++ {
		if nodeKey == 0 {
			continue // a client always has a node key
		}

		for old := NoNode; old <= n; old++ {
			for key := range validities {
				for ask := range numAsks {
					for _, ephemeral := range flags {
						for _, preapproved := range flags {
							with := c
							with.NodeKey, with.OldNodeKey = nodeKey, old
							with.Key, with.Ask = key, ask
							with.EphemeralKey, with.PreapprovedKey = ephemeral, preapproved

							unusual := cost(nodeKey != NoNode) + cost(old != n) +
								cost(key != SingleUse) + cost(ask != AskNothing) +
								cost(ephemeral) + cost(preapproved)

							if unusual <= budget && !e.yield(with) {
								return false
							}
						}
					}
				}
			}
		}
	}

	return true
}

// CellOf is the situation l is in w. The machine must have at most what a
// [Cell] can say; it does not tell a [Former] node from another's.
func CellOf(w *World, l Login) Cell {
	who := l.User
	c := Cell{By: ByBrowser, NodeKey: NoNode, OldNodeKey: 0}

	if k := w.Keys[l.Key]; k != nil {
		who = k.Maker

		switch {
		case k.Maker == OAuth:
			c.By = ByOAuthKey
		case k.Maker == Operator:
			c.By = ByOperatorKey
		case len(k.Tags) > 0:
			c.By = ByTaggedKey
		default:
			c.By = ByUserKey
		}

		switch {
		case k.Revoked:
			c.Key = RevokedKey
		case k.Expired:
			c.Key = ExpiredKey
		case k.Reusable:
			c.Key = Reusable
		case k.Used:
			c.Key = UsedUp
		}

		c.EphemeralKey, c.PreapprovedKey = k.Ephemeral, k.Preapproved
	}

	// A key of no user has no view of its own; Alice's is the cells'.
	if who == OAuth || who == Operator {
		who = Alice
	}

	if w.Approval {
		c.Device = Waiting
	}

	if l.OldNodeKey != 0 {
		c.OldNodeKey = NoNode
	}

	if w.byNodeKey(l.NodeKey) != nil {
		c.NodeKey = Elsewhere
	}

	for i, n := range w.Machine(l.Machine) {
		c.Nodes = append(c.Nodes, NodeCell{
			Kind:      w.kindOf(who, n),
			Life:      n.life(),
			Ephemeral: n.Ephemeral,
		})

		if n.NodeKey == l.NodeKey {
			c.NodeKey = i + 1
		}

		if n.NodeKey == l.OldNodeKey {
			c.OldNodeKey = i + 1
		}

		if w.Approval && n.Approved {
			c.Device = ApprovedDevice
		}
	}

	c.Ask = w.ask(l, c.By)

	return c
}

// ask is what l advertises beyond its key.
func (w *World) ask(l Login, by By) Ask {
	var held []string

	who := l.User

	if by != ByBrowser {
		k := w.Keys[l.Key]
		who, held = k.Maker, k.Tags
	}

	ask := AskNothing

	for _, tag := range l.Tags {
		switch {
		case slices.Contains(held, tag):
		case w.tagOwnsTag(held, tag), len(held) == 0 && w.Owns(who, tag):
			ask = max(ask, AskOwned)
		default:
			ask = AskNotOwned
		}
	}

	return ask
}

func (n *Node) life() Life {
	switch {
	case n.NoExpiry:
		return NeverExpires
	case n.Expires.Kind == EndStamp:
		return Expired
	case n.Expires.Kind == LogoutStamp:
		return LoggedOut
	default:
		return Live
	}
}

// kindOf is what n is to who.
func (w *World) kindOf(who Who, n *Node) Kind {
	owned, byTag := 0, false

	for _, tag := range n.Tags {
		if w.Owns(who, tag) {
			owned++
		}

		for _, owner := range w.Owners[tag] {
			byTag = byTag || w.Owns(who, owner)
		}
	}

	all := owned == len(n.Tags)

	pick := func(untagged, held, notHeld Kind) Kind {
		switch {
		case !n.Tagged():
			return untagged
		case all:
			return held
		default:
			return notHeld
		}
	}

	switch {
	case n.User == who:
		return pick(Own, OwnHeld, OwnNotHeld)
	case n.User == OAuth:
		return pick(0, OAuthHeld, OAuthNotHeld)
	case n.User == Operator:
		return pick(0, OperatorHeld, OperatorNotHeld)
	case n.Tagged() && !all && owned > 0:
		return OtherSome
	case n.Tagged() && !all && byTag:
		return OtherByTag
	default:
		return pick(Other, OtherHeld, OtherNotHeld)
	}
}

var errNoHistory = errors.New("no history leads to the machine")

// NodeState is a node a machine shall hold.
type NodeState struct {
	User      Who
	Tags      []string
	Life      Life
	Ephemeral bool
	// Was is a user who had the node before User.
	Was Who
	// KeyTags are the tags of the key it last logged in with, when an admin
	// changed them to Tags since.
	KeyTags []string
}

// loginTags are the tags a login gave the node.
func (n NodeState) loginTags() []string {
	if n.KeyTags != nil {
		return n.KeyTags
	}

	return n.Tags
}

// States are the cell's nodes.
func (c Cell) States() []NodeState {
	nodes := make([]NodeState, len(c.Nodes))

	for i, n := range c.Nodes {
		nodes[i] = NodeState{
			User: kinds[n.Kind].user, Tags: kinds[n.Kind].tags,
			Life: n.Life, Ephemeral: n.Ephemeral,
		}

		if n.Kind == Former {
			nodes[i].Was = Alice
		}
	}

	return nodes
}

// Prepare is the operations that turn an empty machine of w into the cell's,
// and the IDs its nodes then have.
func (c Cell) Prepare(w *World, machine int) ([]Op, []int, error) {
	ops, ids, err := Arrange(w, machine, c.Device, c.States())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s", err, c)
	}

	return ops, ids, nil
}

// Arrange is the operations after which an empty machine of w holds nodes, the
// oldest first, and the IDs they then have. A tag named after each user must
// be that user's alone.
func Arrange(
	w *World,
	machine int,
	device Device,
	nodes []NodeState,
) ([]Op, []int, error) {
	// Nodes a user gets by a login of their own are made so; the others start
	// as nodes of an OAuth key and are taken, the newest first.
	for parked := range 1 << len(nodes) {
		b := builder{w: w, machine: machine}

		if on := device != ApprovalOff; w.Approval != on {
			b.do(SetApproval{On: on})
		}

		if !b.build(nodes, parked) {
			continue
		}

		if device == ApprovedDevice {
			b.do(Approve{Node: b.ids[0], Approved: true})
		}

		return b.ops, b.ids, nil
	}

	return nil, nil, errNoHistory
}

type builder struct {
	w       *World
	machine int
	ops     []Op
	ids     []int
}

func (b *builder) do(op Op) {
	b.w = op.Apply(b.w)[0]
	b.ops = append(b.ops, op)
}

// key is a reusable key of maker, made when the world has none.
func (b *builder) key(k Key) int {
	k.Reusable = true

	for id, have := range b.w.Keys {
		if have.usable() && have.Reusable && have.Maker == k.Maker &&
			have.Ephemeral == k.Ephemeral && !have.Preapproved && slices.Equal(have.Tags, k.Tags) {
			return id
		}
	}

	k.Legacy = b.w.lastKey%2 == 0 && k.Maker != OAuth
	k.ID = b.w.lastKey + 1
	b.do(Mint{Key: k})

	return k.ID
}

// login logs in with k and returns the node it is for.
func (b *builder) login(k Key) int {
	key := b.key(k)
	b.do(Login{Machine: b.machine, Key: key, NodeKey: b.w.FreshNodeKey()})

	for id := range b.w.Touched {
		return id
	}

	return 0
}

func (b *builder) build(nodes []NodeState, parked int) bool {
	isParked := func(i int) bool { return parked&(1<<i) != 0 }

	for i, n := range nodes {
		k := Key{Maker: n.User, Tags: n.loginTags(), Ephemeral: n.Ephemeral}

		switch noUser := n.User == Operator || n.User == OAuth; {
		case isParked(i) && noUser:
			return false
		case isParked(i):
			k.Maker, k.Tags = OAuth, []string{TagNone} // nobody may take it yet
		case n.Was != Nobody:
			return false
		case noUser:
			k.Tags = []string{TagNone}
		}

		id := b.login(k)
		if slices.Contains(b.ids, id) {
			return false
		}

		b.ids = append(b.ids, id)
	}

	for i, n := range slices.Backward(nodes) {
		if isParked(i) && !b.unpark(b.ids[i], n) {
			return false
		}
	}

	for i, n := range nodes {
		if !b.finish(b.ids[i], n) {
			return false
		}
	}

	return true
}

// unpark gives the node to its users.
func (b *builder) unpark(id int, n NodeState) bool {
	users := []Who{n.User}
	if n.Was != Nobody {
		users = []Who{n.Was, n.User}
	}

	for _, user := range users {
		b.do(Retag{Node: id, Tags: []string{"tag:" + string(user)}})

		// A node taken with key expiry off would keep no expiry time.
		b.do(SetNoExpiry{Node: id, Off: false})

		if b.login(Key{Maker: user, Tags: n.loginTags()}) != id {
			return false
		}
	}

	return true
}

// finish does to the node what no login has to, and reports whether it is n.
func (b *builder) finish(id int, n NodeState) bool {
	if !slices.Equal(b.w.Nodes[id].Tags, n.Tags) {
		b.do(Retag{Node: id, Tags: n.Tags})
	}

	if off := n.Life == NeverExpires; n.Life <= NeverExpires &&
		b.w.Nodes[id].NoExpiry != off {
		b.do(SetNoExpiry{Node: id, Off: off})
	}

	switch n.Life {
	case Expired:
		b.do(Expire{Node: id, Enforce: true})
	case LoggedOut:
		b.do(Logout{Machine: b.machine, NodeKey: b.w.Nodes[id].NodeKey})
	case Live, NeverExpires, numLives:
	}

	got := b.w.Nodes[id]

	return got != nil && got.User == n.User && slices.Equal(got.Tags, n.Tags) &&
		got.Ephemeral == n.Ephemeral && got.life() == n.Life && got.Expires.Kind != NoStamp
}

// Login is the operations of the cell's login on machine, the login last,
// when ids are the machine's nodes.
func (c Cell) Login(w *World, machine int, ids []int) []Op {
	b := builder{w: w, machine: machine}

	l := Login{Machine: machine, NodeKey: b.w.FreshNodeKey(), OldNodeKey: 0}

	switch {
	case c.NodeKey > 0:
		l.NodeKey = b.w.Nodes[ids[c.NodeKey-1]].NodeKey
	case c.NodeKey == Elsewhere:
		b.machine = -machine
		l.NodeKey = b.w.Nodes[b.login(Key{Maker: Bob})].NodeKey
	}

	switch {
	case c.OldNodeKey > 0:
		l.OldNodeKey = b.w.Nodes[ids[c.OldNodeKey-1]].NodeKey
	case c.OldNodeKey == NoNode:
		l.OldNodeKey = b.w.FreshNodeKey()
	}

	owned := TagAlice

	if c.By == ByBrowser {
		l.User = Alice
	} else {
		k := Key{
			ID: b.w.lastKey + 1, Reusable: c.Key == Reusable, Ephemeral: c.EphemeralKey,
			Preapproved: c.PreapprovedKey, Legacy: len(ids)%2 == 0,
		}

		switch c.By {
		case ByUserKey, ByBrowser, numBys:
			k.Maker = Alice
		case ByTaggedKey:
			k.Maker, k.Tags = Alice, []string{TagAlice}
		case ByOAuthKey:
			k.Maker, k.Tags, k.Legacy = OAuth, []string{TagAlice}, false
		case ByOperatorKey:
			k.Maker, k.Tags = Operator, []string{TagAlice}
		}

		if len(k.Tags) > 0 {
			owned = TagTag
		}

		b.do(Mint{Key: k})

		switch c.Key {
		case UsedUp:
			// Spent on a machine that holds nothing else.
			b.do(Login{Machine: -machine, Key: k.ID, NodeKey: b.w.FreshNodeKey()})
		case ExpiredKey, RevokedKey:
			b.do(EndKey{Key: k.ID, Revoke: c.Key == RevokedKey})
		case SingleUse, Reusable, numValidities:
		}

		l.Key = k.ID
	}

	switch c.Ask {
	case AskOwned:
		l.Tags = []string{owned}
	case AskNotOwned:
		l.Tags = []string{TagBob}
	case AskNothing, numAsks:
	}

	b.do(l)

	return b.ops
}

// Forget drops the machine from the world, and its keys that no more login
// uses, so a run of many cells compares only its own. The server keeps them.
func (w *World) Forget(machine int) {
	for id, n := range w.Nodes {
		if n.Machine == machine || n.Machine == -machine {
			delete(w.Nodes, id)
		}
	}

	for id, k := range w.Keys {
		if !k.usable() || !k.Reusable {
			delete(w.Keys, id)
		}
	}
}
