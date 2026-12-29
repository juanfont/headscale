package loginmodel

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// DefaultExpiry is the node expiry a [Server] is set up with.
const DefaultExpiry = 180 * 24 * time.Hour

// Seen is a node as the server holds it, in the model's terms.
type Seen struct {
	// ID is the server's.
	ID        uint64
	NodeKey   int
	User      Who
	Tags      []string
	Ephemeral bool
	NoExpiry  bool
	// Expires is zero for none.
	Expires  time.Time
	Approved bool
	Routes   []int
	Key      int
	Method   Method
	Host     string
	// Name is the node's name on the tailnet, which follows Host.
	Name    string
	Contact time.Time
	// Deletes says the server will delete the node unless its client comes.
	Deletes bool
	// Fixed is what no operation of the model changes on a node, such as its
	// addresses; Raw is everything the server stores of it.
	Fixed, Raw string
}

// SeenKey is an auth key as the server holds it.
type SeenKey struct {
	Used, Expired, Revoked bool
	FirstUsed              time.Time
	// Fixed is everything else.
	Fixed string
}

// Server is the implementation held to the model. Users, tags and groups
// have the model's names; keys, node keys, nodes and machines its numbers. An
// error means the harness failed; a refusal is not one.
type Server interface {
	SetOwners(o SetOwners) error
	Mint(k Key) error
	EndKey(key int, revoke bool) error
	Login(l Login) (Answer, error)
	Logout(machine, nodeKey int) error
	Retag(node int, tags []string) error
	Expire(node int, enforce bool) error
	SetApproval(on bool) error
	SetGroup(members []Who) error
	Rename(user Who, back bool) error
	SetRoutes(node int, routes []int) error
	Approve(node int, approved bool) error
	SetNoExpiry(node int, off bool) error
	Delete(node int) error
	Reload() error

	// Name tells the server which of its nodes the model means by node.
	Name(node int, id uint64)
	// Machine is every node of machine, by ID.
	Machine(machine int) ([]Seen, error)
	// Keys is every key the server holds.
	Keys() (map[int]SeenKey, error)
	// Total is the number of nodes on every machine.
	Total() int
}

// Run does the same operations on a world and a server.
type Run struct {
	World  *World
	Server Server

	ids    map[int]uint64
	seen   map[int]Seen
	keys   map[int]SeenKey
	stamps map[Stamp]time.Time
}

// NewRun starts from w, a world without nodes. The server must have its
// policy.
func NewRun(s Server, w *World) *Run {
	return &Run{
		World:  w,
		Server: s,
		ids:    map[int]uint64{},
		seen:   map[int]Seen{},
		keys:   map[int]SeenKey{},
		stamps: map[Stamp]time.Time{},
	}
}

// Do does op on both and compares the whole result.
func (r *Run) Do(op Op) error {
	worlds := op.Apply(r.World)
	total := r.Server.Total()
	from := time.Now()

	answers, err := op.Send(r.Server)
	if err != nil {
		return fmt.Errorf("%#v: %w", op, err)
	}

	to := time.Now()

	var diffs []error

	// Of the worlds a race may leave, the server is in the one it shows. All
	// of a world but its step numbers shows, so two that fit are the same and
	// the first stands for both.
	for _, w := range worlds {
		err := r.compare(w, answers, moment{from: from, to: to, total: total})
		if err == nil {
			r.World = w

			return nil
		}

		diffs = append(diffs, err)
	}

	return fmt.Errorf(
		"%#v\nbefore:\n%swant:\n%s: %w",
		op,
		r.World,
		worlds[0],
		errors.Join(diffs...),
	)
}

var errDiffers = errors.New("the server differs from the model")

// compare holds the server to w, and on success keeps what it learned.
// moment is when an operation ran, and how many nodes there were before.
type moment struct {
	from, to time.Time
	total    int
}

func (r *Run) compare(w *World, answers []Answer, m moment) error {
	var problems []string

	if !slices.Equal(answers, w.Answers) {
		problems = append(
			problems,
			fmt.Sprintf("answered %+v, want %+v", answers, w.Answers),
		)
	}

	// A node on a machine nobody asked for would otherwise go unseen.
	if got, want := r.Server.Total()-m.total, len(
		w.Nodes,
	)-len(
		r.World.Nodes,
	); got != want {
		problems = append(problems, fmt.Sprintf("%d nodes more, want %d", got, want))
	}

	ids := maps.Clone(r.ids)
	seen := map[int]Seen{}
	stamps := maps.Clone(r.stamps)

	machines := map[int]bool{}

	for _, world := range []*World{r.World, w} {
		for _, n := range world.Nodes {
			machines[n.Machine] = true
		}
	}

	for _, machine := range slices.Sorted(maps.Keys(machines)) {
		got, err := r.Server.Machine(machine)
		if err != nil {
			return err
		}

		want := w.Machine(machine)
		if len(want) != len(got) {
			problems = append(problems, fmt.Sprintf(
				"machine %d: %d nodes, want %d: %+v",
				machine,
				len(got),
				len(want),
				got,
			))

			continue
		}

		// Both sides number nodes in the order they were made.
		for i, n := range want {
			g := got[i]

			if id, ok := ids[n.ID]; ok && id != g.ID {
				problems = append(problems, fmt.Sprintf(
					"machine %d: node %d where node %d belongs",
					machine,
					g.ID,
					id,
				))

				continue
			}

			ids[n.ID] = g.ID
			seen[n.ID] = g

			problems = append(problems, r.compareNode(w, n, g, stamps, m)...)
		}
	}

	keys, err := r.Server.Keys()
	if err != nil {
		return err
	}

	for id, k := range w.Keys {
		got := keys[id]

		if before, ok := r.keys[id]; got.Used != k.Used ||
			got.Expired != k.Expired || got.Revoked != k.Revoked ||
			ok && before.Fixed != got.Fixed {
			problems = append(problems, fmt.Sprintf(
				"key %d: %+v\nwas %+v\nwant %+v",
				id,
				got,
				before,
				*k,
			))
		}

		problems = append(
			problems,
			check(stamps, k.FirstUsed, got.FirstUsed, m, "key first used")...)
	}

	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", errDiffers, strings.Join(problems, "\n"))
	}

	for id := range w.Nodes {
		r.Server.Name(id, ids[id])
	}

	r.ids, r.seen, r.keys, r.stamps = ids, seen, keys, stamps

	return nil
}

func (r *Run) compareNode(
	w *World,
	n *Node,
	g Seen,
	stamps map[Stamp]time.Time,
	m moment,
) []string {
	var problems []string

	want := Seen{
		ID:        g.ID,
		NodeKey:   n.NodeKey,
		User:      n.User,
		Tags:      n.Tags,
		Ephemeral: n.Ephemeral,
		NoExpiry:  n.NoExpiry,
		Expires:   g.Expires,
		Approved:  n.Approved,
		Routes:    n.Routes,
		Key:       n.Key,
		Method:    n.Method,
		Host:      n.Host,
		Name:      n.Host,
		Contact:   g.Contact,
		Deletes:   n.Ephemeral, // no client of the model stays connected
		Fixed:     g.Fixed,
		Raw:       g.Raw,
	}

	// The server knows no user for a node a key of no user made.
	if n.User == OAuth || n.User == Operator {
		want.User = Nobody
	}

	if len(want.Tags) == 0 {
		want.Tags = g.Tags[:0]
	}

	if !reflect.DeepEqual(want, g) {
		problems = append(problems, fmt.Sprintf("node %d: %+v\nwant %+v", n.ID, g, want))
	}

	before, existed := r.seen[n.ID]
	if existed && before.Fixed != g.Fixed {
		problems = append(problems, fmt.Sprintf(
			"node %d is another device now:\n%s\n%s",
			n.ID,
			before.Fixed,
			g.Fixed,
		))
	}

	if !w.Touched[n.ID] && before.Raw != g.Raw {
		problems = append(problems, fmt.Sprintf(
			"node %d was not part of this, but changed:\n%s\n%s",
			n.ID,
			before.Raw,
			g.Raw,
		))
	}

	problems = append(problems, check(stamps, n.Expires, g.Expires, m, "expires")...)

	return append(problems, check(stamps, n.Contact, g.Contact, m, "last seen")...)
}

// check holds a time to its stamp. The first look at a stamp says what it was;
// it may never move.
func check(
	stamps map[Stamp]time.Time,
	stamp Stamp,
	got time.Time,
	m moment,
	what string,
) []string {
	// The database keeps microseconds. More would pass an earlier step's time.
	from, to := m.from.Add(-time.Millisecond), m.to.Add(time.Millisecond)

	switch stamp.Kind {
	case NoStamp:
		from, to = time.Time{}, time.Time{}
	case LoginStamp:
		from, to = from.Add(DefaultExpiry), to.Add(DefaultExpiry)
	case EndStamp:
		from = from.Add(-2 * time.Hour)
	case LogoutStamp, ContactStamp, UseStamp:
	}

	if at, ok := stamps[stamp]; ok {
		from, to = at, at
	} else if stamp.Kind != NoStamp {
		stamps[stamp] = got
	}

	if got.Before(from) || got.After(to) {
		return []string{
			fmt.Sprintf("%s %s, want %+v: %s to %s", what, got, stamp, from, to),
		}
	}

	return nil
}
