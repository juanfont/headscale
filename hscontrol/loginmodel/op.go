package loginmodel

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
)

// Op is one thing that happens to a world. Its fields say all of it, so a
// history prints as Go and can be run again.
type Op interface {
	// Apply does the op on w and returns every world it may leave: one, but
	// for logins that race.
	Apply(w *World) []*World
	// Send does the op on the server and returns what its clients were told.
	Send(s Server) ([]Answer, error)
}

// The operations.
type (
	// Mint makes an auth key; its ID must be the next one.
	Mint struct{ Key Key }
	// EndKey revokes a key, or lets it expire.
	EndKey struct {
		Key    int
		Revoke bool
	}
	// Retag is an admin's tag change.
	Retag struct {
		Node int
		Tags []string
	}
	// Expire is an admin's expiry of a node. Enforce turns key expiry on too,
	// as `headscale nodes expire` does; the Tailscale API only stores it (R10).
	Expire struct {
		Node    int
		Enforce bool
	}
	// SetNoExpiry turns the key expiry of a node off or on.
	SetNoExpiry struct {
		Node int
		Off  bool
	}
	// Delete removes a node.
	Delete struct{ Node int }
	// Logout is a client that logs out under NodeKey.
	Logout struct{ Machine, NodeKey int }
	// SetOwners changes the owners of a tag; Undefine drops the tag.
	SetOwners struct {
		Tag      string
		Owners   []string
		Undefine bool
	}
	// SetGroup changes who is in [GroupAlice].
	SetGroup struct{ Members []Who }
	// Rename gives a user another name than the policy knows, or it back.
	Rename struct {
		User Who
		Back bool
	}
	// SetRoutes is an admin's approval of routes of a node.
	SetRoutes struct {
		Node   int
		Routes []int
	}
	// SetApproval turns the approval of new devices on or off.
	SetApproval struct{ On bool }
	// Approve is an admin's decision on the device of a node.
	Approve struct {
		Node     int
		Approved bool
	}
	// Reload restarts the server on its database.
	Reload struct{}
	// Together is two operations at the same time.
	Together struct{ A, B Op }
)

func one(w *World, do func(w *World)) []*World {
	c := w.Clone()
	c.step++
	c.Touched, c.Answers = map[int]bool{}, nil
	do(c)

	return []*World{c}
}

func onNode(w *World, id int, do func(w *World, n *Node)) []*World {
	return one(w, func(w *World) {
		if n := w.Nodes[id]; n != nil {
			w.Touched[id] = true
			do(w, n)
		}
	})
}

// Apply implements [Op].
func (l Login) Apply(w *World) []*World {
	return one(w, func(w *World) { w.Answers = []Answer{w.login(l)} })
}

// Send implements [Op].
func (l Login) Send(s Server) ([]Answer, error) {
	a, err := s.Login(l)

	return []Answer{a}, err
}

// Apply implements [Op].
func (o Mint) Apply(w *World) []*World {
	return one(w, func(w *World) {
		w.lastKey++
		o.Key.ID = w.lastKey
		o.Key.Tags = sorted(o.Key.Tags)
		w.Keys[o.Key.ID] = &o.Key
	})
}

// Send implements [Op].
func (o Mint) Send(s Server) ([]Answer, error) { return nil, s.Mint(o.Key) }

// Apply implements [Op].
func (o EndKey) Apply(w *World) []*World {
	return one(w, func(w *World) {
		if o.Revoke {
			w.Keys[o.Key].Revoked = true
		} else {
			w.Keys[o.Key].Expired = true
		}
	})
}

// Send implements [Op].
func (o EndKey) Send(s Server) ([]Answer, error) { return nil, s.EndKey(o.Key, o.Revoke) }

// Apply implements [Op]. The user keeps the right to log the node in (R3).
func (o Retag) Apply(w *World) []*World {
	return onNode(w, o.Node, func(w *World, n *Node) {
		for _, tag := range o.Tags {
			if _, ok := w.Owners[tag]; !ok {
				return
			}
		}

		n.Tags = sorted(o.Tags)
	})
}

// Send implements [Op].
func (o Retag) Send(s Server) ([]Answer, error) { return nil, s.Retag(o.Node, o.Tags) }

// Apply implements [Op].
func (o Expire) Apply(w *World) []*World {
	return onNode(w, o.Node, func(w *World, n *Node) {
		n.Expires = Stamp{Kind: EndStamp, Step: w.step}
		n.NoExpiry = n.NoExpiry && !o.Enforce
	})
}

// Send implements [Op].
func (o Expire) Send(
	s Server,
) ([]Answer, error) {
	return nil, s.Expire(o.Node, o.Enforce)
}

// Apply implements [Op].
func (o SetGroup) Apply(w *World) []*World {
	return one(w, func(w *World) { w.Groups[GroupAlice] = o.Members })
}

// Send implements [Op].
func (o SetGroup) Send(s Server) ([]Answer, error) { return nil, s.SetGroup(o.Members) }

// Apply implements [Op].
func (o Rename) Apply(w *World) []*World {
	return one(w, func(w *World) { w.Renamed[o.User] = !o.Back })
}

// Send implements [Op].
func (o Rename) Send(s Server) ([]Answer, error) { return nil, s.Rename(o.User, o.Back) }

// Apply implements [Op].
func (o SetRoutes) Apply(w *World) []*World {
	return onNode(w, o.Node, func(_ *World, n *Node) { n.Routes = o.Routes })
}

// Send implements [Op].
func (o SetRoutes) Send(
	s Server,
) ([]Answer, error) {
	return nil, s.SetRoutes(o.Node, o.Routes)
}

// Apply implements [Op].
func (o SetApproval) Apply(w *World) []*World {
	return one(w, func(w *World) { w.Approval = o.On })
}

// Send implements [Op].
func (o SetApproval) Send(s Server) ([]Answer, error) { return nil, s.SetApproval(o.On) }

// Apply implements [Op].
func (o Approve) Apply(w *World) []*World {
	return onNode(w, o.Node, func(w *World, n *Node) { w.approve(n.Machine, o.Approved) })
}

// Send implements [Op].
func (o Approve) Send(
	s Server,
) ([]Answer, error) {
	return nil, s.Approve(o.Node, o.Approved)
}

// Apply implements [Op].
func (o SetNoExpiry) Apply(w *World) []*World {
	return onNode(w, o.Node, func(_ *World, n *Node) { n.NoExpiry = o.Off })
}

// Send implements [Op].
func (o SetNoExpiry) Send(
	s Server,
) ([]Answer, error) {
	return nil, s.SetNoExpiry(o.Node, o.Off)
}

// Apply implements [Op]. Its node key is then unknown (R9).
func (o Delete) Apply(w *World) []*World {
	return onNode(w, o.Node, func(w *World, n *Node) { delete(w.Nodes, n.ID) })
}

// Send implements [Op].
func (o Delete) Send(s Server) ([]Answer, error) { return nil, s.Delete(o.Node) }

// Apply implements [Op]. The node stays its user's (R10); an ephemeral one
// goes.
func (o Logout) Apply(w *World) []*World {
	return one(w, func(w *World) {
		n := w.byNodeKey(o.NodeKey)
		if n == nil || n.Machine != o.Machine {
			return
		}

		w.Touched[n.ID] = true

		switch {
		case n.Ephemeral:
			delete(w.Nodes, n.ID)
		case !n.Expired():
			n.Expires = Stamp{Kind: LogoutStamp, Step: w.step}
			n.NoExpiry = false
		}
	})
}

// Send implements [Op].
func (o Logout) Send(
	s Server,
) ([]Answer, error) {
	return nil, s.Logout(o.Machine, o.NodeKey)
}

// Apply implements [Op].
func (o SetOwners) Apply(w *World) []*World {
	return one(w, func(w *World) {
		if o.Undefine {
			delete(w.Owners, o.Tag)
		} else {
			w.Owners[o.Tag] = slices.Clone(o.Owners)
		}
	})
}

// Send implements [Op].
func (o SetOwners) Send(s Server) ([]Answer, error) { return nil, s.SetOwners(o) }

// Apply implements [Op].
func (Reload) Apply(w *World) []*World { return one(w, func(*World) {}) }

// Send implements [Op].
func (Reload) Send(s Server) ([]Answer, error) { return nil, s.Reload() }

// Apply implements [Op]: one after the other, in either order, as two logins
// at once end on Tailscale. A client may also be told of its node
// as the later of the two left it.
func (o Together) Apply(w *World) []*World {
	out := make([]*World, 0, 4)

	for i, order := range [][2]Op{{o.A, o.B}, {o.B, o.A}} {
		first := order[0].Apply(w)[0]
		both := order[1].Apply(first)[0]

		maps.Copy(both.Touched, first.Touched)

		answers := [2][]Answer{first.Answers, both.Answers}
		if i == 1 {
			answers[0], answers[1] = answers[1], answers[0]
		}

		both.Answers = slices.Concat(answers[0], answers[1])

		late := both.Clone()
		at := 0

		for _, op := range []Op{o.A, o.B} {
			l, ok := op.(Login)
			if !ok {
				continue
			}

			switch n := both.byNodeKey(l.NodeKey); {
			case late.Answers[at].Verdict != LoggedIn:
			case n != nil:
				late.Answers[at] = answer(n)
			case l.Key == 0:
				late.Answers[at] = Answer{Verdict: LogInAgain}
			default:
				late.Answers[at] = Answer{} // its node is gone already
			}

			at++
		}

		out = append(out, both, late)
	}

	return out
}

// Send implements [Op].
func (o Together) Send(s Server) ([]Answer, error) {
	var (
		wg   sync.WaitGroup
		b    []Answer
		errB error
	)

	wg.Go(func() { b, errB = o.B.Send(s) })

	a, errA := o.A.Send(s)

	wg.Wait()

	return append(a, b...), errors.Join(errA, errB)
}

// String shows the node as a failure prints it.
func (n *Node) String() string { return fmt.Sprintf("%+v", *n) }
