package loginmodel

import (
	"maps"
	"slices"

	"pgregory.net/rapid"
)

// The machines of a random history. Few, so that nodes gather on one.
var drawMachines = []int{1, 1, 1, 2}

// DrawOp draws what happens next in w.
func DrawOp(t *rapid.T, w *World) Op {
	draws := []func(*rapid.T, *World) Op{
		drawLogin, drawLogin, drawLogin, drawLogin, drawLogin, drawLogin,
		drawTogether, drawTogether,
		drawMint, drawMint,
		drawSetOwners,
		drawSetApproval,
		drawSetGroup,
		drawRename,
		drawReload,
	}

	if len(w.Keys) > 0 {
		draws = append(draws, drawEndKey)
	}

	if len(w.Nodes) > 0 {
		draws = append(
			draws,
			drawRetag,
			drawRetag,
			drawExpire,
			drawNoExpiry,
			drawApprove,
			drawSetRoutes,
			drawDelete,
			drawLogout,
		)
	}

	return rapid.SampledFrom(draws).Draw(t, "op")(t, w)
}

func drawNode(t *rapid.T, w *World) int {
	return rapid.SampledFrom(slices.Sorted(maps.Keys(w.Nodes))).Draw(t, "node")
}

func drawTags(t *rapid.T) []string {
	return sorted(rapid.SliceOfN(rapid.SampledFrom(Tags), 1, 3).Draw(t, "tags"))
}

// drawNodeKey is a node key some client had, one a node of any machine still
// has among them; 0 when there was none.
func drawNodeKey(t *rapid.T, w *World) int {
	if len(w.Nodes) > 0 && rapid.Bool().Draw(t, "current") {
		return w.Nodes[drawNode(t, w)].NodeKey
	}

	return rapid.IntRange(0, w.lastNodeKey).Draw(t, "node key")
}

func drawLogin(t *rapid.T, w *World) Op { return drawOneLogin(t, w) }

func drawOneLogin(t *rapid.T, w *World) Login {
	l := Login{Machine: rapid.SampledFrom(drawMachines).Draw(t, "machine")}

	if len(w.Keys) == 0 || rapid.IntRange(0, 3).Draw(t, "browser") == 0 {
		l.User = rapid.SampledFrom(Users).Draw(t, "user")
	} else {
		l.Key = rapid.SampledFrom(slices.Sorted(maps.Keys(w.Keys))).Draw(t, "key")
	}

	if rapid.IntRange(0, 2).Draw(t, "rotated") > 0 {
		l.NodeKey = w.FreshNodeKey()
	} else if l.NodeKey = drawNodeKey(t, w); l.NodeKey == 0 {
		l.NodeKey = w.FreshNodeKey()
	}

	if rapid.Bool().Draw(t, "replaces") {
		l.OldNodeKey = drawNodeKey(t, w)
	}

	if rapid.IntRange(0, 3).Draw(t, "advertises") == 0 {
		l.Tags = drawTags(t)
	}

	return l
}

// drawTogether is a login beside anything else that can happen to its machine
// at the same time.
func drawTogether(t *rapid.T, w *World) Op {
	a := drawOneLogin(t, w)

	draws := []func(*rapid.T, *World) Op{drawSetOwners, drawSetGroup, drawApproveAny}
	if len(w.Keys) > 0 {
		draws = append(draws, drawEndKey)
	}

	nodes := w.Machine(a.Machine)
	if len(nodes) == 0 || rapid.Bool().Draw(t, "two logins") {
		b := drawOneLogin(t, w)
		b.Machine = a.Machine

		// A browser login that waits while another login takes its node key
		// makes a second node with that key when it is approved. Nothing
		// recorded says what Tailscale does.
		if b.NodeKey == a.NodeKey && (a.Key == 0 || b.Key == 0) {
			b.NodeKey = w.FreshNodeKey()
		}

		return Together{A: a, B: b}
	}

	// One of the nodes the login may be about to take.
	id := rapid.SampledFrom(nodes).Draw(t, "node").ID

	draws = append(
		draws,
		func(t *rapid.T, _ *World) Op { return Retag{Node: id, Tags: drawTags(t)} },
		func(*rapid.T, *World) Op { return Delete{Node: id} },
		func(*rapid.T, *World) Op { return Expire{Node: id, Enforce: true} },
		func(_ *rapid.T, w *World) Op {
			return Logout{Machine: a.Machine, NodeKey: w.Nodes[id].NodeKey}
		},
		func(t *rapid.T, _ *World) Op {
			return Approve{Node: id, Approved: rapid.Bool().Draw(t, "approved")}
		},
	)

	return Together{A: a, B: rapid.SampledFrom(draws).Draw(t, "beside")(t, w)}
}

func drawApproveAny(t *rapid.T, w *World) Op {
	if len(w.Nodes) == 0 {
		return drawSetApproval(t, w)
	}

	return drawApprove(t, w)
}

func drawSetGroup(t *rapid.T, _ *World) Op {
	return SetGroup{Members: rapid.SampledFrom([][]Who{
		{Alice}, {Bob}, {Alice, Bob}, {},
	}).Draw(t, "members")}
}

func drawRename(t *rapid.T, w *World) Op {
	user := rapid.SampledFrom(Users).Draw(t, "user")

	return Rename{User: user, Back: w.Renamed[user]}
}

func drawReload(*rapid.T, *World) Op { return Reload{} }

func drawSetRoutes(t *rapid.T, w *World) Op {
	return SetRoutes{
		Node:   drawNode(t, w),
		Routes: rapid.SampledFrom([][]int{nil, {1}, {1, 2}}).Draw(t, "routes"),
	}
}

func drawMint(t *rapid.T, w *World) Op {
	k := Key{
		ID: w.lastKey + 1,
		Maker: rapid.SampledFrom([]Who{Alice, Alice, Bob, Bob, OAuth, Operator}).
			Draw(t, "maker"),
		Reusable:    rapid.Bool().Draw(t, "reusable"),
		Ephemeral:   rapid.Bool().Draw(t, "ephemeral"),
		Preapproved: rapid.IntRange(0, 3).Draw(t, "preapproved") == 0,
	}

	// Only a user's key can go without tags.
	user := k.Maker == Alice || k.Maker == Bob
	if !user || rapid.Bool().Draw(t, "tagged") {
		k.Tags = drawTags(t)
	}

	k.Legacy = user && rapid.Bool().Draw(t, "legacy")

	return Mint{Key: k}
}

func drawEndKey(t *rapid.T, w *World) Op {
	return EndKey{
		Key:    rapid.SampledFrom(slices.Sorted(maps.Keys(w.Keys))).Draw(t, "key"),
		Revoke: rapid.Bool().Draw(t, "revoke"),
	}
}

func drawRetag(t *rapid.T, w *World) Op {
	return Retag{Node: drawNode(t, w), Tags: drawTags(t)}
}

func drawExpire(t *rapid.T, w *World) Op {
	return Expire{Node: drawNode(t, w), Enforce: rapid.Bool().Draw(t, "enforce")}
}

func drawSetApproval(t *rapid.T, _ *World) Op {
	return SetApproval{On: rapid.Bool().Draw(t, "on")}
}

func drawApprove(t *rapid.T, w *World) Op {
	return Approve{
		Node:     drawNode(t, w),
		Approved: rapid.IntRange(0, 3).Draw(t, "approved") > 0,
	}
}

func drawNoExpiry(t *rapid.T, w *World) Op {
	return SetNoExpiry{Node: drawNode(t, w), Off: rapid.Bool().Draw(t, "off")}
}

func drawDelete(t *rapid.T, w *World) Op { return Delete{Node: drawNode(t, w)} }

func drawLogout(t *rapid.T, w *World) Op {
	return Logout{
		Machine: rapid.SampledFrom(drawMachines).Draw(t, "machine"),
		NodeKey: drawNodeKey(t, w),
	}
}

func drawSetOwners(t *rapid.T, _ *World) Op {
	// TagAlice owns another tag, so it stays, owned by no tag itself.
	tag := rapid.SampledFrom(Tags).Draw(t, "tag")
	owners := []string{string(Alice), string(Bob), GroupAlice, memberOwners, taggedOwners}

	if tag != TagAlice {
		owners = append(owners, TagAlice)

		if rapid.IntRange(0, 4).Draw(t, "undefine") == 0 {
			return SetOwners{Tag: tag, Undefine: true}
		}
	}

	return SetOwners{
		Tag: tag,
		Owners: rapid.SliceOfNDistinct(rapid.SampledFrom(owners), 0, 2, rapid.ID[string]).
			Draw(t, "owners"),
	}
}
