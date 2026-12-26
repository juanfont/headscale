package state

import (
	"errors"
	"slices"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// DeviceApproval reports whether a new device waits for an administrator.
func (s *State) DeviceApproval() bool {
	return s.deviceApproval.Load()
}

// SetDeviceApprovalForTesting changes the setting of a running server, which
// otherwise reads it once from its configuration.
func (s *State) SetDeviceApprovalForTesting(on bool) {
	s.deviceApproval.Store(on)
}

// SetNodeApproval approves or unapproves the device node id runs on. Every
// profile of the device takes the decision: the row commits first, then the
// NodeStore. Only the named node is changed before the commit, as its revision
// is checked by the write that changes it: another write with that revision,
// such as a rename, is then refused, or has this one refused.
func (s *State) SetNodeApproval(
	id types.NodeID,
	revision string,
	approved bool,
) (types.NodeView, change.Change, error) {
	node, ok := s.nodeStore.GetNode(id)
	if !ok {
		return types.NodeView{}, change.Change{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	// A registration on the device inherits the decision; it sees this one
	// whole or not at all.
	defer s.lockRegistration(node.MachineKey())()

	node, ok = s.nodeStore.GetNode(id)
	if !ok {
		return types.NodeView{}, change.Change{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	if revision != "" && node.Revision() != revision {
		return types.NodeView{}, change.Change{}, ErrNodeRevisionChanged
	}

	decide := func(revision string, approved bool) error {
		_, err := s.nodeStore.UpdateNodeIf(
			id,
			revision,
			false,
			func(n *types.Node) error {
				n.Approved = approved

				return nil
			},
		)

		return err
	}

	decided := false

	changed, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
		changed, err := hsdb.SetDeviceApproved(tx, node.MachineKey(), id, approved)
		if err != nil || revision == "" || !slices.Contains(changed, id) {
			return changed, err
		}

		err = decide(revision, approved)
		decided = err == nil

		return changed, err
	})
	if err != nil {
		var c change.Change

		if decided {
			_ = decide("", !approved)

			// A map may have carried the decision before it was taken back.
			c = change.FullUpdate()
		}

		return types.NodeView{}, c, nodeWriteRefused(id, err)
	}

	if len(changed) == 0 {
		return node, change.Change{}, nil
	}

	s.publishApproval(changed, approved)

	log.Info().
		EmbedObject(node).
		Bool(zf.NodeApproved, approved).
		Interface(zf.NodeProfiles, changed).
		Msg("device approval changed")

	node, _ = s.nodeStore.GetNode(id)

	return node, change.FullUpdate(), nil
}

// admit decides the approval of node inside its registration transaction
// and returns the profiles of the device that change with it.
// approve is an explicit approval: an administrator's registration or a
// pre-approved key. Without one a known device keeps its decision and a new
// one waits when device approval is on.
func (s *State) admit(
	tx *gorm.DB,
	node *types.Node,
	approve bool,
) ([]types.NodeID, error) {
	if approve {
		node.Approved = true

		return hsdb.SetDeviceApproved(tx, node.MachineKey, node.ID, true)
	}

	approved, known, err := hsdb.DeviceApproved(tx, node.MachineKey)
	if err != nil {
		return nil, err
	}

	node.Approved = approved
	if !known {
		node.Approved = !s.DeviceApproval()
	}

	return nil, nil
}

// deviceWaits reports whether a profile of the device machine is
// unapproved. A login that ends the wait changes what every peer of every
// profile sees, which only a full update carries; a new device that is
// approved as it joins is an ordinary new node. The caller holds the
// registration lock of machine.
func (s *State) deviceWaits(machine key.MachinePublic) bool {
	for _, nv := range s.nodeStore.ListNodes().All() {
		if nv.MachineKey() == machine && !nv.Approved() {
			return true
		}
	}

	return false
}

// publishApproval gives the NodeStore a committed decision.
func (s *State) publishApproval(ids []types.NodeID, approved bool) {
	if len(ids) == 0 {
		return
	}

	updates := make(map[types.NodeID]UpdateNodeFunc, len(ids))
	for _, id := range ids {
		updates[id] = func(n *types.Node) { n.Approved = approved }
	}

	s.nodeStore.UpdateNodes(updates)
}

// publishAdmitted publishes the approval a login gave the other profiles of
// its device, where err is what the login's write returned. A node deleted
// between the commit and its publish leaves them approved in the database;
// any other error rolled the approval back.
func (s *State) publishAdmitted(siblings []types.NodeID, err error) {
	if err == nil || errors.Is(err, ErrNodeNotInNodeStore) {
		s.publishApproval(siblings, true)
	}
}
