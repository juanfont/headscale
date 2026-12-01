package hscontrol

import (
	"context"

	"github.com/juanfont/headscale/hscontrol/state"
	"tailscale.com/net/netx"
	"tailscale.com/tsnet"
)

// NewEmbeddedNode is newEmbeddedNode for tests, which end the node by
// cancelling ctx and closing it.
func NewEmbeddedNode(
	ctx context.Context,
	st *state.State,
	dial netx.DialFunc,
	controlURL, dir, hostname, tag string,
) (*tsnet.Server, error) {
	ts, _, err := newEmbeddedNode(ctx, st, dial, controlURL, dir, hostname, tag)

	return ts, err
}

var RunTailSQLService = runTailSQLService
