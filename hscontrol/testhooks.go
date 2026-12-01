package hscontrol

import (
	"context"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/mapper"
)

// SetServerURLForTest updates the server URL in the configuration.
// This is needed for test servers where the URL is not known until
// the HTTP test server starts.
// It panics when called outside of tests.
func (h *Headscale) SetServerURLForTest(tb testing.TB, url string) {
	tb.Helper()

	h.cfg.ServerURL = url
}

// SetConnectedSeenForTest sets the last seen that API v0 reports for a
// connected node, so the minute a test expects is the one the server
// prints. Nothing else follows it. It must come before the first
// HTTPHandler or SocketHandler.
func (h *Headscale) SetConnectedSeenForTest(tb testing.TB, now func() time.Time) {
	tb.Helper()

	h.connectedSeen = now
}

// StartBatcherForTest initialises and starts the map response batcher.
// It registers a cleanup function on tb to stop the batcher and wait for map sessions.
// It panics when called outside of tests.
func (h *Headscale) StartBatcherForTest(tb testing.TB) {
	tb.Helper()

	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)
	h.mapBatcher.Start()
	tb.Cleanup(func() {
		h.mapBatcher.Close()
		h.clientStreams.closeAndWait(context.WithoutCancel(tb.Context()))
	})
}

// StartEphemeralGCForTest starts the ephemeral node garbage collector as
// [Headscale.Serve] does. It registers a cleanup function on tb to stop the
// collector.
func (h *Headscale) StartEphemeralGCForTest(tb testing.TB) {
	tb.Helper()

	h.startEphemeralGC()

	tb.Cleanup(func() { h.ephemeralGC.Close() })
}

// StartPolicyWatchForTest watches the policy file as [Headscale.Serve] does,
// until tb ends.
func (h *Headscale) StartPolicyWatchForTest(tb testing.TB) {
	tb.Helper()

	err := h.watchPolicyFile(tb.Context())
	if err != nil {
		tb.Fatalf("watching the policy file: %v", err)
	}
}
