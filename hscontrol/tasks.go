package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"
	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
)

// startPolicyWatch reloads a policy file when it is saved, so it is in
// force without a signal; one the server refuses leaves the last valid
// policy, and GET /health says so. The returned stop ends the watch and
// waits for it: a reload calls Change and writes state.
func (h *Headscale) startPolicyWatch(ctx context.Context) (func(), error) {
	if h.cfg.Policy.Mode != types.PolicyModeFile || h.cfg.Policy.Path == "" {
		return func() {}, nil
	}

	ctx, cancel := context.WithCancel(ctx)

	waitWatch, err := util.WatchFile(
		ctx,
		h.cfg.AbsPath(h.cfg.Policy.Path),
		[]byte(h.state.Policy().Data),
		h.reloadPolicyFile,
	)
	if err != nil {
		cancel()

		return nil, fmt.Errorf("watching the policy file: %w", err)
	}

	var retry sync.WaitGroup

	// A refused file may have been refused because of the users: read it
	// again when they change.
	retry.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.state.PolicyFileRetry():
				//nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
				h.reloadPolicyFile()
			}
		}
	})

	return sync.OnceFunc(func() {
		cancel()
		waitWatch()
		retry.Wait()
	}), nil
}

// reloadPolicyFile installs the policy file after it changed.
func (h *Headscale) reloadPolicyFile() {
	changes, err := h.state.ReloadPolicy()
	h.Change(changes...)

	if err != nil {
		log.Error().
			Err(err).
			Msg("the policy file changed and is refused; the last valid policy stays in force")

		return
	}

	log.Info().Msg("the policy file changed and is in force")
}

func (h *Headscale) scheduledTasks(ctx context.Context) {
	expireTicker := time.NewTicker(updateInterval)
	defer expireTicker.Stop()

	lastExpiryCheck := time.Unix(0, 0)

	var refreshes sync.WaitGroup
	defer refreshes.Wait()

	if h.cfg.DERP.RefreshInterval != 0 {
		// A refresh retries for minutes when a source is unreachable; the
		// tasks below must not wait for it.
		refreshes.Go(func() { h.refreshDERPMap(ctx) })
	}

	if h.cfg.AutoUpdate.CheckClientVersions {
		refreshes.Go(func() { h.refreshClientVersions(ctx) })
	}

	var extraRecordsUpdate <-chan []tailcfg.DNSRecord
	if h.extraRecordMan != nil {
		extraRecordsUpdate = h.extraRecordMan.UpdateCh()
	}

	var (
		haProber     *state.HAHealthProber
		haHealthChan <-chan time.Time
	)
	if h.cfg.Node.Routes.HA.ProbeInterval > 0 {
		haProber = state.NewHAHealthProber(
			h.state,
			h.cfg.Node.Routes.HA,
			h.cfg.ServerURL,
			h.mapBatcher.IsConnected,
		)

		haTicker := time.NewTicker(h.cfg.Node.Routes.HA.ProbeInterval)
		defer haTicker.Stop()

		haHealthChan = haTicker.C

		log.Info().
			Dur("interval", h.cfg.Node.Routes.HA.ProbeInterval).
			Dur("timeout", h.cfg.Node.Routes.HA.ProbeTimeout).
			Msg("HA subnet router health probing enabled")
	}

	var revokedKeyGCChan <-chan time.Time

	if h.cfg.Credentials.RevokedRetention > 0 {
		revokedKeyTicker := time.NewTicker(time.Hour)
		defer revokedKeyTicker.Stop()

		revokedKeyGCChan = revokedKeyTicker.C
	}

	// OAuth access tokens are short-lived (1h) and re-minted on demand; reap
	// expired rows hourly so the table stays bounded.
	accessTokenTicker := time.NewTicker(time.Hour)
	defer accessTokenTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Caller().Msg("scheduled task worker is shutting down.")
			return

		case <-revokedKeyGCChan:
			cutoff := time.Now().Add(-h.cfg.Credentials.RevokedRetention)

			reaped, err := h.state.DestroyRevokedCredentialsBefore(cutoff)
			if err != nil {
				log.Error().Err(err).Msg("removing revoked credentials")
			} else if reaped > 0 {
				log.Info().Int64("count", reaped).Msg("removed revoked credentials")
			}

			reaped, err = h.state.DestroyRevokedFederatedIdentitiesBefore(cutoff)
			if err != nil {
				log.Error().Err(err).Msg("removing revoked federated identities")
			} else if reaped > 0 {
				log.Info().
					Int64("count", reaped).
					Msg("removed revoked federated identities")
			}

		case <-accessTokenTicker.C:
			reaped, err := h.state.DeleteExpiredAccessTokens(time.Now())
			if err != nil {
				log.Error().Err(err).Msg("reaping expired oauth access tokens")
			} else if reaped > 0 {
				log.Debug().
					Int64("count", reaped).
					Msg("reaped expired oauth access tokens")
			}

			reaped, err = h.state.DeleteExpiredFederatedTokenUses(time.Now())
			if err != nil {
				log.Error().Err(err).Msg("forgetting expired federated ID tokens")
			} else if reaped > 0 {
				log.Debug().
					Int64("count", reaped).
					Msg("forgot expired federated ID tokens")
			}

		case <-expireTicker.C:
			var (
				expiredNodeChanges []change.Change
				changed            bool
			)

			lastExpiryCheck, expiredNodeChanges, changed = h.state.ExpireExpiredNodes(
				lastExpiryCheck,
			)

			if c := h.state.CatchUpPolicyUsers(); !c.IsEmpty() {
				h.Change(c)
			}

			if changed {
				log.Trace().
					Interface("changes", expiredNodeChanges).
					Msgf("expiring nodes")

				// Send the changes directly since they're already in the new format
				for _, nodeChange := range expiredNodeChanges {
					h.Change(nodeChange)
				}
			}

		case records, ok := <-extraRecordsUpdate:
			if !ok {
				continue
			}

			h.cfg.SetExtraRecords(records)
			h.state.WarnNodesHoldingExtraRecords()

			h.Change(change.ExtraRecords())

		case <-haHealthChan:
			haProber.ProbeOnce(ctx, h.Change)
		}
	}
}

// clientVersionsInterval is how often the newest Tailscale clients are read.
const clientVersionsInterval = 6 * time.Hour

// refreshClientVersions reads the newest stable Tailscale clients now and
// every clientVersionsInterval until ctx ends. A failed read keeps the last
// list.
func (h *Headscale) refreshClientVersions(ctx context.Context) {
	client := &http.Client{Timeout: time.Minute}

	ticker := time.NewTicker(clientVersionsInterval)
	defer ticker.Stop()

	for {
		v, err := state.FetchClientVersions(ctx, client, state.ClientVersionsURL)
		if err != nil {
			log.Warn().Err(err).Msg("reading the newest Tailscale client versions")
		} else {
			h.state.SetClientVersions(v)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// refreshDERPMap reloads the DERP map every derp.refresh_interval until
// ctx ends.
func (h *Headscale) refreshDERPMap(ctx context.Context) {
	ticker := time.NewTicker(h.cfg.DERP.RefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// select picks either when both are ready; Serve waits for this
		// goroutine, so a cancelled refresh must not start another fetch.
		if ctx.Err() != nil {
			return
		}

		log.Info().Msg("fetching DERPMap updates")

		derpMap, err := backoff.Retry(ctx, func() (*tailcfg.DERPMap, error) {
			derpMap, err := derp.GetDERPMap(ctx, h.cfg.DERP, h.NoisePublicKey().String())
			if err != nil {
				return nil, err
			}

			//nolint:contextcheck // only a debug DNS lookup uses a context
			err = h.addEmbeddedRegion(derpMap)
			if err != nil {
				return nil, err
			}

			return derpMap, nil
		}, backoff.WithBackOff(backoff.NewExponentialBackOff()))
		if err != nil {
			log.Error().Err(err).Msg("failed to build new DERPMap, retrying later")
			continue
		}

		h.state.SetDERPMap(derpMap)

		h.Change(change.DERPMap())
	}
}

// loadInitialDERPMap sets the DERP map Serve starts with. It starts on the
// sources that loaded; only a map with no region at all, after the embedded
// region and the policy's derpMap, is fatal.
func (h *Headscale) loadInitialDERPMap(ctx context.Context) error {
	derpMap, derpErr := derp.GetDERPMap(ctx, h.cfg.DERP, h.NoisePublicKey().String())
	if derpErr != nil {
		log.Warn().Err(derpErr).Msg("skipping DERP map sources that failed to load")
	}

	//nolint:contextcheck // only a debug DNS lookup uses a context
	err := h.addEmbeddedRegion(derpMap)
	if err != nil {
		return err
	}

	h.state.SetDERPMap(derpMap)

	if h.state.DERPMap().Regions().Len() == 0 {
		return errors.Join(errEmptyInitialDERPMap, derpErr)
	}

	return nil
}

// addEmbeddedRegion adds the embedded DERP server's region to derpMap when
// the config asks for it.
func (h *Headscale) addEmbeddedRegion(derpMap *tailcfg.DERPMap) error {
	if !h.cfg.DERP.Server.Enabled || !h.cfg.DERP.Server.AddRegionToMap {
		return nil
	}

	region, err := h.DERPServer.GenerateRegion()
	if err != nil {
		return fmt.Errorf("generating embedded DERP region: %w", err)
	}

	derpMap.Regions[region.RegionID] = &region

	return nil
}
