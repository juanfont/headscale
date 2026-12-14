package config

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateHA(t *testing.T) {
	t.Parallel()

	pgValidHA := func() types.Config {
		cfg := validConfig()
		cfg.Database.Type = types.DatabasePostgres
		cfg.Policy.Mode = types.PolicyModeDB
		cfg.DERP.Server.Enabled = false
		cfg.HA.Mode = types.HAModeActiveStandby
		cfg.HA.LeaseTTL = 12 * time.Second
		cfg.HA.RenewInterval = 3 * time.Second
		cfg.HA.RetryInterval = 2 * time.Second
		return cfg
	}

	tests := []struct {
		name    string
		mutate  func(*types.Config)
		wantErr string
	}{
		{
			name:   "valid active_standby with postgres",
			mutate: func(*types.Config) {},
		},
		{
			name: "valid with advertise_addr and standby_proxy",
			mutate: func(c *types.Config) {
				c.HA.AdvertiseAddr = "http://10.0.0.1:8080"
				c.HA.StandbyProxy = true
			},
		},
		{
			name: "requires postgres database",
			mutate: func(c *types.Config) {
				c.Database.Type = types.DatabaseSqlite
			},
			wantErr: "ha.mode active_standby requires database.type postgres",
		},
		{
			name: "rejects embedded DERP server",
			mutate: func(c *types.Config) {
				c.DERP.Server.Enabled = true
				c.DERP.Server.RegionID = 999
				c.DERP.Server.STUNAddr = "0.0.0.0:3478"
				c.DERP.Server.PrivateKeyPath = "/var/lib/headscale/derp.key"
			},
			wantErr: "derp.server.enabled cannot be used with ha.mode active_standby",
		},
		{
			name: "rejects lease_ttl below 3s",
			mutate: func(c *types.Config) {
				c.HA.LeaseTTL = 2 * time.Second
				c.HA.RenewInterval = 500 * time.Millisecond
			},
			wantErr: "ha.lease_ttl is below the minimum",
		},
		{
			name: "rejects non-positive renew_interval",
			mutate: func(c *types.Config) {
				c.HA.RenewInterval = 0
			},
			wantErr: "ha.renew_interval must be positive",
		},
		{
			name: "rejects renew_interval >= lease_ttl/2",
			mutate: func(c *types.Config) {
				c.HA.LeaseTTL = 12 * time.Second
				c.HA.RenewInterval = 6 * time.Second
			},
			wantErr: "ha.renew_interval must be less than half of ha.lease_ttl",
		},
		{
			name: "rejects non-positive retry_interval",
			mutate: func(c *types.Config) {
				c.HA.RetryInterval = 0
			},
			wantErr: "ha.retry_interval must be positive",
		},
		{
			name: "rejects invalid ha.mode",
			mutate: func(c *types.Config) {
				c.HA.Mode = "active_active_invalid"
			},
			wantErr: "ha.mode has an unsupported value",
		},
		{
			name: "rejects invalid advertise_addr",
			mutate: func(c *types.Config) {
				c.HA.AdvertiseAddr = "not-a-url"
			},
			wantErr: "ha.advertise_addr is not an http:// or https:// URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := pgValidHA()
			tt.mutate(&cfg)

			err := Validate(&cfg)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tt.wantErr)
			require.ErrorIs(t, err, types.ErrConfig)
		})
	}
}

func TestHAWarnings(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	cfg.Database.Type = types.DatabasePostgres
	cfg.HA.Mode = types.HAModeActiveStandby
	cfg.Policy.Mode = types.PolicyModeFile
	cfg.HA.StandbyProxy = true
	cfg.HA.AdvertiseAddr = ""

	warnings := Warnings(&cfg)
	assert.Contains(t, warnings, "Warning: ha.mode active_standby recommends policy.mode database so all replicas share the same ACL policy")
	assert.Contains(t, warnings, "Warning: ha.standby_proxy is true but ha.advertise_addr is empty; peers will not know this replica's internal address when it becomes leader")
}
