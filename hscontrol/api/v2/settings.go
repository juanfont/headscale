package apiv2

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/types"
)

func init() {
	registrations = append(registrations, registerSettings)
}

// routeSelectionFailover is the only way headscale picks between routers of one
// prefix: one serves, the others take over when it fails.
const routeSelectionFailover = "active-passive-failover"

// TailnetSettings is the Tailscale tailnet-settings response. Headscale's config
// is file-based and mostly not runtime-mutable, so only a few fields carry a
// real value; the rest report the default "off".
type TailnetSettings struct {
	ACLsExternallyManagedOn bool   `json:"aclsExternallyManagedOn"`
	ACLsExternalLink        string `json:"aclsExternalLink"`

	DevicesApprovalOn      bool `json:"devicesApprovalOn"`
	DevicesAutoUpdatesOn   bool `json:"devicesAutoUpdatesOn"`
	DevicesKeyDurationDays int  `json:"devicesKeyDurationDays"`

	UsersApprovalOn                        bool   `json:"usersApprovalOn"`
	UsersRoleAllowedToJoinExternalTailnets string `json:"usersRoleAllowedToJoinExternalTailnets"`

	NetworkFlowLoggingOn        bool `json:"networkFlowLoggingOn"`
	RegionalRoutingOn           bool `json:"regionalRoutingOn"`
	PostureIdentityCollectionOn bool `json:"postureIdentityCollectionOn"`
	HTTPSEnabled                bool `json:"httpsEnabled"`

	RouteSelection string `json:"routeSelection"`
}

type (
	getSettingsInput struct {
		Tailnet string `path:"tailnet"`
	}
	settingsOutput struct {
		Body TailnetSettings
	}
	patchSettingsInput struct {
		Tailnet string `path:"tailnet"`
		// Accepted when it changes nothing; updating settings is not supported.
		Body json.RawMessage
	}
)

func registerSettings(api huma.API, b Backend) {
	settingsTags := []string{"TailnetSettings", "Tailscale compat"}

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "getTailnetSettings",
			Method:      http.MethodGet,
			Path:        "/api/v2/tailnet/{tailnet}/settings",
			Summary:     "Get tailnet settings",
			Tags:        settingsTags,
			Security:    security,
			Errors: []int{
				http.StatusUnauthorized,
				http.StatusForbidden,
				http.StatusNotFound,
			},
		},
		scope.FeatureSettingsRead,
	), func(ctx context.Context, in *getSettingsInput) (*settingsOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		return &settingsOutput{Body: currentSettings(b)}, nil
	})

	huma.Register(api, requireScope(huma.Operation{
		OperationID: "updateTailnetSettings",
		Method:      http.MethodPatch,
		Path:        "/api/v2/tailnet/{tailnet}/settings",
		Summary:     "Update tailnet settings",
		Tags:        settingsTags,
		Security:    security,
		// Only a body that changes nothing is accepted; skip validation.
		SkipValidateBody: true,
		Errors: []int{
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
			http.StatusNotImplemented,
		},
	}, scope.FeatureSettings), func(ctx context.Context, in *patchSettingsInput) (*settingsOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		current := currentSettings(b)
		if !settingsUnchanged(in.Body, current) {
			return nil, huma.Error501NotImplemented(
				"updating tailnet settings is not supported by Headscale",
			)
		}

		return &settingsOutput{Body: current}, nil
	})
}

func currentSettings(b Backend) TailnetSettings {
	cfg := b.Cfg

	return TailnetSettings{
		// File-mode policy is genuinely externally managed (read-only via API).
		ACLsExternallyManagedOn: cfg.Policy.Mode == types.PolicyModeFile,
		DevicesApprovalOn:       b.State.DeviceApproval(),
		DevicesKeyDurationDays:  int(cfg.Node.Expiry / (24 * time.Hour)),
		// Tailscale's toggle for node certificates, not headscale's own TLS.
		HTTPSEnabled:                           cfg.DNSConfig.Certificates.Enabled,
		UsersRoleAllowedToJoinExternalTailnets: "none",
		RouteSelection:                         routeSelectionFailover,
	}
}

// settingsUnchanged reports whether patch asks for nothing but what current
// already holds. Terraform sends every field it is configured with, so a
// configuration that mirrors the server must apply.
func settingsUnchanged(patch json.RawMessage, current TailnetSettings) bool {
	var want, have map[string]any

	err := json.Unmarshal(patch, &want)
	if err != nil {
		return false
	}

	held, err := json.Marshal(current)
	if err != nil {
		return false
	}

	err = json.Unmarshal(held, &have)
	if err != nil {
		return false
	}

	for field, value := range want {
		// The clients send a field they do not set as null.
		if value != nil && !reflect.DeepEqual(value, have[field]) {
			return false
		}
	}

	return true
}
