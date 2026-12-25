// This file replays re-authentication captures from Tailscale SaaS.
//
// Test data source: testdata/steps/{owner-routes and reauthCompatTests}.hujson,
// loaded by name.
// owner-routes is checked by runRouteLifecycleCompat in
// lifecycle_compat_test.go. tag-owner-chain's joins are replayed here; its
// OAuth mints and the tag owner functions are checked in ../policy/v2. The
// refused logins of ephemeral-lifecycle.hujson are rows here too.
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package servertest_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// reauthSkipReasons lists checks where headscale differs from SaaS, keyed
// <test_id>/<step>[/<node>]/<check>. A listed check that matches fails, so a
// fix must delete its entry.
var reauthSkipReasons = map[string]string{
	"reauth/late-pak-spent-key/late-pak/text":        refusalText,
	"reauth/late-pak-spent-key/late-pak/legacy-text": refusalText,

	"ephemeral-lifecycle/late-revoked/late/text":            refusalText,
	"ephemeral-lifecycle/late-revoked/late/legacy-text":     refusalText,
	"ephemeral-lifecycle/late-expired/late-exp/text":        refusalText,
	"ephemeral-lifecycle/late-expired/late-exp/legacy-text": refusalText,

	"tag-claim/tc-thor-own-relogin/tc-thor-own/devices":       ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/owner":         ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/node-key":      ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/expiry":        ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/expires":       ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/expiry-switch": ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/ephemeral":     ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/peer-obs":      ownerOverride,
	"tag-claim/tc-thor-own-relogin/obs/filter":                ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/login-devices": ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/login-owner":   ownerOverride,

	"tag-claim/tc-oc-own-relogin/tc-oc-own/devices":       ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/owner":         ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/node-key":      ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/expiry":        ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/expires":       ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/expiry-switch": ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/ephemeral":     ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/peer-obs":      ownerOverride,
	"tag-claim/tc-oc-own-relogin/obs/filter":              ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/login-devices": ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/login-owner":   ownerOverride,

	"tag-claim/tc-self-kris-relogin/tc-self-kris/login-devices":    loginTagged,
	"tag-claim/tc-self-kris-relogin/tc-self-kris/login-owner":      loginTagged,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/created-by":         ownerOverride,
	"tag-claim/tc-thor-own-relogin/tc-thor-own/login-created-by":   ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/created-by":             ownerOverride,
	"tag-claim/tc-oc-own-relogin/tc-oc-own/login-created-by":       ownerOverride,
	"tag-claim/tc-self-kris-relogin/tc-self-kris/login-created-by": loginTagged,

	"tag-claim/tc-adm-own-tags-relogin/tc-adm-own-tags/expires": expiryTimeKept,
	"reauth-wake/wk-force-other-relogin/wk-force-other/expires": expiryTimeKept,

	"reauth-user/a8-convert/u-convert/owner":                                   tagsAwake,
	"reauth-user/a8-convert/obs/filter":                                        tagsAwake,
	"reauth-user/a8-convert/t-server/filter":                                   tagsAwake,
	"reauth-wake-tags/wt-owned-spent-restart/wt-owned-spent/owner":             tagsAwake,
	"reauth-wake-tags/wt-owned-spent-restart/obs/filter":                       tagsAwake,
	"reauth-wake-tags/wt-owned-own-restart/wt-owned-own/owner":                 tagsAwake,
	"reauth-wake-tags/wt-owned-own-restart/obs/filter":                         tagsAwake,
	"reauth-wake-tags/wt-foreign-restart/wt-foreign/expiry":                    tagsAwake,
	"reauth-wake-tags/wt-foreign-restart/wt-foreign/peer-obs":                  tagsAwake,
	"reauth-wake-tags/wt-foreign-restart/obs/filter":                           tagsAwake,
	"reauth-wake-tags/wt-more-restart/wt-more/expiry":                          tagsAwake,
	"reauth-wake-tags/wt-more-restart/wt-more/expiry-switch":                   tagsAwake,
	"reauth-wake-tags/wt-more-restart/wt-more/peer-obs":                        tagsAwake,
	"reauth-wake-tags/wt-owned-nokey-relogin/wt-owned-nokey/owner":             tagsAwake,
	"reauth-wake-tags/wt-owned-nokey-relogin/obs/filter":                       tagsAwake,
	"reauth-wake-tags/wt-owned-spent-tsnet-restart/wt-owned-spent-tsnet/owner": tagsAwake,
	"reauth-wake-tags/wt-owned-spent-tsnet-restart/obs/filter":                 tagsAwake,
	"reauth-wake-tags/wt-owned-own-tsnet-restart/wt-owned-own-tsnet/owner":     tagsAwake,
	"reauth-wake-tags/wt-owned-own-tsnet-restart/obs/filter":                   tagsAwake,
	"reauth-wake-tags/wt-foreign-tsnet-restart/wt-foreign-tsnet/expiry":        tagsAwake,
	"reauth-wake-tags/wt-foreign-tsnet-restart/wt-foreign-tsnet/peer-obs":      tagsAwake,
	"reauth-wake-tags/wt-foreign-tsnet-restart/obs/filter":                     tagsAwake,
	"reauth-wake-tags/wt-more-tsnet-restart/wt-more-tsnet/expiry":              tagsAwake,
	"reauth-wake-tags/wt-more-tsnet-restart/wt-more-tsnet/expiry-switch":       tagsAwake,
	"reauth-wake-tags/wt-more-tsnet-restart/wt-more-tsnet/peer-obs":            tagsAwake,
}

const (
	ownerOverride = "OWNER_OVERRIDE: SaaS lets the tailnet Owner take back any tagged device; headscale has no " +
		"Owner role, so only the user of the key the device joined with takes it back"
	refusalText = "REFUSAL_TEXT: SaaS refuses a key by naming its ID; headscale says why the key is refused"
	loginTagged = "LOGIN_TAGGED: a node tagged at an interactive join records no user, so any login takes it " +
		"back; SaaS keeps the joining user as the device's user and gives anyone else a second device"
	expiryTimeKept = "EXPIRY_TIME_KEPT: SaaS drops the expiry time of a tagged device with key expiry off when " +
		"another login rekeys it; headscale keeps the stored time, which may be one an admin set"
	tagsAwake = "TAGS_AWAKE: SaaS takes the tags a node asks for under its own node key, with any key or none " +
		"(reauth-wake-tags), and expires its node key when they are not its to take; headscale applies " +
		"requested tags only at login"
	keyGone = "KEY_GONE: SaaS lets a device that proves its own live node key log in with an auth key that does " +
		"not exist; headscale refuses the key first"
	routesKept = "ROUTES_KEPT: SaaS drops the routes that only autoApprovers approved when the device's new owner " +
		"is not approved for them; headscale keeps every approval on an owner change"
	secondNode = "SECOND_NODE: SaaS keeps the device a live node key belongs to, whoever's auth key comes with it; " +
		"headscale makes the key's user a second node on the same node key, and peers see only one of the two"
	expiredSecond = "EXPIRED_SECOND: SaaS answers an expired node key before it looks at the auth key, so another " +
		"user's second device gets a node key of its own; headscale makes the second node on the old node key"
	expiryFirst = "EXPIRY_FIRST: SaaS tells a user's expired device so before it refuses an unknown auth key; " +
		"headscale refuses the key at once"
	addressesBack = "ADDRESSES_BACK: a deleted device that logs in again on its node key gets its old addresses " +
		"back on SaaS; headscale gives it new ones"
	waitingSource = "WAITING_SOURCE: SaaS leaves a device that waits for approval out of its peers' packet " +
		"filters; headscale has it there as a source"
	profileTagged = "PROFILE_TAGGED: a tagged key's login on a new profile makes a device of its own on SaaS; " +
		"headscale turns the machine's only user node into the tagged one"
)

// reauthDiffers lists, by reason, checks where headscale differs from SaaS,
// keyed as [reauthSkipReasons], and what headscale has there: nothing else can
// change behind an entry.
var reauthDiffers = map[string]map[string]string{
	keyGone: {
		"node-key-gone/kg-none-restart/kg-none/last-outcome": "key refused",
	},
	expiryTimeKept: {
		"node-expired/ex-tagged-force/ex-tagged/expires":    "set",
		"node-routes-owner/ro-login-prod/ro-login/expires":  "set",
		"node-routes-owner/ro-policy-none/ro-login/expires": "set",
		"node-routes-owner/ro-policy-back/ro-login/expires": "set",
	},
	routesKept: {
		"node-routes-retag/rr-user-at-once/rr-user/routes":            "[10.20.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-retag/rr-user-at-once/rr-user/served-obs":        "allowed [10.20.1.0/24 10.22.1.0/24 10.23.1.0/24] primary [10.20.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-retag/rr-user-late-tags/rr-user-late/routes":     "[10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-retag/rr-user-late-tags/rr-user-late/served-obs": "allowed [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24] primary [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-retag/rr-tag-at-once/rr-tag/routes":              "[10.21.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-retag/rr-tag-at-once/rr-tag/served-obs":          "allowed [10.21.3.0/24 10.22.3.0/24 10.23.3.0/24] primary [10.21.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-retag/rr-tag-late-tags/rr-tag-late/routes":       "[10.21.4.0/24 10.22.4.0/24 10.23.4.0/24]",
		"node-routes-retag/rr-tag-late-tags/rr-tag-late/served-obs":   "allowed [10.21.4.0/24 10.22.4.0/24 10.23.4.0/24] primary [10.21.4.0/24 10.22.4.0/24 10.23.4.0/24]",
		"node-routes-retag/rr-known-login/rr-known/routes":            "[10.20.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-retag/rr-known-login/rr-known/served-obs":        "allowed [10.20.5.0/24 10.22.5.0/24 10.23.5.0/24] primary [10.20.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-retag/rr-twice/rr-twice/routes":                  "[10.20.6.0/24 10.21.6.0/24 10.22.6.0/24 10.23.6.0/24]",
		"node-routes-retag/rr-twice/rr-twice/served-obs":              "allowed [10.20.6.0/24 10.21.6.0/24 10.22.6.0/24 10.23.6.0/24] primary [10.20.6.0/24 10.21.6.0/24 10.22.6.0/24 10.23.6.0/24]",
		"node-routes-owner/ro-login-prod/ro-login/routes":             "[10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-login-prod/ro-login/served-obs":         "allowed [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24] primary [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-user-prod/ro-user/routes":               "[10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-owner/ro-user-prod/ro-user/served-obs":           "allowed [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24] primary [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-owner/ro-untag-own/ro-untag/routes":              "[10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-untag-own/ro-untag/served-obs":          "allowed [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24] primary [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-back-prod/ro-back/routes":               "[10.21.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-owner/ro-back-prod/ro-back/served-obs":           "allowed [10.21.5.0/24 10.22.5.0/24 10.23.5.0/24] primary [10.21.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-owner/ro-back-client/ro-back/routes":             "[10.21.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-owner/ro-back-client/ro-back/served-obs":         "allowed [10.21.5.0/24 10.22.5.0/24 10.23.5.0/24] primary [10.21.5.0/24 10.22.5.0/24 10.23.5.0/24]",
		"node-routes-owner/ro-exit-prod/ro-exit/routes":               "[0.0.0.0/0 ::/0]",
		"node-routes-owner/ro-exit-prod/ro-exit/served-obs":           "allowed [0.0.0.0/0 ::/0] primary []",
		"node-routes-owner/ro-policy-none/ro-login/routes":            "[10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-policy-none/ro-untag/routes":            "[10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-policy-none/ro-user/routes":             "[10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-owner/ro-policy-none/ro-login/served-obs":        "allowed [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24] primary [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-policy-none/ro-untag/served-obs":        "allowed [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24] primary [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-policy-none/ro-user/served-obs":         "allowed [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24] primary [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-owner/ro-none-tags/ro-auto/routes":               "[10.20.6.0/24 10.23.6.0/24]",
		"node-routes-owner/ro-none-tags/ro-auto/served-obs":           "allowed [10.20.6.0/24 10.23.6.0/24] primary [10.20.6.0/24 10.23.6.0/24]",
		"node-routes-owner/ro-policy-back/ro-auto/routes":             "[10.20.6.0/24 10.23.6.0/24]",
		"node-routes-owner/ro-policy-back/ro-login/routes":            "[10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-policy-back/ro-untag/routes":            "[10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-policy-back/ro-user/routes":             "[10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
		"node-routes-owner/ro-policy-back/ro-auto/served-obs":         "allowed [10.20.6.0/24 10.23.6.0/24] primary [10.20.6.0/24 10.23.6.0/24]",
		"node-routes-owner/ro-policy-back/ro-login/served-obs":        "allowed [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24] primary [10.21.1.0/24 10.22.1.0/24 10.23.1.0/24]",
		"node-routes-owner/ro-policy-back/ro-untag/served-obs":        "allowed [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24] primary [10.20.3.0/24 10.22.3.0/24 10.23.3.0/24]",
		"node-routes-owner/ro-policy-back/ro-user/served-obs":         "allowed [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24] primary [10.20.2.0/24 10.22.2.0/24 10.23.2.0/24]",
	},
	waitingSource: {
		"node-approval/ap-gone-join/obs/filter":         "ap-gone => 0-65535 on IPv4\nap-gone => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-gone-delete-key/obs/filter":   "ap-gone => 0-65535 on IPv4\nap-gone => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-gone-restart/obs/filter":      "ap-gone => 0-65535 on IPv4\nap-gone => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-first-join/obs/filter":        "ap-first => 0-65535 on IPv4\nap-first => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-wait-join/obs/filter":         "ap-wait => 0-65535 on IPv4\nap-wait => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-wait-second/obs/filter":       "ap-wait,ap-wait#2 => 0-65535 on IPv4\nap-wait,ap-wait#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-wait-delete-first/obs/filter": "ap-wait#2 => 0-65535 on IPv4\nap-wait#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-last-join/obs/filter":         "ap-last => 0-65535 on IPv4\nap-last => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-approval/ap-last-login/obs/filter":        "ap-last#2 => 0-65535 on IPv4\nap-last#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
	},
	profileTagged: {
		"node-approval/ap-first-third/ap-first/devices":       "devices 1, first kept false",
		"node-approval/ap-first-third/ap-first/owner":         "tags [tag:prod]",
		"node-approval/ap-first-third/ap-first/created-by":    "user odin",
		"node-approval/ap-first-third/ap-first/node-key":      "rotated",
		"node-approval/ap-first-third/ap-first/expiry":        "disabled",
		"node-approval/ap-first-third/ap-first/expires":       "set",
		"node-approval/ap-first-third/ap-first/expiry-switch": "off",
		"node-approval/ap-first-third/ap-first/ephemeral":     "false",
		"node-approval/ap-first-third/ap-first/name":          "ap-first-1",
		"node-approval/ap-first-third/ap-first/addresses":     "kept",
		"node-approval/ap-first-third/ap-first/approved":      "true",
		"node-approval/ap-first-third/ap-first/routes":        "[]",
		"node-approval/ap-first-third/ap-first/self":          "ap-first#2, approved true, sees peers true",
		"node-approval/ap-first-third/ap-first/peer-obs":      "valid",
		"node-approval/ap-first-third/ap-first/announced":     "[]",
		"node-approval/ap-first-third/ap-first/served-obs":    "allowed [] primary []",
		"node-approval/ap-first-third/obs/filter":             "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
	},
	secondNode: {
		"node-one-key/ok-users-second/ok-users/second-node":              "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-second/obs/filter":                        "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users => 1001-1001 on IPv4\nok-users => 1001-1001 on IPv6\nok-users#2 => 1002-1002 on IPv4\nok-users#2 => 1002-1002 on IPv6\nok-users,ok-users#2 => 0-65535 on IPv4\nok-users,ok-users#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-second/ok-users/peer-obs":                 "absent",
		"node-one-key/ok-users-second/ok-users/served-obs":               "absent",
		"node-one-key/ok-users-first/ok-users/second-node":               "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-first/obs/filter":                         "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users => 1001-1001 on IPv4\nok-users => 1001-1001 on IPv6\nok-users#2 => 1002-1002 on IPv4\nok-users#2 => 1002-1002 on IPv6\nok-users,ok-users#2 => 0-65535 on IPv4\nok-users,ok-users#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-first/ok-users/peer-obs":                  "absent",
		"node-one-key/ok-users-first/ok-users/served-obs":                "absent",
		"node-one-key/ok-users-restart/ok-users/second-node":             "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-restart/obs/filter":                       "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users => 1001-1001 on IPv4\nok-users => 1001-1001 on IPv6\nok-users#2 => 1002-1002 on IPv4\nok-users#2 => 1002-1002 on IPv6\nok-users,ok-users#2 => 0-65535 on IPv4\nok-users,ok-users#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-restart/ok-users/peer-obs":                "absent",
		"node-one-key/ok-users-restart/ok-users/served-obs":              "absent",
		"node-one-key/ok-users-back-second/ok-users-back/second-node":    "user odin, first's node key true, peer valid",
		"node-one-key/ok-users-back-second/obs/filter":                   "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-back => 1002-1002 on IPv4\nok-users-back => 1002-1002 on IPv6\nok-users-back#2 => 1001-1001 on IPv4\nok-users-back#2 => 1001-1001 on IPv6\nok-users-back,ok-users-back#2 => 0-65535 on IPv4\nok-users-back,ok-users-back#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-back-second/ok-users-back/peer-obs":       "absent",
		"node-one-key/ok-users-back-second/ok-users-back/served-obs":     "absent",
		"node-one-key/ok-users-back-first/ok-users-back/second-node":     "user odin, first's node key true, peer valid",
		"node-one-key/ok-users-back-first/obs/filter":                    "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-back => 1002-1002 on IPv4\nok-users-back => 1002-1002 on IPv6\nok-users-back#2 => 1001-1001 on IPv4\nok-users-back#2 => 1001-1001 on IPv6\nok-users-back,ok-users-back#2 => 0-65535 on IPv4\nok-users-back,ok-users-back#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-back-first/ok-users-back/peer-obs":        "absent",
		"node-one-key/ok-users-back-first/ok-users-back/served-obs":      "absent",
		"node-one-key/ok-users-back-restart/ok-users-back/second-node":   "user odin, first's node key true, peer valid",
		"node-one-key/ok-users-back-restart/obs/filter":                  "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-back => 1002-1002 on IPv4\nok-users-back => 1002-1002 on IPv6\nok-users-back#2 => 1001-1001 on IPv4\nok-users-back#2 => 1001-1001 on IPv6\nok-users-back,ok-users-back#2 => 0-65535 on IPv4\nok-users-back,ok-users-back#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-back-restart/ok-users-back/peer-obs":      "absent",
		"node-one-key/ok-users-back-restart/ok-users-back/served-obs":    "absent",
		"node-one-key/ok-users-tsnet-second/ok-users-tsnet/second-node":  "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-tsnet-second/obs/filter":                  "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-tsnet => 1001-1001 on IPv4\nok-users-tsnet => 1001-1001 on IPv6\nok-users-tsnet#2 => 1002-1002 on IPv4\nok-users-tsnet#2 => 1002-1002 on IPv6\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv4\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-tsnet-second/ok-users-tsnet/peer-obs":     "absent",
		"node-one-key/ok-users-tsnet-second/ok-users-tsnet/served-obs":   "absent",
		"node-one-key/ok-users-tsnet-first/ok-users-tsnet/second-node":   "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-tsnet-first/obs/filter":                   "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-tsnet => 1001-1001 on IPv4\nok-users-tsnet => 1001-1001 on IPv6\nok-users-tsnet#2 => 1002-1002 on IPv4\nok-users-tsnet#2 => 1002-1002 on IPv6\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv4\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-tsnet-first/ok-users-tsnet/peer-obs":      "absent",
		"node-one-key/ok-users-tsnet-first/ok-users-tsnet/served-obs":    "absent",
		"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/second-node": "user thor, first's node key true, peer valid",
		"node-one-key/ok-users-tsnet-restart/obs/filter":                 "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nok-users-tsnet => 1001-1001 on IPv4\nok-users-tsnet => 1001-1001 on IPv6\nok-users-tsnet#2 => 1002-1002 on IPv4\nok-users-tsnet#2 => 1002-1002 on IPv6\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv4\nok-users-tsnet,ok-users-tsnet#2 => 0-65535 on IPv6",
		"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/peer-obs":    "absent",
		"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/served-obs":  "absent",
		"node-one-key/ok-forced-first/ok-forced/node-key":                "rotated; kept",
		"node-one-key/ok-forced-first/ok-forced/expiry":                  "future, renewed; future, unchanged",
		"node-one-key/ok-forced-first/ok-forced/peer-obs":                "absent; valid",
		"node-one-key/ok-forced-first/ok-forced/served-obs":              "absent; allowed [] primary []",
		"node-one-key/ok-forced-second-again/ok-forced/node-key":         "kept; rotated",
		"node-one-key/ok-forced-second-again/ok-forced/expiry":           "future, unchanged; future, renewed",
		"node-one-key/ok-forced-second-again/ok-forced/peer-obs":         "absent; valid",
		"node-one-key/ok-forced-second-again/ok-forced/served-obs":       "absent; allowed [] primary []",
	},
	expiredSecond: {
		"node-one-key/ok-expired-first/ok-expired/self":        "ok-expired, approved true, sees peers true",
		"node-one-key/ok-expired-second/ok-expired/outcome":    "accepted",
		"node-one-key/ok-expired-second/ok-expired/addresses":  "kept; new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-one-key/ok-expired-second/ok-expired/peer-obs":   "absent; valid",
		"node-one-key/ok-expired-second/ok-expired/served-obs": "absent; allowed [] primary []",
		"node-one-key/ok-expired-first/ok-expired/outcome":     "node-key-expired, accepted",
		"node-one-key/ok-expired-first/ok-expired/node-key":    "rotated; kept",
		"node-one-key/ok-expired-first/ok-expired/expiry":      "future; future, unchanged",
		"node-one-key/ok-expired-first/ok-expired/peer-obs":    "valid; valid",
	},
	addressesBack: {
		"node-approval/ap-last-login/ap-last/addresses":         "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-key-gone/kg-del-login/kg-del/addresses":           "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-key-gone/kg-del-user-login/kg-del-user/addresses": "new: IPv4 fresh, IPv6 fresh, node key reused",
	},
	expiryFirst: {
		"node-expired-gone/eg-user-login-none/eg-user/outcome": "refused",
	},
}

// reauthNotCompared lists, by key prefix, checks left out: SaaS's answer
// there is in doubt, so it is no reference, or headscale's is not fixed.
var reauthNotCompared = []string{
	"reauth-user/a8-convert/key:A-Kp",
	"reauth-user/a8-convert/u-convert/expiry",
	"reauth-user/a9-used-tagged-key/key:A-Kp",
	"reauth-user/a9-used-tagged-key/u-loser-same/owner",
	"reauth-user/a9-used-tagged-key/u-loser-same/outcome",
	"reauth-user/a9-used-tagged-key/obs/filter",
	"reauth-user/a9-used-tagged-key/t-server/filter",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/owner",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/outcome",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/node-key",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/expiry",
	"reauth-user/a10-used-tagged-key-force/obs/filter",
	"reauth-user/a10-used-tagged-key-force/t-server/filter",

	// Not SaaS's doubt but headscale's: of two nodes on one node key, the
	// store finds one at random by that key. The client may be told it is
	// either, and these follow the one it was told.
	"node-one-key/ok-users-second/ok-users/peer-key-obs",
	"node-one-key/ok-users-first/ok-users/peer-key-obs",
	"node-one-key/ok-users-restart/ok-users/peer-key-obs",
	"node-one-key/ok-users-restart/ok-users/disco-obs",
	"node-one-key/ok-users-back-second/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-first/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-restart/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-restart/ok-users-back/disco-obs",
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/disco-obs",
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/disco-obs",
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/disco-obs",
	"node-one-key/ok-forced-first/ok-forced/peer-key-obs",
	"node-one-key/ok-forced-second-again/ok-forced/peer-key-obs",
	"node-one-key/ok-expired-second/ok-expired/peer-key-obs",
}

// reauthCompatTests are the captures [runReauthCompat] replays.
var reauthCompatTests = []string{
	"reauth",
	"reauth-foreign",
	"reauth-owner",
	"identity",
	"reauth-user",
	"tag-owner-chain",
	"tag-member",
	"tag-tagged",
	"reauth-wake",
	"reauth-wake-tsnet",
	"reauth-wake-tags",
	"tag-gone",
	"tag-claim",
	"node-key-gone",
	"node-name-taken",
	"node-routes-retag",
	"node-expired",
	"node-approval",
	"node-routes-owner",
	"node-key-race",
	"node-one-key",
	"node-expired-gone",
}

// reauthOverlapped are the steps whose API write was sent while a login was
// under way and that ended as if the write came first. Actions are recorded
// by when they started, so the replay puts the write before the login. It
// holds that end only: a write in the middle of a login is not replayed.
var reauthOverlapped = map[string]bool{
	"node-key-race/kr-0":           true,
	"node-key-race/kr-50":          true,
	"node-key-race/kr-100":         true,
	"node-key-race/kr-200":         true,
	"node-key-race/kr-400":         true,
	"node-routes-retag/rr-race0":   true,
	"node-routes-retag/rr-race100": true,
	"node-routes-retag/rr-race200": true,
	"node-routes-retag/rr-race400": true,
}

// reauthObservers stay up through a capture: their view of each cell and
// their own filters are checked.
var reauthObservers = []string{"obs", "t-server"}

// TestReauthCompat replays re-authentication against SaaS. owner-routes:
// owner changes on routers with approved routes. The others: expired and
// live devices logging in again with spent, revoked, valid and other users'
// keys, logout, ephemeral devices, admin tagging, conversion either way, a
// second profile, one single-use tagged key presented by several devices,
// and joins requesting tags owned through other tags. via=login replays a
// user's key logins as interactive logins that user approves.
func TestReauthCompat(t *testing.T) {
	t.Parallel()

	t.Run("owner-routes", func(t *testing.T) {
		t.Parallel()

		runRouteLifecycleCompat(t, "owner-routes", "obs", reauthSkipReasons)
	})

	for _, id := range reauthCompatTests {
		for _, via := range []string{"key", "login"} {
			t.Run(id+"/via="+via, func(t *testing.T) {
				t.Parallel()

				runReauthCompat(t, id, via == "login")
			})
		}
	}
}

// runReauthCompat replays capture id step by step and checks each cell the
// step acted on against SaaS:
//   - outcome: the login's register answers, see [registerOutcome];
//   - devices, owner, node-key, expiry, ephemeral: every device on the
//     cell's machine, in join order;
//   - peer-<observer>, peer-key, disco: how the observers see them;
//
// for a capture of [wholeDevice] also
//   - outcome of a restart without a key;
//   - last-outcome: the answer a login ended with, which a restart before it
//     in the step cannot give;
//   - self: which device the client was told it is, and what of it;
//   - name, approved, announced, routes: more of every device;
//   - addresses: whether each device kept its own, and which of the machine's
//     earlier device's addresses and node key a new one has;
//   - served-<observer>: the routes the observers get;
//
// and, per step, each observer's filter, how many deleted devices it still
// lists (<observer>/gone) and each key SaaS read back. With
// viaLogin, a login SaaS accepted from a user's key is replayed as an
// interactive login that user approves, and only its devices, owner and
// creator, and its expiry when SaaS ended tagged, are checked.
func runReauthCompat(t *testing.T, id string, viaLogin bool) {
	t.Helper()

	c := readStepCapture(t, id)
	run := newReauthRun(t, c, viaLogin)

	for _, step := range c.Steps {
		// The replay mints an OAuth client's keys through State and has no
		// client to delete; ../policy/v2 checks a client's mints against
		// TagOwnedByTags, which headscale's mint asks.
		if slices.ContainsFunc(step.Actions, oauthBeyondReplay) {
			break
		}

		if step.Result == "setup-failed" {
			require.False(
				t,
				slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
					return a.Kind != "api" || a.Status < http.StatusBadRequest
				}),
				"%s: a failed setup is skipped only when SaaS refused all of it",
				step.Name,
			)

			continue
		}

		require.Contains(
			t,
			[]string{"observed", "expected-refusal"},
			step.Result,
			"%s: the replay follows every step",
			step.Name,
		)

		run.step(t, step)
	}

	if !viaLogin {
		for _, p := range reauthNotCompared {
			if strings.HasPrefix(p, id+"/") && !run.leftOut[p] {
				t.Errorf("not-compared entry %q names no check", p)
			}
		}
	}

	for k := range run.skips {
		check := k[strings.LastIndex(k, "/")+1:]
		if !strings.HasPrefix(k, id+"/") || refusalCheck(check) ||
			strings.HasPrefix(check, "login-") != viaLogin {
			continue
		}

		if !run.evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

// reauthRun is one replay of a re-authentication capture and what earlier
// steps showed on each side.
type reauthRun struct {
	c        *testcapture.Capture
	r        *stepReplay
	viaLogin bool

	loggedOut map[string]bool

	// skips are [reauthSkipReasons] and the reasons of [reauthDiffers],
	// headscale what the latter says headscale has.
	skips, headscale map[string]string

	// saasFirst and hsFirst hold each cell's first device; saasPrev each
	// SaaS device as last listed.
	saasFirst, hsFirst map[string]deviceView
	saasPrev           map[string]deviceView

	// saasLast and hsLast hold each cell's oldest device as last seen,
	// deleted or not.
	saasLast, hsLast map[string]deviceView

	prevCaptures map[string]testcapture.Node

	// evaluated are the checks held, leftOut the [reauthNotCompared] entries
	// that matched one.
	evaluated, leftOut map[string]bool
}

// wholeDevice reports whether capture id records whole devices: one device
// or one machine's devices at a time, through every state.
func wholeDevice(id string) bool {
	return strings.HasPrefix(id, "node-")
}

// before is headscale's state for a step's cells just before it runs.
type before struct {
	attempts map[string]int
	views    map[string]deviceView
	disco    map[string]string
}

func newReauthRun(
	t *testing.T,
	c *testcapture.Capture,
	viaLogin bool,
) *reauthRun {
	t.Helper()

	days := c.Input.Tailnet.Settings.DevicesKeyDurationDays
	require.NotNil(t, days, "%s: no key duration", c.TestID)

	run := &reauthRun{
		c: c,
		r: newStepReplay(
			t,
			c,
			servertest.WithNodeExpiry(time.Duration(*days)*24*time.Hour),
		),
		viaLogin:  viaLogin,
		loggedOut: map[string]bool{},
		skips:     maps.Clone(reauthSkipReasons),
		headscale: map[string]string{},
		saasFirst: map[string]deviceView{},
		hsFirst:   map[string]deviceView{},
		saasPrev:  map[string]deviceView{},
		saasLast:  map[string]deviceView{},
		hsLast:    map[string]deviceView{},
		evaluated: map[string]bool{},
		leftOut:   map[string]bool{},
	}

	for reason, checks := range reauthDiffers {
		for k, headscale := range checks {
			run.skips[k], run.headscale[k] = reason, headscale
		}
	}

	// Never minted on Tailscale either: the captures log in with a key nobody
	// made.
	for _, label := range []string{"KG-none", "EG-none"} {
		run.r.keys[label] = "hskey-auth-" + strings.Repeat("a", 12) +
			"-" + strings.Repeat("b", 64)
	}

	if viaLogin {
		run.r.interactive = func(step testcapture.Step, a testcapture.Action) bool {
			return loginReplayable(step, a, run.r.keyTags, run.loggedOut[a.Node])
		}
	}

	return run
}

func (run *reauthRun) step(t *testing.T, step testcapture.Step) {
	t.Helper()

	r := run.r
	cells, logins := stepCells(step)

	prev := before{
		attempts: map[string]int{},
		views:    map[string]deviceView{},
		disco:    map[string]string{},
	}

	for _, cell := range cells {
		if cl, ok := r.clients[cell]; ok {
			prev.attempts[cell] = len(cl.RegisterAttempts())
		}

		for _, v := range r.hsViews(cell) {
			prev.views[v.id] = v

			for _, obs := range reauthObservers {
				if cl, ok := r.clients[obs]; ok {
					prev.disco[obs+"/"+v.id] = peerDisco(cl.Netmap(), v.nodeID)
				}
			}
		}
	}

	prefix := run.c.TestID + "/" + step.Name + "/"

	if reauthOverlapped[strings.TrimSuffix(prefix, "/")] {
		require.Contains(t, []string{"relogin", "login"}, step.Actions[0].Kind, step.Name)
		require.Equal(t, "api", step.Actions[1].Kind, step.Name)

		step.Actions = slices.Clone(step.Actions)
		step.Actions[0], step.Actions[1] = step.Actions[1], step.Actions[0]
	}

	refused := r.apply(t, step)

	// After apply: a step's own mints decide its keys' tags.
	replayed := map[string]bool{}
	for node, a := range logins {
		replayed[node] = loginReplayable(step, a, r.keyTags, run.loggedOut[node])

		cl, ok := r.clients[node]
		if !ok {
			continue
		}

		holdLogin(
			t,
			step.Name,
			refused[node],
			cl.RegisterAttempts()[prev.attempts[node]:],
			run.viaLogin && replayed[node],
		)
	}

	for _, a := range step.Actions {
		switch a.Kind {
		case "cli":
			run.loggedOut[a.Node] = strings.Join(a.Args, " ") == "logout"
		case "join", "relogin", "login", "switch_profile":
			run.loggedOut[a.Node] = false
		}
	}

	defer func() { run.prevCaptures = step.Captures }()

	var checks []stepCheck
	if !run.viaLogin {
		checks = r.keyChecks(step)
	}

	devices, readAt, ok := stepDeviceRead(step)
	if !ok {
		run.hold(t, step.Name, checks)

		return
	}

	for _, cell := range cells {
		if run.viaLogin && !replayed[cell] {
			continue
		}

		login, isLogin := logins[cell]
		checks = append(
			checks,
			run.cellChecks(
				step,
				cell,
				saasDeviceViews(run.c, devices, cell, readAt),
				prev,
				login,
				isLogin,
			)...)
	}

	if !run.viaLogin {
		deleted := run.deletedDevices(devices)
		checks = append(checks, r.filterChecks(t, step, devices, deleted)...)
		checks = append(checks, r.goneChecks(step, deleted)...)
	}

	run.hold(t, step.Name, checks)

	for _, cell := range cells {
		if want := saasDeviceViews(run.c, devices, cell, readAt); len(want) > 0 {
			if _, ok := run.saasFirst[cell]; !ok {
				run.saasFirst[cell] = want[0]
			}

			run.saasLast[cell] = want[0]
		}

		if got := r.hsViews(cell); len(got) > 0 {
			if _, ok := run.hsFirst[cell]; !ok {
				run.hsFirst[cell] = got[0]
			}

			run.hsLast[cell] = got[0]
		}
	}

	for _, d := range devices {
		run.saasPrev[d.ID] = saasDeviceView(run.c, d, readAt)
	}
}

// hold runs a step's checks, less those [reauthNotCompared] leaves out, and
// holds headscale's own answer where [reauthDiffers] has one.
func (run *reauthRun) hold(t *testing.T, step string, checks []stepCheck) {
	t.Helper()

	prefix := run.c.TestID + "/" + step + "/"

	checks = slices.DeleteFunc(checks, func(ch stepCheck) bool {
		i := slices.IndexFunc(reauthNotCompared, func(p string) bool {
			return strings.HasPrefix(prefix+ch.name, p)
		})
		if i >= 0 {
			run.leftOut[reauthNotCompared[i]] = true
		}

		return i >= 0
	})

	for _, ch := range checks {
		if want, ok := run.headscale[prefix+ch.name]; ok {
			checks = append(checks, stepCheck{ch.name + "/headscale", want, ch.got})
		}
	}

	// Marked here, so a run filtered to other steps does not call these
	// entries stale.
	for _, ch := range checks {
		run.evaluated[prefix+ch.name] = true
	}

	if len(checks) > 0 {
		t.Run(step, func(t *testing.T) {
			holdChecks(t, run.skips, prefix, checks, run.evaluated)
		})
	}
}

// holdLogin checks that a replayed login ran to its own end: an approved one
// was asked for approval and made no error, and no failed one leaves the
// answer to an earlier login as its last.
func holdLogin(
	t *testing.T,
	step string,
	err error,
	attempts []testcapture.RegisterAttempt,
	approved bool,
) {
	t.Helper()

	if approved {
		require.NoError(t, err, "%s: approved login", step)
		require.True(
			t,
			slices.ContainsFunc(attempts, func(a testcapture.RegisterAttempt) bool {
				return a.AuthURL != ""
			}),
			"%s: the login was let in without approval",
			step,
		)
	}

	if err != nil {
		require.NotEqual(t, "accepted", lastOutcome(attempts), "%s: %v", step, err)
	}
}

// deletedDevices are the devices SaaS listed in an earlier step and lists no
// more.
func (run *reauthRun) deletedDevices(devices []saasDevice) []deviceView {
	deleted := maps.Clone(run.saasPrev)
	for _, d := range devices {
		delete(deleted, d.ID)
	}

	return slices.Collect(maps.Values(deleted))
}

// goneChecks compares how many deleted devices each observer still lists.
func (r *stepReplay) goneChecks(
	step testcapture.Step,
	deleted []deviceView,
) []stepCheck {
	listed := func(nm *netmap.NetworkMap, ids []tailcfg.NodeID) string {
		if nm == nil {
			return "no netmap"
		}

		n := 0

		for _, p := range nm.Peers {
			if slices.Contains(ids, p.ID()) {
				n++
			}
		}

		return strconv.Itoa(n)
	}

	saasIDs := make([]tailcfg.NodeID, len(deleted))
	for i, v := range deleted {
		saasIDs[i] = v.nodeID
	}

	var checks []stepCheck

	for _, obs := range reauthObservers {
		view, captured := step.Captures[obs]
		if !captured || len(deleted) == 0 {
			continue
		}

		checks = append(
			checks,
			stepCheck{obs + "/gone", listed(view.Netmap, saasIDs), func() string {
				var ids []tailcfg.NodeID

				for alias, made := range r.made {
					for _, id := range made {
						if !slices.ContainsFunc(
							r.hsViews(alias),
							func(v deviceView) bool { return v.id == id },
						) {
							n, _ := strconv.ParseInt(id, 10, 64)
							ids = append(ids, tailcfg.NodeID(n))
						}
					}
				}

				return listed(r.clients[obs].Netmap(), ids)
			}},
		)
	}

	return checks
}

// firstNode is the first node on cell's machine, or with first unset the
// others.
func (run *reauthRun) firstNode(cell string, first bool) []deviceView {
	return slices.DeleteFunc(run.r.hsViews(cell), func(v deviceView) bool {
		return (v.id == run.hsFirst[cell].id) != first
	})
}

// renderSecondNode describes the nodes beside cell's first one.
func (run *reauthRun) renderSecondNode(cell string) string {
	views := run.firstNode(cell, false)
	if len(views) == 0 {
		return "none"
	}

	return renderEach(views, func(v deviceView) string {
		return fmt.Sprintf(
			"%s, first's node key %t, peer %s",
			v.owner,
			slices.ContainsFunc(
				run.firstNode(cell, true),
				func(f deviceView) bool { return f.nodeKey == v.nodeKey },
			),
			renderPeers([]deviceView{v}, run.r.clients["obs"].Netmap()),
		)
	})
}

// cellChecks builds one cell's checks for a step; want is SaaS's view of
// the cell's devices.
func (run *reauthRun) cellChecks(
	step testcapture.Step,
	cell string,
	want []deviceView,
	prev before,
	login testcapture.Action,
	isLogin bool,
) []stepCheck {
	r := run.r
	got := func() []deviceView { return r.hsViews(cell) }

	var checks []stepCheck

	// The device SaaS has is held as ever, and the one headscale makes beside
	// it on its own.
	second := cell + "/second-node"
	if _, ok := run.headscale[run.c.TestID+"/"+step.Name+"/"+second]; ok &&
		!run.viaLogin {
		got = func() []deviceView { return run.firstNode(cell, true) }

		checks = append(checks, stepCheck{second, "none", func() string {
			return run.renderSecondNode(cell)
		}})
	}

	check := func(name, want string, got func() string) {
		if run.viaLogin {
			name = "login-" + name
		}

		checks = append(checks, stepCheck{cell + "/" + name, want, got})
	}

	first, ok := run.saasFirst[cell]
	if !ok && len(want) > 0 {
		first = want[0]
	}

	check("devices", renderDevices(want, first), func() string {
		views := got()

		f, ok := run.hsFirst[cell]
		if !ok && len(views) > 0 {
			f = views[0]
		}

		return renderDevices(views, f)
	})
	check("owner", renderOwners(want), func() string { return renderOwners(got()) })
	check("created-by", renderUsers(want), func() string { return renderUsers(got()) })

	if run.viaLogin {
		if len(want) > 0 &&
			!slices.ContainsFunc(want, func(v deviceView) bool { return !v.tagged }) {
			check(
				"expiry",
				renderExpiry(want, run.saasPrev),
				func() string { return renderExpiry(got(), prev.views) },
			)
		}

		return checks
	}

	restarted := slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
		return a.Kind == "restart" && a.Node == cell
	})
	whole := wholeDevice(run.c.TestID)

	// The outcome stops at the first answer, and a restart in the same step
	// comes before the login's.
	if isLogin && whole {
		check("last-outcome", lastOutcome(step.Register[cell]), func() string {
			return lastOutcome(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
		})
	}

	if isLogin || restarted && whole {
		check("outcome", registerOutcome(step.Register[cell]), func() string {
			return registerOutcome(
				r.clients[cell].RegisterAttempts()[prev.attempts[cell]:],
			)
		})
	}

	if isLogin {
		check("tag-refusal", tagRefusal(step.Register[login.Node]), func() string {
			return tagRefusal(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
		})
	}

	if slices.ContainsFunc(
		want,
		func(v deviceView) bool { _, ok := run.saasPrev[v.id]; return ok },
	) {
		check(
			"node-key",
			renderNodeKeys(want, run.saasPrev),
			func() string { return renderNodeKeys(got(), prev.views) },
		)
	}

	check(
		"expiry",
		renderExpiry(want, run.saasPrev),
		func() string { return renderExpiry(got(), prev.views) },
	)
	check(
		"expires",
		renderDeadlines(want),
		func() string { return renderDeadlines(got()) },
	)
	check(
		"expiry-switch",
		renderSwitches(want),
		func() string { return renderSwitches(got()) },
	)
	check(
		"ephemeral",
		renderEphemeral(want),
		func() string { return renderEphemeral(got()) },
	)

	self := step.Captures[cell]

	if whole {
		checks = append(checks, r.wholeChecks(cell, self, want, got)...)

		check(
			"addresses",
			renderKeptAddresses(want, run.saasPrev, run.saasLast[cell]),
			func() string {
				return renderKeptAddresses(got(), prev.views, run.hsLast[cell])
			},
		)
	}

	for _, obs := range reauthObservers {
		view, captured := step.Captures[obs]
		if !captured || obs == cell {
			continue
		}

		check("peer-"+obs, renderPeers(want, view.Netmap), func() string {
			return renderPeers(got(), r.clients[obs].Netmap())
		})

		if whole {
			check("served-"+obs, renderServed(want, view.Netmap), func() string {
				return renderServed(got(), r.clients[obs].Netmap())
			})
		}

		if self.Netmap == nil {
			continue
		}

		if self.BackendState == "Running" {
			check("peer-key-"+obs, peerKeyState(view.Netmap, self.Netmap), func() string {
				return peerKeyState(r.clients[obs].Netmap(), r.clients[cell].Netmap())
			})
		}

		if restarted {
			selfID := self.Netmap.SelfNode.ID()
			saas := discoChange(
				peerDisco(run.prevCaptures[obs].Netmap, selfID),
				peerDisco(view.Netmap, selfID),
			)

			check("disco-"+obs, saas, func() string {
				nm := r.clients[cell].Netmap()
				views := got()

				i := slices.IndexFunc(views, func(v deviceView) bool {
					return nm != nil && v.nodeID == nm.SelfNode.ID()
				})
				if i < 0 {
					return "no device"
				}

				v := views[i]

				return discoChange(
					prev.disco[obs+"/"+v.id],
					peerDisco(r.clients[obs].Netmap(), v.nodeID),
				)
			})
		}
	}

	return checks
}

// wholeChecks are the checks of a [wholeDevice] capture on the cell itself.
func (r *stepReplay) wholeChecks(
	cell string,
	self testcapture.Node,
	want []deviceView,
	got func() []deviceView,
) []stepCheck {
	var checks []stepCheck

	for name, render := range map[string]func([]deviceView) string{
		"name":      renderNames,
		"approved":  renderApproved,
		"announced": renderAnnounced,
		"routes":    renderRoutes,
	} {
		checks = append(checks, stepCheck{cell + "/" + name, render(want), func() string {
			return render(got())
		}})
	}

	if state := self.BackendState; state == "Running" || state == "NeedsMachineAuth" {
		saas := func(n tailcfg.NodeView) string {
			alias, _ := r.saasAlias(n.ID())

			return alias
		}

		var saasSelf string
		if self.Netmap != nil && self.Netmap.SelfNode.Valid() {
			saasSelf = saas(self.Netmap.SelfNode)
		}

		want := renderSelf(self.Netmap, saas)
		checks = append(checks, stepCheck{cell + "/self", want, func() string {
			return renderSelf(r.clients[cell].Netmap(), r.selfLabel(cell, saasSelf))
		}})
	}

	return checks
}

// selfLabel names the node a client on cell is told it is, and says when its
// node key is not the one stored. Of nodes that share a node key headscale
// picks one at random, so any of them goes by saas, the name SaaS's client was
// told.
func (r *stepReplay) selfLabel(
	cell string,
	saas string,
) func(tailcfg.NodeView) string {
	return func(self tailcfg.NodeView) string {
		views := r.hsViews(cell)

		i := slices.IndexFunc(
			views,
			func(v deviceView) bool { return v.nodeID == self.ID() },
		)

		switch {
		case i < 0:
			return "another machine's node"
		case views[i].nodeKey != self.Key().String():
			return "old node key"
		case slices.ContainsFunc(views, func(v deviceView) bool {
			return v.nodeID != self.ID() && v.nodeKey == views[i].nodeKey
		}):
			return saas
		}

		r.remember(cell)

		return r.hsLabel(cell, self.ID())
	}
}

// stepCells returns the nodes a step acts on, in order, and the last login
// each made. A step that names none, such as a key deletion, acts on every
// captured node that is not an observer.
func stepCells(step testcapture.Step) ([]string, map[string]testcapture.Action) {
	var cells []string

	logins := map[string]testcapture.Action{}

	add := func(node string) {
		if !slices.Contains(cells, node) {
			cells = append(cells, node)
		}
	}

	for _, a := range step.Actions {
		switch a.Kind {
		case "join", "relogin", "login", "switch_profile":
			add(a.Node)
			logins[a.Node] = a
		case "restart":
			add(a.Node)

			// A tsnet program logs in with its key on every start.
			if a.Key != "" {
				logins[a.Node] = a
			}
		case "cli", "logout", "retire":
			add(a.Node)
		case "api":
			if strings.HasPrefix(a.Path, "/device/") {
				label := strings.TrimPrefix(a.Path, "/device/{device:")
				label, _, _ = strings.Cut(label, "}")
				alias, _, _ := strings.Cut(label, "#")
				add(alias)
			}
		}
	}

	if len(cells) == 0 {
		for _, node := range slices.Sorted(maps.Keys(step.Captures)) {
			if !slices.Contains(reauthObservers, node) {
				add(node)
			}
		}
	}

	return cells, logins
}

// loginReplayable reports whether via=login replays a as an interactive
// login: a join, a new profile, or a relogin that starts a new login (forced,
// or after a logout), made with a user's untagged key and accepted by SaaS.
// A key's refusal says nothing about who may approve a login.
func loginReplayable(
	step testcapture.Step,
	a testcapture.Action,
	keyTags map[string][]string,
	loggedOut bool,
) bool {
	switch a.Kind {
	case "join", "login":
	case "relogin":
		if !a.Force && !loggedOut {
			return false
		}
	default:
		return false
	}

	tags, minted := keyTags[a.Key]

	return minted && len(tags) == 0 && step.Result == "observed" &&
		strings.HasSuffix(registerOutcome(step.Register[a.Node]), "accepted")
}

// oauthBeyondReplay reports whether a is an admin call on an OAuth client, or
// a write its token made other than a mint SaaS accepted.
func oauthBeyondReplay(a testcapture.Action) bool {
	mint := a.Method == http.MethodPost && a.Path == "/tailnet/-/keys" &&
		a.Status == http.StatusOK
	tokenWrite := strings.HasPrefix(a.Principal, "token:") &&
		a.Method != http.MethodGet &&
		!mint

	return a.Kind == "api" && (strings.Contains(a.Path, "{client:") || tokenWrite)
}

// tagRefusal is the text of a login's answer refusing its tags or its key's:
// a client shows it as it is, so unlike other refusals its words are
// compared.
func tagRefusal(attempts []testcapture.RegisterAttempt) string {
	for _, a := range attempts {
		if strings.Contains(a.Err, "requested tags") ||
			strings.Contains(a.Err, "non-existent tag") {
			return a.Err
		}
	}

	return ""
}

// registerOutcome reads a login's register exchanges up to the answer that
// ends it: "node-key-expired" for each answer asking for a new node key,
// then "accepted", "refused", "auth-url", or "waits" for a device nobody has
// approved. Errors of a login the client cancelled to start another are
// skipped.
func registerOutcome(attempts []testcapture.RegisterAttempt) string {
	var out []string

	// A refusal's answer says the device is not authorized too.
	last := "unanswered"

	for _, a := range attempts {
		switch {
		case strings.Contains(a.Err, "context canceled"):
		case a.Err != "":
			return strings.Join(append(out, "refused"), ", ")
		case a.AuthURL != "":
			return strings.Join(append(out, "auth-url"), ", ")
		case a.NodeKeyExpired != nil && *a.NodeKeyExpired:
			out = append(out, "node-key-expired")
		case a.MachineAuthorized != nil && *a.MachineAuthorized:
			return strings.Join(append(out, "accepted"), ", ")
		case a.MachineAuthorized != nil:
			last = "waits"
		}
	}

	return strings.Join(append(out, last), ", ")
}

// lastOutcome is the server's last answer to a login. tailscaled goes on
// trying after a refusal, so what follows may hold no answer.
func lastOutcome(attempts []testcapture.RegisterAttempt) string {
	last := "unanswered"

	for _, a := range attempts {
		switch {
		case strings.Contains(a.Err, "context canceled"),
			strings.Contains(a.Err, unexpectedAuthURL):
		case keyRefusal(a.Err):
			last = "key refused"
		case a.Err != "":
			last = "failed"
		case a.AuthURL != "":
			last = "auth-url"
		case a.MachineAuthorized != nil && *a.MachineAuthorized:
			last = "accepted"
		case a.MachineAuthorized != nil:
			last = "waits"
		}
	}

	return last
}

// keyRefusal reports whether a login's error is the server's refusal of its
// auth key, as SaaS or headscale words it, and not a fault on the way.
func keyRefusal(err string) bool {
	return slices.ContainsFunc(
		[]string{"invalid key: ", "invalid pre auth key", "authkey"},
		func(s string) bool { return strings.Contains(err, s) },
	)
}

// stepDeviceRead returns the step's last device list and when SaaS read it.
func stepDeviceRead(step testcapture.Step) ([]saasDevice, time.Time, bool) {
	for _, a := range slices.Backward(step.Actions) {
		if a.Kind != "api" || a.Method != http.MethodGet ||
			!strings.HasPrefix(a.Path, "/tailnet/-/devices") {
			continue
		}

		var out struct {
			Devices []saasDevice `json:"devices"`
		}

		if json.Unmarshal(a.Response, &out) != nil {
			return nil, time.Time{}, false
		}

		return out.Devices, step.At.Add(
			time.Duration(a.OffsetMS) * time.Millisecond,
		), true
	}

	return nil, time.Time{}, false
}

// deviceView is one device as the checks read it, from a SaaS device list
// or headscale's NodeStore.
type deviceView struct {
	id        string // SaaS label or headscale node ID
	nodeID    tailcfg.NodeID
	tagged    bool
	owner     string
	user      string // SaaS's device user; headscale's CreatedByUserID
	expiry    string // "disabled", "past" or "future"
	expires   string // the raw expiry, to tell a renewal from no change
	deadline  string // "none" or "set": whether a time is kept, key expiry on or off
	switchOff bool   // keyExpiryDisabled, apart from any time
	ephemeral bool
	nodeKey   string
	addrs     string
	ips       []netip.Addr
	name      string // the MagicDNS label
	announced string
	routes    string // the enabled routes, announced or not
	approved  bool   // device approval, always true with approval off
}

// saasDeviceViews returns the devices on cell's machine in join order: the
// first device, then "#2" onward.
func saasDeviceViews(
	c *testcapture.Capture,
	devices []saasDevice,
	cell string,
	at time.Time,
) []deviceView {
	var out []deviceView

	for _, d := range devices {
		if d.MachineKey == "{machine:"+cell+"}" {
			out = append(out, saasDeviceView(c, d, at))
		}
	}

	slices.SortFunc(out, func(a, b deviceView) int {
		return cmp.Or(cmp.Compare(len(a.id), len(b.id)), strings.Compare(a.id, b.id))
	})

	return out
}

func saasDeviceView(c *testcapture.Capture, d saasDevice, at time.Time) deviceView {
	expiry := "disabled"

	var ips []netip.Addr

	for _, s := range d.Addresses {
		addr, err := netip.ParseAddr(s)
		if err == nil {
			ips = append(ips, addr)
		}
	}

	exp, err := time.Parse(time.RFC3339, d.Expires)

	deadline := "none"
	if err == nil && !exp.IsZero() {
		deadline = "set"
	}

	if err == nil && !d.KeyExpiryDisabled {
		expiry = "future"
		if exp.Before(at) {
			expiry = "past"
		}
	}

	return deviceView{
		id:        d.ID,
		nodeID:    c.NodeIDs[deviceLabelAlias(d.ID)],
		tagged:    len(d.Tags) > 0,
		owner:     saasOwner(d),
		user:      saasDeviceUser(d.User),
		expiry:    expiry,
		expires:   d.Expires,
		deadline:  deadline,
		switchOff: d.KeyExpiryDisabled,
		ephemeral: d.IsEphemeral,
		nodeKey:   d.NodeKey,
		addrs:     sortedStrings(d.Addresses),
		ips:       ips,
		name:      firstLabel(d.Name),
		announced: sortedStrings(d.AdvertisedRoutes),
		routes:    sortedStrings(d.EnabledRoutes),
		approved:  d.Authorized,
	}
}

// saasDeviceUser names a SaaS device's user as [stepReplay.hsViews] names a
// creator, so a user the capture does not map is not read as none.
func saasDeviceUser(email string) string {
	if email == "" {
		return "none"
	}

	if name, ok := captureUserNames[email]; ok {
		return "user " + name
	}

	return "unmapped " + email
}

// deviceLabelAlias turns "{device:x#2}" into "x#2".
func deviceLabelAlias(label string) string {
	return strings.TrimSuffix(strings.TrimPrefix(label, "{device:"), "}")
}

// hsViews returns the nodes on alias's machine in join order.
func (r *stepReplay) hsViews(alias string) []deviceView {
	nodes := r.machineNodes(alias)
	out := make([]deviceView, 0, len(nodes))

	for _, nv := range nodes {
		v := deviceView{
			id:        nv.StringID(),
			nodeID:    nv.ID().NodeID(),
			tagged:    nv.IsTagged(),
			expiry:    "disabled",
			deadline:  "none",
			switchOff: nv.KeyExpiryDisabled(),
			ephemeral: nv.IsEphemeral(),
			nodeKey:   nv.NodeKey().String(),
			addrs:     sortedStrings(nv.IPsAsString()),
			ips:       nv.IPs(),
			name:      nv.GivenName(),
			announced: sortedStrings(
				util.PrefixesToString(nv.AnnouncedRoutes().AsSlice()),
			),
			routes: sortedStrings(
				util.PrefixesToString(nv.ApprovedRoutes().AsSlice()),
			),
			approved: nv.Approved(),
		}

		v.user = "none"
		if id, ok := nv.CreatedByUserID().GetOk(); ok {
			v.user = fmt.Sprintf("unmapped %d", id)

			for name, u := range r.users {
				if u.ID == id {
					v.user = "user " + name
				}
			}
		}

		if v.tagged {
			v.owner = "tags " + sortedStrings(nv.Tags().AsSlice())
		} else {
			v.owner = "user " + nv.User().Name()
		}

		if exp, ok := nv.Expiry().GetOk(); ok && !exp.IsZero() {
			v.deadline = "set"
		}

		if exp, ok := nv.KeyExpiry(); ok && !exp.IsZero() {
			v.expires = exp.String()

			v.expiry = "future"
			if exp.Before(time.Now()) {
				v.expiry = "past"
			}
		}

		out = append(out, v)
	}

	return out
}

func renderDevices(views []deviceView, first deviceView) string {
	kept := slices.ContainsFunc(views, func(v deviceView) bool {
		return v.id == first.id && v.addrs == first.addrs
	})

	return fmt.Sprintf("devices %d, first kept %t", len(views), kept)
}

// renderKeptAddresses gives whether each device kept its addresses, and which of
// a new one's addresses and node key are those of last, the machine's oldest
// device before the step, deleted or not.
func renderKeptAddresses(
	views []deviceView,
	prev map[string]deviceView,
	last deviceView,
) string {
	from := func(reused bool) string {
		if reused {
			return "reused"
		}

		return "fresh"
	}

	address := func(v deviceView, is4 bool) string {
		i := slices.IndexFunc(
			v.ips,
			func(addr netip.Addr) bool { return addr.Is4() == is4 },
		)
		if i < 0 {
			return "absent"
		}

		return from(slices.Contains(last.ips, v.ips[i]))
	}

	return renderEach(views, func(v deviceView) string {
		p, had := prev[v.id]

		switch {
		case had && p.addrs == v.addrs:
			return "kept"
		case had:
			return "changed"
		default:
			return fmt.Sprintf(
				"new: IPv4 %s, IPv6 %s, node key %s",
				address(v, true),
				address(v, false),
				from(v.nodeKey == last.nodeKey),
			)
		}
	})
}

func renderOwners(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.owner })
}

// renderUsers gives each device's user: headscale's createdBy stands for
// SaaS's device user.
func renderUsers(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.user })
}

func renderNodeKeys(views []deviceView, prev map[string]deviceView) string {
	return renderEach(views, func(v deviceView) string {
		p, ok := prev[v.id]

		switch {
		case !ok:
			return "new"
		case p.nodeKey == v.nodeKey:
			return "kept"
		default:
			return "rotated"
		}
	})
}

// renderExpiry gives each device's expiry class; a future expiry also says
// whether the step moved it.
func renderExpiry(views []deviceView, prev map[string]deviceView) string {
	return renderEach(views, func(v deviceView) string {
		p, ok := prev[v.id]
		if v.expiry != "future" || !ok || p.expiry != "future" {
			return v.expiry
		}

		if p.expires == v.expires {
			return "future, unchanged"
		}

		return "future, renewed"
	})
}

// renderDeadlines gives whether each device keeps an expiry time, which
// Tailscale reports apart from the key expiry switch.
func renderDeadlines(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.deadline })
}

// renderSwitches gives each device's key expiry switch as sent, whether or
// not it keeps a time.
func renderSwitches(views []deviceView) string {
	return renderEach(views, func(v deviceView) string {
		if v.switchOff {
			return "off"
		}

		return "on"
	})
}

func renderNames(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.name })
}

func renderApproved(views []deviceView) string {
	return renderEach(
		views,
		func(v deviceView) string { return strconv.FormatBool(v.approved) },
	)
}

func renderRoutes(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.routes })
}

func renderAnnounced(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.announced })
}

// renderServed gives the routes an observer is sent for each device.
func renderServed(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(
		views,
		func(v deviceView) string { return servedRoutes(peerByID(nm, v.nodeID)) },
	)
}

// renderSelf gives what a client was told of itself: a device that waits for
// approval sees no peers.
func renderSelf(
	nm *netmap.NetworkMap,
	label func(tailcfg.NodeView) string,
) string {
	if nm == nil || !nm.SelfNode.Valid() {
		return "no self"
	}

	return fmt.Sprintf(
		"%s, approved %t, sees peers %t",
		label(nm.SelfNode),
		nm.SelfNode.MachineAuthorized(),
		len(nm.Peers) > 0,
	)
}

func renderEphemeral(views []deviceView) string {
	return renderEach(
		views,
		func(v deviceView) string { return strconv.FormatBool(v.ephemeral) },
	)
}

// renderPeers gives how an observer sees each device: absent, expired or
// valid, and whether headscale sent it a node key the device has no more. A
// SaaS device's key is a label, which a map does not hold.
func renderPeers(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(views, func(v deviceView) string {
		p, missing := peerByID(nm, v.nodeID)

		switch {
		case missing != "":
			return missing
		case strings.HasPrefix(v.nodeKey, "nodekey:") && p.Key().String() != v.nodeKey:
			return "old node key"
		case p.Expired():
			return "expired"
		default:
			return "valid"
		}
	})
}

func renderEach(views []deviceView, f func(deviceView) string) string {
	out := make([]string, len(views))
	for i, v := range views {
		out[i] = f(v)
	}

	return strings.Join(out, "; ")
}

// peerKeyState reports whether the observer's peer entry for a node holds
// the node key the node itself uses.
func peerKeyState(observer, self *netmap.NetworkMap) string {
	if self == nil || !self.SelfNode.Valid() {
		return "no self"
	}

	p, missing := peerByID(observer, self.SelfNode.ID())
	if missing != "" {
		return missing
	}

	if p.Key() == self.SelfNode.Key() {
		return "current"
	}

	return "stale"
}

func peerDisco(nm *netmap.NetworkMap, id tailcfg.NodeID) string {
	p, missing := peerByID(nm, id)
	if missing != "" {
		return missing
	}

	return p.DiscoKey().String()
}

func discoChange(before, after string) string {
	switch {
	case strings.HasPrefix(after, "discokey:") && before == after:
		return "kept"
	case strings.HasPrefix(after, "discokey:") && strings.HasPrefix(before, "discokey:"):
		return "rotated"
	default:
		return before + " -> " + after
	}
}

// keyChecks compares each key SaaS read back in the step: valid, invalid
// (spent, revoked or expired) or absent.
func (r *stepReplay) keyChecks(step testcapture.Step) []stepCheck {
	var checks []stepCheck

	for _, a := range step.Actions {
		label, ok := strings.CutPrefix(a.Path, "/tailnet/-/keys/{key:")
		if a.Kind != "api" || a.Method != http.MethodGet || !ok {
			continue
		}

		// A member may read no keys, so his refused read says nothing about
		// the key.
		if a.Status != http.StatusOK && a.Principal != "admin" {
			continue
		}

		label = strings.TrimSuffix(label, "}")

		want := "absent"

		if a.Status == http.StatusOK {
			var k struct {
				Invalid bool `json:"invalid"`
			}

			want = "valid"
			if json.Unmarshal(a.Response, &k) == nil && k.Invalid {
				want = "invalid"
			}
		}

		checks = append(checks, stepCheck{"key:" + label, want, func() string {
			pak, err := r.srv.State().GetPreAuthKeyByID(r.keyIDs[label])

			switch {
			case err != nil:
				return "absent"
			case pak.Validate() != nil:
				return "invalid"
			default:
				return "valid"
			}
		}})
	}

	return checks
}

// filterChecks compares each captured observer's packet filter, as source
// devices, ports and the observer's address family per rule. Addresses of
// deleted devices, which Tailscale keeps in its filters until something else
// changes, are left out.
func (r *stepReplay) filterChecks(
	t *testing.T,
	step testcapture.Step,
	devices []saasDevice,
	deleted []deviceView,
) []stepCheck {
	t.Helper()

	saasNames := map[netip.Addr]string{}

	for _, d := range devices {
		for _, s := range d.Addresses {
			addr, err := netip.ParseAddr(s)
			if err == nil {
				saasNames[addr] = deviceLabelAlias(d.ID)
			}
		}
	}

	stale := func(p netip.Prefix) bool {
		return p.IsSingleIP() && saasNames[p.Addr()] == "" &&
			slices.ContainsFunc(deleted, func(v deviceView) bool {
				return slices.Contains(v.ips, p.Addr())
			})
	}

	var checks []stepCheck

	for _, obs := range reauthObservers {
		view, ok := step.Captures[obs]
		if !ok {
			continue
		}

		var want []string

		for _, rule := range view.PacketFilterRules {
			var srcs []netip.Prefix

			for _, s := range rule.SrcIPs {
				pfxs, err := parseDstPrefixes(s)
				require.NoError(t, err, "%s: %s filter source", step.Name, obs)

				srcs = append(srcs, pfxs...)
			}

			srcs = slices.DeleteFunc(srcs, stale)
			if len(srcs) == 0 {
				continue
			}

			for _, dp := range rule.DstPorts {
				dsts, err := parseDstPrefixes(dp.IP)
				require.NoError(t, err, "%s: %s filter destination", step.Name, obs)

				for _, dst := range dsts {
					want = append(
						want,
						familyLines(srcs, saasNames, dst, dp.Ports, view.Netmap)...,
					)
				}
			}
		}

		checks = append(
			checks,
			stepCheck{obs + "/filter", filterLines(want), func() string {
				nm := r.clients[obs].Netmap()
				if nm == nil {
					return "no netmap"
				}

				names := r.addrNames()

				var got []string

				for _, m := range nm.PacketFilter {
					for _, d := range m.Dsts {
						got = append(
							got,
							familyLines(
								m.Srcs,
								names,
								d.Net,
								tailcfg.PortRange(d.Ports),
								nm,
							)...,
						)
					}
				}

				return filterLines(got)
			}},
		)
	}

	return checks
}

// familyLines renders one rule for one destination, of the sources that can
// reach it: those of its address family. Without any it is no line.
func familyLines(
	srcs []netip.Prefix,
	names map[netip.Addr]string,
	dst netip.Prefix,
	ports tailcfg.PortRange,
	nm *netmap.NetworkMap,
) []string {
	srcs = slices.DeleteFunc(slices.Clone(srcs), func(p netip.Prefix) bool {
		return p.Addr().Is4() != dst.Addr().Is4()
	})
	if len(srcs) == 0 {
		return nil
	}

	return []string{
		filterLine(srcs, names, ports.First, ports.Last) + " on " + family(dst, nm),
	}
}

// family names a filter destination that covers the client's own address by
// that address's family, and any other as it is.
func family(dst netip.Prefix, nm *netmap.NetworkMap) string {
	for _, self := range nm.SelfNode.Addresses().All() {
		switch {
		case !dst.Contains(self.Addr()):
		case self.Addr().Is4():
			return "IPv4"
		default:
			return "IPv6"
		}
	}

	return dst.String()
}

// filterLine renders one rule as "sources => first-last".
func filterLine(
	srcs []netip.Prefix,
	names map[netip.Addr]string,
	first, last uint16,
) string {
	set := map[string]bool{}

	// Headscale merges adjacent addresses into prefixes, so a Tailscale
	// prefix stands for every device inside it.
	for _, p := range srcs {
		matched := false

		if p.Bits() == 0 {
			set["*"], matched = true, true
		} else if prefixInTailscaleRange(p) {
			for addr, name := range names {
				if p.Contains(addr) {
					set[name], matched = true, true
				}
			}
		}

		if !matched {
			set[p.String()] = true
		}
	}

	return fmt.Sprintf(
		"%s => %d-%d",
		strings.Join(slices.Sorted(maps.Keys(set)), ","),
		first,
		last,
	)
}

func filterLines(lines []string) string {
	slices.Sort(lines)

	return strings.Join(slices.Compact(lines), "\n")
}

// hsLabel names a node alias's machine made as SaaS's devices are labeled: by
// the alias, with "#2" onward for later nodes. [stepReplay.remember] comes
// first.
func (r *stepReplay) hsLabel(alias string, id tailcfg.NodeID) string {
	i := slices.Index(r.made[alias], strconv.FormatInt(int64(id), 10))
	if i > 0 {
		return fmt.Sprintf("%s#%d", alias, i+1)
	}

	return alias
}

// addrNames names each headscale node by [stepReplay.hsLabel].
func (r *stepReplay) addrNames() map[netip.Addr]string {
	out := map[netip.Addr]string{}

	for alias := range r.clients {
		r.remember(alias)

		for _, v := range r.hsViews(alias) {
			name := r.hsLabel(alias, v.nodeID)

			for _, addr := range v.ips {
				out[addr] = name
			}
		}
	}

	return out
}

// authKeyRefusalRows are fresh machines logging in with a key whose state
// the capture shows: spent, revoked by a delete, expired, and a valid
// control row.
var authKeyRefusalRows = []struct {
	id, step, node string
}{
	{"reauth", "late-pak-spent-key", "late-pak"},
	{"reauth", "t-valid-join", "t-valid"},
	{"ephemeral-lifecycle", "late-revoked", "late"},
	{"ephemeral-lifecycle", "late-expired", "late-exp"},
}

// refusalCheck reports whether a check name belongs to
// [TestAuthKeyRefusalCompat].
func refusalCheck(check string) bool {
	switch strings.TrimPrefix(check, "legacy-") {
	case "refused", "nodes", "text":
		return true
	}

	return false
}

// TestAuthKeyRefusalCompat replays a fresh machine's login with a key in
// the state SaaS shows, and checks that it is refused or accepted as on
// SaaS and that a refusal leaves no node. Each row runs again with the key
// stored under a legacy hash, the path that verifies it on a slower route.
func TestAuthKeyRefusalCompat(t *testing.T) {
	t.Parallel()

	for _, row := range authKeyRefusalRows {
		for _, legacy := range []bool{false, true} {
			name := row.id + "/" + row.step
			if legacy {
				name += "/legacy_hash"
			}

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				runAuthKeyRefusalCompat(t, row.id, row.step, row.node, legacy)
			})
		}
	}

	t.Run("entries", func(t *testing.T) {
		for k := range reauthSkipReasons {
			check := k[strings.LastIndex(k, "/")+1:]
			if !refusalCheck(check) {
				continue
			}

			named := slices.ContainsFunc(
				authKeyRefusalRows,
				func(row struct{ id, step, node string }) bool {
					return strings.HasPrefix(k, row.id+"/"+row.step+"/"+row.node+"/")
				},
			)
			if !named {
				t.Errorf("skip entry %q names no check", k)
			}
		}
	})
}

func runAuthKeyRefusalCompat(t *testing.T, id, stepName, node string, legacy bool) {
	t.Helper()

	c := readStepCapture(t, id)
	r := newStepReplay(t, c)
	// Statuses are compared by the capture's own test; here a difference
	// must not stop the replay.
	r.readAPI = true

	i := slices.IndexFunc(
		c.Steps,
		func(s testcapture.Step) bool { return s.Name == stepName },
	)
	require.GreaterOrEqual(t, i, 0, "%s: no step %s", id, stepName)

	for _, step := range c.Steps[:i] {
		r.apply(t, step)
	}

	step := c.Steps[i]

	j := slices.IndexFunc(
		step.Actions,
		func(a testcapture.Action) bool { return a.Kind == "join" && a.Node == node },
	)
	require.GreaterOrEqual(t, j, 0, "%s: %s does not join", stepName, node)

	// Keys minted in the step exist only once their action ran.
	var refused map[string]error

	if legacy {
		label := step.Actions[j].Key
		head, tail := step, step
		head.Actions, tail.Actions = step.Actions[:j], step.Actions[j:]
		r.apply(t, head)
		r.storeLegacyHash(t, label)
		refused = r.apply(t, tail)

		// Verifying a legacy hash upgrades it, so the login took that path.
		var hash string
		require.NoError(t, r.srv.State().DB().DB.Raw(
			"SELECT hash FROM credentials WHERE id = ?",
			r.keyIDs[label],
		).Scan(&hash).Error)
		require.True(
			t,
			strings.HasPrefix(hash, "$sha256$"),
			"the login verified the legacy hash",
		)
	} else {
		refused = r.apply(t, step)
	}

	devices, _, ok := stepDeviceRead(step)
	require.True(t, ok, "%s: no device list", stepName)

	saas := registerOutcome(step.Register[node])
	saasErr := ""

	for _, a := range step.Register[node] {
		if a.Err != "" && !strings.Contains(a.Err, "context canceled") {
			saasErr = a.Err

			break
		}
	}

	prefix := ""
	if legacy {
		prefix = "legacy-"
	}

	checks := make([]stepCheck, 0, 3)
	checks = append(
		checks,
		stepCheck{
			node + "/" + prefix + "refused",
			strconv.FormatBool(strings.HasSuffix(saas, "refused")),
			func() string {
				return strconv.FormatBool(refused[node] != nil)
			},
		},
		stepCheck{
			node + "/" + prefix + "nodes",
			strconv.Itoa(len(saasDeviceViews(c, devices, node, step.At))),
			func() string {
				return strconv.Itoa(len(r.machineNodes(node)))
			},
		},
	)

	checks = append(
		checks,
		stepCheck{node + "/" + prefix + "text", saasErr, func() string {
			if refused[node] == nil {
				return ""
			}

			// The client wraps the server's message in its own context.
			msg := refused[node].Error()
			if i := strings.LastIndex(msg, ": "); i >= 0 {
				msg = msg[i+2:]
			}

			return msg
		}},
	)

	holdChecks(t, reauthSkipReasons, id+"/"+stepName+"/", checks, map[string]bool{})
}

// storeLegacyHash rewrites a key's stored secret as a legacy bcrypt hash,
// as keys created before the SHA-256 format hold it.
func (r *stepReplay) storeLegacyHash(t *testing.T, label string) {
	t.Helper()

	full, ok := r.keys[label]
	require.True(t, ok, "no key %s", label)

	secret := full[strings.LastIndex(full, "-")+1:]

	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	require.NoError(t, err)

	require.NoError(t, r.srv.State().DB().DB.Exec(
		"UPDATE credentials SET hash = ? WHERE id = ?",
		hash,
		r.keyIDs[label],
	).Error)
}
