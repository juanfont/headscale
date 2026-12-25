// This file replays re-authentication captures from Tailscale SaaS.
//
// Test data source: testdata/steps/{owner-routes,reauth,reauth-foreign,
// reauth-owner,identity,reauth-user,tag-owner-chain,tag-member,tag-tagged,reauth-wake,
// reauth-wake-tsnet,reauth-wake-tags,tag-gone,tag-claim}.hujson, loaded by
// name.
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
	"tailscale.com/wgengine/filter"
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

	"node-key-gone/kg-none-restart/kg-none/key-refused":  keyGone,
	"node-key-gone/kg-none-restart/kg-none/peer-key-obs": keyGone,
	"node-key-gone/kg-none-restart/kg-none/disco-obs":    keyGone,

	"node-key-gone/kg-none-force/kg-none/peer-key-obs": keyGone,

	"node-expired/ex-tagged-force/ex-tagged/expires": expiryTimeKept,

	"node-routes-retag/rr-user-at-once/rr-user/routes": routesKept,

	"node-routes-retag/rr-user-late-tags/rr-user-late/routes": routesKept,

	"node-routes-retag/rr-tag-at-once/rr-tag/routes": routesKept,

	"node-routes-retag/rr-tag-late-tags/rr-tag-late/routes": routesKept,

	"node-routes-retag/rr-known-login/rr-known/routes": routesKept,

	"node-routes-retag/rr-twice/rr-twice/routes": routesKept,

	"node-approval/ap-first-third/ap-first/devices":       profileTagged,
	"node-approval/ap-first-third/ap-first/owner":         profileTagged,
	"node-approval/ap-first-third/ap-first/created-by":    profileTagged,
	"node-approval/ap-first-third/ap-first/node-key":      profileTagged,
	"node-approval/ap-first-third/ap-first/expiry":        profileTagged,
	"node-approval/ap-first-third/ap-first/expires":       profileTagged,
	"node-approval/ap-first-third/ap-first/expiry-switch": profileTagged,
	"node-approval/ap-first-third/ap-first/ephemeral":     profileTagged,
	"node-approval/ap-first-third/ap-first/name":          profileTagged,
	"node-approval/ap-first-third/ap-first/approved":      profileTagged,
	"node-approval/ap-first-third/ap-first/routes":        profileTagged,
	"node-approval/ap-first-third/ap-first/peer-obs":      profileTagged,

	"node-one-key/ok-users-second/ok-users/devices":                    secondNode,
	"node-one-key/ok-users-second/ok-users/owner":                      secondNode,
	"node-one-key/ok-users-second/ok-users/created-by":                 secondNode,
	"node-one-key/ok-users-second/ok-users/node-key":                   secondNode,
	"node-one-key/ok-users-second/ok-users/expiry":                     secondNode,
	"node-one-key/ok-users-second/ok-users/expires":                    secondNode,
	"node-one-key/ok-users-second/ok-users/expiry-switch":              secondNode,
	"node-one-key/ok-users-second/ok-users/ephemeral":                  secondNode,
	"node-one-key/ok-users-second/ok-users/name":                       secondNode,
	"node-one-key/ok-users-second/ok-users/approved":                   secondNode,
	"node-one-key/ok-users-second/ok-users/routes":                     secondNode,
	"node-one-key/ok-users-second/ok-users/peer-obs":                   secondNode,
	"node-one-key/ok-users-second/obs/filter":                          secondNode,
	"node-one-key/ok-users-first/ok-users/devices":                     secondNode,
	"node-one-key/ok-users-first/ok-users/owner":                       secondNode,
	"node-one-key/ok-users-first/ok-users/created-by":                  secondNode,
	"node-one-key/ok-users-first/ok-users/node-key":                    secondNode,
	"node-one-key/ok-users-first/ok-users/expiry":                      secondNode,
	"node-one-key/ok-users-first/ok-users/expires":                     secondNode,
	"node-one-key/ok-users-first/ok-users/expiry-switch":               secondNode,
	"node-one-key/ok-users-first/ok-users/ephemeral":                   secondNode,
	"node-one-key/ok-users-first/ok-users/name":                        secondNode,
	"node-one-key/ok-users-first/ok-users/approved":                    secondNode,
	"node-one-key/ok-users-first/ok-users/routes":                      secondNode,
	"node-one-key/ok-users-first/ok-users/peer-obs":                    secondNode,
	"node-one-key/ok-users-first/obs/filter":                           secondNode,
	"node-one-key/ok-users-restart/ok-users/devices":                   secondNode,
	"node-one-key/ok-users-restart/ok-users/owner":                     secondNode,
	"node-one-key/ok-users-restart/ok-users/created-by":                secondNode,
	"node-one-key/ok-users-restart/ok-users/node-key":                  secondNode,
	"node-one-key/ok-users-restart/ok-users/expiry":                    secondNode,
	"node-one-key/ok-users-restart/ok-users/expires":                   secondNode,
	"node-one-key/ok-users-restart/ok-users/expiry-switch":             secondNode,
	"node-one-key/ok-users-restart/ok-users/ephemeral":                 secondNode,
	"node-one-key/ok-users-restart/ok-users/name":                      secondNode,
	"node-one-key/ok-users-restart/ok-users/approved":                  secondNode,
	"node-one-key/ok-users-restart/ok-users/routes":                    secondNode,
	"node-one-key/ok-users-restart/ok-users/peer-obs":                  secondNode,
	"node-one-key/ok-users-restart/obs/filter":                         secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/devices":          secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/owner":            secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/created-by":       secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/node-key":         secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/expiry":           secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/expires":          secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/expiry-switch":    secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/ephemeral":        secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/name":             secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/approved":         secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/routes":           secondNode,
	"node-one-key/ok-users-back-second/ok-users-back/peer-obs":         secondNode,
	"node-one-key/ok-users-back-second/obs/filter":                     secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/devices":           secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/owner":             secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/created-by":        secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/node-key":          secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/expiry":            secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/expires":           secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/expiry-switch":     secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/ephemeral":         secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/name":              secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/approved":          secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/routes":            secondNode,
	"node-one-key/ok-users-back-first/ok-users-back/peer-obs":          secondNode,
	"node-one-key/ok-users-back-first/obs/filter":                      secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/devices":         secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/owner":           secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/created-by":      secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/node-key":        secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/expiry":          secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/expires":         secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/expiry-switch":   secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/ephemeral":       secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/name":            secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/approved":        secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/routes":          secondNode,
	"node-one-key/ok-users-back-restart/ok-users-back/peer-obs":        secondNode,
	"node-one-key/ok-users-back-restart/obs/filter":                    secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/devices":        secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/owner":          secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/created-by":     secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/node-key":       secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/expiry":         secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/expires":        secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/expiry-switch":  secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/ephemeral":      secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/name":           secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/approved":       secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/routes":         secondNode,
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/peer-obs":       secondNode,
	"node-one-key/ok-users-tsnet-second/obs/filter":                    secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/devices":         secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/owner":           secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/created-by":      secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/node-key":        secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/expiry":          secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/expires":         secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/expiry-switch":   secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/ephemeral":       secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/name":            secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/approved":        secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/routes":          secondNode,
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/peer-obs":        secondNode,
	"node-one-key/ok-users-tsnet-first/obs/filter":                     secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/devices":       secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/owner":         secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/created-by":    secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/node-key":      secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/expiry":        secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/expires":       secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/expiry-switch": secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/ephemeral":     secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/name":          secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/approved":      secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/routes":        secondNode,
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/peer-obs":      secondNode,
	"node-one-key/ok-users-tsnet-restart/obs/filter":                   secondNode,
	"node-one-key/ok-forced-first/ok-forced/node-key":                  secondNode,
	"node-one-key/ok-forced-first/ok-forced/expiry":                    secondNode,
	"node-one-key/ok-forced-first/ok-forced/peer-obs":                  secondNode,
	"node-one-key/ok-forced-second-again/ok-forced/node-key":           secondNode,
	"node-one-key/ok-forced-second-again/ok-forced/expiry":             secondNode,
	"node-one-key/ok-forced-second-again/ok-forced/peer-obs":           secondNode,
	"node-one-key/ok-expired-second/ok-expired/outcome":                secondNode,
	"node-one-key/ok-expired-second/ok-expired/peer-obs":               secondNode,
	"node-one-key/ok-expired-first/ok-expired/outcome":                 secondNode,
	"node-one-key/ok-expired-first/ok-expired/node-key":                secondNode,
	"node-one-key/ok-expired-first/ok-expired/expiry":                  secondNode,
	"node-one-key/ok-expired-first/ok-expired/peer-obs":                secondNode,

	"node-routes-owner/ro-login-prod/ro-login/expires":  expiryTimeKept,
	"node-routes-owner/ro-login-prod/ro-login/routes":   routesKept,
	"node-routes-owner/ro-user-prod/ro-user/routes":     routesKept,
	"node-routes-owner/ro-untag-own/ro-untag/routes":    routesKept,
	"node-routes-owner/ro-back-prod/ro-back/routes":     routesKept,
	"node-routes-owner/ro-back-client/ro-back/routes":   routesKept,
	"node-routes-owner/ro-exit-prod/ro-exit/routes":     routesKept,
	"node-routes-owner/ro-policy-none/ro-login/expires": expiryTimeKept,
	"node-routes-owner/ro-policy-none/ro-login/routes":  routesKept,
	"node-routes-owner/ro-policy-none/ro-untag/routes":  routesKept,
	"node-routes-owner/ro-policy-none/ro-user/routes":   routesKept,
	"node-routes-owner/ro-none-tags/ro-auto/routes":     routesKept,
	"node-routes-owner/ro-policy-back/ro-auto/routes":   routesKept,
	"node-routes-owner/ro-policy-back/ro-login/expires": expiryTimeKept,
	"node-routes-owner/ro-policy-back/ro-login/routes":  routesKept,
	"node-routes-owner/ro-policy-back/ro-untag/routes":  routesKept,
	"node-routes-owner/ro-policy-back/ro-user/routes":   routesKept,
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
	routesKept = "ROUTES_KEPT: SaaS drops the routes that only autoApprovers approved when the device's new tags " +
		"are not approved for them; headscale keeps every approval on an owner change"
	secondNode = "SECOND_NODE: SaaS keeps the device a live node key belongs to, whoever's auth key comes with it, " +
		"and answers an expired node key before it looks at the auth key; headscale makes the key's user a " +
		"second node on the same node key"
	profileTagged = "PROFILE_TAGGED: a tagged key's login on a new profile makes a device of its own on SaaS; " +
		"headscale turns the machine's only user node into the tagged one"
)

// reauthNotCompared lists, by key prefix, checks left out: SaaS's answer
// there is in doubt, so it is no reference, unless a comment says otherwise.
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

	// Under an expired node key SaaS names the expiry first for one device
	// and refuses the unknown auth key first for the other.
	"node-expired-gone/eg-user-login-none/eg-user/outcome",
	"node-expired-gone/eg-tagged-login-none/eg-tagged/outcome",

	// Not SaaS's doubt but headscale's: with two nodes on one node key, see
	// SECOND_NODE, either may be the one it serves.
	"node-one-key/ok-users-second/ok-users/peer-key-obs",
	"node-one-key/ok-users-second/ok-users/disco-obs",
	"node-one-key/ok-users-first/ok-users/peer-key-obs",
	"node-one-key/ok-users-first/ok-users/disco-obs",
	"node-one-key/ok-users-restart/ok-users/peer-key-obs",
	"node-one-key/ok-users-restart/ok-users/disco-obs",
	"node-one-key/ok-users-back-second/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-second/ok-users-back/disco-obs",
	"node-one-key/ok-users-back-first/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-first/ok-users-back/disco-obs",
	"node-one-key/ok-users-back-restart/ok-users-back/peer-key-obs",
	"node-one-key/ok-users-back-restart/ok-users-back/disco-obs",
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-second/ok-users-tsnet/disco-obs",
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-first/ok-users-tsnet/disco-obs",
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/peer-key-obs",
	"node-one-key/ok-users-tsnet-restart/ok-users-tsnet/disco-obs",
	"node-one-key/ok-forced-first/ok-forced/peer-key-obs",
	"node-one-key/ok-forced-first/ok-forced/disco-obs",
	"node-one-key/ok-forced-second-again/ok-forced/peer-key-obs",
	"node-one-key/ok-forced-second-again/ok-forced/disco-obs",
	"node-one-key/ok-expired-second/ok-expired/peer-key-obs",
	"node-one-key/ok-expired-second/ok-expired/disco-obs",
	"node-one-key/ok-expired-first/ok-expired/peer-key-obs",
	"node-one-key/ok-expired-first/ok-expired/disco-obs",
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
// by when they started, so the replay puts the write before the login.
var reauthOverlapped = map[string]bool{
	"kr-0": true, "kr-50": true, "kr-100": true, "kr-200": true, "kr-400": true,
	"rr-race0": true, "rr-race100": true, "rr-race200": true, "rr-race400": true,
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
// and, per step, each observer's filter and each key SaaS read back. With
// viaLogin, a login SaaS accepted from a user's key is replayed as an
// interactive login that user approves, and only its devices and owner, and
// its expiry when SaaS ended tagged, are checked.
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

	for k := range reauthSkipReasons {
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

	// saasFirst and hsFirst hold each cell's first device; saasPrev each
	// SaaS device as last listed.
	saasFirst, hsFirst map[string]deviceView
	saasPrev           map[string]deviceView

	prevCaptures map[string]testcapture.Node
	evaluated    map[string]bool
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
	opts ...servertest.ServerOption,
) *reauthRun {
	t.Helper()

	days := c.Input.Tailnet.Settings.DevicesKeyDurationDays
	require.NotNil(t, days, "%s: no key duration", c.TestID)

	run := &reauthRun{
		c: c,
		r: newStepReplay(
			t,
			c,
			append(opts, servertest.WithNodeExpiry(time.Duration(*days)*24*time.Hour))...,
		),
		viaLogin:  viaLogin,
		loggedOut: map[string]bool{},
		saasFirst: map[string]deviceView{},
		hsFirst:   map[string]deviceView{},
		saasPrev:  map[string]deviceView{},
		evaluated: map[string]bool{},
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

	if reauthOverlapped[step.Name] {
		step.Actions = slices.Clone(step.Actions)
		step.Actions[0], step.Actions[1] = step.Actions[1], step.Actions[0]
	}

	refused := r.apply(t, step)

	// After apply: a step's own mints decide its keys' tags.
	replayed := map[string]bool{}
	for node, a := range logins {
		replayed[node] = loginReplayable(step, a, r.keyTags, run.loggedOut[node])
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

	devices, readAt, ok := stepDeviceRead(step)
	if !ok {
		return
	}

	var checks []stepCheck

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

		// The outcome check stops at the first answer, and a restart in the
		// same step comes before the login's.
		if isLogin && !run.viaLogin && strings.HasPrefix(run.c.TestID, "node-") {
			checks = append(checks, stepCheck{
				cell + "/key-refused",
				strconv.FormatBool(lastRefused(step.Register[login.Node])),
				func() string { return strconv.FormatBool(refused[cell] != nil) },
			})
		}
	}

	if !run.viaLogin {
		checks = append(checks, r.keyChecks(step)...)

		// Tailscale keeps a deleted device's addresses in its peers' filters
		// until something else changes, so there is nothing to hold here.
		switch run.c.TestID {
		case "node-key-gone", "node-name-taken", "node-approval", "node-expired-gone":
		default:
			checks = append(checks, r.filterChecks(t, step, devices)...)
		}
	}

	prefix := run.c.TestID + "/" + step.Name + "/"
	checks = slices.DeleteFunc(checks, func(ch stepCheck) bool {
		return notCompared(reauthNotCompared, prefix+ch.name)
	})

	// Marked here, so a run filtered to other steps does not call these
	// entries stale.
	for _, ch := range checks {
		run.evaluated[prefix+ch.name] = true
	}

	if len(checks) > 0 {
		t.Run(step.Name, func(t *testing.T) {
			holdChecks(t, reauthSkipReasons, prefix, checks, run.evaluated)
		})
	}

	for _, cell := range cells {
		if want := saasDeviceViews(run.c, devices, cell, readAt); len(want) > 0 {
			if _, ok := run.saasFirst[cell]; !ok {
				run.saasFirst[cell] = want[0]
			}
		}

		if got := r.hsViews(cell); len(got) > 0 {
			if _, ok := run.hsFirst[cell]; !ok {
				run.hsFirst[cell] = got[0]
			}
		}
	}

	for _, d := range devices {
		run.saasPrev[d.ID] = saasDeviceView(run.c, d, readAt)
	}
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

	if isLogin {
		check("outcome", registerOutcome(step.Register[login.Node]), func() string {
			return registerOutcome(
				r.clients[cell].RegisterAttempts()[prev.attempts[cell]:],
			)
		})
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

	if strings.HasPrefix(run.c.TestID, "node-") {
		check("name", renderNames(want), func() string { return renderNames(got()) })
		check(
			"approved",
			renderApproved(want),
			func() string { return renderApproved(got()) },
		)
		check("routes", renderRoutes(want), func() string { return renderRoutes(got()) })
	}

	self := step.Captures[cell]
	restarted := slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
		return a.Kind == "restart" && a.Node == cell
	})

	for _, obs := range reauthObservers {
		view, captured := step.Captures[obs]
		if !captured || obs == cell {
			continue
		}

		check("peer-"+obs, renderPeers(want, view.Netmap), func() string {
			return renderPeers(got(), r.clients[obs].Netmap())
		})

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
		case "cli", "logout":
			add(a.Node)
		case "api":
			if strings.HasPrefix(a.Path, "/device/") {
				label := strings.TrimPrefix(a.Path, "/device/{device:")
				alias := label[:strings.IndexAny(label, "#}")]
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
// then "accepted", "refused" or "auth-url". Errors of a login the client
// cancelled to start another are skipped.
func registerOutcome(attempts []testcapture.RegisterAttempt) string {
	var out []string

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
		}
	}

	return strings.Join(append(out, "unanswered"), ", ")
}

// lastRefused reports whether the server's last answer refused the login.
// tailscaled goes on trying after a refusal, so what follows may hold no answer.
func lastRefused(attempts []testcapture.RegisterAttempt) bool {
	refused := false

	for _, a := range attempts {
		switch {
		case strings.Contains(a.Err, "context canceled"):
		case a.Err != "":
			refused = true
		case a.MachineAuthorized != nil && *a.MachineAuthorized:
			refused = false
		}
	}

	return refused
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
		name:      strings.SplitN(d.Name, ".", 2)[0],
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

func renderEphemeral(views []deviceView) string {
	return renderEach(
		views,
		func(v deviceView) string { return strconv.FormatBool(v.ephemeral) },
	)
}

// renderPeers gives how an observer sees each device: absent, expired or
// valid.
func renderPeers(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(views, func(v deviceView) string {
		p, missing := peerByID(nm, v.nodeID)

		switch {
		case missing != "":
			return missing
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
// devices and ports per rule. The observer is every rule's destination, so
// destinations are left out.
func (r *stepReplay) filterChecks(
	t *testing.T,
	step testcapture.Step,
	devices []saasDevice,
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

			for _, dp := range rule.DstPorts {
				want = append(
					want,
					filterLine(srcs, saasNames, dp.Ports.First, dp.Ports.Last),
				)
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
					got = append(got, matchLines(m, names)...)
				}

				return filterLines(got)
			}},
		)
	}

	return checks
}

func matchLines(m filter.Match, names map[netip.Addr]string) []string {
	out := make([]string, 0, len(m.Dsts))
	for _, d := range m.Dsts {
		out = append(out, filterLine(m.Srcs, names, d.Ports.First, d.Ports.Last))
	}

	return out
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

// addrNames names each headscale node by its machine's alias, with "#2"
// onward for later nodes on one machine, as SaaS labels devices.
func (r *stepReplay) addrNames() map[netip.Addr]string {
	out := map[netip.Addr]string{}

	for alias := range r.clients {
		for i, v := range r.hsViews(alias) {
			name := alias
			if i > 0 {
				name = fmt.Sprintf("%s#%d", alias, i+1)
			}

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
