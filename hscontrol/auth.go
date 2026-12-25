package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type AuthProvider interface {
	RegisterHandler(w http.ResponseWriter, r *http.Request)
	AuthHandler(w http.ResponseWriter, r *http.Request)
	RegisterURL(authID types.AuthID) string
	AuthURL(authID types.AuthID) string
}

func authAdmissionError(err error) HTTPError {
	switch {
	case errors.Is(err, types.ErrRegistrationPayloadTooLarge):
		return NewHTTPError(http.StatusRequestEntityTooLarge, err.Error(), err)
	case errors.Is(err, state.ErrAuthCacheFull), errors.Is(err, state.ErrAuthCacheClosed):
		return NewHTTPError(
			http.StatusServiceUnavailable,
			"cannot start authentication; retry later",
			err,
		)
	default:
		return NewHTTPError(
			http.StatusInternalServerError,
			"cannot start authentication",
			err,
		)
	}
}

// machineKeyMismatch fails closed when a node looked up by NodeKey was started
// in a Noise session with a different machine key. Without this anyone holding a
// target's NodeKey could open a session with a throwaway machine key and act on
// the owner's node. Returns a 401 [HTTPError] on mismatch, nil otherwise.
func machineKeyMismatch(node types.NodeView, machineKey key.MachinePublic) error {
	if node.MachineKey() != machineKey {
		return NewHTTPError(
			http.StatusUnauthorized,
			"node exists with a different machine key",
			nil,
		)
	}

	return nil
}

func (h *Headscale) handleRegister(
	ctx context.Context,
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (*tailcfg.RegisterResponse, error) {
	// A client without a key is a refresh only if its node exists, else
	// a new login; register names the kind on the path it takes.
	kind := "interactive"
	resp, err := h.register(ctx, req, machineKey, &kind)
	registerRequests.WithLabelValues(kind, registerResult(kind, resp, err)).Inc()

	return resp, err
}

func (h *Headscale) register(
	ctx context.Context,
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
	kind *string,
) (*tailcfg.RegisterResponse, error) {
	// Every path below may store the client's expiry and send it to peers.
	expiry, err := types.ValidateExpiry(req.Expiry)
	if err != nil {
		return nil, NewHTTPError(http.StatusBadRequest, err.Error(), err)
	}

	req.Expiry = expiry

	// Clients send the key as it was typed or pasted, and show no error
	// when it is refused.
	if req.Auth != nil {
		req.Auth.AuthKey = strings.TrimSpace(req.Auth.AuthKey)
	}

	// Check for logout/expiry FIRST, before checking auth key.
	// Tailscale clients may send logout requests with BOTH a past expiry AND an auth key.
	// A past expiry takes precedence - it's a logout regardless of other fields.
	if !req.Expiry.IsZero() && req.Expiry.Before(time.Now()) {
		*kind = "logout"

		log.Debug().
			Str("node.key", req.NodeKey.ShortString()).
			Time("expiry", req.Expiry).
			Bool("has_auth", req.Auth != nil).
			Msg("Detected logout attempt with past expiry")

		// This is a logout attempt (expiry in the past)
		if node, ok := h.state.GetNodeByNodeKey(req.NodeKey); ok {
			log.Debug().
				EmbedObject(node).
				Bool("is_ephemeral", node.IsEphemeral()).
				Bool("has_authkey", node.AuthKey().Valid()).
				Msg("Found existing node for logout, calling handleLogout")

			resp, err := h.handleLogout(node, req, machineKey)
			if err != nil {
				return nil, fmt.Errorf("handling logout: %w", err)
			}

			if resp != nil {
				return resp, nil
			}
		} else {
			log.Warn().
				Str("node.key", req.NodeKey.ShortString()).
				Msg("Logout attempt but node not found in NodeStore")

			// A client sends its auth key with a logout. Going on would spend
			// it to register the device an admin just deleted.
			return &tailcfg.RegisterResponse{NodeKeyExpired: true}, nil
		}
	}

	// If the register request does not contain a Auth struct, it means we are logging
	// out an existing node (legacy logout path for clients that send Auth=nil).
	if req.Auth == nil {
		// If the register request present a NodeKey that is currently in use, we will
		// check if the node needs to be sent to re-auth, or if the node is logging out.
		// We do not look up nodes by [key.MachinePublic] as it might belong to multiple
		// nodes, separated by users and this path is handling expiring/logout paths.
		if node, ok := h.state.GetNodeByNodeKey(req.NodeKey); ok {
			*kind = "refresh"

			// Refuse to act on a node looked up purely by NodeKey unless
			// the Noise session's machine key matches the cached node.
			// Without this check anyone holding a target's NodeKey could
			// open a Noise session with a throwaway machine key and read
			// the owner's User/Login back through [nodeToRegisterResponse].
			// [Headscale.handleLogout] enforces the same check on its own path.
			err := machineKeyMismatch(node, machineKey)
			if err != nil {
				return nil, err
			}

			// When tailscaled restarts, it sends [tailcfg.RegisterRequest] with Auth=nil and Expiry=zero.
			// Return the current node state without modification.
			if req.Expiry.IsZero() && !node.IsExpired() {
				return nodeToRegisterResponse(node), nil
			}

			resp, err := h.handleLogout(node, req, machineKey)
			if err != nil {
				return nil, fmt.Errorf("handling existing node: %w", err)
			}

			// If resp is not nil, we have a response to return to the node.
			// If resp is nil, we should proceed and see if the node is trying to re-auth.
			if resp != nil {
				return resp, nil
			}
		} else {
			// If the register request is not attempting to register a node, and
			// we cannot match it with an existing node, we consider that unexpected
			// as only register nodes should attempt to log out.
			log.Debug().
				Str("node.key", req.NodeKey.ShortString()).
				Str("machine.key", machineKey.ShortString()).
				Bool("unexpected", true).
				Msg("received register request with no auth, and no existing node")
		}
	}

	// If the [tailcfg.RegisterRequest] has a Followup URL, it means that the
	// node has already started the registration process and we should wait for
	// it to finish the original registration.
	if req.Followup != "" {
		*kind = "followup"

		return h.waitForFollowup(
			ctx,
			req.Followup,
			registrationDataFromRequest(req, machineKey),
		)
	}

	// Pre authenticated keys are handled slightly different than interactive
	// logins as they can be done fully sync and we can respond to the node with
	// the result as it is waiting.
	if isAuthKey(req) {
		*kind = "authkey"

		resp, err := h.handleRegisterWithAuthKey(req, machineKey)
		if err != nil {
			// Preserve HTTPError types so they can be handled properly by the HTTP layer
			if httpErr, ok := errors.AsType[HTTPError](err); ok {
				return nil, httpErr
			}

			return nil, fmt.Errorf("handling register with auth key: %w", err)
		}

		return resp, nil
	}

	resp, err := h.handleRegisterInteractive(req, machineKey)
	if err != nil {
		return nil, fmt.Errorf("handling register interactive: %w", err)
	}

	return resp, nil
}

// registerKinds are the kinds of register request: a logout, a key
// refresh of a known node, the wait for a login in the browser to finish,
// an auth key, or the start of an interactive login (ok: a login URL was
// handed out).
var registerKinds = []string{"logout", "refresh", "followup", "authkey", "interactive"}

// registerResults: "ok", "refused" for an answer the client caused (a 4xx
// or a refusal in the response, such as a rejected or unfinished login), or
// "error" for a failure of headscale.
var registerResults = []string{"ok", "refused", "error"}

func registerResult(kind string, resp *tailcfg.RegisterResponse, err error) string {
	if err == nil {
		// A follow-up answered with a login URL did not finish: it starts over.
		restarted := kind == "followup" && resp != nil && resp.AuthURL != ""
		// Expiry is what a logout asks for; else the node has to log in again.
		expired := kind != "logout" && resp != nil && resp.NodeKeyExpired
		if restarted || expired || resp != nil && resp.Error != "" {
			return "refused"
		}

		return "ok"
	}

	httpErr, ok := errors.AsType[HTTPError](err)
	if ok && httpErr.Code != 0 && httpErr.Code < http.StatusInternalServerError {
		return "refused"
	}

	return "error"
}

// handleLogout checks if the [tailcfg.RegisterRequest] is a
// logout attempt from a node. If the node is not attempting to.
func (h *Headscale) handleLogout(
	node types.NodeView,
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (*tailcfg.RegisterResponse, error) {
	// Fail closed if it looks like this is an attempt to modify a node where
	// the node key and the machine key the noise session was started with does
	// not align.
	err := machineKeyMismatch(node, machineKey)
	if err != nil {
		return nil, err
	}

	// Note: We do NOT return early if req.Auth is set, because Tailscale clients
	// may send logout requests with BOTH a past expiry AND an auth key.
	// A past expiry indicates logout, regardless of whether Auth is present.
	// The expiry check below will handle the logout logic.

	// If the node is expired and this is not a re-authentication attempt,
	// force the client to re-authenticate. An ephemeral node logging out is
	// deleted below instead, expired or not.
	// TODO(kradalby): I wonder if this is a path we ever hit?
	logout := !req.Expiry.IsZero() && req.Expiry.Before(time.Now())
	if node.IsExpired() && (!logout || !node.IsEphemeral()) {
		log.Trace().
			EmbedObject(node).
			Interface("reg.req", registerRequestForLog(req)).
			Bool("unexpected", true).
			Msg("Node key expired, forcing re-authentication")

		// Expiry does not change the machine's approval.
		return &tailcfg.RegisterResponse{
			NodeKeyExpired:    true,
			MachineAuthorized: node.Approved(),
			AuthURL:           "", // Client will need to re-authenticate
		}, nil
	}

	// If we get here, the node is not currently expired (or is ephemeral
	// and logging out), and not trying to do an auth.
	// The node is likely logging out, but before we run that logic, we will validate
	// that the node is not attempting to tamper/extend their expiry.
	// If it is not, we will expire the node or in the case of an ephemeral node, delete it.

	// A client may bring its expiry forward, as `tailscale debug set-expire`
	// does and Tailscale SaaS stores, which turns expiry on for a node without
	// one. It may not push the expiry back.
	if req.Expiry.After(time.Now()) {
		updatedNode, c, err := h.state.BringNodeExpiryForward(
			node.ID(),
			req.NodeKey,
			req.Expiry,
		)
		h.Change(c)

		if errors.Is(err, state.ErrExpiryExtension) {
			return nil, NewHTTPError(
				http.StatusBadRequest,
				"extending key is not allowed",
				nil,
			)
		}

		if err != nil {
			return nil, fmt.Errorf("setting node expiry: %w", err)
		}

		return nodeToRegisterResponse(updatedNode), nil
	}

	// If the request expiry is in the past, we consider it a logout.
	// Zero expiry is handled in [Headscale.handleRegister] before calling this function.
	if req.Expiry.Before(time.Now()) {
		log.Debug().
			EmbedObject(node).
			Bool("is_ephemeral", node.IsEphemeral()).
			Bool("has_authkey", node.AuthKey().Valid()).
			Time("req.expiry", req.Expiry).
			Msg("Processing logout request with past expiry")

		if node.IsEphemeral() {
			log.Info().
				EmbedObject(node).
				Msg("Deleting ephemeral node during logout")
		} else {
			log.Debug().
				EmbedObject(node).
				Msg("Node is not ephemeral, setting expiry instead of deleting")
		}
	}

	// Log the node out: an ephemeral node is deleted, any other gets the new
	// expiry. A tagged node is expired too, as on Tailscale SaaS; a valid
	// key under a new node key brings it back (#3371).
	//
	// Clamp the client-supplied value to now: Tailscale sends the
	// sentinel time.Unix(123, 0) on logout (controlclient/direct.go),
	// and storing it verbatim propagates a 1970 KeyExpiry to every
	// peer's netmap. Semantically identical (expired as of now), but
	// sane in logs, debug dumps, and peer netmaps.
	expiry := req.Expiry
	if now := time.Now(); expiry.Before(now) {
		expiry = now
	}

	updatedNode, changes, err := h.state.LogoutNode(node, expiry)
	h.Change(changes...)

	// The machine registered again, or was deleted, since node was read: the
	// key this logout names is gone, as when no node holds it.
	if errors.Is(err, state.ErrNodeKeyNotCurrent) ||
		errors.Is(err, state.ErrNodeNotInNodeStore) {
		return &tailcfg.RegisterResponse{NodeKeyExpired: true}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("logging out node: %w", err)
	}

	// An ephemeral node is deleted. It was authorised to log out; Tailscale
	// answers so too.
	if !updatedNode.Valid() {
		return &tailcfg.RegisterResponse{
			NodeKeyExpired:    true,
			MachineAuthorized: node.Approved(),
		}, nil
	}

	return nodeToRegisterResponse(updatedNode), nil
}

// isAuthKey reports if the register request is a registration request
// using an pre auth key.
func isAuthKey(req tailcfg.RegisterRequest) bool {
	return req.Auth != nil && req.Auth.AuthKey != ""
}

func nodeToRegisterResponse(node types.NodeView) *tailcfg.RegisterResponse {
	resp := &tailcfg.RegisterResponse{
		NodeKeyExpired: node.IsExpired(),

		MachineAuthorized: node.Approved(),
	}

	// For tagged nodes, use the [types.TaggedDevices] special user
	// For user-owned nodes, include User and Login information from the actual user
	if node.IsTagged() {
		resp.User = types.TaggedDevices.View().TailscaleUser()
		resp.Login = types.TaggedDevices.View().TailscaleLogin()
	} else if node.Owner().Valid() {
		resp.User = node.Owner().TailscaleUser()
		resp.Login = node.Owner().TailscaleLogin()
	}

	return resp
}

const maxFollowupURLLength = 2048

var errFollowupUnparsable = errors.New("followup URL does not parse")

func (h *Headscale) waitForFollowup(
	ctx context.Context,
	followup string,
	regData *types.RegistrationData,
) (*tailcfg.RegisterResponse, error) {
	if len(followup) > maxFollowupURLLength {
		return nil, NewHTTPError(http.StatusUnauthorized, "followup URL too long", nil)
	}

	fu, err := url.Parse(followup)
	if err != nil {
		// Every parse error may quote the URL, and the URL holds the auth ID.
		return nil, NewHTTPError(
			http.StatusUnauthorized,
			"invalid followup URL",
			errFollowupUnparsable,
		)
	}

	followupReg, err := types.AuthIDFromString(
		strings.ReplaceAll(fu.Path, "/register/", ""),
	)
	if err != nil {
		return nil, NewHTTPError(http.StatusUnauthorized, "invalid registration ID", err)
	}

	if reg, ok := h.state.GetAuthCacheEntryForFollowup(followupReg); ok {
		// The followup poll is only authenticated by the auth ID in the
		// URL, so fail closed unless the Noise session asking for the
		// result was started with the same machine key that opened the
		// registration. Check before waiting: another machine must neither
		// read the owner's identity nor displace its waiting follow-up.
		// [State.HandleNodeFromAuthPath] builds the node from this cached
		// [types.RegistrationData.MachineKey]. [Headscale.handleRegister]
		// and [Headscale.handleLogout] apply the same check.
		if !reg.IsRegistration() ||
			reg.RegistrationData().MachineKey != regData.MachineKey {
			return nil, NewHTTPError(
				http.StatusUnauthorized,
				"registration was opened by a different machine key",
				nil,
			)
		}

		select {
		// Prefer a completed registration even if the context has also
		// expired. When both are ready, a plain select picks at random and
		// would discard a successful registration as a spurious timeout
		// (issue #3385).
		case <-reg.WaitForAuth():
		default:
			superseded := reg.Park()

			select {
			case <-ctx.Done():
				return nil, NewHTTPError(
					http.StatusUnauthorized,
					"registration timed out",
					ctx.Err(),
				)
			case <-superseded:
				// tailscaled keeps one follow-up in flight, so only a request
				// it already abandoned is displaced.
				return nil, NewHTTPError(
					http.StatusConflict,
					"superseded by a newer followup request",
					nil,
				)
			case <-reg.WaitForAuth():
			}
		}

		verdict := reg.Verdict()

		// A rejected registration is answered with its reason: the client
		// shows the error to the user and ends the login attempt, as it
		// does on Tailscale SaaS. A new auth URL would wait on an answer
		// that was already given.
		if errors.Is(verdict.Err, state.ErrAuthRequestRejected) {
			return &tailcfg.RegisterResponse{Error: verdict.Err.Error()}, nil
		}

		if verdict.Accept() {
			if !verdict.Node.Valid() {
				// registration is expired in the cache, instruct the client to try a new registration
				return h.reqToNewRegisterResponse(regData)
			}

			// The verdict is as old as the approval; the node may have been
			// deleted or expired since, which the client's first map
			// request would find.
			node, ok := h.state.GetNodeByID(verdict.Node.ID())
			if !ok || node.IsExpired() {
				return h.reqToNewRegisterResponse(regData)
			}

			return nodeToRegisterResponse(node), nil
		}
	}

	// if the follow-up registration isn't found anymore, instruct the client to try a new registration
	return h.reqToNewRegisterResponse(regData)
}

// reqToNewRegisterResponse refreshes the registration flow by creating a new
// registration ID and returning the corresponding [tailcfg.RegisterResponse.AuthURL]
// so the client can restart the authentication process.
func (h *Headscale) reqToNewRegisterResponse(
	regData *types.RegistrationData,
) (*tailcfg.RegisterResponse, error) {
	newAuthID, err := types.NewAuthID()
	if err != nil {
		return nil, NewHTTPError(
			http.StatusInternalServerError,
			"failed to generate registration ID",
			err,
		)
	}

	authRegReq := types.NewRegisterAuthRequest(regData)

	log.Info().
		Msgf("new followup node registration using auth id: %s", newAuthID.Hidden())

	err = h.state.SetAuthCacheEntry(newAuthID, authRegReq)
	if err != nil {
		return nil, authAdmissionError(err)
	}

	return &tailcfg.RegisterResponse{
		AuthURL: h.authProvider.RegisterURL(newAuthID),
	}, nil
}

// registerRequestForLog is req without what lets a reader of the log act as
// the node: the auth key, an OAuth token, and the auth ID in the follow-up
// URL, each cut to its kind as the request log cuts a secret.
func registerRequestForLog(req tailcfg.RegisterRequest) tailcfg.RegisterRequest {
	if req.Auth != nil {
		authKey := types.HideSecrets(req.Auth.AuthKey)
		if authKey == req.Auth.AuthKey && authKey != "" {
			authKey = "***" // a key of the old form has no kind
		}

		req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: authKey}
	}

	req.Followup = types.HideSecrets(req.Followup)

	return req
}

// registrationDataFromRequest keeps only auth and confirmation metadata;
// operational metadata arrives with the node's first MapRequest.
func registrationDataFromRequest(
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) *types.RegistrationData {
	var (
		hostname string
		hostinfo *tailcfg.Hostinfo
	)

	if req.Hostinfo != nil {
		hostname = req.Hostinfo.Hostname

		hostinfo = &tailcfg.Hostinfo{
			Hostname:    hostname,
			OS:          req.Hostinfo.OS,
			RequestTags: slices.Clone(req.Hostinfo.RequestTags),
		}
	}

	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    req.NodeKey,
		OldNodeKey: req.OldNodeKey,
		Hostname:   hostname,
		Hostinfo:   hostinfo,
	}

	if !req.Expiry.IsZero() {
		expiry := req.Expiry
		regData.Expiry = &expiry
	}

	return regData
}

func (h *Headscale) handleRegisterWithAuthKey(
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (*tailcfg.RegisterResponse, error) {
	node, changed, err := h.state.HandleNodeFromPreAuthKey(
		req,
		machineKey,
	)

	// A client that leaves before its first poll ends no session to arm this.
	// Before the error check: a failed policy refresh returns the saved node.
	if node.Valid() && node.IsEphemeral() {
		h.ephemeralGC.Schedule(node.ID(), h.cfg.Node.Ephemeral.InactivityTimeout)
	}

	if err != nil {
		h.Change(changed)

		if errors.Is(err, state.ErrNodeKeyExpired) {
			existing, ok := h.state.GetNodeByNodeKey(req.NodeKey)
			approved := ok && existing.MachineKey() == machineKey && existing.Approved()

			return &tailcfg.RegisterResponse{
				NodeKeyExpired:    true,
				MachineAuthorized: approved,
			}, nil
		}

		if errors.Is(err, gorm.ErrRecordNotFound) ||
			errors.Is(err, db.ErrPreAuthKeyFailedToParse) {
			return nil, NewHTTPError(http.StatusUnauthorized, "invalid pre auth key", nil)
		}

		if errors.Is(err, state.ErrNodeKeyInUse) {
			return nil, NewHTTPError(
				http.StatusConflict,
				state.ErrNodeKeyInUse.Error(),
				nil,
			)
		}

		if perr, ok := errors.AsType[types.PAKError](err); ok {
			return nil, NewHTTPError(http.StatusUnauthorized, perr.Error(), nil)
		}

		// The client shows this text to the user as it is.
		if errors.Is(err, state.ErrRequestedTagsInvalidOrNotPermitted) {
			return nil, NewHTTPError(http.StatusBadRequest, err.Error(), nil)
		}

		return nil, err
	}

	// If node is not valid, it means an ephemeral node was deleted during logout
	if !node.Valid() {
		h.Change(changed)
		//nolint:nilnil // intentional: no node to return when ephemeral deleted
		return nil, nil
	}

	h.Change(changed)

	resp := &tailcfg.RegisterResponse{
		MachineAuthorized: node.Approved(),
		NodeKeyExpired:    node.IsExpired(),
		User:              node.Owner().TailscaleUser(),
		Login:             node.Owner().TailscaleLogin(),
	}

	log.Trace().
		Caller().
		Interface("reg.resp", resp).
		Interface("reg.req", registerRequestForLog(req)).
		EmbedObject(node).
		Msg("RegisterResponse")

	return resp, nil
}

func (h *Headscale) handleRegisterInteractive(
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (*tailcfg.RegisterResponse, error) {
	authID, err := types.NewAuthID()
	if err != nil {
		return nil, fmt.Errorf("generating registration ID: %w", err)
	}

	if req.Hostinfo == nil {
		log.Warn().
			Str("machine.key", machineKey.ShortString()).
			Str("node.key", req.NodeKey.ShortString()).
			Msg("Received registration request with nil hostinfo, generated default hostname")
	} else if req.Hostinfo.Hostname == "" {
		log.Warn().
			Str("machine.key", machineKey.ShortString()).
			Str("node.key", req.NodeKey.ShortString()).
			Msg("Received registration request with empty hostname, generated default")
	}

	authRegReq := types.NewRegisterAuthRequest(
		registrationDataFromRequest(req, machineKey),
	)

	err = h.state.SetAuthCacheEntry(authID, authRegReq)
	if err != nil {
		return nil, authAdmissionError(err)
	}

	log.Info().Msgf("starting node registration using auth id: %s", authID.Hidden())

	return &tailcfg.RegisterResponse{
		AuthURL: h.authProvider.RegisterURL(authID),
	}, nil
}
