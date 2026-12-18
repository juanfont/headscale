package apiv2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/federation"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
)

// keyTypeFederated is a federated identity (workload identity federation),
// multiplexed onto the keys resource as Tailscale does.
const keyTypeFederated = "federated"

const tokenExchangePath = "/api/v2/oauth/token-exchange" //nolint:gosec // G101: a path, not a credential

// tokenExchangeHandler exchanges a workload's OIDC ID token for an access
// token of the federated identity client_id, as Tailscale's endpoint of the
// same path: a form with client_id and jwt, answered as the token endpoint
// answers. The access token carries the identity's scopes and tags.
//
// It is how `tailscale up --client-id --id-token` and the Tailscale GitHub
// Action log in without a stored secret.
func tokenExchangeHandler(b Backend) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxTokenRequestBytes)

		err := r.ParseForm()
		if err != nil {
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_request",
				"could not parse request body",
			)

			return
		}

		// The Tailscale client strips the ?ephemeral=... attributes of a
		// client ID before it sends it; another client may not.
		clientID, _, _ := strings.Cut(r.PostForm.Get("client_id"), "?")
		idToken := r.PostForm.Get("jwt")

		if clientID == "" || idToken == "" {
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_request",
				"client_id and jwt are required",
			)

			return
		}

		ctx := r.Context()

		fi, err := b.State.GetFederatedIdentity(ctx, clientID)
		if err == nil && fi.Revoked != nil {
			err = db.ErrFederatedIdentityRevoked
		}

		if err != nil {
			if !errors.Is(err, db.ErrFederatedIdentityNotFound) &&
				!errors.Is(err, db.ErrFederatedIdentityRevoked) {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "")

				return
			}

			writeOAuthError(
				w,
				http.StatusUnauthorized,
				"invalid_client",
				"invalid client credentials",
			)

			return
		}

		verified, err := b.Federation.Verify(ctx, fi, idToken)
		if err != nil {
			// Why a token is refused is for the admin, in the log; the
			// caller learns only that it was.
			log.Info().
				Err(err).
				EmbedObject(fi).
				Msg("refused ID token for federated identity")

			if errors.Is(err, federation.ErrIssuer) {
				writeOAuthError(
					w,
					http.StatusBadGateway,
					"temporarily_unavailable",
					"the issuer of the ID token could not be reached",
				)

				return
			}

			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_grant",
				"the ID token was refused",
			)

			return
		}

		expiry := time.Now().Add(accessTokenTTL)

		tokenStr, token, err := b.State.ExchangeFederatedToken(
			fi.ClientID,
			fi.Issuer,
			verified.JTI,
			verified.Expiry,
			fi.Scopes,
			fi.Tags,
			&expiry,
		)

		switch {
		case errors.Is(err, db.ErrFederatedTokenReused):
			log.Info().
				EmbedObject(fi).
				Msg("refused reused ID token for federated identity")
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_grant",
				"the ID token was already exchanged",
			)

			return
		case errors.Is(err, db.ErrFederatedIdentityRevoked),
			errors.Is(err, db.ErrFederatedIdentityNotFound):
			// Revoked while the token was verified.
			writeOAuthError(
				w,
				http.StatusUnauthorized,
				"invalid_client",
				"invalid client credentials",
			)

			return
		case err != nil:
			writeOAuthError(
				w,
				http.StatusInternalServerError,
				"server_error",
				"could not mint access token",
			)

			return
		}

		resp := tokenResponse{
			AccessToken: tokenStr,
			TokenType:   "Bearer",
			ExpiresIn:   int(accessTokenTTL.Seconds()),
			Scope:       strings.Join(token.Scopes, " "),
		}

		if tokenCanAssignTags(scope.Parse(token.Scopes)) {
			resp.Tags = strings.Join(token.Tags, " ")
		}

		writeJSON(w, http.StatusOK, resp)
	}
}

// createFederatedIdentity creates a federated identity
// (keyType:"federated"). Without an audience, the identity's audience is
// the server's host and its client ID, as Tailscale's is
// api.tailscale.com/<client ID>.
func createFederatedIdentity(
	ctx context.Context,
	b Backend,
	body CreateKeyRequest,
) (*keyOutput, error) {
	err := requireKeyScope(ctx, scope.FederatedKeys)
	if err != nil {
		return nil, err
	}

	err = federation.ValidateIssuer(body.Issuer)
	if err != nil {
		return nil, huma.Error400BadRequest(err.Error())
	}

	if body.Subject == "" {
		return nil, huma.Error400BadRequest("a federated identity must have a subject")
	}

	for name := range body.CustomClaimRules {
		_, err := federation.ParseClaimPath(name)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
	}

	if len(body.Scopes) == 0 {
		return nil, huma.Error400BadRequest(
			"a federated identity must declare at least one scope",
		)
	}

	if scope.RequiresTags(scope.Parse(body.Scopes)) && len(body.Tags) == 0 {
		return nil, huma.Error400BadRequest(
			"tags are required when scopes include devices:core or auth_keys",
		)
	}

	// As for an OAuth client: a token may not grant a scope it lacks, nor
	// tags outside its own.
	if tokenScopes, isOAuth := principalScopes(ctx); isOAuth {
		var refused []string

		for _, s := range body.Scopes {
			if !scope.Grants(scope.Parse(tokenScopes), scope.Scope(s)) {
				refused = append(refused, s)
			}
		}

		if len(refused) > 0 {
			return nil, huma.Error403Forbidden(
				fmt.Sprintf("actor cannot set scopes: %v", refused),
			)
		}
	}

	f := db.NewFederatedIdentity{
		Issuer:           body.Issuer,
		Audience:         body.Audience,
		Subject:          body.Subject,
		CustomClaimRules: body.CustomClaimRules,
		Scopes:           body.Scopes,
		Tags:             body.Tags,
		Description:      body.Description,
		AudienceBase:     audienceBase(b.Cfg),
		Maker:            maker(ctx),
	}

	if uid, ok := ownerUser(ctx); ok {
		f.CreatedBy = &uid
	}

	var refused error

	fi, err := b.State.CreateFederatedIdentityIf(f, func(pol state.TagPolicy) error {
		refused = undefinedTagsRefused(pol, body.Tags)
		if refused != nil {
			return refused
		}

		if tokenTags, isOAuth := principalTags(ctx); isOAuth {
			if unowned := unownedTags(pol, body.Tags, tokenTags); len(unowned) > 0 {
				refused = tagsRefused("", unowned)
			}
		}

		return refused
	})

	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, mapError("creating federated identity", err)
	}

	return &keyOutput{Body: federatedIdentityToKey(fi)}, nil
}

// audienceBase is the start of a generated audience: the host of the
// server URL and a '/', to which the client ID is added.
func audienceBase(cfg *types.Config) string {
	host := "headscale"

	if cfg != nil {
		u, err := url.Parse(cfg.ServerURL)
		if err == nil && u.Host != "" {
			host = u.Host
		}
	}

	return host + "/"
}

// federatedIdentityToKey builds the keys response for a federated
// identity, which has no secret to return.
func federatedIdentityToKey(fi *types.FederatedIdentity) Key {
	key := Key{
		ID:               fi.ClientID,
		KeyType:          keyTypeFederated,
		Description:      fi.Description,
		Created:          timeOrZero(fi.CreatedAt),
		Scopes:           emptyIfNil(fi.Scopes),
		Tags:             emptyIfNil(fi.Tags),
		Issuer:           fi.Issuer,
		Subject:          fi.Subject,
		Audience:         fi.Audience,
		CustomClaimRules: fi.CustomClaimRules,
	}

	if fi.Revoked != nil {
		key.Revoked = fi.Revoked
		key.Invalid = true
	}

	if fi.UserID != nil {
		key.UserID = strconv.FormatUint(uint64(*fi.UserID), util.Base10)
	}

	return key
}
