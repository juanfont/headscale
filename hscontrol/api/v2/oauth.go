package apiv2

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
)

// accessTokenTTL is the fixed lifetime of a minted access token, matching
// Tailscale's non-configurable one hour.
const accessTokenTTL = time.Hour

// maxTokenRequestBytes caps the token request form, which is read before the
// secret is checked and whose scope and tag lists are stored on the token.
const maxTokenRequestBytes = 16 << 10

const oauthPath = "/api/v2/oauth/token"

// registerOAuthToken mounts POST /api/v2/oauth/token on the router. It is a plain
// handler, not a Huma operation: it consumes application/x-www-form-urlencoded
// and emits RFC 6749 OAuth2 error bodies ({"error","error_description"}), neither
// of which fits Huma's JSON-in / Tailscale-error-out machinery.
// ponytail: one bespoke OAuth endpoint isn't worth bending Huma around.
func registerOAuthToken(router chi.Router, b Backend) {
	router.Post(oauthPath, oauthTokenHandler(b))
}

// tokenResponse is the OAuth 2.0 client-credentials success body.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope,omitempty"`
	// Tags names the tags of a token that can assign them, as Tailscale's
	// answer does; a reader token's answer has none.
	Tags string `json:"tags,omitempty"`
}

// oauthTokenHandler implements the client-credentials grant (RFC 6749 §4.4):
// authenticate the client, optionally narrow the granted scopes/tags, and mint a
// short-lived bearer token.
func oauthTokenHandler(b Backend) http.HandlerFunc {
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

		// grant_type defaults to client_credentials: Tailscale's documented curl
		// omits it, and the x/oauth2 client always sends it.
		if gt := r.PostForm.Get("grant_type"); gt != "" && gt != "client_credentials" {
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"unsupported_grant_type",
				"only the client_credentials grant is supported",
			)

			return
		}

		// Credentials may arrive in the body or as HTTP Basic (the x/oauth2
		// auto-detect probes Basic first). The secret embeds the client id, so a
		// separate client_id is not required.
		secret := r.PostForm.Get("client_secret")
		if secret == "" {
			if _, pass, ok := r.BasicAuth(); ok {
				secret = pass
			}
		}

		if secret == "" {
			writeOAuthError(
				w,
				http.StatusUnauthorized,
				"invalid_client",
				"missing client credentials",
			)

			return
		}

		client, err := b.State.AuthenticateOAuthClient(secret)
		if err != nil {
			writeOAuthError(
				w,
				http.StatusUnauthorized,
				"invalid_client",
				"invalid client credentials",
			)

			return
		}

		// Optional space-delimited scope/tags narrow the token to a subset of the
		// client's grant.
		scopes, badScope, ok := narrowScopes(
			client.Scopes,
			strings.Fields(r.PostForm.Get("scope")),
		)
		if !ok {
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_scope",
				"scope "+badScope+" is not granted to this client",
			)

			return
		}

		tags, refused := narrowTags(
			b.State,
			client,
			strings.Fields(r.PostForm.Get("tags")),
		)
		if len(refused) > 0 {
			writeOAuthError(
				w,
				http.StatusBadRequest,
				"invalid_target",
				fmt.Sprintf("requested tags %v are invalid or not permitted", refused),
			)

			return
		}

		expiry := time.Now().Add(accessTokenTTL)

		tokenStr, token, err := b.State.MintAccessToken(
			client.ClientID,
			scopes,
			tags,
			&expiry,
		)
		if err != nil {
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

		granted := scope.Parse(token.Scopes)
		if tokenCanAssignTags(granted) {
			resp.Tags = strings.Join(token.Tags, " ")
		}

		writeJSON(w, http.StatusOK, resp)
	}
}

func tokenCanAssignTags(granted []scope.Scope) bool {
	return scope.Grants(granted, scope.AuthKeys) ||
		scope.Grants(granted, scope.DevicesCore) ||
		scope.Grants(granted, scope.OAuthKeys)
}

func canAssignAnyTag(tags, scopes []string) bool {
	return len(tags) == 0 && slices.Contains(scopes, string(scope.All))
}

// narrowScopes returns the requested scopes if each is granted by the client (an
// empty request means "the client's full grant"), otherwise the offending scope
// and false. A client holding a broad scope (e.g. "all") may mint a token limited
// to a narrower one.
func narrowScopes(granted, requested []string) ([]string, string, bool) {
	if len(requested) == 0 {
		return granted, "", true
	}

	for _, req := range requested {
		if !scope.Grants(scope.Parse(granted), scope.Scope(req)) {
			return nil, req, false
		}
	}

	return requested, "", true
}

// narrowTags returns the tags of a token of client that asks for requested, all of the
// client's if it asks for none, or else those it may not have. The token then holds what
// it got, so it can be made for a tag that the client's tags own. Only an untagged client
// with the "all" scope may ask for any tag, as on Tailscale SaaS.
func narrowTags(
	s *state.State,
	client *types.OAuthClient,
	requested []string,
) ([]string, []string) {
	if len(requested) == 0 {
		return client.Tags, nil
	}

	if !canAssignAnyTag(client.Tags, client.Scopes) {
		return requested, s.TagsRefused(client.Tags, requested)
	}

	var refused []string

	for _, tag := range requested {
		// Nothing else checks these before an auth key gets them.
		if !strings.HasPrefix(tag, "tag:") {
			refused = append(refused, tag)
		}
	}

	return requested, refused
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Token responses carry bearer credentials; RFC 6749 §5.1 forbids caching
	// them. writeJSON serves only the token endpoint, so set it unconditionally.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	//nolint:errchkjson // best-effort response write of a known-safe value
	_ = json.NewEncoder(w).Encode(v)
}

// writeOAuthError emits an RFC 6749 §5.2 error body, which the x/oauth2 client
// parses into its RetrieveError.
func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
