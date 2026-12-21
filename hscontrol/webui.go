package hscontrol

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/hashicorp/golang-lru/v2/expirable"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/assets"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"golang.org/x/oauth2"
)

const (
	webSessionIdle  = time.Hour
	webSessionMax   = 12 * time.Hour
	webMaxSessions  = 1024
	webLoginTTL     = 10 * time.Minute
	webMaxLogins    = 256
	webCallbackPath = "/admin/oidc/callback"
	webAPIPrefix    = "/admin/api"
	webCSRFHeader   = "X-CSRF-Token"
)

// webAPIPaths are the parts of the Headscale API the panel may reach; the
// rest (debug nodes, auth requests, OAuth clients) stays CLI-only.
var webAPIPaths = []string{
	"/nodes",
	"/users",
	"/auth-keys",
	"/api-keys",
	"/policy",
	"/tags",
	"/version",
	"/health",
}

// webPages are the panel's pages; each serves the same shell, the script
// picks the page from the path.
const webPages = "{page:machines|users|acls|settings}"

var (
	webIndexTmpl = template.Must(template.ParseFS(assets.WebUI, "webui/index.html"))
	webLoginTmpl = template.Must(template.ParseFS(assets.WebUI, "webui/login.html"))
)

// webUI is the admin panel at /admin: an OIDC login for the people
// web_ui names, a session kept in memory, and the Headscale API behind it,
// called with the trust of the unix socket.
type webUI struct {
	oidc      *AuthProviderOIDC
	cfg       *types.WebUIConfig
	oauth2    *oauth2.Config
	api       http.Handler
	secure    bool
	serverURL string
	// origin is the scheme and host of server_url, which the Origin header
	// of every write must match.
	origin string
	// approvalHelp adds what a person with a waiting device needs to the
	// login page: the Tailscale client sends them to /admin.
	approvalHelp bool

	logins *expirable.LRU[string, webLogin]

	mu       sync.Mutex
	sessions map[string]*webSession
}

type webLogin struct {
	nonce    string
	verifier string
}

type webSession struct {
	email   string
	name    string
	csrf    string
	created time.Time
	seen    time.Time
}

func newWebUI(
	provider *AuthProviderOIDC,
	cfg *types.WebUIConfig,
	serverURL string,
	api http.Handler,
) *webUI {
	oc := *provider.oauth2Config
	oc.RedirectURL = serverURL + webCallbackPath

	origin := serverURL
	if u, err := url.Parse(serverURL); err == nil { //nolint:noinlineerr
		origin = u.Scheme + "://" + u.Host
	}

	return &webUI{
		oidc:      provider,
		cfg:       cfg,
		oauth2:    &oc,
		api:       apiv0.WithLocalTrust(serveHumaMux(api)),
		secure:    provider.cookiesSecure(),
		serverURL: serverURL,
		origin:    origin,
		logins:    expirable.NewLRU[string, webLogin](webMaxLogins, nil, webLoginTTL),
		sessions:  make(map[string]*webSession),
	}
}

// mountWebUI serves the panel when web_ui.enabled; without a working OIDC
// provider every panel path answers 503 instead of falling open.
func (h *Headscale) mountWebUI(r chi.Router, headscaleAPI http.Handler) {
	provider, ok := h.authProvider.(*AuthProviderOIDC)
	if !ok {
		log.Error().
			Msg("web ui: enabled, but the OIDC provider is not available; /admin answers 503")

		unavailable := func(w http.ResponseWriter, _ *http.Request) {
			http.Error(
				w,
				"admin panel unavailable: OIDC provider not configured or unreachable",
				http.StatusServiceUnavailable,
			)
		}
		r.HandleFunc("/admin", unavailable)
		r.HandleFunc("/admin/*", unavailable)

		return
	}

	ui := newWebUI(provider, &h.cfg.WebUI, h.cfg.ServerURL, headscaleAPI)
	ui.approvalHelp = h.cfg.Node.DeviceApproval
	h.webUI = ui
	static, _ := fs.Sub(assets.WebUI, "webui/static")

	r.Route("/admin", func(r chi.Router) {
		r.Use(ui.headers)
		r.Get("/", ui.index)
		r.Get("/"+webPages, ui.index)
		r.Get("/login", ui.login)
		r.Get("/oidc/callback", ui.callback)
		r.Post("/logout", ui.logout)
		r.Handle("/api/*", http.HandlerFunc(ui.apiProxy))

		files := http.StripPrefix("/admin/static/", http.FileServerFS(static))

		r.Get("/static/*", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/") { // no directory listings
				http.NotFound(w, r)
				return
			}

			files.ServeHTTP(w, r)
		})
	})
}

// headers are stricter than the router's: no inline script or style, no
// third-party anything, and nothing cached but the static files.
func (ui *webUI) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set(
			"Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
		)
		h.Set(
			"Cross-Origin-Opener-Policy",
			"same-origin",
		)
		h.Set(
			"Cross-Origin-Resource-Policy",
			"same-origin",
		)
		h.Set(
			"Permissions-Policy",
			"camera=(), microphone=(), geolocation=()",
		)

		if ui.secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		if !strings.HasPrefix(r.URL.Path, "/admin/static/") {
			h.Set("Cache-Control", "no-store")
		}

		next.ServeHTTP(w, r)
	})
}

func (ui *webUI) cookieName(base string) string {
	// __Host- pins the cookie to this host and path /, over HTTPS only.
	if ui.secure {
		return "__Host-" + base
	}

	return base
}

func (ui *webUI) setCookie(
	w http.ResponseWriter,
	name, value string,
	maxAge time.Duration,
) {
	//nolint:gosec // Secure is false only for a loopback http server_url
	http.SetCookie(w, &http.Cookie{
		Name:     ui.cookieName(name),
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   ui.secure,
		// Lax, not Strict: the session cookie is set at the end of a
		// redirect chain the provider started. Requests also need the
		// CSRF header, which a cookie alone cannot supply.
		SameSite: http.SameSiteLaxMode,
	})
}

func (ui *webUI) clearCookie(w http.ResponseWriter, name string) {
	ui.setCookie(w, name, "", -time.Second)
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)

	return hex.EncodeToString(b)
}

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// session returns the live session of the request, or nil.
func (ui *webUI) session(r *http.Request) *webSession {
	c, err := r.Cookie(ui.cookieName("hs_admin"))
	if err != nil || c.Value == "" {
		return nil
	}

	key := tokenKey(c.Value)
	now := time.Now()

	ui.mu.Lock()
	defer ui.mu.Unlock()

	s, ok := ui.sessions[key]
	if !ok {
		return nil
	}

	if now.Sub(s.seen) > webSessionIdle || now.Sub(s.created) > webSessionMax {
		delete(ui.sessions, key)
		return nil
	}

	s.seen = now
	cp := *s

	return &cp
}

func (ui *webUI) newSession(email, name string) string {
	token := randomToken()
	now := time.Now()

	ui.mu.Lock()
	defer ui.mu.Unlock()

	// Only admins get here, so the cap is against leaks, not attacks: drop
	// expired sessions first, then the oldest.
	if len(ui.sessions) >= webMaxSessions {
		var oldestKey string

		var oldest time.Time

		for k, s := range ui.sessions {
			if now.Sub(s.seen) > webSessionIdle || now.Sub(s.created) > webSessionMax {
				delete(ui.sessions, k)
				continue
			}

			if oldestKey == "" || s.created.Before(oldest) {
				oldestKey, oldest = k, s.created
			}
		}

		if len(ui.sessions) >= webMaxSessions {
			delete(ui.sessions, oldestKey)
		}
	}

	ui.sessions[tokenKey(token)] = &webSession{
		email:   email,
		name:    name,
		csrf:    randomToken(),
		created: now,
		seen:    now,
	}

	return token
}

func (ui *webUI) index(w http.ResponseWriter, r *http.Request) {
	s := ui.session(r)
	if s == nil {
		ui.renderLogin(w, webLoginErrors[r.URL.Query().Get("e")])
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	err := webIndexTmpl.Execute(w, map[string]string{
		"CSRF":      s.csrf,
		"Email":     s.email,
		"Name":      cmp.Or(s.name, s.email),
		"ServerURL": ui.serverURL,
	})
	if err != nil {
		log.Error().Err(err).Msg("web ui: rendering index")
	}
}

func (ui *webUI) renderLogin(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = webLoginTmpl.Execute(
		w,
		map[string]any{"Error": msg, "ApprovalHelp": ui.approvalHelp},
	)
}

// webLoginErrors are the messages the login page shows for ?e=; anything
// else in the URL shows none, so the page never echoes what a link says.
var webLoginErrors = map[string]string{
	"state":   "The sign-in did not start in this browser. Try again.",
	"expired": "The sign-in expired. Try again.",
	"refused": "The identity provider refused the sign-in.",
	"failed":  "The sign-in could not be completed. Try again.",
	"verify":  "The sign-in could not be verified.",
	"denied":  "Your account is not allowed to use the admin panel.",
}

// loginFailed sends the browser away from the callback URL, whose code is
// spent, to the login page with a message.
func (ui *webUI) loginFailed(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/admin?e="+code, http.StatusFound)
}

// login starts the authorization code flow, always with PKCE S256 and a
// nonce, with its state bound to this browser by a cookie.
func (ui *webUI) login(w http.ResponseWriter, r *http.Request) {
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	ui.logins.Add(state, webLogin{nonce: nonce, verifier: verifier})
	ui.setCookie(w, "hs_admin_login", state, webLoginTTL)

	opts := make([]oauth2.AuthCodeOption, 0, 2+len(ui.oidc.cfg.ExtraParams))
	opts = append(opts, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))

	for k, v := range ui.oidc.cfg.ExtraParams {
		opts = append(opts, oauth2.SetAuthURLParam(k, v))
	}

	http.Redirect(w, r, ui.oauth2.AuthCodeURL(state, opts...), http.StatusFound)
}

func (ui *webUI) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")

	c, err := r.Cookie(ui.cookieName("hs_admin_login"))
	if err != nil || state == "" ||
		subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		ui.loginFailed(w, r, "state")
		return
	}

	ui.clearCookie(w, "hs_admin_login")

	// Single use: a replayed callback finds nothing.
	login, ok := ui.logins.Peek(state)
	ui.logins.Remove(state)

	if !ok {
		ui.loginFailed(w, r, "expired")
		return
	}

	if q.Get("error") != "" || q.Get("code") == "" {
		ui.loginFailed(w, r, "refused")
		return
	}

	ctx := r.Context()

	token, err := ui.oauth2.Exchange(
		ctx,
		q.Get("code"),
		oauth2.VerifierOption(login.verifier),
	)
	if err != nil {
		log.Warn().Err(err).Msg("web ui: exchanging code")
		ui.loginFailed(w, r, "failed")

		return
	}

	idToken, err := ui.oidc.extractIDToken(ctx, token)
	if err != nil ||
		subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(login.nonce)) != 1 {
		log.Warn().Err(err).Msg("web ui: invalid id token or nonce")
		ui.loginFailed(w, r, "verify")

		return
	}

	var claims types.OIDCClaims
	if err := idToken.Claims(&claims); err != nil { //nolint:noinlineerr
		ui.loginFailed(w, r, "verify")
		return
	}

	info, err := ui.oidc.oidcProvider.UserInfo(
		ctx,
		oauth2.StaticTokenSource(token),
	)
	if err == nil {
		if uc, ok := userInfoForSubject(info, claims.Sub); ok {
			claims.Email, claims.EmailVerified = mergeEmailClaims(&claims, &uc)
			claims.Name = cmp.Or(uc.Name, claims.Name)

			if uc.Groups != nil {
				claims.Groups = uc.Groups
			}
		}
	}

	if doOIDCAuthorization(ui.oidc.cfg, &claims) != nil || !ui.isAdmin(&claims) {
		log.Warn().
			Str("subject", claims.Sub).
			Str("email", claims.Email).
			Msg("web ui: sign-in refused, not an admin")
		ui.loginFailed(w, r, "denied")

		return
	}

	log.Info().
		Str("subject", claims.Sub).
		Str("email", claims.Email).
		Msg("web ui: admin signed in")
	ui.setCookie(w, "hs_admin", ui.newSession(claims.Email, claims.Name), webSessionMax)
	http.Redirect(w, r, "/admin/machines", http.StatusFound)
}

func (ui *webUI) isAdmin(claims *types.OIDCClaims) bool {
	for _, g := range ui.cfg.AdminGroups {
		if slices.Contains(claims.Groups, g) {
			return true
		}
	}

	if claims.Email == "" ||
		(ui.oidc.cfg.RequireVerifiedEmail && !bool(claims.EmailVerified)) {
		return false
	}

	for _, e := range ui.cfg.AdminEmails {
		if strings.EqualFold(e, claims.Email) {
			return true
		}
	}

	return false
}

// checkRequest refuses requests another site could have made: every one
// must carry the session's CSRF token, and a write must come from the
// panel's own origin.
func (ui *webUI) checkRequest(r *http.Request, s *webSession) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead &&
		r.Header.Get("Origin") != ui.origin {
		return false
	}

	return subtle.ConstantTimeCompare(
		[]byte(r.Header.Get(webCSRFHeader)),
		[]byte(s.csrf),
	) == 1
}

func (ui *webUI) logout(w http.ResponseWriter, r *http.Request) {
	s := ui.session(r)
	if s == nil || !ui.checkRequest(r, s) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	c, _ := r.Cookie(ui.cookieName("hs_admin"))

	ui.mu.Lock()
	delete(ui.sessions, tokenKey(c.Value))
	ui.mu.Unlock()

	ui.clearCookie(w, "hs_admin")
	log.Info().Str("email", s.email).Msg("web ui: admin signed out")
	w.WriteHeader(http.StatusNoContent)
}

// apiProxy serves /admin/api/<path> from the Headscale API's
// /api/headscale/v0/<path>, for the parts webAPIPaths lists.
func (ui *webUI) apiProxy(w http.ResponseWriter, r *http.Request) {
	s := ui.session(r)
	if s == nil {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}

	if !ui.checkRequest(r, s) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, webAPIPrefix)
	if !webAPIAllowed(rest) {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		log.Info().
			Str("email", s.email).
			Str("method", r.Method).
			Str("path", rest).
			Msg("web ui: admin action")
	}

	r2 := r.Clone(r.Context())
	r2.URL.Path = apiv0.Prefix + rest
	r2.URL.RawPath = ""
	r2.RequestURI = ""
	r2.Header.Del("Authorization")
	r2.Header.Del("Cookie")
	r2.Header.Del(webCSRFHeader)

	ui.api.ServeHTTP(w, r2)
}

// webAPIAllowed reports whether a cleaned path is one of webAPIPaths or
// below one; "..", "//" and encoded slashes never pass.
func webAPIAllowed(p string) bool {
	if p == "" || path.Clean(p) != p {
		return false
	}

	for _, a := range webAPIPaths {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}

	return false
}
