package hscontrol

import (
	"net/http"

	"github.com/go-chi/httprate"
	"github.com/juanfont/headscale/hscontrol/types"
)

// apiRateLimit returns a middleware per API that counts every API's requests
// against one limit per client address; limited writes the API's own 429.
// The address is r.RemoteAddr, which [trustedProxyRealIP] has resolved by
// then. With cfg.Requests 0, the middleware passes every request.
func apiRateLimit(
	cfg types.APIRateLimit,
) func(limited http.HandlerFunc) func(http.Handler) http.Handler {
	if cfg.Requests <= 0 {
		return func(http.HandlerFunc) func(http.Handler) http.Handler {
			return func(next http.Handler) http.Handler { return next }
		}
	}

	rl := httprate.NewRateLimiter(cfg.Requests, cfg.Window)

	return func(limited http.HandlerFunc) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if rl.OnLimit(w, r, clientKey(r.RemoteAddr)) {
					limited(w, r)

					return
				}

				next.ServeHTTP(w, r)
			})
		}
	}
}

// clientKey is the address a request counts against: IPv6 per /64, which
// one client is commonly given.
func clientKey(remoteAddr string) string {
	addr, ok := parsePeerAddr(remoteAddr)
	if !ok {
		return remoteAddr
	}

	return httprate.CanonicalizeIP(addr.Unmap().String())
}
