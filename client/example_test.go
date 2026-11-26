package client_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/juanfont/headscale/client"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
)

// A server's health, and who the key is, which the server refuses with a
// typed problem. A stand-in answers here; give the address of a real
// server, such as https://headscale.example.com.
func Example() {
	server := standIn()

	ctx := context.Background()

	c, err := client.New(client.Options{
		Address: server.URL,
		APIKey:  cmp.Or(os.Getenv("HEADSCALE_API_KEY"), "the stand-in refuses any"),
		Timeout: 30 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}

	health, err := c.GetHealthWithResponse(ctx)
	if err != nil {
		log.Fatal(err)
	}

	h, err := health.Result()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("healthy:", h.Healthy)

	me, err := c.GetMeWithResponse(ctx)
	if err != nil {
		log.Fatal(err)
	}

	_, err = me.Result()
	re, refused := errors.AsType[*clientv0.ResponseError](err)

	switch {
	case refused && re.Problem != nil && re.Problem.Code == clientv0.ProblemCodeUnauthorized:
		fmt.Println("the key is refused")
	case err != nil:
		log.Fatal(err)
	}

	server.Close()
	// Output:
	// healthy: true
	// the key is refused
}

// standIn answers as a healthy Headscale that knows no key.
func standIn() *httptest.Server {
	return httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Headscale-Version", "dev")

			if strings.HasSuffix(r.URL.Path, "/health") {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(
					[]byte(
						`{"healthy": true, "databaseConnectivity": true, "warnings": []}`,
					),
				)

				return
			}

			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(
				[]byte(
					`{"code": "unauthorized", "status": 401, "title": "Unauthorized"}`,
				),
			)
		}),
	)
}
