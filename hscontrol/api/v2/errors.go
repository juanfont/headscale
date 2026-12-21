package apiv2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"gorm.io/gorm"
	"tailscale.com/util/multierr"
)

// apiError is the Tailscale API error body. The official Tailscale Go client
// (and therefore the Terraform provider and tscli built on it) decodes 4xx/5xx
// responses into this shape. Huma's default RFC 9457 problem+json would reach
// them with an empty message, so tailscaleErrorTransformer rewrites every v2
// error into this shape. The HTTP status is read from the response code, not
// from the body's status field.
type apiError struct {
	Message string         `json:"message"`
	Data    []apiErrorData `json:"data,omitempty"`
	Status  int            `json:"status"`
}

// RateLimited answers a request over `api.rate_limit`, in front of v2, in
// the Tailscale error shape.
func RateLimited(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost &&
		(r.URL.Path == oauthPath || r.URL.Path == tokenExchangePath) {
		writeOAuthError(
			w,
			http.StatusTooManyRequests,
			"temporarily_unavailable",
			"too many requests; wait and try again",
		)

		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	//nolint:errchkjson // the status is sent; a failed write has no one to tell
	_ = json.NewEncoder(w).Encode(apiError{
		Message: "too many requests; wait and try again",
		Status:  http.StatusTooManyRequests,
	})
}

// errorResponse declares an answer of status code as v2 sends it:
// application/json with an [apiError] body.
func errorResponse(api huma.API, description string) *huma.Response {
	return &huma.Response{
		Description: description,
		Content: map[string]*huma.MediaType{
			"application/json": {
				Schema: api.OpenAPI().Components.Schemas.Schema(
					reflect.TypeFor[apiError](),
					true,
					"",
				),
			},
		},
	}
}

type apiErrorData struct {
	User   string   `json:"user,omitempty"`
	Errors []string `json:"errors,omitempty"`
}

// maxErrorDetails caps the errors, or failing tests, one response lists. huma
// reports one error per bad element of the body, so the caller picks how many.
const maxErrorDetails = 20

// tailscaleErrorTransformer rewrites Huma's RFC 9457 error model into the
// Tailscale error shape. It is registered on the v2 API config only, so the
// headscale-native v1 API keeps emitting problem+json. Non-error bodies pass
// through untouched.
func tailscaleErrorTransformer(ctx huma.Context, _ string, v any) (any, error) {
	em, ok := v.(*huma.ErrorModel)
	if !ok {
		return v, nil
	}

	// As SaaS, whatever the caller accepts. Huma chose this for its own model.
	ctx.SetHeader("Content-Type", contentTypeJSON)

	message := em.Detail
	if message == "" {
		message = em.Title
	}

	out := apiError{Message: message, Status: em.Status}

	listed := em.Errors[:min(len(em.Errors), maxErrorDetails)]

	details := make([]string, 0, len(listed)+1)
	for _, d := range listed {
		// huma stores a nil detail for a nil error argument.
		if d == nil {
			continue
		}

		// The value is not echoed: for an unexpected property it is the whole
		// request object, once per property.
		if d.Location == "" {
			details = append(details, d.Message)
		} else {
			details = append(details, d.Message+" ("+d.Location+")")
		}
	}

	if more := len(em.Errors) - len(listed); more > 0 {
		details = append(details, "and "+strconv.Itoa(more)+" more")
	}

	if len(details) > 0 {
		out.Data = []apiErrorData{{Errors: details}}
	}

	return out, nil
}

func (e *apiError) Error() string { return e.Message }

func (e *apiError) GetStatus() int { return e.Status }

// policyRefusal is a refused policy as Tailscale reports it: the reason as
// message and, when tests failed, one data entry per failing test naming its
// src.
func policyRefusal(err error) (string, []apiErrorData) {
	var failures []policyv2.TestFailure

	// Range visits every wrapped error, so errors.As would count a failure
	// once per wrapper above it.
	multierr.Range(err, func(e error) bool {
		if tf, ok := e.(*policyv2.TestsFailedError); ok { //nolint:errorlint
			failures = append(failures, tf.Failures...)
		}

		return true
	})

	if len(failures) == 0 {
		return err.Error(), nil
	}

	listed := failures[:min(len(failures), maxErrorDetails)]
	data := make([]apiErrorData, 0, len(listed)+1)

	for _, f := range listed {
		// A policy writes a user known only by name as name@.
		data = append(
			data,
			apiErrorData{User: strings.TrimSuffix(f.Src, "@"), Errors: f.Errors},
		)
	}

	if more := len(failures) - len(listed); more > 0 {
		data = append(
			data,
			apiErrorData{Errors: []string{"and " + strconv.Itoa(more) + " more"}},
		)
	}

	return "test(s) failed", data
}

// unownedTags returns the tags a token holding tokenTags may not apply.
func unownedTags(pol state.TagPolicy, tags, tokenTags []string) []string {
	var out []string

	for _, tag := range tags {
		if !pol.TagOwnedByTags(tag, tokenTags) {
			out = append(out, tag)
		}
	}

	return out
}

// undefinedTagsRefused refuses the tags no policy defines, as Tailscale does
// for any caller (probe-A A1, probe-R).
func undefinedTagsRefused(pol state.TagPolicy, tags []string) error {
	var refused []string

	for _, tag := range tags {
		if !pol.TagExists(tag) {
			refused = append(refused, tag)
		}
	}

	if len(refused) > 0 {
		return tagsRefused("", refused)
	}

	return nil
}

// tagsRefused is Tailscale's 400 for tags a token may not apply.
func tagsRefused(prefix string, tags []string) error {
	return huma.Error400BadRequest(
		fmt.Sprintf("%srequested tags %v are invalid or not permitted", prefix, tags),
	)
}

// mapError translates a state/db-layer error into a Huma HTTP error
// (not-found→404, invalid input→400, everything else→500). The transformer
// then reshapes it into the Tailscale body.
func mapError(msg string, err error) error {
	if err == nil {
		return nil
	}

	switch {
	// The credential was revoked while its request ran; the write it asked
	// for was refused. Answered as a request with a revoked credential is.
	case errors.Is(err, db.ErrCredentialEnded):
		return huma.Error401Unauthorized("unauthorized")

	case errors.Is(err, gorm.ErrRecordNotFound),
		errors.Is(err, db.ErrPreAuthKeyNotFound),
		errors.Is(err, db.ErrUserNotFound),
		errors.Is(err, state.ErrNodeNotFound),
		errors.Is(err, state.ErrNodeNotInNodeStore):
		return huma.Error404NotFound(msg, err)

	case errors.Is(err, db.ErrPreAuthKeyNotTaggedOrOwned),
		errors.Is(err, db.ErrPreAuthKeyACLTagInvalid),
		errors.Is(err, db.ErrOAuthClientScopeInvalid),
		errors.Is(err, state.ErrGivenNameInvalid),
		errors.Is(err, state.ErrGivenNameTaken),
		errors.Is(err, state.ErrNodeNameNotUnique),
		errors.Is(err, state.ErrRequestedTagsInvalidOrNotPermitted):
		// As on Tailscale SaaS, the reason is the message.
		return huma.Error400BadRequest(err.Error(), err)

	// The device kept changing between a check and its write.
	case errors.Is(err, state.ErrNodeRevisionChanged):
		return huma.Error409Conflict(
			"the device changed while its tags were set; send the request again",
			err,
		)

	case errors.Is(err, state.ErrPolicyCheckBusy):
		return huma.ErrorWithHeaders(
			huma.Error503ServiceUnavailable(err.Error(), err),
			http.Header{"Retry-After": {"10"}},
		)

	// A refused policy is answered with its own reason as the message.
	case errors.Is(err, state.ErrInvalidPolicy):
		message, data := policyRefusal(err)

		return &apiError{Message: message, Status: http.StatusBadRequest, Data: data}

	default:
		return huma.Error500InternalServerError(msg, err)
	}
}
