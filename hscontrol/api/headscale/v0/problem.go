package apiv0

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
)

// Code is the stable, machine-readable kind of a [Problem]. Changing one is a
// breaking change.
type Code string

const (
	CodeUnauthorized         Code = "unauthorized"
	CodeForbidden            Code = "forbidden"
	CodeNotFound             Code = "not_found"
	CodeInvalidRequest       Code = "invalid_request"
	CodeMethodNotAllowed     Code = "method_not_allowed"
	CodeRequestTimeout       Code = "request_timeout"
	CodeTooLarge             Code = "too_large"
	CodeUnsupportedMediaType Code = "unsupported_media_type"
	CodeInvalidField         Code = "invalid_field"
	CodeInvalidPageToken     Code = "invalid_page_token"
	CodeEmptyPatch           Code = "empty_patch"
	CodeNameTaken            Code = "name_taken"
	CodeEmailTaken           Code = "email_taken"
	CodeUserManagedByOIDC    Code = "user_managed_by_oidc"
	CodeUserHasNodes         Code = "user_has_nodes"
	CodeUserChanged          Code = "user_changed"
	CodeOwnerConflict        Code = "owner_conflict"
	CodeTagsRequired         Code = "tags_required"
	CodeTagsNotPermitted     Code = "tags_not_permitted"
	CodeScopeRequiresTags    Code = "scope_requires_tags"
	CodeInvalidScope         Code = "invalid_scope"
	CodeExpiryRequired       Code = "expiry_required"
	CodeExpiryInPast         Code = "expiry_in_past"
	CodeAuthRequestKind      Code = "auth_request_kind"
	CodeRegistrationRefused  Code = "registration_refused"
	CodeUpdateRefused        Code = "update_refused"
	CodePolicyInvalid        Code = "policy_invalid"
	CodePolicyReadOnly       Code = "policy_read_only"
	CodePolicySourceChanging Code = "policy_source_changing"
	CodePreconditionFailed   Code = "precondition_failed"
	CodeUnhealthy            Code = "unhealthy"
	CodeRateLimited          Code = "rate_limited"
	CodeInternal             Code = "internal"
)

// codeInfo is what a code means. when and details are for the page of codes,
// docs/ref/api/problems.md, which is made from this table.
type codeInfo struct {
	status  int
	title   string
	when    string
	details []string
}

// codes is every code v0 answers.
var codes = map[Code]codeInfo{
	CodeUnauthorized: {
		http.StatusUnauthorized,
		"The request has no valid credential",
		"No credential, or it is unknown, expired or revoked.",
		nil,
	},
	CodeForbidden: {
		http.StatusForbidden,
		"The credential may not do this",
		"The token lacks a scope the operation needs, or breaks a token rule.",
		[]string{
			"`scopes`: every scope the token lacks; `[]` when a rule refused it",
			"`rule`: a short word naming the token rule that refused it; `null` when a scope is missing",
		},
	},
	CodeNotFound: {
		http.StatusNotFound,
		"The resource does not exist",
		"The resource does not exist, or no longer exists; also a path that no operation has.",
		nil,
	},
	CodeInvalidRequest: {
		http.StatusBadRequest,
		"The request cannot be read",
		"The body is not valid JSON.",
		nil,
	},
	CodeMethodNotAllowed: {
		http.StatusMethodNotAllowed,
		"The method is not allowed on this path",
		"The path exists, the method does not. The `Allow` header lists the methods it takes.",
		nil,
	},
	CodeRequestTimeout: {
		http.StatusRequestTimeout,
		"The body did not arrive in time",
		"The request did not arrive in time.",
		nil,
	},
	CodeTooLarge: {
		http.StatusRequestEntityTooLarge,
		"The body is too large",
		"The body is over the limit of the operation.",
		nil,
	},
	CodeUnsupportedMediaType: {
		http.StatusUnsupportedMediaType,
		"The body is not JSON",
		"The body is not JSON.",
		nil,
	},
	CodeInvalidField: {
		http.StatusUnprocessableEntity,
		"A field or parameter is not valid",
		"A field or parameter is unknown, or has a value that is not allowed. `errors` names each one; a long list may be cut, and then its last entry has `location` `\"\"` and says how many more.",
		nil,
	},
	CodeInvalidPageToken: {
		http.StatusUnprocessableEntity,
		"The page token is not valid",
		"The page token was not made by this server, is for another list or other filters, or is from before a restart. Start again from the first page.",
		nil,
	},
	CodeEmptyPatch: {
		http.StatusUnprocessableEntity,
		"The patch changes nothing",
		"A `PATCH` with no fields.",
		nil,
	},
	CodeNameTaken: {
		http.StatusConflict,
		"The name is taken",
		"The name belongs to another node or user; `object` is that one. The name of a local user is also taken when it equals the email or the provider identifier of another user, without regard to case.",
		[]string{
			"`name`: the name that is taken, as the request sent it; `object` names the holder as messages do, which for a user can be its email",
		},
	},
	CodeEmailTaken: {
		http.StatusConflict,
		"The email is taken",
		"The email of a local user equals the name, the email or the provider identifier of another user, without regard to case. A policy names a user by these texts. `object` is that user.",
		[]string{"`email`: the email that is taken, as the request sent it"},
	},
	CodeUserManagedByOIDC: {
		http.StatusConflict,
		"The identity provider owns this user",
		"A change to a user from OIDC, whose fields the identity provider owns. `object` is the user.",
		nil,
	},
	CodeUserHasNodes: {
		http.StatusConflict,
		"The user still owns nodes",
		"A delete of a user that owns nodes, without `withNodes=true`. Nothing is removed. `object` is the user.",
		[]string{"`nodes`: every node the user owns, `{id, name}`, in ID order"},
	},
	CodeUserChanged: {
		http.StatusConflict,
		"The user changed",
		"A delete of a user with `expect`, when a node or a key of the user came or went since the dry run. Nothing is removed; run the dry run again. `object` is the user.",
		nil,
	},
	CodeOwnerConflict: {
		http.StatusUnprocessableEntity,
		"The owner is not one user or tags",
		"A key with both a user and tags, or with neither.",
		nil,
	},
	CodeTagsRequired: {
		http.StatusUnprocessableEntity,
		"Tags are required",
		"An empty tag list where one is needed, such as the tags of a node.",
		nil,
	},
	CodeTagsNotPermitted: {
		http.StatusUnprocessableEntity,
		"The tags are not in the policy",
		"Tags that are not in `tagOwners` of the policy; for `register`, tags the node asks for that its user may not give; the request is left to another answer or to its timeout.",
		[]string{
			"`tags`: every tag of the request that the policy does not name, or that the user may not give",
		},
	},
	CodeScopeRequiresTags: {
		http.StatusUnprocessableEntity,
		"The scopes need tags",
		"An OAuth client with a scope that makes tagged keys or nodes (`devices:core`, `auth_keys`), and no tags.",
		[]string{"`scopes`: every scope of the request that needs tags"},
	},
	CodeInvalidScope: {
		http.StatusUnprocessableEntity,
		"The scope does not exist",
		"A scope that the server does not know.",
		[]string{"`scopes`: every scope of the request that the server does not know"},
	},
	CodeExpiryRequired: {
		http.StatusUnprocessableEntity,
		"An expiry is required",
		"A key with no expiry.",
		nil,
	},
	CodeExpiryInPast: {
		http.StatusUnprocessableEntity,
		"The expiry is in the past",
		"An expiry before now. A node's expiry takes `\"now\"` for the server's clock; a key's must be in the future.",
		nil,
	},
	CodeAuthRequestKind: {
		http.StatusConflict,
		"The auth request is of another kind",
		"`register` on an SSH check, or `approve` on a registration. Nothing is answered: the request is left to another answer or to its timeout. `object` is the auth request, without its ID, which is a secret.",
		[]string{"`kind`: the kind the request is, `registration` or `sshCheck`"},
	},
	CodeRegistrationRefused: {
		http.StatusConflict,
		"The registration cannot be made",
		"`register` of a machine whose registration the server refuses for what the machine sent. Nothing is made: the request is left to another answer or to its timeout.",
		[]string{
			"`reason`: `nodeKeyInUse`: another machine has the node key it sent, and no user makes it pass; `reportTooLarge`: the machine logs in again as a node the user has, and its report merged with that node's is over the limit; a register to a user with no node of this machine can pass. A client must accept a reason it does not know",
		},
	},
	CodeUpdateRefused: {
		http.StatusConflict,
		"The node did not start the update",
		"The node did not start an update of its Tailscale client.",
		[]string{
			"`reason`: `notConnected`, `updatesNotAllowed`, `clientRefused` or `timeout`; a client must accept a reason it does not know",
			"`clientError`: with `clientRefused`, the text the Tailscale client sent; `\"\"` when it sent none",
		},
	},
	CodePolicyInvalid: {
		http.StatusUnprocessableEntity,
		"The policy is not valid",
		"The policy does not parse, does not validate against the users and nodes of the server, or fails its tests. Nothing was written; the policy in force stays.",
		[]string{
			"`policyErrors`: one entry per problem, schema `PolicyError` (`{message, line, column}`); `line` and `column` count from 1, in bytes, and are `null` when the problem has no place in the text. A text that more than one user matches is a problem too, placed where the policy first names it",
			"`policyErrorCount`: how many problems there are in all; `policyErrors` holds the first of them, up to a cap",
			"`failedTests`: one entry per assertion that did not hold, schema `FailedTest` (`{kind, index, src, dst, user, want, got, line, column}`): `kind` is `acl` for `tests` and `ssh` for `sshTests`, `index` the position of the test in it from 0, `user` the login user of an `ssh` test and `null` for `acl`, `want` and `got` `accept`, `deny` or, for `ssh`, `check`, `line` and `column` where the policy text has the test",
			"`failedTestCount`: how many assertions failed in all; `failedTests` holds the first of them, up to a cap",
			"`testsNotRun`: how many entries of `tests` and `sshTests` were not run because the policy was refused before them; `0` when they ran, or when the text cannot be read far enough to count them",
		},
	},
	CodePolicyReadOnly: {
		http.StatusConflict,
		"The policy is a file",
		"`PUT /policy` while the policy is read from a file. Edit the file; the server reloads it when it is saved. A dry run still checks the policy.",
		[]string{"`path`: the policy file"},
	},
	CodePolicySourceChanging: {
		http.StatusConflict,
		"The policy changed while it was read",
		"`POST /policy/reload` when the policy file, or the stored policy, changed between two reads that both worked, and the reload ran out of tries, as while something writes it. Nothing changed; the policy in force stays. Reload again.",
		nil,
	},
	CodePreconditionFailed: {
		http.StatusPreconditionFailed,
		"The resource changed",
		"`If-Match` does not match: the resource changed since it was read, such as a node since its `revision` was read, or the policy since its `ETag` was. Nothing was written; read it again.",
		nil,
	},
	CodeUnhealthy: {
		http.StatusServiceUnavailable,
		"The server is not healthy",
		"A check of the server fails: `GET /health`, and any call whose credential cannot be checked because the database does not answer; also `POST /debug/nodes` when the server holds as many auth requests as it may, and a policy write or dry run while another policy check runs.",
		[]string{
			"`reasons`: one entry for each failed check, `{code, message, details}`; the codes are under [Reasons of unhealthy](#reasons)",
		},
	},
	CodeRateLimited: {
		http.StatusTooManyRequests,
		"Too many requests",
		"The client's address sent more requests than `api.rate_limit` allows. `Retry-After` is how many seconds to wait. The unix socket is not limited.",
		nil,
	},
	CodeInternal: {
		http.StatusInternalServerError,
		"The server failed",
		"A fault in the server. The server log has it, under the `requestId`.",
		nil,
	},
}

// Schema lists the codes in the document, so a client author finds them. A
// client must still accept a code it does not know.
func (Code) Schema(huma.Registry) *huma.Schema {
	all := slices.Sorted(maps.Keys(codes))
	enum := make([]any, len(all))

	for i, c := range all {
		enum[i] = string(c)
	}

	return &huma.Schema{Type: huma.TypeString, Enum: enum}
}

// statusCodes maps the statuses huma answers by itself to their code.
// TestHumaStatuses holds the list of those statuses.
var statusCodes = map[int]Code{
	http.StatusBadRequest:            CodeInvalidRequest,
	http.StatusNotFound:              CodeNotFound,
	http.StatusRequestTimeout:        CodeRequestTimeout,
	http.StatusRequestEntityTooLarge: CodeTooLarge,
	http.StatusUnsupportedMediaType:  CodeUnsupportedMediaType,
	http.StatusUnprocessableEntity:   CodeInvalidField,
	http.StatusInternalServerError:   CodeInternal,
}

const (
	problemContentType = "application/problem+json"
	problemTypeBase    = "https://headscale.net/stable/ref/api/problems/#"

	// maxFieldErrors caps errors: huma reports one per bad element of a body.
	maxFieldErrors = 20
)

// Problem is the body of every v0 error, an RFC 9457 problem with the
// extension members code, requestId, object, errors and details.
type Problem struct { //nolint:errname // the name of RFC 9457, and of the schema
	Type      string         `doc:"A URL naming the problem, one per code; it leads to its documentation."                                                            json:"type"`
	Title     string         `doc:"A short text, the same for every problem with this code."                                                                          json:"title"`
	Status    int            `doc:"The HTTP status."                                                                                                                  json:"status"`
	Code      Code           `doc:"The stable code of the problem. Clients branch on this."                                                                           json:"code"`
	Detail    string         `doc:"A sentence for a person. It may change; programs must not read it."                                                                json:"detail"`
	RequestID string         `doc:"The ID of this request in the server log."                                                                                         json:"requestId"`
	Object    *ProblemObject `doc:"The resource the problem is about, or null."                                                                                       json:"object"`
	Errors    []FieldError   `doc:"For invalid_field: one entry per field. The list may be cut; when it is, its last entry has location \"\" and says how many more." json:"errors"    nullable:"false"`
	Details   map[string]any `doc:"Data for this code, as its documentation describes."                                                                               json:"details"`
}

// ProblemObject names the resource a [Problem] is about.
type ProblemObject struct {
	_    struct{} `nullable:"true"`
	Kind string   `enum:"node,user,authKey,apiKey,oauthClient,authRequest"                              json:"kind"`
	ID   string   `doc:"The ID of the resource; always \"\" for an auth request, whose ID is a secret." json:"id"`
	Name string   `json:"name"`
}

// FieldError is one field or parameter that is not valid.
type FieldError struct {
	Location string `doc:"Where the field is, such as body.tags[2] or query.pageSize." json:"location"`
	Message  string `json:"message"`
}

// HealthMessage is a code with a sentence and its data, the shape of a health
// warning and of a reason in the unhealthy problem.
type HealthMessage struct {
	Code    HealthCode     `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `doc:"Data for this code; {} when it has none." json:"details"`
}

// newProblem builds the problem of c. An unknown code is a fault in v0; it
// answers internal rather than a status of 0.
func newProblem(c Code, detail string) *Problem {
	info, ok := codes[c]
	if !ok {
		log.Error().Str("code", string(c)).Msg("api v0: problem with an unknown code")

		c, info, detail = CodeInternal, codes[CodeInternal], ""
	}

	return &Problem{
		Type:    problemTypeBase + string(c),
		Title:   info.title,
		Status:  info.status,
		Code:    c,
		Detail:  detail,
		Errors:  []FieldError{},
		Details: map[string]any{},
	}
}

// ruleForbidden is the problem of a token that a token rule refuses.
func ruleForbidden(r *tokenRule) *Problem {
	p := newProblem(CodeForbidden, r.why)
	p.Details["scopes"] = []string{}
	p.Details["rule"] = r.name

	return p
}

// forbidden is the problem of a token that lacks scopes.
func forbidden(missing []string) *Problem {
	p := newProblem(
		CodeForbidden,
		"The token lacks the scopes "+strings.Join(missing, ", ")+".",
	)
	p.Details["scopes"] = missing
	p.Details["rule"] = nil

	return p
}

func (p *Problem) Error() string { return string(p.Code) + ": " + p.Detail }

func (p *Problem) GetStatus() int { return p.Status }

func (p *Problem) ContentType(string) string { return problemContentType }

// answer is a code an operation answers of its own. With err set, a
// handler error that is err (errors.Is) answers code with detail; without
// it, the handler returns the *Problem itself. Each operation states its
// answers, so the next resource maps its own errors and inherits none.
type answer struct {
	code   Code
	err    error
	detail string
}

// onError is the answer to a handler error that is err.
func onError(err error, c Code, detail string) answer {
	return answer{code: c, err: err, detail: detail}
}

// mapError is the one path from a handler error to the wire. A *Problem
// with a code the operation declared passes, and so does an error that one
// of own maps; a request that ended answers internal quietly; anything else
// is logged and answered as internal, without its text.
func mapError(ctx context.Context, err error, declared []Code, own []answer) error {
	// A request whose client hung up is no fault of the server. No one reads
	// the answer, so it keeps the code every operation has, and no error is
	// logged.
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		log.Debug().
			Err(err).
			Str(zf.RequestID, middleware.GetReqID(ctx)).
			Msg("api v0: request ended before its answer")

		return newProblem(CodeInternal, "")
	}

	p, ok := errors.AsType[*Problem](err)
	if !ok && errors.Is(err, db.ErrCredentialEnded) {
		// The credential was revoked while its request ran; the write it
		// asked for was refused.
		p, ok = unauthorized(), true
	}

	if !ok {
		for _, a := range own {
			if a.err != nil && errors.Is(err, a.err) {
				p = newProblem(a.code, a.detail)

				break
			}
		}
	}

	if p != nil && slices.Contains(declared, p.Code) {
		if oe, ok := errors.AsType[*objectError](err); ok && p.Object == nil {
			p.Object = &oe.obj
		}

		if de, ok := errors.AsType[*detailsError](err); ok {
			maps.Copy(p.Details, de.details)
		}

		return p
	}

	log.Error().
		Err(err).
		Str(zf.RequestID, middleware.GetReqID(ctx)).
		Msg("api v0: internal error")

	return newProblem(CodeInternal, "")
}

// objectError is an error with the resource it is about.
type objectError struct {
	err error
	obj ProblemObject
}

func (e *objectError) Error() string { return e.err.Error() }

func (e *objectError) Unwrap() error { return e.err }

// detailsError is an error with data for the details of its problem.
type detailsError struct {
	err     error
	details map[string]any
}

func (e *detailsError) Error() string { return e.err.Error() }

func (e *detailsError) Unwrap() error { return e.err }

// about is err with the resource it is about; the problem it maps to names
// obj.
func about(err error, obj ProblemObject) error {
	return &objectError{err: err, obj: obj}
}

// problemTransformer turns huma's own errors (validation, body limits,
// unknown parameters) into a [Problem] and stamps the request ID on every
// problem. Other bodies pass.
func problemTransformer(ctx huma.Context, _ string, v any) (any, error) {
	switch v := v.(type) {
	case *Problem:
		v.RequestID = middleware.GetReqID(ctx.Context())
		challenge(ctx, v)

		return v, nil
	case *huma.ErrorModel:
		p := fromHumaError(v)
		p.RequestID = middleware.GetReqID(ctx.Context())

		return p, nil
	default:
		return v, nil
	}
}

// humaMessages are the starts of huma's own messages, which are fixed text.
// Huma also puts Go error text (a JSON decoder, a parser) into messages;
// those become notValid, and a kept message ends before ": ", where huma
// appends one.
var humaMessages = []string{
	"expected ",
	"unexpected property",
	"unknown query parameter",
	"required ",
	"invalid JSON",
}

const notValid = "is not valid"

func fromHumaError(em *huma.ErrorModel) *Problem {
	c, ok := statusCodes[em.Status]
	if !ok {
		// TestHumaStatuses keeps this from happening with the pinned huma.
		log.Warn().
			Int("status", em.Status).
			Msg("api v0: huma answered a status v0 has no code for")

		c = CodeInternal
	}

	// The detail is ours: huma's can hold a Go error text.
	p := newProblem(c, codes[c].title+".")

	// Only invalid_field names fields; the errors of the others are a Go
	// error's text.
	if c != CodeInvalidField {
		return p
	}

	members := userErrorMembers(em.Errors)
	for _, d := range em.Errors {
		// huma keeps a nil detail for a nil error. Value is dropped: for an
		// unknown field it holds the whole body.
		if d == nil {
			continue
		}

		// A resolver gives a field error of its own. The schema's failure at
		// the same place, which comes first, already names the field.
		if f, ok := d.Value.(userFieldError); ok {
			if !slices.ContainsFunc(
				p.Errors,
				func(prev FieldError) bool { return prev.Location == f.Location },
			) {
				p.Errors = append(p.Errors, f.FieldError)
			}

			continue
		}

		// Huma validates case variants under the schema name. Only report
		// that name when the exact member supplied the failing value.
		if members != nil {
			name := strings.TrimPrefix(d.Location, "body.")
			if _, known := userFieldChecks[name]; known {
				value, sent := members[name]
				if !sent || !reflect.DeepEqual(value, d.Value) || slices.ContainsFunc(
					p.Errors,
					func(prev FieldError) bool { return prev.Location == d.Location },
				) {
					continue
				}
			}
		}

		// The strict decode of bodyFormat names the member in its message.
		if at, ok := strings.CutPrefix(
			d.Message,
			unknownMember,
		); ok &&
			d.Location == "body" {
			p.Errors = append(
				p.Errors,
				FieldError{Location: fieldLocation(at), Message: "unexpected property"},
			)

			continue
		}

		// A missing property is located where it is missing, so a client
		// marks the field without reading the message.
		loc := d.Location
		if name, ok := requiredProperty(d.Message); ok {
			loc += "." + name
		}

		p.Errors = append(
			p.Errors,
			FieldError{Location: fieldLocation(loc), Message: humaMessage(d.Message)},
		)
	}

	// The cap counts what is left after a repeat is dropped.
	if more := len(p.Errors) - maxFieldErrors; more > 0 {
		p.Errors = append(
			p.Errors[:maxFieldErrors],
			FieldError{Message: "and " + strconv.Itoa(more) + " more"},
		)
	}

	return p
}

// requiredProperty is the property huma's message m says is missing. It
// reads m by huma's own format; TestCreateOAuthClient fails if huma
// stops using it.
func requiredProperty(m string) (string, bool) {
	before, after, _ := strings.Cut(validation.MsgExpectedRequiredProperty, "%s")

	name, ok := strings.CutPrefix(m, before)
	if !ok {
		return "", false
	}

	name, ok = strings.CutSuffix(name, after)

	return name, ok && name != ""
}

// maxLocation bounds a location: the name of an unknown field is the
// client's own text.
const maxLocation = 64

// fieldLocation is l as safe to send back and log: printable ASCII, at most
// maxLocation characters, enough for the CLI to say which field it was.
func fieldLocation(l string) string {
	out := []rune(strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}

		return r
	}, l))

	return string(out[:min(len(out), maxLocation)])
}

func humaMessage(m string) string {
	if !slices.ContainsFunc(
		humaMessages,
		func(h string) bool { return strings.HasPrefix(m, h) },
	) {
		return notValid
	}

	m, _, _ = strings.Cut(m, ": ")

	return m
}

// writeProblem answers p outside huma: the router's unknown path and wrong
// method.
func writeProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	p.RequestID = middleware.GetReqID(r.Context())

	w.Header().Set("Content-Type", problemContentType)
	w.WriteHeader(p.Status)
	//nolint:errchkjson // the status is sent; a failed write has no one to tell
	_ = json.NewEncoder(w).Encode(p)
}

// RateLimited answers a request over `api.rate_limit`, in front of v0.
func RateLimited(w http.ResponseWriter, r *http.Request) {
	writeProblem(
		w,
		r,
		newProblem(
			CodeRateLimited,
			"Too many requests from this address; wait and try again.",
		),
	)
}

// writeHumaProblem answers p from a huma middleware, which runs before the
// transformer.
func writeHumaProblem(ctx huma.Context, p *Problem) {
	p.RequestID = middleware.GetReqID(ctx.Context())
	challenge(ctx, p)

	ctx.SetHeader("Content-Type", problemContentType)
	ctx.SetStatus(p.Status)
	//nolint:errchkjson // the status is sent; a failed write has no one to tell
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(p)
}

// challenge sends the scheme a 401 asks for, as RFC 9110 requires.
func challenge(ctx huma.Context, p *Problem) {
	if p.Status == http.StatusUnauthorized {
		ctx.SetHeader("WWW-Authenticate", "Bearer")
	}
}

// HealthCode is the stable code of a health warning or reason. New codes may
// come in any release; a client must accept one it does not know.
type HealthCode string

// The reasons of the unhealthy problem.
const (
	ReasonDatabaseUnreachable HealthCode = "database_unreachable"
	//nolint:gosec // a code, not a secret
	ReasonCredentialCheckBusy HealthCode = "credential_check_busy"
	ReasonAuthRequestsFull    HealthCode = "auth_requests_full"
	ReasonPolicyCheckBusy     HealthCode = "policy_check_busy"
)

// healthReasons is the message of each reason, also on the page of codes.
var healthReasons = map[HealthCode]string{ //nolint:gosec // messages, not secrets
	ReasonDatabaseUnreachable: "The database does not answer.",
	ReasonCredentialCheckBusy: "Every slot for checking an old-format credential hash stayed busy, so the credential was not checked.",
	ReasonAuthRequestsFull:    "The server holds as many waiting auth requests as it may.",
	ReasonPolicyCheckBusy:     "Another policy check ran for as long as this one could wait, so the policy was not checked.",
}

// healthWarningsPage is what each warning of GET /health means and the
// keys of its details, on the page of codes.
var healthWarningsPage = map[HealthCode]string{
	"node_expiry_invalid":      "Nodes hold a key expiry that is not valid. `details`: `count`, how many. The node object says which checks it fails.",
	"node_name_invalid":        "Nodes hold a name that is not valid. `details`: `count`, how many. The node object says which checks it fails.",
	WarningPolicyFileInvalid:   "The policy file was refused when it was read last, at start-up or after it was saved; the last valid policy stays in force until a valid file is saved or reloaded. At start-up there is none before it: a file of zero bytes, or one that is not an object (such as `null`), is in force as no policy, which allows all, as it always was; a file of only white space stops the server; one with a NUL byte is in force as it always was. `POST /policy/reload` answers why. `details`: `{}`.",
	WarningPolicyStoredInvalid: "The stored policy was refused when it was read last, at start-up or by a reload, or a write of `/api/v1` or `/api/v2` stored a text that API v0 refuses: one that is not an object (such as `null`) is in force as no policy, which allows all; one with a NUL byte is in force as written; after a reload, the last valid policy stays in force. A policy write that succeeds ends it. `POST /policy/reload` answers why. `details`: `{}`.",
	WarningPolicyUserAmbiguous: "Texts of the policy in force, such as `alice@`, match more than one user, so each matches nobody. `details`: `count`, how many texts. A dry run of the policy in force names them.",
	WarningPolicyNotStored:     "The policy in force may not be the stored one, which a restart would install: a policy write failed and the stored policy could not be read to tell whether the write landed, or a read of the stored policy found another text than the one in force, byte for byte, that no other warning explains. It holds until a policy write or a reload succeeds, or a read finds the policy in force stored. `details`: `{}`.",
}

// healthCodes are the codes of today, reasons and warnings, listed in the
// document.
var healthCodes = []HealthCode{
	ReasonAuthRequestsFull,
	ReasonCredentialCheckBusy,
	ReasonDatabaseUnreachable,
	ReasonPolicyCheckBusy,
	"node_expiry_invalid",
	"node_name_invalid",
	WarningPolicyNotStored,
	WarningPolicyFileInvalid,
	WarningPolicyStoredInvalid,
	WarningPolicyUserAmbiguous,
}

func (HealthCode) Schema(huma.Registry) *huma.Schema {
	enum := make([]any, len(healthCodes))
	for i, c := range healthCodes {
		enum[i] = string(c)
	}

	return &huma.Schema{Type: huma.TypeString, Enum: enum}
}

// ProblemsPage is docs/ref/api/problems.md, where the type of every problem
// leads: one heading for each code, made from [codes].
func ProblemsPage() []byte {
	var b strings.Builder

	b.WriteString(`# API v0 problem codes

!!! note "Generated page"

    This page is generated from the list of codes in ` + "`hscontrol/api/headscale/v0/problem.go`" + ` by
    ` + "`go run ./cmd/gen-openapi -api headscale/v0`" + `. Edit the list there, not this page.

Every error of ` + "`/api/headscale/v0`" + ` is a problem (RFC 9457). A program reads its ` + "`code`" + `; the
` + "`type`" + ` of the problem leads to the heading of that code here. ` + "`details`" + ` holds the data of the
code, and is ` + "`{}`" + ` when the code has none. ` + "`object`" + ` names the resource the problem is about; for an
auth request its ` + "`id`" + ` is always ` + "`\"\"`" + `, as the auth ID is a secret, and ` + "`name`" + ` is the hostname of a
registration.
`)

	for _, c := range slices.Sorted(maps.Keys(codes)) {
		info := codes[c]

		fmt.Fprintf(&b, "\n## %s { #%s }\n\n", c, c)
		fmt.Fprintf(&b, "- **Status:** %d\n", info.status)
		fmt.Fprintf(&b, "- **Title:** %s\n", info.title)
		fmt.Fprintf(&b, "- **When:** %s\n", info.when)

		if len(info.details) == 0 {
			b.WriteString("- **`details`:** `{}`\n")

			continue
		}

		b.WriteString("- **`details`:**\n")

		for _, d := range info.details {
			fmt.Fprintf(&b, "    - %s\n", d)
		}
	}

	b.WriteString(
		"\n## Token rules { #rules }\n\nThe `rule` of a `forbidden` problem: what an OAuth access token may not do although its scopes allow it. An API key and the unix socket are not held by these rules. The OpenAPI document lists the rules of each operation under `x-token-rules`.\n",
	)

	for _, r := range slices.SortedFunc(slices.Values(tokenRules), func(a, b *tokenRule) int { return strings.Compare(a.name, b.name) }) {
		fmt.Fprintf(&b, "\n### %s { #%s }\n\n%s\n", r.name, r.name, r.why)
	}

	b.WriteString(
		"\n## Warnings of health { #warnings }\n\nThe `code` of each entry in `warnings` of `GET /health`. A client must accept one it does not know.\n",
	)

	for _, w := range slices.Sorted(maps.Keys(healthWarningsPage)) {
		fmt.Fprintf(&b, "\n### %s { #%s }\n\n%s\n", w, w, healthWarningsPage[w])
	}

	b.WriteString(
		"\n## Reasons of unhealthy { #reasons }\n\nThe `code` of each entry in `details.reasons`. A client must accept one it does not know.\n",
	)

	for _, r := range slices.Sorted(maps.Keys(healthReasons)) {
		fmt.Fprintf(&b, "\n### %s { #%s }\n\n%s\n", r, r, healthReasons[r])
	}

	return []byte(b.String())
}
