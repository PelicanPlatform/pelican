/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you
 * may not use this file except in compliance with the License.  You may
 * obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************/

package httpapi

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
)

// Response is the output of a Mount handler whose success status is the
// operation's DefaultStatus (200 unless set). Body is written exactly as
// ctx.JSON(status, Body) would write it.
type Response[T any] struct {
	Body T
}

// StatusResponse is like Response, but the handler picks the success status
// at run time. Document each status the handler can return with
// ResponseBody.
type StatusResponse[T any] struct {
	Status int
	Body   T
}

// OK wraps body in a Response.
func OK[T any](body T) *Response[T] {
	return &Response[T]{Body: body}
}

// Handler is the signature of a typed endpoint implementation. ctx carries
// the *gin.Context, available through GinContext, so existing helpers that
// take a Gin context keep working.
//
// A handler may also write its response directly through the Gin context
// and then return (nil, nil); Huma then leaves the response alone. That is
// how error paths that were not converted to return an error keep their
// exact behavior.
type Handler[I, O any] func(ctx context.Context, input *I) (*O, error)

// Router is the subset of a Gin router that routes are mounted on;
// *gin.Engine and *gin.RouterGroup both satisfy it.
type Router interface {
	gin.IRoutes
	BasePath() string
}

// Route is a declared endpoint. I describes its path, query and header
// parameters (Huma `path:"..."`, `query:"..."`, `header:"..."` tags); O is
// its success output, normally Response[T].
type Route[I, O any] struct {
	op        huma.Operation
	opts      []Option
	wildcards map[string]bool
}

// Option adjusts an operation's documentation as it is built.
type Option func(*builder)

type builder struct {
	op        *huma.Operation
	registry  huma.Registry
	wildcards map[string]bool
}

var (
	catalogMu   sync.Mutex
	catalog     = huma.NewAPI(newConfig(), nopAdapter{})
	catalogKeys = map[string]string{}
)

// Spec returns the OpenAPI document for every route defined in the
// packages linked into this binary.
func Spec() *huma.OpenAPI {
	return catalog.OpenAPI()
}

// Define declares an endpoint and adds it to the OpenAPI catalog. Call it
// from a package-level var so the catalog is complete before main runs:
//
//	var getGroupRoute = httpapi.Define[GetGroupInput, httpapi.Response[GroupView]](huma.Operation{
//		OperationID: "getGroup",
//		Method:      http.MethodGet,
//		Path:        "/api/v1.0/groups/{id}",
//		Tags:        []string{httpapi.TagGroups},
//		Summary:     "Get a group",
//	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusNotFound))
//
// op.Path is the full path, with OpenAPI-style {param} placeholders.
// Define panics on a malformed or duplicate operation, which surfaces at
// start-up and in the spec generator's tests.
func Define[I, O any](op huma.Operation, opts ...Option) *Route[I, O] {
	r := &Route[I, O]{op: op, opts: opts}
	if op.OperationID == "" {
		panic(fmt.Sprintf("httpapi: %s %s has no OperationID", op.Method, op.Path))
	}
	if !strings.HasPrefix(op.Path, "/") {
		panic(fmt.Sprintf("httpapi: %s path %q must be absolute", op.OperationID, op.Path))
	}
	if len(op.Tags) == 0 {
		panic(fmt.Sprintf("httpapi: %s has no tag", op.OperationID))
	}
	for _, tag := range op.Tags {
		if !knownTag(tag) {
			panic(fmt.Sprintf("httpapi: %s uses unknown tag %q; add it to specTags", op.OperationID, tag))
		}
	}

	checkSchemaMatchesJSON(op.OperationID+" input", reflect.TypeFor[I]())
	checkSchemaMatchesJSON(op.OperationID+" output", reflect.TypeFor[O]())

	catalogMu.Lock()
	defer catalogMu.Unlock()
	key := op.Method + " " + op.Path
	if prev, ok := catalogKeys[key]; ok {
		panic(fmt.Sprintf("httpapi: %s duplicates %s (%s)", op.OperationID, prev, key))
	}
	if prev, ok := catalogKeys["id:"+op.OperationID]; ok {
		panic(fmt.Sprintf("httpapi: operation ID %s is used by both %s and %s", op.OperationID, prev, key))
	}
	catalogKeys[key] = op.OperationID
	catalogKeys["id:"+op.OperationID] = key

	built, wildcards := r.build(catalog.OpenAPI().Components.Schemas)
	r.wildcards = wildcards
	huma.Register(catalog, built, func(context.Context, *I) (*O, error) {
		panic("httpapi: catalog operations are never served")
	})
	return r
}

// build returns a fresh copy of the operation with all options applied.
// huma.Register mutates the operation it is given, so every registration
// gets its own copy.
func (r *Route[I, O]) build(registry huma.Registry) (huma.Operation, map[string]bool) {
	op := r.op
	op.Responses = maps.Clone(r.op.Responses)
	op.Tags = slices.Clone(r.op.Tags)
	op.Security = slices.Clone(r.op.Security)
	b := &builder{op: &op, registry: registry, wildcards: map[string]bool{}}
	for _, opt := range r.opts {
		opt(b)
	}
	return op, b.wildcards
}

// ginPath converts the route's OpenAPI path to a Gin path relative to base.
func (r *Route[I, O]) ginPath(base string) string {
	full := r.op.Path
	base = strings.TrimSuffix(base, "/")
	if !strings.HasPrefix(full, base) {
		panic(fmt.Sprintf("httpapi: cannot mount %s (%s) under %q", r.op.OperationID, full, base))
	}
	rel := full[len(base):]
	segments := strings.Split(rel, "/")
	for i, seg := range segments {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			name := seg[1 : len(seg)-1]
			if r.wildcards[name] {
				segments[i] = "*" + name
			} else {
				segments[i] = ":" + name
			}
		}
	}
	return strings.Join(segments, "/")
}

// Mount serves the route on router with a typed handler. middleware runs
// before the handler, exactly as it would in router.Handle(method, path,
// middleware..., handler).
func (r *Route[I, O]) Mount(router Router, handler Handler[I, O], middleware ...gin.HandlerFunc) {
	handlers := append(slices.Clone(middleware), r.GinHandler(handler))
	router.Handle(r.op.Method, r.ginPath(router.BasePath()), handlers...)
}

// GinHandler adapts a typed handler to a gin.HandlerFunc that parses the
// route's parameters and writes its response. Mount uses it; tests can call
// it directly on a Gin test context, the way they called the Gin handler
// this replaced. Path parameters are read with c.Param, so a test context
// must set c.Params itself.
func (r *Route[I, O]) GinHandler(handler Handler[I, O]) gin.HandlerFunc {
	adapter := &capturingAdapter{}
	api := huma.NewAPI(newConfig(), adapter)
	op, _ := r.build(api.OpenAPI().Components.Schemas)
	// A documented request body would make Huma read, parse and validate
	// the body before the handler runs. Handlers read it through Gin, so it
	// is documented only in the catalog.
	op.RequestBody = nil
	// Parameters are parsed but never validated: handlers do their own
	// checks, and a constraint here would reject requests they used to
	// accept. It also lets a dispatcher invoke the handler on a context
	// whose Gin params do not match the documented path.
	op.SkipValidateParams = true
	fallbackStatus := statusFallback[O](op.DefaultStatus)
	huma.Register(api, op, func(ctx context.Context, in *I) (*O, error) {
		out, err := handler(ctx, in)
		if out == nil && err == nil {
			if c := GinContext(ctx); c != nil {
				c.Set(handledKey, true)
			}
		}
		if out != nil && fallbackStatus != nil {
			fallbackStatus(out)
		}
		return out, err
	})
	return adapter.ginHandler
}

// statusFallback returns a function that replaces a zero Status field in
// an output (StatusResponse and the like) with the operation's default
// status, or nil if O has no such field. Huma would otherwise send status
// 0, which Gin turns into a 200 that the documentation may not list.
func statusFallback[O any](defaultStatus int) func(*O) {
	field, ok := reflect.TypeFor[O]().FieldByName("Status")
	if !ok || field.Type.Kind() != reflect.Int {
		return nil
	}
	if defaultStatus == 0 {
		// Huma's rule for an operation without an explicit default.
		defaultStatus = http.StatusNoContent
		if _, hasBody := reflect.TypeFor[O]().FieldByName("Body"); hasBody {
			defaultStatus = http.StatusOK
		}
	}
	return func(out *O) {
		status := reflect.ValueOf(out).Elem().FieldByIndex(field.Index)
		if status.Int() == 0 {
			status.SetInt(int64(defaultStatus))
		}
	}
}

// MountGin serves the route on router with a plain Gin handler. Use it only
// for responses a Go type cannot describe (redirects, file downloads,
// streams, proxies); the documentation then comes entirely from the route's
// declared types and options.
func (r *Route[I, O]) MountGin(router Router, handler gin.HandlerFunc, middleware ...gin.HandlerFunc) {
	handlers := append(slices.Clone(middleware), handler)
	router.Handle(r.op.Method, r.ginPath(router.BasePath()), handlers...)
}

// Errors documents error statuses the handler can return, each with the
// standard {"status": "error", "msg": "..."} body.
func Errors(statuses ...int) Option {
	return func(b *builder) {
		schema := b.registry.Schema(reflect.TypeFor[APIError](), true, "")
		for _, status := range statuses {
			b.response(status, http.StatusText(status), schema)
		}
	}
}

// ResponseBody documents an additional response whose body is a T, for
// example a second success status of a StatusResponse handler or an error
// with a non-standard body. Use NoBody for a response without content.
func ResponseBody[T any](status int, description string) Option {
	return func(b *builder) {
		var schema *huma.Schema
		if reflect.TypeFor[T]() != reflect.TypeFor[NoBody]() {
			checkSchemaMatchesJSON(b.op.OperationID+" response", reflect.TypeFor[T]())
			schema = b.registry.Schema(reflect.TypeFor[T](), true, "")
		}
		b.response(status, description, schema)
	}
}

// NoBody is used with ResponseBody to document a response without content.
type NoBody struct{}

func (b *builder) response(status int, description string, schema *huma.Schema) {
	if b.op.Responses == nil {
		b.op.Responses = map[string]*huma.Response{}
	}
	resp := &huma.Response{Description: description}
	if schema != nil {
		resp.Content = map[string]*huma.MediaType{"application/json": {Schema: schema}}
	}
	b.op.Responses[strconv.Itoa(status)] = resp
}

// RequestBody documents a JSON request body of type T. Huma does not read
// or validate the body: the handler keeps reading it through the Gin context
// (ctx.ShouldBindJSON and friends), so binding behavior is unchanged. T must
// be the type the handler decodes into.
func RequestBody[T any](required bool) Option {
	return func(b *builder) {
		checkSchemaMatchesJSON(b.op.OperationID+" request body", reflect.TypeFor[T]())
		b.op.RequestBody = &huma.RequestBody{
			Required: required,
			Content: map[string]*huma.MediaType{
				"application/json": {Schema: b.registry.Schema(reflect.TypeFor[T](), true, "")},
			},
		}
	}
}

// Wildcard marks the {name} path parameter, which must be the last path
// segment, as a Gin catch-all (*name). Its value then starts with "/" and
// may contain further slashes.
func Wildcard(name string) Option {
	return func(b *builder) {
		b.wildcards[name] = true
	}
}

// Description prefixes used by the access-control options; they match the
// conventions of the hand-written spec this package replaced.
const (
	authRequiredNote  = "`Authentication Required`"
	adminRequiredNote = "`Admin privilege Required`"
	userAdminNote     = "`User Admin Required`"
)

func (b *builder) secure(notes ...string) {
	b.op.Security = []map[string][]string{{securityCookie: {}}, {securityBearer: {}}}
	prefix := strings.Join(notes, " ")
	if b.op.Description == "" {
		b.op.Description = prefix
	} else if !strings.Contains(b.op.Description, prefix) {
		b.op.Description = prefix + "\n\n" + b.op.Description
	}
}

// AuthRequired documents that the endpoint needs a logged-in user (the
// `login` cookie or a bearer token).
func AuthRequired() Option {
	return func(b *builder) { b.secure(authRequiredNote) }
}

// AdminRequired documents that the endpoint needs a server administrator.
func AdminRequired() Option {
	return func(b *builder) { b.secure(authRequiredNote, adminRequiredNote) }
}

// UserAdminRequired documents that the endpoint needs a user administrator
// (or a server administrator).
func UserAdminRequired() Option {
	return func(b *builder) { b.secure(authRequiredNote, userAdminNote) }
}
