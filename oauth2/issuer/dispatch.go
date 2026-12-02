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

package issuer

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// A namespace may contain slashes ("/data/analysis"), so Gin's router cannot
// express a route such as /ns/:namespace/clients/:clientId. The issuer and
// admin routes are therefore each one Gin catch-all (/*path), whose
// namespaceMiddleware resolves the namespace by longest registered prefix.
// What follows the namespace (the "sub-path") is routed by a subRouter, an
// explicit table of the endpoints reachable under every namespace. Before
// calling the endpoint's handler, the subRouter adds the path parameters a
// dedicated route would have: "namespace", and the parameter of the matched
// pattern, if any. Like the registry's "prefix", "namespace" keeps its
// leading slash ("/data/analysis"), so a declared route writes it as
// /ns{namespace}/clients/{clientId}. Handlers use the provider's namespace
// today; the "namespace" parameter is there for declared routes, which read
// their inputs from path parameters. Group middleware runs before the
// subRouter, so it sees neither parameter, only "path".

// subRoute is one endpoint served under a namespace.
//
// pattern is the sub-path after the namespace, without its leading slash. It
// is either a literal ("clients"), which must equal the sub-path exactly, or
// a literal prefix followed by a final "{name...}" segment
// ("clients/{clientId...}"), which matches any sub-path that starts with the
// prefix and captures the remainder, which may be empty and may contain
// slashes, into the path parameter name.
type subRoute struct {
	method  string
	pattern string
	handler gin.HandlerFunc
}

// compiledSubRoute is a subRoute with its pattern split into its parts.
type compiledSubRoute struct {
	subRoute
	// prefix is the whole literal pattern, or the part before the
	// "{name...}" segment (ending in "/") when param is set.
	prefix string
	param  string
}

// match reports whether the route serves the sub-path, and the captured
// parameter value if the pattern has one.
func (r compiledSubRoute) match(subPath string) (string, bool) {
	if r.param == "" {
		return "", subPath == r.prefix
	}
	if !strings.HasPrefix(subPath, r.prefix) {
		return "", false
	}
	return subPath[len(r.prefix):], true
}

// overlaps reports whether some request could match both routes. Because
// the table rejects overlapping routes, the order of its entries never
// decides which handler serves a request.
func (r compiledSubRoute) overlaps(o compiledSubRoute) bool {
	if r.method != o.method {
		return false
	}
	switch {
	case r.param == "" && o.param == "":
		return r.prefix == o.prefix
	case r.param == "":
		return strings.HasPrefix(r.prefix, o.prefix)
	case o.param == "":
		return strings.HasPrefix(o.prefix, r.prefix)
	default:
		return strings.HasPrefix(r.prefix, o.prefix) || strings.HasPrefix(o.prefix, r.prefix)
	}
}

// compileSubRoute validates a subRoute's pattern and splits it.
func compileSubRoute(r subRoute) (compiledSubRoute, error) {
	c := compiledSubRoute{subRoute: r, prefix: r.pattern}
	if r.handler == nil {
		return c, fmt.Errorf("%s %q: nil handler", r.method, r.pattern)
	}
	if strings.HasPrefix(r.pattern, "/") {
		// The sub-path a pattern is matched against has no leading slash.
		return c, fmt.Errorf("%s %q: a pattern must not start with \"/\"", r.method, r.pattern)
	}
	open := strings.Index(r.pattern, "{")
	literal := r.pattern
	if open >= 0 {
		literal = r.pattern[:open]
	}
	if strings.Contains(literal, "}") {
		return c, fmt.Errorf("%s %q: unbalanced \"}\"", r.method, r.pattern)
	}
	if open < 0 {
		return c, nil
	}
	if !strings.HasSuffix(r.pattern, "...}") || (open > 0 && r.pattern[open-1] != '/') {
		return c, fmt.Errorf("%s %q: a parameter must be a final \"/{name...}\" segment", r.method, r.pattern)
	}
	c.prefix = r.pattern[:open]
	c.param = r.pattern[open+1 : len(r.pattern)-len("...}")]
	if c.param == "" || strings.ContainsAny(c.param, "{}/") {
		return c, fmt.Errorf("%s %q: invalid parameter name %q", r.method, r.pattern, c.param)
	}
	if c.param == "namespace" || c.param == "path" {
		// Gin's ctx.Param returns the first parameter with a name, so a
		// pattern parameter named like one already set would be shadowed.
		return c, fmt.Errorf("%s %q: parameter name %q is reserved", r.method, r.pattern, c.param)
	}
	return c, nil
}

// subRouter dispatches a catch-all route's sub-path to the endpoint in its
// table that serves it.
type subRouter struct {
	routes []compiledSubRoute
}

// newSubRouter compiles a route table. It returns an error if a pattern is
// malformed or if two routes could match the same request.
func newSubRouter(routes []subRoute) (*subRouter, error) {
	sr := &subRouter{}
	for _, r := range routes {
		c, err := compileSubRoute(r)
		if err != nil {
			return nil, err
		}
		for _, prev := range sr.routes {
			if c.overlaps(prev) {
				return nil, fmt.Errorf("%s %q overlaps %s %q", c.method, c.pattern, prev.method, prev.pattern)
			}
		}
		sr.routes = append(sr.routes, c)
	}
	return sr, nil
}

// mount registers sr on group as its /*path catch-all, once for each method
// in sr's table, so every entry is reachable and no other method reaches sr.
func (sr *subRouter) mount(group gin.IRoutes) {
	mounted := map[string]bool{}
	for _, r := range sr.routes {
		if !mounted[r.method] {
			mounted[r.method] = true
			group.Handle(r.method, "/*path", sr.handle)
		}
	}
}

// mustSubRouter is newSubRouter for the package's fixed route tables, which
// are checked when the package is initialized.
func mustSubRouter(routes []subRoute) *subRouter {
	sr, err := newSubRouter(routes)
	if err != nil {
		panic("issuer: invalid route table: " + err.Error())
	}
	return sr
}

// find returns the route that serves method and subPath, with the value
// captured for its parameter.
func (sr *subRouter) find(method, subPath string) (compiledSubRoute, string, bool) {
	for _, r := range sr.routes {
		if r.method != method {
			continue
		}
		if value, ok := r.match(subPath); ok {
			return r, value, true
		}
	}
	return compiledSubRoute{}, "", false
}

// handle is the Gin handler for a /*path catch-all route served by sr. It
// must run after namespaceMiddleware. Before calling the endpoint's handler
// it adds the "namespace" path parameter, the resolved namespace, and the
// pattern's parameter, if any, so handlers read them with ctx.Param as with
// any Gin route.
//
// A request that no route serves gets 404 {"error":"not_found"}.
func (sr *subRouter) handle(ctx *gin.Context) {
	provider := GetProvider(ctx)
	if provider == nil {
		ctx.JSON(http.StatusNotFound, gin.H{"error": "no provider"})
		return
	}

	subPath := strings.TrimPrefix(strings.TrimPrefix(ctx.Param("path"), provider.Namespace), "/")
	route, value, ok := sr.find(ctx.Request.Method, subPath)
	if !ok {
		ctx.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	ctx.Params = append(ctx.Params, gin.Param{Key: "namespace", Value: provider.Namespace})
	if route.param != "" {
		ctx.Params = append(ctx.Params, gin.Param{Key: route.param, Value: value})
	}
	route.handler(ctx)
}

// issuerRouter serves the OIDC endpoints under /api/v1.0/issuer/ns/*path.
var issuerRouter = mustSubRouter([]subRoute{
	{http.MethodGet, strings.TrimPrefix(oidcDiscoverySuffix, "/"), handleIssuerDiscovery},
	{http.MethodPost, strings.TrimPrefix(oidcDiscoverySuffix, "/"), handleIssuerDiscovery},
	{http.MethodGet, strings.TrimPrefix(oidcJWKSSuffix, "/"), handleNamespaceJWKS},
	{http.MethodPost, "token", handleToken},
	{http.MethodGet, "authorize", handleAuthorize},
	{http.MethodPost, "authorize", handleAuthorize},
	{http.MethodPost, "device_authorization", handleDeviceAuthorization},
	{http.MethodGet, "device", handleDeviceVerify},
	{http.MethodPost, "device", handleDeviceVerifySubmit},
	{http.MethodGet, "userinfo", handleUserInfo},
	{http.MethodPost, "revoke", handleRevoke},
	{http.MethodPost, "introspect", handleIntrospect},
	// RFC 7591 dynamic client registration and RFC 7592 client
	// configuration.
	{http.MethodPost, "oidc-cm", handleDynamicClientRegistration},
	{http.MethodGet, "oidc-cm/{clientId...}", handleClientConfigurationRead},
	{http.MethodPut, "oidc-cm/{clientId...}", handleClientConfigurationUpdate},
	{http.MethodDelete, "oidc-cm/{clientId...}", handleClientConfigurationDelete},
})

// adminRouter serves the admin client-management endpoints under
// /api/v1.0/issuer/admin/ns/*path.
var adminRouter = mustSubRouter([]subRoute{
	{http.MethodGet, "clients", handleAdminListClients},
	{http.MethodPost, "clients", handleAdminCreateClient},
	{http.MethodGet, "clients/{clientId...}", handleAdminGetClient},
	{http.MethodPut, "clients/{clientId...}", handleAdminUpdateClient},
	{http.MethodDelete, "clients/{clientId...}", handleAdminDeleteClient},
	// POST on a client answers this JSON 405; kept for compatibility. A
	// request no entry serves gets the router's JSON 404 instead. A method
	// Gin does not route to this catch-all at all (such as PATCH) never
	// reaches the router: on the server's engine, which sets
	// HandleMethodNotAllowed, it gets Gin's plain-text 405.
	{http.MethodPost, "clients/{clientId...}", handleAdminClientMethodNotAllowed},
})

// handleAdminClientMethodNotAllowed answers POST on a single admin client.
func handleAdminClientMethodNotAllowed(ctx *gin.Context) {
	ctx.JSON(http.StatusMethodNotAllowed, gin.H{"error": "method_not_allowed"})
}
