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
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/test_utils"
)

// dispatchCase is one request sent through the issuer's catch-all routes and
// the response it must produce. The cases pin which logical endpoint each
// method and URL reaches, including the edge cases of the sub-path matching,
// so that the dispatchers can be restructured without changing behavior.
type dispatchCase struct {
	name string
	// engine selects the router: "plain" registers /test/ns and /test;
	// "ambiguous" additionally registers namespaces whose last segment is
	// itself an action name (/test/ns/clients and /test/ns/oidc-cm).
	engine string
	method string
	target string
	// body is sent as the request body. Requests to POST /token use a form
	// body; every other body is JSON.
	body       string
	form       bool
	wantStatus int
	// wantBody is compared to the whole response body when wantExact is
	// set, and must otherwise appear somewhere in it. Each value is chosen
	// to identify the handler that produced the response.
	wantBody  string
	wantExact bool
}

const (
	adminBase  = "/api/v1.0/issuer/admin/ns"
	issuerBase = "/api/v1.0/issuer/ns"

	notFoundBody         = `{"error":"not_found"}`
	methodNotAllowedBody = `{"error":"method_not_allowed"}`
	unknownNamespaceBody = `{"error":"unknown_namespace","error_description":"No issuer configured for the requested namespace"}`
	clientNotFoundBody   = `{"error":"not_found","error_description":"Client not found"}`
	missingRATBody       = `{"error":"invalid_token","error_description":"Missing registration access token"}`
)

// setupDispatchEngines builds the routers used by TestDispatchBehavior. Both
// mirror the production engine's settings that affect routing, and fail the
// test if any handler starts a second response.
func setupDispatchEngines(t *testing.T) map[string]*gin.Engine {
	t.Helper()

	provider, _ := setupIntegration(t)
	db := provider.storage.db
	ctx := context.Background()

	newProvider := func(ns string) *OIDCProvider {
		p, err := NewOIDCProvider(db, IssuerURLForNamespace(ns), 5*time.Minute, ns)
		require.NoError(t, err)
		return p
	}
	addClient := func(p *OIDCProvider, id string) {
		require.NoError(t, p.Storage().CreateClient(ctx, &fosite.DefaultClient{
			ID:            id,
			Secret:        []byte("unused"),
			RedirectURIs:  []string{"https://localhost/callback"},
			GrantTypes:    fosite.Arguments{"authorization_code"},
			ResponseTypes: fosite.Arguments{"code"},
			Scopes:        fosite.Arguments{"openid"},
		}))
	}

	// Client IDs exercising the client-ID capture: one containing a slash,
	// one containing a space, one equal to the "clients" action itself, and
	// one created only so that it can be deleted.
	for _, id := range []string{"abc", "a/b", "a b", "clients", "to-delete"} {
		addClient(provider, id)
	}
	parent := newProvider("/test")
	addClient(parent, "parent-client")
	nsClients := newProvider("/test/ns/clients")
	addClient(nsClients, "inner-client")
	nsOidcCM := newProvider("/test/ns/oidc-cm")

	build := func(providers map[string]*OIDCProvider) *gin.Engine {
		gin.SetMode(gin.TestMode)
		engine := gin.New()
		// Matches web_ui's engine, which answers a known path with an
		// unregistered method with 405 rather than 404.
		engine.HandleMethodNotAllowed = true
		engine.Use(test_utils.FailOnSecondResponse(t))
		engine.Use(func(c *gin.Context) {
			c.Set("User", testUser)
			c.Set("UserId", testUserID)
			c.Set("Groups", testGroups)
			c.Next()
		})
		registry := NewProviderRegistry()
		for ns, p := range providers {
			registry.Register(ns, p)
		}
		RegisterRoutesWithMiddleware(engine, registry)
		RegisterAdminRoutes(engine, registry)
		return engine
	}

	return map[string]*gin.Engine{
		"plain": build(map[string]*OIDCProvider{
			testNamespace: provider,
			"/test":       parent,
		}),
		"ambiguous": build(map[string]*OIDCProvider{
			testNamespace:      provider,
			"/test":            parent,
			"/test/ns/clients": nsClients,
			"/test/ns/oidc-cm": nsOidcCM,
		}),
	}
}

func adminDispatchCases() []dispatchCase {
	ns := adminBase + "/test/ns"
	return []dispatchCase{
		// The five admin endpoints.
		{name: "list", method: http.MethodGet, target: ns + "/clients",
			wantStatus: http.StatusOK, wantBody: `[{"client_id":"test-integration-client"`},
		{name: "create", method: http.MethodPost, target: ns + "/clients", body: `{}`,
			wantStatus: http.StatusBadRequest, wantBody: "At least one grant_type is required"},
		{name: "get", method: http.MethodGet, target: ns + "/clients/abc",
			wantStatus: http.StatusOK, wantBody: `{"client_id":"abc"`},
		{name: "update", method: http.MethodPut, target: ns + "/clients/abc", body: `{"scopes":["openid","wlcg"]}`,
			wantStatus: http.StatusOK, wantBody: `"scopes":["openid","wlcg"]`},
		{name: "delete", method: http.MethodDelete, target: ns + "/clients/to-delete",
			wantStatus: http.StatusNoContent, wantBody: "", wantExact: true},
		{name: "delete-again", method: http.MethodDelete, target: ns + "/clients/to-delete",
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},

		// Unknown client IDs reach the handlers, which report them.
		{name: "get-missing", method: http.MethodGet, target: ns + "/clients/nope",
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},
		{name: "update-missing", method: http.MethodPut, target: ns + "/clients/nope", body: `{}`,
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},

		// Method mismatches: POST on a client is 405 from the dispatcher,
		// but PUT or DELETE on the collection is 404.
		{name: "post-client", method: http.MethodPost, target: ns + "/clients/abc", body: `{}`,
			wantStatus: http.StatusMethodNotAllowed, wantBody: methodNotAllowedBody, wantExact: true},
		{name: "post-client-empty-id", method: http.MethodPost, target: ns + "/clients/", body: `{}`,
			wantStatus: http.StatusMethodNotAllowed, wantBody: methodNotAllowedBody, wantExact: true},
		{name: "put-collection", method: http.MethodPut, target: ns + "/clients", body: `{}`,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "delete-collection", method: http.MethodDelete, target: ns + "/clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "patch-is-gin-405", method: http.MethodPatch, target: ns + "/clients/abc",
			wantStatus: http.StatusMethodNotAllowed, wantBody: "405 method not allowed", wantExact: true},
		{name: "head-is-gin-405", method: http.MethodHead, target: ns + "/clients",
			wantStatus: http.StatusMethodNotAllowed, wantBody: "405 method not allowed", wantExact: true},
		// No OPTIONS route on the admin base, unlike the issuer one.
		{name: "options-is-gin-405", method: http.MethodOptions, target: ns + "/clients",
			wantStatus: http.StatusMethodNotAllowed, wantBody: "405 method not allowed", wantExact: true},

		// The client ID is everything after "clients/", slashes included,
		// and may be empty.
		{name: "id-with-slash", method: http.MethodGet, target: ns + "/clients/a/b",
			wantStatus: http.StatusOK, wantBody: `{"client_id":"a/b"`},
		{name: "id-with-encoded-slash", method: http.MethodGet, target: ns + "/clients/a%2Fb",
			wantStatus: http.StatusOK, wantBody: `{"client_id":"a/b"`},
		{name: "id-with-encoded-space", method: http.MethodGet, target: ns + "/clients/a%20b",
			wantStatus: http.StatusOK, wantBody: `{"client_id":"a b"`},
		{name: "id-named-clients", method: http.MethodGet, target: ns + "/clients/clients",
			wantStatus: http.StatusOK, wantBody: `{"client_id":"clients"`},
		{name: "id-trailing-slash", method: http.MethodGet, target: ns + "/clients/abc/",
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},
		{name: "id-empty", method: http.MethodGet, target: ns + "/clients/",
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},
		{name: "delete-id-empty", method: http.MethodDelete, target: ns + "/clients/",
			wantStatus: http.StatusNotFound, wantBody: clientNotFoundBody, wantExact: true},

		// Sub-paths that are not admin actions.
		{name: "no-action", method: http.MethodGet, target: ns,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "no-action-trailing-slash", method: http.MethodGet, target: ns + "/",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "double-slash", method: http.MethodGet, target: ns + "//clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "case-sensitive", method: http.MethodGet, target: ns + "/Clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "prefix-of-action", method: http.MethodGet, target: ns + "/clientsx",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "issuer-action-on-admin", method: http.MethodGet, target: ns + "/.well-known/openid-configuration",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		// Query strings and encoded separators do not affect matching.
		{name: "list-with-query", method: http.MethodGet, target: ns + "/clients?x=1",
			wantStatus: http.StatusOK, wantBody: `[{"client_id":"test-integration-client"`},
		{name: "list-encoded-separator", method: http.MethodGet, target: adminBase + "/test/ns%2Fclients",
			wantStatus: http.StatusOK, wantBody: `[{"client_id":"test-integration-client"`},

		// Namespace resolution picks the longest registered prefix at a
		// path-segment boundary.
		{name: "parent-namespace-list", method: http.MethodGet, target: adminBase + "/test/clients",
			wantStatus: http.StatusOK, wantBody: `[{"client_id":"parent-client"`},
		{name: "parent-namespace-non-boundary", method: http.MethodGet, target: adminBase + "/test/nsx/clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "unknown-namespace", method: http.MethodGet, target: adminBase + "/unknown/clients",
			wantStatus: http.StatusNotFound, wantBody: unknownNamespaceBody, wantExact: true},
		{name: "root-namespace", method: http.MethodGet, target: adminBase + "/",
			wantStatus: http.StatusNotFound, wantBody: unknownNamespaceBody, wantExact: true},

		// A namespace whose last segment is "clients" shadows the parent
		// namespace's client endpoints: the longest-prefix match claims the
		// "clients" segment as part of the namespace.
		{name: "shadowed-list", engine: "ambiguous", method: http.MethodGet, target: ns + "/clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "shadowed-create", engine: "ambiguous", method: http.MethodPost, target: ns + "/clients", body: `{}`,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "shadowed-get", engine: "ambiguous", method: http.MethodGet, target: ns + "/clients/abc",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "nested-namespace-list", engine: "ambiguous", method: http.MethodGet, target: ns + "/clients/clients",
			wantStatus: http.StatusOK, wantBody: `[{"client_id":"inner-client"`},
	}
}

func issuerDispatchCases() []dispatchCase {
	ns := issuerBase + "/test/ns"
	const discovery = `"device_authorization_endpoint":"https://test-origin.example.com/api/v1.0/issuer/ns/test/ns/device_authorization"`
	return []dispatchCase{
		// Discovery answers GET and POST; JWKS only GET.
		{name: "discovery-get", method: http.MethodGet, target: ns + "/.well-known/openid-configuration",
			wantStatus: http.StatusOK, wantBody: discovery},
		{name: "discovery-post", method: http.MethodPost, target: ns + "/.well-known/openid-configuration",
			wantStatus: http.StatusOK, wantBody: discovery},
		{name: "discovery-put", method: http.MethodPut, target: ns + "/.well-known/openid-configuration",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "discovery-delete", method: http.MethodDelete, target: ns + "/.well-known/openid-configuration",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "discovery-encoded-slash", method: http.MethodGet, target: ns + "/.well-known%2Fopenid-configuration",
			wantStatus: http.StatusOK, wantBody: discovery},
		{name: "discovery-double-slash", method: http.MethodGet, target: ns + "//.well-known/openid-configuration",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "jwks-get", method: http.MethodGet, target: ns + "/.well-known/issuer.jwks",
			wantStatus: http.StatusOK, wantBody: `"keys"`},
		{name: "jwks-post", method: http.MethodPost, target: ns + "/.well-known/issuer.jwks",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		// token is POST only.
		{name: "token-post", method: http.MethodPost, target: ns + "/token", body: "grant_type=client_credentials", form: true,
			wantStatus: http.StatusUnauthorized, wantBody: "no client credentials provided"},
		{name: "token-get", method: http.MethodGet, target: ns + "/token",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "token-trailing-slash", method: http.MethodPost, target: ns + "/token/", body: "grant_type=client_credentials", form: true,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		// authorize answers GET and POST.
		{name: "authorize-get", method: http.MethodGet, target: ns + "/authorize",
			wantStatus: http.StatusUnauthorized, wantBody: "The requested OAuth 2.0 Client does not exist."},
		{name: "authorize-post", method: http.MethodPost, target: ns + "/authorize",
			wantStatus: http.StatusUnauthorized, wantBody: "The requested OAuth 2.0 Client does not exist."},
		{name: "authorize-put", method: http.MethodPut, target: ns + "/authorize",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		{name: "device-authorization-post", method: http.MethodPost, target: ns + "/device_authorization",
			wantStatus: http.StatusUnauthorized, wantBody: "Client authentication required"},
		{name: "device-authorization-get", method: http.MethodGet, target: ns + "/device_authorization",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		// device: GET is the verify page, POST the submission.
		{name: "device-get", method: http.MethodGet, target: ns + "/device",
			wantStatus: http.StatusOK, wantBody: `"csrf_token"`},
		{name: "device-post", method: http.MethodPost, target: ns + "/device", body: `{}`,
			wantStatus: http.StatusForbidden, wantBody: "CSRF validation failed"},
		{name: "device-delete", method: http.MethodDelete, target: ns + "/device",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		{name: "userinfo-get", method: http.MethodGet, target: ns + "/userinfo",
			wantStatus: http.StatusUnauthorized, wantBody: `{"error":"invalid_token"}`, wantExact: true},
		{name: "userinfo-post", method: http.MethodPost, target: ns + "/userinfo",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		{name: "revoke-post", method: http.MethodPost, target: ns + "/revoke",
			wantStatus: http.StatusBadRequest, wantBody: "exactly whitelisted the redirect_uri"},
		{name: "revoke-get", method: http.MethodGet, target: ns + "/revoke",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		{name: "introspect-post", method: http.MethodPost, target: ns + "/introspect",
			wantStatus: http.StatusBadRequest, wantBody: "The POST body can not be empty."},
		{name: "introspect-get", method: http.MethodGet, target: ns + "/introspect",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},

		// Dynamic client registration and RFC 7592 client configuration.
		{name: "register-post", method: http.MethodPost, target: ns + "/oidc-cm", body: `not json`,
			wantStatus: http.StatusBadRequest, wantBody: `{"error":"invalid_client_metadata"}`, wantExact: true},
		{name: "register-get", method: http.MethodGet, target: ns + "/oidc-cm",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "register-put", method: http.MethodPut, target: ns + "/oidc-cm", body: `{}`,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "config-get", method: http.MethodGet, target: ns + "/oidc-cm/abc",
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},
		{name: "config-put", method: http.MethodPut, target: ns + "/oidc-cm/abc", body: `{}`,
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},
		{name: "config-delete", method: http.MethodDelete, target: ns + "/oidc-cm/abc",
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},
		{name: "config-post", method: http.MethodPost, target: ns + "/oidc-cm/abc", body: `{}`,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "config-empty-id", method: http.MethodGet, target: ns + "/oidc-cm/",
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},
		{name: "config-delete-empty-id", method: http.MethodDelete, target: ns + "/oidc-cm/",
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},
		// A client ID ending in the discovery suffix is a client
		// configuration read, not discovery.
		{name: "config-id-like-discovery", method: http.MethodGet, target: ns + "/oidc-cm/a/b/.well-known/openid-configuration",
			wantStatus: http.StatusUnauthorized, wantBody: missingRATBody, wantExact: true},

		// Sub-paths that are not issuer actions.
		{name: "no-action", method: http.MethodGet, target: ns,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "no-action-trailing-slash", method: http.MethodPost, target: ns + "/",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "put-unknown", method: http.MethodPut, target: ns + "/token",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "delete-unknown", method: http.MethodDelete, target: ns + "/token",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "case-sensitive", method: http.MethodPost, target: ns + "/Token",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "admin-action-on-issuer", method: http.MethodGet, target: ns + "/clients",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "patch-is-gin-405", method: http.MethodPatch, target: ns + "/token",
			wantStatus: http.StatusMethodNotAllowed, wantBody: "405 method not allowed", wantExact: true},
		{name: "head-is-gin-405", method: http.MethodHead, target: ns + oidcDiscoverySuffix,
			wantStatus: http.StatusMethodNotAllowed, wantBody: "405 method not allowed", wantExact: true},

		// Preflights are answered by corsMiddleware before namespace
		// resolution or dispatch.
		{name: "options", method: http.MethodOptions, target: ns + "/token",
			wantStatus: http.StatusNoContent, wantBody: "", wantExact: true},
		{name: "options-unknown-namespace", method: http.MethodOptions, target: issuerBase + "/unknown/token",
			wantStatus: http.StatusNoContent, wantBody: "", wantExact: true},

		{name: "unknown-namespace", method: http.MethodGet, target: issuerBase + "/unknown/.well-known/openid-configuration",
			wantStatus: http.StatusNotFound, wantBody: unknownNamespaceBody, wantExact: true},
		{name: "parent-namespace-discovery", method: http.MethodGet, target: issuerBase + "/test/.well-known/openid-configuration",
			wantStatus: http.StatusOK, wantBody: `"issuer":"https://test-origin.example.com/api/v1.0/issuer/ns/test"`},

		// A namespace whose last segment is "oidc-cm" shadows the parent
		// namespace's registration endpoints.
		{name: "shadowed-register", engine: "ambiguous", method: http.MethodPost, target: ns + "/oidc-cm", body: `not json`,
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "shadowed-config-get", engine: "ambiguous", method: http.MethodGet, target: ns + "/oidc-cm/abc",
			wantStatus: http.StatusNotFound, wantBody: notFoundBody, wantExact: true},
		{name: "nested-namespace-discovery", engine: "ambiguous", method: http.MethodGet, target: ns + "/oidc-cm/.well-known/openid-configuration",
			wantStatus: http.StatusOK, wantBody: `"issuer":"https://test-origin.example.com/api/v1.0/issuer/ns/test/ns/oidc-cm"`},
	}
}

// TestDispatchBehavior pins which handler each method and URL under the
// issuer and admin catch-all routes reaches, and the response for those
// that reach none.
func TestDispatchBehavior(t *testing.T) {
	engines := setupDispatchEngines(t)

	run := func(t *testing.T, cases []dispatchCase) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				engineName := tc.engine
				if engineName == "" {
					engineName = "plain"
				}
				engine := engines[engineName]
				require.NotNil(t, engine, "unknown engine %q", engineName)

				req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
				if tc.form {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				} else if tc.body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				rec := httptest.NewRecorder()
				engine.ServeHTTP(rec, req)

				body := rec.Body.String()
				assert.Equal(t, tc.wantStatus, rec.Code, "body: %s", body)
				if tc.wantExact {
					assert.Equal(t, tc.wantBody, body)
				} else {
					assert.Contains(t, body, tc.wantBody)
				}
			})
		}
	}

	// The admin cases run in order: "delete-again" relies on "delete".
	t.Run("admin", func(t *testing.T) { run(t, adminDispatchCases()) })
	t.Run("issuer", func(t *testing.T) { run(t, issuerDispatchCases()) })
}

// TestDispatchClientConfigurationID pins the client ID that the RFC 7592
// client configuration endpoint receives: everything after "oidc-cm/",
// including any further slashes. TestDispatchBehavior's oidc-cm cases stop at
// the missing registration access token, before the ID is read, so this test
// uses a real registered client and its token: only the exact ID is
// accepted.
func TestDispatchClientConfigurationID(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	reg := registerDynamicClient(t, httpClient, ts.URL, "dispatch-id-test")
	clientID := reg["client_id"].(string)
	rat := reg["registration_access_token"].(string)
	base := ts.URL + "/api/v1.0/issuer/ns/test/ns/oidc-cm/"

	cases := []struct {
		name       string
		target     string
		wantStatus int
	}{
		{"exact-id", base + clientID, http.StatusOK},
		// The trailing slash and the extra segment are part of the ID,
		// which then names no registered client.
		{"trailing-slash", base + clientID + "/", http.StatusUnauthorized},
		{"extra-segment", base + clientID + "/extra", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.target, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+rat)
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, tc.wantStatus, resp.StatusCode)
		})
	}
}

func TestNewSubRouterRejectsBadTables(t *testing.T) {
	noop := func(*gin.Context) {}
	tests := []struct {
		name    string
		routes  []subRoute
		wantErr string
	}{
		{name: "nil-handler", routes: []subRoute{{http.MethodGet, "a", nil}}, wantErr: "nil handler"},
		{name: "param-not-final", routes: []subRoute{{http.MethodGet, "a/{id...}/b", noop}}, wantErr: "final"},
		{name: "param-not-rest", routes: []subRoute{{http.MethodGet, "a/{id}", noop}}, wantErr: "final"},
		{name: "param-mid-segment", routes: []subRoute{{http.MethodGet, "a{id...}", noop}}, wantErr: "final"},
		{name: "param-unnamed", routes: []subRoute{{http.MethodGet, "a/{...}", noop}}, wantErr: "invalid parameter name"},
		{name: "param-namespace", routes: []subRoute{{http.MethodGet, "a/{namespace...}", noop}}, wantErr: "reserved"},
		{name: "param-path", routes: []subRoute{{http.MethodGet, "a/{path...}", noop}}, wantErr: "reserved"},
		{name: "leading-slash", routes: []subRoute{{http.MethodGet, "/a", noop}}, wantErr: "must not start"},
		{name: "stray-brace", routes: []subRoute{{http.MethodGet, "a}", noop}}, wantErr: "unbalanced"},
		{name: "stray-brace-before-param", routes: []subRoute{{http.MethodGet, "a}/{id...}", noop}}, wantErr: "unbalanced"},
		{name: "duplicate-literal", routes: []subRoute{
			{http.MethodGet, "a", noop}, {http.MethodGet, "a", noop}}, wantErr: "overlaps"},
		{name: "literal-under-param", routes: []subRoute{
			{http.MethodGet, "a/{id...}", noop}, {http.MethodGet, "a/b", noop}}, wantErr: "overlaps"},
		{name: "nested-params", routes: []subRoute{
			{http.MethodGet, "a/{id...}", noop}, {http.MethodGet, "a/b/{id...}", noop}}, wantErr: "overlaps"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newSubRouter(tc.routes)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	// Distinct methods, and a literal beside a parameter route on the same
	// prefix without its slash, do not overlap.
	_, err := newSubRouter([]subRoute{
		{http.MethodGet, "a", noop},
		{http.MethodPost, "a", noop},
		{http.MethodGet, "a/{id...}", noop},
		{http.MethodPut, "a/{id...}", noop},
	})
	require.NoError(t, err)
}

// TestSubRouterSetsPathParams checks that a dispatched handler sees the
// resolved namespace and the captured sub-path parameter through ctx.Param,
// as it would on a dedicated Gin route.
func TestSubRouterSetsPathParams(t *testing.T) {
	type seen struct {
		namespace   string
		clientID    string
		hasClientID bool
		other       string
	}
	var got seen
	record := func(ctx *gin.Context) {
		clientID, hasClientID := ctx.Params.Get("clientId")
		got = seen{ctx.Param("namespace"), clientID, hasClientID, ctx.Param("other")}
		ctx.Status(http.StatusNoContent)
	}
	router := mustSubRouter([]subRoute{
		{http.MethodGet, "items", record},
		{http.MethodGet, "items/{clientId...}", record},
	})

	registry := NewProviderRegistry()
	registry.Register("/a/b", &OIDCProvider{Namespace: "/a/b"})
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(test_utils.FailOnSecondResponse(t))
	router.mount(engine.Group("/ns", namespaceMiddleware(registry)))

	tests := []struct {
		target string
		want   seen
	}{
		{"/ns/a/b/items", seen{namespace: "/a/b"}},
		{"/ns/a/b/items/x", seen{namespace: "/a/b", clientID: "x", hasClientID: true}},
		{"/ns/a/b/items/x/y/", seen{namespace: "/a/b", clientID: "x/y/", hasClientID: true}},
		// An empty capture is still set, unlike the literal "items" route.
		{"/ns/a/b/items/", seen{namespace: "/a/b", hasClientID: true}},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			got = seen{other: "not called"}
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))
			require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
			assert.Equal(t, tc.want, got)
		})
	}

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ns/a/b/nothing", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, `{"error":"not_found"}`, rec.Body.String())
}

// TestSubRouterMountRegistersTableMethods checks that mount registers the
// catch-all for exactly the methods in the table: an entry for any method is
// reachable, and a method no entry uses is never routed to the subRouter.
func TestSubRouterMountRegistersTableMethods(t *testing.T) {
	ok := func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) }
	router := mustSubRouter([]subRoute{
		{http.MethodGet, "items", ok},
		{http.MethodPatch, "items", ok},
	})

	registry := NewProviderRegistry()
	registry.Register("/a", &OIDCProvider{Namespace: "/a"})
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.HandleMethodNotAllowed = true
	engine.Use(test_utils.FailOnSecondResponse(t))
	router.mount(engine.Group("/ns", namespaceMiddleware(registry)))

	for method, want := range map[string]int{
		http.MethodGet:    http.StatusNoContent,
		http.MethodPatch:  http.StatusNoContent,
		http.MethodPut:    http.StatusMethodNotAllowed,
		http.MethodDelete: http.StatusMethodNotAllowed,
	} {
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, httptest.NewRequest(method, "/ns/a/items", nil))
		assert.Equal(t, want, rec.Code, method)
	}
}
