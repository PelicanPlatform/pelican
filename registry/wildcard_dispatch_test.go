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

package registry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// dispatchCase is one request to the registry API's catch-all routes and the
// response it must get. Exactly one of the body expectations is set.
type dispatchCase struct {
	method string // GET when empty
	path   string // appended to /api/v1.0/registry
	status int

	body            string // the exact JSON body
	text            string // the exact plain-text body
	namespace       string // the registration of this prefix, as JSON
	jwksOf          string // the public JWKS of this prefix's registration
	serverOf        string // the server that registered this prefix
	allowedPrefixes bool   // the allowed-prefixes-for-caches map
	allNamespaces   bool   // the list of all registrations
}

// TestRegistryWildcardDispatch pins which logic each URL under
// /api/v1.0/registry reaches through the GET and DELETE catch-all routes, and
// with which namespace prefix. Origins and caches of other Pelican versions
// call these URLs, so the mapping must not change; quirks are kept on purpose
// and marked as such.
func TestRegistryWildcardDispatch(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://registry.example.com"))

	approved := server_structs.AdminMetadata{
		SiteName:    "site",
		Institution: "institution",
		Status:      server_structs.RegApproved,
	}
	for _, prefix := range []string{
		"/foo",
		"/foo/bar",
		"/foo bar",
		// A namespace whose prefix looks like the server sub-route.
		"/server/ns",
		"/origins/host1.example.com",
		"/caches/cache1.example.com",
	} {
		jwks, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		md := approved
		md.SiteName = "site" + prefix
		ns := server_structs.Registration{Prefix: prefix, Pubkey: jwks, AdminMetadata: md}
		require.NoError(t, AddRegistration(&ns), prefix)
	}

	notFound := func(prefix string) string {
		return failedResp(t, "namespace prefix '"+prefix+"', was not found")
	}
	openidNotFound := func(prefix string) string {
		return failedResp(t, "The requested prefix "+prefix+" does not exist in the registry's database")
	}
	serverLookupFailed := func(prefix string) string {
		return failedResp(t, `Failed to get server by prefix: failed to get registration by prefix: `+prefix+
			`: registration with prefix "`+prefix+`" not found in database`)
	}

	cases := []dispatchCase{
		// The exact route, not the catch-all.
		{path: "", status: http.StatusOK, allNamespaces: true},

		// Namespace lookup: the default. The prefix is path.Clean'ed.
		{path: "/", status: http.StatusNotFound, body: notFound("/")},
		{path: "/foo", status: http.StatusOK, namespace: "/foo"},
		{path: "/foo/", status: http.StatusOK, namespace: "/foo"},
		{path: "/foo/bar", status: http.StatusOK, namespace: "/foo/bar"},
		{path: "/foo//bar", status: http.StatusOK, namespace: "/foo/bar"},
		{path: "/foo/./bar", status: http.StatusOK, namespace: "/foo/bar"},
		{path: "/foo/baz/../bar", status: http.StatusOK, namespace: "/foo/bar"},
		{path: "/foo%2Fbar", status: http.StatusOK, namespace: "/foo/bar"},
		{path: "/foo%20bar", status: http.StatusOK, namespace: "/foo bar"},
		{path: "/foo?x=1", status: http.StatusOK, namespace: "/foo"},
		{path: "/FOO", status: http.StatusNotFound, body: notFound("/FOO")},
		{path: "/nope", status: http.StatusNotFound, body: notFound("/nope")},
		{path: "/origins/host1.example.com", status: http.StatusOK, namespace: "/origins/host1.example.com"},
		// GET does not see the POST-only sub-routes.
		{path: "/checkNamespaceExists", status: http.StatusNotFound, body: notFound("/checkNamespaceExists")},
		{path: "/namespaces/check/status", status: http.StatusNotFound, body: notFound("/namespaces/check/status")},

		// Issuer JWKS: any path ending in /.well-known/issuer.jwks; the prefix
		// is what comes before it, not cleaned.
		{path: "/foo/.well-known/issuer.jwks", status: http.StatusOK, jwksOf: "/foo"},
		{path: "/foo/bar/.well-known/issuer.jwks", status: http.StatusOK, jwksOf: "/foo/bar"},
		{path: "/foo%2F.well-known%2Fissuer.jwks", status: http.StatusOK, jwksOf: "/foo"},
		{path: "/server/ns/.well-known/issuer.jwks", status: http.StatusOK, jwksOf: "/server/ns"},
		{path: "/origins/host1.example.com/.well-known/issuer.jwks", status: http.StatusOK, jwksOf: "/origins/host1.example.com"},
		{path: "/.well-known/issuer.jwks", status: http.StatusNotFound, body: notFound("")},
		{path: "/nope/.well-known/issuer.jwks", status: http.StatusNotFound, body: notFound("/nope")},
		// Quirk: not cleaned, so a doubled slash misses the registration.
		{path: "/foo//.well-known/issuer.jwks", status: http.StatusNotFound, body: notFound("/foo/")},
		// A trailing slash falls through to the namespace lookup.
		{path: "/foo/.well-known/issuer.jwks/", status: http.StatusNotFound, body: notFound("/foo/.well-known/issuer.jwks")},
		// Only the suffix the path ends in counts, so this is a JWKS
		// request for the prefix /foo/.well-known/openid-configuration.
		{path: "/foo/.well-known/openid-configuration/.well-known/issuer.jwks", status: http.StatusNotFound,
			body: notFound("/foo/.well-known/openid-configuration")},

		// OpenID configuration: same matching as the issuer JWKS.
		{path: "/foo/.well-known/openid-configuration", status: http.StatusOK,
			body: `{"jwks_uri":"https://registry.example.com/api/v1.0/registry/foo/.well-known/issuer.jwks"}`},
		{path: "/foo/bar/.well-known/openid-configuration", status: http.StatusOK,
			body: `{"jwks_uri":"https://registry.example.com/api/v1.0/registry/foo/bar/.well-known/issuer.jwks"}`},
		{path: "/server/ns/.well-known/openid-configuration", status: http.StatusOK,
			body: `{"jwks_uri":"https://registry.example.com/api/v1.0/registry/server/ns/.well-known/issuer.jwks"}`},
		{path: "/.well-known/openid-configuration", status: http.StatusNotFound, body: openidNotFound("")},
		{path: "/nope/.well-known/openid-configuration", status: http.StatusNotFound, body: openidNotFound("/nope")},
		{path: "/foo//.well-known/openid-configuration", status: http.StatusNotFound, body: openidNotFound("/foo/")},
		{path: "/foo/.well-known/openid-configuration/", status: http.StatusNotFound,
			body: notFound("/foo/.well-known/openid-configuration")},
		// Only the suffix the path ends in counts, so this is an
		// openid-configuration request for the prefix
		// /foo/.well-known/issuer.jwks.
		{path: "/foo/.well-known/issuer.jwks/.well-known/openid-configuration", status: http.StatusNotFound,
			body: openidNotFound("/foo/.well-known/issuer.jwks")},

		// Allowed prefixes for caches. Quirk: any path ending in
		// /caches/allowedPrefixes matches, whatever comes before it.
		{path: "/caches/allowedPrefixes", status: http.StatusOK, allowedPrefixes: true},
		{path: "/foo/caches/allowedPrefixes", status: http.StatusOK, allowedPrefixes: true},
		{path: "/server/caches/allowedPrefixes", status: http.StatusOK, allowedPrefixes: true},
		{path: "/caches/allowedPrefixes/", status: http.StatusNotFound, body: notFound("/caches/allowedPrefixes")},
		{path: "/caches/allowedPrefixes/.well-known/issuer.jwks", status: http.StatusNotFound, body: notFound("/caches/allowedPrefixes")},

		// Advertised namespaces: this exact path only. No registration here
		// has an auth state, so the list is empty.
		{path: "/namespaces/advertised", status: http.StatusOK, body: `[]`},
		{path: "/namespaces/advertised/", status: http.StatusNotFound, body: notFound("/namespaces/advertised")},
		{path: "/foo/namespaces/advertised", status: http.StatusNotFound, body: notFound("/foo/namespaces/advertised")},

		// Server by prefix: paths starting with /server/; the prefix is the
		// rest, with its leading slash, not cleaned.
		{path: "/server/origins/host1.example.com", status: http.StatusOK, serverOf: "/origins/host1.example.com"},
		{path: "/server/caches/cache1.example.com", status: http.StatusOK, serverOf: "/caches/cache1.example.com"},
		{path: "/server/foo", status: http.StatusNotFound, body: failedResp(t, "Server not found for the given prefix")},
		// Quirks: an unknown prefix is a 500, not a 404, and a trailing
		// slash is not removed.
		{path: "/server/nope", status: http.StatusInternalServerError, body: serverLookupFailed("/nope")},
		{path: "/server/origins/host1.example.com/", status: http.StatusInternalServerError,
			body: serverLookupFailed("/origins/host1.example.com/")},
		{path: "/server/", status: http.StatusInternalServerError, body: serverLookupFailed("/")},
		// Quirk: a namespace under /server/ can't be read by prefix.
		{path: "/server/ns", status: http.StatusInternalServerError, body: serverLookupFailed("/ns")},
		// Without the slash after "server" it is a namespace lookup.
		{path: "/server", status: http.StatusNotFound, body: notFound("/server")},
		{path: "/serverfoo", status: http.StatusNotFound, body: notFound("/serverfoo")},

		// Only GET and DELETE reach a catch-all. This router doesn't set
		// HandleMethodNotAllowed, so Gin answers other methods with its
		// plain-text 404 (the server's engine sends a 405).
		{method: http.MethodPut, path: "/foo", status: http.StatusNotFound, text: "404 page not found"},

		// DELETE: the prefix is the whole sub-path, not cleaned.
		{method: http.MethodDelete, path: "/nope", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/foo/", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/foo", status: http.StatusForbidden,
			body: failedResp(t, "server could not verify the provided deletion token")},
		{method: http.MethodDelete, path: "/foo%2Fbar", status: http.StatusForbidden,
			body: failedResp(t, "server could not verify the provided deletion token")},
		// DELETE has none of the GET sub-routes. Each sub-path below is the
		// whole prefix, so the registered /server/ns exists, and the others,
		// which a GET route would cut down to the registered /foo, do not.
		{method: http.MethodDelete, path: "/server/ns", status: http.StatusForbidden,
			body: failedResp(t, "server could not verify the provided deletion token")},
		{method: http.MethodDelete, path: "/foo/.well-known/issuer.jwks", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/foo/.well-known/openid-configuration", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/foo/caches/allowedPrefixes", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
		{method: http.MethodDelete, path: "/namespaces/advertised", status: http.StatusBadRequest,
			body: failedResp(t, "the prefix does not exist so it cannot be deleted")},
	}

	for _, tc := range cases {
		method := tc.method
		if method == "" {
			method = http.MethodGet
		}
		t.Run(method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(method, "/api/v1.0/registry"+tc.path, nil)
			w := httptest.NewRecorder()
			newRegistryAPIRouter(t).ServeHTTP(w, req)

			require.Equal(t, tc.status, w.Code, w.Body.String())
			switch {
			case tc.body != "":
				assert.JSONEq(t, tc.body, w.Body.String())
			case tc.text != "":
				assert.Equal(t, tc.text, w.Body.String())
			case tc.namespace != "":
				ns, err := getRegistrationByPrefix(tc.namespace)
				require.NoError(t, err)
				want, err := json.Marshal(ns)
				require.NoError(t, err)
				assert.JSONEq(t, string(want), w.Body.String())
			case tc.jwksOf != "":
				stored, _, err := getRegistrationJwksByPrefix(tc.jwksOf)
				require.NoError(t, err)
				got, err := jwk.Parse(w.Body.Bytes())
				require.NoError(t, err)
				require.Equal(t, stored.Len(), got.Len())
				storedKey, ok := stored.Key(0)
				require.True(t, ok)
				_, found := got.LookupKeyID(storedKey.KeyID())
				assert.True(t, found, "the response should hold the key registered for %s", tc.jwksOf)
			case tc.serverOf != "":
				ns, err := getRegistrationByPrefix(tc.serverOf)
				require.NoError(t, err)
				want, err := getServerByRegistrationID(ns.ID)
				require.NoError(t, err)
				var got server_structs.ServerRegistration
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
				assert.Equal(t, want.ID, got.ID)
				assert.Equal(t, want.Name, got.Name)
			case tc.allowedPrefixes:
				want, err := getAllowedPrefixesForCaches()
				require.NoError(t, err)
				wantJSON, err := json.Marshal(want)
				require.NoError(t, err)
				assert.JSONEq(t, string(wantJSON), w.Body.String())
			case tc.allNamespaces:
				want, err := getAllRegistrations()
				require.NoError(t, err)
				wantJSON, err := json.Marshal(want)
				require.NoError(t, err)
				assert.JSONEq(t, string(wantJSON), w.Body.String())
			default:
				t.Fatal("the test case sets no body expectation")
			}
		})
	}
}
