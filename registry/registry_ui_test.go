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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

func mockAdminToken() (string, error) {
	tokenCfg := token.NewWLCGToken()
	tokenCfg.Issuer = "https://mock-server.com"
	tokenCfg.Lifetime = time.Minute
	tokenCfg.Subject = "admin"
	tokenCfg.AddScopes(token_scopes.WebUi_Access)
	// The cookie path of GetUserGroups now pins the cookie to this
	// server by requiring iss == aud == Server.ExternalWebUrl. The "any"
	// WLCG audience (added by AddAudienceAny) does not satisfy that
	// check; we have to add the concrete external URL explicitly. The
	// test sets ExternalWebUrl to the same string we use for issuer.
	tokenCfg.AddAudiences("https://mock-server.com")
	// Add OIDC claims required by GetUserGroups
	tokenCfg.Claims = map[string]string{
		"user_id": "admin",
	}
	return tokenCfg.CreateToken()
}

func TestListNamespaces(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	require.NoError(t, param.Server_WebPort.Set(0))
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://mock-server.com"))

	dirName := t.TempDir()
	require.NoError(t, param.ConfigBase.Set(dirName))
	require.NoError(t, param.Logging_Level.Set("debug"))
	require.NoError(t, param.Origin_Port.Set(0))
	test_utils.MockFederationRoot(t, nil, nil)
	err := config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)
	err = config.GeneratePrivateKey(param.IssuerKey.GetString(), elliptic.P256(), false)
	require.NoError(t, err)

	router := gin.Default()

	router.GET("/namespaces", listNamespaces)

	tests := []struct {
		description  string
		prefixType   string
		status       string
		expectedCode int
		emptyDB      bool
		notApproved  bool
		authUser     bool
		legacy       bool
		expectedData []server_structs.Registration
	}{
		{
			description:  "valid-request-with-empty-db",
			prefixType:   string(prefixForOrigin),
			expectedCode: http.StatusOK,
			emptyDB:      true,
			expectedData: []server_structs.Registration{},
		},
		{
			description:  "valid-request-with-namespace-type",
			prefixType:   string(prefixForNamespace),
			expectedCode: http.StatusOK,
			expectedData: mockNssWithNamespaces,
		},
		{
			description:  "valid-request-with-origin-type",
			prefixType:   string(prefixForOrigin),
			expectedCode: http.StatusOK,
			expectedData: mockNssWithOrigins,
		},
		{
			description:  "valid-request-with-cache-type",
			prefixType:   string(prefixForCache),
			expectedCode: http.StatusOK,
			expectedData: mockNssWithCaches,
		},
		{
			description:  "valid-request-without-type",
			expectedCode: http.StatusOK,
			expectedData: mockNssWithMixed,
		},
		{
			description:  "unauthed-not-approved-without-type-returns-empty",
			expectedCode: http.StatusOK,
			expectedData: []server_structs.Registration{},
			notApproved:  true,
		},
		{
			description:  "unauthed-with-status-pending-returns-403",
			expectedCode: http.StatusForbidden,
			status:       "Pending",
			expectedData: []server_structs.Registration{},
			notApproved:  true,
			authUser:     false,
		},
		{
			description:  "authed-not-approved-returns",
			expectedCode: http.StatusOK,
			expectedData: mockNssWithMixedNotApproved,
			notApproved:  true,
			authUser:     true,
		},
		{
			description:  "authed-returns-filtered-approved-status",
			expectedCode: http.StatusOK,
			status:       "Approved",
			expectedData: []server_structs.Registration{},
			notApproved:  true,
			authUser:     true,
		},
		{
			description:  "authed-returns-filtered-pending-status",
			expectedCode: http.StatusOK,
			status:       "Pending",
			expectedData: mockNssWithMixedNotApproved,
			notApproved:  true,
			authUser:     true,
		},
		{
			description:  "authed-returns-400-with-random-status",
			expectedCode: http.StatusBadRequest,
			status:       "random",
			expectedData: nil,
			authUser:     true,
		},
		{
			description:  "invalid-request-parameters",
			prefixType:   "random_type", // some invalid query string
			expectedCode: http.StatusBadRequest,
			expectedData: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if !tc.emptyDB {
				if tc.notApproved {
					err := insertMockDBData(mockNssWithMixedNotApproved)
					if err != nil {
						t.Fatalf("Failed to set up mock data: %v", err)
					}
				} else {
					err := insertMockDBData(mockNssWithMixed)
					if err != nil {
						t.Fatalf("Failed to set up mock data: %v", err)
					}
				}
			}
			defer func() {
				resetMockRegistryDB(t)
			}()

			// Create a request to the endpoint
			w := httptest.NewRecorder()
			requestURL := "/namespaces?prefixType=" + tc.prefixType + "&status=" + tc.status
			req, _ := http.NewRequest("GET", requestURL, nil)
			if tc.authUser {
				token, err := mockAdminToken()
				require.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: token, Path: "/"})
			}
			router.ServeHTTP(w, req)

			// Check the response
			assert.Equal(t, tc.expectedCode, w.Code)

			if tc.expectedCode == http.StatusOK {
				var got []server_structs.Registration
				err := json.Unmarshal(w.Body.Bytes(), &got)
				if err != nil {
					t.Fatalf("Failed to unmarshal response body: %v", err)
				}
				assert.True(t, compareNamespaces(tc.expectedData, got, true), "Response data does not match expected")
			}
		})
	}
	// The following tests are for checking legacy server listing
	mockLegacyNs := server_structs.Registration{Prefix: "/legacy/1"}

	t.Run("filter-legacy-out", func(t *testing.T) {
		t.Cleanup(func() { resetMockRegistryDB(t) })
		err := insertMockDBData(append(mockNssWithMixed, mockLegacyNs))
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		requestURL := "/namespaces"
		req, _ := http.NewRequest("GET", requestURL, nil)
		require.NoError(t, err)
		token, err := mockAdminToken()
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: token, Path: "/"})

		router.ServeHTTP(w, req)

		// Check the response
		assert.Equal(t, 200, w.Code)
		var got []server_structs.Registration
		err = json.Unmarshal(w.Body.Bytes(), &got)
		require.NoError(t, err)
		assert.True(t, compareNamespaces(mockNssWithMixed, got, true), "Response data does not match expected")
	})

	t.Run("ask-for-legacy-full-query-param", func(t *testing.T) {
		t.Cleanup(func() { resetMockRegistryDB(t) })
		err := insertMockDBData(append(mockNssWithMixed, mockLegacyNs))
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		requestURL := "/namespaces?legacy=true"
		req, _ := http.NewRequest("GET", requestURL, nil)
		require.NoError(t, err)
		token, err := mockAdminToken()
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: token, Path: "/"})

		router.ServeHTTP(w, req)

		// Check the response
		assert.Equal(t, 200, w.Code)
		var got []server_structs.Registration
		err = json.Unmarshal(w.Body.Bytes(), &got)
		require.NoError(t, err)
		assert.True(t, compareNamespaces([]server_structs.Registration{mockLegacyNs}, got, true), "Response data does not match expected")
	})

	t.Run("ask-for-legacy-short-query-param", func(t *testing.T) {
		t.Cleanup(func() { resetMockRegistryDB(t) })
		err := insertMockDBData(append(mockNssWithMixed, mockLegacyNs))
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		requestURL := "/namespaces?legacy"
		req, _ := http.NewRequest("GET", requestURL, nil)
		require.NoError(t, err)
		token, err := mockAdminToken()
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: token, Path: "/"})

		router.ServeHTTP(w, req)

		// Check the response
		assert.Equal(t, 200, w.Code)
		var got []server_structs.Registration
		err = json.Unmarshal(w.Body.Bytes(), &got)
		require.NoError(t, err)
		assert.True(t, compareNamespaces([]server_structs.Registration{mockLegacyNs}, got, true), fmt.Sprintf("Response data does not match expected. Expected %#v. Got %#v", mockLegacyNs, got))
	})

	t.Run("ask-for-legacy-as-public", func(t *testing.T) {
		t.Cleanup(func() { resetMockRegistryDB(t) })
		err := insertMockDBData(append(mockNssWithMixed, mockLegacyNs))
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		requestURL := "/namespaces?legacy=true"
		req, _ := http.NewRequest("GET", requestURL, nil)
		require.NoError(t, err)

		router.ServeHTTP(w, req)

		// Check the response
		assert.Equal(t, 200, w.Code)
		var got []server_structs.Registration
		err = json.Unmarshal(w.Body.Bytes(), &got)
		require.NoError(t, err)
		assert.True(t, compareNamespaces([]server_structs.Registration{mockLegacyNs}, got, true), "Response data does not match expected")
	})
}

func TestListNamespacesForUser(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockUserNss := func() []server_structs.Registration {
		return []server_structs.Registration{
			mockNamespace("/foo", "", "", server_structs.AdminMetadata{UserID: "u-mock-id", Status: server_structs.RegPending}),
			mockNamespace("/bar", "", "", server_structs.AdminMetadata{UserID: "u-mock-id", Status: server_structs.RegApproved}),
		}
	}()

	tests := []struct {
		description  string
		expectedCode int
		emptyDB      bool
		authUser     bool
		queryParam   string
		expectedData []server_structs.Registration
	}{
		{
			description:  "unauthed-return-401",
			expectedCode: http.StatusUnauthorized,
			expectedData: []server_structs.Registration{},
		},
		{
			description:  "valid-request-with-empty-db",
			expectedCode: http.StatusOK,
			emptyDB:      true,
			expectedData: []server_structs.Registration{},
			authUser:     true,
		},
		{
			description:  "valid-request-without-type",
			expectedCode: http.StatusOK,
			expectedData: mockUserNss,
			authUser:     true,
		},
		{
			description:  "invalid-request-parameters",
			expectedCode: http.StatusBadRequest,
			queryParam:   "?status=random",
			expectedData: nil,
			authUser:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if !tc.emptyDB {
				err := insertMockDBData(mockNssWithMixed)
				require.NoErrorf(t, err, "Failed to set up mock data: %v", err)
				err = insertMockDBData(mockUserNss)
				require.NoErrorf(t, err, "Failed to set up mock data: %v", err)
			}
			defer func() {
				resetMockRegistryDB(t)
			}()

			// Create a request to the endpoint
			w := httptest.NewRecorder()
			requestURL := "/namespaces/user" + tc.queryParam
			req, _ := http.NewRequest("GET", requestURL, nil)
			if tc.authUser {
				router := gin.Default()
				router.GET("/namespaces/user", func(ctx *gin.Context) {
					ctx.Set("User", "mockUser")
					ctx.Set("UserId", "u-mock-id")
				}, listNamespacesForUser)
				router.ServeHTTP(w, req)
			} else {
				router := gin.Default()
				router.GET("/namespaces/user", listNamespacesForUser)
				router.ServeHTTP(w, req)
			}

			// Check the response
			assert.Equal(t, tc.expectedCode, w.Code)

			if tc.expectedCode == http.StatusOK {
				var got []server_structs.Registration
				err := json.Unmarshal(w.Body.Bytes(), &got)
				require.NoErrorf(t, err, "Failed to unmarshal response body: %v", err)
				assert.True(t, compareNamespaces(tc.expectedData, got, true), "Response data does not match expected")
			}
		})
	}
}

func TestGetNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockUserNs := mockNamespace("/mockUser", "", "", server_structs.AdminMetadata{UserID: "u-mock-id"})

	tests := []struct {
		description  string
		requestId    string
		expectedCode int
		validID      bool
		checkAdmin   bool
		userName     string
	}{
		{
			// An anonymous caller (empty username) must not be treated as the
			// owner of an unclaimed registration (empty user_id)
			description:  "valid-request-without-user-is-forbidden",
			expectedCode: http.StatusForbidden,
			validID:      true,
		},
		{
			description:  "invalid-request-with-str-id",
			requestId:    "crazy-id",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-0-id",
			requestId:    "0",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-neg-id",
			requestId:    "-10000",
			expectedCode: http.StatusBadRequest,
		},
		{
			description: "invalid-request-with-empty-id",
			requestId:   "",
			// empty id will resolve a child path of /test which DNE
			expectedCode: http.StatusNotFound,
		},
		{
			description:  "invalid-request-with-id-not-found",
			requestId:    "100",
			expectedCode: http.StatusNotFound,
		},
		{
			description:  "user-can-see-their-own-ns",
			validID:      true,
			checkAdmin:   true,
			userName:     "mockUser",
			expectedCode: http.StatusOK,
		},
		{
			description:  "user-cannot-see-others-ns",
			validID:      true,
			checkAdmin:   true,
			userName:     "randomUser",
			expectedCode: http.StatusForbidden,
		},
		{
			// Regression for the removed username leg: a caller whose
			// USERNAME equals the stored owner (a user ID) must not be
			// treated as the owner — ownership matches the user ID only.
			description:  "username-equal-to-owner-does-not-grant",
			validID:      true,
			checkAdmin:   true,
			userName:     "u-mock-id",
			expectedCode: http.StatusForbidden,
		},
		{
			description:  "admin-can-see-any-ns",
			validID:      true,
			checkAdmin:   true,
			userName:     "admin",
			expectedCode: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if tc.checkAdmin {
				err := insertMockDBData([]server_structs.Registration{mockUserNs})
				require.NoErrorf(t, err, "Failed to set up mock data: %v", err)
			} else {
				err := insertMockDBData(mockNssWithMixed)
				require.NoErrorf(t, err, "Failed to set up mock data: %v", err)
			}
			defer resetMockRegistryDB(t)

			finalId := tc.requestId
			if tc.validID {
				id, err := getLastNamespaceId()
				finalId = strconv.Itoa(id)
				require.NoError(t, err)
			}

			// Create a request to the endpoint
			w := httptest.NewRecorder()
			requestURL := fmt.Sprint("/test/", finalId)
			req, _ := http.NewRequest("GET", requestURL, nil)

			if tc.checkAdmin {
				router := gin.Default()
				router.GET("/test/:id", func(ctx *gin.Context) {
					ctx.Set("User", tc.userName)
					// Ownership is matched on the Pelican user ID, never the username
					if tc.userName == "mockUser" {
						ctx.Set("UserId", "u-mock-id")
					} else if tc.userName == "randomUser" {
						ctx.Set("UserId", "u-random-id")
					}
				}, getNamespace)
				router.ServeHTTP(w, req)
			} else {
				router := gin.Default()
				router.GET("/test/:id", getNamespace)
				router.ServeHTTP(w, req)
			}

			// Check the response
			require.Equal(t, tc.expectedCode, w.Code)

			if tc.expectedCode == 200 {
				getNs := server_structs.Registration{}

				bytes, err := io.ReadAll(w.Body)
				require.NoError(t, err)
				err = json.Unmarshal(bytes, &getNs)
				require.NoError(t, err)

				require.NotEqual(t, server_structs.Registration{}, getNs)
			}
		})
	}
}

func TestGetNamespaceJWKS(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	mockPublicKey, err := test_utils.GenerateJWKS()
	if err != nil {
		t.Fatalf("Failed to set up mock public key: %v", err)
	}
	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	router := gin.Default()

	router.GET("/test/:id/pubkey", getNamespaceJWKS)

	tests := []struct {
		description  string
		requestId    string
		expectedCode int
		emptyDB      bool
		expectedData string
	}{
		{
			description:  "valid-request-with-empty-key",
			requestId:    "1",
			expectedCode: http.StatusOK,
			expectedData: mockPublicKey,
		},
		{
			description:  "invalid-request-with-str-id",
			requestId:    "crazy-id",
			expectedCode: http.StatusBadRequest,
			expectedData: "",
		},
		{
			description:  "invalid-request-with-0-id",
			requestId:    "0",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-neg-id",
			requestId:    "-10000",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-empty-id",
			requestId:    "",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-id-not-found",
			requestId:    "100",
			expectedCode: http.StatusNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if !tc.emptyDB {
				err := insertMockDBData([]server_structs.Registration{
					{
						ID:     1,
						Prefix: "/origin1",
						Pubkey: mockPublicKey,
					},
				})
				if err != nil {
					t.Fatalf("Failed to set up mock data: %v", err)
				}

			}
			defer resetMockRegistryDB(t)

			// Create a request to the endpoint
			w := httptest.NewRecorder()
			requestURL := fmt.Sprint("/test/", tc.requestId, "/pubkey")
			req, _ := http.NewRequest("GET", requestURL, nil)
			router.ServeHTTP(w, req)

			// Check the response
			require.Equal(t, tc.expectedCode, w.Code)

			if tc.expectedCode == http.StatusOK {
				// The response is sanitized through publicJWKSForServing and
				// re-serialized through server_utils.WriteJWKS (public
				// projection + indent), so compare parsed contents and confirm
				// no private material leaks rather than matching bytes.
				want, err := jwk.Parse([]byte(tc.expectedData))
				require.NoError(t, err)
				got, err := jwk.Parse(w.Body.Bytes())
				require.NoError(t, err)
				assert.Equal(t, want.Len(), got.Len())
				assert.NotContains(t, w.Body.String(), `"d":`,
					"private key material must not be served")
			}
		})
	}
}

// TestGetNamespaceJWKSStripsPrivateKey confirms that even if the registry
// database holds private key material (registrants submit their own pubkey
// field, which is never validated to be public-only), the per-id pubkey
// endpoint serves only the public projection.
func TestGetNamespaceJWKSStripsPrivateKey(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	privJWKS := privateJWKSString(t, "registry-priv-key")
	require.NoError(t, insertMockDBData([]server_structs.Registration{
		{ID: 1, Prefix: "/origin1", Pubkey: privJWKS},
	}))
	defer resetMockRegistryDB(t)

	router := gin.New()
	router.GET("/test/:id/pubkey", getNamespaceJWKS)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test/1/pubkey", nil)
	router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), `"d":`,
		"private key material must not be served by the registry")
	// The download filename is scoped to the namespace id so multiple
	// downloads are distinctly named.
	assert.Contains(t, w.Header().Get("Content-Disposition"), "public-key-server-1.jwks",
		"per-id endpoint should use an id-scoped download filename")
	got, err := jwk.Parse(w.Body.Bytes())
	require.NoError(t, err)
	_, found := got.LookupKeyID("registry-priv-key")
	assert.True(t, found, "the key's public projection should still be served")
}

// TestGetNamespaceJWKSAllKeysUnpublishable confirms that when every stored key
// for a namespace is unpublishable (here, a lone symmetric key with no public
// projection), the per-id download fails loudly with HTTP 500 rather than
// handing back an empty key file that looks like a successful download.
func TestGetNamespaceJWKSAllKeysUnpublishable(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	symKey, err := jwk.FromRaw(make([]byte, 32))
	require.NoError(t, err)
	require.NoError(t, symKey.Set(jwk.KeyIDKey, "registry-sym-key"))
	symSet := jwk.NewSet()
	require.NoError(t, symSet.AddKey(symKey))
	symBytes, err := json.Marshal(symSet)
	require.NoError(t, err)
	require.NoError(t, insertMockDBData([]server_structs.Registration{
		{ID: 1, Prefix: "/origin1", Pubkey: string(symBytes)},
	}))
	defer resetMockRegistryDB(t)

	router := gin.New()
	router.GET("/test/:id/pubkey", getNamespaceJWKS)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test/1/pubkey", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// privateJWKSString returns a JWKS document (as a string) containing the full
// private form of a freshly generated EC key with the given kid.
func privateJWKSString(t *testing.T, kid string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privJWK, err := jwk.FromRaw(priv)
	require.NoError(t, err)
	require.NoError(t, privJWK.Set(jwk.KeyIDKey, kid))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(privJWK))
	data, err := json.Marshal(set)
	require.NoError(t, err)
	return string(data)
}

func TestUpdateNamespaceStatus(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockUserNs := mockNamespace("/mockUser", "", "", server_structs.AdminMetadata{UserID: "mockUser"})
	addMockUser(t, "u-admin")

	tests := []struct {
		description  string
		requestId    string
		expectedCode int
		validID      bool
	}{
		{
			description:  "invalid-request-with-str-id",
			requestId:    "crazy-id",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-0-id",
			requestId:    "0",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-neg-id",
			requestId:    "-10000",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-empty-id",
			requestId:    "",
			expectedCode: http.StatusBadRequest,
		},
		{
			description:  "invalid-request-with-id-not-found",
			requestId:    "100",
			expectedCode: http.StatusNotFound,
		},
		{
			description:  "valid-id-should-update-correctly",
			validID:      true,
			expectedCode: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			err := insertMockDBData([]server_structs.Registration{mockUserNs})
			require.NoErrorf(t, err, "Failed to set up mock data: %v", err)
			defer resetMockRegistryDB(t)

			router := gin.Default()
			router.PATCH("/test/:id/approve", func(ctx *gin.Context) {
				ctx.Set("User", "admin")
				ctx.Set("UserId", "u-admin")
				updateNamespaceStatus(ctx, server_structs.RegApproved)
			})
			router.PATCH("/test/:id/deny", func(ctx *gin.Context) {
				ctx.Set("User", "admin")
				ctx.Set("UserId", "u-admin")
				updateNamespaceStatus(ctx, server_structs.RegDenied)
			})

			finalId := tc.requestId
			if tc.validID {
				id, err := getLastNamespaceId()
				finalId = strconv.Itoa(id)
				require.NoError(t, err)
			}

			// Create a request to the endpoint
			wApprove := httptest.NewRecorder()
			requestURLApprove := fmt.Sprint("/test/", finalId, "/approve")
			reqApprove, _ := http.NewRequest("PATCH", requestURLApprove, nil)

			router.ServeHTTP(wApprove, reqApprove)

			// Check the response
			require.Equal(t, tc.expectedCode, wApprove.Code)

			if tc.expectedCode == 200 {
				bytes, err := io.ReadAll(wApprove.Body)
				require.NoError(t, err)
				assert.JSONEq(t, `{"msg":"success", "status":"success"}`, string(bytes))

				if tc.validID {
					intId, err := strconv.Atoi(finalId)
					require.NoError(t, err)
					ns, err := getRegistrationById(intId)
					require.NoError(t, err)
					assert.True(t, ns.AdminMetadata.Status == server_structs.RegApproved)
					assert.NotEqual(t, time.Time{}, ns.AdminMetadata.ApprovedAt)
					assert.Equal(t, "u-admin", ns.AdminMetadata.ApproverID)
				}
			}
		})
	}
}

// mockAuthState returns an auth state validateAuthState accepts for /foo as is.
func mockAuthState() *server_structs.NamespaceAuthState {
	return &server_structs.NamespaceAuthState{
		Capabilities: server_structs.Capabilities{Reads: true, Listings: true},
		TokenGeneration: []server_structs.TokenGenResponse{{
			Strategy:         server_structs.OAuthStrategy,
			MaxScopeDepth:    3,
			CredentialIssuer: "https://issuer.example.org",
		}},
		TokenIssuer: []server_structs.TokenIssuerResponse{{
			IssuerUrl: "https://issuer.example.org",
			BasePaths: []string{"/foo"},
		}},
	}
}

func TestApplyOwnerEdits(t *testing.T) {
	stored := server_structs.Registration{
		ID:       7,
		Prefix:   "/foo",
		Pubkey:   "stored-key",
		Identity: "stored-identity",
		AdminMetadata: server_structs.AdminMetadata{
			UserID:                "owner",
			Status:                server_structs.RegApproved,
			SiteName:              "site",
			Description:           "old",
			Institution:           "1000",
			SecurityContactUserID: "u-old",
		},
		CustomFields: map[string]interface{}{"note": "set-by-admin"},
	}
	edited := server_structs.Registration{
		ID:       7,
		Prefix:   "/sneaky",
		Pubkey:   "other-key",
		Identity: "other-identity",
		AdminMetadata: server_structs.AdminMetadata{
			UserID:                "someone-else",
			Status:                server_structs.RegPending,
			SiteName:              "new-site",
			Description:           "new",
			Institution:           "1001",
			SecurityContactUserID: "u-new",
		},
		CustomFields: map[string]interface{}{"note": "tampered"},
		AuthState:    mockAuthState(),
	}

	got := applyOwnerEdits(stored, edited)
	// The owner-editable fields are taken from the request
	assert.Equal(t, "new", got.AdminMetadata.Description)
	assert.Equal(t, "1001", got.AdminMetadata.Institution)
	assert.Equal(t, "u-new", got.AdminMetadata.SecurityContactUserID)
	assert.Equal(t, mockAuthState(), got.AuthState)
	// Everything else stays as stored
	assert.Equal(t, "/foo", got.Prefix)
	assert.Equal(t, "stored-key", got.Pubkey)
	assert.Equal(t, "stored-identity", got.Identity)
	assert.Equal(t, "owner", got.AdminMetadata.UserID)
	assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)
	assert.Equal(t, "site", got.AdminMetadata.SiteName)
	assert.Equal(t, map[string]interface{}{"note": "set-by-admin"}, got.CustomFields)

	// A request without an auth state clears the stored one
	stored.AuthState = mockAuthState()
	edited.AuthState = nil
	assert.Nil(t, applyOwnerEdits(stored, edited).AuthState)
}

func TestGetNamespaceReturnsAuthState(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockNs := mockNamespace("/foo", "", "", server_structs.AdminMetadata{UserID: "u-mock-id"})
	mockNs.AuthState = mockAuthState()
	require.NoError(t, insertMockDBData([]server_structs.Registration{mockNs}))
	id, err := getLastNamespaceId()
	require.NoError(t, err)

	router := gin.Default()
	router.GET("/namespaces/:id", func(ctx *gin.Context) {
		ctx.Set("User", "mockUser")
		ctx.Set("UserId", "u-mock-id")
	}, getNamespace)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/namespaces/"+strconv.Itoa(id), nil)
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	got := server_structs.Registration{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, mockAuthState(), got.AuthState)

	// The public listing, which strips the public key, keeps the auth state
	listed := excludePubKey([]server_structs.Registration{mockNs})
	require.Len(t, listed, 1)
	assert.Equal(t, mockAuthState(), listed[0].AuthState)
}

func TestCreateNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	t.Cleanup(func() {
		server_utils.ResetTestState()
		customRegFieldsConfigs = []customRegFieldsConfig{}
	})

	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	router := gin.Default()
	router.POST("/namespaces", func(ctx *gin.Context) {
		ctx.Set("User", "admin")
		ctx.Set("UserId", "u-admin-id")
		createUpdateNamespace(ctx, false)
	})

	t.Run("no-user-returns-401", func(t *testing.T) {
		resetMockRegistryDB(t)

		router := gin.Default()
		router.POST("/namespaces", func(ctx *gin.Context) {
			createUpdateNamespace(ctx, false)
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", nil)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusUnauthorized, w.Result().StatusCode)
	})

	t.Run("empty-request-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)

		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", nil)
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Invalid create or update namespace request", "status":"error"}`, string(body))
	})

	t.Run("missing-prefix-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)

		mockEmptyNs := server_structs.Registration{}
		mockEmptyNsBytes, err := json.Marshal(mockEmptyNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockEmptyNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Validation for Prefix failed:")
	})

	t.Run("missing-public-key-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockEmptyNs := server_structs.Registration{Prefix: "/test"} // Missing public key
		mockEmptyNsBytes, err := json.Marshal(mockEmptyNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockEmptyNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Validation for Pubkey failed:")
	})

	t.Run("missing-institution-returns-400", func(t *testing.T) {
		require.NoError(t, param.Registry_Institutions.Set([]map[string]string{{"name": "Mock School", "id": "123"}}))
		resetMockRegistryDB(t)
		jwks, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockEmptyNs := server_structs.Registration{Prefix: "/test", Pubkey: jwks} // Missing institution
		mockEmptyNsBytes, err := json.Marshal(mockEmptyNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockEmptyNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)
		require.NoError(t, err)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Validation for Institution failed:")
		config.ResetConfig()
	})

	t.Run("invalid-prefix-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)

		mockEmptyNs := server_structs.Registration{Prefix: "/", Pubkey: "badKey", AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockEmptyNsBytes, err := json.Marshal(mockEmptyNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockEmptyNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Validation for Prefix failed:")
	})

	t.Run("existing-prefix-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)
		err := insertMockDBData([]server_structs.Registration{{Prefix: "/foo", Pubkey: "badKey", AdminMetadata: server_structs.AdminMetadata{Status: server_structs.RegPending}}})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: "badKey", AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "The prefix /foo is already registered")
	})

	t.Run("bad-pubkey-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: "badKey", AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Validation for Pubkey failed:")
	})

	t.Run("duplicated-key-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		err = insertMockDBData([]server_structs.Registration{{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Status: server_structs.RegPending}}})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)

		diffPubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: diffPubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "The prefix /foo is already registered")
	})

	t.Run("key-chaining-failure-returns-400", func(t *testing.T) {
		require.NoError(t, param.Registry_RequireKeyChaining.Set(true))
		resetMockRegistryDB(t)

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		err = insertMockDBData([]server_structs.Registration{{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Status: server_structs.RegPending}}})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)

		diffPubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo/bar", Pubkey: diffPubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), "Cannot register a namespace that is suffixed or prefixed by an already-registered namespace unless the incoming public key matches a registered key")
		config.ResetConfig()
	})

	t.Run("inst-failure-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "001"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, string(body), `not in the list of available institutions to register`)
	})

	t.Run("valid-request-gives-200", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name", Description: "test description"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Prefix /foo successfully registered", "status":"success"}`, string(body))

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/foo", nss[0].Prefix)
		assert.Equal(t, "u-admin-id", nss[0].AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegPending, nss[0].AdminMetadata.Status)
		assert.NotEqual(t, time.Time{}, nss[0].AdminMetadata.CreatedAt)
	})

	t.Run("valid-request-w/-custom-fields-gives-200", func(t *testing.T) {
		resetMockRegistryDB(t)
		defer func() {
			customRegFieldsConfigs = []customRegFieldsConfig{}
		}()
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		customFieldsConf := []map[string]interface{}{
			{"name": "boolean_field", "type": "bool", "required": true},
			{"name": "integer", "type": "int", "required": true},
			{"name": "string_field", "type": "string", "required": true},
			{"name": "datetime_field", "type": "datetime", "required": true},
		}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))
		require.NoError(t, param.Registry_CustomRegistrationFields.Set(customFieldsConf))
		err := InitCustomRegistrationFields()
		require.NoError(t, err)
		defer func() {
			customRegFieldsConfigs = []customRegFieldsConfig{}
		}()

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		customFieldsVals := map[string]interface{}{
			"boolean_field":  false,
			"integer":        1,
			"string_field":   "random",
			"datetime_field": 1696255200,
		}
		mockNs := server_structs.Registration{
			Prefix:        "/foo",
			Pubkey:        pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name", Description: "test description"},
			CustomFields:  customFieldsVals,
		}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Prefix /foo successfully registered", "status":"success"}`, string(body))

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/foo", nss[0].Prefix)
		assert.Equal(t, "u-admin-id", nss[0].AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegPending, nss[0].AdminMetadata.Status)
		assert.NotEqual(t, time.Time{}, nss[0].AdminMetadata.CreatedAt)
	})

	t.Run("osdf-topology-subspace-request-gives-200", func(t *testing.T) {
		resetMockRegistryDB(t)

		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err)
		topoNamespaces := []string{"/topo/foo", "/topo/bar"}
		svr := topologyMockup(t, topoNamespaces)
		defer svr.Close()
		require.NoError(t, param.Federation_TopologyNamespaceUrl.Set(svr.URL))
		err = PopulateTopology(context.Background())
		require.NoError(t, err)

		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/topo/foo/bar", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Prefix /topo/foo/bar successfully registered. Note that there is an existing superspace or subspace of the namespace in the OSDF topology: /topo/foo. The registry admin will review your request and approve your namespace if this is expected.", "status":"success"}`, string(body))

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/topo/foo/bar", nss[0].Prefix)
		assert.Equal(t, "u-admin-id", nss[0].AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegPending, nss[0].AdminMetadata.Status)
		assert.NotEqual(t, time.Time{}, nss[0].AdminMetadata.CreatedAt)
		config.ResetConfig()
	})

	t.Run("osdf-topology-same-prefix-request-gives-200", func(t *testing.T) {
		resetMockRegistryDB(t)

		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err)
		topoNamespaces := []string{"/topo/foo", "/topo/bar"}
		svr := topologyMockup(t, topoNamespaces)
		defer svr.Close()
		require.NoError(t, param.Federation_TopologyNamespaceUrl.Set(svr.URL))
		err = PopulateTopology(context.Background())
		require.NoError(t, err)

		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/topo/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		req.Header.Set("Context-Type", "application/json")
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Prefix /topo/foo successfully registered. Note that there is an existing superspace or subspace of the namespace in the OSDF topology: /topo/foo. The registry admin will review your request and approve your namespace if this is expected.", "status":"success"}`, string(body))

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/topo/foo", nss[0].Prefix)
		assert.Equal(t, "u-admin-id", nss[0].AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegPending, nss[0].AdminMetadata.Status)
		assert.NotEqual(t, time.Time{}, nss[0].AdminMetadata.CreatedAt)
		config.ResetConfig()
	})
	t.Run("valid-request-with-auth-state-gives-200-and-stores-it", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, param.Registry_Institutions.Set([]registrationFieldOption{{ID: "1000"}}))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		mockNs := server_structs.Registration{
			Prefix:        "/foo",
			Pubkey:        pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name", Description: "test description"},
			AuthState:     mockAuthState(),
		}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, w.Result().StatusCode, string(body))

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Len(t, nss, 1)
		assert.Equal(t, mockAuthState(), nss[0].AuthState)
	})

	t.Run("server-registration-with-auth-state-returns-400", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, param.Registry_Institutions.Set([]registrationFieldOption{{ID: "1000"}}))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		mockNs := server_structs.Registration{
			Prefix:        "/origins/example.org",
			Pubkey:        pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name", Description: "test description"},
			AuthState:     mockAuthState(),
		}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode, string(body))
		assert.Contains(t, string(body), "Validation for auth state failed")
		assert.Contains(t, string(body), "not on an origin or cache registration")

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		assert.Empty(t, nss)
	})

}

// TestCreateNamespaceJoinServerNeedsOwner is a regression test for the
// server-record takeover: a registration created through the web form may join
// an existing server only if the caller owns every registration already on that
// server. The server's public key, which the registry serves to anyone, proves
// nothing.
func TestCreateNamespaceJoinServerNeedsOwner(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockInsts := []registrationFieldOption{{ID: "1000"}}
	require.NoError(t, param.Registry_Institutions.Set(mockInsts))

	newRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		router.POST("/namespaces", func(ctx *gin.Context) {
			ctx.Set("User", user)
			ctx.Set("UserId", userId)
			createUpdateNamespace(ctx, false)
		})
		return router
	}
	const mockUserID = "u-mock-id"
	router := newRouter("mockUser", mockUserID)
	adminRouter := newRouter("admin", "u-admin-id")

	const serverSite = "existing-cache"
	const joinPrefix = "/origins/joining.example"

	// serverReg returns a registration of the existing server owned by owner
	// (empty for one nobody has claimed yet).
	serverReg := func(prefix, pubkey, owner string) server_structs.Registration {
		return server_structs.Registration{
			Prefix: prefix,
			Pubkey: pubkey,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				UserID:      owner,
				Status:      server_structs.RegApproved,
				SiteName:    serverSite,
			},
		}
	}

	// seedServer registers a cache the way the cache itself would, then gives it
	// to owner. It returns the cache's public JWKS and the ID of its server record.
	seedServer := func(t *testing.T, owner string) (string, string) {
		resetMockRegistryDB(t)
		pubJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		reg := serverReg("/caches/"+serverSite, pubJWKS, owner)
		require.NoError(t, AddRegistration(&reg))
		server, err := getServerByName(serverSite)
		require.NoError(t, err)
		return pubJWKS, server.ID
	}

	// post asks to register joinPrefix under the existing server's site name with pubkey.
	post := func(t *testing.T, router *gin.Engine, pubkey string) *httptest.ResponseRecorder {
		reg := server_structs.Registration{
			Prefix: joinPrefix,
			Pubkey: pubkey,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				SiteName:    serverSite,
				Description: "test description",
			},
		}
		body, err := json.Marshal(reg)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(body))
		router.ServeHTTP(w, req)
		return w
	}

	// serverState is what a refused request must leave as it was.
	type serverState struct {
		name     string
		isOrigin bool
		isCache  bool
		regs     int
	}
	stateOf := func(t *testing.T, serverID string) serverState {
		server, err := getServerByID(serverID)
		require.NoError(t, err)
		return serverState{server.Name, server.IsOrigin, server.IsCache, len(server.Registration)}
	}
	requireRefused := func(t *testing.T, w *httptest.ResponseRecorder, wantStatus int, serverID string, before serverState) string {
		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, wantStatus, w.Result().StatusCode)
		assert.Equal(t, before, stateOf(t, serverID), "a refused request must not change the server")
		exists, err := registrationExistsByPrefix(joinPrefix)
		require.NoError(t, err)
		assert.False(t, exists, "a refused request must write nothing")
		return string(body)
	}
	requireJoined := func(t *testing.T, w *httptest.ResponseRecorder, serverID, wantOwner string) {
		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		server, err := getServerByID(serverID)
		require.NoError(t, err)
		assert.Equal(t, serverSite, server.Name)
		assert.True(t, server.IsOrigin)
		assert.True(t, server.IsCache)
		require.Len(t, server.Registration, 2)
		joined, err := getRegistrationByPrefix(joinPrefix)
		require.NoError(t, err)
		assert.Equal(t, wantOwner, joined.AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegPending, joined.AdminMetadata.Status)
	}

	// The reported attack: another user's server, its public key copied from the
	// public server list.
	t.Run("copied-public-key-of-another-users-server-returns-403", func(t *testing.T) {
		serverJWKS, serverID := seedServer(t, "serverOwner")
		before := stateOf(t, serverID)

		w := post(t, router, serverJWKS)

		body := requireRefused(t, w, http.StatusForbidden, serverID, before)
		assert.Contains(t, body, "already exists")
		assert.Contains(t, body, "do not own")
	})

	// A server that registered itself has no owner until someone claims it, and
	// an empty owner matches nobody.
	t.Run("unclaimed-server-returns-403", func(t *testing.T) {
		serverJWKS, serverID := seedServer(t, "")
		before := stateOf(t, serverID)

		w := post(t, router, serverJWKS)

		requireRefused(t, w, http.StatusForbidden, serverID, before)
	})

	// The legitimate flow: the owner adds an origin registration to a server
	// already registered as a cache.
	t.Run("owner-joins-own-server", func(t *testing.T) {
		serverJWKS, serverID := seedServer(t, mockUserID)

		w := post(t, router, serverJWKS)

		requireJoined(t, w, serverID, mockUserID)
	})

	// Owning one registration is not owning the server: every registration on
	// it has to belong to the caller.
	for name, otherOwner := range map[string]string{"unclaimed": "", "another-users": "otherOwner"} {
		t.Run("owner-of-one-registration-beside-"+name+"-returns-403", func(t *testing.T) {
			serverJWKS, serverID := seedServer(t, mockUserID)
			second := serverReg("/origins/"+serverSite, serverJWKS, otherOwner)
			require.NoError(t, AddRegistration(&second))
			before := stateOf(t, serverID)

			w := post(t, router, serverJWKS)

			requireRefused(t, w, http.StatusForbidden, serverID, before)
		})
	}

	// Owning the server does not replace its key: a different public key under
	// the same site name stays the name conflict it always was.
	t.Run("owner-with-another-key-is-refused", func(t *testing.T) {
		_, serverID := seedServer(t, mockUserID)
		otherJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		before := stateOf(t, serverID)

		w := post(t, router, otherJWKS)

		body := requireRefused(t, w, http.StatusInternalServerError, serverID, before)
		assert.Contains(t, body, "already exists")
	})

	// A registry admin can edit any registration already, so one may add a
	// registration to a server owned by someone else or by nobody.
	for name, owner := range map[string]string{"another-users": "serverOwner", "unclaimed": ""} {
		t.Run("admin-joins-"+name+"-server", func(t *testing.T) {
			serverJWKS, serverID := seedServer(t, owner)

			w := post(t, adminRouter, serverJWKS)

			requireJoined(t, w, serverID, "u-admin-id")
		})
	}

	// The admin exemption covers the owner check only.
	t.Run("admin-with-another-key-is-refused", func(t *testing.T) {
		_, serverID := seedServer(t, "serverOwner")
		otherJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		before := stateOf(t, serverID)

		w := post(t, adminRouter, otherJWKS)

		requireRefused(t, w, http.StatusInternalServerError, serverID, before)
	})

	// A site name no server holds yet has no owner to compare with.
	t.Run("new-server-name-needs-no-owner", func(t *testing.T) {
		resetMockRegistryDB(t)
		pubJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		reg := server_structs.Registration{
			Prefix: "/origins/new.example",
			Pubkey: pubJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				SiteName:    "new-site",
				Description: "test description",
			},
		}
		body, err := json.Marshal(reg)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/namespaces", bytes.NewReader(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		server, err := getServerByName("new-site")
		require.NoError(t, err)
		assert.True(t, server.IsOrigin)
		assert.False(t, server.IsCache)
	})
}

func TestUpdateNamespaceHandler(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() {
		server_utils.ResetTestState()
	})
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	router := gin.Default()
	router.PUT("/namespaces/:id", func(ctx *gin.Context) {
		ctx.Set("User", "mockUser")
		ctx.Set("UserId", "u-mock-id")
		createUpdateNamespace(ctx, true)
	})

	t.Run("no-id-returns-404", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
	})

	t.Run("str-id-returns-400", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/crazy-id", nil)
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Invalid ID format. ID must a positive integer", "status":"error"}`, string(body))
	})

	t.Run("ng-id-returns-400", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/-100", nil)
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Invalid ID format. ID must a positive integer", "status":"error"}`, string(body))
	})

	t.Run("zero-id-returns-400", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/0", nil)
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Invalid ID format. ID must a positive integer", "status":"error"}`, string(body))
	})

	t.Run("valid-request-but-ns-dne-returns-404", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "1000", SiteName: "test-site-name"}}
		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/1", bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"Can't update namespace: namespace not found", "status":"error"}`, string(body))
	})

	t.Run("valid-request-not-owner-gives-403", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{Prefix: "/foo", Pubkey: pubKeyStr, AdminMetadata: server_structs.AdminMetadata{Institution: "1000", UserID: "notYourNs", SiteName: "test-site-name"}}

		err = insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		id, err := getLastNamespaceId()
		require.NoError(t, err)

		mockNsBytes, err := json.Marshal(mockNs)
		require.NoError(t, err)
		// Create a request to the endpoint

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"You do not have permissions to access this namespace registration. Check the id or if you own the namespace", "status":"error"}`, string(body))
	})

	t.Run("reg-user-can-edit-descriptive-fields-after-approv", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}, {ID: "1001"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))
		customFieldsConf := []map[string]interface{}{
			{"name": "reviewed_note", "type": "string", "required": false},
		}
		require.NoError(t, param.Registry_CustomRegistrationFields.Set(customFieldsConf))
		// InitCustomRegistrationFields appends to the package-level registrationFields,
		// and earlier tests leave their (required) custom fields behind in it. Start
		// from the built-in fields and restore the list afterwards.
		origRegFields := registrationFields
		registrationFields = populateRegistrationFields("", server_structs.Registration{})
		require.NoError(t, InitCustomRegistrationFields())
		defer func() {
			customRegFieldsConfigs = []customRegFieldsConfig{}
			registrationFields = origRegFields
		}()

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "oldDescription",
				Institution:           "1000",
				UserID:                "u-mock-id",                // same as currently sign-in user
				Status:                server_structs.RegApproved, // and it's approved
				SiteName:              "test-site-name",
				SecurityContactUserID: "u-old-contact",
			},
			CustomFields: map[string]interface{}{"reviewed_note": "set-by-admin"},
		}

		err = insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		id, err := getLastNamespaceId()
		require.NoError(t, err)

		// The owner changes every field they are allowed to and also tampers
		// with the fields that must stay pinned to their stored values
		otherPubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		updatedNs := mockNs
		updatedNs.Prefix = "/sneaky-new-prefix"
		updatedNs.Pubkey = otherPubKeyStr
		updatedNs.CustomFields = map[string]interface{}{"reviewed_note": "tampered"}
		updatedNs.AdminMetadata.Description = "newDescription"
		updatedNs.AdminMetadata.SiteName = "new-site-name"
		updatedNs.AdminMetadata.Institution = "1001"
		updatedNs.AdminMetadata.SecurityContactUserID = "u-new-contact"
		updatedNs.AdminMetadata.UserID = "u-someone-else"
		updatedNs.AdminMetadata.Status = server_structs.RegPending
		mockNsBytes, err := json.Marshal(updatedNs)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode, string(body))

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		// The allowed edits went through
		assert.Equal(t, "newDescription", got.AdminMetadata.Description)
		assert.Equal(t, "1001", got.AdminMetadata.Institution)
		assert.Equal(t, "u-new-contact", got.AdminMetadata.SecurityContactUserID)
		// The pinned fields kept their stored values
		assert.Equal(t, "/foo", got.Prefix)
		assert.Equal(t, "test-site-name", got.AdminMetadata.SiteName)
		assert.Equal(t, pubKeyStr, got.Pubkey)
		assert.Equal(t, map[string]interface{}{"reviewed_note": "set-by-admin"}, got.CustomFields)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)
	})

	t.Run("reg-user-edit-of-approved-still-validates-custom-fields", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))
		// A custom field made required AFTER the registration was approved:
		// the stored row does not have it. Custom fields are pinned to the
		// stored values for an owner's edit, but they are still validated, so
		// the edit is rejected until an administrator fills the field in.
		customFieldsConf := []map[string]interface{}{
			{"name": "example", "type": "string", "required": true},
		}
		require.NoError(t, param.Registry_CustomRegistrationFields.Set(customFieldsConf))
		origRegFields := registrationFields
		registrationFields = populateRegistrationFields("", server_structs.Registration{})
		require.NoError(t, InitCustomRegistrationFields())
		defer func() {
			customRegFieldsConfigs = []customRegFieldsConfig{}
			registrationFields = origRegFields
		}()

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "oldDescription",
				Institution: "1000",
				UserID:      "u-mock-id",                // same as currently sign-in user
				Status:      server_structs.RegApproved, // and it's approved
			},
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockNs}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		putAsOwner := func(reg server_structs.Registration) (int, string) {
			regBytes, err := json.Marshal(reg)
			require.NoError(t, err)
			w := httptest.NewRecorder()
			req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(regBytes))
			router.ServeHTTP(w, req)
			body, err := io.ReadAll(w.Result().Body)
			require.NoError(t, err)
			return w.Result().StatusCode, string(body)
		}

		// The stored custom fields fail validation, so a descriptive edit is rejected
		updatedNs := mockNs
		updatedNs.AdminMetadata.Description = "newDescription"
		code, body := putAsOwner(updatedNs)
		assert.Equal(t, http.StatusBadRequest, code, body)
		assert.Contains(t, body, `\"Example\" is required`)

		// Supplying the field in the request does not get around it either:
		// custom fields stay pinned to the stored (empty) value
		updatedNs.CustomFields = map[string]interface{}{"example": "supplied-by-owner"}
		code, body = putAsOwner(updatedNs)
		assert.Equal(t, http.StatusBadRequest, code, body)
		assert.Contains(t, body, `\"Example\" is required`)

		// Nothing was written
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "oldDescription", got.AdminMetadata.Description)
		assert.Empty(t, got.CustomFields)
		assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)
	})

	t.Run("non-owner-with-key-token-cant-change-after-approv", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		privStored, _, storedJWKS, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		stored := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "oldDescription",
				Institution: "1000",
				UserID:      "u-other-owner", // not the currently signed-in user
				Status:      server_structs.RegApproved,
				SiteName:    "test-site-name",
			},
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{stored}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		// Even proof of possession of the registration's key does not let a
		// non-owner edit an approved registration
		editToken, err := jwt.NewBuilder().
			Claim("scope", token_scopes.Registry_EditRegistration.String()).
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(editToken, jwt.WithKey(jwa.RS256, privStored))
		require.NoError(t, err)

		updated := stored
		updated.AdminMetadata.Description = "newDescription"
		body, err := json.Marshal(updated)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		target := "/namespaces/" + strconv.Itoa(id) + "?access_token=" + url.QueryEscape(string(signed))
		req, _ := http.NewRequest("PUT", target, bytes.NewReader(body))
		router.ServeHTTP(w, req)

		respBody, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.JSONEq(t, `{"msg":"You don't have permission to modify an approved registration. Please contact your federation administrator", "status":"error"}`, string(respBody))

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "oldDescription", got.AdminMetadata.Description, "a rejected request must write nothing")
	})

	t.Run("reg-user-success-change", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "oldDescription",
				Institution: "1000",
				UserID:      "u-mock-id",               // same as currently sign-in user
				Status:      server_structs.RegPending, // but it's approved
				SiteName:    "test-site-name",
			},
		}

		err = insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		id, err := getLastNamespaceId()
		require.NoError(t, err)

		updatedNs := mockNs
		updatedNs.AdminMetadata.Description = "newDescription"

		mockNsBytes, err := json.Marshal(updatedNs)
		require.NoError(t, err)
		// Create a request to the endpoint

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/foo", nss[0].Prefix)
		assert.Equal(t, "newDescription", nss[0].AdminMetadata.Description)
	})

	t.Run("reg-user-edit-of-denied-ns-resubmits-as-pending", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "oldDescription",
				Institution: "1000",
				UserID:      "u-mock-id", // same as currently signed-in user
				Status:      server_structs.RegDenied,
				SiteName:    "test-site-name",
			},
		}

		err = insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		id, err := getLastNamespaceId()
		require.NoError(t, err)

		// The owner fixes the problem that led to the denial and resubmits
		updatedNs := mockNs
		updatedNs.AdminMetadata.Description = "newDescription"

		mockNsBytes, err := json.Marshal(updatedNs)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "newDescription", got.AdminMetadata.Description)
		// The edit moved the registration back into the review queue
		assert.Equal(t, server_structs.RegPending, got.AdminMetadata.Status)
	})

	t.Run("admin-can-change-anybody", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockInsts := []registrationFieldOption{{ID: "1000"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInsts))

		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		mockNs := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "oldDescription",
				Institution: "1000",
				UserID:      "u-mock-id",                // same as currently sign-in user
				Status:      server_structs.RegApproved, // but it's approved
				SiteName:    "test-site-name",
			},
		}

		err = insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		id, err := getLastNamespaceId()
		require.NoError(t, err)

		updatedNs := mockNs
		updatedNs.AdminMetadata.Description = "newDescription"

		updatedPubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		updatedNs.Pubkey = updatedPubKeyStr

		mockNsBytes, err := json.Marshal(updatedNs)
		require.NoError(t, err)

		router := gin.Default()
		router.PUT("/namespaces/:id", func(ctx *gin.Context) {
			ctx.Set("User", "admin")
			createUpdateNamespace(ctx, true)
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(mockNsBytes))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))
		assert.Equal(t, "/foo", nss[0].Prefix)
		assert.Equal(t, "newDescription", nss[0].AdminMetadata.Description)
		assert.Equal(t, updatedPubKeyStr, nss[0].Pubkey)
	})
	// Owner edits of an approved registration: the auth state is owner-editable
	putAsOwner := func(id int, reg server_structs.Registration) (int, string) {
		regBytes, err := json.Marshal(reg)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(regBytes))
		router.ServeHTTP(w, req)
		body, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		return w.Result().StatusCode, string(body)
	}
	approvedNs := func(t *testing.T, owner string, authState *server_structs.NamespaceAuthState) (server_structs.Registration, int) {
		resetMockRegistryDB(t)
		require.NoError(t, param.Registry_Institutions.Set([]registrationFieldOption{{ID: "1000"}}))
		pubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		ns := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: pubKeyStr,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				SiteName:    "test-site-name",
				Description: "test description",
				UserID:      owner,
				Status:      server_structs.RegApproved,
			},
			AuthState: authState,
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{ns}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)
		return ns, id
	}

	t.Run("owner-edit-of-approved-sets-auth-state", func(t *testing.T) {
		mockNs, id := approvedNs(t, "u-mock-id", nil)

		// The owner sets an auth state that needs normalizing and tampers
		// with the fields that must stay pinned to their stored values
		otherPubKeyStr, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		updatedNs := mockNs
		updatedNs.Prefix = "/sneaky-new-prefix"
		updatedNs.Pubkey = otherPubKeyStr
		updatedNs.AuthState = &server_structs.NamespaceAuthState{
			Capabilities:    server_structs.Capabilities{PublicReads: true},
			TokenGeneration: []server_structs.TokenGenResponse{{}},
			TokenIssuer: []server_structs.TokenIssuerResponse{{
				IssuerUrl: "https://issuer.example.org",
				BasePaths: []string{"/foo/bar/"},
			}},
		}
		code, body := putAsOwner(id, updatedNs)
		require.Equal(t, http.StatusOK, code, body)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, &server_structs.NamespaceAuthState{
			Capabilities:    server_structs.Capabilities{PublicReads: true, Reads: true},
			TokenGeneration: []server_structs.TokenGenResponse{},
			TokenIssuer: []server_structs.TokenIssuerResponse{{
				IssuerUrl: "https://issuer.example.org",
				BasePaths: []string{"/foo/bar"},
			}},
		}, got.AuthState, "the auth state is stored normalized")
		assert.Equal(t, "/foo", got.Prefix)
		assert.Equal(t, mockNs.Pubkey, got.Pubkey)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)
	})

	t.Run("owner-put-without-auth-state-clears-it", func(t *testing.T) {
		mockNs, id := approvedNs(t, "u-mock-id", mockAuthState())

		updatedNs := mockNs
		updatedNs.AuthState = nil
		updatedNs.AdminMetadata.Description = "edited without an auth state"
		code, body := putAsOwner(id, updatedNs)
		require.Equal(t, http.StatusOK, code, body)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Nil(t, got.AuthState)
		assert.Equal(t, "edited without an auth state", got.AdminMetadata.Description)
	})

	t.Run("owner-edit-of-approved-with-invalid-auth-state-returns-400", func(t *testing.T) {
		mockNs, id := approvedNs(t, "u-mock-id", mockAuthState())

		updatedNs := mockNs
		updatedNs.AuthState = mockAuthState()
		updatedNs.AuthState.TokenIssuer[0].BasePaths = []string{"/other"}
		code, body := putAsOwner(id, updatedNs)
		assert.Equal(t, http.StatusBadRequest, code, body)
		assert.Contains(t, body, "Validation for auth state failed")
		assert.Contains(t, body, "outside the registered prefix /foo")

		// Nothing was written
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, mockAuthState(), got.AuthState)
	})

	t.Run("non-owner-cant-set-auth-state-on-approved", func(t *testing.T) {
		mockNs, id := approvedNs(t, "u-other-id", nil)

		updatedNs := mockNs
		updatedNs.AuthState = mockAuthState()
		code, body := putAsOwner(id, updatedNs)
		assert.Equal(t, http.StatusForbidden, code, body)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Nil(t, got.AuthState)
	})

}

// TestUpdateNamespaceAccessTokenProofOfPossession is a regression test for the
// registration-takeover vulnerability:
// the access-token edit path must authenticate the caller against the STORED public
// key of the registration, never against a key supplied in the request body.
func TestUpdateNamespaceAccessTokenProofOfPossession(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockInsts := []registrationFieldOption{{ID: "1000"}}
	require.NoError(t, param.Registry_Institutions.Set(mockInsts))

	router := gin.Default()
	router.PUT("/namespaces/:id", func(ctx *gin.Context) {
		ctx.Set("User", "mockUser")
		ctx.Set("UserId", "u-mock-id")
		createUpdateNamespace(ctx, true)
	})

	// mintEditToken returns a registry.edit_registration token signed by privKey.
	mintEditToken := func(t *testing.T, privKey jwk.Key) string {
		tok, err := jwt.NewBuilder().
			Claim("scope", token_scopes.Registry_EditRegistration.String()).
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, privKey))
		require.NoError(t, err)
		return string(signed)
	}

	// Wrong-key variant: a non-owner presents their OWN JWKS in the body plus a
	// token signed by the matching private key. Verification is against the STORED
	// key, so this is rejected at token verification (it never reaches the
	// ownership guard) and the stored record is left untouched.
	t.Run("attacker-body-key-cannot-take-over", func(t *testing.T) {
		resetMockRegistryDB(t)

		_, _, storedJWKS, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		stored := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				UserID:      "victimOwner",
				Status:      server_structs.RegPending,
				SiteName:    "test-site-name",
			},
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{stored}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		attackerPriv, _, attackerJWKS, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		attackerToken := mintEditToken(t, attackerPriv)

		poisoned := stored
		poisoned.Pubkey = attackerJWKS
		poisoned.AdminMetadata.UserID = "mockUser"
		body, err := json.Marshal(poisoned)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		target := "/namespaces/" + strconv.Itoa(id) + "?access_token=" + url.QueryEscape(attackerToken)
		req, _ := http.NewRequest("PUT", target, bytes.NewReader(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, storedJWKS, got.Pubkey, "a rejected (wrong-key) request must write nothing")
		assert.Equal(t, "victimOwner", got.AdminMetadata.UserID, "a rejected (wrong-key) request must write nothing")
	})

	// Correct-key variant (reaches the ownership guard): a non-owner presents a
	// token signed by the key that MATCHES the stored JWKS, so proof-of-possession
	// succeeds. Because the registration already has an owner, the request must
	// still be rejected — the key-holder may claim an unowned registration but may
	// not edit or take over one owned by someone else. This is the input the
	// wrong-key subtest can never exercise.
	t.Run("correct-key-cannot-take-over-owned-registration", func(t *testing.T) {
		resetMockRegistryDB(t)

		privStored, _, storedJWKS, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		stored := server_structs.Registration{
			Prefix: "/foo",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				UserID:      "victimOwner",
				Status:      server_structs.RegPending,
				SiteName:    "victim-site",
			},
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{stored}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		// Token signed by the private key matching the STORED public key: this is
		// the only input that gets past token verification to the ownership guard.
		validToken := mintEditToken(t, privStored)

		// Body attempts to seize ownership and rewrite metadata.
		poisoned := stored
		poisoned.AdminMetadata.UserID = "mockUser"
		poisoned.AdminMetadata.SiteName = "attacker-site"
		body, err := json.Marshal(poisoned)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		target := "/namespaces/" + strconv.Itoa(id) + "?access_token=" + url.QueryEscape(validToken)
		req, _ := http.NewRequest("PUT", target, bytes.NewReader(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "victimOwner", got.AdminMetadata.UserID, "owner must not be reassigned")
		assert.Equal(t, "victim-site", got.AdminMetadata.SiteName, "metadata must not be rewritten")
	})

	// The legitimate flow: the holder of the private key matching the stored public
	// key may claim an as-yet-unowned registration.
	t.Run("legitimate-key-holder-can-claim-unowned", func(t *testing.T) {
		resetMockRegistryDB(t)

		privA, _, storedJWKS, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		stored := server_structs.Registration{
			Prefix: "/bar",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "1000",
				UserID:      "",
				Status:      server_structs.RegPending,
				SiteName:    "test-site-name",
				Description: "test description",
			},
		}
		require.NoError(t, insertMockDBData([]server_structs.Registration{stored}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		editToken := mintEditToken(t, privA)
		body, err := json.Marshal(stored)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		target := "/namespaces/" + strconv.Itoa(id) + "?access_token=" + url.QueryEscape(editToken)
		req, _ := http.NewRequest("PUT", target, bytes.NewReader(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "unowned registration should be claimable")
		assert.Equal(t, storedJWKS, got.Pubkey)
	})
}

// TestUpdateNamespaceOwnerNeverFromBody is a regression test for the
// ownership back door: a PUT body must never set, change, or clear the
// recorded owner. Ownership transitions only through the claim flow
// (claimRegistration); the update path carries the stored owner forward
// regardless of what the request body says — and must not depend on the web
// form happening to round-trip user_id.
func TestUpdateNamespaceOwnerNeverFromBody(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockInsts := []registrationFieldOption{{ID: "1000"}}
	require.NoError(t, param.Registry_Institutions.Set(mockInsts))

	_, _, storedJWKS, err := test_utils.GenerateJWK()
	require.NoError(t, err)

	newRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		router.PUT("/namespaces/:id", func(ctx *gin.Context) {
			ctx.Set("User", user)
			ctx.Set("UserId", userId)
			createUpdateNamespace(ctx, true)
		})
		return router
	}

	mockOwned := func() server_structs.Registration {
		return server_structs.Registration{
			Prefix: "/foo",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "mock description",
				Institution: "1000",
				UserID:      "u-mock-id",
				Status:      server_structs.RegPending,
				SiteName:    "test-site-name",
			},
		}
	}

	putBody := func(t *testing.T, router *gin.Engine, id int, body server_structs.Registration) *httptest.ResponseRecorder {
		payload, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(payload))
		router.ServeHTTP(w, req)
		return w
	}

	t.Run("owner-cannot-reassign-owner", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockOwned()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		body := mockOwned()
		body.AdminMetadata.UserID = "u-victim-id" // attempted reassignment
		body.AdminMetadata.SiteName = "new-site-name"
		w := putBody(t, newRouter("mockUser", "u-mock-id"), id, body)

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "body-supplied user_id must not change the owner")
		assert.Equal(t, "new-site-name", got.AdminMetadata.SiteName, "legitimate field edits still apply")
	})

	t.Run("owner-edit-works-without-user-id-in-body", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockOwned()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		body := mockOwned()
		body.AdminMetadata.UserID = ""
		w := putBody(t, newRouter("mockUser", "u-mock-id"), id, body)

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "an omitted user_id must neither fail validation nor clear the owner")
	})

	t.Run("admin-edit-cannot-clear-owner", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockOwned()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		body := mockOwned()
		body.AdminMetadata.UserID = "" // e.g. a scripted admin PUT with a partial body
		// The built-in "admin" username carries the server.admin scope
		w := putBody(t, newRouter("admin", "u-admin-id"), id, body)

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "an admin edit must not clear or take the owner")
	})

	// The one caller whose body user_id counts: a registry administrator may
	// hand any registration to another active account (details in
	// TestUpdateNamespaceAdminAssignsOwner).
	t.Run("admin-edit-reassigns-owner", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, database.ServerDatabase.Create(&database.User{
			ID: "u-new-owner", Username: "newowner", Sub: "sub-new-owner", Issuer: "https://issuer.example", Status: database.UserStatusActive,
		}).Error)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockOwned()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		body := mockOwned()
		body.AdminMetadata.UserID = "u-new-owner"
		w := putBody(t, newRouter("admin", "u-admin-id"), id, body)

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-new-owner", got.AdminMetadata.UserID, "an admin edit reassigns the owner")
	})
}

// TestUpdateNamespaceAdminAssignsOwner covers an administrator writing
// admin_metadata.user_id, here while completing an auto-registration on the
// operator's behalf: the owner must be an active Pelican account, an empty
// value leaves the owner alone, nobody else's user_id counts, and a complete
// form then leaves Incomplete for Pending (#3831).
func TestUpdateNamespaceAdminAssignsOwner(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockInsts := []registrationFieldOption{{ID: "1000"}}
	require.NoError(t, param.Registry_Institutions.Set(mockInsts))

	_, _, storedJWKS, err := test_utils.GenerateJWK()
	require.NoError(t, err)

	newRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		router.PUT("/namespaces/:id", func(ctx *gin.Context) {
			ctx.Set("User", user)
			ctx.Set("UserId", userId)
			createUpdateNamespace(ctx, true)
		})
		return router
	}

	// An auto-registration as the registry records it: unowned, Incomplete,
	// carrying only what the service itself could supply.
	mockIncomplete := func() server_structs.Registration {
		return server_structs.Registration{
			Prefix: "/foo",
			Pubkey: storedJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				Description: "This is a namespace registration from Pelican CLI or an automated registration. Certain fields may not be populated",
				Status:      server_structs.RegIncomplete,
				SiteName:    "test-site-name",
			},
		}
	}

	// The admin's completed form: the missing institution plus the owner.
	completedBy := func(owner string) server_structs.Registration {
		body := mockIncomplete()
		body.AdminMetadata.Institution = "1000"
		body.AdminMetadata.UserID = owner
		return body
	}

	seedUser := func(t *testing.T, id string, status database.UserStatus) {
		require.NoError(t, database.ServerDatabase.Create(&database.User{
			ID:       id,
			Username: "user-" + id,
			Sub:      "sub-" + id,
			Issuer:   "https://issuer.example",
			Status:   status,
		}).Error)
	}

	putBody := func(t *testing.T, router *gin.Engine, id int, body server_structs.Registration) *httptest.ResponseRecorder {
		payload, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/namespaces/"+strconv.Itoa(id), bytes.NewReader(payload))
		router.ServeHTTP(w, req)
		return w
	}

	// responseMsg returns the decoded msg of a SimpleApiResp body, so
	// assertions read the text an admin sees rather than its JSON escaping.
	responseMsg := func(t *testing.T, w *httptest.ResponseRecorder) string {
		resp := server_structs.SimpleApiResp{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
		return resp.Msg
	}

	// The built-in "admin" username carries the server.admin scope
	admin := newRouter("admin", "u-admin-id")

	t.Run("admin-names-owner-and-promotes-to-pending", func(t *testing.T) {
		resetMockRegistryDB(t)
		seedUser(t, "u-operator", database.UserStatusActive)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockIncomplete()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		w := putBody(t, admin, id, completedBy("u-operator"))

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-operator", got.AdminMetadata.UserID, "the named owner is bound to the registration")
		assert.Equal(t, "1000", got.AdminMetadata.Institution, "the field edits apply alongside the owner")
		assert.Equal(t, server_structs.RegPending, got.AdminMetadata.Status, "a complete, owned form enters the review queue")
	})

	t.Run("admin-edit-without-owner-stays-incomplete", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockIncomplete()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		w := putBody(t, admin, id, completedBy(""))

		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID)
		assert.Equal(t, "1000", got.AdminMetadata.Institution, "corrections without an owner still save")
		assert.Equal(t, server_structs.RegIncomplete, got.AdminMetadata.Status, "without an owner nothing is ready for review")
	})

	t.Run("unknown-owner-is-rejected-and-writes-nothing", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockIncomplete()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		w := putBody(t, admin, id, completedBy("u-nobody"))

		require.Equal(t, http.StatusBadRequest, w.Result().StatusCode, w.Body.String())
		assert.Contains(t, responseMsg(t, w), `no Pelican user account has the ID "u-nobody"`)
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID)
		assert.Equal(t, "", got.AdminMetadata.Institution, "a rejected request must write nothing")
		assert.Equal(t, server_structs.RegIncomplete, got.AdminMetadata.Status)
	})

	t.Run("inactive-owner-is-rejected", func(t *testing.T) {
		resetMockRegistryDB(t)
		seedUser(t, "u-gone", database.UserStatusInactive)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockIncomplete()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		w := putBody(t, admin, id, completedBy("u-gone"))

		require.Equal(t, http.StatusBadRequest, w.Result().StatusCode, w.Body.String())
		assert.Contains(t, responseMsg(t, w), `Pelican user account "u-gone" is inactive`)
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID)
	})

	t.Run("non-admin-cannot-name-owner", func(t *testing.T) {
		resetMockRegistryDB(t)
		// resetMockRegistryDB leaves the users table alone, hence a fresh ID
		seedUser(t, "u-operator-2", database.UserStatusActive)
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockIncomplete()}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		// Neither the owner (there is none) nor a key-holder: the ordinary
		// permission check answers before any owner handling.
		w := putBody(t, newRouter("mockUser", "u-mock-id"), id, completedBy("u-operator-2"))

		require.Equal(t, http.StatusForbidden, w.Result().StatusCode, w.Body.String())
		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID)
		assert.Equal(t, server_structs.RegIncomplete, got.AdminMetadata.Status)
	})
}

// TestClaimNamespaceHandler exercises POST /namespaces/:id/claim against the
// mock DB: the auth guards, the key-possession proof against the STORED
// public key, idempotent re-claims by the owner, and the conflict answer for
// everyone else.
func TestClaimNamespaceHandler(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mintEditToken := func(t *testing.T, privKey jwk.Key) string {
		tok, err := jwt.NewBuilder().
			Claim("scope", token_scopes.Registry_EditRegistration.String()).
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, privKey))
		require.NoError(t, err)
		return string(signed)
	}

	newRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		router.POST("/namespaces/:id/claim", func(ctx *gin.Context) {
			if user != "" {
				ctx.Set("User", user)
			}
			if userId != "" {
				ctx.Set("UserId", userId)
			}
			claimNamespace(ctx)
		})
		return router
	}

	insertUnowned := func(t *testing.T, jwksStr string) int {
		require.NoError(t, insertMockDBData([]server_structs.Registration{{
			Prefix: "/foo",
			Pubkey: jwksStr,
			AdminMetadata: server_structs.AdminMetadata{
				Status: server_structs.RegIncomplete,
			},
		}}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)
		return id
	}

	post := func(router *gin.Engine, id string, token string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		target := "/namespaces/" + id + "/claim"
		if token != "" {
			target += "?access_token=" + url.QueryEscape(token)
		}
		req, _ := http.NewRequest("POST", target, nil)
		router.ServeHTTP(w, req)
		return w
	}

	t.Run("login-required", func(t *testing.T) {
		resetMockRegistryDB(t)
		privKey, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)

		w := post(newRouter("", ""), strconv.Itoa(id), mintEditToken(t, privKey))
		assert.Equal(t, http.StatusUnauthorized, w.Result().StatusCode)
	})

	t.Run("user-id-required", func(t *testing.T) {
		resetMockRegistryDB(t)
		privKey, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)

		// e.g. the CLI admin token: a session with a username but no user row
		w := post(newRouter("mockUser", ""), strconv.Itoa(id), mintEditToken(t, privKey))
		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID, "a refused claim must not write an owner")
	})

	t.Run("access-token-required", func(t *testing.T) {
		resetMockRegistryDB(t)
		_, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)

		w := post(newRouter("mockUser", "u-mock-id"), strconv.Itoa(id), "")
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	})

	t.Run("invalid-id-format", func(t *testing.T) {
		resetMockRegistryDB(t)
		w := post(newRouter("mockUser", "u-mock-id"), "abc", "dummy-token")
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	})

	t.Run("unknown-id-not-found", func(t *testing.T) {
		resetMockRegistryDB(t)
		w := post(newRouter("mockUser", "u-mock-id"), "404404", "dummy-token")
		assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
	})

	t.Run("wrong-key-token-rejected", func(t *testing.T) {
		resetMockRegistryDB(t)
		_, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)

		attackerPriv, _, _, err := test_utils.GenerateJWK()
		require.NoError(t, err)

		w := post(newRouter("mockUser", "u-mock-id"), strconv.Itoa(id), mintEditToken(t, attackerPriv))
		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID, "a rejected token must not write an owner")
	})

	t.Run("valid-claim-records-user-id", func(t *testing.T) {
		resetMockRegistryDB(t)
		privKey, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)

		w := post(newRouter("mockUser", "u-mock-id"), strconv.Itoa(id), mintEditToken(t, privKey))
		assert.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "the claim must record the caller's Pelican user ID")
	})

	t.Run("re-claim-by-owner-is-idempotent", func(t *testing.T) {
		resetMockRegistryDB(t)
		privKey, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)
		router := newRouter("mockUser", "u-mock-id")
		token := mintEditToken(t, privKey)

		w := post(router, strconv.Itoa(id), token)
		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())

		// A stale link, browser back, or lost response replays the claim
		w = post(router, strconv.Itoa(id), token)
		assert.Equal(t, http.StatusOK, w.Result().StatusCode, "re-claiming your own registration must succeed")

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID)
	})

	t.Run("claim-of-owned-registration-conflicts", func(t *testing.T) {
		resetMockRegistryDB(t)
		privKey, _, jwksStr, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		id := insertUnowned(t, jwksStr)
		token := mintEditToken(t, privKey)

		w := post(newRouter("mockUser", "u-mock-id"), strconv.Itoa(id), token)
		require.Equal(t, http.StatusOK, w.Result().StatusCode, w.Body.String())

		// A second operator with log access presents the same valid token
		w = post(newRouter("otherUser", "u-other-id"), strconv.Itoa(id), token)
		assert.Equal(t, http.StatusConflict, w.Result().StatusCode)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", got.AdminMetadata.UserID, "a conflicting claim must not steal ownership")
	})
}

func TestListInstitutions(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	router := gin.Default()
	router.GET("/institutions", listInstitutions)

	t.Run("nil-cache-with-nil-config-returns-error", func(t *testing.T) {
		optionsCache.DeleteAll()

		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/institutions", nil)
		router.ServeHTTP(w, req)

		bytes, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)

		assert.Equal(t, http.StatusInternalServerError, w.Result().StatusCode)
		assert.JSONEq(t, `{"status":"error", "msg": "Server didn't configure Registry.Institutions and Registry.InstitutionsUrl"}`, string(bytes))
	})

	t.Run("cache-hit-returns", func(t *testing.T) {
		server_utils.ResetTestState()
		mockUrl := url.URL{Scheme: "https", Host: "example.com"}
		require.NoError(t, param.Registry_InstitutionsUrl.Set(mockUrl.String()))
		mockInsts := []registrationFieldOption{{Name: "Foo", ID: "001"}}
		// Expired but never evicted, so Has() still returns true
		optionsCache.Set(mockUrl.String(), mockInsts, time.Second)

		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/institutions", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		bytes, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)

		getInsts := []registrationFieldOption{}
		err = json.Unmarshal(bytes, &getInsts)
		require.NoError(t, err)

		assert.Equal(t, mockInsts, getInsts)
	})

	t.Run("nil-cache-with-nonnil-config-returns", func(t *testing.T) {
		server_utils.ResetTestState()
		optionsCache.DeleteAll()

		mockInstsConfig := []registrationFieldOption{{Name: "foo", ID: "bar"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInstsConfig))

		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/institutions", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		bytes, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)

		getInsts := []registrationFieldOption{}
		err = json.Unmarshal(bytes, &getInsts)
		require.NoError(t, err)

		assert.Equal(t, mockInstsConfig, getInsts)
	})

	t.Run("non-nil-cache-with-nonnil-config-return-config", func(t *testing.T) {
		server_utils.ResetTestState()
		mockUrl := url.URL{Scheme: "https", Host: "example.com"}
		require.NoError(t, param.Registry_InstitutionsUrl.Set(mockUrl.String()))
		mockInsts := []registrationFieldOption{{Name: "Foo", ID: "001"}}
		// Expired but never evicted, so Has() still returns true
		optionsCache.Set(mockUrl.String(), mockInsts, time.Second)

		mockInstsConfig := []registrationFieldOption{{Name: "foo", ID: "bar"}}
		require.NoError(t, param.Registry_Institutions.Set(mockInstsConfig))

		// Create a request to the endpoint
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/institutions", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		bytes, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)

		getInsts := []registrationFieldOption{}
		err = json.Unmarshal(bytes, &getInsts)
		require.NoError(t, err)

		assert.Equal(t, mockInstsConfig, getInsts)
	})
}

func TestPopulateRegistrationFields(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	result := populateRegistrationFields("", server_structs.Registration{})
	assert.NotEqual(t, 0, len(result))

	// The optional auth state is offered to the form as one structured field
	var authState *registrationField
	for i := range result {
		if result[i].Name == "auth_state" {
			authState = &result[i]
		}
	}
	require.NotNil(t, authState)
	assert.Equal(t, AuthState, authState.Type)
	assert.Equal(t, "Auth State", authState.DisplayedName)
	assert.False(t, authState.Required)
	assert.NotEmpty(t, authState.Description)
}

func TestDeleteNamespaceDeletesServerWhenSingleService(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	// Create a single origin registration which will create a server with one service
	jwks, err := test_utils.GenerateJWKS()
	require.NoError(t, err)
	ns := server_structs.Registration{
		Prefix: "/origins/single-service.edu",
		Pubkey: jwks,
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    "single-service.edu",
			Institution: "Test University",
			Status:      server_structs.RegApproved,
		},
	}
	err = AddRegistration(&ns)
	require.NoError(t, err)

	// Resolve server ID from the registration
	serverReg, err := getServerByRegistrationID(ns.ID)
	require.NoError(t, err)
	require.NotEmpty(t, serverReg.ID)

	// Set up router for delete and get server endpoints
	router := gin.Default()
	router.DELETE("/namespaces/:id", deleteNamespace)
	router.GET("/servers/:id", getServerHandler)

	// Delete the namespace
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("DELETE", "/namespaces/"+strconv.Itoa(ns.ID), nil)
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	// Verify the server is deleted (should return 404)
	wGet := httptest.NewRecorder()
	reqGet, _ := http.NewRequest("GET", "/servers/"+serverReg.ID, nil)
	router.ServeHTTP(wGet, reqGet)
	assert.Equal(t, http.StatusNotFound, wGet.Code)
}

func TestDeleteNamespaceKeepsServerWhenMultipleServices(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Initialize the mock database
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	// Use the same JWKS so the second registration can attach to the existing server
	jwks, err := test_utils.GenerateJWKS()
	require.NoError(t, err)

	// Create origin registration
	nsOrigin := server_structs.Registration{
		Prefix: "/origins/both-roles.edu",
		Pubkey: jwks,
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    "both-roles.edu",
			Institution: "Test University",
			Status:      server_structs.RegApproved,
		},
	}
	err = AddRegistration(&nsOrigin)
	require.NoError(t, err)

	// Create cache registration for the same server (same SiteName, same JWKS)
	nsCache := server_structs.Registration{
		Prefix: "/caches/both-roles.edu",
		Pubkey: jwks,
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    "both-roles.edu",
			Institution: "Test University",
			Status:      server_structs.RegApproved,
		},
	}
	err = AddRegistration(&nsCache)
	require.NoError(t, err)

	// Resolve server ID from one of the registrations
	serverReg, err := getServerByRegistrationID(nsOrigin.ID)
	require.NoError(t, err)
	require.NotEmpty(t, serverReg.ID)
	require.Len(t, serverReg.Registration, 2, "expected two services (origin and cache)")

	// Set up router for delete and get server endpoints
	router := gin.Default()
	router.DELETE("/namespaces/:id", deleteNamespace)
	router.GET("/servers/:id", getServerHandler)

	// Delete one namespace (cache)
	wDel := httptest.NewRecorder()
	reqDel, _ := http.NewRequest("DELETE", "/namespaces/"+strconv.Itoa(nsCache.ID), nil)
	router.ServeHTTP(wDel, reqDel)
	require.Equal(t, http.StatusOK, wDel.Code)

	// Verify the server still exists and has exactly one registration left
	wGet := httptest.NewRecorder()
	reqGet, _ := http.NewRequest("GET", "/servers/"+serverReg.ID, nil)
	router.ServeHTTP(wGet, reqGet)
	require.Equal(t, http.StatusOK, wGet.Code)

	var returned server_structs.ServerRegistration
	err = json.Unmarshal(wGet.Body.Bytes(), &returned)
	require.NoError(t, err)
	assert.Equal(t, serverReg.ID, returned.ID)
	require.Len(t, returned.Registration, 1, "expected one remaining registration after deletion")

	// Ensure the remaining registration is the origin one
	remainingPrefix := returned.Registration[0].Prefix
	assert.Equal(t, "/origins/both-roles.edu", remainingPrefix)
}

// TestClaimNamespace covers the login-gated claim endpoint: a valid
// server-minted token binds an unowned registration to the caller's
// Pelican user ID; everything else is rejected.
func TestClaimNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	privKey, _, pubJwksStr, err := test_utils.GenerateJWK()
	require.NoError(t, err)

	mintClaimToken := func(t *testing.T, key jwk.Key) string {
		tok := jwt.New()
		require.NoError(t, tok.Set(jwt.IssuedAtKey, time.Now()))
		require.NoError(t, tok.Set(jwt.ExpirationKey, time.Now().Add(10*time.Minute)))
		require.NoError(t, tok.Set("scope", token_scopes.Registry_EditRegistration.String()))
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, key))
		require.NoError(t, err)
		return string(signed)
	}

	newClaimRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		router.POST("/test/:id/claim", func(ctx *gin.Context) {
			ctx.Set("User", user)
			if userId != "" {
				ctx.Set("UserId", userId)
			}
			claimNamespace(ctx)
		})
		return router
	}

	t.Run("valid-token-claims-with-pelican-user-id", func(t *testing.T) {
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{SiteName: "claim-site"}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		router := newClaimRouter("mockUser", "u-mock-id")
		w := httptest.NewRecorder()
		reqUrl := fmt.Sprintf("/test/%d/claim?access_token=%s", id, url.QueryEscape(mintClaimToken(t, privKey)))
		req, _ := http.NewRequest("POST", reqUrl, nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		ns, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-mock-id", ns.AdminMetadata.UserID,
			"the stable Pelican user ID must be recorded as the owner")
	})

	t.Run("no-user-id-is-rejected", func(t *testing.T) {
		// The owner is recorded as the Pelican user ID only — a session
		// without one (e.g. the CLI admin token) must not claim, and in
		// particular the login username must never be written as owner.
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{SiteName: "claim-site"}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		router := newClaimRouter("mockUser", "")
		w := httptest.NewRecorder()
		reqUrl := fmt.Sprintf("/test/%d/claim?access_token=%s", id, url.QueryEscape(mintClaimToken(t, privKey)))
		req, _ := http.NewRequest("POST", reqUrl, nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusForbidden, w.Code)
		ns, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", ns.AdminMetadata.UserID, "a claim without a user ID must write nothing")
	})

	t.Run("missing-token-returns-400", func(t *testing.T) {
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		router := newClaimRouter("mockUser", "u-mock-id")
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", fmt.Sprintf("/test/%d/claim", id), nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("already-claimed-returns-409", func(t *testing.T) {
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{UserID: "someone-else"}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		router := newClaimRouter("mockUser", "u-mock-id")
		w := httptest.NewRecorder()
		reqUrl := fmt.Sprintf("/test/%d/claim?access_token=%s", id, url.QueryEscape(mintClaimToken(t, privKey)))
		req, _ := http.NewRequest("POST", reqUrl, nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		ns, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "someone-else", ns.AdminMetadata.UserID,
			"a claim attempt on an owned registration must not change the owner")
	})

	t.Run("token-from-wrong-key-returns-403", func(t *testing.T) {
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		wrongKey, _, _, err := test_utils.GenerateJWK()
		require.NoError(t, err)

		router := newClaimRouter("mockUser", "u-mock-id")
		w := httptest.NewRecorder()
		reqUrl := fmt.Sprintf("/test/%d/claim?access_token=%s", id, url.QueryEscape(mintClaimToken(t, wrongKey)))
		req, _ := http.NewRequest("POST", reqUrl, nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
		ns, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Empty(t, ns.AdminMetadata.UserID)
	})

	t.Run("unauthenticated-returns-401", func(t *testing.T) {
		err := insertMockDBData([]server_structs.Registration{
			mockNamespace("/origins/claim-test.org", pubJwksStr, "", server_structs.AdminMetadata{}),
		})
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		id, err := getLastNamespaceId()
		require.NoError(t, err)

		router := gin.Default()
		router.POST("/test/:id/claim", claimNamespace)
		w := httptest.NewRecorder()
		reqUrl := fmt.Sprintf("/test/%d/claim?access_token=%s", id, url.QueryEscape(mintClaimToken(t, privKey)))
		req, _ := http.NewRequest("POST", reqUrl, nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}
