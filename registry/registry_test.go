/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func TestHandleWildcard(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Set up the router
	r := gin.New()
	group := r.Group("/registry")

	group.GET("/*wildcard", wildcardHandler)

	t.Run("match-prefix-returns-404-for-prefix-dne", func(t *testing.T) {
		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		req, _ := http.NewRequest("GET", "/registry/no-match", nil)
		w := httptest.NewRecorder()

		r.ServeHTTP(w, req)

		// Should return 404 for an unmatched route
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("match-prefix-returns-namespace-if-exists", func(t *testing.T) {
		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)
		err := insertMockDBData([]server_structs.Registration{{Prefix: "/foo/bar", AdminMetadata: server_structs.AdminMetadata{SiteName: "site foo"}}})
		require.NoError(t, err)

		req, _ := http.NewRequest("GET", "/registry/foo/bar", nil)
		w := httptest.NewRecorder()

		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		bytes, err := io.ReadAll(w.Result().Body)
		require.NoError(t, err)
		ns := server_structs.Registration{}
		err = json.Unmarshal(bytes, &ns)
		require.NoError(t, err)
		assert.Equal(t, "site foo", ns.AdminMetadata.SiteName)
	})

	t.Run("namespaces-advertised-returns-the-approved-ads", func(t *testing.T) {
		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		approved := mockNamespace("/foo", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})
		approved.AuthState = mockAuthState()
		pending := mockNamespace("/pending", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegPending})
		pending.AuthState = mockAuthState()
		require.NoError(t, insertMockDBData([]server_structs.Registration{approved, pending}))

		req, _ := http.NewRequest("GET", "/registry/namespaces/advertised", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		// The response round-trips through the same struct a director reads an origin's ad into
		ads := []server_structs.NamespaceAd{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ads))
		require.Len(t, ads, 1)
		assert.Equal(t, "/foo", ads[0].Path)
		assert.Equal(t, server_structs.Capabilities{Reads: true, Listings: true}, ads[0].Caps)
		require.Len(t, ads[0].Issuer, 1)
		assert.Equal(t, "https://issuer.example.org", ads[0].Issuer[0].IssuerUrl.String())
		assert.Equal(t, []string{"/foo"}, ads[0].Issuer[0].BasePaths)
		require.Len(t, ads[0].Generation, 1)
		assert.Equal(t, "https://issuer.example.org", ads[0].Generation[0].CredentialIssuer.String())
	})

	t.Run("namespaces-advertised-empty-db-returns-an-empty-list", func(t *testing.T) {
		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		req, _ := http.NewRequest("GET", "/registry/namespaces/advertised", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, "[]", w.Body.String())
	})

	t.Run("match-wildcard-metadataHandler", func(t *testing.T) {
		server_utils.ResetTestState()

		// We need to disable admin approval for Origins because this is an automated test
		// It is hard to go through admin approval flow in an automated test
		require.NoError(t, param.Registry_RequireOriginApproval.Set(false))

		// Note: This is not a cache prefix because cache prefix has the form /caches/*
		// This is a namespace prefix, which only requires admin approval for the Origin
		// where the namespace is located. So, we only need to disable Origin approval
		mockPrefix := "/testnamespace/foo"

		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		mockJWKS := jwk.NewSet()
		mockJWKSBytes, err := json.Marshal(mockJWKS)
		require.NoError(t, err)
		err = insertMockDBData([]server_structs.Registration{{Prefix: mockPrefix, Pubkey: string(mockJWKSBytes)}})
		require.NoError(t, err)
		mockNs, err := getRegistrationByPrefix(mockPrefix)

		require.NoError(t, err)
		require.NotNil(t, mockNs)

		req, _ := http.NewRequest("GET", fmt.Sprintf("/registry%s/.well-known/issuer.jwks", mockPrefix), nil)
		w := httptest.NewRecorder()

		r.ServeHTTP(w, req)

		// Expect HTTP 200.
		assert.Equal(t, http.StatusOK, w.Code)
		// The response is re-serialized through server_utils.WriteJWKS, so
		// compare by parsed contents rather than raw bytes.
		gotSet, err := jwk.Parse(w.Body.Bytes())
		require.NoError(t, err)
		assert.Equal(t, 0, gotSet.Len())
	})

	t.Run("jwks-strips-private-key", func(t *testing.T) {
		server_utils.ResetTestState()
		mockPrefix := "/testnamespace/priv"

		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		// Store a JWKS that contains full private key material; registrants
		// supply this field and it is never validated to be public-only.
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		privJWK, err := jwk.FromRaw(priv)
		require.NoError(t, err)
		require.NoError(t, privJWK.Set(jwk.KeyIDKey, "wildcard-priv-key"))
		privSet := jwk.NewSet()
		require.NoError(t, privSet.AddKey(privJWK))
		privBytes, err := json.Marshal(privSet)
		require.NoError(t, err)
		require.NoError(t, insertMockDBData([]server_structs.Registration{
			{Prefix: mockPrefix, Pubkey: string(privBytes)},
		}))

		req, _ := http.NewRequest("GET", fmt.Sprintf("/registry%s/.well-known/issuer.jwks", mockPrefix), nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), `"d":`,
			"private key material must not be served by the registry")
		got, err := jwk.Parse(w.Body.Bytes())
		require.NoError(t, err)
		_, found := got.LookupKeyID("wildcard-priv-key")
		assert.True(t, found, "the key's public projection should still be served")
	})

	t.Run("jwks-all-keys-unpublishable-fails", func(t *testing.T) {
		server_utils.ResetTestState()
		mockPrefix := "/testnamespace/unpublishable"

		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		// Store a set whose only key is symmetric (kty=oct). Such a key has no
		// public projection, so the projected set is empty. Serving HTTP 200
		// with no keys would silently break token verification, so the endpoint
		// must fail loudly instead.
		symKey, err := jwk.FromRaw(make([]byte, 32))
		require.NoError(t, err)
		require.NoError(t, symKey.Set(jwk.KeyIDKey, "wildcard-sym-key"))
		symSet := jwk.NewSet()
		require.NoError(t, symSet.AddKey(symKey))
		symBytes, err := json.Marshal(symSet)
		require.NoError(t, err)
		require.NoError(t, insertMockDBData([]server_structs.Registration{
			{Prefix: mockPrefix, Pubkey: string(symBytes)},
		}))

		req, _ := http.NewRequest("GET", fmt.Sprintf("/registry%s/.well-known/issuer.jwks", mockPrefix), nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})

	t.Run("openid-configuration-404-for-prefix-dne", func(t *testing.T) {
		server_utils.ResetTestState()
		setupMockRegistryDB(t)
		defer teardownMockRegistryDB(t)

		req, _ := http.NewRequest("GET", "/registry/no-such-prefix/.well-known/openid-configuration", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		// A nonexistent prefix must yield a single 404 response. The handler
		// must not fall through and append an openid-configuration document
		// (which would leak a jwks_uri for a prefix that does not exist).
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.NotContains(t, w.Body.String(), "jwks_uri",
			"a 404 for a nonexistent prefix must not include a jwks_uri")
	})

	mockApprovalTcs := []struct {
		Name               string
		CacheApprovedOnly  bool
		OriginApprovedOnly bool
		IsApproved         bool
		IsCache            bool
		ExpectedCode       int
	}{
		{
			Name:               "cache-origin-both-req-approv-origin-no-approv",
			CacheApprovedOnly:  true,
			OriginApprovedOnly: true,
			IsApproved:         false,
			IsCache:            false,
			ExpectedCode:       403,
		},
		{
			Name:               "cache-origin-both-req-approv-cache-no-approv",
			CacheApprovedOnly:  true,
			OriginApprovedOnly: true,
			IsApproved:         false,
			IsCache:            true,
			ExpectedCode:       403,
		},
		{
			Name:               "cache-origin-both-req-approv-origin-approv",
			CacheApprovedOnly:  true,
			OriginApprovedOnly: true,
			IsApproved:         true,
			IsCache:            false,
			ExpectedCode:       200,
		},
		{
			Name:               "cache-origin-both-req-approv-cache-approv",
			CacheApprovedOnly:  true,
			OriginApprovedOnly: true,
			IsApproved:         true,
			IsCache:            true,
			ExpectedCode:       200,
		},
	}

	for _, tc := range mockApprovalTcs {
		t.Run(tc.Name, func(t *testing.T) {
			server_utils.ResetTestState()
			require.NoError(t, param.Registry_RequireCacheApproval.Set(tc.CacheApprovedOnly))
			require.NoError(t, param.Registry_RequireOriginApproval.Set(tc.OriginApprovedOnly))

			mockPrefix := "/testnamespace/foo"
			if tc.IsCache {
				mockPrefix = "/caches/hostname"
			}

			setupMockRegistryDB(t)
			defer teardownMockRegistryDB(t)

			mockJWKS := jwk.NewSet()
			mockJWKSBytes, err := json.Marshal(mockJWKS)
			require.NoError(t, err)

			mockStatus := server_structs.RegPending
			if tc.IsApproved {
				mockStatus = server_structs.RegApproved
			}
			err = insertMockDBData([]server_structs.Registration{{Prefix: mockPrefix, Pubkey: string(mockJWKSBytes), AdminMetadata: server_structs.AdminMetadata{Status: mockStatus}}})
			require.NoError(t, err)
			mockNs, err := getRegistrationByPrefix(mockPrefix)

			require.NoError(t, err)
			require.NotNil(t, mockNs)

			req, _ := http.NewRequest("GET", fmt.Sprintf("/registry%s/.well-known/issuer.jwks", mockPrefix), nil)
			w := httptest.NewRecorder()

			r.ServeHTTP(w, req)

			assert.Equal(t, tc.ExpectedCode, w.Code)
			if tc.ExpectedCode == 200 {
				// Re-serialized via server_utils.WriteJWKS; compare contents.
				gotSet, err := jwk.Parse(w.Body.Bytes())
				require.NoError(t, err)
				assert.Equal(t, 0, gotSet.Len())
			}
		})
	}
}

func TestCheckNamespaceCompleteHandler(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	router := gin.New()
	router.POST("/namespaces/check/status", checkStatusHandler)

	t.Cleanup(func() {
		server_utils.ResetTestState()
		config.ResetFederationForTest()
	})

	t.Run("request-without-body", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", nil)
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 400, r.Result().StatusCode)
	})

	t.Run("request-without-body", func(t *testing.T) {
		r := httptest.NewRecorder()
		reqBody := server_structs.CheckNamespaceCompleteReq{}
		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 200, r.Result().StatusCode)

		resBody, err := io.ReadAll(r.Result().Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"results":{}}`, string(resBody))
	})

	t.Run("request-prefix-dne", func(t *testing.T) {
		resetMockRegistryDB(t)

		r := httptest.NewRecorder()
		reqBody := server_structs.CheckNamespaceCompleteReq{Prefixes: []string{"/prefix-dne"}}
		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 200, r.Result().StatusCode)

		resBody, err := io.ReadAll(r.Result().Body)
		resStruct := server_structs.CheckNamespaceCompleteRes{}
		require.NoError(t, err)
		err = json.Unmarshal(resBody, &resStruct)
		require.NoError(t, err)

		result, ok := resStruct.Results["/prefix-dne"]
		require.True(t, ok)
		assert.False(t, result.Completed)
		assert.Empty(t, result.EditUrl)
		assert.Equal(t, "Namespace /prefix-dne does not exist", result.Msg)
	})

	t.Run("incomplete-registration", func(t *testing.T) {
		resetMockRegistryDB(t)
		config.ResetFederationForTest()
		config.SetFederation(pelican_url.FederationDiscovery{
			RegistryEndpoint: "https://registry.org",
		})

		mockJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Institution and UserId are empty
		err = insertMockDBData([]server_structs.Registration{mockNamespace("/incomplete-prefix", mockJWKS, "", server_structs.AdminMetadata{})})
		require.NoError(t, err)

		r := httptest.NewRecorder()
		reqBody := server_structs.CheckNamespaceCompleteReq{Prefixes: []string{"/incomplete-prefix"}}
		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 200, r.Result().StatusCode)

		resBody, err := io.ReadAll(r.Result().Body)
		resStruct := server_structs.CheckNamespaceCompleteRes{}
		require.NoError(t, err)
		err = json.Unmarshal(resBody, &resStruct)
		require.NoError(t, err)

		result, ok := resStruct.Results["/incomplete-prefix"]
		require.True(t, ok)
		assert.False(t, result.Completed)
		// The registration has no owner (empty UserID), so the link points to
		// the claim page instead of the edit page
		assert.Contains(t, result.EditUrl, "https://registry.org/view/registry/claim/?id=")
		assert.Contains(t, result.Msg, "Incomplete registration:")
	})

	t.Run("link-follows-owner-and-status", func(t *testing.T) {
		resetMockRegistryDB(t)
		config.ResetFederationForTest()
		config.SetFederation(pelican_url.FederationDiscovery{
			RegistryEndpoint: "https://registry.org",
		})

		mockJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		expected := map[string]struct {
			owner  string
			status server_structs.RegistrationStatus
			page   string
		}{
			"/unowned":                  {"", server_structs.RegIncomplete, "claim"},
			"/owned-incomplete":         {"fake-user-id", server_structs.RegIncomplete, "complete"},
			"/origins/owned-incomplete": {"fake-user-id", server_structs.RegIncomplete, "complete"},
			"/caches/owned-incomplete":  {"fake-user-id", server_structs.RegIncomplete, "complete"},
			"/owned-pending":            {"fake-user-id", server_structs.RegPending, "namespace/edit"},
			"/origins/owned-denied":     {"fake-user-id", server_structs.RegDenied, "origin/edit"},
			"/caches/owned-approved":    {"fake-user-id", server_structs.RegApproved, "cache/edit"},
		}
		reqBody := server_structs.CheckNamespaceCompleteReq{}
		registrations := []server_structs.Registration{}
		for prefix, want := range expected {
			reqBody.Prefixes = append(reqBody.Prefixes, prefix)
			registrations = append(registrations, mockNamespace(prefix, mockJWKS, "",
				server_structs.AdminMetadata{UserID: want.owner, Status: want.status}))
		}
		require.NoError(t, insertMockDBData(registrations))

		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		require.Equal(t, 200, r.Result().StatusCode)

		resStruct := server_structs.CheckNamespaceCompleteRes{}
		require.NoError(t, json.NewDecoder(r.Result().Body).Decode(&resStruct))
		for prefix, want := range expected {
			assert.Contains(t, resStruct.Results[prefix].EditUrl, "https://registry.org/view/registry/"+want.page+"/?id=", prefix)
		}
	})

	t.Run("complete-registration", func(t *testing.T) {
		resetMockRegistryDB(t)
		config.ResetFederationForTest()
		config.SetFederation(pelican_url.FederationDiscovery{
			RegistryEndpoint: "https://registry.org",
		})

		mockJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		// Institution and UserId are empty
		err = insertMockDBData(
			[]server_structs.Registration{
				mockNamespace(
					"/complete-prefix",
					mockJWKS,
					"",
					server_structs.AdminMetadata{UserID: "fake-user-id", Institution: "mock-institution", Description: "mock description"},
				),
			},
		)
		require.NoError(t, err)

		r := httptest.NewRecorder()
		reqBody := server_structs.CheckNamespaceCompleteReq{Prefixes: []string{"/complete-prefix"}}
		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 200, r.Result().StatusCode)

		resBody, err := io.ReadAll(r.Result().Body)
		resStruct := server_structs.CheckNamespaceCompleteRes{}
		require.NoError(t, err)
		err = json.Unmarshal(resBody, &resStruct)
		require.NoError(t, err)

		result, ok := resStruct.Results["/complete-prefix"]
		require.True(t, ok)
		assert.True(t, result.Completed)
		assert.Contains(t, result.EditUrl, "https://registry.org/view/registry/namespace/edit/?id=")
		assert.Empty(t, result.Msg)
	})

	t.Run("multiple-complete-registrations", func(t *testing.T) {
		resetMockRegistryDB(t)
		config.ResetFederationForTest()
		config.SetFederation(pelican_url.FederationDiscovery{
			RegistryEndpoint: "https://registry.org",
		})

		mockJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		// Institution and UserId are empty
		err = insertMockDBData(
			[]server_structs.Registration{
				mockNamespace(
					"/complete-prefix-1",
					mockJWKS,
					"",
					server_structs.AdminMetadata{UserID: "fake-user-id", Institution: "mock-institution", Description: "mock description"},
				),
				mockNamespace(
					"/complete-prefix-2",
					mockJWKS,
					"",
					server_structs.AdminMetadata{UserID: "fake-user-id", Institution: "mock-institution", Description: "mock description"},
				),
				mockNamespace(
					"/foo/bar",
					mockJWKS,
					"",
					server_structs.AdminMetadata{UserID: "fake-user-id", Institution: "mock-institution", Description: "mock description"},
				),
			},
		)
		require.NoError(t, err)

		r := httptest.NewRecorder()
		reqBody := server_structs.CheckNamespaceCompleteReq{Prefixes: []string{"/complete-prefix-1", "/complete-prefix-2", "/foo/bar"}}
		reqBodyBytes, err := json.Marshal(reqBody)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "/namespaces/check/status", bytes.NewBuffer(reqBodyBytes))
		require.NoError(t, err)
		router.ServeHTTP(r, req)
		assert.Equal(t, 200, r.Result().StatusCode)

		resBody, err := io.ReadAll(r.Result().Body)
		resStruct := server_structs.CheckNamespaceCompleteRes{}
		require.NoError(t, err)
		err = json.Unmarshal(resBody, &resStruct)
		require.NoError(t, err)

		result, ok := resStruct.Results["/complete-prefix-1"]
		require.True(t, ok)
		assert.True(t, result.Completed)
		assert.Contains(t, result.EditUrl, "https://registry.org/view/registry/namespace/edit/?id=")
		assert.Empty(t, result.Msg)

		result, ok = resStruct.Results["/complete-prefix-2"]
		require.True(t, ok)
		assert.True(t, result.Completed)
		assert.Contains(t, result.EditUrl, "https://registry.org/view/registry/namespace/edit/?id=")
		assert.Empty(t, result.Msg)

		result, ok = resStruct.Results["/foo/bar"]
		require.True(t, ok)
		assert.True(t, result.Completed)
		assert.Contains(t, result.EditUrl, "https://registry.org/view/registry/namespace/edit/?id=")
		assert.Empty(t, result.Msg)
	})
}

func TestCompareJwks(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)
	assert.False(t, priv1.Equal(priv2))

	pubKey1, err := jwk.FromRaw(priv1.PublicKey)
	assert.NoError(t, err)
	pubKey2, err := jwk.FromRaw(priv2.PublicKey)
	assert.NoError(t, err)

	jwks1 := jwk.NewSet()
	assert.NoError(t, jwks1.AddKey(pubKey1))
	jwks2 := jwk.NewSet()
	assert.NoError(t, jwks2.AddKey(pubKey2))
	jwks1Alt := jwk.NewSet()
	assert.NoError(t, jwks1Alt.AddKey(pubKey1))

	jwks2Alt, err := jwks2.Clone()
	assert.NoError(t, err)
	key, err := jwk.FromRaw([]byte("01234567890123456789012345678901234567890123456789ABCDEF"))
	assert.NoError(t, err)
	assert.NoError(t, jwks2Alt.AddKey(key))

	t.Run("compare-same-jwks", func(t *testing.T) {
		equal := compareJwks(jwks1, jwks1Alt)
		assert.True(t, equal, "Expected JWKS sets to be equal")
	})

	t.Run("compare-different-jwks", func(t *testing.T) {
		equal := compareJwks(jwks1, jwks2)
		assert.False(t, equal, "Expected JWKS sets to be different")
	})

	t.Run("compare-jwks-with-different-keys", func(t *testing.T) {
		equal := compareJwks(jwks1Alt, jwks2Alt)
		assert.False(t, equal, "Expected JWKS sets to be different due to new raw key")
	})

	t.Run("compare-jwks-with-different-key-count", func(t *testing.T) {
		equal := compareJwks(jwks2, jwks2Alt)
		assert.False(t, equal, "Expected JWKS sets to be different due to new raw key")
	})

	t.Run("compare-empty-jwks", func(t *testing.T) {
		jwks1 := jwk.NewSet()
		jwks2 := jwk.NewSet()

		equal := compareJwks(jwks1, jwks2)
		assert.True(t, equal, "Expected empty JWKS sets to be equal")
	})
}

func TestServerIdGenerationAndStorage(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	// Generate a valid key pair for testing
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubkey, err := jwk.FromRaw(privateKey.PublicKey)
	require.NoError(t, err)
	require.NoError(t, jwk.AssignKeyID(pubkey))

	keySet := jwk.NewSet()
	require.NoError(t, keySet.AddKey(pubkey))
	pubkeyData, err := json.Marshal(keySet)
	require.NoError(t, err)

	t.Run("origin-prefix-initializes-custom-fields-with-server-id", func(t *testing.T) {
		serverID := "testid1"

		// Create a registration directly to test the logic
		ns := server_structs.Registration{
			Prefix:        "/origins/test-origin.edu",
			Pubkey:        string(pubkeyData),
			AdminMetadata: server_structs.AdminMetadata{SiteName: "test-origin", Status: server_structs.RegPending},
		}

		// Simulate the logic from keySignChallengeCommit
		if server_structs.IsServerPrefix(ns.Prefix) {
			if ns.CustomFields == nil {
				ns.CustomFields = make(map[string]interface{})
			}
			ns.CustomFields["server_id"] = serverID
		}

		// Verify CustomFields is properly initialized and server_id is set
		assert.NotNil(t, ns.CustomFields)
		assert.Contains(t, ns.CustomFields, "server_id")
		assert.Equal(t, serverID, ns.CustomFields["server_id"])

		// Test saving to database
		err := AddRegistration(&ns)
		require.NoError(t, err)

		// Retrieve from database
		saved, err := getRegistrationByPrefix("/origins/test-origin.edu")
		require.NoError(t, err)
		// Verify server_id is NOT stored in registrations table
		if saved.CustomFields != nil {
			assert.NotContains(t, saved.CustomFields, "server_id", "server_id should not be stored in database CustomFields")
		}
		// Verify server_id is stored in servers table
		server, err := getServerByID(serverID)
		require.NoError(t, err)
		assert.Equal(t, serverID, server.ID)
	})

	t.Run("regular-namespace-does-not-set-server-id", func(t *testing.T) {
		// Create a registration for regular namespace
		ns := server_structs.Registration{
			Prefix:        "/test/regular-namespace",
			Pubkey:        string(pubkeyData),
			AdminMetadata: server_structs.AdminMetadata{SiteName: "test-namespace", Status: server_structs.RegPending},
		}

		// Simulate the logic from keySignChallengeCommit - should NOT set server_id for regular namespaces
		if server_structs.IsServerPrefix(ns.Prefix) {
			if ns.CustomFields == nil {
				ns.CustomFields = make(map[string]interface{})
			}
			ns.CustomFields["server_id"] = "should-not-be-set"
		}

		// For regular namespaces, CustomFields should remain nil or not contain server_id
		if ns.CustomFields != nil {
			assert.NotContains(t, ns.CustomFields, "server_id")
		}

		// Test saving to database
		err := AddRegistration(&ns)
		require.NoError(t, err)

		// Retrieve from database and verify server_id is not set
		saved, err := getRegistrationByPrefix("/test/regular-namespace")
		require.NoError(t, err)
		if saved.CustomFields != nil {
			assert.NotContains(t, saved.CustomFields, "server_id")
		}
	})
}
