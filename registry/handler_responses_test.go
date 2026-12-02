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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// newSingleResponseRouter returns a Gin engine that fails t if any handler
// starts a second response. Like the production engine, it turns a handler
// panic into an empty 500.
func newSingleResponseRouter(t *testing.T) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(test_utils.FailOnSecondResponse(t), gin.Recovery())
	return router
}

// newRegistryAPIRouter serves the registry API on a router that fails t (the
// subtest using it) if any handler starts a second response.
func newRegistryAPIRouter(t *testing.T) *gin.Engine {
	router := newSingleResponseRouter(t)
	RegisterRegistryAPI(router.Group("/"))
	return router
}

// failedResp is the JSON body every registry error path sends.
func failedResp(t *testing.T, msg string) string {
	body, err := json.Marshal(server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: msg})
	require.NoError(t, err)
	return string(body)
}

// jsonDecodeError returns the error Gin's JSON binding reports for body.
func jsonDecodeError(t *testing.T, body string) string {
	var v map[string]interface{}
	err := json.NewDecoder(strings.NewReader(body)).Decode(&v)
	require.Error(t, err)
	return err.Error()
}

// assertSingleResponse serves req and checks that exactly one response with
// the given status and JSON body was written.
func assertSingleResponse(t *testing.T, router http.Handler, req *http.Request, wantStatus int, wantBody string) {
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, wantStatus, w.Code)
	// JSONEq rejects two concatenated JSON documents, so it also catches a
	// second body appended to the first.
	assert.JSONEq(t, wantBody, w.Body.String())
}

// failDeletesOf makes every DELETE of model fail on the mock database.
func failDeletesOf(t *testing.T, model interface{}) {
	err := database.ServerDatabase.Callback().Delete().Before("gorm:delete").Register("test:fail_delete", func(db *gorm.DB) {
		if db.Statement.Schema != nil && db.Statement.Schema.ModelType == reflect.TypeOf(model) {
			_ = db.AddError(errors.New("injected delete failure"))
		}
	})
	require.NoError(t, err)
}

// TestRegistryAPIErrorPathsSendOneResponse drives the registry API's error
// paths that used to fall through to a second response after writing an error.
func TestRegistryAPIErrorPathsSendOneResponse(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() {
		server_utils.ResetTestState()
		config.ResetFederationForTest()
	})
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("delete-nonexistent-prefix", func(t *testing.T) {
		// Used to continue past the 400 to the JWKS lookup and append a 500 body.
		req := httptest.NewRequest(http.MethodDelete, "/api/v1.0/registry/no/such/prefix", nil)
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusBadRequest,
			failedResp(t, "the prefix does not exist so it cannot be deleted"))
	})

	t.Run("register-malformed-json", func(t *testing.T) {
		// BindJSON wrote a 400 header before the handler wrote its own 400.
		body := "not json"
		req := httptest.NewRequest(http.MethodPost, "/api/v1.0/registry", strings.NewReader(body))
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusBadRequest,
			failedResp(t, "Bad Request: "+jsonDecodeError(t, body)))
	})

	t.Run("update-pubkey-malformed-json", func(t *testing.T) {
		body := "{"
		req := httptest.NewRequest(http.MethodPost, "/api/v1.0/registry/updateNamespacesPubKey", strings.NewReader(body))
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusBadRequest,
			failedResp(t, "Bad Request: "+jsonDecodeError(t, body)))
	})

	t.Run("check-status-malformed-json", func(t *testing.T) {
		// Used to send 400 headers twice, then append {"results":{}}.
		body := "not json"
		req := httptest.NewRequest(http.MethodPost, "/api/v1.0/registry/namespaces/check/status", strings.NewReader(body))
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusBadRequest,
			failedResp(t, "failed to parse request body: "+jsonDecodeError(t, body)))
	})

	t.Run("check-status-federation-error", func(t *testing.T) {
		// Used to send the 500, keep looping with an empty federation, and
		// append a 200 results document.
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{{Prefix: "/fed/error"}}))
		config.ResetFederationForTest()
		_, fedErr := config.GetFederation(context.Background())
		require.Error(t, fedErr, "the test needs federation discovery to fail")

		req := httptest.NewRequest(http.MethodPost, "/api/v1.0/registry/namespaces/check/status",
			strings.NewReader(`{"prefixes":["/fed/error"]}`))
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusInternalServerError,
			failedResp(t, "Server error when getting federation information: "+fedErr.Error()))
	})

	t.Run("openid-configuration-bad-external-url", func(t *testing.T) {
		// Used to return without writing anything, which Gin sends as an
		// empty 200.
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{{Prefix: "/bad/url"}}))
		require.NoError(t, param.Server_ExternalWebUrl.Set("://no-scheme"))
		t.Cleanup(func() { require.NoError(t, param.Server_ExternalWebUrl.Set("")) })

		req := httptest.NewRequest(http.MethodGet, "/api/v1.0/registry/bad/url/.well-known/openid-configuration", nil)
		assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusInternalServerError,
			failedResp(t, "Server encountered an error while constructing the namespace's jwks location"))
	})
}

// TestRegistryUIErrorPathsSendOneResponse drives the registry web UI
// handlers' error paths that used to fall through to a second response.
func TestRegistryUIErrorPathsSendOneResponse(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("list-for-user-invalid-status", func(t *testing.T) {
		// Used to append the 200 listing after the 400.
		router := newSingleResponseRouter(t)
		router.GET("/namespaces/user", func(ctx *gin.Context) {
			ctx.Set("User", "mockUser")
			ctx.Set("UserId", "u-mock-id")
		}, listNamespacesForUser)

		req := httptest.NewRequest(http.MethodGet, "/namespaces/user?status=random", nil)
		assertSingleResponse(t, router, req, http.StatusBadRequest,
			failedResp(t, "Invalid query parameters random: status must be one of 'Incomplete', 'Pending', 'Approved', 'Denied', 'Unknown'"))
	})

	t.Run("delete-namespace-db-error", func(t *testing.T) {
		// Used to append a 200 "success" body after the 500.
		resetMockRegistryDB(t)
		require.NoError(t, insertMockDBData([]server_structs.Registration{{Prefix: "/delete/fails"}}))
		ns, err := getRegistrationByPrefix("/delete/fails")
		require.NoError(t, err)
		failDeletesOf(t, server_structs.Registration{})

		router := newSingleResponseRouter(t)
		router.DELETE("/namespaces/:id", deleteNamespace)
		req := httptest.NewRequest(http.MethodDelete, "/namespaces/"+strconv.Itoa(ns.ID), nil)
		assertSingleResponse(t, router, req, http.StatusInternalServerError,
			failedResp(t, "Error deleting the namespace"))

		exists, err := registrationExistsByPrefix("/delete/fails")
		require.NoError(t, err)
		assert.True(t, exists, "the injected failure should have kept the registration")
	})
}

// TestRegistrationLookupsReturnErrorWhenMissing checks the guarantee that
// checkApprovalHandler and updateRegistration rely on: a lookup that finds no
// registration returns an error, never a nil registration with a nil error.
// Both callers used to also test for a nil registration, and
// checkApprovalHandler then called err.Error() on the nil error.
func TestRegistrationLookupsReturnErrorWhenMissing(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	ns, err := getRegistrationByPrefix("/no/such/prefix")
	assert.Error(t, err)
	assert.Nil(t, ns)

	ns, err = getRegistrationByIdTx(database.ServerDatabase, 12345)
	assert.ErrorIs(t, err, errRegistrationNotFound)
	assert.Nil(t, ns)
}

// TestKeySignChallengeRejectsNonECDSAKeys checks that the key-sign challenge
// answers a JWKS whose first key is not an ECDSA public key with a 400. The
// handlers used to assert the key's type without checking, which panicked
// and reached the client as an empty 500.
func TestKeySignChallengeRejectsNonECDSAKeys(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() {
		server_utils.ResetTestState()
		config.ResetFederationForTest()
	})
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })
	config.SetFederation(pelican_url.FederationDiscovery{
		DiscoveryEndpoint: "https://registry.example.com",
		RegistryEndpoint:  "https://registry.example.com",
	})

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwksOf := func(t *testing.T, raw interface{}) json.RawMessage {
		key, err := jwk.FromRaw(raw)
		require.NoError(t, err)
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(key))
		buf, err := json.Marshal(set)
		require.NoError(t, err)
		return buf
	}

	keys := []struct {
		name     string
		raw      interface{}
		typeName string
	}{
		{name: "rsa-public-key", raw: &rsaKey.PublicKey, typeName: "*rsa.PublicKey"},
		{name: "ecdsa-private-key", raw: ecKey, typeName: "*ecdsa.PrivateKey"},
	}
	routes := []string{"/api/v1.0/registry", "/api/v1.0/registry/updateNamespacesPubKey"}

	for _, key := range keys {
		for _, route := range routes {
			t.Run(key.name+route, func(t *testing.T) {
				// Every challenge field is set, so the handler goes straight
				// to verifying the commit.
				body, err := json.Marshal(map[string]interface{}{
					"client_nonce":     "aa",
					"client_payload":   "aa",
					"client_signature": "00",
					"server_nonce":     "bb",
					"server_payload":   "00",
					"server_signature": "00",
					"pubkey":           jwksOf(t, key.raw),
					"prefix":           "/rejects/non/ecdsa",
					"prefixes":         []string{"/rejects/non/ecdsa"},
				})
				require.NoError(t, err)
				req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(string(body)))
				assertSingleResponse(t, newRegistryAPIRouter(t), req, http.StatusBadRequest,
					failedResp(t, "Bad request for key-sign challenge: the key at index 0 of the submitted JWKS must be an ECDSA public key, not "+key.typeName))
			})
		}
	}
}
