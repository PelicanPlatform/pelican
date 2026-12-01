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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
)

func mustMarshal(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// The registration and key-update responses replaced maps; each shape must
// marshal to exactly the bytes the map did.
func TestRegistrationResponsesMatchMaps(t *testing.T) {
	registration := []map[string]interface{}{
		{"server_nonce": "sn", "client_nonce": "cn", "server_payload": "ab", "server_signature": "cd"},
		{"message": "Prefix /foo successfully registered"},
		{"message": "<html> & \"quotes\""},
	}
	for _, m := range registration {
		assert.Equal(t, mustMarshal(t, m), mustMarshal(t, newNamespaceRegistrationResponse(m)))
	}
	assert.Equal(t, "null", mustMarshal(t, newNamespaceRegistrationResponse(nil)))

	deviceCode, verificationURL, pending, approved, token := "", "https://example.org/v?x=1&y=2", "PENDING", "APPROVED", "tok"
	assert.Equal(t,
		mustMarshal(t, gin.H{"device_code": deviceCode, "verification_url": verificationURL}),
		mustMarshal(t, &namespaceRegistrationResponse{DeviceCode: &deviceCode, VerificationURL: &verificationURL}))
	assert.Equal(t,
		mustMarshal(t, gin.H{"status": "PENDING"}),
		mustMarshal(t, &namespaceRegistrationResponse{Status: &pending}))
	assert.Equal(t,
		mustMarshal(t, gin.H{"status": "APPROVED", "access_token": token}),
		mustMarshal(t, &namespaceRegistrationResponse{AccessToken: &token, Status: &approved}))

	keyUpdate := []map[string]interface{}{
		{"server_nonce": "sn", "client_nonce": "cn", "server_payload": "ab", "server_signature": "cd",
			"registered_keys": map[string]string{"/foo": `{"keys":[]}`, "/bar": ""}},
		{"server_nonce": "sn", "client_nonce": "cn", "server_payload": "ab", "server_signature": "cd",
			"registered_keys": map[string]string{}},
		{"message": "Updated the public key of namespace /foo:"},
	}
	for _, m := range keyUpdate {
		assert.Equal(t, mustMarshal(t, m), mustMarshal(t, newNamespacesPubKeyUpdateResponse(m)))
	}
}

// A handler that writes an error through Gin without returning and then
// returns a value must produce what two ctx.JSON calls did: the first
// status, then both bodies.
func TestListNamespacesForUserInvalidStatusKeepsDoubleWrite(t *testing.T) {
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	setUser := func(ctx *gin.Context) {
		ctx.Set("User", "mockUser")
		ctx.Set("UserId", "u-mock-id")
	}
	converted := gin.New()
	converted.GET("/namespaces/user", setUser, registryListUserNamespacesRoute.GinHandler(listNamespacesForUser))

	// What the Gin handler did before the conversion.
	original := gin.New()
	original.GET("/namespaces/user", setUser, func(ctx *gin.Context) {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid query parameters random: status must be one of 'Incomplete', 'Pending', 'Approved', 'Denied', 'Unknown'"})
		namespaces, err := getRegistrationsByFilter(server_structs.Registration{AdminMetadata: server_structs.AdminMetadata{UserID: "u-mock-id"}}, "", false)
		require.NoError(t, err)
		ctx.JSON(http.StatusOK, namespaces)
	})

	want := httptest.NewRecorder()
	original.ServeHTTP(want, httptest.NewRequest(http.MethodGet, "/namespaces/user?status=random", nil))
	got := httptest.NewRecorder()
	converted.ServeHTTP(got, httptest.NewRequest(http.MethodGet, "/namespaces/user?status=random", nil))

	assert.Equal(t, http.StatusBadRequest, got.Code)
	assert.Equal(t, want.Code, got.Code)
	assert.Equal(t, want.Header(), got.Header())
	assert.Equal(t, want.Body.String(), got.Body.String())
}

// A successful update sends a 200 with no body, as the Gin handler did when
// it wrote nothing.
func TestUpdateNamespaceRouteSuccessHasNoBody(t *testing.T) {
	converted := gin.New()
	converted.PUT("/namespaces/:id", registryUpdateNamespaceRoute.GinHandler(
		func(context.Context, *registryRegistrationAccessTokenInput) (*struct{}, error) {
			return &struct{}{}, nil
		}))
	original := gin.New()
	original.PUT("/namespaces/:id", func(*gin.Context) {})

	want := httptest.NewRecorder()
	original.ServeHTTP(want, httptest.NewRequest(http.MethodPut, "/namespaces/1", nil))
	got := httptest.NewRecorder()
	converted.ServeHTTP(got, httptest.NewRequest(http.MethodPut, "/namespaces/1", nil))

	assert.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, want.Header(), got.Header())
	assert.Empty(t, got.Body.String())
}
