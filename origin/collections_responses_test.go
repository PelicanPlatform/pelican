//go:build !windows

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

package origin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// mintSubjectlessLoginToken signs a local-issuer token that has no subject
// and no user_id claim. token.Verify accepts it, so it clears
// verifyTokenWithCollectionScope, but web_ui.GetUserGroups then fails with
// "Missing user_id claim": the one way to reach the "cannot resolve the
// caller" error path of the collection handlers.
func mintSubjectlessLoginToken(t *testing.T) string {
	t.Helper()
	issuer := config.GetLocalIssuerUrl()
	require.NotEmpty(t, issuer)
	scopes := []string{
		token_scopes.WebUi_Access.String(),
		token_scopes.Collection_Create.String(),
		token_scopes.Collection_Read.String(),
		token_scopes.Collection_Modify.String(),
	}
	now := time.Now()
	tok, err := jwt.NewBuilder().
		Issuer(issuer).
		Audience([]string{issuer}).
		IssuedAt(now).
		NotBefore(now).
		Expiration(now.Add(5*time.Minute)).
		Claim("scope", strings.Join(scopes, " ")).
		Build()
	require.NoError(t, err)

	key, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	alg, err := config.SigningAlgorithmForJWK(key)
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
	require.NoError(t, err)
	return string(signed)
}

// testUnresolvedCollectionCallerGetsOneResponse drives every collection
// handler that resolves its caller to the path where the caller cannot be
// resolved, and checks that the handler sends that single 500 error and
// nothing after it. It runs inside TestCollectionsAPI, which sets up the
// issuer keys, exports and database it relies on.
//
// The handlers are mounted without web_ui.AuthHandler, which would reject
// the subjectless token before the handler runs.
func testUnresolvedCollectionCallerGetsOneResponse(t *testing.T) {
	// Each subtest gets its own router, so a second response fails the
	// subtest that sent it.
	newRouter := func(t *testing.T) *gin.Engine {
		r := gin.New()
		r.Use(test_utils.FailOnSecondResponse(t))
		r.POST("/collections", handleCreateCollection)
		r.PATCH("/collections/:id", handleUpdateCollection)
		r.GET("/collections/:id", handleGetCollection)
		r.GET("/collections/:id/metadata", handleGetCollectionMetadata)
		r.PUT("/collections/:id/metadata/:key", handlePutCollectionMetadata)
		r.DELETE("/collections/:id/metadata/:key", handleDeleteCollectionMetadata)
		r.GET("/collections/:id/acl", handleGetCollectionAcls)
		r.POST("/collections/:id/acl", handleGrantCollectionAcl)
		r.DELETE("/collections/:id/acl", handleRevokeCollectionAcl)
		return r
	}

	tok := mintSubjectlessLoginToken(t)
	want, err := json.Marshal(server_structs.SimpleApiResp{
		Status: server_structs.RespFailed,
		Msg:    "Failed to get user from context: Missing user_id claim",
	})
	require.NoError(t, err)

	aclBody := `{"groupId":"some-group","role":"read"}`
	cases := []struct {
		name, method, path, body string
	}{
		{"create", http.MethodPost, "/collections", `{"name":"c","namespace":"/test1","visibility":"private"}`},
		{"update", http.MethodPatch, "/collections/some-id", `{}`},
		{"get", http.MethodGet, "/collections/some-id", ""},
		{"get-metadata", http.MethodGet, "/collections/some-id/metadata", ""},
		{"put-metadata", http.MethodPut, "/collections/some-id/metadata/k", "v"},
		{"delete-metadata", http.MethodDelete, "/collections/some-id/metadata/k", ""},
		{"get-acls", http.MethodGet, "/collections/some-id/acl", ""},
		{"grant-acl", http.MethodPost, "/collections/some-id/acl", aclBody},
		{"revoke-acl", http.MethodDelete, "/collections/some-id/acl", aclBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			require.NoError(t, err)
			if strings.HasPrefix(tc.body, "{") {
				req.Header.Set("Content-Type", "application/json")
			}
			// The bearer header lets create clear its explicit
			// collection.create check; the cookie is what GetUserGroups
			// falls back to and fails on.
			req.Header.Set("Authorization", "Bearer "+tok)
			req.AddCookie(&http.Cookie{Name: "login", Value: tok})
			recorder := httptest.NewRecorder()
			newRouter(t).ServeHTTP(recorder, req)
			assert.Equal(t, http.StatusInternalServerError, recorder.Code)
			assert.Equal(t, string(want), recorder.Body.String())
		})
	}
}
