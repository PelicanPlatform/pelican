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

package web_ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// The invite-redeem responses used to be gin.H maps. These pin that the
// structs that replaced them marshal to exactly the same bytes.
func TestInviteRedeemResponsesMatchMaps(t *testing.T) {
	mustMarshal := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return string(b)
	}
	groupID, groupName := "g-1", "physics"

	t.Run("group invite, group resolved", func(t *testing.T) {
		want := mustMarshal(gin.H{
			"status":    server_structs.RespOK,
			"message":   "Successfully joined the group",
			"groupId":   groupID,
			"groupName": groupName,
		})
		got := mustMarshal(GroupInviteRedeemResponse{
			Status: server_structs.RespOK, Message: "Successfully joined the group",
			GroupID: &groupID, GroupName: &groupName,
		})
		assert.Equal(t, want, got)
		assert.Equal(t, `{"groupId":"g-1","groupName":"physics","message":"Successfully joined the group","status":"success"}`, got)
	})

	t.Run("group invite, group lookup failed", func(t *testing.T) {
		want := mustMarshal(gin.H{
			"status":  server_structs.RespOK,
			"message": "Successfully joined the group",
			"groupId": groupID,
		})
		got := mustMarshal(GroupInviteRedeemResponse{
			Status: server_structs.RespOK, Message: "Successfully joined the group", GroupID: &groupID,
		})
		assert.Equal(t, want, got)
	})

	t.Run("onboarding invite", func(t *testing.T) {
		want := mustMarshal(gin.H{
			"status":  server_structs.RespOK,
			"message": "Invite redeemed; your account is now active.",
		})
		got := mustMarshal(GroupInviteRedeemResponse{
			Status: server_structs.RespOK, Message: "Invite redeemed; your account is now active.",
		})
		assert.Equal(t, want, got)
		assert.Equal(t, `{"message":"Invite redeemed; your account is now active.","status":"success"}`, got)
	})

	t.Run("collection ownership", func(t *testing.T) {
		want := mustMarshal(gin.H{
			"status":          server_structs.RespOK,
			"message":         "Ownership transferred to you.",
			"collectionId":    "c-1",
			"previousOwnerId": "",
		})
		got := mustMarshal(CollectionOwnershipRedeemResponse{
			Status: server_structs.RespOK, Message: "Ownership transferred to you.", CollectionID: "c-1",
		})
		assert.Equal(t, want, got)
		assert.Equal(t, `{"collectionId":"c-1","message":"Ownership transferred to you.","previousOwnerId":"","status":"success"}`, got)
	})

	t.Run("registration ownership", func(t *testing.T) {
		want := mustMarshal(gin.H{
			"status":             server_structs.RespOK,
			"message":            "Registration ownership transferred to you.",
			"registrationId":     42,
			"registrationPrefix": "/foo",
		})
		got := mustMarshal(RegistrationOwnershipRedeemResponse{
			Status: server_structs.RespOK, Message: "Registration ownership transferred to you.",
			RegistrationID: 42, RegistrationPrefix: "/foo",
		})
		assert.Equal(t, want, got)
		assert.Equal(t, `{"message":"Registration ownership transferred to you.","registrationId":42,"registrationPrefix":"/foo","status":"success"}`, got)
	})
}

// TestMountedInviteAndScopeRoutes exercises a few converted routes through
// Mount on paths that need no database or login.
func TestMountedInviteAndScopeRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	api := engine.Group("/api/v1.0")
	getInviteInfoRoute.Mount(api, handleGetInviteInfo)
	redeemPasswordInviteRoute.Mount(api, handleRedeemPasswordInvite)
	listScopeCatalogRoute.Mount(api, handleListScopeCatalog)

	serve := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	w := serve(http.MethodGet, "/api/v1.0/invites/info", "")
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, `{"status":"error","msg":"token query parameter is required"}`, w.Body.String())

	w = serve(http.MethodPost, "/api/v1.0/invites/redeem/password", `{"token":"abc","password":"short"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"status":"error","msg":"password must be at least 8 characters"}`, w.Body.String())

	w = serve(http.MethodPost, "/api/v1.0/invites/redeem/password", `not json`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"status":"error","msg":"token and password are required"}`, w.Body.String())

	w = serve(http.MethodGet, "/api/v1.0/scopes", "")
	require.Equal(t, http.StatusOK, w.Code)
	want := make([]scopeCatalogEntry, 0, len(token_scopes.UserGrantableScopes))
	for _, s := range token_scopes.UserGrantableScopes {
		want = append(want, scopeCatalogEntry{Name: s, Description: s.Describe()})
	}
	wantBytes, err := json.Marshal(want)
	require.NoError(t, err)
	assert.Equal(t, string(wantBytes), w.Body.String())
}
