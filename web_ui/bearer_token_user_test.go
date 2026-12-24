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

package web_ui

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// A bearer token this server issued without a user_id, as the CLI mints them,
// is the account that holds its subject as a username, unless that account
// took the name after the token was issued.
func TestBearerTokenResolvesByUsernameSinceIssued(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupWebUIEnv(t)
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://example.com"))
	prevDB := database.ServerDatabase
	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	t.Cleanup(func() { database.ServerDatabase = prevDB })
	migrateTestDB(t)

	// A federated account: its identity is the IdP's, so only its name
	// connects it to the token.
	fed, err := database.CreateUser(mockDB, "fed", "opaque-idp-sub", "https://idp.example.test", database.CreatorSelf())
	require.NoError(t, err)

	tk := token.NewWLCGToken()
	tk.Issuer = param.Server_ExternalWebUrl.GetString()
	tk.AddAudiences(tk.Issuer)
	tk.Subject = "fed"
	tk.Lifetime = 5 * time.Minute
	tk.AddScopes(token_scopes.WebUi_Access)
	bearer, err := tk.CreateToken()
	require.NoError(t, err)

	user, userID, _, err := GetUserGroups(ginContextWithBearer(t, bearer))
	require.NoError(t, err)
	assert.Equal(t, "fed", user)
	assert.Equal(t, fed.ID, userID)

	// The name passes to another account after the token was issued.
	require.NoError(t, database.RenameUser(mockDB, fed.ID, "fed-old"))
	successor, err := database.CreateUser(mockDB, "fed", "someone-else", "https://idp.example.test", database.CreatorSelf())
	require.NoError(t, err)
	require.NoError(t, mockDB.Model(&database.User{}).Where("id = ?", successor.ID).
		Update("username_assigned_at", time.Now().Add(time.Hour)).Error)

	user, userID, _, err = GetUserGroups(ginContextWithBearer(t, bearer))
	require.NoError(t, err)
	assert.Empty(t, user, "the token must not authenticate as the name's new holder")
	assert.Empty(t, userID)
}

func ginContextWithBearer(t *testing.T, bearer string) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req, err := http.NewRequest(http.MethodGet, "https://example.com/api/v1.0/me", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bearer)
	c.Request = req
	return c
}

// A bearer token of an inactive account authenticates no one, so the routes
// behind AuthHandler refuse it, until the account is reactivated.
func TestBearerTokenOfInactiveAccountIsRefused(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupWebUIEnv(t)
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://example.com"))
	prevDB := database.ServerDatabase
	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	t.Cleanup(func() { database.ServerDatabase = prevDB })
	migrateTestDB(t)

	alice, err := database.GetOrCreateLocalUser(mockDB, "alice", database.CreatorSelf())
	require.NoError(t, err)
	tk := token.NewWLCGToken()
	tk.Issuer = param.Server_ExternalWebUrl.GetString()
	tk.AddAudiences(tk.Issuer)
	tk.Subject = "alice"
	tk.Lifetime = 5 * time.Minute
	tk.AddScopes(token_scopes.WebUi_Access)
	tk.Claims = map[string]string{"user_id": alice.ID}
	bearer, err := tk.CreateToken()
	require.NoError(t, err)

	route := gin.New()
	route.GET("/api/v1.0/me", AuthHandler, func(c *gin.Context) { c.String(http.StatusOK, c.GetString("UserId")) })
	get := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1.0/me", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		route.ServeHTTP(rec, req)
		return rec
	}
	require.Equal(t, http.StatusOK, get().Code)

	require.NoError(t, mockDB.Model(&database.User{}).Where("id = ?", alice.ID).Update("status", database.UserStatusInactive).Error)
	assert.Equal(t, http.StatusUnauthorized, get().Code)
	user, userID, _, err := GetUserGroups(ginContextWithBearer(t, bearer))
	require.NoError(t, err)
	assert.Empty(t, user, "the token authenticates no one")
	assert.Empty(t, userID)

	require.NoError(t, mockDB.Model(&database.User{}).Where("id = ?", alice.ID).Update("status", database.UserStatusActive).Error)
	rec := get()
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, alice.ID, rec.Body.String())
}
