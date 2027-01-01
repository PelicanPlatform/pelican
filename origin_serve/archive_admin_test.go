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

package origin_serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/web_ui"
)

const archiveAdminAPI = "/api/v1.0/origin_ui" + origin_archive.AdminPath

// archiveAdminRoutes is every route of the archive's administrative API.
func archiveAdminRoutes() []adminRoute {
	return []adminRoute{
		{http.MethodGet, archiveAdminAPI + "/usage"},
		{http.MethodGet, archiveAdminAPI + "/requests"},
		{http.MethodGet, archiveAdminAPI + "/requests/some-id"},
		{http.MethodGet, archiveAdminAPI + "/requests/some-id/events"},
		{http.MethodPost, archiveAdminAPI + "/requests/some-id/cancel"},
		{http.MethodPost, archiveAdminAPI + "/requests/some-id/release"},
		{http.MethodDelete, archiveAdminAPI + "/requests/some-id"},
	}
}

// localToken mints the admin token the way the CLI does
// (fetchOrGenerateWebAPIAdminToken in cmd): from the origin's own issuer,
// for any audience, with the web UI access scope.
func localToken(t *testing.T, subject string) string {
	t.Helper()
	tc := token.NewWLCGToken()
	tc.Lifetime = time.Minute
	tc.Issuer = config.GetLocalIssuerUrl()
	tc.Subject = subject
	tc.AddAudienceAny()
	tc.AddScopes(token_scopes.WebUi_Access)
	tkn, err := tc.CreateToken()
	require.NoError(t, err)
	return tkn
}

func TestArchiveAdminAPIIsForAdministrators(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})

	setStringParamForTest(t, param.Server_ExternalWebUrl, "https://test-origin.example:8444")
	setStringParamForTest(t, param.IssuerKeysDirectory, t.TempDir())
	prevAdmins := param.Server_UIAdminUsers.GetStringSlice()
	require.NoError(t, param.Server_UIAdminUsers.Set([]string{"archive-admin"}))
	t.Cleanup(func() { _ = param.Server_UIAdminUsers.Set(prevAdmins) })
	// With no server database, a token's subject alone names its user.
	prevDB := database.ServerDatabase
	database.ServerDatabase = nil
	t.Cleanup(func() { database.ServerDatabase = prevDB })

	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterArchiveAdminAPI(r.Group("/api/v1.0/origin_ui"), func() *origin_archive.Service { return f.svc }, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	regular := localToken(t, "regular-user")
	for _, rt := range archiveAdminRoutes() {
		assert.Equal(t, http.StatusUnauthorized, doAdminRequest(t, srv.URL, rt), "anonymous %s %s", rt.method, rt.path)
		assert.Equal(t, http.StatusForbidden, doAdminRequestWithToken(t, srv.URL, rt, regular), "non-admin %s %s", rt.method, rt.path)
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+archiveAdminAPI+"/usage", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+localToken(t, "archive-admin"))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var usage archive.AdminUsageResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&usage))
	require.Len(t, usage.Exports, 1)
	assert.Equal(t, "/archive", usage.Exports[0].Path)
}

func TestArchiveUserAPIIsForSignedInUsers(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})

	setStringParamForTest(t, param.Server_ExternalWebUrl, "https://test-origin.example:8444")
	setStringParamForTest(t, param.IssuerKeysDirectory, t.TempDir())
	prevDB := database.ServerDatabase
	database.ServerDatabase = nil
	t.Cleanup(func() { database.ServerDatabase = prevDB })

	gin.SetMode(gin.TestMode)
	r := gin.New()
	var signedIn []string
	RegisterArchiveUserAPI(r.Group("/api/v1.0/origin_ui"), func() *origin_archive.Service { return f.svc },
		func(c *gin.Context) (origin_archive.Signin, error) {
			user, _, _, err := web_ui.GetUserGroups(c)
			signedIn = append(signedIn, user)
			return origin_archive.Signin{Grants: stageEverything{}}, err
		}, web_ui.AuthHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	usage := adminRoute{http.MethodGet, "/api/v1.0/origin_ui" + origin_archive.UserPath + "/usage"}
	assert.Equal(t, http.StatusUnauthorized, doAdminRequest(t, srv.URL, usage), "anonymous")
	assert.Empty(t, signedIn, "no one is asked about before the login is checked")
	assert.Equal(t, http.StatusUnauthorized, doAdminRequestWithToken(t, srv.URL, usage, localToken(t, "regular-user")),
		"a token the web UI would take as a sign-in is not taken here")
	assert.Empty(t, signedIn)

	req, err := http.NewRequest(usage.method, srv.URL+usage.path, nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "login", Value: loginCookie(t, "regular-user", "regular-user-id")})
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the web UI's sign-in")
	assert.Equal(t, []string{"regular-user"}, signedIn, "the signin is asked about the web UI's user")
}

// loginCookie is the value of the web UI's login cookie for a user, as the
// web UI sets it when the user signs in.
func loginCookie(t *testing.T, username, userID string) string {
	t.Helper()
	tc := token.NewWLCGToken()
	tc.Lifetime = time.Minute
	tc.Issuer = config.GetLocalIssuerUrl()
	tc.AddAudiences(config.GetLocalIssuerUrl())
	tc.Subject = username
	tc.AddScopes(token_scopes.WebUi_Access)
	tc.Claims = map[string]string{"user_id": userID}
	tkn, err := tc.CreateToken()
	require.NoError(t, err)
	return tkn
}

// stageEverything grants storage.stage everywhere.
type stageEverything struct{}

func (stageEverything) Stages(string) bool       { return true }
func (stageEverything) StagesWithin(string) bool { return true }

func TestArchiveAdminAPIAbsentWithoutArchives(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterArchiveAdminAPI(r.Group("/api/v1.0/origin_ui"), nil, func(c *gin.Context) { c.Next() })
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, archiveAdminAPI+"/usage", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)
}
