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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tg123/go-htpasswd"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/pelicanplatform/pelican/api_token"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (
	tempPasswdFile *os.File
	router         *gin.Engine
)

func setupTestAuthDB(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := path.Join(tmpDir, "authdb")
	_, err := os.OpenFile(dbPath, os.O_CREATE|os.O_WRONLY, 0600)
	require.NoError(t, err)
	passFile, err := htpasswd.New(dbPath, []htpasswd.PasswdParser{htpasswd.AcceptBcrypt}, nil)
	require.NoError(t, err)

	authDB.Store(passFile)
}

func cleanupAuthDB() {
	authDB.Store(nil)
}

func setupWebUIEnv(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx, cancel := context.WithCancel(context.Background())
	egrp, ctx := errgroup.WithContext(ctx)
	defer func() {
		if err := egrp.Wait(); err != nil {
			t.Fatal("Failure when shutting down service:", err)
		}
	}()
	defer cancel()

	testCfgDir := t.TempDir()
	server_utils.ResetTestState()
	require.NoError(t, param.ConfigBase.Set(testCfgDir))

	//set a temporary password file:
	tempFile, err := os.CreateTemp("", "web-ui-passwd")
	if err != nil {
		t.Fatal("Failed to setup web-ui-passwd file:", err)
	}
	t.Cleanup(func() {
		os.Remove(tempFile.Name())
	})
	tempPasswdFile = tempFile
	//Override viper default for testing
	require.NoError(t, param.Server_UIPasswordFile.Set(tempPasswdFile.Name()))

	//Make a testing issuer.jwk file to get a cookie
	tempJWKDir, err := os.MkdirTemp("", "tempDir")
	if err != nil {
		t.Fatal("Error making temp jwk dir:", err)
	}
	t.Cleanup(func() {
		os.RemoveAll(tempJWKDir)
	})

	//Override viper default for testing
	require.NoError(t, param.IssuerKeysDirectory.Set(filepath.Join(tempJWKDir, "issuer-keys")))

	// Ensure we load up the default configs.
	dirname, err := os.MkdirTemp("", "tmpDir")
	if err != nil {
		t.Fatal("Error making temp config dir:", err)
	}
	require.NoError(t, param.ConfigBase.Set(dirname))
	require.NoError(t, param.Server_UILoginRateLimit.Set(100))

	test_utils.MockFederationRoot(t, nil, nil)
	if err := config.InitServer(ctx, server_structs.OriginType); err != nil {
		t.Fatal("Failed to initialize server config:", err)
	}

	//Get keys
	_, err = config.GetIssuerPublicJWKS()
	if err != nil {
		t.Fatal("Error issuing jwks:", err)
	}
	router = gin.Default()

	//Configure Web API
	err = ConfigureServerWebAPI(ctx, router, egrp)
	if err != nil {
		t.Fatal("Error configuring web UI:", err)
	}
}

func TestHandleWebUIAuth(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	route.GET("/view/*requestPath", handleWebUIAuth, func(ctx *gin.Context) { ctx.Status(200) })

	t.Run("redirect-to-init-without-db", func(t *testing.T) {
		cleanupAuthDB()
		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/test.html", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, "/view/initialization/code/", r.Result().Header.Get("Location"))
	})

	t.Run("init-page-no-redirct-without-db", func(t *testing.T) {
		cleanupAuthDB()
		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/initialization/code/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusOK, r.Result().StatusCode)

		r = httptest.NewRecorder()
		req, err = http.NewRequest("GET", "/view/initialization/password/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusOK, r.Result().StatusCode)
	})

	t.Run("no-redirect-without-db-on-init-page", func(t *testing.T) {
		cleanupAuthDB()
		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/initialization/code/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusOK, r.Result().StatusCode)
	})

	t.Run("no-redirect-to-login-with-db-initialized", func(t *testing.T) {
		// We let the frontend to handle unauthorized user (if the password is initialized)
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)

		r := httptest.NewRecorder()
		// This route is not in ui.go/adminAccessPages, so we will pass the admin check and return 200
		req, err := http.NewRequest("GET", "/view/test.html", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusOK, r.Result().StatusCode)

		r = httptest.NewRecorder()
		// This route is not in ui.go/adminAccessPages, so we will pass the admin check and return 200
		req, err = http.NewRequest("GET", "/view/registry/origin", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		r = httptest.NewRecorder()
		// /view/origin/ is intentionally NOT admin-walled at the
		// middleware layer: the page itself dispatches AdminHome
		// vs. NonAdminHome based on /whoami's role claim, so the
		// gate would lock non-admins out of the home view they're
		// designed to see. /view/cache/ stays admin-walled.
		req, err = http.NewRequest("GET", "/view/cache", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusFound, r.Result().StatusCode)
	})

	t.Run("403-for-logged-in-non-admin-user", func(t *testing.T) {
		server_utils.ResetTestState()
		// We let the frontend to handle unauthorized user (if the password is initialized)
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)

		tmpDir := t.TempDir()
		issuerDirectory := filepath.Join(tmpDir, "issuer-keys")
		require.NoError(t, param.IssuerKeysDirectory.Set(issuerDirectory))
		require.NoError(t, param.Server_ExternalWebUrl.Set("https://example.com"))

		_, err := config.GetIssuerPrivateJWK()
		require.NoError(t, err)

		tk := token.NewWLCGToken()
		tk.Issuer = "https://example.com"
		tk.Subject = "regular-user"
		tk.Lifetime = 5 * time.Minute
		tk.AddAudiences("https://example.com")
		tk.AddScopes(token_scopes.WebUi_Access)
		tok, err := tk.CreateToken()
		require.NoError(t, err)

		r := httptest.NewRecorder()
		// This route is not in ui.go/adminAccessPages
		req, err := http.NewRequest("GET", "/view/test.html", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusOK, r.Result().StatusCode)

		r = httptest.NewRecorder()
		// This route is not in ui.go/adminAccessPages
		req, err = http.NewRequest("GET", "/view/registry/", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusOK, r.Result().StatusCode)

		r = httptest.NewRecorder()
		// /view/cache/ remains admin-walled at the middleware layer
		// (its page has no NonAdmin variant). Non-admins still get
		// redirected to /view/403/ here. Origin is no longer
		// admin-walled at the middleware level — its page handles
		// non-admin visitors via NonAdminHome — so we exercise cache
		// instead.
		req, err = http.NewRequest("GET", "/view/cache", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusFound, r.Result().StatusCode)

		r = httptest.NewRecorder()
		req, err = http.NewRequest("GET", "/view/cache/", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusFound, r.Result().StatusCode)

		r = httptest.NewRecorder()
		req, err = http.NewRequest("GET", "/view/config/", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusFound, r.Result().StatusCode)
	})

	t.Run("init-page-redirect-to-root-with-db-initialized", func(t *testing.T) {
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)

		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/initialization/code/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, "/view/", r.Result().Header.Get("Location"))

		r = httptest.NewRecorder()
		req, err = http.NewRequest("GET", "/view/initialization/password/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, "/view/", r.Result().Header.Get("Location"))
	})

	t.Run("skip-check-on-non-html-file", func(t *testing.T) {
		cleanupAuthDB()
		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/test.js", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, 200, r.Result().StatusCode)
		assert.Equal(t, "", r.Result().Header.Get("Location"))
	})

	t.Run("pass-check-on-director", func(t *testing.T) {
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)

		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/director/index.html", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, 200, r.Result().StatusCode)
		assert.Equal(t, "", r.Result().Header.Get("Location"))
	})

	t.Run("pass-check-on-registry", func(t *testing.T) {
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)

		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/registry/index.html", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, 200, r.Result().StatusCode)
		assert.Equal(t, "", r.Result().Header.Get("Location"))
	})
}

func TestShouldSkipActivationFlow(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	t.Run("false-without-db-or-admins", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		assert.False(t, shouldSkipActivationFlow())
	})

	t.Run("true-with-authdb-set", func(t *testing.T) {
		setupTestAuthDB(t)
		t.Cleanup(server_utils.ResetTestState)
		assert.True(t, shouldSkipActivationFlow())
	})

	t.Run("true-with-admin-users-configured", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin@example.com"}))
		assert.True(t, shouldSkipActivationFlow())
	})

	t.Run("true-with-admin-groups-configured", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		require.NoError(t, param.Server_AdminGroups.Set([]string{"admins"}))
		assert.True(t, shouldSkipActivationFlow())
	})

	t.Run("false-with-empty-admin-slices", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{}))
		require.NoError(t, param.Server_AdminGroups.Set([]string{}))
		assert.False(t, shouldSkipActivationFlow())
	})

	t.Run("latch-caches-result", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		// First call should return false (no admins, no authDB).
		assert.False(t, hasConfiguredAdmins())
		// Setting admins after the latch fires must not change the result.
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin@example.com"}))
		assert.False(t, hasConfiguredAdmins(), "latch should have cached the initial false result")
	})
}

func TestHandleWebUIAuthWithConfiguredAdmins(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	route.GET("/view/*requestPath", handleWebUIAuth, func(ctx *gin.Context) { ctx.Status(200) })

	t.Run("no-redirect-to-init-when-admins-configured", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin@example.com"}))

		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/test.html", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, http.StatusOK, r.Result().StatusCode)
		assert.Empty(t, r.Result().Header.Get("Location"))
	})

	t.Run("init-page-redirects-to-root-when-admins-configured", func(t *testing.T) {
		cleanupAuthDB()
		t.Cleanup(server_utils.ResetTestState)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin@example.com"}))

		r := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/view/initialization/code/", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)

		assert.Equal(t, "/view/", r.Result().Header.Get("Location"))
	})
}

func TestMapPrometheusPath(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	t.Run("aggregate-frontend-path", func(t *testing.T) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest("GET", "/view/_next/static/123.js", nil)
		c.Request = req

		get := mapPrometheusPath(c)
		assert.Equal(t, "/view/_next/:resource", get)
	})

	t.Run("aggregate-healthtest-path", func(t *testing.T) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest("GET", "/api/v1.0/director/healthTest/pelican/self-test-monitoring-123-456.txt", nil)
		c.Request = req

		get := mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/healthTest/:testfile", get)
	})

	t.Run("aggregate-two-level-origin-redirect-path", func(t *testing.T) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar/barz", nil)
		c.Request = req

		get := mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/object/foo/bar/:path", get)

		c, _ = gin.CreateTestContext(httptest.NewRecorder())
		req = httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar.txt", nil)
		c.Request = req

		get = mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/object/foo/bar.txt", get)

		c, _ = gin.CreateTestContext(httptest.NewRecorder())
		req = httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar/level3/level4/file.txt", nil)
		c.Request = req

		get = mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/object/foo/bar/:path", get)
	})

	t.Run("aggregate-two-level-object-redirect-path", func(t *testing.T) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest("GET", "/api/v1.0/director/origin/foo/bar/barz", nil)
		c.Request = req

		get := mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/origin/foo/bar/:path", get)

		c, _ = gin.CreateTestContext(httptest.NewRecorder())
		req = httptest.NewRequest("GET", "/api/v1.0/director/origin/foo/bar.txt", nil)
		c.Request = req

		get = mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/origin/foo/bar.txt", get)

		c, _ = gin.CreateTestContext(httptest.NewRecorder())
		req = httptest.NewRequest("GET", "/api/v1.0/director/origin/foo/bar/level3/level4/file.txt", nil)
		c.Request = req

		get = mapPrometheusPath(c)
		assert.Equal(t, "/api/v1.0/director/origin/foo/bar/:path", get)
	})
}

func TestRejectInvalidPathMiddleware(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	t.Run("non-utf8-path-is-rejected", func(t *testing.T) {
		// Simulate the overlong UTF-8 encoding attack seen in the Director panic.
		// The raw path /api/v1.0/director/object/\xc0.\xc0./\xc0.\xc0./file would
		// trigger a Prometheus panic when used as a label value, so the request
		// is rejected with 400 Bad Request rather than sanitized and passed on.
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar/file.txt", nil)
		req.URL.Path = "/api/v1.0/director/object/\xc0.\xc0./\xc0.\xc0./file"
		c.Request = req

		rejectInvalidPathMiddleware(c)

		assert.True(t, c.IsAborted(), "request must be aborted")
		assert.Equal(t, http.StatusBadRequest, w.Code, "request must be rejected with 400 Bad Request")
	})

	t.Run("non-utf8-raw-path-is-rejected", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar/file.txt", nil)
		req.URL.Path = "/api/v1.0/director/object/\xc0.\xc0./file"
		req.URL.RawPath = "/api/v1.0/director/object/\xc0.\xc0./file"
		c.Request = req

		rejectInvalidPathMiddleware(c)

		assert.True(t, c.IsAborted(), "request must be aborted")
		assert.Equal(t, http.StatusBadRequest, w.Code, "request must be rejected with 400 Bad Request")
	})

	t.Run("valid-utf8-path-passes-through-unchanged", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest("GET", "/api/v1.0/director/object/foo/bar.txt", nil)
		c.Request = req

		rejectInvalidPathMiddleware(c)

		assert.False(t, c.IsAborted(), "valid request must not be aborted")
		assert.Equal(t, "/api/v1.0/director/object/foo/bar.txt", c.Request.URL.Path)
	})
}

func TestServerHostRestart(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	route.POST("/api/v1.0/restart", AuthHandler, AdminAuthHandler, hotRestartServer)
	require.NoError(t, param.IssuerKey.Set(filepath.Join(t.TempDir(), "issuer.jwk")))
	// AuthHandler now requires the cookie's issuer/audience to match
	// Server.ExternalWebUrl. Tokens minted below use https://example.com,
	// so pin the param to match.
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://example.com"))

	t.Run("unauthorized-no-token", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest("POST", "/api/v1.0/restart", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusUnauthorized, r.Result().StatusCode)
	})

	t.Run("forbidden-non-admin-user", func(t *testing.T) {
		// Create token for regular user
		tk := token.NewWLCGToken()
		tk.Issuer = "https://example.com"
		tk.Subject = "regular-user"
		tk.Lifetime = 5 * time.Minute
		tk.AddAudiences("https://example.com")
		tk.AddScopes(token_scopes.WebUi_Access)
		tk.Claims = map[string]string{
			"user_id": "regular-user",
		}
		tok, err := tk.CreateToken()
		require.NoError(t, err)

		r := httptest.NewRecorder()
		req, err := http.NewRequest("POST", "/api/v1.0/restart", nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: tok})
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusForbidden, r.Result().StatusCode)
	})

	t.Run("success-admin-user", func(t *testing.T) {
		// Create a buffered channel for restart flag
		config.RestartFlag = make(chan any, 1)
		// Create token for admin user
		tk := token.NewWLCGToken()
		tk.Issuer = "https://example.com"
		tk.Subject = "admin-user"
		tk.Lifetime = 5 * time.Minute
		tk.AddAudiences("https://example.com")
		tk.AddScopes(token_scopes.WebUi_Access)
		tok, err := tk.CreateToken()
		require.NoError(t, err)

		r := httptest.NewRecorder()
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin1", "admin2"}))
		c := gin.CreateTestContextOnly(r, route)
		c.Set("User", "admin1")
		req := httptest.NewRequest(http.MethodPost, "/api/v1.0/restart", nil)
		c.Request = req
		require.NoError(t, err)
		c.Request.AddCookie(&http.Cookie{Name: "login", Value: tok})

		// Create a done channel to signal when the handler completes
		done := make(chan struct{})
		// Start another goroutine to handle the restart flag
		// Handler goroutine: Sends data to channel config.RestartFlag
		// Main test goroutine: Receives data from channel config.RestartFlag
		// This prevents deadlock because both the sender and receiver are
		// running concurrently instead of sequentially
		go func() {
			defer close(done)
			// Call the handler directly with the context
			hotRestartServer(c)
		}()

		// Wait for either the handler to complete or context to timeout
		select {
		case <-done:
			// Handler completed (the done channel is closed)
		case <-c.Done():
			t.Fatal("Handler timed out")
			return
		}

		// Check response status and body
		assert.Equal(t, http.StatusOK, r.Result().StatusCode)
		var resp server_structs.SimpleApiResp
		err = json.NewDecoder(r.Body).Decode(&resp)
		require.NoError(t, err)
		assert.Equal(t, server_structs.RespOK, resp.Status)
		assert.Equal(t, "Server hot restart initiated", resp.Msg)

		// Verify that the restart flag was sent
		select {
		case flag := <-config.RestartFlag:
			assert.Equal(t, true, flag)
		case <-c.Done():
			t.Fatal("Context timeout while waiting for restart flag")
		case <-time.After(time.Second):
			t.Fatal("Timeout waiting for restart flag")
		}
	})
}

// ensureTestUserRow upserts an active User row whose ID matches the
// supplied user_id. AuthHandler now revalidates the user record on
// every cookie read (soft-delete / inactive-status revocation), so a
// test cookie pointing at a user_id that isn't backed by a real row
// would 401 with "Your account has been deactivated". Tests must
// call this AFTER their DB setup is finalized (the cookie-mint
// helpers below fire BEFORE the test installs its mock DB, so they
// can't auto-insert reliably).
//
// We also pre-stamp the active AUP version onto the row so the
// RequireAUPCompliance middleware doesn't 403 the test's first
// admin-walled request. The default-AUP fallback kicks in for any
// fresh test DB; without this, every group/user/scopes test would
// have to thread an extra "accept AUP" round-trip just to exercise
// the flow it actually cares about.
func ensureTestUserRow(t *testing.T, userID string) {
	t.Helper()
	if userID == "" || database.ServerDatabase == nil {
		return
	}
	_, aupVersion, _ := CurrentAUPVersion()
	err := database.ServerDatabase.Clauses(clause.OnConflict{DoNothing: true}).Create(&database.User{
		ID:       userID,
		Username: userID,

		Status:     database.UserStatusActive,
		AUPVersion: aupVersion,
	}).Error
	require.NoError(t, err)
}

// Create an authentication token for testing purpose. This token can pass AuthHandler and AdminAuthHandler,
// allowing tests to proceed without authentication constraints
func generateTestAdminUserToken(t *testing.T) string {
	// Create token for admin user in test
	tk := token.NewWLCGToken()
	issuer := param.Server_ExternalWebUrl.GetString()
	require.NotEmpty(t, issuer, "Server ExternalWebUrl must be set for tests")
	tk.Issuer = issuer
	tk.Subject = "admin-user"
	tk.Lifetime = 5 * time.Minute
	tk.AddAudiences(param.Server_ExternalWebUrl.GetString())
	tk.AddScopes(token_scopes.WebUi_Access)
	// Add OIDC claims required by GetUserGroups
	tk.Claims = map[string]string{
		"user_id": "admin-user",
	}
	tok, err := tk.CreateToken()
	if err != nil {
		t.Fatal("Failed to create test admin user token:", err)
	}
	return tok
}

func generateToken(t *testing.T, scopes []token_scopes.TokenScope, subject string) string {
	tk := token.NewWLCGToken()
	issuer := param.Server_ExternalWebUrl.GetString()
	require.NotEmpty(t, issuer, "Server ExternalWebUrl must be set for tests")
	tk.Issuer = issuer
	tk.Subject = subject
	tk.Lifetime = 5 * time.Minute
	tk.AddAudiences(param.Server_ExternalWebUrl.GetString())
	tk.AddScopes(scopes...)
	// Add OIDC claims required by GetUserGroups
	tk.Claims = map[string]string{
		"user_id": subject,
	}
	tok, err := tk.CreateToken()
	if err != nil {
		t.Fatal("Failed to create test token:", err)
	}
	return tok
}

func TestApiToken(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	route := gin.New()
	routeGroup := route.Group("/api/v1.0")
	err := registerCommonEndpoints(routeGroup)
	require.NoError(t, err)
	route.GET("/privilegedRoute", func(ctx *gin.Context) {
		authOption := token.AuthOption{
			Sources: []token.TokenSource{token.Header},
			Issuers: []token.TokenIssuer{token.APITokenIssuer},
			Scopes:  []token_scopes.TokenScope{token_scopes.Monitoring_Scrape},
		}

		status, ok, err := token.Verify(ctx, authOption)
		if err != nil {
			ctx.JSON(status, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    err.Error(),
			})
			return
		} else if !ok {
			ctx.JSON(status, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Unable to verify token with the current authorization options",
			})
			return
		}
	})

	// A route that requires monitoring.query on an API key.
	route.GET("/monitoringRoute", func(ctx *gin.Context) {
		authOption := token.AuthOption{
			Sources: []token.TokenSource{token.Header},
			Issuers: []token.TokenIssuer{token.APITokenIssuer},
			Scopes:  []token_scopes.TokenScope{token_scopes.Monitoring_Query},
		}
		status, ok, err := token.Verify(ctx, authOption)
		if !ok {
			msg := "Unable to verify token with the current authorization options"
			if err != nil {
				msg = err.Error()
			}
			ctx.JSON(status, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    msg,
			})
		}
	})

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	dirName := t.TempDir()
	require.NoError(t, param.ConfigBase.Set(dirName))
	require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin-user"}))
	test_utils.MockFederationRoot(t, nil, nil)
	err = config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)

	// Create a token to pass auth middlewares
	cookieValue := generateTestAdminUserToken(t)

	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	database.ServerDatabase = mockDB
	require.NoError(t, err, "Error setting up mock origin DB")

	// api_keys comes from the migrations now, like every other table.
	migrateTestDB(t)
	// AuthHandler now revalidates the user record on every cookie
	// read; the synthetic admin cookie above points at user_id
	// "admin-user", so we need a matching active row in the DB.
	ensureTestUserRow(t, "admin-user")

	testCases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "create-and-delete-token",
			run: func(t *testing.T) {
				// Create a token
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				createTokenReq := CreateApiTokenReq{
					Name:       "test-token",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Scrape.String()},
				}
				createTokenBody, err := json.Marshal(createTokenReq)
				assert.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))

				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				require.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

				// Parse the response to retrieve the token
				var createTokenResp map[string]string
				err = json.NewDecoder(recorder.Body).Decode(&createTokenResp)
				assert.NoError(t, err)
				tokenStr := createTokenResp["token"]
				assert.NotEmpty(t, tokenStr)

				// Delete the token using its ID (the part before the dot)
				tokenID := strings.Split(tokenStr, ".")[0]
				endpoint := fmt.Sprintf("/api/v1.0/tokens/%s", tokenID)
				req, err = http.NewRequest("DELETE", endpoint, nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				recorder = httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on DELETE, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			name: "unauthorized-create",
			run: func(t *testing.T) {
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusUnauthorized, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			name: "unauthorized-delete",
			run: func(t *testing.T) {
				req, err := http.NewRequest("DELETE", "/api/v1.0/tokens/123", nil)
				assert.NoError(t, err)
				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusUnauthorized, recorder.Code, fmt.Sprintf("unexpected status %d on DELETE, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			name: "unauthorized-privileged-route",
			run: func(t *testing.T) {
				req, err := http.NewRequest("GET", "/privilegedRoute", nil)
				assert.NoError(t, err)
				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusForbidden, recorder.Code, fmt.Sprintf("unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			name: "authorized-privileged-route",
			run: func(t *testing.T) {
				// First, create a token to use for authorization
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				createTokenReq := CreateApiTokenReq{
					Name:       "test-token",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Scrape.String()},
				}
				createTokenBody, err := json.Marshal(createTokenReq)
				assert.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))

				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				require.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

				var createTokenResp map[string]string
				err = json.NewDecoder(recorder.Body).Decode(&createTokenResp)
				assert.NoError(t, err)
				token := createTokenResp["token"]
				assert.NotEmpty(t, token)

				// Use the valid token to access the privileged route
				req, err = http.NewRequest("GET", "/privilegedRoute", nil)
				assert.NoError(t, err)
				req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
				recorder = httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			name: "correct-id-wrong-secret",
			run: func(t *testing.T) {
				// Create a token
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				createTokenReq := CreateApiTokenReq{
					Name:       "test-token",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Scrape.String()},
				}
				createTokenBody, err := json.Marshal(createTokenReq)
				assert.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))

				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

				var createTokenResp map[string]string
				err = json.NewDecoder(recorder.Body).Decode(&createTokenResp)
				assert.NoError(t, err)
				token := createTokenResp["token"]
				assert.NotEmpty(t, token)

				// Use a valid token ID but an incorrect secret to access the privileged route
				tokenID := strings.Split(token, ".")[0]
				incorrectSecret := "a25956257878eb0bf6ef69ef7a34812fdf03b0c191b8ac66258fd06b3c902e02"
				incorrectToken := fmt.Sprintf("%s.%s", tokenID, incorrectSecret)

				req, err = http.NewRequest("GET", "/privilegedRoute", nil)
				assert.NoError(t, err)
				req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", incorrectToken))
				recorder = httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusForbidden, recorder.Code, fmt.Sprintf("unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String()))
				assert.Contains(t, recorder.Body.String(), "Invalid API token")
			},
		},
		{
			name: "list-tokens",
			run: func(t *testing.T) {
				// we need to create a token first
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				createTokenReq := CreateApiTokenReq{
					Name:       "test-token",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Scrape.String()},
				}
				createTokenBody, err := json.Marshal(createTokenReq)
				assert.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))

				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

				var createTokenResp map[string]string
				err = json.NewDecoder(recorder.Body).Decode(&createTokenResp)
				assert.NoError(t, err)
				token := createTokenResp["token"]
				tokenID := strings.Split(token, ".")[0]
				assert.NotEmpty(t, token)

				// list tokens
				req, err = http.NewRequest("GET", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})

				recorder = httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, fmt.Sprintf("unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String()))

				var listTokensResp []server_structs.ApiKeyResponse
				err = json.NewDecoder(recorder.Body).Decode(&listTokensResp)
				assert.NoError(t, err)
				assert.NotEmpty(t, listTokensResp)

				for _, apiKey := range listTokensResp {
					if apiKey.ID == tokenID {
						assert.Equal(t, "test-token", apiKey.Name)
						assert.Equal(t, "admin-user", apiKey.CreatedBy)
						assert.Equal(t, time.Time{}, apiKey.ExpiresAt)
						assert.Equal(t, []string([]string{"monitoring.scrape"}), apiKey.Scopes)
						return
					}
				}
			},
		},
		{
			name: "list-tokens-unauthorized",
			run: func(t *testing.T) {
				req, err := http.NewRequest("GET", "/api/v1.0/tokens", nil)
				assert.NoError(t, err)

				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusUnauthorized, recorder.Code, fmt.Sprintf("unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String()))
			},
		},
		{
			// An administrator can mint a monitoring.query key and use it.
			name: "admin-mints-and-uses-monitoring-query-key",
			run: func(t *testing.T) {
				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				require.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})
				createTokenBody, err := json.Marshal(CreateApiTokenReq{
					Name:       "grafana",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Query.String()},
				})
				require.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))
				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				require.Equal(t, http.StatusOK, recorder.Code, "unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String())
				var createTokenResp map[string]string
				require.NoError(t, json.NewDecoder(recorder.Body).Decode(&createTokenResp))
				apiKey := createTokenResp["token"]
				require.NotEmpty(t, apiKey)

				req, err = http.NewRequest("GET", "/monitoringRoute", nil)
				require.NoError(t, err)
				req.Header.Add("Authorization", "Bearer "+apiKey)
				recorder = httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusOK, recorder.Code, "unexpected status %d on GET, body: %s", recorder.Code, recorder.Body.String())
			},
		},
		{
			// A refused create is a 403 with an error body, not a 200.
			// An administrator is never refused, so make the creator look
			// like they have no scopes at all.
			name: "refused-scope-is-a-403-not-a-200",
			run: func(t *testing.T) {
				prevHook := api_token.EffectiveScopesForUser
				api_token.EffectiveScopesForUser = func(string) []token_scopes.TokenScope { return nil }
				t.Cleanup(func() { api_token.EffectiveScopesForUser = prevHook })

				req, err := http.NewRequest("POST", "/api/v1.0/tokens", nil)
				require.NoError(t, err)
				req.AddCookie(&http.Cookie{Name: "login", Value: cookieValue})
				createTokenBody, err := json.Marshal(CreateApiTokenReq{
					Name:       "refused",
					Expiration: "never",
					Scopes:     []string{token_scopes.Monitoring_Query.String()},
				})
				require.NoError(t, err)
				req.Body = io.NopCloser(bytes.NewReader(createTokenBody))
				recorder := httptest.NewRecorder()
				route.ServeHTTP(recorder, req)
				assert.Equal(t, http.StatusForbidden, recorder.Code, "unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String())
				var resp server_structs.SimpleApiResp
				require.NoError(t, json.NewDecoder(recorder.Body).Decode(&resp))
				assert.Equal(t, server_structs.RespFailed, resp.Status)
				assert.Contains(t, resp.Msg, token_scopes.Monitoring_Query.String())
			},
		},
	}

	// Run all the test cases
	for _, tc := range testCases {
		t.Run(tc.name, tc.run)
	}
}

func TestGroupManagementAPI(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	routeGroup := route.Group("/api/v1.0")
	err := registerCommonEndpoints(routeGroup)
	require.NoError(t, err)
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	dirName := t.TempDir()
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()
	require.NoError(t, param.ConfigBase.Set(dirName))
	require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin-user"}))

	test_utils.MockFederationRoot(t, nil, nil)
	err = config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)
	// set up database
	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	require.NoError(t, err, "Error setting up mock origin DB")

	migrateTestDB(t)
	// AuthHandler revalidates the user record on every cookie read;
	// the tests below mint cookies for the owner-user / other-user /
	// admin-user subjects, so the matching User rows have to exist
	// before AuthHandler runs.
	ensureTestUserRow(t, "admin-user")
	ensureTestUserRow(t, "owner-user")
	ensureTestUserRow(t, "other-user")

	t.Run("test-group-lifecycle", func(t *testing.T) {
		// 1. Create a group as 'owner-user'
		groupName := "test-group-lifecycle"
		createGroupReq := map[string]string{"name": groupName, "description": "test group"}
		body, err := json.Marshal(createGroupReq)
		require.NoError(t, err)

		req, err := http.NewRequest("POST", "/api/v1.0/groups", bytes.NewReader(body))
		require.NoError(t, err)

		ownerToken := generateTestAdminUserToken(t)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})
		req.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		// Decode just the id — Group has fields the loose map[string]string
		// can't accept (members slice, time fields, the bool HasPassword
		// on nested users). The other fields aren't relevant to this
		// test, so a typed extractor is safer than relaxing the map type.
		var createGroupResp struct {
			ID string `json:"id"`
		}
		err = json.NewDecoder(recorder.Body).Decode(&createGroupResp)
		require.NoError(t, err)
		groupID := createGroupResp.ID
		require.NotEmpty(t, groupID)

		// 2. Add a member to the group as 'owner-user'
		createUserReq := map[string]string{"username": "new-member", "sub": "new-member-sub", "issuer": "https://test-issuer.org"}
		body, err = json.Marshal(createUserReq)
		require.NoError(t, err)

		// Pre-create the user before adding them to the group
		req, err = http.NewRequest("POST", "/api/v1.0/users", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})
		req.Header.Set("Content-Type", "application/json")
		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code)

		// Decode just the id — the User struct serializes the bool
		// HasPassword and time-typed fields that map[string]string can't
		// accept. The id is all this test needs.
		var createUserResp struct {
			ID string `json:"id"`
		}
		err = json.NewDecoder(recorder.Body).Decode(&createUserResp)
		require.NoError(t, err)
		userID := createUserResp.ID
		require.NotEmpty(t, userID)

		addMemberReq := map[string]string{"userId": userID}
		body, err = json.Marshal(addMemberReq)
		require.NoError(t, err)

		req, err = http.NewRequest("POST", "/api/v1.0/groups/"+groupID+"/members", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})
		req.Header.Set("Content-Type", "application/json")

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusNoContent, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		// 3. Try to add a member as a different user ('other-user') - should fail
		otherToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "other-user")

		// Re-marshal the addMemberReq to reuse it
		body, err = json.Marshal(addMemberReq)
		require.NoError(t, err)

		req, err = http.NewRequest("POST", "/api/v1.0/groups/"+groupID+"/members", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: otherToken})
		req.Header.Set("Content-Type", "application/json")

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusForbidden, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		// 4. Try to remove a member as 'other-user' - should fail
		req, err = http.NewRequest("DELETE", "/api/v1.0/groups/"+groupID+"/members/"+userID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: otherToken})

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusForbidden, recorder.Code, fmt.Sprintf("unexpected status %d on DELETE, body: %s", recorder.Code, recorder.Body.String()))

		// 5. Remove the member from the group as 'owner-user'
		req, err = http.NewRequest("DELETE", "/api/v1.0/groups/"+groupID+"/members/"+userID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusNoContent, recorder.Code, fmt.Sprintf("unexpected status %d on DELETE, body: %s", recorder.Code, recorder.Body.String()))
	})

	t.Run("test-get-and-update-group", func(t *testing.T) {
		// Create a group
		groupName := "test-group-get-update"
		createGroupReq := map[string]string{"name": groupName, "description": "original description"}
		body, err := json.Marshal(createGroupReq)
		require.NoError(t, err)

		req, err := http.NewRequest("POST", "/api/v1.0/groups", bytes.NewReader(body))
		require.NoError(t, err)

		ownerToken := generateTestAdminUserToken(t)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})
		req.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		// Decode just the id — Group has fields the loose map[string]string
		// can't accept (members slice, time fields, the bool HasPassword
		// on nested users). The other fields aren't relevant to this
		// test, so a typed extractor is safer than relaxing the map type.
		var createGroupResp struct {
			ID string `json:"id"`
		}
		err = json.NewDecoder(recorder.Body).Decode(&createGroupResp)
		require.NoError(t, err)
		groupID := createGroupResp.ID
		require.NotEmpty(t, groupID)

		// Fetch the group via GET /groups/:id
		req, err = http.NewRequest("GET", "/api/v1.0/groups/"+groupID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusOK, recorder.Code)

		var fetchedGroup map[string]interface{}
		err = json.NewDecoder(recorder.Body).Decode(&fetchedGroup)
		require.NoError(t, err)
		require.Equal(t, groupName, fetchedGroup["name"])

		// Update the group via PATCH /groups/:id
		newName := "updated-group-name"
		newDescription := "updated description"
		updateReq := map[string]string{"name": newName, "description": newDescription}
		body, err = json.Marshal(updateReq)
		require.NoError(t, err)

		req, err = http.NewRequest("PATCH", "/api/v1.0/groups/"+groupID, bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})
		req.Header.Set("Content-Type", "application/json")

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusNoContent, recorder.Code, fmt.Sprintf("unexpected status %d on PATCH, body: %s", recorder.Code, recorder.Body.String()))

		// Verify the updates via GET
		req, err = http.NewRequest("GET", "/api/v1.0/groups/"+groupID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: ownerToken})

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusOK, recorder.Code)

		fetchedGroup = map[string]interface{}{}
		err = json.NewDecoder(recorder.Body).Decode(&fetchedGroup)
		require.NoError(t, err)
		require.Equal(t, newName, fetchedGroup["name"])
		require.Equal(t, newDescription, fetchedGroup["description"])
	})

	t.Run("any-authenticated-user-can-create-group-but-not-eligible", func(t *testing.T) {
		// The user-group design opens group creation to any
		// authenticated caller so users can mint groups for their
		// own collection ACLs and shares; the privileged twist is
		// the AuthTemplateEligible bit, which only an admin /
		// user-admin can set. We assert both halves: a non-admin
		// create succeeds and the resulting row is NOT eligible,
		// regardless of what the request asked for.
		groupName := "test-non-admin-group"
		createGroupReq := map[string]any{
			"name":                 groupName,
			"description":          "test group",
			"authTemplateEligible": true, // non-admin must NOT have this honored
		}
		body, err := json.Marshal(createGroupReq)
		require.NoError(t, err)

		req, err := http.NewRequest("POST", "/api/v1.0/groups", bytes.NewReader(body))
		require.NoError(t, err)

		regularUserToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "regular-user")
		ensureTestUserRow(t, "regular-user")
		req.AddCookie(&http.Cookie{Name: "login", Value: regularUserToken})
		req.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code,
			"non-admin create must succeed (body: %s)", recorder.Body.String())

		var nonAdminGroup struct {
			ID                   string `json:"id"`
			AuthTemplateEligible bool   `json:"authTemplateEligible"`
		}
		require.NoError(t, json.NewDecoder(recorder.Body).Decode(&nonAdminGroup))
		require.NotEmpty(t, nonAdminGroup.ID)
		assert.False(t, nonAdminGroup.AuthTemplateEligible,
			"non-admin must NOT be able to mint an authz-template-eligible group, even if the request body asked for one")

		// Admin can mint AND mark eligible. Use a different name so
		// it doesn't collide with the non-admin row above (group
		// names are unique).
		adminToken := generateTestAdminUserToken(t)
		adminGroupReq := map[string]any{
			"name":                 "test-admin-eligible-group",
			"description":          "test group",
			"authTemplateEligible": true,
		}
		body, err = json.Marshal(adminGroupReq)
		require.NoError(t, err)
		req, err = http.NewRequest("POST", "/api/v1.0/groups", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusCreated, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		var createGroupResp struct {
			ID                   string `json:"id"`
			AuthTemplateEligible bool   `json:"authTemplateEligible"`
		}
		err = json.NewDecoder(recorder.Body).Decode(&createGroupResp)
		require.NoError(t, err)
		groupID := createGroupResp.ID
		require.NotEmpty(t, groupID)
		assert.True(t, createGroupResp.AuthTemplateEligible,
			"admin-created group with authTemplateEligible:true must be eligible")

		// Verify the admin can manage the group members
		createUserReq := map[string]string{"username": "new-member2", "sub": "new-member-sub2", "issuer": "https://test-issuer.org"}
		body, err = json.Marshal(createUserReq)
		require.NoError(t, err)

		req, err = http.NewRequest("POST", "/api/v1.0/users", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")
		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code)

		// Decode just the id — the User struct serializes the bool
		// HasPassword and time-typed fields that map[string]string can't
		// accept. The id is all this test needs.
		var createUserResp struct {
			ID string `json:"id"`
		}
		err = json.NewDecoder(recorder.Body).Decode(&createUserResp)
		require.NoError(t, err)
		userID := createUserResp.ID
		require.NotEmpty(t, userID)

		addMemberReq := map[string]string{"userId": userID}
		body, err = json.Marshal(addMemberReq)
		require.NoError(t, err)

		req, err = http.NewRequest("POST", "/api/v1.0/groups/"+groupID+"/members", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")

		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusNoContent, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))
	})

	t.Run("test-delete-group-authz-and-acl-cleanup", func(t *testing.T) {
		// Create a group as an admin user (groups require admin auth)
		otherToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "not-creator")
		adminToken := generateTestAdminUserToken(t)
		// AuthHandler revalidates user existence on every cookie
		// read; the synthetic cookies above need backing rows.
		ensureTestUserRow(t, "not-creator")
		ensureTestUserRow(t, "admin-user")

		groupName := "test-delete-group"
		createGroupReq := map[string]string{"name": groupName, "description": "test group"}
		body, err := json.Marshal(createGroupReq)
		require.NoError(t, err)

		req, err := http.NewRequest("POST", "/api/v1.0/groups", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code, fmt.Sprintf("unexpected status %d on POST, body: %s", recorder.Code, recorder.Body.String()))

		// Decode just the id — Group has fields the loose map[string]string
		// can't accept (members slice, time fields, the bool HasPassword
		// on nested users). The other fields aren't relevant to this
		// test, so a typed extractor is safer than relaxing the map type.
		var createGroupResp struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(recorder.Body).Decode(&createGroupResp))
		groupID := createGroupResp.ID
		require.NotEmpty(t, groupID)

		// Create a collection ACL entry naming the group by its ID.
		col, err := database.CreateCollection(database.ServerDatabase, "col-for-group-delete", "desc", "owner-user", "/test", database.VisibilityPrivate)
		require.NoError(t, err)
		acl := database.CollectionACL{
			CollectionID: col.ID,
			SubjectType:  database.ACLSubjectGroup,
			SubjectID:    groupID,
			Role:         database.AclRoleRead,
			GrantedBy:    "owner-user",
		}
		require.NoError(t, database.ServerDatabase.Create(&acl).Error)

		countGroupACLs := func() int64 {
			var n int64
			require.NoError(t, database.ServerDatabase.Model(&database.CollectionACL{}).
				Where("subject_type = ? AND subject_id = ?", database.ACLSubjectGroup, groupID).
				Count(&n).Error)
			return n
		}
		require.EqualValues(t, 1, countGroupACLs())

		// Non-creator, non-admin cannot delete
		req, err = http.NewRequest("DELETE", "/api/v1.0/groups/"+groupID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: otherToken})
		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusForbidden, recorder.Code)

		// Admin can delete and should cleanup the ACL
		req, err = http.NewRequest("DELETE", "/api/v1.0/groups/"+groupID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusNoContent, recorder.Code)

		require.EqualValues(t, 0, countGroupACLs())
	})

	t.Run("test-delete-user-admin-and-acl-cleanup", func(t *testing.T) {
		adminToken := generateTestAdminUserToken(t)

		// Create a user via API
		username := "user-to-delete"
		createUserReq := map[string]string{"username": username, "sub": "sub-to-delete", "issuer": "https://test-issuer.org"}
		body, err := json.Marshal(createUserReq)
		require.NoError(t, err)

		req, err := http.NewRequest("POST", "/api/v1.0/users", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusCreated, recorder.Code)

		// Decode just the id — the User struct serializes the bool
		// HasPassword and time-typed fields that map[string]string can't
		// accept. The id is all this test needs.
		var createUserResp struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(recorder.Body).Decode(&createUserResp))
		userID := createUserResp.ID
		require.NotEmpty(t, userID)

		// Create a personal ACL entry for the user — keyed on their
		// User.ID, so deleting the account (or renaming it) leaves no
		// grant behind for whoever claims the username next.
		col, err := database.CreateCollection(database.ServerDatabase, "col-for-user-delete", "desc", "owner-user2", "/test2", database.VisibilityPrivate)
		require.NoError(t, err)
		acl := database.CollectionACL{
			CollectionID: col.ID,
			SubjectType:  database.ACLSubjectUser,
			SubjectID:    userID,
			Role:         database.AclRoleRead,
			GrantedBy:    "owner-user2",
		}
		require.NoError(t, database.ServerDatabase.Create(&acl).Error)

		countUserACLs := func() int64 {
			var n int64
			require.NoError(t, database.ServerDatabase.Model(&database.CollectionACL{}).
				Where("subject_type = ? AND subject_id = ?", database.ACLSubjectUser, userID).
				Count(&n).Error)
			return n
		}
		require.EqualValues(t, 1, countUserACLs())

		// Delete user as admin and ensure ACL cleanup happened
		req, err = http.NewRequest("DELETE", "/api/v1.0/users/"+userID, nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		recorder = httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusNoContent, recorder.Code)

		require.EqualValues(t, 0, countUserACLs())
	})

	// The API refuses each change that would separate the built-in admin from
	// its name or its password, with a 409 rather than a server error.
	t.Run("built-in-admin-is-protected", func(t *testing.T) {
		db := database.ServerDatabase
		require.NoError(t, database.BootstrapAdminAndBackfillOwners(db))
		admin, err := database.BuiltinAdminUser(db)
		require.NoError(t, err)
		require.NotNil(t, admin)
		// With a password, unlinking the last identity is otherwise allowed,
		// so a 409 below comes from the admin guard alone.
		require.NoError(t, database.SetUserPassword(db, admin.ID, "correct horse battery staple"))
		identities, err := database.ListUserIdentities(db, admin.ID)
		require.NoError(t, err)
		require.Len(t, identities, 1)
		other, err := database.CreateUser(db, "not-the-admin", "not-the-admin-sub", "https://test-issuer.org", database.CreatorSelf())
		require.NoError(t, err)

		adminToken := generateTestAdminUserToken(t)
		send := func(method, path string, payload interface{}) *httptest.ResponseRecorder {
			var body []byte
			if payload != nil {
				body, err = json.Marshal(payload)
				require.NoError(t, err)
			}
			req, err := http.NewRequest(method, path, bytes.NewReader(body))
			require.NoError(t, err)
			req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
			req.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			route.ServeHTTP(recorder, req)
			return recorder
		}

		for _, tc := range []struct {
			name, method, path string
			payload            interface{}
		}{
			{"rename-admin", "PATCH", "/api/v1.0/users/" + admin.ID, map[string]string{"username": "root"}},
			{"rename-to-admin", "PATCH", "/api/v1.0/users/" + other.ID, map[string]string{"username": "admin"}},
			{"link-to-admin", "POST", "/api/v1.0/users/" + admin.ID + "/identities",
				map[string]string{"sub": "someone", "issuer": "https://cilogon.org"}},
			{"unlink-internal", "DELETE", "/api/v1.0/users/" + admin.ID + "/identities/" + identities[0].ID, nil},
			{"adopt-onto-admin", "POST", "/api/v1.0/users/" + admin.ID + "/identities/adopt",
				map[string]string{"sub": "not-the-admin-sub", "issuer": "https://test-issuer.org"}},
			{"adopt-internal-away", "POST", "/api/v1.0/users/" + other.ID + "/identities/adopt",
				map[string]string{"sub": "admin", "issuer": database.InternalIssuer}},
		} {
			w := send(tc.method, tc.path, tc.payload)
			assert.Equal(t, http.StatusConflict, w.Code, "%s: %s", tc.name, w.Body.String())
			assert.Contains(t, w.Body.String(), "built-in admin", tc.name)
		}

		still, err := database.BuiltinAdminUser(db)
		require.NoError(t, err)
		require.NotNil(t, still)
		assert.Equal(t, admin.ID, still.ID)
		after, err := database.ListUserIdentities(db, admin.ID)
		require.NoError(t, err)
		assert.Equal(t, identities, after)
	})
}

func TestReadOnlyMiddleware(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	defer server_utils.ResetTestState()

	route := gin.New()
	// Apply the ReadOnly middleware to a test route group
	readOnlyGroup := route.Group("/api/v1.0")
	readOnlyGroup.Use(ReadOnlyMiddleware)
	// Set the app to have Read Only mode enabled
	require.NoError(t, param.Server_WebReadOnly.Set(true))
	{
		readOnlyGroup.POST("/resource", func(ctx *gin.Context) { ctx.Status(http.StatusOK) })
		readOnlyGroup.PUT("/resource", func(ctx *gin.Context) { ctx.Status(http.StatusOK) })
		readOnlyGroup.PATCH("/resource", func(ctx *gin.Context) { ctx.Status(http.StatusOK) })
		readOnlyGroup.DELETE("/resource/:id", func(ctx *gin.Context) { ctx.Status(http.StatusOK) })
		readOnlyGroup.GET("/resource", func(ctx *gin.Context) { ctx.Status(http.StatusOK) })
	}

	t.Run("blocks-POST-in-readonly-mode", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPost, "/api/v1.0/resource", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusMethodNotAllowed, r.Result().StatusCode)
	})

	t.Run("blocks-PUT-in-readonly-mode", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPut, "/api/v1.0/resource", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusMethodNotAllowed, r.Result().StatusCode)
	})

	t.Run("blocks-PATCH-in-readonly-mode", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPatch, "/api/v1.0/resource", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusMethodNotAllowed, r.Result().StatusCode)
	})

	t.Run("blocks-DELETE-in-readonly-mode", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodDelete, "/api/v1.0/resource/123", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusMethodNotAllowed, r.Result().StatusCode)
	})

	t.Run("allows-GET-in-readonly-mode", func(t *testing.T) {
		r := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodGet, "/api/v1.0/resource", nil)
		require.NoError(t, err)
		route.ServeHTTP(r, req)
		assert.Equal(t, http.StatusOK, r.Result().StatusCode)
	})
}

// TestIsSafeRedirectURL exercises the open-redirect guard used by the
// OAuth login flow. Anything that could send a user to a third-party
// host on success must be rejected; only same-origin relative paths
// are allowed.
func TestIsSafeRedirectURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		safe bool
	}{
		// Allowed: relative paths (same-origin).
		{name: "absolute-path", url: "/view/dashboard", safe: true},
		{name: "absolute-path-with-query", url: "/view/dashboard?next=foo", safe: true},
		{name: "absolute-path-with-fragment", url: "/view/dashboard#section", safe: true},
		{name: "absolute-path-root", url: "/", safe: true},
		{name: "relative-path", url: "view/dashboard", safe: true},
		{name: "relative-path-with-dotdot", url: "../etc/passwd", safe: true}, // weird but same-origin

		// Rejected: anything that could redirect off-host.
		{name: "empty", url: "", safe: false},
		{name: "https-absolute", url: "https://evil.com/login", safe: false},
		{name: "http-absolute", url: "http://evil.com/login", safe: false},
		{name: "scheme-relative", url: "//evil.com/login", safe: false},
		{name: "scheme-relative-with-tab", url: "//\tevil.com/login", safe: false},
		{name: "javascript-uri", url: "javascript:alert(1)", safe: false},
		{name: "data-uri", url: "data:text/html,<script>alert(1)</script>", safe: false},
		{name: "ftp-absolute", url: "ftp://evil.com/", safe: false},

		// Backslash variants -- some browsers treat \ as a path separator,
		// so /\evil.com or \\evil.com can become //evil.com after the
		// browser's own normalization.
		{name: "leading-backslash", url: `\\evil.com/login`, safe: false},
		{name: "slash-backslash", url: `/\evil.com/login`, safe: false},

		// Whitespace / control chars: Go's url.Parse rejects these in the
		// scheme position, so they would otherwise fall through to the
		// safe-by-empty-host path. Belt-and-suspenders: also reject if the
		// raw URL begins with whitespace, which would mask a leading "//".
		{name: "leading-space", url: " //evil.com/login", safe: false},
		{name: "leading-tab", url: "\t//evil.com/login", safe: false},
		{name: "leading-newline", url: "\n//evil.com/login", safe: false},
		{name: "leading-cr", url: "\r//evil.com/login", safe: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isSafeRedirectURL(tt.url)
			assert.Equal(t, tt.safe, got, "url=%q", tt.url)
		})
	}
}

// TestUserIdentityAdoptAPI exercises the identity-correction path end to end
// through the HTTP surface: the case an admin actually hits when auto-enroll
// created an account that should have been a link to an existing one.
func TestUserIdentityAdoptAPI(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	routeGroup := route.Group("/api/v1.0")
	require.NoError(t, registerCommonEndpoints(routeGroup))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	dirName := t.TempDir()
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()
	require.NoError(t, param.ConfigBase.Set(dirName))
	require.NoError(t, param.Server_UIAdminUsers.Set([]string{"admin-user"}))

	test_utils.MockFederationRoot(t, nil, nil)
	require.NoError(t, config.InitServer(ctx, server_structs.OriginType))

	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	migrateTestDB(t)
	ensureTestUserRow(t, "admin-user")

	const kcIssuer = "https://keycloak.example.org/realms/project"

	// The person's real account, and the stray one auto-enroll created.
	alice, err := database.CreateUser(database.ServerDatabase, "alice", "alice@cilogon", "https://cilogon.org",
		database.Creator{UserID: "admin-user"})
	require.NoError(t, err)
	stray, err := database.LookupOrBootstrapUserWithCreator(database.ServerDatabase, "kc-sub", kcIssuer,
		"Alice", []string{"alice-kc"}, database.Creator{UserID: database.CreatorExternalExchange})
	require.NoError(t, err)
	require.NotEqual(t, alice.ID, stray.ID)

	adminToken := generateTestAdminUserToken(t)
	post := func(t *testing.T, path string, body map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequest("POST", path, bytes.NewReader(encoded))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: adminToken})
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, req)
		return recorder
	}

	t.Run("linking a claimed identity is refused with a pointer to adopt", func(t *testing.T) {
		rec := post(t, "/api/v1.0/users/"+alice.ID+"/identities",
			map[string]string{"sub": "kc-sub", "issuer": kcIssuer})
		require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
		assert.Contains(t, rec.Body.String(), "adopt")
	})

	t.Run("adopt moves the identity", func(t *testing.T) {
		rec := post(t, "/api/v1.0/users/"+alice.ID+"/identities/adopt",
			map[string]string{"sub": "kc-sub", "issuer": kcIssuer})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		got, err := database.GetUserByIdentity(database.ServerDatabase, "kc-sub", kcIssuer)
		require.NoError(t, err)
		assert.Equal(t, alice.ID, got.ID)

		// Adoption is not a delete: the stray account survives with whatever
		// it owns, for the admin to handle separately.
		_, err = database.GetUserByID(database.ServerDatabase, stray.ID)
		assert.NoError(t, err)
	})

	t.Run("adopting onto a user who already has that issuer conflicts", func(t *testing.T) {
		bob, err := database.CreateUser(database.ServerDatabase, "bob", "bob-kc", kcIssuer,
			database.Creator{UserID: "admin-user"})
		require.NoError(t, err)

		rec := post(t, "/api/v1.0/users/"+bob.ID+"/identities/adopt",
			map[string]string{"sub": "kc-sub", "issuer": kcIssuer})
		require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("adopting an identity nobody holds is a 404", func(t *testing.T) {
		rec := post(t, "/api/v1.0/users/"+alice.ID+"/identities/adopt",
			map[string]string{"sub": "nobody", "issuer": kcIssuer})
		require.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
	})
}

// TestUserIdentityAdoptAuthorization pins the adopt authorization model: only
// a system admin may move an identity, as only one may add or remove one.
// Moving an identity onto an account lets its holder sign in as that account,
// so a user-admin who could move their own identity onto an ordinary account
// could sign in as anyone.
func TestUserIdentityAdoptAuthorization(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	route := gin.New()
	routeGroup := route.Group("/api/v1.0")
	require.NoError(t, registerCommonEndpoints(routeGroup))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	dirName := t.TempDir()
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()
	require.NoError(t, param.ConfigBase.Set(dirName))
	// "sysadmin" is a full system admin; "useradmin" is only a user-admin.
	require.NoError(t, param.Server_UIAdminUsers.Set([]string{"sysadmin"}))
	require.NoError(t, param.Server_UserAdminUsers.Set([]string{"useradmin"}))

	test_utils.MockFederationRoot(t, nil, nil)
	require.NoError(t, config.InitServer(ctx, server_structs.OriginType))

	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	migrateTestDB(t)
	ensureTestUserRow(t, "sysadmin")
	ensureTestUserRow(t, "useradmin")

	const kc = "https://kc.example.org/realms/proj"
	// Ordinary accounts and a stray holder for the identity being moved.
	alice, err := database.CreateUser(database.ServerDatabase, "alice", "alice@cilogon", "https://cilogon.org", database.Creator{UserID: "sysadmin"})
	require.NoError(t, err)
	stray, err := database.LookupOrBootstrapUserWithCreator(database.ServerDatabase, "kc-sub", kc, "Alice", []string{"alice-kc"}, database.Creator{UserID: database.CreatorExternalExchange})
	require.NoError(t, err)
	require.NotEqual(t, alice.ID, stray.ID)
	// Give the system-admin account an identity of its own, for the source test.
	_, err = database.CreateUserIdentity(database.ServerDatabase, "sysadmin", "sys-sub", kc)
	require.NoError(t, err)

	userAdminToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "useradmin")
	adopt := func(t *testing.T, token, targetID, sub, issuer string) int {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"sub": sub, "issuer": issuer})
		req, err := http.NewRequest("POST", "/api/v1.0/users/"+targetID+"/identities/adopt", bytes.NewReader(body))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "login", Value: token})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		route.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("user-admin may not move an identity", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, adopt(t, userAdminToken, alice.ID, "kc-sub", kc))
		assert.Equal(t, http.StatusForbidden, adopt(t, userAdminToken, "sysadmin", "kc-sub", kc))
		assert.Equal(t, http.StatusForbidden, adopt(t, userAdminToken, alice.ID, "sys-sub", kc))
	})

	t.Run("a system admin's token without web_ui.access may not move an identity", func(t *testing.T) {
		// An admin's storage or transfer token names an admin but is not a
		// web UI session; neither as a cookie nor as a bearer token may it
		// move an identity.
		limited := generateToken(t, []token_scopes.TokenScope{token_scopes.Wlcg_Storage_Read}, "sysadmin")
		assert.Equal(t, http.StatusForbidden, adopt(t, limited, alice.ID, "kc-sub", kc))
		body, _ := json.Marshal(map[string]string{"sub": "kc-sub", "issuer": kc})
		req, err := http.NewRequest("POST", "/api/v1.0/users/"+alice.ID+"/identities/adopt", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+limited)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		route.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		holder, err := database.GetUserByIdentity(database.ServerDatabase, "kc-sub", kc)
		require.NoError(t, err)
		assert.Equal(t, stray.ID, holder.ID, "the identity must not have moved")
	})

	t.Run("system admin may move between ordinary accounts", func(t *testing.T) {
		sysadminToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "sysadmin")
		assert.Equal(t, http.StatusOK, adopt(t, sysadminToken, alice.ID, "kc-sub", kc))
	})

	t.Run("system admin may move an identity off a system admin", func(t *testing.T) {
		// A fresh target with no identity at this issuer, so the move is judged
		// on authorization, not on an issuer-collision (alice already holds one).
		carol, err := database.CreateUser(database.ServerDatabase, "carol", "carol@cilogon", "https://cilogon.org", database.Creator{UserID: "sysadmin"})
		require.NoError(t, err)
		sysadminToken := generateToken(t, []token_scopes.TokenScope{token_scopes.WebUi_Access}, "sysadmin")
		assert.Equal(t, http.StatusOK, adopt(t, sysadminToken, carol.ID, "sys-sub", kc))
	})
}
