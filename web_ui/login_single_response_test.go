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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// The body setLoginCookie sends when it cannot sign the login token.
const loginCookieFailureBody = `{"status":"error","msg":"Unable to create login cookies"}`

// setupLoginResponseTest prepares the web UI config and an in-memory user
// database for driving the login handlers directly.
func setupLoginResponseTest(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	setupWebUIEnv(t)

	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = mockDB
	migrateTestDB(t)
}

// breakLoginTokenSigning makes every later attempt to sign a token fail,
// which is the one way setLoginCookie can fail for a real user record:
// with no issuer key in memory and nowhere to load one from,
// GetIssuerPrivateJWK returns an error.
func breakLoginTokenSigning(t *testing.T) {
	config.ResetIssuerPrivateKeys()
	require.NoError(t, param.IssuerKeysDirectory.Set(""))
	require.NoError(t, param.IssuerKey.Set(""))
	_, err := config.GetIssuerPrivateJWK()
	require.Error(t, err, "signing must fail for these tests to exercise the error path")
}

func hasLoginCookie(recorder *httptest.ResponseRecorder) bool {
	for _, c := range recorder.Result().Cookies() {
		if c.Name == "login" && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

// A password login whose session cookie cannot be created must answer with
// the 500 alone, not the 500 status followed by the success body.
func TestLoginHandlerStopsWhenLoginCookieFails(t *testing.T) {
	setupLoginResponseTest(t)
	_, err := tempPasswdFile.WriteString("admin:password\n")
	require.NoError(t, err)
	require.NoError(t, configureAuthDB())
	require.NoError(t, WritePasswordEntry("user", "password"))

	r := gin.New()
	r.Use(test_utils.FailOnSecondResponse(t))
	r.POST("/login", loginHandler)

	login := func() *httptest.ResponseRecorder {
		req, err := http.NewRequest(http.MethodPost, "/login?nextUrl=/view/",
			strings.NewReader(`{"user": "user", "password": "password"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		r.ServeHTTP(recorder, req)
		return recorder
	}

	t.Run("success", func(t *testing.T) {
		recorder := login()
		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Equal(t, `{"msg":"success","nextUrl":"/view/","status":"success"}`, recorder.Body.String())
		assert.True(t, hasLoginCookie(recorder))
	})

	t.Run("cookie-failure", func(t *testing.T) {
		breakLoginTokenSigning(t)
		recorder := login()
		assert.Equal(t, http.StatusInternalServerError, recorder.Code)
		assert.Equal(t, loginCookieFailureBody, recorder.Body.String())
		assert.False(t, hasLoginCookie(recorder))
	})
}

// The init-code login writes nothing after setLoginCookie, so a failure
// there was already a single response; pin that it stays one.
func TestInitLoginHandlerStopsWhenLoginCookieFails(t *testing.T) {
	setupLoginResponseTest(t)
	authDB.Store(nil)
	t.Cleanup(func() { currentCode.Store(nil) })
	code := "123456"
	currentCode.Store(&code)
	breakLoginTokenSigning(t)

	r := gin.New()
	r.Use(test_utils.FailOnSecondResponse(t))
	r.POST("/initLogin", initLoginHandler)

	req, err := http.NewRequest(http.MethodPost, "/initLogin", strings.NewReader(`{"code": "123456"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Equal(t, loginCookieFailureBody, recorder.Body.String())
	assert.False(t, hasLoginCookie(recorder))
}

// mockOAuthProvider serves a token endpoint and a userinfo endpoint and
// points the package's OAuth client at them for the duration of the test.
func mockOAuthProvider(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_, _ = w.Write([]byte(`{"access_token":"provider-token","token_type":"Bearer"}`))
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":                "callback-test-sub",
				"iss":                "https://idp.example.com",
				"preferred_username": "callback-user",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(provider.Close)

	prevConfig, prevUserInfo := oauthConfig, oauthUserInfoUrl
	t.Cleanup(func() { oauthConfig, oauthUserInfoUrl = prevConfig, prevUserInfo })
	oauthConfig = &oauth2.Config{
		ClientID:     "client",
		ClientSecret: "secret",
		Endpoint: oauth2.Endpoint{
			AuthURL:   provider.URL + "/authorize",
			TokenURL:  provider.URL + "/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: "https://pelican.example.com" + oauthCallbackPath,
	}
	oauthUserInfoUrl = provider.URL + "/userinfo"
}

// An OAuth callback whose session cookie cannot be created must answer
// with the 500 alone, not the 500 status followed by the redirect.
func TestOAuthCallbackStopsWhenLoginCookieFails(t *testing.T) {
	setupLoginResponseTest(t)
	mockOAuthProvider(t)

	const pkce = "test-pkce"
	r := gin.New()
	r.Use(test_utils.FailOnSecondResponse(t))
	r.GET(oauthCallbackPath,
		sessions.Sessions("pelican-session", cookie.NewStore([]byte("test-session-secret"))),
		// Stand in for the CSRF value handleOAuthLogin stores in the session.
		func(ctx *gin.Context) { sessions.Default(ctx).Set("oauthstate", pkce) },
		handleOAuthCallback)

	callback := func() *httptest.ResponseRecorder {
		state := GenerateOAuthState(map[string]string{"pkce": pkce, "nextUrl": "/view/registry/"})
		target := oauthCallbackPath + "?code=abc&state=" + url.QueryEscape(state)
		req, err := http.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		r.ServeHTTP(recorder, req)
		return recorder
	}

	t.Run("success", func(t *testing.T) {
		recorder := callback()
		assert.Equal(t, http.StatusTemporaryRedirect, recorder.Code, recorder.Body.String())
		assert.Equal(t, "/view/registry/", recorder.Header().Get("Location"))
		assert.True(t, hasLoginCookie(recorder))
	})

	t.Run("cookie-failure", func(t *testing.T) {
		breakLoginTokenSigning(t)
		recorder := callback()
		assert.Equal(t, http.StatusInternalServerError, recorder.Code)
		assert.Equal(t, loginCookieFailureBody, recorder.Body.String(),
			fmt.Sprintf("Location header: %q", recorder.Header().Get("Location")))
		assert.Empty(t, recorder.Header().Get("Location"))
		assert.False(t, hasLoginCookie(recorder))
	})
}

// handleOAuthLogin answers with exactly one response. Its bind-failure
// branch (which used to fall through to the redirect) cannot be reached
// over HTTP, because OAuthLoginRequest has only an unvalidated string
// field, so this pins the reachable path through the same detector.
func TestOAuthLoginSendsOneResponse(t *testing.T) {
	setupLoginResponseTest(t)
	mockOAuthProvider(t)

	r := gin.New()
	r.Use(test_utils.FailOnSecondResponse(t))
	r.GET(oauthLoginPath,
		sessions.Sessions("pelican-session", cookie.NewStore([]byte("test-session-secret"))),
		handleOAuthLogin)

	req, err := http.NewRequest(http.MethodGet, oauthLoginPath+"?nextUrl=/view/", nil)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusTemporaryRedirect, recorder.Code, recorder.Body.String())
	location, err := url.Parse(recorder.Header().Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(location.String(), oauthConfig.Endpoint.AuthURL), location.String())
	state, err := ParseOAuthState(location.Query().Get("state"))
	require.NoError(t, err)
	assert.Equal(t, "/view/", state["nextUrl"])
	assert.NotEmpty(t, state["pkce"])
}
