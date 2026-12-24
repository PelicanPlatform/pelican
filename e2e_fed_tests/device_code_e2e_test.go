//go:build !windows

/***************************************************************
 *
 * Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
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

package fed_tests

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// deviceCodeOriginConfig enables the embedded OIDC issuer on a POSIXv2 origin
// with three exports.  Each export has its own issuer
// (<web URL>/api/v1.0/issuer/ns/<prefix>) and accepts only that issuer's
// tokens, so each export carries its own authorization templates.  Template
// prefixes, like the scopes they produce, are relative to the export's
// namespace: `/$USER` on the /users export grants /users/<username>.
//
//   - /users: each user is granted only their own subdirectory via $USER.
//   - /projects: members of a group are granted /projects/<group> via $GROUP.
//   - /restricted: only "privilegeduser" is granted anything; used for the
//     negative authorization test (testuser's token must be refused).
//
// NewFedTest replaces each StoragePrefix with a temporary directory.
const deviceCodeOriginConfig = `
Origin:
  StorageType: posixv2
  EnableIssuer: true
  IssuerMode: embedded
  Exports:
    - FederationPrefix: /users
      StoragePrefix: /replaced-by-NewFedTest
      Capabilities: ["Reads", "Writes", "Listings"]
      AuthorizationTemplates:
        - prefix: /$USER
          actions: ["read", "write", "create"]
    - FederationPrefix: /projects
      StoragePrefix: /replaced-by-NewFedTest
      Capabilities: ["Reads", "Writes", "Listings"]
      AuthorizationTemplates:
        - prefix: /$GROUP
          actions: ["read", "write", "create"]
    - FederationPrefix: /restricted
      StoragePrefix: /replaced-by-NewFedTest
      Capabilities: ["Reads", "Writes", "Listings"]
      AuthorizationTemplates:
        - prefix: /
          actions: ["read", "write", "create"]
          users: ["privilegeduser"]
`

// deviceCodeScopeRequest is the scope string the test's client asks for; the
// issuer narrows it to what the user's templates allow.
const deviceCodeScopeRequest = "offline_access wlcg storage.read:/ storage.modify:/ storage.create:/"

// deviceCodeTokens is what a completed device-code flow hands back.
type deviceCodeTokens struct {
	ClientID     string
	ClientSecret string
	TokenURL     string
	AccessToken  string
	RefreshToken string
}

// TestDeviceCodeE2E exercises the entire OIDC device-code flow through a live
// Pelican federation using a non-admin user ("testuser") to verify that no
// admin-specific behavior leaks into the auth flow. It demonstrates:
//
//  1. Per-user path scoping via the $USER authorization template variable.
//  2. Group-based path scoping via the $GROUP template variable.
//  3. Positive authorization — the origin accepts the issued tokens for writes
//     and reads within the user's own directory and the user's group directory.
//  4. Negative authorization — the origin refuses them for another user's
//     directory, a group the user is not in, another namespace, and a prefix
//     restricted to a different user.
//  5. Token refresh — using refresh_token to obtain a new access token and
//     proving the origin accepts the refreshed token.
//
// Every authorization check is a raw HTTP request to the origin carrying the
// token under test; see originDataRequest for why the Pelican client cannot
// be used for that here.
func TestDeviceCodeE2E(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	// ----- Step 0: Create htpasswd file BEFORE federation starts -----
	// The auth subsystem requires an "admin" user in the htpasswd file for
	// configureAuthDB() to succeed.  We also add "testuser", the non-admin
	// account used for the entire device-code flow.
	htpasswdDir := t.TempDir()
	htpasswdFile := filepath.Join(htpasswdDir, "htpasswd")
	adminPassword := randomString(16)
	testUserPassword := randomString(16)

	adminHash, err := bcrypt.GenerateFromPassword([]byte(adminPassword), bcrypt.DefaultCost)
	require.NoError(t, err)
	testUserHash, err := bcrypt.GenerateFromPassword([]byte(testUserPassword), bcrypt.DefaultCost)
	require.NoError(t, err)

	htpasswdContent := fmt.Sprintf("admin:%s\ntestuser:%s\n", string(adminHash), string(testUserHash))
	require.NoError(t, os.WriteFile(htpasswdFile, []byte(htpasswdContent), 0600))
	require.NoError(t, param.Server_UIPasswordFile.Set(htpasswdFile))

	// Create a JSON group file mapping testuser to groups.
	// This exercises the file-based group source (Issuer.GroupSource = "file").
	groupFileDir := t.TempDir()
	groupFilePath := filepath.Join(groupFileDir, "groups.json")
	groupData := `{"testuser": ["physics", "computing"], "admin": []}`
	require.NoError(t, os.WriteFile(groupFilePath, []byte(groupData), 0600))
	require.NoError(t, param.Issuer_GroupSource.Set("file"))
	require.NoError(t, param.Issuer_GroupFile.Set(groupFilePath))

	// ----- Step 1: Start the federation -----
	ft := fed_test_utils.NewFedTest(t, deviceCodeOriginConfig)
	require.NotNil(t, ft)
	require.GreaterOrEqual(t, len(ft.Exports), 3, "Federation should have at least three exports")

	// NewFedTest gives each export a temporary storage directory of its own.
	storageDirs := make(map[string]string, len(ft.Exports))
	for _, export := range ft.Exports {
		storageDirs[export.FederationPrefix] = export.StoragePrefix
	}
	require.Contains(t, storageDirs, "/users")
	require.Contains(t, storageDirs, "/projects")
	require.Contains(t, storageDirs, "/restricted")

	// testuser's own directory and group directory, which its tokens may
	// write to, plus files the tokens must NOT be able to read: another
	// user's, another group's, and the restricted prefix's.  The files exist
	// so that a wrongly authorized GET would return 200, not 404.
	testUserDir := filepath.Join(storageDirs["/users"], "testuser")
	otherUserDir := filepath.Join(storageDirs["/users"], "otheruser")
	physicsDir := filepath.Join(storageDirs["/projects"], "physics")
	biologyDir := filepath.Join(storageDirs["/projects"], "biology")
	restrictedDir := storageDirs["/restricted"]
	for _, dir := range []string{testUserDir, otherUserDir, physicsDir, biologyDir} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	for _, dir := range []string{otherUserDir, biologyDir, restrictedDir} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("top secret"), 0644))
	}

	serverURL := param.Server_ExternalWebUrl.GetString()
	// The embedded issuer is per-namespace, under /api/v1.0/issuer/ns/<prefix>.
	usersNsBase := serverURL + "/api/v1.0/issuer/ns/users"
	projectsNsBase := serverURL + "/api/v1.0/issuer/ns/projects"
	restrictedNsBase := serverURL + "/api/v1.0/issuer/ns/restricted"
	t.Logf("Federation started. Server URL: %s", serverURL)

	// Build an HTTP client that trusts the federation CA and stores cookies.
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	httpClient := &http.Client{
		Transport: config.GetTransport(),
		Jar:       jar,
		// Do NOT follow redirects automatically — we need to inspect them.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// ----- Step 2: Log in as testuser (non-admin) -----
	loginURL := serverURL + "/api/v1.0/auth/login"
	loginForm := url.Values{
		"user":     {"testuser"},
		"password": {testUserPassword},
	}
	resp, err := httpClient.PostForm(loginURL, loginForm)
	require.NoError(t, err)
	loginBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Login should succeed: %s", string(loginBody))

	// Verify the login cookie was set.
	serverParsed, _ := url.Parse(serverURL)
	var loginCookie *http.Cookie
	for _, c := range jar.Cookies(serverParsed) {
		if c.Name == "login" {
			loginCookie = c
			break
		}
	}
	require.NotNil(t, loginCookie, "Login cookie should be set after successful authentication")
	t.Log("Login succeeded as testuser; login cookie obtained")

	// ----- Step 3: Device-code flow against the /users issuer -----
	usersTok := runDeviceCodeFlow(t, httpClient, usersNsBase)

	claims := validateWLCGToken(t, usersTok.AccessToken, usersNsBase)
	assert.Equal(t, "testuser", claims["sub"], "Token subject should be testuser, not admin")

	// The /$USER template must expand to testuser and grant nothing else.
	userScopes := strings.Fields(extractScopeString(claims))
	for _, scope := range []string{"storage.read:/testuser", "storage.modify:/testuser", "storage.create:/testuser"} {
		assert.Contains(t, userScopes, scope, "$USER template should expand to testuser")
	}
	for _, scope := range userScopes {
		if strings.HasPrefix(scope, "storage.") {
			assert.True(t, strings.HasSuffix(scope, ":/testuser"),
				"/users token should only carry scopes for /testuser, got %q", scope)
		}
	}

	// ----- Step 4: Device-code flow against the /projects issuer -----
	projectsTok := runDeviceCodeFlow(t, httpClient, projectsNsBase)

	projectsClaims := validateWLCGToken(t, projectsTok.AccessToken, projectsNsBase)
	assert.Equal(t, "testuser", projectsClaims["sub"])

	// testuser belongs to groups ["physics", "computing"], so the /$GROUP
	// template should grant /projects/physics and /projects/computing only.
	projectScopes := strings.Fields(extractScopeString(projectsClaims))
	for _, scope := range []string{"storage.read:/physics", "storage.modify:/physics", "storage.create:/physics",
		"storage.read:/computing"} {
		assert.Contains(t, projectScopes, scope, "$GROUP template should expand to testuser's groups")
	}
	for _, scope := range projectScopes {
		if strings.HasPrefix(scope, "storage.") {
			assert.True(t, strings.HasSuffix(scope, ":/physics") || strings.HasSuffix(scope, ":/computing"),
				"/projects token should only carry scopes for testuser's groups, got %q", scope)
		}
	}

	// Verify wlcg.groups claim contains the user's groups.
	var groupsClaim []string
	if rawGroups, ok := projectsClaims["wlcg.groups"]; ok {
		switch g := rawGroups.(type) {
		case []interface{}:
			for _, v := range g {
				if s, ok := v.(string); ok {
					groupsClaim = append(groupsClaim, s)
				}
			}
		case string:
			groupsClaim = strings.Split(g, " ")
		}
	}
	assert.Contains(t, groupsClaim, "physics", "wlcg.groups should contain physics")
	assert.Contains(t, groupsClaim, "computing", "wlcg.groups should contain computing")

	t.Logf("WLCG token profile valid; $USER and $GROUP templates expanded correctly for testuser")

	// ----- Step 5: Positive authorization at the origin -----
	testContent := "Hello from the device code E2E test!"
	status, body := originDataRequest(t, httpClient, http.MethodPut,
		"/users/testuser/device_code_test.txt", usersTok.AccessToken, []byte(testContent))
	requireWriteAccepted(t, status, body, "PUT to /users/testuser with the $USER-scoped token")
	onDisk, err := os.ReadFile(filepath.Join(testUserDir, "device_code_test.txt"))
	require.NoError(t, err, "upload should have created the file in testuser's directory")
	assert.Equal(t, testContent, string(onDisk))

	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/users/testuser/device_code_test.txt", usersTok.AccessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET from /users/testuser with the $USER-scoped token: %s", body)
	assert.Equal(t, testContent, body, "Downloaded content should match uploaded")
	t.Log("Origin accepted the $USER-scoped token for /users/testuser")

	groupContent := "Data for the physics project group"
	status, body = originDataRequest(t, httpClient, http.MethodPut,
		"/projects/physics/group_test.txt", projectsTok.AccessToken, []byte(groupContent))
	requireWriteAccepted(t, status, body, "PUT to /projects/physics with the $GROUP-scoped token")

	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/projects/physics/group_test.txt", projectsTok.AccessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET from /projects/physics with the $GROUP-scoped token: %s", body)
	assert.Equal(t, groupContent, body, "Downloaded group content should match uploaded")
	t.Log("Origin accepted the $GROUP-scoped token for /projects/physics")

	// ----- Step 6: Negative authorization at the origin -----
	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/users/otheruser/secret.txt", usersTok.AccessToken, nil)
	assertDenied(t, status, "GET of another user's file with testuser's /users token")

	status, _ = originDataRequest(t, httpClient, http.MethodPut,
		"/users/otheruser/intruder.txt", usersTok.AccessToken, []byte("should not land"))
	assertDenied(t, status, "PUT into another user's directory with testuser's /users token")
	assert.NoFileExists(t, filepath.Join(otherUserDir, "intruder.txt"))

	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/projects/biology/secret.txt", projectsTok.AccessToken, nil)
	assertDenied(t, status, "GET from a group testuser is not in with the /projects token")

	// Each namespace trusts only its own issuer.
	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/projects/physics/group_test.txt", usersTok.AccessToken, nil)
	assertDenied(t, status, "GET from /projects with a token from the /users issuer")

	// /restricted is granted only to privilegeduser: testuser can complete the
	// flow against its issuer but must get no storage authority out of it.
	restrictedTok := runDeviceCodeFlow(t, httpClient, restrictedNsBase)
	restrictedClaims := decodeJWTClaims(t, restrictedTok.AccessToken)
	for _, scope := range strings.Fields(extractScopeString(restrictedClaims)) {
		assert.False(t, strings.HasPrefix(scope, "storage."),
			"/restricted token for testuser should carry no storage scopes, got %q", scope)
	}
	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/restricted/secret.txt", restrictedTok.AccessToken, nil)
	assertDenied(t, status, "GET /restricted with testuser's /restricted token")
	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/restricted/secret.txt", usersTok.AccessToken, nil)
	assertDenied(t, status, "GET /restricted with testuser's /users token")
	t.Log("Origin refused testuser's tokens outside their templates")

	// ----- Step 7: Token refresh -----
	// Use the refresh_token grant to obtain a new access token, then prove
	// the origin accepts the refreshed token.
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {usersTok.RefreshToken},
		"client_id":     {usersTok.ClientID},
		"client_secret": {usersTok.ClientSecret},
	}
	resp, err = httpClient.PostForm(usersTok.TokenURL, refreshForm)
	require.NoError(t, err)
	refreshBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"Token refresh should return 200: %s", string(refreshBody))

	var refreshRespData struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(refreshBody, &refreshRespData))
	require.NotEmpty(t, refreshRespData.AccessToken, "Refreshed access token must not be empty")
	assert.NotEqual(t, usersTok.AccessToken, refreshRespData.AccessToken,
		"Refreshed access token should differ from the original")
	t.Logf("Token refresh succeeded. New token type=%s expires_in=%d",
		refreshRespData.TokenType, refreshRespData.ExpiresIn)

	// Validate the refreshed token also conforms to WLCG profile.
	refreshClaims := validateWLCGToken(t, refreshRespData.AccessToken, usersNsBase)
	assert.Equal(t, "testuser", refreshClaims["sub"],
		"Refreshed token subject should still be testuser")

	refreshContent := "Content uploaded with refreshed token"
	status, body = originDataRequest(t, httpClient, http.MethodPut,
		"/users/testuser/refreshed_upload.txt", refreshRespData.AccessToken, []byte(refreshContent))
	requireWriteAccepted(t, status, body, "PUT to /users/testuser with the refreshed token")

	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/users/testuser/refreshed_upload.txt", refreshRespData.AccessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET with the refreshed token: %s", body)
	assert.Equal(t, refreshContent, body,
		"Content downloaded with refreshed token should match uploaded")

	status, _ = originDataRequest(t, httpClient, http.MethodGet,
		"/users/otheruser/secret.txt", refreshRespData.AccessToken, nil)
	assertDenied(t, status, "GET of another user's file with the refreshed token")
	t.Log("Token refresh flow verified: origin accepts the refreshed access token within its scope")

	t.Log("E2E device code flow complete: non-admin user, $USER templates, $GROUP templates, negative authz, token refresh — all verified")
}

// runDeviceCodeFlow drives the device-code grant against the namespace issuer
// at nsBase: it registers a client, starts a device authorization, approves
// it through httpClient (which must already carry a login cookie) and polls
// the token endpoint until the access token is issued.
func runDeviceCodeFlow(t *testing.T, httpClient *http.Client, nsBase string) deviceCodeTokens {
	t.Helper()

	// Dynamic Client Registration.
	dcrPayload := `{
		"grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
		"token_endpoint_auth_method": "client_secret_post",
		"scope": "` + deviceCodeScopeRequest + `"
	}`
	resp, err := httpClient.Post(nsBase+"/oidc-cm", "application/json", strings.NewReader(dcrPayload))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "DCR should return 201 Created")

	var dcrResp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&dcrResp))
	require.NotEmpty(t, dcrResp.ClientID)
	require.NotEmpty(t, dcrResp.ClientSecret)
	t.Logf("DCR succeeded at %s. client_id=%s", nsBase, dcrResp.ClientID)

	// Device Authorization Request.
	formData := url.Values{
		"client_id":     {dcrResp.ClientID},
		"client_secret": {dcrResp.ClientSecret},
		"scope":         {deviceCodeScopeRequest},
	}
	resp, err = httpClient.PostForm(nsBase+"/device_authorization", formData)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Device authorization should return 200")

	var deviceResp struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&deviceResp))
	require.NotEmpty(t, deviceResp.DeviceCode)
	require.NotEmpty(t, deviceResp.UserCode)
	require.NotEmpty(t, deviceResp.VerificationURI)
	t.Logf("Device auth started. user_code=%s device_code=%s", deviceResp.UserCode, deviceResp.DeviceCode)

	// Confirm polling returns "authorization_pending" before approval.
	tokenURL := nsBase + "/token"
	pollForm := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceResp.DeviceCode},
		"client_id":     {dcrResp.ClientID},
		"client_secret": {dcrResp.ClientSecret},
	}
	resp, err = httpClient.PostForm(tokenURL, pollForm)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"Polling before approval should return 400: %s", string(body))
	assert.Contains(t, string(body), "authorization_pending")

	// GET the device verification page to obtain the CSRF token.
	verifyPageURL := fmt.Sprintf("%s/device?user_code=%s", nsBase, deviceResp.UserCode)
	resp, err = httpClient.Get(verifyPageURL)
	require.NoError(t, err)
	pageBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// If we got a redirect to the login page, something is wrong with the auth middleware.
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"Device-verify page should return 200 when logged in (got redirect or error); body: %s", string(pageBody))

	var verifyResp struct {
		CSRFToken  string   `json:"csrf_token"`
		Namespace  string   `json:"namespace"`
		Scopes     []string `json:"scopes"`
		ClientID   string   `json:"client_id"`
		ClientName string   `json:"client_name"`
	}
	require.NoError(t, json.Unmarshal(pageBody, &verifyResp), "GET /device should return valid JSON")
	require.NotEmpty(t, verifyResp.CSRFToken, "CSRF token should be returned in JSON response")
	assert.NotEmpty(t, verifyResp.Scopes, "Requested scopes should be returned so consent page can display them")
	assert.NotEmpty(t, verifyResp.ClientID, "Client ID should be returned for the consent page")

	// POST approval using JSON body.
	approvePayload, _ := json.Marshal(map[string]string{
		"user_code":  deviceResp.UserCode,
		"action":     "approve",
		"csrf_token": verifyResp.CSRFToken,
	})
	resp, err = httpClient.Post(nsBase+"/device", "application/json", bytes.NewReader(approvePayload))
	require.NoError(t, err)
	approveBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"Device approval should return 200: %s", string(approveBody))

	var approveResp struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(approveBody, &approveResp), "POST /device should return valid JSON")
	assert.Equal(t, "approved", approveResp.Status, "Approval response should have status=approved")
	t.Log("Device code approved by testuser")

	// Poll for the access token.
	var tokenRespData struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	require.Eventually(t, func() bool {
		resp, err := httpClient.PostForm(tokenURL, pollForm)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			// Drain body to allow connection reuse
			_, _ = io.ReadAll(resp.Body)
			return false
		}
		return json.NewDecoder(resp.Body).Decode(&tokenRespData) == nil
	}, 60*time.Second, 6*time.Second, "Token endpoint should return an access token after approval")

	require.NotEmpty(t, tokenRespData.AccessToken, "Access token must not be empty")
	require.NotEmpty(t, tokenRespData.RefreshToken, "Refresh token must be present (offline_access requested)")
	t.Logf("Access token obtained from %s. type=%s expires_in=%d scope=%s",
		nsBase, tokenRespData.TokenType, tokenRespData.ExpiresIn, tokenRespData.Scope)

	return deviceCodeTokens{
		ClientID:     dcrResp.ClientID,
		ClientSecret: dcrResp.ClientSecret,
		TokenURL:     tokenURL,
		AccessToken:  tokenRespData.AccessToken,
		RefreshToken: tokenRespData.RefreshToken,
	}
}

// originDataRequest sends method for objectPath straight to the origin's data
// endpoint with token as the bearer credential, returning the status and body.
//
// Tests check what a token authorizes this way rather than through the Pelican
// client: the client runs in the same process as the origin, can read the
// server's issuer key, and mints a token of its own whenever the one it was
// given does not cover the path, so a client transfer succeeds whatever token
// it was handed.
func originDataRequest(t *testing.T, httpClient *http.Client, method, objectPath, token string, payload []byte) (int, string) {
	t.Helper()
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	dataURL := param.Server_ExternalWebUrl.GetString() + "/api/v1.0/origin/data" + objectPath
	req, err := http.NewRequest(method, dataURL, reqBody)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(respBody)
}

// requireWriteAccepted fails the test unless status is a successful response
// to a PUT.
func requireWriteAccepted(t *testing.T, status int, body, what string) {
	t.Helper()
	require.True(t, status == http.StatusOK || status == http.StatusCreated || status == http.StatusNoContent,
		"%s should succeed, got %d: %s", what, status, body)
}

// assertDenied asserts that the origin refused a request for lack of
// authorization.
func assertDenied(t *testing.T, status int, what string) {
	t.Helper()
	assert.True(t, status == http.StatusForbidden || status == http.StatusUnauthorized,
		"%s should be refused with 401 or 403, got %d", what, status)
}

// ----- Helper functions -----

// randomString generates a cryptographically random alphanumeric string.
func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

// extractScopeString extracts the scope claim from JWT claims as a single
// space-separated string, handling both string and array representations.
func extractScopeString(claims map[string]interface{}) string {
	switch s := claims["scope"].(type) {
	case string:
		return s
	case []interface{}:
		parts := make([]string, 0, len(s))
		for _, v := range s {
			if str, ok := v.(string); ok {
				parts = append(parts, str)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// validateWLCGToken decodes the JWT (without signature verification, since
// we're testing the structure) and asserts the required WLCG profile fields.
// It returns the claims map so callers can make additional assertions.
func validateWLCGToken(t *testing.T, tokenStr string, expectedIssuer string) map[string]interface{} {
	t.Helper()

	claims := decodeJWTClaims(t, tokenStr)

	// WLCG profile requirements:
	// - iss: must match the issuer URL
	// - sub: must be present
	// - iat, exp: must be present
	// - wlcg.ver: should be "1.0"
	// - scope: should contain storage scopes
	assert.Equal(t, expectedIssuer, claims["iss"], "Token issuer must match server URL")
	assert.NotEmpty(t, claims["sub"], "Token must have a subject")
	assert.NotNil(t, claims["iat"], "Token must have iat (issued-at)")
	assert.NotNil(t, claims["exp"], "Token must have exp (expiration)")

	// Check wlcg.ver claim
	wlcgVer, ok := claims["wlcg.ver"]
	assert.True(t, ok, "Token should have wlcg.ver claim")
	if ok {
		assert.Equal(t, "1.0", wlcgVer, "wlcg.ver should be '1.0'")
	}

	// Check scope claim contains storage scopes
	scopeStr := extractScopeString(claims)
	assert.NotEmpty(t, scopeStr, "Token should have a scope claim")
	if scopeStr != "" {
		t.Logf("Token scopes: %s", scopeStr)
		assert.True(t,
			strings.Contains(scopeStr, "storage.read:") ||
				strings.Contains(scopeStr, "storage.modify:") ||
				strings.Contains(scopeStr, "storage.create:"),
			"Token scope should contain storage scopes, got: %s", scopeStr)
	}

	t.Logf("WLCG token validation passed: iss=%v sub=%v wlcg.ver=%v",
		claims["iss"], claims["sub"], claims["wlcg.ver"])

	return claims
}

// decodeJWTClaims decodes a JWT's payload without verifying its signature.
func decodeJWTClaims(t *testing.T, tokenStr string) map[string]interface{} {
	t.Helper()

	// Split JWT into parts
	parts := strings.Split(tokenStr, ".")
	require.Equal(t, 3, len(parts), "JWT must have 3 parts (header.payload.signature)")

	// Decode the payload (part[1])
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err, "JWT payload should be valid base64url")

	var claims map[string]interface{}
	require.NoError(t, json.Unmarshal(payload, &claims), "JWT payload should be valid JSON")
	return claims
}
