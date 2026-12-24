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

package fed_tests

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"gopkg.in/yaml.v3"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	oauth2 "github.com/pelicanplatform/pelican/oauth2"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// clientDeviceCodeOriginConfig enables the embedded OIDC issuer on a POSIXv2
// origin with a single /data export.
//
// NOTE: AuthorizationTemplate prefix is /$USER (namespace-relative), NOT /data/$USER.
// The client requests scopes relative to the namespace (e.g. storage.create:/testuser)
// and XRootD validates with base_path=/data, so scope paths must also be namespace-relative.
//
// NewFedTest replaces the StoragePrefix with a temporary directory.
const clientDeviceCodeOriginConfig = `
Origin:
  StorageType: posixv2
  EnableIssuer: true
  IssuerMode: embedded
  Exports:
    - FederationPrefix: /data
      StoragePrefix: /replaced-by-NewFedTest
      Capabilities: ["Reads", "Writes", "Listings"]
Issuer:
  AuthorizationTemplates:
    - prefix: /$USER
      actions: ["read", "write", "create"]
`

// TestClientDeviceCodeE2E exercises the OIDC device-code flow through the
// Pelican client library functions — the same code paths used by the real
// CLI — against a live federation with the embedded issuer.
//
// Unlike TestDeviceCodeE2E (which uses raw HTTP calls), this test calls:
//   - config.GetIssuerMetadata          (OIDC discovery)
//   - oauth2.DCRPConfig.Register       (Dynamic Client Registration)
//   - oauth2.Config.AuthDevice         (device authorization request)
//   - oauth2.RetrieveToken             (token endpoint polling)
//
// These are the exact functions invoked internally by the client's
// AcquireToken / registerClient pipeline.  This test verifies that
// the embedded issuer's endpoints are wire-compatible with the client.
func TestClientDeviceCodeE2E(t *testing.T) {
	ft, testUserPassword, _ := setupFedAndUsers(t)

	serverURL := param.Server_ExternalWebUrl.GetString()
	t.Logf("Federation started.  Server URL: %s", serverURL)

	// ---- Step 2: OIDC Discovery (config.GetIssuerMetadata) ----
	// This is what the client's registerClient/AcquireToken calls internally:
	// it discovers the per-namespace issuer URL the director advertises in its
	// token-generation response header, not the origin's bare web URL.
	issuerMeta, err := config.GetIssuerMetadata(serverURL + "/api/v1.0/issuer/ns/data")
	require.NoError(t, err, "GetIssuerMetadata should succeed against the /data namespace issuer")
	require.NotEmpty(t, issuerMeta.RegistrationURL, "Discovery must expose registration_endpoint")
	require.NotEmpty(t, issuerMeta.DeviceAuthURL, "Discovery must expose device_authorization_endpoint")
	require.NotEmpty(t, issuerMeta.TokenURL, "Discovery must expose token_endpoint")
	require.True(t, deviceCodeGrantSupported(issuerMeta.GrantTypes),
		"Discovery must list urn:ietf:params:oauth:grant-type:device_code in grant_types_supported")
	t.Logf("Discovery OK: registration=%s  device_auth=%s  token=%s",
		issuerMeta.RegistrationURL, issuerMeta.DeviceAuthURL, issuerMeta.TokenURL)

	// ---- Step 3: Dynamic Client Registration (oauth2.DCRPConfig.Register) ----
	// This mirrors the client's registerClient() function exactly.
	drcp := oauth2.DCRPConfig{
		ClientRegistrationEndpointURL: issuerMeta.RegistrationURL,
		Transport:                     config.GetTransport(),
		Metadata: oauth2.Metadata{
			TokenEndpointAuthMethod: "client_secret_basic",
			GrantTypes:              []string{"refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
			ResponseTypes:           []string{"code"},
			ClientName:              "OSDF Command Line Client",
			Scopes:                  []string{"offline_access", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"},
		},
	}

	dcrResp, err := drcp.Register()
	require.NoError(t, err, "DCR via oauth2.DCRPConfig.Register should succeed")
	require.NotEmpty(t, dcrResp.ClientID, "DCR must return a client_id")
	require.NotEmpty(t, dcrResp.ClientSecret, "DCR must return a client_secret")
	t.Logf("DCR OK: client_id=%s", dcrResp.ClientID)

	// ---- Step 4: Device Authorization (oauth2.Config.AuthDevice) ----
	// Build the same oauth2.Config that AcquireToken would build.
	oauth2Config := oauth2.Config{
		ClientID:     dcrResp.ClientID,
		ClientSecret: dcrResp.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:       issuerMeta.AuthURL,
			TokenURL:      issuerMeta.TokenURL,
			DeviceAuthURL: issuerMeta.DeviceAuthURL,
		},
		Scopes: []string{"wlcg", "offline_access", "storage.read:/", "storage.modify:/", "storage.create:/"},
	}

	httpClient := &http.Client{Transport: config.GetTransport()}
	ctx := context.WithValue(ft.Ctx, oauth2.HTTPClient, httpClient)

	deviceAuth, err := oauth2Config.AuthDevice(ctx)
	require.NoError(t, err, "AuthDevice should succeed against the embedded issuer")
	require.NotEmpty(t, deviceAuth.DeviceCode, "AuthDevice must return a device_code")
	require.NotEmpty(t, deviceAuth.UserCode, "AuthDevice must return a user_code")
	require.Greater(t, deviceAuth.ExpiresIn, 0, "AuthDevice must return a positive expires_in")
	t.Logf("AuthDevice OK: user_code=%s  device_code=%s  expires_in=%d",
		deviceAuth.UserCode, deviceAuth.DeviceCode, deviceAuth.ExpiresIn)

	// ---- Step 5: Simulate user login + approval ----
	simulateUserApproval(t, serverURL, "/data", deviceAuth.UserCode, testUserPassword)

	// ---- Step 6: Token exchange via oauth2.RetrieveToken ----
	// This is the exact same call the client's Poll() loop makes.
	pollValues := url.Values{
		"client_id":   {dcrResp.ClientID},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceAuth.DeviceCode},
	}

	var accessToken, refreshToken string
	require.Eventually(t, func() bool {
		tok, err := oauth2.RetrieveToken(ctx, dcrResp.ClientID, dcrResp.ClientSecret,
			issuerMeta.TokenURL, pollValues)
		if err != nil {
			return false
		}
		accessToken = tok.AccessToken
		refreshToken = tok.RefreshToken
		return true
	}, 30*time.Second, 2*time.Second, "RetrieveToken should return an access token after approval")

	require.NotEmpty(t, accessToken, "Access token must not be empty")
	require.NotEmpty(t, refreshToken, "Refresh token must be present (offline_access requested)")
	t.Logf("Token OK: access_token length=%d", len(accessToken))

	// Validate the token has WLCG claims and correct subject.
	// The embedded issuer's iss claim is scoped to the namespace.
	nsIssuer := serverURL + "/api/v1.0/issuer/ns/data"
	claims := validateWLCGToken(t, accessToken, nsIssuer)
	assert.Equal(t, "testuser", claims["sub"], "Token subject should be testuser")
	scopeStr := extractScopeString(claims)
	assert.Contains(t, scopeStr, "storage.read:/testuser",
		"$USER template should expand in storage.read scope")

	// ---- Step 7: What the token authorizes at the origin ----
	// Checked with raw requests to the origin, not client.DoPut/DoGet: the
	// in-process client can mint its own token from the server's issuer key,
	// so a client transfer succeeds whatever token it is handed.
	testContent := "Hello from the client device code E2E test!"
	status, body := originDataRequest(t, httpClient, http.MethodPut,
		"/data/testuser/client_e2e_test.txt", accessToken, []byte(testContent))
	requireWriteAccepted(t, status, body, "PUT to /data/testuser with the device-code token")
	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/data/testuser/client_e2e_test.txt", accessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET from /data/testuser with the device-code token: %s", body)
	assert.Equal(t, testContent, body, "Downloaded content should match")
	assertTokenScopedToTestUser(t, httpClient, accessToken, "the device-code token")
	t.Log("Origin accepted the device-code token for /data/testuser and refused it elsewhere")

	// ---- Step 8: Token refresh via oauth2.RetrieveToken (refresh_token grant) ----
	refreshValues := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	refreshedTok, err := oauth2.RetrieveToken(ctx, dcrResp.ClientID, dcrResp.ClientSecret,
		issuerMeta.TokenURL, refreshValues)
	require.NoError(t, err, "Token refresh should succeed")
	require.NotEmpty(t, refreshedTok.AccessToken, "Refreshed access token must not be empty")
	assert.NotEqual(t, accessToken, refreshedTok.AccessToken,
		"Refreshed token should differ from original")
	t.Logf("Refresh OK: new access_token length=%d", len(refreshedTok.AccessToken))

	// Prove the origin accepts the refreshed token within its scope.
	refreshContent := "Content uploaded with refreshed token"
	status, body = originDataRequest(t, httpClient, http.MethodPut,
		"/data/testuser/refreshed.txt", refreshedTok.AccessToken, []byte(refreshContent))
	requireWriteAccepted(t, status, body, "PUT to /data/testuser with the refreshed token")
	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/data/testuser/refreshed.txt", refreshedTok.AccessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET from /data/testuser with the refreshed token: %s", body)
	assert.Equal(t, refreshContent, body)
	assertTokenScopedToTestUser(t, httpClient, refreshedTok.AccessToken, "the refreshed token")
	t.Log("Refreshed token verified at the origin")

	t.Log("Client device code E2E complete: discovery, DCR, device auth, token exchange, origin authorization, refresh — all verified via client library functions")
}

// deviceCodeGrantSupported checks if the device code grant type is in the list.
func deviceCodeGrantSupported(grants []string) bool {
	for _, g := range grants {
		if g == "urn:ietf:params:oauth:grant-type:device_code" {
			return true
		}
	}
	return false
}

// setupFedAndUsers creates a federation with an embedded issuer, htpasswd, and
// groups. Returns the FedTest, the test user password, and the storage
// directory of the /data export.
func setupFedAndUsers(t *testing.T) (ft *fed_test_utils.FedTest, testUserPassword string, dataDir string) {
	t.Helper()
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })

	htpasswdDir := t.TempDir()
	htpasswdFile := filepath.Join(htpasswdDir, "htpasswd")
	adminPassword := randomString(16)
	testUserPassword = randomString(16)

	adminHash, err := bcrypt.GenerateFromPassword([]byte(adminPassword), bcrypt.DefaultCost)
	require.NoError(t, err)
	testUserHash, err := bcrypt.GenerateFromPassword([]byte(testUserPassword), bcrypt.DefaultCost)
	require.NoError(t, err)

	htpasswdContent := fmt.Sprintf("admin:%s\ntestuser:%s\n", string(adminHash), string(testUserHash))
	require.NoError(t, os.WriteFile(htpasswdFile, []byte(htpasswdContent), 0600))
	require.NoError(t, param.Server_UIPasswordFile.Set(htpasswdFile))

	groupFileDir := t.TempDir()
	groupFilePath := filepath.Join(groupFileDir, "groups.json")
	require.NoError(t, os.WriteFile(groupFilePath, []byte(`{"testuser": [], "admin": []}`), 0600))
	require.NoError(t, param.Issuer_GroupSource.Set("file"))
	require.NoError(t, param.Issuer_GroupFile.Set(groupFilePath))

	ft = fed_test_utils.NewFedTest(t, clientDeviceCodeOriginConfig)
	require.NotNil(t, ft)

	// NewFedTest gives the export a temporary storage directory of its own.
	for _, export := range ft.Exports {
		if export.FederationPrefix == "/data" {
			dataDir = export.StoragePrefix
		}
	}
	require.NotEmpty(t, dataDir, "the /data export should have a storage directory")

	// testuser's own directory, which its tokens may write to, and another
	// user's file, which they must not be able to read.  The file exists so
	// that a wrongly authorized GET would return 200, not 404.
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "testuser"), 0755))
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "otheruser"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "otheruser", "secret.txt"), []byte("top secret"), 0644))
	return
}

// assertTokenScopedToTestUser checks at the origin that token, issued to
// testuser, is refused for another user's file under /data.  The positive
// half -- that it is accepted under /data/testuser -- is up to each caller,
// since what the token may do there depends on the scopes it was issued.
func assertTokenScopedToTestUser(t *testing.T, httpClient *http.Client, token, what string) {
	t.Helper()
	status, _ := originDataRequest(t, httpClient, http.MethodGet, "/data/otheruser/secret.txt", token, nil)
	assertDenied(t, status, "GET of another user's file with "+what)
	status, _ = originDataRequest(t, httpClient, http.MethodPut, "/data/otheruser/intruder.txt", token, []byte("should not land"))
	assertDenied(t, status, "PUT into another user's directory with "+what)
}

// simulateUserApproval logs in as testuser and approves the given device user_code.
// namespace is the federation prefix (e.g. "/data" or "/users") and is used to
// construct the per-namespace issuer URLs under /api/v1.0/issuer/ns/<prefix>.
//
// This simulates the real browser flow:
//  1. GET the device verification API (unauthenticated) — expect redirect to login with returnURL
//  2. POST login to get the login cookie
//  3. GET the device verification API (authenticated) — get JSON with CSRF token
//  4. POST approval as JSON and verify JSON response
func simulateUserApproval(t *testing.T, serverURL, namespace, userCode, password string) {
	t.Helper()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browserClient := &http.Client{
		Transport: config.GetTransport(),
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Step 1: GET the device verification API while unauthenticated.
	// The server should redirect us to the login page with returnURL pointing
	// at the Next.js device verification page.
	nsBase := serverURL + "/api/v1.0/issuer/ns" + namespace
	verifyPageURL := fmt.Sprintf("%s/device?user_code=%s", nsBase, userCode)
	resp, err := browserClient.Get(verifyPageURL)
	require.NoError(t, err)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode,
		"Unauthenticated GET to device page should redirect to login")

	redirectLoc := resp.Header.Get("Location")
	require.NotEmpty(t, redirectLoc, "Redirect should include a Location header")
	redirectURL, err := url.Parse(redirectLoc)
	require.NoError(t, err)
	returnURL := redirectURL.Query().Get("returnURL")
	require.NotEmpty(t, returnURL, "Login redirect should include returnURL query parameter")
	assert.Contains(t, returnURL, "user_code="+userCode,
		"returnURL should reference the device verification page with the user_code")
	t.Logf("Unauthenticated redirect OK: returnURL=%s", returnURL)

	// Step 2: POST login to get the login cookie.
	loginURL := serverURL + "/api/v1.0/auth/login"
	loginForm := url.Values{"user": {"testuser"}, "password": {password}}
	resp, err = browserClient.PostForm(loginURL, loginForm)
	require.NoError(t, err)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Login should succeed")
	t.Log("Login OK as testuser")

	// Step 3: GET the device verification API (now authenticated) to get JSON CSRF token.
	resp, err = browserClient.Get(verifyPageURL)
	require.NoError(t, err)
	pageBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Device verify API should return 200 after login")

	var verifyResp struct {
		CSRFToken string `json:"csrf_token"`
		Namespace string `json:"namespace"`
	}
	require.NoError(t, json.Unmarshal(pageBody, &verifyResp), "GET /device should return valid JSON")
	require.NotEmpty(t, verifyResp.CSRFToken, "CSRF token should be returned in JSON response")

	// Step 4: POST approval as JSON.
	approvePayload, _ := json.Marshal(map[string]string{
		"user_code":  userCode,
		"action":     "approve",
		"csrf_token": verifyResp.CSRFToken,
	})
	resp, err = browserClient.Post(nsBase+"/device", "application/json", bytes.NewReader(approvePayload))
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Approval should return 200: %s", string(body))

	var approveResp struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(body, &approveResp), "POST /device should return valid JSON")
	assert.Equal(t, "approved", approveResp.Status, "Approval response should have status=approved")
}

// TestClientAcquireTokenE2E exercises the full CLI `pelican object put` path
// against the embedded issuer using a forked subprocess.
//
// Running the client as a subprocess is essential: the in-process client
// shares the server's issuer private key, so the generateToken shortcut
// always succeeds, bypassing OAuth2.  A separate process has no access to
// the server's key, forcing the real flow:
//
//	registerClient → oauth2.AcquireToken → AuthDevice → Poll → token → DoPut
//
// The test monitors the subprocess's stderr for the verification URL,
// extracts the user_code, and simulates user approval via HTTP.
func TestClientAcquireTokenE2E(t *testing.T) {
	test_utils.SkipIfShort(t, "device-code flow with long waits on a full federation")
	_, testUserPassword, dataDir := setupFedAndUsers(t)

	serverURL := param.Server_ExternalWebUrl.GetString()
	discoveryURL := param.Federation_DiscoveryUrl.GetString()

	// Get the pelican CLI binary
	cliPath := test_utils.GetPelicanBinary(t)

	// Prepare a local file to upload
	localTmpDir := t.TempDir()
	localFile := filepath.Join(localTmpDir, "acquire_test.txt")
	require.NoError(t, os.WriteFile(localFile, []byte("AcquireToken E2E content"), 0644))

	hostname := param.Server_Hostname.GetString()
	port := param.Server_WebPort.GetInt()
	uploadURL := fmt.Sprintf("pelican://%s:%d/data/testuser/acquire_test.txt", hostname, port)

	// Launch: pelican object put <localfile> <pelican-url>
	// No --token flag ⇒ the client must acquire one via OAuth2.
	credentialFile := filepath.Join(localTmpDir, "client-credentials.pem")
	cmd := exec.Command(cliPath, "object", "put", localFile, uploadURL)
	cmd.Env = append(os.Environ(),
		"PELICAN_FEDERATION_DISCOVERYURL="+discoveryURL,
		"PELICAN_TLSSKIPVERIFY=true",
		"PELICAN_SKIP_TERMINAL_CHECK=1",
		"PELICAN_LOGGING_DISABLEPROGRESSBARS=true",
		// Point the client credential file at a fresh temp location so the
		// subprocess doesn't pick up (and try to decrypt) a pre-existing
		// encrypted credential file from the user's home directory.
		"PELICAN_CLIENT_CREDENTIALFILE="+credentialFile,
		// With no terminal to ask for a wallet password, store the wallet
		// unencrypted so the client keeps the tokens it acquires and the
		// test can read them back.
		"PELICAN_CLIENT_NOPASSWORD=1",
	)

	stderrPipe, err := cmd.StderrPipe()
	require.NoError(t, err)
	stdoutPipe, err := cmd.StdoutPipe()
	require.NoError(t, err)

	require.NoError(t, cmd.Start(), "failed to start pelican subprocess")

	// Drain stdout in the background so the pipe doesn't block.
	go func() {
		scanner := bufio.NewScanner(stdoutPipe)
		for scanner.Scan() {
			t.Logf("CLI stdout: %s", scanner.Text())
		}
	}()

	// Monitor stderr for verification URLs containing user codes.
	// The CLI may trigger multiple device code flows (e.g. one for
	// storage.create, another for storage.read used by the pre-upload
	// PROPFIND check), so we must approve every code that appears.
	userCodeCh := make(chan string, 4)
	go func() {
		scanner := bufio.NewScanner(stderrPipe)
		userCodeRe := regexp.MustCompile(`user_code=([A-Z0-9-]+)`)
		for scanner.Scan() {
			line := scanner.Text()
			t.Logf("CLI stderr: %s", line)
			if matches := userCodeRe.FindStringSubmatch(line); len(matches) > 1 {
				userCodeCh <- matches[1]
			}
		}
		close(userCodeCh)
	}()

	// Keep approving user codes until the subprocess exits or we time out.
	cmdDone := make(chan error, 1)
	go func() { cmdDone <- cmd.Wait() }()

	approvalTimeout := time.After(120 * time.Second)
	approvedCount := 0
	exited := false
	for {
		select {
		case userCode, ok := <-userCodeCh:
			if !ok {
				goto done // stderr closed (subprocess exited)
			}
			approvedCount++
			t.Logf("Intercepted user_code #%d from CLI stderr: %s", approvedCount, userCode)
			simulateUserApproval(t, serverURL, "/data", userCode, testUserPassword)
		case err = <-cmdDone:
			exited = true
			goto done
		case <-approvalTimeout:
			_ = cmd.Process.Kill()
			t.Fatal("Timed out waiting for CLI to complete")
		}
	}
done:
	// stderr reaches EOF when the subprocess exits, which can be before
	// cmd.Wait reports how it exited.
	if !exited {
		select {
		case err = <-cmdDone:
		case <-approvalTimeout:
			_ = cmd.Process.Kill()
			t.Fatal("Timed out waiting for CLI to exit")
		}
	}
	require.True(t, approvedCount > 0, "expected at least one user_code to approve")
	require.NoError(t, err, "pelican object put should succeed via the OAuth2 device code flow")
	t.Logf("CLI subprocess completed successfully — approved %d device code(s)", approvedCount)

	// The upload landed in testuser's directory.
	content, err := os.ReadFile(filepath.Join(dataDir, "testuser", "acquire_test.txt"))
	require.NoError(t, err, "the uploaded file should exist at the origin")
	assert.Equal(t, "AcquireToken E2E content", string(content),
		"Uploaded content must match the local file")

	// The tokens the client acquired, read back from its wallet, are what
	// authorize testuser's path, and nothing outside it.  The subprocess
	// cannot mint its own token (it has no access to the server's issuer
	// key), but the origin is checked directly anyway so the claim does not
	// rest on that.
	httpClient := &http.Client{Transport: config.GetTransport()}
	nsIssuer := serverURL + "/api/v1.0/issuer/ns/data"
	acquired := clientWalletAccessTokens(t, credentialFile)
	require.NotEmpty(t, acquired, "the client should have stored the tokens it acquired")
	createChecked := false
	for i, tok := range acquired {
		claims := decodeJWTClaims(t, tok)
		assert.Equal(t, "testuser", claims["sub"], "acquired token %d should be issued to testuser", i)
		assert.Equal(t, nsIssuer, claims["iss"], "acquired token %d should come from the /data issuer", i)
		scopes := strings.Fields(extractScopeString(claims))
		t.Logf("Acquired token %d scopes: %v", i, scopes)
		what := fmt.Sprintf("the client-acquired token %d", i)
		for _, scope := range scopes {
			if !strings.HasPrefix(scope, "storage.") {
				continue
			}
			assert.True(t, strings.HasSuffix(scope, ":/testuser") || strings.Contains(scope, ":/testuser/"),
				"%s should only carry scopes under /testuser, got %q", what, scope)
			switch {
			case strings.HasPrefix(scope, "storage.create:"):
				name := fmt.Sprintf("acquired_token_%d.txt", i)
				status, body := originDataRequest(t, httpClient, http.MethodPut,
					"/data/testuser/"+name, tok, []byte(what))
				requireWriteAccepted(t, status, body, "PUT to /data/testuser with "+what)
				written, err := os.ReadFile(filepath.Join(dataDir, "testuser", name))
				require.NoError(t, err)
				assert.Equal(t, what, string(written))
				createChecked = true
			case strings.HasPrefix(scope, "storage.read:"):
				status, body := originDataRequest(t, httpClient, http.MethodGet,
					"/data/testuser/acquire_test.txt", tok, nil)
				require.Equal(t, http.StatusOK, status, "GET of the uploaded file with %s: %s", what, body)
				assert.Equal(t, "AcquireToken E2E content", body)
			}
		}
		assertTokenScopedToTestUser(t, httpClient, tok, what)
	}
	assert.True(t, createChecked, "the client should have acquired a token with a storage.create scope for its upload")
	t.Log("Client-acquired tokens verified at the origin — full CLI device code E2E passed")
}

// clientWalletAccessTokens returns every access token in the unencrypted
// client credential wallet at path, as the CLI writes it when
// PELICAN_CLIENT_NOPASSWORD is set.
func clientWalletAccessTokens(t *testing.T, path string) []string {
	t.Helper()
	contents, err := os.ReadFile(path)
	require.NoError(t, err, "the client should have written its credential wallet")

	var key ed25519.PrivateKey
	var sealed []byte
	for rest := contents; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoError(t, err)
			var ok bool
			key, ok = parsed.(ed25519.PrivateKey)
			require.True(t, ok, "wallet key should be ed25519, got %T", parsed)
		case "ENCRYPTED PRIVATE KEY":
			t.Fatal("the wallet is password-protected; expected it to be stored unencrypted")
		case "ENCRYPTED CONFIG":
			sealed = block.Bytes
		}
	}
	require.NotNil(t, key, "wallet should contain its key")
	require.NotNil(t, sealed, "wallet should contain its sealed config")

	sk := config.ConvertX25519Key(key)
	pkSlice, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	require.NoError(t, err)
	var pk [32]byte
	copy(pk[:], pkSlice)
	opened, ok := box.OpenAnonymous(nil, sealed, &pk, &sk)
	require.True(t, ok, "failed to open the wallet's sealed config")

	var creds config.CredentialConfig
	require.NoError(t, yaml.Unmarshal(opened, &creds))
	feds := []*config.FederationCredentials{&creds.OSDF}
	for _, fed := range creds.Federation {
		feds = append(feds, fed)
	}
	var tokens []string
	for _, fed := range feds {
		if fed == nil {
			continue
		}
		for _, entry := range fed.OauthClient {
			for _, tok := range entry.Tokens {
				if tok.AccessToken != "" {
					tokens = append(tokens, tok.AccessToken)
				}
			}
		}
	}
	return tokens
}

// TestClientAcquireTokenScopeE2E verifies that the scope computation in
// oauth2.AcquireToken produces scopes that the embedded issuer accepts.
// This specifically tests the path where storageScopes are joined with
// spaces into a single string (e.g. "storage.create:/testuser storage.read:/testuser")
// and passed as one entry in the Scopes slice.
func TestClientAcquireTokenScopeE2E(t *testing.T) {
	ft, testUserPassword, _ := setupFedAndUsers(t)
	serverURL := param.Server_ExternalWebUrl.GetString()

	// Discover the /data namespace issuer the director advertises, not the
	// origin's bare web URL.
	issuerMeta, err := config.GetIssuerMetadata(serverURL + "/api/v1.0/issuer/ns/data")
	require.NoError(t, err)

	// Register a client (same as registerClient)
	drcp := oauth2.DCRPConfig{
		ClientRegistrationEndpointURL: issuerMeta.RegistrationURL,
		Transport:                     config.GetTransport(),
		Metadata: oauth2.Metadata{
			TokenEndpointAuthMethod: "client_secret_basic",
			GrantTypes:              []string{"refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
			ResponseTypes:           []string{"code"},
			ClientName:              "OSDF Command Line Client",
			Scopes:                  []string{"offline_access", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"},
		},
	}
	dcrResp, err := drcp.Register()
	require.NoError(t, err)

	// Use the exact scope format that oauth2.AcquireToken builds:
	// storage scopes joined into a single string
	joinedStorageScope := strings.Join([]string{
		"storage.create:/testuser",
		"storage.read:/testuser",
	}, " ")
	oauth2Config := oauth2.Config{
		ClientID:     dcrResp.ClientID,
		ClientSecret: dcrResp.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:       issuerMeta.AuthURL,
			TokenURL:      issuerMeta.TokenURL,
			DeviceAuthURL: issuerMeta.DeviceAuthURL,
		},
		// This matches how oauth2.AcquireToken builds the scope list:
		// ["wlcg", "offline_access", "storage.create:/path storage.read:/path"]
		Scopes: []string{"wlcg", "offline_access", joinedStorageScope},
	}

	httpClient := &http.Client{Transport: config.GetTransport()}
	ctx := context.WithValue(ft.Ctx, oauth2.HTTPClient, httpClient)

	deviceAuth, err := oauth2Config.AuthDevice(ctx)
	require.NoError(t, err, "AuthDevice with joined storage scopes should succeed")
	require.NotEmpty(t, deviceAuth.DeviceCode)
	t.Logf("AuthDevice with joined scopes OK: user_code=%s", deviceAuth.UserCode)

	// Approve
	simulateUserApproval(t, serverURL, "/data", deviceAuth.UserCode, testUserPassword)

	// Poll for token
	pollValues := url.Values{
		"client_id":   {dcrResp.ClientID},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceAuth.DeviceCode},
	}

	var accessToken string
	require.Eventually(t, func() bool {
		tok, err := oauth2.RetrieveToken(ctx, dcrResp.ClientID, dcrResp.ClientSecret,
			issuerMeta.TokenURL, pollValues)
		if err != nil {
			return false
		}
		accessToken = tok.AccessToken
		return true
	}, 30*time.Second, 2*time.Second)

	require.NotEmpty(t, accessToken)

	// Validate scopes
	nsIssuer := serverURL + "/api/v1.0/issuer/ns/data"
	claims := validateWLCGToken(t, accessToken, nsIssuer)
	assert.Equal(t, "testuser", claims["sub"])
	scopeStr := extractScopeString(claims)
	assert.Contains(t, scopeStr, "storage.create:/testuser",
		"Token should have storage.create:/testuser scope from joined scope format")
	assert.Contains(t, scopeStr, "storage.read:/testuser",
		"Token should have storage.read:/testuser scope from joined scope format")
	t.Log("Joined scope format test passed")

	// Check what the token authorizes with raw requests to the origin; the
	// in-process client would mint its own token if this one fell short.
	status, body := originDataRequest(t, httpClient, http.MethodPut,
		"/data/testuser/scope_test.txt", accessToken, []byte("scope test content"))
	requireWriteAccepted(t, status, body, "PUT to /data/testuser with the joined-scope token")
	status, body = originDataRequest(t, httpClient, http.MethodGet,
		"/data/testuser/scope_test.txt", accessToken, nil)
	require.Equal(t, http.StatusOK, status, "GET from /data/testuser with the joined-scope token: %s", body)
	assert.Equal(t, "scope test content", body)
	assertTokenScopedToTestUser(t, httpClient, accessToken, "the joined-scope token")
	t.Log("Joined-scope token accepted by the origin for /data/testuser only")
}
