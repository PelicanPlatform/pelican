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

package issuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	jwtpkg "github.com/lestrrat-go/jwx/v2/jwt"
	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/test_utils"
)

const (
	testUser      = "testuser"
	testUserID    = "testuser"
	testClientID  = "test-integration-client"
	testSecret    = "test-client-secret"
	testRedirect  = "https://localhost/callback"
	testNamespace = "/test/ns"
)

var testGroups = []string{"/collab/analysis", "/collab/production"}

// setupIntegration creates an in-memory test environment: provider, Gin engine,
// and httptest server. The engine has auth middleware that injects testUser.
func setupIntegration(t *testing.T) (*OIDCProvider, *httptest.Server) {
	provider, _, ts := setupIntegrationWithRegistry(t)
	return provider, ts
}

// setupIntegrationWithRegistry is like setupIntegration but also returns the
// ProviderRegistry, allowing tests to manipulate shared state like the
// registration rate limiter.
func setupIntegrationWithRegistry(t *testing.T) (*OIDCProvider, *ProviderRegistry, *httptest.Server) {
	t.Helper()
	return setupIntegrationAt(t, func() string { return IssuerURLForNamespace(testNamespace) })
}

// setupIntegrationAt is setupIntegrationWithRegistry for a provider whose issuer
// URL is issuerURLFn(), evaluated once the server configuration is in place.
func setupIntegrationAt(t *testing.T, issuerURLFn func() string) (*OIDCProvider, *ProviderRegistry, *httptest.Server) {
	t.Helper()

	// Reset config and set up signing key
	config.ResetConfig()
	t.Cleanup(func() { config.ResetConfig() })

	tmpDir := t.TempDir()
	require.NoError(t, param.IssuerKey.Set(filepath.Join(tmpDir, "issuer.jwk")))
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://test-origin.example.com"))

	// Set up authorization templates so scope mapping works
	require.NoError(t, param.Issuer_AuthorizationTemplates.Set([]map[string]interface{}{
		{
			"actions": []string{"read"},
			"prefix":  "/data/analysis",
			"groups":  []string{"/collab/analysis"},
		},
		{
			"actions": []string{"read", "write"},
			"prefix":  "/data/production",
			"groups":  []string{"/collab/production"},
		},
	}))
	require.NoError(t, oa4mp.InitAuthzRules())

	// Create SQLite database with OIDC tables
	dbPath := filepath.Join(tmpDir, "test-integration.sqlite")
	db, err := dbutils.InitSQLiteDB(dbPath)
	require.NoError(t, err)

	sqlDB, err := db.DB()
	require.NoError(t, err)
	// Close the database when the test finishes so the file handle is
	// released before t.TempDir cleanup (required on Windows).
	t.Cleanup(func() { sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	gracePeriod := 5 * time.Minute
	issuerURL := issuerURLFn()
	provider, err := NewOIDCProvider(db, issuerURL, gracePeriod, testNamespace)
	require.NoError(t, err)

	// Register a test client with known secret
	err = provider.EnsureClient(context.Background(), testClientID, testSecret, []string{testRedirect})
	require.NoError(t, err)

	// Build a Gin engine with routes and auth middleware that injects test user
	gin.SetMode(gin.TestMode)
	engine := gin.New()

	// Middleware that injects the hardcoded test user for auth-protected endpoints
	engine.Use(func(c *gin.Context) {
		c.Set("User", testUser)
		c.Set("UserId", testUserID)
		c.Set("Groups", testGroups)
		c.Next()
	})

	registry := NewProviderRegistry()
	registry.Register(testNamespace, provider)
	RegisterRoutesWithMiddleware(engine, registry)

	ts := httptest.NewTLSServer(engine)
	t.Cleanup(ts.Close)

	return provider, registry, ts
}

// newTestClientWithJar creates a test HTTP client from the TLS test server
// with a cookie jar attached, needed for CSRF-protected endpoints.
func newTestClientWithJar(t *testing.T, ts *httptest.Server) *http.Client {
	t.Helper()
	client := ts.Client()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client.Jar = jar
	return client
}

// approveDeviceCode performs the full CSRF-protected device code approval flow:
// 1. GETs the device verification page to receive the CSRF cookie
// 2. Extracts the CSRF token from the cookie jar
// 3. POSTs approval with both the cookie (automatic) and the form field
func approveDeviceCode(t *testing.T, httpClient *http.Client, baseURL, userCode string) *http.Response {
	t.Helper()

	// GET the device page to receive the CSRF cookie
	verifyURL := baseURL + "/api/v1.0/issuer/ns/test/ns/device?user_code=" + url.QueryEscape(userCode)
	getResp, err := httpClient.Get(verifyURL)
	require.NoError(t, err)
	getResp.Body.Close()

	// Extract the CSRF token from the cookie jar (must use the cookie's path)
	cookieURL, err := url.Parse(baseURL + "/api/v1.0/issuer/ns/test/ns/device")
	require.NoError(t, err)
	var csrfToken string
	for _, c := range httpClient.Jar.Cookies(cookieURL) {
		if c.Name == "csrf_token" {
			csrfToken = c.Value
			break
		}
	}
	require.NotEmpty(t, csrfToken, "CSRF cookie should be set after GET /device")

	// POST approval with CSRF token in form field (cookie is sent automatically)
	approveForm := url.Values{
		"user_code":  {userCode},
		"action":     {"approve"},
		"csrf_token": {csrfToken},
	}
	approveResp, err := httpClient.PostForm(baseURL+"/api/v1.0/issuer/ns/test/ns/device", approveForm)
	require.NoError(t, err)
	return approveResp
}

// ---- WLCG Token Validation Helpers ----

// validateWLCGToken parses and validates a JWT as a WLCG token.
// It checks for required claims: iss, sub, iat, exp, scope, wlcg.ver.
func validateWLCGToken(t *testing.T, tokenStr string, provider *OIDCProvider) jwtpkg.Token {
	t.Helper()

	// Build JWK from provider's public key
	pubKey, err := jwk.FromRaw(provider.PrivateKey().Public())
	require.NoError(t, err)
	alg := jwa.KeyAlgorithmFrom(provider.signingAlgorithm())
	require.NoError(t, pubKey.Set(jwk.AlgorithmKey, alg))
	require.NoError(t, pubKey.Set(jwk.KeyUsageKey, "sig"))

	// Parse and verify the token using the single key
	tok, err := jwtpkg.Parse([]byte(tokenStr),
		jwtpkg.WithKey(alg, pubKey),
		jwtpkg.WithValidate(false))
	require.NoError(t, err, "failed to parse JWT")

	// Basic JWT claims
	assert.NotEmpty(t, tok.Issuer(), "iss claim should be present")
	assert.Equal(t, provider.Issuer(), tok.Issuer(), "iss should match provider issuer")
	assert.NotEmpty(t, tok.Subject(), "sub claim should be present")
	assert.False(t, tok.IssuedAt().IsZero(), "iat claim should be present")
	assert.False(t, tok.Expiration().IsZero(), "exp claim should be present")
	assert.True(t, tok.Expiration().After(time.Now()), "token should not be expired")

	// WLCG requires an audience claim
	assert.Contains(t, tok.Audience(), WLCGAudienceAny,
		"aud claim should contain the WLCG wildcard audience")

	return tok
}

// ---- Integration Tests ----

func TestIntegrationAuthorizationCodeGrant(t *testing.T) {
	provider, ts := setupIntegration(t)

	httpClient := ts.Client()
	// Don't follow redirects - we need to capture the authorization code
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Step 1: Authorization request with PKCE
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid offline_access storage.read:/data/analysis"},
		"state":                 {"test-state-123"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)

	// Read any body for debugging
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// Should redirect to the redirect_uri with a code (fosite uses 303 See Other)
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound,
		"authorize endpoint should redirect, got %d: %s", resp.StatusCode, string(bodyBytes))

	location := resp.Header.Get("Location")
	require.NotEmpty(t, location, "redirect should have Location header")

	redirectURL, err := url.Parse(location)
	require.NoError(t, err)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code, "redirect should contain authorization code, got location: %s", location)
	assert.Equal(t, "test-state-123", redirectURL.Query().Get("state"),
		"state parameter should be echoed back")

	// Step 2: Exchange code for tokens
	tokenResp := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)

	accessToken, ok := tokenResp["access_token"].(string)
	require.True(t, ok && accessToken != "", "should receive access_token")

	refreshToken, ok := tokenResp["refresh_token"].(string)
	require.True(t, ok && refreshToken != "", "should receive refresh_token (offline_access requested)")

	tokenType, _ := tokenResp["token_type"].(string)
	assert.Equal(t, "bearer", strings.ToLower(tokenType))

	// Step 3: Validate the access token is a valid WLCG token
	tok := validateWLCGToken(t, accessToken, provider)
	assert.Equal(t, testUser, tok.Subject(), "subject should be the test user")

	// Check for scope claim in the token (either top-level or in extra claims)
	scopeClaim, _ := tok.Get("scope")
	if scopeStr, ok := scopeClaim.(string); ok {
		assert.Contains(t, scopeStr, "storage.read:/data/analysis",
			"access token should contain the granted storage scope")
	}

	// Check wlcg.ver claim
	wlcgVer, ok := tok.Get("wlcg.ver")
	assert.True(t, ok, "WLCG token should have wlcg.ver claim")
	assert.Equal(t, "1.0", wlcgVer, "wlcg.ver should be 1.0")

	// Step 4: Refresh the token
	refreshResp := refreshTokens(t, ts, httpClient, refreshToken)
	newAccessToken, ok := refreshResp["access_token"].(string)
	require.True(t, ok && newAccessToken != "", "refresh should return new access_token")

	// The new access token should also be a valid WLCG token
	validateWLCGToken(t, newAccessToken, provider)

	// Check the refreshed token still gets a refresh token
	newRefreshToken, ok := refreshResp["refresh_token"].(string)
	require.True(t, ok && newRefreshToken != "",
		"refresh response should contain a new refresh_token")

	// Step 5: Refresh again using the NEW refresh token to prove the chain works
	secondRefreshResp := refreshTokens(t, ts, httpClient, newRefreshToken)
	secondAccessToken, ok := secondRefreshResp["access_token"].(string)
	require.True(t, ok && secondAccessToken != "",
		"second refresh should return new access_token")
	validateWLCGToken(t, secondAccessToken, provider)
}

func TestIntegrationDeviceCodeGrant(t *testing.T) {
	provider, ts := setupIntegration(t)
	httpClient := newTestClientWithJar(t, ts)

	// Step 1: Request device authorization
	form := url.Values{
		"client_id":     {testClientID},
		"client_secret": {testSecret},
		"scope":         {"openid offline_access storage.read:/data/analysis"},
	}
	resp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/device_authorization", form)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var deviceResp DeviceAuthorizationResponse
	require.NoError(t, json.Unmarshal(body, &deviceResp))

	assert.NotEmpty(t, deviceResp.DeviceCode, "should return device_code")
	assert.NotEmpty(t, deviceResp.UserCode, "should return user_code")
	assert.True(t, deviceResp.ExpiresIn > 0, "should have positive expires_in")
	assert.Contains(t, deviceResp.VerificationURI, "/view/issuer/device")

	// Step 2: Before approval, polling should return authorization_pending
	tokenForm := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceResp.DeviceCode},
		"client_id":     {testClientID},
		"client_secret": {testSecret},
	}
	tokenResp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/token", tokenForm)
	require.NoError(t, err)

	tokenBody, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()

	var pendingErr map[string]interface{}
	require.NoError(t, json.Unmarshal(tokenBody, &pendingErr))
	assert.Equal(t, "authorization_pending", pendingErr["error"],
		"polling before approval should return authorization_pending")

	// Step 3: Approve the device code (simulating user visiting verification URL)
	approveResp := approveDeviceCode(t, httpClient, ts.URL, deviceResp.UserCode)
	assert.Equal(t, http.StatusOK, approveResp.StatusCode)
	approveResp.Body.Close()

	// Reset the polling timestamp so Step 4 doesn't hit the RFC 8628 §3.5
	// slow_down rate limit from the poll in Step 2.
	require.NoError(t, provider.Storage().db.Exec(
		`UPDATE oidc_device_codes SET last_polled_at = ? WHERE device_code = ?`,
		time.Now().Add(-10*time.Second), deviceResp.DeviceCode,
	).Error)

	// Step 4: Poll again - should now succeed
	tokenResp2, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/token", tokenForm)
	require.NoError(t, err)

	tokenBody2, _ := io.ReadAll(tokenResp2.Body)
	tokenResp2.Body.Close()

	var tokenResult map[string]interface{}
	require.NoError(t, json.Unmarshal(tokenBody2, &tokenResult))

	accessToken, ok := tokenResult["access_token"].(string)
	require.True(t, ok && accessToken != "", "should receive access_token after device approval")

	// Step 5: Validate the token is a valid WLCG token
	tok := validateWLCGToken(t, accessToken, provider)
	assert.Equal(t, testUser, tok.Subject(), "device grant token subject should be the approved user")

	wlcgVer, ok := tok.Get("wlcg.ver")
	assert.True(t, ok, "device grant token should have wlcg.ver claim")
	assert.Equal(t, "1.0", wlcgVer)
}

func TestIntegrationDynamicClientRegistration(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	// Register a new client (use loopback redirect URI as required by
	// RFC 8252 §7.3 when Issuer.RedirectUris is not configured)
	regBody := `{
		"redirect_uris": ["http://127.0.0.1:8080/callback"],
		"grant_types": ["authorization_code", "refresh_token"],
		"response_types": ["code"],
		"client_name": "My Test App"
	}`

	resp, err := httpClient.Post(
		ts.URL+"/api/v1.0/issuer/ns/test/ns/oidc-cm",
		"application/json",
		strings.NewReader(regBody),
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var regResult map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &regResult))

	assert.NotEmpty(t, regResult["client_id"], "registered client should have client_id")
	assert.NotEmpty(t, regResult["client_secret"], "registered client should have client_secret")
	assert.Equal(t, "My Test App", regResult["client_name"])
	// The client may be granted staging, so that archive commands work
	// with tokens from this issuer.
	scope, _ := regResult["scope"].(string)
	assert.Contains(t, strings.Fields(scope), "storage.stage:/")
}

func TestIntegrationIssuerDiscovery(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	resp, err := httpClient.Get(ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/openid-configuration")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var discovery map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &discovery))

	serviceURI := ServiceURIForNamespace(IssuerURL(), testNamespace)

	assert.Equal(t, IssuerURLForNamespace(testNamespace), discovery["issuer"])
	assert.Equal(t, serviceURI+"/token", discovery["token_endpoint"])
	assert.Equal(t, serviceURI+"/authorize", discovery["authorization_endpoint"])
	assert.Equal(t, serviceURI+"/device_authorization", discovery["device_authorization_endpoint"])
	assert.Equal(t, serviceURI+"/.well-known/issuer.jwks", discovery["jwks_uri"])
	assert.Contains(t, discovery["scopes_supported"], "storage.stage:/")

	// Verify that the advertised signing algorithm matches the actual key type.
	// This is critical: if the discovery document says RS256 but we sign with ES256,
	// relying parties will reject our tokens.
	algs, ok := discovery["id_token_signing_alg_values_supported"].([]interface{})
	require.True(t, ok, "id_token_signing_alg_values_supported should be present")
	require.Len(t, algs, 1)
	assert.Equal(t, "ES256", algs[0], "discovery signing algorithm should match actual ECDSA P-256 key")
}

// TestIntegrationCORSHeaders verifies that browser-based applications can read
// the issuer endpoints cross-origin: the public discovery document is readable
// from any origin, while the credentialed endpoints only accept origins that
// are registered in Issuer.RedirectUris.
func TestIntegrationCORSHeaders(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	const browserOrigin = "https://app.example.com"
	require.NoError(t, param.Issuer_RedirectUris.Set([]string{browserOrigin + "/callback"}))

	discoveryURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/openid-configuration"
	jwksURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"
	tokenURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/token"

	t.Run("discovery is readable from any origin", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, discoveryURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://some-unregistered-site.example.org")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("discovery preflight is allowed from any origin", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodOptions, discoveryURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://some-unregistered-site.example.org")
		req.Header.Set("Access-Control-Request-Method", http.MethodGet)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"))
	})

	// The per-namespace discovery document advertises the per-namespace JWKS
	// as its jwks_uri, so a browser client reads discovery and then fetches
	// this immediately. If the JWKS is not readable from the same origins as
	// discovery, that second fetch fails and the client cannot validate any
	// token signature.
	t.Run("namespace JWKS is readable from any origin", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, jwksURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://some-unregistered-site.example.org")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("namespace JWKS preflight is allowed from any origin", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodOptions, jwksURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://some-unregistered-site.example.org")
		req.Header.Set("Access-Control-Request-Method", http.MethodGet)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("credentialed path ending in the JWKS suffix is not wildcarded", func(t *testing.T) {
		// The same crafted-path concern as the discovery suffix below: an
		// attacker-controlled client id ending in ".well-known/issuer.jwks"
		// dispatches to the credentialed client-configuration read, which must
		// not inherit the JWKS endpoint's allow-any-origin header.
		craftedURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/oidc-cm/x" + "/.well-known/issuer.jwks"
		req, err := http.NewRequest(http.MethodGet, craftedURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://evil.example.org")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("preflight from a registered origin is allowed", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodOptions, tokenURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", browserOrigin)
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Equal(t, browserOrigin, resp.Header.Get("Access-Control-Allow-Origin"))
		assert.Contains(t, resp.Header.Get("Access-Control-Allow-Methods"), "POST")
		assert.Equal(t, "Origin", resp.Header.Get("Vary"),
			"allowed responses vary by Origin, so caches must not share them across sites")
	})

	t.Run("preflight from an unregistered origin gets no allow-origin", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodOptions, tokenURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://evil.example.org")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "Origin", resp.Header.Get("Vary"),
			"denied responses also vary by Origin, so caches must not serve them to allowed sites")
	})

	t.Run("actual response from a registered origin echoes the origin", func(t *testing.T) {
		// A failed token request still carries the CORS headers: the
		// middleware runs before the handler, so the browser can read the
		// OAuth error body (per RFC 6749 error responses are part of the
		// protocol) instead of masking it as an opaque network error.
		req, err := http.NewRequest(http.MethodPost, tokenURL,
			strings.NewReader("grant_type=authorization_code"))
		require.NoError(t, err)
		req.Header.Set("Origin", browserOrigin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, browserOrigin, resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("origin matching is case-insensitive in scheme and host", func(t *testing.T) {
		require.NoError(t, param.Issuer_RedirectUris.Set([]string{"HTTPS://Mixed-Case.Example.COM/callback"}))
		t.Cleanup(func() {
			require.NoError(t, param.Issuer_RedirectUris.Set([]string{browserOrigin + "/callback"}))
		})
		// Browsers normalize the Origin header to lowercase.
		req, err := http.NewRequest(http.MethodOptions, tokenURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://mixed-case.example.com")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, "https://mixed-case.example.com", resp.Header.Get("Access-Control-Allow-Origin"))
	})

	t.Run("credentialed path ending in the discovery suffix is not wildcarded", func(t *testing.T) {
		// GET oidc-cm/<id> is a credentialed RFC 7592 client-configuration
		// read, and <id> is attacker-controlled -- an id ending in
		// ".well-known/openid-configuration" must not inherit the discovery
		// document's allow-any-origin response header.
		craftedURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/oidc-cm/x" + "/.well-known/openid-configuration"
		req, err := http.NewRequest(http.MethodGet, craftedURL, nil)
		require.NoError(t, err)
		req.Header.Set("Origin", "https://evil.example.org")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
	})
}

// TestIntegrationNamespaceJWKS verifies that each namespace issuer
// serves its own JWKS endpoint at .well-known/issuer.jwks.
func TestIntegrationNamespaceJWKS(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"
	resp, err := httpClient.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	nsKIDs := extractWellFormedJWKSKIDs(t, body)
	require.NotEmpty(t, nsKIDs, "JWKS should contain at least one key")

	// The test setup registers no per-namespace IssuerJwks,
	// so the namespace JWKS must contain exactly the server-level keys.
	serverSet, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	serverKIDs := make([]string, 0, serverSet.Len())
	for it := serverSet.Keys(t.Context()); it.Next(t.Context()); {
		serverKIDs = append(serverKIDs, it.Pair().Value.(jwk.Key).KeyID())
	}
	assert.ElementsMatch(t, serverKIDs, nsKIDs)

	// POST to the same URL should fail (JWKS is read-only).
	resp2, err := httpClient.Post(url, "application/json", nil)
	require.NoError(t, err)
	defer resp2.Body.Close()
	assert.GreaterOrEqual(t, resp2.StatusCode, http.StatusBadRequest,
		"POST to the JWKS endpoint should return an HTTP error")
}

func TestIntegrationTokenIntrospection(t *testing.T) {
	provider, ts := setupIntegration(t)
	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Get a token via authorization code flow first
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid storage.read:/data/analysis"},
		"state":                 {"introspect-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")

	tokenResult := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
	accessToken := tokenResult["access_token"].(string)

	// Introspect the token via userinfo
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1.0/issuer/ns/test/ns/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	uiResp, err := httpClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, uiResp.StatusCode)

	body, _ := io.ReadAll(uiResp.Body)
	uiResp.Body.Close()

	var userInfo map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &userInfo))
	assert.Equal(t, testUser, userInfo["sub"])

	_ = provider // provider used for WLCG validation above
}

// T6: Verify state parameter is echoed correctly and missing state is handled
func TestStateParameterValidation(t *testing.T) {
	_, ts := setupIntegration(t)

	t.Run("StateEchoed", func(t *testing.T) {
		httpClient := ts.Client()
		httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}

		codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		codeChallenge := generateCodeChallenge(codeVerifier)

		authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
			"response_type":         {"code"},
			"client_id":             {testClientID},
			"redirect_uri":          {testRedirect},
			"scope":                 {"openid"},
			"state":                 {"my-unique-state-42"},
			"code_challenge":        {codeChallenge},
			"code_challenge_method": {"S256"},
		}.Encode()

		resp, err := httpClient.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

		location := resp.Header.Get("Location")
		redirectURL, _ := url.Parse(location)
		assert.Equal(t, "my-unique-state-42", redirectURL.Query().Get("state"),
			"state parameter should be echoed back verbatim")
	})

	t.Run("EmptyStateOmitted", func(t *testing.T) {
		httpClient := ts.Client()
		httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}

		codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		codeChallenge := generateCodeChallenge(codeVerifier)

		// No state parameter
		authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
			"response_type":         {"code"},
			"client_id":             {testClientID},
			"redirect_uri":          {testRedirect},
			"scope":                 {"openid"},
			"code_challenge":        {codeChallenge},
			"code_challenge_method": {"S256"},
		}.Encode()

		resp, err := httpClient.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

		location := resp.Header.Get("Location")
		redirectURL, _ := url.Parse(location)
		assert.Empty(t, redirectURL.Query().Get("state"),
			"when no state provided, none should be in redirect")
	})
}

// T9: Verify that a wrong PKCE code_verifier is rejected during token exchange
func TestPKCEWrongVerifier(t *testing.T) {
	_, ts := setupIntegration(t)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Obtain an auth code using a valid PKCE challenge
	correctVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(correctVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid"},
		"state":                 {"pkce-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	// Attempt to exchange with a WRONG verifier
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {"completely-wrong-verifier-that-does-not-match"},
	}

	req, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)

	tokenResp, err := httpClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()

	assert.NotEqual(t, http.StatusOK, tokenResp.StatusCode,
		"wrong code_verifier should be rejected, body: %s", string(body))

	var errResult map[string]interface{}
	if json.Unmarshal(body, &errResult) == nil {
		assert.Contains(t, errResult["error"], "invalid_grant",
			"error should indicate an invalid grant")
	}
}

// T10: Verify that invalid client credentials are rejected at the token endpoint
func TestInvalidClientCredentials(t *testing.T) {
	_, ts := setupIntegration(t)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Get a valid auth code first
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid"},
		"state":                 {"cred-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	// Exchange with wrong client secret
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {codeVerifier},
	}

	req, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, "totally-wrong-secret")

	tokenResp, err := httpClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()

	assert.NotEqual(t, http.StatusOK, tokenResp.StatusCode,
		"wrong client secret should be rejected, body: %s", string(body))
}

// T11: Verify that an authorization code cannot be replayed (used twice)
func TestAuthCodeReplay(t *testing.T) {
	_, ts := setupIntegration(t)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Get a valid auth code
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid storage.read:/data/analysis"},
		"state":                 {"replay-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	// First exchange should succeed
	_ = exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)

	// Second exchange with the same code should fail
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {codeVerifier},
	}

	req, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)

	replayResp, err := httpClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(replayResp.Body)
	replayResp.Body.Close()

	assert.NotEqual(t, http.StatusOK, replayResp.StatusCode,
		"replayed authorization code should be rejected, body: %s", string(body))
}

// T12: Verify that a revoked refresh token (outside grace period) is rejected
func TestRefreshTokenPostGracePeriod(t *testing.T) {
	provider, ts := setupIntegration(t)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Get initial tokens via auth code flow
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid offline_access storage.read:/data/analysis"},
		"state":                 {"chain-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	tokenResult := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
	originalRefresh := tokenResult["refresh_token"].(string)

	// Use the original refresh token (this "rotates" it)
	refreshResult := refreshTokens(t, ts, httpClient, originalRefresh)
	_ = refreshResult["refresh_token"].(string) // new refresh token

	// Backdate the first_used_at on the old refresh token to far in the past,
	// simulating that the grace period has expired.
	// RevokeRefreshTokenMaybeGracePeriod sets first_used_at on active=1 tokens,
	// so we target tokens that have first_used_at set (i.e. have been used).
	provider.storage.db.Exec(
		"UPDATE oidc_refresh_tokens SET first_used_at = ? WHERE first_used_at IS NOT NULL",
		time.Now().Add(-1*time.Hour))

	// Try to use the original (now revoked + past grace) refresh token
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {originalRefresh},
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)

	oldRefreshResp, err := httpClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(oldRefreshResp.Body)
	oldRefreshResp.Body.Close()

	assert.NotEqual(t, http.StatusOK, oldRefreshResp.StatusCode,
		"old refresh token past grace period should be rejected, body: %s", string(body))
}

// T13: Verify broad scope expansion works end-to-end: requesting storage.read:/
// when user only has storage.read:/data/analysis and storage.read:/data/production
// should grant both narrower scopes.
func TestScopeDownscoping(t *testing.T) {
	provider, ts := setupIntegration(t)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Request the broad scope storage.read:/ — user has /data/analysis and /data/production
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid storage.read:/"},
		"state":                 {"broad-scope-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound,
		"authorize should redirect, got %d", resp.StatusCode)

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	// Exchange code for tokens
	tokenResult := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
	accessToken := tokenResult["access_token"].(string)
	require.NotEmpty(t, accessToken)

	// Validate the access token contains both narrower scopes
	tok := validateWLCGToken(t, accessToken, provider)
	scopeClaim, _ := tok.Get("scope")

	// The scope claim may be a string or an array depending on token format
	var scopes []string
	switch v := scopeClaim.(type) {
	case string:
		scopes = strings.Fields(v)
	case []interface{}:
		for _, s := range v {
			if str, ok := s.(string); ok {
				scopes = append(scopes, str)
			}
		}
	default:
		t.Fatalf("unexpected scope claim type: %T", scopeClaim)
	}

	assert.Contains(t, scopes, "storage.read:/data/analysis",
		"broad storage.read:/ should expand to include /data/analysis")
	assert.Contains(t, scopes, "storage.read:/data/production",
		"broad storage.read:/ should expand to include /data/production")

	// Verify the original broad scope was NOT granted verbatim
	for _, s := range scopes {
		assert.NotEqual(t, "storage.read:/", s,
			"the original broad scope storage.read:/ should not appear verbatim")
	}
}

// T7: Verify device code deny flow end-to-end
func TestDeviceCodeDenyFlow(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := newTestClientWithJar(t, ts)

	// Request device authorization
	form := url.Values{
		"client_id":     {testClientID},
		"client_secret": {testSecret},
		"scope":         {"openid"},
	}
	resp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/device_authorization", form)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var deviceResp DeviceAuthorizationResponse
	require.NoError(t, json.Unmarshal(body, &deviceResp))

	// Deny the device code via the verification page (CSRF-protected)
	verifyURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/device?user_code=" + url.QueryEscape(deviceResp.UserCode)
	getResp, err := httpClient.Get(verifyURL)
	require.NoError(t, err)
	getResp.Body.Close()

	// Extract CSRF token from cookie jar
	cookieURL, _ := url.Parse(ts.URL + "/api/v1.0/issuer/ns/test/ns/device")
	var csrfToken string
	for _, c := range httpClient.Jar.Cookies(cookieURL) {
		if c.Name == "csrf_token" {
			csrfToken = c.Value
			break
		}
	}
	require.NotEmpty(t, csrfToken)

	// POST denial
	denyForm := url.Values{
		"user_code":  {deviceResp.UserCode},
		"action":     {"deny"},
		"csrf_token": {csrfToken},
	}
	denyResp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/device", denyForm)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, denyResp.StatusCode)
	denyResp.Body.Close()

	// Reset polling timestamp to avoid slow_down
	// (the GET for the verification page doesn't poll, but let's be safe)

	// Poll the token endpoint — should return access_denied
	tokenForm := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceResp.DeviceCode},
		"client_id":     {testClientID},
		"client_secret": {testSecret},
	}
	tokenResp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/token", tokenForm)
	require.NoError(t, err)
	tokenBody, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()

	var tokenErr map[string]interface{}
	require.NoError(t, json.Unmarshal(tokenBody, &tokenErr))
	assert.Equal(t, "access_denied", tokenErr["error"],
		"denied device code should return access_denied on token poll")
}

// T8: Verify token revocation flow (get token → revoke → userinfo returns error)
func TestTokenRevocationFlow(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Get a valid token via authorization code flow
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid"},
		"state":                 {"revoke-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()

	location := resp.Header.Get("Location")
	redirectURL, _ := url.Parse(location)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	tokenResult := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
	accessToken := tokenResult["access_token"].(string)

	// Verify the token works first
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1.0/issuer/ns/test/ns/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	uiResp, err := httpClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, uiResp.StatusCode)
	uiResp.Body.Close()

	// Revoke the access token
	revokeForm := url.Values{
		"token":           {accessToken},
		"token_type_hint": {"access_token"},
	}
	revokeReq, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/revoke",
		strings.NewReader(revokeForm.Encode()))
	revokeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeReq.SetBasicAuth(testClientID, testSecret)

	revokeResp, err := httpClient.Do(revokeReq)
	require.NoError(t, err)
	revokeResp.Body.Close()
	assert.Equal(t, http.StatusOK, revokeResp.StatusCode,
		"revocation should succeed")

	// Verify the token no longer works at userinfo
	req2, _ := http.NewRequest("GET", ts.URL+"/api/v1.0/issuer/ns/test/ns/userinfo", nil)
	req2.Header.Set("Authorization", "Bearer "+accessToken)
	uiResp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	assert.NotEqual(t, http.StatusOK, uiResp2.StatusCode,
		"revoked token should no longer be accepted at userinfo")
	uiResp2.Body.Close()
}

// T15: Verify that an invalid/garbage token is rejected at the userinfo endpoint
func TestUserInfoWithInvalidToken(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	t.Run("GarbageToken", func(t *testing.T) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1.0/issuer/ns/test/ns/userinfo", nil)
		req.Header.Set("Authorization", "Bearer not-a-real-token-at-all")

		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()

		assert.NotEqual(t, http.StatusOK, resp.StatusCode,
			"garbage token should be rejected at userinfo")
	})

	t.Run("MissingAuthHeader", func(t *testing.T) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1.0/issuer/ns/test/ns/userinfo", nil)

		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()

		assert.NotEqual(t, http.StatusOK, resp.StatusCode,
			"request without Authorization header should be rejected")
	})
}

// T16: Verify that approving an expired device code results in an error
func TestDeviceCodeExpiry(t *testing.T) {
	provider, ts := setupIntegration(t)
	httpClient := newTestClientWithJar(t, ts)

	// Request device authorization
	form := url.Values{
		"client_id":     {testClientID},
		"client_secret": {testSecret},
		"scope":         {"openid"},
	}
	resp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/device_authorization", form)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var deviceResp map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &deviceResp))
	deviceCode := deviceResp["device_code"].(string)
	userCode := deviceResp["user_code"].(string)

	// Expire the device code by backdating expires_at
	provider.storage.db.Exec(
		"UPDATE oidc_device_codes SET expires_at = ? WHERE device_code = ?",
		time.Now().Add(-1*time.Hour), deviceCode)

	// Approve should still return a page (the handler may show error or approval page)
	approveResp := approveDeviceCode(t, httpClient, ts.URL, userCode)
	approveResp.Body.Close()

	// But polling for a token should report an expired code
	tokenForm := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {testClientID},
	}
	tokenReq, _ := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(tokenForm.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.SetBasicAuth(testClientID, testSecret)

	tokenResp, err := httpClient.Do(tokenReq)
	require.NoError(t, err)
	tokenBody, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()

	assert.NotEqual(t, http.StatusOK, tokenResp.StatusCode,
		"expired device code should not produce a token, body: %s", string(tokenBody))

	var errResult map[string]interface{}
	if json.Unmarshal(tokenBody, &errResult) == nil {
		errStr, _ := errResult["error"].(string)
		assert.True(t, errStr == "expired_token" || errStr == "invalid_grant" || errStr == "access_denied",
			"error should indicate expired/invalid, got: %s", errStr)
	}
}

// T18: Verify every endpoint in the discovery document is reachable (not 404)
func TestDiscoveryEndpointsReachable(t *testing.T) {
	_, ts := setupIntegration(t)
	httpClient := ts.Client()

	// Fetch discovery document
	resp, err := httpClient.Get(ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/openid-configuration")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var discovery map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &discovery))

	// Map of endpoint keys to their expected HTTP method.
	// POST-only endpoints return 404 for GET in Gin, so we must use POST.
	endpointMethods := map[string]string{
		"authorization_endpoint":        "GET",
		"token_endpoint":                "POST",
		"userinfo_endpoint":             "GET",
		"device_authorization_endpoint": "POST",
		"registration_endpoint":         "POST",
		"revocation_endpoint":           "POST",
		"introspection_endpoint":        "POST",
		"jwks_uri":                      "GET",
	}

	for key, method := range endpointMethods {
		val, ok := discovery[key]
		if !ok {
			continue // endpoint not advertised, skip
		}
		endpoint, ok := val.(string)
		require.True(t, ok, "endpoint %s should be a string URL", key)

		// Replace the issuer hostname with the test server URL
		parsedEndpoint, err := url.Parse(endpoint)
		require.NoError(t, err)
		parsedTS, _ := url.Parse(ts.URL)
		parsedEndpoint.Host = parsedTS.Host
		parsedEndpoint.Scheme = parsedTS.Scheme

		t.Run(key, func(t *testing.T) {
			req, _ := http.NewRequest(method, parsedEndpoint.String(), nil)
			if method == "POST" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			resp.Body.Close()

			assert.NotEqual(t, http.StatusNotFound, resp.StatusCode,
				"endpoint %s (%s %s) should not return 404", key, method, parsedEndpoint.String())
		})
	}
}

// ---- Helper Functions ----

func generateCodeChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func exchangeCodeForTokens(t *testing.T, ts *httptest.Server, client *http.Client, code, codeVerifier string) map[string]interface{} {
	t.Helper()

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {codeVerifier},
	}

	req, err := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)

	resp, err := client.Do(req)
	require.NoError(t, err)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode,
		"token exchange should succeed, body: %s", string(body))

	var result map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &result))
	return result
}

func refreshTokens(t *testing.T, ts *httptest.Server, client *http.Client, refreshToken string) map[string]interface{} {
	t.Helper()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}

	req, err := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)

	resp, err := client.Do(req)
	require.NoError(t, err)

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode,
		"token refresh should succeed, body: %s", string(body))

	var result map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &result))
	return result
}

func TestRefreshTokenUpdatesLastUsedAt(t *testing.T) {
	provider, ts := setupIntegration(t)
	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Disable debounce so every TouchClientLastUsed call writes to DB.
	provider.Storage().TouchDebouncePeriod = 0

	// Verify the static test client has no last_used_at initially.
	record, err := provider.Storage().GetClientRecord(context.Background(), testClientID)
	require.NoError(t, err)
	assert.Nil(t, record.LastUsedAt, "last_used_at should be nil before any usage")

	// Auth code flow to obtain a refresh token.
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid offline_access storage.read:/data/analysis"},
		"state":                 {"last-used-test"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp2, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp2.Body.Close()
	require.True(t, resp2.StatusCode == http.StatusSeeOther || resp2.StatusCode == http.StatusFound)

	location := resp2.Header.Get("Location")
	redirectURL, err := url.Parse(location)
	require.NoError(t, err)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)

	tokenResp := exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
	refreshToken := tokenResp["refresh_token"].(string)
	require.NotEmpty(t, refreshToken)

	// The auth code exchange itself doesn't go through the refresh_token
	// branch, so last_used_at should still be nil.
	record, err = provider.Storage().GetClientRecord(context.Background(), testClientID)
	require.NoError(t, err)
	assert.Nil(t, record.LastUsedAt, "last_used_at should still be nil after auth code exchange")

	beforeRefresh := time.Now().Add(-time.Second)

	// Refresh the token — this should update last_used_at.
	refreshResp := refreshTokens(t, ts, httpClient, refreshToken)
	require.NotEmpty(t, refreshResp["access_token"])

	record, err = provider.Storage().GetClientRecord(context.Background(), testClientID)
	require.NoError(t, err)
	require.NotNil(t, record.LastUsedAt, "last_used_at should be set after refresh")
	assert.True(t, record.LastUsedAt.After(beforeRefresh),
		"last_used_at (%v) should be after the refresh started (%v)", record.LastUsedAt, beforeRefresh)
}

// TestPublicClientPKCE verifies the full authorization code flow with a public
// client (no secret, token_endpoint_auth_method "none") using PKCE (S256).
// This exercises the pre-seeded public client intended for browser-based viewers.
// Public clients do not get refresh tokens (no offline_access scope).
func TestPublicClientPKCE(t *testing.T) {
	const publicClientID = "pelican-public-client"
	const publicRedirect = "https://localhost/viewer/callback"

	provider, ts := setupIntegration(t)

	// Seed the public client
	err := provider.EnsurePublicClient(context.Background(), publicClientID, []string{publicRedirect})
	require.NoError(t, err)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Step 1: Authorization request with PKCE (no offline_access)
	codeVerifier := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {publicClientID},
		"redirect_uri":          {publicRedirect},
		"scope":                 {"openid storage.read:/data/analysis"},
		"state":                 {"public-state"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound,
		"authorize should redirect, got %d: %s", resp.StatusCode, string(bodyBytes))

	location := resp.Header.Get("Location")
	require.NotEmpty(t, location)
	redirectURL, err := url.Parse(location)
	require.NoError(t, err)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code, "redirect should contain authorization code")
	assert.Equal(t, "public-state", redirectURL.Query().Get("state"))

	// Step 2: Exchange code for tokens — NO client secret, just client_id + code_verifier
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {publicRedirect},
		"client_id":     {publicClientID},
		"code_verifier": {codeVerifier},
	}
	req, err := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Deliberately NO BasicAuth — public client

	tokenHTTPResp, err := httpClient.Do(req)
	require.NoError(t, err)
	tokenBody, _ := io.ReadAll(tokenHTTPResp.Body)
	tokenHTTPResp.Body.Close()
	require.Equal(t, http.StatusOK, tokenHTTPResp.StatusCode,
		"public client token exchange should succeed, body: %s", string(tokenBody))

	var tokenResp map[string]interface{}
	require.NoError(t, json.Unmarshal(tokenBody, &tokenResp))

	accessToken, ok := tokenResp["access_token"].(string)
	require.True(t, ok && accessToken != "", "should receive access_token")

	// Public clients should NOT receive a refresh token
	_, hasRefresh := tokenResp["refresh_token"]
	assert.False(t, hasRefresh, "public client should not receive refresh_token")

	// Step 3: Validate WLCG token
	tok := validateWLCGToken(t, accessToken, provider)
	assert.Equal(t, testUser, tok.Subject())

	scopeClaim, _ := tok.Get("scope")
	if scopeStr, ok := scopeClaim.(string); ok {
		assert.Contains(t, scopeStr, "storage.read:/data/analysis")
	}

	// Step 4: Token exchange without PKCE verifier should fail
	badForm := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {publicRedirect},
		"client_id":    {publicClientID},
		// Missing code_verifier — must fail
	}
	badReq, err := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns/test/ns/token",
		strings.NewReader(badForm.Encode()))
	require.NoError(t, err)
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badResp, err := httpClient.Do(badReq)
	require.NoError(t, err)
	badResp.Body.Close()
	assert.NotEqual(t, http.StatusOK, badResp.StatusCode,
		"token exchange without code_verifier should fail for public client")
}

// TestEnsurePublicClientReconcilesRedirectURIs verifies that EnsurePublicClient
// is not just create-if-absent: when the public client already exists (e.g. it
// was seeded by an earlier run before the web UI was enabled or the external web
// URL changed), a subsequent call adds any missing redirect URIs while
// preserving the existing ones, so browser (PKCE) logins keep working instead of
// silently breaking against a stale redirect list.
func TestEnsurePublicClientReconcilesRedirectURIs(t *testing.T) {
	const publicClientID = "pelican-public-client"
	const originalRedirect = "https://localhost/viewer/callback"
	const uiRedirect = "https://origin.example.com:8444/view/origin/client/"

	provider, _ := setupIntegration(t)
	ctx := context.Background()

	// First run: seed the client with only the original redirect URI.
	require.NoError(t, provider.EnsurePublicClient(ctx, publicClientID, []string{originalRedirect}))

	client, err := provider.Storage().GetClient(ctx, publicClientID)
	require.NoError(t, err)
	require.Equal(t, []string{originalRedirect}, client.GetRedirectURIs())

	// Later run: the web UI redirect URI now needs to be allowed. It should be
	// added without dropping the original entry.
	require.NoError(t, provider.EnsurePublicClient(ctx, publicClientID, []string{uiRedirect}))

	client, err = provider.Storage().GetClient(ctx, publicClientID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{originalRedirect, uiRedirect}, client.GetRedirectURIs(),
		"web UI redirect URI should be added while preserving the existing one")

	// Idempotent: re-running with already-present URIs must not duplicate them.
	require.NoError(t, provider.EnsurePublicClient(ctx, publicClientID, []string{originalRedirect, uiRedirect}))

	client, err = provider.Storage().GetClient(ctx, publicClientID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{originalRedirect, uiRedirect}, client.GetRedirectURIs(),
		"re-running with existing URIs should not create duplicates")
}

// TestEnsurePublicClientReconcilesScopes covers a public client seeded before
// storage.stage:/ was a scope the issuer registers: it must gain the scope,
// and keep the ones it has, or its users can never stage.
func TestEnsurePublicClientReconcilesScopes(t *testing.T) {
	const publicClientID = "pelican-public-client"
	const redirect = "https://localhost/viewer/callback"

	provider, _ := setupIntegration(t)
	ctx := context.Background()
	require.NoError(t, provider.EnsurePublicClient(ctx, publicClientID, []string{redirect}))
	old := []string{"openid", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/", "custom"}
	_, err := provider.Storage().UpdateClient(ctx, publicClientID, ClientUpdate{Scopes: &old})
	require.NoError(t, err)

	require.NoError(t, provider.EnsurePublicClient(ctx, publicClientID, []string{redirect}))
	client, err := provider.Storage().GetClient(ctx, publicClientID)
	require.NoError(t, err)
	assert.ElementsMatch(t, append(old, "storage.stage:/"), client.GetScopes())
	assert.Equal(t, []string{redirect}, client.GetRedirectURIs())
}

// TestPerNamespaceAuthzRules verifies that two namespaces can have independent
// authorization templates.  A user with group /collab/analysis should receive
// storage.read:/data/analysis from namespace /ns/alpha (which grants read for
// that group) but should NOT receive that scope from namespace /ns/beta (which
// only grants storage.modify:/data/production for /collab/production).
func TestPerNamespaceAuthzRules(t *testing.T) {
	config.ResetConfig()
	t.Cleanup(func() { config.ResetConfig() })

	tmpDir := t.TempDir()
	require.NoError(t, param.IssuerKey.Set(filepath.Join(tmpDir, "issuer.jwk")))
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://test-origin.example.com"))

	// Do NOT set global Issuer.AuthorizationTemplates — each namespace gets
	// its own rules compiled directly.

	// Create shared SQLite database
	dbPath := filepath.Join(tmpDir, "test-per-ns.sqlite")
	db, err := dbutils.InitSQLiteDB(dbPath)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	gracePeriod := 5 * time.Minute
	const nsAlpha = "/ns/alpha"
	const nsBeta = "/ns/beta"
	const clientIDAlpha = "alpha-client"
	const clientIDBeta = "beta-client"
	const clientSecret = "shared-secret"
	const redirect = "https://localhost/callback"

	// ---- Build providers with per-namespace rules ----

	providerAlpha, err := NewOIDCProvider(db, IssuerURLForNamespace(nsAlpha), gracePeriod, nsAlpha)
	require.NoError(t, err)
	require.NoError(t, providerAlpha.EnsureClient(context.Background(), clientIDAlpha, clientSecret, []string{redirect}))

	// Alpha rules: /collab/analysis → read /data/analysis
	rulesAlpha, err := oa4mp.CompileAuthzTemplates([]map[string]interface{}{
		{"actions": []string{"read"}, "prefix": "/data/analysis", "groups": []string{"/collab/analysis"}},
	})
	require.NoError(t, err)
	providerAlpha.SetAuthzRules(rulesAlpha)

	providerBeta, err := NewOIDCProvider(db, IssuerURLForNamespace(nsBeta), gracePeriod, nsBeta)
	require.NoError(t, err)
	require.NoError(t, providerBeta.EnsureClient(context.Background(), clientIDBeta, clientSecret, []string{redirect}))

	// Beta rules: /collab/production → modify /data/production
	rulesBeta, err := oa4mp.CompileAuthzTemplates([]map[string]interface{}{
		{"actions": []string{"modify"}, "prefix": "/data/production", "groups": []string{"/collab/production"}},
	})
	require.NoError(t, err)
	providerBeta.SetAuthzRules(rulesBeta)

	// ---- Wire up Gin + registry ----
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("User", testUser)
		c.Set("UserId", testUserID)
		// User belongs to BOTH groups so the difference must come from rules
		c.Set("Groups", []string{"/collab/analysis", "/collab/production"})
		c.Next()
	})

	registry := NewProviderRegistry()
	registry.Register(nsAlpha, providerAlpha)
	registry.Register(nsBeta, providerBeta)
	RegisterRoutesWithMiddleware(engine, registry)

	ts := httptest.NewTLSServer(engine)
	t.Cleanup(ts.Close)

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Helper: do auth code flow and return granted scopes + issuer from the access token
	getGrantedScopes := func(t *testing.T, ns, clientID string, requestedScope string) (string, string) {
		t.Helper()
		codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		codeChallenge := generateCodeChallenge(codeVerifier)
		nsPath := strings.ReplaceAll(ns, "/", "/")

		authURL := ts.URL + "/api/v1.0/issuer/ns" + nsPath + "/authorize?" + url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {redirect},
			"scope":                 {requestedScope},
			"state":                 {"ns-test-state"},
			"code_challenge":        {codeChallenge},
			"code_challenge_method": {"S256"},
		}.Encode()

		resp, err := httpClient.Get(authURL)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound,
			"authorize should redirect, got %d: %s", resp.StatusCode, string(body))

		location := resp.Header.Get("Location")
		redirectURL, err := url.Parse(location)
		require.NoError(t, err)
		code := redirectURL.Query().Get("code")
		require.NotEmpty(t, code, "redirect should contain authorization code, location: %s", location)

		// Exchange code for tokens
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirect},
			"client_id":     {clientID},
			"code_verifier": {codeVerifier},
		}
		req, err := http.NewRequest("POST", ts.URL+"/api/v1.0/issuer/ns"+nsPath+"/token",
			strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, clientSecret)

		tokenResp, err := httpClient.Do(req)
		require.NoError(t, err)
		tokenBody, _ := io.ReadAll(tokenResp.Body)
		tokenResp.Body.Close()
		require.Equal(t, http.StatusOK, tokenResp.StatusCode,
			"token exchange should succeed, body: %s", string(tokenBody))

		var result map[string]interface{}
		require.NoError(t, json.Unmarshal(tokenBody, &result))
		at := result["access_token"].(string)

		// Parse the access token to extract the scope claim
		var provider *OIDCProvider
		if ns == nsAlpha {
			provider = providerAlpha
		} else {
			provider = providerBeta
		}
		tok := validateWLCGToken(t, at, provider)
		scopeClaim, _ := tok.Get("scope")
		scopeStr, _ := scopeClaim.(string)
		return scopeStr, tok.Issuer()
	}

	// ---- Test: alpha namespace grants read on /data/analysis ----
	t.Run("alpha_grants_read_analysis", func(t *testing.T) {
		scopes, iss := getGrantedScopes(t, nsAlpha, clientIDAlpha,
			"openid storage.read:/data/analysis storage.modify:/data/production")
		assert.Contains(t, scopes, "storage.read:/data/analysis",
			"alpha namespace should grant storage.read:/data/analysis")
		assert.NotContains(t, scopes, "storage.modify:/data/production",
			"alpha namespace should NOT grant storage.modify:/data/production (not in its rules)")
		assert.Equal(t, IssuerURLForNamespace(nsAlpha), iss,
			"alpha token iss must reflect the alpha namespace")
		assert.NotEqual(t, IssuerURLForNamespace(nsBeta), iss,
			"alpha token iss must differ from beta namespace")
	})

	// ---- Test: beta namespace grants modify on /data/production ----
	t.Run("beta_grants_modify_production", func(t *testing.T) {
		scopes, iss := getGrantedScopes(t, nsBeta, clientIDBeta,
			"openid storage.read:/data/analysis storage.modify:/data/production")
		assert.Contains(t, scopes, "storage.modify:/data/production",
			"beta namespace should grant storage.modify:/data/production")
		assert.NotContains(t, scopes, "storage.read:/data/analysis",
			"beta namespace should NOT grant storage.read:/data/analysis (not in its rules)")
		assert.Equal(t, IssuerURLForNamespace(nsBeta), iss,
			"beta token iss must reflect the beta namespace")
		assert.NotEqual(t, IssuerURLForNamespace(nsAlpha), iss,
			"beta token iss must differ from alpha namespace")
	})
}

// TestIntegrationNamespaceJWKSWithExtraKey verifies that setting ExtraJwksPath
// on an OIDCProvider causes the per-namespace JWKS endpoint to include the
// additional public keys alongside the server's own key set.
func TestIntegrationNamespaceJWKSWithExtraKey(t *testing.T) {
	provider, ts := setupIntegration(t)

	// Generate an extra EC key and write it as a public-only JWKS file.
	extraPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	extraPub, err := jwk.FromRaw(extraPriv.PublicKey)
	require.NoError(t, err)
	const extraKID = "extra-ns-test-key"
	require.NoError(t, extraPub.Set(jwk.KeyIDKey, extraKID))
	extraPath := test_utils.WriteJWKSFile(t, t.TempDir(), "extra.jwks", extraPub)

	// The registry stores a pointer to the provider, so mutating
	// ExtraJwksPath after setup still affects what handleNamespaceJWKS
	// reads at request time.
	provider.ExtraJwksPath = extraPath

	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"
	responseKIDs := fetchNamespaceJWKSKIDs(t, ts, url)

	// The extra key must appear in the response.
	assert.Contains(t, responseKIDs, extraKID,
		"per-namespace JWKS should include the extra key from ExtraJwksPath")

	// The server's own key(s) must also be present.
	serverSet, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	for it := serverSet.Keys(t.Context()); it.Next(t.Context()); {
		kid := it.Pair().Value.(jwk.Key).KeyID()
		assert.Contains(t, responseKIDs, kid,
			"per-namespace JWKS should still include server key %s", kid)
	}
}

// TestIntegrationNamespaceJWKSBadExtraPathDegrades verifies that when
// ExtraJwksPath points to a missing or unreadable file (e.g. it was deleted
// after startup), the endpoint degrades to the server's base keys rather
// than failing: the extra file is optional, so one broken supplemental file
// must not take down verification for the server's own valid keys.
func TestIntegrationNamespaceJWKSBadExtraPathDegrades(t *testing.T) {
	provider, ts := setupIntegration(t)
	provider.ExtraJwksPath = "/nonexistent/path/to/extra.jwks"

	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"
	responseKIDs := fetchNamespaceJWKSKIDs(t, ts, url)

	// The server's base keys must still be served in full.
	serverSet, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	for it := serverSet.Keys(t.Context()); it.Next(t.Context()); {
		kid := it.Pair().Value.(jwk.Key).KeyID()
		assert.Contains(t, responseKIDs, kid,
			"degraded JWKS should still include server key %s", kid)
	}
}

// TestIntegrationNamespaceJWKSIsolation verifies the central feature claim:
// when two namespaces are served by the same origin, each one's
// ExtraJwksPath is isolated to its own JWKS endpoint. A key configured for
// namespace alpha must not appear in namespace beta's response, and vice
// versa, while both responses still include the server's own public keys.
func TestIntegrationNamespaceJWKSIsolation(t *testing.T) {
	config.ResetConfig()
	t.Cleanup(func() { config.ResetConfig() })

	tmpDir := t.TempDir()
	require.NoError(t, param.IssuerKey.Set(filepath.Join(tmpDir, "issuer.jwk")))
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://test-origin.example.com"))

	dbPath := filepath.Join(tmpDir, "test-isolation.sqlite")
	db, err := dbutils.InitSQLiteDB(dbPath)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	const nsAlpha = "/ns/alpha"
	const nsBeta = "/ns/beta"
	gracePeriod := 5 * time.Minute

	providerAlpha, err := NewOIDCProvider(db, IssuerURLForNamespace(nsAlpha), gracePeriod, nsAlpha)
	require.NoError(t, err)
	providerBeta, err := NewOIDCProvider(db, IssuerURLForNamespace(nsBeta), gracePeriod, nsBeta)
	require.NoError(t, err)

	makeExtraKey := func(kid string) string {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		pub, err := jwk.FromRaw(priv.PublicKey)
		require.NoError(t, err)
		require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
		return test_utils.WriteJWKSFile(t, t.TempDir(), kid+".jwks", pub)
	}
	const kidAlpha = "alpha-only-key"
	const kidBeta = "beta-only-key"
	providerAlpha.ExtraJwksPath = makeExtraKey(kidAlpha)
	providerBeta.ExtraJwksPath = makeExtraKey(kidBeta)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	registry := NewProviderRegistry()
	registry.Register(nsAlpha, providerAlpha)
	registry.Register(nsBeta, providerBeta)
	RegisterRoutesWithMiddleware(engine, registry)

	ts := httptest.NewTLSServer(engine)
	t.Cleanup(ts.Close)

	serverSet, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	var serverKIDs []string
	for it := serverSet.Keys(t.Context()); it.Next(t.Context()); {
		serverKIDs = append(serverKIDs, it.Pair().Value.(jwk.Key).KeyID())
	}
	require.NotEmpty(t, serverKIDs, "server should publish at least one key")

	alphaKIDs := fetchNamespaceJWKSKIDs(t, ts,
		ts.URL+"/api/v1.0/issuer/ns/ns/alpha/.well-known/issuer.jwks")
	betaKIDs := fetchNamespaceJWKSKIDs(t, ts,
		ts.URL+"/api/v1.0/issuer/ns/ns/beta/.well-known/issuer.jwks")

	// Each namespace's own extra key is present.
	assert.Contains(t, alphaKIDs, kidAlpha,
		"alpha JWKS should include its own extra key")
	assert.Contains(t, betaKIDs, kidBeta,
		"beta JWKS should include its own extra key")

	// Cross-namespace isolation: neither extra key leaks to the other.
	assert.NotContains(t, alphaKIDs, kidBeta,
		"alpha JWKS must not include beta's extra key")
	assert.NotContains(t, betaKIDs, kidAlpha,
		"beta JWKS must not include alpha's extra key")

	// Server keys are still present in both responses.
	for _, kid := range serverKIDs {
		assert.Contains(t, alphaKIDs, kid,
			"alpha JWKS should still include server key %s", kid)
		assert.Contains(t, betaKIDs, kid,
			"beta JWKS should still include server key %s", kid)
	}
}

// fetchNamespaceJWKSKIDs GETs a namespace JWKS endpoint, asserts the
// response is well-formed (HTTP 200, valid JWKS with a 'keys' array of
// objects each having 'kid' and 'kty'), and returns the list of kids.
func fetchNamespaceJWKSKIDs(t *testing.T, ts *httptest.Server, url string) []string {
	t.Helper()
	resp, err := ts.Client().Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s", url)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return extractWellFormedJWKSKIDs(t, body)
}

// extractWellFormedJWKSKIDs parses body as a JWKS document, asserts that
// every key has string 'kid' and 'kty' fields, and returns the list of kids.
// Used by tests that fetch the JWKS themselves but want to share the
// well-formedness checks.
func extractWellFormedJWKSKIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &raw),
		"JWKS response should be valid JSON")
	keys, ok := raw["keys"].([]interface{})
	require.True(t, ok, "JWKS response should have a 'keys' array")

	kids := make([]string, 0, len(keys))
	for i, k := range keys {
		km, ok := k.(map[string]interface{})
		require.True(t, ok, "key %d should be a JSON object", i)
		kid, ok := km["kid"].(string)
		require.True(t, ok, "key %d should have a string 'kid'", i)
		_, ok = km["kty"].(string)
		require.True(t, ok, "key %d should have a string 'kty'", i)
		kids = append(kids, kid)
	}
	return kids
}

// captureIssuerLogs installs a logrus capture hook on the shared standard
// logger and returns a counter over the entries it collects.
//
// The hook is removed when the test finishes. The copy matters: LevelHooks is
// mutated in place by Add, so holding a reference to the logger's own map and
// putting it back would restore nothing and leave the hook collecting entries
// for the rest of the package's tests.
func captureIssuerLogs(t *testing.T) func(substr string, level log.Level) int {
	t.Helper()
	originalHooks := log.LevelHooks{}
	for level, hooks := range log.StandardLogger().Hooks {
		originalHooks[level] = append([]log.Hook(nil), hooks...)
	}
	hook := logrustest.NewLocal(log.StandardLogger())
	t.Cleanup(func() {
		hook.Reset()
		log.StandardLogger().ReplaceHooks(originalHooks)
	})
	return func(substr string, level log.Level) int {
		n := 0
		for _, entry := range hook.AllEntries() {
			if entry.Level == level && strings.Contains(entry.Message, substr) {
				n++
			}
		}
		return n
	}
}

// TestIntegrationNamespaceJWKSBrokenExtraLogsOnce verifies that a standing
// per-namespace JWKS misconfiguration is reported once rather than once per
// request. The endpoint is unauthenticated, so logging per request lets any
// client turn its own request rate into the server's log rate.
//
// The read behind it is already cached, but the cache stores the *failure* and
// hands it back to the handler on every request, so what is under test here is
// the log de-duplication rather than the read throttle.
func TestIntegrationNamespaceJWKSBrokenExtraLogsOnce(t *testing.T) {
	// setupIntegration calls config.ResetConfig, which clears the de-dup
	// state, so this starts from a clean slate.
	provider, ts := setupIntegration(t)
	countLogs := captureIssuerLogs(t)

	provider.ExtraJwksPath = "/nonexistent/path/to/extra.jwks"
	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"

	const requests = 5
	for i := 0; i < requests; i++ {
		// Every request still succeeds, serving the server's base keys.
		require.NotEmpty(t, fetchNamespaceJWKSKIDs(t, ts, url))
	}

	assert.Equal(t, 1, countLogs("unpublishable", log.ErrorLevel),
		"%d requests against one broken ExtraJwksPath should be reported once", requests)
}

// TestIntegrationNamespaceJWKSProbeThenRequestLogsOnce verifies that the
// origin's startup probe of IssuerJwks, which calls NamespaceJWKS directly,
// shares its report with the endpoint: the broken file is logged at startup,
// and the requests that follow do not log it again in other words.
func TestIntegrationNamespaceJWKSProbeThenRequestLogsOnce(t *testing.T) {
	provider, ts := setupIntegration(t)
	countLogs := captureIssuerLogs(t)

	provider.ExtraJwksPath = "/nonexistent/path/to/extra.jwks"
	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"

	// The probe degrades to the base keys rather than failing.
	keys, err := provider.NamespaceJWKS()
	require.NoError(t, err)
	require.NotZero(t, keys.Len())
	require.Equal(t, 1, countLogs("unpublishable", log.ErrorLevel),
		"precondition: the probe reports the broken file")

	for i := 0; i < 3; i++ {
		require.NotEmpty(t, fetchNamespaceJWKSKIDs(t, ts, url))
	}
	// Count every error-level line, not just those matching the probe's
	// wording, so that a duplicate worded differently is caught too.
	assert.Equal(t, 1, countLogs("", log.ErrorLevel),
		"requests after the probe should not report the same fault again")
}

// TestIntegrationNamespaceJWKSBrokenExtraRelogsAfterRecovery verifies the
// other half of "log on change": once the operator repairs the configuration,
// a later identical breakage is reported again rather than suppressed as a
// duplicate of the line they have already acted on.
func TestIntegrationNamespaceJWKSBrokenExtraRelogsAfterRecovery(t *testing.T) {
	provider, ts := setupIntegration(t)
	countLogs := captureIssuerLogs(t)

	const brokenPath = "/nonexistent/path/to/extra.jwks"
	url := ts.URL + "/api/v1.0/issuer/ns/test/ns/.well-known/issuer.jwks"

	extraPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	extraPub, err := jwk.FromRaw(extraPriv.PublicKey)
	require.NoError(t, err)
	const extraKID = "recovered-ns-key"
	require.NoError(t, extraPub.Set(jwk.KeyIDKey, extraKID))
	// The repaired configuration has to point at a *different* path. The read
	// cache holds the broken path's failure for jwksFileCacheTTL, and this
	// package cannot reach the unexported clock to step past it, so writing a
	// good file over the broken path would keep serving the cached failure and
	// the test would prove nothing.
	goodPath := test_utils.WriteJWKSFile(t, t.TempDir(), "extra.jwks", extraPub)

	provider.ExtraJwksPath = brokenPath
	require.NotEmpty(t, fetchNamespaceJWKSKIDs(t, ts, url))
	require.NotEmpty(t, fetchNamespaceJWKSKIDs(t, ts, url))
	require.Equal(t, 1, countLogs("unpublishable", log.ErrorLevel),
		"precondition: the standing failure is reported once")

	provider.ExtraJwksPath = goodPath
	assert.Contains(t, fetchNamespaceJWKSKIDs(t, ts, url), extraKID,
		"the repaired file's key should be published")
	require.Equal(t, 1, countLogs("unpublishable", log.ErrorLevel),
		"a healthy request should report nothing")

	provider.ExtraJwksPath = brokenPath
	require.NotEmpty(t, fetchNamespaceJWKSKIDs(t, ts, url))
	assert.Equal(t, 2, countLogs("unpublishable", log.ErrorLevel),
		"the same failure after a repair should be reported again")
}
