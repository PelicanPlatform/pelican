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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
)

// authCodeTokens runs the authorization code flow against the test namespace's
// routes and returns the token response.
func authCodeTokens(t *testing.T, ts *httptest.Server) (*http.Client, map[string]interface{}) {
	t.Helper()
	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	authURL := ts.URL + "/api/v1.0/issuer/ns/test/ns/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid offline_access storage.read:/data/analysis"},
		"state":                 {"user-id-claim"},
		"code_challenge":        {generateCodeChallenge(codeVerifier)},
		"code_challenge_method": {"S256"},
	}.Encode()
	resp, err := httpClient.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	redirectURL, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code := redirectURL.Query().Get("code")
	require.NotEmpty(t, code)
	return httpClient, exchangeCodeForTokens(t, ts, httpClient, code, codeVerifier)
}

// deviceFlowAccessToken runs the device flow against the test namespace's
// routes and returns the access token.
func deviceFlowAccessToken(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	httpClient := newTestClientWithJar(t, ts)
	resp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/device_authorization", url.Values{
		"client_id":     {testClientID},
		"client_secret": {testSecret},
		"scope":         {"openid storage.read:/data/analysis"},
	})
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	var deviceResp DeviceAuthorizationResponse
	require.NoError(t, json.Unmarshal(body, &deviceResp))

	approveResp := approveDeviceCode(t, httpClient, ts.URL, deviceResp.UserCode)
	approveResp.Body.Close()
	require.Equal(t, http.StatusOK, approveResp.StatusCode)

	tokenResp, err := httpClient.PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/token", url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceResp.DeviceCode},
		"client_id":     {testClientID},
		"client_secret": {testSecret},
	})
	require.NoError(t, err)
	tokenBody, _ := io.ReadAll(tokenResp.Body)
	tokenResp.Body.Close()
	var result map[string]interface{}
	require.NoError(t, json.Unmarshal(tokenBody, &result))
	accessToken, _ := result["access_token"].(string)
	require.NotEmpty(t, accessToken, string(tokenBody))
	return accessToken
}

// Tokens from the local issuer name their account by user_id, through every
// way such a token is issued, so the transfer API never has to resolve a
// username through the identity table.
func TestLocalIssuerTokensCarryUserID(t *testing.T) {
	provider, _, ts := setupIntegrationAt(t, config.GetLocalIssuerUrl)

	t.Run("authorization-code-and-refresh", func(t *testing.T) {
		httpClient, tokens := authCodeTokens(t, ts)
		tok := validateWLCGToken(t, tokens["access_token"].(string), provider)
		claim, ok := tok.Get(userIDClaim)
		assert.True(t, ok)
		assert.Equal(t, testUserID, claim)

		refreshed := refreshTokens(t, ts, httpClient, tokens["refresh_token"].(string))
		tok = validateWLCGToken(t, refreshed["access_token"].(string), provider)
		claim, ok = tok.Get(userIDClaim)
		assert.True(t, ok, "a refresh keeps the account the session was issued to")
		assert.Equal(t, testUserID, claim)
	})

	t.Run("device-flow", func(t *testing.T) {
		tok := validateWLCGToken(t, deviceFlowAccessToken(t, ts), provider)
		claim, ok := tok.Get(userIDClaim)
		assert.True(t, ok)
		assert.Equal(t, testUserID, claim)
	})

	// The local issuer's URL is not the one its namespace would derive, so
	// this also checks that its own tokens take the local exchange path.
	t.Run("token-exchange", func(t *testing.T) {
		grants := []string{"authorization_code", "refresh_token", tokenExchangeGrantType}
		_, err := provider.Storage().UpdateClient(context.Background(), testClientID, ClientUpdate{GrantTypes: &grants})
		require.NoError(t, err)

		_, tokens := authCodeTokens(t, ts)
		resp, err := ts.Client().PostForm(ts.URL+"/api/v1.0/issuer/ns/test/ns/token", url.Values{
			"grant_type":    {tokenExchangeGrantType},
			"subject_token": {tokens["access_token"].(string)},
			"client_id":     {testClientID},
			"client_secret": {testSecret},
		})
		require.NoError(t, err)
		defer resp.Body.Close()
		var body map[string]interface{}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)

		tok := validateWLCGToken(t, body["access_token"].(string), provider)
		assert.Equal(t, provider.Issuer(), tok.Issuer())
		claim, ok := tok.Get(userIDClaim)
		assert.True(t, ok)
		assert.Equal(t, testUserID, claim)
	})
}

// A namespace issuer's tokens go to caches and origins, which do not resolve
// accounts, so they carry no internal ID.
func TestNamespaceIssuerTokensOmitUserID(t *testing.T) {
	provider, ts := setupIntegration(t)

	_, tokens := authCodeTokens(t, ts)
	tok := validateWLCGToken(t, tokens["access_token"].(string), provider)
	_, ok := tok.Get(userIDClaim)
	assert.False(t, ok)

	tok = validateWLCGToken(t, deviceFlowAccessToken(t, ts), provider)
	_, ok = tok.Get(userIDClaim)
	assert.False(t, ok)
}
