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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// tokenCheckingUpstream is a stand-in for upstream storage that, like real
// storage, refuses a request without an accepted bearer token.  It records
// every Authorization header it sees.
type tokenCheckingUpstream struct {
	mu       sync.Mutex
	accepted map[string]bool
	seen     []string
	srv      *httptest.Server
}

func newTokenCheckingUpstream(t *testing.T) *tokenCheckingUpstream {
	t.Helper()
	u := &tokenCheckingUpstream{accepted: map[string]bool{}}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		u.mu.Lock()
		u.seen = append(u.seen, auth)
		ok := u.accepted[auth]
		u.mu.Unlock()
		if !ok {
			http.Error(w, "missing or unaccepted token", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, PUT, DELETE, HEAD, OPTIONS")
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *tokenCheckingUpstream) accept(token string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.accepted["Bearer "+token] = true
}

func (u *tokenCheckingUpstream) authHeaders() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.seen...)
}

func (u *tokenCheckingUpstream) get(t *testing.T, fs *httpsFileSystem) (int, error) {
	t.Helper()
	resp, err := fs.doRequest(context.Background(), http.MethodGet, u.srv.URL+"/object", nil, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// A backend configured to send a token must not make the request when it has
// none to send.
func TestHTTPSBackend_NoTokenStopsRequest(t *testing.T) {
	upstream := newTokenCheckingUpstream(t)
	backend := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: upstream.srv.URL, TokenMode: HTTPSTokenOAuth2})

	_, err := upstream.get(t, backend.fs)
	var noTok *errNoUpstreamToken
	require.ErrorAs(t, err, &noTok)
	assert.Equal(t, http.StatusServiceUnavailable, noTok.HTTPStatusCode())

	// The WebDAV client used for listings and renames refuses as well.
	_, err = backend.fs.getDavClient(context.Background()).ReadDir("/")
	require.ErrorAs(t, err, &noTok)

	assert.Empty(t, upstream.authHeaders(), "no request should reach the upstream server")
}

// The Globus backend sends the collection token its source hands out, follows
// the source through a refresh, and makes no request once the source has no
// token for it.
func TestGlobusBackend_SendsCollectionToken(t *testing.T) {
	upstream := newTokenCheckingUpstream(t)
	upstream.accept("collection-1")
	upstream.accept("collection-2")

	gb := NewGlobusBackend(GlobusBackendConfig{CollectionID: "c1", StoragePrefix: "/data"})
	_, err := upstream.get(t, gb.inner.fs)
	var noTok *errNoUpstreamToken
	require.ErrorAs(t, err, &noTok, "an inactive collection has no token to send")

	tokens := &changingTokens{}
	tokens.set("collection-1", nil)
	gb.Activate(upstream.srv.URL, tokens)
	status, err := upstream.get(t, gb.inner.fs)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)

	tokens.set("collection-2", nil)
	status, err = upstream.get(t, gb.inner.fs)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	seen := upstream.authHeaders()
	require.NotEmpty(t, seen)
	assert.Equal(t, "Bearer collection-2", seen[len(seen)-1])

	tokens.set("", errors.New("collection is not activated"))
	_, err = upstream.get(t, gb.inner.fs)
	require.ErrorAs(t, err, &noTok)
	assert.Equal(t, http.StatusServiceUnavailable, noTok.HTTPStatusCode())
	assert.Len(t, upstream.authHeaders(), len(seen), "a collection without credentials makes no request")
}

// An httpsv2 origin with OAuth2 client credentials obtains its token with the
// client-credentials grant, sends it, and reuses it until it expires.
func TestHTTPSv2_ClientCredentials(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	upstream := newTokenCheckingUpstream(t)
	upstream.accept("cc-token-1")

	var tokenRequests atomic.Int64
	mux := http.NewServeMux()
	issuer := httptest.NewServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":         issuer.URL,
			"token_endpoint": issuer.URL + "/token",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		id, secret, _ := r.BasicAuth()
		if r.FormValue("grant_type") != "client_credentials" || id != "origin-client" || secret != "origin-secret" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		n := tokenRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("cc-token-%d", n),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})

	secretFile := filepath.Join(t.TempDir(), "client-secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("origin-secret\n"), 0600))
	require.NoError(t, param.Set(param.Origin_HttpAuthOAuth2ClientID, "origin-client"))
	require.NoError(t, param.Set(param.Origin_HttpAuthOAuth2ClientSecretFile, secretFile))
	require.NoError(t, param.Set(param.Origin_HttpAuthOAuth2Issuer, issuer.URL))

	settings, err := newHTTPSv2AuthSettings(context.Background())
	require.NoError(t, err)
	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:        upstream.srv.URL,
		TokenMode:         settings.tokenMode,
		OAuth2TokenSource: settings.tokenSource,
	})

	for i := 0; i < 2; i++ {
		status, err := upstream.get(t, backend.fs)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
	}
	assert.Equal(t, int64(1), tokenRequests.Load(), "an unexpired token should be reused")
}
