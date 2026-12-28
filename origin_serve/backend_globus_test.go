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
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// ---------------------------------------------------------------------------
// NewGlobusBackend construction
// ---------------------------------------------------------------------------

func TestNewGlobusBackend_NotActivated(t *testing.T) {
	gb := NewGlobusBackend(GlobusBackendConfig{
		CollectionID:  "coll-id-123",
		HTTPSServer:   "https://g-12345.data.globus.org",
		StoragePrefix: "/mydata",
	})

	assert.False(t, gb.IsActivated())
	assert.NotNil(t, gb.FileSystem())
	assert.Nil(t, gb.Checksummer())
}

func TestNewGlobusBackend_WithTokens(t *testing.T) {
	tok := &oauth2.Token{
		AccessToken:  "collection-access-token",
		RefreshToken: "collection-refresh-token",
		Expiry:       time.Now().Add(1 * time.Hour),
	}
	gb := NewGlobusBackend(GlobusBackendConfig{
		CollectionID:     "coll-id-456",
		HTTPSServer:      "https://g-99999.data.globus.org",
		StoragePrefix:    "/prefix",
		CollectionTokens: oauth2.StaticTokenSource(tok),
	})

	assert.True(t, gb.IsActivated())
}

// ---------------------------------------------------------------------------
// CheckAvailability
// ---------------------------------------------------------------------------

func TestGlobusBackend_CheckAvailability_NotActivated(t *testing.T) {
	gb := NewGlobusBackend(GlobusBackendConfig{
		CollectionID: "coll-x",
		HTTPSServer:  "https://g-x.data.globus.org",
	})

	err := gb.CheckAvailability()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not activated")

	// Should return 503
	if httpErr, ok := err.(*globusUnavailableError); ok {
		assert.Equal(t, http.StatusServiceUnavailable, httpErr.HTTPStatusCode())
	}
}

func TestGlobusBackend_CheckAvailability_Activated(t *testing.T) {
	gb := NewGlobusBackend(GlobusBackendConfig{
		CollectionID: "coll-y",
		HTTPSServer:  "https://g-y.data.globus.org",
		CollectionTokens: oauth2.StaticTokenSource(&oauth2.Token{
			AccessToken: "valid-tok",
			Expiry:      time.Now().Add(1 * time.Hour),
		}),
	})

	// When activated, CheckAvailability() succeeds (no upstream probe needed)
	require.NoError(t, gb.CheckAvailability())
}

// ---------------------------------------------------------------------------
// Activate
// ---------------------------------------------------------------------------

func TestGlobusBackend_Activate(t *testing.T) {
	gb := NewGlobusBackend(GlobusBackendConfig{
		CollectionID: "coll-activate",
		HTTPSServer:  "https://g-a.data.globus.org",
	})
	assert.False(t, gb.IsActivated())

	collTok := &oauth2.Token{
		AccessToken:  "coll-tok",
		RefreshToken: "coll-refresh",
		Expiry:       time.Now().Add(1 * time.Hour),
	}

	gb.Activate("https://g-new.data.globus.org", oauth2.StaticTokenSource(collTok))
	assert.True(t, gb.IsActivated())
	require.NoError(t, gb.CheckAvailability())
}

// ---------------------------------------------------------------------------
// globusUnavailableError
// ---------------------------------------------------------------------------

func TestGlobusUnavailableError(t *testing.T) {
	err := &globusUnavailableError{
		collectionID: "abc-123",
		msg:          "not ready",
	}
	assert.Equal(t, "Globus collection abc-123: not ready", err.Error())
	assert.Equal(t, http.StatusServiceUnavailable, err.HTTPStatusCode())
}

// ---------------------------------------------------------------------------
// GetGlobusBackends
// ---------------------------------------------------------------------------

func TestGetGlobusBackends_Empty(t *testing.T) {
	// Save and restore original
	origMap := globusBackends
	defer func() { globusBackends = origMap }()

	globusBackends = nil
	result := GetGlobusBackends()
	assert.Empty(t, result)
}

func TestGetGlobusBackends_WithEntries(t *testing.T) {
	origMap := globusBackends
	defer func() { globusBackends = origMap }()

	gb1 := NewGlobusBackend(GlobusBackendConfig{CollectionID: "c1", HTTPSServer: "https://g1.data.globus.org"})
	gb2 := NewGlobusBackend(GlobusBackendConfig{CollectionID: "c2", HTTPSServer: "https://g2.data.globus.org"})

	globusBackends = map[string]*globusBackendGroup{
		"c1": {backends: []*globusBackend{gb1}},
		"c2": {backends: []*globusBackend{gb2}},
	}

	result := GetGlobusBackends()
	assert.Len(t, result, 2)
	assert.NotNil(t, result["c1"])
	assert.NotNil(t, result["c2"])
}

// ---------------------------------------------------------------------------
// GlobusBackendActivator interface conformance
// ---------------------------------------------------------------------------

func TestGlobusBackend_ImplementsActivator(t *testing.T) {
	var _ GlobusBackendActivator = (*globusBackend)(nil)
	var _ GlobusBackendActivator = (*globusBackendGroup)(nil)
}

// A token source standing in for the origin's: the test changes the token it
// hands out, as a refresh does, or makes it fail, as the loss of the
// collection's credentials does.
type changingTokens struct {
	mu  sync.Mutex
	tok *oauth2.Token
	err error
}

func (c *changingTokens) set(access string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tok = &oauth2.Token{AccessToken: access, Expiry: time.Now().Add(time.Hour)}
	c.err = err
}

func (c *changingTokens) Token() (*oauth2.Token, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	return c.tok, nil
}

// Activating a collection must reach every export that is served from it, and
// every export must send the token its source currently hands out.
func TestGlobusBackendGroup_ReachesEveryExport(t *testing.T) {
	first := NewGlobusBackend(GlobusBackendConfig{CollectionID: "c1", StoragePrefix: "/a"})
	second := NewGlobusBackend(GlobusBackendConfig{CollectionID: "c1", StoragePrefix: "/b"})
	group := &globusBackendGroup{backends: []*globusBackend{first, second}}
	assert.False(t, group.IsActivated())
	for _, b := range group.backends {
		_, err := b.inner.fs.getToken(context.Background())
		assert.Error(t, err, "an export that was never activated has no token to send")
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	tokens := &changingTokens{}
	tokens.set("token-1", nil)
	group.Activate(srv.URL, tokens)
	assert.True(t, group.IsActivated())
	requireTokens := func(want string) {
		t.Helper()
		for _, b := range group.backends {
			assert.NoError(t, b.CheckAvailability())
			tok, err := b.inner.fs.getToken(context.Background())
			require.NoError(t, err)
			assert.Equal(t, want, tok)
		}
	}
	requireTokens("token-1")

	tokens.set("token-2", nil)
	requireTokens("token-2")

	tokens.set("", errors.New("collection is not activated"))
	for _, b := range group.backends {
		_, err := b.inner.fs.getToken(context.Background())
		assert.Error(t, err, "an export whose collection lost its credentials has no token to send")
	}
}
