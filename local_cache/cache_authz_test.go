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

package local_cache

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// TestGetAcls_PublicNamespaceWithInvalidToken verifies that getAcls grants
// PublicReads ACLs even when the bearer token is invalid or issued by an
// untrusted issuer.  This is a regression test for a bug where an untrusted
// token caused getResourceScopes to fail, and getAcls returned early before
// adding any public-namespace ACLs.
func TestGetAcls_PublicNamespaceWithInvalidToken(t *testing.T) {
	ac := &authConfig{}

	// Configure a public namespace with no issuers (like an HTTPS-backed origin).
	nsAds := []server_structs.NamespaceAd{
		{
			Path: "/public",
			Caps: server_structs.Capabilities{
				PublicReads: true,
				Reads:       true,
			},
			Issuer: nil,
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	t.Run("EmptyToken", func(t *testing.T) {
		acls, _, tokenErr := ac.getAcls("")
		assert.NoError(t, tokenErr, "empty token should be treated as trusted (no token)")
		require.Len(t, acls, 1)
		assert.Equal(t, token_scopes.Wlcg_Storage_Read, acls[0].Authorization)
		assert.Equal(t, "/public", acls[0].Resource)
	})

	t.Run("GarbageToken", func(t *testing.T) {
		acls, _, tokenErr := ac.getAcls("not-a-real-jwt")
		assert.Error(t, tokenErr, "garbage token should not be trusted")
		require.Len(t, acls, 1, "Public ACLs must still be granted")
		assert.Equal(t, token_scopes.Wlcg_Storage_Read, acls[0].Authorization)
		assert.Equal(t, "/public", acls[0].Resource)
	})
}

// TestGetAcls_MixedNamespaces verifies that when public and private namespaces
// coexist, an invalid token still gets public ACLs but NOT private ones.
func TestGetAcls_MixedNamespaces(t *testing.T) {
	ac := &authConfig{}

	issuerURL, _ := url.Parse("https://issuer.example.com")
	nsAds := []server_structs.NamespaceAd{
		{
			Path: "/public",
			Caps: server_structs.Capabilities{PublicReads: true, Reads: true},
		},
		{
			Path: "/private",
			Caps: server_structs.Capabilities{Reads: true},
			Issuer: []server_structs.TokenIssuer{
				{
					IssuerUrl: *issuerURL,
					BasePaths: []string{"/"},
				},
			},
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	t.Run("InvalidTokenGetsOnlyPublicACLs", func(t *testing.T) {
		acls, _, tokenErr := ac.getAcls("bad-token")
		assert.Error(t, tokenErr)

		// Should have public ACL only, NOT private
		require.Len(t, acls, 1, "Should only get public ACL, not private")
		assert.Equal(t, "/public", acls[0].Resource)
	})
}

// TestUpdateConfig_InvalidatesTokenCache verifies that when updateConfig
// installs a new namespace list, the tokenAuthz cache is cleared so that
// stale ACLs computed against the old list are not reused.
func TestUpdateConfig_InvalidatesTokenCache(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	egrp, ctx := errgroup.WithContext(ctx)

	ac := newAuthConfig(ctx, egrp)

	// Initial config: only /alpha is public.
	nsAds := []server_structs.NamespaceAd{
		{Path: "/alpha", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	// Empty-token request should be authorized for /alpha/file (public).
	ok, _ := ac.authorize(token_scopes.Wlcg_Storage_Read, "/alpha/file", "")
	assert.True(t, ok, "should be authorized for public /alpha/file")

	// Empty-token request should NOT be authorized for /beta/file (unknown namespace).
	ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/beta/file", "")
	assert.False(t, ok, "should NOT be authorized for unknown /beta/file")
	assert.NotEmpty(t, reason)

	// Add /beta as a new public namespace (simulates a new origin registering
	// with the director).
	nsAds = append(nsAds, server_structs.NamespaceAd{
		Path: "/beta",
		Caps: server_structs.Capabilities{PublicReads: true, Reads: true},
	})
	require.NoError(t, ac.updateConfig(nsAds))

	// The token cache was invalidated by updateConfig, so /beta/file should
	// now be authorized immediately — no need to wait for TTL expiry.
	ok, _ = ac.authorize(token_scopes.Wlcg_Storage_Read, "/beta/file", "")
	assert.True(t, ok, "should be authorized for /beta/file after namespace update")

	// Original namespace should still work.
	ok, _ = ac.authorize(token_scopes.Wlcg_Storage_Read, "/alpha/file", "")
	assert.True(t, ok, "/alpha/file should still be authorized")

	// Re-applying the same list should NOT invalidate the cache.
	// Populate the cache entry for /alpha/file.
	ok, _ = ac.authorize(token_scopes.Wlcg_Storage_Read, "/alpha/file", "")
	require.True(t, ok)

	// Cache should contain a result for the empty token.
	require.NotNil(t, ac.tokenAuthz.Get(""), "cache should be populated before no-op update")

	// Update with an identical list.
	nsAdsCopy := make([]server_structs.NamespaceAd, len(nsAds))
	copy(nsAdsCopy, nsAds)
	require.NoError(t, ac.updateConfig(nsAdsCopy))

	// Cache should still be populated — no semantic change.
	require.NotNil(t, ac.tokenAuthz.Get(""), "cache should survive a no-op config update")

	cancel()
	_ = egrp.Wait()
}

// TestGetAcls_HierarchicalNamespaceOR verifies that authorization is the
// OR of all matching namespace rules.  A public parent namespace grants
// read access to paths under a private child namespace.  Two sibling
// private namespaces with different issuers both contribute ACLs.
func TestGetAcls_HierarchicalNamespaceOR(t *testing.T) {
	ac := &authConfig{}

	t.Run("PublicParentCoversPrivateChild", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://issuer.example.com")
		nsAds := []server_structs.NamespaceAd{
			{Path: "/data", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
			{
				Path: "/data/private",
				Caps: server_structs.Capabilities{Reads: true},
				Issuer: []server_structs.TokenIssuer{{
					IssuerUrl: *issuerURL,
					BasePaths: []string{"/"},
				}},
			},
		}
		require.NoError(t, ac.updateConfig(nsAds))

		acls, _, tokenErr := ac.getAcls("")
		require.NoError(t, tokenErr)
		// Only the public namespace contributes (no valid token).
		require.Len(t, acls, 1)
		assert.Equal(t, "/data", acls[0].Resource)

		// The parent's public-read ACL covers paths under the private child.
		childScope := token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/data/private/file")
		assert.True(t, acls[0].Contains(childScope),
			"public parent /data should cover /data/private/file")
	})

	t.Run("PrivateParentDoesNotCoverChildWithoutToken", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://issuer.example.com")
		nsAds := []server_structs.NamespaceAd{
			{
				Path: "/secure",
				Caps: server_structs.Capabilities{Reads: true},
				Issuer: []server_structs.TokenIssuer{{
					IssuerUrl: *issuerURL,
					BasePaths: []string{"/"},
				}},
			},
			{Path: "/secure/public", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
		}
		require.NoError(t, ac.updateConfig(nsAds))

		acls, _, tokenErr := ac.getAcls("")
		require.NoError(t, tokenErr)
		// Only the child's public namespace contributes.
		require.Len(t, acls, 1)
		assert.Equal(t, "/secure/public", acls[0].Resource)

		// Public child covers deeper paths.
		deepScope := token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/secure/public/deep/file")
		assert.True(t, acls[0].Contains(deepScope),
			"public child /secure/public should cover /secure/public/deep/file")

		// But the public child does NOT cover the private parent.
		parentScope := token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/secure/other")
		assert.False(t, acls[0].Contains(parentScope),
			"/secure/public ACL should NOT cover /secure/other")
	})

	t.Run("UnrelatedNamespacesDoNotInterfere", func(t *testing.T) {
		nsAds := []server_structs.NamespaceAd{
			{Path: "/alpha", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
			{Path: "/beta", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
		}
		require.NoError(t, ac.updateConfig(nsAds))

		acls, _, tokenErr := ac.getAcls("")
		require.NoError(t, tokenErr)
		require.Len(t, acls, 2)

		// /alpha ACL should NOT cover /beta paths.
		alphaScope := token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/alpha/file")
		betaScope := token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/beta/file")

		alphaACL := acls[0]
		if alphaACL.Resource == "/beta" {
			alphaACL = acls[1]
		}
		assert.True(t, alphaACL.Contains(alphaScope))
		assert.False(t, alphaACL.Contains(betaScope),
			"/alpha ACL should not cover /beta path")
	})
}

// TestAuthorize_HierarchicalNamespaceOR exercises the full authorize path
// (with tokenAuthz caching) to verify hierarchical OR behavior.
func TestAuthorize_HierarchicalNamespaceOR(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	egrp, ctx := errgroup.WithContext(ctx)

	ac := newAuthConfig(ctx, egrp)

	issuerURL, _ := url.Parse("https://issuer.example.com")
	nsAds := []server_structs.NamespaceAd{
		{Path: "/data", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
		{
			Path: "/data/restricted",
			Caps: server_structs.Capabilities{Reads: true},
			Issuer: []server_structs.TokenIssuer{{
				IssuerUrl: *issuerURL,
				BasePaths: []string{"/"},
			}},
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	// Public parent should grant read to paths under the private child.
	ok, _ := ac.authorize(token_scopes.Wlcg_Storage_Read, "/data/restricted/file", "")
	assert.True(t, ok, "public /data should grant read to /data/restricted/file (hierarchical OR)")

	// Unrelated namespace should remain unauthorized.
	ok, _ = ac.authorize(token_scopes.Wlcg_Storage_Read, "/other/file", "")
	assert.False(t, ok, "unrelated /other/file should be denied")

	cancel()
	_ = egrp.Wait()
}

func TestNsAdsAuthzEqual(t *testing.T) {
	issuerA, _ := url.Parse("https://issuer-a.example.com")
	issuerB, _ := url.Parse("https://issuer-b.example.com")

	base := []server_structs.NamespaceAd{
		{Path: "/public", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}},
		{
			Path: "/private",
			Caps: server_structs.Capabilities{Reads: true},
			Issuer: []server_structs.TokenIssuer{{
				IssuerUrl: *issuerA, BasePaths: []string{"/"}, RestrictedPaths: []string{"/sub"},
			}},
		},
	}

	t.Run("IdenticalLists", func(t *testing.T) {
		cp := make([]server_structs.NamespaceAd, len(base))
		copy(cp, base)
		assert.True(t, nsAdsAuthzEqual(base, cp))
	})

	t.Run("DifferentOrder", func(t *testing.T) {
		reversed := []server_structs.NamespaceAd{base[1], base[0]}
		assert.True(t, nsAdsAuthzEqual(base, reversed), "order should not matter")
	})

	t.Run("AddedNamespace", func(t *testing.T) {
		extended := append(base, server_structs.NamespaceAd{
			Path: "/new", Caps: server_structs.Capabilities{PublicReads: true},
		})
		assert.False(t, nsAdsAuthzEqual(base, extended))
	})

	t.Run("RemovedNamespace", func(t *testing.T) {
		assert.False(t, nsAdsAuthzEqual(base, base[:1]))
	})

	t.Run("ChangedCapability", func(t *testing.T) {
		cp := make([]server_structs.NamespaceAd, len(base))
		copy(cp, base)
		cp[0].Caps.Writes = true
		assert.False(t, nsAdsAuthzEqual(base, cp))
	})

	t.Run("ChangedIssuerURL", func(t *testing.T) {
		cp := make([]server_structs.NamespaceAd, len(base))
		copy(cp, base)
		cp[1].Issuer = []server_structs.TokenIssuer{{
			IssuerUrl: *issuerB, BasePaths: []string{"/"}, RestrictedPaths: []string{"/sub"},
		}}
		assert.False(t, nsAdsAuthzEqual(base, cp))
	})

	t.Run("ChangedBasePaths", func(t *testing.T) {
		cp := make([]server_structs.NamespaceAd, len(base))
		copy(cp, base)
		cp[1].Issuer = []server_structs.TokenIssuer{{
			IssuerUrl: *issuerA, BasePaths: []string{"/other"}, RestrictedPaths: []string{"/sub"},
		}}
		assert.False(t, nsAdsAuthzEqual(base, cp))
	})

	t.Run("ChangedRestrictedPaths", func(t *testing.T) {
		cp := make([]server_structs.NamespaceAd, len(base))
		copy(cp, base)
		cp[1].Issuer = []server_structs.TokenIssuer{{
			IssuerUrl: *issuerA, BasePaths: []string{"/"}, RestrictedPaths: []string{"/other"},
		}}
		assert.False(t, nsAdsAuthzEqual(base, cp))
	})

	t.Run("BothEmpty", func(t *testing.T) {
		assert.True(t, nsAdsAuthzEqual(nil, nil))
		assert.True(t, nsAdsAuthzEqual([]server_structs.NamespaceAd{}, []server_structs.NamespaceAd{}))
	})
}

// setupTokenAuthConfig configures ac with one private namespace,
// /private, that allows token-based reads and writes from
// issuer, and trusts a freshly generated signing key for that
// issuer.  It returns the private key so the caller can sign tokens.
func setupTokenAuthConfig(t *testing.T, ac *authConfig, issuer string) jwk.Key {
	privKey, pubKeySet, _, err := test_utils.GenerateJWK()
	require.NoError(t, err)

	// Pre-populate the issuer key cache so getResourceScopes never tries
	// to look up the JWKS over the network.
	require.NotNil(t, ac.issuerKeys, "authConfig must be built with newAuthConfig")
	ac.issuerKeys.Set(issuer, pubKeySet)

	issuerURL, err := url.Parse(issuer)
	require.NoError(t, err)
	nsAds := []server_structs.NamespaceAd{
		{
			Path: "/private",
			Caps: server_structs.Capabilities{Reads: true, Writes: true},
			Issuer: []server_structs.TokenIssuer{
				{
					IssuerUrl: *issuerURL,
					BasePaths: []string{"/private"},
				},
			},
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))
	return privKey
}

// createToken signs a SciTokens 2.0 token / WLCG token from issuer
// carrying the given scope on given namespace
func createToken(t *testing.T, tc token.TokenConfig, privKey jwk.Key, issuer string, scope token_scopes.TokenScope, res string) string {
	tc.Issuer = issuer
	tc.Lifetime = time.Minute
	tc.Subject = "test-user"
	tc.AddAudienceAny()
	tc.AddResourceScopes(token_scopes.ResourceScope{Authorization: scope, Resource: res})
	tok, err := tc.CreateTokenWithKey(privKey)
	require.NoError(t, err)
	return tok
}

// TestGetResourceScopes verifies that getResourceScopes correctly
// parses the token fields. Especially, this test focus on translating the
// SciTokens scopes of a trusted token into the equivalent WLCG scopes.
func TestGetResourceScopes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	egrp, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})

	ac := newAuthConfig(ctx, egrp)
	issuer := "https://issuer.example.com"
	res := "/private"
	privKey := setupTokenAuthConfig(t, ac, issuer)

	tests := []struct {
		name       string
		token      string
		wantScope  []token_scopes.ResourceScope
		wantIssuer string
		wantError  error
	}{
		{
			name:       "Read-becomes-storage.read",
			token:      createToken(t, token.NewScitoken(), privKey, issuer, token_scopes.Scitokens_Read, res),
			wantScope:  []token_scopes.ResourceScope{{Authorization: token_scopes.Wlcg_Storage_Read, Resource: res}},
			wantIssuer: issuer,
			wantError:  nil,
		},
		{
			name:       "Write-becomes-storage.modify",
			token:      createToken(t, token.NewScitoken(), privKey, issuer, token_scopes.Scitokens_Write, res),
			wantScope:  []token_scopes.ResourceScope{{Authorization: token_scopes.Wlcg_Storage_Modify, Resource: res}},
			wantIssuer: issuer,
			wantError:  nil,
		},
		{
			name:       "storage.read-stays",
			token:      createToken(t, token.NewWLCGToken(), privKey, issuer, token_scopes.Wlcg_Storage_Read, res),
			wantScope:  []token_scopes.ResourceScope{{Authorization: token_scopes.Wlcg_Storage_Read, Resource: res}},
			wantIssuer: issuer,
			wantError:  nil,
		},
		{
			name:       "storage.modify-stays",
			token:      createToken(t, token.NewWLCGToken(), privKey, issuer, token_scopes.Wlcg_Storage_Modify, res),
			wantScope:  []token_scopes.ResourceScope{{Authorization: token_scopes.Wlcg_Storage_Modify, Resource: res}},
			wantIssuer: issuer,
			wantError:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actualScopes, actualIssuer, _, actualError := ac.getResourceScopes(tt.token)
			require.ErrorIs(t, actualError, tt.wantError)
			require.Equal(t, tt.wantIssuer, actualIssuer)
			assert.ElementsMatch(t, tt.wantScope, actualScopes)
		})
	}
}

// TestAuthorizeAcceptSciTokens verifies end to end that a SciToken
// with read or write scope is granted the matching access to a private
// namespace.
func TestAuthorizeAcceptSciTokens(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	egrp, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})

	ac := newAuthConfig(ctx, egrp)
	issuer := "https://issuer.example.com"
	res := "/"
	privKey := setupTokenAuthConfig(t, ac, issuer)

	t.Run("Read-token-can-read", func(t *testing.T) {
		tok := createToken(t, token.NewScitoken(), privKey, issuer, token_scopes.Scitokens_Read, res)
		ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/private/file", tok)
		assert.True(t, ok, "read should be granted, got reason: %s", reason)
	})

	t.Run("Write-token-can-write", func(t *testing.T) {
		tok := createToken(t, token.NewScitoken(), privKey, issuer, token_scopes.Scitokens_Write, res)
		ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Modify, "/private/file", tok)
		assert.True(t, ok, "write should be granted, got reason: %s", reason)
	})
}

// newTestIssuerServer generates a signing key and starts an HTTP server that
// publishes its public half via JWKS along with the OpenID discovery document.
// It returns the signing key and the issuer URL.
func newTestIssuerServer(t *testing.T) (jwk.Key, string) {
	privEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.FromRaw(privEC)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, "test-key"))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.ES256))

	pubKey, err := key.PublicKey()
	require.NoError(t, err)
	require.NoError(t, pubKey.Set(jwk.KeyIDKey, "test-key"))
	require.NoError(t, pubKey.Set(jwk.AlgorithmKey, jwa.ES256))

	jwks := jwk.NewSet()
	require.NoError(t, jwks.AddKey(pubKey))

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		data, _ := json.Marshal(jwks)
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cfg := map[string]interface{}{
			"issuer":   "http://" + r.Host,
			"jwks_uri": "http://" + r.Host + "/jwks",
		}
		data, _ := json.Marshal(cfg)
		_, _ = w.Write(data)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return key, server.URL
}

// mintTestToken creates a signed token from the given issuer with an explicit
// expiration time.
func mintTestToken(t *testing.T, key jwk.Key, issuer string, exp time.Time, scopes string) string {
	tok, err := jwt.NewBuilder().
		Issuer(issuer).
		Subject("alice").
		IssuedAt(time.Now().Add(-5*time.Minute)).
		Expiration(exp).
		Claim("scope", scopes).
		Audience([]string{"https://wlcg.cern.ch/jwt/v1/any"}).
		Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key))
	require.NoError(t, err)
	return string(signed)
}

// TestAuthorize_TokenExpiryBoundsCacheEntry verifies the fixes for issue
// #3696 in the local cache: a cached authorization entry must not outlive the
// token that produced it, and a cache read must not extend the entry's
// lifetime (touch-on-hit).
func TestAuthorize_TokenExpiryBoundsCacheEntry(t *testing.T) {
	key, issuerURL := newTestIssuerServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	egrp, ctx := errgroup.WithContext(ctx)

	ac := newAuthConfig(ctx, egrp)

	parsedIssuer, err := url.Parse(issuerURL)
	require.NoError(t, err)
	nsAds := []server_structs.NamespaceAd{
		{
			Path: "/data",
			Caps: server_structs.Capabilities{Reads: true},
			Issuer: []server_structs.TokenIssuer{{
				IssuerUrl: *parsedIssuer,
				BasePaths: []string{"/data"},
			}},
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	tokenLifetime := 30 * time.Second
	now := time.Now()
	tokenStr := mintTestToken(t, key, issuerURL, now.Add(tokenLifetime), "storage.read:/")

	ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/data/file.txt", tokenStr)
	require.True(t, ok, "a currently-valid token should authorize (denied: %s)", reason)

	item := ac.tokenAuthz.Get(tokenStr)
	require.NotNil(t, item)
	maxExpiry := now.Add(tokenLifetime + token.ClockSkewLeeway + 10*time.Second)
	assert.True(t, item.ExpiresAt().Before(maxExpiry),
		"cache entry expiry %v should be clamped near the token's exp, not the default TTL", item.ExpiresAt())

	// A read must not push the entry's expiry out.  Touch-on-hit would reset
	// the expiry to the read's time.Now() plus the TTL.  Wait until the clock
	// has moved past the insertion so that a touch cannot produce the same
	// stamp; on a coarse clock the two reads could otherwise share a tick and
	// the equality check below would pass with touch-on-hit enabled.
	firstExpiry := item.ExpiresAt()
	inserted := time.Now()
	require.Eventually(t, func() bool { return time.Now().After(inserted) },
		time.Second, time.Millisecond, "the clock should advance")
	ok, _ = ac.authorize(token_scopes.Wlcg_Storage_Read, "/data/file.txt", tokenStr)
	require.True(t, ok)
	item = ac.tokenAuthz.Get(tokenStr)
	require.NotNil(t, item)
	assert.True(t, firstExpiry.Equal(item.ExpiresAt()),
		"a cache read must not extend the entry's expiry (was %v, now %v)", firstExpiry, item.ExpiresAt())

	cancel()
	_ = egrp.Wait()
}

// TestAuthorize_ExpiredTokenDenied verifies that a token whose exp is past
// (beyond the verifier's clock-skew leeway) no longer grants access to a
// private namespace.
func TestAuthorize_ExpiredTokenDenied(t *testing.T) {
	key, issuerURL := newTestIssuerServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	egrp, ctx := errgroup.WithContext(ctx)

	ac := newAuthConfig(ctx, egrp)

	parsedIssuer, err := url.Parse(issuerURL)
	require.NoError(t, err)
	nsAds := []server_structs.NamespaceAd{
		{
			Path: "/data",
			Caps: server_structs.Capabilities{Reads: true},
			Issuer: []server_structs.TokenIssuer{{
				IssuerUrl: *parsedIssuer,
				BasePaths: []string{"/data"},
			}},
		},
	}
	require.NoError(t, ac.updateConfig(nsAds))

	tokenStr := mintTestToken(t, key, issuerURL,
		time.Now().Add(-2*token.ClockSkewLeeway), "storage.read:/")

	ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/data/file.txt", tokenStr)
	assert.False(t, ok, "an expired token must not authorize")
	assert.Contains(t, reason, "token validation failed")

	cancel()
	_ = egrp.Wait()
}

// TestAuthorizeExplainsTokenRejection checks that a refused token's denial
// says why.  The cache used to log every such refusal as a bare "token
// validation failed", which hid an issuer whose keys the cache could not use
// behind what looked like users presenting bad tokens.
func TestAuthorizeExplainsTokenRejection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	egrp, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})

	ac := newAuthConfig(ctx, egrp)
	issuer := "https://issuer.example.com"
	privKey := setupTokenAuthConfig(t, ac, issuer)

	t.Run("untrusted-issuer", func(t *testing.T) {
		stranger := "https://stranger.example.com"
		tok := createToken(t, token.NewWLCGToken(), privKey, stranger, token_scopes.Wlcg_Storage_Read, "/")
		ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/private/file", tok)
		assert.False(t, ok)
		assert.Contains(t, reason, "token validation failed: ")
		assert.Contains(t, reason, stranger+" is not one of the trusted issuers")
	})

	t.Run("key-not-published-by-issuer", func(t *testing.T) {
		// A trusted issuer, but signed with a key it never published.
		otherKey, _, _, err := test_utils.GenerateJWK()
		require.NoError(t, err)
		tok := createToken(t, token.NewWLCGToken(), otherKey, issuer, token_scopes.Wlcg_Storage_Read, "/")
		ok, reason := ac.authorize(token_scopes.Wlcg_Storage_Read, "/private/file", tok)
		assert.False(t, ok)
		assert.Contains(t, reason, "token validation failed: ")
		assert.Contains(t, reason, "verification failed")
	})

	t.Run("namespaces-not-loaded", func(t *testing.T) {
		// Before the director's namespace list arrives, a token cannot be
		// trusted for anything, and the denial should say that rather than
		// blame the token.
		fresh := newAuthConfig(ctx, egrp)
		tok := createToken(t, token.NewWLCGToken(), privKey, issuer, token_scopes.Wlcg_Storage_Read, "/")
		ok, reason := fresh.authorize(token_scopes.Wlcg_Storage_Read, "/private/file", tok)
		assert.False(t, ok)
		assert.Contains(t, reason, "has not yet loaded the federation's namespaces")
	})
}
