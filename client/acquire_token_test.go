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

package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// TestParseScope tests the parseScope helper function
func TestParseScope(t *testing.T) {
	tests := []struct {
		name           string
		scope          string
		expectedAuthz  string
		expectedRes    string
		expectedHasRes bool
	}{
		{
			name:           "scope with resource",
			scope:          "storage.read:/foo/bar",
			expectedAuthz:  "storage.read",
			expectedRes:    "/foo/bar",
			expectedHasRes: true,
		},
		{
			name:           "scope without resource",
			scope:          "storage.read",
			expectedAuthz:  "storage.read",
			expectedRes:    "",
			expectedHasRes: false,
		},
		{
			name:           "scope with empty resource",
			scope:          "storage.read:",
			expectedAuthz:  "storage.read",
			expectedRes:    "",
			expectedHasRes: true,
		},
		{
			name:           "scope with multiple colons",
			scope:          "storage.read:/foo:bar/baz",
			expectedAuthz:  "storage.read",
			expectedRes:    "/foo:bar/baz",
			expectedHasRes: true,
		},
		{
			name:           "empty scope",
			scope:          "",
			expectedAuthz:  "",
			expectedRes:    "",
			expectedHasRes: false,
		},
		{
			name:           "scitoken read scope with resource",
			scope:          "read:/data",
			expectedAuthz:  "read",
			expectedRes:    "/data",
			expectedHasRes: true,
		},
		{
			name:           "scitoken write scope with resource",
			scope:          "write:/data",
			expectedAuthz:  "write",
			expectedRes:    "/data",
			expectedHasRes: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authz, resource, hasResource := parseScope(tt.scope)
			assert.Equal(t, tt.expectedAuthz, authz)
			assert.Equal(t, tt.expectedRes, resource)
			assert.Equal(t, tt.expectedHasRes, hasResource)
		})
	}
}

// TestMatchesResource tests the matchesResource helper function
func TestMatchesResource(t *testing.T) {
	tests := []struct {
		name           string
		targetResource string
		scopeResource  string
		operation      config.TokenOperation
		expected       bool
	}{
		// Basic prefix matching (non-shared operations)
		{
			name:           "exact match",
			targetResource: "/foo/bar",
			scopeResource:  "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "prefix match",
			targetResource: "/foo/bar/baz",
			scopeResource:  "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "prefix match at root",
			targetResource: "/foo/bar",
			scopeResource:  "/",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "no match - different paths",
			targetResource: "/other/path",
			scopeResource:  "/foo/bar",
			operation:      config.TokenRead,
			expected:       false,
		},
		{
			name:           "partial prefix does match (string prefix behavior)",
			targetResource: "/foobar",
			scopeResource:  "/foo",
			operation:      config.TokenRead,
			expected:       true, // Note: This is string prefix matching, not path-segment matching
		},
		{
			name:           "no match - completely different paths",
			targetResource: "/bar/baz",
			scopeResource:  "/foo",
			operation:      config.TokenRead,
			expected:       false,
		},
		// Trailing slash normalization
		{
			name:           "scope with trailing slash matches target without",
			targetResource: "/gluex",
			scopeResource:  "/gluex/",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "scope with trailing slash matches target subpath",
			targetResource: "/gluex/data/file.txt",
			scopeResource:  "/gluex/",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "target with trailing slash matches scope without",
			targetResource: "/gluex/",
			scopeResource:  "/gluex",
			operation:      config.TokenRead,
			expected:       true,
		},
		// Shared operations (prefer exact match)
		{
			name:           "shared write exact match",
			targetResource: "/foo/bar",
			scopeResource:  "/foo/bar",
			operation:      config.TokenSharedWrite,
			expected:       true,
		},
		{
			name:           "shared read exact match",
			targetResource: "/foo/bar",
			scopeResource:  "/foo/bar",
			operation:      config.TokenSharedRead,
			expected:       true,
		},
		{
			name:           "shared write prefix match rejected",
			targetResource: "/foo/bar/baz",
			scopeResource:  "/foo/bar",
			operation:      config.TokenSharedWrite,
			expected:       false,
		},
		// Write operation
		{
			name:           "write prefix match",
			targetResource: "/data/upload/file.txt",
			scopeResource:  "/data/upload",
			operation:      config.TokenWrite,
			expected:       true,
		},
		// Delete operation
		{
			name:           "delete prefix match",
			targetResource: "/data/file.txt",
			scopeResource:  "/data",
			operation:      config.TokenDelete,
			expected:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := matchesResource(tt.targetResource, tt.scopeResource, tt.operation)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestIsValidWLCGScope tests the isValidWLCGScope helper function
func TestIsValidWLCGScope(t *testing.T) {
	tests := []struct {
		name      string
		authz     string
		operation config.TokenOperation
		expected  bool
	}{
		// Read operations
		{
			name:      "storage.read for TokenRead",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: config.TokenRead,
			expected:  true,
		},
		{
			name:      "storage.read for TokenSharedRead",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: config.TokenSharedRead,
			expected:  true,
		},
		{
			name:      "storage.modify for TokenRead - rejected",
			authz:     token_scopes.Wlcg_Storage_Modify.String(),
			operation: config.TokenRead,
			expected:  false,
		},
		// Write operations
		{
			name:      "storage.modify for TokenWrite",
			authz:     token_scopes.Wlcg_Storage_Modify.String(),
			operation: config.TokenWrite,
			expected:  true,
		},
		{
			name:      "storage.create for TokenWrite",
			authz:     token_scopes.Wlcg_Storage_Create.String(),
			operation: config.TokenWrite,
			expected:  true,
		},
		{
			name:      "storage.modify for TokenSharedWrite",
			authz:     token_scopes.Wlcg_Storage_Modify.String(),
			operation: config.TokenSharedWrite,
			expected:  true,
		},
		{
			name:      "storage.create for TokenSharedWrite",
			authz:     token_scopes.Wlcg_Storage_Create.String(),
			operation: config.TokenSharedWrite,
			expected:  true,
		},
		{
			name:      "storage.read for TokenWrite - rejected",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: config.TokenWrite,
			expected:  false,
		},
		// Delete operations
		{
			name:      "storage.modify for TokenDelete",
			authz:     token_scopes.Wlcg_Storage_Modify.String(),
			operation: config.TokenDelete,
			expected:  true,
		},
		{
			name:      "storage.create for TokenDelete - rejected",
			authz:     token_scopes.Wlcg_Storage_Create.String(),
			operation: config.TokenDelete,
			expected:  false,
		},
		{
			name:      "storage.read for TokenDelete - rejected",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: config.TokenDelete,
			expected:  false,
		},
		// Invalid scope
		{
			name:      "invalid scope for any operation",
			authz:     "invalid.scope",
			operation: config.TokenRead,
			expected:  false,
		},
		// Zero operation (no operation set)
		{
			name:      "storage.read with no operation",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: 0,
			expected:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidWLCGScope(tt.authz, tt.operation)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestIsValidSciScope tests the isValidSciScope helper function
func TestIsValidSciScope(t *testing.T) {
	tests := []struct {
		name      string
		authz     string
		operation config.TokenOperation
		expected  bool
	}{
		// Read operations
		{
			name:      "read for TokenRead",
			authz:     token_scopes.Scitokens_Read.String(),
			operation: config.TokenRead,
			expected:  true,
		},
		{
			name:      "read for TokenSharedRead",
			authz:     token_scopes.Scitokens_Read.String(),
			operation: config.TokenSharedRead,
			expected:  true,
		},
		{
			name:      "write for TokenRead - rejected",
			authz:     token_scopes.Scitokens_Write.String(),
			operation: config.TokenRead,
			expected:  false,
		},
		// Write operations
		{
			name:      "write for TokenWrite",
			authz:     token_scopes.Scitokens_Write.String(),
			operation: config.TokenWrite,
			expected:  true,
		},
		{
			name:      "write for TokenSharedWrite",
			authz:     token_scopes.Scitokens_Write.String(),
			operation: config.TokenSharedWrite,
			expected:  true,
		},
		{
			name:      "read for TokenWrite - rejected",
			authz:     token_scopes.Scitokens_Read.String(),
			operation: config.TokenWrite,
			expected:  false,
		},
		// Delete operations
		{
			name:      "write for TokenDelete",
			authz:     token_scopes.Scitokens_Write.String(),
			operation: config.TokenDelete,
			expected:  true,
		},
		{
			name:      "read for TokenDelete - rejected",
			authz:     token_scopes.Scitokens_Read.String(),
			operation: config.TokenDelete,
			expected:  false,
		},
		// Invalid scope
		{
			name:      "invalid scope for any operation",
			authz:     "invalid.scope",
			operation: config.TokenRead,
			expected:  false,
		},
		// WLCG scopes should be rejected for SciToken validation
		{
			name:      "storage.read for TokenRead - rejected (WLCG scope)",
			authz:     token_scopes.Wlcg_Storage_Read.String(),
			operation: config.TokenRead,
			expected:  false,
		},
		// Zero operation (no operation set)
		{
			name:      "read with no operation",
			authz:     token_scopes.Scitokens_Read.String(),
			operation: 0,
			expected:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidSciScope(tt.authz, tt.operation)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestHasAcceptableScope tests the hasAcceptableScope helper function
func TestHasAcceptableScope(t *testing.T) {
	tests := []struct {
		name           string
		scopes         string
		isWLCG         bool
		isSci          bool
		targetResource string
		operation      config.TokenOperation
		expected       bool
	}{
		// WLCG token scopes
		{
			name:           "WLCG read scope matches",
			scopes:         "storage.read:/foo",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "WLCG modify scope for write",
			scopes:         "storage.modify:/data",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/data/file.txt",
			operation:      config.TokenWrite,
			expected:       true,
		},
		{
			name:           "WLCG create scope for write",
			scopes:         "storage.create:/data",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/data/file.txt",
			operation:      config.TokenWrite,
			expected:       true,
		},
		{
			name:           "WLCG scope without resource",
			scopes:         "storage.read",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/any/path",
			operation:      config.TokenRead,
			expected:       true,
		},
		// SciToken scopes
		{
			name:           "SciToken read scope matches",
			scopes:         "read:/foo",
			isWLCG:         false,
			isSci:          true,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "SciToken write scope for write",
			scopes:         "write:/data",
			isWLCG:         false,
			isSci:          true,
			targetResource: "/data/file.txt",
			operation:      config.TokenWrite,
			expected:       true,
		},
		{
			name:           "SciToken scope without resource",
			scopes:         "read",
			isWLCG:         false,
			isSci:          true,
			targetResource: "/any/path",
			operation:      config.TokenRead,
			expected:       true,
		},
		// Multiple scopes
		{
			name:           "multiple WLCG scopes - second matches",
			scopes:         "storage.modify:/other storage.read:/foo",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "multiple SciToken scopes - second matches",
			scopes:         "write:/other read:/foo",
			isWLCG:         false,
			isSci:          true,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		// No matching scope
		{
			name:           "WLCG wrong resource path",
			scopes:         "storage.read:/other",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       false,
		},
		{
			name:           "SciToken wrong resource path",
			scopes:         "read:/other",
			isWLCG:         false,
			isSci:          true,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       false,
		},
		{
			name:           "WLCG wrong scope type for operation",
			scopes:         "storage.read:/foo",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/foo/bar",
			operation:      config.TokenWrite,
			expected:       false,
		},
		// Both isWLCG and isSci can be true (dual-profile token)
		{
			name:           "dual profile - WLCG scope matches",
			scopes:         "storage.read:/foo",
			isWLCG:         true,
			isSci:          true,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		{
			name:           "dual profile - SciToken scope matches",
			scopes:         "read:/foo",
			isWLCG:         true,
			isSci:          true,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       true,
		},
		// Empty/invalid scopes
		{
			name:           "empty scope string",
			scopes:         "",
			isWLCG:         true,
			isSci:          false,
			targetResource: "/foo",
			operation:      config.TokenRead,
			expected:       false,
		},
		{
			name:           "neither WLCG nor SciToken",
			scopes:         "storage.read:/foo",
			isWLCG:         false,
			isSci:          false,
			targetResource: "/foo/bar",
			operation:      config.TokenRead,
			expected:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := config.TokenGenerationOpts{Operation: tt.operation}
			result := hasAcceptableScope(tt.scopes, tt.isWLCG, tt.isSci, tt.targetResource, opts)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// FuzzParseScope fuzzes the parseScope function to ensure it handles arbitrary input without panicking
func FuzzParseScope(f *testing.F) {
	// Seed corpus with representative examples
	seeds := []string{
		"",
		"storage.read",
		"storage.read:/",
		"storage.read:/foo/bar",
		"read:/data",
		"write:/data",
		"storage.modify:/path/to/resource",
		"scope:resource:extra:colons",
		":",
		"::",
		"a]]]]]]]]]",
		"\x00\x01\x02",
		"storage.read:" + string(make([]byte, 1000)), // long resource path
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, scope string) {
		// parseScope should never panic
		authz, resource, hasResource := parseScope(scope)

		// Basic invariants
		if scope == "" {
			if authz != "" || resource != "" || hasResource {
				t.Errorf("empty scope should return empty authz and resource")
			}
		}
		if hasResource && !strings.Contains(scope, ":") {
			t.Errorf("hasResource is true but scope has no colon: %q", scope)
		}
	})
}

// FuzzMatchesResource fuzzes the matchesResource function
func FuzzMatchesResource(f *testing.F) {
	// Seed corpus
	seeds := []struct {
		target string
		scope  string
	}{
		{"/foo/bar", "/foo"},
		{"/foo/bar/baz", "/foo/bar"},
		{"/", "/"},
		{"/foo", "/foo/"},
		{"/foo/", "/foo"},
		{"", ""},
		{"/foobar", "/foo"},
		{"/data/file.txt", "/data"},
	}
	for _, seed := range seeds {
		f.Add(seed.target, seed.scope)
	}

	operations := []config.TokenOperation{
		config.TokenRead,
		config.TokenWrite,
		config.TokenSharedRead,
		config.TokenSharedWrite,
		config.TokenDelete,
	}

	f.Fuzz(func(t *testing.T, targetResource, scopeResource string) {
		// matchesResource should never panic for any input
		for _, op := range operations {
			_ = matchesResource(targetResource, scopeResource, op)
		}
	})
}

// FuzzIsValidWLCGScope fuzzes the isValidWLCGScope function
func FuzzIsValidWLCGScope(f *testing.F) {
	// Seed corpus with valid and invalid scopes
	seeds := []string{
		"storage.read",
		"storage.create",
		"storage.modify",
		"storage.stage",
		"read",
		"write",
		"",
		"invalid.scope",
		"STORAGE.READ",
		"storage.read.extra",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	operations := []config.TokenOperation{
		0, // no operation
		config.TokenRead,
		config.TokenWrite,
		config.TokenSharedRead,
		config.TokenSharedWrite,
		config.TokenDelete,
	}

	f.Fuzz(func(t *testing.T, authz string) {
		// isValidWLCGScope should never panic
		for _, op := range operations {
			_ = isValidWLCGScope(authz, op)
		}
	})
}

// FuzzIsValidSciScope fuzzes the isValidSciScope function
func FuzzIsValidSciScope(f *testing.F) {
	// Seed corpus with valid and invalid scopes
	seeds := []string{
		"read",
		"write",
		"storage.read",
		"storage.modify",
		"",
		"invalid",
		"READ",
		"read.extra",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	operations := []config.TokenOperation{
		0,
		config.TokenRead,
		config.TokenWrite,
		config.TokenSharedRead,
		config.TokenSharedWrite,
		config.TokenDelete,
	}

	f.Fuzz(func(t *testing.T, authz string) {
		// isValidSciScope should never panic
		for _, op := range operations {
			_ = isValidSciScope(authz, op)
		}
	})
}

// FuzzHasAcceptableScope fuzzes the hasAcceptableScope function
func FuzzHasAcceptableScope(f *testing.F) {
	// Seed corpus
	seeds := []struct {
		scopes         string
		targetResource string
	}{
		{"storage.read:/foo", "/foo/bar"},
		{"read:/data write:/other", "/data/file"},
		{"storage.modify:/", "/any/path"},
		{"", "/foo"},
		{"invalid", "/foo"},
		{"storage.read", "/any"},
		{"read write", "/path"},
		{"storage.read:/foo storage.modify:/bar", "/foo/baz"},
	}
	for _, seed := range seeds {
		f.Add(seed.scopes, seed.targetResource)
	}

	operations := []config.TokenOperation{
		config.TokenRead,
		config.TokenWrite,
		config.TokenSharedRead,
		config.TokenSharedWrite,
		config.TokenDelete,
	}

	f.Fuzz(func(t *testing.T, scopes, targetResource string) {
		opts := config.TokenGenerationOpts{}

		// hasAcceptableScope should never panic for any combination
		for _, op := range operations {
			opts.Operation = op
			// Test all combinations of isWLCG and isSci
			_ = hasAcceptableScope(scopes, true, false, targetResource, opts)
			_ = hasAcceptableScope(scopes, false, true, targetResource, opts)
			_ = hasAcceptableScope(scopes, true, true, targetResource, opts)
			_ = hasAcceptableScope(scopes, false, false, targetResource, opts)
		}
	})
}

// Helper function to create a test JWT key
func createTestJWK(t *testing.T) jwk.Key {
	privEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwkKey, err := jwk.FromRaw(privEC)
	require.NoError(t, err)
	require.NoError(t, jwkKey.Set(jwk.KeyIDKey, "test-ec-key"))
	require.NoError(t, jwkKey.Set(jwk.AlgorithmKey, jwa.ES256))

	return jwkKey
}

// TestTokenIsAcceptableForSciTokens verifies if a scitoken-profile JWT is acceptable for a given namespace
func TestTokenIsAcceptableForSciTokens(t *testing.T) {
	issuerURL, err := url.Parse("https://issuer.example")
	require.NoError(t, err)

	// Build a minimal DirectorResponse whose namespace is "/foo"
	dirResp := server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{
			Namespace: "/foo",
		},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Issuers:   []*url.URL{issuerURL},
			BasePaths: []string{"/foo"},
		},
	}

	jwkKey := createTestJWK(t)

	t.Run("SciToken read accepted for matching resource", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenSharedRead}

		tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Read, "/bar"))

		sciTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		sciTok := string(sciTokBytes)

		// Resource "/foo/bar" matches namespace "/foo" and scope "/bar" exactly
		accepted := tokenIsAcceptable(sciTok, "/foo/bar", dirResp, opts)
		assert.True(t, accepted, "expected SciToken to be acceptable for /foo/bar")
	})

	t.Run("SciToken rejected for resource outside namespace", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenSharedRead}

		tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Read, "/bar"))

		sciTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		sciTok := string(sciTokBytes)

		// Resource "/other/bar" lies outside the declared namespace
		accepted := tokenIsAcceptable(sciTok, "/other/bar", dirResp, opts)
		assert.False(t, accepted, "expected SciToken for /other/bar to be rejected")
	})

	t.Run("SciToken write accepted for delete operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenDelete}

		tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Write, "/bar"))

		sciTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		sciTok := string(sciTokBytes)

		accepted := tokenIsAcceptable(sciTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected SciToken with write scope to be acceptable for TokenDelete operation")
	})

	t.Run("SciToken write accepted for write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenWrite}

		tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Write, "/bar"))

		sciTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		sciTok := string(sciTokBytes)

		accepted := tokenIsAcceptable(sciTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected SciToken with write scope to be acceptable for TokenWrite operation")
	})

	t.Run("SciToken read rejected for write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenWrite}

		tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Read, "/bar"))

		sciTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		sciTok := string(sciTokBytes)

		accepted := tokenIsAcceptable(sciTok, "/foo/bar/baz", dirResp, opts)
		assert.False(t, accepted, "expected SciToken with read scope to be rejected for TokenWrite operation")
	})
}

// TestTokenIsAcceptableForWLCGTokens verifies if a WLCG-profile JWT is acceptable for a given namespace
func TestTokenIsAcceptableForWLCGTokens(t *testing.T) {
	issuerURL, err := url.Parse("https://issuer.example")
	require.NoError(t, err)

	// Build a minimal DirectorResponse whose namespace is "/foo"
	dirResp := server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{
			Namespace: "/foo",
		},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Issuers:   []*url.URL{issuerURL},
			BasePaths: []string{"/foo"},
		},
	}

	jwkKey := createTestJWK(t)

	t.Run("WLCG storage.read accepted for read operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		// Resource "/foo/bar/baz" is inside namespace and matches scope
		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token to be acceptable for /foo/bar/baz")
	})

	t.Run("WLCG storage.read accepted for shared read operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenSharedRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token to be acceptable for shared read")
	})

	t.Run("WLCG rejected for resource outside namespace", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		// Resource "/other/bar" lies outside the declared namespace
		accepted := tokenIsAcceptable(wlcgTok, "/other/bar", dirResp, opts)
		assert.False(t, accepted, "expected WLCG token for /other/bar to be rejected")
	})

	t.Run("WLCG storage.modify accepted for write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenWrite}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Modify, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token with storage.modify to be acceptable for write")
	})

	t.Run("WLCG storage.create accepted for write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenWrite}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Create, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token with storage.create to be acceptable for write")
	})

	t.Run("WLCG storage.create accepted for shared write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenSharedWrite}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Create, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token with storage.create to be acceptable for shared write")
	})

	t.Run("WLCG storage.modify accepted for delete operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenDelete}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Modify, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.True(t, accepted, "expected WLCG token with storage.modify to be acceptable for delete")
	})

	t.Run("WLCG storage.create rejected for delete operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenDelete}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Create, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.False(t, accepted, "expected WLCG token with storage.create to be rejected for delete")
	})

	t.Run("WLCG storage.read rejected for write operation", func(t *testing.T) {
		opts := config.TokenGenerationOpts{Operation: config.TokenWrite}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		wlcgTokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		wlcgTok := string(wlcgTokBytes)

		accepted := tokenIsAcceptable(wlcgTok, "/foo/bar/baz", dirResp, opts)
		assert.False(t, accepted, "expected WLCG token with storage.read to be rejected for write")
	})
}

// TestTokenIsAcceptableIssuerValidation verifies issuer matching behavior
func TestTokenIsAcceptableIssuerValidation(t *testing.T) {
	jwkKey := createTestJWK(t)

	t.Run("token rejected when issuer does not match", func(t *testing.T) {
		issuerURL, err := url.Parse("https://trusted-issuer.example")
		require.NoError(t, err)

		dirResp := server_structs.DirectorResponse{
			XPelNsHdr: server_structs.XPelNs{
				Namespace: "/foo",
			},
			XPelTokGenHdr: server_structs.XPelTokGen{
				Issuers:   []*url.URL{issuerURL},
				BasePaths: []string{"/foo"},
			},
		}

		opts := config.TokenGenerationOpts{Operation: config.TokenRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://untrusted-issuer.example" // Different from dirResp
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		tokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		tok := string(tokBytes)

		accepted := tokenIsAcceptable(tok, "/foo/bar", dirResp, opts)
		assert.False(t, accepted, "expected token with wrong issuer to be rejected")
	})

	t.Run("token accepted when issuer is in list", func(t *testing.T) {
		issuerURL1, _ := url.Parse("https://issuer1.example")
		issuerURL2, _ := url.Parse("https://issuer2.example")

		dirResp := server_structs.DirectorResponse{
			XPelNsHdr: server_structs.XPelNs{
				Namespace: "/foo",
			},
			XPelTokGenHdr: server_structs.XPelTokGen{
				Issuers:   []*url.URL{issuerURL1, issuerURL2},
				BasePaths: []string{"/foo"},
			},
		}

		opts := config.TokenGenerationOpts{Operation: config.TokenRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://issuer2.example" // Second issuer in list
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		tokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		tok := string(tokBytes)

		accepted := tokenIsAcceptable(tok, "/foo/bar", dirResp, opts)
		assert.True(t, accepted, "expected token with matching issuer to be accepted")
	})

	t.Run("token accepted when no issuers specified in dirResp", func(t *testing.T) {
		dirResp := server_structs.DirectorResponse{
			XPelNsHdr: server_structs.XPelNs{
				Namespace: "/foo",
			},
			XPelTokGenHdr: server_structs.XPelTokGen{
				Issuers:   []*url.URL{}, // Empty issuers list
				BasePaths: []string{"/foo"},
			},
		}

		opts := config.TokenGenerationOpts{Operation: config.TokenRead}

		tc, err := token.NewTokenConfig(token.WlcgProfile{})
		require.NoError(t, err)
		tc.Lifetime = time.Hour
		tc.Issuer = "https://any-issuer.example"
		tc.Subject = "test-subject"
		tc.AddAudienceAny()
		tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/bar"))

		tokBytes, err := tc.CreateTokenWithKey(jwkKey)
		require.NoError(t, err)
		tok := string(tokBytes)

		accepted := tokenIsAcceptable(tok, "/foo/bar", dirResp, opts)
		assert.True(t, accepted, "expected token to be accepted when no issuers specified")
	})
}

// buildRawToken constructs a signed JWT with only the time-related claims set,
// bypassing token.NewTokenConfig (which refuses a non-positive Lifetime and so
// cannot produce an already-expired token).
func buildRawToken(t *testing.T, jwkKey jwk.Key, exp time.Time, nbf time.Time) string {
	t.Helper()

	builder := jwt.NewBuilder().
		Issuer("https://issuer.example").
		Expiration(exp)
	if !nbf.IsZero() {
		builder = builder.NotBefore(nbf)
	}
	tok, err := builder.Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwkKey.Algorithm(), jwkKey))
	require.NoError(t, err)
	return string(signed)
}

// captureDebugLogs installs a global logrus test hook and raises the effective
// log level to Debug (the default level would otherwise drop Debug entries
// before the hook ever saw them), restoring the prior level on cleanup.
func captureDebugLogs(t *testing.T) *logrustest.Hook {
	t.Helper()
	hook := logrustest.NewGlobal()
	origLevel := config.GetEffectiveLogLevel()
	config.SetLogging(logrus.DebugLevel)
	t.Cleanup(func() { config.SetLogging(origLevel) })
	return hook
}

func entriesAtLevel(entries []*logrus.Entry, level logrus.Level) []*logrus.Entry {
	var out []*logrus.Entry
	for _, e := range entries {
		if e.Level == level {
			out = append(out, e)
		}
	}
	return out
}

// TestTokenIsValidExpirationLogging exercises the logging behavior tokenIsValid
// is supposed to have after the fix: an expired-but-otherwise-well-formed token
// should only be reported at debug level (it's the common case and shouldn't
// scare users), while any other validation failure or a structurally malformed
// token should still surface as a warning.
func TestTokenIsValidExpirationLogging(t *testing.T) {
	jwkKey := createTestJWK(t)

	t.Run("expired token logs at debug, not warning", func(t *testing.T) {
		hook := captureDebugLogs(t)
		hook.Reset()

		expiredTok := buildRawToken(t, jwkKey, time.Now().Add(-1*time.Hour), time.Time{})

		valid, _ := tokenIsValid(expiredTok)
		assert.False(t, valid, "expired token must not be considered valid")

		assert.Empty(t, entriesAtLevel(hook.AllEntries(), logrus.WarnLevel), "an expired token should not log at warning level")
		debugEntries := entriesAtLevel(hook.AllEntries(), logrus.DebugLevel)
		require.NotEmpty(t, debugEntries, "expected a debug entry for the expired token")
		found := false
		for _, e := range debugEntries {
			if strings.Contains(e.Message, "not satisfied") {
				found = true
			}
		}
		assert.True(t, found, "expected a debug entry referencing the failed exp claim")
	})

	t.Run("not-yet-valid token still logs at warning", func(t *testing.T) {
		hook := captureDebugLogs(t)
		hook.Reset()

		// nbf in the future (and exp further still) fails validation for a
		// reason other than expiration, so it must not be silently downgraded.
		notYetValidTok := buildRawToken(t, jwkKey, time.Now().Add(2*time.Hour), time.Now().Add(1*time.Hour))

		valid, _ := tokenIsValid(notYetValidTok)
		assert.False(t, valid, "not-yet-valid token must not be considered valid")

		warnEntries := entriesAtLevel(hook.AllEntries(), logrus.WarnLevel)
		require.NotEmpty(t, warnEntries, "a non-expiration validation failure should still log at warning level")
	})

	t.Run("malformed token logs at warning", func(t *testing.T) {
		hook := captureDebugLogs(t)
		hook.Reset()

		valid, expiry := tokenIsValid("not-a-jwt")
		assert.False(t, valid)
		assert.True(t, expiry.IsZero())

		warnEntries := entriesAtLevel(hook.AllEntries(), logrus.WarnLevel)
		require.NotEmpty(t, warnEntries, "a structurally malformed token should still log at warning level")
		assert.Contains(t, warnEntries[0].Message, "Failed to parse token")
	})

	t.Run("valid token logs nothing", func(t *testing.T) {
		hook := captureDebugLogs(t)
		hook.Reset()

		validTok := buildRawToken(t, jwkKey, time.Now().Add(time.Hour), time.Time{})

		valid, expiry := tokenIsValid(validTok)
		assert.True(t, valid)
		assert.False(t, expiry.IsZero())
		assert.Empty(t, hook.AllEntries(), "a valid token should not produce any log entries")
	})
}

// TestTokenIsAcceptableParseFailureLogging confirms tokenIsAcceptable's
// existing behavior is unchanged: a structurally malformed token still logs a
// warning (the errors.Is(err, jwt.ErrTokenExpired()) branch added alongside it
// is for a case token.UnsafeParseClaims never produces, since it explicitly
// disables claim validation -- see TestTokenIsAcceptableIgnoresExpiredToken).
func TestTokenIsAcceptableParseFailureLogging(t *testing.T) {
	hook := captureDebugLogs(t)
	hook.Reset()

	dirResp := server_structs.DirectorResponse{XPelNsHdr: server_structs.XPelNs{Namespace: "/foo"}}
	opts := config.TokenGenerationOpts{Operation: config.TokenSharedRead}

	accepted := tokenIsAcceptable("not-a-jwt", "/foo/bar", dirResp, opts)
	assert.False(t, accepted)

	warnEntries := entriesAtLevel(hook.AllEntries(), logrus.WarnLevel)
	require.NotEmpty(t, warnEntries, "a structurally malformed token should still log at warning level")
	assert.Contains(t, warnEntries[0].Message, "Failed to parse token")
	assert.Empty(t, entriesAtLevel(hook.AllEntries(), logrus.DebugLevel))
}

// TestTokenIsAcceptableIgnoresExpiredToken documents that tokenIsAcceptable
// never looks at the exp claim at all: token.UnsafeParseClaims disables claim
// validation, so an expired-but-otherwise-acceptable token parses cleanly and
// is judged solely on scope/issuer/namespace. Rejecting expired tokens is
// tokenIsValid's job, exercised separately above.
func TestTokenIsAcceptableIgnoresExpiredToken(t *testing.T) {
	hook := captureDebugLogs(t)

	issuerURL, err := url.Parse("https://issuer.example")
	require.NoError(t, err)
	dirResp := server_structs.DirectorResponse{
		XPelNsHdr:     server_structs.XPelNs{Namespace: "/foo"},
		XPelTokGenHdr: server_structs.XPelTokGen{Issuers: []*url.URL{issuerURL}, BasePaths: []string{"/foo"}},
	}
	opts := config.TokenGenerationOpts{Operation: config.TokenSharedRead}

	jwkKey := createTestJWK(t)
	tc, err := token.NewTokenConfig(token.Scitokens2Profile{})
	require.NoError(t, err)
	tc.Lifetime = time.Hour
	tc.Issuer = "https://issuer.example"
	tc.AddAudienceAny()
	tc.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Scitokens_Read, "/bar"))
	tokStr, err := tc.CreateTokenWithKey(jwkKey)
	require.NoError(t, err)

	// Re-sign the same claim set but with exp forced into the past.
	parsed, err := jwt.Parse([]byte(tokStr), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	require.NoError(t, parsed.Set(jwt.ExpirationKey, time.Now().Add(-1*time.Hour)))
	expiredTokBytes, err := jwt.Sign(parsed, jwt.WithKey(jwkKey.Algorithm(), jwkKey))
	require.NoError(t, err)

	hook.Reset()
	accepted := tokenIsAcceptable(string(expiredTokBytes), "/foo/bar", dirResp, opts)
	assert.True(t, accepted, "tokenIsAcceptable does not evaluate expiration, so an expired token with valid scopes is still accepted")
	assert.Empty(t, hook.AllEntries(), "no parse-failure log is expected since UnsafeParseClaims never validates claims")
}

// TestRefreshTokenEntryInvalidGrant verifies the error propagated by
// RefreshTokenEntry when the issuer rejects a stale refresh token with
// invalid_grant -- this is the error AcquireToken logs at debug level (rather
// than warning) via log.Debugln("Failed to renew an expired token:", err).
func TestRefreshTokenEntryInvalidGrant(t *testing.T) {
	var tokenURL string
	issuerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 tokenURL,
				"token_endpoint":         tokenURL + "/token",
				"authorization_endpoint": tokenURL + "/auth",
			})
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_grant",
				"error_description": "invalid refresh token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer issuerSrv.Close()
	tokenURL = issuerSrv.URL

	prefixEntry := &config.PrefixEntry{
		Prefix: "/foo",
		ClientRegistration: config.ClientRegistration{
			ClientID:     "test-client",
			ClientSecret: "test-secret",
		},
	}
	tokEntry := &config.TokenEntry{
		AccessToken:  "expired-access-token",
		RefreshToken: "stale-refresh-token",
		Expiration:   time.Now().Add(-1 * time.Hour).Unix(),
	}

	err := RefreshTokenEntry(prefixEntry.ClientRegistration, tokEntry, issuerSrv.URL)
	require.Error(t, err, "expected the stale refresh token to be rejected")
	assert.Contains(t, err.Error(), "invalid_grant")
	assert.Contains(t, err.Error(), "invalid refresh token")
}

// mintPrefixScopedToken produces the shape of credential an issuer actually
// hands a user: WLCG read+write scopes on a *prefix*, not on one object.
func mintPrefixScopedToken(t *testing.T, jwkKey jwk.Key, issuer, prefix string) string {
	t.Helper()

	tc, err := token.NewTokenConfig(token.WlcgProfile{})
	require.NoError(t, err)
	tc.Lifetime = time.Hour
	tc.Issuer = issuer
	tc.Subject = "test-user"
	tc.AddAudienceAny()
	tc.AddResourceScopes(
		token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, prefix),
		token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Modify, prefix),
		token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Create, prefix),
	)

	tokBytes, err := tc.CreateTokenWithKey(jwkKey)
	require.NoError(t, err)
	return string(tokBytes)
}

// TestCopyTokenOperationsAcceptPrefixScopedTokens pins the operations a
// third-party copy asks for.  The copy job used to ask for TokenSharedRead /
// TokenSharedWrite, which demand a scope naming the object exactly; against an
// ordinary prefix-scoped credential every copy then logged "Using provided
// token ... even though it does not appear to be acceptable to perform
// transfer" and transferred anyway.  See issue #3663.
func TestCopyTokenOperationsAcceptPrefixScopedTokens(t *testing.T) {
	issuerURL, err := url.Parse("https://issuer.example")
	require.NoError(t, err)

	dirResp := server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{Namespace: "/foo"},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Issuers:   []*url.URL{issuerURL},
			BasePaths: []string{"/foo"},
		},
	}

	tkn := mintPrefixScopedToken(t, createTestJWK(t), "https://issuer.example", "/data")
	const object = "/foo/data/sub/object.txt"

	t.Run("source operation accepts a prefix-scoped token", func(t *testing.T) {
		assert.True(t, tokenIsAcceptable(tkn, object, dirResp,
			config.TokenGenerationOpts{Operation: copySourceTokenOperation}))
	})

	t.Run("destination operation accepts a prefix-scoped token", func(t *testing.T) {
		assert.True(t, tokenIsAcceptable(tkn, object, dirResp,
			config.TokenGenerationOpts{Operation: copyDestinationTokenOperation}))
	})

	// The regression itself: the share-flavored operations reject exactly the
	// credential the copy was handed, which is what produced the warning.
	t.Run("share operations still demand an exact scope", func(t *testing.T) {
		assert.False(t, tokenIsAcceptable(tkn, object, dirResp,
			config.TokenGenerationOpts{Operation: config.TokenSharedRead}))
		assert.False(t, tokenIsAcceptable(tkn, object, dirResp,
			config.TokenGenerationOpts{Operation: config.TokenSharedWrite}))
	})
}

// TestUnacceptableTokenWarnsOnce covers the second half of the noise in issue
// #3663: when the generator does fall back to a credential it cannot vouch for,
// it says so once rather than once per file.  Get() used to clear the cache on
// every call for such a credential, which re-ran the whole on-disk token search
// and re-emitted the warning each time.
func TestUnacceptableTokenWarnsOnce(t *testing.T) {
	issuerURL, err := url.Parse("https://issuer.example")
	require.NoError(t, err)

	dirResp := server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{Namespace: "/foo", RequireToken: true},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Issuers:   []*url.URL{issuerURL},
			BasePaths: []string{"/foo"},
		},
	}

	// Scoped to a sibling prefix, so it is unacceptable for the object below
	// under any operation -- which is the case the fallback exists for.
	tkn := mintPrefixScopedToken(t, createTestJWK(t), "https://issuer.example", "/elsewhere")

	tokenPath := filepath.Join(t.TempDir(), "bearer_token")
	require.NoError(t, os.WriteFile(tokenPath, []byte(tkn), 0600))

	// The iterator walks the ambient discovery locations after the explicit
	// one; clear them so a credential belonging to whoever is running the
	// tests cannot join the search.
	for _, envVar := range []string{"BEARER_TOKEN", "BEARER_TOKEN_FILE", "TOKEN", "XDG_RUNTIME_DIR", "_CONDOR_CREDS"} {
		t.Setenv(envVar, "")
		require.NoError(t, os.Unsetenv(envVar))
	}

	hook := captureDebugLogs(t)

	tg := newTokenGenerator(&pelican_url.PelicanURL{Path: "/foo/data/object.txt"}, &dirResp,
		copyDestinationTokenOperation, true)
	tg.SetTokenLocation(tokenPath)

	for i := 0; i < 3; i++ {
		contents, err := tg.Get()
		require.NoError(t, err)
		assert.Equal(t, tkn, contents, "the fallback credential is handed back on every call")
	}

	var warnings int
	for _, entry := range entriesAtLevel(hook.AllEntries(), logrus.WarnLevel) {
		if strings.Contains(entry.Message, "does not appear to be acceptable") {
			warnings++
		}
	}
	assert.Equal(t, 1, warnings, "the unacceptable-credential warning must be said once, not once per call")
}
