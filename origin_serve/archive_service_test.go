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
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// newTestIssuer serves the public half of key as an OIDC issuer.
func newTestIssuer(t *testing.T, key jwk.Key) string {
	t.Helper()
	pub, err := key.PublicKey()
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   "http://" + r.Host,
			"jwks_uri": "http://" + r.Host + "/jwks",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// useUserTestDB makes the server database, for the length of a test, a new one
// with the tables that hold accounts.
func useUserTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "users.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	prev := database.ServerDatabase
	database.ServerDatabase = db
	t.Cleanup(func() { database.ServerDatabase = prev })
	return db
}

// TestArchiveAuthorizer checks the archive service's view of tokens: whose
// account a token is, and that storage.stage comes only from a token that
// grants it.
func TestArchiveAuthorizer(t *testing.T) {
	key := generateTestKey(t)
	issuer := newTestIssuer(t, key)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A second issuer, at which an account may have an identity of its own.
	otherKey := generateTestKey(t)
	otherIssuer := newTestIssuer(t, otherKey)
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, []server_utils.OriginExport{
		{
			FederationPrefix: "/public",
			IssuerUrls:       []string{issuer},
			Capabilities:     server_structs.Capabilities{Reads: true, PublicReads: true},
		},
		{
			FederationPrefix: "/private",
			IssuerUrls:       []string{issuer, otherIssuer},
			Capabilities:     server_structs.Capabilities{Reads: true},
		},
	}))

	const aud = "https://wlcg.cern.ch/jwt/v1/any"
	stager := createTestToken(t, key, issuer, "alice", nil, "storage.stage:/ storage.read:/", aud)
	reader := createTestToken(t, key, issuer, "bob", nil, "storage.read:/", aud)
	forged := createTestToken(t, generateTestKey(t), issuer, "mallory", nil, "storage.stage:/ storage.read:/", aud)

	db := useUserTestDB(t)
	var a archiveAuthorizer

	id, err := a.User(stager, false)
	require.NoError(t, err)
	assert.Empty(t, id, "an identity with no account has none until one is made")
	alice, err := a.User(stager, true)
	require.NoError(t, err)
	assert.NotEmpty(t, alice)
	id, err = a.User(stager, false)
	require.NoError(t, err)
	assert.Equal(t, alice, id)
	other := createTestToken(t, key, issuer, "alice", []string{"other"}, "storage.read:/", aud)
	id, err = a.User(other, false)
	require.NoError(t, err)
	assert.Equal(t, alice, id, "another token of the same identity is the same account")

	// An identity linked to the account is that account too.
	_, err = database.CreateUserIdentity(db, alice, "alice-elsewhere", otherIssuer)
	require.NoError(t, err)
	linked := createTestToken(t, otherKey, otherIssuer, "alice-elsewhere", nil, "storage.read:/private", aud)
	id, err = a.User(linked, true)
	require.NoError(t, err)
	assert.Equal(t, alice, id, "a linked identity is its account, and makes no new one")

	_, err = a.User(forged, true)
	assert.ErrorIs(t, err, origin_archive.ErrNoIdentity, "a token whose signature does not verify names no one")
	_, err = a.User("", true)
	assert.ErrorIs(t, err, origin_archive.ErrNoIdentity)

	for _, tc := range []struct {
		name  string
		token string
		scope token_scopes.TokenScope
		path  string
		want  bool
	}{
		{"anyone reads a public export", "", token_scopes.Wlcg_Storage_Read, "/public/x", true},
		{"a public export grants no staging", "", token_scopes.Wlcg_Storage_Stage, "/public/x", false},
		{"reading grants no staging", reader, token_scopes.Wlcg_Storage_Stage, "/public/x", false},
		{"a stage scope stages a public export", stager, token_scopes.Wlcg_Storage_Stage, "/public/x", true},
		{"a stage scope stages a private export", stager, token_scopes.Wlcg_Storage_Stage, "/private/x", true},
		{"a private export needs a token to read", "", token_scopes.Wlcg_Storage_Read, "/private/x", false},
		{"a read scope reads a private export", reader, token_scopes.Wlcg_Storage_Read, "/private/x", true},
		{"a forged token stages nothing", forged, token_scopes.Wlcg_Storage_Stage, "/private/x", false},
		{"no export, no staging", stager, token_scopes.Wlcg_Storage_Stage, "/elsewhere/x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, a.Allowed(tc.token, tc.scope, tc.path))
		})
	}

	// Within a prefix: a scope on the prefix, above it or below it.
	narrow := createTestToken(t, key, issuer, "carol", nil, "storage.stage:/sub", aud)
	for _, tc := range []struct {
		name   string
		token  string
		scope  token_scopes.TokenScope
		prefix string
		want   bool
	}{
		{"a stage scope on the namespace", stager, token_scopes.Wlcg_Storage_Stage, "/private", true},
		{"a stage scope below the prefix", narrow, token_scopes.Wlcg_Storage_Stage, "/private", true},
		{"a stage scope above the prefix", narrow, token_scopes.Wlcg_Storage_Stage, "/private/sub/deeper", true},
		{"a stage scope beside the prefix", narrow, token_scopes.Wlcg_Storage_Stage, "/private/subway", false},
		{"reading is not staging", reader, token_scopes.Wlcg_Storage_Stage, "/private", false},
		{"public reads do not count", "", token_scopes.Wlcg_Storage_Read, "/public", false},
		{"a forged token grants nothing", forged, token_scopes.Wlcg_Storage_Stage, "/private", false},
		{"no export, no staging", stager, token_scopes.Wlcg_Storage_Stage, "/elsewhere", false},
	} {
		t.Run("within/"+tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, a.AllowedWithin(tc.token, tc.scope, tc.prefix))
		})
	}
}

func TestArchiveExportNeedsS3(t *testing.T) {
	export := server_utils.OriginExport{
		FederationPrefix: "/tape",
		Archive:          &server_utils.OriginExportArchive{},
	}

	mem, err := newBlobBackend(BlobBackendOptions{BlobURL: "mem://"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })
	_, err = newArchiveExport(export, mem)
	assert.ErrorContains(t, err, "needs an S3 bucket")

	_, srv := newFakeGlacier(t, "tapes")
	s3be, err := newBlobBackend(BlobBackendOptions{
		ServiceURL: srv.URL, Region: "us-east-1", Bucket: "tapes",
		AccessKey: "AKID", SecretKey: "SECRET", StoragePrefix: "/inner",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s3be.Close() })
	assert.Equal(t, "tapes", s3be.s3Bucket)
	assert.Equal(t, "inner/", s3be.keyPrefix)
	ae, err := newArchiveExport(export, s3be)
	require.NoError(t, err)
	assert.Equal(t, "/tape", ae.FederationPrefix)

	export.Archive.S3.RestoreTier = "Glacial"
	_, err = newArchiveExport(export, s3be)
	assert.Error(t, err)
}

// TestArchiveAuthorizerConcurrentFirstRequests checks that first requests that
// arrive together, with different tokens of one identity, share one account.
func TestArchiveAuthorizerConcurrentFirstRequests(t *testing.T) {
	key := generateTestKey(t)
	issuer := newTestIssuer(t, key)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, []server_utils.OriginExport{{
		FederationPrefix: "/tape",
		IssuerUrls:       []string{issuer},
		Capabilities:     server_structs.Capabilities{Reads: true},
	}}))
	useUserTestDB(t)
	var a archiveAuthorizer

	for round := range 5 {
		subject := fmt.Sprintf("https://orcid.example/%d", round)
		ids := make([]string, 8)
		var wg sync.WaitGroup
		for i := range ids {
			tok := createTestToken(t, key, issuer, subject, []string{fmt.Sprintf("g%d", i)}, "storage.stage:/tape", "https://wlcg.cern.ch/jwt/v1/any")
			wg.Go(func() {
				id, err := a.User(tok, true)
				assert.NoError(t, err)
				ids[i] = id
			})
		}
		wg.Wait()
		assert.NotEmpty(t, ids[0])
		for _, id := range ids {
			assert.Equal(t, ids[0], id)
		}
	}
}

// TestArchiveAuthorizerResolvesServerTokensAsEveryServiceDoes checks that a
// token this server issued is the same account at the archive service as at
// the transfer API and the web UI: by its user_id, or else by its subject as a
// username, and never as an identity at the server's URL, which no account is
// stored under.
func TestArchiveAuthorizerResolvesServerTokensAsEveryServiceDoes(t *testing.T) {
	key := generateTestKey(t)
	issuer := newTestIssuer(t, key)
	prev := param.Server_ExternalWebUrl.GetString()
	t.Cleanup(func() { require.NoError(t, param.Server_ExternalWebUrl.Set(prev)) })
	require.NoError(t, param.Server_ExternalWebUrl.Set(issuer))
	require.Equal(t, issuer, config.GetLocalIssuerUrl(), "the test issuer must be this server's own")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, []server_utils.OriginExport{{
		FederationPrefix: "/tape",
		IssuerUrls:       []string{issuer},
		Capabilities:     server_structs.Capabilities{Reads: true},
	}}))
	db := useUserTestDB(t)
	var a archiveAuthorizer
	const aud = "https://wlcg.cern.ch/jwt/v1/any"

	// As "pelican-server origin token create --subject alice" makes it.
	alice, err := database.GetOrCreateLocalUser(db, "alice", database.CreatorSelf())
	require.NoError(t, err)
	minted := createTestToken(t, key, issuer, "alice", nil, "storage.stage:/tape", aud)
	id, err := a.User(minted, true)
	require.NoError(t, err)
	assert.Equal(t, alice.ID, id, "the token is alice's account, not a new one")

	// As the embedded issuer makes it, for an account whose name differs
	// from the subject.
	bob, err := database.CreateUser(db, "bob", "bob-at-idp", "https://idp.example.test", database.CreatorSelf())
	require.NoError(t, err)
	tok, err := jwt.NewBuilder().Issuer(issuer).Subject("robert").IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).Audience([]string{aud}).
		Claim("scope", "storage.stage:/tape").Claim("user_id", bob.ID).Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key))
	require.NoError(t, err)
	id, err = a.User(string(signed), true)
	require.NoError(t, err)
	assert.Equal(t, bob.ID, id)

	// A token for a name that has since passed to someone else is refused.
	require.NoError(t, db.Model(&database.User{}).Where("id = ?", alice.ID).
		Update("username_assigned_at", time.Now().Add(-2*time.Hour)).Error)
	old, err := jwt.NewBuilder().Issuer(issuer).Subject("alice").IssuedAt(time.Now().Add(-time.Hour)).
		Expiration(time.Now().Add(time.Hour)).Audience([]string{aud}).Claim("scope", "storage.stage:/tape").Build()
	require.NoError(t, err)
	oldSigned, err := jwt.Sign(old, jwt.WithKey(jwa.ES256, key))
	require.NoError(t, err)
	require.NoError(t, database.RenameUser(db, alice.ID, "alicia"))
	_, err = database.CreateUser(db, "alice", "another-alice", "https://idp.example.test", database.CreatorSelf())
	require.NoError(t, err)
	_, err = a.User(string(oldSigned), true)
	var re *origin_archive.RequestError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, http.StatusUnauthorized, re.Status)

	// An account made inactive stops its tokens at once, even one the
	// origin has already seen.
	require.NoError(t, db.Model(&database.User{}).Where("id = ?", bob.ID).Update("status", database.UserStatusInactive).Error)
	_, err = a.User(string(signed), false)
	assert.ErrorIs(t, err, database.ErrAccountInactive)
	require.NoError(t, db.Model(&database.User{}).Where("id = ?", bob.ID).Update("status", database.UserStatusActive).Error)
	id, err = a.User(string(signed), false)
	require.NoError(t, err)
	assert.Equal(t, bob.ID, id)
}
