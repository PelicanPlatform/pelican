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
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// stagerAuthorizer gives the token "stager" storage.stage everywhere, and the
// token "reader" nothing but an identity.  Each token's account is in db,
// under the token as its subject.
type stagerAuthorizer struct {
	db *gorm.DB
}

func (a stagerAuthorizer) User(token string, create bool) (string, error) {
	if token != "stager" && token != "reader" {
		return "", origin_archive.ErrNoIdentity
	}
	u, err := database.UserForIdentity(a.db, token, "https://issuer.example", create)
	if err != nil || u == nil {
		return "", err
	}
	return u.ID, nil
}

func (stagerAuthorizer) Allowed(token string, scope token_scopes.TokenScope, _ string) bool {
	return scope == token_scopes.Wlcg_Storage_Read || token == "stager"
}

func (stagerAuthorizer) AllowedWithin(token string, scope token_scopes.TokenScope, _ string) bool {
	return token == "stager" && scope == token_scopes.Wlcg_Storage_Stage
}

type recallFixture struct {
	fake *fakeGlacier
	srv  *httptest.Server
	db   *gorm.DB
	svc  *origin_archive.Service
}

// newRecallFixture runs an origin with one archive export, /archive, whose
// reads pass through the same response writers as in production.
func newRecallFixture(t *testing.T, http2 bool, cfg server_utils.OriginExportArchive) *recallFixture {
	gin.SetMode(gin.TestMode)
	verifyNoLeaks(t)
	fake, s3 := newSeededFakeGlacier(t)
	be := newArchiveBlobBackend(t, s3.URL, true)

	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "origin.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	export, err := newArchiveExport(server_utils.OriginExport{FederationPrefix: "/archive", Archive: &cfg}, be)
	require.NoError(t, err)
	svc := origin_archive.NewService(db, []*origin_archive.Export{export}, origin_archive.ServiceOptions{
		EndpointURL: "https://origin.example" + origin_archive.APIPath,
		Authorizer:  stagerAuthorizer{db: db},
		Config:      origin_archive.Config{BatchWindow: time.Millisecond, PollInterval: time.Millisecond},
		KeepAlive:   20 * time.Millisecond,
	})
	t.Cleanup(svc.Stop)
	svc.Start(context.Background())

	engine := gin.New()
	handler := &webdav.Handler{FileSystem: be.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	engine.Group("/archive", httpMetricsMiddleware(), withArchiveService(svc)).Any("/*path", exportRequestHandler(be, handler, "/archive", "/archive"))
	f := &recallFixture{fake: fake, db: db, svc: svc, srv: httptest.NewUnstartedServer(engine)}
	f.srv.EnableHTTP2 = http2
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

type recallResponse struct {
	*http.Response
	body string
}

// get reads an object.
func (f *recallFixture) get(t *testing.T, name, token string, hdr map[string]string) *recallResponse {
	t.Helper()
	res := &recallResponse{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.srv.URL+"/archive/"+name, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := f.srv.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	res.Response, res.body = resp, string(body)
	return res
}

func (r *recallResponse) wantProblem(t *testing.T, status int, problemType string) {
	t.Helper()
	require.Equal(t, status, r.StatusCode, r.body)
	assert.Equal(t, archive.ProblemContentType, r.Header.Get("Content-Type"))
	var p archive.Problem
	require.NoError(t, json.Unmarshal([]byte(r.body), &p), r.body)
	assert.Equal(t, problemType, p.Type)
}

// requests counts the stage requests made, and those whose pin was released.
func (f *recallFixture) requests(t *testing.T) (made, released int64) {
	t.Helper()
	require.NoError(t, f.db.Table("archive_stage_files").Count(&made).Error)
	require.NoError(t, f.db.Table("archive_stage_files").Where("released_at IS NOT NULL").Count(&released).Error)
	return made, released
}

// ask is what a client sends to have a GET recall its object.
var ask = map[string]string{archive.RecallHeader: "lifetime=3600"}

func TestRecallOnReadPolling(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			testRecallOnReadPolling(t, proto)
		})
	}
}

// testRecallOnReadPolling follows the loop a plain HTTP client can run: read
// with the recall header, and on a 409 wait Retry-After and read again.
func testRecallOnReadPolling(t *testing.T, proto string) {
	f := newRecallFixture(t, proto == "HTTP/2.0", server_utils.OriginExportArchive{})
	res := f.get(t, "cold", "stager", ask)
	require.Equal(t, proto, res.Proto)
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Equal(t, f.srv.URL+"/archive/cold", res.Header.Get("Location"), "the client is told to read again")
	assert.Equal(t, "1", res.Header.Get("Retry-After"), "the fixture polls its recalls every millisecond")
	assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(res.Header.Get(archive.RequestCapabilityHeader)))
	st, err := archive.ParseRecallStatus(res.Header.Values(archive.RecallStatusHeader))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(st.RequestURL, "https://origin.example/api/v1.0/archive/stage/"), st.RequestURL)

	require.Eventually(t, func() bool { return f.fake.finishRestore("cold") }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		res = f.get(t, "cold", "stager", ask)
		return res.StatusCode != http.StatusConflict
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	assert.Equal(t, "online, nearline", res.Header.Get(archive.LocalityHeader))
	assert.Empty(t, res.Header.Get("Retry-After"))
	assert.Empty(t, res.Header.Get(archive.RecallStatusHeader))

	assert.Equal(t, []string{"cold"}, f.fake.restored())
	// The pin is released once the body is sent, which the client may see
	// first.
	require.Eventually(t, func() bool {
		made, released := f.requests(t)
		return made == 1 && released == 1
	}, 10*time.Second, 10*time.Millisecond)
}

func TestRecallOnReadIgnoresWait(t *testing.T) {
	// A client that asks the origin to hold its GET open, as it once
	// could, is answered at once.
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	res := f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "wait=21600"})
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.NotEmpty(t, res.Header.Get("Location"))
	made, _ := f.requests(t)
	assert.EqualValues(t, 1, made, "the read still starts a recall")
}

// Every GET refused because its object is nearline is counted, whether or
// not it asked for a recall; a GET served is not.
func TestNearlineRefusalsAreCounted(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	refusals := metrics.OriginArchiveNearlineRefusals.WithLabelValues("/archive")
	before := testutil.ToFloat64(refusals)
	f.get(t, "cold", "reader", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Equal(t, before+1, testutil.ToFloat64(refusals))
	f.get(t, "cold", "stager", ask).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Equal(t, before+2, testutil.ToFloat64(refusals))

	require.Eventually(t, func() bool { return f.fake.finishRestore("cold") }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		return f.get(t, "cold", "reader", nil).StatusCode == http.StatusOK
	}, 10*time.Second, 10*time.Millisecond)
	served := testutil.ToFloat64(refusals)
	require.Equal(t, http.StatusOK, f.get(t, "cold", "reader", nil).StatusCode)
	assert.Equal(t, served, testutil.ToFloat64(refusals), "a GET served is not a refusal")
}

func TestRequestURLLeavesOutTokens(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://origin.example:8443/archive/a%20b?authz=secret&access_token=secret&x=1", nil)
	assert.Equal(t, "https://origin.example:8443/archive/a%20b?x=1", requestURL(req))
	req = httptest.NewRequest(http.MethodGet, "http://origin.example/archive/cold", nil)
	assert.Equal(t, "http://origin.example/archive/cold", requestURL(req))
}

func TestRecallOnRead(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})

	// None of these starts a recall.
	f.get(t, "cold", "stager", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	f.get(t, "cold", "reader", ask).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "cold", "", ask).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "warm", "reader", ask).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "lifetime=soon"}).wantProblem(t, http.StatusBadRequest, "")
	res := f.get(t, "warm", "stager", ask)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "warm data", res.body)
	res = f.get(t, "missing", "stager", ask)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	made, _ := f.requests(t)
	assert.Zero(t, made)
	assert.Empty(t, f.fake.restored())

	// The client is told where to follow the recall.
	res = f.get(t, "cold", "stager", ask)
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Equal(t, "nearline", res.Header.Get(archive.LocalityHeader))
	assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(res.Header.Get(archive.RequestCapabilityHeader)))
	assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	first, err := archive.ParseRecallStatus(res.Header.Values(archive.RecallStatusHeader))
	require.NoError(t, err)

	// Asking again shares the recall.
	res = f.get(t, "cold", "stager", ask)
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	again, err := archive.ParseRecallStatus(res.Header.Values(archive.RecallStatusHeader))
	require.NoError(t, err)
	assert.Equal(t, first.RequestURL, again.RequestURL)

	// Once the object is online, a range read leaves the pin for the rest.
	require.Eventually(t, func() bool { return f.fake.finishRestore("cold") }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		res = f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "lifetime=3600", "Range": "bytes=0-3"})
		return res.StatusCode != http.StatusConflict
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, http.StatusPartialContent, res.StatusCode, res.body)
	assert.Equal(t, "cold", res.body)
	made, released := f.requests(t)
	assert.EqualValues(t, 1, made)
	assert.Zero(t, released)
}

func TestReadAfterFollowingReleases(t *testing.T) {
	// The documented flow: ask, follow the request, then read the object
	// once it is online.
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	f.get(t, "cold", "stager", ask).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	require.Eventually(t, func() bool { return f.fake.finishRestore("cold") }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		var completed int64
		require.NoError(t, f.db.Table("archive_stage_files").Where("state = ?", archive.StateCompleted).Count(&completed).Error)
		return completed == 1
	}, 10*time.Second, 10*time.Millisecond)

	res := f.get(t, "cold", "stager", ask)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	require.Eventually(t, func() bool {
		made, released := f.requests(t)
		return made == 1 && released == 1
	}, 10*time.Second, 10*time.Millisecond)
}

func TestRecallNotStartedForHopelessReads(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	recall := archive.RecallHeader
	res := f.get(t, "cold", "stager", map[string]string{recall: "", "If-Match": `"not-the-etag"`})
	assert.Equal(t, http.StatusPreconditionFailed, res.StatusCode, res.body)
	res = f.get(t, "cold", "stager", map[string]string{recall: "", "Range": "bytes=100-200"})
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, res.StatusCode, res.body)
	assert.NotEmpty(t, res.Header.Get("Content-Range"))
	made, _ := f.requests(t)
	assert.Zero(t, made)
	assert.Empty(t, f.fake.restored())
}

func TestRecallOnReadDisabled(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{DisableRecallOnRead: true})
	f.get(t, "cold", "stager", ask).
		wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Empty(t, f.fake.restored())
}
