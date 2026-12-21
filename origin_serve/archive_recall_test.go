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
	"net/http/httptrace"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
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

type recallFixture struct {
	fake *fakeGlacier
	srv  *httptest.Server
	db   *gorm.DB
}

// newRecallFixture runs an origin with one archive export, /archive, whose
// reads pass through the same response writers as in production.
func newRecallFixture(t *testing.T, http2 bool, cfg server_utils.OriginExportArchive) *recallFixture {
	gin.SetMode(gin.TestMode)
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
	archiveSvc = svc
	t.Cleanup(func() {
		svc.Stop()
		if archiveSvc == svc {
			archiveSvc = nil
		}
	})
	svc.Start(context.Background())

	engine := gin.New()
	handler := &webdav.Handler{FileSystem: be.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	engine.Group("/archive", httpMetricsMiddleware()).Any("/*path", exportRequestHandler(be, handler, "/archive", "/archive"))
	f := &recallFixture{fake: fake, db: db, srv: httptest.NewUnstartedServer(engine)}
	f.srv.EnableHTTP2 = http2
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

type recallResponse struct {
	*http.Response
	body    string
	interim []http.Header
}

// get reads an object, calling onInterim, if set, for each interim response.
func (f *recallFixture) get(t *testing.T, name, token string, hdr map[string]string, onInterim func(n int)) *recallResponse {
	t.Helper()
	res := &recallResponse{}
	var mu sync.Mutex
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			mu.Lock()
			defer mu.Unlock()
			assert.Equal(t, http.StatusProcessing, code)
			res.interim = append(res.interim, http.Header(h))
			if onInterim != nil {
				onInterim(len(res.interim))
			}
			return nil
		},
	})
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

func TestRecallOnReadWaits(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			testRecallOnReadWaits(t, proto)
		})
	}
}

func testRecallOnReadWaits(t *testing.T, proto string) {
	f := newRecallFixture(t, proto == "HTTP/2.0", server_utils.OriginExportArchive{})
	res := f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "wait=60"}, func(n int) {
		if n >= 3 {
			f.fake.finishRestore("cold")
		}
	})
	require.Equal(t, proto, res.Proto)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	assert.Equal(t, "online, nearline", res.Header.Get(archive.LocalityHeader))
	plain := f.get(t, "cold", "stager", nil, nil)
	res.Header.Del("Date")
	plain.Header.Del("Date")
	assert.Equal(t, plain.Header, res.Header, "once recalled, the answer is that of any other read")

	require.GreaterOrEqual(t, len(res.interim), 3)
	var last archive.RecallStatus
	named := false // whether an interim response has named the request
	for _, h := range res.interim {
		if len(h) == 0 {
			continue // still alive, with nothing new to say
		}
		if !named {
			assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(h.Get(archive.RequestCapabilityHeader)))
			assert.Len(t, h, 2, "nothing else belongs on an interim response: %v", h)
			named = true
		} else {
			assert.Len(t, h, 1, "the capability is sent once: %v", h)
		}
		st, err := archive.ParseRecallStatus(h.Values(archive.RecallStatusHeader))
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(st.RequestURL, "https://origin.example/api/v1.0/archive/stage/"), st.RequestURL)
		assert.NotEqual(t, last, st, "a status is sent only when it changes")
		last = st
	}

	assert.Equal(t, []string{"cold"}, f.fake.restored())
	// The pin is released once the body is sent, which the client may see
	// first.
	require.Eventually(t, func() bool {
		made, released := f.requests(t)
		return made == 1 && released == 1
	}, 10*time.Second, 10*time.Millisecond)
}

func TestRecallOnRead(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	ask := map[string]string{archive.RecallHeader: "wait=0"}

	// None of these starts a recall.
	f.get(t, "cold", "stager", nil, nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	f.get(t, "cold", "reader", ask, nil).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "cold", "", ask, nil).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "warm", "reader", ask, nil).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "wait=soon"}, nil).wantProblem(t, http.StatusBadRequest, "")
	res := f.get(t, "warm", "stager", ask, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "warm data", res.body)
	res = f.get(t, "missing", "stager", ask, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	made, _ := f.requests(t)
	assert.Zero(t, made)
	assert.Empty(t, f.fake.restored())

	// Without waiting, the client is told where to follow the recall.
	res = f.get(t, "cold", "stager", ask, nil)
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Equal(t, "nearline", res.Header.Get(archive.LocalityHeader))
	assert.Empty(t, res.interim)
	assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(res.Header.Get(archive.RequestCapabilityHeader)))
	assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	first, err := archive.ParseRecallStatus(res.Header.Values(archive.RecallStatusHeader))
	require.NoError(t, err)

	// Asking again shares the recall.
	res = f.get(t, "cold", "stager", ask, nil)
	res.wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	again, err := archive.ParseRecallStatus(res.Header.Values(archive.RecallStatusHeader))
	require.NoError(t, err)
	assert.Equal(t, first.RequestURL, again.RequestURL)

	// A range read waits like any other, but leaves the pin for the rest.
	res = f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "wait=60", "Range": "bytes=0-3"}, func(int) {
		f.fake.finishRestore("cold")
	})
	require.Equal(t, http.StatusPartialContent, res.StatusCode, res.body)
	assert.Equal(t, "cold", res.body)
	made, released := f.requests(t)
	assert.EqualValues(t, 1, made)
	assert.Zero(t, released)
}

func TestReadAfterFollowingReleases(t *testing.T) {
	// The documented flow: ask without waiting, follow the request, then
	// read the object once it is online.
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	ask := map[string]string{archive.RecallHeader: "wait=0"}
	f.get(t, "cold", "stager", ask, nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	require.Eventually(t, func() bool { return f.fake.finishRestore("cold") }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		var completed int64
		require.NoError(t, f.db.Table("archive_stage_files").Where("state = ?", archive.StateCompleted).Count(&completed).Error)
		return completed == 1
	}, 10*time.Second, 10*time.Millisecond)

	res := f.get(t, "cold", "stager", ask, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	require.Eventually(t, func() bool {
		made, released := f.requests(t)
		return made == 1 && released == 1
	}, 10*time.Second, 10*time.Millisecond)
}

func TestRecallNotStartedForHopelessReads(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{})
	wait := archive.RecallHeader
	res := f.get(t, "cold", "stager", map[string]string{wait: "wait=60", "If-Match": `"not-the-etag"`}, nil)
	assert.Equal(t, http.StatusPreconditionFailed, res.StatusCode, res.body)
	res = f.get(t, "cold", "stager", map[string]string{wait: "wait=60", "Range": "bytes=100-200"}, nil)
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, res.StatusCode, res.body)
	assert.NotEmpty(t, res.Header.Get("Content-Range"))
	assert.Empty(t, res.interim)
	made, _ := f.requests(t)
	assert.Zero(t, made)
	assert.Empty(t, f.fake.restored())
}

func TestRecallOnReadDisabled(t *testing.T) {
	f := newRecallFixture(t, false, server_utils.OriginExportArchive{DisableRecallOnRead: true})
	f.get(t, "cold", "stager", map[string]string{archive.RecallHeader: "wait=60"}, nil).
		wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	assert.Empty(t, f.fake.restored())
}
