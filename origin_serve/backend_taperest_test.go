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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/archive/taperesttest"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
)

const (
	// tapeCredential is the origin's own credential for the tape site, for
	// reads and staging alike unless the export has a staging credential
	// of its own, stagingCredential.
	tapeCredential    = "origin-secret"
	stagingCredential = "origin-staging-secret"
	// tapeNamespace is where the tape site keeps the export's objects, in
	// its Tape REST API; its WebDAV door serves them under /data.
	tapeNamespace = "/pnfs/example.org/data"
)

// fakeTapeSite is a tape system's WebDAV door and Tape REST API on one
// server.  A GET of a nearline object would start a stage at a real site;
// here it is refused and counted.
type fakeTapeSite struct {
	tape    *taperesttest.Server
	srv     *httptest.Server
	mu      sync.Mutex
	objects map[string]string // by path below /data
	// dataGets counts reads of objects' data; nearlineGets, those of
	// objects that were not online.
	dataGets     int
	nearlineGets int
	// foreignTokens counts requests that carried any credential but the
	// origin's own for what they asked: readToken for the WebDAV door, and
	// stageToken for the Tape REST API.
	foreignTokens int
}

func newFakeTapeSite(t *testing.T, readToken, stageToken string) *fakeTapeSite {
	s := &fakeTapeSite{tape: taperesttest.New(), objects: map[string]string{}}
	s.tape.Token = stageToken
	api := s.tape.Handler()
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isData := strings.CutPrefix(r.URL.Path, "/data")
		want := "Bearer " + stageToken
		if isData {
			want = "Bearer " + readToken
		}
		if auth := r.Header.Get("Authorization"); auth != "" && auth != want {
			s.mu.Lock()
			s.foreignTokens++
			s.mu.Unlock()
		}
		if !isData {
			api.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		body, ok := s.objects[name]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("ETag", fmt.Sprintf(`"%x"`, len(body)))
		w.Header().Set("Last-Modified", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat))
		if r.Method == http.MethodHead {
			return
		}
		s.mu.Lock()
		s.dataGets++
		s.mu.Unlock()
		if !s.tape.Locality(tapeNamespace + name).Online {
			s.mu.Lock()
			s.nearlineGets++
			s.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *fakeTapeSite) put(name, body string, loc archive.Locality) {
	s.mu.Lock()
	s.objects[name] = body
	s.mu.Unlock()
	s.tape.Put(tapeNamespace+name, loc)
}

func (s *fakeTapeSite) gets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dataGets
}

func (s *fakeTapeSite) counts() (nearlineGets, foreignTokens int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nearlineGets, s.foreignTokens
}

// tapeOriginFixture is an origin whose export /archive is an httpsv2 export
// of a tape site, with the archive service behind it.
type tapeOriginFixture struct {
	*recallFixture
	site   *fakeTapeSite
	engine *gin.Engine
}

// newTapeOriginFixture builds the origin; with separateStaging, the export
// stages with a credential of its own, stagingCredential.
func newTapeOriginFixture(t *testing.T, separateStaging bool) *tapeOriginFixture {
	t.Helper()
	verifyNoLeaks(t)
	gin.SetMode(gin.TestMode)
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(tapeCredential+"\n"), 0600))
	tape := &server_utils.OriginExportArchiveTapeREST{PathPrefix: tapeNamespace}
	stageToken := tapeCredential
	if separateStaging {
		stageToken = stagingCredential
		tape.TokenFile = filepath.Join(t.TempDir(), "staging-token")
		require.NoError(t, os.WriteFile(tape.TokenFile, []byte(stagingCredential+"\n"), 0600))
	}
	site := newFakeTapeSite(t, tapeCredential, stageToken)
	tape.DiscoveryUrl = site.srv.URL + archive.TapeRESTDiscoveryPath
	hb := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      site.srv.URL + "/data",
		StoragePrefix:   "/",
		TokenMode:       HTTPSTokenStatic,
		StaticTokenFile: tokenFile,
	})
	hb.fs.httpClient = site.srv.Client()

	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "origin.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	ctx, cancel := context.WithCancel(context.Background())
	egrp, _ := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})
	export, backend, err := newTapeRESTArchiveExport(ctx, egrp, server_utils.OriginExport{
		FederationPrefix: "/archive",
		StoragePrefix:    "/",
		Archive:          &server_utils.OriginExportArchive{TapeREST: tape},
	}, hb)
	require.NoError(t, err)
	svc := origin_archive.NewService(db, []*origin_archive.Export{export}, origin_archive.ServiceOptions{
		EndpointURL: "https://origin.example" + origin_archive.APIPath,
		Authorizer:  stagerAuthorizer{db: db},
		Config:      origin_archive.Config{BatchWindow: time.Millisecond, PollInterval: time.Millisecond},
		KeepAlive:   20 * time.Millisecond,
	})
	t.Cleanup(svc.Stop)
	svc.Start(ctx)

	handler := &webdav.Handler{FileSystem: backend.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	engine := gin.New()
	handle := exportRequestHandler(backend, handler, "/archive", "/archive")
	group := engine.Group("/archive", httpMetricsMiddleware(), withArchiveService(svc))
	group.Any("/*path", handle)
	group.Handle("PROPFIND", "/*path", handle)
	svc.RegisterRoutes(engine)
	f := &tapeOriginFixture{recallFixture: &recallFixture{db: db, svc: svc, srv: httptest.NewUnstartedServer(engine)}, site: site, engine: engine}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// finishOnceAsked waits for the tape site to be asked to stage an object, then
// completes the stage.
func (f *tapeOriginFixture) finishOnceAsked(t *testing.T, name string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, r := range f.site.tape.Requests() {
			for _, file := range r.Files {
				if file.Path == tapeNamespace+name {
					return true
				}
			}
		}
		return false
	}, 20*time.Second, 5*time.Millisecond)
	f.site.tape.Finish(tapeNamespace + name)
}

// TestTapeRESTExportReads checks the reads of an httpsv2 export of a tape
// site: a nearline object is refused with 409 and never read from the site,
// HEAD and PROPFIND report where objects are, and an online object is served.
func TestTapeRESTExportReads(t *testing.T) {
	f := newTapeOriginFixture(t, false)
	f.site.put("/cold", "cold data", archive.LocalityNearline)
	f.site.put("/warm", "warm data", archive.LocalityOnlineNearline)
	f.site.put("/unknown", "unknown data", archive.LocalityOnlineNearline)

	f.get(t, "cold", "reader", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	// A conditional GET too: the refusal comes before any precondition.
	f.get(t, "cold", "reader", map[string]string{"If-None-Match": `"9"`}).
		wantProblem(t, http.StatusConflict, archive.ProblemNearline)

	head := serveArchiveRequest(f.engine, http.MethodHead, "/archive/cold", nil, nil)
	require.Equal(t, http.StatusOK, head.Code)
	assert.Equal(t, "nearline", head.Header().Get(archive.LocalityHeader))
	assert.Equal(t, "9", head.Header().Get("Content-Length"))
	assert.Equal(t, "nearline", propfindLocality(t, f.engine, "/archive/cold"))

	warm := f.get(t, "warm", "reader", nil)
	require.Equal(t, http.StatusOK, warm.StatusCode, warm.body)
	assert.Equal(t, "warm data", warm.body)
	assert.Equal(t, "online, nearline", warm.Header.Get(archive.LocalityHeader))
	assert.Equal(t, "online, nearline", propfindLocality(t, f.engine, "/archive/warm"))

	// An object the tape site cannot place is not read either.
	f.site.tape.Fail(http.StatusServiceUnavailable)
	res := f.get(t, "unknown", "reader", nil)
	assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode, res.body)
	f.site.tape.Fail(0)

	nearlineGets, foreign := f.site.counts()
	assert.Zero(t, nearlineGets, "the origin read a nearline object from the tape site")
	assert.Zero(t, foreign, "a client's token reached the tape site")
}

// Neither HEAD nor PROPFIND reads an object's data from the tape site, even
// of an object online there whose name gives no content type, which
// http.ServeContent would otherwise read to guess one.
func TestTapeRESTMetadataNeverReads(t *testing.T) {
	f := newTapeOriginFixture(t, false)
	f.site.put("/run42", "warm data", archive.LocalityOnlineNearline)
	f.site.put("/run43.root", "warm data", archive.LocalityOnlineNearline)
	for _, name := range []string{"/archive/run42", "/archive/run43.root"} {
		head := serveArchiveRequest(f.engine, http.MethodHead, name, nil, nil)
		require.Equal(t, http.StatusOK, head.Code, name)
		assert.Equal(t, "online, nearline", head.Header().Get(archive.LocalityHeader), name)
		assert.Equal(t, "9", head.Header().Get("Content-Length"), name)
		assert.NotEmpty(t, head.Header().Get("Content-Type"), name)
		assert.Equal(t, "online, nearline", propfindLocality(t, f.engine, name), name)
	}
	assert.Zero(t, f.site.gets(), "a HEAD or PROPFIND read an object from the tape site")

	// A GET still reads it.
	res := f.get(t, "run42", "reader", nil)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "warm data", res.body)
}

// TestTapeRESTExportStages stages objects through the origin, which stages
// them at the tape site with its own credential: by reading with
// X-Pelican-Recall, and through the origin's Tape REST API.
//
// With a staging credential of its own, the export reads with its read
// credential and stages with the other, and neither reaches the other's
// API.
func TestTapeRESTExportStages(t *testing.T) {
	for _, separate := range []bool{false, true} {
		t.Run(fmt.Sprintf("separate staging credential=%v", separate), func(t *testing.T) {
			testTapeRESTExportStages(t, separate)
		})
	}
}

func testTapeRESTExportStages(t *testing.T, separateStaging bool) {
	f := newTapeOriginFixture(t, separateStaging)
	f.site.put("/cold", "cold data", archive.LocalityNearline)
	f.site.put("/frozen", "frozen data", archive.LocalityNearline)

	f.get(t, "cold", "stager", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	askLong := map[string]string{archive.RecallHeader: "lifetime=600"}
	f.get(t, "cold", "stager", askLong).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	f.finishOnceAsked(t, "/cold")
	var res *recallResponse
	require.Eventually(t, func() bool {
		res = f.get(t, "cold", "stager", askLong)
		return res.StatusCode != http.StatusConflict
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	assert.Equal(t, "online, nearline", res.Header.Get(archive.LocalityHeader))

	reqs := f.site.tape.Requests()
	require.Len(t, reqs, 1)
	lifetime, err := taperesttest.ParseLifetime(reqs[0].Files[0].DiskLifetime)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, lifetime, int64(600), "the site's pin lasts at least as long as the origin's")

	// The whole object was read, so the read's pin goes, and with it the
	// site's.
	require.Eventually(t, func() bool { return f.site.tape.Pins(tapeNamespace+"/cold") == 0 }, 10*time.Second, 5*time.Millisecond)

	// Through the origin's own Tape REST API, with Pelican's client.
	tc := archive.NewTapeRESTClient(f.srv.Client(), f.srv.URL+origin_archive.APIPath, archive.StaticCredential("stager"), archive.TapeRESTOptions{PollInterval: 5 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	staged, err := tc.Stage(ctx, archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/archive/frozen"}}})
	require.NoError(t, err)
	f.finishOnceAsked(t, "/frozen")
	st, err := tc.Follow(ctx, staged.RequestID, nil)
	require.NoError(t, err)
	require.Equal(t, archive.StateCompleted, st.Files[0].State, st.Files[0].Error)
	got := f.get(t, "frozen", "reader", nil)
	require.Equal(t, http.StatusOK, got.StatusCode, got.body)
	assert.Equal(t, "frozen data", got.body)
	assert.Equal(t, 1, f.site.tape.Pins(tapeNamespace+"/frozen"))

	info, err := tc.ArchiveInfo(ctx, []string{"/archive/frozen"})
	require.NoError(t, err)
	assert.Equal(t, "DISK_AND_TAPE", info[0].Locality)

	require.NoError(t, tc.Release(ctx, staged.RequestID, []string{"/archive/frozen"}))
	assert.Equal(t, 0, f.site.tape.Pins(tapeNamespace+"/frozen"), "releasing at the origin releases at the site")

	nearlineGets, foreign := f.site.counts()
	assert.Zero(t, nearlineGets, "the origin read a nearline object from the tape site")
	assert.Zero(t, foreign, "a client's token reached the tape site")
}

// fakeLocalities is a tapeRESTUpstream that knows every object's locality.
type fakeLocalities struct {
	mu        sync.Mutex
	loc       map[string]archive.Locality
	prefetch  [][]string
	forReads  int
	forStatus int
}

func (f *fakeLocalities) Locality(_ context.Context, p string) (archive.Locality, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forStatus++
	return f.loc[p], nil
}

func (f *fakeLocalities) LocalityForRead(_ context.Context, p string) (archive.Locality, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forReads++
	return f.loc[p], nil
}

func (f *fakeLocalities) PrefetchLocality(_ context.Context, paths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prefetch = append(f.prefetch, paths)
}

// A listing learns its objects' localities in one call, and reports each.
func TestTapeRESTListing(t *testing.T) {
	ctx := context.Background()
	mem := webdav.NewMemFS()
	require.NoError(t, mem.Mkdir(ctx, "/dir", 0755))
	for _, name := range []string{"/dir/a", "/dir/b"} {
		f, err := mem.OpenFile(ctx, name, os.O_CREATE|os.O_WRONLY, 0644)
		require.NoError(t, err)
		_, err = f.Write([]byte("data"))
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	locs := &fakeLocalities{loc: map[string]archive.Locality{"/dir/a": archive.LocalityNearline, "/dir/b": archive.LocalityOnlineNearline}}
	backend := &tapeRESTBackend{inner: newLocalBackend(mem, ""), fs: &tapeRESTFileSystem{FileSystem: mem, archive: locs}}
	handler := &webdav.Handler{FileSystem: backend.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	handle := exportRequestHandler(backend, handler, "/archive", "/archive")
	engine.Group("/archive").Handle("PROPFIND", "/*path", handle)

	rec := serveArchiveRequest(engine, "PROPFIND", "/archive/dir/", nil, map[string]string{"Depth": "1"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	got := propfindLocalities(t, rec.Body.Bytes())
	assert.Equal(t, "nearline", got["/archive/dir/a"])
	assert.Equal(t, "online, nearline", got["/archive/dir/b"])
	require.Len(t, locs.prefetch, 1)
	assert.ElementsMatch(t, []string{"/dir/a", "/dir/b"}, locs.prefetch[0])
	assert.Zero(t, locs.forReads, "a listing reads nothing")
	assert.Positive(t, locs.forStatus)
}

func signedToken(t *testing.T, scope string) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tok := jwt.New()
	require.NoError(t, tok.Set("scope", scope))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key))
	require.NoError(t, err)
	return string(signed)
}

func TestTokenCanStage(t *testing.T) {
	assert.True(t, tokenCanStage(signedToken(t, "storage.read:/ storage.stage:/data")))
	assert.True(t, tokenCanStage(signedToken(t, "storage.stage")))
	assert.False(t, tokenCanStage(signedToken(t, "storage.read:/ storage.stagefoo:/")))
	assert.False(t, tokenCanStage("not-a-jwt"))
	assert.False(t, tokenCanStage(""))
}

// An export with a staging credential of its own warns at startup when its
// read credential could stage too, since reads would then still risk it.
func TestTapeRESTWarnsOfStagingReadCredential(t *testing.T) {
	for _, tc := range []struct {
		scope string
		warns bool
	}{
		{"storage.read:/ storage.stage:/", true},
		{"storage.read:/", false},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			dir := t.TempDir()
			readFile, stageFile := filepath.Join(dir, "read"), filepath.Join(dir, "stage")
			require.NoError(t, os.WriteFile(readFile, []byte(signedToken(t, tc.scope)), 0600))
			require.NoError(t, os.WriteFile(stageFile, []byte("stage"), 0600))
			hb := newHTTPSBackend(HTTPSBackendOptions{
				ServiceURL: "https://tape.example.org/data", StoragePrefix: "/",
				TokenMode: HTTPSTokenStatic, StaticTokenFile: readFile,
			})
			hook := logtest.NewGlobal()
			t.Cleanup(hook.Reset)
			be, _, err := newTapeRESTArchive(server_utils.OriginExport{
				FederationPrefix: "/archive",
				StoragePrefix:    "/",
				Archive: &server_utils.OriginExportArchive{TapeREST: &server_utils.OriginExportArchiveTapeREST{
					DiscoveryUrl: "https://tape.example.org/.well-known/wlcg-tape-rest-api",
					TokenFile:    stageFile,
				}},
			}, hb)
			require.NoError(t, err)
			t.Cleanup(be.Close)
			warned := false
			for _, e := range hook.AllEntries() {
				warned = warned || (e.Level == log.WarnLevel && strings.Contains(e.Message, "storage.stage"))
			}
			assert.Equal(t, tc.warns, warned)
		})
	}
}
