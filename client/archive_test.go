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
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// testArchive is a backend that keeps what it is given nearline until told to
// bring it online.
type testArchive struct {
	mu      sync.Mutex
	objects map[string]origin_archive.ObjectInfo
	online  map[string]bool // recalls that have finished
	failed  map[string]string
	hints   map[string]map[string]string
	pins    map[string]int64
	statErr error
}

func (a *testArchive) put(p string, size int64, loc archive.Locality) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.objects[p] = origin_archive.ObjectInfo{Size: size, Locality: loc}
}

func (a *testArchive) finish(paths ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range paths {
		a.online[p] = true
	}
}

func (a *testArchive) asked(p string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.pins[p]
	return ok
}

func (a *testArchive) Capabilities() origin_archive.Capabilities {
	return origin_archive.Capabilities{}
}

func (a *testArchive) Stat(_ context.Context, p string) (origin_archive.ObjectInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.statErr != nil {
		return origin_archive.ObjectInfo{}, a.statErr
	}
	info, ok := a.objects[p]
	if !ok {
		return info, fs.ErrNotExist
	}
	return info, nil
}

func (a *testArchive) ValidateHints(map[string]string) error { return nil }

func (a *testArchive) SubmitRecalls(_ context.Context, batch []origin_archive.RecallSpec) (string, []origin_archive.RecallStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range batch {
		a.pins[r.Path] = r.PinLifetimeSeconds
		a.hints[r.Path] = r.Hints
	}
	return "ref", nil, nil
}

func (a *testArchive) RecallStatus(_ context.Context, _ string, paths []string) ([]origin_archive.RecallStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]origin_archive.RecallStatus, len(paths))
	for i, p := range paths {
		out[i].Path = p
		if msg := a.failed[p]; msg != "" {
			out[i].Progress, out[i].Error = origin_archive.RecallFailed, msg
		} else if a.online[p] {
			out[i].Progress = origin_archive.RecallOnline
		}
	}
	return out, nil
}

func (a *testArchive) CancelRecalls(context.Context, string, []string) error { return nil }
func (a *testArchive) Release(context.Context, []string) error               { return nil }

// scopeAuthorizer trusts every token to say what it grants on /protected,
// and whose it is; accounts are in db.
type scopeAuthorizer struct {
	db *gorm.DB
}

func (a scopeAuthorizer) User(t string, create bool) (string, error) {
	tok, err := token.UnsafeParseClaims(t)
	if err != nil {
		return "", origin_archive.ErrNoIdentity
	}
	u, err := database.UserForIdentity(a.db, tok.Subject(), tok.Issuer(), create)
	if err != nil || u == nil {
		return "", err
	}
	return u.ID, nil
}

func (scopeAuthorizer) Allowed(t string, scope token_scopes.TokenScope, fedPath string) bool {
	tok, err := token.UnsafeParseClaims(t)
	if err != nil {
		return false
	}
	scopes, _ := tok.Get("scope")
	for _, s := range strings.Fields(fmt.Sprint(scopes)) {
		authz, resource, _ := parseScope(s)
		if authz == scope.String() && strings.HasPrefix(strings.TrimPrefix(fedPath, "/protected"), resource) {
			return true
		}
	}
	return false
}

func (scopeAuthorizer) AllowedWithin(t string, scope token_scopes.TokenScope, fedPrefix string) bool {
	tok, err := token.UnsafeParseClaims(t)
	if err != nil || (fedPrefix != "/protected" && !strings.HasPrefix(fedPrefix, "/protected/")) {
		return false
	}
	within := strings.TrimPrefix(fedPrefix, "/protected")
	scopes, _ := tok.Get("scope")
	for _, s := range strings.Fields(fmt.Sprint(scopes)) {
		authz, resource, _ := parseScope(s)
		if authz == scope.String() && (strings.HasPrefix(within, resource) || strings.HasPrefix(resource, within)) {
			return true
		}
	}
	return false
}

// archiveFed is a federation of one server: a discovery document, a director
// that redirects to itself, an origin's listings, and the origin's real
// archive service in front of a testArchive.  The director sends downloads to
// a second server, data, which serves the listings' files, refusing those
// that the archive holds nearline as an origin does.
type archiveFed struct {
	server  *httptest.Server
	data    *httptest.Server
	backend *testArchive
	files   webdav.FileSystem
	// noArchive makes the origin one without archival storage, noEvents one
	// whose archive service does not stream events, and busyEvents one with
	// too many streams open already.
	noArchive, noEvents, busyEvents atomic.Bool
	// holdEvents makes the archive service refuse event streams for now.
	holdEvents atomic.Bool
	// down makes the archive service drop every connection but those for
	// events, as while the origin restarts, and dropped counts the
	// connections dropped.
	down    atomic.Bool
	dropped atomic.Int32
	// posts counts the stage requests received, and deletes the requests
	// deleted.
	posts, deletes atomic.Int32
	// streams counts the event streams opened.
	streams atomic.Int32
	te      *TransferEngine
}

func (f *archiveFed) url(p string) string {
	return "pelican://" + strings.TrimPrefix(f.server.URL, "https://") + p
}

func newArchiveFed(t *testing.T) *archiveFed {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	test_utils.InitClient(t, map[param.Param]any{param.TLSSkipVerify: true})
	ctx, cancel, _ := test_utils.TestContext(context.Background(), t)
	t.Cleanup(cancel)

	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "archive.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))

	f := &archiveFed{
		backend: &testArchive{
			objects: map[string]origin_archive.ObjectInfo{},
			online:  map[string]bool{},
			failed:  map[string]string{},
			hints:   map[string]map[string]string{},
			pins:    map[string]int64{},
		},
		files: webdav.NewMemFS(),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.serve(w, r, router)
	}))
	t.Cleanup(f.server.Close)
	f.data = httptest.NewTLSServer(http.HandlerFunc(f.serveData))
	t.Cleanup(f.data.Close)

	export, err := origin_archive.NewExport("/protected", f.backend, &server_utils.OriginExportArchive{MaxFilesPerRequest: 3})
	require.NoError(t, err)
	svc := origin_archive.NewService(db, []*origin_archive.Export{export}, origin_archive.ServiceOptions{
		Sitename:    "TEST_ORIGIN",
		EndpointURL: f.server.URL + origin_archive.APIPath,
		Authorizer:  scopeAuthorizer{db: db},
		Config:      origin_archive.Config{BatchWindow: time.Millisecond, PollInterval: time.Millisecond},
		KeepAlive:   50 * time.Millisecond,
	})
	svc.RegisterRoutes(router)
	svc.Start(ctx)
	t.Cleanup(svc.Stop)

	f.te, err = NewTransferEngine(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.te.Shutdown() })
	return f
}

func (f *archiveFed) serve(w http.ResponseWriter, r *http.Request, origin http.Handler) {
	const directorPrefix = "/api/v1.0/director/origin"
	const listings = "/listings"
	switch {
	case r.URL.Path == "/.well-known/pelican-configuration":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"director_endpoint": f.server.URL})
	case strings.HasPrefix(r.URL.Path, directorPrefix) || (r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/protected")):
		w.Header().Set("Server", "pelican/7.99.0")
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, directorPrefix) {
			// As for an export that does not allow direct reads.
			http.Error(w, "no origin serves this", http.StatusMethodNotAllowed)
			return
		}
		writeTokenHintHeaders(w.Header())
		collections, _ := url.Parse(f.server.URL + listings)
		w.Header().Set(server_structs.XPelNs{}.GetName(),
			"namespace=/protected, require-token=true, collections-url="+collections.String())
		target := f.server.URL + strings.TrimPrefix(r.URL.Path, directorPrefix)
		if !strings.HasPrefix(r.URL.Path, directorPrefix) {
			// A download.
			target = f.data.URL + r.URL.Path
		}
		w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="duplicate"; pri=1; depth=1`, target))
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusTemporaryRedirect)
	case strings.HasPrefix(r.URL.Path, listings):
		(&webdav.Handler{Prefix: listings, FileSystem: f.files, LockSystem: webdav.NewMemLS()}).ServeHTTP(w, r)
	case f.noArchive.Load():
		http.NotFound(w, r)
	case strings.HasSuffix(r.URL.Path, "/events"):
		if f.noEvents.Load() {
			http.NotFound(w, r)
			return
		}
		if f.holdEvents.Load() {
			archive.WriteProblem(w, archive.Problem{Title: "Restarting", Status: http.StatusServiceUnavailable})
			return
		}
		if f.busyEvents.Load() {
			archive.WriteProblem(w, archive.Problem{Title: "Too many watchers", Status: http.StatusTooManyRequests})
			return
		}
		f.streams.Add(1)
		origin.ServeHTTP(w, r)
	case f.down.Load():
		f.dropped.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	default:
		if strings.HasSuffix(r.URL.Path, "/stage") {
			f.posts.Add(1)
		}
		if r.Method == http.MethodDelete {
			f.deletes.Add(1)
		}
		origin.ServeHTTP(w, r)
	}
}

// serveData serves the files of the listings, as an origin serves objects.
func (f *archiveFed) serveData(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		f.backend.mu.Lock()
		p := strings.TrimPrefix(r.URL.Path, "/protected")
		info, archived := f.backend.objects[p]
		staged := f.backend.online[p]
		f.backend.mu.Unlock()
		if archived && info.Locality.Nearline && !info.Locality.Online && !staged {
			w.Header().Set(archive.LocalityHeader, archive.LocalityNearline.String())
			http.Error(w, "the object is nearline", http.StatusConflict)
			return
		}
	}
	(&webdav.Handler{FileSystem: f.files, LockSystem: webdav.NewMemLS()}).ServeHTTP(w, r)
}

// token returns a token with the given scopes.
func (f *archiveFed) token(t *testing.T, scopes string) string {
	t.Helper()
	tok, err := jwt.NewBuilder().Issuer(hintedIssuer).Subject("alice").
		Expiration(time.Now().Add(time.Hour)).
		Claim("scope", scopes).Claim("wlcg.ver", "1.0").Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256, []byte("nobody checks")))
	require.NoError(t, err)
	return string(signed)
}

// client returns an archive client holding a token with the given scopes.
func (f *archiveFed) client(t *testing.T, scopes string) *ArchiveClient {
	t.Helper()
	ac := f.te.NewArchiveClient(WithToken(f.token(t, scopes)), WithAcquireToken(false))
	ac.reconnectDelay = time.Millisecond
	ac.pollInterval = 10 * time.Millisecond
	t.Cleanup(ac.Close)
	return ac
}

const stageAndRead = "storage.stage:/ storage.read:/"

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestArchiveClientStagesAndFollows(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	for i := range 4 {
		f.backend.put(fmt.Sprintf("/run%d", i), 10, archive.LocalityNearline)
	}
	var objects []string
	for i := range 4 {
		objects = append(objects, f.url(fmt.Sprintf("/protected/run%d", i)))
	}
	// Naming an object twice, or asking for a direct read, changes nothing.
	objects = append(objects, f.url("/protected/run0?directread"))

	reqs, err := ac.Stage(ctx, objects, StageOptions{Lifetime: 90 * time.Minute, Hints: map[string]string{"project": "survey"}})
	require.NoError(t, err)
	require.Len(t, reqs, 2, "the origin takes three files in a request")
	for _, r := range reqs {
		assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(r.Capability))
	}

	var seen []StageProgress
	done := make(chan struct{})
	go func() {
		defer close(done)
		statuses, err := ac.FollowAll(ctx, reqs, func(p StageProgress) { seen = append(seen, p) })
		assert.NoError(t, err)
		if assert.Len(t, statuses, 2) && assert.NotNil(t, statuses[0]) {
			assert.Len(t, statuses[0].Files, 3)
			assert.NotNil(t, statuses[0].CompletedAt)
		}
	}()
	require.Eventually(t, func() bool { return f.backend.asked("/run3") && f.backend.asked("/run0") }, 10*time.Second, 5*time.Millisecond)
	f.backend.finish("/run0", "/run1", "/run2", "/run3")
	<-done
	require.NotEmpty(t, seen)
	assert.Equal(t, StageProgress{Total: 4, Online: 4}, seen[len(seen)-1])
	assert.Zero(t, seen[len(seen)-1].Waiting())
	assert.Equal(t, int64(5400), f.backend.pins["/run1"])
	assert.Equal(t, map[string]string{"project": "survey"}, f.backend.hints["/run1"])

	// The capability is enough to manage the request, without the token.
	other := f.client(t, "storage.read:/")
	require.NoError(t, other.Release(ctx, reqs[0], nil))
	require.NoError(t, other.Delete(ctx, reqs[1]))
	_, err = other.Status(ctx, reqs[1])
	require.ErrorContains(t, err, "No such stage request")
	assert.False(t, IsRetryable(err))

	// So is the token of the user who made it, without the capability.
	st, err := ac.Status(ctx, ArchiveRequest{URL: reqs[0].URL})
	require.NoError(t, err)
	assert.Len(t, st.Files, 3)

	// But only one that could have staged the files: a token of the same
	// user that may only read them is refused, for good.
	_, err = other.Status(ctx, ArchiveRequest{URL: reqs[0].URL})
	require.ErrorContains(t, err, "does not grant storage.stage")
	assert.False(t, IsRetryable(err))
}

func TestArchiveClientCancelsNamedFiles(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.put("/b", 10, archive.LocalityNearline)
	reqs, err := ac.Stage(ctx, []string{f.url("/protected/a"), f.url("/protected/b")}, StageOptions{})
	require.NoError(t, err)
	require.Len(t, reqs, 1)

	require.NoError(t, ac.Cancel(ctx, reqs[0], []string{"/protected/b"}))
	st, err := ac.Status(ctx, reqs[0])
	require.NoError(t, err)
	assert.NotEqual(t, archive.StateCancelled, st.Files[0].State)
	assert.Equal(t, archive.StateCancelled, st.Files[1].State)

	require.NoError(t, ac.Cancel(ctx, reqs[0], nil))
	final, err := ac.Follow(ctx, reqs[0], nil)
	require.NoError(t, err)
	var p StageProgress
	p.Add(final)
	assert.Equal(t, StageProgress{Total: 2, Cancelled: 2}, p)
}

// Losing the connection must neither end the wait nor lose a change.
func TestFollowRidesOutLostConnections(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	reqs, err := ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)

	started := make(chan struct{}, 10)
	result := make(chan *archive.StageStatus, 1)
	go func() {
		st, err := ac.Follow(ctx, reqs[0], func(st *archive.StageStatus) {
			if st.Files[0].State == archive.StateStarted {
				started <- struct{}{}
			}
		})
		assert.NoError(t, err)
		result <- st
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the request was never seen to start")
	}
	// The object comes online while the client is cut off.
	f.holdEvents.Store(true)
	f.server.CloseClientConnections()
	f.backend.finish("/a")
	require.Eventually(t, func() bool {
		st, err := ac.Status(ctx, reqs[0])
		return err == nil && st.Files[0].State == archive.StateCompleted
	}, 10*time.Second, time.Millisecond)
	f.holdEvents.Store(false)
	select {
	case st := <-result:
		require.NotNil(t, st)
		assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	case <-ctx.Done():
		t.Fatal("the wait did not end")
	}
}

func TestFollowPollsWithoutEvents(t *testing.T) {
	f := newArchiveFed(t)
	f.noEvents.Store(true)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.finish("/a")
	reqs, err := ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)
	st, err := ac.Follow(ctx, reqs[0], nil)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)

	// A request that does not exist is an error, not something to wait for.
	_, err = ac.Follow(ctx, ArchiveRequest{URL: reqs[0].URL + "x", Capability: reqs[0].Capability}, nil)
	require.ErrorContains(t, err, "No such stage request")
}

// Polling, too, must ride out an origin that drops its connections for a
// while, from the first time it asks.
func TestFollowPollsThroughAnOutage(t *testing.T) {
	f := newArchiveFed(t)
	f.noEvents.Store(true)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	reqs, err := ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)

	f.down.Store(true)
	result := make(chan error, 1)
	go func() {
		st, err := ac.Follow(ctx, reqs[0], nil)
		if err == nil && st.Files[0].State != archive.StateCompleted {
			err = fmt.Errorf("the request ended %s", st.Files[0].State)
		}
		result <- err
	}()
	require.Eventually(t, func() bool { return f.dropped.Load() >= 3 }, 10*time.Second, time.Millisecond)
	select {
	case err := <-result:
		require.NoError(t, err)
		t.Fatal("the wait ended while the origin was down")
	default:
	}
	f.backend.finish("/a")
	f.down.Store(false)
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("the wait did not end once the origin was back")
	}
}

func TestFollowPollsWhenStreamsAreBusy(t *testing.T) {
	f := newArchiveFed(t)
	f.busyEvents.Store(true)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.finish("/a")
	reqs, err := ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)
	st, err := ac.Follow(ctx, reqs[0], nil)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
}

// A stream that stays silent is dead, even if its connection is not, and one
// that makes no sense is not worth reading again.
func TestFollowDistrustsStreams(t *testing.T) {
	f := newArchiveFed(t)
	ac := f.client(t, stageAndRead)
	ac.idleTimeout = 50 * time.Millisecond
	var tries atomic.Int32
	snapshot := `{"id":"1","createdAt":1,"files":[{"path":"/protected/a","state":"STARTED"}]}`
	svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch {
		case r.URL.Path == "/stage/garbled/events":
			tries.Add(1)
			_, _ = fmt.Fprint(w, "event: snapshot\ndata: not json\n\n")
		case r.Header.Get("Last-Event-ID") == "":
			_, _ = fmt.Fprintf(w, "id: 7\nevent: snapshot\ndata: %s\n\n", snapshot)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			assert.Equal(t, "7", r.Header.Get("Last-Event-ID"))
			// Events may have Windows line endings and data on several lines.
			_, _ = fmt.Fprint(w, "id: 8\r\nevent: file\r\ndata: {\"path\":\"/protected/a\",\r\ndata: \"state\":\"COMPLETED\"}\r\n\r\n"+
				"event: complete\ndata: {\"completedAt\":5}\n\n")
		}
	}))
	defer svr.Close()

	st, err := ac.Follow(testContext(t), ArchiveRequest{URL: svr.URL + "/stage/1", Capability: "c"}, nil)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	assert.Equal(t, int64(5), *st.CompletedAt)

	_, err = ac.Follow(testContext(t), ArchiveRequest{URL: svr.URL + "/stage/garbled", Capability: "c"}, nil)
	require.ErrorIs(t, err, errBadEvents)
	assert.Equal(t, int32(1), tries.Load())
}

func TestArchiveInfo(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/warm", 10, archive.LocalityOnline)
	f.backend.put("/both", 10, archive.LocalityOnlineNearline)
	names := []string{"/protected/cold", "/protected/missing", "/protected/both", "/protected/warm", "/protected/cold"}
	var objects []string
	for _, n := range names {
		objects = append(objects, f.url(n))
	}
	// Reading is enough to ask.
	info, err := f.client(t, "storage.read:/").Info(ctx, objects)
	require.NoError(t, err)
	require.Len(t, info, len(objects))
	for i, want := range []string{"nearline", "", "online, nearline", "online", "nearline"} {
		assert.Equal(t, objects[i], info[i].Object)
		assert.Equal(t, want, info[i].Locality.String())
	}
	require.Error(t, info[1].Err)
	assert.Equal(t, "no such object", info[1].Err.Error())
	assert.NoError(t, info[0].Err)

	f.noArchive.Store(true)
	info, err = f.client(t, "storage.read:/").Info(ctx, objects[:1])
	require.NoError(t, err)
	assert.ErrorIs(t, info[0].Err, ErrNoArchive)
}

func TestArchiveClientErrors(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.backend.put("/a", 10, archive.LocalityNearline)

	_, err := f.client(t, "storage.read:/").Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.ErrorContains(t, err, "storage.stage")
	assert.False(t, IsRetryable(err))

	f.backend.mu.Lock()
	f.backend.statErr = origin_archive.ErrUnavailable
	f.backend.mu.Unlock()
	_, err = f.client(t, stageAndRead).Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.ErrorContains(t, err, "unavailable")
	assert.True(t, IsRetryable(err))

	f.noArchive.Store(true)
	ac := f.client(t, stageAndRead)
	_, err = ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.ErrorIs(t, err, ErrNoArchive)
	// Having nothing to stage is no reason not to download.
	reqs, err := ac.stageForDownload(ctx, []string{f.url("/protected/a")}, false, StageOptions{}, nil)
	require.NoError(t, err)
	assert.Empty(t, reqs)
}

func TestStageForDownload(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)

	write := func(p string, size int) {
		file, err := f.files.OpenFile(ctx, p, 0x242 /* read, write, create, truncate */, 0600)
		require.NoError(t, err)
		_, err = file.Write(make([]byte, size))
		require.NoError(t, err)
		require.NoError(t, file.Close())
	}
	for _, d := range []string{"/protected", "/protected/run", "/protected/run/sub"} {
		require.NoError(t, f.files.Mkdir(ctx, d, 0700))
	}
	for p, loc := range map[string]archive.Locality{
		"/run/cold":     archive.LocalityNearline,
		"/run/sub/cold": archive.LocalityNearline,
		"/run/lost":     archive.LocalityNearline,
		"/run/warm":     archive.LocalityOnline,
		"/run/both":     archive.LocalityOnlineNearline,
	} {
		write("/protected"+p, 10)
		f.backend.put(p, 10, loc)
	}
	write("/protected/run/empty", 0)
	f.backend.put("/run/empty", 0, archive.LocalityEmpty)
	f.backend.finish("/run/cold", "/run/sub/cold")
	f.backend.failed["/run/lost"] = "the tape is damaged"

	var last StageProgress
	reqs, err := ac.stageForDownload(ctx, []string{f.url("/protected/run")}, true, StageOptions{}, func(p StageProgress) { last = p })
	require.NoError(t, err, "one object that cannot be staged must not stop the others")
	require.Len(t, reqs, 1)
	assert.Equal(t, StageProgress{Total: 3, Online: 2, Failed: 1}, last)
	assert.False(t, f.backend.asked("/run/warm"))
	assert.False(t, f.backend.asked("/run/both"), "what is online already is not staged")

	// With nothing only nearline, nothing is asked of the archive, so one
	// who may only read can download what is online.
	posts := f.posts.Load()
	reader := f.client(t, "storage.read:/")
	reqs, err = reader.stageForDownload(ctx, []string{f.url("/protected/run/warm"), f.url("/protected/run/both")}, false, StageOptions{}, nil)
	require.NoError(t, err)
	assert.Empty(t, reqs)
	assert.Equal(t, posts, f.posts.Load())

	// Nor is an origin's refusal to stage a reason not to download.
	f.backend.put("/run/frozen", 10, archive.LocalityNearline)
	reqs, err = reader.stageForDownload(ctx, []string{f.url("/protected/run/frozen")}, false, StageOptions{}, nil)
	require.NoError(t, err)
	assert.Empty(t, reqs)
	assert.Equal(t, posts+1, f.posts.Load(), "the origin was asked, and refused")

	// Nor is failing to find the origin of one object a reason not to stage
	// the others.
	f.backend.finish("/run/frozen")
	reqs, err = ac.stageForDownload(ctx, []string{"pelican://127.0.0.1:1/protected/a", f.url("/protected/run/frozen")}, false, StageOptions{}, nil)
	require.NoError(t, err)
	assert.Len(t, reqs, 1)
	assert.True(t, f.backend.asked("/run/frozen"))
}

// A request named only by its URL, as "pelican archive stage" prints it, is
// managed with the user's OAuth token for a namespace its origin serves, as
// other commands would use, and never in the clear.
func TestArchiveRequestByURLUsesTheWallet(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.backend.put("/a", 10, archive.LocalityNearline)
	reqs, err := f.client(t, stageAndRead).Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)
	byURL := ArchiveRequest{URL: reqs[0].URL}

	// Nothing in the environment is to be found instead.
	for _, env := range []string{"BEARER_TOKEN", "BEARER_TOKEN_FILE", "XDG_RUNTIME_DIR", "_CONDOR_CREDS"} {
		t.Setenv(env, "")
	}
	tmpDir := t.TempDir()
	credFile := filepath.Join(tmpDir, "credentials.pem")
	require.NoError(t, param.Client_CredentialFile.Set(credFile))
	// Managing a request takes a token that could have staged it.
	tok, err := jwt.NewBuilder().Issuer(hintedIssuer).Subject("alice").Expiration(time.Now().Add(time.Hour)).
		Claim("scope", "storage.stage:/").Claim("wlcg.ver", "1.0").Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256, []byte("nobody checks")))
	require.NoError(t, err)
	require.NoError(t, config.SaveConfigContentsToFile(&config.CredentialConfig{Federation: map[string]*config.FederationCredentials{
		f.server.URL: {OauthClient: []config.PrefixEntry{
			{Prefix: "/elsewhere"},
			{
				Prefix:             "/protected",
				ClientRegistration: config.ClientRegistration{ClientID: "id", ClientSecret: "secret"},
				Tokens:             []config.TokenEntry{{AccessToken: string(signed), Expiration: time.Now().Add(time.Hour).Unix()}},
			},
		}},
	}}, credFile, false))

	ac := f.te.NewArchiveClient()
	ac.reconnectDelay = time.Millisecond
	t.Cleanup(ac.Close)
	st, err := ac.Status(ctx, byURL)
	require.NoError(t, err)
	assert.Len(t, st.Files, 1)

	// Following reads the credential again each time it connects.
	f.backend.finish("/a")
	st, err = ac.Follow(ctx, byURL, nil)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)

	plain := ArchiveRequest{URL: "http" + strings.TrimPrefix(byURL.URL, "https")}
	_, err = ac.Status(ctx, plain)
	require.ErrorContains(t, err, "not an https URL")
	plain.Capability = reqs[0].Capability
	_, err = ac.Status(ctx, plain)
	require.ErrorContains(t, err, "not an https URL")
}

// A token may expire during a wait of hours, so each connection reads it again.
func TestFollowRereadsTheToken(t *testing.T) {
	f := newArchiveFed(t)
	mint := func(subject string) string {
		tok, err := jwt.NewBuilder().Issuer(hintedIssuer).Subject(subject).Expiration(time.Now().Add(time.Hour)).
			Claim("scope", "storage.read:/").Claim("wlcg.ver", "1.0").Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256, []byte("nobody checks")))
		require.NoError(t, err)
		return string(signed)
	}
	first, second := mint("first"), mint("second")
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(first), 0600))

	var seen []string
	svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.Header().Set("Content-Type", "text/event-stream")
		if r.Header.Get("Last-Event-ID") == "" {
			_, _ = fmt.Fprint(w, `id: 1`+"\nevent: snapshot\n"+`data: {"id":"1","createdAt":1,"files":[{"path":"/protected/a","state":"STARTED"}]}`+"\n\n")
			// The token is renewed before the stream breaks off.
			assert.NoError(t, os.WriteFile(tokenFile, []byte(second), 0600))
			return
		}
		_, _ = fmt.Fprint(w, "event: file\ndata: {\"path\":\"/protected/a\",\"state\":\"COMPLETED\"}\n\nevent: complete\ndata: {\"completedAt\":5}\n\n")
	}))
	t.Cleanup(svr.Close)

	ac := f.te.NewArchiveClient(WithTokenLocation(tokenFile))
	ac.reconnectDelay = time.Millisecond
	t.Cleanup(ac.Close)
	_, err := ac.Follow(testContext(t), ArchiveRequest{URL: svr.URL + "/stage/1"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{first, second}, seen)
}

// Giving up the wait, as on Ctrl-C, must not leave behind requests that hold
// objects online for nobody.
func TestStageForDownloadCleansUpWhenCancelled(t *testing.T) {
	f := newArchiveFed(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	ctx, cancel := context.WithCancel(testContext(t))
	result := make(chan error, 1)
	go func() {
		reqs, err := ac.stageForDownload(ctx, []string{f.url("/protected/cold")}, false, StageOptions{}, nil)
		assert.Empty(t, reqs, "the caller has nothing left to delete")
		result <- err
	}()
	require.Eventually(t, func() bool { return f.backend.asked("/cold") }, 10*time.Second, time.Millisecond)
	cancel()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-testContext(t).Done():
		t.Fatal("the wait did not end")
	}
	assert.Equal(t, int32(1), f.deletes.Load())
}

func TestStageTokens(t *testing.T) {
	stage := config.TokenGenerationOpts{Operation: config.TokenStage}
	both := config.TokenGenerationOpts{Operation: config.TokenStage | config.TokenRead}
	assert.True(t, hasAcceptableScope("storage.stage:/a", true, false, "/a/b", stage))
	assert.False(t, hasAcceptableScope("storage.read:/ storage.modify:/ storage.create:/", true, false, "/a/b", stage),
		"no other scope implies staging")
	assert.False(t, hasAcceptableScope("storage.stage:/", true, false, "/a/b", both))
	assert.True(t, hasAcceptableScope("storage.stage:/ storage.read:/a", true, false, "/a/b", both))

	// A registration made before the user staged anything cannot obtain
	// storage.stage, whatever the user may do.
	entry := &config.PrefixEntry{ClientRegistration: config.ClientRegistration{
		ClientID: "id", ClientSecret: "secret", ClientScopes: []string{"storage.read:/"},
	}}
	assert.True(t, registrationSuffices(entry, config.TokenRead))
	assert.False(t, registrationSuffices(entry, config.TokenStage))
	entry.ClientScopes = append(entry.ClientScopes, stageClientScope)
	assert.True(t, registrationSuffices(entry, config.TokenStage))
	entry.ClientSecret = ""
	assert.False(t, registrationSuffices(entry, config.TokenRead))
}

// TestStageReregistrationKeepsRefreshWorking covers what registering a client
// again, to stage, does to the tokens the old client obtained.  Their refresh
// tokens are bound to the old client, so the issuer refuses them from the new
// one; kept, the first of them was chosen for every later refresh on the
// prefix, which then always failed and sent the user back to the device flow.
func TestStageReregistrationKeepsRefreshWorking(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	key := createTestJWK(t)
	var issuer string
	mint := func(scope string, exp time.Time) string {
		tok, err := jwt.NewBuilder().Issuer(issuer).Subject("user").Audience([]string{"https://wlcg.cern.ch/jwt/v1/any"}).
			Claim("wlcg.ver", "1.0").Claim("scope", scope).IssuedAt(time.Now()).Expiration(exp).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key))
		require.NoError(t, err)
		return string(signed)
	}
	// The client each refresh token was issued to, as an issuer remembers.
	refreshOwner := map[string]string{"old-read-refresh": "old-client", "old-write-refresh": "old-client", "new-read-refresh": "new-client"}
	var refreshed sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                        issuer,
				"token_endpoint":                issuer + "/token",
				"authorization_endpoint":        issuer + "/auth",
				"registration_endpoint":         issuer + "/register",
				"device_authorization_endpoint": issuer + "/device",
			})
		case "/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "new-client", "client_secret": "new-secret"})
		case "/token":
			require.NoError(t, r.ParseForm())
			client, _, ok := r.BasicAuth()
			if !ok {
				client = r.PostForm.Get("client_id")
			}
			rt := r.PostForm.Get("refresh_token")
			refreshed.Store(rt, client)
			if refreshOwner[rt] != client {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  mint("storage.read:/", time.Now().Add(time.Hour)),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": rt,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	issuer = srv.URL

	tmpDir := t.TempDir()
	credFile := filepath.Join(tmpDir, "credentials.pem")
	require.NoError(t, param.Client_CredentialFile.Set(credFile))
	require.NoError(t, param.ConfigBase.Set(tmpDir))
	stillGood := mint("storage.create:/", time.Now().Add(time.Hour))
	require.NoError(t, config.SaveConfigContentsToFile(&config.CredentialConfig{OSDF: config.FederationCredentials{
		OauthClient: []config.PrefixEntry{{
			Prefix: "/foo",
			ClientRegistration: config.ClientRegistration{
				ClientID: "old-client", ClientSecret: "old-secret",
				ClientScopes: []string{"offline_access", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"},
			},
			Tokens: []config.TokenEntry{
				{AccessToken: mint("storage.read:/", time.Now().Add(-time.Hour)), RefreshToken: "old-read-refresh", Expiration: time.Now().Add(-time.Hour).Unix()},
				{AccessToken: stillGood, RefreshToken: "old-write-refresh", Expiration: time.Now().Add(time.Hour).Unix()},
			},
		}},
	}}, credFile, false))

	issuerURL, err := url.Parse(issuer)
	require.NoError(t, err)
	dirResp := server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{Namespace: "/foo"},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Strategy: server_structs.OAuthStrategy, Issuers: []*url.URL{issuerURL}, BasePaths: []string{"/foo"},
		},
	}
	dest := &url.URL{Path: "/foo/bar"}

	// Staging registers the client again; there is no terminal for the rest.
	_, err = AcquireToken(dest, dirResp, config.TokenGenerationOpts{Operation: config.TokenStage, NonInteractive: true})
	require.Error(t, err)
	wallet, err := config.GetCredentialConfigContents()
	require.NoError(t, err)
	require.Len(t, wallet.OSDF.OauthClient, 1)
	entry := wallet.OSDF.OauthClient[0]
	assert.Equal(t, "new-client", entry.ClientID)
	assert.Contains(t, entry.ClientScopes, stageClientScope)
	require.Len(t, entry.Tokens, 1, "the expired token of the old client cannot be refreshed, so is dropped")
	assert.Equal(t, stillGood, entry.Tokens[0].AccessToken, "an unexpired token stays until it expires")
	assert.Empty(t, entry.Tokens[0].RefreshToken, "the old client's refresh token is no use to the new client")

	// Later the user reads through the device flow, obtaining a token from the
	// new client, which has since expired.
	entry.Tokens = append(entry.Tokens, config.TokenEntry{
		AccessToken: mint("storage.read:/", time.Now().Add(-time.Minute)), RefreshToken: "new-read-refresh",
		Expiration: time.Now().Add(-time.Minute).Unix(),
	})
	require.NoError(t, config.UpsertPrefixEntry("", &entry))

	// Reading again refreshes that token, without asking the user.
	tok, err := AcquireToken(dest, dirResp, config.TokenGenerationOpts{Operation: config.TokenRead, NonInteractive: true})
	require.NoError(t, err)
	assert.True(t, tokenIsAcceptable(tok, dest.Path, dirResp, config.TokenGenerationOpts{Operation: config.TokenRead}))
	client, ok := refreshed.Load("new-read-refresh")
	require.True(t, ok)
	assert.Equal(t, "new-client", client)
	_, ok = refreshed.Load("old-read-refresh")
	assert.False(t, ok, "nothing presents the old client's refresh tokens")
}

// An origin may answer in an order of its own; each answer goes to the path it
// names.
func TestArchiveInfoPairsAnswersByPath(t *testing.T) {
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `[{"path":"/ns/b","locality":"TAPE"},{"path":"/ns/a","locality":"DISK"}]`)
	}))
	t.Cleanup(svr.Close)
	ac := (&TransferEngine{}).NewArchiveClient()
	t.Cleanup(ac.Close)
	g := &archiveGroup{endpoint: &archiveEndpoint{uri: svr.URL, maxFiles: 10}}
	for _, p := range []string{"/ns/a", "/ns/b"} {
		g.objects = append(g.objects, archiveObject{name: "pelican://fed" + p, url: &pelican_url.PelicanURL{Path: p}})
	}
	info, err := ac.infoOf(testContext(t), []*archiveGroup{g})
	require.NoError(t, err)
	assert.True(t, info["pelican://fed/ns/a"].Locality.Online)
	assert.False(t, info["pelican://fed/ns/a"].Locality.Nearline)
	assert.True(t, info["pelican://fed/ns/b"].Locality.Nearline)
	assert.False(t, info["pelican://fed/ns/b"].Locality.Online)
}

func TestArchiveUsageAndList(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.put("/b", 20, archive.LocalityNearline)
	first, err := ac.Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.NoError(t, err)
	second, err := ac.Stage(ctx, []string{f.url("/protected/b")}, StageOptions{})
	require.NoError(t, err)

	location := f.url("/protected")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		u, err := ac.Usage(ctx, location)
		if !assert.NoError(c, err) || !assert.Len(c, u.Exports, 1) {
			return
		}
		assert.Equal(c, uint64(30), u.Exports[0].PinnedBytes)
		assert.Equal(c, int64(2), u.Exports[0].PinnedObjects)
	}, 10*time.Second, 10*time.Millisecond, "both objects are charged once admitted")

	list, err := ac.ListRequests(ctx, location, ListOptions{})
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, second[0].URL, list[0].URL, "newest first")
	assert.Equal(t, first[0].URL, list[1].URL)

	list, err = ac.ListRequests(ctx, location, ListOptions{Limit: 1})
	require.NoError(t, err)
	assert.Len(t, list, 1)

	// A listed URL names the request to the other commands.
	st, err := ac.Status(ctx, ArchiveRequest{URL: list[0].URL})
	require.NoError(t, err)
	assert.Equal(t, "/protected/b", st.Files[0].Path)

	require.NoError(t, ac.Delete(ctx, second[0]))
	active := true
	list, err = ac.ListRequests(ctx, location, ListOptions{Active: &active})
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, first[0].URL, list[0].URL)
}
