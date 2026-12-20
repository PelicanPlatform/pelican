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
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// noSizeLimit is a Fill's maxSize that no test object reaches.
const noSizeLimit = 1 << 40

// newTestTierLayer returns a storage cache with one layer, the online tier of
// an export at federationPrefix.
func newTestTierLayer(t *testing.T, upstream webdav.FileSystem, maxAge time.Duration, federationPrefix string) (*storageCache, *storageCacheFS, *cacheOnlineTier) {
	t.Helper()
	cache := newTestStorageCache(t, maxAge)
	layer, tier, err := cache.newTierLayer(federationPrefix, "backend", upstream)
	require.NoError(t, err)
	return cache, layer, tier
}

// newOnlineTierEngine serves an export, /archive, whose storage cache layer
// over upstream is its archive's online tier.
func newOnlineTierEngine(t *testing.T, upstream *fakeUpstream, maxAge time.Duration) (*gin.Engine, *storageCache, *cacheOnlineTier) {
	t.Helper()
	cache, layer, tier := newTestTierLayer(t, upstream, maxAge, "/archive")
	backend := newCachedBackend(newLocalBackend(upstream, ""), layer)
	handler := &webdav.Handler{
		FileSystem: backend.FileSystem(),
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/archive",
		Logger: func(r *http.Request, err error) {
			if err != nil {
				t.Logf("webdav %s %s: %v", r.Method, r.URL.Path, err)
			}
		},
	}
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	handle := exportRequestHandler(backend, handler, "/archive", "/archive")
	group := engine.Group("/archive")
	group.Any("/*path", handle)
	group.Handle("PROPFIND", "/*path", handle)
	return engine, cache, tier
}

func propfindLocality(t *testing.T, engine *gin.Engine, target string) string {
	t.Helper()
	rec := serveArchiveRequest(engine, "PROPFIND", target, nil, map[string]string{"Depth": "0"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	return propfindLocalities(t, rec.Body.Bytes())[target]
}

// TestOnlineTierReadsNeverFill checks that an object the tier does not hold
// is nearline to every reader -- a GET is refused with the archive's 409, and
// HEAD and PROPFIND say where it is -- and that none of them fetches it.
func TestOnlineTierReadsNeverFill(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	engine, _, tier := newOnlineTierEngine(t, upstream, time.Hour)

	rec := serveArchiveRequest(engine, http.MethodGet, "/archive/cold", nil, nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))
	var problem archive.Problem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem), rec.Body.String())
	assert.Equal(t, archive.ProblemNearline, problem.Type)

	rec = serveArchiveRequest(engine, http.MethodGet, "/archive/cold", nil, map[string]string{"Range": "bytes=0-3"})
	assert.Equal(t, http.StatusConflict, rec.Code, "a range is a read like any other")

	rec = serveArchiveRequest(engine, http.MethodHead, "/archive/cold", nil, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))
	assert.Equal(t, "9", rec.Header().Get("Content-Length"))

	assert.Equal(t, "nearline", propfindLocality(t, engine, "/archive/cold"))

	info, _, err := tier.Stat(t.Context(), "/cold")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, info.Locality)
	assert.EqualValues(t, 9, info.Size)

	reads, _ := upstream.ranged("/cold")
	assert.Zero(t, reads, "no read may fetch a nearline object")
	rec = serveArchiveRequest(engine, http.MethodGet, "/archive/missing", nil, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestOnlineTierServesWhatWasFilled checks that a recall's copy is online,
// and served from the tier.
func TestOnlineTierServesWhatWasFilled(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	engine, _, tier := newOnlineTierEngine(t, upstream, time.Hour)

	release, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
	require.NoError(t, err)
	defer release()
	reads, _ := upstream.ranged("/cold")
	require.NotZero(t, reads)

	info, held, err := tier.Stat(t.Context(), "/cold")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityOnlineNearline, info.Locality)
	require.NotNil(t, held)
	held()

	for range 2 {
		rec := serveArchiveRequest(engine, http.MethodGet, "/archive/cold", nil, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, "cold data", rec.Body.String())
		assert.Equal(t, "online, nearline", rec.Header().Get(archive.LocalityHeader))
	}
	rec := serveArchiveRequest(engine, http.MethodGet, "/archive/cold", nil, map[string]string{"Range": "bytes=5-8"})
	require.Equal(t, http.StatusPartialContent, rec.Code)
	assert.Equal(t, "data", rec.Body.String())
	assert.Equal(t, "online, nearline", propfindLocality(t, engine, "/archive/cold"))
	after, _ := upstream.ranged("/cold")
	assert.Equal(t, reads, after, "reads of a copy are served from the tier")

	// Filling what is already there copies nothing.
	again, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
	require.NoError(t, err)
	again()
	after, _ = upstream.ranged("/cold")
	assert.Equal(t, reads, after)

	_, err = tier.Fill(t.Context(), "/missing", noSizeLimit)
	assert.True(t, errors.Is(err, fs.ErrNotExist), "a missing object is reported as such: %v", err)

	upstream.put("/grown", "grown data", `"v1"`)
	_, err = tier.Fill(t.Context(), "/grown", 9)
	assert.ErrorIs(t, err, origin_archive.ErrCannotCopy, "an object larger than it was admitted at is refused")
	again, err = tier.Fill(t.Context(), "/grown", 10)
	require.NoError(t, err, "an object of the size it was admitted at is copied")
	again()

	upstream.put("/weak", "weak data", `W/"v1"`)
	_, err = tier.Fill(t.Context(), "/weak", noSizeLimit)
	assert.ErrorIs(t, err, origin_archive.ErrCannotCopy, "without a strong entity tag, no copy can be made")
}

// TestOnlineTierStatHoldsAnOnlineCopy checks that a Stat that finds an
// object online holds its copy against removal until it is released, so that
// the service can pin an object it found online without recalling it.
func TestOnlineTierStatHoldsAnOnlineCopy(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	upstream.put("/other", "other data", `"v1"`)
	cache, layer, tier := newTestTierLayer(t, upstream, time.Hour, "/archive")

	info, held, err := tier.Stat(t.Context(), "/other")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, info.Locality)
	assert.Nil(t, held, "there is no copy to hold")

	fillRelease, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
	require.NoError(t, err)
	fillRelease()
	ih, _, err := cache.store.Lookup(layer.key("/cold"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return !cache.store.Held(ih) }, 10*time.Second, 10*time.Millisecond,
		"the copy's fill lets go of it")

	info, held, err = tier.Stat(t.Context(), "/cold")
	require.NoError(t, err)
	require.Equal(t, archive.LocalityOnlineNearline, info.Locality)
	require.NotNil(t, held)
	assert.True(t, cache.store.Held(ih), "the copy found online is held")
	held()
	assert.False(t, cache.store.Held(ih), "until it is released")
}

// TestOnlineTierKeepsACopyTheSourceWouldNotCache checks that a copy made by a
// recall stays online, and is served, even when the source marks the object
// private or no-store, which would keep a plain cache from storing it.
func TestOnlineTierKeepsACopyTheSourceWouldNotCache(t *testing.T) {
	for _, cc := range []string{"private", "no-store"} {
		t.Run(cc, func(t *testing.T) {
			upstream := newFakeUpstream()
			upstream.putCC("/cold", "cold data", `"v1"`, cc)
			engine, cache, tier := newOnlineTierEngine(t, upstream, time.Hour)
			release, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
			require.NoError(t, err)
			defer release()

			_, err = tier.layer.Stat(t.Context(), "/cold")
			require.NoError(t, err)
			assert.Equal(t, "online, nearline", propfindLocality(t, engine, "/archive/cold"))
			info, held, err := tier.Stat(t.Context(), "/cold")
			require.NoError(t, err)
			assert.Equal(t, archive.LocalityOnlineNearline, info.Locality, "a Stat must not drop the copy")
			if held != nil {
				held()
			}
			rec := serveArchiveRequest(engine, http.MethodGet, "/archive/cold", nil, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, "cold data", rec.Body.String())
			_, meta, err := cache.store.Lookup(tier.layer.key("/cold"))
			require.NoError(t, err)
			assert.NotNil(t, meta)
		})
	}
}

// TestOnlineTierCopyOfAChangedObject checks that once the source changes an
// object, the tier's copy of the old version is no longer served: the
// object is nearline until it is recalled again.
func TestOnlineTierCopyOfAChangedObject(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/obj", "version one", `"v1"`)
	// With no freshness, every read asks the source which version is
	// current.
	engine, _, tier := newOnlineTierEngine(t, upstream, 0)

	release, err := tier.Fill(t.Context(), "/obj", noSizeLimit)
	require.NoError(t, err)
	defer release()
	rec := serveArchiveRequest(engine, http.MethodGet, "/archive/obj", nil, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "version one", rec.Body.String())

	waitForClock(t)
	upstream.put("/obj", "version two", `"v2"`)
	rec = serveArchiveRequest(engine, http.MethodGet, "/archive/obj", nil, nil)
	assert.Equal(t, http.StatusConflict, rec.Code, "the copy is of a version the source no longer has")

	release2, err := tier.Fill(t.Context(), "/obj", noSizeLimit)
	require.NoError(t, err)
	defer release2()
	rec = serveArchiveRequest(engine, http.MethodGet, "/archive/obj", nil, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "version two", rec.Body.String())
}

// TestOnlineTierRetainsPinnedCopies checks what eviction is told to keep:
// until the archive service can say what is pinned, everything in the tier;
// then exactly what it pins; and nothing of an export that is not a tier.
func TestOnlineTierRetainsPinnedCopies(t *testing.T) {
	upstream := newFakeUpstream()
	cache, layer, tier := newTestTierLayer(t, upstream, time.Hour, "/archive/")
	other, err := cache.newLayer("/plain", "other", upstream)
	require.NoError(t, err)

	assert.True(t, cache.retains(layer.key("/a")), "before the service is up, a tier keeps everything")
	assert.False(t, cache.retains(other.key("/a")), "a plain cache keeps nothing")

	var asked []string
	tier.setPinned(func(fedPath string) (bool, error) {
		asked = append(asked, fedPath)
		switch fedPath {
		case "/archive/a":
			return true, nil
		case "/archive/broken":
			return false, errors.New("database unavailable")
		}
		return false, nil
	})
	assert.True(t, cache.retains(layer.key("/a")))
	assert.False(t, cache.retains(layer.key("/b")))
	assert.True(t, cache.retains(layer.key("/broken")), "when in doubt, keep")
	assert.False(t, cache.retains(other.key("/a")))
	assert.False(t, cache.retains("test://elsewhere/a"))
	assert.Equal(t, []string{"/archive/a", "/archive/b", "/archive/broken"}, asked,
		"the service is asked about federation paths")
}

// TestOnlineTierIsPrivateToItsExport checks that an archive's online tier
// holds only what its own recalls copied: reads through a plain export of the
// same storage do not make its objects online, and a second archive over that
// storage neither shares its copies nor decides which of them are kept.
func TestOnlineTierIsPrivateToItsExport(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	cache, layer, tier := newTestTierLayer(t, upstream, time.Hour, "/archive")
	plain, err := cache.newLayer("/plain", "backend", upstream)
	require.NoError(t, err)
	layer2, tier2, err := cache.newTierLayer("/archive2", "backend", upstream)
	require.NoError(t, err)

	assert.Equal(t, "cold data", readAllViaLayer(t, plain, "/cold"))
	require.True(t, isCached(t, plain, "/cold"))
	for _, tr := range []*cacheOnlineTier{tier, tier2} {
		info, _, err := tr.Stat(t.Context(), "/cold")
		require.NoError(t, err)
		assert.Equal(t, archive.LocalityNearline, info.Locality, "a plain read must not make %s's object online", tr.prefix)
	}

	release, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
	require.NoError(t, err)
	defer release()
	info, _, err := tier2.Stat(t.Context(), "/cold")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, info.Locality, "another archive's recall is not this one's")

	var asked []string
	tier.setPinned(func(p string) (bool, error) { asked = append(asked, p); return true, nil })
	tier2.setPinned(func(p string) (bool, error) { asked = append(asked, p); return false, nil })
	assert.True(t, cache.retains(layer.key("/cold")), "the first archive's pin keeps its copy")
	assert.False(t, cache.retains(layer2.key("/cold")))
	assert.Equal(t, []string{"/archive/cold", "/archive2/cold"}, asked, "each archive is asked about its own copies")
}

// TestOnlineTierScopeIsNotShared checks that no other layer can share the
// scope of an online tier.
func TestOnlineTierScopeIsNotShared(t *testing.T) {
	upstream := newFakeUpstream()
	cache, layer, _ := newTestTierLayer(t, upstream, time.Hour, "/archive")
	_, _, err := cache.newTierLayer("/archive/", "backend", upstream)
	assert.Error(t, err, "a second tier for the same export")
	plain, err := cache.newLayer("/plain", "backend\x00archive\x00/archive", upstream)
	require.NoError(t, err)
	assert.NotEqual(t, layer.scope, plain.scope, "a plain layer never has a tier's scope")
	plain, err = cache.newScopedLayer("/archive3", "shared", upstream, false)
	require.NoError(t, err)
	_, tier, err := cache.newTierLayer("/archive3", "shared", upstream)
	require.NoError(t, err)
	assert.NotEqual(t, plain.scope, tier.layer.scope)
}

// TestOnlineTierKeepsCopiesAcrossARestart checks that after a restart, the
// copies of an online tier are kept from the start, before the exports have
// their layers again, and that once they do, the copies of a tier that no
// export has any more are not.
func TestOnlineTierKeepsCopiesAcrossARestart(t *testing.T) {
	local_cache.InitIssuerKeyForTests(t)
	dir := t.TempDir()
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	cache, stop := openTestStorageCache(t, dir, time.Hour)
	layer, tier, err := cache.newTierLayer("/archive", "backend", upstream)
	require.NoError(t, err)
	plain, err := cache.newLayer("/plain", "backend", upstream)
	require.NoError(t, err)
	release, err := tier.Fill(t.Context(), "/cold", noSizeLimit)
	require.NoError(t, err)
	release()
	tierKey, plainKey := layer.key("/cold"), plain.key("/cold")
	stop()

	cache, stop = openTestStorageCache(t, dir, time.Hour)
	assert.True(t, cache.retains(tierKey), "before the exports have their layers, a tier's copy is kept")
	assert.False(t, cache.retains(plainKey), "a plain copy never is")
	cache.knowTiers()
	assert.False(t, cache.retains(tierKey), "no export has the tier any more")
	stop()

	cache, _ = openTestStorageCache(t, dir, time.Hour)
	_, _, err = cache.newTierLayer("/archive", "backend", upstream)
	require.NoError(t, err)
	cache.knowTiers()
	assert.True(t, cache.retains(tierKey), "the tier is back, and keeps its copies until the service can say")
}

// TestOnlineTierWarnsOnceOfFailingPins checks that when the archive service
// cannot say what is pinned, eviction's many questions make one warning, not
// one each.
func TestOnlineTierWarnsOnceOfFailingPins(t *testing.T) {
	hook := logrustest.NewLocal(log.StandardLogger())
	_, layer, tier := newTestTierLayer(t, newFakeUpstream(), time.Hour, "/archive")
	tier.setPinned(func(string) (bool, error) { return false, errors.New("database unavailable") })
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		assert.True(t, layer.cache.retains(layer.key(p)), "when in doubt, keep")
	}
	warnings := 0
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel {
			warnings++
		}
	}
	assert.Equal(t, 1, warnings)
}

// newOnlineTierRecallFixture runs an origin whose export /archive is
// origin-buffered over upstream, with the archive service behind it, its
// reads passing through the same response writers as in production.
func newOnlineTierRecallFixture(t *testing.T, upstream *fakeUpstream) *recallFixture {
	t.Helper()
	verifyNoLeaks(t)
	gin.SetMode(gin.TestMode)
	_, _, tier := newTestTierLayer(t, upstream, time.Hour, "/archive")
	layer := tier.layer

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
	export, err := newBufferedArchiveExport(ctx, egrp, server_utils.OriginExport{
		FederationPrefix: "/archive",
		Archive:          &server_utils.OriginExportArchive{MaxPinnedBytes: 1 << 20},
	}, tier)
	require.NoError(t, err)
	svc := origin_archive.NewService(db, []*origin_archive.Export{export}, origin_archive.ServiceOptions{
		EndpointURL: "https://origin.example" + origin_archive.APIPath,
		Authorizer:  stagerAuthorizer{db: db},
		Config:      origin_archive.Config{BatchWindow: time.Millisecond, PollInterval: time.Millisecond},
		KeepAlive:   20 * time.Millisecond,
	})
	tier.setPinned(svc.Pinned)
	t.Cleanup(svc.Stop)
	svc.Start(ctx)

	backend := newCachedBackend(newLocalBackend(upstream, ""), layer)
	handler := &webdav.Handler{FileSystem: backend.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	engine := gin.New()
	engine.Group("/archive", httpMetricsMiddleware(), withArchiveService(svc)).Any("/*path", exportRequestHandler(backend, handler, "/archive", "/archive"))
	f := &recallFixture{db: db, svc: svc, srv: httptest.NewUnstartedServer(engine)}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// TestOnlineTierRecallOnRead follows a read that asks for a recall through an
// origin-buffered export: the archive service copies the object into the
// tier, a later read is answered from the copy, and the copy is pinned until
// the read's request is released.
func TestOnlineTierRecallOnRead(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/cold", "cold data", `"v1"`)
	f := newOnlineTierRecallFixture(t, upstream)

	f.get(t, "cold", "stager", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
	f.get(t, "cold", "reader", ask).wantProblem(t, http.StatusForbidden, archive.ProblemRecallForbidden)
	reads, _ := upstream.ranged("/cold")
	require.Zero(t, reads, "nothing so far may copy the object")

	// The copy may finish before the origin answers, or the read is told
	// to come back.
	var res *recallResponse
	require.Eventually(t, func() bool {
		res = f.get(t, "cold", "stager", ask)
		return res.StatusCode != http.StatusConflict
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, http.StatusOK, res.StatusCode, res.body)
	assert.Equal(t, "cold data", res.body)
	assert.Equal(t, "online, nearline", res.Header.Get(archive.LocalityHeader))

	plain := f.get(t, "cold", "reader", nil)
	require.Equal(t, http.StatusOK, plain.StatusCode, "once copied, the object is online to every reader")
	assert.Equal(t, "cold data", plain.body)
	after, _ := upstream.ranged("/cold")
	assert.NotZero(t, after)
	require.Eventually(t, func() bool {
		made, released := f.requests(t)
		return made == 1 && released == 1
	}, 10*time.Second, 10*time.Millisecond, "the read's pin is released once its body is sent")
	pinned, err := f.svc.Pinned("/archive/cold")
	require.NoError(t, err)
	assert.False(t, pinned)
}

// countingChecksummer counts the digests asked of a backend.
type countingChecksummer struct{ asked int }

func (c *countingChecksummer) GetDigests(string, string) ([]string, error) {
	c.asked++
	return []string{"md5=AAAA"}, nil
}

// TestOnlineTierNeverDigestsTheSource checks that an archive's source is
// never asked for a digest, which it might compute by reading the object.
func TestOnlineTierNeverDigestsTheSource(t *testing.T) {
	upstream := newFakeUpstream()
	cache, layer, _ := newTestTierLayer(t, upstream, time.Hour, "/archive")
	plainLayer, err := cache.newLayer("/plain", "backend", upstream)
	require.NoError(t, err)
	inner := &countingChecksummer{}
	plain := &cachedChecksummer{inner: inner, layer: plainLayer}
	digests, err := plain.GetDigests("/obj", "md5")
	require.NoError(t, err)
	require.NotEmpty(t, digests, "a plain cache asks the backend")

	tiered := &cachedChecksummer{inner: inner, layer: layer}
	digests, err = tiered.GetDigests("/obj", "md5")
	require.NoError(t, err)
	assert.Empty(t, digests)
	assert.Equal(t, 1, inner.asked, "an online tier never asks its source")
}

// TestBufferedExportRefusals checks what InitializeHandlers refuses of
// origin-buffered exports, whatever the configuration check let through.
func TestBufferedExportRefusals(t *testing.T) {
	archiveExport := func(prefix string, maxPinned server_utils.ByteSize) server_utils.OriginExport {
		return server_utils.OriginExport{
			FederationPrefix: prefix,
			StoragePrefix:    prefix,
			Capabilities:     server_structs.Capabilities{PublicReads: true, Reads: true},
			Archive:          &server_utils.OriginExportArchive{MaxPinnedBytes: maxPinned},
		}
	}
	for _, tc := range []struct {
		name, cacheSize string
		noCache         bool
		exports         []server_utils.OriginExport
		want            string
	}{
		{name: "no storage cache", noCache: true, exports: []server_utils.OriginExport{archiveExport("/archive", 1<<20)},
			want: "needs the origin storage cache"},
		{name: "unsized storage cache", cacheSize: "0", exports: []server_utils.OriginExport{archiveExport("/archive", 1<<20)},
			want: "needs a size"},
		{name: "pins beyond the cache", cacheSize: "4MB", exports: []server_utils.OriginExport{
			archiveExport("/archive", 3<<20), archiveExport("/archive2", 3<<20)},
			want: "may pin"},
		{name: "pins beyond the low-water mark", cacheSize: "4MB", exports: []server_utils.OriginExport{
			archiveExport("/archive", 7<<19)},
			want: "may pin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server_utils.ResetTestState()
			ResetHandlers()
			t.Cleanup(func() {
				ResetHandlers()
				server_utils.ResetTestState()
			})
			require.NoError(t, param.Origin_StorageType.Set(string(server_structs.OriginStorageHTTPSv2)))
			require.NoError(t, param.Origin_HttpServiceUrl.Set("https://source.example"))
			if !tc.noCache {
				local_cache.InitIssuerKeyForTests(t)
				require.NoError(t, param.Origin_StorageCacheLocation.Set(t.TempDir()))
				require.NoError(t, param.Origin_StorageCacheSize.Set(tc.cacheSize))
				require.NoError(t, param.Origin_StorageCacheMaxConcurrentFetches.Set(4))
			}
			ctx, cancel := context.WithCancel(context.Background())
			egrp, _ := errgroup.WithContext(ctx)
			t.Cleanup(func() {
				cancel()
				_ = egrp.Wait()
			})
			_, err := InitializeHandlers(ctx, egrp, tc.exports)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
