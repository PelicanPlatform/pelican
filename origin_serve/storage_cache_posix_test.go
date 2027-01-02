//go:build !windows

/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// newPosixTestFS returns the file system a posixv2 export has over dir, as
// the storage cache reads it.
func newPosixTestFS(t *testing.T, dir string) posixVersionReads {
	t.Helper()
	root, err := server_utils.NewOsRootFs(dir)
	require.NoError(t, err)
	return posixVersionReads{newAferoFileSystem(newAutoCreateDirFs(root), "", nil)}
}

// replaceFile gives name new content the way an upload does, by renaming a
// new file over it.
func replaceFile(t *testing.T, dir, name, content string) {
	t.Helper()
	tmp := filepath.Join(dir, ".tmp-"+name)
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0644))
	require.NoError(t, os.Rename(tmp, filepath.Join(dir, name)))
}

func posixETag(t *testing.T, fs posixVersionReads, name string) string {
	t.Helper()
	info, err := fs.Stat(t.Context(), name)
	require.NoError(t, err)
	etag, ok := sourceETag(info)
	require.True(t, ok, "a posixv2 file has a strong entity tag")
	return etag
}

// rewritingWriter rewrites the file at path in place when it is first
// written to, as another process might while the file is read.  It is no
// io.ReaderFrom, so that a copy into it goes through Write.
type rewritingWriter struct {
	buf  bytes.Buffer
	path string
	done bool
}

func (w *rewritingWriter) Write(p []byte) (int, error) {
	if !w.done {
		w.done = true
		f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return 0, err
		}
		_, err = f.WriteString(" and more")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return 0, err
		}
	}
	return w.buf.Write(p)
}

func TestPosixVersionReads(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte("0123456789"), 0644))
	fs := newPosixTestFS(t, dir)
	etag := posixETag(t, fs, "/obj")

	var buf bytes.Buffer
	require.NoError(t, fs.ReadVersionRange(t.Context(), "/obj", &buf, 2, 5, etag))
	assert.Equal(t, "2345", buf.String())

	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/obj", &bytes.Buffer{}, 0, 1, `"other"`),
		local_cache.ErrSourceVersionChanged, "another version")
	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/missing", &bytes.Buffer{}, 0, 1, etag),
		local_cache.ErrSourceVersionChanged, "no file")

	replaceFile(t, dir, "obj", "abcdefghij")
	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/obj", &bytes.Buffer{}, 0, 1, etag),
		local_cache.ErrSourceVersionChanged, "a file replaced since the version was named")
	buf.Reset()
	require.NoError(t, fs.ReadVersionRange(t.Context(), "/obj", &buf, 0, 2, posixETag(t, fs, "/obj")))
	assert.Equal(t, "abc", buf.String())

	rewriting := &rewritingWriter{path: filepath.Join(dir, "obj")}
	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/obj", rewriting, 0, 9, posixETag(t, fs, "/obj")),
		local_cache.ErrSourceVersionChanged, "a file rewritten in place while it is read")
}

// The storage cache layers over a posixv2 export, serving its copy without
// the file once it is cached, and seeing a file replaced at the source once
// the copy is stale.
func TestStorageCacheOverPosixv2(t *testing.T) {
	dir := t.TempDir()
	content := multiBlockContent(100_000)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte(content), 0644))
	_, layer := newTestCacheLayer(t, newPosixTestFS(t, dir), time.Hour)

	require.Equal(t, content, readAllViaLayer(t, layer, "/obj"))
	assert.True(t, isCached(t, layer, "/obj"))
	require.NoError(t, os.Remove(filepath.Join(dir, "obj")))
	assert.Equal(t, content, readAllViaLayer(t, layer, "/obj"), "a fresh copy is served without the file")

	stale := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(stale, "obj"), []byte("version one"), 0644))
	_, revalidating := newTestCacheLayer(t, newPosixTestFS(t, stale), 0)
	require.Equal(t, "version one", readAllViaLayer(t, revalidating, "/obj"))
	replaceFile(t, stale, "obj", "version two")
	assert.Equal(t, "version two", readAllViaLayer(t, revalidating, "/obj"))
}

// initPosixv2Origin runs InitializeHandlers for posixv2 exports with the
// storage cache configured as multiuser says.
func initPosixv2Origin(t *testing.T, multiuser bool, exports []server_utils.OriginExport) error {
	t.Helper()
	server_utils.ResetTestState()
	ResetHandlers()
	t.Cleanup(func() {
		ResetHandlers()
		server_utils.ResetTestState()
	})
	local_cache.InitIssuerKeyForTests(t)
	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "origin.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))
	prevDB := database.ServerDatabase
	database.ServerDatabase = db
	t.Cleanup(func() { database.ServerDatabase = prevDB })
	require.NoError(t, param.Origin_StorageType.Set(string(server_structs.OriginStoragePosixv2)))
	require.NoError(t, param.Origin_StorageCacheLocation.Set(t.TempDir()))
	require.NoError(t, param.Origin_StorageCacheSize.Set("64MB"))
	require.NoError(t, param.Origin_StorageCacheMaxConcurrentFetches.Set(4))
	require.NoError(t, param.Origin_Multiuser.Set(multiuser))
	ctx, cancel := context.WithCancel(context.Background())
	egrp, _ := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})
	svc, err := InitializeHandlers(ctx, egrp, exports)
	if svc != nil {
		t.Cleanup(svc.Stop)
	}
	return err
}

func TestPosixv2OriginUsesTheStorageCache(t *testing.T) {
	plain := server_utils.OriginExport{
		FederationPrefix: "/plain",
		StoragePrefix:    t.TempDir(),
		Capabilities:     server_structs.Capabilities{PublicReads: true, Reads: true},
	}
	archive := server_utils.OriginExport{
		FederationPrefix: "/archive",
		StoragePrefix:    t.TempDir(),
		Capabilities:     server_structs.Capabilities{PublicReads: true, Reads: true},
		Archive:          &server_utils.OriginExportArchive{MaxPinnedBytes: 1 << 20},
	}
	require.NoError(t, initPosixv2Origin(t, false, []server_utils.OriginExport{plain, archive}))
	for _, prefix := range []string{"/plain", "/archive"} {
		cached, ok := BackendForPrefix(prefix).(*cachedBackend)
		require.True(t, ok, "%s is served through the storage cache", prefix)
		_, isTier := cached.layer.cache.tiers[cached.layer.scope]
		assert.Equal(t, prefix == "/archive", isTier, "only the archive export's layer is an online tier")
	}

	err := initPosixv2Origin(t, true, []server_utils.OriginExport{plain})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Origin.Multiuser", "a shared cache would serve one user's copy to another")
}
