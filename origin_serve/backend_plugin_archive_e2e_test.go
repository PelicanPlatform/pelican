//go:build !windows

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
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin/script_archive"
)

// The scripts of a fake tape for the script archive plugin: a directory the
// Archive script copies into, and the Recall script copies back from once
// the test opens the named pipe for the object, if it made one.
const (
	e2eArchiveScript = `#!/bin/sh
set -e
id=$(printf '%s' "$1" | tr / _)
cp "$2" "$TAPE/$id"
env | grep '^ARCHIVE_HINT_' | sort > "$TAPE/$id.hints" || true
echo "$id"
`
	e2eRecallScript = `#!/bin/sh
echo "$1" >> "$TAPE/recalls"
if [ -p "$GATES/$2" ]; then cat "$GATES/$2" > /dev/null; fi
cp "$TAPE/$2" "$3"
`
)

// TestPluginArchiveEndToEnd runs an origin whose export is served by the
// script archive plugin, in front of a fake tape: an object written through
// the origin is archived and evicted, a read of it is refused, staging it
// through the origin's Tape REST API recalls it, and once read and released
// it is evicted again.
func TestPluginArchiveEndToEnd(t *testing.T) {
	skipPluginTestsOnWindows(t)
	verifyNoLeaks(t)
	gin.SetMode(gin.TestMode)
	root := t.TempDir()
	tape := filepath.Join(root, "tape")
	gates := filepath.Join(root, "gates")
	require.NoError(t, os.MkdirAll(tape, 0o755))
	require.NoError(t, os.MkdirAll(gates, 0o755))
	script := func(name, body string) string {
		p := filepath.Join(root, name)
		body = strings.Replace(body, "#!/bin/sh\n", "#!/bin/sh\nTAPE='"+tape+"'\nGATES='"+gates+"'\n", 1)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o755))
		return p
	}

	// Everything archived is over the online tier's mark, so it is evicted
	// as soon as nothing holds it.
	plugin, err := script_archive.New(&script_archive.Config{
		OnlineDirectory: filepath.Join(root, "online"),
		OnlineHighWater: "1B",
		Scripts: script_archive.Scripts{
			Archive: script("archive", e2eArchiveScript),
			Recall:  script("recall", e2eRecallScript),
		},
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	egrp, _ := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})
	plugin.Start(ctx)
	// The export's root, as every storage backend needs it to exist.
	require.NoError(t, plugin.Mkdir(ctx, "/export", 0o755))
	socket := shortSocketPath(t)
	serveTestPlugin(t, socket, plugin)

	export := server_utils.OriginExport{
		FederationPrefix: "/archive",
		StoragePrefix:    "/export",
		Archive:          &server_utils.OriginExportArchive{Hints: map[string]string{"family": "raw"}},
	}
	pb := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: export.StoragePrefix})
	caps, err := pb.enableArchive(ctx, export.FederationPrefix, export.Archive)
	require.NoError(t, err)
	ae, err := newPluginArchiveExport(ctx, egrp, export, pb, caps)
	require.NoError(t, err)

	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "origin.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))
	svc := origin_archive.NewService(db, []*origin_archive.Export{ae}, origin_archive.ServiceOptions{
		EndpointURL: "https://origin.example" + origin_archive.APIPath,
		Authorizer:  stagerAuthorizer{db: db},
		Config:      origin_archive.Config{BatchWindow: time.Millisecond, PollInterval: time.Millisecond},
		KeepAlive:   20 * time.Millisecond,
	})
	t.Cleanup(svc.Stop)
	svc.Start(ctx)

	engine := gin.New()
	handler := &webdav.Handler{FileSystem: pb.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/archive"}
	handle := exportRequestHandler(pb, handler, "/archive", "/archive")
	group := engine.Group("/archive", httpMetricsMiddleware(), withArchiveService(svc))
	group.Any("/*path", handle)
	group.Handle("PROPFIND", "/*path", handle)
	svc.RegisterRoutes(engine)
	f := &recallFixture{db: db, svc: svc, srv: httptest.NewUnstartedServer(engine)}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)

	locality := func() string {
		rec := serveArchiveRequest(engine, http.MethodHead, "/archive/cold", nil, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Header().Get(archive.LocalityHeader)
	}

	// Written through the origin, with the export's hints, archived and
	// evicted.
	rec := serveArchiveRequest(engine, http.MethodPut, "/archive/cold", strings.NewReader("cold data"), nil)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Eventually(t, func() bool { return locality() == "nearline" }, 20*time.Second, 10*time.Millisecond)
	hints, err := os.ReadFile(filepath.Join(tape, "_export_cold.hints"))
	require.NoError(t, err)
	assert.Equal(t, "ARCHIVE_HINT_FAMILY=raw\n", string(hints))
	assert.Equal(t, "nearline", propfindLocality(t, engine, "/archive/cold"))

	// A read is refused.
	f.get(t, "cold", "reader", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)

	// Staged through the origin, the recall runs until the test lets it
	// finish.
	gate := filepath.Join(gates, "_export_cold")
	require.NoError(t, syscall.Mkfifo(gate, 0o600))
	tc := archive.NewTapeRESTClient(f.srv.Client(), f.srv.URL+origin_archive.APIPath, archive.StaticCredential("stager"),
		archive.TapeRESTOptions{PollInterval: 5 * time.Millisecond})
	stageCtx, stageCancel := context.WithTimeout(ctx, 30*time.Second)
	defer stageCancel()
	staged, err := tc.Stage(stageCtx, archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/archive/cold", DiskLifetime: "PT1H"}}})
	require.NoError(t, err)
	opened := make(chan error, 1)
	go func() {
		// Opening the pipe waits for the recall to read it.
		g, err := os.OpenFile(gate, os.O_WRONLY, 0)
		if err == nil {
			err = g.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		require.NoError(t, err)
	case <-stageCtx.Done():
		// Open the read end, so that the open above returns.
		if r, err := os.OpenFile(gate, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = <-opened // its error is moot: the test fails anyway
			_ = r.Close()
		}
		t.Fatal("the plugin never started recalling the object")
	}
	st, err := tc.Follow(stageCtx, staged.RequestID, nil)
	require.NoError(t, err)
	require.Len(t, st.Files, 1)
	require.Equal(t, archive.StateCompleted, st.Files[0].State, st.Files[0].Error)

	got := f.get(t, "cold", "reader", nil)
	require.Equal(t, http.StatusOK, got.StatusCode, got.body)
	assert.Equal(t, "cold data", got.body)
	assert.Equal(t, "online, nearline", got.Header.Get(archive.LocalityHeader))
	recalls, err := os.ReadFile(filepath.Join(tape, "recalls"))
	require.NoError(t, err)
	assert.Equal(t, "/export/cold\n", string(recalls), "one recall, of the object's path in the plugin")

	// Released at the origin, it is released at the plugin, which evicts it.
	require.NoError(t, tc.Release(stageCtx, staged.RequestID, []string{"/archive/cold"}))
	require.Eventually(t, func() bool { return locality() == "nearline" }, 20*time.Second, 10*time.Millisecond)
	f.get(t, "cold", "reader", nil).wantProblem(t, http.StatusConflict, archive.ProblemNearline)
}
