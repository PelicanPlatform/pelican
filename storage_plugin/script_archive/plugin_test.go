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

package script_archive

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// The scripts of a fake tape: a directory the Archive script copies into,
// under an ID made from the path, and the Recall script copies back from.
// A recall waits, if the test made one, on a named pipe for its archive ID
// until the test opens it, so that the test decides when it finishes.
const (
	archiveScript = `#!/bin/sh
set -e
id=$(printf '%s' "$1" | tr / _)
cp "$2" "$TAPE/$id"
env | grep '^ARCHIVE_HINT_' | sort > "$TAPE/$id.hints" || true
echo "$1" >> "$TAPE/archived"
echo "$id"
`
	recallScript = `#!/bin/sh
echo "$1" >> "$TAPE/recalls"
if [ -p "$GATES/$2" ]; then cat "$GATES/$2" > /dev/null; fi
if [ ! -f "$TAPE/$2" ]; then echo "tape $2 is unreadable" >&2; exit 3; fi
cp "$TAPE/$2" "$3"
`
	batchRecallScript = `#!/bin/sh
echo batch >> "$TAPE/recalls"
if [ -p "$GATES/batch" ]; then cat "$GATES/batch" > /dev/null; fi
while IFS= read -r line; do
  path=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
  id=$(printf '%s' "$line" | sed -n 's/.*"archiveId":"\([^"]*\)".*/\1/p')
  out=$(printf '%s' "$line" | sed -n 's/.*"onlineFile":"\([^"]*\)".*/\1/p')
  if [ -f "$TAPE/$id" ]; then
    cp "$TAPE/$id" "$out"
    printf '{"path":"%s"}\n' "$path"
  else
    printf '{"path":"%s","error":"tape %s is unreadable"}\n' "$path" "$id"
  fi
done
`
	removeScript = `#!/bin/sh
rm -f "$TAPE/$2"
echo "$1" >> "$TAPE/removed"
`
)

// fakeTape is a script archive plugin over a fake tape, served as a storage
// plugin over HTTP.
type fakeTape struct {
	t       *testing.T
	root    string
	tape    string
	gates   string
	cfg     *Config
	plugin  *Plugin
	srv     *httptest.Server
	cancel  context.CancelFunc
	clockMu sync.Mutex
	clock   time.Time
}

// writeScript writes a script with the fake tape's directories in it.
func writeScript(t *testing.T, dir, name, body, tape, gates string) string {
	t.Helper()
	body = strings.Replace(body, "#!/bin/sh\n", "#!/bin/sh\nTAPE='"+tape+"'\nGATES='"+gates+"'\n", 1)
	file := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(file, []byte(body), 0o755))
	return file
}

func newFakeTape(t *testing.T, mode RecallMode, highWater string) *fakeTape {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tape's scripts are shell scripts")
	}
	root := t.TempDir()
	ft := &fakeTape{t: t, root: root, tape: filepath.Join(root, "tape"), gates: filepath.Join(root, "gates")}
	require.NoError(t, os.Mkdir(ft.tape, 0o755))
	require.NoError(t, os.Mkdir(ft.gates, 0o755))
	scripts := filepath.Join(root, "scripts")
	require.NoError(t, os.Mkdir(scripts, 0o755))
	recall := recallScript
	if mode == RecallBatch {
		recall = batchRecallScript
	}
	ft.cfg = &Config{
		OnlineDirectory: filepath.Join(root, "online"),
		OnlineHighWater: highWater,
		Scripts: Scripts{
			Archive: writeScript(t, scripts, "archive.sh", archiveScript, ft.tape, ft.gates),
			Recall:  writeScript(t, scripts, "recall.sh", recall, ft.tape, ft.gates),
			Remove:  writeScript(t, scripts, "remove.sh", removeScript, ft.tape, ft.gates),
		},
		RecallMode:    mode,
		MaxConcurrent: 2,
	}
	ft.clock = time.Unix(1_800_000_000, 0)
	ft.start()
	return ft
}

// start opens the plugin, as a fresh process would, and serves it.
func (ft *fakeTape) start() {
	t := ft.t
	p, err := New(ft.cfg)
	require.NoError(t, err)
	p.now = ft.now
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)
	ft.plugin, ft.cancel = p, cancel
	ft.srv = httptest.NewServer(storage_plugin.NewHandler(p))
	t.Cleanup(ft.stop)
}

func (ft *fakeTape) stop() {
	if ft.srv != nil {
		ft.srv.Close()
		ft.cancel()
		ft.plugin.Stop()
		ft.srv = nil
	}
}

// now is the plugin's clock, which moves a second at each look, so that
// objects used one after the other are ordered.
func (ft *fakeTape) now() time.Time {
	ft.clockMu.Lock()
	defer ft.clockMu.Unlock()
	ft.clock = ft.clock.Add(time.Second)
	return ft.clock
}

func (ft *fakeTape) do(method, target string, body any, header http.Header) *http.Response {
	t := ft.t
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		encoded, err := json.Marshal(b)
		require.NoError(t, err)
		r = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, ft.srv.URL+target, r)
	require.NoError(t, err)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := ft.srv.Client().Do(req)
	require.NoError(t, err)
	return resp
}

func (ft *fakeTape) put(name, content string, header http.Header) {
	ft.t.Helper()
	resp := ft.do(http.MethodPut, name, content, header)
	resp.Body.Close()
	require.Equal(ft.t, http.StatusCreated, resp.StatusCode)
}

func (ft *fakeTape) get(name string) (int, string) {
	ft.t.Helper()
	resp := ft.do(http.MethodGet, name, nil, nil)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(ft.t, err)
	return resp.StatusCode, string(body)
}

func (ft *fakeTape) locality(name string) string {
	ft.t.Helper()
	resp := ft.do(http.MethodHead, name, nil, nil)
	resp.Body.Close()
	require.Equal(ft.t, http.StatusOK, resp.StatusCode)
	return resp.Header.Get(archive.LocalityHeader)
}

func (ft *fakeTape) waitLocality(name, want string) {
	ft.t.Helper()
	require.Eventually(ft.t, func() bool { return ft.locality(name) == want }, 20*time.Second, 10*time.Millisecond,
		"%s never became %q (it is %q)", name, want, ft.locality(name))
}

func (ft *fakeTape) stage(paths ...string) string {
	ft.t.Helper()
	var files []archive.StageRequestFile
	for _, p := range paths {
		files = append(files, archive.StageRequestFile{Path: p, DiskLifetime: "PT1H",
			TargetedMetadata: map[string]json.RawMessage{storage_plugin.TapeRESTSitename: json.RawMessage(`{"family":"recall-family"}`)}})
	}
	resp := ft.do(http.MethodPost, storage_plugin.TapeRESTPath+"/stage", archive.StageRequest{Files: files}, nil)
	defer resp.Body.Close()
	require.Equal(ft.t, http.StatusCreated, resp.StatusCode)
	var sr archive.StageResponse
	require.NoError(ft.t, json.NewDecoder(resp.Body).Decode(&sr))
	return sr.RequestID
}

func (ft *fakeTape) status(id string) archive.StageStatus {
	ft.t.Helper()
	resp := ft.do(http.MethodGet, storage_plugin.TapeRESTPath+"/stage/"+id, nil, nil)
	defer resp.Body.Close()
	require.Equal(ft.t, http.StatusOK, resp.StatusCode)
	var st archive.StageStatus
	require.NoError(ft.t, json.NewDecoder(resp.Body).Decode(&st))
	return st
}

func (ft *fakeTape) waitState(id, path string, want archive.FileState) archive.StageFileStatus {
	ft.t.Helper()
	var got archive.StageFileStatus
	require.Eventually(ft.t, func() bool {
		for _, f := range ft.status(id).Files {
			if f.Path == path {
				got = f
				return f.State == want
			}
		}
		return false
	}, 20*time.Second, 10*time.Millisecond, "%s never became %s", path, want)
	return got
}

func (ft *fakeTape) endFiles(op, id string, paths ...string) {
	ft.t.Helper()
	resp := ft.do(http.MethodPost, storage_plugin.TapeRESTPath+op+id, archive.PathsRequest{Paths: paths}, nil)
	resp.Body.Close()
	require.Equal(ft.t, http.StatusOK, resp.StatusCode)
}

// gate makes the recall of archiveID wait until the test opens it.
func (ft *fakeTape) gate(archiveID string) string {
	ft.t.Helper()
	fifo := filepath.Join(ft.gates, archiveID)
	require.NoError(ft.t, mkfifo(fifo))
	return fifo
}

// open lets a gated recall go on, once it has started; opening a pipe for
// writing waits for its reader.
func (ft *fakeTape) open(fifo string) {
	ft.t.Helper()
	opened := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err == nil {
			err = f.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		require.NoError(ft.t, err)
	case <-time.After(20 * time.Second):
		ft.t.Fatalf("the recall waiting on %s never started", fifo)
	}
}

func (ft *fakeTape) lines(file string) []string {
	raw, err := os.ReadFile(filepath.Join(ft.tape, file))
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(ft.t, err)
	return strings.Fields(string(raw))
}

func TestConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the scripts are shell scripts")
	}
	dir := t.TempDir()
	archiveSh := writeScript(t, dir, "a", "#!/bin/sh\n", "", "")
	recallSh := writeScript(t, dir, "r", "#!/bin/sh\n", "", "")
	notExecutable := filepath.Join(dir, "n")
	require.NoError(t, os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o644))
	file := filepath.Join(dir, "c.yaml")
	require.NoError(t, os.WriteFile(file, []byte(`
OnlineDirectory: /srv/online
OnlineHighWater: 90%
Scripts:
  Archive: `+archiveSh+`
  Recall: `+recallSh+`
RecallMode: batch
MaxConcurrent: 3
`), 0o644))
	cfg, err := LoadConfig(file)
	require.NoError(t, err)
	s, err := cfg.check()
	if !statfsSupported {
		require.Error(t, err)
		return
	}
	require.NoError(t, err)
	assert.Equal(t, RecallBatch, s.mode)
	assert.Equal(t, 3, s.max)
	assert.InDelta(t, 0.90, s.high.fraction, 1e-9)
	assert.InDelta(t, 0.85, s.low.fraction, 1e-9)

	require.NoError(t, os.WriteFile(file, []byte("OnlineDirectory: /x\nOnlineHighWatr: 90%\n"), 0o644))
	_, err = LoadConfig(file)
	assert.ErrorContains(t, err, "OnlineHighWatr", "a misspelt key is refused")

	good := Config{OnlineDirectory: "/srv", Scripts: Scripts{Archive: archiveSh, Recall: recallSh}}
	s, err = good.check()
	require.NoError(t, err)
	assert.Equal(t, RecallPerFile, s.mode)
	assert.Equal(t, 4, s.max)
	assert.False(t, s.high.set())

	sized := good
	sized.OnlineHighWater = "100KB"
	s, err = sized.check()
	require.NoError(t, err)
	assert.EqualValues(t, 100<<10, s.high.bytes)
	assert.EqualValues(t, 95<<10, s.low.bytes)

	for name, mutate := range map[string]func(*Config){
		"relative directory": func(c *Config) { c.OnlineDirectory = "srv" },
		"no recall script":   func(c *Config) { c.Scripts.Recall = "" },
		"bad mode":           func(c *Config) { c.RecallMode = "sometimes" },
		"negative max":       func(c *Config) { c.MaxConcurrent = -1 },
		"bad water":          func(c *Config) { c.OnlineHighWater = "lots" },
		"over 100%":          func(c *Config) { c.OnlineHighWater = "120%" },
		"low without high":   func(c *Config) { c.OnlineLowWater = "1GB" },
		"mixed marks":        func(c *Config) { c.OnlineHighWater, c.OnlineLowWater = "2GB", "50%" },
		"low above high":     func(c *Config) { c.OnlineHighWater, c.OnlineLowWater = "1GB", "2GB" },
		// A script the plugin cannot run is refused at startup, not
		// once per object.
		"relative script":       func(c *Config) { c.Scripts.Archive = "a" },
		"missing script":        func(c *Config) { c.Scripts.Recall = filepath.Join(dir, "missing") },
		"non-executable script": func(c *Config) { c.Scripts.Archive = notExecutable },
		"directory as script":   func(c *Config) { c.Scripts.Archive = dir },
		"missing remove script": func(c *Config) { c.Scripts.Remove = filepath.Join(dir, "missing") },
	} {
		c := good
		mutate(&c)
		_, err := c.check()
		assert.Error(t, err, name)
	}
}

func TestHintEnv(t *testing.T) {
	env, err := hintEnv(map[string]string{"family": "raw", "pelican.restoreTier": "Bulk", "t0-export": "yes"})
	require.NoError(t, err)
	assert.Equal(t, []string{"ARCHIVE_HINT_FAMILY=raw", "ARCHIVE_HINT_PELICAN_RESTORETIER=Bulk", "ARCHIVE_HINT_T0_EXPORT=yes"}, env)

	// Hints that would become the same variable are refused, rather than
	// one of them winning silently.
	_, err = hintEnv(map[string]string{"a.b": "1", "a_b": "2", "A-B": "3"})
	assert.ErrorContains(t, err, "ARCHIVE_HINT_A_B")
}

// The scripts get the plugin's environment, but not the variables of the
// storage plugin protocol, nor hint variables that hints did not set.
func TestScriptEnviron(t *testing.T) {
	t.Setenv(storage_plugin.ListenFDEnv, "3")
	t.Setenv("STORAGE_PLUGIN_OTHER", "x")
	t.Setenv(HintEnvPrefix+"FAMILY", "forged")
	t.Setenv("SCRIPT_ARCHIVE_TEST_KEPT", "kept")
	env := scriptEnviron()
	assert.Contains(t, env, "SCRIPT_ARCHIVE_TEST_KEPT=kept")
	for _, kv := range env {
		assert.False(t, strings.HasPrefix(kv, "STORAGE_PLUGIN_"), kv)
		assert.False(t, strings.HasPrefix(kv, HintEnvPrefix), kv)
	}
}

func TestScriptArchiveWriteArchiveEvictRecall(t *testing.T) {
	// Each object is 8 bytes; above 20 bytes online, the least recently
	// used archived objects that nothing pins are evicted.
	ft := newFakeTape(t, RecallPerFile, "20B")

	require.NoError(t, ft.plugin.Mkdir(context.Background(), "/run", 0o755))
	ft.put("/run/a", "aaaaaaaa", http.Header{archive.HintsHeader: {`family="raw-o4", t0-export=?1`}})
	ft.waitLocality("/run/a", "online, nearline")
	hints, err := os.ReadFile(filepath.Join(ft.tape, "_run_a.hints"))
	require.NoError(t, err)
	assert.Equal(t, "ARCHIVE_HINT_FAMILY=raw-o4\nARCHIVE_HINT_T0_EXPORT=true\n", string(hints))

	ft.put("/run/b", "bbbbbbbb", nil)
	ft.waitLocality("/run/b", "online, nearline")
	assert.Equal(t, "online, nearline", ft.locality("/run/a"), "16 bytes is under the high water mark")

	// Reading b makes a the least recently used.
	code, body := ft.get("/run/b")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "bbbbbbbb", body)

	ft.put("/run/c", "cccccccc", nil)
	ft.waitLocality("/run/a", "nearline")
	ft.waitLocality("/run/c", "online, nearline")
	assert.Equal(t, "online, nearline", ft.locality("/run/b"))

	// A nearline object lists, and stats, but cannot be read.
	code, _ = ft.get("/run/a")
	assert.Equal(t, http.StatusConflict, code)
	resp := ft.do("PROPFIND", "/run/", `<?xml version="1.0"?><propfind xmlns="DAV:"><allprop/></propfind>`, http.Header{"Depth": {"1"}})
	listing, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusMultiStatus, resp.StatusCode)
	assert.Contains(t, string(listing), "<D:getcontentlength>8</D:getcontentlength>")
	assert.Contains(t, string(listing), ">nearline<")

	// Staging a recalls it, and the pin keeps it online even though that
	// puts the tier over its mark; b, unpinned and least recently used,
	// makes way.
	gate := ft.gate("_run_a")
	id := ft.stage("/run/a", "/run/c")
	ft.waitState(id, "/run/c", archive.StateCompleted)
	assert.Equal(t, archive.StateStarted, ft.waitState(id, "/run/a", archive.StateStarted).State)
	ft.open(gate)
	ft.waitState(id, "/run/a", archive.StateCompleted)
	code, body = ft.get("/run/a")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "aaaaaaaa", body)
	ft.waitLocality("/run/b", "nearline")
	assert.Equal(t, "online, nearline", ft.locality("/run/a"))
	assert.Equal(t, "online, nearline", ft.locality("/run/c"))
	assert.Equal(t, []string{"/run/a"}, ft.lines("recalls"))

	// Released, they may go.
	ft.endFiles("/release/", id, "/run/a", "/run/c")
	require.Eventually(t, func() bool {
		online := 0
		for _, n := range []string{"/run/a", "/run/b", "/run/c"} {
			if strings.HasPrefix(ft.locality(n), "online") {
				online++
			}
		}
		return online <= 2
	}, 20*time.Second, 10*time.Millisecond)

	// A restarted plugin remembers what is archived and what is online.
	before := map[string]string{}
	for _, n := range []string{"/run/a", "/run/b", "/run/c"} {
		before[n] = ft.locality(n)
	}
	ft.stop()
	ft.start()
	for n, loc := range before {
		assert.Equal(t, loc, ft.locality(n), n)
	}
}

func TestScriptArchiveRecallFailureAndCancel(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "1B")
	ft.put("/x", "xxxx", nil)
	ft.put("/y", "yyyy", nil)
	ft.waitLocality("/x", "nearline")
	ft.waitLocality("/y", "nearline")

	// The tape copy of x is gone: the recall fails with the script's
	// complaint.
	require.NoError(t, os.Remove(filepath.Join(ft.tape, "_x")))
	id := ft.stage("/x")
	f := ft.waitState(id, "/x", archive.StateFailed)
	assert.Equal(t, "tape _x is unreadable", f.Error)
	assert.Equal(t, "nearline", ft.locality("/x"))

	// Cancelling a recall in progress stops its script.
	gate := ft.gate("_y")
	id = ft.stage("/y")
	ft.waitState(id, "/y", archive.StateStarted)
	require.Eventually(t, func() bool { return len(ft.lines("recalls")) == 2 }, 20*time.Second, 10*time.Millisecond)
	ft.endFiles("/stage/", id+"/cancel", "/y")
	ft.waitState(id, "/y", archive.StateCancelled)
	require.Eventually(t, func() bool {
		ft.plugin.mu.Lock()
		defer ft.plugin.mu.Unlock()
		return ft.plugin.entries["/y"].recalling == nil
	}, 20*time.Second, 10*time.Millisecond, "the recall never stopped")
	assert.Equal(t, "nearline", ft.locality("/y"))
	require.NoError(t, os.Remove(gate))

	// A later stage recalls it.
	id = ft.stage("/y")
	ft.waitState(id, "/y", archive.StateCompleted)
	code, body := ft.get("/y")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "yyyy", body)
}

func TestScriptArchiveBatchRecall(t *testing.T) {
	ft := newFakeTape(t, RecallBatch, "1B")
	for _, n := range []string{"/p", "/q", "/r"} {
		ft.put(n, "data of "+n, nil)
	}
	for _, n := range []string{"/p", "/q", "/r"} {
		ft.waitLocality(n, "nearline")
	}
	require.NoError(t, os.Remove(filepath.Join(ft.tape, "_r")))

	id := ft.stage("/p", "/q", "/r")
	ft.waitState(id, "/p", archive.StateCompleted)
	ft.waitState(id, "/q", archive.StateCompleted)
	assert.Equal(t, "tape _r is unreadable", ft.waitState(id, "/r", archive.StateFailed).Error)
	assert.Equal(t, []string{"batch"}, ft.lines("recalls"), "one process for the batch")
	code, body := ft.get("/q")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "data of /q", body)
}

func TestScriptArchiveOverwriteRenameRemove(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "")
	ft.put("/obj", "first", nil)
	ft.waitLocality("/obj", "online, nearline")

	// A new version is archived afresh, and the old archive copy removed.
	ft.put("/obj", "second version", nil)
	require.Eventually(t, func() bool { return len(ft.lines("removed")) == 1 }, 20*time.Second, 10*time.Millisecond)
	ft.waitLocality("/obj", "online, nearline")
	assert.Equal(t, []string{"/obj", "/obj"}, ft.lines("archived"))

	// An empty object has nothing to archive.
	ft.put("/empty", "", nil)
	assert.Equal(t, "empty", ft.locality("/empty"))

	// A renamed object keeps its archive copy.
	resp := ft.do("MOVE", "/obj", nil, http.Header{"Destination": {ft.srv.URL + "/moved"}})
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "online, nearline", ft.locality("/moved"))
	code, body := ft.get("/moved")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "second version", body)

	resp = ft.do(http.MethodDelete, "/moved", nil, nil)
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.Eventually(t, func() bool { return len(ft.lines("removed")) == 2 }, 20*time.Second, 10*time.Millisecond)
	assert.Equal(t, "/moved", ft.lines("removed")[1])
	code, _ = ft.get("/moved")
	assert.Equal(t, http.StatusNotFound, code)
}
