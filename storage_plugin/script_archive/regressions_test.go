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
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
)

// failingBody yields some bytes, then fails, as a client's upload does when
// its connection drops.
type failingBody struct {
	data []byte
	done bool
}

func (b *failingBody) Read(p []byte) (int, error) {
	if !b.done {
		b.done = true
		return copy(p, b.data), nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (ft *fakeTape) etag(name string) string {
	ft.t.Helper()
	resp := ft.do(http.MethodHead, name, nil, nil)
	resp.Body.Close()
	require.Equal(ft.t, http.StatusOK, resp.StatusCode)
	return resp.Header.Get("ETag")
}

// serve sends a request straight to the plugin's handler, with a body the
// test controls.
func (ft *fakeTape) serve(req *http.Request) int {
	rec := httptest.NewRecorder()
	ft.srv.Config.Handler.ServeHTTP(rec, req)
	return rec.Code
}

// An upload that does not arrive whole leaves the object as it was: its
// data, its version and its archive copy.
func TestScriptArchiveAbortedUploadKeepsObject(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "")
	ft.put("/obj", "the original, complete object", nil)
	ft.waitLocality("/obj", "online, nearline")
	etag := ft.etag("/obj")

	failed := httptest.NewRequest(http.MethodPut, "/obj", &failingBody{data: []byte("PART")})
	short := httptest.NewRequest(http.MethodPut, "/obj", strings.NewReader("PART"))
	short.ContentLength = 100
	for name, req := range map[string]*http.Request{"failed": failed, "short": short} {
		assert.NotEqual(t, http.StatusCreated, ft.serve(req), name)
		code, body := ft.get("/obj")
		assert.Equal(t, http.StatusOK, code, name)
		assert.Equal(t, "the original, complete object", body, name)
		assert.Equal(t, etag, ft.etag("/obj"), name)
		assert.Equal(t, "online, nearline", ft.locality("/obj"), name)
	}
	assert.Equal(t, []string{"/obj"}, ft.lines("archived"), "nothing new was archived")

	// The plugin's temporary files are cleaned up.
	left, err := os.ReadDir(ft.plugin.tmpDir)
	require.NoError(t, err)
	assert.Empty(t, left)
}

// A write whose record cannot be saved leaves the old version whole: the
// record and the data it describes change together or not at all.
func TestScriptArchiveFailedCommitKeepsObject(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "")
	if os.Geteuid() == 0 {
		t.Skip("root ignores the permissions this test relies on")
	}
	ft.put("/obj", "first version", nil)
	ft.waitLocality("/obj", "online, nearline")
	etag := ft.etag("/obj")

	require.NoError(t, os.Chmod(ft.plugin.recordDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(ft.plugin.recordDir, 0o750) })
	resp := ft.do(http.MethodPut, "/obj", "second version", nil)
	resp.Body.Close()
	assert.NotEqual(t, http.StatusCreated, resp.StatusCode)
	require.NoError(t, os.Chmod(ft.plugin.recordDir, 0o750))

	code, body := ft.get("/obj")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "first version", body)
	assert.Equal(t, etag, ft.etag("/obj"))

	// After a crash, data no record names is removed, and what a record
	// names is kept.
	stray := ft.plugin.dataPath("/obj", "0123456789abcdef01234567")
	require.NoError(t, os.WriteFile(stray, []byte("second version"), 0o600))
	ft.stop()
	ft.start()
	_, err := os.Stat(stray)
	assert.ErrorIs(t, err, os.ErrNotExist)
	code, body = ft.get("/obj")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "first version", body)
	assert.Equal(t, "online, nearline", ft.locality("/obj"))
}

// Names cannot reach outside the online directory, on any system.
func TestResolveName(t *testing.T) {
	for _, windows := range []bool{false, true} {
		for in, want := range map[string]string{
			"/a/b":          "/a/b",
			"a/b":           "/a/b",
			"/../../etc/pw": "/etc/pw",
			"/a/../../b":    "/b",
			"//a//./b/":     "/a/b",
			"":              "/",
		} {
			got, err := resolveName(in, windows)
			require.NoError(t, err, in)
			assert.Equal(t, want, got, in)
		}
		_, err := resolveName("/a\x00b", windows)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
	// A backslash is a separator on Windows, and a colon names a drive or
	// a stream there; elsewhere both are ordinary characters.
	for _, name := range []string{`/..\..\evil`, `/a\b`, `/C:/x`, `/file:stream`} {
		_, err := resolveName(name, true)
		assert.ErrorIs(t, err, os.ErrNotExist, name)
		got, err := resolveName(name, false)
		require.NoError(t, err, name)
		assert.Equal(t, name, got)
	}
}

// Hints that the scripts could not tell apart are refused with the write.
func TestScriptArchiveCollidingHintsRefused(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "")
	resp := ft.do(http.MethodPut, "/obj", "data", http.Header{archive.HintsHeader: {`a.b="1", a_b="2"`}})
	resp.Body.Close()
	assert.NotEqual(t, http.StatusCreated, resp.StatusCode)
	code, _ := ft.get("/obj")
	assert.Equal(t, http.StatusNotFound, code)
}

// newScriptPlugin is a plugin, not started, whose Recall script is body.
func newScriptPlugin(t *testing.T, mode RecallMode, archive, recall string) *Plugin {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the scripts are shell scripts")
	}
	dir := t.TempDir()
	cfg := &Config{
		OnlineDirectory: filepath.Join(dir, "online"),
		Scripts: Scripts{
			Archive: writeScript(t, dir, "archive.sh", archive, "", ""),
			Recall:  writeScript(t, dir, "recall.sh", recall, "", ""),
		},
		RecallMode: mode,
	}
	p, err := New(cfg)
	require.NoError(t, err)
	return p
}

// A batch Recall script's output is read however long its lines: a line
// too long to keep fails the object it names, and the batch goes on.
func TestScriptArchiveBatchOversizedLine(t *testing.T) {
	p := newScriptPlugin(t, RecallBatch, "#!/bin/sh\necho id\n", `#!/bin/sh
cat > /dev/null
printf '{"path":"/x","error":"'
head -c 3000000 /dev/zero | tr '\0' a
echo '"}'
head -c 3000000 /dev/zero | tr '\0' b
echo
echo '{"path":"/y"}'
`)
	var jobs []*recallJob
	for _, name := range []string{"/x", "/y", "/z"} {
		jobs = append(jobs, &recallJob{name: name, archiveID: "A", onlineFile: filepath.Join(p.tmpDir, name[1:])})
	}
	results := map[string]error{}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		p.recallBatch(context.Background(), jobs, func(job *recallJob, err error) { results[job.name] = err })
	}()
	select {
	case <-finished:
	case <-time.After(time.Minute):
		t.Fatal("the batch never finished: its script was left blocked writing")
	}
	require.Len(t, results, 3)
	assert.ErrorContains(t, results["/x"], "longer than")
	assert.NoError(t, results["/y"])
	assert.ErrorContains(t, results["/z"], "did not report")
	assert.Len(t, p.recallSem, 0, "the batch gave back its slot")
}

func TestReadLine(t *testing.T) {
	r := strings.NewReader("short\n" + strings.Repeat("x", 300) + "\nlast")
	br := bufio.NewReaderSize(r, 16)
	line, cut, err := readLine(br, 100)
	assert.Equal(t, "short\n", string(line))
	assert.False(t, cut)
	require.NoError(t, err)
	line, cut, err = readLine(br, 100)
	assert.Len(t, line, 100)
	assert.True(t, cut)
	require.NoError(t, err)
	line, cut, err = readLine(br, 100)
	assert.Equal(t, "last", string(line))
	assert.False(t, cut)
	assert.ErrorIs(t, err, io.EOF)

	assert.Equal(t, "/x", leadingPath([]byte(`{"path":"/x","error":"aaa`)))
	assert.Equal(t, "/x", leadingPath([]byte(`{"error":"short","path":"/x","more":"aaa`)))
	assert.Equal(t, "", leadingPath([]byte(`{"error":"aaaa`)))
}

// Only the start of the Archive script's output is kept; its first line is
// the archive ID.
func TestScriptArchiveArchiveOutputBounded(t *testing.T) {
	p := newScriptPlugin(t, RecallPerFile, "#!/bin/sh\necho the-id\nhead -c 5000000 /dev/zero\n", "#!/bin/sh\n")
	p.Start(context.Background())
	t.Cleanup(p.Stop)
	id, err := p.runArchive(context.Background(), "/x", "e", nil)
	require.NoError(t, err)
	assert.Equal(t, "the-id", id)

	var h headBuffer
	n, err := h.Write(make([]byte, 3*maxArchiveOutput))
	require.NoError(t, err)
	assert.Equal(t, 3*maxArchiveOutput, n)
	assert.Len(t, h.buf, maxArchiveOutput)
}

// Staging an object again while a cancelled recall of it still runs waits
// for that recall, rather than running a second one.
func TestScriptArchiveRestageWaitsForRunningRecall(t *testing.T) {
	ft := newFakeTape(t, RecallBatch, "1B")
	ft.put("/a", "aaaa", nil)
	ft.put("/b", "bbbb", nil)
	ft.waitLocality("/a", "nearline")
	ft.waitLocality("/b", "nearline")

	gate := filepath.Join(ft.gates, "batch")
	require.NoError(t, mkfifo(gate))
	id := ft.stage("/a", "/b")
	ft.waitState(id, "/a", archive.StateStarted)
	require.Eventually(t, func() bool { return len(ft.lines("recalls")) == 1 }, 20*time.Second, 10*time.Millisecond)

	// b is still wanted, so the batch, a and all, goes on.
	ft.endFiles("/stage/", id+"/cancel", "/a")
	ft.waitState(id, "/a", archive.StateCancelled)
	again := ft.stage("/a")
	ft.waitState(again, "/a", archive.StateStarted)

	ft.open(gate)
	ft.waitState(id, "/b", archive.StateCompleted)
	ft.waitState(again, "/a", archive.StateCompleted)
	assert.Equal(t, []string{"batch"}, ft.lines("recalls"), "one recall")
	code, body := ft.get("/a")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "aaaa", body)

	ft.plugin.mu.Lock()
	assert.Empty(t, ft.plugin.cancels, "no recall is left registered")
	ft.plugin.mu.Unlock()
}

// A directory a client names after an object's online copy, which it can do
// from the object's ETag, cannot reach that copy when it is renamed or
// removed.
func TestScriptArchiveDirectoryCannotNameAnOnlineCopy(t *testing.T) {
	ft := newFakeTape(t, RecallPerFile, "")
	ft.put("/obj", "the online copy", nil)
	ft.waitLocality("/obj", "online, nearline")
	collide := "/obj%23" + strings.Trim(ft.etag("/obj"), `"`)

	intact := func(step string) {
		t.Helper()
		code, body := ft.get("/obj")
		assert.Equal(t, http.StatusOK, code, step)
		assert.Equal(t, "the online copy", body, step)
	}
	for _, step := range []struct {
		method string
		target string
		header http.Header
	}{
		{"MKCOL", collide, nil},
		{"MOVE", collide, http.Header{"Destination": {ft.srv.URL + "/moved"}}},
		{"MKCOL", collide, nil},
		{http.MethodDelete, collide, nil},
	} {
		resp := ft.do(step.method, step.target, nil, step.header)
		resp.Body.Close()
		require.Less(t, resp.StatusCode, 300, step.method)
		intact(step.method)
	}
}
