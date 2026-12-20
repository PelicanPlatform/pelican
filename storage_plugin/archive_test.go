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

package storage_plugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
)

// recallCall is one call of fakeArchive.Recall, which the test finishes.
type recallCall struct {
	ctx    context.Context
	items  []RecallItem
	done   func(name string, err error)
	finish chan struct{}
}

// fakeArchive is an in-memory filesystem whose objects' localities the test
// sets, and whose recalls the test drives.
type fakeArchive struct {
	webdav.FileSystem
	caps ArchiveCapabilities

	mu        sync.Mutex
	locality  map[string]archive.Locality
	released  []string
	cancelled []string
	putHints  map[string]map[string]string
	pinned    func(string) bool
	// then is the locality an object takes once its locality has been
	// asked for: an eviction just after the handler looked.
	then map[string]archive.Locality

	recalls chan *recallCall
}

func newFakeArchive(t *testing.T) *fakeArchive {
	t.Helper()
	return &fakeArchive{
		FileSystem: webdav.NewMemFS(),
		caps:       ArchiveCapabilities{Shape: ArchiveBackendBuffered, LocalityOnStat: true, Cancel: true, ReleaseFreesSpace: true},
		locality:   map[string]archive.Locality{},
		putHints:   map[string]map[string]string{},
		then:       map[string]archive.Locality{},
		recalls:    make(chan *recallCall, 16),
	}
}

func (a *fakeArchive) ArchiveCapabilities() ArchiveCapabilities { return a.caps }

func (a *fakeArchive) Locality(ctx context.Context, name string) (archive.Locality, error) {
	info, err := a.FileSystem.Stat(ctx, name)
	if err != nil {
		return archive.Locality{}, err
	}
	if info.IsDir() {
		return archive.Locality{}, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	loc, ok := a.locality[name]
	if !ok {
		loc = archive.LocalityOnline
	}
	if next, ok := a.then[name]; ok {
		a.locality[name] = next
		delete(a.then, name)
	}
	return loc, nil
}

func (a *fakeArchive) setLocality(name string, loc archive.Locality) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.locality[name] = loc
}

func (a *fakeArchive) Recall(ctx context.Context, batch []RecallItem, done func(string, error)) {
	call := &recallCall{ctx: ctx, items: batch, done: done, finish: make(chan struct{})}
	a.recalls <- call
	select {
	case <-call.finish:
	case <-ctx.Done():
	}
}

func (a *fakeArchive) Release(_ context.Context, names []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.released = append(a.released, names...)
	return nil
}

func (a *fakeArchive) CancelRecall(names []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelled = append(a.cancelled, names...)
}

func (a *fakeArchive) SetPinned(pinned func(string) bool) { a.pinned = pinned }

func (a *fakeArchive) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if flag&os.O_CREATE != 0 {
		if h := ArchiveHints(ctx); h != nil {
			a.mu.Lock()
			a.putHints[name] = h
			a.mu.Unlock()
		}
	}
	return a.FileSystem.OpenFile(ctx, name, flag, perm)
}

func (a *fakeArchive) releasedNames() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.released...)
}

func (a *fakeArchive) nextRecall(t *testing.T) *recallCall {
	t.Helper()
	select {
	case call := <-a.recalls:
		return call
	case <-time.After(10 * time.Second):
		t.Fatal("no recall was started")
		return nil
	}
}

func (a *fakeArchive) noRecall(t *testing.T) {
	t.Helper()
	select {
	case call := <-a.recalls:
		t.Fatalf("unexpected recall of %v", call.items)
	default:
	}
}

func putFile(t *testing.T, fs webdav.FileSystem, name, content string) {
	t.Helper()
	f, err := fs.OpenFile(context.Background(), name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	require.NoError(t, err)
	_, err = f.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

// archiveServer serves a fake archive the way ServeListener would, with a
// clock the test advances.
type archiveServer struct {
	fake  *fakeArchive
	h     *handler
	srv   *httptest.Server
	clock *testClock
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newArchiveServer(t *testing.T) *archiveServer {
	t.Helper()
	fake := newFakeArchive(t)
	ctx, cancel := context.WithCancel(context.Background())
	h := newHandler(ctx, fake)
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	h.tape.now = clock.Now
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return &archiveServer{fake: fake, h: h, srv: srv, clock: clock}
}

func (s *archiveServer) do(t *testing.T, method, path string, body any, header http.Header) *http.Response {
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
	req, err := http.NewRequest(method, s.srv.URL+path, r)
	require.NoError(t, err)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := s.srv.Client().Do(req)
	require.NoError(t, err)
	return resp
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	defer resp.Body.Close()
	var v T
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&v))
	return v
}

func (s *archiveServer) stage(t *testing.T, files ...archive.StageRequestFile) string {
	t.Helper()
	s.clock.Advance(time.Second) // requests made at the same time tie on createdAt
	resp := s.do(t, http.MethodPost, TapeRESTPath+"/stage", archive.StageRequest{Files: files}, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	sr := decode[archive.StageResponse](t, resp)
	require.NotEmpty(t, sr.RequestID)
	assert.Equal(t, TapeRESTPath+"/stage/"+sr.RequestID, resp.Header.Get("Location"))
	return sr.RequestID
}

func (s *archiveServer) status(t *testing.T, id string) archive.StageStatus {
	t.Helper()
	resp := s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id, nil, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode[archive.StageStatus](t, resp)
}

func fileStates(st archive.StageStatus) map[string]archive.FileState {
	out := map[string]archive.FileState{}
	for _, f := range st.Files {
		out[f.Path] = f.State
	}
	return out
}

func (s *archiveServer) waitStates(t *testing.T, id string, want map[string]archive.FileState) archive.StageStatus {
	t.Helper()
	var st archive.StageStatus
	require.Eventually(t, func() bool {
		st = s.status(t, id)
		return assert.ObjectsAreEqual(want, fileStates(st))
	}, 10*time.Second, 10*time.Millisecond, "states never became %v", want)
	return st
}

func TestArchiveDeclaration(t *testing.T) {
	caps := ArchiveCapabilities{Shape: ArchiveBackendBuffered, LocalityInListings: true, Cancel: true, ReleaseFreesSpace: true}
	assert.Equal(t, "backend-buffered, locality-listing, cancel, release", caps.String())
	parsed, err := ParseArchiveDeclaration([]string{"Backend-Buffered, locality-listing", " cancel,release, something-new"})
	require.NoError(t, err)
	assert.Equal(t, caps, parsed)

	all := ArchiveCapabilities{Shape: ArchiveOriginBuffered, LocalityOnStat: true, LocalityInListings: true, BulkLocality: true,
		ArchiveConfirmation: true, Cancel: true, ReleaseFreesSpace: true, RecallLasts: true}
	parsed, err = ParseArchiveDeclaration([]string{all.String()})
	require.NoError(t, err)
	assert.Equal(t, all, parsed)

	_, err = ParseArchiveDeclaration(nil)
	assert.ErrorIs(t, err, ErrNoArchive)
	_, err = ParseArchiveDeclaration([]string{"tape-robot"})
	assert.ErrorContains(t, err, "unknown shape")

	s := newArchiveServer(t)
	resp := s.do(t, http.MethodOptions, "/", nil, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.NotEmpty(t, resp.Header.Get("DAV"))
	parsed, err = ParseArchiveDeclaration(resp.Header.Values(HeaderArchive))
	require.NoError(t, err)
	assert.Equal(t, s.fake.caps, parsed)

	// A plugin without an Archiver declares nothing.
	plain := httptest.NewServer(NewHandler(webdav.NewMemFS()))
	defer plain.Close()
	req, err := http.NewRequest(http.MethodOptions, plain.URL+"/", nil)
	require.NoError(t, err)
	resp, err = plain.Client().Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Empty(t, resp.Header.Values(HeaderArchive))
}

func TestArchiveLocalityOnWebDAV(t *testing.T) {
	s := newArchiveServer(t)
	ctx := context.Background()
	require.NoError(t, s.fake.Mkdir(ctx, "/d", 0o755))
	putFile(t, s.fake, "/d/hot", "hot data")
	putFile(t, s.fake, "/d/cold", "cold data")
	putFile(t, s.fake, "/d/gone", "gone")
	s.fake.setLocality("/d/hot", archive.LocalityOnlineNearline)
	s.fake.setLocality("/d/cold", archive.LocalityNearline)
	s.fake.setLocality("/d/gone", archive.LocalityLost)

	resp := s.do(t, http.MethodHead, "/d/cold", nil, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "nearline", resp.Header.Get(archive.LocalityHeader))

	resp = s.do(t, http.MethodGet, "/d/cold", nil, nil)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Equal(t, "nearline", resp.Header.Get(archive.LocalityHeader))
	p := decode[archive.Problem](t, resp)
	assert.Equal(t, archive.ProblemNearline, p.Type)

	resp = s.do(t, http.MethodGet, "/d/gone", nil, nil)
	assert.Equal(t, http.StatusGone, resp.StatusCode)
	assert.Equal(t, archive.ProblemObjectLost, decode[archive.Problem](t, resp).Type)

	resp = s.do(t, http.MethodGet, "/d/hot", nil, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "hot data", string(body))
	assert.Equal(t, "online, nearline", resp.Header.Get(archive.LocalityHeader))

	// A listing reports each object's locality, and nothing for the
	// directory.
	resp = s.do(t, "PROPFIND", "/d/", `<?xml version="1.0"?><propfind xmlns="DAV:"><allprop/></propfind>`,
		http.Header{"Depth": {"1"}})
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusMultiStatus, resp.StatusCode)
	listing := string(body)
	assert.Contains(t, listing, archive.WebDAVNamespace)
	assert.Contains(t, listing, ">nearline</")
	assert.Contains(t, listing, ">online, nearline</")
	assert.Contains(t, listing, ">lost</")
	assert.Equal(t, 3, strings.Count(listing, "locality>"), "one locality per object, none for the directory, in %s", listing)

	// The property cannot be set.
	resp = s.do(t, "PROPPATCH", "/d/cold", `<?xml version="1.0"?><propertyupdate xmlns="DAV:" xmlns:p="`+archive.WebDAVNamespace+
		`"><set><prop><p:locality>online</p:locality></prop></set></propertyupdate>`, nil)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Contains(t, string(body), "403")
}

func TestArchiveHintsOnPut(t *testing.T) {
	s := newArchiveServer(t)
	resp := s.do(t, http.MethodPut, "/obj", "data", http.Header{archive.HintsHeader: {`family="raw-o4", copies=2`}})
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	s.fake.mu.Lock()
	assert.Equal(t, map[string]string{"family": "raw-o4", "copies": "2"}, s.fake.putHints["/obj"])
	s.fake.mu.Unlock()

	resp = s.do(t, http.MethodPut, "/bad", "data", http.Header{archive.HintsHeader: {`Family=(1 2)`}})
	resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_, err := s.fake.Stat(context.Background(), "/bad")
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestTapeRESTStageAndRelease(t *testing.T) {
	s := newArchiveServer(t)
	ctx := context.Background()
	require.NoError(t, s.fake.Mkdir(ctx, "/dir", 0o755))
	putFile(t, s.fake, "/online", "online")
	putFile(t, s.fake, "/cold", "cold")
	putFile(t, s.fake, "/empty", "")
	s.fake.setLocality("/cold", archive.LocalityNearline)

	resp := s.do(t, http.MethodGet, archive.TapeRESTDiscoveryPath, nil, nil)
	disc := decode[archive.TapeRESTDiscovery](t, resp)
	assert.Equal(t, TapeRESTSitename, disc.Sitename)
	require.Len(t, disc.Endpoints, 1)
	assert.True(t, strings.HasSuffix(disc.Endpoints[0].URI, TapeRESTPath))

	id := s.stage(t,
		archive.StageRequestFile{Path: "/online", DiskLifetime: "PT1H"},
		archive.StageRequestFile{Path: "/cold", DiskLifetime: "PT2H",
			TargetedMetadata: map[string]json.RawMessage{TapeRESTSitename: json.RawMessage(`{"family":"raw","n":3}`), "elsewhere": json.RawMessage(`{"x":"y"}`)}},
		archive.StageRequestFile{Path: "/missing"},
		archive.StageRequestFile{Path: "/dir"},
		archive.StageRequestFile{Path: "/empty"},
	)
	call := s.fake.nextRecall(t)
	require.Len(t, call.items, 1)
	assert.Equal(t, RecallItem{Name: "/cold", PinLifetime: 2 * time.Hour, Hints: map[string]string{"family": "raw", "n": "3"}}, call.items[0])

	st := s.waitStates(t, id, map[string]archive.FileState{
		"/online": archive.StateCompleted, "/cold": archive.StateStarted,
		"/missing": archive.StateFailed, "/dir": archive.StateFailed, "/empty": archive.StateFailed,
	})
	assert.NotNil(t, st.StartedAt)
	assert.Nil(t, st.CompletedAt)
	for _, f := range st.Files {
		if f.State == archive.StateFailed {
			assert.NotEmpty(t, f.Error, f.Path)
		}
	}
	assert.True(t, s.fake.pinned("/online"))
	assert.True(t, s.fake.pinned("/cold"), "an object being recalled is about to be pinned")
	assert.False(t, s.fake.pinned("/missing"))

	s.fake.setLocality("/cold", archive.LocalityOnlineNearline)
	call.done("/cold", nil)
	close(call.finish)
	st = s.waitStates(t, id, map[string]archive.FileState{
		"/online": archive.StateCompleted, "/cold": archive.StateCompleted,
		"/missing": archive.StateFailed, "/dir": archive.StateFailed, "/empty": archive.StateFailed,
	})
	assert.NotNil(t, st.CompletedAt)
	assert.True(t, s.fake.pinned("/cold"))

	// Pins end with their lifetimes ...
	s.clock.Advance(90 * time.Minute)
	assert.False(t, s.fake.pinned("/online"))
	assert.True(t, s.fake.pinned("/cold"))

	// ... or when released, which the Archiver hears of.
	resp = s.do(t, http.MethodPost, TapeRESTPath+"/release/"+id, archive.PathsRequest{Paths: []string{"/cold"}}, nil)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.False(t, s.fake.pinned("/cold"))
	assert.Equal(t, []string{"/cold"}, s.fake.releasedNames())

	resp = s.do(t, http.MethodPost, TapeRESTPath+"/release/"+id, archive.PathsRequest{Paths: []string{"/not-in-request"}}, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	resp = s.do(t, http.MethodPost, TapeRESTPath+"/archiveinfo", archive.PathsRequest{Paths: []string{"/online", "/cold", "/missing"}}, nil)
	info := decode[[]archive.ArchiveInfoEntry](t, resp)
	require.Len(t, info, 3)
	assert.Equal(t, "DISK", info[0].Locality)
	assert.Equal(t, "DISK_AND_TAPE", info[1].Locality)
	assert.NotEmpty(t, info[2].Error)

	resp = s.do(t, http.MethodDelete, TapeRESTPath+"/stage/"+id, nil, nil)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id, nil, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Bad requests.
	for _, body := range []any{
		archive.StageRequest{},
		archive.StageRequest{Files: []archive.StageRequestFile{{Path: "relative"}}},
		archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/a"}, {Path: "/a"}}},
		archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/a", DiskLifetime: "P1M"}}},
		"not json",
	} {
		resp = s.do(t, http.MethodPost, TapeRESTPath+"/stage", body, nil)
		resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
	}
	resp = s.do(t, http.MethodGet, TapeRESTPath+"/nothing", nil, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestTapeRESTSharedRecallAndCancel(t *testing.T) {
	s := newArchiveServer(t)
	putFile(t, s.fake, "/a", "aaaa")
	putFile(t, s.fake, "/b", "bbbb")
	s.fake.setLocality("/a", archive.LocalityNearline)
	s.fake.setLocality("/b", archive.LocalityNearline)

	first := s.stage(t, archive.StageRequestFile{Path: "/a"}, archive.StageRequestFile{Path: "/b"})
	call := s.fake.nextRecall(t)
	require.Len(t, call.items, 2)
	s.waitStates(t, first, map[string]archive.FileState{"/a": archive.StateStarted, "/b": archive.StateStarted})

	// A second request for /a joins the recall under way.
	second := s.stage(t, archive.StageRequestFile{Path: "/a"})
	s.waitStates(t, second, map[string]archive.FileState{"/a": archive.StateStarted})
	s.fake.noRecall(t)

	// Cancelling /a in the first request leaves the second waiting, so
	// nothing is stopped; cancelling /b, which nothing else wants, stops
	// that object's recall alone.
	resp := s.do(t, http.MethodPost, TapeRESTPath+"/stage/"+first+"/cancel", archive.PathsRequest{Paths: []string{"/a", "/b"}}, nil)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	s.waitStates(t, first, map[string]archive.FileState{"/a": archive.StateCancelled, "/b": archive.StateCancelled})
	s.fake.mu.Lock()
	assert.Equal(t, []string{"/b"}, s.fake.cancelled)
	s.fake.mu.Unlock()
	require.NoError(t, call.ctx.Err())

	// The recall of /a completes the second request; a late report for /b
	// changes nothing.
	call.done("/a", nil)
	call.done("/b", errors.New("too late"))
	s.waitStates(t, second, map[string]archive.FileState{"/a": archive.StateCompleted})
	s.waitStates(t, first, map[string]archive.FileState{"/a": archive.StateCancelled, "/b": archive.StateCancelled})
	close(call.finish)

	// Releasing a waiting file cancels it, and once nothing in a batch is
	// wanted the batch's context ends.
	third := s.stage(t, archive.StageRequestFile{Path: "/b"})
	call = s.fake.nextRecall(t)
	resp = s.do(t, http.MethodPost, TapeRESTPath+"/release/"+third, archive.PathsRequest{Paths: []string{"/b"}}, nil)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	select {
	case <-call.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the batch was not stopped")
	}
	s.waitStates(t, third, map[string]archive.FileState{"/b": archive.StateCancelled})

	// A recall that returns without reporting an object fails it.
	fourth := s.stage(t, archive.StageRequestFile{Path: "/b"})
	call = s.fake.nextRecall(t)
	close(call.finish)
	st := s.waitStates(t, fourth, map[string]archive.FileState{"/b": archive.StateFailed})
	assert.Contains(t, st.Files[0].Error, "stopped recalling")
}

// sseEvent is one server-sent event.
type sseEvent struct {
	id, kind, data string
}

// readEvents reads events from an event stream until it ends.
func readEvents(t *testing.T, body io.Reader) []sseEvent {
	t.Helper()
	var events []sseEvent
	var cur sseEvent
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur.kind != "" {
				events = append(events, cur)
			}
			cur = sseEvent{}
		case strings.HasPrefix(line, "id: "):
			cur.id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			cur.kind = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		}
	}
	return events
}

func TestTapeRESTEvents(t *testing.T) {
	s := newArchiveServer(t)
	putFile(t, s.fake, "/a", "aaaa")
	putFile(t, s.fake, "/b", "bbbb")
	s.fake.setLocality("/a", archive.LocalityNearline)
	s.fake.setLocality("/b", archive.LocalityNearline)
	id := s.stage(t, archive.StageRequestFile{Path: "/a"}, archive.StageRequestFile{Path: "/b"})
	call := s.fake.nextRecall(t)
	s.waitStates(t, id, map[string]archive.FileState{"/a": archive.StateStarted, "/b": archive.StateStarted})

	// The stream opens with a snapshot, and stays open while the request
	// is unfinished.
	resp := s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id+"/events", nil, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	call.done("/a", nil)
	call.done("/b", errors.New("tape is damaged"))
	close(call.finish)
	events := readEvents(t, resp.Body)
	resp.Body.Close()
	require.GreaterOrEqual(t, len(events), 3)
	assert.Equal(t, archive.EventSnapshot, events[0].kind)
	var snap archive.StageStatus
	require.NoError(t, json.Unmarshal([]byte(events[0].data), &snap))
	assert.Len(t, snap.Files, 2)
	last := events[len(events)-1]
	assert.Equal(t, archive.EventComplete, last.kind)

	final := map[string]archive.StageFileStatus{}
	for _, e := range events[1 : len(events)-1] {
		require.Equal(t, archive.EventFile, e.kind)
		var f archive.StageFileStatus
		require.NoError(t, json.Unmarshal([]byte(e.data), &f))
		final[f.Path] = f
	}
	assert.Equal(t, archive.StateCompleted, final["/a"].State)
	assert.Equal(t, archive.StateFailed, final["/b"].State)
	assert.Equal(t, "tape is damaged", final["/b"].Error)

	// Reconnecting after the last file event gets only the end; after the
	// end, 204.
	beforeEnd := events[len(events)-2].id
	resp = s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id+"/events", nil, http.Header{"Last-Event-ID": {beforeEnd}})
	again := readEvents(t, resp.Body)
	resp.Body.Close()
	require.Len(t, again, 1)
	assert.Equal(t, archive.EventComplete, again[0].kind)
	assert.Equal(t, last.id, again[0].id)

	resp = s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id+"/events", nil, http.Header{"Last-Event-ID": {last.id}})
	resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	// An ID the request never issued gets a snapshot.
	resp = s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+id+"/events", nil, http.Header{"Last-Event-ID": {"999"}})
	again = readEvents(t, resp.Body)
	resp.Body.Close()
	require.NotEmpty(t, again)
	assert.Equal(t, archive.EventSnapshot, again[0].kind)
}

func TestTapeRESTForgetsOldRequests(t *testing.T) {
	s := newArchiveServer(t)
	putFile(t, s.fake, "/a", "aaaa")
	old := s.stage(t, archive.StageRequestFile{Path: "/a", DiskLifetime: "PT10M"})
	s.waitStates(t, old, map[string]archive.FileState{"/a": archive.StateCompleted})

	// Still pinned: kept, however old.
	s.clock.Advance(5 * time.Minute)
	s.stage(t, archive.StageRequestFile{Path: "/a"})
	s.status(t, old)

	// Unpinned and finished long ago: forgotten at the next submission.
	s.clock.Advance(2 * tapeRetention)
	s.stage(t, archive.StageRequestFile{Path: "/a"})
	resp := s.do(t, http.MethodGet, TapeRESTPath+"/stage/"+old, nil, nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// An object evicted between the handler's look at its locality and its open
// is refused as nearline, not answered with a 200 that cannot be finished.
func TestArchiveEvictedBeforeOpen(t *testing.T) {
	s := newArchiveServer(t)
	putFile(t, s.fake, "/warm", "warm data")
	s.fake.mu.Lock()
	s.fake.locality["/warm"] = archive.LocalityOnlineNearline
	s.fake.then["/warm"] = archive.LocalityNearline
	s.fake.mu.Unlock()

	resp := s.do(t, http.MethodGet, "/warm", nil, nil)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Equal(t, "nearline", resp.Header.Get(archive.LocalityHeader))
	assert.Equal(t, archive.ProblemNearline, decode[archive.Problem](t, resp).Type)

	// Once it is online, it is read.
	s.fake.setLocality("/warm", archive.LocalityOnlineNearline)
	resp = s.do(t, http.MethodGet, "/warm", nil, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "warm data", string(body))
}

// UploadComplete tells a whole PUT body from one that failed or fell short
// of its Content-Length, and says nothing for other requests.
func TestUploadComplete(t *testing.T) {
	read := func(r *http.Request) (int64, bool) {
		r = watchUpload(r)
		_, _ = io.Copy(io.Discard, r.Body)
		return UploadComplete(r.Context())
	}
	n, ok := read(httptest.NewRequest(http.MethodPut, "/x", strings.NewReader("whole")))
	assert.True(t, ok)
	assert.EqualValues(t, 5, n)

	short := httptest.NewRequest(http.MethodPut, "/x", strings.NewReader("part"))
	short.ContentLength = 10
	_, ok = read(short)
	assert.False(t, ok, "a body shorter than its Content-Length")

	failed := httptest.NewRequest(http.MethodPut, "/x", io.MultiReader(strings.NewReader("part"), errReader{}))
	failed.ContentLength = -1
	_, ok = read(failed)
	assert.False(t, ok, "a body that failed")

	unread := watchUpload(httptest.NewRequest(http.MethodPut, "/x", strings.NewReader("whole")))
	_, ok = UploadComplete(unread.Context())
	assert.False(t, ok, "a body not read to its end")

	empty := httptest.NewRequest(http.MethodPut, "/x", nil)
	n, ok = UploadComplete(watchUpload(empty).Context())
	assert.True(t, ok)
	assert.Zero(t, n)

	_, ok = UploadComplete(context.Background())
	assert.False(t, ok, "not a PUT")
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
