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

package archive_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/archive/taperesttest"
)

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// countingStatus wraps a handler and counts the requests for a stage
// request's status.
type countingStatus struct {
	h http.Handler
	n atomic.Int32
}

func (c *countingStatus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/stage/") && !strings.HasSuffix(r.URL.Path, "/events") {
		c.n.Add(1)
	}
	c.h.ServeHTTP(w, r)
}

// fakeClient serves fake over TLS and returns a client of its endpoint.
func fakeClient(t *testing.T, fake *taperesttest.Server, h http.Handler, opts archive.TapeRESTOptions) (*archive.TapeRESTClient, *httptest.Server) {
	t.Helper()
	if h == nil {
		h = fake.Handler()
	}
	svr := httptest.NewTLSServer(h)
	t.Cleanup(svr.Close)
	base, err := url.Parse(svr.URL)
	require.NoError(t, err)
	ep, err := archive.DiscoverTapeREST(testContext(t), svr.Client(), archive.TapeRESTDiscoveryURL(base), nil, opts)
	require.NoError(t, err)
	return archive.NewTapeRESTClient(svr.Client(), ep.URI, archive.StaticCredential(fake.Token), opts), svr
}

func TestTapeRESTDiscovery(t *testing.T) {
	fake := taperesttest.New()
	fake.Events = true
	fake.MaxFilesPerRequest = 7
	svr := httptest.NewTLSServer(fake.Handler())
	defer svr.Close()
	ctx := testContext(t)

	// The document is at the root of the host, whatever the base's path.
	base, err := url.Parse(svr.URL + "/some/export")
	require.NoError(t, err)
	ep, err := archive.DiscoverTapeREST(ctx, svr.Client(), archive.TapeRESTDiscoveryURL(base), nil, archive.TapeRESTOptions{})
	require.NoError(t, err)
	assert.Equal(t, svr.URL+taperesttest.APIPath, ep.URI, "a relative URI is resolved against the document")
	assert.Equal(t, "FAKE_TAPE", ep.Sitename)
	assert.Equal(t, 7, ep.MaxFilesPerRequest)
	assert.True(t, ep.Events)

	_, err = archive.DiscoverTapeREST(ctx, svr.Client(), svr.URL+"/nothing-here", nil, archive.TapeRESTOptions{})
	assert.ErrorIs(t, err, archive.ErrNoTapeREST)

	from, _ := url.Parse("https://tape.example.org/.well-known/wlcg-tape-rest-api")
	doc := archive.TapeRESTDiscovery{Endpoints: []archive.TapeRESTDiscoveryEndpoint{{URI: "http://tape.example.org/api", Version: "v1"}}}
	_, err = doc.V1Endpoint(from)
	assert.ErrorIs(t, err, archive.ErrBadTapeRESTEndpoint, "a server reached over TLS may not send the credential in the clear")
	doc.Endpoints[0].Version = "v2"
	_, err = doc.V1Endpoint(from)
	assert.ErrorIs(t, err, archive.ErrNoTapeRESTVersion)
}

func TestTapeRESTRequestLifecycle(t *testing.T) {
	fake := taperesttest.New()
	fake.Token = "origin-token"
	fake.Put("/tape/a", archive.LocalityNearline)
	fake.Put("/tape/b", archive.LocalityOnlineNearline)
	tc, _ := fakeClient(t, fake, nil, archive.TapeRESTOptions{})
	ctx := testContext(t)

	resp, err := tc.Stage(ctx, archive.StageRequest{Files: []archive.StageRequestFile{
		{Path: "/tape/a", DiskLifetime: "PT3600S"},
		{Path: "/tape/b"},
		{Path: "/tape/missing"},
	}})
	require.NoError(t, err)
	st, err := tc.Status(ctx, resp.RequestID)
	require.NoError(t, err)
	require.Len(t, st.Files, 3)
	assert.Equal(t, archive.StateSubmitted, st.Files[0].State)
	assert.Equal(t, archive.StateCompleted, st.Files[1].State, "an object already online completes at once")
	assert.Equal(t, archive.StateFailed, st.Files[2].State)
	assert.Equal(t, "PT3600S", fake.Requests()[0].Files[0].DiskLifetime)

	// A path the request does not hold is refused, with the problem.
	err = tc.Cancel(ctx, resp.RequestID, []string{"/tape/a", "/tape/other"})
	var te *archive.TapeRESTError
	require.ErrorAs(t, err, &te)
	assert.Equal(t, http.StatusBadRequest, te.Status)
	assert.Equal(t, "File missing from stage request", te.Problem.Title)
	assert.Contains(t, err.Error(), "does not belong")

	fake.Finish("/tape/a")
	st, err = tc.Status(ctx, resp.RequestID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	assert.Equal(t, 1, fake.Pins("/tape/a"))
	require.NoError(t, tc.Release(ctx, resp.RequestID, []string{"/tape/a"}))
	assert.Equal(t, 0, fake.Pins("/tape/a"))

	info, err := tc.ArchiveInfo(ctx, []string{"/tape/a", "/tape/missing"})
	require.NoError(t, err)
	require.Len(t, info, 2)
	assert.Equal(t, "DISK_AND_TAPE", info[0].Locality)
	assert.NotEmpty(t, info[1].Error)

	require.NoError(t, tc.Delete(ctx, resp.RequestID))
	_, err = tc.Status(ctx, resp.RequestID)
	require.ErrorAs(t, err, &te)
	assert.Equal(t, http.StatusNotFound, te.Status)

	// Without the credential, nothing works.
	_, err = tc.WithCredential(nil).ArchiveInfo(ctx, []string{"/tape/a"})
	require.ErrorAs(t, err, &te)
	assert.Equal(t, http.StatusUnauthorized, te.Status)

	endpoint, id, err := archive.SplitRequestURL(tc.RequestURL(resp.RequestID))
	require.NoError(t, err)
	assert.Equal(t, tc.Endpoint(), endpoint)
	assert.Equal(t, resp.RequestID, id)
}

// A server may report a file's progress with onDisk in place of a state.
func TestTapeRESTOnDisk(t *testing.T) {
	fake := taperesttest.New()
	fake.OnDisk = true
	fake.Put("/a", archive.LocalityNearline)
	fake.Put("/b", archive.LocalityOnlineNearline)
	tc, _ := fakeClient(t, fake, nil, archive.TapeRESTOptions{})
	ctx := testContext(t)
	resp, err := tc.Stage(ctx, archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/a"}, {Path: "/b"}}})
	require.NoError(t, err)
	st, err := tc.Status(ctx, resp.RequestID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateStarted, st.Files[0].State)
	assert.Equal(t, archive.StateCompleted, st.Files[1].State)
}

// Problems may come as RFC 7807 documents or, from dCache, in headers; and
// a caller may classify them.
func TestTapeRESTProblems(t *testing.T) {
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			w.Header().Set("Title", "File missing from stage request")
			w.Header().Set("Detail", "/x is not in it")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		archive.WriteProblem(w, archive.Problem{Title: "Busy", Status: http.StatusServiceUnavailable, Detail: "try later"})
	}))
	defer svr.Close()
	ctx := testContext(t)

	tc := archive.NewTapeRESTClient(svr.Client(), svr.URL+"/api", nil, archive.TapeRESTOptions{})
	err := tc.Cancel(ctx, "1", []string{"/x"})
	assert.ErrorContains(t, err, "answered 400: File missing from stage request: /x is not in it")
	_, err = tc.Status(ctx, "1")
	assert.ErrorContains(t, err, "answered 503: Busy: try later")

	errClassified := errors.New("classified")
	tc = archive.NewTapeRESTClient(svr.Client(), svr.URL+"/api", nil, archive.TapeRESTOptions{
		WrapError: func(e *archive.TapeRESTError) error { return fmt.Errorf("%w (%d)", errClassified, e.Status) },
	})
	_, err = tc.ArchiveInfo(ctx, []string{"/x"})
	assert.ErrorIs(t, err, errClassified)
}

func TestTapeRESTFollowsEvents(t *testing.T) {
	fake := taperesttest.New()
	fake.Events = true
	fake.Put("/a", archive.LocalityNearline)
	fake.Put("/b", archive.LocalityNearline)
	statuses := &countingStatus{h: fake.Handler()}
	tc, _ := fakeClient(t, fake, statuses, archive.TapeRESTOptions{PollInterval: time.Hour})
	ctx := testContext(t)
	resp, err := tc.Stage(ctx, archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/a"}, {Path: "/b"}}})
	require.NoError(t, err)

	started := make(chan struct{})
	result := make(chan *archive.StageStatus, 1)
	go func() {
		first := true
		st, err := tc.Follow(ctx, resp.RequestID, func(*archive.StageStatus) {
			if first {
				first = false
				close(started)
			}
		})
		assert.NoError(t, err)
		result <- st
	}()
	<-started
	fake.Finish("/a")
	fake.FailStage("/b", "the tape is damaged")
	st := <-result
	require.NotNil(t, st)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	assert.Equal(t, archive.StateFailed, st.Files[1].State)
	assert.Equal(t, "the tape is damaged", st.Files[1].Error)
	assert.NotNil(t, st.CompletedAt)
	assert.Zero(t, statuses.n.Load(), "following events needs no polling")
}

func TestTapeRESTPollsWithoutEvents(t *testing.T) {
	fake := taperesttest.New()
	fake.Put("/a", archive.LocalityNearline)
	statuses := &countingStatus{h: fake.Handler()}
	tc, _ := fakeClient(t, fake, statuses, archive.TapeRESTOptions{PollInterval: 5 * time.Millisecond})
	resp, err := tc.Stage(testContext(t), archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/a"}}})
	require.NoError(t, err)

	result := make(chan *archive.StageStatus, 1)
	go func() {
		st, err := tc.Follow(testContext(t), resp.RequestID, nil)
		assert.NoError(t, err)
		result <- st
	}()
	require.Eventually(t, func() bool { return statuses.n.Load() > 1 }, 10*time.Second, time.Millisecond)
	fake.Finish("/a")
	st := <-result
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)

	// An unknown request is an error, not something to wait for.
	_, err = tc.Follow(testContext(t), "nonesuch", nil)
	var te *archive.TapeRESTError
	require.ErrorAs(t, err, &te)
	assert.Equal(t, http.StatusNotFound, te.Status)
}

// The client works over any transport: here, a Unix socket, as a storage
// plugin's.
func TestTapeRESTOverUnixSocket(t *testing.T) {
	// Socket paths are short on macOS, so not t.TempDir().
	dir, err := os.MkdirTemp("", "trs")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	fake := taperesttest.New()
	fake.Put("/a", archive.LocalityNearline)
	svr := &http.Server{Handler: fake.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = svr.Serve(ln) }()
	t.Cleanup(func() { _ = svr.Close() })

	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	ctx := testContext(t)
	base, _ := url.Parse("http://plugin")
	ep, err := archive.DiscoverTapeREST(ctx, hc, archive.TapeRESTDiscoveryURL(base), nil, archive.TapeRESTOptions{})
	require.NoError(t, err)
	assert.Equal(t, "http://plugin"+taperesttest.APIPath, ep.URI)
	tc := archive.NewTapeRESTClient(hc, ep.URI, nil, archive.TapeRESTOptions{})
	info, err := tc.ArchiveInfo(ctx, []string{"/a"})
	require.NoError(t, err)
	assert.Equal(t, "TAPE", info[0].Locality)
}

// The credential is asked for at every call, so that a refreshed one is
// used as soon as it changes.
func TestTapeRESTCredentialPerCall(t *testing.T) {
	fake := taperesttest.New()
	fake.Token = "second"
	fake.Put("/a", archive.LocalityNearline)
	svr := httptest.NewTLSServer(fake.Handler())
	defer svr.Close()
	var calls atomic.Int32
	cred := func(context.Context) (string, error) {
		if calls.Add(1) == 1 {
			return "first", nil
		}
		return "second", nil
	}
	tc := archive.NewTapeRESTClient(svr.Client(), svr.URL+taperesttest.APIPath, cred, archive.TapeRESTOptions{})
	ctx := testContext(t)
	_, err := tc.ArchiveInfo(ctx, []string{"/a"})
	require.Error(t, err)
	_, err = tc.ArchiveInfo(ctx, []string{"/a"})
	require.NoError(t, err)

	failing := archive.NewTapeRESTClient(svr.Client(), svr.URL, func(context.Context) (string, error) {
		return "", errors.New("the token file is missing")
	}, archive.TapeRESTOptions{})
	_, err = failing.ArchiveInfo(ctx, []string{"/a"})
	assert.ErrorContains(t, err, "the token file is missing")
}

// Polling rides out a server that is restarting from the first status request
// on, and ends at once, rather than at GiveUp, when there is no credential.
func TestTapeRESTPollRetriesAndNoCredentialEnds(t *testing.T) {
	var statusCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			http.NotFound(w, r)
			return
		}
		if statusCalls.Add(1) <= 2 {
			http.Error(w, "restarting", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"r1","createdAt":1,"files":[{"path":"/a","state":%q}]}`, archive.StateCompleted)
	}))
	t.Cleanup(srv.Close)
	opts := archive.TapeRESTOptions{ReconnectDelay: time.Millisecond, PollInterval: time.Hour, GiveUp: time.Hour}

	c := archive.NewTapeRESTClient(srv.Client(), srv.URL+"/api/v1/tape", archive.StaticCredential(""), opts)
	st, err := c.Follow(testContext(t), "r1", nil)
	require.NoError(t, err)
	require.Len(t, st.Files, 1)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	assert.Equal(t, int32(3), statusCalls.Load())

	noCred := func(context.Context) (string, error) { return "", errors.New("no token") }
	_, err = c.WithCredential(noCred).Follow(testContext(t), "r1", nil)
	assert.ErrorIs(t, err, archive.ErrNoCredential)
}

// An answer larger than the client will hold is refused, not decoded.
func TestTapeRESTAnswerSizeBound(t *testing.T) {
	fake := taperesttest.New()
	paths := make([]string, 50)
	for i := range paths {
		paths[i] = fmt.Sprintf("/object-with-a-longish-name-%03d", i)
		fake.Put(paths[i], archive.LocalityNearline)
	}
	tc, _ := fakeClient(t, fake, nil, archive.TapeRESTOptions{MaxAnswerSize: 1 << 10})
	_, err := tc.ArchiveInfo(testContext(t), paths)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "larger than")

	tc, _ = fakeClient(t, fake, nil, archive.TapeRESTOptions{})
	entries, err := tc.ArchiveInfo(testContext(t), paths)
	require.NoError(t, err)
	assert.Len(t, entries, len(paths))
}

// Answers are paired with the paths asked about by their own paths: dCache
// answers archiveinfo in an order of its own.  A server that echoes paths in
// a form of its own is paired by position instead.
func TestTapeRESTArchiveInfoByPath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reorder bool
		form    func(string) string
	}{
		{"in order", false, nil},
		{"out of order", true, nil},
		{"in a form of its own", false, func(p string) string { return "/root" + p }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := taperesttest.New()
			fake.Reorder, fake.PathForm = tc.reorder, tc.form
			fake.Put("/dir/a", archive.LocalityNearline)
			fake.Put("/dir/b", archive.LocalityOnlineNearline)
			fake.Put("/dir/c", archive.LocalityOnline)
			tc, _ := fakeClient(t, fake, nil, archive.TapeRESTOptions{})
			got, err := tc.ArchiveInfoByPath(testContext(t), []string{"/dir/a", "/dir/b", "/dir/c"})
			require.NoError(t, err)
			require.Len(t, got, 3)
			assert.Equal(t, "TAPE", got["/dir/a"].Locality)
			assert.Equal(t, "DISK_AND_TAPE", got["/dir/b"].Locality)
			assert.Equal(t, "DISK", got["/dir/c"].Locality)
		})
	}
}

func TestMatchPaths(t *testing.T) {
	asked := []string{"/a", "/b", "/c", "/a"}
	assert.Equal(t, []int{2, 0, 1, 3}, archive.MatchPaths(asked, []string{"/c", "/a", "b", "//a"}))
	// Answers in a form of their own answer, in order, for the paths no
	// answer names.
	assert.Equal(t, []int{0, 2, 1}, archive.MatchPaths(asked[:3], []string{"/x/a", "/c", "/x/b"}))
	// One too many is left out.
	assert.Equal(t, []int{1, 0, -1}, archive.MatchPaths(asked[:2], []string{"/b", "/x", "/y"}))
}
