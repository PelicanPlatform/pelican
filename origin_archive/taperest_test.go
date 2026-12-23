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

package origin_archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/archive/taperesttest"
)

// The upstream's namespace puts the export's objects below this.
const upstreamPrefix = "/pnfs/example.org/data"

// tapeFixture is a TapeRESTBackend over a fake upstream.
type tapeFixture struct {
	fake    *taperesttest.Server
	backend *TapeRESTBackend
	clock   *testClock
	server  *httptest.Server
	// metadata is what Stat describes, by path in the export.
	metadata fstest.MapFS
	// calls counts API calls by the last element of their path.
	mu    sync.Mutex
	calls map[string]int
	// intercept, if set, may answer a request itself.
	intercept atomic.Pointer[func(w http.ResponseWriter, r *http.Request, body []byte) bool]
}

func newTapeFixture(t *testing.T, adjust func(*taperesttest.Server, *TapeRESTBackendOptions)) *tapeFixture {
	t.Helper()
	f := &tapeFixture{
		fake:     taperesttest.New(),
		clock:    &testClock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)},
		metadata: fstest.MapFS{},
		calls:    map[string]int{},
	}
	f.fake.Token = "origin-credential"
	handler := f.fake.Handler()
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.mu.Lock()
		parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
		key := r.Method + " " + parts[len(parts)-1]
		if len(parts) >= 2 && parts[len(parts)-2] == "stage" && r.Method == http.MethodGet {
			key = "GET status"
		}
		f.calls[key]++
		f.mu.Unlock()
		if hook := f.intercept.Load(); hook != nil && (*hook)(w, r, body) {
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	base, err := url.Parse(f.server.URL)
	require.NoError(t, err)
	opts := TapeRESTBackendOptions{
		Connect: DiscoverTapeRESTEndpoint(f.server.Client(), archive.TapeRESTDiscoveryURL(base),
			archive.StaticCredential("origin-credential"), archive.TapeRESTOptions{}),
		PathPrefix:   upstreamPrefix,
		Stat:         f.stat,
		Capabilities: Capabilities{Cancel: true, ReleaseFreesSpace: true},
		Now:          f.clock.Now,
	}
	if adjust != nil {
		adjust(f.fake, &opts)
	}
	f.backend = NewTapeRESTBackend(opts)
	t.Cleanup(f.backend.Close)
	return f
}

func (f *tapeFixture) stat(_ context.Context, p string) (fs.FileInfo, error) {
	return fs.Stat(f.metadata, strings.TrimPrefix(p, "/"))
}

// put creates an object in the export, at the upstream.
func (f *tapeFixture) put(p string, size int, loc archive.Locality) {
	f.metadata[strings.TrimPrefix(p, "/")] = &fstest.MapFile{Data: make([]byte, size)}
	f.fake.Put(upstreamPrefix+p, loc)
}

func (f *tapeFixture) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[key]
}

func (f *tapeFixture) setIntercept(hook func(w http.ResponseWriter, r *http.Request, body []byte) bool) {
	f.intercept.Store(&hook)
}

func TestTapeRESTBackendStat(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	f.put("/cold", 10, archive.LocalityNearline)
	f.put("/warm", 10, archive.LocalityOnlineNearline)
	f.put("/lost", 10, archive.LocalityLost)
	f.put("/empty", 0, archive.LocalityEmpty)
	f.metadata["dir/inside"] = &fstest.MapFile{Data: []byte("x")}

	info, err := f.backend.Stat(ctx, "/cold")
	require.NoError(t, err)
	assert.Equal(t, ObjectInfo{Size: 10, Locality: archive.LocalityNearline}, info)

	// Online, but nothing of the origin's pins it upstream: it may go at
	// any moment.
	info, err = f.backend.Stat(ctx, "/warm")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityOnlineNearline, info.Locality)
	assert.Equal(t, f.clock.Now(), info.OnlineUntil)

	info, err = f.backend.Stat(ctx, "/lost")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityLost, info.Locality)

	info, err = f.backend.Stat(ctx, "/empty")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityEmpty, info.Locality)

	info, err = f.backend.Stat(ctx, "/dir")
	require.NoError(t, err)
	assert.True(t, info.IsDir)

	_, err = f.backend.Stat(ctx, "/missing")
	assert.ErrorIs(t, err, fs.ErrNotExist)

	// The metadata says the object exists, but the archive cannot say
	// where its data is.
	f.metadata["orphan"] = &fstest.MapFile{Data: []byte("x")}
	_, err = f.backend.Stat(ctx, "/orphan")
	assert.ErrorIs(t, err, ErrUnavailable)

	f.fake.Fail(http.StatusServiceUnavailable)
	f.clock.advance(time.Minute)
	_, err = f.backend.Stat(ctx, "/cold")
	assert.ErrorIs(t, err, ErrUnavailable)
}

// An upstream that cannot be reached when the origin starts is tried again.
func TestTapeRESTBackendConnectsLate(t *testing.T) {
	var tries atomic.Int32
	f := newTapeFixture(t, func(_ *taperesttest.Server, o *TapeRESTBackendOptions) {
		connect := o.Connect
		o.Connect = func(ctx context.Context) (*archive.TapeRESTClient, *archive.TapeRESTEndpoint, error) {
			if tries.Add(1) == 1 {
				return nil, nil, errors.New("connection refused")
			}
			return connect(ctx)
		}
	})
	f.put("/cold", 10, archive.LocalityNearline)
	_, err := f.backend.Stat(context.Background(), "/cold")
	assert.ErrorIs(t, err, ErrUnavailable)
	info, err := f.backend.Stat(context.Background(), "/cold")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, info.Locality)
	assert.Equal(t, int32(2), tries.Load())
}

func TestTapeRESTBackendLocalityIsRemembered(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	for _, p := range []string{"/a", "/b", "/c"} {
		f.put(p, 10, archive.LocalityNearline)
	}
	for range 3 {
		loc, err := f.backend.Locality(ctx, "/a")
		require.NoError(t, err)
		assert.Equal(t, archive.LocalityNearline, loc)
	}
	assert.Equal(t, 1, f.count("POST archiveinfo"))

	f.clock.advance(defaultLocalityTTL)
	_, err := f.backend.Locality(ctx, "/a")
	require.NoError(t, err)
	assert.Equal(t, 2, f.count("POST archiveinfo"), "a remembered locality goes stale")

	// A listing learns every locality at once.
	f.clock.advance(defaultLocalityTTL)
	f.backend.PrefetchLocality(ctx, []string{"/a", "/b", "/c"})
	assert.Equal(t, 3, f.count("POST archiveinfo"))
	for _, p := range []string{"/a", "/b", "/c"} {
		_, err := f.backend.Locality(ctx, p)
		require.NoError(t, err)
	}
	assert.Equal(t, 3, f.count("POST archiveinfo"))
}

// Localities are paired with objects by path: dCache answers archiveinfo in
// an order of its own.  An upstream that writes paths in a form of its own is
// paired by position.
func TestTapeRESTBackendArchiveInfoPairing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reorder bool
		form    func(string) string
	}{
		{"out of order", true, nil},
		{"in a form of its own", false, func(p string) string { return "/root" + p }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTapeFixture(t, nil)
			f.fake.Reorder, f.fake.PathForm = tc.reorder, tc.form
			f.put("/dir/a", 10, archive.LocalityNearline)
			f.put("/dir/b", 10, archive.LocalityOnlineNearline)
			f.put("/dir/c", 10, archive.LocalityOnline)
			ctx := context.Background()
			f.backend.PrefetchLocality(ctx, []string{"/dir/a", "/dir/b", "/dir/c"})
			for p, want := range map[string]archive.Locality{
				"/dir/a": archive.LocalityNearline, "/dir/b": archive.LocalityOnlineNearline, "/dir/c": archive.LocalityOnline,
			} {
				loc, err := f.backend.Locality(ctx, p)
				require.NoError(t, err)
				assert.Equal(t, want, loc, p)
			}
			assert.Equal(t, 1, f.count("POST archiveinfo"))
		})
	}
}

// A read trusts a remembered locality for no longer than LocalityTTL, even
// of an object the origin believes it pins upstream: the upstream may have
// shortened or dropped the pin without saying so.
func TestTapeRESTBackendLocalityForRead(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	f.put("/warm", 10, archive.LocalityOnlineNearline)
	f.put("/cold", 10, archive.LocalityNearline)

	for _, p := range []string{"/warm", "/cold"} {
		_, err := f.backend.Locality(ctx, p)
		require.NoError(t, err)
	}
	assert.Equal(t, 2, f.count("POST archiveinfo"))
	for p, want := range map[string]archive.Locality{"/warm": archive.LocalityOnlineNearline, "/cold": archive.LocalityNearline} {
		loc, err := f.backend.LocalityForRead(ctx, p)
		require.NoError(t, err)
		assert.Equal(t, want, loc, p)
	}
	assert.Equal(t, 2, f.count("POST archiveinfo"), "a remembered locality serves reads for a while")

	require.True(t, f.fake.Evict(upstreamPrefix+"/warm"))
	f.clock.advance(defaultLocalityTTL)
	loc, err := f.backend.LocalityForRead(ctx, "/warm")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, loc, "a stale locality is checked")
	assert.Equal(t, 3, f.count("POST archiveinfo"))

	// The origin stages /cold, and so believes it pinned for an hour and
	// more; the upstream drops the pin and evicts it.
	ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/cold", PinLifetimeSeconds: 3600}})
	require.NoError(t, err)
	f.fake.Finish(upstreamPrefix + "/cold")
	statuses, err := f.backend.RecallStatus(ctx, ref, []string{"/cold"})
	require.NoError(t, err)
	require.Equal(t, RecallOnline, statuses[0].Progress)
	f.fake.Unpin(upstreamPrefix + "/cold")
	require.True(t, f.fake.Evict(upstreamPrefix+"/cold"))
	f.clock.advance(defaultLocalityTTL)
	loc, err = f.backend.LocalityForRead(ctx, "/cold")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityNearline, loc, "the origin's own pin is no reason not to ask")
}

func TestTapeRESTBackendRecalls(t *testing.T) {
	f := newTapeFixture(t, func(_ *taperesttest.Server, o *TapeRESTBackendOptions) {
		o.MaxFilesPerRequest = 2
		o.Sitename = "TAPE_SITE"
	})
	f.fake.Sitename = "TAPE_SITE"
	ctx := context.Background()
	for _, p := range []string{"/a", "/b", "/c"} {
		f.put(p, 10, archive.LocalityNearline)
	}

	ref, refused, err := f.backend.SubmitRecalls(ctx, []RecallSpec{
		{Path: "/a", PinLifetimeSeconds: 3600, Hints: map[string]string{"family": "raw"}},
		{Path: "/b", PinLifetimeSeconds: 60},
		{Path: "/c", PinLifetimeSeconds: 60},
	})
	require.NoError(t, err)
	assert.Empty(t, refused)
	reqs := f.fake.Requests()
	require.Len(t, reqs, 2, "the upstream takes two files a request")
	first := reqs[0].Files[0]
	assert.Equal(t, upstreamPrefix+"/a", first.Path)
	assert.Equal(t, "PT7200S", first.DiskLifetime, "the pin lifetime and an hour's slack")
	assert.Equal(t, map[string]string{"family": "raw"}, first.Metadata)

	statuses, err := f.backend.RecallStatus(ctx, ref, []string{"/a", "/b", "/c"})
	require.NoError(t, err)
	for _, st := range statuses {
		assert.Equal(t, RecallInProgress, st.Progress, st.Path)
	}

	f.clock.advance(10 * time.Minute)
	_, err = f.backend.RecallStatus(ctx, ref, []string{"/a", "/b", "/c"})
	require.NoError(t, err)
	f.fake.Finish(upstreamPrefix + "/a")
	f.fake.FailStage(upstreamPrefix+"/b", "tape unreadable")
	f.clock.advance(time.Minute)
	statuses, err = f.backend.RecallStatus(ctx, ref, []string{"/a", "/b", "/c"})
	require.NoError(t, err)
	assert.Equal(t, RecallOnline, statuses[0].Progress)
	// The upstream's pin began after the backend last saw the object
	// waiting, ten minutes in, and lasts two hours from then.
	submitted := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, submitted.Add(10*time.Minute+2*time.Hour), statuses[0].OnlineUntil)
	assert.Equal(t, RecallStopped, statuses[1].Progress, "a failed stage is worth trying again")
	assert.Equal(t, "tape unreadable", statuses[1].Error)
	assert.Equal(t, RecallInProgress, statuses[2].Progress)

	// The pin is the backend's, so Stat says so.
	info, err := f.backend.Stat(ctx, "/a")
	require.NoError(t, err)
	assert.Equal(t, statuses[0].OnlineUntil, info.OnlineUntil)

	// Releasing drops the upstream pin, and the finished request goes.
	assert.Equal(t, 1, f.fake.Pins(upstreamPrefix+"/a"))
	require.NoError(t, f.backend.Release(ctx, []string{"/a"}))
	assert.Equal(t, 0, f.fake.Pins(upstreamPrefix+"/a"))
	assert.True(t, f.fake.Requests()[0].Deleted)
	assert.False(t, f.fake.Requests()[1].Deleted)
}

func TestTapeRESTBackendForgottenRequests(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	f.put("/a", 10, archive.LocalityNearline)
	ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a", PinLifetimeSeconds: 60}})
	require.NoError(t, err)

	// An upstream that does not answer leaves the recall's fate unknown.
	f.fake.Fail(http.StatusBadGateway)
	statuses, err := f.backend.RecallStatus(ctx, ref, []string{"/a"})
	require.NoError(t, err)
	assert.Equal(t, RecallUnknown, statuses[0].Progress)
	f.fake.Fail(0)

	// One that has forgotten the request has stopped recalling.
	id := f.fake.Requests()[0].ID
	client, _, err := f.backend.connect(ctx)
	require.NoError(t, err)
	require.NoError(t, client.Delete(ctx, id))
	statuses, err = f.backend.RecallStatus(ctx, ref, []string{"/a"})
	require.NoError(t, err)
	assert.Equal(t, RecallStopped, statuses[0].Progress)
}

// A request the upstream refuses whole is split to find what it refuses.
func TestTapeRESTBackendRefusals(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	for _, p := range []string{"/a", "/b", "/bad", "/c"} {
		f.put(p, 10, archive.LocalityNearline)
	}
	f.setIntercept(func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/stage") && bytes.Contains(body, []byte("/bad")) {
			archive.WriteProblem(w, archive.Problem{Title: "Bad request", Status: http.StatusBadRequest, Detail: upstreamPrefix + "/bad is on a retired tape"})
			return true
		}
		return false
	})
	ref, refused, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a"}, {Path: "/b"}, {Path: "/bad"}, {Path: "/c"}})
	require.NoError(t, err)
	require.Len(t, refused, 1)
	assert.Equal(t, "/bad", refused[0].Path)
	assert.Equal(t, RecallFailed, refused[0].Progress)
	assert.NotContains(t, refused[0].Error, upstreamPrefix, "the upstream's own paths stay in the log")
	statuses, err := f.backend.RecallStatus(ctx, ref, []string{"/a", "/b", "/c"})
	require.NoError(t, err)
	for _, st := range statuses {
		assert.Equal(t, RecallInProgress, st.Progress, st.Path)
	}

	// A credential the upstream refuses is the origin's problem, not the
	// objects'.
	f.setIntercept(func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/stage") {
			archive.WriteProblem(w, archive.Problem{Title: "Forbidden", Status: http.StatusForbidden})
			return true
		}
		return false
	})
	_, _, err = f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a"}, {Path: "/b"}})
	assert.ErrorIs(t, err, ErrUnavailable)
}

func TestTapeRESTBackendCancels(t *testing.T) {
	f := newTapeFixture(t, nil)
	ctx := context.Background()
	f.put("/a", 10, archive.LocalityNearline)
	f.put("/b", 10, archive.LocalityNearline)
	ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a"}, {Path: "/b"}})
	require.NoError(t, err)
	require.NoError(t, f.backend.CancelRecalls(ctx, ref, []string{"/b"}))
	files := f.fake.Requests()[0].Files
	assert.Equal(t, archive.StateSubmitted, files[0].State)
	assert.Equal(t, archive.StateCancelled, files[1].State)

	// After a restart the backend asks the upstream what the request holds.
	again := NewTapeRESTBackend(f.backend.opts)
	t.Cleanup(again.Close)
	require.NoError(t, again.CancelRecalls(ctx, ref, []string{"/a"}))
	assert.Equal(t, archive.StateCancelled, f.fake.Requests()[0].Files[0].State)
}

// Once the origin has cancelled everything an upstream request holds, the
// request is deleted upstream and forgotten, although nothing polls it again.
func TestTapeRESTBackendForgetsCancelled(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(fmt.Sprintf("events=%v", events), func(t *testing.T) {
			f := newTapeFixture(t, func(fake *taperesttest.Server, _ *TapeRESTBackendOptions) { fake.Events = events })
			ctx := context.Background()
			f.put("/a", 10, archive.LocalityNearline)
			f.put("/b", 10, archive.LocalityNearline)
			ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a"}, {Path: "/b"}})
			require.NoError(t, err)
			require.NoError(t, f.backend.CancelRecalls(ctx, ref, []string{"/a"}))
			assert.False(t, f.fake.Requests()[0].Deleted, "/b is still wanted")
			require.NoError(t, f.backend.CancelRecalls(ctx, ref, []string{"/b"}))
			assert.True(t, f.fake.Requests()[0].Deleted)
			require.Eventually(t, func() bool {
				f.backend.mu.Lock()
				defer f.backend.mu.Unlock()
				return len(f.backend.requests) == 0 && f.backend.following == 0
			}, 10*time.Second, 5*time.Millisecond, "the backend forgets the request")
		})
	}
}

// An upstream with event streams tells the service as recalls progress, and
// is not polled.
func TestTapeRESTBackendFollowsEvents(t *testing.T) {
	f := newTapeFixture(t, func(fake *taperesttest.Server, _ *TapeRESTBackendOptions) { fake.Events = true })
	ctx := context.Background()
	f.put("/a", 10, archive.LocalityNearline)
	notified := make(chan struct{}, 100)
	f.backend.SetProgressNotifier(func() { notified <- struct{}{} })

	ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a", PinLifetimeSeconds: 60}})
	require.NoError(t, err)
	<-notified // the snapshot
	f.fake.Finish(upstreamPrefix + "/a")
	require.Eventually(t, func() bool {
		statuses, err := f.backend.RecallStatus(ctx, ref, []string{"/a"})
		return err == nil && statuses[0].Progress == RecallOnline
	}, 10*time.Second, time.Millisecond)
	assert.Zero(t, f.count("GET status"), "following events needs no polling")
}

// The engine and the backend together: a stage of a nearline object, and of
// one that is online but that nothing pins upstream, both end with upstream
// pins that outlast the origin's.
func TestTapeRESTBackendUnderTheEngine(t *testing.T) {
	tf := newTapeFixture(t, nil)
	tf.put("/cold", 10, archive.LocalityNearline)
	tf.put("/warm", 10, archive.LocalityOnlineNearline)
	f := newEngineFixture(t, nil)
	f.clock = tf.clock
	f.cfg.Now = tf.clock.Now
	f.export = &Export{FederationPrefix: "/tape", Backend: tf.backend, Settings: f.export.Settings}
	f.engine = NewEngine(f.db, []*Export{f.export}, f.cfg)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold", "/tape/warm")
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/warm"],
		"an online object is staged upstream, which pins it at once")
	assert.Equal(t, 1, tf.fake.Pins(upstreamPrefix+"/warm"))
	assert.False(t, tf.fake.Evict(upstreamPrefix+"/warm"))

	tf.fake.Finish(upstreamPrefix + "/cold")
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/cold"])
	assert.Equal(t, 1, tf.fake.Pins(upstreamPrefix+"/cold"))

	// Releasing the request releases the upstream pins.
	require.NoError(t, f.engine.Release(context.Background(), s.ID, []string{"/tape/cold", "/tape/warm"}))
	assert.Equal(t, 0, tf.fake.Pins(upstreamPrefix+"/cold"))
	assert.Equal(t, 0, tf.fake.Pins(upstreamPrefix+"/warm"))
	assert.True(t, tf.fake.Evict(upstreamPrefix+"/cold"))

	// The lifetimes asked for cover the origin's pins.
	for _, r := range tf.fake.Requests() {
		for _, file := range r.Files {
			secs, err := taperesttest.ParseLifetime(file.DiskLifetime)
			require.NoError(t, err)
			assert.GreaterOrEqual(t, secs, int64(f.export.Settings.DefaultPinLifetime/time.Second), file.Path)
		}
	}
	var asked []string
	for _, r := range tf.fake.Requests() {
		b, _ := json.Marshal(r.Files)
		asked = append(asked, string(b))
	}
	assert.Len(t, asked, 1, "both objects went in one batch: %v", asked)
}

// tapeEngine runs an engine over the fixture's backend.
func tapeEngine(t *testing.T, tf *tapeFixture) *engineFixture {
	f := newEngineFixture(t, nil)
	f.clock = tf.clock
	f.cfg.Now = tf.clock.Now
	f.export = &Export{FederationPrefix: "/tape", Backend: tf.backend, Settings: f.export.Settings}
	f.engine = NewEngine(f.db, []*Export{f.export}, f.cfg)
	return f
}

// An object only on the upstream's disk, with no archive copy, is staged
// upstream all the same, since the upstream may yet migrate and evict it.
// One the upstream will never put on tape fails there (dCache: "Cannot stage
// DISK only files"), and is then online for good: the stage completes after
// one upstream request, not after the service's retries.
func TestTapeRESTBackendDiskOnly(t *testing.T) {
	tf := newTapeFixture(t, nil)
	tf.put("/disk", 10, archive.LocalityOnline)
	f := tapeEngine(t, tf)
	s := f.submit(t, f.user(t, "alice"), "/tape/disk")
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/disk"])
	assert.Len(t, tf.fake.Requests(), 1, "the upstream was asked once")
}

// An object the upstream has yet to migrate is pinned there by the stage, so
// that the upstream cannot migrate and evict it while the origin pins it.
func TestTapeRESTBackendNotYetMigrated(t *testing.T) {
	tf := newTapeFixture(t, func(s *taperesttest.Server, _ *TapeRESTBackendOptions) { s.StagesDiskCopies = true })
	tf.put("/new", 10, archive.LocalityOnline)
	f := tapeEngine(t, tf)
	s := f.submit(t, f.user(t, "alice"), "/tape/new")
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/new"])
	assert.Equal(t, 1, tf.fake.Pins(upstreamPrefix+"/new"))
}

// A remembered locality never completes a stage: an object remembered as
// online with no archive copy, then migrated and evicted before it is staged,
// completes only when the upstream has staged it.
func TestTapeRESTBackendRememberedOnlineIsNotTrusted(t *testing.T) {
	tf := newTapeFixture(t, func(s *taperesttest.Server, _ *TapeRESTBackendOptions) { s.StagesDiskCopies = true })
	tf.put("/new", 10, archive.LocalityOnline)
	loc, err := tf.backend.Locality(context.Background(), "/new")
	require.NoError(t, err)
	require.Equal(t, archive.LocalityOnline, loc)
	tf.fake.Put(upstreamPrefix+"/new", archive.LocalityNearline)
	loc, err = tf.backend.Locality(context.Background(), "/new")
	require.NoError(t, err)
	require.Equal(t, archive.LocalityOnline, loc, "the backend still remembers the object online")

	f := tapeEngine(t, tf)
	s := f.submit(t, f.user(t, "alice"), "/tape/new")
	f.settle(t)
	assert.NotEqual(t, archive.StateCompleted, f.states(t, s.ID)["/tape/new"])

	tf.fake.Finish(upstreamPrefix + "/new")
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/new"])
	assert.Equal(t, 1, tf.fake.Pins(upstreamPrefix+"/new"))
}

// Pelican's own hints mean nothing to a tape system; others pass through.
func TestTapeRESTBackendHints(t *testing.T) {
	f := newTapeFixture(t, nil)
	require.NoError(t, f.backend.ValidateHints(map[string]string{"family": "raw"}))
	assert.ErrorIs(t, f.backend.ValidateHints(map[string]string{HintRestoreTier: "Bulk"}), ErrInvalidHint)
}

// An upstream that writes paths in a form of its own in a request's status,
// and lists its files in an order of its own, is understood, for polling and
// for events alike.
func TestTapeRESTBackendRewrittenStatusPaths(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(fmt.Sprintf("events=%v", events), func(t *testing.T) {
			f := newTapeFixture(t, nil)
			f.fake.Events = events
			f.fake.PathForm = func(p string) string { return "/root" + p }
			ctx := context.Background()
			f.put("/a", 10, archive.LocalityNearline)
			f.put("/b", 10, archive.LocalityNearline)
			ref, _, err := f.backend.SubmitRecalls(ctx, []RecallSpec{{Path: "/a", PinLifetimeSeconds: 60}, {Path: "/b", PinLifetimeSeconds: 60}})
			require.NoError(t, err)
			f.fake.Finish(upstreamPrefix + "/b")
			var st []RecallStatus
			require.Eventually(t, func() bool {
				st, err = f.backend.RecallStatus(ctx, ref, []string{"/a", "/b"})
				return err == nil && (st[1].Progress == RecallOnline || st[0].Progress != RecallInProgress)
			}, 10*time.Second, 5*time.Millisecond)
			assert.Equal(t, RecallInProgress, st[0].Progress, "a waiting recall is not stopped")
			assert.Equal(t, RecallOnline, st[1].Progress)

			require.NoError(t, f.backend.CancelRecalls(ctx, ref, []string{"/a"}))
			assert.Equal(t, archive.StateCancelled, f.fake.Requests()[0].Files[0].State)
		})
	}
}
