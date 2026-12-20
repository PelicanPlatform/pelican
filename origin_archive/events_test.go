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
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
)

// sseEvent is one server-sent event; a comment has only Comment.
type sseEvent struct {
	ID, Kind, Data, Comment string
}

// eventStream reads a request's event stream.
type eventStream struct {
	t      *testing.T
	resp   *http.Response
	events chan sseEvent // closed when the stream ends
}

// openEvents opens a request's event stream on a real server, since a
// recorder cannot be read while it is being written.
func (f *apiFixture) openEvents(t *testing.T, id, token, lastEventID string) *eventStream {
	t.Helper()
	srv := httptest.NewServer(f.router)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel) // runs before srv.Close, which waits for the stream
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+APIPath+"/stage/"+id+"/events", nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))

	s := &eventStream{t: t, resp: resp, events: make(chan sseEvent, 1000)}
	go func() {
		defer close(s.events)
		var ev sseEvent
		lines := bufio.NewScanner(resp.Body)
		for lines.Scan() {
			field, value, _ := strings.Cut(lines.Text(), ": ")
			switch field {
			case "id":
				ev.ID = value
			case "event":
				ev.Kind = value
			case "data":
				ev.Data = value
			case "":
				if value != "" {
					ev.Comment = value
					continue
				}
				s.events <- ev
				ev = sseEvent{}
			}
		}
	}()
	return s
}

// next returns the next event, or false at the end of the stream.  It skips
// comments.
func (s *eventStream) next() (sseEvent, bool) {
	s.t.Helper()
	for {
		select {
		case ev, ok := <-s.events:
			if ok && ev.Comment != "" {
				continue
			}
			return ev, ok
		case <-time.After(20 * time.Second):
			s.t.Fatal("no event arrived")
		}
	}
}

func (s *eventStream) wantSnapshot(id string) archive.StageStatus {
	s.t.Helper()
	ev, ok := s.next()
	require.True(s.t, ok)
	require.Equal(s.t, archive.EventSnapshot, ev.Kind)
	assert.Equal(s.t, id, ev.ID)
	var st archive.StageStatus
	require.NoError(s.t, json.Unmarshal([]byte(ev.Data), &st))
	return st
}

func (s *eventStream) wantFile(path string, state archive.FileState) (id int64) {
	s.t.Helper()
	ev, ok := s.next()
	require.True(s.t, ok)
	require.Equal(s.t, archive.EventFile, ev.Kind, ev.Data)
	var f archive.StageFileStatus
	require.NoError(s.t, json.Unmarshal([]byte(ev.Data), &f))
	assert.Equal(s.t, path, f.Path)
	assert.Equal(s.t, state, f.State)
	id, err := strconv.ParseInt(ev.ID, 10, 64)
	require.NoError(s.t, err)
	return id
}

func (s *eventStream) wantComplete() (id int64) {
	s.t.Helper()
	ev, ok := s.next()
	require.True(s.t, ok)
	require.Equal(s.t, archive.EventComplete, ev.Kind, ev.Data)
	var done archive.StageComplete
	require.NoError(s.t, json.Unmarshal([]byte(ev.Data), &done))
	assert.NotZero(s.t, done.CompletedAt)
	s.wantEnd()
	id, err := strconv.ParseInt(ev.ID, 10, 64)
	require.NoError(s.t, err)
	return id
}

// eventsAfter asks for a request's events after the given ID, without
// following them.
func (f *apiFixture) eventsAfter(t *testing.T, id, token, lastEventID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, APIPath+"/stage/"+id+"/events", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Last-Event-ID", lastEventID)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (s *eventStream) wantEnd() {
	s.t.Helper()
	ev, ok := s.next()
	assert.False(s.t, ok, "want the end of the stream, got %+v", ev)
}

func TestEventsFollowARequest(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold", "/tape/other")
	status, err := archive.StatusCapability(resp.Capability)
	require.NoError(t, err)

	s := f.openEvents(t, resp.RequestID, status, "")
	st := s.wantSnapshot("0")
	assert.Equal(t, resp.RequestID, st.ID)
	assert.Len(t, st.Files, 2)

	f.settle(t)
	first := s.wantFile("/tape/cold", archive.StateStarted)
	second := s.wantFile("/tape/other", archive.StateStarted)
	assert.Greater(t, second, first)

	f.backend.setProgress("/cold", RecallOnline)
	f.settle(t)
	third := s.wantFile("/tape/cold", archive.StateCompleted)
	assert.Greater(t, third, second)

	f.backend.setProgress("/other", RecallFailed)
	f.settle(t)
	fourth := s.wantFile("/tape/other", archive.StateFailed)
	s.wantComplete()

	// A client that lost the connection after the second event gets the
	// rest, and nothing twice.
	s = f.openEvents(t, resp.RequestID, status, strconv.FormatInt(second, 10))
	assert.Equal(t, third, s.wantFile("/tape/cold", archive.StateCompleted))
	assert.Equal(t, fourth, s.wantFile("/tape/other", archive.StateFailed))
	s.wantComplete()

	// One that missed only the end gets only that.
	s = f.openEvents(t, resp.RequestID, status, strconv.FormatInt(fourth, 10))
	end := s.wantComplete()
	assert.Greater(t, end, fourth)

	// One that saw the end is told there is no more, which is what stops a
	// browser's EventSource from reconnecting.
	rec := f.eventsAfter(t, resp.RequestID, status, strconv.FormatInt(end, 10))
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Body.String())

	// An ID this request never issued cannot be resumed from.
	for _, bogus := range []string{"99999", "-4", "not-a-number"} {
		s = f.openEvents(t, resp.RequestID, status, bogus)
		s.wantSnapshot(strconv.FormatInt(fourth, 10))
		s.wantComplete()
	}
}

func TestEventsKeepTheConnectionAlive(t *testing.T) {
	f := newAPIFixture(t)
	f.service.opts.KeepAlive = time.Millisecond
	resp := f.stage(t, "/tape/cold")
	s := f.openEvents(t, resp.RequestID, "alice-jwt", "")
	s.wantSnapshot("0")
	select {
	case ev := <-s.events:
		assert.Equal(t, "keepalive", ev.Comment)
	case <-time.After(20 * time.Second):
		t.Fatal("no keepalive arrived")
	}
}

func TestEventsEnd(t *testing.T) {
	t.Run("when the request is deleted", func(t *testing.T) {
		f := newAPIFixture(t)
		resp := f.stage(t, "/tape/cold")
		s := f.openEvents(t, resp.RequestID, "alice-jwt", "")
		s.wantSnapshot("0")
		require.NoError(t, f.engine.Delete(context.Background(), resp.RequestID))
		s.wantEnd()
		assert.Empty(t, f.engine.watchers.byReq, "a finished stream leaves no watcher")
	})
	t.Run("when the service stops", func(t *testing.T) {
		f := newAPIFixture(t)
		f.service.Start(context.Background())
		resp := f.stage(t, "/tape/cold")
		s := f.openEvents(t, resp.RequestID, "alice-jwt", "")
		s.wantSnapshot("0")
		f.service.Stop()
		s.wantEnd()
	})
}

func TestEventsAreLimitedPerRequest(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	for range maxWatchersPerRequest {
		_, stop, ok := f.engine.Watch(resp.RequestID)
		require.True(t, ok)
		defer stop()
	}
	rec := f.eventsAfter(t, resp.RequestID, "alice-jwt", "")
	assertProblem(t, rec, http.StatusTooManyRequests)
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
}

func TestEventsAccess(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	target := APIPath + "/stage/" + resp.RequestID + "/events"
	assertProblem(t, f.do(t, http.MethodGet, target, "", nil), http.StatusUnauthorized)
	assertProblem(t, f.do(t, http.MethodGet, target, "bob-jwt", nil), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/no-such-request/events", "alice-jwt", nil), http.StatusNotFound)
}

func TestWatcherWokenByAChangeReadsWhatFollowsIt(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	changed, stop, ok := f.engine.Watch(resp.RequestID)
	require.True(t, ok)
	defer stop()

	// Another watcher's read, begun before the change.
	key, ok := f.engine.watchers.progressKey(resp.RequestID, 0)
	require.True(t, ok)
	inFlight, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		_, _, _ = f.engine.watchers.reads.Do(key, func() (any, error) {
			close(inFlight)
			<-release
			return &requestProgress{Seq: -1}, nil
		})
	}()
	<-inFlight

	f.settle(t)
	<-changed
	got := make(chan *requestProgress, 1)
	go func() {
		p, err := f.engine.progress(resp.RequestID, 0)
		assert.NoError(t, err)
		got <- p
	}()
	select {
	case p := <-got:
		require.NotNil(t, p)
		assert.Positive(t, p.Seq, "the read began before the change it was woken for")
	case <-time.After(20 * time.Second):
		t.Fatal("the watcher joined a read begun before the change it was woken for")
	}
}
