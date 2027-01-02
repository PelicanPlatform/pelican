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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/test_utils"
)

// The archive client's failures are classified as the transfer path's are,
// each carrying a PelicanError, so that IsRetryable never falls back to its
// legacy checks for them.
func TestArchiveErrorsAreClassified(t *testing.T) {
	ac := (&TransferEngine{}).NewArchiveClient()
	t.Cleanup(ac.Close)
	ctx := testContext(t)

	for _, tc := range []struct {
		status    int
		header    map[string]string
		retryable bool
	}{
		{status: http.StatusRequestTimeout, retryable: true},
		{status: http.StatusTooManyRequests, retryable: true},
		{status: http.StatusInternalServerError, retryable: true},
		{status: http.StatusBadGateway, retryable: true},
		{status: http.StatusServiceUnavailable, retryable: true},
		{status: http.StatusGatewayTimeout, retryable: true},
		{status: http.StatusBadRequest},
		{status: http.StatusUnauthorized},
		{status: http.StatusForbidden},
		{status: http.StatusNotFound},
		{status: http.StatusConflict, header: map[string]string{archive.LocalityHeader: "NEARLINE"}},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				archive.WriteProblem(w, archive.Problem{Title: "Refused", Status: tc.status})
			}))
			t.Cleanup(svr.Close)
			_, err := ac.tape(svr.URL, "").Status(ctx, "1")
			require.Error(t, err)
			assert.Equal(t, tc.status, answeredStatus(err))
			var pe *error_codes.PelicanError
			require.True(t, errors.As(err, &pe), "%v carries no PelicanError", err)
			assert.Equal(t, tc.retryable, IsRetryable(err), "%v", err)
			assert.Contains(t, err.Error(), "Refused")
		})
	}

	t.Run("refused", func(t *testing.T) {
		svr := httptest.NewServer(http.NotFoundHandler())
		where := svr.URL
		svr.Close()
		_, err := ac.tape(where, "").Status(ctx, "1")
		require.Error(t, err)
		assert.Zero(t, answeredStatus(err))
		var pe *error_codes.PelicanError
		require.True(t, errors.As(err, &pe), "%v carries no PelicanError", err)
		assert.True(t, IsRetryable(err))
		assert.True(t, unsent(err), "a refused connection carried nothing")
	})

	t.Run("dropped", func(t *testing.T) {
		svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}))
		t.Cleanup(svr.Close)
		_, err := ac.tape(svr.URL, "").Stage(ctx, archive.StageRequest{})
		require.Error(t, err)
		assert.True(t, IsRetryable(err))
		assert.False(t, unsent(err), "the origin may have acted on what it was sent")
	})

	t.Run("unusable", func(t *testing.T) {
		_, err := ac.tape("ftp://origin.example", "").Status(ctx, "1")
		require.Error(t, err)
		assert.False(t, IsRetryable(err))
	})
}

// answeredStatus is the status of the answer that an archive call's error
// reports, or zero if there was none.
func answeredStatus(err error) int {
	var refusal *archive.TapeRESTError
	if errors.As(err, &refusal) {
		return refusal.Status
	}
	return 0
}

// flaky answers the first call to each path with a 503, as an origin does
// while restarting, and the rest as answer says.
type flaky struct {
	mu    sync.Mutex
	calls map[string]int
}

func (f *flaky) handler(t *testing.T, answer http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		key := r.Method + " " + r.URL.Path
		f.calls[key]++
		n := f.calls[key]
		f.mu.Unlock()
		if n == 1 {
			archive.WriteProblem(w, archive.Problem{Title: "Restarting", Status: http.StatusServiceUnavailable})
			return
		}
		answer(w, r)
	})
}

func (f *flaky) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[key]
}

// Calls that change nothing, or nothing more when made again, ride out an
// origin that fails once.
func TestArchiveOneShotCallsRetry(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	test_utils.InitClient(t, map[param.Param]any{param.TLSSkipVerify: true})
	ctx := testContext(t)
	f := &flaky{calls: map[string]int{}}
	var deleted atomic.Bool
	svr := httptest.NewTLSServer(f.handler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet:
			_, _ = fmt.Fprint(w, `{"id":"1","createdAt":1,"files":[{"path":"/ns/a","state":"STARTED"}]}`)
		case strings.HasSuffix(r.URL.Path, "/archiveinfo"):
			_, _ = fmt.Fprint(w, `[{"path":"/ns/a","locality":"TAPE"}]`)
		case r.Method == http.MethodDelete && deleted.Load():
			http.NotFound(w, r)
		case r.Method == http.MethodDelete:
			// Deleted, but the answer is lost.
			deleted.Store(true)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(svr.Close)
	ac := (&TransferEngine{}).NewArchiveClient()
	ac.reconnectDelay = time.Millisecond
	t.Cleanup(ac.Close)
	req := ArchiveRequest{URL: svr.URL + "/stage/1", Capability: "c"}

	st, err := ac.Status(ctx, req)
	require.NoError(t, err)
	assert.Len(t, st.Files, 1)
	assert.Equal(t, 2, f.count("GET /stage/1"))

	require.NoError(t, ac.Cancel(ctx, req, []string{"/ns/a"}))
	assert.Equal(t, 2, f.count("POST /stage/1/cancel"))
	require.NoError(t, ac.Release(ctx, req, []string{"/ns/a"}))
	assert.Equal(t, 2, f.count("POST /release/1"))

	g := &archiveGroup{endpoint: &archiveEndpoint{uri: svr.URL, maxFiles: 10}}
	g.objects = []archiveObject{{name: "pelican://fed/ns/a", url: &pelican_url.PelicanURL{Path: "/ns/a"}}}
	info, err := ac.infoOf(ctx, []*archiveGroup{g})
	require.NoError(t, err)
	assert.True(t, info["pelican://fed/ns/a"].Locality.Nearline)
	assert.Equal(t, 2, f.count("POST /archiveinfo"))

	// A 503, then a lost answer, then the 404 of a request that the lost
	// answer was about: deleted.
	require.NoError(t, ac.Delete(ctx, req))
	assert.Equal(t, 3, f.count("DELETE /stage/1"))
}

// A call gives up on an origin that keeps failing once it has tried for
// callGiveUp, much sooner than following a request would, and says it gave
// up with the last failure.
func TestArchiveOneShotCallsGiveUp(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	test_utils.InitClient(t, map[param.Param]any{param.TLSSkipVerify: true})
	ctx := testContext(t)
	var calls atomic.Int32
	svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(svr.Close)
	ac := (&TransferEngine{}).NewArchiveClient()
	assert.Equal(t, defaultCallGiveUp, ac.callGiveUp)
	assert.Less(t, defaultCallGiveUp, followGiveUp)
	ac.reconnectDelay = time.Millisecond
	ac.callGiveUp = 50 * time.Millisecond
	t.Cleanup(ac.Close)

	_, err := ac.Status(ctx, ArchiveRequest{URL: svr.URL + "/stage/1", Capability: "c"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "gave up trying to read the stage request")
	assert.True(t, IsRetryable(err), "the last failure is still a 503: %v", err)
	assert.Greater(t, calls.Load(), int32(1), "it tried more than once before giving up")
}

// A stage request is not made again once the origin may have seen it, lest it
// make two.
func TestArchiveStageIsNotRetriedAfterAnAnswer(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.mu.Lock()
	f.backend.statErr = origin_archive.ErrUnavailable
	f.backend.mu.Unlock()
	_, err := f.client(t, stageAndRead).Stage(ctx, []string{f.url("/protected/a")}, StageOptions{})
	require.Error(t, err)
	assert.True(t, IsRetryable(err), "%v", err)
	assert.Equal(t, int32(1), f.posts.Load())
}
