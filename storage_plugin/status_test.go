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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// failingFS is a memory filesystem in which some names fail to open or stat
// with a chosen error.
type failingFS struct {
	webdav.FileSystem
	failures map[string]error
}

func (f *failingFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if err := f.failures[name]; err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return f.FileSystem.OpenFile(ctx, name, flag, perm)
}

func (f *failingFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if err := f.failures[name]; err != nil {
		return nil, &os.PathError{Op: "stat", Path: name, Err: err}
	}
	return f.FileSystem.Stat(ctx, name)
}

func (f *failingFS) DelegateRead(_ context.Context, name string) (*DelegatedRead, error) {
	if err := f.failures[name]; err != nil {
		return nil, err
	}
	return nil, nil
}

var errRateLimited = &StatusError{
	Code:       http.StatusServiceUnavailable,
	RetryAfter: 1500 * time.Millisecond,
	Err:        errors.New("the storage is rate-limiting us"),
}

func newFailingServer(t *testing.T) *httptest.Server {
	t.Helper()
	mem := webdav.NewMemFS()
	f, err := mem.OpenFile(context.Background(), "/obj", os.O_CREATE|os.O_RDWR, 0o644)
	require.NoError(t, err)
	_, err = f.Write([]byte("hello, plugin"))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	fs := &failingFS{FileSystem: mem, failures: map[string]error{
		"/limited":   errRateLimited,
		"/wrapped":   fmt.Errorf("listing the bucket: %w", errRateLimited),
		"/gated":     &StatusError{Code: http.StatusForbidden, Err: errors.New("the repository is gated")},
		"/perm":      os.ErrPermission,
		"/bad-code":  &StatusError{Code: 200, Err: errors.New("not an error status")},
		"/plain-err": errors.New("something else"),
	}}
	srv := httptest.NewServer(NewHandler(fs))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, method, url string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, string(body)
}

// TestHandlerStatusErrors checks that a filesystem error chooses the status,
// on every path a read can take, instead of the WebDAV server's 404 (open)
// or 405 (stat).
func TestHandlerStatusErrors(t *testing.T) {
	srv := newFailingServer(t)

	for _, tc := range []struct {
		name, method, path string
		header             map[string]string
		want               int
		retryAfter         string
	}{
		{"GET rate-limited", http.MethodGet, "/limited", nil, http.StatusServiceUnavailable, "2"},
		{"HEAD rate-limited", http.MethodHead, "/limited", nil, http.StatusServiceUnavailable, "2"},
		{"PROPFIND rate-limited", "PROPFIND", "/limited", map[string]string{"Depth": "0"}, http.StatusServiceUnavailable, "2"},
		{"GET wrapped", http.MethodGet, "/wrapped", nil, http.StatusServiceUnavailable, "2"},
		{"delegation rate-limited", http.MethodGet, "/limited",
			map[string]string{HeaderDelegateAccept: DelegateVersion}, http.StatusServiceUnavailable, "2"},
		{"GET gated", http.MethodGet, "/gated", nil, http.StatusForbidden, ""},
		{"PROPFIND gated", "PROPFIND", "/gated", map[string]string{"Depth": "0"}, http.StatusForbidden, ""},
		{"GET permission", http.MethodGet, "/perm", nil, http.StatusForbidden, ""},
		{"delegation permission", http.MethodGet, "/perm",
			map[string]string{HeaderDelegateAccept: DelegateVersion}, http.StatusForbidden, ""},
		// What the WebDAV server chooses still stands for anything else.
		{"GET missing", http.MethodGet, "/missing", nil, http.StatusNotFound, ""},
		{"PROPFIND missing", "PROPFIND", "/missing", map[string]string{"Depth": "0"}, http.StatusNotFound, ""},
		{"GET not an error code", http.MethodGet, "/bad-code", nil, http.StatusNotFound, ""},
		{"GET other error", http.MethodGet, "/plain-err", nil, http.StatusNotFound, ""},
		{"PROPFIND other error", "PROPFIND", "/plain-err", map[string]string{"Depth": "0"}, http.StatusMethodNotAllowed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := do(t, tc.method, srv.URL+tc.path, tc.header)
			assert.Equal(t, tc.want, resp.StatusCode, "body: %s", body)
			assert.Equal(t, tc.retryAfter, resp.Header.Get("Retry-After"))
			if tc.want == http.StatusServiceUnavailable && tc.method != http.MethodHead {
				assert.Contains(t, body, "rate-limiting")
			}
		})
	}

	// Success is untouched, ranges included.
	resp, body := do(t, http.MethodGet, srv.URL+"/obj", map[string]string{"Range": "bytes=7-"})
	assert.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Equal(t, "plugin", body)
	resp, _ = do(t, http.MethodGet, srv.URL+"/obj", map[string]string{"Range": "bytes=100-"})
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, resp.StatusCode,
		"an error status the filesystem did not cause stands")
}

// TestStatusWriterReleasesLargeBodies checks that an error body too large to
// hold goes out unchanged, status and all.
func TestStatusWriterReleasesLargeBodies(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec}
	sw.WriteHeader(http.StatusNotFound)
	big := strings.Repeat("x", maxHeldBody+1)
	_, err := sw.Write([]byte(big))
	require.NoError(t, err)
	sw.finish(errRateLimited)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, big, rec.Body.String())
}

func TestStatusErrorUnwraps(t *testing.T) {
	inner := errors.New("inner")
	err := fmt.Errorf("outer: %w", &StatusError{Code: http.StatusTooManyRequests, Err: inner})
	assert.ErrorIs(t, err, inner)
	code, _, ok := statusFor(err)
	assert.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, code)
	assert.Equal(t, "Too Many Requests", (&StatusError{Code: http.StatusTooManyRequests}).Error())
}
