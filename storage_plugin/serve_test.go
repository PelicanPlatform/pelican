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
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// extFS is a memory filesystem that opts into both extensions.
type extFS struct {
	webdav.FileSystem
	delegate   *DelegatedRead
	delegateTo string // the only name DelegateRead answers for
	asked      []string
}

func (f *extFS) Digests(_ context.Context, name string, algorithms []string) ([]string, error) {
	f.asked = append(f.asked, name)
	var out []string
	for _, a := range algorithms {
		if a == "md5" {
			out = append(out, "md5=AAAA")
		}
	}
	return out, nil
}

func (f *extFS) DelegateRead(_ context.Context, name string) (*DelegatedRead, error) {
	if name != f.delegateTo {
		return nil, os.ErrNotExist
	}
	return f.delegate, nil
}

func newExtServer(t *testing.T, delegate *DelegatedRead) (*httptest.Server, *extFS) {
	t.Helper()
	mem := webdav.NewMemFS()
	f, err := mem.OpenFile(context.Background(), "/obj", os.O_CREATE|os.O_RDWR, 0o644)
	require.NoError(t, err)
	_, err = f.Write([]byte("hello, plugin"))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	fs := &extFS{FileSystem: mem, delegate: delegate, delegateTo: "/obj"}
	srv := httptest.NewServer(NewHandler(fs))
	t.Cleanup(srv.Close)
	return srv, fs
}

func get(t *testing.T, url string, header map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestHandlerStreamsWithoutDelegateAccept(t *testing.T) {
	srv, _ := newExtServer(t, &DelegatedRead{URL: "https://storage.example/obj"})

	resp := get(t, srv.URL+"/obj", map[string]string{"Range": "bytes=7-"})
	require.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Empty(t, resp.Header.Get(HeaderDelegate))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "plugin", string(body))
}

func TestHandlerDelegates(t *testing.T) {
	expires := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	want := &DelegatedRead{
		URL:     "https://storage.example/obj?sig=1",
		Header:  map[string]string{"X-Api-Key": "secret"},
		Expires: expires,
	}
	srv, _ := newExtServer(t, want)

	resp := get(t, srv.URL+"/obj", map[string]string{HeaderDelegateAccept: DelegateVersion})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, DelegateVersion, resp.Header.Get(HeaderDelegate))
	var got DelegatedRead
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	assert.Equal(t, *want, got)

	// A name the delegator does not know is a 404, not a fallback.
	resp = get(t, srv.URL+"/missing", map[string]string{HeaderDelegateAccept: DelegateVersion})
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestHandlerStreamsWhenDelegatorDeclines(t *testing.T) {
	srv, _ := newExtServer(t, nil)

	resp := get(t, srv.URL+"/obj", map[string]string{HeaderDelegateAccept: DelegateVersion})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, resp.Header.Get(HeaderDelegate))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "hello, plugin", string(body))
}

func TestHandlerDigest(t *testing.T) {
	srv, fs := newExtServer(t, nil)

	req, err := http.NewRequest(http.MethodHead, srv.URL+"/obj", nil)
	require.NoError(t, err)
	req.Header.Set("Want-Digest", "crc32c;q=1, MD5;q=0.5")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "md5=AAAA", resp.Header.Get("Digest"))
	assert.Equal(t, []string{"/obj"}, fs.asked)
}

func TestDelegatedReadValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		d  *DelegatedRead
		ok bool
	}{
		"https":        {&DelegatedRead{URL: "https://h/p"}, true},
		"plain http":   {&DelegatedRead{URL: "http://h/p"}, false},
		"relative":     {&DelegatedRead{URL: "/p"}, false},
		"no host":      {&DelegatedRead{URL: "https:///p"}, false},
		"sets range":   {&DelegatedRead{URL: "https://h/p", Header: map[string]string{"range": "bytes=0-"}}, false},
		"sets host":    {&DelegatedRead{URL: "https://h/p", Header: map[string]string{"Host": "x"}}, false},
		"header CRLF":  {&DelegatedRead{URL: "https://h/p", Header: map[string]string{"X-A": "a\r\nX-B: b"}}, false},
		"empty header": {&DelegatedRead{URL: "https://h/p", Header: map[string]string{"": "a"}}, false},
		"nil":          {nil, false},
		"neither":      {&DelegatedRead{Header: map[string]string{"X-A": "a"}}, false},
		"both": {&DelegatedRead{URL: "https://h/p",
			Chunks: []DelegatedChunk{{Offset: 0, Length: 1, URL: "https://h/c"}}}, false},
		"chunks": {&DelegatedRead{Chunks: []DelegatedChunk{
			{Offset: 0, Length: 10, URL: "https://h/c0"},
			{Offset: 10, Length: 5, URL: "https://h/blob", Start: 100, Header: map[string]string{"X-A": "b"}},
		}}, true},
		"chunk not at zero": {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 1, Length: 1, URL: "https://h/c"}}}, false},
		"chunk gap":         {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 2, URL: "https://h/a"}, {Offset: 3, Length: 1, URL: "https://h/b"}}}, false},
		"chunk overlap":     {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 2, URL: "https://h/a"}, {Offset: 1, Length: 1, URL: "https://h/b"}}}, false},
		"empty chunk":       {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 0, URL: "https://h/a"}}}, false},
		"negative start":    {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 1, URL: "https://h/a", Start: -1}}}, false},
		"chunk overflow":    {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 1, URL: "https://h/a", Start: math.MaxInt64}}}, false},
		"plain http chunk":  {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 1, URL: "http://h/a"}}}, false},
		"chunk sets range":  {&DelegatedRead{Chunks: []DelegatedChunk{{Offset: 0, Length: 1, URL: "https://h/a", Header: map[string]string{"Range": "x"}}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.d.Validate()
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestListenerNeedsEnvironment(t *testing.T) {
	t.Setenv(ListenFDEnv, "")
	_, err := Listener()
	assert.ErrorContains(t, err, ListenFDEnv)

	t.Setenv(ListenFDEnv, "1")
	_, err = Listener()
	assert.Error(t, err, "stdio descriptors are never the listener")
}

func TestParseRangeStart(t *testing.T) {
	for header, want := range map[string]int64{"": 0, "bytes=0-": 0, "bytes=1234-": 1234} {
		r := httptest.NewRequest(http.MethodGet, "/obj", nil)
		if header != "" {
			r.Header.Set("Range", header)
		}
		got, err := ParseRangeStart(r)
		require.NoError(t, err, header)
		assert.Equal(t, want, got, header)
	}
	for _, header := range []string{"bytes=0-9", "bytes=-5", "items=3-", "bytes=x-", "bytes=-1-"} {
		r := httptest.NewRequest(http.MethodGet, "/obj", nil)
		r.Header.Set("Range", header)
		_, err := ParseRangeStart(r)
		assert.Error(t, err, header)
	}
}
