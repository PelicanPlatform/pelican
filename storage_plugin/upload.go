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
	"io"
	"net/http"
	"sync"
)

// A webdav.FileSystem cannot tell a finished upload from an aborted one:
// golang.org/x/net/webdav closes the file it opened for a PUT whether or not
// the request's body arrived.  The handler therefore watches each PUT's body,
// and a filesystem that replaces objects only on success asks it, with
// UploadComplete, before it does.

type uploadCtxKey struct{}

// upload is what the handler has seen of a PUT's body.
type upload struct {
	mu     sync.Mutex
	want   int64 // the Content-Length, or -1
	read   int64
	eof    bool
	failed bool
}

// uploadBody counts a PUT's body as the filesystem reads it.
type uploadBody struct {
	io.ReadCloser
	u *upload
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.u.mu.Lock()
	b.u.read += int64(n)
	switch {
	case err == io.EOF:
		b.u.eof = true
	case err != nil:
		b.u.failed = true
	}
	b.u.mu.Unlock()
	return n, err
}

// watchUpload makes r's body report to UploadComplete.
func watchUpload(r *http.Request) *http.Request {
	if r.Body == nil || r.Body == http.NoBody {
		u := &upload{want: r.ContentLength, eof: true}
		return r.WithContext(context.WithValue(r.Context(), uploadCtxKey{}, u))
	}
	u := &upload{want: r.ContentLength}
	r = r.WithContext(context.WithValue(r.Context(), uploadCtxKey{}, u))
	r.Body = &uploadBody{ReadCloser: r.Body, u: u}
	return r
}

// UploadComplete reports whether the body of the PUT whose filesystem calls
// carry ctx has arrived whole: read to its end, without error, and as long as
// its Content-Length said if it had one.  n is its length.  ok is false while
// the body is still being read, after it failed, and for a context that is
// not a PUT's, such as a WebDAV COPY's.
//
// A filesystem that must never replace an object with part of an upload
// compares n with what it wrote before it commits the write in Close.
func UploadComplete(ctx context.Context) (n int64, ok bool) {
	u, _ := ctx.Value(uploadCtxKey{}).(*upload)
	if u == nil {
		return 0, false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.eof || u.failed || (u.want >= 0 && u.read != u.want) {
		return u.read, false
	}
	return u.read, true
}
