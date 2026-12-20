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

package origin_serve

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/studio-b12/gowebdav"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/origin_archive"
)

// upstreamStatusError reports that the storage behind an export refused or
// failed a request, with the status the origin answers its client with.
//
// golang.org/x/net/webdav answers 404 for any failed open and 404 or 405 for
// any failed stat.  A 404 is the one answer that must not stand in for a
// failure: a cache remembers it as "no such object", so a rate limit or an
// outage reported as one outlives the rate limit or the outage.  A backend
// that learns from its storage that a read failed for another reason returns
// this error, and serveWebDAV and serveWebDAVStreaming put its status in
// place of the WebDAV handler's.
type upstreamStatusError struct {
	status     int
	retryAfter time.Duration
	err        error
}

func (e *upstreamStatusError) Error() string { return e.err.Error() }
func (e *upstreamStatusError) Unwrap() error { return e.err }

// HTTPStatusCode implements server_utils.HTTPStatusCoder.
func (e *upstreamStatusError) HTTPStatusCode() int { return e.status }

// clientStatusForUpstream returns the status the origin answers with when
// its storage answered code, or 0 when the WebDAV handler's choice may stand.
//
// A refusal stays a refusal: 401 too, since what the storage refused is the
// origin's credential, or a client token the origin already accepted.  A
// rate limit or an outage is passed on as such, so the client and any cache
// in between know to come back; any other server error is the storage's
// failure, which to the client is a bad gateway.
func clientStatusForUpstream(code int) int {
	switch {
	case code == http.StatusUnauthorized, code == http.StatusForbidden:
		return http.StatusForbidden
	case code == http.StatusTooManyRequests, code == http.StatusServiceUnavailable:
		return code
	case code >= 500 && code <= 599:
		return http.StatusBadGateway
	}
	return 0
}

// upstreamError returns err, carrying the status a client should see when
// the storage answered code with header.  It returns err unchanged when code
// needs no status of its own.
func upstreamError(code int, header http.Header, err error) error {
	status := clientStatusForUpstream(code)
	if status == 0 {
		return err
	}
	var retryAfter time.Duration
	if header != nil {
		retryAfter = parseRetryAfter(header.Get("Retry-After"), time.Now())
	}
	return &upstreamStatusError{status: status, retryAfter: retryAfter, err: err}
}

// upstreamResponseError is the error for a response from the storage that is
// neither the success the caller wanted nor a 404, which callers turn into
// os.ErrNotExist themselves.
func upstreamResponseError(resp *http.Response, what string) error {
	return upstreamError(resp.StatusCode, resp.Header,
		fmt.Errorf("%s failed with status %d", what, resp.StatusCode))
}

// upstreamTransportError is the error for a request that got no answer from
// the storage at all.  status is what a client is told: the storage is down
// (503) for a local plugin, which restarts; a bad gateway (502) otherwise.
//
// Left alone, such an error reaches the WebDAV handler as an open failure, a
// 404, and a dial to a plugin's missing socket even wraps os.ErrNotExist.
func upstreamTransportError(status int, err error) error {
	return &upstreamStatusError{status: status, err: err}
}

// davError converts a failure gowebdav reports, which keeps the status of
// the storage's answer but none of its headers.
func davError(err error) error {
	var se gowebdav.StatusError
	if errors.As(err, &se) {
		return upstreamError(se.Status, nil, err)
	}
	return err
}

// parseRetryAfter returns the delay a Retry-After value asks for, in either
// of its forms (seconds, or an HTTP date), or 0 if it asks for none.
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 || secs > int64(365*24*time.Hour/time.Second) {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// retryAfterForBackendError returns the Retry-After an error carries.
func retryAfterForBackendError(err error) time.Duration {
	var use *upstreamStatusError
	if errors.As(err, &use) {
		return use.retryAfter
	}
	return 0
}

// setRetryAfter sets Retry-After to d, rounded up to whole seconds, when d
// is positive.
func setRetryAfter(h http.Header, d time.Duration) {
	if d > 0 {
		h.Set("Retry-After", strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10))
	}
}

// maxHeldErrorBody bounds the error body errorStatusWriter holds back.  The
// WebDAV handler's error bodies are a status text or a short message.
const maxHeldErrorBody = 64 << 10

// errorStatusWriter passes a successful response through as it is written,
// but holds back an error status, and its short body, until the WebDAV
// handler has returned.  The handler reports the error behind a failure only
// after it has written the status, so holding the status is what lets
// serveWebDAVStreaming replace it.
type errorStatusWriter struct {
	http.ResponseWriter
	held   int // the error status held back, or 0
	body   []byte
	passed bool // a final status has gone to the client
}

func (w *errorStatusWriter) WriteHeader(code int) {
	if w.passed || w.held != 0 {
		return
	}
	if code >= 400 {
		w.held = code
		return
	}
	if code >= 200 {
		w.passed = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *errorStatusWriter) Write(b []byte) (int, error) {
	if !w.passed && w.held == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.held != 0 {
		if len(w.body)+len(b) <= maxHeldErrorBody {
			w.body = append(w.body, b...)
			return len(b), nil
		}
		w.release()
	}
	return w.ResponseWriter.Write(b)
}

func (w *errorStatusWriter) Flush() {
	if w.held != 0 {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *errorStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// release sends the held status and body unchanged.
func (w *errorStatusWriter) release() {
	code := w.held
	w.held, w.passed = 0, true
	w.ResponseWriter.WriteHeader(code)
	if len(w.body) > 0 {
		_, _ = w.ResponseWriter.Write(w.body)
	}
	w.body = nil
}

// finish completes the response, sending status in place of a held error
// status when status is nonzero.
func (w *errorStatusWriter) finish(status int, retryAfter time.Duration) {
	if w.held == 0 {
		return
	}
	if status == 0 || status == w.held {
		if status != 0 {
			setRetryAfter(w.Header(), retryAfter)
		}
		w.release()
		return
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	setRetryAfter(h, retryAfter)
	w.held, w.passed, w.body = 0, true, nil
	w.ResponseWriter.WriteHeader(status)
	_, _ = io.WriteString(w.ResponseWriter, http.StatusText(status))
}

// serveWebDAVStreaming serves req with handler, correcting the status of a
// failure as serveWebDAV does, for a response that cannot be held back
// whole: a GET streams the object, and a PROPFIND may list a subtree.  Only
// an error response is held, and the WebDAV handler's are short.
//
// A GET of an object whose data is nearline recalls it, if the client asked
// for that and may (see checkRecallHeader), and is otherwise refused with
// 409 Conflict and a problem document.
func serveWebDAVStreaming(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) {
	if recall := recallFromContext(req.Context()); recall != nil {
		recall.serve(w, handler, req)
		return
	}
	if nearline := tryWebDAVStreaming(w, handler, req); nearline {
		writeNearlineProblem(w)
	}
}

// tryWebDAVStreaming is serveWebDAVStreaming without the nearline handling:
// if the object proves to be nearline it returns true having sent nothing,
// and with the response headers as they were.  Only a read of an object's
// data fails so; HEAD and PROPFIND open it for its metadata alone.
func tryWebDAVStreaming(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) (nearline bool) {
	var captured error
	perRequest := *handler
	perRequest.Logger = func(r *http.Request, err error) {
		if err != nil {
			captured = err
		}
		if handler.Logger != nil {
			handler.Logger(r, err)
		}
	}
	before := maps.Clone(w.Header())
	ew := &errorStatusWriter{ResponseWriter: w}
	perRequest.ServeHTTP(ew, req)
	if ew.held == 0 || captured == nil {
		ew.finish(0, 0)
		return false
	}
	if errors.Is(captured, archive.ErrNearline) {
		log.Debugf("Refusing %s of %s: %v", req.Method, req.URL.Path, captured)
		ew.held, ew.passed, ew.body = 0, true, nil
		clear(w.Header())
		maps.Copy(w.Header(), before)
		return true
	}
	if errors.Is(captured, origin_archive.ErrUnavailable) {
		// The archive could not say whether the object is online, so it
		// is not read: the webdav handler's 404 would be a lie.
		log.Warningf("Refusing %s of %s: %v", req.Method, req.URL.Path, captured)
		ew.held, ew.passed, ew.body = 0, true, nil
		clear(w.Header())
		maps.Copy(w.Header(), before)
		archive.WriteProblem(w, archive.Problem{
			Title:  "Archive unavailable",
			Status: http.StatusServiceUnavailable,
			Detail: "The archive cannot say whether the object can be read now; try again later.",
		})
		return false
	}
	ew.finish(statusForBackendError(captured, false), retryAfterForBackendError(captured))
	return false
}
