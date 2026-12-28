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
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

// StatusError is an error that chooses the HTTP status a plugin answers
// with.  Return one (as a *StatusError, possibly wrapped) from any method of
// the filesystem or of the extension interfaces.
//
// Without it, the WebDAV server underneath answers 404 for any error opening
// a file and 405 for any error from a stat, whatever went wrong.  A 404 is
// worse than an error: a cache in front of the origin may remember it as
// "no such object" long after the real cause has passed.  So report a
// transient failure of the storage, such as a rate limit or an outage, as
// 503 (or 429) with a RetryAfter, and a refusal as 403.  The origin passes
// 403, 429 and 503 on to its clients, with Retry-After.
//
// An error that wraps os.ErrPermission, and is no StatusError, is answered
// with 403.
type StatusError struct {
	// Code is the HTTP status to answer with, 400 through 599.  Any other
	// value is ignored, leaving the status the error would otherwise get.
	Code int
	// RetryAfter, when positive, is sent as Retry-After, rounded up to
	// whole seconds.
	RetryAfter time.Duration
	// Err is the underlying error.  Its message is the response body.
	Err error
}

func (e *StatusError) Error() string {
	if e.Err == nil {
		return http.StatusText(e.Code)
	}
	return e.Err.Error()
}

func (e *StatusError) Unwrap() error { return e.Err }

// statusFor returns the status an error from the plugin's filesystem asks
// for, if it asks for one.
func statusFor(err error) (code int, retryAfter time.Duration, ok bool) {
	if err == nil {
		return 0, 0, false
	}
	var se *StatusError
	if errors.As(err, &se) && se.Code >= 400 && se.Code <= 599 {
		return se.Code, se.RetryAfter, true
	}
	if errors.Is(err, os.ErrPermission) {
		return http.StatusForbidden, 0, true
	}
	return 0, 0, false
}

// writeError answers a request that failed with err.  A StatusError, or a
// permission error, chooses the status; otherwise a missing object is a 404
// and anything else a 500.
func writeError(w http.ResponseWriter, err error) {
	code, retryAfter, ok := statusFor(err)
	switch {
	case ok:
	case errors.Is(err, os.ErrNotExist):
		code = http.StatusNotFound
	default:
		code = http.StatusInternalServerError
	}
	setRetryAfter(w.Header(), retryAfter)
	http.Error(w, err.Error(), code)
}

// setRetryAfter sets Retry-After to d, rounded up to whole seconds, when d
// is positive.
func setRetryAfter(h http.Header, d time.Duration) {
	if d > 0 {
		h.Set("Retry-After", strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10))
	}
}

// maxHeldBody bounds the error body statusWriter holds back.  The WebDAV
// handler's own error bodies are a status text or a short message.
const maxHeldBody = 64 << 10

// statusWriter passes a successful response through as it is written, but
// holds back an error status, and its short body, until the WebDAV handler
// has returned.  By then the handler has said which error it failed with,
// and finish can replace the status the handler chose.
type statusWriter struct {
	http.ResponseWriter
	held   int // the error status held back, or 0
	body   []byte
	passed bool // a status has gone to the client
}

func (w *statusWriter) WriteHeader(code int) {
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

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.passed && w.held == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.held != 0 {
		if len(w.body)+len(b) <= maxHeldBody {
			w.body = append(w.body, b...)
			return len(b), nil
		}
		w.release()
	}
	return w.ResponseWriter.Write(b)
}

// ReadFrom keeps the server's own ReadFrom, and with it sendfile, for a
// body streamed from a file.
func (w *statusWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.held == 0 {
		if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
			if !w.passed {
				w.WriteHeader(http.StatusOK)
			}
			return rf.ReadFrom(r)
		}
	}
	return io.Copy(writerOnly{w}, r)
}

func (w *statusWriter) Flush() {
	if w.held != 0 {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the server's writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// release sends the held status and body unchanged.
func (w *statusWriter) release() {
	code := w.held
	w.held, w.passed = 0, true
	w.ResponseWriter.WriteHeader(code)
	if len(w.body) > 0 {
		_, _ = w.ResponseWriter.Write(w.body)
	}
	w.body = nil
}

// finish completes a response whose handler failed with err (nil if it did
// not say).  A held error status is replaced by the one err asks for.
func (w *statusWriter) finish(err error) {
	if w.held == 0 {
		return
	}
	code, retryAfter, ok := statusFor(err)
	if !ok || code == w.held {
		if ok {
			setRetryAfter(w.Header(), retryAfter)
		}
		w.release()
		return
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	setRetryAfter(h, retryAfter)
	w.held, w.passed, w.body = 0, true, nil
	w.ResponseWriter.WriteHeader(code)
	_, _ = io.WriteString(w.ResponseWriter, err.Error()+"\n")
}

// writerOnly hides a writer's ReadFrom, so io.Copy does not call it back.
type writerOnly struct{ io.Writer }
