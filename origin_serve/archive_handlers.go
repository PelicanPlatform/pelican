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
	"encoding/json"
	"errors"
	"net/http"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
)

// problemDetails is an RFC 9457 problem document.
type problemDetails struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// serveObjectGet runs the WebDAV handler for a GET of a backend that may hold
// nearline objects, answering 409 Conflict with a problem document when the
// object's data must be recalled before it can be read.
//
// webdav.Handler reports any failure to open the object as 404 and hands the
// real error only to its Logger, after it has written the status.  Statuses of
// 400 and above are therefore held until the handler returns, when the error
// is known; everything else streams straight through, so a successful GET is
// not buffered.
func serveObjectGet(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) {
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

	hw := &errorHoldingWriter{ResponseWriter: w}
	perRequest.ServeHTTP(hw, req)
	if hw.held == 0 {
		return
	}
	if errors.Is(captured, archive.ErrNearline) {
		log.Debugf("Refusing GET of %s: %v", req.URL.Path, captured)
		writeNearlineProblem(w)
		return
	}
	hw.release()
}

// writeNearlineProblem answers a read of an object whose data is not online.
//
// The locality header goes on this response whether or not the export reports
// locality otherwise: it is how a client tells this 409 from any other.
func writeNearlineProblem(w http.ResponseWriter) {
	h := w.Header()
	h.Del("Content-Length")
	h.Del("ETag")
	h.Del("Last-Modified")
	h.Set("Content-Type", "application/problem+json")
	h.Set(archive.LocalityHeader, archive.LocalityNearline.String())
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(problemDetails{
		Type:   archive.ProblemNearline,
		Title:  "Object is nearline",
		Status: http.StatusConflict,
		Detail: "The object's data is in archival storage and must be staged before it can be read.",
	})
}

// errorHoldingWriter passes a response through unless its status is an error,
// in which case it holds the status and body until release is called, so the
// caller can replace them.
type errorHoldingWriter struct {
	http.ResponseWriter
	// held is the error status being held, or 0.
	held int
	// wrote is true once a status has gone through to the client.
	wrote bool
	buf   []byte
}

func (w *errorHoldingWriter) WriteHeader(code int) {
	if w.held != 0 || w.wrote {
		return
	}
	if code >= http.StatusBadRequest {
		w.held = code
		return
	}
	// 1xx responses are interim; the final status is still to come.
	if code >= http.StatusOK {
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *errorHoldingWriter) Write(b []byte) (int, error) {
	if w.held != 0 {
		w.buf = append(w.buf, b...)
		return len(b), nil
	}
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the client, except while an error is held.
func (w *errorHoldingWriter) Flush() {
	if w.held != 0 {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *errorHoldingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// release sends the held status and body.
func (w *errorHoldingWriter) release() {
	if w.held == 0 {
		return
	}
	w.ResponseWriter.WriteHeader(w.held)
	if len(w.buf) > 0 {
		_, _ = w.ResponseWriter.Write(w.buf)
	}
	w.held = 0
	w.wrote = true
}
