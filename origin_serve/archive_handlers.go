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
	"maps"
	"net/http"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/origin_archive"
)

// serveObjectGet runs the WebDAV handler for a GET of a backend that may hold
// nearline objects.  If the object's data must be recalled before it can be
// read, it has that done if the client asked for it and may, and otherwise
// answers 409 Conflict with a problem document.
func serveObjectGet(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) {
	if recall := recallFromContext(req.Context()); recall != nil {
		recall.serve(w, handler, req)
		return
	}
	if refused := tryObjectGet(w, handler, req); refused {
		writeNearlineProblem(w)
	}
}

// tryObjectGet runs the WebDAV handler for a GET, unless the object proves to
// be nearline, in which case it returns true having sent nothing and left the
// response headers as they were.
//
// webdav.Handler reports any failure to open the object as 404 and hands the
// real error only to its Logger, after it has written the status.  Statuses of
// 400 and above are therefore held until the handler returns, when the error
// is known; everything else streams straight through, so a successful GET is
// not buffered.
func tryObjectGet(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) (nearline bool) {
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
	hw := &errorHoldingWriter{ResponseWriter: w}
	perRequest.ServeHTTP(hw, req)
	if hw.held == 0 {
		return false
	}
	if errors.Is(captured, archive.ErrNearline) {
		log.Debugf("Refusing GET of %s: %v", req.URL.Path, captured)
		clear(w.Header())
		maps.Copy(w.Header(), before)
		return true
	}
	if errors.Is(captured, origin_archive.ErrUnavailable) {
		// The archive could not say whether the object is online, so it
		// is not read: the webdav handler's 404 would be a lie.
		log.Warningf("Refusing GET of %s: %v", req.URL.Path, captured)
		clear(w.Header())
		maps.Copy(w.Header(), before)
		archive.WriteProblem(w, archive.Problem{
			Title:  "Archive unavailable",
			Status: http.StatusServiceUnavailable,
			Detail: "The archive cannot say whether the object can be read now; try again later.",
		})
		return false
	}
	hw.release()
	return false
}

// countNearlineRefusal counts a GET of an export that was answered with the
// nearline problem, whichever way the handlers came to it.
func countNearlineRefusal(c *gin.Context, export string) {
	if c.Writer.Status() == http.StatusConflict && c.Writer.Header().Get(archive.LocalityHeader) == archive.LocalityNearline.String() {
		metrics.OriginArchiveNearlineRefusals.WithLabelValues(export).Inc()
	}
}

// writeNearlineProblem answers a read of an object whose data is not online.
//
// The locality header goes on this response whether or not the export reports
// locality otherwise: it is how a client tells this 409 from any other.
func writeNearlineProblem(w http.ResponseWriter) {
	w.Header().Set(archive.LocalityHeader, archive.LocalityNearline.String())
	archive.WriteProblem(w, archive.Problem{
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
