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
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/origin_archive"
)

// recallOnRead is a GET's request, already authorized, to recall its object
// should that turn out to be nearline.
type recallOnRead struct {
	svc    *origin_archive.Service
	reader *origin_archive.Reader
	opts   archive.RecallOptions
}

type recallOnReadKey struct{}

// checkRecallHeader looks for archive.RecallHeader on a GET of fedPath.  It
// returns the request to carry on with, or false if it has refused the GET:
// one that asks for a recall it may not have is refused even if the object
// proves to be online, so that whether it works does not depend on chance.
//
// The header is ignored where there is nothing to recall, or where the export
// does not allow it; a GET of a nearline object then gets the usual 409.
func checkRecallHeader(c *gin.Context, req *http.Request, fedPath string) (*http.Request, bool) {
	values := c.Request.Header.Values(archive.RecallHeader)
	if len(values) == 0 || archiveSvc == nil || !archiveSvc.RecallsOnRead(fedPath) {
		return req, true
	}
	opts, err := archive.ParseRecallOptions(values)
	if err != nil {
		archive.WriteProblem(c.Writer, archive.Problem{
			Title: "Bad request", Status: http.StatusBadRequest, Detail: err.Error(),
		})
		return nil, false
	}
	reader, err := archiveSvc.AuthorizeReader(extractTokens(c.Request), fedPath)
	if err != nil {
		writeRecallError(c.Writer, err)
		return nil, false
	}
	rc := &recallOnRead{svc: archiveSvc, reader: reader, opts: opts}
	return req.WithContext(context.WithValue(req.Context(), recallOnReadKey{}, rc)), true
}

// recallFromContext returns what checkRecallHeader left, or nil.
func recallFromContext(ctx context.Context) *recallOnRead {
	rc, _ := ctx.Value(recallOnReadKey{}).(*recallOnRead)
	return rc
}

// serve answers a GET that may recall its object: with the object if it is
// online, or once it has been recalled if the client waits long enough.
//
// While the client waits it gets interim 102 responses.  They keep the
// connection alive and say how the recall is going, and they leave the status
// of the final response to be decided by how the recall ends.
func (rr *recallOnRead) serve(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) {
	// Even a read of an online object counts: one that reads it whole
	// releases what was recalled for it.
	read := rr.svc.BeginRead(rr.reader)
	finished := false
	defer func() { read.Done(finished) }()

	cw := &countingWriter{ResponseWriter: w}
	if refused := tryObjectGet(cw, handler, req); !refused {
		finished = cw.sentWholeObject()
		return
	}
	if answeredFromMetadata(w, handler, req) {
		return
	}

	// Until there is a request to report on, interim responses only keep
	// the connection alive.
	err := read.Recall(req.Context(), rr.opts, func() { sendInterim(w, req, http.Header{}) })
	if err == nil {
		// Clients limit the total size of a response's headers, interim
		// ones included -- curl, to 300 KB -- so over a wait of hours
		// every byte counts.  Headers are therefore sent only when they
		// say something new.
		capability := read.Capability
		var last archive.RecallStatus
		err = read.Await(req.Context(), func(status archive.RecallStatus) {
			h := http.Header{}
			if status != last {
				h.Set(archive.RecallStatusHeader, status.String())
				last = status
			}
			if capability != "" {
				h.Set(archive.RequestCapabilityHeader, capability)
				capability = ""
			}
			sendInterim(w, req, h)
		})
	}
	if req.Context().Err() != nil {
		return // the client has gone; the recall carries on
	}
	if err == nil {
		cw := &countingWriter{ResponseWriter: w}
		if refused := tryObjectGet(cw, handler, req); !refused {
			finished = cw.sentWholeObject()
			return
		}
		// Online a moment ago, but no longer.
		err = &origin_archive.RequestError{
			Status: http.StatusConflict, Type: archive.ProblemNearline, Title: "Object is nearline",
			Detail: "The object was staged but has since left online storage.",
		}
	}

	var re *origin_archive.RequestError
	if errors.As(err, &re) && re.Type == archive.ProblemNearline {
		// Tell the client how to follow the request, if there is one.
		// The capability goes here as well as on the interim response,
		// since many clients discard those.
		if status, ok := read.Status(); ok {
			w.Header().Set(archive.RecallStatusHeader, status.String())
			if read.Capability != "" {
				w.Header().Set(archive.RequestCapabilityHeader, read.Capability)
				w.Header().Set("Cache-Control", "no-store")
			}
		}
		w.Header().Set(archive.LocalityHeader, archive.LocalityNearline.String())
	}
	writeRecallError(w, err)
}

// answeredFromMetadata answers a GET of a nearline object whose conditions or
// range mean it could never be answered with data: a 304, 412 or 416 needs no
// recall, and is answered now.  It reports whether it answered.
func answeredFromMetadata(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) bool {
	conditional := false
	for _, h := range []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Range"} {
		if req.Header.Get(h) != "" {
			conditional = true
			break
		}
	}
	if !conditional {
		return false
	}
	// A HEAD reads no data, so it may open a nearline object, and the
	// WebDAV handler checks it the same way as a GET.
	head := req.Clone(contextWithMetadataOnly(req.Context()))
	head.Method = http.MethodHead
	rec := &statusRecorder{header: http.Header{}}
	handler.ServeHTTP(rec, head)
	switch rec.status {
	case http.StatusNotModified, http.StatusPreconditionFailed, http.StatusRequestedRangeNotSatisfiable:
		maps.Copy(w.Header(), rec.header)
		w.WriteHeader(rec.status)
		return true
	}
	return false
}

// statusRecorder keeps a response's status and headers, and drops its body.
type statusRecorder struct {
	header http.Header
	status int
}

func (r *statusRecorder) Header() http.Header { return r.header }

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return len(b), nil
}

// writeRecallError answers a GET with the problem an error describes.
func writeRecallError(w http.ResponseWriter, err error) {
	var re *origin_archive.RequestError
	if errors.As(err, &re) {
		archive.WriteProblem(w, re.Problem())
		return
	}
	log.Errorf("Recalling an object to read it: %v", err)
	archive.WriteProblem(w, archive.Problem{Title: "Internal error", Status: http.StatusInternalServerError})
}

// sendInterim sends a 102 Processing response with the given headers and no
// others.
//
// It goes to the server's own ResponseWriter, because wrappers such as gin's
// take any status to be the final one.
func sendInterim(w http.ResponseWriter, req *http.Request, h http.Header) {
	if !req.ProtoAtLeast(1, 1) {
		return // HTTP/1.0 has no interim responses
	}
	for {
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		w = u.Unwrap()
	}
	// net/http sends whatever is in the header map, and the final
	// response's headers do not belong here.
	live := w.Header()
	final := maps.Clone(live)
	clear(live)
	maps.Copy(live, h)
	// Not flushed: a flush before the final status would send a 200.
	// net/http sends a 1xx at once anyway.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(origin_archive.WriteTimeout))
	w.WriteHeader(http.StatusProcessing)
	_ = rc.SetWriteDeadline(time.Time{})
	clear(live)
	maps.Copy(live, final)
}

// countingWriter notes the status and length of a response.
type countingWriter struct {
	http.ResponseWriter
	status  int
	written int64
}

func (w *countingWriter) WriteHeader(code int) {
	if w.status == 0 && code >= http.StatusOK {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *countingWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.written += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// sentWholeObject reports whether the response was the whole object, and was
// sent in full.
func (w *countingWriter) sentWholeObject() bool {
	length, err := strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64)
	return err == nil && w.status == http.StatusOK && w.written == length
}
