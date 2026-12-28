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
	"net/url"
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
	// url is the GET's own URL, for the client to read again.
	url string
}

type recallOnReadKey struct{}

// archiveServiceKey is where withArchiveService leaves the archive service in
// a request's gin context.
const archiveServiceKey = "origin_serve.archiveService"

// withArchiveService gives the handlers of an export's requests the origin's
// archive service.  The service is the handlers' own, given to them when they
// are mounted, so a request never looks for it anywhere shared.
func withArchiveService(svc *origin_archive.Service) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(archiveServiceKey, svc)
		c.Next()
	}
}

// archiveService returns the archive service withArchiveService gave a
// request's handlers, or nil.
func archiveService(c *gin.Context) *origin_archive.Service {
	v, _ := c.Get(archiveServiceKey)
	svc, _ := v.(*origin_archive.Service)
	return svc
}

// checkRecallHeader looks for archive.RecallHeader on a GET of fedPath.  It
// returns the request to carry on with, or false if it has refused the GET:
// one that asks for a recall it may not have is refused even if the object
// proves to be online, so that whether it works does not depend on chance.
//
// The header is ignored where there is nothing to recall, or where the export
// does not allow it; a GET of a nearline object then gets the usual 409.
func checkRecallHeader(c *gin.Context, req *http.Request, fedPath string) (*http.Request, bool) {
	values := c.Request.Header.Values(archive.RecallHeader)
	svc := archiveService(c)
	if len(values) == 0 || svc == nil || !svc.RecallsOnRead(fedPath) {
		return req, true
	}
	opts, err := archive.ParseRecallOptions(values)
	if err != nil {
		archive.WriteProblem(c.Writer, archive.Problem{
			Title: "Bad request", Status: http.StatusBadRequest, Detail: err.Error(),
		})
		return nil, false
	}
	reader, err := svc.AuthorizeReader(extractTokens(c.Request), fedPath)
	if err != nil {
		writeRecallError(c.Writer, err)
		return nil, false
	}
	rc := &recallOnRead{svc: svc, reader: reader, opts: opts, url: requestURL(c.Request)}
	return req.WithContext(context.WithValue(req.Context(), recallOnReadKey{}, rc)), true
}

// recallFromContext returns what checkRecallHeader left, or nil.
func recallFromContext(ctx context.Context) *recallOnRead {
	rc, _ := ctx.Value(recallOnReadKey{}).(*recallOnRead)
	return rc
}

// serve answers a GET that may recall its object: with the object if it is
// online, and otherwise by starting or joining the reader's recall of it and
// refusing the GET at once with the nearline problem.  The refusal names the
// request, carries its manage capability for the read that created it, and
// says when to read again, so that a client may poll by reading, or follow
// the request's events and read once it completes.
func (rr *recallOnRead) serve(w http.ResponseWriter, handler *webdav.Handler, req *http.Request) {
	// Even a read of an online object counts: one that reads it whole
	// releases what was recalled for it.
	read := rr.svc.BeginRead(rr.reader)
	finished := false
	defer func() { read.Done(finished) }()

	cw := &countingWriter{ResponseWriter: w}
	if refused := tryWebDAVStreaming(cw, handler, req); !refused {
		finished = cw.sentWholeObject()
		return
	}
	if answeredFromMetadata(w, handler, req) {
		return
	}

	err := read.Recall(req.Context(), rr.opts)
	if err == nil {
		err = read.Check(req.Context())
	}
	if req.Context().Err() != nil {
		return // the client has gone; the recall carries on
	}
	if err == nil {
		// Online already, as an object the archive had just brought
		// back for another request may be.
		cw := &countingWriter{ResponseWriter: w}
		if refused := tryWebDAVStreaming(cw, handler, req); !refused {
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
		// Tell the client how to follow the request, if there is one,
		// and when reading again might find the object online.
		if status, ok := read.Status(); ok {
			w.Header().Set(archive.RecallStatusHeader, status.String())
			if read.Capability != "" {
				w.Header().Set(archive.RequestCapabilityHeader, read.Capability)
				w.Header().Set("Cache-Control", "no-store")
			}
			w.Header().Set("Location", rr.url)
			w.Header().Set("Retry-After", strconv.FormatInt(int64(rr.svc.RetryAfter()/time.Second), 10))
		}
		w.Header().Set(archive.LocalityHeader, archive.LocalityNearline.String())
	}
	writeRecallError(w, err)
}

// requestURL is the absolute URL a request was made to, less any token in
// its query: a response header is no place for a credential, and the client
// has its own.
func requestURL(req *http.Request) string {
	scheme := "https"
	if req.TLS == nil {
		scheme = "http"
	}
	u := &url.URL{Scheme: scheme, Host: req.Host, Path: req.URL.Path, RawPath: req.URL.RawPath}
	if q := req.URL.Query(); len(q) > 0 {
		q.Del("authz")
		q.Del("access_token")
		u.RawQuery = q.Encode()
	}
	return u.String()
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
