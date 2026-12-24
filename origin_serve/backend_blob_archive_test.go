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
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
)

// ---------------------------------------------------------------------------
// fakeGlacier: just enough of the S3 REST API, path-style, to exercise
// archive storage classes.  An object in GLACIER or DEEP_ARCHIVE whose
// x-amz-restore does not say a restore has finished refuses GET with
// InvalidObjectState, as S3 and Versity's gateway both do.
// ---------------------------------------------------------------------------

type fakeS3Object struct {
	body         []byte
	storageClass string
	restore      string
	contentType  string
	mod          time.Time
}

func (o *fakeS3Object) etag() string {
	sum := md5.Sum(o.body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (o *fakeS3Object) readable() bool {
	switch o.storageClass {
	case "GLACIER", "DEEP_ARCHIVE":
		return strings.Contains(o.restore, `ongoing-request="false"`)
	}
	return true
}

type fakeGlacier struct {
	bucket string

	mu      sync.Mutex
	objects map[string]*fakeS3Object
	// restores lists the keys asked to be restored.
	restores []string
}

func newFakeGlacier(t *testing.T, bucket string) (*fakeGlacier, *httptest.Server) {
	f := &fakeGlacier{bucket: bucket, objects: map[string]*fakeS3Object{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeGlacier) put(key string, o *fakeS3Object) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o.mod.IsZero() {
		o.mod = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	}
	f.objects[key] = o
}

func (f *fakeGlacier) get(key string) (*fakeS3Object, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[key]
	if !ok {
		return nil, false
	}
	snapshot := *o
	return &snapshot, true
}

func (f *fakeGlacier) restored() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.restores)
}

// finishRestore brings an object online, if its restore has been asked for.
func (f *fakeGlacier) finishRestore(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.objects[key]
	if o.restore == "" {
		return false
	}
	o.restore = restoredHeader
	return true
}

func (f *fakeGlacier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != f.bucket {
		s3Error(w, http.StatusNotFound, "NoSuchBucket", "no such bucket")
		return
	}
	if key == "" {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			f.list(w, r)
		default:
			s3Error(w, http.StatusNotImplemented, "NotImplemented", r.Method)
		}
		return
	}

	switch r.Method {
	case http.MethodPost:
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.objects[key]
		if _, restore := r.URL.Query()["restore"]; !restore || !ok {
			s3Error(w, http.StatusNotFound, "NoSuchKey", "no such key")
			return
		}
		o.restore = `ongoing-request="true"`
		f.restores = append(f.restores, key)
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			s3Error(w, http.StatusBadRequest, "IncompleteBody", err.Error())
			return
		}
		o := &fakeS3Object{body: body, contentType: r.Header.Get("Content-Type"), mod: time.Now().UTC()}
		f.put(key, o)
		w.Header().Set("ETag", o.etag())
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		f.mu.Lock()
		delete(f.objects, key)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodHead, http.MethodGet:
		o, ok := f.get(key)
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			s3Error(w, http.StatusNotFound, "NoSuchKey", "no such key")
			return
		}
		h := w.Header()
		if o.storageClass != "" && o.storageClass != "STANDARD" {
			h.Set("x-amz-storage-class", o.storageClass)
		}
		if o.restore != "" {
			h.Set("x-amz-restore", o.restore)
		}
		if r.Method == http.MethodGet && !o.readable() {
			s3Error(w, http.StatusForbidden, "InvalidObjectState", "The operation is not valid for the object's storage class")
			return
		}
		h.Set("ETag", o.etag())
		h.Set("Last-Modified", o.mod.Format(http.TimeFormat))
		h.Set("Accept-Ranges", "bytes")
		if o.contentType != "" {
			h.Set("Content-Type", o.contentType)
		}
		start, end := int64(0), int64(len(o.body))-1
		status := http.StatusOK
		if rng := r.Header.Get("Range"); rng != "" && r.Method == http.MethodGet {
			spec := strings.TrimPrefix(rng, "bytes=")
			a, b, _ := strings.Cut(spec, "-")
			start, _ = strconv.ParseInt(a, 10, 64)
			if b != "" {
				end, _ = strconv.ParseInt(b, 10, 64)
			}
			if end >= int64(len(o.body)) {
				end = int64(len(o.body)) - 1
			}
			h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(o.body)))
			status = http.StatusPartialContent
		}
		h.Set("Content-Length", strconv.FormatInt(end-start+1, 10))
		w.WriteHeader(status)
		if r.Method == http.MethodGet && end >= start {
			_, _ = w.Write(o.body[start : end+1])
		}
	default:
		s3Error(w, http.StatusNotImplemented, "NotImplemented", r.Method)
	}
}

type fakeListResult struct {
	XMLName        xml.Name          `xml:"ListBucketResult"`
	Name           string            `xml:"Name"`
	Prefix         string            `xml:"Prefix"`
	Delimiter      string            `xml:"Delimiter,omitempty"`
	KeyCount       int               `xml:"KeyCount"`
	MaxKeys        int               `xml:"MaxKeys"`
	IsTruncated    bool              `xml:"IsTruncated"`
	Contents       []fakeListObject  `xml:"Contents"`
	CommonPrefixes []fakeListCPrefix `xml:"CommonPrefixes"`
}

type fakeListObject struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int    `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type fakeListCPrefix struct {
	Prefix string `xml:"Prefix"`
}

func (f *fakeGlacier) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prefix, delim := q.Get("prefix"), q.Get("delimiter")

	f.mu.Lock()
	keys := make([]string, 0, len(f.objects))
	for k := range f.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := fakeListResult{Name: f.bucket, Prefix: prefix, Delimiter: delim, MaxKeys: 1000}
	seen := map[string]bool{}
	for _, k := range keys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if delim != "" {
			if i := strings.Index(rest, delim); i >= 0 {
				cp := prefix + rest[:i+len(delim)]
				if !seen[cp] {
					seen[cp] = true
					res.CommonPrefixes = append(res.CommonPrefixes, fakeListCPrefix{Prefix: cp})
				}
				continue
			}
		}
		o := f.objects[k]
		class := o.storageClass
		if class == "" {
			class = "STANDARD"
		}
		res.Contents = append(res.Contents, fakeListObject{
			Key:          k,
			LastModified: o.mod.Format("2006-01-02T15:04:05.000Z"),
			ETag:         o.etag(),
			Size:         len(o.body),
			StorageClass: class,
		})
	}
	f.mu.Unlock()
	res.KeyCount = len(res.Contents) + len(res.CommonPrefixes)

	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(res)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const restoredHeader = `ongoing-request="false", expiry-date="Fri, 21 Dec 2040 00:00:00 GMT"`

// newArchiveTestEngine serves two exports of the same fake bucket: /archive
// with an Archive block, and /plain without one.
// newSeededFakeGlacier serves a bucket "tapes" holding one object in each
// interesting state.
func newSeededFakeGlacier(t *testing.T) (*fakeGlacier, *httptest.Server) {
	fake, srv := newFakeGlacier(t, "tapes")
	fake.put("cold", &fakeS3Object{body: []byte("cold data"), storageClass: "GLACIER", contentType: "application/x-cold"})
	fake.put("staging", &fakeS3Object{body: []byte("staging data"), storageClass: "DEEP_ARCHIVE", restore: `ongoing-request="true"`})
	fake.put("thawed", &fakeS3Object{body: []byte("thawed data"), storageClass: "GLACIER", restore: restoredHeader})
	fake.put("warm", &fakeS3Object{body: []byte("warm data")})
	return fake, srv
}

// newArchiveBlobBackend opens the fake's bucket.
func newArchiveBlobBackend(t *testing.T, serviceURL string, reportLocality bool) *blobBackend {
	be, err := newBlobBackend(BlobBackendOptions{
		ServiceURL:     serviceURL,
		Region:         "us-east-1",
		Bucket:         "tapes",
		AccessKey:      "AKID",
		SecretKey:      "SECRET",
		ReportLocality: reportLocality,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = be.Close() })
	return be
}

func newArchiveTestEngine(t *testing.T) (*gin.Engine, *fakeGlacier) {
	verifyNoLeaks(t)
	gin.SetMode(gin.TestMode)
	fake, srv := newSeededFakeGlacier(t)

	engine := gin.New()
	for _, export := range []struct {
		prefix         string
		reportLocality bool
	}{{"/archive", true}, {"/plain", false}} {
		be := newArchiveBlobBackend(t, srv.URL, export.reportLocality)

		handler := &webdav.Handler{
			FileSystem: be.FileSystem(),
			LockSystem: webdav.NewMemLS(),
			Prefix:     export.prefix,
		}
		handle := exportRequestHandler(be, handler, export.prefix, export.prefix)
		group := engine.Group(export.prefix)
		group.Any("/*path", handle)
		group.Handle("PROPFIND", "/*path", handle)
		group.Handle("PROPPATCH", "/*path", handle)
		group.Handle("MOVE", "/*path", handle)
	}
	return engine, fake
}

func serveArchiveRequest(engine *gin.Engine, method, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func TestArchiveNearlineGetIsRefused(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	// The 409 and its locality header are the same whether or not the
	// export reports locality: a client must always be able to tell why.
	for _, target := range []string{"/archive/cold", "/archive/staging", "/plain/cold"} {
		t.Run(target, func(t *testing.T) {
			rec := serveArchiveRequest(engine, http.MethodGet, target, nil, nil)
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
			assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))

			var problem archive.Problem
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem), rec.Body.String())
			assert.Equal(t, archive.ProblemNearline, problem.Type)
			assert.Equal(t, http.StatusConflict, problem.Status)
			assert.NotEmpty(t, problem.Title)
		})
	}
}

func TestArchiveOnlineGet(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	tests := []struct {
		target   string
		body     string
		locality string
	}{
		{"/archive/warm", "warm data", "online"},
		{"/archive/thawed", "thawed data", "online, nearline"},
		{"/plain/warm", "warm data", ""},
		{"/plain/thawed", "thawed data", ""},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			rec := serveArchiveRequest(engine, http.MethodGet, tt.target, nil, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, tt.body, rec.Body.String())
			assert.Equal(t, tt.locality, rec.Header().Get(archive.LocalityHeader))
		})
	}

	// A ranged read streams through the error-holding writer untouched.
	rec := serveArchiveRequest(engine, http.MethodGet, "/archive/thawed", nil, map[string]string{"Range": "bytes=2-4"})
	require.Equal(t, http.StatusPartialContent, rec.Code, rec.Body.String())
	assert.Equal(t, "awe", rec.Body.String())
	assert.Equal(t, "online, nearline", rec.Header().Get(archive.LocalityHeader))
}

// TestArchiveGetErrorsPassThrough checks that holding an error status to look
// for a nearline object does not change any other error.
func TestArchiveGetErrorsPassThrough(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	rec := serveArchiveRequest(engine, http.MethodGet, "/archive/missing", nil, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Empty(t, rec.Header().Get(archive.LocalityHeader))

	rec = serveArchiveRequest(engine, http.MethodGet, "/archive/warm", nil, map[string]string{"Range": "bytes=100-"})
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, rec.Code)
}

func TestArchiveHead(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	tests := []struct {
		target      string
		length      string
		contentType string
		locality    string
	}{
		// A nearline object exists, so HEAD succeeds -- before archive
		// support it was reported as 404 -- and describes it from its
		// metadata alone.
		{"/archive/cold", "9", "application/x-cold", "nearline"},
		{"/archive/staging", "12", "application/octet-stream", "nearline"},
		{"/archive/thawed", "11", "", "online, nearline"},
		{"/archive/warm", "9", "", "online"},
		{"/plain/cold", "9", "application/x-cold", ""},
		{"/plain/warm", "9", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			rec := serveArchiveRequest(engine, http.MethodHead, tt.target, nil, nil)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, tt.length, rec.Header().Get("Content-Length"))
			assert.NotEmpty(t, rec.Header().Get("ETag"))
			if tt.contentType != "" {
				assert.Equal(t, tt.contentType, rec.Header().Get("Content-Type"))
			}
			assert.Equal(t, tt.locality, rec.Header().Get(archive.LocalityHeader))
		})
	}
}

// multistatus is the part of a PROPFIND response these tests read.
type multistatus struct {
	Responses []struct {
		Href      string `xml:"DAV: href"`
		Propstats []struct {
			Status string `xml:"DAV: status"`
			Prop   struct {
				Locality *string `xml:"https://pelicanplatform.org/webdav locality"`
				Length   string  `xml:"DAV: getcontentlength"`
			} `xml:"DAV: prop"`
		} `xml:"DAV: propstat"`
	} `xml:"DAV: response"`
}

// propfindLocalities returns, for each member of a PROPFIND response, its
// locality property ("-" when absent).
func propfindLocalities(t *testing.T, body []byte) map[string]string {
	var ms multistatus
	require.NoError(t, xml.Unmarshal(body, &ms), string(body))
	out := map[string]string{}
	for _, r := range ms.Responses {
		loc := "-"
		for _, ps := range r.Propstats {
			if ps.Prop.Locality != nil {
				loc = *ps.Prop.Locality
			}
		}
		out[r.Href] = loc
	}
	return out
}

func TestArchivePropfind(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	rec := serveArchiveRequest(engine, "PROPFIND", "/archive/", nil, map[string]string{"Depth": "1"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.Equal(t, map[string]string{
		"/archive/":        "-",
		"/archive/cold":    "nearline",
		"/archive/staging": "nearline",
		"/archive/thawed":  "online, nearline",
		"/archive/warm":    "online",
	}, propfindLocalities(t, rec.Body.Bytes()))
	// One PROPFIND opens every member; none of them may leak onto the
	// response itself.
	assert.Empty(t, rec.Header().Get(archive.LocalityHeader))

	// The property can be asked for by name.
	propBody := `<?xml version="1.0"?><D:propfind xmlns:D="DAV:" xmlns:P="https://pelicanplatform.org/webdav"><D:prop><P:locality/></D:prop></D:propfind>`
	rec = serveArchiveRequest(engine, "PROPFIND", "/archive/cold", strings.NewReader(propBody), map[string]string{"Depth": "0"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.Equal(t, map[string]string{"/archive/cold": "nearline"}, propfindLocalities(t, rec.Body.Bytes()))

	// An export without an Archive block reports nothing.
	rec = serveArchiveRequest(engine, "PROPFIND", "/plain/", nil, map[string]string{"Depth": "1"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	for href, loc := range propfindLocalities(t, rec.Body.Bytes()) {
		assert.Equal(t, "-", loc, href)
	}
}

// TestArchivePropfindNearlineSize checks that a nearline object's size is
// reported from its metadata, since its data cannot be read.
func TestArchivePropfindNearlineSize(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)
	rec := serveArchiveRequest(engine, "PROPFIND", "/archive/cold", nil, map[string]string{"Depth": "0"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	var ms multistatus
	require.NoError(t, xml.Unmarshal(rec.Body.Bytes(), &ms))
	require.Len(t, ms.Responses, 1)
	var length string
	for _, ps := range ms.Responses[0].Propstats {
		if ps.Prop.Length != "" {
			length = ps.Prop.Length
		}
	}
	assert.Equal(t, "9", length)
}

// TestArchiveLocalityIsNotWritable checks that the locality property cannot be
// set.
func TestArchiveLocalityIsNotWritable(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)

	patch := `<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:P="https://pelicanplatform.org/webdav"><D:set><D:prop><P:locality>online</P:locality></D:prop></D:set></D:propertyupdate>`
	rec := serveArchiveRequest(engine, "PROPPATCH", "/archive/warm", strings.NewReader(patch), nil)
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	var ms multistatus
	require.NoError(t, xml.Unmarshal(rec.Body.Bytes(), &ms), rec.Body.String())
	require.Len(t, ms.Responses, 1)
	require.Len(t, ms.Responses[0].Propstats, 1)
	assert.Contains(t, ms.Responses[0].Propstats[0].Status, "403")
}

// TestArchiveCopyOfNearlineLeavesDestinationAlone: webdav's COPY opens the
// source, replaces the destination, and only then reads.  Handing it a
// nearline object that cannot be read used to empty the destination.
func TestArchiveCopyOfNearlineLeavesDestinationAlone(t *testing.T) {
	fake, srv := newSeededFakeGlacier(t)
	be := newArchiveBlobBackend(t, srv.URL, true)
	handler := &webdav.Handler{FileSystem: be.FileSystem(), LockSystem: webdav.NewMemLS()}

	copyTo := func(dst, overwrite string) int {
		req := httptest.NewRequest("COPY", "/cold", nil)
		req.Header.Set("Destination", "http://example.com"+dst)
		req.Header.Set("Overwrite", overwrite)
		rec := httptest.NewRecorder()
		dw := &deferredHeaderWriter{ResponseWriter: rec}
		serveWebDAV(dw, handler, req, false)
		dw.Flush()
		return rec.Code
	}

	assert.Equal(t, http.StatusConflict, copyTo("/warm", "T"))
	o, ok := fake.get("warm")
	require.True(t, ok)
	assert.Equal(t, "warm data", string(o.body), "a refused COPY must not touch its destination")

	assert.Equal(t, http.StatusConflict, copyTo("/fresh", "F"))
	_, ok = fake.get("fresh")
	assert.False(t, ok, "a refused COPY must not create its destination")
}

// TestArchiveMoveOfNearlineLeavesDestinationAlone: webdav's MOVE deletes an
// existing destination before it renames, and the rename -- a copy -- of an
// archived object fails, so the MOVE must be refused before it starts.
func TestArchiveMoveOfNearlineLeavesDestinationAlone(t *testing.T) {
	engine, fake := newArchiveTestEngine(t)
	for _, src := range []string{"/archive/cold", "/plain/staging"} {
		rec := serveArchiveRequest(engine, "MOVE", src, nil, map[string]string{
			"Destination": "http://example.com" + path.Dir(src) + "/warm",
			"Overwrite":   "T",
		})
		assert.Equal(t, http.StatusConflict, rec.Code, src)
		assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader), src)
	}
	o, ok := fake.get("warm")
	require.True(t, ok, "a refused MOVE must not delete its destination")
	assert.Equal(t, "warm data", string(o.body))
	_, ok = fake.get("cold")
	assert.True(t, ok, "a refused MOVE must not touch its source")
}

func TestRefuseNearlineMove(t *testing.T) {
	_, srv := newSeededFakeGlacier(t)
	fs := newArchiveBlobBackend(t, srv.URL, false).fs
	for name, nearline := range map[string]bool{
		"/cold": true, "/staging": true, "/thawed": false, "/warm": false, "/missing": false,
	} {
		err := fs.refuseNearlineMove(t.Context(), name)
		assert.Equal(t, nearline, errors.Is(err, archive.ErrNearline), name)
	}
}

// TestArchivePostOfNearlineIsNotServed: webdav serves POST like GET, so a POST
// must not get a nearline handle either; it sent a 200 promising a length and
// then no body.
func TestArchivePostOfNearlineIsNotServed(t *testing.T) {
	engine, _ := newArchiveTestEngine(t)
	rec := serveArchiveRequest(engine, http.MethodPost, "/archive/cold", nil, nil)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))
}
