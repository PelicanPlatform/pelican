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
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// fakeS3 is just enough of the S3 object-write API -- PutObject and the
// multipart sequence -- to exercise the blob backend's upload path in
// process.  It enforces S3's 5 MiB minimum for every part but the last, so a
// writer that sizes its parts wrongly fails here just as it would against the
// real service.
type fakeS3 struct {
	bucket string

	mu         sync.Mutex
	objects    map[string][]byte
	uploads    map[string]map[int][]byte
	nextUpload int
	putObjects int
	multiparts int
}

func newFakeS3(t *testing.T, bucket string) (*fakeS3, *httptest.Server) {
	t.Helper()
	f := &fakeS3{
		bucket:  bucket,
		objects: map[string][]byte{},
		uploads: map[string]map[int][]byte{},
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeS3) object(key string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.objects[key]
	return data, ok
}

func s3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, msg)
}

func quotedMD5(data []byte) string {
	sum := md5.Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	prefix := "/" + f.bucket + "/"
	if r.Method == http.MethodGet && strings.TrimSuffix(r.URL.Path, "/") == "/"+f.bucket {
		// The backend's availability check lists one key; an empty listing
		// will do.
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, "<ListBucketResult><Name>%s</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>", f.bucket)
		return
	}
	if !strings.HasPrefix(r.URL.Path, prefix) {
		s3Error(w, http.StatusNotFound, "NoSuchBucket", r.URL.Path)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, prefix)
	q := r.URL.Query()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s3Error(w, http.StatusBadRequest, "IncompleteBody", err.Error())
		return
	}
	if strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
		s3Error(w, http.StatusNotImplemented, "NotImplemented", "aws-chunked bodies are not supported by the fake")
		return
	}

	if strings.Contains(key, "denied") {
		// Stands in for the store refusing the origin's own credentials.
		s3Error(w, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case r.Method == http.MethodPut && q.Has("uploadId"):
		parts, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			s3Error(w, http.StatusNotFound, "NoSuchUpload", q.Get("uploadId"))
			return
		}
		num, err := strconv.Atoi(q.Get("partNumber"))
		if err != nil || num < 1 || num > 10000 {
			s3Error(w, http.StatusBadRequest, "InvalidArgument", "bad partNumber")
			return
		}
		parts[num] = body
		w.Header().Set("ETag", quotedMD5(body))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPut:
		f.objects[key] = body
		f.putObjects++
		w.Header().Set("ETag", quotedMD5(body))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && q.Has("uploads"):
		f.nextUpload++
		id := fmt.Sprintf("upload-%d", f.nextUpload)
		f.uploads[id] = map[int][]byte{}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>",
			f.bucket, key, id)

	case r.Method == http.MethodPost && q.Has("uploadId"):
		id := q.Get("uploadId")
		parts, ok := f.uploads[id]
		if !ok {
			s3Error(w, http.StatusNotFound, "NoSuchUpload", id)
			return
		}
		var req struct {
			Parts []struct {
				PartNumber int
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(body, &req); err != nil || len(req.Parts) == 0 {
			s3Error(w, http.StatusBadRequest, "MalformedXML", fmt.Sprint(err))
			return
		}
		nums := make([]int, 0, len(req.Parts))
		for _, p := range req.Parts {
			nums = append(nums, p.PartNumber)
		}
		sort.Ints(nums)
		var assembled bytes.Buffer
		for i, n := range nums {
			data, ok := parts[n]
			if !ok {
				s3Error(w, http.StatusBadRequest, "InvalidPart", strconv.Itoa(n))
				return
			}
			if i < len(nums)-1 && int64(len(data)) < blobMinUploadPartSize {
				s3Error(w, http.StatusBadRequest, "EntityTooSmall",
					"Your proposed upload is smaller than the minimum allowed object size.")
				return
			}
			assembled.Write(data)
		}
		delete(f.uploads, id)
		f.objects[key] = assembled.Bytes()
		f.multiparts++
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, "<CompleteMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><ETag>%s</ETag></CompleteMultipartUploadResult>",
			f.bucket, key, quotedMD5(assembled.Bytes()))

	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(f.uploads, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)

	default:
		s3Error(w, http.StatusNotImplemented, "NotImplemented", r.Method+" "+r.URL.String())
	}
}

// newFakeS3Backend opens the native S3 (s3v2) blob backend against a fakeS3.
func newFakeS3Backend(t *testing.T) (*fakeS3, *blobBackend) {
	t.Helper()
	fake, srv := newFakeS3(t, "test-bucket")
	backend, err := newBlobBackend(BlobBackendOptions{
		ServiceURL: srv.URL,
		Region:     "us-east-1",
		Bucket:     "test-bucket",
		AccessKey:  "access",
		SecretKey:  "secret",
		URLStyle:   "path",
	})
	require.NoError(t, err)
	t.Cleanup(func() { backend.Close() })
	return fake, backend
}

// patternedData returns size bytes that differ from part to part, so that a
// misordered or duplicated part cannot pass the comparison.
func patternedData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*7 + i/4096)
	}
	return data
}

// uploadSizes straddles every boundary the S3 upload path has: empty, tiny,
// under one part, exactly one part, just over one part, and several parts.
var uploadSizes = []struct {
	name string
	size int
}{
	{"0B", 0},
	{"1B", 1},
	{"1MiB", 1 << 20},
	{"5MiB-1", 5<<20 - 1},
	{"5MiB", 5 << 20},
	{"5MiB+1", 5<<20 + 1},
	{"12MiB", 12 << 20},
}

// TestBlobBackend_S3UploadSizes writes objects of every interesting size
// through the s3v2 backend, both with the Content-Length hint the PUT handler
// supplies and without one (a chunked upload).  Before the fix, any hinted
// upload under 5 MiB failed with "part size must be at least 5242880 bytes".
func TestBlobBackend_S3UploadSizes(t *testing.T) {
	fake, backend := newFakeS3Backend(t)

	for _, hinted := range []bool{true, false} {
		for _, tc := range uploadSizes {
			name := tc.name + "/unknown-length"
			if hinted {
				name = tc.name + "/declared-length"
			}
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				if hinted {
					ctx = ContextWithContentLength(ctx, int64(tc.size))
				}
				key := fmt.Sprintf("sizes/%s-%t.bin", tc.name, hinted)
				data := patternedData(tc.size)

				wf, err := backend.FileSystem().OpenFile(ctx, "/"+key, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
				require.NoError(t, err)
				// Copy the way the WebDAV handler does, in 32 KiB writes.
				_, err = io.Copy(wf, bytes.NewReader(data))
				require.NoError(t, err)
				require.NoError(t, wf.Close())

				got, ok := fake.object(key)
				require.True(t, ok, "object %s was not written", key)
				assert.Equal(t, len(data), len(got))
				assert.True(t, bytes.Equal(data, got), "object %s content differs", key)
			})
		}
	}
	assert.Positive(t, fake.putObjects, "small objects should go up in a single PutObject")
	assert.Positive(t, fake.multiparts, "large objects should use a multipart upload")
}

// TestBlobBackend_S3PutStatus drives the same uploads through the origin's PUT
// handler, which is where the bug was visible: a client saw 405 Method Not
// Allowed for every object under 5 MiB.
func TestBlobBackend_S3PutStatus(t *testing.T) {
	fake, engine := newFakeS3Engine(t)

	for _, tc := range uploadSizes {
		t.Run(tc.name, func(t *testing.T) {
			data := patternedData(tc.size)
			req := httptest.NewRequest(http.MethodPut, "/test/put/"+tc.name+".bin", bytes.NewReader(data))
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			require.Equal(t, http.StatusCreated, rec.Code, "PUT of %d bytes: %s", tc.size, rec.Body.String())

			got, ok := fake.object("put/" + tc.name + ".bin")
			require.True(t, ok)
			assert.True(t, bytes.Equal(data, got), "object content differs")
		})
	}
}

// newFakeS3Engine serves the s3v2 backend through the origin's real export
// handler, under /test.
func newFakeS3Engine(t *testing.T) (*fakeS3, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	fake, backend := newFakeS3Backend(t)
	handler := &webdav.Handler{
		FileSystem: backend.FileSystem(),
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/test",
	}
	engine := gin.New()
	engine.Any("/test/*path", exportRequestHandler(backend, handler, "/test", "/test", nil))
	return fake, engine
}

// TestBlobBackend_S3PutFailureStatus checks that a store-side failure is
// reported as a server error.  The WebDAV handler answers 405 Method Not
// Allowed for any failed write, which told clients the method was
// unsupported -- and hid the real failure behind it.
func TestBlobBackend_S3PutFailureStatus(t *testing.T) {
	_, engine := newFakeS3Engine(t)

	for _, size := range []int{1, 6 << 20} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/test/denied/obj.bin", bytes.NewReader(patternedData(size)))
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, "body: %s", rec.Body.String())
		})
	}
}

// TestBlobBackend_S3TruncatedPutNotCommitted checks that a PUT whose body
// breaks off is reported as the client's failure and leaves no object behind.
// The WebDAV handler closes the file regardless, which used to commit the
// truncated object.
func TestBlobBackend_S3TruncatedPutNotCommitted(t *testing.T) {
	fake, engine := newFakeS3Engine(t)

	// Within the driver's first buffer, and past it with a multipart upload
	// already under way.
	for _, size := range []int{100, 1 << 20, 12 << 20} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			key := fmt.Sprintf("truncated/%d.bin", size)
			body := io.MultiReader(bytes.NewReader(patternedData(size)),
				iotest.ErrReader(io.ErrUnexpectedEOF))
			req := httptest.NewRequest(http.MethodPut, "/test/"+key, body)
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())

			_, ok := fake.object(key)
			assert.False(t, ok, "a truncated upload must not be committed")
		})
	}
	// An abandoned multipart upload is not aborted: gocloud abandons a write
	// by cancelling its context, and the AWS upload manager then sends
	// AbortMultipartUpload on that same cancelled context.  A client that
	// disconnects mid-upload has always left one behind the same way.
}

// TestBlobWriterBufferSize pins the part-size choice: never below S3's
// minimum part, always within its part-count limit, and bounded however large
// a size the client declares.
func TestBlobWriterBufferSize(t *testing.T) {
	// Unknown, empty, and every object the default part size can carry keep
	// the driver's default.
	for _, size := range []int64{-1, 0, 1, 1 << 20, 5<<20 - 1, 5 << 20, 5<<20 + 1, 1 << 30, 5 << 30,
		blobMinUploadPartSize * blobMaxUploadParts} {
		assert.Zero(t, blobWriterBufferSize(size), "size %d", size)
	}

	for _, size := range []int64{blobMinUploadPartSize*blobMaxUploadParts + 1, 100 << 30, 1 << 40, blobMaxObjectSize} {
		part := int64(blobWriterBufferSize(size))
		assert.GreaterOrEqual(t, part, blobMinUploadPartSize, "size %d", size)
		assert.LessOrEqual(t, (size+part-1)/part, blobMaxUploadParts, "size %d needs too many parts of %d", size, part)
	}

	// A declared size beyond anything S3 can store does not raise the part
	// size, and so the memory the upload holds, without bound.
	assert.Equal(t, blobWriterBufferSize(blobMaxObjectSize), blobWriterBufferSize(1<<62))
}
