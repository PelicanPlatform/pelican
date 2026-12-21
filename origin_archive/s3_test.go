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

package origin_archive

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/server_utils"
)

// fakeArchiveS3 is enough of S3 for the archive backend: HeadObject,
// RestoreObject and ListObjectsV2, path style, in one bucket.
type fakeArchiveS3 struct {
	mu       sync.Mutex
	bucket   string
	objects  map[string]*fakeArchiveObject
	restores []fakeRestore
	// broken keys answer 503, or 403 with the given code.
	broken map[string]bool
	denied map[string]string
	// noRestore answers 501 to RestoreObject.
	noRestore bool
	// hung keys are never answered, until the test ends.
	hung    map[string]bool
	release chan struct{}
}

type fakeArchiveObject struct {
	size         int64
	storageClass string
	restore      string
}

type fakeRestore struct {
	Key  string
	Days *int
	Tier string
}

const restoredCopy = `ongoing-request="false", expiry-date="Fri, 25 Dec 2026 00:00:00 GMT"`

func newFakeArchiveS3(t *testing.T) (*fakeArchiveS3, *s3.Client) {
	f := &fakeArchiveS3{bucket: "tapes", objects: map[string]*fakeArchiveObject{}, broken: map[string]bool{}, denied: map[string]string{}, hung: map[string]bool{}, release: make(chan struct{})}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	// Runs first, since closing the server waits for every request.
	t.Cleanup(func() { close(f.release) })
	client := s3.New(s3.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(srv.URL),
		UsePathStyle:     true,
		Credentials:      credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""),
		RetryMaxAttempts: 1,
	})
	return f, client
}

func (f *fakeArchiveS3) put(key string, size int64, class, restore string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = &fakeArchiveObject{size: size, storageClass: class, restore: restore}
}

func (f *fakeArchiveS3) restoreRequests() []fakeRestore {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]fakeRestore(nil), f.restores...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
}

func (f *fakeArchiveS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hung := f.hung[strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/"+f.bucket), "/")]
	f.mu.Unlock()
	if hung {
		select {
		case <-r.Context().Done():
		case <-f.release:
		}
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	rest, ok := strings.CutPrefix(r.URL.Path, "/"+f.bucket)
	if !ok {
		s3Error(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	key := strings.TrimPrefix(rest, "/")
	if f.broken[key] {
		s3Error(w, http.StatusServiceUnavailable, "SlowDown")
		return
	}

	if code := f.denied[key]; code != "" {
		s3Error(w, http.StatusForbidden, code)
		return
	}

	switch {
	case r.Method == http.MethodPost && f.noRestore:
		s3Error(w, http.StatusNotImplemented, "NotImplemented")

	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		prefix := r.URL.Query().Get("prefix")
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>tapes</Name>`)
		n := 0
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				fmt.Fprintf(&b, "<Contents><Key>%s</Key><Size>1</Size></Contents>", k)
				n++
				break
			}
		}
		fmt.Fprintf(&b, "<KeyCount>%d</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>", n)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, b.String())

	case r.Method == http.MethodHead:
		o, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(o.size, 10))
		if o.storageClass != "" {
			w.Header().Set("x-amz-storage-class", o.storageClass)
		}
		if o.restore != "" {
			w.Header().Set("x-amz-restore", o.restore)
		}
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && r.URL.Query().Has("restore"):
		o, ok := f.objects[key]
		if !ok {
			s3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		var body struct {
			Days *int   `xml:"Days"`
			Tier string `xml:"GlacierJobParameters>Tier"`
		}
		if err := xml.NewDecoder(r.Body).Decode(&body); err != nil {
			s3Error(w, http.StatusBadRequest, "MalformedXML")
			return
		}
		switch {
		case o.storageClass == "" || o.storageClass == "STANDARD":
			s3Error(w, http.StatusForbidden, "InvalidObjectState")
			return
		case strings.Contains(o.restore, `ongoing-request="true"`):
			s3Error(w, http.StatusConflict, "RestoreAlreadyInProgress")
			return
		}
		f.restores = append(f.restores, fakeRestore{Key: key, Days: body.Days, Tier: body.Tier})
		if o.restore == "" {
			o.restore = `ongoing-request="true"`
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusOK) // extends a finished restore

	default:
		s3Error(w, http.StatusNotImplemented, "NotImplemented")
	}
}

func newTestS3Backend(t *testing.T, cfg server_utils.OriginExportArchiveS3) (*fakeArchiveS3, *S3Backend) {
	t.Helper()
	fake, client := newFakeArchiveS3(t)
	b, err := NewS3Backend(client, "tapes", "/data/", cfg)
	require.NoError(t, err)
	return fake, b
}

func TestRestoreDays(t *testing.T) {
	assert.Equal(t, int32(1), restoreDays(0))
	assert.Equal(t, int32(1), restoreDays(3600))
	assert.Equal(t, int32(1), restoreDays(23*3600))
	assert.Equal(t, int32(2), restoreDays(23*3600+1), "the slack pushes a day's pin past one day")
	assert.Equal(t, int32(2), restoreDays(24*3600))
	assert.Equal(t, int32(8), restoreDays(7*24*3600))
}

func TestS3BackendRefusesUnknownTiers(t *testing.T) {
	_, client := newFakeArchiveS3(t)
	_, err := NewS3Backend(client, "tapes", "", server_utils.OriginExportArchiveS3{RestoreTier: "Glacial"})
	assert.ErrorIs(t, err, ErrInvalidHint)
	_, err = NewS3Backend(client, "tapes", "", server_utils.OriginExportArchiveS3{AllowedRestoreTiers: []string{"Fast"}})
	assert.ErrorIs(t, err, ErrInvalidHint)
}

func TestS3BackendStat(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	fake.put("data/cold", 10, "GLACIER", "")
	fake.put("data/thawed", 10, "GLACIER", restoredCopy)
	fake.put("data/warm", 10, "", "")
	fake.put("data/dir/child", 10, "", "")
	ctx := context.Background()

	info, err := b.Stat(ctx, "/cold")
	require.NoError(t, err)
	assert.Equal(t, ObjectInfo{Size: 10, Locality: archive.LocalityNearline}, info)
	info, err = b.Stat(ctx, "/thawed")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityOnlineNearline, info.Locality)
	info, err = b.Stat(ctx, "/warm")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityOnline, info.Locality)
	info, err = b.Stat(ctx, "/dir")
	require.NoError(t, err)
	assert.True(t, info.IsDir)
	_, err = b.Stat(ctx, "/missing")
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestS3BackendValidateHints(t *testing.T) {
	_, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{AllowedRestoreTiers: []string{"standard"}})
	assert.NoError(t, b.ValidateHints(nil))
	assert.NoError(t, b.ValidateHints(map[string]string{HintRestoreTier: "Bulk"}), "the default is always allowed")
	assert.NoError(t, b.ValidateHints(map[string]string{HintRestoreTier: "Standard"}))
	assert.ErrorIs(t, b.ValidateHints(map[string]string{HintRestoreTier: "Expedited"}), ErrInvalidHint)
	assert.ErrorIs(t, b.ValidateHints(map[string]string{HintRestoreTier: "Soon"}), ErrInvalidHint)
}

func TestS3BackendSubmitRecalls(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{AllowedRestoreTiers: []string{"Standard"}})
	fake.put("data/cold", 10, "GLACIER", "")
	fake.put("data/deep", 10, "DEEP_ARCHIVE", "")
	fake.put("data/tiered", 10, "INTELLIGENT_TIERING", "")
	fake.put("data/tiered-fast", 10, "INTELLIGENT_TIERING", "")
	fake.put("data/thawed", 10, "GLACIER", restoredCopy)
	fake.put("data/restoring", 10, "GLACIER", `ongoing-request="true"`)
	fake.put("data/warm", 10, "", "")

	ref, refused, err := b.SubmitRecalls(context.Background(), []RecallSpec{
		{Path: "/cold", PinLifetimeSeconds: 3600},
		{Path: "/deep", PinLifetimeSeconds: 3 * 24 * 3600, Hints: map[string]string{HintRestoreTier: "standard"}},
		{Path: "/tiered", PinLifetimeSeconds: 3600},
		{Path: "/tiered-fast", Hints: map[string]string{HintRestoreTier: "Expedited"}},
		{Path: "/thawed", PinLifetimeSeconds: 3600},
		{Path: "/restoring", PinLifetimeSeconds: 3600},
		{Path: "/warm", PinLifetimeSeconds: 3600},
		{Path: "/missing", PinLifetimeSeconds: 3600},
	})
	require.NoError(t, err)
	assert.NotEmpty(t, ref)

	sort.Slice(refused, func(i, j int) bool { return refused[i].Path < refused[j].Path })
	require.Len(t, refused, 2)
	assert.Equal(t, "/missing", refused[0].Path)
	assert.Equal(t, "/tiered-fast", refused[1].Path)
	for _, r := range refused {
		assert.Equal(t, RecallFailed, r.Progress)
		assert.NotEmpty(t, r.Error)
	}

	one, four := 1, 4
	assert.Equal(t, []fakeRestore{
		{Key: "data/cold", Days: &one, Tier: "Bulk"},
		{Key: "data/deep", Days: &four, Tier: "Standard"},
		{Key: "data/thawed", Days: &one, Tier: "Bulk"},
		{Key: "data/tiered", Days: nil, Tier: "Bulk"},
	}, fake.restoreRequests(), "restoring and online objects need no new restore; Intelligent-Tiering takes no Days")
}

func TestS3BackendSubmitSurvivesTransientFailures(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	fake.put("data/cold", 10, "GLACIER", "")
	fake.put("data/flaky", 10, "GLACIER", "")
	fake.broken["data/flaky"] = true

	_, declined, err := b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/cold"}, {Path: "/flaky"}})
	require.NoError(t, err)
	assert.Equal(t, []RecallStatus{{Path: "/flaky", Progress: RecallUnknown}}, declined,
		"a failure that may pass is declined for now, so that it costs no attempt")

	fake.mu.Lock()
	fake.broken["data/cold"] = true
	fake.mu.Unlock()
	_, _, err = b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/cold"}, {Path: "/flaky"}})
	assert.Error(t, err, "a batch that got nowhere is reported, so it is retried whole")
}

// An S3 that cannot be reached is unavailable for now; it has not refused
// anything.
func TestS3BackendUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	client := s3.New(s3.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(srv.URL),
		UsePathStyle:     true,
		Credentials:      credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""),
		RetryMaxAttempts: 1,
	})
	b, err := NewS3Backend(client, "tapes", "", server_utils.OriginExportArchiveS3{})
	require.NoError(t, err)

	_, err = b.Stat(context.Background(), "/cold")
	assert.ErrorIs(t, err, ErrUnavailable)
	_, declined, err := b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/cold"}})
	assert.Error(t, err, "a batch that got nowhere is retried whole")
	assert.Empty(t, declined, "nothing was refused")
}

// A request S3 never answers fails once its time is up, as a failure that may
// pass, and costs only its own object.
func TestS3BackendHungRequestCostsOnlyItsObject(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	b.client = timedS3{S3API: b.client.(timedS3).S3API, timeout: 50 * time.Millisecond}
	fake.put("data/cold", 10, "GLACIER", "")
	fake.put("data/stuck", 10, "GLACIER", "")
	fake.hung["data/stuck"] = true

	_, declined, err := b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/cold"}, {Path: "/stuck"}})
	require.NoError(t, err)
	assert.Equal(t, []RecallStatus{{Path: "/stuck", Progress: RecallUnknown}}, declined)
	one := 1
	assert.Equal(t, []fakeRestore{{Key: "data/cold", Days: &one, Tier: "Bulk"}}, fake.restoreRequests())

	statuses, err := b.RecallStatus(context.Background(), "s3", []string{"/stuck"})
	require.NoError(t, err)
	assert.Equal(t, []RecallStatus{{Path: "/stuck", Progress: RecallUnknown}}, statuses)

	_, err = b.Stat(context.Background(), "/stuck")
	assert.ErrorIs(t, err, ErrUnavailable)
}

func TestS3BackendRecallStatus(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	fake.put("data/restoring", 10, "GLACIER", `ongoing-request="true"`)
	fake.put("data/thawed", 10, "DEEP_ARCHIVE", restoredCopy)
	fake.put("data/cold", 10, "GLACIER", "")
	fake.put("data/warm", 10, "STANDARD", "")

	got, err := b.RecallStatus(context.Background(), "s3", []string{"/restoring", "/thawed", "/cold", "/warm", "/missing"})
	require.NoError(t, err)
	progress := map[string]RecallProgress{}
	for _, s := range got {
		progress[s.Path] = s.Progress
	}
	assert.Equal(t, map[string]RecallProgress{
		"/restoring": RecallInProgress,
		"/thawed":    RecallOnline,
		"/cold":      RecallStopped,
		"/warm":      RecallOnline,
		"/missing":   RecallFailed,
	}, progress)

	fake.mu.Lock()
	fake.broken["data/cold"] = true
	fake.mu.Unlock()
	fake.denied["data/warm"] = "AccessDenied"
	got, err = b.RecallStatus(context.Background(), "s3", []string{"/cold", "/warm", "/thawed"})
	require.NoError(t, err)
	assert.Equal(t, RecallUnknown, got[0].Progress)
	assert.Equal(t, RecallStopped, got[1].Progress)
	assert.Equal(t, RecallOnline, got[2].Progress, "trouble with one object says nothing about another")
	assert.Equal(t, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC), got[2].OnlineUntil.UTC())
}

func TestS3BackendTellsRefusalsApart(t *testing.T) {
	fake, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	ctx := context.Background()
	fake.put("data/cold", 10, "GLACIER", "")

	// Denied access to one object fails that object, without quoting S3.
	fake.denied["data/gone"] = "AccessDenied"
	_, err := b.Stat(ctx, "/gone")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnavailable)
	assert.NotContains(t, err.Error(), "data/")
	_, refused, err := b.SubmitRecalls(ctx, []RecallSpec{{Path: "/cold"}, {Path: "/gone"}})
	require.NoError(t, err)
	require.Len(t, refused, 1)
	assert.Equal(t, "/gone", refused[0].Path)

	// A credential that has expired is nothing to do with the object.
	fake.denied["data/gone"] = "ExpiredToken"
	fake.denied[""] = "ExpiredToken"
	_, err = b.Stat(ctx, "/gone")
	assert.ErrorIs(t, err, ErrUnavailable)
	_, _, err = b.SubmitRecalls(ctx, []RecallSpec{{Path: "/gone"}})
	assert.Error(t, err)

	// A service without RestoreObject will not grow it.
	fake.put("data/never", 10, "GLACIER", "")
	fake.noRestore = true
	_, refused, err = b.SubmitRecalls(ctx, []RecallSpec{{Path: "/never"}})
	require.NoError(t, err)
	require.Len(t, refused, 1)
	assert.Contains(t, refused[0].Error, "NotImplemented")
}

func TestS3BackendRootIsADirectory(t *testing.T) {
	_, client := newFakeArchiveS3(t)
	b, err := NewS3Backend(client, "tapes", "", server_utils.OriginExportArchiveS3{})
	require.NoError(t, err)
	info, err := b.Stat(context.Background(), "/")
	require.NoError(t, err)
	assert.True(t, info.IsDir)
}

func TestS3RecallLastsWholeDays(t *testing.T) {
	_, b := newTestS3Backend(t, server_utils.OriginExportArchiveS3{})
	lasts := b.Capabilities().RecallLasts
	assert.Equal(t, 24*time.Hour, lasts(time.Minute))
	assert.Equal(t, 48*time.Hour, lasts(24*time.Hour))
}
