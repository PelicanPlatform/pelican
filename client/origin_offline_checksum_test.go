//go:build !windows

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

package client

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestOriginOfflineChecksum covers a download on a redirect the director
// issued while no origin was online for the namespace (origin-offline=true in
// X-Pelican-Namespace): every endpoint is a cache, and nothing behind it can
// be asked. The Want-Digest request that verifies the download is made as
// before. A missing digest is explained by one debug line per namespace, and
// when a checksum was required the error is not retryable, since no retry can
// produce one until an origin is back.
func TestOriginOfflineChecksum(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	test_utils.InitClient(t, map[param.Param]any{
		param.Logging_Level: "debug",
	})

	body := []byte("served by a cache while the origin is offline")
	sum := md5.Sum(body)
	md5Base64 := base64.StdEncoding.EncodeToString(sum[:])
	contentLen := strconv.Itoa(len(body))

	// How the cache answers a HEAD carrying Want-Digest
	const (
		answersDigest int32 = iota
		answersNoDigest
		answersNotFound
	)

	var answer atomic.Int32
	var mu sync.Mutex
	var order []string // the methods of the requests, in the order received
	record := func(method string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, method)
	}
	received := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), order...)
	}
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			if r.Header.Get("Want-Digest") != "" {
				record(http.MethodHead)
				switch answer.Load() {
				case answersDigest:
					w.Header().Set("Digest", "md5="+md5Base64)
				case answersNotFound:
					// How an XRootD cache fails the whole request once the
					// origin it would ask for the digest is gone
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
			w.Header().Set("Content-Length", contentLen)
			w.WriteHeader(http.StatusOK)
			return
		}
		record(r.Method)
		w.Header().Set("Content-Length", contentLen)
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(body)
		assert.NoError(t, err)
	}))
	defer svr.Close()

	svrURL, err := url.Parse(svr.URL)
	require.NoError(t, err)

	newTransferIn := func(namespace string, requireChecksum, originOffline bool) *transferFile {
		objURL := *svrURL
		objURL.Path = "/object"
		job := &TransferJob{
			remoteURL: &pelican_url.PelicanURL{
				Scheme: "pelican://",
				Host:   svrURL.Host,
				Path:   objURL.Path,
			},
		}
		job.dirResp.XPelNsHdr.Namespace = namespace
		job.dirResp.XPelNsHdr.OriginOffline = originOffline
		return &transferFile{
			xferType:        transferTypeDownload,
			ctx:             context.Background(),
			job:             job,
			localPath:       os.DevNull,
			remoteURL:       &objURL,
			attempts:        []transferAttemptDetails{{Url: svrURL}},
			requireChecksum: requireChecksum,
		}
	}
	newTransfer := func(requireChecksum, originOffline bool) *transferFile {
		return newTransferIn("/ns", requireChecksum, originOffline)
	}
	reset := func(a int32) {
		answer.Store(a)
		mu.Lock()
		defer mu.Unlock()
		order = nil
	}

	t.Run("a cache that answers verifies the download", func(t *testing.T) {
		reset(answersDigest)
		results, err := downloadObject(newTransfer(true, true))
		require.NoError(t, err)
		require.NoError(t, results.Error)
		assert.Equal(t, []string{http.MethodGet, http.MethodHead}, received())
		assert.Equal(t, int64(len(body)), results.TransferredBytes)
		require.NotEmpty(t, results.ServerChecksums)
		assert.Equal(t, sum[:], results.ServerChecksums[0].Value)
	})

	t.Run("a cache that answers without a digest leaves the download unverified, as before", func(t *testing.T) {
		reset(answersNoDigest)
		results, err := downloadObject(newTransfer(false, true))
		require.NoError(t, err)
		require.NoError(t, results.Error, "a missing digest does not fail a transfer that did not require one")
		assert.Equal(t, int64(len(body)), results.TransferredBytes)
		assert.Empty(t, results.ServerChecksums)
		assert.Equal(t, []string{http.MethodGet, http.MethodHead}, received(), "the bytes first, then the question")
	})

	t.Run("required: a cache that cannot provide a digest fails the download, and a retry is not offered", func(t *testing.T) {
		for name, a := range map[string]int32{"no digest": answersNoDigest, "not found": answersNotFound} {
			reset(a)
			results, err := downloadObject(newTransfer(true, true))
			require.NoError(t, err, name)
			require.Error(t, results.Error, name)
			var pe *error_codes.PelicanError
			require.ErrorAs(t, results.Error, &pe, name)
			assert.Equal(t, "Transfer.OriginOffline", pe.ErrorType(), name)
			assert.False(t, IsRetryable(results.Error), "%s: no retry can produce the checksum until an origin is back", name)
			assert.ErrorIs(t, results.Error, ErrServerChecksumMissing, name)
			assert.Contains(t, results.Error.Error(), "no origin is online for the namespace and no cache provided a checksum", name)
			assert.Equal(t, []string{http.MethodGet, http.MethodHead}, received(), name)
		}
	})

	t.Run("required, with an origin online: the same answer is the retryable missing-checksum error, as before", func(t *testing.T) {
		reset(answersNoDigest)
		results, err := downloadObject(newTransfer(true, false))
		require.NoError(t, err)
		var pe *error_codes.PelicanError
		require.ErrorAs(t, results.Error, &pe)
		assert.Equal(t, "Transfer.ChecksumMissing", pe.ErrorType())
		assert.True(t, IsRetryable(results.Error))
	})

	t.Run("a missing checksum is explained once per namespace, at debug level", func(t *testing.T) {
		hook := logrustest.NewGlobal()
		defer hook.Reset()
		outageLines := func() []*log.Entry {
			var lines []*log.Entry
			for _, entry := range hook.AllEntries() {
				if strings.Contains(entry.Message, "No origin is online for") {
					lines = append(lines, entry)
				}
			}
			return lines
		}
		forget := func() {
			outageChecksumLogged.Delete("/ns")
			outageChecksumLogged.Delete("/other")
		}
		forget()
		t.Cleanup(forget)

		reset(answersNotFound)
		results, err := downloadObject(newTransferIn("/ns", false, true))
		require.NoError(t, err)
		require.NoError(t, results.Error)
		lines := outageLines()
		require.Len(t, lines, 1, "the namespace's first object is explained")
		assert.Equal(t, log.DebugLevel, lines[0].Level)
		assert.Contains(t, lines[0].Message, "No origin is online for /object and no cache provided a checksum")
		assert.Equal(t, svrURL.String()+"/object", lines[0].Data["url"])

		reset(answersNoDigest)
		results, err = downloadObject(newTransferIn("/ns", false, true))
		require.NoError(t, err)
		require.NoError(t, results.Error)
		assert.Len(t, outageLines(), 1, "the namespace's next object is not explained again")

		results, err = downloadObject(newTransferIn("/other", false, true))
		require.NoError(t, err)
		require.NoError(t, results.Error)
		require.Len(t, outageLines(), 2, "another namespace is explained once too")

		// With an origin online the same answer has nothing to explain, and
		// the digest is asked for after the bytes as before
		reset(answersNoDigest)
		results, err = downloadObject(newTransferIn("/online", false, false))
		require.NoError(t, err)
		require.NoError(t, results.Error)
		assert.Len(t, outageLines(), 2)
		assert.Equal(t, []string{http.MethodGet, http.MethodHead}, received())
	})
}

// TestChecksumFetchStopsAtFirstAnswer covers the digest requests after a
// download that needed more than one attempt: the endpoint that served the
// bytes is asked first, and the others only when it could not say.
func TestChecksumFetchStopsAtFirstAnswer(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	test_utils.InitClient(t, map[param.Param]any{
		param.Logging_Level: "debug",
	})

	body := []byte("second endpoint serves it")
	sum := md5.Sum(body)
	md5Base64 := base64.StdEncoding.EncodeToString(sum[:])
	contentLen := strconv.Itoa(len(body))

	// The first endpoint fails every GET; the second serves the object and
	// answers Want-Digest, with a digest or without one. Each counts the
	// digest requests it receives.
	var failingHeads, servingHeads atomic.Int32
	var servingHasDigest atomic.Bool
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && r.Header.Get("Want-Digest") != "" {
			failingHeads.Add(1)
			w.Header().Set("Digest", "md5="+md5Base64)
			w.Header().Set("Content-Length", contentLen)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	serving := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			if r.Header.Get("Want-Digest") != "" {
				servingHeads.Add(1)
				if servingHasDigest.Load() {
					w.Header().Set("Digest", "md5="+md5Base64)
				}
			}
			w.Header().Set("Content-Length", contentLen)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", contentLen)
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(body)
		assert.NoError(t, err)
	}))
	defer serving.Close()

	failingURL, err := url.Parse(failing.URL)
	require.NoError(t, err)
	servingURL, err := url.Parse(serving.URL)
	require.NoError(t, err)

	newTransfer := func() *transferFile {
		return &transferFile{
			xferType: transferTypeDownload,
			ctx:      context.Background(),
			job: &TransferJob{
				remoteURL: &pelican_url.PelicanURL{
					Scheme: "pelican://",
					Host:   servingURL.Host,
					Path:   "/object",
				},
			},
			localPath: os.DevNull,
			remoteURL: servingURL,
			attempts:  []transferAttemptDetails{{Url: failingURL}, {Url: servingURL}},
		}
	}
	reset := func(hasDigest bool) {
		servingHasDigest.Store(hasDigest)
		failingHeads.Store(0)
		servingHeads.Store(0)
	}

	t.Run("the endpoint that served the bytes answers, and the other is not asked", func(t *testing.T) {
		reset(true)
		results, err := downloadObject(newTransfer())
		require.NoError(t, err)
		require.NoError(t, results.Error)
		require.Len(t, results.Attempts, 2)
		assert.Equal(t, int32(1), servingHeads.Load(), "the endpoint that served the bytes is asked")
		assert.Zero(t, failingHeads.Load(), "an endpoint that did not serve the bytes is not asked once another has answered")
		require.NotEmpty(t, results.ServerChecksums)
		assert.Equal(t, sum[:], results.ServerChecksums[0].Value)
	})

	t.Run("the endpoint that served the bytes has no digest, so the other is asked", func(t *testing.T) {
		reset(false)
		results, err := downloadObject(newTransfer())
		require.NoError(t, err)
		require.NoError(t, results.Error)
		require.Len(t, results.Attempts, 2)
		assert.Equal(t, int32(1), servingHeads.Load())
		assert.Equal(t, int32(1), failingHeads.Load(), "an answer without a digest does not settle it")
		require.NotEmpty(t, results.ServerChecksums)
		assert.Equal(t, sum[:], results.ServerChecksums[0].Value)
	})
}

// TestOriginOfflineAnswerIsNotCached covers the director-response cache a
// transfer engine keeps per namespace: an answer the director gave while no
// origin was online names the caches holding one object, so it is not reused
// for the namespace's other objects, nor after an origin is back.
func TestOriginOfflineAnswerIsNotCached(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	cacheA, err := url.Parse("https://cache-a.example.com:8443/ns/x")
	require.NoError(t, err)
	pUrl := func(p string) *pelican_url.PelicanURL {
		u := &pelican_url.PelicanURL{Scheme: "pelican://", Host: "fed.example.com", Path: p}
		u.FedInfo.DiscoveryEndpoint = testFederation
		return u
	}
	lookups := func(t *testing.T, originOffline bool) int32 {
		te := &TransferEngine{dirRespCache: NewDirRespCache(5 * time.Minute)}
		var loads atomic.Int32
		load := func(ctx context.Context) (server_structs.DirectorResponse, error) {
			loads.Add(1)
			return server_structs.DirectorResponse{
				ObjectServers: []*url.URL{cacheA},
				XPelNsHdr:     server_structs.XPelNs{Namespace: "/ns", OriginOffline: originOffline},
			}, nil
		}
		for _, p := range []string{"/ns/x", "/ns/x", "/ns/y"} {
			resp, err := te.cachedDirectorInfo(context.Background(), pUrl(p), testFlavor, load)
			require.NoError(t, err)
			assert.Equal(t, originOffline, resp.XPelNsHdr.OriginOffline)
			_, stored := te.dirRespCache.Lookup(testFederation, testFlavor, p)
			assert.Equal(t, !originOffline, stored, "kept for the namespace only while an origin was online: %s", p)
		}
		return loads.Load()
	}

	assert.Equal(t, int32(1), lookups(t, false), "an ordinary answer serves the whole namespace from the cache")
	// Two objects, so at least two loads. A repeat of the same object can
	// join a call still being torn down and skip the loader, which is why
	// the store, not the count, is what says the answer was not kept
	assert.GreaterOrEqual(t, lookups(t, true), int32(2), "an outage answer is asked for again for another object")
}
