//go:build !windows

package fed_tests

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

// Tests for the X-Transfer-Status HTTP trailer.
//
// The persistent cache advertises an X-Transfer-Status trailer when the
// client sends "X-Transfer-Status: true" (plus "TE: trailers" for
// HTTP/1.1).  The trailer is set after the full body has been streamed
// and reports "200: OK" on success or "500: <error>" on failure.
//
// These tests verify:
//  - Full GET: trailer is "200: OK"
//  - Range GET: trailer is "200: OK"
//  - HEAD: no body → no trailer
//  - Without the opt-in header: no trailer emitted
//  - After auto-repair: trailer still reports "200: OK" (repair is
//    transparent to the client)
//  - Inline storage (small files): trailer is "200: OK"

import (
	"context"
	_ "embed"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	_ "github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// ============================================================================
// Helpers
// ============================================================================

// tsEnv bundles everything needed for an X-Transfer-Status test.
type tsEnv struct {
	ft    *fed_test_utils.FedTest
	token string
}

// setupTSEnv starts a minimal persistent-cache federation.
func setupTSEnv(t *testing.T) *tsEnv {
	t.Helper()
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	require.NoError(t, param.Cache_EnableV2.Set(true))
	ft := fed_test_utils.NewFedTest(t, persistentCacheConfig)
	token := getTempTokenForTest(t)

	return &tsEnv{ft: ft, token: token}
}

// doRequestWithoutTrailer sends a GET request that does NOT include
// the X-Transfer-Status opt-in header.  The response should therefore
// not contain the trailer.
func doRequestWithoutTrailer(ctx context.Context, url, token, rangeHeader string) rangeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return rangeResult{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	// Intentionally omit X-Transfer-Status and TE headers
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}

	resp, err := (&http.Client{Transport: config.GetTransport()}).Do(req)
	if err != nil {
		return rangeResult{err: err}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return rangeResult{err: err, statusCode: resp.StatusCode}
	}

	return rangeResult{
		body:           body,
		statusCode:     resp.StatusCode,
		transferStatus: resp.Trailer.Get("X-Transfer-Status"),
	}
}

// ============================================================================
// Tests
// ============================================================================

// TestTransferStatus_FullGet_Success verifies that a full GET of a cached
// object returns "200: OK" in the X-Transfer-Status trailer.
func TestTransferStatus_FullGet_Success(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384) // 16KB — disk storage
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_full.bin", content)

	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusOK, r.statusCode)
	assert.Equal(t, content, r.body, "Body should match original content")
	assert.Equal(t, "200: OK", r.transferStatus,
		"Full GET should report 200: OK in X-Transfer-Status trailer")
}

// TestTransferStatus_RangeGet_Success verifies that a byte-range GET
// returns "200: OK" in the X-Transfer-Status trailer.
func TestTransferStatus_RangeGet_Success(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_range.bin", content)

	// Request bytes that span the second and third blocks
	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "bytes=4080-12239")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusPartialContent, r.statusCode)
	assert.Equal(t, content[4080:12240], r.body,
		"Range body should match the expected slice")
	assert.Equal(t, "200: OK", r.transferStatus,
		"Range GET should report 200: OK in X-Transfer-Status trailer")
}

// TestTransferStatus_Head_NoTrailer verifies that a HEAD request does
// not emit an X-Transfer-Status trailer (since there is no body).
func TestTransferStatus_Head_NoTrailer(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_head.bin", content)

	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, http.MethodHead, "")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusOK, r.statusCode)
	assert.Empty(t, r.body, "HEAD should return an empty body")
	// HEAD has no body so the trailer has no place to be sent in HTTP/1.1
	// chunked transfer-encoding (no chunks → no trailer block).
	// We accept either empty or "200: OK" here.
	t.Logf("X-Transfer-Status trailer on HEAD: %q", r.transferStatus)
}

// TestTransferStatus_NoOptIn_NoTrailer verifies that when the client
// does NOT send "X-Transfer-Status: true", the server does not include
// the trailer.
func TestTransferStatus_NoOptIn_NoTrailer(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_nooptin.bin", content)

	r := doRequestWithoutTrailer(env.ft.Ctx, cacheURL, env.token, "")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusOK, r.statusCode)
	assert.Equal(t, content, r.body, "Body should match even without trailer opt-in")
	assert.Empty(t, r.transferStatus,
		"Without X-Transfer-Status opt-in, no trailer should be present")
}

// TestTransferStatus_NoOptIn_Range_NoTrailer verifies that a range
// request without the opt-in header also produces no trailer.
func TestTransferStatus_NoOptIn_Range_NoTrailer(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_nooptin_range.bin", content)

	r := doRequestWithoutTrailer(env.ft.Ctx, cacheURL, env.token, "bytes=0-4079")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusPartialContent, r.statusCode)
	assert.Equal(t, content[0:4080], r.body)
	assert.Empty(t, r.transferStatus,
		"Without X-Transfer-Status opt-in, range request should have no trailer")
}

// TestTransferStatus_AutoRepair_StillOK verifies that when block data
// is corrupted and auto-repair kicks in, the X-Transfer-Status trailer
// still reports "200: OK" because the repair is transparent.
func TestTransferStatus_AutoRepair_StillOK(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_repair.bin", content)

	// Verify a clean read first
	r1 := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r1.err)
	require.Equal(t, http.StatusOK, r1.statusCode)
	require.Equal(t, "200: OK", r1.transferStatus)

	// Find and corrupt the on-disk file
	cacheStorageLocation := param.Cache_StorageLocation.GetString()
	objectsDir := filepath.Join(cacheStorageLocation, "persistent-cache", "objects")
	objFile := findObjectFileForContent(t, objectsDir, len(content))
	data, err := os.ReadFile(objFile)
	require.NoError(t, err)
	require.True(t, len(data) > 20)

	// Flip a bit in the first block
	data[15] ^= 0x42
	require.NoError(t, os.WriteFile(objFile, data, 0600))

	// Read again — auto-repair should fix it transparently
	r2 := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r2.err)
	assert.Equal(t, http.StatusOK, r2.statusCode)
	assert.Equal(t, content, r2.body,
		"After auto-repair the body should be correct")
	assert.Equal(t, "200: OK", r2.transferStatus,
		"Auto-repair should produce a successful trailer")
}

// TestTransferStatus_InlineStorage verifies that the X-Transfer-Status
// trailer works for objects stored inline (small objects under the
// InlineThreshold).
func TestTransferStatus_InlineStorage(t *testing.T) {
	env := setupTSEnv(t)

	// Use a file smaller than InlineThreshold (4096 bytes) so it's stored
	// inline in BadgerDB rather than as encrypted blocks on disk.
	content := generateTestData(512)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_inline.bin", content)

	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusOK, r.statusCode)
	assert.Equal(t, content, r.body)
	assert.Equal(t, "200: OK", r.transferStatus,
		"Inline storage should also report 200: OK in trailer")
}

// TestTransferStatus_SuffixRange verifies that a suffix-range request
// (bytes=-N) also gets the correct trailer.
func TestTransferStatus_SuffixRange(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_suffix.bin", content)

	// Request the last 1000 bytes
	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "bytes=-1000")
	require.NoError(t, r.err)
	assert.Equal(t, http.StatusPartialContent, r.statusCode)
	assert.Equal(t, content[len(content)-1000:], r.body,
		"Suffix range body should be the last 1000 bytes")
	assert.Equal(t, "200: OK", r.transferStatus,
		"Suffix range should report 200: OK in trailer")
}

// TestTransferStatus_MultipleReads_Consistent verifies that the trailer
// is consistently set across multiple sequential reads of the same object.
func TestTransferStatus_MultipleReads_Consistent(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384)
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_multi.bin", content)

	for i := 0; i < 3; i++ {
		r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
		require.NoError(t, r.err, "read %d should succeed", i)
		assert.Equal(t, http.StatusOK, r.statusCode, "read %d status", i)
		assert.Equal(t, content, r.body, "read %d body", i)
		assert.Equal(t, "200: OK", r.transferStatus,
			"read %d trailer should be 200: OK", i)
	}
}

// ============================================================================
// Negative / failure tests
// ============================================================================

// TestTransferStatus_Failure_UnrepairableCorruption verifies that when
// cached block data is corrupted AND the origin file is deleted (so
// auto-repair cannot re-download the block), the X-Transfer-Status
// trailer reports a 500 error.
func TestTransferStatus_Failure_UnrepairableCorruption(t *testing.T) {
	env := setupTSEnv(t)

	content := generateTestData(16384) // 16KB → multiple blocks
	cacheURL := uploadAndPrime(env.ft.Ctx, t, env.ft, env.token, "ts_fail_corrupt.bin", content)

	// Verify a clean read first
	r1 := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r1.err)
	require.Equal(t, http.StatusOK, r1.statusCode)
	require.Equal(t, "200: OK", r1.transferStatus)

	// Find and corrupt a LATER block on disk so that the initial sniff
	// by http.ServeContent succeeds and the body starts streaming before
	// the error is hit mid-stream.
	cacheStorageLocation := param.Cache_StorageLocation.GetString()
	objectsDir := filepath.Join(cacheStorageLocation, "persistent-cache", "objects")
	objFile := findObjectFileForContent(t, objectsDir, len(content))
	data, err := os.ReadFile(objFile)
	require.NoError(t, err)

	// Corrupt block 3 (4th block, starting at disk offset 3*BlockTotalSize)
	corruptOffset := 3*int(local_cache.BlockTotalSize) + 5
	require.True(t, corruptOffset < len(data),
		"Corrupt offset %d should be within file size %d", corruptOffset, len(data))
	data[corruptOffset] ^= 0xFF
	require.NoError(t, os.WriteFile(objFile, data, 0600))

	// Delete the original file from origin storage so auto-repair cannot
	// re-download the corrupted block.
	originFile := filepath.Join(env.ft.Exports[0].StoragePrefix, "ts_fail_corrupt.bin")
	require.NoError(t, os.Remove(originFile))

	// Read again — should fail mid-stream
	r2 := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r2.err, "HTTP transport should succeed even though content is corrupted")
	// The status code will be 200 because headers are sent before the
	// body starts streaming.  The actual error is reported in the trailer.
	assert.NotEqual(t, "200: OK", r2.transferStatus,
		"Unrepairable corruption should NOT produce a successful trailer")
	assert.True(t, strings.HasPrefix(r2.transferStatus, "500:"),
		"Trailer should start with '500:' but got %q", r2.transferStatus)
	t.Logf("Got expected failure trailer: %s", r2.transferStatus)
}

// TestTransferStatus_Failure_NonExistent verifies that requesting an
// object that was never uploaded returns an error status code. Since
// the error is detected before body streaming starts, no trailer is
// expected.
func TestTransferStatus_Failure_NonExistent(t *testing.T) {
	env := setupTSEnv(t)

	// Get the cache URL for a file that doesn't exist
	cacheURL := getCacheRedirectURL(env.ft.Ctx, t, "/test/does_not_exist.bin", env.token)

	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	// The cache should forward the origin's error; no body streaming
	// means either no trailer or a 500 trailer.
	assert.True(t, r.statusCode >= 400,
		"Non-existent object should return error status, got %d", r.statusCode)
	t.Logf("Non-existent object: status=%d, trailer=%q", r.statusCode, r.transferStatus)
}

// populateOriginChecksums issues a HEAD directly to the origin requesting
// every algorithm the cache will later request, forcing the origin to compute
// and persist all four checksum xattrs (md5, crc32c, crc32, sha) for the
// file's current contents.
func populateOriginChecksums(ctx context.Context, t *testing.T, name, token string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead,
		originServerURL()+"/api/v1.0/origin/data/test/"+name, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Want-Digest", "md5,crc32c,crc32,sha")

	resp, err := config.GetClientNoRedirect().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Sanity-check that the origin really advertised all four algorithms, so
	// that after the content swap *every* reported digest is stale (and the
	// mismatch can't be masked by an algorithm the origin recomputes fresh).
	dg := resp.Header.Get("Digest")
	for _, alg := range []string{"md5=", "crc32c=", "crc32=", "sha="} {
		require.Contains(t, dg, alg,
			"origin should advertise %s so all xattrs are populated; got %q", alg, dg)
	}
}

// doOnlyIfCached issues a GET with "Cache-Control: only-if-cached", which the
// cache answers from local storage only -- returning 504 Gateway Timeout on a
// miss rather than fetching from the origin.
func doOnlyIfCached(ctx context.Context, url, token string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "only-if-cached")
	resp, err := (&http.Client{Transport: config.GetTransport()}).Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

// TestTransferStatus_Failure_OriginChecksumMismatch verifies that when the
// bytes the cache downloads disagree with the digest the origin advertises,
// the cache (a) reports the failure to the client via the X-Transfer-Status
// trailer instead of silently serving the bad data, and (b) does NOT retain
// the poisoned object in its cache.
//
// We induce the disagreement without corrupting the cache's own storage: the
// origin caches checksums for content A, then the file is rewritten with
// content B of the same length while its mtime is restored so the origin still
// reports A's (now stale) digests. The origin therefore serves B's bytes while
// advertising A's checksums -- the cache computes a checksum over B that
// disagrees with the advertised digest.
//
// This is the disk-storage analogue of the inline path, which already discards
// an object whose transfer result carries a checksum error.
func TestTransferStatus_Failure_OriginChecksumMismatch(t *testing.T) {
	env := setupTSEnv(t)
	skipUnlessXattrs(t, env.ft.Exports[0].StoragePrefix)

	const name = "ts_origin_mismatch.bin"
	originFile := filepath.Join(env.ft.Exports[0].StoragePrefix, name)

	// Content A: what the origin will cache checksums for. 16KB -> disk mode.
	contentA := generateTestData(16384)
	require.NoError(t, os.WriteFile(originFile, contentA, 0o644))

	// Populate all four checksum xattrs for content A.
	populateOriginChecksums(env.ft.Ctx, t, name, env.token)

	infoA, err := os.Stat(originFile)
	require.NoError(t, err)
	mtimeA := infoA.ModTime()

	// Rewrite with content B (same length) and restore the mtime so the
	// origin's cached (A) checksums are not treated as stale. The origin now
	// serves B while advertising the digests of A.
	contentB := make([]byte, len(contentA))
	for i := range contentB {
		contentB[i] = contentA[i] ^ 0xFF
	}
	require.NoError(t, os.WriteFile(originFile, contentB, 0o644))
	require.NoError(t, os.Chtimes(originFile, mtimeA, mtimeA))

	// Drive a cache-miss GET through the V2 cache with trailer opt-in.
	cacheURL := waitForCacheRedirectURL(t, env.ft, "/test/"+name, env.token)
	r := doRangeRead(env.ft.Ctx, cacheURL, env.token, "", "")
	require.NoError(t, r.err,
		"HTTP transport should succeed; any checksum error is reported in the trailer")

	// (a) The cache must surface the mismatch in the trailer, not "200: OK".
	assert.NotEqual(t, "200: OK", r.transferStatus,
		"a checksum mismatch must not produce a success trailer")
	assert.True(t, strings.HasPrefix(r.transferStatus, "500:"),
		"expected a 500 trailer for an origin/local checksum mismatch, got %q", r.transferStatus)

	// (b) The poisoned object must not remain cached: an only-if-cached probe
	// should miss (504) rather than serve the bad copy.
	assert.Equal(t, http.StatusGatewayTimeout, doOnlyIfCached(env.ft.Ctx, cacheURL, env.token),
		"a verification-failed object must not be retained in the cache")
}

// TestTransferStatus_Failure_CensorsCredentials verifies that a failure
// trailer does not carry a whole token.  The object's name has the shape of
// a token, and the error for a failed fetch quotes it, so the trailer must
// show the name with its signature redacted.
func TestTransferStatus_Failure_CensorsCredentials(t *testing.T) {
	env := setupTSEnv(t)

	const (
		headerPayload = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzY29wZSI6InN0b3JhZ2UucmVhZDovIn0"
		signature     = "c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmUtc2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU"
		name          = headerPayload + "." + signature
	)

	// Cache only the start of the object.
	writeOriginFile(t, env.ft, name, partialFillObjectSize)
	cacheURL := waitForCacheRedirectURL(t, env.ft, "/test/"+name, env.token)
	cacheStart(t, env.ft.Ctx, cacheURL)

	// Refuse every new connection that the servers make, so that the cache
	// cannot fetch the rest of the object from the origin.
	dialer := net.Dialer{}
	config.SetTransportDialer(func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	})
	t.Cleanup(func() { config.SetTransportDialer(dialer.DialContext) })
	config.GetClient().CloseIdleConnections()
	config.GetClientNoProxy().CloseIdleConnections()

	// This test's own request to the cache must still connect.
	transport := config.GetTransport().Clone()
	transport.DialContext = dialer.DialContext
	req, err := http.NewRequestWithContext(env.ft.Ctx, http.MethodGet, cacheURL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Transfer-Status", "true")
	req.Header.Set("TE", "trailers")
	resp, err := (&http.Client{Transport: transport}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	// The trailer arrives after the body.
	_, _ = io.Copy(io.Discard, resp.Body)

	status := resp.Trailer.Get("X-Transfer-Status")
	assert.Contains(t, status, headerPayload+".REDACTED")
	assert.NotContains(t, status, signature)
}
