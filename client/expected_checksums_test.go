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
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/test_utils"
)

func crc32cOf(body []byte) ChecksumInfo {
	return ChecksumInfo{Algorithm: AlgCRC32C, Value: binary.BigEndian.AppendUint32(nil, crc32.Checksum(body, crc32cTable))}
}

func md5Of(body []byte) ChecksumInfo {
	sum := md5.Sum(body)
	return ChecksumInfo{Algorithm: AlgMD5, Value: sum[:]}
}

// digestServer serves body, with the given Digest header on GET responses
// when digest is not empty.  bodiesSent counts the GET responses whose body
// the server began to send.
func digestServer(t *testing.T, body []byte, digest string) (*url.URL, *atomic.Int32) {
	t.Helper()
	var bodiesSent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if digest != "" {
			w.Header().Set("Digest", digest)
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			bodiesSent.Add(1)
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return u, &bodiesSent
}

// checkedDownload downloads to a file in a new directory, holding the
// download to the expected checksums, and returns the results and the
// destination.
func checkedDownload(t *testing.T, expected []ChecksumInfo, servers ...*url.URL) (TransferResults, string) {
	t.Helper()
	attempts := make([]transferAttemptDetails, 0, len(servers))
	for _, u := range servers {
		attempts = append(attempts, transferAttemptDetails{Url: u})
	}
	dest := filepath.Join(t.TempDir(), "object")
	ec, ok := WithExpectedChecksums("the job ad", expected...).Value().(*expectedChecksums)
	require.True(t, ok)
	transfer := &transferFile{
		xferType: transferTypeDownload,
		ctx:      context.Background(),
		job: &TransferJob{
			remoteURL: &pelican_url.PelicanURL{Scheme: "pelican://", Host: servers[0].Host, Path: "/test.txt"},
		},
		remoteURL:         servers[0],
		localPath:         dest,
		attempts:          attempts,
		expectedChecksums: ec,
		skipChecksums:     true,
	}
	results, err := downloadObject(transfer)
	require.NoError(t, err)
	return results, dest
}

// requireNoDownload checks that nothing -- neither the object nor a
// temporary file -- was left in dest's directory.
func requireNoDownload(t *testing.T, dest string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(dest))
	require.NoError(t, err)
	assert.Empty(t, entries, "no file may be left behind")
}

func expectedMismatch(t *testing.T, err error) *ExpectedChecksumMismatchError {
	t.Helper()
	require.Error(t, err)
	var mismatch *ExpectedChecksumMismatchError
	require.True(t, errors.As(err, &mismatch), "got %v", err)
	var pe *error_codes.PelicanError
	require.True(t, errors.As(err, &pe), "got %v", err)
	assert.Equal(t, "Transfer.ChecksumMismatch", pe.ErrorType())
	assert.Contains(t, err.Error(), "differs from the version at the origin")
	assert.Contains(t, err.Error(), "(from the job ad)")
	return mismatch
}

// TestExpectedChecksumsMatch checks that a download whose server reports, and
// whose data has, the expected checksums succeeds.
func TestExpectedChecksumsMatch(t *testing.T) {
	test_utils.InitClient(t, map[param.Param]any{})
	body := []byte("the version at the origin")
	srv, _ := digestServer(t, body, "crc32c="+checksumValueToHttpDigest(AlgCRC32C, crc32cOf(body).Value))
	results, dest := checkedDownload(t, []ChecksumInfo{crc32cOf(body), md5Of(body)}, srv)
	require.NoError(t, results.Error)
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

// TestExpectedChecksumsServerMismatch checks that a server reporting another
// checksum is refused before its body is read, and that the next server is
// tried.
func TestExpectedChecksumsServerMismatch(t *testing.T) {
	test_utils.InitClient(t, map[param.Param]any{})
	origin := []byte("the version at the origin")
	stale := []byte("an older version held by a cache")
	staleDigest := "crc32c=" + checksumValueToHttpDigest(AlgCRC32C, crc32cOf(stale).Value)
	expected := []ChecksumInfo{crc32cOf(origin)}

	t.Run("only-server", func(t *testing.T) {
		srv, _ := digestServer(t, stale, staleDigest)
		results, dest := checkedDownload(t, expected, srv)
		mismatch := expectedMismatch(t, results.Error)
		assert.False(t, mismatch.Computed)
		assert.Equal(t, srv.Host, mismatch.Server)
		assert.Contains(t, results.Error.Error(), fmt.Sprintf("object at %s differs", srv.Host))
		assert.Contains(t, results.Error.Error(), "expected crc32c "+checksumValueToHttpDigest(AlgCRC32C, crc32cOf(origin).Value))
		assert.Contains(t, results.Error.Error(), "reports "+checksumValueToHttpDigest(AlgCRC32C, crc32cOf(stale).Value))
		requireNoDownload(t, dest)
	})

	t.Run("next-server", func(t *testing.T) {
		cache, _ := digestServer(t, stale, staleDigest)
		next, nextBodies := digestServer(t, origin, "")
		results, dest := checkedDownload(t, expected, cache, next)
		require.NoError(t, results.Error)
		require.Len(t, results.Attempts, 2)
		assert.Error(t, results.Attempts[0].Error, "the stale cache's attempt fails")
		assert.EqualValues(t, 1, nextBodies.Load())
		got, err := os.ReadFile(dest)
		require.NoError(t, err)
		assert.Equal(t, origin, got)
	})
}

// TestExpectedChecksumsComputedMismatch checks that data whose computed
// checksum differs fails the download and is not kept, even when no server
// reported a checksum.
func TestExpectedChecksumsComputedMismatch(t *testing.T) {
	test_utils.InitClient(t, map[param.Param]any{})
	origin := []byte("the version at the origin")
	stale := []byte("an older version held by a cache")
	srv, _ := digestServer(t, stale, "")
	results, dest := checkedDownload(t, []ChecksumInfo{md5Of(origin)}, srv)
	mismatch := expectedMismatch(t, results.Error)
	assert.True(t, mismatch.Computed)
	assert.Contains(t, results.Error.Error(), "expected md5 "+base64.StdEncoding.EncodeToString(md5Of(origin).Value))
	assert.Contains(t, results.Error.Error(), "downloaded data has md5 "+base64.StdEncoding.EncodeToString(md5Of(stale).Value))
	requireNoDownload(t, dest)
}

// TestExpectedChecksumsAdvisory checks that a download nothing could be
// compared against succeeds: an algorithm the server reports that is not
// expected, and an expected algorithm the client does not know.
func TestExpectedChecksumsAdvisory(t *testing.T) {
	test_utils.InitClient(t, map[param.Param]any{})
	body := []byte("the version at the origin")

	// The server reports md5 of other data, but only crc32c is expected.
	srv, _ := digestServer(t, body, "md5="+base64.StdEncoding.EncodeToString(md5Of([]byte("other")).Value))
	results, _ := checkedDownload(t, []ChecksumInfo{crc32cOf(body)}, srv)
	require.NoError(t, results.Error)

	// Nothing known is expected.
	srv, _ = digestServer(t, body, "")
	results, dest := checkedDownload(t, []ChecksumInfo{{Algorithm: AlgUnknown, Value: []byte{1}}}, srv)
	require.NoError(t, results.Error)
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

// TestChecksumFromHttpDigestValue checks the parsing of checksums written as
// in a Digest header.
func TestChecksumFromHttpDigestValue(t *testing.T) {
	info, err := ChecksumFromHttpDigestValue("crc32c", "1a2b3c")
	require.NoError(t, err)
	assert.Equal(t, ChecksumInfo{Algorithm: AlgCRC32C, Value: []byte{0x00, 0x1a, 0x2b, 0x3c}}, info)

	info, err = ChecksumFromHttpDigestValue("MD5", "rL0Y20zC+Fzt72VPzMSk2A==")
	require.NoError(t, err)
	assert.Equal(t, AlgMD5, info.Algorithm)
	assert.Len(t, info.Value, 16)

	info, err = ChecksumFromHttpDigestValue("sha", base64.StdEncoding.EncodeToString(make([]byte, 20)))
	require.NoError(t, err)
	assert.Equal(t, AlgSHA1, info.Algorithm)

	for _, bad := range [][2]string{
		{"crc32c", ""},
		{"crc32c", "123456789"},
		{"crc32", "xyz"},
		{"md5", "not base64!"},
		{"md5", base64.StdEncoding.EncodeToString(make([]byte, 20))},
		{"sha256", "AAAA"},
	} {
		_, err := ChecksumFromHttpDigestValue(bad[0], bad[1])
		assert.Error(t, err, "%s:%s", bad[0], bad[1])
	}
}
