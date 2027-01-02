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
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

const (
	// SHA-256 of "test file content", base64-encoded as RFC 3230 and the
	// IANA digest registry specify.
	testContentSHA256Base64 = "YPUjftQEnwOCZh7wCdK8QuSMPOs+22YA9wJOerO4OPM="
	testContentSHA256Hex    = "60f5237ed4049f0382661ef009d2bc42e48c3ceb3edb6600f7024e7ab3b838f3"
	// SHA-256 of different content, to stand in for a corrupted transfer.
	wrongSHA256Base64 = "yjEM8nCGrReZLurOyzJp3mYRHtUWEri2Dsq+y7aM+vw="
)

// TestSHA256DigestName checks the RFC 3230 name of SHA-256 in both directions,
// including the upper-case spelling the IANA registry uses.
func TestSHA256DigestName(t *testing.T) {
	assert.Equal(t, "sha-256", HttpDigestFromChecksum(AlgSHA256))
	for _, name := range []string{"sha-256", "SHA-256", "Sha-256"} {
		assert.Equal(t, AlgSHA256, ChecksumFromHttpDigest(name), name)
	}
	// "sha" is SHA-1 in RFC 3230; neither it nor an undashed spelling may be
	// mistaken for SHA-256.
	assert.Equal(t, AlgSHA1, ChecksumFromHttpDigest("sha"))
	assert.Equal(t, AlgUnknown, ChecksumFromHttpDigest("sha256"))
	assert.Contains(t, KnownChecksumTypesAsHttpDigest(), "sha-256")
}

// TestSHA256KnownVector checks the hash and its RFC 3230 encoding against the
// FIPS 180-2 test vector for "abc".
func TestSHA256KnownVector(t *testing.T) {
	h := NewChecksumHash(AlgSHA256)
	require.NotNil(t, h)
	_, err := h.Write([]byte("abc"))
	require.NoError(t, err)
	sum := h.Sum(nil)
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex.EncodeToString(sum))
	assert.Equal(t, "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=", checksumValueToHttpDigest(AlgSHA256, sum))
}

// TestEveryKnownChecksumTypeIsComplete guards the whole class of "added an
// algorithm to the enum but missed one of the switches" bugs: every known type
// needs a name, a hash, an encoding, and a Digest parser that agree.
func TestEveryKnownChecksumTypeIsComplete(t *testing.T) {
	writers, types := createChecksumHashes(KnownChecksumTypes())
	assert.Equal(t, KnownChecksumTypes(), types, "every known type must have a hash")
	require.Len(t, writers, len(types))

	for _, checksumType := range KnownChecksumTypes() {
		name := HttpDigestFromChecksum(checksumType)
		require.NotEmpty(t, name, "type %d has no HTTP digest name", checksumType)
		assert.Equal(t, checksumType, ChecksumFromHttpDigest(name), "name %q does not map back", name)

		h := NewChecksumHash(checksumType)
		require.NotNil(t, h, "type %s has no hash", name)
		_, err := h.Write([]byte("test file content"))
		require.NoError(t, err)
		sum := h.Sum(nil)

		encoded := checksumValueToHttpDigest(checksumType, sum)
		require.NotEqual(t, "(unknown checksum type)", encoded, "type %s has no encoding", name)

		header := http.Header{}
		header.Set("Digest", name+"="+encoded)
		parsed := parseDigestHeader(header, nil)
		require.Len(t, parsed, 1, "Digest %q did not parse", header.Get("Digest"))
		assert.Equal(t, checksumType, parsed[0].Algorithm)
		assert.Equal(t, sum, parsed[0].Value, "type %s does not round-trip", name)
	}
}

// forgetServiceDigests drops what the client remembers about host, before
// and after the test, so a port reused by another test's server cannot leak
// into this one.
func forgetServiceDigests(t *testing.T, host string) {
	serviceDigests.Delete(host)
	t.Cleanup(func() { serviceDigests.Delete(host) })
}

// TestStreamedChecksumTypes checks which types a transfer computes while it
// streams: sha-256 only when asked for, or when the service is known to offer
// it and nothing else the client computes.
func TestStreamedChecksumTypes(t *testing.T) {
	cheap := []ChecksumType{AlgMD5, AlgCRC32C, AlgCRC32, AlgSHA1}
	withSHA256 := append(slices.Clone(cheap), AlgSHA256)

	const (
		unseen    = "unseen.example.com:8443"
		onlySHA   = "only-sha256.example.com:8443"
		alsoMD5   = "sha256-and-md5.example.com:8443"
		onlyCRC32 = "crc32c.example.com:8443"
	)
	for _, host := range []string{unseen, onlySHA, alsoMD5, onlyCRC32} {
		forgetServiceDigests(t, host)
	}
	rememberServiceDigests(onlySHA, []ChecksumInfo{{Algorithm: AlgSHA256}})
	rememberServiceDigests(alsoMD5, []ChecksumInfo{{Algorithm: AlgSHA256}, {Algorithm: AlgMD5}})
	rememberServiceDigests(onlyCRC32, []ChecksumInfo{{Algorithm: AlgCRC32C}})

	// An ordinary transfer does not hash sha-256.
	assert.Equal(t, cheap, streamedChecksumTypes(nil, nil))
	assert.Equal(t, cheap, streamedChecksumTypes([]ChecksumType{AlgCRC32C}, []string{unseen}))
	assert.Equal(t, cheap, streamedChecksumTypes(nil, []string{alsoMD5, onlyCRC32}),
		"a service offering something cheaper does not need sha-256")
	_, created := createChecksumHashes(streamedChecksumTypes(nil, []string{unseen}))
	assert.NotContains(t, created, AlgSHA256)

	// Asked for by the caller, or the only thing a service offers.
	assert.Equal(t, withSHA256, streamedChecksumTypes([]ChecksumType{AlgSHA256}, nil))
	assert.Equal(t, withSHA256, streamedChecksumTypes(nil, []string{onlyCRC32, onlySHA}))
}

// TestParseDigestHeaderSHA256 checks that a SHA-256 digest is decoded from
// base64 whatever the case of its name, and that a malformed value is dropped
// rather than verified against.
func TestParseDigestHeaderSHA256(t *testing.T) {
	header := http.Header{}
	header.Add("Digest", "SHA-256="+testContentSHA256Base64)
	header.Add("Digest", "crc32c=977b8112, sha-256=not*base64")
	parsed := parseDigestHeader(header, nil)

	byAlg := map[ChecksumType][]byte{}
	for _, info := range parsed {
		byAlg[info.Algorithm] = info.Value
	}
	require.Len(t, parsed, 2, "the malformed sha-256 entry must be skipped")
	assert.Equal(t, testContentSHA256Hex, hex.EncodeToString(byAlg[AlgSHA256]))
	assert.Equal(t, "977b8112", hex.EncodeToString(byAlg[AlgCRC32C]))
}

// sha256OnlyServer answers HEAD with a single sha-256 Digest, as a storage
// plugin that has only the SHA-256 recorded for a large file does.  It serves
// "test file content" on GET and accepts any PUT.  The Want-Digest values it
// receives are recorded.
func sha256OnlyServer(t *testing.T, digest string) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var wantDigests []string
	svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			mu.Lock()
			wantDigests = append(wantDigests, r.Header.Get("Want-Digest"))
			mu.Unlock()
			w.Header().Set("Content-Length", "17")
			w.Header().Set("Digest", "sha-256="+digest)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.Header().Set("Content-Length", "17")
			w.WriteHeader(http.StatusOK)
			_, err := w.Write([]byte("test file content"))
			assert.NoError(t, err)
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, "test file content", string(body))
			w.WriteHeader(http.StatusCreated)
		case "PROPFIND":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(svr.Close)
	return svr, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), wantDigests...)
	}
}

// assertSHA256Mismatch checks that err is a checksum mismatch on sha-256.
func assertSHA256Mismatch(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var pe *error_codes.PelicanError
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, error_codes.NewTransfer_ChecksumMismatchError(errors.New("test")).Code(), pe.Code())
	var mismatch *ChecksumMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, "checksum mismatch for sha-256; client computed "+testContentSHA256Base64+
		", server reported "+wrongSHA256Base64, mismatch.Error())
}

// TestDownloadVerifiesSHA256Only checks downloads from a server that offers
// nothing but sha-256.  From a service not seen before, the client does not
// hash sha-256 while streaming: it verifies by reading the downloaded file
// back, and a download that leaves no file cannot be verified.  When the
// caller asks for sha-256, or the service is known to offer only sha-256, the
// client hashes it while streaming and verifies even a discarded download.
func TestDownloadVerifiesSHA256Only(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	for _, tc := range []struct {
		name      string
		digest    string
		toFile    bool
		required  bool
		requested []ChecksumType
		remember  bool
		mismatch  bool
		missing   bool
	}{
		{name: "read-back-matching", digest: testContentSHA256Base64, toFile: true, required: true},
		{name: "read-back-wrong", digest: wrongSHA256Base64, toFile: true, mismatch: true},
		{name: "streamed-unverifiable-required", digest: testContentSHA256Base64, required: true, missing: true},
		{name: "streamed-unverifiable-optional", digest: wrongSHA256Base64},
		{name: "streamed-requested-matching", digest: testContentSHA256Base64, required: true, requested: []ChecksumType{AlgSHA256}},
		{name: "streamed-requested-wrong", digest: wrongSHA256Base64, requested: []ChecksumType{AlgSHA256}, mismatch: true},
		{name: "streamed-remembered-matching", digest: testContentSHA256Base64, required: true, remember: true},
		{name: "streamed-remembered-wrong", digest: wrongSHA256Base64, remember: true, mismatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test_utils.InitClient(t, map[param.Param]any{
				param.Logging_Level: "debug",
				param.TLSSkipVerify: true,
			})
			svr, wantDigests := sha256OnlyServer(t, tc.digest)
			svrURL, err := url.Parse(svr.URL)
			require.NoError(t, err)
			forgetServiceDigests(t, svrURL.Host)
			if tc.remember {
				rememberServiceDigests(svrURL.Host, []ChecksumInfo{{Algorithm: AlgSHA256}})
			}

			localPath := os.DevNull
			if tc.toFile {
				localPath = filepath.Join(t.TempDir(), "test.txt")
			}
			transfer := &transferFile{
				xferType: transferTypeDownload,
				ctx:      context.Background(),
				job: &TransferJob{
					remoteURL: &pelican_url.PelicanURL{
						Scheme: "pelican://",
						Host:   svrURL.Host,
						Path:   svrURL.Path + "/test.txt",
					},
				},
				localPath:          localPath,
				remoteURL:          svrURL,
				attempts:           []transferAttemptDetails{{Url: svrURL}},
				requireChecksum:    tc.required,
				requestedChecksums: tc.requested,
			}
			result, err := downloadObject(transfer)
			require.NoError(t, err)

			require.NotEmpty(t, wantDigests())
			for _, want := range wantDigests() {
				assert.Contains(t, strings.Split(want, ","), "sha-256", "the client must ask for sha-256")
			}
			require.Len(t, result.ServerChecksums, 1)
			assert.Equal(t, AlgSHA256, result.ServerChecksums[0].Algorithm)

			switch {
			case tc.mismatch:
				assertSHA256Mismatch(t, result.Error)
			case tc.missing:
				require.Error(t, result.Error)
				var pe *error_codes.PelicanError
				require.ErrorAs(t, result.Error, &pe)
				assert.Equal(t, error_codes.NewTransfer_ChecksumMissingError(errors.New("test")).Code(), pe.Code())
			default:
				require.NoError(t, result.Error)
			}
			if tc.toFile && !tc.mismatch {
				content, err := os.ReadFile(localPath)
				require.NoError(t, err)
				assert.Equal(t, "test file content", string(content))
			}
		})
	}
}

// TestUploadVerifiesSHA256Only is the upload counterpart: the client verifies
// what it sent against a destination that reports only sha-256, by reading
// the source file back or, when the user asked for sha-256 by name, from the
// hash computed while streaming.
func TestUploadVerifiesSHA256Only(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	for _, tc := range []struct {
		name      string
		digest    string
		requested []ChecksumType
		mismatch  bool
	}{
		{name: "read-back-matching", digest: testContentSHA256Base64},
		{name: "read-back-wrong", digest: wrongSHA256Base64, mismatch: true},
		{name: "streamed-requested-matching", digest: testContentSHA256Base64, requested: []ChecksumType{AlgSHA256}},
		{name: "streamed-requested-wrong", digest: wrongSHA256Base64, requested: []ChecksumType{AlgSHA256}, mismatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test_utils.InitClient(t, map[param.Param]any{
				param.Logging_Level: "debug",
				param.TLSSkipVerify: true,
			})
			svr, _ := sha256OnlyServer(t, tc.digest)
			svrURL, err := url.Parse(svr.URL)
			require.NoError(t, err)
			forgetServiceDigests(t, svrURL.Host)

			tempFile := filepath.Join(t.TempDir(), "testfile.txt")
			require.NoError(t, os.WriteFile(tempFile, []byte("test file content"), 0644))

			transfer := &transferFile{
				ctx: context.Background(),
				job: &TransferJob{
					requireChecksum:    true,
					requestedChecksums: tc.requested,
					dirResp: server_structs.DirectorResponse{
						ObjectServers: []*url.URL{svrURL},
					},
					remoteURL: &pelican_url.PelicanURL{
						Scheme: "pelican://",
						Host:   svrURL.Host,
						Path:   svrURL.Path + "/testfile.txt",
					},
				},
				localPath:          tempFile,
				remoteURL:          svrURL,
				attempts:           []transferAttemptDetails{{Url: svrURL}},
				requireChecksum:    true,
				requestedChecksums: tc.requested,
			}
			result, err := uploadObject(transfer)
			require.NoError(t, err)

			require.Len(t, result.ServerChecksums, 1)
			assert.Equal(t, AlgSHA256, result.ServerChecksums[0].Algorithm)
			if tc.mismatch {
				assertSHA256Mismatch(t, result.Error)
				return
			}
			require.NoError(t, result.Error)
			if len(tc.requested) > 0 {
				require.Len(t, result.ClientChecksums, 1)
				assert.Equal(t, AlgSHA256, result.ClientChecksums[0].Algorithm)
				assert.Equal(t, testContentSHA256Hex, hex.EncodeToString(result.ClientChecksums[0].Value))
			}
		})
	}
}
