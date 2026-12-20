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
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"hash/crc32"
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

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

// digestNames returns the name each checksum type has in a Want-Digest header,
// so that a failed assertion prints "sha" instead of the type's number.
func digestNames(types []ChecksumType) []string {
	names := make([]string, len(types))
	for idx, checksumType := range types {
		names[idx] = HttpDigestFromChecksum(checksumType)
	}
	return names
}

// TestRankedChecksumTypes checks the list of checksum types an upload asks the
// server for: the types the user prefers come first, in the user's order, and
// every other known type follows so the server can still fall back to one.
//
// The order of the types the user did not name is not promised, so the cases
// check those as a set.
func TestRankedChecksumTypes(t *testing.T) {
	testCases := []struct {
		name      string
		preferred []ChecksumType
	}{
		{
			name:      "no preference",
			preferred: nil,
		},
		{
			name:      "one preferred type that is last in the known order",
			preferred: []ChecksumType{AlgSHA1},
		},
		{
			name:      "one preferred type that is already first in the known order",
			preferred: []ChecksumType{AlgMD5},
		},
		{
			name:      "two preferred types keep the user's order",
			preferred: []ChecksumType{AlgCRC32, AlgMD5},
		},
		{
			name:      "every known type, in reverse of the known order",
			preferred: []ChecksumType{AlgSHA1, AlgCRC32, AlgCRC32C, AlgMD5},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			preferred := digestNames(tc.preferred)
			ranked := digestNames(rankedChecksumTypes(tc.preferred))

			require.GreaterOrEqual(t, len(ranked), len(preferred))
			assert.Equal(t, preferred, ranked[:len(preferred)],
				"the preferred types must come first, in the order the user gave them")
			// ElementsMatch compares the two lists as multisets, so it also
			// fails if a type appears twice or a known type is left out.
			assert.ElementsMatch(t, KnownChecksumTypesAsHttpDigest(), ranked,
				"every known type must be listed exactly once so the server can fall back")
		})
	}

	// The caller keeps using its own list after the call (it is the list of
	// types the user requested), so the function must not write to it, not even
	// to spare capacity beyond its length.
	t.Run("does not modify the caller's list", func(t *testing.T) {
		backing := []ChecksumType{AlgSHA1, AlgUnknown, AlgUnknown, AlgUnknown}
		preferred := backing[:1]

		ranked := rankedChecksumTypes(preferred)

		require.Len(t, ranked, len(KnownChecksumTypes()))
		assert.Equal(t, []ChecksumType{AlgSHA1, AlgUnknown, AlgUnknown, AlgUnknown}, backing)
	})
}

// TestVerifyTransferChecksums checks the rules verifyTransferChecksums follows
// when it compares the checksums the client computed with the ones the server
// provided:
//
//   - Every type the user requested is compared if both sides have it.
//   - A requested type that one side lacks produces one warning, naming the side.
//   - If no requested type could be compared, every type the server provided is
//     compared instead, without a warning.
//   - Any mismatch is an error.
//   - If nothing could be compared, the transfer is not verified; that is an
//     error only if the user requires checksums.
func TestVerifyTransferChecksums(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Warnings and debug messages are counted below, so both levels must be
	// enabled or the "no warning" cases would pass for the wrong reason.
	test_utils.InitClient(t, map[param.Param]any{
		param.Logging_Level: "debug",
	})

	// verifyTransferChecksums only compares bytes, so these need not be real
	// digests of anything.
	good := []byte{0x01, 0x02, 0x03, 0x04}
	bad := []byte{0xff, 0xfe, 0xfd, 0xfc}

	// checksums builds a map that holds the same value for each given type.
	checksums := func(value []byte, types ...ChecksumType) map[ChecksumType][]byte {
		result := make(map[ChecksumType][]byte, len(types))
		for _, checksumType := range types {
			result[checksumType] = value
		}
		return result
	}
	// The client computes every known type during a transfer, so most cases
	// start from this map.
	clientAll := func() map[ChecksumType][]byte {
		return checksums(good, KnownChecksumTypes()...)
	}

	// The warn-once memory is process-wide. Clear it so that no case passes or
	// fails because of a warning an earlier case or test already produced.
	resetWarnOnce := func() {
		for _, checksumType := range KnownChecksumTypes() {
			checksumFallbacksSeen.Delete(checksumType)
		}
	}
	messagesAt := func(entries []*logrus.Entry, level logrus.Level) (messages []string) {
		for _, entry := range entries {
			if entry.Level == level {
				messages = append(messages, entry.Message)
			}
		}
		return
	}

	type wantError int
	const (
		noError wantError = iota
		mismatchError
		missingError
	)

	testCases := []struct {
		name            string
		client          map[ChecksumType][]byte
		server          map[ChecksumType][]byte
		requested       []ChecksumType
		requireChecksum bool

		wantVerified bool
		wantError    wantError
		// For mismatchError: the type the error must name.
		wantMismatchType ChecksumType
		// One entry per expected warning, in order; each is text the warning
		// must contain.
		wantWarnings []string
	}{
		// --- The user requested types, and they can be compared ---
		{
			// A V2 origin returns every type it supports. The requested type is
			// among them, so the user must not be told it was missing.
			name:            "server provides every type and the requested one matches",
			client:          clientAll(),
			server:          checksums(good, KnownChecksumTypes()...),
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: true,
			wantVerified:    true,
		},
		{
			name:            "server provides only the requested type and it matches",
			client:          clientAll(),
			server:          checksums(good, AlgSHA1),
			requested:       []ChecksumType{AlgSHA1},
			requireChecksum: true,
			wantVerified:    true,
		},
		{
			// The requested type decides the result even if the server also
			// provides another type that matches.
			name:   "requested type mismatches while another provided type matches",
			client: clientAll(),
			server: map[ChecksumType][]byte{
				AlgMD5:    good,
				AlgCRC32C: bad,
			},
			requested:        []ChecksumType{AlgCRC32C},
			requireChecksum:  true,
			wantError:        mismatchError,
			wantMismatchType: AlgCRC32C,
		},
		{
			// Verification does not stop at the first requested type that
			// matches; every requested type is compared.
			name:   "second requested type mismatches after the first matches",
			client: clientAll(),
			server: map[ChecksumType][]byte{
				AlgMD5:    good,
				AlgCRC32C: bad,
			},
			requested:        []ChecksumType{AlgMD5, AlgCRC32C},
			requireChecksum:  true,
			wantError:        mismatchError,
			wantMismatchType: AlgCRC32C,
		},
		{
			name:            "a mismatch is an error even if checksums are not required",
			client:          clientAll(),
			server:          checksums(bad, AlgCRC32C),
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: false,
			wantError:       mismatchError, wantMismatchType: AlgCRC32C,
		},

		// --- The user requested types, and some cannot be compared ---
		{
			name:            "requested type is missing on the server, another provided type matches",
			client:          clientAll(),
			server:          checksums(good, AlgMD5),
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: true,
			wantVerified:    true,
			wantWarnings:    []string{"crc32c was not provided by the server"},
		},
		{
			name:             "requested type is missing on the server, another provided type mismatches",
			client:           clientAll(),
			server:           checksums(bad, AlgMD5),
			requested:        []ChecksumType{AlgCRC32C},
			requireChecksum:  true,
			wantError:        mismatchError,
			wantMismatchType: AlgMD5,
			wantWarnings:     []string{"crc32c was not provided by the server"},
		},
		{
			name:            "requested type is missing on the client",
			client:          checksums(good, AlgMD5),
			server:          checksums(good, AlgMD5, AlgCRC32C),
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: true,
			wantVerified:    true,
			wantWarnings:    []string{"crc32c was not computed by the client"},
		},
		{
			name:            "requested type is missing on both sides",
			client:          checksums(good, AlgMD5),
			server:          checksums(good, AlgMD5),
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: true,
			wantVerified:    true,
			wantWarnings:    []string{"crc32c was not computed by the client and was not provided by the server"},
		},
		{
			// One requested type that can be compared is enough to verify, but
			// the user still learns about the one that could not be.
			name:            "first requested type is missing on the server, second matches",
			client:          clientAll(),
			server:          checksums(good, AlgMD5),
			requested:       []ChecksumType{AlgCRC32C, AlgMD5},
			requireChecksum: true,
			wantVerified:    true,
			wantWarnings:    []string{"crc32c was not provided by the server"},
		},
		{
			name:            "each requested type that is missing gets its own warning",
			client:          clientAll(),
			server:          checksums(good, AlgMD5),
			requested:       []ChecksumType{AlgCRC32C, AlgSHA1},
			requireChecksum: true,
			wantVerified:    true,
			wantWarnings: []string{
				"crc32c was not provided by the server",
				"sha was not provided by the server",
			},
		},

		// --- The user requested nothing: use what the server provides, quietly ---
		{
			name:            "nothing requested and a provided type matches",
			client:          clientAll(),
			server:          checksums(good, AlgMD5),
			requested:       nil,
			requireChecksum: true,
			wantVerified:    true,
		},
		{
			name:             "nothing requested and a provided type mismatches",
			client:           clientAll(),
			server:           checksums(bad, AlgMD5),
			requested:        nil,
			requireChecksum:  true,
			wantError:        mismatchError,
			wantMismatchType: AlgMD5,
		},
		{
			// Every provided type is compared, so one that matches does not
			// hide another that mismatches.
			name:   "nothing requested, one provided type matches and another mismatches",
			client: clientAll(),
			server: map[ChecksumType][]byte{
				AlgMD5:  good,
				AlgSHA1: bad,
			},
			requested:        nil,
			requireChecksum:  true,
			wantError:        mismatchError,
			wantMismatchType: AlgSHA1,
		},

		// --- Nothing can be compared at all ---
		{
			name:            "server provides nothing and checksums are required",
			client:          clientAll(),
			server:          nil,
			requested:       nil,
			requireChecksum: true,
			wantError:       missingError,
		},
		{
			name:            "server provides nothing and checksums are not required",
			client:          clientAll(),
			server:          nil,
			requested:       nil,
			requireChecksum: false,
		},
		{
			name:            "server provides only a type the client lacks and checksums are required",
			client:          checksums(good, AlgCRC32C),
			server:          checksums(good, AlgSHA1),
			requested:       nil,
			requireChecksum: true,
			wantError:       missingError,
		},
		{
			name:            "server provides only a type the client lacks and checksums are not required",
			client:          checksums(good, AlgCRC32C),
			server:          checksums(good, AlgSHA1),
			requested:       nil,
			requireChecksum: false,
		},
		{
			name:            "requested type is missing, nothing else can be compared, checksums are required",
			client:          clientAll(),
			server:          nil,
			requested:       []ChecksumType{AlgCRC32C},
			requireChecksum: true,
			wantError:       missingError,
			wantWarnings:    []string{"crc32c was not provided by the server"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resetWarnOnce()
			hook := logrustest.NewGlobal()
			defer hook.Reset()

			verified, err := verifyTransferChecksums(tc.client, tc.server, tc.requested, tc.requireChecksum, logrus.Fields{})

			assert.Equal(t, tc.wantVerified, verified)

			switch tc.wantError {
			case noError:
				assert.NoError(t, err)
			case mismatchError:
				var pelicanErr *error_codes.PelicanError
				require.ErrorAs(t, err, &pelicanErr)
				assert.Equal(t, error_codes.NewTransfer_ChecksumMismatchError(nil).Code(), pelicanErr.Code())

				var mismatch *ChecksumMismatchError
				require.ErrorAs(t, err, &mismatch)
				assert.Equal(t,
					HttpDigestFromChecksum(tc.wantMismatchType), HttpDigestFromChecksum(mismatch.Info.Algorithm),
					"the error must name the type that mismatched")
				assert.Equal(t, tc.client[tc.wantMismatchType], mismatch.Info.Value,
					"the error must carry the client's value")
				assert.Equal(t, tc.server[tc.wantMismatchType], mismatch.ServerValue,
					"the error must carry the server's value")
			case missingError:
				var pelicanErr *error_codes.PelicanError
				require.ErrorAs(t, err, &pelicanErr)
				assert.Equal(t, error_codes.NewTransfer_ChecksumMissingError(nil).Code(), pelicanErr.Code())
				assert.ErrorIs(t, err, ErrServerChecksumMissing)
			}

			warnings := messagesAt(hook.AllEntries(), logrus.WarnLevel)
			require.Len(t, warnings, len(tc.wantWarnings), "warnings logged: %q", warnings)
			for idx, want := range tc.wantWarnings {
				assert.Contains(t, warnings[idx], want)
			}
		})
	}

	// A bulk transfer verifies many objects against the same server. The user
	// should be told once that a requested type is missing, not once per object.
	t.Run("a repeated missing type is logged at debug level after the first warning", func(t *testing.T) {
		resetWarnOnce()
		hook := logrustest.NewGlobal()
		defer hook.Reset()

		const want = "crc32c was not provided by the server"
		countContaining := func(messages []string) (n int) {
			for _, message := range messages {
				if strings.Contains(message, want) {
					n++
				}
			}
			return
		}

		for range 3 {
			verified, err := verifyTransferChecksums(
				clientAll(), checksums(good, AlgMD5), []ChecksumType{AlgCRC32C}, true, logrus.Fields{})
			require.NoError(t, err)
			require.True(t, verified)
		}

		entries := hook.AllEntries()
		assert.Equal(t, 1, countContaining(messagesAt(entries, logrus.WarnLevel)),
			"only the first occurrence is a warning")
		assert.Equal(t, 2, countContaining(messagesAt(entries, logrus.DebugLevel)),
			"later occurrences are still logged, at debug level")
	})
}

// TestUploadAsksForRequestedChecksumFirst checks the checksum request an upload
// sends after the object is written. The server is free to choose which digest
// it returns, and an XRootD origin is expected to return the first type in the
// Want-Digest header that it supports. So the upload must list the types the
// user requested first, or the user's choice has no effect, and it must still
// list every other known type so a server that lacks the requested one can
// answer with another.
//
// The test server below follows that same "first supported type" rule. It
// shows what the client sends and how the client handles the answer; it cannot
// show that a real origin follows the rule (the federation tests cover that).
func TestUploadAsksForRequestedChecksumFirst(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	const body = "test file content"

	// The digests of the body, computed here without the client's own code and
	// encoded the way a Digest header carries them (RFC 3230): hex for CRC32C,
	// base64 for MD5 and SHA-1.
	//
	// CRC32 is left out on purpose. This test is about the order of the types
	// in the request, and no case below needs a CRC32 value, so the test does
	// not depend on which CRC-32 variant the client computes.
	md5Sum := md5.Sum([]byte(body))
	sha1Sum := sha1.Sum([]byte(body))
	digests := map[ChecksumType]string{
		AlgMD5:    base64.StdEncoding.EncodeToString(md5Sum[:]),
		AlgSHA1:   base64.StdEncoding.EncodeToString(sha1Sum[:]),
		AlgCRC32C: fmt.Sprintf("%08x", crc32.Checksum([]byte(body), crc32.MakeTable(crc32.Castagnoli))),
	}

	knownDigestNames := KnownChecksumTypesAsHttpDigest()

	testCases := []struct {
		name string
		// The types the user requested.
		requested []ChecksumType
		// The types the test server can provide.
		supported []ChecksumType

		// The names the Want-Digest header must start with.
		wantFirst []string
		// The type the server is expected to answer with.
		wantServerType ChecksumType
		// The types the client must report back to the caller.
		wantClientTypes []ChecksumType
	}{
		{
			// Before the fix the header always started with md5, so this
			// server would have answered with md5.
			name:            "requested type is supported by the server",
			requested:       []ChecksumType{AlgSHA1},
			supported:       []ChecksumType{AlgMD5, AlgSHA1},
			wantFirst:       []string{"sha"},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgSHA1},
		},
		{
			name:            "two requested types keep the user's order",
			requested:       []ChecksumType{AlgCRC32C, AlgSHA1},
			supported:       []ChecksumType{AlgMD5, AlgSHA1},
			wantFirst:       []string{"crc32c", "sha"},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgCRC32C, AlgSHA1},
		},
		{
			// The server falls back to a type it has, and the upload is still
			// verified with it.
			name:            "requested type is not supported by the server",
			requested:       []ChecksumType{AlgCRC32C},
			supported:       []ChecksumType{AlgMD5},
			wantFirst:       []string{"crc32c"},
			wantServerType:  AlgMD5,
			wantClientTypes: []ChecksumType{AlgCRC32C},
		},
		{
			// With no preference the client reports the default type.
			name:            "nothing requested",
			requested:       nil,
			supported:       []ChecksumType{AlgSHA1},
			wantFirst:       []string{},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgDefault},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test_utils.InitClient(t, map[param.Param]any{
				param.Logging_Level: "debug",
				param.TLSSkipVerify: true,
			})

			var mu sync.Mutex
			var wantDigestHeaders []string

			svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPut:
					received, err := io.ReadAll(r.Body)
					assert.NoError(t, err)
					assert.Equal(t, body, string(received))
					w.WriteHeader(http.StatusOK)
				case http.MethodHead:
					wantDigest := r.Header.Get("Want-Digest")
					mu.Lock()
					wantDigestHeaders = append(wantDigestHeaders, wantDigest)
					mu.Unlock()

					// Answer with the first requested type this server supports.
					for _, name := range strings.Split(wantDigest, ",") {
						checksumType := ChecksumFromHttpDigest(strings.TrimSpace(name))
						if slices.Contains(tc.supported, checksumType) {
							w.Header().Set("Digest", name+"="+digests[checksumType])
							break
						}
					}
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
					w.WriteHeader(http.StatusOK)
				default:
					// The upload first checks whether the object exists.
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer svr.Close()
			svrURL, err := url.Parse(svr.URL)
			require.NoError(t, err)

			localFile := filepath.Join(t.TempDir(), "testfile.txt")
			require.NoError(t, os.WriteFile(localFile, []byte(body), 0644))

			transfer := &transferFile{
				xferType: transferTypeUpload,
				ctx:      context.Background(),
				job: &TransferJob{
					dirResp: server_structs.DirectorResponse{
						ObjectServers: []*url.URL{svrURL},
					},
					remoteURL: &pelican_url.PelicanURL{
						Scheme: "pelican://",
						Host:   svrURL.Host,
						Path:   svrURL.Path + "/testfile.txt",
					},
				},
				localPath:          localFile,
				remoteURL:          svrURL,
				attempts:           []transferAttemptDetails{{Url: svrURL}},
				requestedChecksums: tc.requested,
				requireChecksum:    true,
			}

			transferResult, err := uploadObject(transfer)
			require.NoError(t, err)
			require.NoError(t, transferResult.Error, "the upload must be verified with the type the server answered with")

			// What the client asked for.
			mu.Lock()
			headers := slices.Clone(wantDigestHeaders)
			mu.Unlock()
			require.Len(t, headers, 1, "the upload should ask for checksums exactly once")
			asked := strings.Split(headers[0], ",")
			require.GreaterOrEqual(t, len(asked), len(tc.wantFirst))
			assert.Equal(t, tc.wantFirst, asked[:len(tc.wantFirst)],
				"the requested types must come first in Want-Digest (%q), in the user's order", headers[0])
			assert.ElementsMatch(t, knownDigestNames, asked,
				"Want-Digest (%q) must list every known type exactly once so the server can fall back", headers[0])

			// What the server answered with.
			require.Len(t, transferResult.ServerChecksums, 1)
			serverChecksum := transferResult.ServerChecksums[0]
			assert.Equal(t, HttpDigestFromChecksum(tc.wantServerType), HttpDigestFromChecksum(serverChecksum.Algorithm),
				"the server should answer with the first type in Want-Digest (%q) that it supports", headers[0])
			assert.Equal(t, digests[serverChecksum.Algorithm],
				checksumValueToHttpDigest(serverChecksum.Algorithm, serverChecksum.Value))

			// What the client reports back to the caller.
			clientTypes := make([]ChecksumType, 0, len(transferResult.ClientChecksums))
			for _, clientChecksum := range transferResult.ClientChecksums {
				clientTypes = append(clientTypes, clientChecksum.Algorithm)
				assert.Equal(t, digests[clientChecksum.Algorithm],
					checksumValueToHttpDigest(clientChecksum.Algorithm, clientChecksum.Value),
					"the client's %s value must be the digest of the uploaded bytes",
					HttpDigestFromChecksum(clientChecksum.Algorithm))
			}
			assert.Equal(t, digestNames(tc.wantClientTypes), digestNames(clientTypes))
		})
	}
}

// TestDownloadAsksForRequestedChecksumFirst is the download counterpart of
// TestUploadAsksForRequestedChecksumFirst: it checks the checksum request a
// download sends after the object is read. The cases and the test server
// follow the upload test.
func TestDownloadAsksForRequestedChecksumFirst(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	const body = "test file content"

	// Computed and encoded as in the upload test. CRC32 is left out for the
	// same reason.
	md5Sum := md5.Sum([]byte(body))
	sha1Sum := sha1.Sum([]byte(body))
	digests := map[ChecksumType]string{
		AlgMD5:    base64.StdEncoding.EncodeToString(md5Sum[:]),
		AlgSHA1:   base64.StdEncoding.EncodeToString(sha1Sum[:]),
		AlgCRC32C: fmt.Sprintf("%08x", crc32.Checksum([]byte(body), crc32.MakeTable(crc32.Castagnoli))),
	}

	knownDigestNames := KnownChecksumTypesAsHttpDigest()

	testCases := []struct {
		name string
		// The types the user requested.
		requested []ChecksumType
		// The types the test server can provide.
		supported []ChecksumType

		// The names the Want-Digest header must start with.
		wantFirst []string
		// The type the server is expected to answer with.
		wantServerType ChecksumType
		// The types the client must report back to the caller.
		wantClientTypes []ChecksumType
	}{
		{
			// Before the fix the header always started with md5, so this
			// server would have answered with md5.
			name:            "requested type is supported by the server",
			requested:       []ChecksumType{AlgSHA1},
			supported:       []ChecksumType{AlgMD5, AlgSHA1},
			wantFirst:       []string{"sha"},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgSHA1},
		},
		{
			name:            "two requested types keep the user's order",
			requested:       []ChecksumType{AlgCRC32C, AlgSHA1},
			supported:       []ChecksumType{AlgMD5, AlgSHA1},
			wantFirst:       []string{"crc32c", "sha"},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgCRC32C, AlgSHA1},
		},
		{
			// The server falls back to a type it has, and the download is
			// still verified with it.
			name:            "requested type is not supported by the server",
			requested:       []ChecksumType{AlgCRC32C},
			supported:       []ChecksumType{AlgMD5},
			wantFirst:       []string{"crc32c"},
			wantServerType:  AlgMD5,
			wantClientTypes: []ChecksumType{AlgCRC32C},
		},
		{
			// With no preference the client reports the default type.
			name:            "nothing requested",
			requested:       nil,
			supported:       []ChecksumType{AlgSHA1},
			wantFirst:       []string{},
			wantServerType:  AlgSHA1,
			wantClientTypes: []ChecksumType{AlgDefault},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test_utils.InitClient(t, map[param.Param]any{
				param.Logging_Level: "debug",
				param.TLSSkipVerify: true,
			})

			var mu sync.Mutex
			var wantDigestHeaders []string

			svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(body))
					assert.NoError(t, err)
				case http.MethodHead:
					wantDigest := r.Header.Get("Want-Digest")
					mu.Lock()
					wantDigestHeaders = append(wantDigestHeaders, wantDigest)
					mu.Unlock()

					// Answer with the first requested type this server supports.
					for _, name := range strings.Split(wantDigest, ",") {
						checksumType := ChecksumFromHttpDigest(strings.TrimSpace(name))
						if slices.Contains(tc.supported, checksumType) {
							w.Header().Set("Digest", name+"="+digests[checksumType])
							break
						}
					}
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
					w.WriteHeader(http.StatusOK)
				default:
					t.Errorf("unexpected method %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer svr.Close()
			svrURL, err := url.Parse(svr.URL)
			require.NoError(t, err)

			transfer := &transferFile{
				xferType: transferTypeDownload,
				ctx:      context.Background(),
				job: &TransferJob{
					remoteURL: &pelican_url.PelicanURL{
						Scheme: "pelican://",
						Host:   svrURL.Host,
						Path:   svrURL.Path + "/testfile.txt",
					},
				},
				localPath:          filepath.Join(t.TempDir(), "testfile.txt"),
				remoteURL:          svrURL,
				attempts:           []transferAttemptDetails{{Url: svrURL}},
				requestedChecksums: tc.requested,
				requireChecksum:    true,
			}

			transferResult, err := downloadObject(transfer)
			require.NoError(t, err)
			require.NoError(t, transferResult.Error, "the download must be verified with the type the server answered with")

			// What the client asked for.
			mu.Lock()
			headers := slices.Clone(wantDigestHeaders)
			mu.Unlock()
			require.Len(t, headers, 1, "the download should ask for checksums exactly once")
			asked := strings.Split(headers[0], ",")
			require.GreaterOrEqual(t, len(asked), len(tc.wantFirst))
			assert.Equal(t, tc.wantFirst, asked[:len(tc.wantFirst)],
				"the requested types must come first in Want-Digest (%q), in the user's order", headers[0])
			assert.ElementsMatch(t, knownDigestNames, asked,
				"Want-Digest (%q) must list every known type exactly once so the server can fall back", headers[0])

			// What the server answered with.
			require.Len(t, transferResult.ServerChecksums, 1)
			serverChecksum := transferResult.ServerChecksums[0]
			assert.Equal(t, HttpDigestFromChecksum(tc.wantServerType), HttpDigestFromChecksum(serverChecksum.Algorithm),
				"the server should answer with the first type in Want-Digest (%q) that it supports", headers[0])
			assert.Equal(t, digests[serverChecksum.Algorithm],
				checksumValueToHttpDigest(serverChecksum.Algorithm, serverChecksum.Value))

			// What the client reports back to the caller.
			clientTypes := make([]ChecksumType, 0, len(transferResult.ClientChecksums))
			for _, clientChecksum := range transferResult.ClientChecksums {
				clientTypes = append(clientTypes, clientChecksum.Algorithm)
				assert.Equal(t, digests[clientChecksum.Algorithm],
					checksumValueToHttpDigest(clientChecksum.Algorithm, clientChecksum.Value),
					"the client's %s value must be the digest of the downloaded bytes",
					HttpDigestFromChecksum(clientChecksum.Algorithm))
			}
			assert.Equal(t, digestNames(tc.wantClientTypes), digestNames(clientTypes))
		})
	}
}
