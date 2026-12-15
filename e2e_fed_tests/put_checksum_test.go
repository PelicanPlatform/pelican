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

package fed_tests

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestPutUsesRequestedChecksum uploads objects through a real federation and
// checks that the origin returns the checksum type the user requested, so the
// upload is verified with that type.
//
// The client can only ask for a type: it lists the requested type first in the
// Want-Digest header, and the origin decides which digest to return. The
// client's unit tests use a test server that returns the first listed type it
// supports. This test checks that a real origin does the same, which no unit
// test can show.
//
// Before the client listed the requested type first, it always sent
// "md5,crc32c,crc32,sha", and an XRootD-based origin answered with MD5 whatever
// the user had requested.
//
// Each type is uploaded twice: as a single file and as a directory
// (recursively). The client prepares the two kinds of upload in different code,
// and the recursive one used to drop the requested type.
func TestPutUsesRequestedChecksum(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	ft := fed_test_utils.NewFedTest(t, bothPubNamespaces)

	content := []byte("Hello from the Pelican upload checksum test")
	// The directory holds only this file, so a recursive upload of the
	// directory transfers exactly one object.
	localDir := t.TempDir()
	localFile := filepath.Join(localDir, "object.txt")
	require.NoError(t, os.WriteFile(localFile, content, 0644))

	// The expected digests, computed here without the client's own code. The
	// client stores a CRC as its four bytes in big-endian order.
	md5Sum := md5.Sum(content)
	crc32cValue := binary.BigEndian.AppendUint32(nil, crc32.Checksum(content, crc32.MakeTable(crc32.Castagnoli)))

	// CRC32C is the case that matters: the origin supports it, and it is not
	// what the origin returned before the fix. MD5 is the control: the origin
	// returned it even before the fix.
	//
	// SHA-1 is left out because an XRootD-based origin does not provide it.
	// CRC32 is left out because this test is about which type the origin
	// returns, and should not depend on which CRC-32 variant "crc32" names.
	testCases := []struct {
		requested client.ChecksumType
		want      []byte
		// Upload the directory that holds the file instead of the file.
		recursive bool
	}{
		{requested: client.AlgCRC32C, want: crc32cValue},
		{requested: client.AlgMD5, want: md5Sum[:]},
		{requested: client.AlgCRC32C, want: crc32cValue, recursive: true},
		{requested: client.AlgMD5, want: md5Sum[:], recursive: true},
	}

	for _, tc := range testCases {
		name := client.HttpDigestFromChecksum(tc.requested)
		testName, source, destName := name, localFile, name+".txt"
		if tc.recursive {
			testName, source, destName = name+"_recursive", localDir, name+"_dir"
		}
		t.Run(testName, func(t *testing.T) {
			destUrl := fmt.Sprintf("pelican://%s:%d/first/namespace/put_checksum/%s",
				param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), destName)

			results, err := client.DoPut(ft.Ctx, source, destUrl, tc.recursive,
				client.WithTokenLocation(ft.Token),
				client.WithRequestChecksums([]client.ChecksumType{tc.requested}),
				client.WithRequireChecksum(),
			)
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.Equal(t, int64(len(content)), results[0].TransferredBytes)

			// What the origin returned. An origin may return more than one
			// type, so look for the requested one among them.
			provided := make(map[string]string, len(results[0].ServerChecksums))
			for _, checksum := range results[0].ServerChecksums {
				provided[client.HttpDigestFromChecksum(checksum.Algorithm)] = hex.EncodeToString(checksum.Value)
			}
			require.Contains(t, provided, name,
				"the origin did not return the requested checksum type; it returned %v", provided)
			assert.Equal(t, hex.EncodeToString(tc.want), provided[name],
				"the origin's %s value must be the digest of the uploaded bytes", name)

			// What the client reports back to the caller: the requested type,
			// with the value it computed while uploading.
			require.Len(t, results[0].ClientChecksums, 1)
			clientChecksum := results[0].ClientChecksums[0]
			assert.Equal(t, name, client.HttpDigestFromChecksum(clientChecksum.Algorithm))
			assert.Equal(t, hex.EncodeToString(tc.want), hex.EncodeToString(clientChecksum.Value))
		})
	}
}
