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

// TestGetUsesRequestedChecksum is the download counterpart of
// TestPutUsesRequestedChecksum in put_checksum_test.go: it downloads objects
// through a real federation and checks that the server returns the checksum
// type the user requested, so the download is verified with that type.
//
// The types and the single-file and recursive cases follow the upload test.
func TestGetUsesRequestedChecksum(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	ft := fed_test_utils.NewFedTest(t, bothPubNamespaces)

	content := []byte("Hello from the Pelican download checksum test")

	// The expected digests, computed here without the client's own code. The
	// client stores a CRC as its four bytes in big-endian order.
	md5Sum := md5.Sum(content)
	crc32cValue := binary.BigEndian.AppendUint32(nil, crc32.Checksum(content, crc32.MakeTable(crc32.Castagnoli)))

	testCases := []struct {
		requested client.ChecksumType
		want      []byte
		// Download the collection that holds the object instead of the object.
		recursive bool
	}{
		{requested: client.AlgCRC32C, want: crc32cValue},
		{requested: client.AlgMD5, want: md5Sum[:]},
		{requested: client.AlgCRC32C, want: crc32cValue, recursive: true},
		{requested: client.AlgMD5, want: md5Sum[:], recursive: true},
	}

	for _, tc := range testCases {
		name := client.HttpDigestFromChecksum(tc.requested)
		testName := name
		if tc.recursive {
			testName = name + "_recursive"
		}
		t.Run(testName, func(t *testing.T) {
			// Each case has its own collection, which holds only this object,
			// so a recursive download transfers exactly one object.
			collection := filepath.Join("get_checksum", testName)
			storageDir := filepath.Join(ft.Exports[0].StoragePrefix, collection)
			require.NoError(t, os.MkdirAll(storageDir, 0755))
			require.NoError(t, os.WriteFile(filepath.Join(storageDir, "object.txt"), content, 0644))

			sourceUrl := fmt.Sprintf("pelican://%s:%d%s/%s",
				param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(),
				ft.Exports[0].FederationPrefix, collection)
			localDir := t.TempDir()
			localFile := filepath.Join(localDir, "object.txt")
			dest := localDir
			if !tc.recursive {
				sourceUrl += "/object.txt"
				dest = localFile
			}

			results, err := client.DoGet(ft.Ctx, sourceUrl, dest, tc.recursive,
				client.WithTokenLocation(ft.Token),
				client.WithRequestChecksums([]client.ChecksumType{tc.requested}),
				client.WithRequireChecksum(),
			)
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.Equal(t, int64(len(content)), results[0].TransferredBytes)

			got, err := os.ReadFile(localFile)
			require.NoError(t, err)
			assert.Equal(t, content, got)

			// What the server returned. A server may return more than one
			// type, so look for the requested one among them.
			provided := make(map[string]string, len(results[0].ServerChecksums))
			for _, checksum := range results[0].ServerChecksums {
				provided[client.HttpDigestFromChecksum(checksum.Algorithm)] = hex.EncodeToString(checksum.Value)
			}
			require.Contains(t, provided, name,
				"the server did not return the requested checksum type; it returned %v", provided)
			assert.Equal(t, hex.EncodeToString(tc.want), provided[name],
				"the server's %s value must be the digest of the downloaded bytes", name)

			// What the client reports back to the caller: the requested type,
			// with the value it computed while downloading.
			require.Len(t, results[0].ClientChecksums, 1)
			clientChecksum := results[0].ClientChecksums[0]
			assert.Equal(t, name, client.HttpDigestFromChecksum(clientChecksum.Algorithm))
			assert.Equal(t, hex.EncodeToString(tc.want), hex.EncodeToString(clientChecksum.Value))
		})
	}
}
