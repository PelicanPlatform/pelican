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
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
// checks that each upload is verified with the checksum type the user requested.
//
// The test compares no checksum values itself. The client does that during the
// upload: with checksums required, a value the client and the origin disagree
// on makes the upload fail. The test only checks that the upload succeeded and
// that the type the two sides compared is the requested one.
//
// Before the client listed the requested type first in the Want-Digest header,
// it always sent "md5,crc32c,crc32,sha", and an XRootD-based origin answered
// with MD5 whatever the user had requested.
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

	// The types that both the client and an XRootD-based origin support.
	// SHA-1 is left out because an XRootD-based origin does not provide it.
	testCases := []struct {
		requested client.ChecksumType
		// Upload the directory that holds the file instead of the file.
		recursive bool
	}{
		{requested: client.AlgCRC32C},
		{requested: client.AlgCRC32},
		{requested: client.AlgMD5},
		{requested: client.AlgCRC32C, recursive: true},
		{requested: client.AlgCRC32, recursive: true},
		{requested: client.AlgMD5, recursive: true},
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
			// The client compared its checksums with the origin's; a mismatch
			// would be reported here.
			require.NoError(t, results[0].Error)

			// The origin returned the requested type, so that is a type the
			// client compared. Without this, the upload could have been
			// verified with another type the origin chose instead.
			provided := make([]string, 0, len(results[0].ServerChecksums))
			for _, checksum := range results[0].ServerChecksums {
				provided = append(provided, client.HttpDigestFromChecksum(checksum.Algorithm))
			}
			assert.True(t, slices.Contains(provided, name),
				"the origin did not return the requested checksum type %s; it returned %v", name, provided)
		})
	}
}
