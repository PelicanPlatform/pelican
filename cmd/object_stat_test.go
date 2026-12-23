//go:build client && !windows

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

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func TestObjectStat(t *testing.T) {
	// ====== Test setup shared by all sub-tests ======
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	t.Cleanup(test_utils.SetupTestLogging(t))
	ft := fed_test_utils.NewFedTest(t, publicTestOrigin)

	// publicTestOrigin only exports one StoragePrefix, so ft.Exports[0]
	testfileName := "testfile.txt"
	require.NoError(
		t,
		os.WriteFile(
			filepath.Join(ft.Exports[0].StoragePrefix, testfileName),
			[]byte("123456789"),
			0o644,
		),
	)

	// Write an empty config file to mitigate a logging bug:
	// https://github.com/PelicanPlatform/pelican/issues/4146
	// This bug made the test in this function failed:
	// https://github.com/PelicanPlatform/pelican/actions/runs/51199500400/job/158138638459?pr=4141
	clientConfig := filepath.Join(t.TempDir(), "pelican.yaml")
	require.NoError(t, os.WriteFile(clientConfig, nil, 0o644))

	// A helper function so we can launch the pelican client process easily
	pelicanCmd := func(t *testing.T, args ...string) (stdout []byte, stderr []byte, exitCode int) {
		cmd := exec.Command(test_utils.GetPelicanBinary(t), args...)

		// Get the path to test fed's certificate so client will trust it later
		caPath := param.Server_TLSCACertificateFile.GetString()
		cmd.Env = append(
			os.Environ(),
			"PELICAN_CONFIG="+clientConfig, // Last writer wins, even if PELICAN_CONFIG is already set
			"PELICAN_SERVER_TLSCACERTIFICATEFILE="+caPath,
		)

		// Attach client process stdout and stderr to the memory of the test process
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf

		// Run pelican client
		err := cmd.Run()
		require.NotNil(t, cmd.ProcessState, "pelican did not run: %v", err)
		return stdoutBuf.Bytes(), stderrBuf.Bytes(), cmd.ProcessState.ExitCode()
	}

	// Get the URL to the testfile.txt
	urlBase := fmt.Sprintf(
		"pelican://%s:%d",
		param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(),
	)
	testfileURL, err := url.JoinPath(urlBase, ft.Exports[0].FederationPrefix, testfileName)
	require.NoError(t, err)

	// ====== Shared test setup ends here ======

	// Test 1: Request md5 and crc32c for testfile.txt
	// md5 and crc32c are well-supported by XRootD and Pelican
	// Compare returned values with our hand-computed ones
	t.Run("request-md5-and-crc32c", func(t *testing.T) {
		// Reference values. crc32c is computed by crc32c library from Python:
		// pip install crc32c
		// python -c "import crc32c; print(crc32c.crc32c(b'123456789'))" | xargs printf '%x\n'
		// md5 is computed by coreutils:
		// printf '123456789' | md5sum
		testcases := []struct {
			expected  string
			cksumType string
		}{
			{"e3069283", "crc32c"}, {"25f9e794323b453885f5181f1b624d0b", "md5"},
		}
		var got struct {
			Checksum map[string]string `json:"checksums"`
		}

		for _, tc := range testcases {
			stdout, stderr, exitCode := pelicanCmd(
				t, "object", "stat", "--json", "--checksum", tc.cksumType, testfileURL,
			)
			assert.Equal(t, 0, exitCode)
			assert.Empty(t, string(stderr))
			require.NoError(t, json.Unmarshal(stdout, &got))
			assert.Equal(t, tc.expected, got.Checksum[tc.cksumType])
		}
	})

	// Test 2: Request a bogus type (--checksum bogus)
	// Client should exit with error that bogus is not supported
	t.Run("request-bogus-type", func(t *testing.T) {
		stdout, stderr, exitCode := pelicanCmd(
			t, "object", "stat", "--checksum", "bogus", testfileURL,
		)
		assert.Empty(t, string(stdout))
		assert.Contains(t, string(stderr), "Unknown checksum type: bogus.")
		assert.Equal(t, 1, exitCode)
	})

	// Test 3: Request with --checksums
	// Client should exit with undefined flag
	t.Run("request-with-checksums", func(t *testing.T) {
		stdout, stderr, exitCode := pelicanCmd(
			t, "object", "stat", "--checksums", "md5", testfileURL,
		)
		assert.Empty(t, string(stdout))
		assert.Contains(t, string(stderr), "Error: unknown flag: --checksums")
		assert.Equal(t, 1, exitCode)
	})

	// Test 4: Request without --checksum
	// Should succeed without reporting checksum
	t.Run("request-without-checksum", func(t *testing.T) {
		stdout, stderr, exitCode := pelicanCmd(t, "object", "stat", "--json", testfileURL)
		assert.Equal(t, 0, exitCode)
		assert.Empty(t, string(stderr))

		var got map[string]any
		require.NoError(t, json.Unmarshal(stdout, &got))
		assert.NotContains(t, got, "checksums")
	})
}
