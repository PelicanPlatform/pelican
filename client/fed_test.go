//go:build !windows

/***************************************************************
 *
 * Copyright (C) 2025, University of Nebraska-Lincoln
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

package client_test

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (
	//go:embed resources/both-auth.yml
	bothAuthOriginCfg string

	//go:embed resources/both-public.yml
	bothPublicOriginCfg string

	//go:embed resources/one-pub-one-auth.yml
	mixedAuthOriginCfg string

	//go:embed resources/pub-export-no-directread.yml
	pubExportNoDirectRead string

	//go:embed resources/pub-origin-no-directread.yml
	pubOriginNoDirectRead string
)

// Helper function to get a temporary token file
// NOTE: when used make sure to call os.Remove() on the file
func getTempToken(t *testing.T) (tempToken *os.File, tkn string) {
	require.NoError(t, param.IssuerKeysDirectory.Set(t.TempDir()))

	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)

	// Create a token file
	tokenConfig := token.NewWLCGToken()
	tokenConfig.Lifetime = time.Minute
	tokenConfig.Issuer = issuer
	tokenConfig.Subject = "origin"
	tokenConfig.AddAudienceAny()

	scopes := []token_scopes.TokenScope{}
	readScope, err := token_scopes.Wlcg_Storage_Read.Path("/")
	require.NoError(t, err)
	scopes = append(scopes, readScope)
	modScope, err := token_scopes.Wlcg_Storage_Modify.Path("/")
	require.NoError(t, err)
	scopes = append(scopes, modScope)
	tokenConfig.AddScopes(scopes...)
	tkn, err = tokenConfig.CreateToken()
	require.NoError(t, err)

	tmpTok := filepath.Join(t.TempDir(), "token")
	tempToken, err = os.OpenFile(tmpTok, os.O_CREATE|os.O_RDWR, 0644)
	require.NoError(t, err, "Error opening the temp token file")
	_, err = tempToken.WriteString(tkn)
	require.NoError(t, err, "Error writing to temp token file")

	return
}

// A test that spins up a federation, and tests object get and put
func TestGetAndPutAuth(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)
	discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	assert.NoError(t, err)

	// Other set-up items:
	testFileContent := "test file content"
	// Create the temporary file to upload
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	assert.NoError(t, err, "Error creating temp file")
	defer os.Remove(tempFile.Name())
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	tempToken, tmpTkn := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// This tests object get/put with a pelican:// url
	t.Run("testPelicanObjectPutAndGetWithPelicanUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()
		assert.NoError(t, err)

		// Set path for object to upload/download
		for _, export := range fed.Exports {
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s%s/%s/%s", discoveryUrl.Host,
				export.FederationPrefix, "osdf_osdf", fileName)
			// Upload the file with PUT
			transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			assert.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadURL, false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	t.Run("testPelicanObjectPutAndGetWithQueryAndDestDir", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()
		assert.NoError(t, err)

		// Set path for object to upload/download
		for _, export := range fed.Exports {
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadUrlStr := fmt.Sprintf("%s/%s/%s",
				export.FederationPrefix, "osdf_osdf", fileName)
			uploadUrl, err := pelican_url.Parse(uploadUrlStr, nil, []pelican_url.DiscoveryOption{pelican_url.WithDiscoveryUrl(discoveryUrl)})
			assert.NoError(t, err)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadUrl.String(), false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			require.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			queryUrl, err := pelican_url.Parse(uploadUrlStr+"?directread", nil, []pelican_url.DiscoveryOption{pelican_url.WithDiscoveryUrl(discoveryUrl)})
			assert.NoError(t, err)
			tempDir := t.TempDir()
			// Download that same file with GET
			transferResultsDownload, err := client.DoGet(fed.Ctx, queryUrl.String(), tempDir, false, client.WithTokenLocation(tempToken.Name()))

			require.NoError(t, err)
			require.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)

			stats, err := os.Stat(filepath.Join(tempDir, fileName))
			assert.NoError(t, err)
			assert.NotNil(t, stats)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadUrl.String(), false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	// We ran into a bug with the token option not working how it should. This test ensures that transfer option works how it should
	t.Run("testPelicanObjectPutAndGetWithWithTokenOption", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()
		assert.NoError(t, err)

		// Set path for object to upload/download
		for _, export := range fed.Exports {
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s:%s%s/%s/%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
				export.FederationPrefix, "osdf_osdf", fileName)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithToken(tmpTkn))
			require.NoError(t, err)
			require.Equal(t, len(transferResultsUpload), 1)
			require.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false, client.WithToken(tmpTkn))
			require.NoError(t, err)
			require.Equal(t, len(transferResultsDownload), 1)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadURL, false, client.WithToken(tmpTkn)))
		}
	})

	// This tests object get/put with a pelican:// url
	t.Run("testOsdfObjectPutAndGetWithPelicanUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.OsdfPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		for _, export := range fed.Exports {
			// Set path for object to upload/download
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s%s/%s/%s", discoveryUrl.Host,
				export.FederationPrefix, "osdf_osdf", fileName)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			require.Equal(t, len(transferResultsUpload), 1)
			require.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadURL, false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	// This tests pelican object get/put with an osdf url
	t.Run("testOsdfObjectPutAndGetWithOSDFUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.OsdfPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		oldHost, err := pelican_url.SetOsdfDiscoveryHost(discoveryUrl.String())
		require.NoError(t, err)
		defer func() {
			_, _ = pelican_url.SetOsdfDiscoveryHost(oldHost)
		}()

		for _, export := range fed.Exports {
			// Set path for object to upload/download
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			// Minimal fix of test as it is soon to be replaced
			uploadUrl := fmt.Sprintf("osdf://%s/%s", export.FederationPrefix, fileName)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadUrl, false, client.WithTokenLocation(tempToken.Name()))
			require.NoError(t, err)
			require.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoGet(fed.Ctx, uploadUrl, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadUrl, false, client.WithTokenLocation(tempToken.Name())))
		}
	})
	t.Cleanup(func() {
		// Throw in a config.Reset for good measure. Keeps our env squeaky clean!
		server_utils.ResetTestState()
	})
}

// A test that spins up a federation, and tests object get and put
func TestCopyAuth(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)
	discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	assert.NoError(t, err)

	te, err := client.NewTransferEngine(fed.Ctx)
	require.NoError(t, err)

	// Other set-up items:
	testFileContent := "test file content"
	// Create the temporary file to upload
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	assert.NoError(t, err, "Error creating temp file")
	defer os.Remove(tempFile.Name())
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())
	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// This tests object get/put with a pelican:// url
	t.Run("testPelicanObjectCopyWithPelicanUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		// Set path for object to upload/download
		for _, export := range fed.Exports {
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s%s/%s/%s", discoveryUrl.Host,
				export.FederationPrefix, "osdf_osdf", fileName)

			// Upload the file with COPY
			transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, int64(17), transferResultsUpload[0].TransferredBytes)

			// Download that same file with COPY
			transferResultsDownload, err := client.DoCopy(fed.Ctx, uploadURL, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, int64(17), transferResultsDownload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadURL, false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	t.Run("testPelicanObjectCopyWithQueryAndDestDir", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		// Set path for object to upload/download
		for _, export := range fed.Exports {
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadUrlStr := fmt.Sprintf("%s/%s/%s",
				export.FederationPrefix, "osdf_osdf", fileName)

			uploadUrl, err := pelican_url.Parse(uploadUrlStr, nil, []pelican_url.DiscoveryOption{pelican_url.WithDiscoveryUrl(discoveryUrl)})
			assert.NoError(t, err)

			// Upload the file with COPY
			transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadUrl.String(), false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, int64(17), transferResultsUpload[0].TransferredBytes)

			queryUrl, err := pelican_url.Parse(uploadUrlStr+"?directread", nil, []pelican_url.DiscoveryOption{pelican_url.WithDiscoveryUrl(discoveryUrl)})
			assert.NoError(t, err)
			tempDir := t.TempDir()
			// Download that same file with COPY
			transferResultsDownload, err := client.DoCopy(fed.Ctx, queryUrl.String(), tempDir, false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, int64(17), transferResultsDownload[0].TransferredBytes)
			stats, err := os.Stat(filepath.Join(tempDir, fileName))
			assert.NoError(t, err)
			assert.NotNil(t, stats)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadUrl.String(), false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	// This tests object get/put with a pelican:// url
	t.Run("testOsdfObjectCopyWithPelicanUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.OsdfPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		for _, export := range fed.Exports {
			// Set path for object to upload/download
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s%s/%s/%s", discoveryUrl.Host,
				export.FederationPrefix, "osdf_osdf", fileName)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoCopy(fed.Ctx, uploadURL, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadURL, false, client.WithTokenLocation(tempToken.Name())))
		}
	})

	// This tests pelican object get/put with an osdf url
	t.Run("testOsdfObjectCopyWithOSDFUrl", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.OsdfPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		oldHost, err := pelican_url.SetOsdfDiscoveryHost(discoveryUrl.String())
		require.NoError(t, err)
		defer func() {
			_, _ = pelican_url.SetOsdfDiscoveryHost(oldHost)
		}()

		for _, export := range fed.Exports {
			// Set path for object to upload/download
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			// Minimal fix of test as it is soon to be replaced
			uploadUrl := fmt.Sprintf("osdf://%s/%s", export.FederationPrefix, fileName)

			// Upload the file with PUT
			transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadUrl, false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

			// Download that same file with GET
			transferResultsDownload, err := client.DoCopy(fed.Ctx, uploadUrl, t.TempDir(), false, client.WithTokenLocation(tempToken.Name()))
			assert.NoError(t, err)
			assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
			require.NoError(t, client.DoDelete(fed.Ctx, uploadUrl, false, client.WithTokenLocation(tempToken.Name())))
		}
	})
	t.Cleanup(func() {
		if err := te.Shutdown(); err != nil {
			log.Errorln("Failure when shutting down transfer engine:", err)
		}
		// Throw in a config.Reset for good measure. Keeps our env squeaky clean!
		server_utils.ResetTestState()
	})
}

// A test that spins up the federation, where the origin is in EnablePublicReads mode. Then GET a file from the origin without a token
func TestGetPublicRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)

	t.Run("testPubObjGet", func(t *testing.T) {
		for _, export := range fed.Exports {
			testFileContent := "test file content"
			// Drop the testFileContent into the origin directory
			tempFile, err := os.Create(filepath.Join(export.StoragePrefix, "test.txt"))
			assert.NoError(t, err, "Error creating temp file")
			defer os.Remove(tempFile.Name())
			_, err = tempFile.WriteString(testFileContent)
			assert.NoError(t, err, "Error writing to temp file")
			tempFile.Close()

			require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

			// Set path for object to upload/download
			tempPath := tempFile.Name()
			fileName := filepath.Base(tempPath)
			uploadURL := fmt.Sprintf("pelican://%s:%s%s/%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
				export.FederationPrefix, fileName)

			// Download the file with GET. Shouldn't need a token to succeed
			transferResults, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false)
			assert.NoError(t, err)
			assert.Equal(t, transferResults[0].TransferredBytes, int64(17))
		}
	})

	// A byte range given to DoGet reaches the transfer, and the file holds
	// just that range.
	t.Run("testPubObjGetByteRange", func(t *testing.T) {
		for _, export := range fed.Exports {
			require.NoError(t, os.WriteFile(filepath.Join(export.StoragePrefix, "range.txt"), []byte("test file content"), 0o644))
			require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))
			objectURL := fmt.Sprintf("pelican://%s:%s%s/range.txt", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
				export.FederationPrefix)

			dest := filepath.Join(t.TempDir(), "range.txt")
			transferResults, err := client.DoGet(fed.Ctx, objectURL, dest, false, client.WithByteRange(5, 8))
			require.NoError(t, err)
			require.Len(t, transferResults, 1)
			assert.Equal(t, int64(4), transferResults[0].TransferredBytes)
			got, err := os.ReadFile(dest)
			require.NoError(t, err)
			assert.Equal(t, "file", string(got))
		}
	})
	t.Cleanup(func() {
		// Throw in a config.Reset for good measure. Keeps our env squeaky clean!
		server_utils.ResetTestState()
	})
}

// A test that spins up a federation, and tests object stat
func TestObjectStat(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	defer server_utils.ResetTestState()
	fed := fed_test_utils.NewFedTest(t, mixedAuthOriginCfg)
	discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	require.NoError(t, err)

	// Other set-up items:
	testFileContent := "test file content"
	// Create the temporary file to upload
	tempFileName := filepath.Join(t.TempDir(), "test")
	tempFile, err := os.OpenFile(tempFileName, os.O_CREATE|os.O_RDWR, 0644)
	assert.NoError(t, err, "Error creating temp file")
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	// Get a temporary token file
	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// Make directories for test within origin exports
	destDir1 := filepath.Join(fed.Exports[0].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir1, os.FileMode(0755)))
	destDir2 := filepath.Join(fed.Exports[1].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir2, os.FileMode(0755)))

	// This tests object stat with no flags set
	t.Run("testPelicanObjectStatNoFlags", func(t *testing.T) {
		for _, export := range fed.Exports {
			statUrl := fmt.Sprintf("pelican://%s%s/hello_world.txt", discoveryUrl.Host, export.FederationPrefix)
			var got client.FileInfo
			if export.Capabilities.PublicReads {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(""))
				require.NoError(t, err)
				got = *statInfo
			} else {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(tempToken.Name()))
				require.NoError(t, err)
				got = *statInfo
			}
			assert.Equal(t, int64(13), got.Size)
			assert.Equal(t, fmt.Sprintf("%s/hello_world.txt", export.FederationPrefix), got.Name)
			assert.Nil(t, got.Checksums)

			// Repeat the process with checksum requests
			if export.Capabilities.PublicReads {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(""), client.WithRequestChecksums([]client.ChecksumType{client.AlgCRC32C}))
				require.NoError(t, err)
				got = *statInfo
			} else {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(tempToken.Name()), client.WithRequestChecksums([]client.ChecksumType{client.AlgCRC32C}))
				require.NoError(t, err)
				got = *statInfo
			}
			assert.Equal(t, int64(13), got.Size)
			assert.Equal(t, fmt.Sprintf("%s/hello_world.txt", export.FederationPrefix), got.Name)
			assert.NotNil(t, got.Checksums)
			val, ok := got.Checksums["crc32c"]
			assert.True(t, ok)
			assert.Equal(t, "4d551068", val)
		}
	})

	// This tests object stat when used on a directory
	t.Run("testPelicanObjectStatOnDirectory", func(t *testing.T) {
		for _, export := range fed.Exports {
			statUrl := fmt.Sprintf("pelican://%s%s/test", discoveryUrl.Host, export.FederationPrefix)
			if export.Capabilities.PublicReads {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(""))
				require.NoError(t, err)
				assert.Equal(t, int64(0), statInfo.Size)
			} else {
				statInfo, err := client.DoStat(fed.Ctx, statUrl, client.WithTokenLocation(tempToken.Name()))
				require.NoError(t, err)
				assert.Equal(t, int64(0), statInfo.Size)
			}
		}
	})

	// Ensure stat works with an OSDF scheme
	t.Run("testObjectStatOSDFScheme", func(t *testing.T) {
		oldPref, err := config.SetPreferredPrefix(config.OsdfPrefix)
		assert.NoError(t, err)
		defer func() {
			_, err := config.SetPreferredPrefix(oldPref)
			require.NoError(t, err)
		}()

		oldHost, err := pelican_url.SetOsdfDiscoveryHost(discoveryUrl.String())
		require.NoError(t, err)
		defer func() {
			_, _ = pelican_url.SetOsdfDiscoveryHost(oldHost)
		}()

		testFileContent := "test file content"
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(fed.Exports[0].StoragePrefix, "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		_, err = tempFile.WriteString(testFileContent)
		assert.NoError(t, err, "Error writing to temp file")
		tempFile.Close()

		require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		statUrl := fmt.Sprintf("osdf://%s/%s", fed.Exports[0].FederationPrefix, fileName)

		// Stat the file
		statInfo, err := client.DoStat(fed.Ctx, statUrl)
		assert.NoError(t, err)
		assert.Equal(t, int64(17), int64(statInfo.Size))
		assert.Equal(t, fmt.Sprintf("%s/%s", fed.Exports[0].FederationPrefix, fileName), statInfo.Name)
	})
}

// Test the functionality of the direct reads feature (?directread)
func TestDirectReads(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	defer server_utils.ResetTestState()
	t.Run("testDirectReadsSuccess", func(t *testing.T) {
		server_utils.ResetTestState()

		require.NoError(t, param.Origin_EnableDirectReads.Set(true))
		fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)
		discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
		require.NoError(t, err)
		export := fed.Exports[0]
		testFileContent := "test file content"
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(export.StoragePrefix, "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		defer os.Remove(tempFile.Name())
		_, err = tempFile.WriteString(testFileContent)
		assert.NoError(t, err, "Error writing to temp file")
		tempFile.Close()

		require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

		// Set path for object to upload/download
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s%s/%s?directread", discoveryUrl.Host, export.FederationPrefix, fileName)

		// Download the file with GET. Shouldn't need a token to succeed
		transferResults, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false)
		require.NoError(t, err)
		assert.Equal(t, transferResults[0].TransferredBytes, int64(17))

		// Assert that the file was not cached
		cacheDataLocation := param.Cache_StorageLocation.GetString() + export.FederationPrefix
		filepath := filepath.Join(cacheDataLocation, filepath.Base(tempFile.Name()))
		_, err = os.Stat(filepath)
		assert.True(t, os.IsNotExist(err))

		// Assert our endpoint was the origin and not the cache
		for _, attempt := range transferResults[0].Attempts {
			assert.Equal(t, "https://"+attempt.Endpoint, param.Origin_Url.GetString())
		}
	})

	// Test that direct reads fail if DirectReads=false is set for origin config but true for namespace/export
	t.Run("testDirectReadsDirectReadFalseByOrigin", func(t *testing.T) {
		server_utils.ResetTestState()

		fed := fed_test_utils.NewFedTest(t, pubOriginNoDirectRead)
		discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
		require.NoError(t, err)
		export := fed.Exports[0]
		testFileContent := "test file content"
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(export.StoragePrefix, "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		defer os.Remove(tempFile.Name())
		_, err = tempFile.WriteString(testFileContent)
		assert.NoError(t, err, "Error writing to temp file")
		tempFile.Close()

		require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

		// Set path for object to upload/download
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s%s/%s?directread", discoveryUrl.Host, export.FederationPrefix, fileName)

		// Download the file with GET. Shouldn't need a token to succeed
		_, err = client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), fmt.Sprintf("%d", http.StatusMethodNotAllowed))
	})

	// Test that direct reads fail if DirectReads=false is set for namespace/export config but true for origin
	t.Run("testDirectReadsDirectReadFalseByNamespace", func(t *testing.T) {
		server_utils.ResetTestState()

		fed := fed_test_utils.NewFedTest(t, pubExportNoDirectRead)
		discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
		require.NoError(t, err)
		export := fed.Exports[0]
		export.Capabilities.DirectReads = false
		testFileContent := "test file content"
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(export.StoragePrefix, "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		defer os.Remove(tempFile.Name())
		_, err = tempFile.WriteString(testFileContent)
		assert.NoError(t, err, "Error writing to temp file")
		tempFile.Close()

		require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

		// Set path for object to upload/download
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s%s/%s?directread", discoveryUrl.Host, export.FederationPrefix, fileName)

		// Download the file with GET. Shouldn't need a token to succeed
		_, err = client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), fmt.Sprintf("%d", http.StatusMethodNotAllowed))
	})
}

// Test the functionality of NewTransferJob, checking we return at the correct locations for certain errors
func TestNewTransferJob(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, mixedAuthOriginCfg)
	discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	require.NoError(t, err)
	te, err := client.NewTransferEngine(fed.Ctx)
	require.NoError(t, err)

	// Test when we have a failure during namespace lookup (here we will get a 404)
	t.Run("testFailureToGetNamespaceInfo", func(t *testing.T) {
		tc, err := te.NewClient()
		assert.NoError(t, err)

		// have a file/namespace that does not exist
		mockRemoteUrl, err := url.Parse(fmt.Sprintf("pelican://%s/first/something/file.txt", discoveryUrl.Host))
		require.NoError(t, err)
		_, err = tc.NewTransferJob(context.Background(), mockRemoteUrl, "/dest", false, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get namespace information for remote URL")
	})

	// Test when we fail to get a token on our auth required namespace
	t.Run("testFailureToGetToken", func(t *testing.T) {
		tc, err := te.NewClient()
		assert.NoError(t, err)

		// use our auth required namespace
		mockRemoteUrl, err := url.Parse(fmt.Sprintf("pelican://%s/second/namespace/hello_world.txt", discoveryUrl.Host))
		require.NoError(t, err)
		_, err = tc.NewTransferJob(context.Background(), mockRemoteUrl, "/dest", false, false, client.WithAcquireToken(false))
		require.Error(t, err)
		// Verify the error is properly wrapped as Authorization.TokenNotFound
		var pe *error_codes.PelicanError
		require.ErrorAs(t, err, &pe)
		expectedErr := error_codes.NewAuthorization_TokenNotFoundError(nil)
		assert.Equal(t, expectedErr.ErrorType(), pe.ErrorType())
	})

	// Test success
	t.Run("testSuccess", func(t *testing.T) {
		tc, err := te.NewClient()
		assert.NoError(t, err)
		remoteUrl, err := url.Parse(fmt.Sprintf("pelican://%s/first/namespace/hello_world.txt", discoveryUrl.Host))
		require.NoError(t, err)
		_, err = tc.NewTransferJob(context.Background(), remoteUrl, t.TempDir(), false, false)
		assert.NoError(t, err)
	})
}

// A test that spins up a federation, and tests object list
func TestObjectList(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	defer server_utils.ResetTestState()
	fed := fed_test_utils.NewFedTest(t, mixedAuthOriginCfg)

	// Other set-up items:
	testFileContent := "test file content"
	// Create the temporary file to upload
	tempFileName := filepath.Join(t.TempDir(), "test")
	tempFile, err := os.OpenFile(tempFileName, os.O_CREATE|os.O_RDWR, 0644)
	assert.NoError(t, err, "Error creating temp file")
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	// Get a temporary token file
	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// Make directories for test within origin exports
	destDir1 := filepath.Join(fed.Exports[0].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir1, os.FileMode(0755)))
	destDir2 := filepath.Join(fed.Exports[1].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir2, os.FileMode(0755)))

	// This tests object ls with no flags set
	t.Run("testPelicanObjectLsNoFlags", func(t *testing.T) {
		for _, export := range fed.Exports {
			listURL := fmt.Sprintf("pelican://%s:%d%s", param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), export.FederationPrefix)
			if export.Capabilities.PublicReads {
				get, err := client.DoList(fed.Ctx, listURL, client.WithTokenLocation(""))
				require.NoError(t, err)
				require.Len(t, get, 2)
				var name string
				if strings.Contains(get[0].Name, "hello_world.txt") {
					name = get[0].Name
				} else {
					name = get[1].Name
				}
				require.Equal(t, fmt.Sprintf("%s/hello_world.txt", export.FederationPrefix), name)
			} else {
				get, err := client.DoList(fed.Ctx, listURL, client.WithTokenLocation(tempToken.Name()))
				require.NoError(t, err)
				require.Len(t, get, 2)
				var name string
				if strings.Contains(get[0].Name, "hello_world.txt") {
					name = get[0].Name
				} else {
					name = get[1].Name
				}
				require.Equal(t, fmt.Sprintf("%s/hello_world.txt", export.FederationPrefix), name)
			}
		}
	})

	t.Run("testPelicanObjectLsNoTokForProtectedNs", func(t *testing.T) {
		for _, export := range fed.Exports {
			listURL := fmt.Sprintf("pelican://%s:%d%s", param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), export.FederationPrefix)
			if !export.Capabilities.PublicReads {
				get, err := client.DoList(fed.Ctx, listURL, client.WithTokenLocation(""), client.WithAcquireToken(false))
				require.Error(t, err)
				assert.Len(t, get, 0)
				// Verify the error is properly wrapped as Authorization.TokenNotFound
				var pe *error_codes.PelicanError
				require.ErrorAs(t, err, &pe)
				expectedErr := error_codes.NewAuthorization_TokenNotFoundError(nil)
				assert.Equal(t, expectedErr.ErrorType(), pe.ErrorType())

				// No error if it's with token
				get, err = client.DoList(fed.Ctx, listURL, client.WithTokenLocation(tempToken.Name()), client.WithAcquireToken(false))
				require.NoError(t, err)
				require.Len(t, get, 2)
			} else {
				get, err := client.DoList(fed.Ctx, listURL, client.WithTokenLocation(tempToken.Name()), client.WithAcquireToken(false))
				require.NoError(t, err)
				require.Len(t, get, 2)
			}
		}
	})

	// Test we fail when we have an incorrect namespace
	t.Run("testPelicanObjectLsFailWhenNamespaceIncorrect", func(t *testing.T) {
		// set the prefix to /first instead of /first/namespace
		federationPrefix := "/first/"
		listURL := fmt.Sprintf("pelican://%s:%s%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()), federationPrefix)

		_, err := client.DoList(fed.Ctx, listURL, nil, client.WithTokenLocation(tempToken.Name()))
		require.Error(t, err)
		require.Contains(t, err.Error(), fmt.Sprintf("%d", http.StatusNotFound))
	})
}

// NOTE: This test is commented because we've hit a point where all recent versions of Origin
//       backends support PROPFIND (S3, HTTP, Globus, Xroot, POSIX), meaning there's nothing we
//       can mock against to get a 405 response. However, it's likely a new backend in the future
//       may not yet support PROPFIND, in which case we can turn this back on... if anyone remembers.
// This tests object ls but for an origin that supports listings but with an object store that does not support PROPFIND.
// We should get a 405 returned. This is a separate test since we need a completely different origin
// func TestObjectList405Error(t *testing.T) {
// 	server_utils.ResetTestState()
// 	defer server_utils.ResetTestState()
// 	test_utils.InitClient(t, nil)

// 	var storageName string

// 	// Set up our http backend so that we can return a 405 on a PROPFIND
// 	body := "Hello, World!"
// 	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
// 		if r.Method == "HEAD" && r.URL.Path == storageName {
// 			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
// 			w.WriteHeader(http.StatusOK)
// 			return
// 		} else if r.Method == "GET" && r.URL.Path == storageName {
// 			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
// 			w.WriteHeader(http.StatusPartialContent)
// 			_, err := w.Write([]byte(body))
// 			require.NoError(t, err)
// 			return
// 		} else if r.Method == "PROPFIND" && r.URL.Path == storageName {
// 			w.WriteHeader(http.StatusMethodNotAllowed)
// 		}
// 	}))
// 	defer srv.Close()
// 	param.Origin_HttpServiceUrl.Set(srv.URL)

// 	fed := fed_test_utils.NewFedTest(t, httpsOriginConfig)
// 	storageName = fed.Exports[0].StoragePrefix + "/hello_world"
// 	discoveryHost := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

// 	_, err := client.DoList(fed.Ctx, "pelican://"+discoveryHost+"/my-prefix/hello_world")
// 	require.Error(t, err)
// 	require.Contains(t, err.Error(), "405: object listings are not supported by the discovered origin")
// }

// Startup a mini-federation and ensure the "pack=auto" functionality works
// end-to-end
func TestClientUnpack(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	test_utils.InitClient(t, nil)

	fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)
	export := fed.Exports[0]

	tmpDir := t.TempDir()
	fooLocation := filepath.Join(tmpDir, "foo.txt")
	err := os.WriteFile(fooLocation, []byte("hello world"), os.FileMode(0600))
	require.NoError(t, err)
	fi, err := os.Stat(fooLocation)
	require.NoError(t, err)
	sourceTarLocation := filepath.Join(export.StoragePrefix, "testfile.tar")
	fd, err := os.OpenFile(sourceTarLocation, os.O_CREATE|os.O_WRONLY, os.FileMode(0644))
	require.NoError(t, err)
	defer func() {
		err := fd.Close()
		require.NoError(t, err)
	}()
	tf := tar.NewWriter(fd)
	hdr, err := tar.FileInfoHeader(fi, "")
	require.NoError(t, err)
	err = tf.WriteHeader(hdr)
	require.NoError(t, err)
	err = os.Remove(fooLocation)
	require.NoError(t, err)
	_, err = os.Stat(fooLocation)
	require.Error(t, err) // Double-check the file is gone

	_, err = tf.Write([]byte("hello world"))
	require.NoError(t, err)
	err = tf.Close()
	require.NoError(t, err)
	fi, err = os.Stat(sourceTarLocation)
	require.NoError(t, err)
	tarSize := fi.Size()

	downloadURL := fmt.Sprintf("pelican://%s:%s%s/testfile.tar?pack=auto&directread",
		param.Server_Hostname.GetString(),
		strconv.Itoa(param.Server_WebPort.GetInt()),
		export.FederationPrefix,
	)
	results, err := client.DoGet(fed.Ctx, downloadURL, tmpDir, false)
	require.NoError(t, err)
	require.Equal(t, 1, len(results))
	require.NoError(t, results[0].Error)
	assert.Equal(t, tarSize, results[0].TransferredBytes)

	// If the file was automatically unpacked, then instead of downloading something named
	// "testfile.tar", we should only have a file named "foo.txt"
	fi, err = os.Stat(fooLocation)
	require.NoError(t, err)
	assert.Equal(t, int64(11), fi.Size())
}

// An origin serves a tarball whose first entry is a symlink pointing outside
// the destination and whose second entry writes through it.  The transfer
// must fail with the os.Root "escapes from parent" message, and the outside
// directory must remain empty.
func TestClientUnpackRejectsSymlinkEscape(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	test_utils.InitClient(t, nil)

	fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)
	export := fed.Exports[0]

	destDir := t.TempDir()
	outsideDir := t.TempDir()

	// Build evil.tar in the origin export.
	tarBuf := new(bytes.Buffer)
	tw := tar.NewWriter(tarBuf)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "evil",
		Typeflag: tar.TypeSymlink,
		Linkname: outsideDir,
		Mode:     0777,
	}))
	payload := []byte("pwned")
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "evil/pwned",
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(payload)),
	}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	sourceTarLocation := filepath.Join(export.StoragePrefix, "evil.tar")
	require.NoError(t, os.WriteFile(sourceTarLocation, tarBuf.Bytes(), 0644))

	downloadURL := fmt.Sprintf("pelican://%s:%s%s/evil.tar?pack=auto&directread",
		param.Server_Hostname.GetString(),
		strconv.Itoa(param.Server_WebPort.GetInt()),
		export.FederationPrefix,
	)
	results, err := client.DoGet(fed.Ctx, downloadURL, destDir, false)
	if err == nil {
		require.Len(t, results, 1)
		err = results[0].Error
	}
	require.Error(t, err, "download of an escaping archive must fail")
	t.Logf("unpack refused: %v", err)
	assert.Contains(t, err.Error(), "escapes from parent")

	// Nothing may have been written through the symlink.
	entries, err := os.ReadDir(outsideDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "outside directory must stay empty")
	_, err = os.Stat(filepath.Join(outsideDir, "pwned"))
	assert.True(t, os.IsNotExist(err))
}

// A test that generates a token locally from the private key
func TestTokenGenerate(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	// Other set-up items:
	testFileContent := "test file content"
	// Create the temporary file to upload
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	require.NoError(t, err, "Error creating temp file")
	defer os.Remove(tempFile.Name())
	_, err = tempFile.WriteString(testFileContent)
	require.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// Set path for object to upload/download
	for _, export := range fed.Exports {
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s:%s%s/%s/%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix, "token_gen", fileName)

		// Upload the file with PUT
		transferResultsUpload, err := client.DoPut(fed.Ctx, tempFile.Name(), uploadURL, false)
		require.NoError(t, err)
		assert.Equal(t, transferResultsUpload[0].TransferredBytes, int64(17))

		// Download that same file with GET
		transferResultsDownload, err := client.DoGet(fed.Ctx, uploadURL, t.TempDir(), false)
		require.NoError(t, err)
		assert.Equal(t, transferResultsDownload[0].TransferredBytes, transferResultsUpload[0].TransferredBytes)
	}
}

func TestPrestage(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()
	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	te, err := client.NewTransferEngine(fed.Ctx)
	require.NoError(t, err)

	// Other set-up items:
	// The cache will open the file to stat it, downloading the first block.
	// Make sure we are greater than 64kb in size.
	testFileContent := strings.Repeat("test file content", 10000)
	// Create the temporary file to upload
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	assert.NoError(t, err, "Error creating temp file")
	defer os.Remove(tempFile.Name())
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())
	// Disable progress bars to not reuse the same mpb instance
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	// Set path for object to upload/download
	for _, export := range fed.Exports {
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s:%s%s/prestage/%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix, fileName)

		// Upload the file with COPY
		transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
		assert.NoError(t, err)
		assert.Equal(t, int64(len(testFileContent)), transferResultsUpload[0].TransferredBytes)

		// Check the cache info twice, make sure it's not cached.
		tc, err := te.NewClient(client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)
		innerFileUrl, err := url.Parse(uploadURL)
		require.NoError(t, err)
		age, size, err := tc.CacheInfo(fed.Ctx, innerFileUrl)
		require.NoError(t, err)
		require.Equal(t, int64(len(testFileContent)), size)
		// Due to an xrootd limitation, CacheInfo performs a GET request instead of a HEAD request.
		// Once this limitation is resolved and CacheInfo is updated accordingly.
		if age != -1 && age != 0 {
			require.Fail(t, "CacheInfo age should be -1 or 0, but got %d", age)
		}

		age, size, err = tc.CacheInfo(fed.Ctx, innerFileUrl)
		require.NoError(t, err)
		assert.Equal(t, int64(len(testFileContent)), size)
		// Due to an xrootd limitation, CacheInfo performs a GET request instead of a HEAD request.
		// Once this limitation is resolved and CacheInfo is updated accordingly.
		if age != -1 && age != 0 {
			require.Fail(t, "CacheInfo age should be -1 or 0, but got %d", age)
		}

		// Prestage the object
		tj, err := tc.NewPrestageJob(fed.Ctx, innerFileUrl)
		require.NoError(t, err)
		err = tc.Submit(tj)
		require.NoError(t, err)
		results, err := tc.Shutdown()
		require.NoError(t, err)
		assert.Equal(t, 1, len(results))

		// Check if object is cached.
		require.Eventually(t, func() bool {
			age, size, err = tc.CacheInfo(fed.Ctx, innerFileUrl)
			if err != nil {
				return false
			}
			if size != int64(len(testFileContent)) {
				return false
			}
			return age != -1
		}, 2*time.Second, 100*time.Millisecond, "object should be cached after prestage")
	}
}

// TestPrestageWithAPI tests the new Pelican prestage API when available
func TestPrestageWithAPI(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	te, err := client.NewTransferEngine(fed.Ctx)
	require.NoError(t, err)

	// Create test file
	testFileContent := strings.Repeat("test file content", 10000)
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	assert.NoError(t, err, "Error creating temp file")
	defer os.Remove(tempFile.Name())
	_, err = tempFile.WriteString(testFileContent)
	assert.NoError(t, err, "Error writing to temp file")
	tempFile.Close()

	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	oldPref, err := config.SetPreferredPrefix(config.PelicanPrefix)
	assert.NoError(t, err)
	defer func() {
		_, err := config.SetPreferredPrefix(oldPref)
		require.NoError(t, err)
	}()

	for idx, export := range fed.Exports {
		t.Logf("Testing export %d: %s", idx, export.FederationPrefix)
		tempPath := tempFile.Name()
		fileName := filepath.Base(tempPath)
		uploadURL := fmt.Sprintf("pelican://%s:%s%s/prestage-api/%s", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix, fileName)

		// Upload the file
		transferResultsUpload, err := client.DoCopy(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithTokenLocation(tempToken.Name()))
		assert.NoError(t, err)
		assert.Equal(t, int64(len(testFileContent)), transferResultsUpload[0].TransferredBytes)

		// Create a new client for each export iteration
		tc, err := te.NewClient(client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)

		innerFileUrl, err := url.Parse(uploadURL)
		require.NoError(t, err)

		// Verify the file is not initially cached
		_, size, err := tc.CacheInfo(fed.Ctx, innerFileUrl)
		require.NoError(t, err)
		require.Equal(t, int64(len(testFileContent)), size)

		// Prestage the object with forced API usage
		// The test verifies that when forcing API usage, the client properly detects
		// whether the cache supports the API and returns appropriate errors if not
		tj, err := tc.NewPrestageJob(fed.Ctx, innerFileUrl, client.WithForcePrestageAPI(true))
		require.NoError(t, err)
		err = tc.Submit(tj)
		require.NoError(t, err)

		// Shutdown with timeout - use a separate goroutine to enforce the timeout
		type shutdownResult struct {
			results []client.TransferResults
			err     error
		}
		shutdownChan := make(chan shutdownResult, 1)
		go func() {
			results, err := tc.Shutdown()
			shutdownChan <- shutdownResult{results: results, err: err}
		}()

		// Wait for shutdown or timeout
		var result shutdownResult
		select {
		case result = <-shutdownChan:
			// Shutdown completed
		case <-time.After(20 * time.Second):
			require.Fail(t, "Prestage operation timed out after 20 seconds")
		}

		require.NoError(t, result.err)
		assert.Equal(t, 1, len(result.results))

		// Test the Pelican prestage API with forced usage
		require.NoError(t, result.results[0].Error, "Prestage with forced API failed: %v", result.results[0].Error)
		t.Logf("Prestage with forced API succeeded")
	}
}

// checkCacheObject sends a HEAD request with only-if-cached to the cache's
// Unix socket.  Returns true if the object is cached (200), false if not (504).
func checkCacheObject(ctx context.Context, objectPath string) (bool, error) {
	socketPath := param.LocalCache_Socket.GetString()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
	}
	reqURL := &url.URL{Scheme: "http", Host: "localhost", Path: objectPath}
	req, err := http.NewRequestWithContext(ctx, "HEAD", reqURL.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Cache-Control", "only-if-cached")
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK, nil
}

// TestDoEvict tests the client.DoEvict function, which uses the same
// token bootstrapping as DoGet to evict objects from the local cache.
func TestDoEvict(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	testFileContent := "evict-me-content"
	tempFile, err := os.CreateTemp(t.TempDir(), "test")
	require.NoError(t, err)
	_, err = tempFile.WriteString(testFileContent)
	require.NoError(t, err)
	tempFile.Close()

	tempToken, _ := getTempToken(t)
	defer tempToken.Close()
	require.NoError(t, param.Logging_DisableProgressBars.Set(true))

	export := fed.Exports[0]
	fileName := filepath.Base(tempFile.Name())
	objectURL := fmt.Sprintf("pelican://%s:%s%s/evict_test/%s",
		param.Server_Hostname.GetString(),
		strconv.Itoa(param.Server_WebPort.GetInt()),
		export.FederationPrefix, fileName)

	// Upload the file.
	_, err = client.DoCopy(fed.Ctx, tempFile.Name(), objectURL, false, client.WithTokenLocation(tempToken.Name()))
	require.NoError(t, err)

	// Prestage the object into the cache.
	_, err = client.DoPrestage(fed.Ctx, objectURL, client.WithTokenLocation(tempToken.Name()))
	require.NoError(t, err)

	t.Run("immediate-eviction", func(t *testing.T) {
		// Verify it's cached by downloading.
		tmpDest := filepath.Join(t.TempDir(), "downloaded")
		_, err := client.DoGet(fed.Ctx, objectURL, tmpDest, false, client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)
		data, err := os.ReadFile(tmpDest)
		require.NoError(t, err)
		assert.Equal(t, testFileContent, string(data))

		// Evict immediately.
		msg, err := client.DoEvict(fed.Ctx, objectURL, true, client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)
		// The cache's XRootD layer responds with "Cache eviction successful".
		assert.Contains(t, msg, "eviction successful")

		// Verify the object is no longer in cache by sending a HEAD with
		// only-if-cached to the cache's Unix socket.
		cached, checkErr := checkCacheObject(fed.Ctx, export.FederationPrefix+"/evict_test/"+fileName)
		require.NoError(t, checkErr)
		assert.False(t, cached, "object should no longer be cached after immediate eviction")
	})

	t.Run("default-eviction", func(t *testing.T) {
		// Re-prestage so there's something to evict.
		_, err := client.DoPrestage(fed.Ctx, objectURL, client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)

		// Default (non-immediate) eviction.
		msg, err := client.DoEvict(fed.Ctx, objectURL, false, client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)
		assert.Contains(t, msg, "eviction successful")
	})
}

// TestTPCPublicRead tests third-party-copy between origins using a public namespace.
// This verifies that "pelican object copy" can move data from one remote path
// to another on the same origin via the HTTP COPY verb.
func TestTPCPublicRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)

	for _, export := range fed.Exports {
		testFileContent := "test file content for TPC"
		// Drop the testFileContent into the origin directory
		srcDir := filepath.Join(export.StoragePrefix, "tpc_test")
		require.NoError(t, os.MkdirAll(srcDir, os.FileMode(0755)))
		err := os.WriteFile(filepath.Join(srcDir, "source.txt"), []byte(testFileContent), 0644)
		require.NoError(t, err)
		test_utils.ChownToDaemon(t, srcDir, filepath.Join(srcDir, "source.txt"))

		require.NoError(t, param.Logging_DisableProgressBars.Set(true))

		sourceURL := fmt.Sprintf("pelican://%s:%s%s/tpc_test/source.txt", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix)
		destURL := fmt.Sprintf("pelican://%s:%s%s/tpc_test/dest.txt", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix)

		// Get a token for the write side (destination needs write access)
		tempToken, tkn := getTempToken(t)
		defer tempToken.Close()
		defer os.Remove(tempToken.Name())

		// Perform a third-party-copy from source to dest
		transferResults, err := client.DoCopy(fed.Ctx, sourceURL, destURL, false,
			client.WithTokenLocation(tempToken.Name()))
		require.NoError(t, err)
		require.Len(t, transferResults, 1)
		assert.Equal(t, int64(len(testFileContent)), transferResults[0].TransferredBytes)

		// Verify the copied file exists by downloading it
		localDir := t.TempDir()
		downloadResults, err := client.DoGet(fed.Ctx, destURL, localDir, false, client.WithToken(tkn))
		require.NoError(t, err)
		require.Len(t, downloadResults, 1)
		assert.Equal(t, int64(len(testFileContent)), downloadResults[0].TransferredBytes)

		// Read the downloaded file and verify content
		downloadedContent, err := os.ReadFile(filepath.Join(localDir, "dest.txt"))
		require.NoError(t, err)
		assert.Equal(t, testFileContent, string(downloadedContent))
	}
}

// TestTPCAuth tests third-party-copy between origins with authenticated access.
func TestTPCAuth(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	// Create a token with read+write permissions
	tempToken, tkn := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	require.NoError(t, param.Logging_DisableProgressBars.Set(true))

	for _, export := range fed.Exports {
		testFileContent := "authenticated TPC test content"

		// First upload a file using DoPut so we have a source
		tempFile, err := os.CreateTemp(t.TempDir(), "tpc_auth_test")
		require.NoError(t, err)
		_, err = tempFile.WriteString(testFileContent)
		require.NoError(t, err)
		tempFile.Close()

		uploadURL := fmt.Sprintf("pelican://%s:%s%s/tpc_auth/source.txt", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix)
		destURL := fmt.Sprintf("pelican://%s:%s%s/tpc_auth/dest.txt", param.Server_Hostname.GetString(), strconv.Itoa(param.Server_WebPort.GetInt()),
			export.FederationPrefix)

		_, err = client.DoPut(fed.Ctx, tempFile.Name(), uploadURL, false, client.WithToken(tkn))
		require.NoError(t, err)

		// Now do a TPC from source to dest
		transferResults, err := client.DoCopy(fed.Ctx, uploadURL, destURL, false,
			client.WithToken(tkn), client.WithSourceToken(tkn))
		require.NoError(t, err)
		require.Len(t, transferResults, 1)
		assert.Equal(t, int64(len(testFileContent)), transferResults[0].TransferredBytes)

		// Verify the copied file by downloading it
		localDir := t.TempDir()
		downloadResults, err := client.DoGet(fed.Ctx, destURL, localDir, false, client.WithToken(tkn))
		require.NoError(t, err)
		require.Len(t, downloadResults, 1)
		assert.Equal(t, int64(len(testFileContent)), downloadResults[0].TransferredBytes)

		downloadedContent, err := os.ReadFile(filepath.Join(localDir, "dest.txt"))
		require.NoError(t, err)
		assert.Equal(t, testFileContent, string(downloadedContent))
	}
}

// TestTPCDirectRead tests that third-party-copy works when the source URL
// includes the ?directread query parameter.  This ensures the TPC pull reads
// directly from the origin rather than going through a cache.
func TestTPCDirectRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	require.NoError(t, param.Origin_EnableDirectReads.Set(true))
	fed := fed_test_utils.NewFedTest(t, bothPublicOriginCfg)

	export := fed.Exports[0]
	testFileContent := "directread TPC test payload"

	// Drop a source file into the origin storage
	srcDir := filepath.Join(export.StoragePrefix, "tpc_direct")
	require.NoError(t, os.MkdirAll(srcDir, os.FileMode(0755)))
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "src.txt"), []byte(testFileContent), 0644))
	test_utils.ChownToDaemon(t, srcDir, filepath.Join(srcDir, "src.txt"))

	require.NoError(t, param.Logging_DisableProgressBars.Set(true))

	host := fmt.Sprintf("%s:%s", param.Server_Hostname.GetString(),
		strconv.Itoa(param.Server_WebPort.GetInt()))

	// Source URL with ?directread — forces the director to route to the origin.
	sourceURL := fmt.Sprintf("pelican://%s%s/tpc_direct/src.txt?directread", host, export.FederationPrefix)
	destURL := fmt.Sprintf("pelican://%s%s/tpc_direct/dst.txt", host, export.FederationPrefix)

	tempToken, tkn := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	// Perform a TPC with directread on the source side.
	transferResults, err := client.DoCopy(fed.Ctx, sourceURL, destURL, false,
		client.WithTokenLocation(tempToken.Name()))
	require.NoError(t, err)
	require.Len(t, transferResults, 1)
	assert.Equal(t, int64(len(testFileContent)), transferResults[0].TransferredBytes)

	// Download the destination file locally to verify correctness.
	localDir := t.TempDir()
	downloadResults, err := client.DoGet(fed.Ctx, destURL, localDir, false, client.WithToken(tkn))
	require.NoError(t, err)
	require.Len(t, downloadResults, 1)

	downloadedContent, err := os.ReadFile(filepath.Join(localDir, "dst.txt"))
	require.NoError(t, err)
	assert.Equal(t, testFileContent, string(downloadedContent))
}

// TestTPCSyncSkip tests that a second TPC sync skips objects that already exist
// at the destination. It uploads a directory, TPC-copies it, adds a new file,
// then TPC-copies again with SyncExist. Only the new file should be transferred.
func TestTPCSyncSkip(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()

	require.NoError(t, param.Origin_EnableDirectReads.Set(true))
	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	export := fed.Exports[0]
	require.NoError(t, param.Logging_DisableProgressBars.Set(true))

	tempToken, tkn := getTempToken(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	host := fmt.Sprintf("%s:%s", param.Server_Hostname.GetString(),
		strconv.Itoa(param.Server_WebPort.GetInt()))
	srcBase := fmt.Sprintf("pelican://%s%s/tpc_sync_skip/src", host, export.FederationPrefix)
	destBase := fmt.Sprintf("pelican://%s%s/tpc_sync_skip/dst", host, export.FederationPrefix)

	// Upload two files into the source directory
	tmpDir := t.TempDir()
	innerDir := filepath.Join(tmpDir, "inner")
	require.NoError(t, os.MkdirAll(innerDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "a.txt"), []byte("alpha"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(innerDir, "b.txt"), []byte("bravo"), 0644))

	_, err := client.DoPut(fed.Ctx, tmpDir, srcBase, true, client.WithToken(tkn))
	require.NoError(t, err)

	// First TPC copy: should copy both files
	results1, err := client.DoCopy(fed.Ctx, srcBase, destBase, true,
		client.WithToken(tkn), client.WithSourceToken(tkn),
		client.WithSynchronize(client.SyncExist))
	require.NoError(t, err)
	require.Len(t, results1, 2, "First TPC sync should transfer 2 files")

	// Verify both files arrived
	dlDir := t.TempDir()
	_, err = client.DoGet(fed.Ctx, destBase, dlDir, true, client.WithToken(tkn))
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(dlDir, "a.txt"))
	require.NoError(t, err)
	assert.Equal(t, "alpha", string(got))
	got, err = os.ReadFile(filepath.Join(dlDir, "inner", "b.txt"))
	require.NoError(t, err)
	assert.Equal(t, "bravo", string(got))

	// Now add a third file to the source
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "c.txt"), []byte("charlie"), 0644))
	_, err = client.DoPut(fed.Ctx, filepath.Join(tmpDir, "c.txt"),
		srcBase+"/c.txt", false, client.WithToken(tkn))
	require.NoError(t, err)

	// Second TPC copy with SyncExist: should only copy the new file
	results2, err := client.DoCopy(fed.Ctx, srcBase, destBase, true,
		client.WithToken(tkn), client.WithSourceToken(tkn),
		client.WithSynchronize(client.SyncExist))
	require.NoError(t, err)
	require.Len(t, results2, 1, "Second TPC sync should only transfer the new file")

	// Verify all three files are at the destination
	dlDir2 := t.TempDir()
	_, err = client.DoGet(fed.Ctx, destBase, dlDir2, true, client.WithToken(tkn))
	require.NoError(t, err)
	got, err = os.ReadFile(filepath.Join(dlDir2, "a.txt"))
	require.NoError(t, err)
	assert.Equal(t, "alpha", string(got))
	got, err = os.ReadFile(filepath.Join(dlDir2, "inner", "b.txt"))
	require.NoError(t, err)
	assert.Equal(t, "bravo", string(got))
	got, err = os.ReadFile(filepath.Join(dlDir2, "c.txt"))
	require.NoError(t, err)
	assert.Equal(t, "charlie", string(got))
}

// Skip-existing against a POSIXv2 origin, which refuses the existence check to a token that cannot read
func TestSkipExistingUploadsFed(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	fed := fed_test_utils.NewFedTest(t, `
Origin:
  StorageType: posixv2
  Exports:
    - FederationPrefix: /private
      Capabilities: ["Reads", "Writes", "Listings"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`)

	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)
	makeToken := func(scopes ...token_scopes.TokenScope) string {
		tokenConfig := token.NewWLCGToken()
		tokenConfig.Lifetime = time.Minute
		tokenConfig.Issuer = issuer
		tokenConfig.Subject = "origin"
		tokenConfig.AddAudienceAny()
		for _, scope := range scopes {
			resourceScope, err := scope.Path("/")
			require.NoError(t, err)
			tokenConfig.AddScopes(resourceScope)
		}
		tkn, err := tokenConfig.CreateToken()
		require.NoError(t, err)
		return tkn
	}
	writeOnly := makeToken(token_scopes.Wlcg_Storage_Create)
	readWrite := makeToken(token_scopes.Wlcg_Storage_Read, token_scopes.Wlcg_Storage_Modify)

	stored := filepath.Join(fed.Exports[0].StoragePrefix, "existing.txt")
	require.NoError(t, os.WriteFile(stored, []byte("remote content"), 0o644))
	localPath := filepath.Join(t.TempDir(), "existing.txt")
	require.NoError(t, os.WriteFile(localPath, []byte("local content"), 0o644))

	prefixURL := fmt.Sprintf("pelican://%s:%d%s", param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(),
		fed.Exports[0].FederationPrefix)
	uploadURL := prefixURL + "/existing.txt"

	// A token the caller named is the one sent, so one that cannot read fails on the existence check
	t.Run("named_write_only_token", func(t *testing.T) {
		_, err := client.DoPut(fed.Ctx, localPath, uploadURL, false, client.WithToken(writeOnly), client.WithSkipExisting(true))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "storage.read")
	})

	// A token file the caller named is not passed over for a discovered token that could also read
	t.Run("named_write_only_token_file", func(t *testing.T) {
		t.Setenv("BEARER_TOKEN", readWrite)
		tokenFile := filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.WriteFile(tokenFile, []byte(writeOnly), 0o600))

		_, err := client.DoPut(fed.Ctx, localPath, uploadURL, false, client.WithTokenLocation(tokenFile), client.WithSkipExisting(true))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "storage.read")
	})

	// A sync upload is unaffected by the configuration, even alongside overwrites
	t.Run("sync_ignores_configuration", func(t *testing.T) {
		require.NoError(t, param.Client_EnableOverwrites.Set(true))
		require.NoError(t, param.Client_SkipExistingUploads.Set(true))
		t.Cleanup(func() {
			require.NoError(t, param.Client_EnableOverwrites.Set(false))
			require.NoError(t, param.Client_SkipExistingUploads.Set(false))
		})
		localDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(localDir, "synced.txt"), []byte("synced"), 0o644))

		_, err := client.DoPut(fed.Ctx, localDir, prefixURL+"/syncdir", true, client.WithToken(readWrite), client.WithSynchronize(client.SyncSize))
		require.NoError(t, err)
		got, err := os.ReadFile(filepath.Join(fed.Exports[0].StoragePrefix, "syncdir", "synced.txt"))
		require.NoError(t, err)
		assert.Equal(t, "synced", string(got))
	})

	// A job told not to skip is not overruled by the configuration
	t.Run("option_overrides_configuration", func(t *testing.T) {
		require.NoError(t, param.Client_SkipExistingUploads.Set(true))
		t.Cleanup(func() { require.NoError(t, param.Client_SkipExistingUploads.Set(false)) })

		results, err := client.DoPut(fed.Ctx, localPath, uploadURL, false, client.WithToken(readWrite))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.True(t, results[0].Skipped)

		_, err = client.DoPut(fed.Ctx, localPath, uploadURL, false, client.WithToken(readWrite), client.WithSkipExisting(false))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "remote object already exists")
	})

	// A client-wide setting is dropped quietly on a download; one asked of the download itself is warned about
	t.Run("download_warning", func(t *testing.T) {
		te, err := client.NewTransferEngine(fed.Ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, te.Shutdown()) })
		remote, err := url.Parse(uploadURL)
		require.NoError(t, err)

		warned := func(clientOptions, jobOptions []client.TransferOption) bool {
			hook := logrustest.NewLocal(log.StandardLogger())
			defer hook.Reset()
			tc, err := te.NewClient(clientOptions...)
			require.NoError(t, err)
			_, err = tc.NewTransferJob(fed.Ctx, remote, filepath.Join(t.TempDir(), "out"), false, false,
				append(jobOptions, client.WithToken(readWrite))...)
			require.NoError(t, err)
			for _, entry := range hook.AllEntries() {
				if strings.Contains(entry.Message, "only applies to uploads") {
					return true
				}
			}
			return false
		}
		skip := []client.TransferOption{client.WithSkipExisting(true)}
		assert.False(t, warned(skip, nil))
		assert.True(t, warned(nil, skip))
	})

	got, err := os.ReadFile(stored)
	require.NoError(t, err)
	assert.Equal(t, "remote content", string(got))
}
