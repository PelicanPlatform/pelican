//go:build !windows

/***************************************************************
*
* Copyright (C) 2024, University of Nebraska-Lincoln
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

package server_utils

import (
	_ "embed"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

var (
	//go:embed resources/posix-origins/env-var-mimic.yml
	envVarMimicConfig string

	//go:embed resources/posix-origins/multi-export-valid.yml
	multiExportValidConfig string

	//go:embed resources/posix-origins/multi-export-trailing-slash.yml
	multiExportTrailingSlashConfig string

	//go:embed resources/posix-origins/single-export-block.yml
	singleExportBlockConfig string

	//go:embed resources/posix-origins/export-volumes-valid.yml
	exportVolumesValidConfig string

	//go:embed resources/posix-origins/single-export-volume.yml
	exportSingleVolumeConfig string

	//go:embed resources/s3-origins/env-var-mimic.yml
	s3envVarMimicConfig string

	//go:embed resources/s3-origins/multi-export-valid.yml
	s3multiExportValidConfig string

	//go:embed resources/s3-origins/single-export-block.yml
	s3singleExportBlockConfig string

	//go:embed resources/s3-origins/export-volumes-valid.yml
	s3exportVolumesValidConfig string

	//go:embed resources/s3-origins/single-export-volume.yml
	s3exportSingleVolumeConfig string

	//go:embed resources/https-origins/single-export.yml
	httpsSingleExport string

	//go:embed resources/https-origins/multi-export.yml
	httpsMultiExport string

	//go:embed resources/globus-origins/single-export-valid.yml
	globusSingleExportValid string

	//go:embed resources/globus-origins/single-export-invalid.yml
	globusSingleExportInvalid string

	//go:embed resources/globus-origins/multi-export-valid.yml
	globusMultiExportValid string

	//go:embed resources/globus-origins/multi-export-invalid.yml
	globusMultiExportInvalid string

	//go:embed resources/xroot-origins/single-export-valid.yml
	xrootSingleExportValid string

	defaultIssuerUrl = "https://foo-issuer.com"
)

func getTmpFile(t *testing.T) string {
	tmpFile := t.TempDir() + "/tmpfile"

	file, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	file.Close()

	return tmpFile
}

func setup(t *testing.T, config string, shouldError bool) []OriginExport {
	viper.SetConfigType("yaml")
	// Use viper to read in the embedded config
	err := viper.ReadConfig(strings.NewReader(config))
	require.NoError(t, err, "error reading config")

	// Check if this is a POSIX origin (default is posix if not specified)
	storageType := viper.GetString("origin.storagetype")
	isPosix := storageType == "" || storageType == "posix"

	// Some keys need to be overridden because GetOriginExports validates things like filepaths by making
	// sure the file exists and is readable by the process.
	// Iterate through Origin.XXX keys and check for "SHOULD-OVERRIDE" in the value
	for _, key := range viper.AllKeys() {
		if strings.Contains(viper.GetString(key), "SHOULD-OVERRIDE-TEMPFILE") {
			tmpFile := getTmpFile(t)
			require.NoError(t, param.SetRaw(key, tmpFile))
		} else if key == "origin.storageprefix" && isPosix {
			// For POSIX origins, replace the storage prefix with a temp directory
			// so the permission validation can succeed
			tmpDir := test_utils.GetTmpStoragePrefixDir(t)
			require.NoError(t, param.SetRaw(key, tmpDir))
		} else if key == "origin.exportvolumes" && isPosix {
			// For POSIX origins, replace export volumes paths with temp directories
			volumes := viper.GetStringSlice(key)
			newVolumes := make([]string, len(volumes))
			for i, vol := range volumes {
				// Parse the volume format "storagePrefix:federationPrefix"
				parts := strings.SplitN(vol, ":", 2)
				if len(parts) == 2 {
					tmpDir := test_utils.GetTmpStoragePrefixDir(t)
					newVolumes[i] = tmpDir + ":" + parts[1]
				} else {
					tmpDir := test_utils.GetTmpStoragePrefixDir(t)
					newVolumes[i] = tmpDir
				}
			}
			require.NoError(t, param.SetRaw(key, newVolumes))
		} else if key == "origin.exports" { // keys will be lowercased
			// We also need to override paths for any exports that define "SHOULD-OVERRIDE-TEMPFILE"
			// and for POSIX origins, replace storage prefixes with temp directories
			exports := viper.Get(key).([]interface{})
			for _, export := range exports {
				exportMap := export.(map[string]interface{})
				for k, v := range exportMap {
					if v == "SHOULD-OVERRIDE-TEMPFILE" {
						tmpFile := getTmpFile(t)
						exportMap[k] = tmpFile
					} else if k == "storageprefix" && isPosix {
						// For POSIX origins, replace storage prefixes with temp directories
						// that have proper permissions for the daemon user
						exportMap[k] = test_utils.GetTmpStoragePrefixDir(t)
					}
				}
			}
			// Set the modified exports back to viper after all overrides
			require.NoError(t, param.SetRaw(key, exports))
		}
	}

	// Provide an issuer URL that exports will use as a fallback
	require.NoError(t, param.Server_IssuerUrl.Set(defaultIssuerUrl))

	// Now call GetOriginExports and check the struct
	exports, err := GetOriginExports()
	if shouldError {
		require.Error(t, err, "expected error getting origin exports")
		require.ErrorIs(t, err, ErrInvalidOriginConfig, "expected invalid origin config error")
		return nil
	}
	require.NoError(t, err, "error getting origin exports")
	return exports
}

// Note that this test really doesn't actually test env var configuration. Rather, it
// tests an origin configuration that mimics what you could do with env vars due to the
// fact that we don't use a yaml list
func TestGetExports(t *testing.T) {
	ResetTestState()

	// Posix tests
	t.Run("testSingleExportValid", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, envVarMimicConfig, false)

		assert.Len(t, exports, 1, "expected 1 export")
		// Storage prefix is replaced with a real temp dir for permission validation
		info, err := os.Stat(exports[0].StoragePrefix)
		assert.NoError(t, err, "storage prefix should exist")
		assert.True(t, info.IsDir(), "storage prefix should be a directory")

		assert.False(t, exports[0].Capabilities.Writes, "expected no writes")
		assert.True(t, exports[0].Capabilities.PublicReads, "expected public reads")
		assert.False(t, exports[0].Capabilities.Listings, "expected no listings")
		assert.True(t, exports[0].Capabilities.DirectReads, "expected direct reads")
	})

	t.Run("testMultiExportValid", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, multiExportValidConfig, false)

		assert.Len(t, exports, 2, "expected 2 exports")

		// Check first export (storage prefix is a real temp dir)
		info, err := os.Stat(exports[0].StoragePrefix)
		assert.NoError(t, err, "first storage prefix should exist")
		assert.True(t, info.IsDir(), "first storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		assert.Equal(t, []string{defaultIssuerUrl}, exports[0].IssuerUrls)
		assert.True(t, exports[0].Capabilities.Writes)
		assert.True(t, exports[0].Capabilities.PublicReads)
		assert.True(t, exports[0].Capabilities.Listings)
		assert.True(t, exports[0].Capabilities.Reads)
		assert.True(t, exports[0].Capabilities.DirectReads)

		// Check second export (storage prefix is a real temp dir)
		info, err = os.Stat(exports[1].StoragePrefix)
		assert.NoError(t, err, "second storage prefix should exist")
		assert.True(t, info.IsDir(), "second storage prefix should be a directory")
		assert.Equal(t, "/second/namespace", exports[1].FederationPrefix)
		assert.Equal(t, []string{defaultIssuerUrl}, exports[1].IssuerUrls)
		assert.True(t, exports[1].Capabilities.Writes)
		assert.False(t, exports[1].Capabilities.PublicReads)
		assert.False(t, exports[1].Capabilities.Listings)
		assert.False(t, exports[1].Capabilities.Reads)
		assert.False(t, exports[1].Capabilities.DirectReads)

		// IssuerJwks is plumbed through by mapstructure tag alone; without an
		// assertion here a typo in the tag would silently make the
		// per-namespace JWKS feature a no-op with no failing test.
		assert.Empty(t, exports[0].IssuerJwks, "an export that omits IssuerJwks should get the zero value")
		assert.Equal(t, "/etc/pelican/extra-keys/second.jwks", exports[1].IssuerJwks,
			"IssuerJwks should be parsed from the export block")
	})

	t.Run("testTrailingSlashRemovalPosix", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, multiExportTrailingSlashConfig, false)

		// Both trailing-slash prefixes should have been trimmed
		assert.Len(t, exports, 2)
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		assert.Equal(t, "/", exports[1].FederationPrefix)
	})

	t.Run("testExportVolumesValid", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, exportVolumesValidConfig, false)

		assert.Len(t, exports, 2, "expected 2 exports")

		// Check first export (storage prefix is a real temp dir)
		info, err := os.Stat(exports[0].StoragePrefix)
		assert.NoError(t, err, "first storage prefix should exist")
		assert.True(t, info.IsDir(), "first storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		assert.Equal(t, []string{defaultIssuerUrl}, exports[0].IssuerUrls)
		assert.False(t, exports[0].Capabilities.Writes)
		assert.False(t, exports[0].Capabilities.PublicReads)
		assert.True(t, exports[0].Capabilities.Listings)
		assert.True(t, exports[0].Capabilities.Reads)
		assert.True(t, exports[0].Capabilities.DirectReads)

		// Check second export (storage prefix is a real temp dir)
		info, err = os.Stat(exports[1].StoragePrefix)
		assert.NoError(t, err, "second storage prefix should exist")
		assert.True(t, info.IsDir(), "second storage prefix should be a directory")
		assert.Equal(t, "/second/namespace", exports[1].FederationPrefix)
		assert.Equal(t, []string{defaultIssuerUrl}, exports[1].IssuerUrls)
		assert.False(t, exports[1].Capabilities.Writes)
		assert.False(t, exports[1].Capabilities.PublicReads)
		assert.True(t, exports[1].Capabilities.Listings)
		assert.True(t, exports[1].Capabilities.Reads)
		assert.True(t, exports[1].Capabilities.DirectReads)
	})

	// When we have a single export volume, we also set a few viper variables that can be
	// used by sections of code that assume a single export. Test that those are set properly
	t.Run("testExportVolumesSingle", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, exportSingleVolumeConfig, false)

		assert.Len(t, exports, 1, "expected 1 export")

		// Check export (storage prefix is a real temp dir)
		info, err := os.Stat(exports[0].StoragePrefix)
		assert.NoError(t, err, "storage prefix should exist")
		assert.True(t, info.IsDir(), "storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		assert.Equal(t, []string{defaultIssuerUrl}, exports[0].IssuerUrls)
		assert.True(t, exports[0].Capabilities.Writes)
		assert.True(t, exports[0].Capabilities.PublicReads)
		assert.False(t, exports[0].Capabilities.Listings)
		assert.True(t, exports[0].Capabilities.Reads)
		assert.False(t, exports[0].Capabilities.DirectReads)

		// Now check that we properly set the other param vars we should have
		storagePrefixStr := param.Origin_StoragePrefix.GetString()
		info, err = os.Stat(storagePrefixStr)
		assert.NoError(t, err, "param storage prefix should exist")
		assert.True(t, info.IsDir(), "param storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", param.Origin_FederationPrefix.GetString())
		assert.True(t, param.Origin_EnableReads.GetBool())
		assert.True(t, param.Origin_EnableWrites.GetBool())
		assert.True(t, param.Origin_EnablePublicReads.GetBool())
		assert.False(t, param.Origin_EnableListings.GetBool())
		assert.False(t, param.Origin_EnableDirectReads.GetBool())
	})

	t.Run("testSingleExportBlock", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, singleExportBlockConfig, false)

		assert.Len(t, exports, 1, "expected 1 export")

		// Check export (storage prefix is a real temp dir)
		info, err := os.Stat(exports[0].StoragePrefix)
		assert.NoError(t, err, "storage prefix should exist")
		assert.True(t, info.IsDir(), "storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		// No issuer is populated because there are no namespaces requiring it
		assert.Nil(t, exports[0].IssuerUrls)
		assert.False(t, exports[0].Capabilities.Writes)
		assert.True(t, exports[0].Capabilities.PublicReads)
		assert.False(t, exports[0].Capabilities.Listings)
		assert.True(t, exports[0].Capabilities.Reads)
		assert.True(t, exports[0].Capabilities.DirectReads)

		// Now check that we properly set the other param vars we should have
		storagePrefixStr := param.Origin_StoragePrefix.GetString()
		info, err = os.Stat(storagePrefixStr)
		assert.NoError(t, err, "param storage prefix should exist")
		assert.True(t, info.IsDir(), "param storage prefix should be a directory")
		assert.Equal(t, "/first/namespace", param.Origin_FederationPrefix.GetString())
		assert.True(t, param.Origin_EnableReads.GetBool())
		assert.False(t, param.Origin_EnableWrites.GetBool())
		assert.True(t, param.Origin_EnablePublicReads.GetBool())
		assert.False(t, param.Origin_EnableListings.GetBool())
		assert.True(t, param.Origin_EnableDirectReads.GetBool())
	})

	t.Run("testInvalidExport", func(t *testing.T) {
		defer ResetTestState()

		require.NoError(t, param.Origin_StorageType.Set("posix"))
		require.NoError(t, param.Origin_ExportVolumes.Set([]string{}))
		_, err := GetOriginExports()
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)

		ResetTestState()
		require.NoError(t, param.Origin_StorageType.Set("posix"))
		require.NoError(t, param.Origin_ExportVolumes.Set([]string{"foo"}))
		_, err = GetOriginExports()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)

		ResetTestState()
		require.NoError(t, param.Origin_StorageType.Set("blah"))
		_, err = GetOriginExports()
		assert.Error(t, err)
		assert.ErrorIs(t, err, server_structs.ErrUnknownOriginStorageType)
	})

	// S3 tests
	t.Run("testSingleExportValidS3", func(t *testing.T) {
		defer ResetTestState()

		exports := setup(t, s3envVarMimicConfig, false)

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, "/my/namespace", exports[0].FederationPrefix, "expected /my/namespace")
		assert.Equal(t, "my-bucket", exports[0].S3Bucket, "expected my-bucket")
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", exports[0].S3AccessKeyfile, "S3AccessKeyfile was not overridden from config")
		assert.NotEmpty(t, exports[0].S3AccessKeyfile)
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", exports[0].S3SecretKeyfile, "S3SecretKeyfile was not overridden from config")
		assert.NotEmpty(t, exports[0].S3SecretKeyfile)

		assert.False(t, exports[0].Capabilities.Writes, "expected no writes")
		assert.True(t, exports[0].Capabilities.PublicReads, "expected public reads")
		assert.False(t, exports[0].Capabilities.Listings, "expected no listings")
		assert.True(t, exports[0].Capabilities.DirectReads, "expected direct reads")
	})

	t.Run("testMultiExportValidS3", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, s3multiExportValidConfig, false)

		expectedExport1 := OriginExport{
			S3Bucket:         "first-bucket",
			FederationPrefix: "/first/namespace",
			Capabilities: server_structs.Capabilities{
				Writes:      true,
				PublicReads: true,
				Listings:    true,
				Reads:       true,
				DirectReads: true,
				Copies:      true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		expectedExport2 := OriginExport{
			S3Bucket:         "second-bucket",
			FederationPrefix: "/second/namespace",
			Capabilities: server_structs.Capabilities{
				Writes:      true,
				PublicReads: false,
				Listings:    false,
				Reads:       false,
				DirectReads: false,
				Copies:      true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		assert.Len(t, exports, 2, "expected 2 exports")
		assert.Equal(t, expectedExport1, exports[0])

		// Check that the S3AccessKeyfile and S3SecretKeyfile are not empty and not equal to "SHOULD-OVERRIDE-TEMPFILE"
		assert.NotEmpty(t, exports[1].S3AccessKeyfile)
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", exports[1].S3AccessKeyfile)
		assert.NotEmpty(t, exports[1].S3SecretKeyfile)
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", exports[1].S3SecretKeyfile)
		assert.Equal(t, expectedExport2.IssuerUrls, exports[1].IssuerUrls)

		// Check the rest of the fields
		assert.Equal(t, expectedExport2.S3Bucket, exports[1].S3Bucket)
		assert.Equal(t, expectedExport2.FederationPrefix, exports[1].FederationPrefix)
		assert.Equal(t, expectedExport2.Capabilities, exports[1].Capabilities)
	})

	t.Run("testExportVolumesValidS3", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, s3exportVolumesValidConfig, false)

		expectedExport1 := OriginExport{
			StoragePrefix:    "/first/namespace",
			S3Bucket:         "my-bucket",
			FederationPrefix: "/first/namespace",
			Capabilities: server_structs.Capabilities{
				Writes:      false,
				PublicReads: false,
				Listings:    true,
				Reads:       true,
				DirectReads: true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		expectedExport2 := OriginExport{
			StoragePrefix:    "some-prefix",
			S3Bucket:         "my-bucket",
			FederationPrefix: "/second/namespace",
			Capabilities: server_structs.Capabilities{
				Writes:      false,
				PublicReads: false,
				Listings:    true,
				Reads:       true,
				DirectReads: true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		assert.Len(t, exports, 2, "expected 2 exports")
		assert.Equal(t, expectedExport1, exports[0])
		assert.Equal(t, expectedExport2, exports[1])
	})

	t.Run("testExportVolumesSingleS3", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, s3exportSingleVolumeConfig, false)

		expectedExport := OriginExport{
			StoragePrefix:    "some-prefix",
			S3Bucket:         "",
			FederationPrefix: "/first/namespace",
			Capabilities: server_structs.Capabilities{
				Writes:      true,
				PublicReads: true,
				Listings:    false,
				Reads:       true,
				DirectReads: false,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, expectedExport.StoragePrefix, exports[0].StoragePrefix)
		assert.Equal(t, expectedExport.FederationPrefix, exports[0].FederationPrefix)
		assert.Equal(t, expectedExport.S3Bucket, exports[0].S3Bucket)
		assert.Equal(t, expectedExport.Capabilities.Writes, exports[0].Capabilities.Writes)
		assert.Equal(t, expectedExport.Capabilities.PublicReads, exports[0].Capabilities.PublicReads)
		assert.Equal(t, expectedExport.Capabilities.Listings, exports[0].Capabilities.Listings)
		assert.Equal(t, expectedExport.Capabilities.Reads, exports[0].Capabilities.Reads)
		assert.Equal(t, expectedExport.Capabilities.DirectReads, exports[0].Capabilities.DirectReads)
		assert.Equal(t, expectedExport.IssuerUrls, exports[0].IssuerUrls)

		// Now check that we properly set the other viper vars we should have
		assert.Equal(t, "", viper.GetString("Origin.S3Bucket"))
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.S3AccessKeyfile"), "S3AccessKeyfile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.S3AccessKeyfile"))
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.S3SecretKeyfile"), "S3SecretKeyfile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.S3SecretKeyfile"))
		assert.Equal(t, "/first/namespace", viper.GetString("Origin.FederationPrefix"))
		assert.True(t, viper.GetBool("Origin.EnableReads"))
		assert.True(t, viper.GetBool("Origin.EnableWrites"))
		assert.True(t, viper.GetBool("Origin.EnablePublicReads"))
		assert.False(t, viper.GetBool("Origin.EnableListings"))
		assert.False(t, viper.GetBool("Origin.EnableDirectReads"))
	})

	t.Run("testSingleExportBlockS3", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, s3singleExportBlockConfig, false)

		expectedExport := OriginExport{
			S3Bucket:         "my-bucket",
			FederationPrefix: "/first/namespace",
			StoragePrefix:    "/",
			Capabilities: server_structs.Capabilities{
				Writes:      false,
				PublicReads: true,
				Listings:    false,
				Reads:       true,
				DirectReads: true,
			},
			// No issuer is populated because there are no namespaces requiring it
		}

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, expectedExport.S3Bucket, exports[0].S3Bucket)
		assert.Equal(t, expectedExport.FederationPrefix, exports[0].FederationPrefix)
		assert.Equal(t, expectedExport.StoragePrefix, exports[0].StoragePrefix)
		assert.Equal(t, expectedExport.Capabilities.Writes, exports[0].Capabilities.Writes)
		assert.Equal(t, expectedExport.Capabilities.PublicReads, exports[0].Capabilities.PublicReads)
		assert.Equal(t, expectedExport.Capabilities.Listings, exports[0].Capabilities.Listings)
		assert.Equal(t, expectedExport.Capabilities.Reads, exports[0].Capabilities.Reads)
		assert.Equal(t, expectedExport.Capabilities.DirectReads, exports[0].Capabilities.DirectReads)

		// Now check that we properly set the other viper vars we should have
		assert.Equal(t, "my-bucket", viper.GetString("Origin.S3Bucket"))
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.S3AccessKeyfile"), "S3AccessKeyfile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.S3AccessKeyfile"))
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.S3SecretKeyfile"), "S3SecretKeyfile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.S3SecretKeyfile"))
		assert.Equal(t, "/first/namespace", viper.GetString("Origin.FederationPrefix"))
		assert.True(t, viper.GetBool("Origin.EnableReads"))
		assert.False(t, viper.GetBool("Origin.EnableWrites"))
		assert.True(t, viper.GetBool("Origin.EnablePublicReads"))
		assert.False(t, viper.GetBool("Origin.EnableListings"))
		assert.True(t, viper.GetBool("Origin.EnableDirectReads"))
	})

	t.Run("testSingleExportBlockHTTPS", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, httpsSingleExport, false)

		expectedExport := OriginExport{
			FederationPrefix: "/first/namespace",
			StoragePrefix:    "/foo", // Notice lack of trailing /
			Capabilities: server_structs.Capabilities{
				Writes:      false,
				PublicReads: true,
				Listings:    true,
				Reads:       true,
				DirectReads: true,
			},
			// No issuer is populated because there are no namespaces requiring it
		}

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, viper.GetString("Origin.HTTPServiceUrl"), "https://example.com")
		assert.Equal(t, expectedExport, exports[0])
	})

	// Should currently fail -- HTTPS origins do not support multiple exports yet
	t.Run("testMultiExportBlockHTTPS", func(t *testing.T) {
		defer ResetTestState()
		_ = setup(t, httpsMultiExport, true)
	})

	t.Run("testSingleExportInvalidGlobus", func(t *testing.T) {
		defer ResetTestState()
		_ = setup(t, globusSingleExportInvalid, true)
	})

	t.Run("testSingleExportValidGlobus", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, globusSingleExportValid, false)

		expectedExport := OriginExport{
			FederationPrefix:     "/first/namespace",
			StoragePrefix:        "/foo",
			GlobusCollectionID:   "abc123",
			GlobusCollectionName: "Pelican >> Globus!",
			Capabilities: server_structs.Capabilities{
				Writes:      false,
				PublicReads: true,
				Listings:    false,
				Reads:       true,
				DirectReads: true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, expectedExport, exports[0])
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.GlobusClientIDFile"), "GlobusClientIDFile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.GlobusClientIDFile"))
		assert.NotEqual(t, "SHOULD-OVERRIDE-TEMPFILE", viper.GetString("Origin.GlobusClientSecretFile"), "GlobusClientSecretFile was not overridden from config")
		assert.NotEmpty(t, viper.GetString("Origin.GlobusClientSecretFile"))
		assert.Equal(t, "abc123", viper.GetString("Origin.GlobusCollectionID"))
		assert.Equal(t, "Pelican >> Globus!", viper.GetString("Origin.GlobusCollectionName"))
	})

	t.Run("testMultiExportValidGlobus", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, globusMultiExportValid, false)
		require.Len(t, exports, 2)
		assert.Equal(t, "/first/namespace", exports[0].FederationPrefix)
		assert.Equal(t, "/foo", exports[0].StoragePrefix)
		assert.Equal(t, "/second/namespace", exports[1].FederationPrefix)
		assert.Equal(t, "/bar", exports[1].StoragePrefix)
		for _, export := range exports {
			assert.Equal(t, "abc123", export.GlobusCollectionID)
		}
	})

	// All exports of a Globus origin must come from one collection
	t.Run("testMultiExportInvalidGlobus", func(t *testing.T) {
		defer ResetTestState()
		_ = setup(t, globusMultiExportInvalid, true)
	})

	t.Run("testSingleExportValidXRoot", func(t *testing.T) {
		defer ResetTestState()
		exports := setup(t, xrootSingleExportValid, false)

		expectedExport := OriginExport{
			FederationPrefix: "/foo",
			StoragePrefix:    "/foo",
			Capabilities: server_structs.Capabilities{
				Writes:      true,
				PublicReads: true,
				Listings:    false,
				Reads:       true,
				DirectReads: true,
				Copies:      true,
			},
			IssuerUrls: []string{defaultIssuerUrl},
		}

		assert.Len(t, exports, 1, "expected 1 export")
		assert.Equal(t, expectedExport, exports[0])
	})

	t.Run("disabledDirectClientsPreventsDirectReads", func(t *testing.T) {
		defer ResetTestState()
		require.NoError(t, param.Origin_DisableDirectClients.Set(true))
		// This export has DirectReads set to true, so expect failure
		_ = setup(t, singleExportBlockConfig, true)
	})
}

func runBucketNameTest(t *testing.T, name string, valid bool) {
	t.Run(fmt.Sprintf("testBucketNameValidation-%s", name), func(t *testing.T) {
		err := validateBucketName(name)
		if valid {
			assert.NoError(t, err)
		} else {
			assert.Error(t, err)
		}
	})
}
func TestBucketNameValidation(t *testing.T) {
	// Valid bucket names
	valid := true
	runBucketNameTest(t, "my-bucket", valid)
	runBucketNameTest(t, "my-bucket-123", valid)
	runBucketNameTest(t, "my.bucket", valid)
	runBucketNameTest(t, "my-bucket-123.456", valid)

	// Invalid bucket names
	valid = false
	runBucketNameTest(t, "my_bucket", valid)
	runBucketNameTest(t, "my..bucket", valid)
	runBucketNameTest(t, "my-bucket-123-", valid)
	runBucketNameTest(t, "my-bucket-123.", valid)
	runBucketNameTest(t, "My-BUCKET", valid)
	runBucketNameTest(t, "sthree-bucket", valid)
	runBucketNameTest(t, "my-bucket-123456789012345678901234567890123456789012345678901234567890123412341234123412341234", valid)
	runBucketNameTest(t, "my-bucket-s3alias", valid)
	runBucketNameTest(t, "my-bucket--ol-s3", valid)
}

func runFedPrefixTest(t *testing.T, name string, valid bool) {
	t.Run(fmt.Sprintf("testFedPrefixValidation-%s", name), func(t *testing.T) {
		err := validateFederationPrefix(name)
		if valid {
			assert.NoError(t, err)
		} else {
			assert.Error(t, err)
		}
	})
}

func TestFederationPrefixValidation(t *testing.T) {
	runFedPrefixTest(t, "", false)                 // Test empty prefix
	runFedPrefixTest(t, "noSlashPrefix", false)    // Test prefix without leading '/'
	runFedPrefixTest(t, "/double//slash", false)   // Test prefix with '//'
	runFedPrefixTest(t, "/dotSlash./test", false)  // Test prefix with './'
	runFedPrefixTest(t, "/dotDot..test", false)    // Test prefix with '..'
	runFedPrefixTest(t, "~tilde/test", false)      // Test prefix with leading '~'
	runFedPrefixTest(t, "/dollar$test", false)     // Test prefix with '$'
	runFedPrefixTest(t, "/star*test", false)       // Test prefix with '*'
	runFedPrefixTest(t, "/backslash\\test", false) // Test prefix with '\'
	runFedPrefixTest(t, "/question?test", false)   // Test prefix with '?'
	runFedPrefixTest(t, "/hash#test", false)       // Test prefix with '#'
	runFedPrefixTest(t, "/percent%test", false)    // Test prefix with '%'
	runFedPrefixTest(t, "/origins/foo/bar", false) // Test prefix for origins
	runFedPrefixTest(t, "/origins/example.org", false)
	runFedPrefixTest(t, "/caches/foo/bar", false) // Test prefix for caches
	runFedPrefixTest(t, "/caches/example.org", false)
	runFedPrefixTest(t, "/pelican", false)                          // Test reserved /pelican prefix
	runFedPrefixTest(t, "/pelican/foo", false)                      // Test reserved /pelican sub-path
	runFedPrefixTest(t, "/view", false)                             // Test reserved /view prefix
	runFedPrefixTest(t, "/view/foo", false)                         // Test reserved /view sub-path
	runFedPrefixTest(t, "/api", false)                              // Test reserved /api prefix
	runFedPrefixTest(t, "/api/v1.0/test", false)                    // Test reserved /api sub-path
	runFedPrefixTest(t, "/.well-known", false)                      // Test reserved /.well-known prefix
	runFedPrefixTest(t, "/.well-known/openid-configuration", false) // Test reserved /.well-known sub-path
	runFedPrefixTest(t, "/valid/prefix", true)                      // Test valid prefix
}

func runPathLikePrefixTest(t *testing.T, name string, valid bool) {
	t.Run(fmt.Sprintf("testPathLikePrefixValidation-%s", name), func(t *testing.T) {
		err := validatePathLikePrefix(name)
		if valid {
			assert.NoError(t, err)
		} else {
			assert.Error(t, err)
		}
	})
}

func TestPathLikePrefixValidation(t *testing.T) {
	// Basic structural checks should still fail
	runPathLikePrefixTest(t, "", false)                 // Test empty prefix
	runPathLikePrefixTest(t, "noSlashPrefix", false)    // Test prefix without leading '/'
	runPathLikePrefixTest(t, "/double//slash", false)   // Test prefix with '//'
	runPathLikePrefixTest(t, "/dotSlash./test", false)  // Test prefix with './'
	runPathLikePrefixTest(t, "/dotDot..test", false)    // Test prefix with '..'
	runPathLikePrefixTest(t, "~tilde/test", false)      // Test prefix with leading '~'
	runPathLikePrefixTest(t, "/dollar$test", false)     // Test prefix with '$'
	runPathLikePrefixTest(t, "/star*test", false)       // Test prefix with '*'
	runPathLikePrefixTest(t, "/backslash\\test", false) // Test prefix with '\'
	runPathLikePrefixTest(t, "/question?test", false)   // Test prefix with '?'
	runPathLikePrefixTest(t, "/hash#test", false)       // Test prefix with '#'
	runPathLikePrefixTest(t, "/percent%test", false)    // Test prefix with '%'

	// Federation-reserved prefixes should be VALID for storage prefixes
	runPathLikePrefixTest(t, "/pelican", true)         // /pelican is only reserved in the federation
	runPathLikePrefixTest(t, "/pelican/foo", true)     // sub-paths of /pelican are valid storage prefixes
	runPathLikePrefixTest(t, "/view", true)            // /view is only reserved in the federation
	runPathLikePrefixTest(t, "/view/foo", true)        // sub-paths of /view are valid storage prefixes
	runPathLikePrefixTest(t, "/origins/foo/bar", true) // /origins is only reserved in the federation
	runPathLikePrefixTest(t, "/caches/foo/bar", true)  // /caches is only reserved in the federation
	runPathLikePrefixTest(t, "/api", true)             // /api is only reserved in the federation
	runPathLikePrefixTest(t, "/api/v1.0/test", true)   // sub-paths of /api are valid storage prefixes
	runPathLikePrefixTest(t, "/.well-known", true)     // /.well-known is only reserved in the federation
	runPathLikePrefixTest(t, "/valid/prefix", true)    // Test valid prefix
}

// TestValidatePosixPermissions tests the filesystem permission validation for POSIX origins.
// These tests ensure that the origin correctly validates whether the XRootD daemon user has the
// necessary permissions to perform operations specified by the export's capabilities.
func TestValidatePosixPermissions(t *testing.T) {
	// Test with non-existent path
	t.Run("NonExistentPath", func(t *testing.T) {
		o := &PosixOrigin{}
		caps := server_structs.Capabilities{Reads: true}
		err := o.validatePosixPermissions("/nonexistent/path/that/does/not/exist", caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "does not exist")
	})

	// Test with a file instead of directory
	t.Run("FileInsteadOfDirectory", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpFile := t.TempDir() + "/testfile"
		file, err := os.Create(tmpFile)
		require.NoError(t, err)
		file.Close()

		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpFile, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "is not a directory")
	})

	// Test with full permissions (rwx) - all capabilities should pass
	// Note: We use 0777 because tests run as root but the daemon user (xrootd) is different,
	// so we need "others" permissions to be rwx for the xrootd user to have access.
	t.Run("FullPermissions", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		err := os.Chmod(tmpDir, 0777) // rwx for everyone including "others" (daemon user)
		require.NoError(t, err)

		// Test reads capability
		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Test public reads capability
		caps = server_structs.Capabilities{PublicReads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Test writes capability
		caps = server_structs.Capabilities{Writes: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Test listings capability
		caps = server_structs.Capabilities{Listings: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Test all capabilities together
		caps = server_structs.Capabilities{
			Reads:       true,
			PublicReads: true,
			Writes:      true,
			Listings:    true,
		}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)
	})

	// Test with no capabilities - should always pass (nothing to validate)
	t.Run("NoCapabilities", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		// Even with restrictive permissions, no capabilities means no validation needed
		err := os.Chmod(tmpDir, 0000)
		require.NoError(t, err)
		defer func() {
			// Restore permissions for cleanup
			err := os.Chmod(tmpDir, 0755)
			require.NoError(t, err)
		}()

		caps := server_structs.Capabilities{}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)
	})

	// Test with read-only permissions (r-x) - writes should fail
	t.Run("ReadOnlyPermissions", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		err := os.Chmod(tmpDir, 0555) // r-x r-x r-x
		require.NoError(t, err)
		defer func() {
			err := os.Chmod(tmpDir, 0755)
			require.NoError(t, err)
		}()

		// Reads should pass
		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Listings should pass
		caps = server_structs.Capabilities{Listings: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Writes should fail
		caps = server_structs.Capabilities{Writes: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "Writes")
		assert.Contains(t, err.Error(), "write and execute")
	})

	// Test with write-only permissions (-wx) - reads and listings should fail
	t.Run("WriteOnlyPermissions", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		err := os.Chmod(tmpDir, 0333) // -wx -wx -wx
		require.NoError(t, err)
		defer func() {
			err := os.Chmod(tmpDir, 0755)
			require.NoError(t, err)
		}()

		// Writes should pass
		caps := server_structs.Capabilities{Writes: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err)

		// Reads should fail
		caps = server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "Reads")

		// Listings should fail
		caps = server_structs.Capabilities{Listings: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "Listings")
	})

	// Test with no execute permission - all capabilities requiring traversal should fail
	t.Run("NoExecutePermission", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		err := os.Chmod(tmpDir, 0666) // rw- rw- rw-
		require.NoError(t, err)
		defer func() {
			err := os.Chmod(tmpDir, 0755)
			require.NoError(t, err)
		}()

		// Reads should fail (needs execute for directory traversal)
		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)

		// Writes should fail (needs execute for directory traversal)
		caps = server_structs.Capabilities{Writes: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)

		// Listings should fail (needs execute for directory traversal)
		caps = server_structs.Capabilities{Listings: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
	})

	// Regression test: directory owned by a group the daemon user belongs to via a
	// supplementary membership (not the primary GID).  Before the fix, the check would
	// fall through to world permission bits and incorrectly deny access.
	t.Run("SupplementaryGroupAccess", func(t *testing.T) {
		// Chowning a file to a different UID requires root (or CAP_CHOWN on Linux);
		// unprivileged CI runners will get EPERM.  Skip rather than fail there.
		if os.Geteuid() != 0 {
			t.Skip("requires root to chown the test directory to another user")
		}

		daemonUser, err := config.GetDaemonUserInfo()
		require.NoError(t, err)

		// Enumerate every group the daemon user belongs to.
		u, err := user.Lookup(daemonUser.Username)
		require.NoError(t, err)
		groupIds, err := u.GroupIds()
		require.NoError(t, err)

		// Find a supplementary group — a GID that is in the list but is not the
		// user's primary GID, so the primary-GID fast-path in the checker is bypassed.
		primaryGIDStr := strconv.Itoa(daemonUser.Gid)
		supplementaryGID := -1
		for _, gidStr := range groupIds {
			if gidStr == primaryGIDStr {
				continue
			}
			gid, err := strconv.Atoi(gidStr)
			if err == nil {
				supplementaryGID = gid
				break
			}
		}
		if supplementaryGID == -1 {
			t.Skip("daemon user has no supplementary groups; skipping supplementary group access test")
		}

		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		// Directory owned by root:supplementaryGID with group-readable permissions but
		// no world access (0750 = rwx r-x ---).
		// The daemon user is not the owner, but IS in the group via supplementary membership.
		require.NoError(t, os.Chown(tmpDir, 0, supplementaryGID))
		require.NoError(t, os.Chmod(tmpDir, 0750))
		defer func() { _ = os.Chmod(tmpDir, 0755) }()

		// Reads should pass: before the fix this fell to world bits (none → error).
		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err, "reads should succeed via supplementary group membership")

		// Listings should also pass for the same reason.
		caps = server_structs.Capabilities{Listings: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		assert.NoError(t, err, "listings should succeed via supplementary group membership")

		// Writes should still fail: group bits have no write permission (0750).
		caps = server_structs.Capabilities{Writes: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/test")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidOriginConfig)
		assert.Contains(t, err.Error(), "Writes")
	})

	// Test error message contains useful information
	t.Run("ErrorMessageContent", func(t *testing.T) {
		o := &PosixOrigin{}
		tmpDir := t.TempDir()
		err := os.Chmod(tmpDir, 0000) // --- --- ---
		require.NoError(t, err)
		defer func() {
			err := os.Chmod(tmpDir, 0755)
			require.NoError(t, err)
		}()

		caps := server_structs.Capabilities{Reads: true}
		err = o.validatePosixPermissions(tmpDir, caps, "/my/federation/prefix")
		require.Error(t, err)

		errStr := err.Error()
		// Check that the error message contains useful debugging information
		assert.Contains(t, errStr, tmpDir, "error should contain the storage path")
		assert.Contains(t, errStr, "/my/federation/prefix", "error should contain the federation prefix")
		assert.Contains(t, errStr, "uid=", "error should contain UID info")
		assert.Contains(t, errStr, "gid=", "error should contain GID info")
		assert.Contains(t, errStr, "permissions", "error should mention permissions")
	})
}

func TestNamespaceAdsFromExports(t *testing.T) {
	t.Run("PublicReadsImpliesReads", func(t *testing.T) {
		// An export may declare PublicReads without also declaring Reads; the ad
		// has to carry both, or the director (and a standalone origin's own token
		// hints) would describe a publicly readable namespace as unreadable.
		nsAds, err := NamespaceAdsFromExports([]OriginExport{{
			FederationPrefix: "/public",
			StoragePrefix:    "/srv/public",
			Capabilities:     server_structs.Capabilities{PublicReads: true},
		}})
		require.NoError(t, err)
		require.Len(t, nsAds, 1)
		assert.True(t, nsAds[0].Caps.PublicReads)
		assert.True(t, nsAds[0].Caps.Reads)
	})

	t.Run("IssuersCarryTheFederationPrefixAsBasePath", func(t *testing.T) {
		nsAds, err := NamespaceAdsFromExports([]OriginExport{{
			FederationPrefix: "/protected",
			StoragePrefix:    "/srv/protected",
			IssuerUrls:       []string{"https://issuer-a.example.com", "https://issuer-b.example.com"},
			Capabilities:     server_structs.Capabilities{Reads: true, Writes: true},
		}})
		require.NoError(t, err)
		require.Len(t, nsAds, 1)
		require.Len(t, nsAds[0].Issuer, 2)
		assert.Equal(t, "https://issuer-a.example.com", nsAds[0].Issuer[0].IssuerUrl.String())
		assert.Equal(t, []string{"/protected"}, nsAds[0].Issuer[0].BasePaths)
		assert.Equal(t, "https://issuer-b.example.com", nsAds[0].Issuer[1].IssuerUrl.String())
		assert.Equal(t, []string{"/protected"}, nsAds[0].Issuer[1].BasePaths)

		// Token generation is advertised from the first issuer only.
		require.Len(t, nsAds[0].Generation, 1)
		assert.Equal(t, server_structs.OAuthStrategy, nsAds[0].Generation[0].Strategy)
		assert.Equal(t, "https://issuer-a.example.com", nsAds[0].Generation[0].CredentialIssuer.String())
	})

	t.Run("ZeroIssuersAdvertiseNoTokenGeneration", func(t *testing.T) {
		// A truly public export needs no issuer; the generation entry must stay
		// empty so that SetXTokenGenHeader emits nothing rather than a header
		// pointing at the empty issuer.
		nsAds, err := NamespaceAdsFromExports([]OriginExport{{
			FederationPrefix: "/public",
			StoragePrefix:    "/srv/public",
			Capabilities:     server_structs.Capabilities{PublicReads: true, Listings: true},
		}})
		require.NoError(t, err)
		require.Len(t, nsAds, 1)
		assert.Empty(t, nsAds[0].Issuer)
		require.Len(t, nsAds[0].Generation, 1)
		assert.Empty(t, string(nsAds[0].Generation[0].Strategy))
		assert.Zero(t, nsAds[0].Generation[0].MaxScopeDepth)

		hdr := http.Header{}
		server_structs.SetXTokenGenHeader(hdr, nsAds[0])
		assert.Empty(t, hdr.Get(server_structs.XPelTokGen{}.GetName()))
	})

	t.Run("UnparsableIssuerUrlIsAnError", func(t *testing.T) {
		_, err := NamespaceAdsFromExports([]OriginExport{{
			FederationPrefix: "/protected",
			StoragePrefix:    "/srv/protected",
			IssuerUrls:       []string{"https://issuer.example.com:not-a-port"},
			Capabilities:     server_structs.Capabilities{Reads: true},
		}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to parse issuer url")
	})

	t.Run("EmptyExportsYieldEmptyAds", func(t *testing.T) {
		nsAds, err := NamespaceAdsFromExports(nil)
		require.NoError(t, err)
		assert.Empty(t, nsAds)
	})
}

// TestExportArchiveBlock checks that an export's Archive block is decoded --
// including the empty form, which is all it holds today -- and that it is
// refused on storage that cannot report locality.
func TestExportArchiveBlock(t *testing.T) {
	const exportsTemplate = `
Origin:
  StorageType: %q
  S3ServiceUrl: "https://example.com"
  Exports:
    - S3Bucket: "archive-bucket"
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive: {}
    - S3Bucket: "plain-bucket"
      FederationPrefix: /plain
      Capabilities: ["PublicReads"]
`
	t.Run("accepted on s3v2", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		exports := setup(t, fmt.Sprintf(exportsTemplate, "s3v2"), false)
		require.Len(t, exports, 2)
		assert.NotNil(t, exports[0].Archive, "an empty Archive block must still turn archival support on")
		assert.Nil(t, exports[1].Archive, "an export without an Archive block must not get one")
	})

	t.Run("refused on xrootd s3", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		setup(t, fmt.Sprintf(exportsTemplate, "s3"), true)
	})

	// An s3v2 origin reaching another provider through ObjectProviderURL
	// cannot report locality there.
	t.Run("refused on s3v2 with a non-S3 provider", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		require.NoError(t, param.Origin_ObjectProviderURL.Set("gs://some-bucket"))
		setup(t, fmt.Sprintf(exportsTemplate, "s3v2"), true)
	})

	t.Run("accepted on s3v2 with an S3 provider", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		require.NoError(t, param.Origin_ObjectProviderURL.Set("s3://some-bucket?region=us-east-1"))
		exports := setup(t, fmt.Sprintf(exportsTemplate, "s3v2"), false)
		require.Len(t, exports, 2)
		assert.NotNil(t, exports[0].Archive)
	})

	// Through the storage cache, a nearline object would be neither reported
	// nor refused.
	t.Run("refused on s3v2 with the storage cache", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		require.NoError(t, param.Origin_StorageCacheLocation.Set(t.TempDir()))
		setup(t, fmt.Sprintf(exportsTemplate, "s3v2"), true)
	})

	// The archive code addresses objects by the export's StoragePrefix alone,
	// so a prefix added by the provider URL would make it act on others.
	for _, parameter := range []string{"prefix=some/folder/", "key=some-object"} {
		t.Run("refused on a provider URL with "+parameter, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			require.NoError(t, param.Origin_ObjectProviderURL.Set("s3://some-bucket?region=us-east-1&"+parameter))
			setup(t, fmt.Sprintf(exportsTemplate, "s3v2"), true)
		})
	}

	// An httpsv2 or globusv2 export with an Archive block is origin-buffered:
	// the storage cache is its online tier, which must exist, and must be
	// bounded, and the export's pins must be bounded too.
	const bufferedTemplate = `
Origin:
  StorageType: httpsv2
  HttpServiceUrl: "https://example.com/data"
%s  Exports:
    - StoragePrefix: /archive
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive:
%s`
	const withCache = "  StorageCacheLocation: /tmp/pelican-test-cache\n  StorageCacheSize: 1GB\n"
	for _, tc := range []struct {
		name, cache, archive string
		fail                 bool
	}{
		{"accepted on httpsv2 with the storage cache", withCache, "        MaxPinnedBytes: 100MB\n", false},
		{"refused on httpsv2 without the storage cache", "", "        MaxPinnedBytes: 100MB\n", true},
		{"refused on httpsv2 without a cache size", "  StorageCacheLocation: /tmp/pelican-test-cache\n", "        MaxPinnedBytes: 100MB\n", true},
		{"refused on httpsv2 with a zero cache size", "  StorageCacheLocation: /tmp/pelican-test-cache\n  StorageCacheSize: 0\n", "        MaxPinnedBytes: 100MB\n", true},
		{"refused on httpsv2 with an unparsable cache size", "  StorageCacheLocation: /tmp/pelican-test-cache\n  StorageCacheSize: lots\n", "        MaxPinnedBytes: 100MB\n", true},
		{"refused on httpsv2 without MaxPinnedBytes", withCache, "        DefaultPinLifetime: 1h\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			// With the defaults a running origin has, in which an unset
			// Origin.StorageCacheSize reads as 0.
			config.SetParameterDefaults(viper.GetViper(), false, false)
			exports := setup(t, fmt.Sprintf(bufferedTemplate, tc.cache, tc.archive), tc.fail)
			if !tc.fail {
				require.Len(t, exports, 1)
				require.NotNil(t, exports[0].Archive)
				assert.EqualValues(t, 100<<20, exports[0].Archive.MaxPinnedBytes)
			}
		})
	}

	// A posixv2 or ssh export is origin-buffered in the same way: a network
	// file system, or one reached over SSH, is the archive.
	const otherBufferedTemplate = `
Origin:
  StorageType: %s
%s  Exports:
    - StoragePrefix: /archive
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive:
        MaxPinnedBytes: 100MB
`
	for _, storageType := range []string{"posixv2", "ssh"} {
		for _, tc := range []struct {
			name, cache string
			fail        bool
		}{
			{"accepted on " + storageType + " with the storage cache", withCache, false},
			{"refused on " + storageType + " without the storage cache", "", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ResetTestState()
				defer ResetTestState()
				config.SetParameterDefaults(viper.GetViper(), false, false)
				exports := setup(t, fmt.Sprintf(otherBufferedTemplate, storageType, tc.cache), tc.fail)
				if !tc.fail {
					require.Len(t, exports, 1)
					require.NotNil(t, exports[0].Archive)
					assert.True(t, ArchiveIsOriginBuffered(server_structs.OriginStorageType(storageType), exports[0].Archive))
				}
			})
		}
	}

	// The director's test objects must not go to an archive: an export that
	// holds the path it writes them under takes no Archive block while the
	// director tests the origin.
	const rootArchiveTemplate = `
Origin:
  StorageType: posixv2
%s%s  Exports:
    - StoragePrefix: /archive
      FederationPrefix: %s
      Capabilities: ["PublicReads", "Writes"]
      Archive:
        MaxPinnedBytes: 100MB
`
	for _, tc := range []struct {
		name, directorTest, prefix string
		fail                       bool
	}{
		{"refused at / while the director tests the origin", "", "/", true},
		{"accepted at / when the director does not test the origin", "  DirectorTest: false\n", "/", false},
		{"accepted beside the director's test objects", "", "/archive", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			config.SetParameterDefaults(viper.GetViper(), false, false)
			exports := setup(t, fmt.Sprintf(rootArchiveTemplate, withCache, tc.directorTest, tc.prefix), tc.fail)
			if !tc.fail {
				require.Len(t, exports, 1)
				require.NotNil(t, exports[0].Archive)
			}
		})
	}

	// An httpsv2 export with an Archive.TapeREST block stages through its
	// upstream's own Tape REST API, with the origin's own credential, and
	// needs no storage cache.
	const tapeTemplate = `
Origin:
  StorageType: %s
  HttpServiceUrl: "https://door.example.org:2880/data"
  S3ServiceUrl: "https://example.com"
%s  Exports:
    - StoragePrefix: /archive
      S3Bucket: "archive-bucket"
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive:
        TapeREST:
%s`
	const tokenFile = "  HttpAuthTokenFile: SHOULD-OVERRIDE-TEMPFILE\n"
	for _, tc := range []struct {
		name, storage, auth, tape string
		fail                      bool
	}{
		{"TapeREST accepted on httpsv2", "httpsv2", tokenFile, "          PathPrefix: /pnfs/example.org/data/archive\n", false},
		{"TapeREST accepted with only defaults", "httpsv2", "  HttpAuthOAuth2ClientID: pelican-origin\n", "          {}\n", false},
		{"TapeREST refused without a credential", "httpsv2", "", "          {}\n", true},
		{"TapeREST refused with passthrough tokens", "httpsv2", tokenFile + "  HttpAuthTokenPassthrough: true\n", "          {}\n", true},
		{"TapeREST refused with a bad discovery URL", "httpsv2", tokenFile, "          DiscoveryUrl: ftp://door.example.org/\n", true},
		{"TapeREST refused on s3v2", "s3v2", tokenFile, "          {}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			exports := setup(t, fmt.Sprintf(tapeTemplate, tc.storage, tc.auth, tc.tape), tc.fail)
			if tc.fail {
				return
			}
			require.Len(t, exports, 1)
			e := &exports[0]
			require.NotNil(t, e.Archive)
			require.NotNil(t, e.Archive.TapeREST)
			assert.False(t, ArchiveIsOriginBuffered(server_structs.OriginStorageHTTPSv2, e.Archive))
			assert.True(t, ArchiveUsesTapeREST(server_structs.OriginStorageHTTPSv2, e.Archive))
			discovery, err := TapeRESTDiscoveryURL(e.Archive.TapeREST)
			require.NoError(t, err)
			assert.Equal(t, "https://door.example.org:2880/.well-known/wlcg-tape-rest-api", discovery)
			if e.Archive.TapeREST.PathPrefix != "" {
				assert.Equal(t, "/pnfs/example.org/data/archive", TapeRESTPathPrefix(e))
			} else {
				assert.Equal(t, "/data/archive", TapeRESTPathPrefix(e), "objects' paths in their URLs")
			}
		})
	}
	// A separate staging credential lets reads use one without
	// storage.stage, or none at all.
	stagingToken := filepath.Join(t.TempDir(), "staging.token")
	require.NoError(t, os.WriteFile(stagingToken, []byte("token\n"), 0600))
	for _, tc := range []struct {
		name, auth, tape string
		fail             bool
	}{
		{"staging token file with a read token", tokenFile, "          TokenFile: " + stagingToken + "\n", false},
		{"staging token file with anonymous reads", "", "          TokenFile: " + stagingToken + "\n", false},
		{"staging OAuth2 client", "", "          OAuth2ClientID: stager\n          OAuth2ClientSecretFile: " + stagingToken + "\n          OAuth2Issuer: https://issuer.example.org\n", false},
		{"staging token file that does not exist", tokenFile, "          TokenFile: " + stagingToken + ".missing\n", true},
		{"staging OAuth2 client without a secret", "", "          OAuth2ClientID: stager\n          OAuth2Issuer: https://issuer.example.org\n", true},
		{"staging OAuth2 client without an issuer", "", "          OAuth2ClientID: stager\n          OAuth2ClientSecretFile: " + stagingToken + "\n", true},
		{"both a staging token file and OAuth2 client", "", "          TokenFile: " + stagingToken + "\n          OAuth2ClientID: stager\n          OAuth2ClientSecretFile: " + stagingToken + "\n          OAuth2Issuer: https://issuer.example.org\n", true},
		{"staging credential with passthrough reads", "  HttpAuthTokenPassthrough: true\n", "          TokenFile: " + stagingToken + "\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			exports := setup(t, fmt.Sprintf(tapeTemplate, "httpsv2", tc.auth, tc.tape), tc.fail)
			if tc.fail {
				return
			}
			require.Len(t, exports, 1)
			assert.True(t, exports[0].Archive.TapeREST.HasStagingCredential())
		})
	}
	assert.False(t, (&OriginExportArchiveTapeREST{}).HasStagingCredential())

	t.Run("an httpsv2 Archive block without TapeREST is origin-buffered", func(t *testing.T) {
		a := &OriginExportArchive{}
		assert.True(t, ArchiveIsOriginBuffered(server_structs.OriginStorageHTTPSv2, a))
		assert.False(t, ArchiveUsesTapeREST(server_structs.OriginStorageHTTPSv2, a))
		assert.False(t, ArchiveIsOriginBuffered(server_structs.OriginStorageHTTPSv2, nil))
		discovery, err := TapeRESTDiscoveryURL(&OriginExportArchiveTapeREST{DiscoveryUrl: "https://frontend.example.org:3880/.well-known/wlcg-tape-rest-api"})
		require.NoError(t, err)
		assert.Equal(t, "https://frontend.example.org:3880/.well-known/wlcg-tape-rest-api", discovery)
	})

	// A storage plugin may front an archive; whether it does is checked
	// against its own declaration when the origin starts, so configuration
	// accepts the block, and needs no storage cache.
	t.Run("accepted on plugin", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		socket := filepath.Join(t.TempDir(), "plugin.sock")
		exports := setup(t, fmt.Sprintf(`
Origin:
  StorageType: plugin
  StoragePluginSocket: %q
  Exports:
    - StoragePrefix: /archive
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive: {}
`, socket), false)
		require.Len(t, exports, 1)
		assert.NotNil(t, exports[0].Archive)
	})

	// A plugin's own Tape REST API needs no credential or discovery
	// settings, so an Archive.TapeREST block on a plugin export, with or
	// without a staging credential, is refused, and the error says why.
	for name, tape := range map[string]string{
		"TapeREST refused on plugin":                           "          {}\n",
		"TapeREST staging credential refused on plugin":        "          TokenFile: SHOULD-OVERRIDE-TEMPFILE\n",
		"TapeREST OAuth2 staging credential refused on plugin": "          OAuth2ClientID: stager\n",
	} {
		t.Run(name, func(t *testing.T) {
			ResetTestState()
			defer ResetTestState()
			socket := filepath.Join(t.TempDir(), "plugin.sock")
			setup(t, fmt.Sprintf(`
Origin:
  StorageType: plugin
  StoragePluginSocket: %q
  Exports:
    - StoragePrefix: /archive
      FederationPrefix: /archive
      Capabilities: ["PublicReads"]
      Archive:
        TapeREST:
%s`, socket, tape), true)
			_, err := GetOriginExports()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "storage plugin that fronts an archive serves its own Tape REST API")
		})
	}

	// The refusal above must be for the Archive block and nothing else.
	t.Run("same xrootd s3 config is valid without it", func(t *testing.T) {
		ResetTestState()
		defer ResetTestState()
		config := strings.Replace(fmt.Sprintf(exportsTemplate, "s3"), "      Archive: {}\n", "", 1)
		require.NotContains(t, config, "Archive")
		exports := setup(t, config, false)
		require.Len(t, exports, 2)
	})
}

func TestTrustsEmbeddedIssuer(t *testing.T) {
	ResetTestState()
	t.Cleanup(ResetTestState)
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://origin.example.com"))
	require.NoError(t, param.Origin_EnableIssuer.Set(true))
	require.NoError(t, param.Origin_IssuerMode.Set("embedded"))

	exports := []OriginExport{
		{FederationPrefix: "/private", Capabilities: server_structs.Capabilities{Reads: true}},
		{FederationPrefix: "/public-writable", Capabilities: server_structs.Capabilities{Reads: true, PublicReads: true, Writes: true}},
		{FederationPrefix: "/public", Capabilities: server_structs.Capabilities{Reads: true, PublicReads: true}},
		{FederationPrefix: "/other", Capabilities: server_structs.Capabilities{Reads: true}, IssuerUrls: []string{"https://issuer.example.com"}},
	}
	require.NoError(t, handleIssuersIfNeeded(exports))

	trusted := func() (prefixes []string) {
		for _, export := range exports {
			if export.TrustsEmbeddedIssuer() {
				prefixes = append(prefixes, export.FederationPrefix)
			}
		}
		return
	}
	assert.Equal(t, []string{"/private", "/public-writable"}, trusted())

	require.NoError(t, param.Origin_EnableIssuer.Set(false))
	assert.Empty(t, trusted())
}
