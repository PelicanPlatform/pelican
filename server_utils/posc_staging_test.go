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

package server_utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
)

func TestFindStagingAliases(t *testing.T) {
	root := t.TempDir()
	fsRoot := filepath.Join(root, "chtc")
	require.NoError(t, os.MkdirAll(filepath.Join(fsRoot, "itb"), 0755))

	whole := OriginExport{FederationPrefix: "/chtc/itb/cephfs", StoragePrefix: fsRoot + "/"}
	sub := OriginExport{FederationPrefix: "/sub", StoragePrefix: filepath.Join(fsRoot, "itb")}

	t.Run("outside-every-export", func(t *testing.T) {
		aliases, err := FindStagingAliases(filepath.Join(root, "elsewhere"), []OriginExport{whole})
		require.NoError(t, err)
		assert.Empty(t, aliases)
	})

	t.Run("inside-one-export", func(t *testing.T) {
		// The reported configuration: the export is the whole filesystem,
		// so the only same-filesystem temp location is inside it.
		aliases, err := FindStagingAliases(filepath.Join(fsRoot, "staging", "temp-location"), []OriginExport{whole})
		require.NoError(t, err)
		require.Len(t, aliases, 1)
		assert.Equal(t, "/staging/temp-location", aliases[0].ExportPath)
		assert.Equal(t, "/chtc/itb/cephfs/staging/temp-location", aliases[0].FederationPath())
	})

	t.Run("inside-nested-exports", func(t *testing.T) {
		aliases, err := FindStagingAliases(filepath.Join(fsRoot, "itb", "tmp"), []OriginExport{whole, sub})
		require.NoError(t, err)
		assert.Equal(t, []StagingAlias{
			{FederationPrefix: "/chtc/itb/cephfs", ExportPath: "/itb/tmp"},
			{FederationPrefix: "/sub", ExportPath: "/tmp"},
		}, aliases)
	})

	t.Run("equal-to-storage-prefix", func(t *testing.T) {
		_, err := FindStagingAliases(fsRoot, []OriginExport{whole})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "/chtc/itb/cephfs")
	})

	t.Run("contains-storage-prefix", func(t *testing.T) {
		_, err := FindStagingAliases(fsRoot, []OriginExport{sub})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "/sub")
	})

	t.Run("sibling-with-common-name-prefix", func(t *testing.T) {
		aliases, err := FindStagingAliases(fsRoot+"-staging", []OriginExport{whole})
		require.NoError(t, err)
		assert.Empty(t, aliases)
	})

	t.Run("symlinked-storage-prefix", func(t *testing.T) {
		// A StoragePrefix that is a symlink into the filesystem holding
		// the temp directory still exposes it.
		link := filepath.Join(root, "link")
		require.NoError(t, os.Symlink(fsRoot, link))
		viaLink := OriginExport{FederationPrefix: "/linked", StoragePrefix: link}
		aliases, err := FindStagingAliases(filepath.Join(fsRoot, "staging", "not-yet-created"), []OriginExport{viaLink})
		require.NoError(t, err)
		require.Len(t, aliases, 1)
		assert.Equal(t, "/linked/staging/not-yet-created", aliases[0].FederationPath())
	})
}

func TestXrootdPoscPrefix(t *testing.T) {
	root := t.TempDir()
	fsRoot := filepath.Join(root, "chtc")
	require.NoError(t, os.MkdirAll(fsRoot, 0755))
	whole := OriginExport{FederationPrefix: "/chtc/itb/cephfs", StoragePrefix: fsRoot}

	prefix, err := XrootdPoscPrefix(filepath.Join(root, "run", "in-progress"), []OriginExport{whole})
	require.NoError(t, err)
	assert.Equal(t, XrootdDefaultPoscPrefix, prefix)

	prefix, err = XrootdPoscPrefix(filepath.Join(fsRoot, "staging", "temp-location"), []OriginExport{whole})
	require.NoError(t, err)
	assert.Equal(t, "/chtc/itb/cephfs/staging/temp-location", prefix)

	// Two exports of the same directory: POSC can hide only one path.
	again := OriginExport{FederationPrefix: "/again", StoragePrefix: fsRoot}
	_, err = XrootdPoscPrefix(filepath.Join(fsRoot, "staging"), []OriginExport{whole, again})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/chtc/itb/cephfs/staging")
	assert.Contains(t, err.Error(), "/again/staging")
}

func TestPosixv2StagingHidden(t *testing.T) {
	root := t.TempDir()
	outer := OriginExport{FederationPrefix: "/outer", StoragePrefix: root}
	inner := OriginExport{FederationPrefix: "/inner", StoragePrefix: filepath.Join(root, "nested")}
	apart := OriginExport{FederationPrefix: "/apart", StoragePrefix: t.TempDir()}

	hidden, err := Posixv2StagingHidden("", []OriginExport{outer, inner, apart})
	require.NoError(t, err)
	// The inner export's staging directory shows up inside the outer one.
	assert.ElementsMatch(t, []string{"/.pelican-posc", "/nested/.pelican-posc"}, hidden["/outer"])
	assert.Equal(t, []string{"/.pelican-posc"}, hidden["/inner"])
	assert.Equal(t, []string{"/.pelican-posc"}, hidden["/apart"])

	// A prefix that resolves to the export root would hide the whole export.
	_, err = Posixv2StagingHidden("/", []OriginExport{outer})
	require.Error(t, err)
	assert.Contains(t, err.Error(), param.Origin_Posc_Prefix.GetName())

	// One export's staging directory may not contain another export.
	_, err = Posixv2StagingHidden("nested/..", []OriginExport{outer, inner})
	require.Error(t, err)
	_, err = Posixv2StagingHidden("stage", []OriginExport{outer, {FederationPrefix: "/staged", StoragePrefix: filepath.Join(root, "stage", "x")}})
	require.Error(t, err)
}

// TestOriginExportsAcceptTempInsideExport drives export validation the way
// startup does: an export that is the root of its filesystem, with the upload
// temp directory inside it, must be accepted.
func TestOriginExportsAcceptTempInsideExport(t *testing.T) {
	ResetTestState()
	t.Cleanup(ResetTestState)

	storage := t.TempDir()
	require.NoError(t, param.Origin_StorageType.Set("posix"))
	require.NoError(t, param.Origin_ExportVolumes.Set([]string{storage + ":/chtc/itb/cephfs"}))
	require.NoError(t, param.Server_IssuerUrl.Set(defaultIssuerUrl))
	require.NoError(t, param.Origin_EnableAtomicUploads.Set(true))
	require.NoError(t, param.Origin_UploadTempLocation.Set(filepath.Join(storage, "staging", "temp-location")))

	exports, err := GetOriginExports()
	require.NoError(t, err)
	require.Len(t, exports, 1)

	// The same temp directory reachable through a second export is refused.
	require.NoError(t, os.MkdirAll(filepath.Join(storage, "staging"), 0755))
	ResetTestState()
	require.NoError(t, param.Origin_StorageType.Set("posix"))
	require.NoError(t, param.Origin_ExportVolumes.Set([]string{storage + ":/first", storage + "/staging:/second"}))
	require.NoError(t, param.Server_IssuerUrl.Set(defaultIssuerUrl))
	require.NoError(t, param.Origin_EnableAtomicUploads.Set(true))
	require.NoError(t, param.Origin_UploadTempLocation.Set(filepath.Join(storage, "staging", "temp-location")))

	_, err = GetOriginExports()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOriginConfig)
	assert.Contains(t, err.Error(), "more than one export")
}
