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

// File posc_staging.go answers one question for both POSC implementations
// (the xrootd-s3-http plugin behind POSIX origins and origin_serve's Go port
// behind POSIXv2 origins): through which export paths can a client reach the
// host directory that holds in-progress uploads?
//
// Both implementations hide the staging directory by matching the path a
// client asked for against a configured prefix.  That is only sound if the
// configured prefixes cover every client-visible path that resolves to the
// staging directory on disk.  When the staging directory sits inside an
// export's StoragePrefix -- which is the only option when the export is the
// root of the filesystem and rename(2) cannot cross filesystems -- the
// export itself is such a path.  Computing these aliases in one place keeps
// the hiding configuration and the startup validation in agreement.

package server_utils

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
)

const (
	// XrootdDefaultPoscPrefix is the xrootd namespace path POSC hides when
	// Origin.UploadTempLocation is outside every export.  Pelican symlinks it
	// (under oss.localroot) to the upload temp directory.
	XrootdDefaultPoscPrefix = "/in-progress"

	// defaultPosixv2PoscPrefix is the default for Origin.Posc.Prefix.
	defaultPosixv2PoscPrefix = ".pelican-posc"
)

// StagingAlias is one place a POSC staging directory shows up in an export.
type StagingAlias struct {
	// FederationPrefix of the export through which the staging directory
	// is reachable.
	FederationPrefix string
	// ExportPath is the staging directory's path inside that export's
	// namespace: "/"-rooted and relative to the export's StoragePrefix.
	ExportPath string
}

// FederationPath is the staging directory's path in the federation namespace.
func (a StagingAlias) FederationPath() string {
	return path.Join(a.FederationPrefix, a.ExportPath)
}

// resolveHostPath makes p absolute and resolves symlinks in the longest
// prefix of it that exists, appending the not-yet-existing remainder
// lexically.  The staging directory often does not exist yet when this runs,
// and a StoragePrefix that is a symlink to the filesystem holding the staging
// directory must still be recognized as containing it.
func resolveHostPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	existing := abs
	var rest []string
	for {
		resolved, err := filepath.EvalSymlinks(existing)
		if err == nil {
			return filepath.Join(append([]string{resolved}, rest...)...), nil
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			// Nothing resolved, not even the root; compare lexically.
			return abs, nil
		}
		rest = append([]string{filepath.Base(existing)}, rest...)
		existing = parent
	}
}

// hostPathWithin reports whether child is parent or lies beneath it, and if
// so returns child's "/"-rooted path relative to parent.
func hostPathWithin(parent, child string) (string, bool) {
	rel, err := filepath.Rel(parent, child)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return path.Clean("/" + filepath.ToSlash(rel)), true
}

// FindStagingAliases returns every export path through which the host
// directory stagingDir is reachable, in export order.
//
// It is an error for stagingDir to be an export's StoragePrefix or to contain
// one: hiding the staging directory would then hide that whole export, and
// staged files would land among the export's objects.
//
// Only symlinks in StoragePrefix and stagingDir themselves are resolved; a
// symlink planted inside an export that points at the staging directory is
// not discovered.
func FindStagingAliases(stagingDir string, exports []OriginExport) ([]StagingAlias, error) {
	staging, err := resolveHostPath(stagingDir)
	if err != nil {
		return nil, errors.Wrapf(err, "unable to resolve POSC staging directory '%s'", stagingDir)
	}
	var aliases []StagingAlias
	for _, e := range exports {
		storage, err := resolveHostPath(e.StoragePrefix)
		if err != nil {
			return nil, errors.Wrapf(err, "unable to resolve StoragePrefix '%s' (export for federation prefix '%s')",
				e.StoragePrefix, e.FederationPrefix)
		}
		if _, contains := hostPathWithin(staging, storage); contains {
			return nil, errors.Errorf("the in-progress upload directory '%s' is, or contains, StoragePrefix '%s' "+
				"(export for federation prefix '%s'); it must be a separate directory, either outside the export "+
				"or inside it", stagingDir, e.StoragePrefix, e.FederationPrefix)
		}
		if rel, within := hostPathWithin(storage, staging); within {
			aliases = append(aliases, StagingAlias{FederationPrefix: e.FederationPrefix, ExportPath: rel})
		}
	}
	return aliases, nil
}

// XrootdPoscPrefix returns the xrootd namespace path to configure as
// posc.prefix for a POSIX origin whose uploads stage in uploadTempLocation.
//
// The xrootd POSC plugin hides exactly one namespace prefix.  If the temp
// directory is outside every export, that prefix is XrootdDefaultPoscPrefix
// (Pelican symlinks it to the temp directory).  If the temp directory is
// inside exactly one export, that export's path to it is the only way to
// reach it, so it becomes the prefix and no symlink is needed.  A temp
// directory inside more than one export would leave all but one path
// visible, so it is rejected.
func XrootdPoscPrefix(uploadTempLocation string, exports []OriginExport) (string, error) {
	aliases, err := FindStagingAliases(uploadTempLocation, exports)
	if err != nil {
		return "", err
	}
	switch len(aliases) {
	case 0:
		return XrootdDefaultPoscPrefix, nil
	case 1:
		return aliases[0].FederationPath(), nil
	}
	paths := make([]string, 0, len(aliases))
	for _, a := range aliases {
		paths = append(paths, a.FederationPath())
	}
	return "", errors.Errorf("the in-progress upload directory '%s' is reachable through more than one export (as %s), "+
		"but atomic uploads can hide it from only one; place it inside at most one export's StoragePrefix",
		uploadTempLocation, strings.Join(paths, ", "))
}

// CleanPosixv2PoscPrefix normalizes Origin.Posc.Prefix into the "/"-rooted
// path, inside each export's namespace, where a POSIXv2 export stages uploads.
func CleanPosixv2PoscPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		prefix = defaultPosixv2PoscPrefix
	}
	return path.Clean("/" + prefix)
}

// Posixv2StagingHidden returns, for each POSIXv2 export (keyed by federation
// prefix), the export paths that must be hidden from clients: the export's own
// staging directory plus any other export's staging directory that is
// reachable through it, as happens when one export's StoragePrefix lies inside
// another's.
func Posixv2StagingHidden(poscPrefix string, exports []OriginExport) (map[string][]string, error) {
	rel := CleanPosixv2PoscPrefix(poscPrefix)
	hidden := make(map[string][]string, len(exports))
	seen := make(map[string]map[string]bool, len(exports))
	for _, e := range exports {
		stagingDir := filepath.Join(e.StoragePrefix, filepath.FromSlash(rel))
		aliases, err := FindStagingAliases(stagingDir, exports)
		if err != nil {
			return nil, errors.Wrapf(err, "invalid %s for export '%s'", param.Origin_Posc_Prefix.GetName(), e.FederationPrefix)
		}
		for _, a := range aliases {
			if seen[a.FederationPrefix] == nil {
				seen[a.FederationPrefix] = make(map[string]bool)
			}
			if !seen[a.FederationPrefix][a.ExportPath] {
				seen[a.FederationPrefix][a.ExportPath] = true
				hidden[a.FederationPrefix] = append(hidden[a.FederationPrefix], a.ExportPath)
			}
		}
	}
	return hidden, nil
}

// validateStagingAliases checks, against the full export list, that the
// configured POSC staging directories can be hidden.  It runs as part of
// export validation so a bad layout fails startup with the offending paths.
func validateStagingAliases(storageType server_structs.OriginStorageType, exports []OriginExport) error {
	switch storageType {
	case server_structs.OriginStoragePosix:
		if !param.Origin_EnableAtomicUploads.GetBool() {
			return nil
		}
		_, err := XrootdPoscPrefix(param.Origin_UploadTempLocation.GetString(), exports)
		return err
	case server_structs.OriginStoragePosixv2:
		if !param.Origin_Posc_Enabled.GetBool() {
			return nil
		}
		_, err := Posixv2StagingHidden(param.Origin_Posc_Prefix.GetString(), exports)
		return err
	}
	return nil
}
