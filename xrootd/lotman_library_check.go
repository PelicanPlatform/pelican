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

package xrootd

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/mod/semver"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/version"
)

// pelicanModulePath returns the main module recorded in this build of Pelican,
// which every Go build from the same source -- the libLotMan shared library
// built from lotman/cshared included -- records too.
func pelicanModulePath() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Path != "" {
		return info.Main.Path
	}
	return "github.com/pelicanplatform/pelican"
}

// libraryReleaseFlag matches the linker flag the packaging stamps the Pelican
// release into libLotMan with (see lotman/cshared/release.go).
var libraryReleaseFlag = regexp.MustCompile(`main\.pelicanRelease=([^\s'"]*)`)

// lotmanLibraryRelease returns the Pelican release a libLotMan build was
// stamped with, as the packaging spells it ("26.2.0", "26.2.0~rc.1",
// "26.2.0^5.gabc12"), or "" for a development build. The placeholder release
// "0" of a package built outside Pelican's release workflow counts as none.
func lotmanLibraryRelease(info *buildinfo.BuildInfo) string {
	for _, s := range info.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		if m := libraryReleaseFlag.FindStringSubmatch(s.Value); m != nil && m[1] != "0" {
			return m[1]
		}
	}
	return ""
}

// featureRelease returns the "vMAJOR.MINOR" of a Pelican version or of a
// packaged release, or "" if it names none.
func featureRelease(v string) string {
	// The packaging spells pre-releases and builds after a tag with '~' and
	// '^'; everything after either is beside the point here.
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "~^-+"); i >= 0 {
		v = v[:i]
	}
	return semver.MajorMinor("v" + v)
}

// lotmanLibraryName is the file the XRootD purge plugin (libXrdPurgeLotMan)
// asks the dynamic loader for.
const lotmanLibraryName = "libLotMan.so"

type lotmanLibraryKind int

const (
	// lotmanLibraryUnknown: the file could not be identified either way.
	lotmanLibraryUnknown lotmanLibraryKind = iota
	// lotmanLibraryPelican: a Go build of Pelican (the pelican-lotman package).
	lotmanLibraryPelican
	// lotmanLibraryForeign: a native library that is not a Go build of
	// Pelican -- in practice the C++ `lotman` package.
	lotmanLibraryForeign
)

// classifyLotmanLibrary reports whether the library at path is Pelican's
// libLotMan. Every Go binary, shared libraries included, records its main
// module; the C++ implementation, being no Go binary at all, records none.
func classifyLotmanLibrary(path string) (lotmanLibraryKind, error) {
	kind, _, err := inspectLotmanLibrary(path)
	return kind, err
}

// inspectLotmanLibrary is classifyLotmanLibrary that also returns the Pelican
// release a Pelican library was stamped with ("" if none).
func inspectLotmanLibrary(path string) (lotmanLibraryKind, string, error) {
	info, biErr := buildinfo.ReadFile(path)
	if biErr == nil {
		if info.Main.Path == pelicanModulePath() {
			return lotmanLibraryPelican, lotmanLibraryRelease(info), nil
		}
		return lotmanLibraryForeign, "", nil
	}
	// Not a Go binary, or not readable. Tell those apart: only an object file
	// the platform's loader could load is positively a foreign library.
	if f, err := elf.Open(path); err == nil {
		_ = f.Close()
		return lotmanLibraryForeign, "", nil
	}
	if f, err := macho.Open(path); err == nil {
		_ = f.Close()
		return lotmanLibraryForeign, "", nil
	}
	if f, err := macho.OpenFat(path); err == nil {
		_ = f.Close()
		return lotmanLibraryForeign, "", nil
	}
	return lotmanLibraryUnknown, "", biErr
}

// checkLotmanLibraryRelease refuses a Pelican libLotMan from a different
// feature release (major.minor) than this pelican-server: the server and the
// purge plugin share one lot database, and its layout and the rules for it
// change between feature releases. A different patch release is only warned
// about. Nothing is checked when either side is a development build, which
// carries no release.
func checkLotmanLibraryRelease(path, libRelease, serverVersion string) error {
	want := featureRelease(serverVersion)
	if want == "" {
		log.Debugf("This pelican-server (version %q) is not a release; not checking the release of %s", serverVersion, path)
		return nil
	}
	if libRelease == "" {
		log.Debugf("%s is a development build of Pelican's libLotMan, which carries no release; not checking it", path)
		return nil
	}
	have := featureRelease(libRelease)
	if have != want {
		return errors.Errorf("%s is set, but %s, the libLotMan the XRootD purge plugin (libXrdPurgeLotMan.so) will load, "+
			"is from Pelican %s, and this pelican-server is %s. The library must come from the same feature release (%s.x). "+
			"Install the pelican-lotman package from this Pelican release "+
			"(https://github.com/PelicanPlatform/pelican/releases), or set %s to false",
			param.Cache_EnableLotman.GetName(), path, libRelease, serverVersion,
			strings.TrimPrefix(want, "v"), param.Cache_EnableLotman.GetName())
	}
	if strings.TrimPrefix(libRelease, "v") != strings.TrimPrefix(serverVersion, "v") {
		log.Warningf("%s is from Pelican %s, and this pelican-server is %s; install the pelican-lotman package from this release",
			path, libRelease, serverVersion)
	}
	return nil
}

// lotmanLoaderSearchPaths lists the directories in the order the Linux dynamic
// loader searches them for the purge plugin's libLotMan.so dependency: the
// XRootD daemon inherits Pelican's LD_LIBRARY_PATH, then come the directories
// configured in /etc/ld.so.conf (which ldconfig caches ahead of the trusted
// directories), then the trusted directories themselves.
func lotmanLoaderSearchPaths() []string {
	var dirs []string
	for _, dir := range strings.Split(os.Getenv("LD_LIBRARY_PATH"), string(os.PathListSeparator)) {
		if dir != "" {
			dirs = append(dirs, dir)
		}
	}
	dirs = append(dirs, parseLdSoConf()...)
	dirs = append(dirs, "/lib64", "/usr/lib64", "/lib", "/usr/lib")
	return deduplicatePaths(dirs)
}

// findLotmanLibrary returns the first libLotMan.so in dirs, or "" if none.
func findLotmanLibrary(dirs []string) string {
	for _, dir := range dirs {
		candidate := filepath.Join(dir, lotmanLibraryName)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

// checkLotmanLibraryIn checks the libLotMan.so the purge plugin would load
// from dirs. It fails only on a positive identification of a library that is
// not Pelican's; anything it cannot settle is logged and allowed, so that a
// check that guessed wrong never takes the cache down.
func checkLotmanLibraryIn(dirs []string) error {
	path := findLotmanLibrary(dirs)
	if path == "" {
		log.Warningf("%s is set, but no %s was found in the library search path (%s); "+
			"the XRootD purge plugin will fail to load unless the loader finds it elsewhere. "+
			"Install the pelican-lotman package from this Pelican release.",
			param.Cache_EnableLotman.GetName(), lotmanLibraryName, strings.Join(dirs, ", "))
		return nil
	}
	kind, release, err := inspectLotmanLibrary(path)
	switch kind {
	case lotmanLibraryPelican:
		log.Debugf("The XRootD purge plugin will load Pelican's libLotMan from %s", path)
		return checkLotmanLibraryRelease(path, release, version.GetVersion())
	case lotmanLibraryForeign:
		return errors.Errorf("%s is set, but %s, the library the XRootD purge plugin (libXrdPurgeLotMan.so) will load, "+
			"is not Pelican's libLotMan; it is most likely the older C++ lotman package. "+
			"With it, the cache would evict by lots that Pelican no longer reads or updates. "+
			"Install the pelican-lotman package from this Pelican release "+
			"(https://github.com/PelicanPlatform/pelican/releases), which replaces lotman, "+
			"or set %s to false",
			param.Cache_EnableLotman.GetName(), path, param.Cache_EnableLotman.GetName())
	default:
		log.Warningf("%s is set, but %s could not be checked to be Pelican's libLotMan: %v",
			param.Cache_EnableLotman.GetName(), path, err)
		return nil
	}
}

// LotmanLibraryForPurgePlugin returns the libLotMan.so the XRootD purge
// plugin would load ("" if the loader would find none), and the error an
// XRootD cache with LotMan enabled refuses to start with because of it.
func LotmanLibraryForPurgePlugin() (string, error) {
	dirs := lotmanLoaderSearchPaths()
	return findLotmanLibrary(dirs), checkLotmanLibraryIn(dirs)
}

// validateLotmanLibrary refuses to start an XRootD cache with LotMan enabled
// when the purge plugin would load a libLotMan that is not Pelican's. The C++
// implementation keeps its lots in a different database, so pairing it with
// this Pelican would leave the plugin evicting by lots nobody can see or
// change any more, with no error anywhere. Failing at startup is the one way
// an unattended pelican-server upgrade that left it in place gets noticed.
//
// Only Linux is checked: that is the only platform the library is packaged
// for, and the only one whose loader search order is mirrored here.
func validateLotmanLibrary() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	return checkLotmanLibraryIn(lotmanLoaderSearchPaths())
}
