/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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

package origin_serve

import (
	"context"
	"fmt"
	"io"
	"os"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/ssh_posixv2"
)

// The file systems of the storage types that SupportsStorageCache names
// without a range reader of their own in this package.
var (
	_ versionRangeReader = posixVersionReads{}
	_ versionRangeReader = (*ssh_posixv2.SSHFileSystem)(nil)
)

// posixVersionReads is the file system of a posixv2 export as the storage
// cache reads it: the export's own file system, which the cache layer reads
// and writes through unchanged, and which can also read part of one version
// of a file (see versionRangeReader).  Only the layer sees it; the export's
// backend keeps its file system as it is.
//
// A version is named by the entity tag the file system reports for an open
// file, which for a posixv2 export changes with the file's device, inode,
// size or modification time (see computeETag), or is whatever POSC's entity
// tag policy gives it.
type posixVersionReads struct {
	webdav.FileSystem
}

// ShowsEntityTag implements versionRangeReader: the files a posixv2 export
// opens carry their entity tag as a webdav.ETager (see withBackendETag).
func (p posixVersionReads) ShowsEntityTag() bool { return true }

// ReadVersionRange implements versionRangeReader.  It opens the file and
// reads the range only if the open file is version etag.  A file replaced by
// a rename while it is read stays the version that was opened, as the open
// file is still the old one; a file rewritten in place while it is read is
// caught by asking again once the range is read, which fails the read with
// ErrSourceVersionChanged, so that the cache drops what it copied.
func (p posixVersionReads) ReadVersionRange(ctx context.Context, name string, w io.Writer, start, end int64, etag string) error {
	f, err := p.OpenFile(ctx, name, os.O_RDONLY, 0)
	if os.IsNotExist(err) {
		return fmt.Errorf("posix range read of %s: %w", name, local_cache.ErrSourceVersionChanged)
	} else if err != nil {
		return err
	}
	defer f.Close()
	if err := p.isVersion(f, name, etag); err != nil {
		return err
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.CopyN(w, f, end-start+1); err != nil {
		return err
	}
	return p.isVersion(f, name, etag)
}

// isVersion reports, as an error wrapping ErrSourceVersionChanged, an open
// file that is not version etag.
func (p posixVersionReads) isVersion(f webdav.File, name, etag string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if got, ok := sourceETag(info); !ok || got != etag {
		return fmt.Errorf("posix range read of %s: %w", name, local_cache.ErrSourceVersionChanged)
	}
	return nil
}
