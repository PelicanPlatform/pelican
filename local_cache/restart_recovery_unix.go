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

package local_cache

import (
	"io/fs"
	"syscall"

	"github.com/pkg/errors"
)

// osSpaceProbe returns the probe that asks the operating system, and true
// because restart recovery is available.
func osSpaceProbe() (spaceProbe, bool) {
	return spaceProbe{free: freeBytes, device: deviceID, allocated: allocatedBytes}, true
}

// freeBytes returns the free bytes of the filesystem holding dir.
func freeBytes(dir string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, errors.Wrapf(err, "unable to determine free space for %s", dir)
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

// deviceID returns the id of the filesystem holding path.  Two paths are
// on the same filesystem exactly when their ids are equal.
func deviceID(path string) (uint64, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return 0, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	return uint64(stat.Dev), nil
}

// allocatedBytes returns the bytes a file occupies on disk.  The file
// system counts them in 512-byte blocks.
func allocatedBytes(info fs.FileInfo) uint64 {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return uint64(info.Size())
	}
	return uint64(stat.Blocks) * 512
}
