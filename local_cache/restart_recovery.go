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
	"container/heap"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/utils"
)

// Restart recovery makes room for the database before it is opened.
//
// The database cannot be opened on a full filesystem: the open fails or
// the process is killed, and the cache restarts forever.  When the
// filesystem holding the database is short of free space, recovery
// deletes the oldest cached objects on that same filesystem until there
// is enough, or stops the start with an error when it cannot.

const (
	// recoveryHeadroom is added to the size of the database directory to
	// get the free space its filesystem must have before the database is
	// opened.  It gives a small database room to start too.  The value is
	// a choice: four times the 64 MiB the database buffers in one
	// write-ahead file.
	recoveryHeadroom uint64 = 256 << 20

	// cacheMarkerFileName names the empty file a cache leaves in each of
	// its storage directories.  Recovery deletes objects only from
	// directories that have it, so it never deletes from a directory that
	// no cache has started on, such as one that belongs to an origin.
	cacheMarkerFileName = ".pelican-cache-objects"
)

// The reasons recovery stops the start.
var (
	errRecoveryNoObjectDir = errors.New("there are no cache objects on the database's filesystem to delete")
	errRecoveryNoMarker    = errors.New("the storage directories on the database's filesystem are not marked as a cache's")
	errRecoveryNotEnough   = errors.New("deleting every cache object on the database's filesystem would not free enough space")
	errRecoveryStillFull   = errors.New("cache objects were deleted but the free space is still too low")
)

// spaceProbe is how recovery asks the operating system about disk space.
// Tests replace it.
type spaceProbe struct {
	// free returns the free bytes of the filesystem holding dir.
	free func(dir string) (uint64, error)
	// device returns an id that two paths share exactly when they are on
	// the same filesystem.
	device func(path string) (uint64, error)
	// allocated returns the bytes a file occupies on disk.  That is less
	// than its length for a file that is not fully written.
	allocated func(info fs.FileInfo) uint64
}

// recoveryThreshold returns the free space the database's filesystem must
// have before the database is opened, given the bytes its directory
// occupies.  A database that filled its disk rewrites its files when it
// is opened.  Measured on databases of 300 MiB to 7000 MiB, that took
// extra space of up to 88% of the directory's size.
func recoveryThreshold(dbDirBytes uint64) uint64 {
	return dbDirBytes + recoveryHeadroom
}

// dirAllocatedBytes returns the bytes the files under dir occupy on disk.
// A missing dir occupies nothing.
func dirAllocatedBytes(dir string, probe spaceProbe) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == dir && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += probe.allocated(info)
		return nil
	})
	return total, err
}

// hasCacheMarker reports whether a cache has started on storage directory
// dir before.
func hasCacheMarker(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, cacheMarkerFileName))
	return err == nil
}

// writeCacheMarker leaves the cache marker in storage directory dir.  Call
// it only once the database is known to belong to a cache.
func writeCacheMarker(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, cacheMarkerFileName), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return f.Close()
}

// recoveryObject is the files one object has in one objects directory.
type recoveryObject struct {
	hash    InstanceHash
	files   []string  // the main file and any chunk files
	bytes   uint64    // occupied on disk by all of them
	modTime time.Time // the latest of them
}

// olderThan orders objects by modification time, then by hash so the order
// is the same on every run.
func (o recoveryObject) olderThan(other recoveryObject) bool {
	if !o.modTime.Equal(other.modTime) {
		return o.modTime.Before(other.modTime)
	}
	return o.hash < other.hash
}

// newestFirst is a heap of objects with the newest on top.
type newestFirst []recoveryObject

func (h newestFirst) Len() int           { return len(h) }
func (h newestFirst) Less(i, j int) bool { return h[j].olderThan(h[i]) }
func (h newestFirst) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *newestFirst) Push(x any)        { *h = append(*h, x.(recoveryObject)) }
func (h *newestFirst) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// oldestObjects keeps, out of the objects added to it, the oldest ones
// whose sizes add up to at least need.  It holds no more than those, so a
// scan of a large cache does not have to remember every object.
type oldestObjects struct {
	need       uint64
	kept       newestFirst
	keptBytes  uint64
	totalBytes uint64 // of every object added, kept or not
}

// add offers one object.  An object that occupies nothing is passed over:
// deleting it frees nothing.
func (o *oldestObjects) add(obj recoveryObject) {
	if obj.bytes == 0 {
		return
	}
	o.totalBytes += obj.bytes
	o.keptBytes += obj.bytes
	heap.Push(&o.kept, obj)
	// Drop the newest for as long as the rest still add up to need.
	for o.kept.Len() > 0 && o.keptBytes-o.kept[0].bytes >= o.need {
		o.keptBytes -= heap.Pop(&o.kept).(recoveryObject).bytes
	}
}

// sorted returns the kept objects, oldest first.
func (o *oldestObjects) sorted() []recoveryObject {
	out := append([]recoveryObject(nil), o.kept...)
	sort.Slice(out, func(i, j int) bool { return out[i].olderThan(out[j]) })
	return out
}

// scanObjects offers every object under objectsDir to sel.  A missing
// objectsDir holds no objects.
func scanObjects(objectsDir string, probe spaceProbe, sel *oldestObjects) error {
	// A directory lists an object's main file and its chunk files next to
	// each other, so one object is built up at a time.
	var cur *recoveryObject
	flush := func() {
		if cur != nil {
			sel.add(*cur)
			cur = nil
		}
	}
	err := fs.WalkDir(os.DirFS(objectsDir), ".", func(relPath string, d fs.DirEntry, err error) error {
		if err != nil {
			if relPath == "." && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		// The path below objectsDir is the hash split into directories.
		hash, _, ok := ParseChunkFilename(strings.ReplaceAll(relPath, "/", ""))
		if !ok {
			return nil // not an object file
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if cur == nil || cur.hash != hash {
			flush()
			cur = &recoveryObject{hash: hash}
		}
		cur.files = append(cur.files, filepath.Join(objectsDir, filepath.FromSlash(relPath)))
		cur.bytes += probe.allocated(info)
		if info.ModTime().After(cur.modTime) {
			cur.modTime = info.ModTime()
		}
		return nil
	})
	flush()
	return err
}

// recoveryError describes why recovery stopped the start: where the
// database is, how much space there is and how much is needed, then the
// details.  It lists possible causes rather than naming one, because
// recovery cannot tell them apart.
func recoveryError(reason error, dbDir string, free, threshold uint64, details string) error {
	return fmt.Errorf("%w: the filesystem holding the cache database %s has %s free, and the database needs %s free to start; %s",
		reason, dbDir, utils.HumanBytes(free), utils.HumanBytes(threshold), details)
}

// recoverFullDisk makes room for the database under baseDir before it is
// opened.  Call it before opening the database, with the cache's storage
// directories.
//
// If the database's filesystem has less free space than the database
// needs, it deletes the oldest objects of the marked storage directories
// on that filesystem until there is enough.  It first checks that
// deleting all of them would be enough, and deletes nothing if not.
//
// It returns the objects whose files it deleted; the caller deletes their
// database records once the database is open.
func recoverFullDisk(baseDir string, storageDirs []string, probe spaceProbe) ([]InstanceHash, error) {
	dbDir := filepath.Join(baseDir, dbSubDir)
	// Before the first start there is no database directory yet.
	fsDir := dbDir
	if _, err := os.Stat(dbDir); err != nil {
		fsDir = baseDir
	}

	dbBytes, err := dirAllocatedBytes(dbDir, probe)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to measure the cache database directory %s", dbDir)
	}
	threshold := recoveryThreshold(dbBytes)
	free, err := probe.free(fsDir)
	if err != nil {
		return nil, err
	}
	if free >= threshold {
		return nil, nil
	}

	// Only objects on the database's own filesystem can make room for it.
	dbDevice, err := probe.device(fsDir)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to identify the filesystem of %s", fsDir)
	}
	var objectDirs, unmarked []string
	for _, dir := range storageDirs {
		objectsDir := filepath.Join(dir, objectsSubDir)
		device, err := probe.device(objectsDir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // nothing stored there yet
		}
		if err != nil {
			return nil, errors.Wrapf(err, "failed to identify the filesystem of %s", objectsDir)
		}
		if device != dbDevice {
			continue
		}
		if !hasCacheMarker(dir) {
			unmarked = append(unmarked, dir)
			continue
		}
		objectDirs = append(objectDirs, objectsDir)
	}
	if len(objectDirs) == 0 && len(unmarked) > 0 {
		return nil, recoveryError(errRecoveryNoMarker, dbDir, free, threshold, fmt.Sprintf(
			"nothing was deleted. These storage directories lack the file %s: %s. "+
				"Possible causes: this is the first start of a cache version that writes the file "+
				"(the cache writes it each time it starts, and older versions did not); "+
				"the directories belong to an origin. Free space by hand, or enlarge the filesystem",
			cacheMarkerFileName, strings.Join(unmarked, ", ")))
	}
	if len(objectDirs) == 0 {
		return nil, recoveryError(errRecoveryNoObjectDir, dbDir, free, threshold,
			"nothing was deleted. Possible causes: the cache's objects are stored on a different filesystem; "+
				"the cache holds no objects yet. Free space by hand, or enlarge the filesystem. "+
				"No other program should use this filesystem")
	}

	var removed []InstanceHash
	// An object can have files in two directories; report it once.
	reported := make(map[InstanceHash]bool)
	var removedBytes uint64
	for {
		sel := &oldestObjects{need: threshold - free}
		for _, objectsDir := range objectDirs {
			if err := scanObjects(objectsDir, probe, sel); err != nil {
				return nil, errors.Wrapf(err, "failed to scan the cache objects in %s", objectsDir)
			}
		}
		if free+sel.totalBytes < threshold {
			if len(removed) == 0 {
				return nil, recoveryError(errRecoveryNotEnough, dbDir, free, threshold, fmt.Sprintf(
					"the cache objects on it occupy %s, and nothing was deleted. Possible causes: "+
						"most cached objects are smaller than %d bytes, which are stored inside the database and are not deleted here; "+
						"other data is on the filesystem; the filesystem is too small. "+
						"Enlarge the filesystem, or empty the cache directory by hand",
					utils.HumanBytes(sel.totalBytes), InlineThreshold))
			}
			return nil, recoveryError(errRecoveryStillFull, dbDir, free, threshold, fmt.Sprintf(
				"%d cache objects occupying %s were deleted and %s of objects remain. "+
					"Possible causes: another program used the space after it was measured; "+
					"another program still holds the deleted files open. "+
					"No other program should use this filesystem",
				len(removed), utils.HumanBytes(removedBytes), utils.HumanBytes(sel.totalBytes)))
		}
		if len(removed) == 0 {
			log.Warnf("The filesystem holding the cache database %s has %s free, and the database needs %s free to start; "+
				"deleting the oldest cached objects to make room",
				dbDir, utils.HumanBytes(free), utils.HumanBytes(threshold))
		}
		for _, obj := range sel.sorted() {
			for _, file := range obj.files {
				if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return nil, errors.Wrapf(err, "failed to delete the cache object file %s", file)
				}
			}
			if !reported[obj.hash] {
				reported[obj.hash] = true
				removed = append(removed, obj.hash)
			}
			removedBytes += obj.bytes
			if free, err = probe.free(fsDir); err != nil {
				return nil, err
			}
			if free >= threshold {
				log.Warnf("Deleted %d cached objects occupying %s to make room for the cache database %s",
					len(removed), utils.HumanBytes(removedBytes), dbDir)
				return removed, nil
			}
		}
		// Deleting them freed less than they occupied.  Measure again.
	}
}
