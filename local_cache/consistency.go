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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/pelicanplatform/pelican/utils"
)

var (
	// Singleton errors for flow control
	errMaxDeletionsReached = errors.New("max_deletions_reached")
	errTransactionTimeout  = errors.New("transaction_timeout")
	errChannelFull         = errors.New("channel_full")
	errScanDone            = errors.New("scan_done")
	errChecksumSkipped     = errors.New("checksum_skipped")
	// errChecksumAlreadyVerified is returned (in "once" data-scan mode) for an
	// object whose on-disk data has already been verified, so it is skipped
	// without being re-read.
	errChecksumAlreadyVerified = errors.New("checksum_already_verified")

	metadataScanInconsistentObjects = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_metadata_scan_inconsistent_objects_total",
		Help: "Total number of inconsistent objects found during metadata scans",
	})
	metadataScanInconsistentBytes = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_metadata_scan_inconsistent_bytes_total",
		Help: "Total bytes of inconsistent objects found during metadata scans",
	})
	metadataScanLastStartTime = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_cache_metadata_scan_last_start_timestamp_seconds",
		Help: "Unix timestamp when the last metadata scan started",
	})
	dataScanInconsistentObjects = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_data_scan_inconsistent_objects_total",
		Help: "Total number of inconsistent objects found during data integrity scans",
	})
	dataScanInconsistentBytes = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_data_scan_inconsistent_bytes_total",
		Help: "Total bytes of inconsistent objects found during data integrity scans",
	})
	dataScanLastStartTime = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_cache_data_scan_last_start_timestamp_seconds",
		Help: "Unix timestamp when the last data integrity scan started",
	})
	metadataScanDurationSeconds = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_metadata_scan_duration_seconds_total",
		Help: "Total duration of all metadata scans in seconds",
	})
	metadataScanFilesProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_metadata_scan_files_processed_total",
		Help: "Total number of files processed during metadata scans",
	})
	metadataScanDBEntriesProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_metadata_scan_db_entries_processed_total",
		Help: "Total number of database entries processed during metadata scans",
	})
	dataScanDurationSeconds = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_data_scan_duration_seconds_total",
		Help: "Total duration of all data scans in seconds",
	})
	dataScanObjectsProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_data_scan_objects_processed_total",
		Help: "Total number of objects processed during data scans",
	})
	dataScanBytesProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_cache_data_scan_bytes_processed_total",
		Help: "Total bytes processed during data scans",
	})
	// dataScanModeOnce is 1 when the data scan is in "once" mode (verify each
	// object once then skip), which relies on the underlying storage for
	// ongoing at-rest integrity.  Exported so a misconfigured cache is visible.
	dataScanModeOnce = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_cache_data_scan_mode_once",
		Help: "1 when the data-integrity scan is in \"once\" mode (Cache.DataScanMode=once); 0 for full re-verification each cycle",
	})
	// chaosAPIEnabled is 1 when the destructive chaos/fault-injection admin API
	// is registered (Cache.EnableChaosAPI).  It should be 0 in production.
	chaosAPIEnabled = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_cache_chaos_api_enabled",
		Help: "1 when the cache chaos/fault-injection admin API is enabled (Cache.EnableChaosAPI); should be 0 in production",
	})
)

// ConsistencyChecker verifies cache consistency between database and disk.
// For multi-directory configurations, it scans each storage directory
// independently.
type ConsistencyChecker struct {
	db      *CacheDB
	storage *StorageManager

	// beforeMetadataWrite, set only by tests, runs just before the scan
	// records what it found about an object.
	beforeMetadataWrite func(InstanceHash)

	// Rate limiting (using rate.Limiter treating each token as 1ns)
	metadataScanLimiter *rate.Limiter  // Limits metadata scan active time
	dataScanBytesPerSec int64          // Max bytes per second for data scanning
	minAgeForCleanup    time.Duration  // Minimum age before cleanup to avoid races
	checksumTypes       []ChecksumType // Checksum algorithms to calculate/verify
	skipVerifiedData    bool           // When true, the data scan verifies each object once then skips it
	resampleInterval    int            // In skip mode, re-verify ~1/N already-verified objects (0 disables)

	// preserveCorruptObjects suppresses the delete-on-mismatch that is right
	// for a cache and catastrophic for a store holding the only copy.
	preserveCorruptObjects bool
	// skipChecksumBackfill suppresses the metadata write that records
	// checksums for an object that has none.
	skipChecksumBackfill bool
	// suppressCacheMetrics leaves the cache-named collectors alone, for a
	// consumer that is not a cache.  See ConsistencyConfig.
	suppressCacheMetrics bool

	// Statistics
	stats   ConsistencyStats
	statsMu sync.RWMutex

	// Control
	running          atomic.Bool
	stopCh           chan struct{}
	lastMetadataScan atomic.Int64  // Unix timestamp of last metadata scan start
	lastDataScan     atomic.Int64  // Unix timestamp of last data scan start
	metaScanCounter  atomic.Uint64 // monotonic ID for metadata scan instances
	dataScanCounter  atomic.Uint64 // monotonic ID for data scan instances

	// beforeMetadataDeletions, when set, runs after the metadata scan has
	// chosen what to delete and before it deletes anything.  It exists for
	// tests to change the store in that window, as a concurrent relocation
	// would; nothing sets it in production.
	beforeMetadataDeletions func()
}

// ConsistencyConfig holds configuration for the consistency checker
type ConsistencyConfig struct {
	// MetadataScanActiveMs limits metadata scan to this many ms per second (default: 100)
	MetadataScanActiveMs int64
	// DataScanBytesPerSec limits data scan to this many bytes per second (default: 100MB)
	DataScanBytesPerSec int64
	// MinAgeForCleanup is the minimum age before an entry/file can be cleaned up (default: 5 minutes, 0 for tests)
	MinAgeForCleanup time.Duration
	// ChecksumTypes specifies which checksums to calculate and verify.
	// When empty, defaults to []ChecksumType{ChecksumSHA256}.
	ChecksumTypes []ChecksumType
	// SkipVerifiedData, when true, makes the data scan verify each object's
	// on-disk data exactly once (recording the checksum and comparing it
	// against the origin's reported value when available) and then skip that
	// object on subsequent scans.  Intended for storage backends that already
	// guarantee at-rest integrity (e.g. ZFS).  When false (default) every scan
	// re-verifies all objects.
	SkipVerifiedData bool
	// ResampleInterval, when SkipVerifiedData is true, makes the scan still
	// re-verify roughly 1 in N already-verified objects each cycle, so there is
	// a nonzero floor of at-rest corruption detection even in "once" mode.
	// 0 disables re-sampling (pure once).
	ResampleInterval int
	// PreserveCorruptObjects, when true, makes the data scan report at-rest
	// corruption without deleting the object.
	//
	// A cache must delete: the object is a copy, deleting it is how the next
	// request repairs it from the origin.  A primary store (pstore) has no
	// upstream, so deleting is the loss rather than the repair -- the block
	// file and its metadata are the only record that the object ever existed,
	// including its path, size, and checksums.  Set this for any store that is
	// the last copy; leave it false for a cache.
	PreserveCorruptObjects bool
	// SkipChecksumBackfill, when true, makes the data scan leave objects that
	// carry no recorded checksums alone rather than computing and storing them.
	//
	// The backfill is a metadata write, so a scan that sets it is not the
	// read-only pass its callers may believe it to be.  For a cache the write
	// is harmless; for a primary store it can persist a checksum derived from
	// data that is already corrupt, or race a write that has not yet recorded
	// its own checksums.
	SkipChecksumBackfill bool
	// SuppressCacheMetrics stops this checker from updating the
	// pelican_cache_*_scan_* collectors above.
	//
	// Those names describe a cache, and this checker has a second consumer:
	// pstore drives it to scan an *origin*.  Left on, an origin's integrity
	// scan is reported as cache activity -- a process serving no cache at all
	// publishes cache series, and one serving both adds the two together in
	// the same graph with no way to separate them.  A consumer that sets this
	// takes on publishing the equivalent figures under its own names; pstore
	// does, as pelican_pstore_data_scan_*.
	//
	// It does not change what the scan does, only what it reports.
	SuppressCacheMetrics bool
}

// ConsistencyStats holds statistics from consistency checks
type ConsistencyStats struct {
	LastMetadataScan   time.Time
	LastDataScan       time.Time
	MetadataScanErrors int64
	DataScanErrors     int64
	OrphanedFiles      int64
	OrphanedDBEntries  int64
	ChecksumMismatches int64
	BytesVerified      int64
	ObjectsVerified    int64
}

// NewConsistencyChecker creates a new consistency checker.
func NewConsistencyChecker(db *CacheDB, storage *StorageManager, config ConsistencyConfig) *ConsistencyChecker {
	if config.MetadataScanActiveMs <= 0 {
		config.MetadataScanActiveMs = 100 // 100ms active per second
	}
	if config.DataScanBytesPerSec <= 0 {
		config.DataScanBytesPerSec = 100 * 1024 * 1024 // 100 MB/s
	}
	// Use -1 to indicate "not set" and allow 0 to explicitly disable the grace period
	if config.MinAgeForCleanup < 0 {
		config.MinAgeForCleanup = 5 * time.Minute // Default 5 minutes grace period
	}

	checksumTypes := config.ChecksumTypes
	if len(checksumTypes) == 0 {
		checksumTypes = []ChecksumType{ChecksumSHA256}
	}

	// Create rate limiter: treat each token as 1ns, allow burst of 100ms
	activeNsPerSec := config.MetadataScanActiveMs * 1_000_000 // convert ms to ns
	burstNs := 100 * 1_000_000                                // 100ms burst capacity
	limiter := rate.NewLimiter(rate.Limit(activeNsPerSec), burstNs)

	// Initialize metrics.  Skipped entirely for a non-cache consumer: seeding
	// the cache's scan timestamps from a pstore's checker would make a cache
	// that is not running look like one that had just scanned.
	if !config.SuppressCacheMetrics {
		now := float64(time.Now().Unix())
		metadataScanLastStartTime.Set(now)
		dataScanLastStartTime.Set(now)
	}

	cc := &ConsistencyChecker{
		db:                  db,
		storage:             storage,
		metadataScanLimiter: limiter,
		dataScanBytesPerSec: config.DataScanBytesPerSec,
		minAgeForCleanup:    config.MinAgeForCleanup,
		checksumTypes:       checksumTypes,
		skipVerifiedData:    config.SkipVerifiedData,
		resampleInterval:    config.ResampleInterval,
		stopCh:              make(chan struct{}),

		preserveCorruptObjects: config.PreserveCorruptObjects,
		skipChecksumBackfill:   config.SkipChecksumBackfill,
		suppressCacheMetrics:   config.SuppressCacheMetrics,
	}

	// Surface the data-scan mode so a misconfigured cache is visible: emit a
	// loud warning and export a metric when running in "once" mode, which
	// relies on the underlying storage (e.g. ZFS scrubbing) for ongoing at-rest
	// integrity rather than re-reading every object.
	if config.SkipVerifiedData {
		if !config.SuppressCacheMetrics {
			dataScanModeOnce.Set(1)
		}
		if config.ResampleInterval > 0 {
			log.Warnf("Cache data-integrity scan is in \"once\" mode: each object's on-disk data is verified once and then skipped (re-sampling ~1/%d per cycle). This relies on the underlying storage to detect at-rest corruption; ensure it scrubs (e.g. ZFS).", config.ResampleInterval)
		} else {
			log.Warn("Cache data-integrity scan is in \"once\" mode with re-sampling disabled: each object's on-disk data is verified once and then never re-checked. This relies entirely on the underlying storage to detect at-rest corruption; ensure it scrubs (e.g. ZFS).")
		}
	} else if !config.SuppressCacheMetrics {
		dataScanModeOnce.Set(0)
	}

	return cc
}

// Start begins the background consistency checking goroutines
func (cc *ConsistencyChecker) Start(ctx context.Context, egrp *errgroup.Group) {
	if cc.running.Swap(true) {
		return // Already running
	}

	// Metadata scan goroutine - runs every hour
	egrp.Go(func() error {
		return cc.metadataScanLoop(ctx)
	})

	// Data scan goroutine - runs every 24 hours
	egrp.Go(func() error {
		return cc.dataScanLoop(ctx)
	})

	// Tiering target reconciliation - runs hourly when tiering targets exist
	if len(cc.storage.tierTargets) > 0 {
		egrp.Go(func() error {
			return cc.tierScanLoop(ctx)
		})
	}
}

// Stop stops the consistency checker
func (cc *ConsistencyChecker) Stop() {
	if cc.running.Swap(false) {
		close(cc.stopCh)
	}
}

// GetStats returns current statistics
func (cc *ConsistencyChecker) GetStats() ConsistencyStats {
	cc.statsMu.RLock()
	defer cc.statsMu.RUnlock()
	return cc.stats
}

// metadataScanLoop runs periodic metadata consistency scans.
// After each scan completes the timer is reset so there is always a full
// hour of idle time between the end of one scan and the start of the next.
func (cc *ConsistencyChecker) metadataScanLoop(ctx context.Context) error {
	// Initial delay to let the system settle
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(5 * time.Minute):
	}

	const scanInterval = 1 * time.Hour

	for {
		// Run the scan, then wait scanInterval before the next one.
		if err := cc.RunMetadataScan(ctx, nil); err != nil {
			log.Warnf("Metadata scan error: %v", err)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-cc.stopCh:
			return nil
		case <-time.After(scanInterval):
		}
	}
}

// dataScanLoop runs periodic data integrity scans.
// After each scan completes the timer is reset so there is always a full
// 24 hours of idle time between the end of one scan and the start of the next.
func (cc *ConsistencyChecker) dataScanLoop(ctx context.Context) error {
	// Initial delay
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(30 * time.Minute):
	}

	const scanInterval = 24 * time.Hour

	for {
		if err := cc.RunDataScan(ctx, nil); err != nil {
			log.Warnf("Data scan error: %v", err)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-cc.stopCh:
			return nil
		case <-time.After(scanInterval):
		}
	}
}

// hashBucket returns the zero-based position (0–255) of the first byte
// of a hex-encoded hash.  Used to estimate scan progress: bucket 0x00
// means 1/256 complete, 0xff means 256/256 complete.
func hashBucket(h InstanceHash) int {
	if len(h.hex) < 2 {
		return 0
	}
	b, err := hex.DecodeString(h.hex[:2])
	if err != nil || len(b) == 0 {
		return 0
	}
	return int(b[0])
}

// RunMetadataScan performs a metadata consistency scan.
// It verifies that database entries match files on disk and vice versa.
func (cc *ConsistencyChecker) RunMetadataScan(ctx context.Context, progressCh chan<- ScanProgressEvent) error {
	scanID := cc.metaScanCounter.Add(1)
	sl := log.WithFields(log.Fields{
		"scan":   "metadata",
		"scanID": scanID,
	})
	sl.Info("Starting metadata consistency scan")
	scanStartTime := time.Now()
	lastProgressLog := scanStartTime
	lastProgressSend := scanStartTime
	cc.lastMetadataScan.Store(scanStartTime.Unix())
	if !cc.suppressCacheMetrics {
		metadataScanLastStartTime.Set(float64(scanStartTime.Unix()))
	}

	// Stream files from disk via channel.  Each directory's WalkDir
	// produces entries in lexicographic order.  A k-way merge goroutine
	// combines the per-directory streams into a single globally-sorted
	// stream on fileChan, which the merge-join algorithm requires.
	type fileInfo struct {
		instanceHash InstanceHash
		path         walkedFile
		modTime      time.Time
		size         int64
		chunkIndex   int       // 0 for base file, 1+ for chunk suffix files (-2, -3, etc.)
		storageID    StorageID // Which storage directory this file is in
	}
	fileChan := make(chan fileInfo, 100)
	walkErr := make(chan error, 1)

	// hadWalkError is set to true if any directory walk encounters an I/O
	// error.  When set, no metadata entries may be deleted during this scan
	// because we cannot be sure the file listing is complete.
	var hadWalkError atomic.Bool

	// walkOneDir walks a single objects directory, sending valid entries
	// to the returned channel in lexicographic order.
	walkOneDir := func(storageID StorageID, objectsDir string) <-chan fileInfo {
		ch := make(chan fileInfo, 64)
		go func() {
			defer close(ch)
			root, err := cc.storage.storageRootFor(storageID)
			if err != nil {
				// A directory a read-only manager could not open: missing
				// is benign, as for a missing root below; anything else
				// means the listing is incomplete.
				if !errors.Is(err, fs.ErrNotExist) {
					sl.WithError(err).WithField("path", objectsDir).Warn("Walk error")
					hadWalkError.Store(true)
				}
				return
			}
			_ = fs.WalkDir(root.FS(), ".", func(relPath string, d fs.DirEntry, err error) error {
				if err != nil {
					// A missing root directory is benign (e.g. inline-only
					// storage has no objects/ dir yet).  Only flag actual
					// mid-walk I/O errors.
					if relPath == "." && os.IsNotExist(err) {
						return fs.SkipAll
					}
					sl.WithError(err).WithField("path", objectsDir+"/"+relPath).Warn("Walk error")
					hadWalkError.Store(true)
					return nil
				}
				if d.IsDir() {
					return nil
				}

				// Reconstruct hash from path (remove directory separators).
				// io/fs.WalkDir always uses forward slashes, but we also
				// handle backslashes for robustness on Windows.
				hash := strings.ReplaceAll(relPath, "/", "")
				hash = strings.ReplaceAll(hash, "\\", "")

				// Parse the filename to extract base hash and any chunk index
				// Files can be: <64-hex-hash> (chunk 0) or <64-hex-hash>-N (chunk N-1)
				instanceHash, chunkIndex, ok := ParseChunkFilename(hash)
				if !ok {
					return nil // not a cache object
				}

				// Stat through the root: d.Info() would lstat the entry by
				// its absolute path, which after the directory is renamed or
				// mounted over names something else.
				info, err := root.Lstat(filepath.FromSlash(relPath))
				if err != nil {
					sl.WithError(err).WithField("path", objectsDir+"/"+relPath).Warn("Unable to stat file")
					hadWalkError.Store(true)
					return nil
				}

				// Skip files newer than scan start or younger than the grace period
				if info.ModTime().After(scanStartTime) {
					return nil
				}
				if cc.minAgeForCleanup > 0 && time.Since(info.ModTime()) < cc.minAgeForCleanup {
					return nil
				}

				select {
				case ch <- fileInfo{
					instanceHash: instanceHash,
					path: walkedFile{
						root: root,
						rel:  filepath.FromSlash(relPath),
						full: filepath.Join(objectsDir, filepath.FromSlash(relPath)),
					},
					modTime:    info.ModTime(),
					size:       info.Size(),
					chunkIndex: chunkIndex,
					storageID:  storageID,
				}:
				case <-ctx.Done():
					return ctx.Err()
				}
				return nil
			})
		}()
		return ch
	}

	// Launch one walker per directory.
	objectsDirs := cc.storage.GetDirs()
	dirChans := make([]<-chan fileInfo, 0, len(objectsDirs))
	for storageID, objectsDir := range objectsDirs {
		dirChans = append(dirChans, walkOneDir(storageID, objectsDir))
	}

	// k-way merge: read from all per-directory channels, always
	// forwarding the entry with the smallest instanceHash.
	go func() {
		defer close(fileChan)
		defer close(walkErr)

		// heads[i] holds the next undelivered entry from dirChans[i].
		// ok[i] is false once dirChans[i] is exhausted.
		heads := make([]fileInfo, len(dirChans))
		ok := make([]bool, len(dirChans))
		for i, ch := range dirChans {
			heads[i], ok[i] = <-ch
		}

		for {
			// Find the channel with the smallest instanceHash.
			minIdx := -1
			for i := range dirChans {
				if !ok[i] {
					continue
				}
				if minIdx == -1 || heads[i].instanceHash.Compare(heads[minIdx].instanceHash) < 0 {
					minIdx = i
				}
			}
			if minIdx == -1 {
				return // All channels exhausted
			}

			select {
			case fileChan <- heads[minIdx]:
			case <-ctx.Done():
				return
			}
			heads[minIdx], ok[minIdx] = <-dirChans[minIdx]
		}
	}()

	// Structures to track what to delete (limit to 1k changes per transaction)
	type deleteAction struct {
		instanceHash InstanceHash
		isFile       bool
		path         walkedFile
		size         int64
		chunkIndex   int       // For file deletions: which chunk (0 = base file, 1+ = chunk suffix)
		storageID    StorageID // For file deletions: the directory holding the file
	}
	var deletions []deleteAction
	const maxDeletionsPerTx = 1000

	orphanedDBEntries := int64(0)
	orphanedFiles := int64(0)
	orphanedBytes := int64(0)
	dbEntriesScanned := int64(0)
	filesScanned := int64(0)

	// removeOrphan deletes a file the scan found no use for.  Every file
	// deletion in the scan goes through it, so none can skip its checks:
	//
	//   - The decision was made against a metadata snapshot up to a
	//     transaction-restart old, and the object may since have been evicted
	//     and fetched again into another directory -- or its record may be
	//     one the scan passed over as too young -- so that it now owns
	//     exactly this file; the object's current record is asked first.
	//   - A file written since the scan started, or younger than the grace
	//     period, is left alone: whoever creates an object's file re-creates
	//     it, which moves its mtime on.
	//
	// Each chunk file is judged on its own: the walk reports chunk files
	// individually, right after their base file (a "-N" suffix sorts before
	// any hex digit), so deleting a base file never has to go looking for
	// its chunks -- which would list a whole directory per deletion.
	removeOrphan := func(hash InstanceHash, storageID StorageID, chunkIndex int, path walkedFile, size int64) {
		if cc.fileStillWanted(hash, storageID, chunkIndex) {
			return
		}
		info, err := path.root.Stat(path.rel)
		if err != nil || info.ModTime().After(scanStartTime) ||
			(cc.minAgeForCleanup > 0 && time.Since(info.ModTime()) < cc.minAgeForCleanup) {
			return
		}
		sl.WithField("path", path.full).Warn("Orphaned file")
		orphanedFiles++
		orphanedBytes += size
		if err := path.root.Remove(path.rel); err != nil {
			sl.WithError(err).WithField("path", path.full).Warn("Failed to remove orphaned file")
		}
	}

	// Read first file from channel
	var currentFile fileInfo
	var fileOk bool
	currentFile, fileOk = <-fileChan
	if fileOk {
		filesScanned++
	}

	// Accumulate actual byte-level usage per (StorageID, NamespaceID)
	// as we iterate metadata.  This avoids a second expensive full-table
	// scan in reconcileUsage.
	usageDuringScan := make(map[StorageUsageKey]int64)

	// Accumulate object counts per (StorageID, NamespaceID) in the same pass so
	// the object-cap trim reads a cheap counter instead of scanning the LRU
	// index for every capped lot.
	objectCountDuringScan := make(map[StorageUsageKey]int64)
	// scanTruncated records that the walk stopped early, so the accumulators
	// below describe only part of the keyspace and must not be treated as the
	// authoritative picture.
	scanTruncated := false

	// Track where to resume DB scan after each transaction restart
	var lastDBKey InstanceHash
	transactionStartTime := time.Now()
	const transactionTimeout = 5 * time.Second

	// Outer loop: restart transactions every 5 seconds
	for {
		transactionStartTime = time.Now()
		transactionComplete := false
		entriesThisTransaction := int64(0)
		deletions = deletions[:0] // Clear deletions list

		err := cc.db.ScanMetadataFrom(lastDBKey, func(instanceHash InstanceHash, meta *CacheMetadata) error {
			// Check context
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}

			// Rate limit using the limiter (treat as ns of active time)
			opStart := time.Now()
			defer func() {
				duration := time.Since(opStart)
				_ = cc.metadataScanLimiter.WaitN(ctx, int(duration.Nanoseconds()))
			}()

			// Accumulate usage for this entry.  We do this for every
			// entry (including the too-young ones below) so that the
			// totals match the real state of the database.
			//
			// Both completed and in-progress objects are charged at
			// their actual on-disk size: CalculateFileSize(ContentLength)
			// for disk objects (which accounts for the 16-byte MAC per
			// 4080-byte block), or ContentLength for inline objects.
			//
			// UsageByBucket is the one definition of what an object is
			// charged where -- the same one every charge and refund uses --
			// so a chunked object is counted against each directory holding
			// a chunk, and a retained cold copy against its cold target, in
			// the bucket recorded with the copy.
			for key, bytes := range meta.UsageByBucket() {
				usageDuringScan[key] += bytes
			}

			// Every metadata entry is one cached object instance; count it in
			// its (storage, bucket) regardless of size, for object-cap
			// enforcement.  Counted before the age check below so the totals
			// match the real state of the database, as the usage sums do.
			// An object counts once, where it lives: a copy it keeps on a
			// cold target is charged there but is not another object.
			objectCountDuringScan[StorageUsageKey{StorageID: meta.StorageID, NamespaceID: meta.NamespaceID}]++

			// Process all files that are less than current DB entry (orphaned files)
			for fileOk && currentFile.instanceHash.Compare(instanceHash) < 0 {
				if len(deletions) < maxDeletionsPerTx {
					deletions = append(deletions, deleteAction{
						instanceHash: currentFile.instanceHash,
						isFile:       true,
						path:         currentFile.path,
						size:         currentFile.size,
						chunkIndex:   currentFile.chunkIndex,
						storageID:    currentFile.storageID,
					})
				}
				filesScanned++
				// Get next file
				currentFile, fileOk = <-fileChan
			}

			// Only check entries old enough to avoid races.  A younger
			// entry's own files are passed over here too: left on the
			// cursor, they would be compared with the next entry and taken
			// for orphans.  A file can easily be older than its entry's
			// Completed -- the first chunk of a large object is written long
			// before the last, and a repair completes an object again.
			if cc.minAgeForCleanup > 0 && !meta.Completed.IsZero() && time.Since(meta.Completed) < cc.minAgeForCleanup {
				for fileOk && currentFile.instanceHash == instanceHash {
					filesScanned++
					currentFile, fileOk = <-fileChan
				}
				lastDBKey = instanceHash
				return nil
			}

			dbEntriesScanned++
			entriesThisTransaction++

			// Process all files that match current DB entry (could be multiple chunks)
			for fileOk && currentFile.instanceHash == instanceHash {
				filesScanned++

				if meta.IsDisk() {
					// DB entry expects disk storage - verify chunk validity
					if meta.IsChunked() {
						// For chunked objects, verify chunk index is within range
						expectedChunks := meta.ChunkCount()
						if currentFile.chunkIndex >= expectedChunks {
							// Chunk index out of range - orphaned chunk file
							if len(deletions) < maxDeletionsPerTx {
								deletions = append(deletions, deleteAction{
									instanceHash: currentFile.instanceHash,
									isFile:       true,
									path:         currentFile.path,
									size:         currentFile.size,
									chunkIndex:   currentFile.chunkIndex,
									storageID:    currentFile.storageID,
								})
							}
						} else {
							// Verify chunk is in the correct storage directory
							// With lazy allocation, unallocated chunks (StorageID 0) shouldn't have files
							if !meta.IsChunkAllocated(currentFile.chunkIndex) {
								// File exists for an unallocated chunk - orphaned
								if len(deletions) < maxDeletionsPerTx {
									deletions = append(deletions, deleteAction{
										instanceHash: currentFile.instanceHash,
										isFile:       true,
										path:         currentFile.path,
										size:         currentFile.size,
										chunkIndex:   currentFile.chunkIndex,
										storageID:    currentFile.storageID,
									})
								}
							} else {
								// Check chunk is in correct storage directory
								expectedStorageID := meta.GetChunkStorageID(currentFile.chunkIndex)
								if currentFile.storageID != expectedStorageID {
									// File is in wrong storage directory - orphaned
									// (The correct file should exist in expectedStorageID)
									if len(deletions) < maxDeletionsPerTx {
										deletions = append(deletions, deleteAction{
											instanceHash: currentFile.instanceHash,
											isFile:       true,
											path:         currentFile.path,
											size:         currentFile.size,
											chunkIndex:   currentFile.chunkIndex,
											storageID:    currentFile.storageID,
										})
									}
								}
							}
						}
						// Valid chunk file - no action needed
					} else {
						// Non-chunked object should only have chunk 0 (base file)
						if currentFile.chunkIndex != 0 {
							// Orphaned chunk suffix file for non-chunked object
							if len(deletions) < maxDeletionsPerTx {
								deletions = append(deletions, deleteAction{
									instanceHash: currentFile.instanceHash,
									isFile:       true,
									path:         currentFile.path,
									size:         currentFile.size,
									chunkIndex:   currentFile.chunkIndex,
									storageID:    currentFile.storageID,
								})
							}
						} else {
							// Verify non-chunked file is in correct storage directory
							if currentFile.storageID != meta.StorageID {
								if len(deletions) < maxDeletionsPerTx {
									deletions = append(deletions, deleteAction{
										instanceHash: currentFile.instanceHash,
										isFile:       true,
										path:         currentFile.path,
										size:         currentFile.size,
										chunkIndex:   currentFile.chunkIndex,
										storageID:    currentFile.storageID,
									})
								}
							}
						}
						// Valid base file - no action needed
					}
				} else {
					// DB entry is inline but file exists - orphaned file
					if len(deletions) < maxDeletionsPerTx {
						deletions = append(deletions, deleteAction{
							instanceHash: currentFile.instanceHash,
							isFile:       true,
							path:         currentFile.path,
							size:         currentFile.size,
							chunkIndex:   currentFile.chunkIndex,
							storageID:    currentFile.storageID,
						})
					}
				}

				// Get next file
				currentFile, fileOk = <-fileChan
			}

			// For completed disk objects, verify all required chunk files exist.
			// In-progress objects may have partial chunks (from byte-range downloads),
			// so we only check completed objects.  Objects resident on a tiering
			// storage target have no local files at all — they are verified
			// against the bucket listing by the tiering sweep instead.
			if meta.IsDisk() && !meta.Completed.IsZero() && !cc.storage.IsTiered(meta.StorageID) {
				if !cc.allChunkFilesExist(meta, instanceHash) {
					// Some chunk files are missing - queue DB entry for deletion
					if len(deletions) < maxDeletionsPerTx {
						deletions = append(deletions, deleteAction{
							instanceHash: instanceHash,
							isFile:       false,
							size:         meta.ContentLength,
						})
					}
				}
			}

			if meta.IsInline() {
				// Verify inline data exists
				data, err := cc.db.GetInlineData(instanceHash)
				if err != nil || data == nil {
					if len(deletions) < maxDeletionsPerTx {
						deletions = append(deletions, deleteAction{
							instanceHash: instanceHash,
							isFile:       false,
							size:         meta.ContentLength,
						})
					}
				}
			}

			// Update last processed key
			lastDBKey = instanceHash

			// Periodic progress logging and SSE updates
			now := time.Now()
			bucket := hashBucket(instanceHash)
			pctDone := float64(bucket+1) / 256.0 * 100.0

			if now.Sub(lastProgressLog) > time.Minute {
				lastProgressLog = now
				elapsed := now.Sub(scanStartTime)
				var eta time.Duration
				if pctDone > 0 {
					eta = time.Duration(float64(elapsed) * (100.0 - pctDone) / pctDone)
				}
				sl.WithFields(log.Fields{
					"progress":      fmt.Sprintf("%.1f%%", pctDone),
					"dbEntries":     dbEntriesScanned,
					"filesScanned":  filesScanned,
					"orphanedDB":    orphanedDBEntries,
					"orphanedFiles": orphanedFiles,
					"orphanedBytes": utils.HumanBytes(orphanedBytes),
					"elapsed":       elapsed.Truncate(time.Second),
					"eta":           eta.Truncate(time.Second),
				}).Info("Metadata scan progress")
			}

			// Send progress to SSE channel (more frequently than logs)
			if progressCh != nil && now.Sub(lastProgressSend) > 2*time.Second {
				lastProgressSend = now
				select {
				case progressCh <- ScanProgressEvent{
					Phase:            "metadata",
					PercentComplete:  pctDone,
					DBEntriesScanned: dbEntriesScanned,
					FilesScanned:     filesScanned,
				}:
				default:
				}
			}

			// Stop if we have enough deletions to process
			if len(deletions) >= maxDeletionsPerTx {
				return errMaxDeletionsReached
			}

			// Check if we should restart the transaction (every 5 seconds)
			if time.Since(transactionStartTime) > transactionTimeout {
				sl.WithFields(log.Fields{
					"duration": time.Since(transactionStartTime).Truncate(time.Millisecond),
					"entries":  entriesThisTransaction,
					"lastKey":  fmt.Sprintf("%.8s...", lastDBKey),
				}).Debug("Restarting metadata scan transaction")
				return errTransactionTimeout
			}

			return nil
		})

		// Check for errors other than our control signals
		if err != nil && !errors.Is(err, errMaxDeletionsReached) && !errors.Is(err, errTransactionTimeout) {
			return errors.Wrap(err, "error scanning metadata")
		}

		// Process deletions in a new read-write transaction.
		// If any walk error occurred, we cannot trust the file listing and
		// must not delete any entries (files or DB rows) in this scan.
		if len(deletions) > 0 && !hadWalkError.Load() {
			if cc.beforeMetadataDeletions != nil {
				cc.beforeMetadataDeletions()
			}
			for _, del := range deletions {
				// Re-verify before deleting
				if del.isFile {
					removeOrphan(del.instanceHash, del.storageID, del.chunkIndex, del.path, del.size)
				} else {
					// Re-check DB entry still exists and is inconsistent
					meta, err := cc.db.GetMetadata(del.instanceHash)
					if err == nil && meta != nil {
						stillInconsistent := false
						if meta.IsDisk() {
							// Verify all chunk files exist
							stillInconsistent = !cc.allChunkFilesExist(meta, del.instanceHash)
						} else if meta.IsInline() {
							data, err := cc.db.GetInlineData(del.instanceHash)
							if err != nil || data == nil {
								stillInconsistent = true
							}
						}

						if stillInconsistent {
							sl.WithField("instanceHash", del.instanceHash).Warn("Orphaned DB entry")
							orphanedDBEntries++
							orphanedBytes += del.size
							if err := cc.storage.deleteRecord(del.instanceHash, meta.ChunkCount()); err != nil {
								sl.WithError(err).WithField("instanceHash", del.instanceHash).Warn("Failed to clean up orphaned DB entry")
							}
						}
					}
				}
			}

			// Update metrics immediately after processing deletions
			inconsistentCount := int64(0)
			inconsistentSize := int64(0)
			for _, del := range deletions {
				inconsistentCount++
				inconsistentSize += del.size
			}
			if !cc.suppressCacheMetrics {
				metadataScanInconsistentObjects.Add(float64(inconsistentCount))
				metadataScanInconsistentBytes.Add(float64(inconsistentSize))
			}
		}

		// Check if we've processed all DB entries (no entries in this transaction means we're done)
		if entriesThisTransaction == 0 || err == nil {
			transactionComplete = true
		}
		// Any error but the two restart signals has already returned above
		// (context cancellation included), so err here asks for a restart:
		// the scan resumes after lastDBKey, which is not truncation -- every
		// scan of a cache larger than a few seconds' work restarts.  The scan
		// is cut short only when a restart request ends the loop instead,
		// because the transaction that asked for it had counted no entries;
		// the keyspace after lastDBKey was then never seen.
		if transactionComplete && err != nil {
			scanTruncated = true
		}

		if transactionComplete {
			break // All DB entries processed
		}
	}

	// Process any remaining files (all are orphaned).
	// Like deletions above, skip if a walk error occurred.
	for fileOk {
		if !hadWalkError.Load() {
			removeOrphan(currentFile.instanceHash, currentFile.storageID, currentFile.chunkIndex, currentFile.path, currentFile.size)
		}
		filesScanned++
		currentFile, fileOk = <-fileChan
	}

	// Check for walk errors
	if walkError := <-walkErr; walkError != nil {
		sl.WithError(walkError).Warn("Error during filesystem walk")
	}

	// Update stats and metrics
	scanDuration := time.Since(scanStartTime)
	cc.statsMu.Lock()
	cc.stats.LastMetadataScan = time.Now()
	cc.stats.OrphanedDBEntries += orphanedDBEntries
	cc.stats.OrphanedFiles += orphanedFiles
	cc.statsMu.Unlock()

	if !cc.suppressCacheMetrics {
		metadataScanDurationSeconds.Add(scanDuration.Seconds())
		metadataScanFilesProcessed.Add(float64(filesScanned))
		metadataScanDBEntriesProcessed.Add(float64(dbEntriesScanned))
	}

	log.Infof("Metadata scan complete in %v: scanned %d DB entries and %d files, found %d orphaned DB entries and %d orphaned files (%s)",
		scanDuration, dbEntriesScanned, filesScanned, orphanedDBEntries, orphanedFiles, utils.HumanBytes(orphanedBytes))

	// Reconcile the stored usage counters against the running totals
	// accumulated during the metadata scan above.  This avoids a second
	// full-table scan of the metadata and block-state tables.
	scanComplete := !scanTruncated && !hadWalkError.Load() && ctx.Err() == nil
	if !scanComplete {
		sl.Warn("Metadata scan did not cover the whole keyspace; reconciling only what was observed")
	}
	if err := cc.reconcileUsage(ctx, sl, usageDuringScan, scanComplete); err != nil {
		sl.WithError(err).Warn("Usage reconciliation failed")
	}

	// Reconcile per-bucket object counts from the same scan so the object-cap
	// trim has fresh counts without its own full scan.
	if err := cc.reconcileObjectCounts(ctx, sl, objectCountDuringScan, scanComplete); err != nil {
		sl.WithError(err).Warn("Object-count reconciliation failed")
	}

	return nil
}

// reconcileObjectCounts writes the per-(StorageID, NamespaceID) object counts
// computed during the metadata scan to the stored object-count counters,
// correcting drift the incremental updates left (a crash between a record's
// commit and its count's update, for one). The counts are a snapshot taken
// over the length of the scan and are written as absolute values, so objects
// created or deleted while the scan ran are lost from the counter until the
// next scan; the object-cap trim recounts before acting on a count that looks
// too high, but a count that is too low lets a bucket exceed its cap until
// then.
//
// It clears buckets it did not observe only when the scan covered the whole
// keyspace: absence of evidence is evidence of absence only for a complete
// scan, and a truncated one would otherwise zero every bucket it never
// reached -- silently disabling the object caps that read these counters,
// cache-wide, until the next successful scan an hour later.
//
// A store that keeps no counts (see WithObjectCounts) is left alone.  In one
// that does, a complete scan settles the counts (CacheDB.ObjectCountsSettled):
// whatever a previous run left -- nothing, if lots were off then -- has now
// been replaced by what the records say.
func (cc *ConsistencyChecker) reconcileObjectCounts(ctx context.Context, sl *log.Entry, actual map[StorageUsageKey]int64, scanComplete bool) error {
	if !cc.db.KeepsObjectCounts() {
		return nil
	}
	stored, err := cc.db.GetAllObjectCounts()
	if err != nil {
		return errors.Wrap(err, "failed to read stored object counts")
	}

	settled := true
	for key, count := range actual {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if stored[key] == count {
			continue
		}
		if err := cc.db.SetObjectCount(key.StorageID, key.NamespaceID, count); err != nil {
			settled = false
			sl.WithError(err).WithFields(log.Fields{"storageID": key.StorageID, "namespaceID": key.NamespaceID}).Warn("Failed to set object count")
		}
	}
	// Zero out buckets that no longer have any objects.
	if !scanComplete {
		return nil
	}
	for key, count := range stored {
		if _, exists := actual[key]; exists || count == 0 {
			continue
		}
		if err := cc.db.SetObjectCount(key.StorageID, key.NamespaceID, 0); err != nil {
			settled = false
			sl.WithError(err).WithFields(log.Fields{"storageID": key.StorageID, "namespaceID": key.NamespaceID}).Warn("Failed to zero object count")
		}
	}
	if settled && !cc.db.objectCountsSettled.Swap(true) {
		sl.Info("Object counts settled by a complete metadata scan")
	}
	return nil
}

// reconcileUsage compares the stored usage counters against the actual
// usage computed during the metadata scan.  If a counter deviates by more
// than 5 % from the recomputed value, it is corrected.
//
// The caller passes a pre-computed map of actual usage per
// (StorageID, NamespaceID) so that no second full-table scan is needed.
//
// This catches drift that can accumulate from crash recovery, orphan
// cleanup, or bugs in the incremental usage tracking.
// reconcileUsage corrects the stored per-bucket byte counters against what the
// scan observed. As with reconcileObjectCounts, it may only zero the buckets it
// did not observe when the scan covered the whole keyspace -- a truncated scan
// would otherwise report every unreached bucket as empty and drive the cache's
// idea of its own usage to near zero.
func (cc *ConsistencyChecker) reconcileUsage(ctx context.Context, sl *log.Entry, actual map[StorageUsageKey]int64, scanComplete bool) error {
	stored, err := cc.db.GetAllUsage()
	if err != nil {
		return errors.Wrap(err, "failed to read stored usage")
	}

	corrected := 0

	// Check every key that exists in the actual (recomputed) map.
	for key, actualBytes := range actual {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		storedBytes := stored[key] // 0 if absent

		if !usageDrifted(storedBytes, actualBytes) {
			continue
		}

		sl.WithFields(log.Fields{
			"storageID":   key.StorageID,
			"namespaceID": key.NamespaceID,
			"stored":      storedBytes,
			"actual":      actualBytes,
		}).Warn("Usage drift; correcting")
		if err := cc.db.SetUsage(key.StorageID, key.NamespaceID, actualBytes); err != nil {
			sl.WithError(err).WithFields(log.Fields{
				"storageID":   key.StorageID,
				"namespaceID": key.NamespaceID,
			}).Warn("Failed to correct usage")
			continue
		}
		corrected++
	}

	// Check keys that exist in stored but not in actual — they should be 0.
	// Only a complete scan is entitled to draw that conclusion.
	if !scanComplete {
		if corrected > 0 {
			sl.WithField("corrected", corrected).Info("Usage reconciliation corrected counters (partial scan)")
		}
		return nil
	}
	for key, storedBytes := range stored {
		if _, exists := actual[key]; exists {
			continue // Already handled above.
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if !usageDrifted(storedBytes, 0) {
			continue
		}

		sl.WithFields(log.Fields{
			"storageID":   key.StorageID,
			"namespaceID": key.NamespaceID,
			"stored":      storedBytes,
		}).Warn("Usage drift (actual=0); correcting")
		if err := cc.db.SetUsage(key.StorageID, key.NamespaceID, 0); err != nil {
			sl.WithError(err).WithFields(log.Fields{
				"storageID":   key.StorageID,
				"namespaceID": key.NamespaceID,
			}).Warn("Failed to correct usage")
			continue
		}
		corrected++
	}

	if corrected > 0 {
		sl.WithField("corrected", corrected).Info("Usage reconciliation corrected counters")
	} else {
		sl.Debug("Usage reconciliation: all counters within tolerance")
	}

	return nil
}

// usageDrifted returns true if the stored value differs from the actual
// value by more than 5 %.  When the actual value is zero the stored value
// must also be zero (any positive stored value is a 100 % drift).
func usageDrifted(stored, actual int64) bool {
	if actual == 0 {
		return stored != 0
	}
	diff := stored - actual
	if diff < 0 {
		diff = -diff
	}
	// diff > actual*5/100, rearranged to avoid overflow:
	return diff*100 > actual*5
}

// scanItem represents an object from a database scan
type scanItem struct {
	instanceHash InstanceHash
	meta         *CacheMetadata
}

// RunDataScan performs a full data integrity scan
// It verifies checksums of stored objects using block-by-block reading
func (cc *ConsistencyChecker) RunDataScan(ctx context.Context, progressCh chan<- ScanProgressEvent) error {
	scanID := cc.dataScanCounter.Add(1)
	sl := log.WithFields(log.Fields{
		"scan":   "data",
		"scanID": scanID,
	})
	sl.Info("Starting data integrity scan")
	scanStartTime := time.Now()
	cc.lastDataScan.Store(scanStartTime.Unix())
	if !cc.suppressCacheMetrics {
		dataScanLastStartTime.Set(float64(scanStartTime.Unix()))
	}

	// Rate limiter for I/O
	bytesLimiter := rate.NewLimiter(rate.Limit(cc.dataScanBytesPerSec), int(cc.dataScanBytesPerSec))

	checksumMismatches := int64(0)
	inconsistentBytes := int64(0)
	bytesVerified := int64(0)
	objectsVerified := int64(0)
	lastProgressSend := scanStartTime

	// Pick a random starting point (16 bits = the first 4 hex digits, the
	// rest zero) so successive scans do not always begin at the same
	// objects.  It is a seek position, not an object: no real hash will
	// equal it (that would take a 240-bit coincidence), so nothing is
	// skipped by ScanMetadataFrom passing over its start key.
	rng := rand.New(rand.NewSource(scanStartTime.UnixNano()))
	var startDigest [sha256.Size]byte
	binary.BigEndian.PutUint16(startDigest[:2], uint16(rng.Intn(1<<16)))
	randomStart := InstanceHashFromSHA256(startDigest)
	startBucket := hashBucket(randomStart)

	// Channel for streaming objects from DB scan
	objectChan := make(chan scanItem, 1000)
	scanErr := make(chan error, 1)

	// wrappedAround is set by the producer goroutine when it reaches the end
	// of the keyspace and wraps to the beginning.  The consumer reads it
	// to compute progress.
	var wrappedAround atomic.Bool

	// Start DB scan in background goroutine.  The WaitGroup ensures
	// we do not return from RunDataScan until this goroutine exits.
	var scanWg sync.WaitGroup
	scanWg.Add(1)
	go func() {
		defer scanWg.Done()
		defer close(objectChan)
		defer close(scanErr)

		const transactionTimeout = 5 * time.Second

		startKey := randomStart
		lastKey := startKey

		for {
			// Wait for the channel to have room before opening a new
			// read transaction.  This avoids holding a transaction open
			// while the consumer is still processing the previous batch.
			for len(objectChan) >= cap(objectChan) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}

			transactionStart := time.Now()
			scannedThisTx := 0

			err := cc.db.ScanMetadataFrom(lastKey, func(instanceHash InstanceHash, meta *CacheMetadata) error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
				}

				// If we've wrapped around and reached our starting point, we're done
				if wrappedAround.Load() && instanceHash.Compare(startKey) >= 0 {
					return errScanDone
				}

				// Non-blocking send: if the channel is full, break out of
				// the scan to release the read transaction rather than
				// blocking while the consumer catches up.
				select {
				case objectChan <- scanItem{instanceHash: instanceHash, meta: meta}:
					scannedThisTx++
					lastKey = instanceHash
				default:
					return errChannelFull
				}

				// Restart transaction after timeout
				if time.Since(transactionStart) > transactionTimeout {
					return errTransactionTimeout
				}

				return nil
			})

			if err != nil && !errors.Is(err, errTransactionTimeout) && !errors.Is(err, errChannelFull) && !errors.Is(err, errScanDone) {
				scanErr <- err
				return
			}

			// Check if scan is complete
			if errors.Is(err, errScanDone) {
				return
			}

			// If no items scanned, we've reached the end of the database
			if scannedThisTx == 0 {
				if wrappedAround.Load() {
					// Already wrapped and reached end again - done
					return
				}
				// Wrap around to beginning
				wrappedAround.Store(true)
				lastKey = InstanceHash{}
				sl.WithField("startKey", startKey.String()).Debug("Data scan wrapping around from end to beginning")
			}
		}
	}()

	// Main goroutine: process objects from channel
	var lastProcessedHash InstanceHash
	var consumerWrappedAround bool
	lastProgressLog := scanStartTime
	batch := make([]scanItem, 0, 1000)
	for {
		// Read up to 1k objects or until channel blocks
		batch = batch[:0]
		for len(batch) < cap(batch) {
			select {
			case item, ok := <-objectChan:
				if !ok {
					// Channel closed, process final batch
					if len(batch) > 0 {
						cc.processBatchForDataScan(ctx, sl, batch, bytesLimiter, &checksumMismatches, &inconsistentBytes, &bytesVerified, &objectsVerified)
					}
					goto scanComplete
				}
				batch = append(batch, item)
			default:
				// Would block, process what we have
				if len(batch) > 0 {
					goto processBatch
				}
				// Wait a bit if batch is empty
				time.Sleep(10 * time.Millisecond)
			}
		}

	processBatch:
		if len(batch) > 0 {
			cc.processBatchForDataScan(ctx, sl, batch, bytesLimiter, &checksumMismatches, &inconsistentBytes, &bytesVerified, &objectsVerified)
			lastProcessedHash = batch[len(batch)-1].instanceHash
			// Detect when the consumer crosses the wrap point.  Before
			// wrapping, all hashes have bucket >= startBucket.  Once we
			// see a bucket < startBucket we have wrapped around.
			if !consumerWrappedAround && hashBucket(lastProcessedHash) < startBucket {
				consumerWrappedAround = true
			}
		}

		// Periodic progress logging and SSE updates
		now := time.Now()
		currentBucket := hashBucket(lastProcessedHash)
		var distance int
		if !consumerWrappedAround {
			distance = currentBucket - startBucket
			if distance < 0 {
				distance = 0
			}
		} else {
			distance = (256 - startBucket) + currentBucket
		}
		pctDone := float64(distance) / 256.0 * 100.0

		if now.Sub(lastProgressLog) > time.Minute {
			lastProgressLog = now
			elapsed := now.Sub(scanStartTime)
			var eta time.Duration
			if pctDone > 0 {
				eta = time.Duration(float64(elapsed) * (100.0 - pctDone) / pctDone)
			}
			sl.WithFields(log.Fields{
				"progress":           fmt.Sprintf("%.1f%%", pctDone),
				"objectsVerified":    objectsVerified,
				"bytesVerified":      utils.HumanBytes(bytesVerified),
				"checksumMismatches": checksumMismatches,
				"elapsed":            elapsed.Truncate(time.Second),
				"eta":                eta.Truncate(time.Second),
			}).Info("Data scan progress")
		}

		// Send progress to SSE channel (more frequently than logs)
		if progressCh != nil && now.Sub(lastProgressSend) > 2*time.Second {
			lastProgressSend = now
			select {
			case progressCh <- ScanProgressEvent{
				Phase:           "data",
				PercentComplete: pctDone,
				ObjectsVerified: objectsVerified,
				BytesVerified:   bytesVerified,
			}:
			default:
			}
		}
	}

scanComplete:
	// Wait for the background DB-scan goroutine to finish before
	// reading from scanErr; this guarantees the goroutine cannot
	// outlive RunDataScan.
	scanWg.Wait()

	// Check for scan errors
	if err := <-scanErr; err != nil && !errors.Is(err, context.Canceled) {
		sl.WithError(err).Warn("Error during data scan")
	}

	// Final stats update (scan timing / log)
	scanDuration := time.Since(scanStartTime)
	if !cc.suppressCacheMetrics {
		dataScanDurationSeconds.Add(scanDuration.Seconds())
	}

	sl.WithFields(log.Fields{
		"elapsed":            scanDuration.Truncate(time.Second),
		"objectsVerified":    objectsVerified,
		"bytesVerified":      utils.HumanBytes(bytesVerified),
		"checksumMismatches": checksumMismatches,
		"inconsistentBytes":  utils.HumanBytes(inconsistentBytes),
	}).Info("Data scan complete")

	return nil
}

// processBatchForDataScan processes a batch of objects for data integrity verification.
// Statistics and prometheus metrics are updated after every object so that
// progress is visible even during multi-day scans.
func (cc *ConsistencyChecker) processBatchForDataScan(
	ctx context.Context,
	sl *log.Entry,
	batch []scanItem,
	bytesLimiter *rate.Limiter,
	checksumMismatches, inconsistentBytes, bytesVerified, objectsVerified *int64,
) {
	for _, item := range batch {
		select {
		case <-ctx.Done():
			return
		default:
		}

		prevMismatches := *checksumMismatches
		prevInconsistent := *inconsistentBytes
		prevBytes := *bytesVerified
		prevObjects := *objectsVerified

		if err := cc.verifyObjectChecksum(ctx, item.instanceHash, item.meta, bytesLimiter, checksumMismatches, inconsistentBytes, bytesVerified, objectsVerified); err != nil {
			if errors.Is(err, errChecksumSkipped) || errors.Is(err, errChecksumAlreadyVerified) {
				continue // Incomplete or already-verified object — don't count as verified
			}
			sl.WithError(err).WithField("instanceHash", item.instanceHash).Warn("Error verifying object")
		}

		// Update prometheus metrics and stats after every object
		deltaMismatches := *checksumMismatches - prevMismatches
		deltaInconsistent := *inconsistentBytes - prevInconsistent
		deltaBytes := *bytesVerified - prevBytes
		deltaObjects := *objectsVerified - prevObjects

		if deltaMismatches > 0 || deltaBytes > 0 || deltaObjects > 0 {
			// The stats below are updated either way: they are this checker's
			// own, and a consumer that suppressed the cache-named collectors
			// reads them to publish its own.
			if !cc.suppressCacheMetrics {
				dataScanInconsistentObjects.Add(float64(deltaMismatches))
				dataScanInconsistentBytes.Add(float64(deltaInconsistent))
				dataScanObjectsProcessed.Add(float64(deltaObjects))
				dataScanBytesProcessed.Add(float64(deltaBytes))
			}

			cc.statsMu.Lock()
			cc.stats.LastDataScan = time.Now()
			cc.stats.ChecksumMismatches += deltaMismatches
			cc.stats.BytesVerified += deltaBytes
			cc.stats.ObjectsVerified += deltaObjects
			cc.statsMu.Unlock()
		}
	}
}

// verifyObjectChecksum verifies a single object's checksum block-by-block.
// If the object is incomplete, it returns errChecksumSkipped.
func (cc *ConsistencyChecker) verifyObjectChecksum(
	ctx context.Context,
	instanceHash InstanceHash,
	meta *CacheMetadata,
	bytesLimiter *rate.Limiter,
	checksumMismatches, inconsistentBytes, bytesVerified, objectsVerified *int64,
) error {
	// Objects resident on a tiering target have no local data to read back,
	// and reading the remote copy back in full would cost a download per
	// object per scan.  Check it against what was recorded when it was
	// tiered instead.
	if cc.storage.IsTiered(meta.StorageID) {
		return cc.verifyTieredObject(ctx, instanceHash, meta, checksumMismatches, inconsistentBytes, objectsVerified)
	}

	// A local object promoted from a cold target may have kept its copy
	// there.  Check that copy the same cheap way; one that no longer matches
	// is dropped, and the local copy is verified below as usual.
	if meta.ColdCopy != nil {
		cc.verifyColdCopy(ctx, instanceHash, meta)
	}

	// For disk storage, check if complete before attempting any checksumming
	if meta.IsDisk() {
		complete, err := cc.storage.IsComplete(instanceHash)
		if err != nil {
			return errors.Wrap(err, "failed to check completeness")
		}
		if !complete {
			return errChecksumSkipped
		}
	}

	// In "verify once" mode, skip objects whose on-disk data has already been
	// read back and verified.  The expensive read+hash is avoided entirely.
	// A small fraction (~1/resampleInterval) is still re-verified each cycle so
	// there is a nonzero floor of at-rest corruption detection rather than zero.
	if cc.skipVerifiedData && !meta.DataVerified.IsZero() {
		if cc.resampleInterval <= 0 || rand.Intn(cc.resampleInterval) != 0 {
			return errChecksumAlreadyVerified
		}
		// Otherwise fall through and re-verify this object (re-sampled).
	}

	// If no checksums available, calculate and store them
	if len(meta.Checksums) == 0 {
		// Unless the caller asked for a strictly read-only pass: the backfill
		// is a metadata write, and for a store holding the only copy it can
		// bless data that is already corrupt or race a write that has not yet
		// recorded its own checksums.
		if cc.skipChecksumBackfill {
			return errChecksumSkipped
		}
		if err := cc.calculateAndStoreChecksums(ctx, instanceHash, meta, bytesLimiter); err != nil {
			return err
		}
		cc.markDataVerified(instanceHash)
		*objectsVerified++
		return nil
	}

	// Build hashers for all stored checksums
	hashers := make([]hash.Hash, len(meta.Checksums))
	for i, cksum := range meta.Checksums {
		h, err := cc.createHasher(cksum.Type)
		if err != nil {
			return err
		}
		hashers[i] = h
	}

	// Read all data through storage manager and hash in one pass
	verified, err := cc.hashObjectData(ctx, instanceHash, meta, bytesLimiter, hashers)
	if err != nil {
		return err
	}

	// Verify each checksum
	for i, cksum := range meta.Checksums {
		computed := hashers[i].Sum(nil)
		if !bytes.Equal(computed, cksum.Value) {
			log.Warnf("Checksum mismatch for object %s (type %d)", instanceHash, cksum.Type)
			*checksumMismatches++
			*inconsistentBytes += meta.ContentLength
			if cc.preserveCorruptObjects {
				// Deleting is how a cache repairs itself; for a store that
				// holds the only copy it *is* the data loss.  Report and keep
				// the bytes so an operator can still restore, re-ingest, or at
				// minimum see the object's path, size, and checksums.
				log.Errorf("At-rest corruption in object %s (checksum type %d does not match "+
					"what was recorded at ingest). The object has been LEFT IN PLACE because "+
					"this store holds the only copy; it cannot be re-fetched. Restore it from "+
					"backup or re-ingest it.", instanceHash, cksum.Type)
				return nil
			}
			if err := cc.storage.Delete(instanceHash); err != nil {
				log.Warnf("Failed to delete corrupted object %s: %v", instanceHash, err)
			}
			return nil
		}
	}

	*bytesVerified += verified
	cc.markDataVerified(instanceHash)
	*objectsVerified++
	return nil
}

// verifyTieredObject checks that a tiering target still holds the copy of an
// object the cache uploaded, treating a mismatch like local corruption: it is
// counted, and the entry dropped so the object is fetched from the origin
// again.  A tiered object is stored in plaintext and is not authenticated on
// read, so before this a same-length substitution in the bucket went
// undetected; any overwrite changes the object's entity tag.
//
// An object whose key was overwritten is dropped even when the bucket keeps
// versions and reads are pinned to the original -- which would still serve
// the right bytes -- because a write the cache did not make is a sign of
// tampering worth surfacing, and re-fetching costs only bandwidth.
//
// A failure to reach the target is returned as an error, which the scan logs
// without counting it as corruption.
func (cc *ConsistencyChecker) verifyTieredObject(ctx context.Context, instanceHash InstanceHash, meta *CacheMetadata,
	checksumMismatches, inconsistentBytes, objectsVerified *int64) error {
	target := cc.storage.getTierTarget(meta.StorageID)
	if target == nil {
		return errChecksumSkipped
	}
	probeCtx, cancel := context.WithTimeout(ctx, tierSweepOpTimeout)
	defer cancel()
	current, exists, err := target.objectInfo(probeCtx, instanceHash)
	if err != nil {
		return errors.Wrap(err, "failed to check the tiered copy")
	}
	reason := tierCopyMismatch(meta, meta.StorageID, current, exists)
	if reason == "" {
		*objectsVerified++
		return nil
	}

	log.Warnf("Tiered object %s does not match the copy that was uploaded: %s", instanceHash, reason)
	tierChangedObjectsTotal.WithLabelValues(target.metricLabel(), tierChangeSeenByScan).Inc()
	*checksumMismatches++
	*inconsistentBytes += meta.ContentLength
	if cc.preserveCorruptObjects {
		log.Errorf("Tiered object %s no longer matches its uploaded copy (%s). It has been LEFT IN PLACE "+
			"because this store holds the only copy; it cannot be re-fetched.", instanceHash, reason)
		return nil
	}
	if err := cc.storage.Delete(instanceHash); err != nil {
		log.Warnf("Failed to drop mismatched tiered object %s: %v", instanceHash, err)
	}
	return nil
}

// verifyColdCopy checks the copy a promoted object kept on its cold target
// against the record of it, dropping the copy (not the object) if it no
// longer matches.  A target that cannot be reached is not a mismatch.  Nor is
// a dropped copy counted as one: the scan's mismatches are corrupt objects,
// and the object is intact; tierChangedObjectsTotal counts the copy.
func (cc *ConsistencyChecker) verifyColdCopy(ctx context.Context, instanceHash InstanceHash, meta *CacheMetadata) {
	sid := meta.ColdCopy.StorageID
	target := cc.storage.getTierTarget(sid)
	if target == nil {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, tierSweepOpTimeout)
	current, exists, err := target.objectInfo(probeCtx, instanceHash)
	cancel()
	if err != nil {
		log.Debugf("Could not check the cold copy of %s: %v", instanceHash, err)
		return
	}
	reason := tierCopyMismatch(meta, sid, current, exists)
	if reason == "" {
		return
	}
	log.Warnf("The cold copy of %s does not match the copy that was uploaded (%s); dropping it", instanceHash, reason)
	tierChangedObjectsTotal.WithLabelValues(target.metricLabel(), tierChangeSeenByScan).Inc()
	if _, err := cc.storage.dropColdCopy(instanceHash, sid, meta.ColdCopy.Remote, nil); err != nil {
		log.Warnf("Failed to drop the cold copy of %s: %v", instanceHash, err)
	}
}

// tierCopyMismatch explains how the copy of an object that tiering target sid
// currently holds differs from the one recorded when it was uploaded there,
// or returns "" if it does not.  The record is the object's own when it lives
// on sid, or its retained cold copy's (see CacheMetadata.TierCopyOn).
// Objects tiered before entity tags were recorded are checked by size alone.
func tierCopyMismatch(meta *CacheMetadata, sid StorageID, current TierObjectInfo, exists bool) string {
	expected, recorded := meta.TierCopyOn(sid)
	if !recorded {
		return "the cache has no record of a copy there"
	}
	if !exists {
		return "it is missing from its tiering target"
	}
	if current.Size != meta.ContentLength {
		return fmt.Sprintf("the target holds %d bytes; expected %d", current.Size, meta.ContentLength)
	}
	if expected.ETag != "" && current.ETag != expected.ETag {
		return fmt.Sprintf("its entity tag changed from %s to %s, so it was overwritten", expected.ETag, current.ETag)
	}
	return ""
}

// markDataVerified records that an object's on-disk data has just been read
// back and checksum-verified.  It is only persisted in "verify once" mode,
// where the recorded timestamp causes subsequent scans to skip the object;
// in the default mode it is a no-op to avoid a metadata write per object per
// scan cycle.
func (cc *ConsistencyChecker) markDataVerified(instanceHash InstanceHash) {
	if !cc.skipVerifiedData {
		return
	}
	if cc.beforeMetadataWrite != nil {
		cc.beforeMetadataWrite(instanceHash)
	}
	// Only onto an existing record: the object may have been deleted since
	// it was verified, and a bare record would pass for a cached copy.
	if _, err := cc.db.MergeExistingMetadata(instanceHash, &CacheMetadata{DataVerified: time.Now()}); err != nil {
		log.Warnf("Failed to record data-verified timestamp for %s: %v", instanceHash, err)
	}
}

// hashObjectData reads all object data through the storage manager and
// writes it to every hasher.  Returns the number of bytes hashed.
// This is shared between verifyObjectChecksum and calculateAndStoreChecksums
// so that decryption/inline logic lives in one place.
func (cc *ConsistencyChecker) hashObjectData(
	ctx context.Context,
	instanceHash InstanceHash,
	meta *CacheMetadata,
	bytesLimiter *rate.Limiter,
	hashers []hash.Hash,
) (int64, error) {
	if meta.IsInline() {
		data, err := cc.storage.ReadInline(instanceHash)
		if err != nil {
			return 0, errors.Wrap(err, "failed to read inline data")
		}
		if err := bytesLimiter.WaitN(ctx, len(data)); err != nil {
			return 0, err
		}
		for _, h := range hashers {
			h.Write(data)
		}
		return int64(len(data)), nil
	}

	// Disk storage: read block-by-block through storage manager
	// (handles decryption and auth-tag validation for us).
	totalBlocks := CalculateBlockCount(meta.ContentLength)
	var verified int64

	for block := uint32(0); block < totalBlocks; block++ {
		blockSize := BlockDataSize
		if block == totalBlocks-1 {
			lastBlockSize := int(meta.ContentLength % BlockDataSize)
			if lastBlockSize != 0 {
				blockSize = lastBlockSize
			}
		}

		offset := int64(block) * BlockDataSize
		blockData, err := cc.storage.ReadBlocks(instanceHash, offset, blockSize)
		if err != nil {
			return verified, errors.Wrapf(err, "failed to read block %d", block)
		}

		for _, h := range hashers {
			h.Write(blockData)
		}
		verified += int64(len(blockData))

		if err := bytesLimiter.WaitN(ctx, len(blockData)); err != nil {
			return verified, err
		}
	}

	return verified, nil
}

// calculateAndStoreChecksums calculates checksums for an object and stores them.
// Returns errChecksumSkipped if the object is incomplete.
func (cc *ConsistencyChecker) calculateAndStoreChecksums(
	ctx context.Context,
	instanceHash InstanceHash,
	meta *CacheMetadata,
	bytesLimiter *rate.Limiter,
) error {
	log.Debugf("Calculating checksum for %s", instanceHash)

	// For disk storage, verify completeness first
	if meta.IsDisk() {
		complete, err := cc.storage.IsComplete(instanceHash)
		if err != nil {
			return errors.Wrap(err, "failed to check completeness")
		}
		if !complete {
			return errChecksumSkipped
		}
	}

	// Create hashers for all configured checksum types
	hashers := make([]hash.Hash, len(cc.checksumTypes))
	for i, ct := range cc.checksumTypes {
		h, err := cc.createHasher(ct)
		if err != nil {
			return err
		}
		hashers[i] = h
	}

	// Hash all data in one pass through the storage manager
	if _, err := cc.hashObjectData(ctx, instanceHash, meta, bytesLimiter, hashers); err != nil {
		return err
	}

	// Store the calculated checksums
	checksums := make([]Checksum, len(cc.checksumTypes))
	for i, ct := range cc.checksumTypes {
		checksums[i] = Checksum{
			Type:            ct,
			Value:           hashers[i].Sum(nil),
			OriginVerified:  false,
			VerifyAttempted: false,
		}
	}

	checksumMeta := &CacheMetadata{Checksums: checksums}
	if cc.beforeMetadataWrite != nil {
		cc.beforeMetadataWrite(instanceHash)
	}
	// Only onto an existing record, as in markDataVerified.
	stored, err := cc.db.MergeExistingMetadata(instanceHash, checksumMeta)
	if err != nil {
		return errors.Wrap(err, "failed to store checksum")
	}
	if !stored {
		log.Debugf("Not storing the checksum of %s: it was deleted while being checksummed", instanceHash)
		return nil
	}

	log.Debugf("Calculated and stored checksum for %s", instanceHash)
	return nil
}

// createHasher creates a hash.Hash for the given checksum type
func (cc *ConsistencyChecker) createHasher(checksumType ChecksumType) (hash.Hash, error) {
	return NewChecksumHasher(checksumType)
}

// VerifyObject verifies a single object's integrity.
// If checksums are present, it verifies them all in a single pass.
// If no checksums are present, it still reads all data to verify readability
// (i.e. that decryption tags are valid and all blocks are accessible).
// Returns (true, nil) if the object is valid, (false, nil) if corrupt.
func (cc *ConsistencyChecker) VerifyObject(instanceHash InstanceHash) (bool, error) {
	meta, err := cc.storage.GetMetadata(instanceHash)
	if err != nil {
		return false, errors.Wrap(err, "failed to get metadata")
	}
	if meta == nil {
		return false, errors.New("object not found")
	}

	// tiered objects have no local data; verify existence and size
	// against the target instead.  Bound the probe so a hung remote endpoint
	// cannot block VerifyObject indefinitely.
	if target := cc.storage.getTierTarget(meta.StorageID); target != nil {
		probeCtx, cancel := context.WithTimeout(context.Background(), tierSweepOpTimeout)
		defer cancel()
		current, exists, err := target.objectInfo(probeCtx, instanceHash)
		if err != nil {
			return false, err
		}
		return tierCopyMismatch(meta, meta.StorageID, current, exists) == "", nil
	}

	// For disk storage, check that all ALLOCATED chunk files exist and object is complete
	if meta.IsDisk() {
		chunkCount := CalculateChunkCount(meta.ContentLength, meta.ChunkSizeCode)
		for chunkIdx := 0; chunkIdx < chunkCount; chunkIdx++ {
			// Skip unallocated chunks (they're not expected to exist)
			if !meta.IsChunkAllocated(chunkIdx) {
				continue
			}
			storageID := meta.GetChunkStorageID(chunkIdx)
			if _, err := cc.storage.statChunkFile(storageID, instanceHash, chunkIdx); errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
		}
		complete, err := cc.storage.IsComplete(instanceHash)
		if err != nil {
			return false, errors.Wrap(err, "failed to check completeness")
		}
		if !complete {
			return true, nil // Can't verify incomplete objects
		}
	}

	// Build hashers for all stored checksums (may be empty)
	hashers := make([]hash.Hash, len(meta.Checksums))
	for i, cksum := range meta.Checksums {
		h, err := cc.createHasher(cksum.Type)
		if err != nil {
			return false, err
		}
		hashers[i] = h
	}

	// An unlimited rate limiter so VerifyObject runs at full speed
	unlimited := rate.NewLimiter(rate.Inf, 0)

	// Read all data through the storage manager.  Even with no checksums
	// this validates that every block can be decrypted and read.
	if _, err := cc.hashObjectData(context.Background(), instanceHash, meta, unlimited, hashers); err != nil {
		return false, errors.Wrap(err, "failed to read object data")
	}

	// Verify each checksum
	for i, cksum := range meta.Checksums {
		computed := hashers[i].Sum(nil)
		if !bytes.Equal(computed, cksum.Value) {
			return false, nil
		}
	}

	return true, nil
}

// ParseChecksumHeader parses a checksum from HTTP headers
func ParseChecksumHeader(headerValue string, headerType string) *Checksum {
	if headerValue == "" {
		return nil
	}

	var checksumType ChecksumType
	switch strings.ToLower(headerType) {
	case "content-md5", "md5":
		checksumType = ChecksumMD5
	case "x-checksum-sha1", "sha1":
		checksumType = ChecksumSHA1
	case "x-checksum-sha256", "sha256":
		checksumType = ChecksumSHA256
	case "x-checksum-crc32", "crc32":
		checksumType = ChecksumCRC32
	default:
		return nil
	}

	// Decode the value (base64 or hex depending on type)
	var value []byte
	// For simplicity, assume hex encoding here
	// In practice, you'd need to handle different encodings
	value = []byte(headerValue)

	return &Checksum{
		Type:  checksumType,
		Value: value,
	}
}

// VerifyBlockIntegrity verifies the integrity of individual blocks by
// delegating to the storage manager's IdentifyCorruptBlocks, which handles
// crypto setup, file access, and AES-GCM auth-tag verification.
func (cc *ConsistencyChecker) VerifyBlockIntegrity(instanceHash InstanceHash) ([]uint32, error) {
	meta, err := cc.storage.GetMetadata(instanceHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get metadata")
	}
	if meta == nil {
		return nil, errors.New("object not found")
	}

	if !meta.IsDisk() {
		return nil, nil // Only applicable to disk storage
	}

	totalBlocks := CalculateBlockCount(meta.ContentLength)
	if totalBlocks == 0 {
		return nil, nil
	}

	return cc.storage.IdentifyCorruptBlocks(instanceHash, 0, totalBlocks-1)
}

// allChunkFilesExist checks if all ALLOCATED chunk files for a chunked object exist.
// With lazy allocation, chunks with StorageID = 0 are unallocated and not expected to exist.
func (cc *ConsistencyChecker) allChunkFilesExist(meta *CacheMetadata, instanceHash InstanceHash) bool {
	chunkCount := CalculateChunkCount(meta.ContentLength, meta.ChunkSizeCode)
	for chunkIdx := 0; chunkIdx < chunkCount; chunkIdx++ {
		// Skip unallocated chunks (StorageID = 0)
		if !meta.IsChunkAllocated(chunkIdx) {
			continue
		}
		storageID := meta.GetChunkStorageID(chunkIdx)
		if _, err := cc.storage.statChunkFile(storageID, instanceHash, chunkIdx); errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// walkedFile names a file found by the metadata scan's directory walk: its
// storage root and its path relative to that root, through which it is
// re-checked and removed, and its full path, for messages.
type walkedFile struct {
	root *os.Root
	rel  string
	full string
}

// fileStillWanted reports whether an object's current metadata expects one of
// its files -- the given chunk -- in the given storage directory.  A read
// failure counts as wanted, so the file is left for the next scan.
func (cc *ConsistencyChecker) fileStillWanted(instanceHash InstanceHash, storageID StorageID, chunkIndex int) bool {
	meta, err := cc.db.GetMetadata(instanceHash)
	if err != nil {
		return true
	}
	if meta == nil || !meta.IsDisk() {
		return false
	}
	if !meta.IsChunked() {
		return chunkIndex == 0 && meta.StorageID == storageID
	}
	return chunkIndex < meta.ChunkCount() && meta.IsChunkAllocated(chunkIndex) &&
		meta.GetChunkStorageID(chunkIndex) == storageID
}
