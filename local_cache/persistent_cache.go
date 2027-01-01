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

// persistent_cache.go implements PersistentCache, the main entry point for
// the local-cache subsystem.  It coordinates:
//
//   - Object resolution and download orchestration (resolveObject,
//     downloadObject, performDownload).
//   - Cache-Control / ETag-based revalidation (revalidateObject).
//   - Inline (small-file) vs disk (large-file) storage decisions via
//     decisionWriter.
//   - No-store passthrough streaming when the origin forbids caching.
//   - Namespace ID assignment and federation token management.
//   - Background configuration updates from the director.
//
// Supporting types live in other files: CacheDB (database.go),
// StorageManager / BlockWriter (storage.go), EvictionManager
// (eviction.go), ConsistencyChecker (consistency.go), and
// BlockFetcherV2 (block_fetcher.go).
package local_cache

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
)

// ErrNoStore is returned when the origin sends Cache-Control: no-store (or private).
// The response data is streamed via persistentDownload.noStoreReader (an io.Pipe)
// directly to the first caller without persisting to the cache.
var ErrNoStore = errors.New("origin response has Cache-Control: no-store")

// ErrNoStoreRetry is returned to waiters that attach to an in-flight no-store
// download.  Because the stream can only be consumed once (by the first caller),
// subsequent callers must retry independently.
var ErrNoStoreRetry = errors.New("no-store download in progress; retry independently")

// errCacheClosing fails a download that would start a background transfer
// once the cache has begun to close (see whileOpen).
var errCacheClosing = errors.New("the cache is closing")

// isEvictedError returns true when err is characteristic of an object that was
// evicted between resolveObject (which found its metadata) and the subsequent
// attempt to open a reader.  This lets GetSeekableReader / GetRange retry
// once — the second resolveObject will trigger a fresh download, or promote
// the object again if it was evicted to a cold tiering target.
func isEvictedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errObjectNotLocal) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "object not found") ||
		strings.Contains(msg, "failed to open object file")
}

// clientChecksumsToCache converts transfer-client checksums into the local
// cache schema.  Server-supplied checksums are marked OriginVerified; client-
// computed checksums are not.  Unrecognized algorithms are silently dropped.
func clientChecksumsToCache(result *client.TransferResults) []Checksum {
	if result == nil {
		return nil
	}

	algMap := map[client.ChecksumType]ChecksumType{
		client.AlgMD5:   ChecksumMD5,
		client.AlgSHA1:  ChecksumSHA1,
		client.AlgCRC32: ChecksumCRC32,
		// CRC32C is supported by the client but not yet used in local cache verification.
		// Store it anyway so it's available for future use.
		client.AlgCRC32C: ChecksumCRC32C,
	}

	// Server-supplied checksums take precedence over client-computed ones for
	// the same algorithm (they carry OriginVerified), so add them first and
	// skip any algorithm we've already recorded. This avoids emitting the same
	// algorithm twice in the Digest header (e.g. crc32c from both sources).
	var out []Checksum
	seen := make(map[ChecksumType]struct{})
	add := func(alg client.ChecksumType, value []byte, originVerified bool) {
		ct, ok := algMap[alg]
		if !ok {
			return
		}
		if _, dup := seen[ct]; dup {
			return
		}
		seen[ct] = struct{}{}
		out = append(out, Checksum{Type: ct, Value: value, OriginVerified: originVerified})
	}
	for _, ci := range result.ServerChecksums {
		add(ci.Algorithm, ci.Value, true)
	}
	for _, ci := range result.ClientChecksums {
		add(ci.Algorithm, ci.Value, false)
	}
	return out
}

// statChecksumsToCache converts the checksum map returned by client.DoStat
// (HTTP digest name -> hex-encoded value) into the local cache schema.  These
// come from the origin's HEAD response, so they are marked OriginVerified.
// Unrecognized algorithms and malformed hex are silently skipped.
func statChecksumsToCache(checksums map[string]string) []Checksum {
	if len(checksums) == 0 {
		return nil
	}
	nameMap := map[string]ChecksumType{
		"md5":    ChecksumMD5,
		"sha":    ChecksumSHA1,
		"crc32":  ChecksumCRC32,
		"crc32c": ChecksumCRC32C,
	}
	var out []Checksum
	for name, hexVal := range checksums {
		ct, ok := nameMap[name]
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(hexVal)
		if err != nil {
			log.Debugf("Skipping malformed %s checksum %q from origin stat: %v", name, hexVal, err)
			continue
		}
		out = append(out, Checksum{Type: ct, Value: raw, OriginVerified: true})
	}
	return out
}

// PersistentCache is the new persistent local cache implementation
// It uses BadgerDB for metadata and block tracking, and encrypted files on disk
type PersistentCache struct {
	ctx     context.Context
	egrp    *errgroup.Group
	baseDir string

	// Core components
	db          *CacheDB
	storage     *StorageManager
	eviction    *EvictionManager
	consistency *ConsistencyChecker

	// Transfer engine for creating per-request clients
	te *client.TransferEngine

	// Optional fair scheduler installed on te. Held here so the
	// per-origin monitoring publisher can Snapshot() it on a fixed
	// cadence.  nil when Cache.Throttle.PendingBufferSize == 0.
	scheduler *client.TagScheduler

	// Federation configuration
	directorURL *url.URL
	defaultFed  string
	ac          *authConfig

	// Namespace mapping (URL prefix -> namespace ID)
	namespaceMap    map[string]NamespaceID
	namespaceMapMu  sync.RWMutex
	nextNamespaceID atomic.Uint32

	// Lot tracking. lotMgr is the (optional) lotman core manager; when nil, lot
	// tracking is disabled and objects get LotID 0. lotIndex is the in-memory
	// longest-prefix resolver, rebuilt from lotMgr when lots change.
	lotMgr   *core.Manager
	lotIndex *lotIndex
	// lotPushed is the usage the last lot usage sync published; see
	// syncLotUsage.
	lotPushed lotPushedUsage

	// Active downloads tracking
	activeDownloads   map[ObjectHash]*persistentDownload
	activeDownloadsMu sync.RWMutex
	downloadWg        sync.WaitGroup     // Tracks in-flight download goroutines (adopted transfers + inline drains); add to it only through whileOpen
	downloadCtx       context.Context    // Cancelled during Close() to stop in-flight transfers
	downloadCancel    context.CancelFunc // Cancels downloadCtx

	// beforeHandOff, set only by tests, runs in performDownload after a
	// disk download has marked its object as downloading and before it
	// hands the transfer to a fetcher.
	beforeHandOff func(dl *persistentDownload)
	// afterTierChangeDrop, set only by tests, runs once a proxied read that
	// found its tiered copy changed has dropped the object, or declined to
	// (see openTierStream).
	afterTierChangeDrop func(hash InstanceHash, dropped bool)

	// Active range-on-miss init deduplication (keyed by objectHash)
	initGroup singleflight.Group

	// Active revalidations deduplication (keyed by objectHash)
	revalGroup singleflight.Group

	// Federation token set by LaunchFedTokManager via SetFedToken.
	// fedTokenMu protects the token string. fedTokenReady is closed
	// the first time a non-empty token is stored, allowing getFedToken()
	// to block briefly during startup.
	fedToken      string
	fedTokenMu    sync.Mutex
	fedTokenReady chan struct{} // closed on first non-empty SetFedToken
	// expectFedToken is PersistentCacheConfig.ExpectFedToken: whether
	// getFedToken should wait for a token manager at all.
	expectFedToken bool

	// Configuration
	wasConfigured bool
	closed        atomic.Bool
	closeDone     chan struct{} // closed after Close() finishes its work
	// openMu orders starting a background transfer against Close: see
	// whileOpen.  Close sets closed under the write lock.
	openMu sync.RWMutex

	// Shared prefetch semaphore: limits total concurrent prefetch/background
	// download operations across all BlockFetcherV2 instances and
	// completeDownload goroutines.
	prefetchSem chan struct{}

	// Prestage worker pool manager (created lazily on first API call).
	prestageManager *PrestageManager

	// tierUploader tiers completed objects to tiering targets.
	// Nil when no tiering targets are configured.
	tierUploader *tierUploader
	// promoter brings objects on cold tiering targets back to local
	// storage as they are read.  Nil unless the targets are cold.
	promoter *tierPromoter
}

// persistentDownload tracks an active download operation
type persistentDownload struct {
	instanceHash InstanceHash
	objectHash   ObjectHash // Hash of the URL (for ETag table)
	sourceURL    string
	namespaceID  NamespaceID
	etag         string     // ETag from origin
	etagObserved time.Time  // When the ETag was observed (for timestamped ETag storage)
	lastModified time.Time  // Last-Modified from origin
	cacheControl string     // Cache-Control from origin
	checksums    []Checksum // Checksums from the transfer result
	waiters      []chan error
	mu           sync.Mutex
	done         bool
	err          error

	// noStoreReader is the read end of an io.Pipe that streams the response
	// body when the origin sends Cache-Control: no-store (or private).
	// Only the first caller consumes this; waiters receive ErrNoStoreRetry.
	noStoreReader *noStoreBody
	noStoreMeta   *CacheMetadata

	// forceNoStore streams the response through without persisting it, for
	// reasons of our own rather than the origin's. A collection is the case
	// that matters: an export with Listings enabled answers a collection GET
	// with an index, which is worth showing a user but must never be written
	// to disk as that path's object -- once stored, every later request for
	// the path is served the index instead.
	forceNoStore bool

	// Background completion tracking (for non-blocking downloads)
	completionDone chan struct{} // Closed when background finalization completes
	completionErr  atomic.Value  // Stores error from background finalization (type error)

	cancelFn context.CancelFunc // Cancels the per-download context

	// fetcher is the BlockFetcherV2 driving the background download.
	// Set by performDownload during the disk-mode handoff.
	// Reused by newFetchingRangeReader so concurrent readers share
	// the same fetcher instead of creating duplicate transfers.
	fetcher *BlockFetcherV2
}

// revalidation carries no-store streaming data from revalidateObject back
// to the caller.  Only non-nil when the origin responds with no-store.
type revalidation struct {
	noStoreReader *noStoreBody   // Non-nil if origin now says no-store
	noStoreMeta   *CacheMetadata // Metadata for no-store response
}

// revalResult is the internal result type used by the singleflight group
// inside revalidateObject.
type revalResult struct {
	instanceHash  InstanceHash
	meta          *CacheMetadata
	noStoreReader *noStoreBody
	noStoreMeta   *CacheMetadata
	stale         bool // true ⇒ revalidation failed, serve stale data
}

// initResult is the internal result type used by the singleflight group
// inside initObjectFromStat to deduplicate concurrent range-on-miss
// initializations for the same objectHash.
type initResult struct {
	instanceHash InstanceHash
	meta         *CacheMetadata
}

// parseCacheWaterMark parses a Cache.HighWaterMark or Cache.LowWaterMark
// string value.  These values can be:
//   - An integer percentage: "95" → percentage=95
//   - A decimal fraction:    "0.95" → percentage=95
//   - An absolute byte size: "4.5g", "500MB" → absoluteBytes=N
//
// Returns (percentage, absoluteBytes, ok).  Exactly one of percentage or
// absoluteBytes will be non-zero when ok is true.
func parseCacheWaterMark(s string) (percentage int, absoluteBytes uint64, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}

	// Try as integer (1-100 → percentage).
	if num, err := strconv.Atoi(s); err == nil {
		if num > 0 && num <= 100 {
			return num, 0, true
		}
	}

	// Try as decimal fraction (0.01-1.0 → percentage).
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if f > 0 && f <= 1.0 {
			return int(f * 100), 0, true
		}
	}

	// Try as absolute byte size (e.g., "4.5g", "500MB").
	if b, err := utils.ParseBytes(s); err == nil && b > 0 {
		return 0, b, true
	}

	return
}

// CacheMode distinguishes whether the persistent cache is running as a
// full cache server (CacheType) or as a client-side local cache
// (LocalCacheType).  The mode determines which configuration namespace
// is consulted for defaults (Cache.* vs LocalCache.*).
type CacheMode int

const (
	// CacheModeLocal is the default: use LocalCache.* params.
	CacheModeLocal CacheMode = iota
	// CacheModeServer uses Cache.* params (cache server).
	CacheModeServer
)

// useEmbeddedCacheMode reports whether the embedded transfer client should
// run in cache-embedded mode, i.e. route its upstream fetches through the
// director's origin endpoint and pull directly from origins.
//
// In site-local mode (Cache.EnableSiteLocalMode) the cache deliberately does
// not join the federation and instead appears to it as a client, fetching
// objects from other caches rather than from origins.  In that case we
// disable embedded mode so the director redirects us to caches.
func useEmbeddedCacheMode() bool {
	return !param.Cache_EnableSiteLocalMode.GetBool()
}

// PersistentCacheConfig holds configuration for the persistent cache
type PersistentCacheConfig struct {
	// Mode selects which configuration namespace to use for defaults.
	// CacheModeServer reads Cache.StorageLocation, Cache.HighWaterMark, etc.
	// CacheModeLocal (the zero value) reads LocalCache.DataLocation,
	// LocalCache.HighWaterMarkPercentage, etc.
	Mode CacheMode

	// BaseDir is the root directory for the cache.  The BadgerDB database
	// lives directly under BaseDir.  If StorageDirs is empty, a single
	// storage directory is created under BaseDir/objects.
	BaseDir string

	// StorageDirs configures one or more storage directories.
	// Each entry describes a directory path and its size limits.
	// When empty, a single directory under BaseDir is used with
	// MaxSize / HighWaterMarkPercentage / LowWaterMarkPercentage
	// as its limits (for backward compatibility).
	StorageDirs []StorageDirConfig

	// ExpectFedToken says a federation token manager will deliver tokens
	// through SetFedToken. Only then does a cache miss that arrives before
	// the first token wait briefly for it; a cache with no manager (a
	// site-local cache, or one built directly by a test) goes to the
	// origin without a token right away.
	ExpectFedToken bool

	// Legacy single-directory fields — used only when StorageDirs is empty.
	MaxSize                 uint64
	HighWaterMarkPercentage int
	LowWaterMarkPercentage  int

	// InlineStorageMaxBytes sets the maximum size for objects stored
	// inline in BadgerDB.  Objects at or below this threshold are stored
	// inline; larger objects go to disk.  0 means use the default (4096).
	InlineStorageMaxBytes int

	DefaultFederation string

	// LotManager is the optional lotman core manager. When set, the cache
	// resolves each object to a storage lot and tracks usage per lot; when nil,
	// lot tracking is disabled. The cache does not own the manager's lifecycle
	// or bootstrap (lots are created by the lotman init/renewal code).
	LotManager *core.Manager

	// LotReconcileInterval is how often the cache pushes per-lot usage into the
	// lot manager and enforces object-count caps. 0 uses the default. Only
	// meaningful when LotManager is set.
	LotReconcileInterval time.Duration

	// DeferConfig delays the initial director namespace fetch until
	// Config() is called explicitly.  The server launcher sets this to
	// true because the director may not be reachable when the cache is
	// first constructed (e.g. cache starts before director discovery).
	DeferConfig bool

	// recoveryProbe replaces the operating system's disk-space answers
	// that restart recovery works from.  Tests set it.
	recoveryProbe *spaceProbe
}

// NewPersistentCache creates a new persistent cache instance
func NewPersistentCache(ctx context.Context, egrp *errgroup.Group, cfg PersistentCacheConfig) (*PersistentCache, error) {
	// Resolve BaseDir from the appropriate config namespace.
	if cfg.BaseDir == "" {
		switch cfg.Mode {
		case CacheModeServer:
			if loc := param.Cache_StorageLocation.GetString(); loc != "" {
				cfg.BaseDir = filepath.Join(loc, "persistent-cache")
			}
		default: // CacheModeLocal
			cfg.BaseDir = param.LocalCache_DataLocation.GetString()
		}
	}
	if cfg.BaseDir == "" {
		return nil, errors.New("cache base directory is not set; configure Cache.StorageLocation or LocalCache.DataLocation")
	}

	// Ensure base directory exists (needed before getCacheSize)
	if err := os.MkdirAll(cfg.BaseDir, 0750); err != nil {
		return nil, errors.Wrap(err, "failed to create cache directory")
	}

	// Resolve default watermark settings from config/params.
	// The mode determines which namespace is checked:
	//   CacheModeServer: struct fields → Cache.HighWaterMark/LowWaterMark → defaults
	//   CacheModeLocal:  struct fields → LocalCache.*Percentage → defaults
	defaultHWP := cfg.HighWaterMarkPercentage
	var defaultHWBytes uint64
	if defaultHWP == 0 {
		switch cfg.Mode {
		case CacheModeServer:
			pct, abs, ok := parseCacheWaterMark(param.Cache_HighWaterMark.GetString())
			if ok {
				if pct > 0 {
					defaultHWP = pct
				} else {
					defaultHWBytes = abs
				}
			}
		default:
			defaultHWP = param.LocalCache_HighWaterMarkPercentage.GetInt()
		}
	}
	if defaultHWP == 0 && defaultHWBytes == 0 {
		defaultHWP = 90
	}

	defaultLWP := cfg.LowWaterMarkPercentage
	var defaultLWBytes uint64
	if defaultLWP == 0 {
		switch cfg.Mode {
		case CacheModeServer:
			pct, abs, ok := parseCacheWaterMark(param.Cache_LowWaterMark.GetString())
			if ok {
				if pct > 0 {
					defaultLWP = pct
				} else {
					defaultLWBytes = abs
				}
			}
		default:
			defaultLWP = param.LocalCache_LowWaterMarkPercentage.GetInt()
		}
	}
	if defaultLWP == 0 && defaultLWBytes == 0 {
		defaultLWP = 80
	}

	// Build storage dirs and eviction dir configs.
	// If StorageDirs is configured, use them.  Otherwise fall back to the
	// legacy single-dir config (BaseDir + MaxSize).
	storageDirs := cfg.StorageDirs
	if len(storageDirs) == 0 {
		// Legacy single-directory mode.  If an explicit size was
		// provided (via config struct or LocalCache.Size param), use
		// it now.  Otherwise leave MaxSize as 0 so it is auto-detected
		// from the filesystem after the database is open (the auto-
		// detect adds back the cache's own tracked usage from the db).
		maxSz := cfg.MaxSize
		if maxSz == 0 {
			sizeStr := param.LocalCache_Size.GetString()
			if sizeStr != "" {
				var err error
				maxSz, err = utils.ParseBytes(sizeStr)
				if err != nil {
					return nil, errors.Wrap(err, "failed to parse LocalCache.Size")
				}
			}
			// else: leave maxSz == 0 for post-db auto-detect
		}
		storageDirs = []StorageDirConfig{{
			Path:                    cfg.BaseDir,
			MaxSize:                 maxSz,
			HighWaterMarkPercentage: defaultHWP,
			LowWaterMarkPercentage:  defaultLWP,
		}}
	}

	// Collect ordered paths and per-dir config keyed by path for later
	// eviction config construction (storage IDs are assigned by
	// NewStorageManager via UUID matching).
	dirPaths := make([]string, len(storageDirs))
	sdCfgByPath := make(map[string]StorageDirConfig, len(storageDirs))
	for i, sd := range storageDirs {
		dirPaths[i] = sd.Path
		sdCfgByPath[sd.Path] = sd

		// Ensure the storage base directory exists.
		if err := os.MkdirAll(sd.Path, 0700); err != nil {
			return nil, errors.Wrapf(err, "failed to create storage directory %q", sd.Path)
		}
	}

	// Make room for the database before opening it: on a full filesystem
	// the open fails or the process is killed.
	var recovered []InstanceHash
	probe, canRecover := osSpaceProbe()
	if cfg.recoveryProbe != nil {
		probe, canRecover = *cfg.recoveryProbe, true
	}
	if canRecover {
		var err error
		if recovered, err = recoverFullDisk(cfg.BaseDir, dirPaths, probe); err != nil {
			return nil, err
		}
	}

	// Initialize database.  Only lot tracking reads the per-bucket object
	// counts, so only a cache that tracks lots pays to keep them.
	var dbOpts []CacheDBOption
	if cfg.LotManager != nil {
		dbOpts = append(dbOpts, WithObjectCounts())
	}
	db, err := NewCacheDB(ctx, cfg.BaseDir, dbOpts...)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize cache database")
	}

	// Claim the database for the cache so that a pstore origin pointed at the
	// same directory refuses to open it rather than corrupting it.
	if err := db.EnsureStoreMode(StoreModeCache); err != nil {
		db.Close()
		return nil, err
	}

	// Initialize storage manager — assigns storageIDs internally via UUIDs.
	storage, err := NewStorageManager(db, dirPaths, cfg.InlineStorageMaxBytes, egrp)
	if err != nil {
		db.Close()
		return nil, errors.Wrap(err, "failed to initialize storage manager")
	}

	// From here on the storage manager owns eviction-loop goroutines running on
	// the caller's errgroup, and those loops only exit on Close() -- cancelling
	// the context does not reach them. Every failure past this point therefore
	// has to shut the storage manager down as well as the database, or the
	// errgroup never drains: the caller is left waiting on workers belonging to
	// a cache that was never returned. In `pelican cache serve` that wait
	// happens before the logs are flushed and the exit code is chosen, so a
	// startup failure would wedge the process without reporting anything.
	failInit := func(err error) (*PersistentCache, error) {
		storage.Close()
		db.Close()
		return nil, err
	}

	// Register any configured tiering targets.  They receive their own
	// storage IDs (persisted via an identity object in the bucket) but are
	// excluded from new-object placement — objects arrive there only by
	// tiering after completion.
	//
	// Only the cache server tiers.  Cache.TieringTargets is a process-wide
	// setting, and a server process can also run the local cache module,
	// which is a second PersistentCache with its own database.  If both
	// registered the targets they would each believe they owned the same
	// bucket, and each one's consistency sweep and upload reaping would
	// delete the other's objects.
	var tierTargetConfigs []TierTargetConfig
	if cfg.Mode == CacheModeServer {
		tierTargetConfigs, err = ParseTierTargetsConfig()
		if err != nil {
			return failInit(err)
		}
	}
	tierTargetIDs, err := storage.RegisterTierTargets(ctx, tierTargetConfigs)
	if err != nil {
		return failInit(errors.Wrap(err, "failed to register tiering targets"))
	}

	// The database is a cache's, so mark its storage directories: restart
	// recovery deletes objects only from marked directories.
	for _, dir := range dirPaths {
		if err := writeCacheMarker(dir); err != nil {
			return failInit(errors.Wrapf(err, "failed to mark storage directory %q as a cache's", dir))
		}
	}

	// Restart recovery deleted these objects' files; delete their records
	// before anything is served.
	for _, hash := range recovered {
		if err := storage.Delete(hash); err != nil {
			log.Warnf("Failed to delete the record of object %s, whose files restart recovery deleted "+
				"(the consistency check will delete it): %v", hash, err)
		}
	}

	// Build eviction dir configs now that we know storageID → path mapping.
	// GetDirs() returns paths with /objects appended; strip the suffix to
	// match against the original config paths.
	evictionDirCfgs := make(map[StorageID]EvictionDirConfig, len(storageDirs))
	for id, objDir := range storage.GetDirs() {
		basePath := filepath.Dir(objDir) // strip "/objects"
		sd, ok := sdCfgByPath[basePath]
		if !ok {
			// Should not happen — every directory in GetDirs was passed in.
			return failInit(errors.Errorf("storage directory %q not found in config", basePath))
		}

		// Resolve per-dir size.  0 means auto-detect from filesystem.
		// Pass the database so auto-detect can add back the cache's own
		// tracked usage (prevents Bavail from shrinking the limit as
		// the cache fills).
		maxSz := sd.MaxSize
		if maxSz == 0 {
			cs, err := getCacheSize(sd.Path, db, id)
			if err != nil {
				return failInit(errors.Wrapf(err, "failed to determine size for storage dir %q", sd.Path))
			}
			maxSz = cs
		}

		hwp := sd.HighWaterMarkPercentage
		if hwp <= 0 {
			hwp = defaultHWP
		}
		lwp := sd.LowWaterMarkPercentage
		if lwp <= 0 {
			lwp = defaultLWP
		}

		evictionDirCfgs[id] = EvictionDirConfig{
			MaxSize:             maxSz,
			HighWaterPercentage: hwp,
			LowWaterPercentage:  lwp,
			HighWaterBytes:      defaultHWBytes,
			LowWaterBytes:       defaultLWBytes,
		}
	}

	// tiering targets get their own eviction limits (MaxSize is required in the
	// config since bucket capacity cannot be auto-detected).  Absolute
	// default watermarks are not applied — they are tuned for local
	// directories; buckets use the percentage watermarks.
	for id, s3cfg := range tierTargetIDs {
		hwp := s3cfg.HighWaterMarkPercentage
		if hwp <= 0 {
			hwp = defaultHWP
		}
		lwp := s3cfg.LowWaterMarkPercentage
		if lwp <= 0 {
			lwp = defaultLWP
		}
		evictionDirCfgs[id] = EvictionDirConfig{
			MaxSize:             s3cfg.MaxSize,
			HighWaterPercentage: hwp,
			LowWaterPercentage:  lwp,
			NoPlacement:         true,
		}
	}

	// Objects with a recently issued pre-signed URL must not be evicted —
	// a client may still be mid-download directly from the bucket.
	//
	// The hold has to outlast the URL, not merely match it: a URL minted at t
	// is usable until t+expiry, so a hold of the same length leaves the last
	// moments of its life unprotected.  Stretch a too-short hold rather than
	// refusing to start, and say so, since the safe value is derivable.
	if len(tierTargetIDs) > 0 {
		hold := param.Cache_TieringRedirectEvictionHold.GetDuration()
		if hold <= 0 {
			hold = 5 * time.Minute
		}
		if minimum := tierRedirectExpiry() + redirectHoldHeadroom; hold < minimum {
			log.Warnf("Cache.TieringRedirectEvictionHold (%s) does not outlast Cache.TieringRedirectExpiry (%s); "+
				"using %s so an object cannot be evicted while a pre-signed URL for it is still valid",
				hold, tierRedirectExpiry(), minimum)
			hold = minimum
		}
		db.setRedirectHold(hold)
	}

	// Initialize eviction manager
	eviction := NewEvictionManager(db, storage, EvictionConfig{
		DirConfigs: evictionDirCfgs,
	})

	// Wire chunk allocation to use the eviction manager's weighted
	// directory selection (proportional to free space per directory).
	// Safe: this runs during single-threaded init, before any downloads.
	storage.chooseDir = eviction.ChooseDiskStorage

	// Initialize consistency checker.  In "once" data-scan mode the periodic
	// integrity scan verifies each object's on-disk data a single time and
	// then skips it, for deployments whose storage already guarantees at-rest
	// integrity (e.g. ZFS).  Any value other than "once" keeps the default
	// behavior of re-verifying every object on each scan cycle.
	scanOnce := strings.EqualFold(param.Cache_DataScanMode.GetString(), "once")
	consistency := NewConsistencyChecker(db, storage, ConsistencyConfig{
		MinAgeForCleanup: -1, // Use default grace period
		SkipVerifiedData: scanOnce,
		ResampleInterval: param.Cache_DataScanResampleInterval.GetInt(),
	})

	// Get federation info
	fedInfo, err := config.GetFederation(ctx)
	if err != nil {
		return failInit(errors.Wrap(err, "failed to get federation info"))
	}

	directorURL, err := url.Parse(fedInfo.DirectorEndpoint)
	if err != nil {
		return failInit(errors.Wrap(err, "failed to parse director URL"))
	}

	// Derive the default federation identity from the discovery endpoint.
	// The discovery host is what the director encodes into cache request
	// URLs, so the isFederationAllowed check compares incoming hosts
	// against this value.  Prefer the explicit config; fall back to the
	// discovery endpoint's host:port, or finally the director URL's host.
	defaultFed := cfg.DefaultFederation
	if defaultFed == "" && fedInfo.DiscoveryEndpoint != "" {
		if dURL, err := url.Parse(fedInfo.DiscoveryEndpoint); err == nil && dURL.Host != "" {
			defaultFed = dURL.Host
		}
	}
	if defaultFed == "" {
		defaultFed = directorURL.Host
	}

	// Initialize transfer engine
	if err := config.InitClient(); err != nil {
		return failInit(errors.Wrap(err, "failed to initialize client"))
	}

	// Initialize the transfer engine, sized and (for a cache server) governed
	// by newCacheScheduler.
	//
	// Every fetch carries the requester's credential (or the federation
	// token), never one the cache acquires: without WithoutTokenAcquisition, a
	// request lacking a token for a protected namespace would register a new
	// OAuth2 client with that namespace's issuer.
	var te *client.TransferEngine
	workers, pcScheduler := newCacheScheduler(cfg.Mode)
	engineOpts := []client.TransferEngineOption{client.WithoutTokenAcquisition()}
	switch {
	case workers <= 0:
	case pcScheduler != nil:
		engineOpts = append(engineOpts, client.WithWorkerCount(workers), client.WithScheduler(pcScheduler))
	default:
		engineOpts = append(engineOpts, client.WithWorkerCount(workers))
	}
	te, err = client.NewTransferEngine(ctx, engineOpts...)
	if err != nil {
		return failInit(errors.Wrap(err, "failed to create transfer engine"))
	}

	downloadCtx, downloadCancel := context.WithCancel(ctx)

	pc := &PersistentCache{
		ctx:             ctx,
		egrp:            egrp,
		baseDir:         cfg.BaseDir,
		db:              db,
		storage:         storage,
		eviction:        eviction,
		consistency:     consistency,
		te:              te,
		scheduler:       pcScheduler,
		directorURL:     directorURL,
		defaultFed:      defaultFed,
		ac:              newAuthConfig(ctx, egrp),
		lotMgr:          cfg.LotManager,
		namespaceMap:    make(map[string]NamespaceID),
		activeDownloads: make(map[ObjectHash]*persistentDownload),
		downloadCtx:     downloadCtx,
		downloadCancel:  downloadCancel,
		prefetchSem:     make(chan struct{}, 5),
		closeDone:       make(chan struct{}),
	}
	pc.fedTokenReady = make(chan struct{})
	pc.expectFedToken = cfg.ExpectFedToken
	pc.prestageManager = NewPrestageManager(pc)

	// A shared-filesystem tiering target makes what it holds readable by
	// every local user, so it must be able to ask whether an object is
	// public.  Set while initialization is still single-threaded.
	storage.SetTierExposurePolicy(pc.anonymouslyReadable)

	// Build the in-memory lot index from the current set of lots so object
	// ingest can resolve lots without touching the lot database. A build error
	// is non-fatal: objects fall to the default lot until the next rebuild.
	if pc.lotMgr != nil {
		pc.lotIndex = newLotIndex()
		if err := pc.lotIndex.rebuildFromManager(pc.lotMgr); err != nil {
			log.Warnf("Failed to build initial lot index (objects will use the default lot until rebuilt): %v", err)
		}
		// Make eviction lot-aware: drain over-quota/expired lots first.
		pc.eviction.SetLotPlanner(pc)
	}

	// Restore persisted namespace mappings so that LRU keys and usage
	// counters from prior runs remain valid.
	nsMap, maxID, err := db.LoadNamespaceMappings()
	if err != nil {
		log.Warnf("Failed to load namespace mappings (will reassign): %v", err)
	} else if len(nsMap) > 0 {
		pc.namespaceMap = nsMap
		pc.nextNamespaceID.Store(uint32(maxID))
		log.Infof("Restored %d namespace mappings (max ID %d)", len(nsMap), maxID)
	}

	// Build the tiering uploader and wire completion notifications now,
	// while initialization is still single-threaded: onObjectComplete is read
	// by every download that finishes, so it must be in place before anything
	// below can start one.
	if len(tierTargetIDs) > 0 {
		threshold := int64(4 * 1024 * 1024)
		if thresholdStr := param.Cache_TieringThreshold.GetString(); thresholdStr != "" {
			parsed, err := utils.ParseBytes(thresholdStr)
			if err != nil {
				pc.Close()
				return nil, errors.Wrap(err, "failed to parse Cache.TieringThreshold")
			}
			// ParseBytes returns a uint64; refuse a value that would wrap
			// negative as an int64 rather than silently turning an absurd
			// threshold into one that tiers everything.
			if parsed > math.MaxInt64 {
				pc.Close()
				return nil, errors.Errorf("Cache.TieringThreshold value %q is too large", thresholdStr)
			}
			threshold = int64(parsed)
		}
		uploader := newTierUploader(db, storage, eviction, threshold)
		uploader.targetBucket = func(meta *CacheMetadata) NamespaceID {
			return pc.bucketInTier(meta, core.TierTiered)
		}
		if uploader.cold {
			// Cold targets take objects only when eviction pushes them
			// off local storage, and give them back when they are read.
			eviction.demoter = uploader
			pc.promoter = newTierPromoter(pc, pc.downloadCtx)
		} else {
			storage.onObjectComplete = uploader.MaybeEnqueue
		}
		pc.tierUploader = uploader
	}

	// Start background tasks
	db.StartGC(ctx, egrp)
	eviction.Start(ctx, egrp)
	consistency.Start(ctx, egrp)
	// Periodically push per-lot usage into the lotman core and enforce lots'
	// object-count caps (both no-ops when lot tracking is disabled).
	pc.startLotUsageSync(ctx, egrp, cfg.LotReconcileInterval)
	pc.startObjectCapTrim(ctx, egrp, cfg.LotReconcileInterval)

	// Start the tiering uploader.  Its crash recovery runs synchronously
	// here, before the cache serves anything: it reconciles the buckets
	// against the metadata store, and a bucket left inconsistent by a previous
	// process must not have new uploads layered on top of it.  A failure is
	// fatal rather than logged -- silently continuing would leave tiering off
	// for the process lifetime with objects still accumulating locally.
	if pc.tierUploader != nil {
		if err := pc.tierUploader.Start(ctx, egrp); err != nil {
			pc.Close()
			return nil, errors.Wrap(err, "failed to start the tiering uploader")
		}
	}

	// Ensure all resources are released when the context is cancelled.
	// Without this, the TransferEngine and BadgerDB leak across tests
	// (each NewFedTest creates a new PersistentCache).
	egrp.Go(func() error {
		<-ctx.Done()
		pc.Close()
		return nil
	})

	// Publish per-origin fair-scheduler metrics to Prometheus on a fixed
	// cadence. Snapshot() is a channel round-trip through the scheduler
	// goroutine, so it costs one context switch every tick.
	if pcScheduler != nil {
		egrp.Go(func() error { return pc.runSchedulerMetricsPublisher(ctx) })
	}

	// Register with config's pre-cleanup hook so that the temp-directory
	// errgroup goroutine waits for BadgerDB to flush before it calls
	// os.RemoveAll.  pc.Close() is wait-safe: if the errgroup goroutine
	// above already started the close, this call blocks until it finishes.
	config.RegisterPreCleanup("persistent-cache", func() { pc.Close() })

	// Configure authorization if not deferred
	if !cfg.DeferConfig {
		if err := pc.Config(egrp); err != nil {
			log.Warnf("Initial cache configuration failed: %v", err)
		}
	}

	log.Infof("Persistent cache initialized: %s (%d storage dir(s))", cfg.BaseDir, len(storageDirs))

	return pc, nil
}

// newCacheScheduler decides how the persistent cache's transfer engine is
// sized and whether it gets a per-origin fair scheduler.
//
// A cache server serves many clients concurrently, so it needs far more
// transfer workers than the command-line client's small default
// (Client.WorkerCount); it uses Cache.WorkerCount instead. It also gets a
// TagScheduler, so that one misbehaving upstream origin cannot hold the whole
// worker pool on stalled connections and make the cache look unresponsive to
// every client (see the Cache.Throttle.* parameters for the caps).
//
// The local (client-side) cache serves a single process rather than many
// tenants, so it keeps the client defaults and runs unscheduled: a zero worker
// count means "let the engine choose".
//
// Setting Cache.Throttle.PendingBufferSize to 0 is the operator's switch for
// turning the scheduler off; the engine then runs on the plain
// first-come-first-served channel.
func newCacheScheduler(mode CacheMode) (workers int, sched *client.TagScheduler) {
	workers, schedCfg := cacheSchedulerConfig(mode)
	if workers <= 0 || schedCfg.PendingBufferSize <= 0 {
		return workers, nil
	}
	return workers, client.NewTagScheduler(workers, schedCfg)
}

// cacheSchedulerConfig reads the worker count and the fair-scheduler settings
// for `mode` out of the Cache.* parameters. Split out from newCacheScheduler
// so the parameter-to-field mapping can be asserted directly: a scheduler that
// has been handed the wrong knob still constructs and still looks healthy, so
// nothing downstream would notice a transposed pair.
//
// A zero worker count means this mode runs unscheduled on the engine's own
// default.
func cacheSchedulerConfig(mode CacheMode) (workers int, cfg client.SchedulerConfig) {
	if mode != CacheModeServer {
		return 0, client.SchedulerConfig{}
	}
	workers = param.Cache_WorkerCount.GetInt()
	if workers <= 0 {
		workers = 100
	}
	return workers, client.SchedulerConfig{
		PerTagStarvingPercent: param.Cache_Throttle_PerOriginStarvingPercent.GetInt(),
		PerTagActivePercent:   param.Cache_Throttle_PerOriginActivePercent.GetInt(),
		PendingBufferSize:     param.Cache_Throttle_PendingBufferSize.GetInt(),
		PerTagPendingSize:     param.Cache_Throttle_PerOriginPendingSize.GetInt(),
		EMAWindow:             param.Cache_Throttle_EMAWindow.GetDuration(),
	}
}

// schedulerMetricsPublishInterval is how often the fair-scheduler
// snapshot gets pushed into Prometheus gauges. Kept short enough
// that a Prometheus scrape (default 15 s) always sees a fresh value.
const schedulerMetricsPublishInterval = 5 * time.Second

// runSchedulerMetricsPublisher periodically snapshots pc.scheduler
// and translates it into the pelican_cache_scheduler_* Prometheus
// metrics. Exits on ctx cancellation.
func (pc *PersistentCache) runSchedulerMetricsPublisher(ctx context.Context) error {
	ticker := time.NewTicker(schedulerMetricsPublishInterval)
	defer ticker.Stop()
	// The scheduler gauges describe instantaneous state; once this cache is
	// gone they would otherwise keep reporting whatever was true at the last
	// tick. Clearing them also resets the counter-delta bookkeeping, which
	// matters when another cache is created in the same process (tests do
	// this routinely).
	defer metrics.ResetCacheSchedulerMetrics()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			snap := pc.scheduler.Snapshot(ctx)
			// Snapshot returns zero when the scheduler is stopping;
			// don't clobber the last-published gauges with zeroes.
			if snap.Tags == nil && snap.Global.WorkerCount == 0 {
				continue
			}
			global := metrics.SchedulerGlobalStats{
				WorkerCount:        snap.Global.WorkerCount,
				StarvingCap:        snap.Global.StarvingCap,
				ActiveCap:          snap.Global.ActiveCap,
				TotalPending:       snap.Global.TotalPending,
				TotalTags:          snap.Global.TotalTags,
				TotalAdmits:        snap.Global.TotalAdmits,
				TotalRejects:       snap.Global.TotalRejects,
				TotalRejectsGlobal: snap.Global.TotalRejectsGlobal,
				TotalRejectsPerTag: snap.Global.TotalRejectsPerTag,
			}
			tags := make(map[string]metrics.SchedulerPerTagStats, len(snap.Tags))
			for tag, s := range snap.Tags {
				tags[tag] = metrics.SchedulerPerTagStats{
					Pending:  s.Pending,
					Active:   s.Active,
					Starving: s.Starving,
					EMA:      s.EMA,
					Admits:   s.Admits,
					Rejects:  s.Rejects,
				}
			}
			metrics.PublishCacheSchedulerSnapshot(global, tags)
		}
	}
}

// Config configures the cache and starts periodic updates
func (pc *PersistentCache) Config(egrp *errgroup.Group) error {
	if pc.wasConfigured {
		return nil
	}
	pc.wasConfigured = true

	if err := pc.updateConfig(); err != nil {
		log.Warnf("Initial config update failed: %v", err)
	}

	egrp.Go(pc.periodicUpdateConfig)
	return nil
}

// Close shuts down the persistent cache.
//
// Shutdown order:
//  1. Cancel all in-flight downloads (via downloadCancel).
//  2. Wait for completeDownload goroutines to finish — each one closes
//     its own TransferClient, so all clients are gone before step 3.
//  3. Shut down the transfer engine (no live clients remain).
//  4. Stop the consistency checker.
//  5. Close the database.
func (pc *PersistentCache) Close() error {
	if pc.beginClose() {
		// Another goroutine is already closing; wait for it to finish
		// so the caller can be sure all resources are released.
		<-pc.closeDone
		return nil
	}
	defer close(pc.closeDone)

	// 1. Cancel all in-flight transfers.  This causes transfer workers to
	//    produce error results, which flow back through the engine to each
	//    completeDownload goroutine.
	pc.downloadCancel()

	// 2. Wait for every completeDownload goroutine to finish.  Each one
	//    calls tc.Close() on its own TransferClient before returning, so
	//    by the time downloadWg reaches zero all clients have shut down.
	pc.downloadWg.Wait()

	// 3. Shut down the transfer engine.  Because all clients already closed
	//    their work channels, the engine can drain immediately.
	if pc.te != nil {
		if err := pc.te.Shutdown(); err != nil {
			log.Warnf("Error shutting down transfer engine: %v", err)
		}
	}

	// 4. Stop consistency checker.
	if pc.consistency != nil {
		pc.consistency.Stop()
	}

	// 5. Stop the tiering uploader and wait for it: the storage manager
	//    closes the tiering targets next, and an upload or probe still
	//    running would fail against a closed backend.
	if pc.tierUploader != nil {
		pc.tierUploader.Stop()
	}

	// 6. Stop the storage manager (TTL cache eviction goroutine) and close
	//    the tiering targets.
	if pc.storage != nil {
		pc.storage.Close()
	}

	// 7. Close database.
	if pc.db != nil {
		if err := pc.db.Close(); err != nil {
			log.Warnf("Error closing cache database: %v", err)
		}
	}

	return nil
}

// KeyChangeCallback returns a callback function that re-encrypts the master key
// when issuer keys change. This is used with LaunchIssuerKeysDirRefresh to ensure
// the cache data remains accessible as long as any issuer key is available.
// The callback updates the masterkey.json file with the master key encrypted
// under all current issuer keys.
func (pc *PersistentCache) KeyChangeCallback() func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if pc.closed.Load() {
			return nil
		}
		if pc.db == nil {
			return nil
		}

		encMgr := pc.db.GetEncryptionManager()
		if encMgr == nil {
			return nil
		}

		log.Info("Issuer keys changed, re-encrypting master key")
		if err := encMgr.UpdateMasterKeyEncryption(); err != nil {
			return errors.Wrap(err, "failed to update master key encryption after key change")
		}
		log.Info("Master key re-encrypted with new issuer keys")
		return nil
	}
}

// Get retrieves an object from the cache, downloading if necessary.  The
// reader returned reads under ctx, as GetRange's does.
func (pc *PersistentCache) Get(ctx context.Context, objectPath, token string) (io.ReadCloser, error) {
	return pc.GetRange(ctx, objectPath, token, "")
}

// SeekableReader is a reader that supports seeking and on-demand block fetching.
// It implements io.ReadSeekCloser for use with http.ServeContent.
//
// For no-store streaming responses, the reader is NOT seekable (IsNoStore returns true).
// In that case the handler must use io.Copy instead of http.ServeContent.
type SeekableReader struct {
	*RangeReader
}

// IsNoStore returns true when this reader wraps a streaming no-store response.
// The caller must NOT use http.ServeContent (which requires seeking); instead
// it should stream the response with io.Copy and set headers manually.
func (sr *SeekableReader) IsNoStore() bool {
	return sr.RangeReader != nil && sr.RangeReader.noStoreReader != nil
}

// objectResolution holds the results of resolving an object path to its
// cached (or newly downloaded) metadata.  It is produced by resolveObject
// and consumed by GetSeekableReader / GetRange.
type objectResolution struct {
	instanceHash InstanceHash
	pelicanURL   string
	token        string
	meta         *CacheMetadata
	dl           *persistentDownload // non-nil when a background download was started
	noStoreRC    *noStoreBody        // non-nil when the origin says no-store
	noStoreMeta  *CacheMetadata      // metadata for no-store streaming responses
}

// resolveObject performs the shared lookup + download/init/revalidate
// sequence used by every read path.  It returns an objectResolution on
// success.  When the origin responds with no-store, the resolution
// contains a noStoreRC that the caller must consume.
//
// tryRangeInit controls whether the lightweight HEAD-based init
// (initObjectFromStat) is attempted on a cache miss before falling back
// to a full download.
func (pc *PersistentCache) resolveObject(
	ctx context.Context,
	objectPath, token string,
	tryRangeInit bool,
) (*objectResolution, error) {
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	if ok, reason := pc.ac.authorize(token_scopes.Wlcg_Storage_Read, objectPath, token); !ok {
		return nil, newAuthorizationDenied(reason)
	}

	namespaceID := pc.getNamespaceID(ctx, objectPath)

	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to check ETag cache")
	}

	instanceHash := pc.db.InstanceHash(etag, objectHash)

	var meta *CacheMetadata
	if found {
		meta, err = pc.storage.GetMetadata(instanceHash)
		if err != nil {
			return nil, errors.Wrap(err, "failed to check cache")
		}
		// An object whose storage no longer exists -- most plausibly one left
		// behind by a bucket that has since been removed from the
		// configuration -- is a miss, not something to look for on disk.  Its
		// storage ID resolves to no directory, and treating it as a hit would
		// send the read to an arbitrary one.
		if meta != nil && !pc.storage.storageIsResolvable(meta.StorageID) {
			log.Warnf("Cached object %s names storage %d, which is not configured; treating as a miss",
				instanceHash, meta.StorageID)
			meta = nil
		}
	}

	var dl *persistentDownload

	// Treat metadata with ContentLength < 0 the same as a cache miss.
	// An in-progress chunked-encoding download stores metadata early
	// with ContentLength=-1 (updated only when the download finishes).
	// Without this check, concurrent requests see the partial metadata,
	// skip the download path, and fail with "invalid range" because the
	// content length is negative.
	if meta == nil || meta.ContentLength < 0 {
		if meta == nil && tryRangeInit {
			instanceHash, meta, err = pc.initObjectFromStat(ctx, pelicanURL, objectHash, namespaceID, token)
			if err != nil {
				log.Debugf("initObjectFromStat failed, falling back to full download: %v", err)
				meta = nil
			}
		}
		if meta == nil || meta.ContentLength < 0 {
			instanceHash, dl, err = pc.downloadObject(ctx, pelicanURL, objectHash, namespaceID, token)
			if errors.Is(err, ErrNoStore) && dl != nil && dl.noStoreReader != nil {
				return &objectResolution{
					noStoreRC:   dl.noStoreReader,
					noStoreMeta: dl.noStoreMeta,
				}, nil
			}
			if errors.Is(err, ErrNoStoreRetry) {
				return pc.resolveObject(ctx, objectPath, token, tryRangeInit)
			}
			if err != nil {
				return nil, err
			}

			meta, err = pc.storage.GetMetadata(instanceHash)
			if err != nil || meta == nil {
				return nil, errors.New("download completed but metadata not found")
			}

			// For unknown-size (chunked encoding) downloads, performDownload
			// issues a HEAD stat to learn the real Content-Length.  If the
			// HEAD succeeded, metadata already has the correct size and we
			// skip this block.  If it failed, ContentLength is still -1;
			// wait for the full download to finish so callers see the real size.
			if meta.ContentLength < 0 && dl != nil {
				select {
				case <-dl.completionDone:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if stored, ok := dl.completionErr.Load().(error); ok && stored != nil {
					return nil, stored
				}
				meta, err = pc.storage.GetMetadata(instanceHash)
				if err != nil || meta == nil {
					return nil, errors.New("download completed but metadata not found")
				}
			}
		}
	} else {
		var rv *revalidation
		instanceHash, meta, rv, err = pc.revalidateObject(ctx, instanceHash, objectHash, pelicanURL, namespaceID, token, meta)
		if err != nil {
			return nil, err
		}
		if rv != nil && rv.noStoreReader != nil {
			return &objectResolution{
				noStoreRC:   rv.noStoreReader,
				noStoreMeta: rv.noStoreMeta,
			}, nil
		}
	}

	if err := pc.eviction.RecordAccess(instanceHash); err != nil {
		// A common cause is a Badger OCC conflict with a concurrent write to
		// the same object's metadata key (e.g. the background download's own
		// onComplete callback). When it happens on the first access to a
		// freshly-downloaded object, no LRU key gets created and the object
		// becomes invisible to eviction until it's re-accessed. Rare in
		// practice but worth surfacing above debug so a future regression
		// (e.g. it starts firing on every request) is noticeable in logs.
		log.Warnf("Failed to record access for %s (will retry on next access): %v", instanceHash, err)
	}

	return &objectResolution{
		instanceHash: instanceHash,
		pelicanURL:   pelicanURL,
		token:        token,
		meta:         meta,
		dl:           dl,
	}, nil
}

// newFetchingRangeReader creates a RangeReader for the given byte range with
// an attached BlockFetcherV2 for on-demand fetching.  All cleanup is wired
// into the RangeReader's onClose callback.  (Like every RangeReader, it also
// counts as an open reader of the object for as long as it is open, which
// keeps any background fill of the object going; see NewRangeReader.)
//
// When an active download (res.dl) has an attached fetcher, the reader reuses
// it instead of creating a new one.  This avoids duplicate origin transfers:
// the sequential download writes blocks through the same fetcher, and
// on-demand range fetches for blocks ahead of the sequential position are
// handled by the fetcher's FetchBlocks/doFetch machinery.
// for writing blocks to storage.
func (pc *PersistentCache) newFetchingRangeReader(
	res *objectResolution,
	startByte, endByte int64,
) (*RangeReader, error) {
	var fetcher *BlockFetcherV2

	var fetchCallback func(ctx context.Context, startBlock, endBlock uint32) error

	// Lazy fetcher lifecycle state.  A single sync.Once serializes both
	// creation (in fetchCallback) and cleanup (in closeLazy).
	var lazyOnce sync.Once
	var lazyBf *BlockFetcherV2
	var lazyErr error

	// closeLazy ensures any lazily-created fetcher is closed.
	// It leverages lazyOnce to synchronize with fetchCallback:
	//
	//   Case 1 — closeLazy runs first: our Do runs its func (setting
	//   lazyErr), "spending" the Once so fetchCallback's Do is a no-op.
	//   lazyBf is nil, nothing to close.
	//
	//   Case 2 — fetchCallback's Do already ran: our Do is a no-op.
	//   lazyBf is set (visible via the happens-before edge), close it.
	//
	//   Case 3 — fetchCallback's Do is in progress: our Do blocks until
	//   it finishes, then behaves like Case 2.
	closeLazy := func() {
		lazyOnce.Do(func() {
			lazyErr = errors.New("reader closed before fetcher was needed")
		})
		if lazyBf != nil {
			lazyBf.Close()
		}
	}

	if res.dl != nil && res.dl.fetcher != nil {
		// Reuse the download's fetcher — the sequential download is
		// already writing blocks and this fetcher can handle on-demand
		// range fetches for blocks ahead of the download position.
		fetcher = res.dl.fetcher
		fetchCallback = fetcher.CreateFetchCallback()
	} else {
		// No active download with a fetcher — use a lazy fetch callback
		// that defers the expensive NewBlockFetcherV2 → te.NewClient()
		// call until a block is actually needed (cache miss or corruption
		// repair).  This avoids overhead on every cache-hit read while
		// still providing a non-nil fetchBlocks callback so that
		// auto-repair can work.
		instanceHash := res.instanceHash
		pelicanURL := res.pelicanURL
		token := res.token

		fetchCallback = func(ctx context.Context, startBlock, endBlock uint32) error {
			lazyOnce.Do(func() {
				var fedTP client.TokenProvider
				if pc.getFedToken() != "" {
					fedTP = pc.fedTokenAsProvider()
				}
				log.Debugf("Lazy fetcher: creating BlockFetcherV2 for %s (blocks %d-%d triggered)",
					instanceHash, startBlock, endBlock)
				var bf *BlockFetcherV2
				bf, lazyErr = NewBlockFetcherV2(
					pc.storage, instanceHash, pelicanURL, token, fedTP, pc.te,
					BlockFetcherV2Config{PrefetchSem: pc.prefetchSem},
				)
				if bf != nil {
					lazyBf = bf
				}
			})
			if lazyErr != nil {
				return errors.Wrap(lazyErr, "lazy fetcher creation failed")
			}
			return lazyBf.FetchBlocks(ctx, startBlock, endBlock)
		}
	}

	// Pin the version for the life of the reader.  This is the cache's real
	// serving path -- every HTTP GET arrives here via GetSeekableReader or
	// GetRange -- so without a pin here the protection that
	// StorageManager.EvictByLRU offers would only ever apply to the prestage
	// worker's NewObjectReader.  Eviction removes an object's metadata, data
	// key, and block state, none of which the open file descriptor replaces,
	// so a reader that loses its object mid-stream fails the transfer.
	//
	// The release is chained into onClose below, and onClose is the same
	// callback that already closes the lazy fetcher, and Close also detaches
	// the reader from the object's block state: if a caller leaks a RangeReader it leaks those too, so
	// this adds no new lifetime requirement.  The pin's release function is
	// idempotent, so a double Close is harmless.
	unpin := pc.storage.PinObject(res.instanceHash)

	rr, err := NewRangeReader(pc.storage, res.instanceHash, startByte, endByte, fetchCallback)
	if err != nil {
		unpin()
		closeLazy()
		return nil, err
	}
	rr.startFill = func(block, last uint32, overDownload bool) (bool, <-chan struct{}) {
		return pc.startFill(res, rr.blockState, block, last, overDownload)
	}

	// If a download is backing this reader, expose its terminal state so
	// the serving path can fail the response with an X-Transfer-Status
	// trailer when verification (e.g. an origin/local checksum mismatch)
	// fails.  The error is set by AdoptTransfer's onExit, which fires after
	// the body has been fully streamed.  See RangeReader.WaitForCompletion
	// for the full-vs-partial blocking policy.
	if res.dl != nil {
		dl := res.dl
		rr.completionDone = dl.completionDone
		rr.completionErr = func() error {
			if err, _ := dl.completionErr.Load().(error); err != nil {
				return err
			}
			return nil
		}
	}

	rr.onClose = func() {
		// Close the lazy fetcher if it was ever created.  For the
		// reused-fetcher path (fetcher != nil), lazyBf is always nil
		// so closeLazy is a no-op.
		closeLazy()
		unpin()
	}

	return rr, nil
}

// beginClose marks the cache as closing, once every start already under way
// (see whileOpen) has finished, and reports whether it already was.
func (pc *PersistentCache) beginClose() (alreadyClosing bool) {
	pc.openMu.Lock()
	defer pc.openMu.Unlock()
	return pc.closed.Swap(true)
}

// whileOpen runs start, which registers a background goroutine with
// downloadWg and launches it, unless the cache is closing; it reports
// whether start ran.  Close waits on downloadWg once it has set closed, and a
// WaitGroup must not gain its first member while being waited on, so a
// check of closed followed by downloadWg.Add could, between the two, let
// Close return -- shutting down the transfer engine and the database -- with
// the goroutine still to start.  Close sets closed under the write lock,
// (beginClose), which a start holds the read lock against, so a start either
// happens wholly before Close sets closed (and is waited for) or sees it set.
// start must not block.
func (pc *PersistentCache) whileOpen(start func()) bool {
	pc.openMu.RLock()
	defer pc.openMu.RUnlock()
	if pc.closed.Load() {
		return false
	}
	start()
	return true
}

// goWhileOpen runs fn on a goroutine of its own, registered with downloadWg
// through whileOpen, unless the cache is closing; it reports whether fn was
// started.  Every background goroutine that uses the transfer engine, the
// database or local storage starts through here (or registers through
// whileOpen itself), so that Close waits for it.
func (pc *PersistentCache) goWhileOpen(fn func()) bool {
	return pc.whileOpen(func() {
		pc.downloadWg.Add(1)
		go func() {
			defer pc.downloadWg.Done()
			fn()
		}()
	})
}

// goFill runs a fill registered with ObjectBlockState.beginFill on a
// goroutine of its own (see goWhileOpen), pinning the object while it runs:
// a fill outlives the reader that started it, and eviction must not delete an
// object under a writer still filling it.  run does the writing; the fill is
// ended after it returns, so a fill that condemns the object has done so
// before its readers are woken.  If the cache is closing, the fill is ended
// without running anything and goFill reports false.
func (pc *PersistentCache) goFill(instanceHash InstanceHash, state *ObjectBlockState, fill *blockFill, run func()) bool {
	unpin := pc.storage.PinObject(instanceHash)
	launched := pc.goWhileOpen(func() {
		defer unpin()
		defer state.endFill(fill)
		run()
	})
	if !launched {
		state.endFill(fill)
		unpin()
	}
	return launched
}

// startFill starts a background fill of a partly cached object, for a reader
// that needs a block that no download or fill is writing: one transfer from
// that block to the next block present, or to last (the end of the reader's
// range), whichever comes first.  It reports whether a fill now covers the
// block -- this one, or another reader's that got there first -- so the
// reader should wait for it on the shared block state, and, when this call
// started one, a channel closed when it ends.
//
// A fill is a background download like the one a miss starts, and follows
// the same rules: like a miss, it takes no slot of the prefetch semaphore --
// it runs because a reader is waiting for it, and there is one per gap a
// reader is in, so readers bound fills as they bound misses -- it goes on
// while any reader of the object is open and is cancelled once none has been
// for the prefetch timeout, it accepts only the version of the
// object being filled, and it keeps the whole blocks it wrote if it stops
// early for a benign reason (see transferStopKeepsData), but drops the object
// -- telling its readers why -- if it fails in a way that condemns what it
// wrote (see BlockFetcherV2.dropIfCondemned).
//
// An object promoted from a cold tiering target is filled from the copy
// there, by the same rules, for as long as it has one (see
// tierPromoter.startFill); otherwise, and once that copy is gone, from the
// origin.
func (pc *PersistentCache) startFill(res *objectResolution, state *ObjectBlockState, block, last uint32, overDownload bool) (covered bool, started <-chan struct{}) {
	if pc.closed.Load() || res.meta == nil || res.meta.ContentLength <= 0 {
		return false, nil
	}
	if pc.promoter != nil && res.meta.ColdCopy != nil {
		if handled, covered, started := pc.promoter.startFill(res.instanceHash, state, block, last, overDownload); handled {
			return covered, started
		}
	}
	fill := state.beginFill(block, last, overDownload)
	if fill == nil {
		// Already written, or something else is writing it.
		return true, nil
	}
	var fedTP client.TokenProvider
	if pc.getFedToken() != "" {
		fedTP = pc.fedTokenAsProvider()
	}
	bf, err := NewBlockFetcherV2(pc.storage, res.instanceHash, res.pelicanURL, res.token, fedTP, pc.te,
		BlockFetcherV2Config{PrefetchSem: pc.prefetchSem})
	if err != nil {
		state.endFill(fill)
		log.Debugf("Not filling %s in the background: %v", res.instanceHash, err)
		return false, nil
	}
	log.Debugf("Filling blocks %d-%d of %s in the background", fill.start, fill.end, res.instanceHash)
	launched := pc.goFill(res.instanceHash, state, fill, func() {
		defer bf.Close()
		if err := bf.Fill(pc.downloadCtx, fill.start, fill.end); err != nil {
			log.Debugf("Background fill of blocks %d-%d of %s ended early: %v", fill.start, fill.end, res.instanceHash, err)
		}
	})
	if !launched {
		bf.Close()
		return false, nil
	}
	return true, fill.done
}

// GetSeekableReader returns a seekable reader for the full object with on-demand block fetching.
// This is designed for use with http.ServeContent which handles Range requests internally.
//
// When rangeOnly is true and the object is not yet cached, GetSeekableReader
// uses a lightweight HEAD request to initialize on-disk storage instead of
// starting a full sequential download.  This allows BlockFetcherV2 to fetch
// only the blocks the caller actually reads, avoiding a potentially expensive
// full transfer.  Callers should set rangeOnly when they know the request is
// for a sub-range of the object (e.g. an HTTP Range request).
//
// The reader reads under ctx; a caller whose ctx must outlive the reader's
// client -- because it also drives the download -- sets the client's with
// SetReadContext.
func (pc *PersistentCache) GetSeekableReader(ctx context.Context, objectPath, bearerToken string, rangeOnly bool) (*SeekableReader, *CacheMetadata, error) {
	// Retry once if the object is evicted between resolveObject and reader
	// creation.  The second pass re-resolves the object (triggering a fresh
	// download) and creates a new reader.
	const maxAttempts = 2
	for attempt := range maxAttempts {
		res, err := pc.resolveObject(ctx, objectPath, bearerToken, rangeOnly)
		if err != nil {
			return nil, nil, err
		}

		// Handle no-store streaming response
		if res.noStoreRC != nil {
			return &SeekableReader{RangeReader: newNoStoreReader(ctx, res.noStoreRC, res.noStoreMeta)}, res.noStoreMeta, nil
		}

		// Zero-byte file: nothing to read, no fetcher needed.
		if res.meta.ContentLength == 0 {
			return &SeekableReader{RangeReader: &RangeReader{
				storage:      pc.storage,
				instanceHash: res.instanceHash,
				meta:         res.meta,
				start:        0,
				end:          -1,
				position:     0,
			}}, res.meta, nil
		}

		// Objects tiered to a tiering target are proxied through a
		// seekable remote stream (no local blocks exist for them) -- unless
		// the target is cold, in which case the object is promoted back to
		// local storage and read from there as it fills.
		if target := pc.storage.getTierTarget(res.meta.StorageID); target != nil && !pc.promoteForRead(res, !rangeOnly) {
			return pc.newTierSeekableReader(ctx, target, res), res.meta, nil
		}
		pc.finishPromotionForWholeRead(res, !rangeOnly)

		rr, err := pc.newFetchingRangeReader(res, 0, res.meta.ContentLength-1)
		if err != nil {
			if attempt < maxAttempts-1 && isEvictedError(err) {
				log.Debugf("Object %s was evicted during reader setup; retrying resolution", res.instanceHash)
				continue
			}
			return nil, nil, errors.Wrap(err, "failed to create seekable reader")
		}
		rr.SetReadContext(ctx)

		return &SeekableReader{RangeReader: rr}, res.meta, nil
	}
	// Unreachable, but the compiler doesn't know the loop always returns.
	return nil, nil, errors.New("failed to create seekable reader after retry")
}

// newNoStoreReader makes the reader of a no-store response, reading under
// ctx: once ctx ends, a read blocked on the response's pipe returns, and the
// transfer writing the pipe fails (see RangeReader.SetReadContext).
func newNoStoreReader(ctx context.Context, body *noStoreBody, meta *CacheMetadata) *RangeReader {
	rr := &RangeReader{size: meta.ContentLength, noStoreReader: body}
	rr.SetReadContext(ctx)
	return rr
}

// GetRange retrieves a range of an object from the cache.  A reader that
// may wait for blocks, or fetch them, reads under ctx: once ctx ends, a Read
// waiting for a block gives up.
func (pc *PersistentCache) GetRange(ctx context.Context, objectPath, token, rangeHeader string) (io.ReadCloser, error) {
	// Retry once if the object is evicted between resolveObject and reader
	// creation.  See GetSeekableReader for a detailed explanation.
	const maxAttempts = 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err := pc.resolveObject(ctx, objectPath, token, rangeHeader != "")
		if err != nil {
			return nil, err
		}

		// Handle no-store streaming response
		if res.noStoreRC != nil {
			return newNoStoreReader(ctx, res.noStoreRC, res.noStoreMeta), nil
		}

		// Objects tiered to a tiering target stream directly from the
		// bucket (optionally limited to the requested range), unless the
		// target is cold and the object is promoted instead.
		if target := pc.storage.getTierTarget(res.meta.StorageID); target != nil && !pc.promoteForRead(res, rangeHeader == "") {
			stream := pc.openTierStream(ctx, target, res)
			if rangeHeader != "" {
				ranges, err := ParseRangeHeader(rangeHeader, res.meta.ContentLength)
				if err != nil {
					stream.Close()
					return nil, errors.Wrap(err, "invalid range header")
				}
				if len(ranges) > 0 {
					if _, err := stream.Seek(ranges[0].Start, io.SeekStart); err != nil {
						stream.Close()
						return nil, err
					}
					return &limitedReadCloser{stream: stream, remain: ranges[0].End - ranges[0].Start + 1}, nil
				}
			}
			return stream, nil
		}
		pc.finishPromotionForWholeRead(res, rangeHeader == "")

		// Handle range request
		if rangeHeader != "" {
			ranges, err := ParseRangeHeader(rangeHeader, res.meta.ContentLength)
			if err != nil {
				return nil, errors.Wrap(err, "invalid range header")
			}

			if len(ranges) > 0 {
				r := ranges[0]
				rr, err := pc.newFetchingRangeReader(res, r.Start, r.End)
				if err != nil {
					if attempt < maxAttempts-1 && isEvictedError(err) {
						log.Debugf("Object %s was evicted during reader setup; retrying resolution", res.instanceHash)
						continue
					}
					return nil, err
				}
				rr.SetReadContext(ctx)
				return rr, nil
			}
		}

		// Return full object reader.
		//
		// Unless the object is known to be complete, use a fetching
		// RangeReader, so that blocks not yet on disk are waited for (a
		// background download may be writing them) or fetched on demand.
		// That covers a download in progress (res.dl != nil) and a partly
		// cached object: one initialized by a range read, or a download
		// that stopped early and kept its whole blocks.  The plain
		// ObjectReader calls ReadBlocks directly and would fail with
		// "block N not yet downloaded" at the first missing block -- for
		// a prestage, on every attempt until the object was evicted.  An
		// object being promoted from a cold tiering target keeps its
		// completion time while it is missing blocks, so it is asked
		// about separately.
		if res.meta.ContentLength > 0 && res.meta.IsDisk() && (res.dl != nil || res.meta.Completed.IsZero() || pc.partlyPromoted(res)) {
			rr, rrErr := pc.newFetchingRangeReader(res, 0, res.meta.ContentLength-1)
			if rrErr != nil {
				if attempt < maxAttempts-1 && isEvictedError(rrErr) {
					log.Debugf("Object %s was evicted during reader setup; retrying resolution", res.instanceHash)
					continue
				}
				return nil, rrErr
			}
			rr.SetReadContext(ctx)
			return rr, nil
		}

		objReader, objErr := pc.storage.NewObjectReader(res.instanceHash)
		if objErr != nil {
			if attempt < maxAttempts-1 && isEvictedError(objErr) {
				log.Debugf("Object %s was evicted during reader setup; retrying resolution", res.instanceHash)
				continue
			}
			return nil, objErr
		}
		return objReader, nil
	}
	return nil, errors.New("failed to create reader after retry")
}

// GetMetadata returns the cache metadata for an object if it exists.
// Returns nil, nil if the object is not cached.
func (pc *PersistentCache) GetMetadata(objectPath, token string) (*CacheMetadata, error) {
	// Check authorization
	if ok, reason := pc.ac.authorize(token_scopes.Wlcg_Storage_Read, objectPath, token); !ok {
		return nil, newAuthorizationDenied(reason)
	}

	// Normalize and compute object hash
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	// Look up latest ETag for this object
	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to check ETag cache")
	}
	if !found {
		return nil, nil
	}

	// Compute file hash and check cache
	instanceHash := pc.db.InstanceHash(etag, objectHash)
	return pc.storage.GetMetadata(instanceHash)
}

// Stat returns the size of an object, querying the origin if not cached
func (pc *PersistentCache) Stat(objectPath, token string) (uint64, error) {
	return pc.stat(objectPath, token, false)
}

// StatCachedOnly returns the size of an object only if it's cached, whole.
// Returns 0, ErrNotCached if the object is not in the cache or only part of
// it is.
func (pc *PersistentCache) StatCachedOnly(objectPath, token string) (uint64, error) {
	return pc.stat(objectPath, token, true)
}

// HeadResult contains the response metadata for a HEAD request.
type HeadResult struct {
	ContentLength int64
	Meta          *CacheMetadata // non-nil when the object is cached
	// Checksums carries the object's digests for the RFC 3230 Digest header.
	// Populated from cached metadata on a hit, or from the origin's stat
	// response on a miss, so a HEAD always relays a Digest when one is known.
	Checksums []Checksum
}

// HeadObject returns metadata for an object without triggering a download.
// If the object is cached, the full CacheMetadata is returned.
// If not cached, the origin is queried via HEAD (DoStat) for the size.
func (pc *PersistentCache) HeadObject(objectPath, token string) (*HeadResult, error) {
	if ok, reason := pc.ac.authorize(token_scopes.Wlcg_Storage_Read, objectPath, token); !ok {
		return nil, newAuthorizationDenied(reason)
	}

	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to check ETag cache")
	}

	if found {
		instanceHash := pc.db.InstanceHash(etag, objectHash)
		meta, mErr := pc.storage.GetMetadata(instanceHash)
		if mErr != nil {
			return nil, errors.Wrap(mErr, "failed to check cache")
		}
		if meta != nil {
			return &HeadResult{ContentLength: meta.ContentLength, Meta: meta, Checksums: meta.Checksums}, nil
		}
	}

	// Not cached — query the origin for size and checksums so the HEAD
	// response can still carry a Digest header (clients fetch checksums via
	// HEAD before/independent of downloading).
	dUrl := *pc.directorURL
	dUrl.Path = objectPath
	dUrl.Scheme = "pelican"

	opts := []client.TransferOption{
		client.WithToken(token),
		client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode()),
		client.WithRequestChecksums(client.KnownChecksumTypes()),
	}
	if ft := pc.getFedToken(); ft != "" {
		opts = append(opts, client.WithFedToken(pc.fedTokenAsProvider()))
	}
	statInfo, err := pc.te.Stat(context.Background(), dUrl.String(), opts...)
	if err != nil {
		return nil, err
	}

	// The object isn't cached, so we leave Meta nil (no ETag/Cache-Control
	// synthesized) but still relay any origin-provided checksums as a Digest.
	return &HeadResult{
		ContentLength: statInfo.Size,
		Checksums:     statChecksumsToCache(statInfo.Checksums),
	}, nil
}

// ErrNotCached is returned when an object is not in the cache
var ErrNotCached = errors.New("object not cached")

// IsFullyCached returns true if the object at the given path is fully
// downloaded and present in the cache (metadata exists, ContentLength >= 0,
// and the download has been marked complete).
//
// When the cached entry carries Cache-Control directives and is stale,
// a revalidation request is made to the origin.  If revalidation confirms
// the same ETag (or fails gracefully, serving stale), the object is still
// considered fully cached.  If the origin provides a new version or
// responds with no-store, the method returns false so the caller falls
// through to a full download.
func (pc *PersistentCache) IsFullyCached(ctx context.Context, objectPath, token string) bool {
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil || !found {
		return false
	}

	instanceHash := pc.db.InstanceHash(etag, objectHash)
	meta, err := pc.storage.GetMetadata(instanceHash)
	if err != nil || meta == nil {
		return false
	}

	if meta.ContentLength < 0 || meta.Completed.IsZero() {
		return false
	}

	// An object on a cold tiering target, or still being promoted back from
	// one, is cached but not where a prestage means it to be: reading it
	// brings it to local storage.
	if pc.storage.isColdTarget(meta.StorageID) {
		return false
	}
	if meta.ColdCopy != nil {
		if complete, err := pc.storage.IsComplete(instanceHash); err != nil || !complete {
			return false
		}
	}

	// Check whether the cached entry is stale.  IsStale handles both
	// explicit Cache-Control directives (max-age, no-cache, etc.) and
	// objects without directives (uses DefaultFreshness / Expires).
	ccDirectives := meta.GetCacheDirectives()
	if ccDirectives.IsStale(meta.LastValidated) {
		namespaceID := pc.getNamespaceID(ctx, objectPath)
		newHash, _, rv, rErr := pc.revalidateObject(ctx, instanceHash, objectHash, pelicanURL, namespaceID, token, meta)
		if rErr != nil {
			return false
		}
		if rv != nil && rv.noStoreReader != nil {
			// Origin now says no-store; discard the stream.
			rv.noStoreReader.Close()
			return false
		}
		// A new ETag means a new version is being downloaded — not
		// yet fully cached.  Same hash (including stale fallback)
		// means the existing data is still valid.
		return newHash == instanceHash
	}

	return true
}

// ErrInitNoStore is a sentinel error returned by initObjectFromStat when
// the origin's Cache-Control indicates the response must not be stored.
// The caller should fall back to a full streaming download via downloadObject.
var ErrInitNoStore = errors.New("object must not be stored (no-store/no-cache/private)")

// stat returns the size of an object
func (pc *PersistentCache) stat(objectPath, token string, cachedOnly bool) (uint64, error) {
	// Check authorization
	if ok, reason := pc.ac.authorize(token_scopes.Wlcg_Storage_Read, objectPath, token); !ok {
		return 0, newAuthorizationDenied(reason)
	}

	// Normalize and compute object hash
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	// Look up latest ETag for this object
	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil {
		return 0, errors.Wrap(err, "failed to check ETag cache")
	}

	if found {
		// Compute file hash and check cache
		instanceHash := pc.db.InstanceHash(etag, objectHash)
		meta, mErr := pc.storage.GetMetadata(instanceHash)
		if mErr != nil {
			return 0, errors.Wrap(mErr, "failed to check cache")
		}
		// For a cached-only stat (Cache-Control: only-if-cached) the object
		// must be stored whole.  A partly cached one -- initialized by a
		// range read, a download in progress, or one that stopped early and
		// kept its whole blocks -- is not a stored response: serving it would
		// fetch the missing blocks from the origin, which the client asked
		// not to happen.  And a size not yet known is no size at all.
		if meta != nil && meta.ContentLength >= 0 && (!cachedOnly || !meta.Completed.IsZero()) {
			return uint64(meta.ContentLength), nil
		}
	}

	// Not in cache
	if cachedOnly {
		return 0, ErrNotCached
	}

	// Query origin via the director's origin endpoint
	dUrl := *pc.directorURL
	dUrl.Path = objectPath
	dUrl.Scheme = "pelican"

	opts := []client.TransferOption{client.WithToken(token), client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode())}
	if ft := pc.getFedToken(); ft != "" {
		opts = append(opts, client.WithFedToken(pc.fedTokenAsProvider()))
	}
	statInfo, err := pc.te.Stat(context.Background(), dUrl.String(), opts...)
	if err != nil {
		return 0, err
	}

	return uint64(statInfo.Size), nil
}

// initObjectFromStat performs a lightweight HEAD request to the origin to
// obtain metadata (ETag, Size, LastModified) and initializes on-disk storage
// with an empty block bitmap.  This is the fast path for range-on-miss:
// instead of starting a full sequential download, we only need metadata so
// that BlockFetcherV2 can fetch the requested blocks on demand.
//
// Concurrent callers for the same objectHash are deduplicated via a
// singleflight group so that only one stat + storage init runs; the
// others reuse the result.
//
// Returns ErrInitNoStore if the origin's response headers indicate the
// object must not be cached — the caller should fall back to downloadObject.
func (pc *PersistentCache) initObjectFromStat(
	ctx context.Context,
	pelicanURL string, objectHash ObjectHash,
	namespaceID NamespaceID,
	token string,
) (InstanceHash, *CacheMetadata, error) {
	v, err, _ := pc.initGroup.Do(string(objectHash), func() (interface{}, error) {
		result, err := pc.doInitObjectFromStat(ctx, pelicanURL, objectHash, namespaceID, token)
		if err != nil {
			return nil, err
		}
		return result, nil
	})
	if err != nil {
		return "", nil, err
	}
	result := v.(*initResult)
	return result.instanceHash, result.meta, nil
}

// doInitObjectFromStat is the non-deduplicated implementation called by
// initObjectFromStat via singleflight.
func (pc *PersistentCache) doInitObjectFromStat(
	ctx context.Context,
	pelicanURL string, objectHash ObjectHash,
	namespaceID NamespaceID,
	token string,
) (*initResult, error) {
	// Build a pelican:// URL routed through the director's origin endpoint
	dUrl, err := url.Parse(pelicanURL)
	if err != nil {
		return nil, errors.Wrap(err, "invalid source URL")
	}
	dUrl.Scheme = "pelican"

	opts := []client.TransferOption{client.WithToken(token), client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode())}
	if ft := pc.getFedToken(); ft != "" {
		opts = append(opts, client.WithFedToken(pc.fedTokenAsProvider()))
	}
	statInfo, err := pc.te.Stat(ctx, dUrl.String(), opts...)
	if err != nil {
		return nil, errors.Wrap(err, "stat failed for range-on-miss")
	}
	// The stat already knows; refusing here costs nothing and keeps a
	// collection from being initialized as an object on disk.
	if statInfo.IsCollection {
		return nil, errors.Errorf("%s is a collection and cannot be cached as an object", pelicanURL)
	}

	etag := statInfo.ETag
	instanceHash := pc.db.InstanceHash(etag, objectHash)

	// If storage already exists (e.g. concurrent request created it), reuse it
	existingMeta, err := pc.storage.GetMetadata(instanceHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to check existing storage")
	}
	if existingMeta != nil {
		return &initResult{instanceHash: instanceHash, meta: existingMeta}, nil
	}

	// Initialize disk storage with empty block bitmap
	storageID := pc.eviction.ChooseDiskStorage()
	meta, err := pc.storage.InitDiskStorage(ctx, instanceHash, statInfo.Size, storageID, namespaceID)
	if err != nil {
		return nil, errors.Wrap(err, "failed to init disk storage for range-on-miss")
	}

	// Usage was charged in InitDiskStorage; bump the in-memory counter
	// so the eviction manager can trigger if needed.
	pc.eviction.NoteUsageIncrease(storageID, CalculateFileSize(statInfo.Size))

	meta.ETag = etag
	meta.LastModified = statInfo.ModTime
	meta.SourceURL = pelicanURL
	meta.NamespaceID = namespaceID
	meta.LotID = pc.lotIDOf(namespaceID)
	meta.ContentType = "application/octet-stream"
	meta.LastValidated = time.Now()
	meta.EnsureExpires()

	// A zero-byte file has zero blocks — it is "fully downloaded"
	// immediately.  Mark it complete so Age is returned right away.
	if statInfo.Size == 0 {
		meta.Completed = time.Now()
	}

	if err := pc.storage.MergeMetadata(instanceHash, meta); err != nil {
		// A concurrent downloadObject may have initialized storage for the
		// same instanceHash between our GetMetadata check and now, causing
		// a set-once DataKey conflict.  Re-read the metadata; if it exists,
		// the object is being handled by the other path — return it.
		if existing, getErr := pc.storage.GetMetadata(instanceHash); getErr == nil && existing != nil {
			log.Debugf("initObjectFromStat: concurrent init detected for %s, reusing existing metadata", instanceHash)
			return &initResult{instanceHash: instanceHash, meta: existing}, nil
		}
		return nil, errors.Wrap(err, "failed to set metadata for range-on-miss")
	}

	// Map objectHash → ETag so subsequent lookups find this instance
	if err := pc.db.SetLatestETag(objectHash, etag, time.Now()); err != nil {
		log.Warnf("Failed to update ETag table for range-on-miss: %v", err)
	}

	log.Debugf("initObjectFromStat: initialized storage for %s (size=%d, etag=%q)",
		instanceHash, statInfo.Size, etag)
	return &initResult{instanceHash: instanceHash, meta: meta}, nil
}

// revalidateObject checks whether a cached object is stale and, if so,
// triggers a single revalidation.  Multiple concurrent callers for the same
// objectHash share one in-flight revalidation via singleflight — the first
// caller does the work and subsequent callers block until it completes.
//
// If the object is fresh (or has no cache-control directives), the method
// returns the original instanceHash and metadata unchanged.
//
// Returns:
//   - instanceHash: the (possibly new) instanceHash after revalidation
//   - meta: updated metadata
//   - rv: non-nil only when the origin responds with no-store (caller must
//     handle the streaming reader)
//   - err: non-nil only on unrecoverable errors; failed revalidations serve
//     stale data silently
func (pc *PersistentCache) revalidateObject(
	ctx context.Context,
	instanceHash InstanceHash, objectHash ObjectHash, pelicanURL string,
	namespaceID NamespaceID,
	token string,
	meta *CacheMetadata,
) (InstanceHash, *CacheMetadata, *revalidation, error) {
	// Check whether staleness revalidation is needed at all.
	// IsStale handles both explicit Cache-Control directives (max-age,
	// no-cache, etc.) and objects without directives (via DefaultFreshness).
	ccDirectives := meta.GetCacheDirectives()
	if !ccDirectives.IsStale(meta.LastValidated) {
		return instanceHash, meta, nil, nil
	}

	log.Debugf("Cached object %s is stale (validated %v), revalidating", instanceHash, meta.LastValidated)

	// ---- singleflight deduplication ----
	ch := pc.revalGroup.DoChan(string(objectHash), func() (interface{}, error) {
		newHash, dl, dlErr := pc.downloadObject(ctx, pelicanURL, objectHash, namespaceID, token)

		if errors.Is(dlErr, ErrNoStore) && dl != nil && dl.noStoreReader != nil {
			return &revalResult{
				noStoreReader: dl.noStoreReader,
				noStoreMeta:   dl.noStoreMeta,
			}, nil
		}
		if errors.Is(dlErr, ErrNoStoreRetry) {
			return nil, ErrNoStoreRetry
		}

		if dlErr == nil && newHash != "" {
			if newHash != instanceHash {
				log.Debugf("Revalidation fetched new version %s (was %s)", newHash, instanceHash)
				newMeta, getErr := pc.storage.GetMetadata(newHash)
				if getErr != nil || newMeta == nil {
					return &revalResult{stale: true}, nil
				}
				return &revalResult{instanceHash: newHash, meta: newMeta}, nil
			}
			// Same ETag — update LastValidated to extend freshness.
			meta.LastValidated = time.Now()
			revalMeta := &CacheMetadata{LastValidated: meta.LastValidated}
			if setErr := pc.storage.MergeMetadata(instanceHash, revalMeta); setErr != nil {
				log.Warnf("Failed to update LastValidated: %v", setErr)
			}
			return &revalResult{instanceHash: instanceHash, meta: meta}, nil
		}

		if dlErr != nil {
			log.Debugf("Revalidation failed for %s, serving stale: %v", instanceHash, dlErr)
		}
		return &revalResult{stale: true}, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			if errors.Is(res.Err, ErrNoStoreRetry) {
				return "", nil, nil, ErrNoStoreRetry
			}
			return "", nil, nil, res.Err
		}
		result := res.Val.(*revalResult)
		if result.stale {
			return instanceHash, meta, nil, nil
		}
		if result.noStoreReader != nil {
			if res.Shared {
				// Waiter — cannot consume the same reader; caller must retry.
				return "", nil, nil, ErrNoStoreRetry
			}
			return "", nil, &revalidation{
				noStoreReader: result.noStoreReader,
				noStoreMeta:   result.noStoreMeta,
			}, nil
		}
		return result.instanceHash, result.meta, nil, nil
	case <-ctx.Done():
		return "", nil, nil, ctx.Err()
	}
}

// downloadObject downloads an object from the origin and returns the resulting instanceHash.
// The objectHash identifies the logical object (URL); the returned instanceHash includes the ETag.
// When the origin responds with Cache-Control: no-store, the returned error is ErrNoStore
// and the *persistentDownload contains the buffered response data in noStoreData/noStoreMeta.
func (pc *PersistentCache) downloadObject(ctx context.Context, pelicanURL string, objectHash ObjectHash, namespaceID NamespaceID, token string) (InstanceHash, *persistentDownload, error) {
	pc.activeDownloadsMu.Lock()

	// Check if download is already in progress (keyed by objectHash, not instanceHash)
	if dl, exists := pc.activeDownloads[objectHash]; exists {
		waiter := make(chan error, 1)
		dl.mu.Lock()
		if dl.done {
			instanceHash := dl.instanceHash
			err := dl.err
			dl.mu.Unlock()
			pc.activeDownloadsMu.Unlock()
			if errors.Is(err, ErrNoStore) {
				// Stream already consumed by first caller — tell this
				// caller to start its own download.
				return "", nil, ErrNoStoreRetry
			}
			return instanceHash, dl, err
		}
		dl.waiters = append(dl.waiters, waiter)
		dlRef := dl // Keep reference to download
		dl.mu.Unlock()
		pc.activeDownloadsMu.Unlock()

		select {
		case err := <-waiter:
			// Read instanceHash from our reference (no need to look up again)
			dlRef.mu.Lock()
			instanceHash := dlRef.instanceHash
			dlRef.mu.Unlock()
			if errors.Is(err, ErrNoStore) {
				// Stream already consumed by first caller — retry.
				return "", nil, ErrNoStoreRetry
			}
			return instanceHash, dlRef, err
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}

	// Create new download (keyed by objectHash)
	dl := &persistentDownload{
		objectHash:     objectHash,
		sourceURL:      pelicanURL,
		namespaceID:    namespaceID,
		completionDone: make(chan struct{}),
	}
	pc.activeDownloads[objectHash] = dl
	pc.activeDownloadsMu.Unlock()

	// Find out whether the source is a collection, because the answer decides
	// whether what comes back may be written to disk. An export with Listings
	// enabled serves an index for a collection, which is worth passing on to
	// whoever asked but must never become this path's stored object --
	// every later request would then be served the index.
	//
	// Deliberately after the mutex is released: this is a round trip to the
	// origin, and holding the download registry across it would stall every
	// other cache miss in the process behind one stat.
	dl.forceNoStore = pc.sourceIsCollection(ctx, pelicanURL, token)

	// Perform download (this will set dl.instanceHash and dl.etag)
	err := pc.performDownload(ctx, dl, token)

	// Ensure completionDone is closed on error/no-store paths so that
	// the deferred cleanup goroutine (and invalidateCachedObject waiters)
	// don't block forever.  For successful inline downloads, performDownload
	// already closed it; for disk mode, completeDownload handles it.
	if err != nil && !errors.Is(err, ErrNoStore) {
		close(dl.completionDone)
	}

	// Notify waiters
	dl.mu.Lock()
	dl.done = true
	dl.err = err
	for _, w := range dl.waiters {
		w <- err
	}
	dl.mu.Unlock()

	// Defer cleanup of the active download entry until background
	// completion finishes.  This keeps the entry (with dl.done == true)
	// in the map so that invalidateCachedObject can find and wait on
	// completionDone, and concurrent GETs for the same object still
	// benefit from deduplication.
	go func() {
		<-dl.completionDone
		pc.activeDownloadsMu.Lock()
		delete(pc.activeDownloads, objectHash)
		pc.activeDownloadsMu.Unlock()
	}()

	if errors.Is(err, ErrNoStore) {
		return "", dl, err
	}
	return dl.instanceHash, dl, err
}

// performDownload actually downloads the object without a prior stat.
// It starts the download and uses early metadata from response headers to decide
// between inline (small files) and disk-based (large files) storage.
func (pc *PersistentCache) performDownload(ctx context.Context, dl *persistentDownload, token string) error {
	sourceURL, err := url.Parse(dl.sourceURL)
	if err != nil {
		return errors.Wrap(err, "invalid source URL")
	}

	// By default, route the request through the director's origin endpoint so
	// that the director redirects us to the origin.  The client's cache mode
	// (see useEmbeddedCacheMode) causes queryDirector to use the
	// /api/v1.0/director/origin/ prefix, avoiding the need for the origin to
	// have the DirectReads capability.  In site-local mode embedded mode is
	// disabled and the director instead redirects us to other caches.
	sourceURL.Scheme = "pelican"

	// Pass the user token and federation token as separate options.
	// The client sends the user token via Authorization header (which the
	// director copies to the authz query param on redirect) and the
	// federation token as access_token query param on the origin URL.
	userToken := token
	var fedTP client.TokenProvider
	if pc.getFedToken() != "" {
		fedTP = pc.fedTokenAsProvider()
	}

	// Build a per-download progress callback that includes the source URL
	// and the client's request ID (X-Pelican-JobId) for structured logging.
	progressFields := log.Fields{
		"url": sourceURL.String(),
	}
	if reqId, ok := client.RequestIdFromContext(ctx); ok {
		progressFields["reqId"] = reqId
	}
	progressCallback := func(path string, downloaded int64, size int64, completed bool) {
		log.WithFields(progressFields).WithFields(log.Fields{
			"path":       path,
			"downloaded": downloaded,
			"size":       size,
			"completed":  completed,
		}).Debug("Transfer progress")
	}

	// Create per-request transfer client
	tc, err := pc.te.NewClient(client.WithAcquireToken(false), client.WithCallback(progressCallback), client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode()))
	if err != nil {
		return errors.Wrap(err, "failed to create transfer client")
	}
	// tc ownership: if we hand off to the fetcher (AdoptTransfer), it takes
	// over closing tc.  Otherwise we must close it ourselves before returning.
	tcHandedOff := false
	defer func() {
		if !tcHandedOff {
			tc.Close()
		}
	}()

	// Create a channel to receive early metadata (size, ETag) before body transfer
	metadataChan := make(chan client.TransferMetadata, 1)

	// Create a decision writer that buffers data until we know the size
	dw := newDecisionWriter(pc, dl)
	// A fetcher that adopts the transfer releases the download's write
	// fence when the transfer ends; otherwise it is released here.
	defer func() {
		if !tcHandedOff {
			dw.releaseFence()
		}
	}()

	// Once the object is marked as downloading (markDownloading, below),
	// readers that find it -- through this download, or as a cache hit
	// once the latest-ETag mapping is stored -- wait in WaitForBlock for
	// the download to write their blocks, and only ClearDownloading ends
	// that wait.  The fetcher that adopts the transfer clears it when the
	// transfer ends (see endAdoptedDownload); on every way out that never
	// got that far, it is cleared here, or those readers would wait until
	// their own contexts ended.  The state marked is the download's own --
	// the one its writer publishes blocks to -- and that state is the one
	// cleared, never one looked up by hash afterwards: by then the object
	// may have been deleted and the same version fetched again under the
	// same hash, and the new instance's mark is its own download's.
	var downloadingState *ObjectBlockState
	markDownloading := func() {
		if state := dw.diskState(); state != nil {
			state.SetDownloading()
			downloadingState = state
		}
	}
	defer func() {
		if downloadingState != nil && !tcHandedOff {
			downloadingState.ClearDownloading()
			cacheDownloadHandOffFailuresTotal.Inc()
		}
	}()

	// Derive a per-download context from the cache-wide downloadCtx.
	// PersistentCache.Close() cancels downloadCtx which cascades to all
	// per-download contexts.  The fetcher's idle timeout (in
	// AdoptTransfer) can also cancel this individual context when no
	// clients remain.
	dlCtx, dlCancel := context.WithCancel(pc.downloadCtx)
	dl.cancelFn = dlCancel
	// A transfer that nothing adopts is stopped on the way out: otherwise
	// one whose hand-off failed runs on -- from a stalled origin, until the
	// cache closes -- writing into a writer nothing will finish.
	defer func() {
		if !tcHandedOff {
			dlCancel()
		}
	}()
	transferOpts := []client.TransferOption{
		client.WithToken(userToken),
		client.WithWriter(dw),
		client.WithMetadataChannel(metadataChan),
	}
	if dl.forceNoStore {
		// The source is a collection, so this response is passed through and
		// never stored -- nothing will ever compare a digest against it. The
		// origin may also refuse to produce one: XRootD does not answer
		// Want-Digest for a collection, leaving the request to sit until the
		// response header timeout, with the client that asked for the listing
		// waiting the whole time.
		transferOpts = append(transferOpts, client.WithSkipChecksums())
	}
	if fedTP != nil {
		transferOpts = append(transferOpts, client.WithFedToken(fedTP))
	}
	// Propagate the client's request ID (X-Pelican-JobId) so the origin
	// can correlate cache-miss fetches with the original client request.
	if reqId, ok := client.RequestIdFromContext(ctx); ok {
		transferOpts = append(transferOpts, client.WithRequestId(reqId))
	}
	tj, err := tc.NewTransferJob(dlCtx, sourceURL, "", false, false, transferOpts...)
	if err != nil {
		return errors.Wrap(err, "failed to create transfer job")
	}

	if err := tc.Submit(tj); err != nil {
		return errors.Wrap(err, "failed to submit transfer job")
	}

	// Wait for metadata or transfer completion
	var metadata client.TransferMetadata
	var metadataReceived bool

	// Channel to receive transfer results.
	// This goroutine terminates when tc.Results() is closed by tc.Close().
	resultChan := make(chan *client.TransferResults, 1)
	tjID := tj.ID()
	pc.egrp.Go(func() error {
		results := tc.Results()
		for result := range results {
			if result.ID() == tjID {
				resultChan <- &result
				return nil
			}
		}
		resultChan <- nil
		return nil
	})

	// awaitResult returns the transfer's result, waiting for it the first
	// time it is asked for: the forwarder above sends exactly one, and more
	// than one path below may want it.
	var result *client.TransferResults
	var resultReceived bool
	awaitResult := func() *client.TransferResults {
		if !resultReceived {
			result = <-resultChan
			resultReceived = true
		}
		return result
	}

	// Wait for either metadata or result (whichever comes first).
	// We watch both the request context and the download context so that
	// PersistentCache.Close() (which cancels downloadCtx) can abort the
	// metadata wait promptly.
	select {
	case metadata = <-metadataChan:
		metadataReceived = true
		etag := metadata.ETag
		if etag == "" {
			etag = "(none)"
		}
		log.WithFields(log.Fields{
			"objectSize": metadata.ObjectSize,
			"etag":       etag,
			"url":        sourceURL.String(),
		}).Debug("Received early metadata")
	case result = <-resultChan:
		// Transfer completed before we got metadata (shouldn't happen for successful transfers)
		resultReceived = true
		if err := transferResultErr(result); err != nil {
			return err
		}
		// If we got here without metadata, the transfer completed very quickly
		// Check the decision writer's buffer for size
	case <-ctx.Done():
		return ctx.Err()
	case <-pc.downloadCtx.Done():
		return pc.downloadCtx.Err()
	}

	// Use metadata to compute instanceHash and make storage decision
	if metadataReceived {
		dl.etag = metadata.ETag
		dl.etagObserved = time.Now()
		dl.lastModified = metadata.LastModified
		dl.cacheControl = metadata.CacheControl
		dl.instanceHash = pc.db.InstanceHash(dl.etag, dl.objectHash)

		// Parse Cache-Control directives to decide whether to persist
		ccDirectives := ParseCacheControl(dl.cacheControl)

		// Check if object with this ETag already exists (only relevant for storable responses)
		if ccDirectives.ShouldStore() && !dl.forceNoStore {
			existingMeta, err := pc.storage.GetMetadata(dl.instanceHash)
			if err != nil {
				log.Warnf("Failed to check existing metadata: %v", err)
			}
			if existingMeta != nil {
				// Object already exists - cancel the download and use cached version
				log.Debugf("performDownload: Object with ETag %q already cached, skipping download", dl.etag)
				if err := pc.db.SetLatestETag(dl.objectHash, dl.etag, dl.etagObserved); err != nil {
					log.Warnf("Failed to update ETag table: %v", err)
				}
				// Signal the writer to discard data
				dw.SetDiscard()
				// Wait for transfer to complete (it may error due to discard, that's ok)
				<-resultChan
				close(dl.completionDone)
				return nil
			}
		} else {
			// Origin says not to store — stream directly to the caller via
			// an io.Pipe instead of buffering the entire response in memory
			// (which could OOM on large objects).
			if dl.forceNoStore {
				log.Debugln("performDownload: source is a collection — serving it through without persisting")
			} else {
				log.Debugf("performDownload: Origin sent Cache-Control %q — will not persist", dl.cacheControl)
			}

			pr, pw := io.Pipe()
			buffered := dw.SetPipeMode(pw)

			// Combine any data buffered before the decision with the pipe.
			// This avoids writing into the pipe before a consumer is reading
			// (io.Pipe is unbuffered, so that would deadlock).
			dl.noStoreReader = newNoStoreBody(buffered, pr, dlCancel)
			dl.noStoreMeta = &CacheMetadata{
				ETag:          dl.etag,
				LastModified:  dl.lastModified,
				ContentType:   "application/octet-stream",
				ContentLength: metadata.ObjectSize,
				SourceURL:     dl.sourceURL,
				NamespaceID:   dl.namespaceID,
				LotID:         pc.lotIDOf(dl.namespaceID),
			}
			dl.noStoreMeta.SetCacheControl(dl.cacheControl)

			// Spawn a background goroutine to finish receiving the transfer
			// and close the pipe writer when done.  The caller reads from pr.
			if !pc.whileOpen(func() {
				pc.downloadWg.Add(1)
				pc.egrp.Go(func() error {
					defer pc.downloadWg.Done()
					defer tc.Close()
					defer close(dl.completionDone)
					if err := transferResultErr(awaitResult()); err != nil {
						pw.CloseWithError(err)
					} else {
						pw.Close()
					}
					return nil
				})
			}) {
				pw.CloseWithError(errCacheClosing)
				return errCacheClosing
			}
			tcHandedOff = true

			return ErrNoStore
		}

		// Make storage decision based on size.
		// metadata.ObjectSize == -1 means the origin used chunked encoding
		// (no Content-Length).  In that case we defer the decision:
		// block until enough data has been buffered to decide, or
		// the transfer finishes (whichever comes first).
		if metadata.ObjectSize < 0 {
			select {
			case <-dw.ThresholdReady():
				// Buffer reached InlineMaxBytes while transfer is still
				// ongoing → disk mode with unknown final size.
				log.Debugf("performDownload: Unknown size reached threshold — using disk mode")
				if err := dw.SetDiskMode(ctx, -1); err != nil {
					return errors.Wrap(err, "failed to set disk mode for unknown size")
				}
				markDownloading()

				// The origin used chunked encoding (no Content-Length header),
				// so the real size is unknown.  Issue a HEAD (stat) request to
				// learn the Content-Length before creating the block fetcher.
				// This lets concurrent readers proceed immediately with a known
				// size instead of blocking for the entire download.
				statOpts := []client.TransferOption{
					client.WithToken(userToken),
					client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode()),
				}
				if fedTP != nil {
					statOpts = append(statOpts, client.WithFedToken(fedTP))
				}
				if statInfo, statErr := pc.te.Stat(ctx, sourceURL.String(), statOpts...); statErr == nil && statInfo.Size > 0 {
					// Verify that the HEAD and GET responses refer to the
					// same object version before trusting the reported size.
					if statInfo.ETag != "" && dl.etag != "" && statInfo.ETag != dl.etag {
						log.Warnf("performDownload: ETag mismatch between GET (%s) and HEAD (%s) for %s; ignoring HEAD size", dl.etag, statInfo.ETag, dl.objectHash)
					} else {
						log.Debugf("performDownload: HEAD stat returned size %d for %s", statInfo.Size, dl.objectHash)
						sizeMeta := &CacheMetadata{ContentLength: statInfo.Size}
						if mergeErr := dw.mergeDiskMetadata(sizeMeta); mergeErr != nil {
							log.Warnf("Failed to update content length from HEAD: %v", mergeErr)
						} else {
							// Invalidate the diskCrypto cache so that the
							// block fetcher and concurrent readers see the
							// updated ContentLength instead of -1.
							pc.storage.diskCrypto.Delete(dl.instanceHash)
						}
					}
				} else if statErr != nil {
					log.Debugf("performDownload: HEAD stat failed for %s (proceeding with unknown size): %v", dl.objectHash, statErr)
				}
			case result = <-resultChan:
				// Transfer finished before reaching the threshold.
				// All data is in the decisionWriter's buffer.
				resultReceived = true
				if err := transferResultErr(result); err != nil {
					return err
				}
				actualSize := int64(dw.BufferLen())
				log.Debugf("performDownload: Unknown size transfer completed — %d bytes, using inline", actualSize)
				if err := dw.SetInlineMode(ctx, actualSize); err != nil {
					return errors.Wrap(err, "failed to set inline mode for deferred decision")
				}
				return finishInlineDownload(dl, dw, result, -1)
			case <-ctx.Done():
				return ctx.Err()
			case <-pc.downloadCtx.Done():
				return pc.downloadCtx.Err()
			}
		} else if metadata.ObjectSize < int64(pc.storage.InlineMaxBytes()) {
			// Small file - use inline storage
			if err := dw.SetInlineMode(ctx, metadata.ObjectSize); err != nil {
				return errors.Wrap(err, "failed to set inline mode")
			}
		} else {
			// Large file - use disk storage
			if err := dw.SetDiskMode(ctx, metadata.ObjectSize); err != nil {
				return errors.Wrap(err, "failed to set disk mode")
			}
			// Mark the shared block state as having an active download so
			// that concurrent readers wait for blocks instead of starting
			// duplicate range downloads from the origin.
			markDownloading()
		}
	} else {
		// No metadata received — the transfer completed before the origin
		// sent response headers (should be rare).  All data is already in
		// the decisionWriter's buffer, so decide based on actual size.
		dl.etag = ""
		dl.instanceHash = pc.db.InstanceHash(dl.etag, dl.objectHash)
		bufLen := int64(dw.BufferLen())
		if bufLen < int64(pc.storage.InlineMaxBytes()) {
			if err := dw.SetInlineMode(ctx, bufLen); err != nil {
				return errors.Wrap(err, "failed to set inline mode")
			}
		} else {
			if err := dw.SetDiskMode(ctx, bufLen); err != nil {
				return errors.Wrap(err, "failed to set disk mode")
			}
			markDownloading()
		}
	}

	// For inline (small-file) mode, complete synchronously — the data is tiny
	// and the caller needs metadata to be available immediately after
	// downloadObject returns.
	if dw.inlineMode {
		size := int64(-1)
		if metadataReceived {
			size = metadata.ObjectSize
		}
		return finishInlineDownload(dl, dw, awaitResult(), size)
	}

	// Store the ETag mapping eagerly so that concurrent and subsequent
	// requests can find this object in the cache immediately.  Without
	// this, there is a race: the HTTP handler can finish serving the
	// response (all blocks read via the fetcher) before AdoptTransfer's
	// onComplete callback stores the ETag, causing the next request to
	// see a cache miss and re-download from origin.  The onComplete
	// callback still calls SetLatestETag (idempotent), which is fine.
	if err := pc.db.SetLatestETag(dl.objectHash, dl.etag, dl.etagObserved); err != nil {
		log.Warnf("Failed to store early ETag mapping for disk download: %v", err)
	}

	// For disk (large-file) mode, hand off the in-flight transfer to a
	// BlockFetcherV2.  The fetcher wraps the decisionWriter's BlockWriter
	// with chunk-notification and ETA tracking, drives the transfer to
	// completion via its idle-timeout loop, and can serve on-demand range
	// fetches for blocks ahead of the sequential position.
	if pc.beforeHandOff != nil {
		pc.beforeHandOff(dl)
	}
	fetcher, fetcherErr := NewBlockFetcherV2(
		pc.storage, dl.instanceHash, dl.sourceURL, userToken, fedTP, pc.te,
		BlockFetcherV2Config{PrefetchSem: pc.prefetchSem},
	)
	if fetcherErr != nil {
		return errors.Wrap(fetcherErr, "failed to create block fetcher for handoff")
	}
	if fetcher.blockState != downloadingState {
		// The object was deleted since the download made its writer, and
		// perhaps fetched again: the fetcher holds another instance's
		// block state, whose readers it would keep waiting for this
		// download's blocks, which go nowhere.
		fetcher.Close()
		return errors.Wrap(errInstanceDeleted, "failed to create block fetcher for handoff")
	}
	dl.fetcher = fetcher

	if resultReceived {
		// The transfer already reported (before its metadata); hand that
		// result on rather than leave the fetcher waiting for another.
		resultChan = make(chan *client.TransferResults, 1)
		resultChan <- result
	}

	// The fetcher releases the download's fence only after the exit
	// function returns, so endAdoptedDownload drops the object through it.
	fence := dw.diskFence()
	if !pc.whileOpen(func() {
		fetcher.AdoptTransfer(dlCtx, dl.cancelFn, tc, dw, resultChan, pc.egrp, &pc.downloadWg,
			func(err error) { pc.endAdoptedDownload(dl, fence, downloadingState, err) })
	}) {
		fetcher.Close()
		return errCacheClosing
	}
	tcHandedOff = true

	return nil
}

// endAdoptedDownload finishes a whole-object download that a fetcher adopted,
// once its transfer has ended in err (nil on success).
//
// sharedState is the block state the download marked as downloading -- its
// own instance's -- and fence its membership of the instance's write fence,
// still held.  The download's verdict touches only its own instance: if
// that has been deleted while the download ran, and perhaps the same
// version fetched again under the same hash, the new instance is neither
// deleted nor condemned, and its downloading mark, which is its own
// download's, stays.
func (pc *PersistentCache) endAdoptedDownload(dl *persistentDownload, fence *writeFence, sharedState *ObjectBlockState, err error) {
	defer close(dl.completionDone)
	var bad bool
	var reason condemnReason
	if err != nil {
		bad, reason = pc.adoptedTransferDataIsBad(dl.instanceHash, err)
	}
	if bad {
		// Mark the object bad before waking anyone: a reader waiting for a
		// block the download never wrote wakes on ClearDownloading, and
		// must find the reason rather than start a fetch of its own into
		// an instance about to be deleted.  Readers that came through the
		// download see completionErr; readers that joined it as a cache
		// hit hold only the block state.
		dl.completionErr.Store(err)
		if sharedState != nil {
			sharedState.condemn(err)
		}
	}
	if sharedState != nil {
		sharedState.ClearDownloading()
	}
	if err == nil {
		return
	}
	if !bad {
		// The transfer stopped early for a reason that says nothing
		// against the data -- cancelled because no reader remained, the
		// connection broke, or the cache is shutting down -- and the
		// writer kept the whole blocks already written, dropping only the
		// fragment after them.  They are good data, so the object stays,
		// partly cached, and later reads fetch the rest by range like any
		// other partial object.  No error is recorded either: a reader
		// still attached fetches its missing blocks the same way, so the
		// failure is not its to report.
		log.Debugf("Download of %s stopped early (%v); keeping the blocks already written",
			dl.instanceHash, err)
		recordDownloadStop(err, pc.shuttingDown(), false)
		return
	}
	// The bytes themselves are suspect, or the object can never be
	// completed: tear it down so it is not served, and so the next request
	// misses and fetches the object from the origin again.  Delete also
	// drops the latest-ETag mapping -- but only if it still names this
	// version: a request may meanwhile have found a newer one, whose
	// mapping must stay.
	dropped, delErr := pc.storage.deleteAsWriter(fence)
	if delErr != nil {
		log.Warnf("Failed to evict instance %s after a failed download (%v); until it is, every request for it fails: %v",
			dl.instanceHash, err, delErr)
	} else if !dropped {
		log.Debugf("Not evicting %s after a failed download (%v): it was deleted while it was being downloaded",
			dl.instanceHash, err)
	}
	// Counted as condemned only if this download dropped the object: one
	// deleted while it ran -- by another transfer's verdict, say -- is not
	// this download's to condemn.
	recordDownloadStop(err, pc.shuttingDown(), dropped)
	if dropped {
		recordCondemned(condemnedByDownload, reason)
	}
}

// shuttingDown reports whether the cache's downloads have been cancelled
// for its shutdown.  It is exact where the closed flag is not: at process
// shutdown the parent context cancels the downloads before Close runs.
func (pc *PersistentCache) shuttingDown() bool {
	return pc.downloadCtx != nil && pc.downloadCtx.Err() != nil
}

// transferResultErr is the error a transfer's result reports.  A nil result
// -- the transfer client went away without reporting the job, which
// performDownload forwards as nil -- is errAdoptedTransferUnreported: it says
// nothing about whether the body arrived whole, so it is never a success.
func transferResultErr(result *client.TransferResults) error {
	if result == nil {
		return errAdoptedTransferUnreported
	}
	return result.Error
}

// finishInlineDownload stores a small object held in memory once its transfer
// has reported -- unless the transfer failed, never reported, or delivered
// other than size bytes (when the size is known; -1 if not).  Storing it
// otherwise would make the object complete at whatever length its input
// happened to stop.
func finishInlineDownload(dl *persistentDownload, dw *decisionWriter, result *client.TransferResults, size int64) error {
	if err := transferResultErr(result); err != nil {
		return err
	}
	if got := int64(dw.BufferLen()); size >= 0 && got != size {
		return errors.Errorf("the transfer delivered %d bytes of an object of %d", got, size)
	}
	dl.checksums = clientChecksumsToCache(result)
	if err := dw.Finalize(dl); err != nil {
		return errors.Wrap(err, "failed to finalize inline storage")
	}
	close(dl.completionDone)
	return nil
}

// adoptedTransferDataIsBad reports whether a download that ended in err left
// data that must not be kept, as opposed to stopping early with whole blocks
// that are good, and if so why.  Only a stop whose cause is known to say
// nothing against the bytes keeps them (see transferStopKeepsData); every
// other failure -- including a checksum mismatch, a change of version at the
// origin, and any failure a server reported -- condemns them.  So does an
// unknown size, since the blocks written then cannot be placed, and so,
// to be safe, does a record that cannot be read or is gone.
func (pc *PersistentCache) adoptedTransferDataIsBad(instanceHash InstanceHash, err error) (bool, condemnReason) {
	if !transferStopKeepsData(err) {
		return true, condemnReasonOf(err)
	}
	meta, metaErr := pc.storage.GetMetadata(instanceHash)
	switch {
	case metaErr != nil || meta == nil:
		return true, condemnOther
	case meta.ContentLength < 0:
		return true, condemnUnknownSize
	}
	return false, ""
}

// noStoreBody is the body of a no-store response: whatever the decision
// writer buffered before the decision, then the read end of the pipe the
// rest of the transfer is written to.
type noStoreBody struct {
	io.Reader
	pipe *io.PipeReader
	// stop cancels the transfer writing the pipe.
	stop context.CancelFunc
}

// newNoStoreBody prepends buffered to the pipe's read end.  Buffering before
// the decision avoids writing into the pipe before anything reads it, which
// would deadlock: io.Pipe is unbuffered.  stop cancels the transfer that
// writes the pipe.
func newNoStoreBody(buffered []byte, pr *io.PipeReader, stop context.CancelFunc) *noStoreBody {
	b := &noStoreBody{Reader: pr, pipe: pr, stop: stop}
	if len(buffered) > 0 {
		b.Reader = io.MultiReader(bytes.NewReader(buffered), pr)
	}
	return b
}

// Close closes the pipe's read end, so that a read blocked on it returns,
// and cancels the transfer writing it: a no-store response has one reader,
// and once that has gone nothing will read what the transfer brings -- from
// a stalled origin, perhaps nothing until the transfer times out.
func (b *noStoreBody) Close() error {
	return b.CloseWithError(nil)
}

// CloseWithError is Close, with err as the error the transfer's next write
// fails with, if it gets that far before it is cancelled.
func (b *noStoreBody) CloseWithError(err error) error {
	b.stop()
	return b.pipe.CloseWithError(err)
}

// decisionWriter buffers data until a storage decision is made based on response headers.
// It supports four modes: inline (small files), disk (large files), pipe (no-store streaming),
// and discard (already cached).
type decisionWriter struct {
	pc     *PersistentCache
	dl     *persistentDownload
	mu     sync.Mutex
	cond   *sync.Cond
	buffer []byte

	// thresholdReady is closed when len(buffer) >= InlineMaxBytes while
	// the writer is still undecided.  performDownload uses this to
	// detect that the response is "large enough" for disk storage when
	// the Content-Length header was absent (chunked encoding).
	thresholdReady chan struct{}

	// Mode indicators (set by SetInlineMode, SetDiskMode, SetPipeMode, or SetDiscard)
	decided     bool
	inlineMode  bool
	diskMode    bool
	pipeMode    bool
	discardMode bool

	// For disk mode
	blockWriter io.WriteCloser
	// fence is a membership of the instance's write fence at the
	// BlockWriter's generation, for the download's own metadata writes
	// that may come after the writer has closed -- the checksums the
	// transfer's result brings (see instanceFences).  Released, once, by
	// whoever ends the download: the fetcher that adopted it, or
	// performDownload if none did.
	fence    *writeFence
	diskMeta *CacheMetadata
	ctx      context.Context
	size     int64

	// For pipe mode (no-store streaming)
	pipeWriter *io.PipeWriter

	// Error from mode setup
	setupErr error
}

func newDecisionWriter(pc *PersistentCache, dl *persistentDownload) *decisionWriter {
	dw := &decisionWriter{
		pc:             pc,
		dl:             dl,
		buffer:         make([]byte, 0, 64*1024), // Initial 64KB buffer
		thresholdReady: make(chan struct{}),
	}
	dw.cond = sync.NewCond(&dw.mu)
	return dw
}

func (w *decisionWriter) Write(p []byte) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	// Buffer data while decision is pending
	if !w.decided {
		w.buffer = append(w.buffer, p...)
		// If the buffer reached the inline threshold, signal
		// performDownload so it can make the deferred storage
		// decision for unknown-size (chunked) responses.
		if len(w.buffer) >= w.pc.storage.InlineMaxBytes() {
			select {
			case <-w.thresholdReady:
				// already closed
			default:
				close(w.thresholdReady)
			}
		}
		return len(p), nil
	}

	if w.setupErr != nil {
		return 0, w.setupErr
	}

	if w.discardMode {
		// Discard all data (object already cached)
		return len(p), nil
	}

	if w.inlineMode {
		// Continue buffering for inline storage
		w.buffer = append(w.buffer, p...)
		return len(p), nil
	}

	if w.diskMode {
		// Write to block writer
		return w.blockWriter.Write(p)
	}

	if w.pipeMode {
		// Stream directly to the pipe (no buffering)
		return w.pipeWriter.Write(p)
	}

	return 0, errors.New("decisionWriter: no mode set")
}

func (w *decisionWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.diskMode && w.blockWriter != nil {
		return w.blockWriter.Close()
	}
	if w.pipeMode && w.pipeWriter != nil {
		return w.pipeWriter.Close()
	}
	return nil
}

// CloseWithError is how the transfer engine closes a writer when a transfer
// ends (see the client's WithWriter): with the transfer's error, or nil on
// success.  A failed transfer stopped at an arbitrary byte, so the disk
// writer is stopped early or aborted rather than closed, according to why
// (see endWrite), and a no-store stream's reader is handed the error rather
// than a clean EOF that would make a truncated body look complete.
func (w *decisionWriter) CloseWithError(err error) error {
	if err == nil {
		return w.Close()
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.diskMode && w.blockWriter != nil {
		return endWrite(w.blockWriter, err)
	}
	if w.pipeMode && w.pipeWriter != nil {
		return w.pipeWriter.CloseWithError(err)
	}
	return nil
}

// ThresholdReady returns a channel that is closed once the internal buffer
// has accumulated at least InlineMaxBytes of data while still undecided.
// Used by performDownload to wake up when enough data has arrived to
// make the inline-vs-disk decision for chunked (unknown-size) responses.
func (w *decisionWriter) ThresholdReady() <-chan struct{} {
	return w.thresholdReady
}

// BufferLen returns the current length of the internal buffer.
// Safe to call from any goroutine (acquires the mutex).
func (w *decisionWriter) BufferLen() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.buffer)
}

// mergeDiskMetadata merges meta into the record of the object being written
// to disk, through the download's write fence, so that nothing is recorded
// for it once it has been deleted (see instanceFences).  For a writer in
// disk mode.
func (w *decisionWriter) mergeDiskMetadata(meta *CacheMetadata) error {
	var err error
	if !w.writeFenced(func() { err = w.pc.storage.MergeMetadata(w.dl.instanceHash, meta) }) {
		return errInstanceDeleted
	}
	return err
}

// writeFenced runs fn, which records something of the object being downloaded
// -- its checksums, its size -- through the download's write fence, and
// reports whether it ran; see writeFence.writeRecord.  A writer that never entered disk mode has no fence,
// and nothing on disk to fence, and runs fn.
func (w *decisionWriter) writeFenced(fn func()) bool {
	w.mu.Lock()
	fence := w.fence
	w.mu.Unlock()
	if fence == nil {
		fn()
		return true
	}
	return fence.writeRecord(fn)
}

// diskFence returns the download's membership of the write fence, or nil
// before disk mode; see fence.
func (w *decisionWriter) diskFence() *writeFence {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fence
}

// diskState returns the block state the download's BlockWriter publishes
// blocks to -- that of the instance the writer joined -- or nil before disk
// mode or after the writer has been handed off.
func (w *decisionWriter) diskState() *ObjectBlockState {
	w.mu.Lock()
	defer w.mu.Unlock()
	if bw, ok := w.blockWriter.(*BlockWriter); ok {
		return bw.sharedState
	}
	return nil
}

// releaseFence leaves the download's write fence; see fence.
func (w *decisionWriter) releaseFence() {
	w.mu.Lock()
	fence := w.fence
	w.mu.Unlock()
	if fence != nil {
		fence.leave()
	}
}

// HandoffBlockWriter atomically replaces the decisionWriter's internal
// block writer with a new io.WriteCloser (typically the fetcher's
// blockWriter adapter that adds chunk notification and ETA tracking).
//
// The underlying *BlockWriter is obtained by type-asserting the current
// blockWriter.  wrapFn is called under the decisionWriter's mutex so the
// swap is atomic with respect to Write.
//
// Returns the wrapper created by wrapFn.
func (w *decisionWriter) HandoffBlockWriter(
	wrapFn func(bw *BlockWriter, bytesWritten int64) io.WriteCloser,
) io.WriteCloser {
	w.mu.Lock()
	defer w.mu.Unlock()
	bw := w.blockWriter.(*BlockWriter)
	bytesWritten := bw.BytesWritten()
	adapter := wrapFn(bw, bytesWritten)
	w.blockWriter = adapter
	return adapter
}

// SetDiscard marks this writer to discard all data (object already cached)
func (w *decisionWriter) SetDiscard() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.discardMode = true
	w.decided = true
	w.cond.Broadcast()
}

// SetPipeMode configures the writer to stream data directly to a pipe writer.
// This is used for no-store responses where data must not be buffered in memory.
// Any data already buffered (before the decision was made) is flushed to the pipe.
// SetPipeMode configures the writer to stream subsequent data to the pipe.
// It returns any data buffered before the decision was made.  The caller
// must prepend this data (e.g. via io.MultiReader) so the full response
// reaches the consumer.  We intentionally do NOT write the buffer into the
// pipe here because the pipe reader is not yet connected to a consumer,
// and io.Pipe is unbuffered — the write would deadlock.
func (w *decisionWriter) SetPipeMode(pw *io.PipeWriter) (buffered []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.pipeWriter = pw

	// Hand the pre-decision buffer to the caller instead of writing it
	// into the pipe (which would block).
	buffered = w.buffer
	w.buffer = nil

	w.pipeMode = true
	w.decided = true
	w.cond.Broadcast()
	return buffered
}

// SetInlineMode configures the writer for inline (in-memory) storage
func (w *decisionWriter) SetInlineMode(ctx context.Context, size int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.ctx = ctx

	if size > 0 {
		// Pre-allocate buffer if size is known
		newBuf := make([]byte, len(w.buffer), size)
		copy(newBuf, w.buffer)
		w.buffer = newBuf
	}

	w.inlineMode = true
	w.decided = true
	w.size = size
	w.cond.Broadcast()
	return nil
}

// SetDiskMode configures the writer for disk-based block storage
func (w *decisionWriter) SetDiskMode(ctx context.Context, size int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.ctx = ctx
	w.size = size

	// Initialize disk storage
	storageID := w.pc.eviction.ChooseDiskStorage()
	meta, err := w.pc.storage.InitDiskStorage(ctx, w.dl.instanceHash, size, storageID, w.dl.namespaceID)
	if err != nil {
		w.setupErr = errors.Wrap(err, "failed to initialize disk storage")
		w.decided = true
		w.cond.Broadcast()
		return w.setupErr
	}

	// Usage was charged in InitDiskStorage; bump the in-memory counter
	// so the eviction manager can trigger if needed.
	w.pc.eviction.NoteUsageIncrease(storageID, CalculateFileSize(size))

	meta.ETag = w.dl.etag
	meta.LastModified = w.dl.lastModified
	meta.SetCacheControl(w.dl.cacheControl)
	meta.SourceURL = w.dl.sourceURL
	meta.NamespaceID = w.dl.namespaceID
	meta.LotID = w.pc.lotIDOf(w.dl.namespaceID)
	meta.ContentType = "application/octet-stream"
	meta.LastValidated = time.Now()
	meta.EnsureExpires()
	w.diskMeta = meta

	// Update metadata (merge with initial record created by InitDiskStorage)
	if err := w.pc.storage.MergeMetadata(w.dl.instanceHash, meta); err != nil {
		// A concurrent initObjectFromStat may have already initialized
		// storage for this instanceHash, causing a set-once DataKey
		// conflict.  Re-read the existing metadata and adopt it so the
		// download can proceed with the correct encryption key.
		existing, getErr := w.pc.storage.GetMetadata(w.dl.instanceHash)
		if getErr != nil || existing == nil || len(existing.DataKey) == 0 {
			w.setupErr = errors.Wrap(err, "failed to set metadata")
			w.decided = true
			w.cond.Broadcast()
			return w.setupErr
		}
		log.Debugf("SetDiskMode: concurrent init detected for %s, adopting existing metadata", w.dl.instanceHash)
		// Use the existing metadata's DataKey and StorageID; overlay our fields.
		meta.DataKey = existing.DataKey
		meta.StorageID = existing.StorageID
		w.diskMeta = meta
		// Retry the merge now that our incoming DataKey matches existing.
		if retryErr := w.pc.storage.MergeMetadata(w.dl.instanceHash, meta); retryErr != nil {
			w.setupErr = errors.Wrap(retryErr, "failed to set metadata after adopting existing")
			w.decided = true
			w.cond.Broadcast()
			return w.setupErr
		}
	}

	// Create block writer
	onComplete := func() {
		// For unknown-size (chunked) downloads, BlockWriter.Close()
		// persists the actual ContentLength to the database but
		// updates its own copy of meta — not the pointer captured
		// here.  Read the real size from the database.
		actualSize := meta.ContentLength
		if actualSize < 0 {
			if updated, err := w.pc.storage.GetMetadata(w.dl.instanceHash); err == nil && updated != nil {
				actualSize = updated.ContentLength
			}
		}

		// Persist any checksums the transfer client collected.  For adopted
		// (disk) transfers the checksums usually aren't known yet at this
		// point -- they're persisted by the fetcher when the transfer result
		// arrives (see BlockFetcherV2.AdoptTransfer).  This remains as a
		// best-effort fast path for any flow that does set dl.checksums
		// before completion.
		if len(w.dl.checksums) > 0 {
			checksumMeta := &CacheMetadata{Checksums: w.dl.checksums}
			if err := w.pc.storage.MergeMetadata(w.dl.instanceHash, checksumMeta); err != nil {
				log.Warnf("Failed to update metadata with checksums: %v", err)
			}
		}

		// Usage was already charged upfront via InitDiskStorage.
		if err := w.pc.db.SetLatestETag(w.dl.objectHash, w.dl.etag, w.dl.etagObserved); err != nil {
			log.Warnf("Failed to update ETag table: %v", err)
		}
		log.Debugf("Completed disk download of %s (%d bytes)", w.dl.instanceHash, actualSize)
	}

	blockWriter, err := w.pc.storage.NewBlockWriter(w.dl.instanceHash, 0, nil, onComplete)
	if err != nil {
		w.setupErr = errors.Wrap(err, "failed to create block writer")
		w.decided = true
		w.cond.Broadcast()
		return w.setupErr
	}
	w.blockWriter = blockWriter
	w.fence = blockWriter.fence.clone()

	// Flush buffered data to block writer
	if len(w.buffer) > 0 {
		if _, err := w.blockWriter.Write(w.buffer); err != nil {
			w.setupErr = errors.Wrap(err, "failed to flush buffer to disk")
			w.decided = true
			w.cond.Broadcast()
			return w.setupErr
		}
		w.buffer = nil // Free the buffer
	}

	w.diskMode = true
	w.decided = true
	w.cond.Broadcast()
	return nil
}

// Finalize completes the storage operation after transfer is done
func (w *decisionWriter) Finalize(dl *persistentDownload) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.discardMode {
		// Nothing to do, object was already cached
		return nil
	}

	if w.inlineMode {
		// Store buffered data to inline storage
		meta := &CacheMetadata{
			ETag:          dl.etag,
			LastModified:  dl.lastModified,
			ContentType:   "application/octet-stream",
			ContentLength: int64(len(w.buffer)),
			SourceURL:     dl.sourceURL,
			NamespaceID:   dl.namespaceID,
			LotID:         w.pc.lotIDOf(dl.namespaceID),
			Completed:     time.Now(),
			LastValidated: time.Now(),
			Checksums:     dl.checksums,
		}
		meta.SetCacheControl(dl.cacheControl)
		meta.EnsureExpires()

		if err := w.pc.storage.StoreInline(w.ctx, dl.instanceHash, meta, w.buffer); err != nil {
			return errors.Wrap(err, "failed to store inline")
		}

		if err := w.pc.db.SetLatestETag(dl.objectHash, dl.etag, dl.etagObserved); err != nil {
			log.Warnf("Failed to update ETag table: %v", err)
		}

		// StoreInline charged usage in the DB; bump the in-memory
		// estimate so eviction can trigger.
		w.pc.eviction.NoteUsageIncrease(StorageIDInline, int64(len(w.buffer)))
		log.Debugf("Completed inline download of %s (%d bytes)", dl.instanceHash, len(w.buffer))
		return nil
	}

	if w.diskMode {
		// Block writer handles completion via callback
		if w.blockWriter != nil {
			return w.blockWriter.Close()
		}
		return nil
	}

	return errors.New("decisionWriter: finalize called without mode set")
}

// SetFedToken stores the federation token in memory.  It is called by
// cache.LaunchFedTokManager (via the onTokenUpdate callback) whenever the
// token is created or refreshed, eliminating the need to read the token
// back from disk on every origin request.
func (pc *PersistentCache) SetFedToken(tok string) {
	pc.fedTokenMu.Lock()
	first := pc.fedToken == "" && tok != ""
	pc.fedToken = tok
	pc.fedTokenMu.Unlock()

	// Signal any goroutine blocked in getFedToken().
	if first {
		close(pc.fedTokenReady)
	}
}

// fedTokenStartupWait bounds how long getFedToken blocks for the federation
// token manager to deliver its first token.
var fedTokenStartupWait = 2 * time.Second

// getFedToken returns the current federation token.  When the launcher has
// declared a token manager (PersistentCacheConfig.ExpectFedToken) and no
// token has arrived yet, it blocks for up to fedTokenStartupWait waiting
// for SetFedToken, so a transfer that starts moments after launch can still
// use the manager's first token.  A cache with no manager never waits:
// there is nothing to wait for, and waiting would cost every cache miss
// the full timeout.  Returns the empty string if no token is available.
func (pc *PersistentCache) getFedToken() string {
	pc.fedTokenMu.Lock()
	tok := pc.fedToken
	pc.fedTokenMu.Unlock()
	if tok != "" {
		log.Tracef("getFedToken: returning cached token (len=%d)", len(tok))
		return tok
	}
	if !pc.expectFedToken {
		return ""
	}

	// No token yet — wait briefly for the first successful fetch.
	log.Debugf("getFedToken: no token available, waiting up to %v", fedTokenStartupWait)
	select {
	case <-pc.fedTokenReady:
		log.Debugf("getFedToken: token became available via channel")
	case <-time.After(fedTokenStartupWait):
		log.Debugf("getFedToken: timed out waiting for token")
	}

	pc.fedTokenMu.Lock()
	tok = pc.fedToken
	pc.fedTokenMu.Unlock()
	return tok
}

// fedTokenProvider adapts PersistentCache.getFedToken into a
// client.TokenProvider.  This lets long-running transfers resolve
// the token lazily on each attempt, ensuring they always use the
// latest short-lived federation token.
type fedTokenProvider struct{ pc *PersistentCache }

// Get returns the current federation token (never errors).
func (p *fedTokenProvider) Get() (string, error) { return p.pc.getFedToken(), nil }

// fedTokenAsProvider returns a TokenProvider backed by getFedToken.
// Callers should first verify that a token is available (getFedToken
// blocks briefly on startup) and only create a provider when non-empty.
func (pc *PersistentCache) fedTokenAsProvider() client.TokenProvider {
	return &fedTokenProvider{pc: pc}
}

// normalizePath converts a path to a full pelican URL.
// osdf:// URLs are rewritten to their pelican:// equivalent so that
// cache keys are consistent regardless of the scheme used by the caller.
func (pc *PersistentCache) normalizePath(objectPath string) string {
	if strings.HasPrefix(objectPath, "osdf://") {
		return "pelican://osg-htc.org" + strings.TrimPrefix(objectPath, "osdf://")
	}

	// If already a full URL, return as-is
	if strings.HasPrefix(objectPath, "pelican://") {
		return objectPath
	}

	// Construct URL using director
	u := *pc.directorURL
	u.Scheme = "pelican"
	u.Path = path.Clean(objectPath)

	return u.String()
}

// anonymouslyReadable reports whether a request with no token may read
// objectPath, and whether that is known; see authConfig.anonymousReadVerdict.
func (pc *PersistentCache) anonymouslyReadable(objectPath string) (allowed, known bool) {
	return pc.ac.anonymousReadVerdict(objectPath)
}

// RebuildLotIndex refreshes the in-memory lot index from the lot manager. It is
// called when lots change (creation/renewal/removal) so subsequently-ingested
// objects resolve against the current set of lots. No-op when lot tracking is
// disabled.
func (pc *PersistentCache) RebuildLotIndex() error {
	if pc.lotIndex == nil || pc.lotMgr == nil {
		return nil
	}
	return pc.lotIndex.rebuildFromManager(pc.lotMgr)
}

// getNamespaceID returns or assigns the accounting bucket id for a path. When
// lot tracking is enabled the bucket is the object's owning lot (resolved by
// longest-prefix match over federation-qualified lot paths); otherwise it is the
// legacy first-path-component namespace, preserving namespace fairness when
// lotman is disabled. Either way the bucket key is a string mapped to a stable,
// persisted id (reusing the namespace-mapping table), so usage/LRU keys survive
// restarts.
func (pc *PersistentCache) getNamespaceID(ctx context.Context, objectPath string) NamespaceID {
	bucketKey := extractNamespacePrefix(objectPath)
	if pc.lotIndex != nil {
		// Qualify the path with the object's federation so the resolution key
		// matches the federation-qualified lot paths. The multi-federation route
		// tags the request context with its discovery host; everything else is
		// this cache's primary federation. Deliberately do NOT route through
		// normalizePath: that stamps the director host, which is a different
		// host:port from the federation/discovery host the lots are qualified
		// with, so objects would resolve to the default lot and per-lot usage
		// would never accrue.
		fedHost := FederationHostFrom(ctx)
		if fedHost == "" {
			fedHost = pc.defaultFed
		}
		// The bucket is the lot's lineage, which its renewals share (see
		// lot_lineage.go).
		bucketKey = pc.lotIndex.bucketKeyOf(pc.lotIndex.Resolve(federationQualifiedKey(objectPath, fedHost)))
	}
	return pc.bucketIDFor(bucketKey)
}

// bucketInTier returns the accounting bucket an object's bytes belong to while
// it is stored in the given tier: on local storage, the local lot owning its
// path; on a tiering target, the tiered lot owning it (or tiered-default).
// An object stored in both tiers at once -- data on local storage with a kept
// copy on a target -- is charged to each tier's bucket for that tier's bytes.
//
// For the tier the object is stored in, that is the object's own bucket, the
// one it was given when it got there.  For the other tier -- where an upload
// or a promotion is about to move it -- it is resolved now, against the lots
// that exist now.  Without lot tracking both are the object's own bucket.
func (pc *PersistentCache) bucketInTier(meta *CacheMetadata, tier core.Tier) NamespaceID {
	if pc.lotIndex == nil || tier == pc.storageTier(meta.StorageID) {
		return meta.NamespaceID
	}
	objectPath := meta.SourceURL
	if u, err := url.Parse(meta.SourceURL); err == nil && u.Scheme != "" {
		// The URL's host is the director the object was fetched through, not
		// the federation its lots are qualified with.
		objectPath = u.Path
	}
	// The federation an object belongs to is not recorded with it, but the
	// paths of the lot it is in carry it; an object in a default lot belongs
	// to the cache's own federation.
	fedHost := pc.defaultFed
	pc.namespaceMapMu.RLock()
	ownLot := ""
	for name, id := range pc.namespaceMap {
		if id == meta.NamespaceID {
			ownLot = name
			break
		}
	}
	pc.namespaceMapMu.RUnlock()
	if host := pc.lotIndex.federationOf(ownLot); host != "" {
		fedHost = host
	}
	return pc.bucketIDFor(pc.lotIndex.bucketKeyOf(pc.lotIndex.ResolveIn(federationQualifiedKey(objectPath, fedHost), tier)))
}

// storageTier reports which tier a storage ID belongs to: a tiering target's
// is tiered, everything else (local directories, inline storage) is local.
func (pc *PersistentCache) storageTier(sid StorageID) core.Tier {
	if pc.storage != nil && pc.storage.getTierTarget(sid) != nil {
		return core.TierTiered
	}
	return core.TierLocal
}

// lotTier reports the tier of the lot a bucket is named after; see
// lotIndex.tierOf.
func (pc *PersistentCache) lotTier(lotName string) core.Tier {
	if pc.lotIndex == nil {
		return core.TierLocal
	}
	return pc.lotIndex.tierOf(lotName)
}

// bucketIDFor returns or assigns the persisted accounting bucket id for a
// bucket key (a lot name, or a namespace prefix without lot tracking).
func (pc *PersistentCache) bucketIDFor(bucketKey string) NamespaceID {
	pc.namespaceMapMu.RLock()
	if id, exists := pc.namespaceMap[bucketKey]; exists {
		pc.namespaceMapMu.RUnlock()
		return id
	}
	pc.namespaceMapMu.RUnlock()

	// Assign new ID
	pc.namespaceMapMu.Lock()
	defer pc.namespaceMapMu.Unlock()

	// Double-check after acquiring write lock
	if id, exists := pc.namespaceMap[bucketKey]; exists {
		return id
	}

	id := NamespaceID(pc.nextNamespaceID.Add(1))
	pc.namespaceMap[bucketKey] = id

	// Persist the mapping so it survives restarts
	if err := pc.db.SetNamespaceMapping(bucketKey, id); err != nil {
		log.Warnf("Failed to persist bucket mapping %s -> %d: %v", bucketKey, id, err)
	}

	log.Debugf("Assigned bucket ID %d to key %s", id, bucketKey)
	return id
}

// lotIDOf returns the LotID for an object given its accounting bucket id. When
// lot tracking is enabled the bucket is the lot, so the LotID equals the bucket
// id; otherwise there is no lot and it returns 0.
func (pc *PersistentCache) lotIDOf(bucket NamespaceID) LotID {
	if pc.lotIndex == nil {
		return 0
	}
	return LotID(bucket)
}

// extractNamespacePrefix extracts the namespace prefix from a path
func extractNamespacePrefix(objectPath string) string {
	// Parse URL if present
	if strings.Contains(objectPath, "://") {
		if u, err := url.Parse(objectPath); err == nil {
			objectPath = u.Path
		}
	}

	// Clean the path
	objectPath = path.Clean(objectPath)

	// Split and take first component
	parts := strings.SplitN(strings.TrimPrefix(objectPath, "/"), "/", 2)
	if len(parts) > 0 {
		return "/" + parts[0]
	}
	return "/"
}

// updateConfig updates the cache configuration from the director
func (pc *PersistentCache) updateConfig() error {
	var respNS []server_structs.NamespaceAd

	fedInfo, err := config.GetFederation(pc.ctx)
	if err != nil {
		return err
	}

	directorEndpoint := fedInfo.DirectorEndpoint
	if directorEndpoint == "" {
		return errors.New("no director specified")
	}

	directorEndpointURL, err := url.Parse(directorEndpoint)
	if err != nil {
		return errors.Wrap(err, "unable to parse director URL")
	}

	listURL, err := url.JoinPath(directorEndpointURL.String(), "api", "v2.0", "director", "listNamespaces")
	if err != nil {
		return errors.Wrap(err, "unable to generate listNamespaces URL")
	}

	tr := config.GetTransport()
	req, err := http.NewRequestWithContext(pc.ctx, "GET", listURL, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create listNamespaces request")
	}
	httpClient := &http.Client{Transport: tr}
	resp, err := httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "failed to fetch listNamespaces")
	}
	defer resp.Body.Close()

	if err := json.NewDecoder(resp.Body).Decode(&respNS); err != nil {
		return errors.Wrap(err, "failed to decode namespace response")
	}

	return pc.ac.updateConfig(respNS)
}

// periodicUpdateConfig periodically updates the cache configuration
func (pc *PersistentCache) periodicUpdateConfig() error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-pc.ctx.Done():
			return nil
		case <-ticker.C:
			if err := pc.updateConfig(); err != nil {
				log.Warnf("Failed to update cache config: %v", err)
			}
		}
	}
}

// GetStats returns cache statistics
func (pc *PersistentCache) GetStats() PersistentCacheStats {
	evictStats := pc.eviction.GetStats()
	consistStats := pc.consistency.GetStats()

	// Convert StorageUsageKey map to string-keyed map for JSON serialization
	nsUsage := make(map[string]int64, len(evictStats.NamespaceUsage))
	for k, v := range evictStats.NamespaceUsage {
		key := fmt.Sprintf("s%d:ns%d", k.StorageID, k.NamespaceID)
		nsUsage[key] = v
	}

	return PersistentCacheStats{
		TotalUsage:       evictStats.TotalUsage,
		DirStats:         evictStats.DirStats,
		NamespaceUsage:   nsUsage,
		ConsistencyStats: consistStats,
	}
}

// PersistentCacheStats holds cache statistics
type PersistentCacheStats struct {
	TotalUsage       uint64
	DirStats         map[StorageID]DirEvictionStats
	NamespaceUsage   map[string]int64
	ConsistencyStats ConsistencyStats
}

// sourceIsCollection reports whether the object being fetched is a collection.
//
// A false answer covers both "it is an object" and "the origin would not say",
// which is the right default here: the consequence of being wrong is that a
// response gets cached that should not have been, and refusing to serve
// anything an origin declined to describe would be a far larger blast radius
// than the defect this guards against.
func (pc *PersistentCache) sourceIsCollection(ctx context.Context, pelicanURL, token string) bool {
	// pelicanURL is already a complete pelican:// URL (normalizePath returns
	// one), unlike the bare object paths the other stat sites are handed.
	opts := []client.TransferOption{
		client.WithToken(token),
		client.WithCacheEmbeddedClientMode(useEmbeddedCacheMode()),
	}
	if ft := pc.getFedToken(); ft != "" {
		opts = append(opts, client.WithFedToken(pc.fedTokenAsProvider()))
	}
	statInfo, err := pc.te.Stat(ctx, pelicanURL, opts...)
	if err != nil {
		log.Debugln("Could not determine whether", pelicanURL, "is a collection:", err)
		return false
	}
	return statInfo.IsCollection
}
