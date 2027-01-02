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
	"context"
	fmt "fmt"
	"math/bits"
	rand "math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/utils"
)

const rrTableSize = 1024

// lotEvictionPlanner supplies lot-aware eviction guidance. It is optional: when
// set (lot tracking enabled), the eviction loop drains over-quota/expired lots
// first, in priority order, before falling back to greediest-bucket eviction.
// Implemented by PersistentCache; the interface keeps eviction decoupled from
// the lot manager.
type lotEvictionPlanner interface {
	// syncLotUsage pushes current cache usage into the lot store so the
	// priority queries below reflect what the cache actually holds.
	syncLotUsage() error
	// priorityBuckets returns the accounting buckets to evict first within a
	// storage directory, ordered past-deletion, past-expiration,
	// over-opportunistic, then over-dedicated, restricted to lots with usage in
	// that directory.
	priorityBuckets(storageID StorageID) []lotEvictionTarget
}

// lotEvictionTarget is one bucket the eviction loop may drain, together with the
// number of bytes it is allowed to take from it. maxBytes < 0 means unbounded:
// the lot's lifetime is over (past deletion or expiration), so all of it is
// reclaimable. A non-negative maxBytes is the lot's overage against the quota
// that selected it -- draining past that would take bytes the lot is entitled
// to keep, which for a dedicated quota is precisely the guarantee it represents.
//
// lotOverage is that overage for the lot as a whole (< 0 when unbounded), while
// maxBytes is capped by what this one directory holds.  Directories are drained
// concurrently, so an eviction pass shares lotOverage among them (see
// lotEvictionBudgets); otherwise each would take up to the whole overage.
type lotEvictionTarget struct {
	bucket NamespaceID
	// lot is the lot the bucket counts toward; a lot can own several
	// buckets (see bucketOwners), which share its overage.
	lot        string
	maxBytes   int64
	lotOverage int64
}

// lotEvictionBudgets is what one eviction pass may still take from each lot
// that is over a quota, shared by the directories it drains at once.
type lotEvictionBudgets struct {
	mu        sync.Mutex
	remaining map[string]int64
}

func newLotEvictionBudgets() *lotEvictionBudgets {
	return &lotEvictionBudgets{remaining: make(map[string]int64)}
}

// take reserves up to want bytes of the lot's overage and returns how many it
// got.  The first directory to ask sets the lot's budget for the pass.
func (b *lotEvictionBudgets) take(lot string, lotOverage, want int64) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	left, ok := b.remaining[lot]
	if !ok {
		left = lotOverage
	}
	got := min(want, max(left, 0))
	b.remaining[lot] = left - got
	return got
}

// settle returns what a directory reserved but did not free, or charges what
// it freed beyond its reservation (eviction may overshoot by one object).
func (b *lotEvictionBudgets) settle(lot string, reserved, freed int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remaining[lot] += reserved - freed
}

// EvictionManager handles fairness-aware cache eviction.
// Each storage directory has independent watermarks; eviction is triggered
// per-directory when a directory exceeds its high-water mark and proceeds
// until the directory's usage falls to its low-water mark.
type EvictionManager struct {
	db      *CacheDB
	storage *StorageManager

	// planner is the optional lot-aware eviction advisor; nil disables it.
	planner lotEvictionPlanner

	// Per-directory size limits, keyed by storageID.  The map is
	// read-only after construction and requires no synchronization.
	dirLimits map[StorageID]*dirEvictionLimits

	// Per-directory usage estimates, keyed by storageID.  The map itself
	// is read-only after construction; each value is an atomic counter
	// that can be updated without locks.
	dirUsage map[StorageID]*atomic.Int64

	// Sorted list of directory IDs.  Read-only after construction.
	dirIDs []StorageID

	// storageGauges holds each directory's capacity gauges, resolved by
	// Start (see storage_metrics.go) and read-only afterwards.
	storageGauges []storageGauges

	// Sorted list of directory IDs eligible for new-object placement
	// (excludes NoPlacement targets such as tiering targets).  Read-only
	// after construction.
	placementIDs []StorageID

	// Pre-computed shuffled lookup table for ChooseDiskStorage.
	// The table has rrTableSize entries, each containing a storageID.
	// Entries are assigned proportional to free space and then
	// shuffled, so a simple atomic increment through the table
	// produces a weighted, uniformly-spread distribution.
	rrTable      atomic.Pointer[[rrTableSize]StorageID]
	rrIndex      atomic.Int64
	rrLastUpdate atomic.Int64 // UnixMilli of last rebuild

	// stopLoop and loopDone let Stop end the eviction loop and wait for
	// it; both are set by Start.
	stopLoop context.CancelFunc
	loopDone chan struct{}

	// Eviction control
	evictMu         sync.Mutex
	evicting        bool
	evictChan       chan struct{}
	evictRunCounter atomic.Uint64

	// demoter, when set, takes watermark-eviction candidates from local
	// storage and moves them to a cold tiering target instead of letting
	// them be deleted.  Set during single-threaded init; see
	// tierUploader.offerDemotion.
	demoter evictionDemoter
}

// evictionDemoter is what the eviction manager needs from the cold-tier
// uploader.
type evictionDemoter interface {
	// offerDemotion is EvictOptions.Demote.
	offerDemotion(InstanceHash, *CacheMetadata) demoteVerdict
	// pendingDemotionBytes is how many bytes of a storage directory are
	// queued for demotion but not yet released.  Eviction treats them as
	// already freed, so a slow upload does not make every pass evict more.
	pendingDemotionBytes(StorageID) int64
}

// dirEvictionLimits holds the size limits for a single storage directory,
// in the signed type the usage counters use.
type dirEvictionLimits struct {
	maxSize   int64
	highWater int64
	lowWater  int64
}

// EvictionConfig holds configuration for the eviction manager
type EvictionConfig struct {
	// DirConfigs maps storageID to its eviction limits.
	// Each entry describes one storage directory.
	DirConfigs map[StorageID]EvictionDirConfig
}

// EvictionDirConfig holds per-directory eviction configuration.
type EvictionDirConfig struct {
	MaxSize             uint64 // Maximum cache size in bytes for this directory
	HighWaterPercentage int    // Percentage at which eviction starts (0 = default 90)
	LowWaterPercentage  int    // Percentage at which eviction stops  (0 = default 80)
	HighWaterBytes      uint64 // Absolute byte threshold (overrides percentage when > 0)
	LowWaterBytes       uint64 // Absolute byte threshold (overrides percentage when > 0)
	// NoPlacement excludes this storage target from new-object placement
	// (ChooseDiskStorage).  Used for tiering targets, which only receive
	// completed objects tiered by the uploader; they still participate in
	// usage accounting and eviction.
	NoPlacement bool
}

// NewEvictionManager creates a new eviction manager
func NewEvictionManager(db *CacheDB, storage *StorageManager, config EvictionConfig) *EvictionManager {
	dirLimits := make(map[StorageID]*dirEvictionLimits, len(config.DirConfigs))

	for id, dcfg := range config.DirConfigs {
		var highWater, lowWater uint64

		if dcfg.HighWaterBytes > 0 {
			highWater = dcfg.HighWaterBytes
		} else {
			hwp := dcfg.HighWaterPercentage
			if hwp <= 0 {
				hwp = 90
			}
			highWater = (dcfg.MaxSize * uint64(hwp)) / 100
		}

		if dcfg.LowWaterBytes > 0 {
			lowWater = dcfg.LowWaterBytes
		} else {
			lwp := dcfg.LowWaterPercentage
			if lwp <= 0 {
				lwp = 80
			}
			lowWater = (dcfg.MaxSize * uint64(lwp)) / 100
		}

		// Sanity: clamp watermarks to MaxSize and ensure high >= low.
		maxSize := dcfg.MaxSize
		if highWater > maxSize {
			highWater = maxSize
		}
		if lowWater > highWater {
			lowWater = highWater
		}

		dirLimits[id] = &dirEvictionLimits{
			maxSize:   utils.ClampToInt64(maxSize),
			highWater: utils.ClampToInt64(highWater),
			lowWater:  utils.ClampToInt64(lowWater),
		}
	}

	dirUsage := make(map[StorageID]*atomic.Int64, len(config.DirConfigs))
	dirIDs := make([]StorageID, 0, len(config.DirConfigs))
	placementIDs := make([]StorageID, 0, len(config.DirConfigs))
	for id, dcfg := range config.DirConfigs {
		dirUsage[id] = &atomic.Int64{}
		dirIDs = append(dirIDs, id)
		if !dcfg.NoPlacement {
			placementIDs = append(placementIDs, id)
		}
	}
	sort.Slice(dirIDs, func(i, j int) bool { return dirIDs[i] < dirIDs[j] })
	sort.Slice(placementIDs, func(i, j int) bool { return placementIDs[i] < placementIDs[j] })
	if len(placementIDs) == 0 {
		// Safety: never leave placement with an empty candidate set.
		placementIDs = dirIDs
	}

	em := &EvictionManager{
		db:           db,
		storage:      storage,
		dirLimits:    dirLimits,
		dirUsage:     dirUsage,
		dirIDs:       dirIDs,
		placementIDs: placementIDs,
		evictChan:    make(chan struct{}, 1),
	}
	em.rebuildRRTable()
	if storage != nil {
		storage.usageReleased = em.NoteUsageDecrease
	}
	return em
}

// Start begins the background eviction goroutine
func (em *EvictionManager) Start(ctx context.Context, egrp *errgroup.Group) {
	// Initialize per-directory usage counters from database
	em.recalculateDirUsage()
	em.publishStorageMetrics()

	loopCtx, stop := context.WithCancel(ctx)
	em.stopLoop = stop
	em.loopDone = make(chan struct{})
	egrp.Go(func() error {
		defer close(em.loopDone)
		return em.evictionLoop(loopCtx)
	})
}

// Stop ends the eviction loop and waits for it, including any pass it is in
// the middle of.  The owner calls it before closing the storage manager: a
// pass deletes an object's records before its files, so files removed after
// the storage directories are closed would be left behind as orphans.  Safe
// to call more than once, and without Start.
func (em *EvictionManager) Stop() {
	if em.stopLoop == nil {
		return
	}
	em.stopLoop()
	<-em.loopDone
}

// appendReclaimInterval is how often the janitor looks for objects left
// behind by interrupted streaming appends.  Orphans are rare and cost only
// capacity, so a slow cadence is enough; on a cache (which has no AppendWriter
// consumer at all) the scan is a single prefix seek that finds nothing.
const appendReclaimInterval = 5 * time.Minute

// evictionLoop runs the main eviction loop
func (em *EvictionManager) evictionLoop(ctx context.Context) error {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	// Reclaim once at startup: any append record present before this process
	// registered a writer is by definition from a run that did not finish.
	em.reclaimAbandonedAppends()

	reclaimTicker := time.NewTicker(appendReclaimInterval)
	defer reclaimTicker.Stop()

	defer em.unpublishStorageMetrics()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			em.checkAndEvict()
		case <-reclaimTicker.C:
			em.reclaimAbandonedAppends()
		case <-em.evictChan:
			em.checkAndEvict()
		}
		em.publishStorageUsage()
	}
}

// reclaimAbandonedAppends releases capacity held by streaming appends whose
// writer never finished.  See StorageManager.ReclaimAbandonedAppends.
func (em *EvictionManager) reclaimAbandonedAppends() {
	if em.storage == nil {
		return
	}
	n, err := em.storage.ReclaimAbandonedAppends(appendReclaimGrace)
	if err != nil {
		log.Warnf("Failed to reclaim abandoned streaming appends: %v", err)
		return
	}
	if n > 0 {
		log.Infof("Reclaimed %d object(s) left behind by interrupted streaming appends", n)
		em.recalculateDirUsage()
	}
}

// TriggerEviction triggers an eviction check
func (em *EvictionManager) TriggerEviction() {
	select {
	case em.evictChan <- struct{}{}:
	default:
		// Eviction already pending
	}
}

// NoteUsageIncrease updates the in-memory usage estimate and triggers an
// eviction check if the specified directory's high-water mark appears to
// be exceeded.  It does NOT write to the persistent database — the
// caller is responsible for ensuring the DB was already updated (e.g.,
// via MergeBlockStateWithUsage which tracks usage atomically alongside
// the bitmap merge).  The database usage updates
// handle race conditions where multiple writers may be updating the same
// blocks simultaneously.  This doesn't - hence the estimated usage is going
// to be potentially higher than the actual usage.
//
// The per-directory atomic counter is the fast path: if the counter
// is under the high-water mark no database call is made at all.
// When the counter indicates a possible threshold crossing we consult
// the database for the authoritative total, correct the counter, and
// only then decide whether to trigger eviction.
func (em *EvictionManager) NoteUsageIncrease(storageID StorageID, bytes int64) {
	counter, ok := em.dirUsage[storageID]
	if !ok {
		return
	}
	newVal := counter.Add(bytes)

	// Fast path: check the atomic estimate against the watermark.
	limits, lok := em.dirLimits[storageID]
	if !lok || newVal <= limits.highWater {
		return
	}

	// Estimate says we crossed the threshold — consult the database for
	// the authoritative total and correct the atomic counter.
	dbUsage := em.getDirUsage(storageID)
	counter.Store(dbUsage)

	if dbUsage > limits.highWater {
		em.TriggerEviction()
	}
}

// NoteUsageDecrease adjusts the in-memory estimate downward after bytes
// were released from a storage target (e.g. the local copy removed after
// tiering to a remote target, or a failed upload refunded).  The DB-level counters must
// already have been updated by the caller.
func (em *EvictionManager) NoteUsageDecrease(storageID StorageID, bytes int64) {
	if counter, ok := em.dirUsage[storageID]; ok {
		counter.Add(-bytes)
	}
}

// DirFree returns the estimated free bytes on a storage target based on
// the in-memory usage estimate (no DB query).  Returns 0 for unknown IDs.
func (em *EvictionManager) DirFree(storageID StorageID) int64 {
	limits, ok := em.dirLimits[storageID]
	if !ok {
		return 0
	}
	used := em.dirUsage[storageID].Load()
	if used < 0 {
		used = 0
	}
	free := limits.maxSize - used
	if free < 0 {
		free = 0
	}
	return free
}

// reserveForPromotion reserves room for promoting an object occupying
// fileSize bytes into storage directory sid, adding it to the directory's
// usage estimate, and reports whether it did.  It declines when:
//
//   - the object is larger than the headroom eviction keeps free there
//     (maxSize less the low-water mark): one read would drain the directory
//     by more than an eviction pass's worth, demoting much of what is hot
//     to make room for something that may be read once; or
//   - the directory would end up past its maximum, even counting bytes
//     already queued for demotion as freed.  Past the maximum eviction
//     stops demoting and deletes, so a burst of promotions would cost
//     objects that could have gone to the cold tier -- while serving the
//     read from the cold target instead costs nothing.
//
// Reserving is atomic with the check, so concurrent promotions cannot all
// pass it together.  The caller charges the database itself, and calls
// NoteUsageDecrease to give the reservation back if the promotion fails.
func (em *EvictionManager) reserveForPromotion(sid StorageID, fileSize int64) bool {
	limits, ok := em.dirLimits[sid]
	counter, cok := em.dirUsage[sid]
	if !ok || !cok || fileSize > limits.maxSize-limits.lowWater {
		return false
	}
	var pending int64
	if em.demoter != nil {
		pending = em.demoter.pendingDemotionBytes(sid)
	}
	if used := counter.Add(fileSize); used-pending > limits.maxSize {
		counter.Add(-fileSize)
		return false
	} else if used > limits.highWater {
		em.TriggerEviction()
	}
	return true
}

// GetTotalUsage returns the current total cache usage (sum of per-dir atomics).
func (em *EvictionManager) GetTotalUsage() uint64 {
	var total int64
	for _, counter := range em.dirUsage {
		total += counter.Load()
	}
	if total < 0 {
		return 0
	}
	return uint64(total)
}

// GetNamespaceUsage returns usage for a specific storage+namespace combination
func (em *EvictionManager) GetNamespaceUsage(storageID StorageID, namespaceID NamespaceID) (int64, error) {
	return em.db.GetUsage(storageID, namespaceID)
}

// GetAllNamespaceUsage returns usage for all storage+namespace combinations
func (em *EvictionManager) GetAllNamespaceUsage() (map[StorageUsageKey]int64, error) {
	return em.db.GetAllUsage()
}

// recalculateDirUsage queries the database for all usage counters and
// stores the per-directory totals into the atomic counters.
func (em *EvictionManager) recalculateDirUsage() {
	allUsage, err := em.db.GetAllUsage()
	if err != nil {
		log.Warnf("Failed to get all namespace usage: %v", err)
		return
	}

	// Accumulate per-directory totals from the DB.
	perDir := make(map[StorageID]int64, len(em.dirUsage))
	var grand int64
	for key, usage := range allUsage {
		perDir[key.StorageID] += usage
		grand += usage
	}

	// Store into the atomic counters.  Directories not present in the
	// DB result get zeroed out.
	for sid, counter := range em.dirUsage {
		counter.Store(perDir[sid])
	}

	log.Debugf("Recalculated total cache usage: %d bytes", grand)
}

// getDirUsage returns the total usage for a single storageID by summing
// all namespace usage counters for that ID.
func (em *EvictionManager) getDirUsage(storageID StorageID) int64 {
	nsUsage, err := em.db.GetDirUsage(storageID)
	if err != nil {
		log.Warnf("Failed to get usage for storage %d: %v", storageID, err)
		return 0
	}
	var total int64
	for _, usage := range nsUsage {
		total += usage
	}
	return total
}

// SetLotPlanner installs the optional lot-aware eviction advisor. Passing nil
// (the default) leaves eviction in greediest-bucket mode.
func (em *EvictionManager) SetLotPlanner(p lotEvictionPlanner) {
	em.planner = p
}

// checkAndEvict checks each storage directory against its own watermarks
// and evicts from any directory that exceeds its high-water mark.
// Directories are processed concurrently because they typically reside
// on separate physical devices, so parallel I/O carries little penalty.
func (em *EvictionManager) checkAndEvict() {
	runID := em.evictRunCounter.Add(1)
	rl := log.WithField("evictRun", runID)

	// Lot-aware eviction refreshes the lot store's usage view before planning so
	// the priority queries are accurate -- but only if some directory actually
	// needs eviction, to avoid syncing on idle ticks.
	//
	// This runs *before* the evicting flag is raised, deliberately. The sync
	// writes to the shared server database and can be slow under contention;
	// holding the flag across it would make an administrator's emergency purge
	// fail with "eviction already in progress" during precisely the window when
	// the cache is over its high watermark and nothing has been freed yet.
	if em.planner != nil {
		needsEviction := false
		for sid, limits := range em.dirLimits {
			if u := em.getDirUsage(sid); u > 0 && u > limits.highWater {
				needsEviction = true
				break
			}
		}
		if needsEviction {
			if err := em.planner.syncLotUsage(); err != nil {
				rl.WithError(err).Warn("Pre-eviction lot usage sync failed; proceeding with stale usage")
			}
		}
	}

	em.evictMu.Lock()
	if em.evicting {
		em.evictMu.Unlock()
		return
	}
	em.evicting = true
	em.evictMu.Unlock()

	defer func() {
		em.evictMu.Lock()
		em.evicting = false
		em.evictMu.Unlock()
	}()

	startTime := time.Now()
	var totalEvictedBytes atomic.Uint64
	var totalEvictedObjects atomic.Int64
	var totalSkipped atomic.Int64
	var totalConflicts atomic.Int64
	lotBudgets := newLotEvictionBudgets()

	var wg sync.WaitGroup
	for sid, limits := range em.dirLimits {
		wg.Add(1)
		go func(sid StorageID, limits *dirEvictionLimits) {
			defer wg.Done()
			// Demotion to a cold target frees space only once its upload
			// finishes, so bytes already queued are counted as freed here.
			// Past the hard limit that is no longer affordable: the pass
			// deletes, and counts only what is really gone.
			demote := em.demoter != nil && !em.storage.IsTiered(sid) && em.getDirUsage(sid) <= limits.maxSize
			usage := func() int64 {
				u := em.getDirUsage(sid)
				if demote {
					u -= em.demoter.pendingDemotionBytes(sid)
				}
				return u
			}
			dirUsage := usage()
			if dirUsage <= 0 || dirUsage <= limits.highWater {
				return
			}

			rl.WithFields(log.Fields{
				"storageID": sid,
				"usage":     dirUsage,
				"highWater": limits.highWater,
			}).Info("Starting eviction")

			// Tier 1: drain over-quota / expired lots first, in priority order.
			if em.planner != nil {
				for _, target := range em.planner.priorityBuckets(sid) {
					dirUsage = usage()
					if dirUsage <= 0 || dirUsage <= limits.lowWater {
						break
					}
					// Take the smaller of what the directory still needs and what
					// this lot may give up. Without the second bound, one lot
					// marginally over quota absorbs the directory's entire
					// overhead -- evicting data inside its guaranteed reservation
					// while lots that are grossly over theirs go untouched.
					budget := dirUsage - limits.lowWater
					if target.maxBytes >= 0 && target.maxBytes < budget {
						budget = target.maxBytes
					}
					if target.lotOverage >= 0 {
						budget = lotBudgets.take(target.lot, target.lotOverage, budget)
					}
					if budget <= 0 {
						continue
					}
					bytes, count, skipped, _, conflicts, err := em.evictFromNamespace(rl, sid, target.bucket, 0, budget, demote, startTime)
					if target.lotOverage >= 0 {
						lotBudgets.settle(target.lot, budget, int64(bytes))
					}
					totalConflicts.Add(int64(conflicts))
					if err != nil {
						rl.WithFields(log.Fields{"storageID": sid, "namespaceID": target.bucket}).WithError(err).Warn("Error evicting priority lot")
						continue
					}
					totalEvictedBytes.Add(bytes)
					totalEvictedObjects.Add(int64(count))
					totalSkipped.Add(int64(skipped))
				}
			}

			// Tier 2: fall back to greediest-bucket eviction for any remainder.
			// Namespaces that made no eviction progress this pass (e.g.
			// every candidate protected by a redirect hold) are excluded
			// so the loop moves on instead of spinning on them.
			excluded := make(map[NamespaceID]bool)
			for dirUsage = usage(); dirUsage > 0 && dirUsage > limits.lowWater; dirUsage = usage() {
				// Find the greediest namespace in this directory
				targetKey, targetUsage, err := em.findGreediestNamespaceInDir(sid, excluded)
				if err != nil {
					rl.WithFields(log.Fields{"storageID": sid}).Warn("Failed to find greediest namespace")
					break
				}

				if targetUsage <= 0 {
					rl.WithFields(log.Fields{"storageID": sid}).Warn("No namespace with positive usage found")
					break
				}

				overhead := dirUsage - limits.lowWater
				rl.WithFields(log.Fields{
					"storageID":   targetKey.StorageID,
					"namespaceID": targetKey.NamespaceID,
					"nsUsage":     targetUsage,
					"needToFree":  utils.HumanBytes(overhead),
				}).Debug("Evicting from namespace")

				bytes, count, skipped, retained, conflicts, err := em.evictFromNamespace(rl, targetKey.StorageID, targetKey.NamespaceID, 0, overhead, demote, startTime)
				totalConflicts.Add(int64(conflicts))
				if err != nil {
					rl.WithFields(log.Fields{
						"storageID":   targetKey.StorageID,
						"namespaceID": targetKey.NamespaceID,
					}).WithError(err).Warn("Error evicting from namespace")
					continue
				}

				totalEvictedBytes.Add(bytes)
				totalEvictedObjects.Add(int64(count))
				totalSkipped.Add(int64(skipped))

				// A pass that freed nothing would pick the same namespace and
				// do the same thing again, so retrying it only burns CPU until
				// the timeout below.  Exclude the namespace and move on to the
				// next-greediest one: a namespace whose LRU head is entirely
				// in use (open readers, or objects under a redirect hold) must
				// not stop the whole storage target from draining, or a bucket
				// sitting above its high-water mark never recovers and tiering
				// stalls once no target has room.  When every namespace is
				// excluded, findGreediestNamespaceInDir reports no usage and
				// the loop exits above.
				//
				// A pass that moved retained objects out of the way did make
				// progress: the next one walks the objects behind them.  It
				// ends, since the walk never reaches what it has moved.
				if count == 0 && retained == 0 {
					rl.WithFields(log.Fields{
						"storageID":   targetKey.StorageID,
						"namespaceID": targetKey.NamespaceID,
						"skipped":     skipped,
					}).Debug("Eviction made no progress in namespace; excluding it for this pass")
					excluded[targetKey.NamespaceID] = true
					continue
				}

				// Safety: don't run for too long
				if time.Since(startTime) > 30*time.Second {
					rl.Warn("Eviction timeout - will continue next cycle")
					break
				}
			}
		}(sid, limits)
	}
	wg.Wait()

	evicted := totalEvictedObjects.Load()
	skipped := totalSkipped.Load()
	conflicts := totalConflicts.Load()
	if evicted > 0 || conflicts > 0 || skipped > 0 {
		rl.WithFields(log.Fields{
			"freedBytes":     utils.HumanBytes(totalEvictedBytes.Load()),
			"evictedObjects": evicted,
			"skippedInUse":   skipped,
			"conflicts":      conflicts,
			"elapsed":        time.Since(startTime).String(),
		}).Info("Eviction pass complete")
	}
}

// findGreediestNamespaceInDir finds the namespace with highest usage
// within a specific storage directory.  Namespaces in the excluded set
// (nil = none) are skipped; callers use this to move past namespaces whose
// candidates are all protected from eviction.
func (em *EvictionManager) findGreediestNamespaceInDir(storageID StorageID, excluded map[NamespaceID]bool) (StorageUsageKey, int64, error) {
	nsUsage, err := em.db.GetDirUsage(storageID)
	if err != nil {
		return StorageUsageKey{}, 0, errors.Wrap(err, "failed to get namespace usage")
	}

	var bestNS NamespaceID
	var bestUsage int64
	for ns, usage := range nsUsage {
		if excluded[ns] {
			continue
		}
		if usage > bestUsage {
			bestUsage = usage
			bestNS = ns
		}
	}

	if bestUsage <= 0 {
		return StorageUsageKey{}, 0, nil
	}

	return StorageUsageKey{StorageID: storageID, NamespaceID: bestNS}, bestUsage, nil
}

// passDemoteHook wraps a demotion hook for the attempts of one eviction pass.
// The hook queues an object as it is offered, inside the eviction
// transaction, and that survives a transaction that then fails to commit:
// when the pass retries, the hook answers demotePending for the objects the
// failed attempt queued, which frees nothing.  The retry would then evict
// another batch's worth of objects on top of them.  So an object this pass
// queued counts as queued in each of its attempts.
func passDemoteHook(offer func(InstanceHash, *CacheMetadata) demoteVerdict) func(InstanceHash, *CacheMetadata) demoteVerdict {
	queued := make(map[InstanceHash]struct{})
	return func(hash InstanceHash, meta *CacheMetadata) demoteVerdict {
		verdict := offer(hash, meta)
		switch verdict {
		case demoteQueued:
			queued[hash] = struct{}{}
		case demotePending:
			if _, mine := queued[hash]; mine {
				return demoteQueued
			}
		}
		return verdict
	}
}

// evictFromNamespace walks the LRU index for a storage+namespace and evicts
// the oldest objects until either maxObjects have been removed or maxBytes of
// content has been freed — whichever comes first.  Pass 0 for either limit to
// leave it unconstrained.  The eviction is allowed to go one object over the
// byte threshold to prevent starvation when only large objects remain.
//
// On a BadgerDB transaction conflict the method retries with progressively
// smaller batch sizes (50, then 10 objects) before giving up.
// Objects under a live reader are spared and reported separately; see
// StorageManager.EvictByLRU.
//
// When demote is true, candidates may be handed to the cold-tier demoter
// instead of deleted; those count as evicted (and their bytes as freed),
// since their space is released as soon as the upload lands.
//
// Returns total bytes freed, number of objects evicted, number spared, number
// of conflicts, and any non-retryable error.
//
// passStart is when the caller's pass began; see StorageManager.evictByLRU.
func (em *EvictionManager) evictFromNamespace(rl *log.Entry, storageID StorageID, namespaceID NamespaceID, maxObjects int, maxBytes int64, demote bool, passStart time.Time) (totalFreed uint64, totalCount int, skipped int, retained int, conflicts int, err error) {
	var demoteHook func(InstanceHash, *CacheMetadata) demoteVerdict
	if demote && em.demoter != nil {
		demoteHook = passDemoteHook(em.demoter.offerDemotion)
	}

	// batchCaps defines the decreasing batch sizes used on successive
	// conflict retries.  The first attempt uses the caller's original
	// limits; subsequent retries cap maxObjects to reduce the transaction
	// footprint and lower the probability of another conflict.
	batchCaps := []int{0, 50, 10} // 0 means "use caller's value"

	for attempt, cap := range batchCaps {
		effMaxObjects := maxObjects
		if cap > 0 && (effMaxObjects == 0 || effMaxObjects > cap) {
			effMaxObjects = cap
		}

		var res EvictResult
		var freed uint64
		res, freed, err = em.storage.evictByLRU(storageID, namespaceID, effMaxObjects, maxBytes, demoteHook, passStart)
		evicted := res.Evicted
		skipped, retained = res.Skipped, res.Retained

		if err != nil && errors.Is(err, badger.ErrConflict) {
			conflicts++
			fields := log.Fields{
				"storageID":   storageID,
				"namespaceID": namespaceID,
				"attempt":     attempt + 1,
				"batchCap":    fmt.Sprintf("%d", effMaxObjects),
			}
			// On conflict the DB returns the objects it attempted (but did not commit).
			// Log the first one to aid debugging.
			if len(evicted) > 0 {
				fields["conflictObject"] = evicted[0].instanceHash.String()
				fields["attemptedObjects"] = len(evicted)
			}
			rl.WithFields(fields).Warn("Transaction conflict during eviction, retrying with smaller batch")

			// Brief jitter before retry
			time.Sleep(time.Duration(1+rand.IntN(5)) * time.Millisecond)
			continue
		}
		if err != nil {
			return 0, 0, skipped, retained, conflicts, err
		}

		em.noteEvicted(evicted)

		for _, obj := range evicted {
			rl.WithFields(log.Fields{
				"object":      obj.instanceHash.String(),
				"bytes":       obj.contentLen,
				"namespaceID": obj.namespaceID,
			}).Debug("Evicted object")
		}

		if res.Queued > 0 {
			rl.WithFields(log.Fields{
				"storageID":   storageID,
				"namespaceID": namespaceID,
				"objects":     res.Queued,
				"bytes":       utils.HumanBytes(uint64(res.QueuedBytes)),
			}).Debug("Queued objects for demotion to a cold tiering target")
		}
		return freed + uint64(res.QueuedBytes), len(evicted) + res.Queued, skipped, retained, conflicts, nil
	}

	// All retries exhausted
	return 0, 0, skipped, retained, conflicts, err
}

// noteEvicted adjusts the per-directory in-memory atomic counters after
// a batch of objects has been removed from the DB.  The DB-level usage
// counters were already decremented inside the transaction; this keeps
// the in-memory estimates in sync.
func (em *EvictionManager) noteEvicted(evicted []evictedObject) {
	// Accumulate per-storageID totals to minimize atomic operations.
	perDir := make(map[StorageID]int64, 2)
	for i := range evicted {
		// For chunked objects, attribute bytes to each directory
		// proportional to the chunks stored there; a deleted object's
		// cold copy is released from its target too.
		for sid, bytes := range evicted[i].layout().PerDirectoryBytes() {
			perDir[sid] += bytes
		}
	}
	for sid, freed := range perDir {
		if counter, ok := em.dirUsage[sid]; ok {
			counter.Add(-freed)
		}
	}
}

// RecordAccess records an access to an object, updating LRU
func (em *EvictionManager) RecordAccess(instanceHash InstanceHash) error {
	// Use 10 minute debounce as specified in design doc
	return em.db.UpdateLRU(instanceHash, 10*time.Minute)
}

// GetStats returns eviction manager statistics
func (em *EvictionManager) GetStats() EvictionStats {
	usage, _ := em.db.GetAllUsage()

	dirStats := make(map[StorageID]DirEvictionStats, len(em.dirLimits))
	for id, limits := range em.dirLimits {
		dirStats[id] = DirEvictionStats{
			MaxSize:   uint64(limits.maxSize),
			HighWater: uint64(limits.highWater),
			LowWater:  uint64(limits.lowWater),
		}
	}

	return EvictionStats{
		TotalUsage:     em.GetTotalUsage(),
		DirStats:       dirStats,
		NamespaceUsage: usage,
	}
}

// EvictionStats contains eviction manager statistics
type EvictionStats struct {
	TotalUsage     uint64
	DirStats       map[StorageID]DirEvictionStats
	NamespaceUsage map[StorageUsageKey]int64
}

// DirEvictionStats contains per-directory eviction statistics
type DirEvictionStats struct {
	MaxSize   uint64
	HighWater uint64
	LowWater  uint64
}

// HasSpace returns true if there's room for more data in at least one
// directory.  Uses the in-memory atomic estimates (no DB query).
func (em *EvictionManager) HasSpace(needed uint64) bool {
	for sid, limits := range em.dirLimits {
		used := max(em.dirUsage[sid].Load(), 0)
		if free := limits.maxSize - used; free > 0 && needed <= uint64(free) {
			return true
		}
	}
	return false
}

// rebuildRRTable recomputes the shuffled lookup table used by
// ChooseDiskStorage.  Each of the rrTableSize entries is assigned to
// a directory ID proportional to that directory's free space, then
// the table is shuffled so that a linear walk produces a uniform
// spread.
func (em *EvictionManager) rebuildRRTable() {
	var table [rrTableSize]StorageID

	if len(em.placementIDs) == 1 {
		// Single-directory fast path: fill the entire table.
		for i := range table {
			table[i] = em.placementIDs[0]
		}
		em.rrTable.Store(&table)
		em.rrLastUpdate.Store(time.Now().UnixMilli())
		return
	}

	// Compute raw free-space per directory.
	type dirWeight struct {
		id   StorageID
		free int64
	}
	raw := make([]dirWeight, 0, len(em.placementIDs))
	var rawTotal int64
	for _, sid := range em.placementIDs {
		used := em.dirUsage[sid].Load()
		if used < 0 {
			used = 0
		}
		free := em.dirLimits[sid].maxSize - used
		if free < 1 {
			free = 1
		}
		raw = append(raw, dirWeight{id: sid, free: free})
		rawTotal += free
	}

	// Assign slots proportional to free space.  Every directory
	// gets at least 1 slot; if that causes the total to exceed
	// rrTableSize we steal from the directories with the most
	// slots.
	slots := make([]int, len(raw))
	assigned := 0
	for i, dw := range raw {
		s := int(dw.free * rrTableSize / rawTotal)
		if s < 1 {
			s = 1
		}
		slots[i] = s
		assigned += s
	}

	// Trim excess: shrink the largest slots until we're at rrTableSize.
	for assigned > rrTableSize {
		maxIdx, maxVal := 0, slots[0]
		for i, s := range slots {
			if s > maxVal {
				maxIdx, maxVal = i, s
			}
		}
		slots[maxIdx]--
		assigned--
	}

	// Fill excess: grow the largest-free-space slots if rounding
	// left us short.
	for assigned < rrTableSize {
		maxIdx := 0
		var maxFree int64
		for i, dw := range raw {
			if dw.free > maxFree {
				maxIdx = i
				maxFree = dw.free
			}
		}
		slots[maxIdx]++
		assigned++
	}

	// Populate the table array.
	idx := 0
	for i, dw := range raw {
		for range slots[i] {
			table[idx] = dw.id
			idx++
		}
	}

	// Shuffle so consecutive increments hit different dirs.
	rand.Shuffle(rrTableSize, func(i, j int) {
		table[i], table[j] = table[j], table[i]
	})

	em.rrTable.Store(&table)
	em.rrLastUpdate.Store(time.Now().UnixMilli())
}

// ChooseDiskStorage selects a storage directory using a pre-computed,
// shuffled lookup table.  The table is rebuilt at most every 100 ms
// from the in-memory atomic usage estimates.  The hot path is a single
// atomic increment + array index, so many goroutines can call this
// concurrently with negligible contention.
func (em *EvictionManager) ChooseDiskStorage() StorageID {
	// Lazily refresh the table at most every 100ms.
	now := time.Now().UnixMilli()
	last := em.rrLastUpdate.Load()
	if now-last >= 100 {
		// CAS avoids a thundering herd: only one goroutine rebuilds.  To avoid
		// extra latency on the hot path we don't wait for the rebuild to complete;
		// but launch a goroutine to do it in the background.
		if em.rrLastUpdate.CompareAndSwap(last, now) {
			go em.rebuildRRTable()
		}
	}

	table := em.rrTable.Load()
	idx := em.rrIndex.Add(1)
	return table[idx%rrTableSize]
}

// ForcePurge forces an immediate purge down to the low water mark.
// Directories are processed concurrently (see checkAndEvict).
func (em *EvictionManager) ForcePurge() error {
	targets := make(map[StorageID]int64, len(em.dirLimits))
	for sid, limits := range em.dirLimits {
		targets[sid] = limits.lowWater
	}
	_, _, err := em.forcePurgeToTargets("Force purge", targets)
	return err
}

// MarkPurgeFirst marks an object to be purged first during next eviction
func (em *EvictionManager) MarkPurgeFirst(instanceHash InstanceHash) error {
	return em.db.MarkPurgeFirst(instanceHash)
}

// ForcePurgeToBytes forces an immediate purge across all directories until
// total cache usage drops to targetBytes or below.  Unlike ForcePurge, which
// uses the configured low-water mark, this method accepts an explicit target.
// Returns (bytes freed, objects evicted, error).
func (em *EvictionManager) ForcePurgeToBytes(targetBytes uint64) (uint64, int64, error) {
	var totalMax uint64
	for _, limits := range em.dirLimits {
		totalMax += uint64(limits.maxSize)
	}
	if totalMax == 0 {
		return 0, 0, errors.New("no storage directories configured")
	}

	targets := make(map[StorageID]int64, len(em.dirLimits))
	for sid, limits := range em.dirLimits {
		targets[sid] = purgeShare(targetBytes, limits.maxSize, totalMax)
	}
	return em.forcePurgeToTargets("Purge-to-target", targets)
}

// purgeShare is a directory's part of a cache-wide purge target, in
// proportion to its size: targetBytes * maxSize / totalMax, computed in 128
// bits because the product overflows 64 once both sizes pass a few TB.
func purgeShare(targetBytes uint64, maxSize int64, totalMax uint64) int64 {
	hi, lo := bits.Mul64(targetBytes, uint64(maxSize))
	if hi >= totalMax {
		return maxSize // the share exceeds the directory itself
	}
	share, _ := bits.Div64(hi, lo, totalMax)
	return min(utils.ClampToInt64(share), maxSize)
}

// forcePurgeToTargets is the shared implementation behind ForcePurge and
// ForcePurgeToBytes.  Each entry in targets maps a storageID to the byte
// threshold that directory should be at when the purge completes.
// Directories are processed concurrently.
func (em *EvictionManager) forcePurgeToTargets(label string, targets map[StorageID]int64) (uint64, int64, error) {
	em.evictMu.Lock()
	if em.evicting {
		em.evictMu.Unlock()
		return 0, 0, errors.New("eviction already in progress")
	}
	em.evicting = true
	em.evictMu.Unlock()

	defer func() {
		em.evictMu.Lock()
		em.evicting = false
		em.evictMu.Unlock()
	}()

	runID := em.evictRunCounter.Add(1)
	rl := log.WithField("evictRun", runID)
	rl.Info(label + " initiated")
	startTime := time.Now()
	var evictedBytes atomic.Uint64
	var evictedObjects atomic.Int64

	var wg sync.WaitGroup
	for sid := range em.dirLimits {
		dirTarget, ok := targets[sid]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(sid StorageID, dirTarget int64) {
			defer wg.Done()
			dirUsage := em.getDirUsage(sid)
			if dirUsage <= dirTarget {
				return
			}

			excluded := make(map[NamespaceID]bool)
			for dirUsage > dirTarget {
				targetKey, targetUsage, err := em.findGreediestNamespaceInDir(sid, excluded)
				if err != nil || targetUsage <= 0 {
					break
				}

				overhead := dirUsage - dirTarget
				bytes, count, skipped, retained, _, err := em.evictFromNamespace(rl, targetKey.StorageID, targetKey.NamespaceID, 0, overhead, false, startTime)
				if err != nil {
					rl.WithFields(log.Fields{
						"storageID":   targetKey.StorageID,
						"namespaceID": targetKey.NamespaceID,
					}).WithError(err).Warn("Error evicting during " + label)
					continue
				}

				evictedBytes.Add(bytes)
				evictedObjects.Add(int64(count))

				// As in checkAndEvict: a namespace that freed nothing would be
				// chosen again on the next iteration, so exclude it and try the
				// next-greediest one.  Once every namespace is excluded the
				// loop exits via the targetUsage check above, at which point
				// the purge really could not reach its target.  Moving
				// retained objects out of the way is progress, as there.
				if count == 0 && retained == 0 {
					if skipped > 0 {
						rl.WithFields(log.Fields{
							"storageID":   sid,
							"namespaceID": targetKey.NamespaceID,
							"skipped":     skipped,
						}).Debugf("%s made no progress in namespace; excluding it", label)
					}
					excluded[targetKey.NamespaceID] = true
					continue
				}

				if time.Since(startTime) > 60*time.Second {
					rl.Warn(label + " timeout - will continue next cycle")
					break
				}

				dirUsage = em.getDirUsage(sid)
			}
		}(sid, dirTarget)
	}
	wg.Wait()

	freed := evictedBytes.Load()
	objects := evictedObjects.Load()
	rl.WithFields(log.Fields{
		"freedBytes":     utils.HumanBytes(freed),
		"evictedObjects": objects,
		"elapsed":        time.Since(startTime).String(),
	}).Info(label + " complete")
	return freed, objects, nil
}
