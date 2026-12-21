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
	rand "math/rand/v2"
	"sync"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

const (
	// tierUploadWorkers is the number of concurrent tiering uploads.
	tierUploadWorkers = 4
	// tierUploadQueueDepth bounds the pending-upload queue.  When full,
	// candidates are dropped; the periodic tiering sweep re-enqueues eligible
	// objects, so a drop only delays tiering.
	tierUploadQueueDepth = 1024
	// tierRelocateRetries bounds retries of the relocation transaction on
	// BadgerDB write conflicts (e.g. racing an LRU update).
	tierRelocateRetries = 5
	// tierRescanBaseInterval is the steady-state gap between backfill rescans.
	tierRescanBaseInterval = 1 * time.Hour
	// tierRescanMinInterval is the floor the adaptive rescan sleep halves
	// toward while there is still deferred work to enqueue.
	tierRescanMinInterval = 1 * time.Minute
	// tierCleanupTimeout bounds the bucket delete issued when an upload is
	// abandoned.  It runs on a context detached from the request/shutdown
	// context, so it needs its own deadline.
	tierCleanupTimeout = 2 * time.Minute
	// tierIntentPage bounds how many upload intents are held in memory at
	// once while walking them.
	tierIntentPage = 1000
	// tierMaxUploadAttempts is how many times one object may fail to tier,
	// while its target is otherwise working, before the uploader stops trying
	// it.  The count is kept in memory, so a restart grants another round.
	tierMaxUploadAttempts = 5
)

// tierUploader tiers completed objects from local storage directories to
// storage targets.  Objects become candidates when they complete (via the
// StorageManager's onObjectComplete hook), at startup (backfill scan), and
// during the periodic tiering consistency sweep.
//
// With cold targets (see TierTargetConfig.Cold) none of that applies: local
// storage is the hot tier, and an object is uploaded only when watermark
// eviction offers it (offerDemotion), so that it moves to the cold target
// instead of being deleted.  The upload itself -- intent, relocation,
// deferred local release, crash recovery -- is the same.
type tierUploader struct {
	db        *CacheDB
	storage   *StorageManager
	eviction  *EvictionManager
	threshold int64
	// cold is true when the targets are cold: objects are uploaded only
	// when eviction demotes them.
	cold bool

	// targetBucket returns the accounting bucket an object belongs to once it
	// is on a tiering target.  Nil keeps the object's own bucket.  Set before
	// Start.
	targetBucket func(meta *CacheMetadata) NamespaceID

	queue chan InstanceHash
	ctx   context.Context

	// cancel stops the uploader's goroutines, and running counts those
	// still running; see Stop.
	cancel  context.CancelFunc
	running sync.WaitGroup

	// inflight guards against two workers tiering the same object at once
	// (completion notifications can fire more than once per object).  Its
	// value records that the object was submitted again while in flight:
	// the pass under way may have read the object's record before the
	// change that prompted the submission, so the object is queued once
	// more when the pass ends.
	inflightMu sync.Mutex
	inflight   map[InstanceHash]bool
	// failures counts each object's failed attempts; see noteUploadFailure.
	// Guarded by inflightMu.
	failures map[InstanceHash]int

	// pendingRelease holds the objects whose bucket copy is live but whose
	// local copy is still waiting on a reader.  The unpin observer consults
	// it to wake the release loop the moment such a reader lets go, rather
	// than leaving the local copy charged until the next hourly rescan.
	pendingMu      sync.Mutex
	pendingRelease map[InstanceHash]struct{}
	releaseKick    chan struct{}

	// demoting holds the objects eviction handed over for demotion, with
	// the bytes each will free per local directory, until their upload is
	// settled; demotingBytes totals them per directory for eviction's
	// accounting.  Both guarded by inflightMu.
	demoting      map[InstanceHash]demotion
	demotingBytes map[StorageID]int64

	// beforeRelocate, set only by tests, runs once an upload has finished,
	// as its object is about to be relocated.
	beforeRelocate func(InstanceHash)
	// beforeReleaseLocal, set only by tests, runs as releaseLocalCopy is
	// about to shut the object's writers and creators out.
	beforeReleaseLocal func(InstanceHash)
}

// demotion is an object eviction handed over for demotion.
type demotion struct {
	// local is the bytes the upload will free, per local directory.
	local map[StorageID]int64
	// accessed is the object's LRU access time when it was offered.  An
	// object read since is hot again, and is not uploaded after all.
	accessed time.Time
}

// newTierUploader creates the uploader.  threshold is the minimum object
// ContentLength for tiering.
func newTierUploader(db *CacheDB, storage *StorageManager, eviction *EvictionManager, threshold int64) *tierUploader {
	u := &tierUploader{
		db:             db,
		storage:        storage,
		eviction:       eviction,
		threshold:      threshold,
		queue:          make(chan InstanceHash, tierUploadQueueDepth),
		inflight:       make(map[InstanceHash]bool),
		failures:       make(map[InstanceHash]int),
		pendingRelease: make(map[InstanceHash]struct{}),
		releaseKick:    make(chan struct{}, 1),
		demoting:       make(map[InstanceHash]demotion),
		demotingBytes:  make(map[StorageID]int64),
		cold:           storage.coldTiering(),
	}
	storage.SetUnpinObserver(u.onUnpin)
	return u
}

// offerDemotion is the eviction hook for cold tiering (EvictOptions.Demote):
// eviction offers it each object it would otherwise delete from local storage,
// and the object is queued for upload to a cold target if it qualifies and
// one has room.  It runs inside the eviction transaction, so it only checks
// in-memory state and never blocks.
//
// An object that does not qualify -- too small, given up on, no healthy cold
// target with room, or the queue is full -- is deleted as before: eviction
// must free local space whether or not the cold tier can take the object.
func (u *tierUploader) offerDemotion(hash InstanceHash, meta *CacheMetadata) demoteVerdict {
	if !u.cold {
		return demoteNo
	}
	u.inflightMu.Lock()
	if _, queued := u.demoting[hash]; queued {
		u.inflightMu.Unlock()
		return demotePending
	}
	givenUp := u.failures[hash] >= tierMaxUploadAttempts
	u.inflightMu.Unlock()
	if givenUp || !u.eligible(meta) || u.chooseTarget(CalculateFileSize(meta.ContentLength), meta.SourceURL, u.small(meta)) == nil {
		return demoteNo
	}

	// Record before queueing: a worker could otherwise finish the upload
	// and settle it before the record exists, leaking the pending bytes.
	local := meta.ResidentBytes()
	u.inflightMu.Lock()
	u.demoting[hash] = demotion{local: local, accessed: meta.LastAccessTime}
	for sid, b := range local {
		u.demotingBytes[sid] += b
	}
	u.inflightMu.Unlock()

	select {
	case u.queue <- hash:
		tierQueueDepth.Set(float64(len(u.queue)))
		return demoteQueued
	default:
		tierQueueDropsTotal.Inc()
		u.settleDemotion(hash)
		return demoteNo
	}
}

// settleDemotion drops an object's demotion record once its upload has been
// attempted and, if it succeeded, the local copy released.  Its bytes are no
// longer pending then: either they are free, or the attempt left them local,
// where the next eviction pass may offer the object again.
func (u *tierUploader) settleDemotion(hash InstanceHash) {
	u.inflightMu.Lock()
	defer u.inflightMu.Unlock()
	d, ok := u.demoting[hash]
	if !ok {
		return
	}
	delete(u.demoting, hash)
	for sid, b := range d.local {
		if u.demotingBytes[sid] -= b; u.demotingBytes[sid] <= 0 {
			delete(u.demotingBytes, sid)
		}
	}
}

// readSinceOffered reports whether an object queued for demotion has been
// read since eviction offered it.  (Access times are debounced, so a read
// shortly after an earlier one may not show; that only means the object is
// demoted as eviction asked.)
func (u *tierUploader) readSinceOffered(hash InstanceHash, meta *CacheMetadata) bool {
	u.inflightMu.Lock()
	defer u.inflightMu.Unlock()
	d, ok := u.demoting[hash]
	return ok && meta.LastAccessTime.After(d.accessed)
}

// pendingDemotionBytes reports the bytes of a local directory queued for
// demotion and not yet released; see evictionDemoter.
func (u *tierUploader) pendingDemotionBytes(sid StorageID) int64 {
	u.inflightMu.Lock()
	defer u.inflightMu.Unlock()
	return u.demotingBytes[sid]
}

// markPendingRelease records that an object's local copy still needs
// releasing.  Callers mark *before* checking whether the object is pinned,
// so a reader that lets go in between is guaranteed to find the mark and
// wake the release loop -- otherwise its unpin could slip past unnoticed.
func (u *tierUploader) markPendingRelease(h InstanceHash) {
	u.pendingMu.Lock()
	u.pendingRelease[h] = struct{}{}
	tierPendingLocalReleases.Set(float64(len(u.pendingRelease)))
	u.pendingMu.Unlock()
}

func (u *tierUploader) clearPendingRelease(h InstanceHash) {
	u.pendingMu.Lock()
	delete(u.pendingRelease, h)
	tierPendingLocalReleases.Set(float64(len(u.pendingRelease)))
	u.pendingMu.Unlock()
}

// releasePending reports whether an object's local copy still needs
// releasing.
func (u *tierUploader) releasePending(h InstanceHash) bool {
	u.pendingMu.Lock()
	defer u.pendingMu.Unlock()
	_, waiting := u.pendingRelease[h]
	return waiting
}

// onUnpin is the storage manager's unpin observer.  It runs on the reader's
// goroutine as the reader closes, so it only looks the hash up and, if a
// release is waiting on it, nudges the release loop without blocking.
func (u *tierUploader) onUnpin(h InstanceHash) {
	u.pendingMu.Lock()
	_, waiting := u.pendingRelease[h]
	u.pendingMu.Unlock()
	if !waiting {
		return
	}
	select {
	case u.releaseKick <- struct{}{}:
	default: // a wake-up is already queued; it will see this object too
	}
}

// releaseLoop finishes deferred local releases as soon as the readers that
// held them let go.  The hourly rescan still runs the same pass, as a
// backstop for anything this misses.
func (u *tierUploader) releaseLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.releaseKick:
			u.finishPendingReleases(ctx)
		}
	}
}

// Start launches crash recovery and, once it finishes, the upload workers
// and background scans.  It returns immediately.
//
// Recovery runs before any upload starts, because a worker must not begin
// tiering an object whose previous attempt has not been settled.  It runs off
// the startup path because it makes a remote call per leftover intent: a slow
// or unreachable target must not hold up the cache.  Serving does not wait
// for it; an object's metadata names wherever its authoritative copy is.
func (u *tierUploader) Start(ctx context.Context, egrp *errgroup.Group) error {
	ctx, u.cancel = context.WithCancel(ctx)
	u.ctx = ctx
	u.spawn(egrp, func() { u.probeLoop(ctx) })
	u.spawn(egrp, func() {
		if err := u.recover(ctx); err != nil && ctx.Err() == nil {
			log.Warnf("Tiering recovery did not finish; the next rescan retries what it left: %v", err)
		}
		if ctx.Err() != nil {
			return
		}
		for i := 0; i < tierUploadWorkers; i++ {
			u.spawn(egrp, func() { u.workerLoop(ctx) })
		}
		// Cold targets receive only what eviction demotes, so there is no
		// backlog of completed objects to find.
		if !u.cold {
			u.spawn(egrp, func() { u.backfillScan(ctx) })
		}
		u.spawn(egrp, func() { u.rescanLoop(ctx) })
		u.spawn(egrp, func() { u.releaseLoop(ctx) })
	})
	return nil
}

// spawn runs fn on egrp, counted in running.  The goroutines that start the
// workers are themselves counted until they have, so running cannot reach
// zero while one is still to be added.
func (u *tierUploader) spawn(egrp *errgroup.Group, fn func()) {
	u.running.Add(1)
	egrp.Go(func() error {
		defer u.running.Done()
		fn()
		return nil
	})
}

// Stop ends the uploader's goroutines -- abandoning the uploads in flight,
// whose intents recovery settles on the next start -- and returns once they
// have exited.  The cache stops it before closing the tiering targets, so no
// upload or probe is left talking to a closed backend.  It may be called more
// than once, and before Start.
func (u *tierUploader) Stop() {
	if u.cancel != nil {
		u.cancel()
	}
	u.running.Wait()
}

// forEachIntent calls fn for every recorded upload intent, a page at a time,
// stopping at the first error fn returns.
func (u *tierUploader) forEachIntent(ctx context.Context, fn func(InstanceHash, *TierUploadIntent) error) error {
	var after InstanceHash
	for {
		page, err := u.db.ListTierUploadIntents(after, tierIntentPage)
		if err != nil {
			return errors.Wrap(err, "failed to list tiering upload intents")
		}
		for _, e := range page {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := fn(e.Hash, e.Intent); err != nil {
				return err
			}
		}
		if len(page) < tierIntentPage {
			return nil
		}
		after = page[len(page)-1].Hash
	}
}

// rescanLoop periodically re-enqueues eligible objects that were deferred
// (queue full, no room on any target) and reaps incomplete uploads that
// outlived any plausible in-flight transfer.
//
// The sleep is adaptive: when a backfill pass leaves work behind (the queue
// filled before every eligible object was enqueued), the next pass runs
// sooner — the interval halves toward tierRescanMinInterval — so a large
// backlog drains in minutes rather than hours.  Once a pass enqueues
// everything eligible, the interval resets to the steady-state base.
func (u *tierUploader) rescanLoop(ctx context.Context) {
	sleep := tierRescanBaseInterval
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleep):
		}

		// Cold targets receive only what eviction demotes, so there is no
		// backlog of completed objects to find.
		deferred := false
		if !u.cold {
			_, deferred = u.backfillScan(ctx)
		}

		// Finish local cleanup for objects that were still under a reader when
		// their relocation committed.
		u.finishDeferredReleases(ctx)

		// Only reap stale uploads on full-interval passes so catch-up cycles
		// don't hammer the target with listings.
		if sleep >= tierRescanBaseInterval {
			for _, target := range u.storage.tierTargets {
				if aborted, err := target.reapStaleUploads(ctx, 6*time.Hour); err != nil {
					log.Warnf("Failed to reap stale uploads on %s: %v", target.DisplayURL(), err)
				} else if aborted > 0 {
					log.Infof("Reaped %d stale upload(s) on %s", aborted, target.DisplayURL())
				}
			}
		}

		if deferred {
			sleep /= 2
			if sleep < tierRescanMinInterval {
				sleep = tierRescanMinInterval
			}
		} else {
			sleep = tierRescanBaseInterval
		}
	}
}

// MaybeEnqueue submits an object for tiering consideration.  Non-blocking;
// eligibility is checked by the worker.  Safe to call from completion
// callbacks.
func (u *tierUploader) MaybeEnqueue(instanceHash InstanceHash) {
	select {
	case u.queue <- instanceHash:
		tierQueueDepth.Set(float64(len(u.queue)))
	default:
		// Queue full — the periodic sweep will pick the object up later.
		tierQueueDropsTotal.Inc()
	}
}

func (u *tierUploader) workerLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case hash := <-u.queue:
			tierQueueDepth.Set(float64(len(u.queue)))
			if err := u.processQueued(ctx, hash); err != nil {
				log.Warnf("Failed to tier object %s: %v", hash, err)
			}
		}
	}
}

// processQueued tiers an object taken from the queue, and settles its
// demotion if eviction queued it -- unless a reader still holds the local
// copy, whose bytes are then not free yet: the release that waits for the
// reader settles it (see finishDeferredRelease).
func (u *tierUploader) processQueued(ctx context.Context, hash InstanceHash) error {
	err := u.processObject(ctx, hash)
	if !u.releasePending(hash) {
		u.settleDemotion(hash)
	}
	return err
}

// eligible checks whether an object should be tiered right now.  Chunked
// objects are eligible: large objects (the prime tiering candidates) are
// exactly the ones chunking splits across directories, and relocation
// flattens them into a single remote object.  A small object (see small) is
// eligible only if some target takes every object (AllObjects).
//
// An object promoted from a cold target that kept its copy there is never
// uploaded: eviction demotes it by pointing it back at that copy, and a
// partly promoted one could not be read back in full anyway.
func (u *tierUploader) eligible(meta *CacheMetadata) bool {
	if meta == nil || meta.Completed.IsZero() || u.storage.IsTiered(meta.StorageID) || meta.ColdCopy != nil {
		return false
	}
	if meta.StorageID == StorageIDInline && !meta.IsInline() {
		return false // chunked, with nothing allocated
	}
	return !u.small(meta) || u.storage.tiersAllObjects()
}

// small reports whether an object is one only an AllObjects target takes:
// below the tiering threshold, or kept inside the database.
func (u *tierUploader) small(meta *CacheMetadata) bool {
	return meta.IsInline() || meta.ContentLength < u.threshold
}

// takes reports whether target may take the object: whether its contents
// may be put there at all (see tierTarget.mayHold), and whether the target
// takes objects of its size.
func (u *tierUploader) takes(target *tierTarget, sourceURL string, small bool) bool {
	if small && !target.cfg.AllObjects {
		return false
	}
	allowed, _ := target.mayHold(sourceURL)
	return allowed
}

// anyTargetHealthy reports whether any tiering target passed its latest
// liveness probe.
func (u *tierUploader) anyTargetHealthy() bool {
	for _, target := range u.storage.tierTargets {
		if target.healthy.Load() {
			return true
		}
	}
	return false
}

// anyTargetMayHold reports whether some healthy target may hold an object at
// all (see tierTarget.mayHold), as opposed to merely lacking room for it.
// An object no target may take stays on local storage; waiting for eviction
// to make room would not change that.
func (u *tierUploader) anyTargetMayHold(sourceURL string, small bool) bool {
	for _, target := range u.storage.tierTargets {
		if target.healthy.Load() && u.takes(target, sourceURL, small) {
			return true
		}
	}
	return false
}

// chooseTarget randomly selects a tiering target that may, and currently
// can, hold the object, weighted by each target's estimated free space, so
// concurrent uploads spread across targets instead of all piling onto the
// single emptiest one.  Returns nil when no target fits.
//
// Concurrency: tierTargets is read-only after initialization and DirFree reads
// lock-free atomic counters, so this is safe to call from every worker
// without a lock.  The free-space figures are estimates that may be briefly
// stale relative to concurrent charges, but the authoritative capacity guard
// is the up-front usage charge in processObject (plus watermark eviction), so
// a stale estimate can at worst cause a transient overshoot that eviction
// corrects — never a lost or corrupted object.
func (u *tierUploader) chooseTarget(size int64, sourceURL string, small bool) *tierTarget {
	type candidate struct {
		target *tierTarget
		free   int64
	}
	var candidates []candidate
	var totalFree int64
	for id, target := range u.storage.tierTargets {
		if !target.healthy.Load() {
			continue // failing its liveness probe; see tierTarget.probe
		}
		if !u.takes(target, sourceURL, small) {
			continue // e.g. a private object and a shared filesystem
		}
		if free := u.eviction.DirFree(id); free >= size {
			candidates = append(candidates, candidate{target: target, free: free})
			totalFree += free
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 || totalFree <= 0 {
		return candidates[0].target
	}
	// Weighted pick: land in the slice proportional to each target's free.
	r := rand.Int64N(totalFree)
	for _, c := range candidates {
		if r < c.free {
			return c.target
		}
		r -= c.free
	}
	return candidates[len(candidates)-1].target
}

// processObject performs one tiering operation:
//
//  1. re-check eligibility from current metadata
//  2. charge usage on the tiering target up front (the cache's usual model),
//     triggering eviction if the bucket crosses its high-water mark
//  3. record the upload intent in BadgerDB (crash safety: any bytes that
//     may exist in the bucket are always covered by an intent or by
//     relocated metadata)
//  4. stream the decrypted object to the bucket
//  5. relocate metadata (StorageID + LRU index) to the tiering target
//  6. release the local copy: usage refund, file deletion, cache invalidation
//  7. drop the intent
func (u *tierUploader) processObject(ctx context.Context, instanceHash InstanceHash) error {
	u.inflightMu.Lock()
	if _, busy := u.inflight[instanceHash]; busy {
		// Another worker is tiering this object; it queues the object again
		// when it is done.
		u.inflight[instanceHash] = true
		u.inflightMu.Unlock()
		return nil
	}
	if u.failures[instanceHash] >= tierMaxUploadAttempts {
		u.inflightMu.Unlock()
		return nil // given up on; see noteUploadFailure
	}
	u.inflight[instanceHash] = false
	u.inflightMu.Unlock()
	defer func() {
		u.inflightMu.Lock()
		again := u.inflight[instanceHash]
		delete(u.inflight, instanceHash)
		u.inflightMu.Unlock()
		if again {
			u.MaybeEnqueue(instanceHash)
		}
	}()

	meta, err := u.storage.GetMetadata(instanceHash)
	if err != nil {
		return errors.Wrap(err, "failed to load metadata")
	}
	if !u.eligible(meta) {
		return nil
	}
	if u.readSinceOffered(instanceHash, meta) {
		// Eviction offered it while it was cold; it has been read since,
		// and uploading it now would only bring it back on the next read.
		log.Debugf("Not demoting %s: it was read after eviction offered it", instanceHash)
		return nil
	}
	localID := meta.StorageID
	fileSize := CalculateFileSize(meta.ContentLength)

	if !u.anyTargetHealthy() {
		return nil // nothing to upload to; the rescan retries once a probe passes
	}
	small := u.small(meta)
	if !u.anyTargetMayHold(meta.SourceURL, small) {
		log.Debugf("No tiering target may hold %s; it stays on local storage", instanceHash)
		return nil
	}
	target := u.chooseTarget(fileSize, meta.SourceURL, small)
	if target == nil {
		// No target currently fits; nudge eviction so space opens up and
		// let the periodic sweep retry.
		u.eviction.TriggerEviction()
		tierDeferredNoRoomTotal.Inc()
		log.Debugf("No tiering target has room for %s (%d bytes); deferring", instanceHash, fileSize)
		return nil
	}

	// On the target the object counts toward the tiered tier's bucket for
	// its path, not the local one it had on local storage.
	targetNS := meta.NamespaceID
	if u.targetBucket != nil {
		targetNS = u.targetBucket(meta)
	}

	// Charge the tiering target up front so concurrent uploads cannot
	// collectively overrun the bucket; refunded on failure.
	if err := u.db.AddUsage(target.id, targetNS, fileSize); err != nil {
		return errors.Wrap(err, "failed to charge tiering usage")
	}
	u.eviction.NoteUsageIncrease(target.id, fileSize)
	refund := func() {
		if err := u.db.AddUsage(target.id, targetNS, -fileSize); err != nil {
			log.Warnf("Failed to refund tiering usage for %s: %v", instanceHash, err)
		}
		u.eviction.NoteUsageDecrease(target.id, fileSize)
	}

	intent := &TierUploadIntent{
		TargetStorageID:        target.id,
		OriginalStorageID:      localID,
		OriginalChunkSizeCode:  meta.ChunkSizeCode,
		OriginalChunkLocations: meta.ChunkLocations,
		Key:                    target.objectKey(instanceHash),
		Size:                   meta.ContentLength,
		NamespaceID:            meta.NamespaceID,
		TargetNamespaceID:      targetNS,
		StartedAt:              time.Now(),
	}
	if err := u.db.SetTierUploadIntent(instanceHash, intent); err != nil {
		refund()
		return errors.Wrap(err, "failed to record upload intent")
	}

	// abandon cleans up bucket + intent + usage after a failure.
	//
	// The delete runs on a context detached from ctx: the common reason to
	// abandon an upload is that ctx was cancelled by shutdown, and reusing it
	// would fail the delete and strand bytes in the bucket.  If the delete
	// fails anyway the intent is kept, not dropped -- an intent is the only
	// record that those bytes exist, so removing it while they remain would
	// break the invariant that every object in the bucket is covered by an
	// intent or by relocated metadata.  Recovery retries it.
	abandon := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierCleanupTimeout)
		defer cancel()
		if delErr := target.deleteObject(cleanupCtx, instanceHash); delErr != nil {
			log.Warnf("Failed to clean up remote object for %s after aborted tiering (keeping the intent so recovery retries): %v",
				instanceHash, delErr)
			return
		}
		refund()
		if delErr := u.db.DeleteTierUploadIntent(instanceHash); delErr != nil {
			log.Warnf("Failed to delete upload intent for %s: %v", instanceHash, delErr)
		}
	}

	reader, err := u.storage.NewObjectReader(instanceHash)
	if err != nil {
		abandon()
		u.noteUploadFailure(ctx, instanceHash, nil)
		return errors.Wrap(err, "failed to open object for upload")
	}
	uploadStart := time.Now()
	remote, uploadErr := target.uploadObject(ctx, instanceHash, meta.ContentType, meta.ContentLength, reader)
	reader.Close()
	if uploadErr != nil {
		recordTierUpload(target, tierUploadFailed, meta.ContentLength, 0)
		abandon()
		u.noteUploadFailure(ctx, instanceHash, target)
		return uploadErr
	}
	uploadTime := time.Since(uploadStart)

	// Relocate metadata; retry on OCC conflicts with concurrent metadata
	// writers (LRU updates, checksum merges).
	var prev *CacheMetadata
	for attempt := 0; ; attempt++ {
		prev, err = u.relocate(instanceHash, target.id, targetNS, &remote)
		if err == nil {
			break
		}
		if errors.Is(err, badger.ErrConflict) && attempt < tierRelocateRetries {
			time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
			continue
		}
		// If a concurrent tiering pass already relocated the object here,
		// the remote copy is live — refund only this pass's charge and
		// leave the object alone.
		if cur, curErr := u.storage.GetMetadata(instanceHash); curErr == nil && cur != nil && cur.StorageID == target.id {
			refund()
			if delErr := u.db.DeleteTierUploadIntent(instanceHash); delErr != nil {
				log.Warnf("Failed to delete upload intent for %s: %v", instanceHash, delErr)
			}
			return nil
		}
		// Relocation failed (e.g. object evicted mid-upload) — remove the
		// remote copy so nothing is leaked.
		recordTierUpload(target, tierUploadFailed, meta.ContentLength, 0)
		abandon()
		u.noteUploadFailure(ctx, instanceHash, nil)
		return errors.Wrap(err, "failed to relocate object metadata to tiering target")
	}

	recordTierUpload(target, tierUploadSucceeded, meta.ContentLength, uploadTime)
	if u.cold {
		recordTierDemotion(target, tierDemotedByUpload, meta.ContentLength)
	}
	u.inflightMu.Lock()
	delete(u.failures, instanceHash)
	u.inflightMu.Unlock()
	u.storage.publishTierName(target, instanceHash)

	// Record that the remote copy is now authoritative before touching the
	// local one.  If the process dies anywhere below, recovery needs to know
	// that the remote bytes belong to the object rather than to this intent.
	intent.RelocatedAt = time.Now()
	if err := u.db.SetTierUploadIntent(instanceHash, intent); err != nil {
		// Not fatal: recovery also treats "metadata already points at the
		// target" as proof the relocation committed.  Only the object-deleted
		// case needs the marker, so log and continue.
		log.Warnf("Failed to mark upload intent for %s as relocated: %v", instanceHash, err)
	}

	// Release the local copy, unless a reader is still working from it.
	// Mark first: see markPendingRelease.
	u.markPendingRelease(instanceHash)
	if !u.releaseLocalCopy(instanceHash, prev, target.id) {
		// A reader holds this version.  Its RangeReader captured the
		// pre-relocation metadata, so it is still reading the local chunk
		// files; deleting them now would break the transfer.  Leave the
		// intent in place: the release loop finishes the job as soon as the
		// reader lets go, and crash recovery does so after a restart.
		log.Debugf("Deferring local cleanup of tiered object %s: a reader still holds it", instanceHash)
		return nil
	}
	u.clearPendingRelease(instanceHash)

	if err := u.db.DeleteTierUploadIntent(instanceHash); err != nil {
		log.Warnf("Failed to delete upload intent for %s: %v", instanceHash, err)
	}
	log.Debugf("Tiered object %s (%d bytes) to tiering target %d", instanceHash, meta.ContentLength, target.id)
	return nil
}

// noteUploadFailure counts a failed attempt against an object, and stops
// trying it after tierMaxUploadAttempts.  A failure talking to the target is
// counted only if the target then passes a liveness probe: if it does not,
// the failure says nothing about the object, and the failed probe has already
// taken the target out of rotation.  Pass a nil target for failures that did
// not involve one.
func (u *tierUploader) noteUploadFailure(ctx context.Context, hash InstanceHash, target *tierTarget) {
	if ctx.Err() != nil {
		// Stopped, not failed: the attempt says nothing about the object
		// or the target.
		return
	}
	if target != nil && target.probe(ctx) != nil {
		return
	}
	u.inflightMu.Lock()
	u.failures[hash]++
	attempts := u.failures[hash]
	u.inflightMu.Unlock()
	if attempts == tierMaxUploadAttempts {
		tierUploadsAbandonedTotal.Inc()
		log.Warnf("Giving up on tiering object %s after %d failed attempts; it stays on local storage", hash, attempts)
	}
}

// givenUp reports whether the uploader has stopped trying an object.
func (u *tierUploader) givenUp(hash InstanceHash) bool {
	u.inflightMu.Lock()
	defer u.inflightMu.Unlock()
	return u.failures[hash] >= tierMaxUploadAttempts
}

// relocate moves the object's record onto the tiering target (see
// CacheDB.RelocateObject), which ends its local life: from then on the
// record names the target, and the local copy only waits to be released.
// So the move is made with the instance's writers shut out, and fences off
// every one of them (see instanceFences): a writer still running on the
// local copy -- an auto-repair, say -- writes nothing of it afterwards,
// where its block rows would otherwise outlive the move, as a bitmap of the
// tiered object.  It moves the object rather than deleting it, so a download
// that was still waiting for its transfer's result can still record the
// checksums it brings, or drop the object if it condemns the bytes just
// uploaded.  Readers are unaffected: one still working from the local
// copy keeps it until it lets go (see releaseLocalCopy).
func (u *tierUploader) relocate(instanceHash InstanceHash, targetID StorageID, targetNS NamespaceID, remote *TierObjectInfo) (*CacheMetadata, error) {
	if u.beforeRelocate != nil {
		u.beforeRelocate(instanceHash)
	}
	release := u.storage.fences.excludeForMove(instanceHash)
	prev, err := u.db.RelocateObject(instanceHash, targetID, targetNS, remote)
	release(err == nil)
	return prev, err
}

// releaseLocalCopy removes the local files of an object tiered to targetID
// and returns their capacity to the directories that held them.  prev must
// be the object's pre-relocation metadata, which still carries the chunk
// layout, so that a chunked object's bytes are refunded to every directory
// that held a chunk.
//
// Returns false without touching anything when a reader is pinned on the
// version, leaving the caller to retry later.  Returns true, also without
// touching anything, when the object was deleted and fetched again under
// the same instance hash since it was tiered -- reborn, its record names
// local storage again: the files at the recorded layout belong to the new
// copy then, and the old copy's local charge, if any remains, is reconciled
// by the next usage scan.
//
// The check and the release are made with the instance's writers and
// creators shut out (see instanceFences), so a fetch of the same version
// creates its files wholly before the check, which then sees it, or wholly
// after the old files are gone; it can never lose its new files to this
// release.
func (u *tierUploader) releaseLocalCopy(instanceHash InstanceHash, prev *CacheMetadata, targetID StorageID) bool {
	if u.beforeReleaseLocal != nil {
		u.beforeReleaseLocal(instanceHash)
	}
	// Nothing of the record is deleted here -- the relocation already
	// fenced the local life's writers off -- so the release does not
	// advance the fence.
	release := u.storage.fences.exclude(instanceHash)
	defer release(false)
	meta, err := u.storage.GetMetadata(instanceHash)
	if err != nil {
		log.Warnf("Failed to load the metadata of tiered object %s; leaving its local copy for a later pass: %v", instanceHash, err)
		return false
	}
	if meta != nil && meta.StorageID != targetID {
		log.Debugf("Tiered object %s was fetched again before its deferred local release; leaving the new copy alone", instanceHash)
		return true
	}
	if u.storage.IsObjectPinned(instanceHash) {
		return false
	}
	// A reader could still arrive between the check and the deletes.  It would
	// have to read the relocated metadata to do so, which points at the
	// bucket, so it never reaches the local files -- unlike the reader this
	// check protects, which captured the layout before relocation.
	for sid, bytes := range prev.PerDirectoryBytes() {
		if err := u.db.AddUsage(sid, prev.NamespaceID, -bytes); err != nil {
			log.Warnf("Failed to release local usage for tiered object %s on storage %d: %v", instanceHash, sid, err)
		}
		u.eviction.NoteUsageDecrease(sid, bytes)
	}
	u.storage.invalidateObjectCaches(instanceHash, prev.ChunkCount())
	if prev.IsInline() {
		// An inline object's local copy is its record's inline data.
		if err := u.db.DeleteRelocatedInlineData(instanceHash); err != nil {
			log.Warnf("Failed to remove the inline data of tiered object %s: %v", instanceHash, err)
		}
	} else {
		u.storage.deleteChunkFiles(instanceHash, prev.ContentLength, prev.StorageID, prev.ChunkSizeCode, prev.ChunkLocations)
	}
	return true
}

// localCopyFromIntent reconstructs the pre-relocation metadata an intent
// recorded, for use with releaseLocalCopy.
func localCopyFromIntent(intent *TierUploadIntent) *CacheMetadata {
	return &CacheMetadata{
		StorageID:      intent.OriginalStorageID,
		ContentLength:  intent.Size,
		ChunkSizeCode:  intent.OriginalChunkSizeCode,
		ChunkLocations: intent.OriginalChunkLocations,
		NamespaceID:    intent.NamespaceID,
	}
}

// settleRelocatedIntent finishes the local side of an intent whose relocation
// committed, reporting whether the intent may now be dropped.  It is the one
// place that decides this, so the release loop and crash recovery cannot
// disagree.
//
//   - Still tiered (metadata names the target): release the local copy,
//     unless a reader still holds it.
//   - Gone (no metadata): the object was deleted after it was tiered, while
//     its local copy was still waiting on a reader.  The deletion removed the
//     remote copy and refunded the target, because by then the metadata
//     named only the target -- it never saw the local copy.  Release that.
//   - Reborn (metadata names local storage): the object was deleted and
//     fetched again under the same instance hash, so the files at the
//     recorded layout now belong to the new copy.  Touch nothing.
//
// releaseLocalCopy tells the three apart, under the instance's fence.
func (u *tierUploader) settleRelocatedIntent(hash InstanceHash, intent *TierUploadIntent) bool {
	return u.releaseLocalCopy(hash, localCopyFromIntent(intent), intent.TargetStorageID)
}

// finishDeferredReleases completes the local cleanup for objects whose
// relocation committed while a reader still held the local copy.  Only
// committed relocations are touched: an upload still in flight belongs to
// its worker, which cleans up after itself if its object disappears.
//
// It walks every intent, as a backstop for releases the unpin observer
// missed; finishPendingReleases handles the common case.
func (u *tierUploader) finishDeferredReleases(ctx context.Context) {
	err := u.forEachIntent(ctx, func(hash InstanceHash, intent *TierUploadIntent) error {
		u.finishDeferredRelease(hash, intent)
		return nil
	})
	if err != nil && ctx.Err() == nil {
		log.Warnf("Failed to finish deferred tiering cleanups: %v", err)
	}
}

// finishPendingReleases retries the deferred releases the uploader knows are
// waiting, which is what a reader letting go can have unblocked.
func (u *tierUploader) finishPendingReleases(ctx context.Context) {
	u.pendingMu.Lock()
	pending := make([]InstanceHash, 0, len(u.pendingRelease))
	for h := range u.pendingRelease {
		pending = append(pending, h)
	}
	u.pendingMu.Unlock()

	for _, hash := range pending {
		if ctx.Err() != nil {
			return
		}
		intent, err := u.db.GetTierUploadIntent(hash)
		if err != nil {
			log.Warnf("Failed to read the upload intent for %s: %v", hash, err)
			continue
		}
		if intent == nil {
			u.clearPendingRelease(hash) // settled elsewhere
			u.settleDemotion(hash)
			continue
		}
		u.finishDeferredRelease(hash, intent)
	}
}

// finishDeferredRelease settles one intent if its relocation committed.
func (u *tierUploader) finishDeferredRelease(hash InstanceHash, intent *TierUploadIntent) {
	if intent.RelocatedAt.IsZero() {
		return
	}
	u.markPendingRelease(hash)
	if !u.settleRelocatedIntent(hash, intent) {
		return // still pinned; the reader's release will wake us
	}
	u.clearPendingRelease(hash)
	u.settleDemotion(hash)
	if err := u.db.DeleteTierUploadIntent(hash); err != nil {
		log.Warnf("Failed to delete upload intent for %s: %v", hash, err)
		return
	}
	log.Debugf("Completed deferred local cleanup of tiered object %s", hash)
}

// recover reconciles upload intents left behind by a crash.  Invariant:
// any object bytes in a bucket are referenced either by relocated metadata
// or by an intent — so walking the intents finds every possible leak.
func (u *tierUploader) recover(ctx context.Context) error {
	err := u.forEachIntent(ctx, func(hash InstanceHash, intent *TierUploadIntent) error {
		u.recoverIntent(ctx, hash, intent)
		return nil
	})
	if err != nil {
		return err
	}

	// Reap any incomplete uploads left over from a previous process.  Only
	// this cache can have live uploads under the prefix: registration
	// refuses a target whose identity object this cache did not create
	// unless the operator explicitly adopted it.
	for _, target := range u.storage.tierTargets {
		if aborted, err := target.reapStaleUploads(ctx, 0); err != nil {
			log.Warnf("Failed to reap stale uploads on %s: %v", target.DisplayURL(), err)
		} else if aborted > 0 {
			log.Infof("Reaped %d stale upload(s) on %s", aborted, target.DisplayURL())
		}
	}
	return nil
}

// recoverIntent settles one intent left behind by a previous process.  A
// failure is logged and the intent kept, so a later pass retries it.
func (u *tierUploader) recoverIntent(ctx context.Context, hash InstanceHash, intent *TierUploadIntent) {
	target := u.storage.getTierTarget(intent.TargetStorageID)
	if target == nil {
		// Target no longer configured; drop the intent — the object
		// (if any) will be found if the bucket is ever re-attached.
		log.Warnf("Upload intent for %s references unknown tiering target %d; dropping", hash, intent.TargetStorageID)
		if err := u.db.DeleteTierUploadIntent(hash); err != nil {
			log.Warnf("Failed to delete stale upload intent for %s: %v", hash, err)
		}
		return
	}
	// deleteRemote is bounded so that one unresponsive request cannot stall
	// recovery of everything behind it.
	deleteRemote := func() error {
		opCtx, cancel := context.WithTimeout(ctx, tierCleanupTimeout)
		defer cancel()
		return target.deleteObject(opCtx, hash)
	}
	refund := func() {
		if err := u.db.AddUsage(intent.TargetStorageID, intent.targetNamespace(), -CalculateFileSize(intent.Size)); err != nil {
			log.Warnf("Failed to refund tiering usage for %s during recovery: %v", hash, err)
		}
		u.eviction.NoteUsageDecrease(intent.TargetStorageID, CalculateFileSize(intent.Size))
	}

	meta, err := u.storage.GetMetadata(hash)
	if err != nil {
		log.Warnf("Failed to load metadata for pending upload %s; leaving its intent for a later pass: %v", hash, err)
		return
	}
	switch {
	case !intent.RelocatedAt.IsZero():
		// The relocation committed.  Whatever happened to the object
		// since, the target's charge is accounted for -- by the live
		// metadata, or refunded by the deletion -- so only the local
		// side can be left over.  See settleRelocatedIntent.
		if !u.settleRelocatedIntent(hash, intent) {
			u.markPendingRelease(hash)
			return // pinned; the reader's release will wake the loop
		}
		if meta == nil {
			// Belt and braces: the remote object should already be gone.
			if err := deleteRemote(); err != nil {
				log.Warnf("Failed to confirm removal of remote object %s during recovery: %v", hash, err)
			}
		}
	case meta == nil:
		// The object was deleted while the upload was still in flight, so
		// the remote bytes are this intent's to reclaim, as is the charge
		// taken for them.  The deletion refunded only the local storage.
		if err := deleteRemote(); err != nil {
			log.Warnf("Failed to delete orphaned remote object %s during recovery: %v", hash, err)
			return // keep the intent so a later pass retries
		}
		refund()
	case meta.StorageID == intent.TargetStorageID:
		// The metadata already names the target but the intent was never
		// marked relocated (that write is best-effort), so this is the
		// same leftover-local-copy case as above.
		u.storage.publishTierName(target, hash)
		if !u.releaseLocalCopy(hash, localCopyFromIntent(intent), intent.TargetStorageID) {
			u.markPendingRelease(hash)
			return // pinned; the reader's release will wake the loop
		}
	default:
		// Upload did not commit.  Remove any partial/complete bucket
		// copy, refund the up-front charge, and re-queue the object.
		if err := deleteRemote(); err != nil {
			log.Warnf("Failed to delete uncommitted remote object %s during recovery: %v", hash, err)
			return // keep the intent so a later pass retries
		}
		refund()
		// A cold target is offered objects by eviction, which will offer
		// this one again if local storage still needs the room.
		if !u.cold {
			u.MaybeEnqueue(hash)
		}
	}
	if err := u.db.DeleteTierUploadIntent(hash); err != nil {
		log.Warnf("Failed to delete upload intent for %s during recovery: %v", hash, err)
	}
}

// backfillScan walks existing metadata once and enqueues completed local
// objects that meet the tiering threshold (e.g. objects cached before a tiering
// target was configured, or deferred when the queue was previously full).
//
// It returns the number of objects queued and whether any eligible object
// could not be enqueued because the queue was full (deferred == true),
// signalling to the caller that more work remains.
func (u *tierUploader) backfillScan(ctx context.Context) (queued int, deferred bool) {
	err := u.db.ScanMetadata(func(instanceHash InstanceHash, meta *CacheMetadata) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !u.eligible(meta) || u.givenUp(instanceHash) {
			return nil
		}
		select {
		case u.queue <- instanceHash:
			tierQueueDepth.Set(float64(len(u.queue)))
			queued++
		default:
			deferred = true // queue full; a later rescan will pick it up
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		log.Warnf("tiering backfill scan failed: %v", err)
	}
	if queued > 0 {
		log.Infof("tiering backfill: queued %d candidate object(s)", queued)
	}
	return queued, deferred
}
