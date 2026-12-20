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
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

// RangeRequest represents a parsed HTTP Range header
type RangeRequest struct {
	Start int64
	End   int64 // -1 means "to end of file"
}

// ParseRangeHeader parses an HTTP Range header
// Supports: "bytes=start-end", "bytes=start-", "bytes=-suffix"
func ParseRangeHeader(rangeHeader string, contentLength int64) ([]RangeRequest, error) {
	if rangeHeader == "" {
		return nil, nil
	}

	if !strings.HasPrefix(rangeHeader, "bytes=") {
		return nil, errors.New("unsupported range unit")
	}

	rangeSpec := strings.TrimPrefix(rangeHeader, "bytes=")
	var ranges []RangeRequest

	for _, part := range strings.Split(rangeSpec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		var r RangeRequest

		if strings.HasPrefix(part, "-") {
			// Suffix range: "-500" means last 500 bytes
			suffix, err := strconv.ParseInt(part[1:], 10, 64)
			if err != nil {
				return nil, errors.Wrap(err, "invalid suffix range")
			}
			if suffix > contentLength {
				suffix = contentLength
			}
			r.Start = contentLength - suffix
			r.End = contentLength - 1
		} else if strings.HasSuffix(part, "-") {
			// Open-ended range: "500-" means from byte 500 to end
			start, err := strconv.ParseInt(part[:len(part)-1], 10, 64)
			if err != nil {
				return nil, errors.Wrap(err, "invalid range start")
			}
			r.Start = start
			r.End = contentLength - 1
		} else {
			// Full range: "500-1000"
			parts := strings.Split(part, "-")
			if len(parts) != 2 {
				return nil, errors.New("invalid range format")
			}

			start, err := strconv.ParseInt(parts[0], 10, 64)
			if err != nil {
				return nil, errors.Wrap(err, "invalid range start")
			}

			end, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil {
				return nil, errors.Wrap(err, "invalid range end")
			}

			r.Start = start
			r.End = end
		}

		// Validate range
		if r.Start < 0 || r.Start >= contentLength {
			return nil, errors.Errorf("range start %d out of bounds (content length: %d)", r.Start, contentLength)
		}
		if r.End >= contentLength {
			r.End = contentLength - 1
		}
		if r.Start > r.End {
			return nil, errors.Errorf("invalid range: start %d > end %d", r.Start, r.End)
		}

		ranges = append(ranges, r)
	}

	if len(ranges) == 0 {
		return nil, errors.New("no valid ranges in header")
	}

	return ranges, nil
}

// FormatContentRange formats a Content-Range header value
func FormatContentRange(start, end, total int64) string {
	return fmt.Sprintf("bytes %d-%d/%d", start, end, total)
}

// RangeReader implements io.ReadSeeker over a byte range of a cached object.
// It is the primary read-path abstraction that ties the block-level storage
// layer to HTTP response serving.
//
// Callers obtain a RangeReader via PersistentCache.GetRange (for explicit
// byte-range requests) or via PersistentCache.GetSeekableReader (wrapped in
// a SeekableReader so that http.ServeContent can handle Range negotiation).
//
// For normal (cached / cacheable) responses the RangeReader reads encrypted
// blocks from the StorageManager, fetching missing blocks on demand via the
// fetchBlocks callback wired to a BlockFetcherV2 instance.  It also performs
// a single round of transparent auto-repair when AES-GCM authentication
// detects on-disk corruption.
//
// For responses marked Cache-Control: no-store, the origin's body is piped
// directly through the noStoreReader field; the block-storage path is
// bypassed entirely.
type RangeReader struct {
	storage      *StorageManager
	instanceHash InstanceHash
	meta         *CacheMetadata
	start        int64
	end          int64
	position     int64
	blockState   *ObjectBlockState

	// Cached at construction so Read calls bypass TTL cache lookups.
	encryptor *BlockEncryptor // nil for inline objects
	file      *refCountedFile // chunk 0 / non-chunked FD; nil for inline

	// Fetch callback for missing blocks
	fetchBlocks func(ctx context.Context, startBlock, endBlock uint32) error

	// startFill, when set, starts a background fill of the object from a
	// missing block up to the next block present, or to last, and reports
	// whether one now covers the block, and if this call started it, a
	// channel closed when it ends (see PersistentCache.startFill).
	startFill func(block, last uint32, overDownload bool) (covered bool, started <-chan struct{})

	// fillRanges, when fillLimited, are the byte ranges of the object a
	// client asked for: a fill started by this reader stays within the one
	// the reader is in, and none starts outside them.  Unlimited, fills
	// reach as far as the reader's own range.  See LimitFill.
	fillRanges  []RangeRequest
	fillLimited bool

	// served are the runs of blocks this reader has served, or is serving;
	// WaitForCompletion waits for the verdict of whatever is still writing
	// any of them.  Reads are almost always sequential, so a read extends
	// the last run in place, and there is a run per seek, not per read.
	// Guarded by mu.
	served []blockSpan

	// noStoreReader is the read end of an io.Pipe for streaming no-store
	// responses.  When set, Read delegates here and Seek returns an error
	// because a pipe is forward-only.
	noStoreReader *noStoreBody

	// remoteStream serves objects that reside on a tiering target when
	// redirect is disabled (proxy mode).  Unlike noStoreReader it is
	// seekable, so http.ServeContent works normally.  When set, Read/Seek
	// delegate here and the block-storage path is bypassed.
	remoteStream *tierObjectStream

	// size is the content length of a no-store response.  It is only valid
	// when noStoreReader is set.
	size int64

	// onClose is called when the reader is closed (e.g., to close a lazily
	// created fetcher and release the reader's pin).
	onClose func()

	// detach records the reader closing with the object's shared block
	// state (see ObjectBlockState.AttachReader); it is idempotent.
	detach func()

	// completionDone / completionErr expose the terminal state of the
	// backing download (if any).  completionDone is closed when the
	// download finishes (success or error); completionErr returns its
	// terminal error and is safe to call only after completionDone closes.
	//
	// These are consumed by WaitForCompletion to surface verification
	// failures -- the origin's reported digest disagreeing with the bytes
	// we received -- in the X-Transfer-Status trailer.  The failure is
	// only known *after* the full body has been downloaded from the origin
	// and the post-download digest comparison runs; a successful read of
	// the cached blocks alone would otherwise mask it.
	completionDone <-chan struct{}
	completionErr  func() error

	// readCtx is the context Read reads under (see SetReadContext); nil
	// means context.Background.  Guarded by mu.
	readCtx context.Context
	// stopReadCtx stops what SetReadContext tied to readCtx ending -- the
	// closing of a no-store reader's pipe.  Set by SetReadContext under mu,
	// and called by Close.
	stopReadCtx func() bool

	// repairAttempted is set after a repair cycle completes without fixing
	// every corrupt block (i.e. the 32 MB cap was exhausted).  It prevents
	// unbounded re-fetch loops on persistent disk corruption.  After a
	// successful repair pass the flag is cleared so subsequent reads can
	// repair further blocks.
	repairAttempted bool

	mu sync.Mutex
}

// NewRangeReader creates a reader for a range request
// fetchBlocks is called when blocks need to be fetched from origin
func NewRangeReader(
	storage *StorageManager,
	instanceHash InstanceHash,
	start, end int64,
	fetchBlocks func(ctx context.Context, startBlock, endBlock uint32) error,
) (*RangeReader, error) {
	meta, err := storage.GetMetadata(instanceHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get metadata")
	}
	if meta == nil {
		return nil, errors.New("object not found")
	}

	// Validate range
	if start < 0 {
		start = 0
	}
	if end < 0 || end >= meta.ContentLength {
		end = meta.ContentLength - 1
	}
	if start > end {
		return nil, errors.New("invalid range")
	}

	// Get shared block state (thread-safe, shared across all readers for this object)
	blockState, err := storage.GetSharedBlockState(instanceHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get block state")
	}

	rr := &RangeReader{
		storage:      storage,
		instanceHash: instanceHash,
		meta:         meta,
		start:        start,
		end:          end,
		position:     start,
		blockState:   blockState,
		fetchBlocks:  fetchBlocks,
	}

	// Cache crypto + FD for disk-backed objects so that Read calls
	// bypass the TTL cache lookups performed by ReadBlocksInto.
	if meta.IsDisk() {
		dc, err := storage.getDiskCrypto(instanceHash)
		if err != nil {
			return nil, errors.Wrap(err, "failed to get disk crypto")
		}
		rr.encryptor = dc.encryptor

		if !meta.IsChunked() {
			rc, err := storage.getFile(instanceHash, meta.StorageID)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return nil, errors.Wrap(err, "failed to open object file")
				}
				// File was removed from disk — leave rr.file nil so the
				// first read triggers auto-repair instead of failing here.
			} else {
				rr.file = rc
			}
		}
	}

	// Every reader of the object, whatever path it came through, keeps any
	// fill of the object going until it closes.
	rr.detach = blockState.AttachReader()
	return rr, nil
}

// Read implements io.Reader with on-demand block fetching, under the
// context set with SetReadContext.
func (rr *RangeReader) Read(p []byte) (n int, err error) {
	rr.mu.Lock()
	ctx := rr.readCtx
	rr.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return rr.ReadContext(ctx, p)
}

// SetReadContext sets the context that Read reads under: a read waiting
// for a block that a download or fill has yet to write, or fetching one,
// gives up when it ends.  A caller that reads through the io.Reader
// interface -- http.ServeContent, io.Copy -- has no other way to pass one,
// and without it a reader whose client has gone stays blocked, and
// attached to the object, for as long as the transfer it waits on takes:
// with a stalled origin, until that transfer times out, keeping the
// transfer from ever going idle in the meantime.
//
// The streams a reader may read instead of the cached blocks honour ctx
// too.  A no-store reader's read blocks on the pipe from the origin's
// transfer, so when ctx ends the pipe is closed with ctx's cause (see
// noStoreBody.CloseWithError): the read returns, and the transfer is
// stopped rather than run on with nothing to read it.  A reader proxying
// an object from a tiering target passes ctx on to its stream (see
// tierObjectStream.setReadContext), so a read stalled on the target gives
// up too.  Call it before reading.
func (rr *RangeReader) SetReadContext(ctx context.Context) {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.readCtx = ctx
	if rr.noStoreReader != nil {
		if rr.stopReadCtx != nil {
			rr.stopReadCtx()
		}
		body := rr.noStoreReader
		rr.stopReadCtx = context.AfterFunc(ctx, func() { _ = body.CloseWithError(context.Cause(ctx)) })
	}
	if rr.remoteStream != nil {
		rr.remoteStream.setReadContext(ctx)
	}
}

// ReadContext reads with context for cancellation
func (rr *RangeReader) ReadContext(ctx context.Context, p []byte) (n int, err error) {
	rr.mu.Lock()
	defer rr.mu.Unlock()

	// Streaming no-store mode: forward-only pipe from origin
	if rr.noStoreReader != nil {
		n, err = rr.noStoreReader.Read(p)
		if err != nil && err != io.EOF && ctx.Err() != nil {
			// The pipe was closed because the reader's context ended
			// (see SetReadContext); say why, not that the pipe is closed.
			err = context.Cause(ctx)
		}
		return n, err
	}

	// Tiering proxy mode: delegate to the remote stream
	if rr.remoteStream != nil {
		return rr.remoteStream.Read(p)
	}

	if rr.position > rr.end {
		return 0, io.EOF
	}

	// Calculate how much to read
	toRead := int64(len(p))
	remaining := rr.end - rr.position + 1
	if toRead > remaining {
		toRead = remaining
	}

	// Align to block boundaries for zero-copy decryption (short reads
	// are legal per io.Reader).
	if toRead > BlockDataSize {
		if off := int64(ContentOffsetWithinBlock(rr.position)); off == 0 {
			toRead = (toRead / BlockDataSize) * BlockDataSize
		} else {
			toRead = BlockDataSize - off
		}
	}

	// For inline storage, we don't need to check blocks - data is complete
	if rr.meta.IsInline() {
		data, err := rr.storage.ReadInline(rr.instanceHash)
		if err != nil {
			return 0, err
		}

		startInData := rr.position
		endInData := rr.position + toRead
		if endInData > int64(len(data)) {
			endInData = int64(len(data))
		}

		n = copy(p, data[startInData:endInData])
		rr.position += int64(n)

		if rr.position > rr.end {
			return n, io.EOF
		}
		return n, nil
	}

	// For disk storage, calculate which blocks we need
	startBlock := ContentOffsetToBlock(rr.position)
	endOffset := rr.position + toRead - 1
	endBlock := ContentOffsetToBlock(endOffset)

	// Ensure all needed blocks are available (fetch missing ones)
	if err := rr.ensureBlocks(ctx, startBlock, endBlock); err != nil {
		return 0, err
	}

	// Read data from disk directly into p (avoids TTL cache lookups)
	n, err = rr.readDiskDirect(p[:toRead], rr.position)
	if err != nil {
		// Attempt auto-repair: identify corrupt blocks, re-download, retry once
		n, err = rr.repairAndRetryInto(ctx, p[:toRead], startBlock, endBlock, err)
		if err != nil {
			return 0, err
		}
	}

	rr.position += int64(n)

	if rr.position > rr.end {
		return n, io.EOF
	}

	return n, nil
}

// ensureBlocks checks that all blocks in [startBlock, endBlock] are in the
// shared block state.  If a background download is in progress (indicated by
// ObjectBlockState.downloading), it waits for each block to be written before
// falling back to an on-demand fetch from the origin.
func (rr *RangeReader) ensureBlocks(ctx context.Context, startBlock, endBlock uint32) error {
	rr.served = addSpan(rr.served, blockSpan{startBlock, endBlock})
	for block := startBlock; block <= endBlock; block++ {
		if rr.blockState.Contains(block) {
			continue
		}

		// Wait for a download or fill due to write this block -- unless it
		// is the whole-object download and it will not reach the block soon,
		// in which case a fill fetches it sooner (see writerOf).
		writer, bound := rr.blockState.writerOf(block)
		if writer == alreadyWritten {
			continue
		}
		overDownload := writer == distantDownload
		// Why this read goes past the download, if it does; counted once
		// the read is known to go on.
		var past pastDownloadReason
		if overDownload {
			past = pastDistantDownload
		}
		if writer == fillWriter || writer == downloadWriter {
			found, late := rr.waitForBlock(ctx, block, bound)
			if found {
				continue
			}
			// The download did not write the block within its estimate and
			// the slack: it is slower than it looked, so fill past it.
			overDownload = writer == downloadWriter
			if late {
				past = pastLateDownload
			}
		}

		// If the context is done, bail out.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := rr.blockState.Condemned(); err != nil {
			return errors.Wrap(err, "the cached copy was dropped")
		}
		if past != "" && rr.storage.countsCacheMetrics() {
			recordReadPastDownload(past)
		}

		// Nothing is writing the block.  Rather than fetch only the blocks
		// this read covers -- http.ServeContent reads 32 KB at a time, so a
		// reader of a partly cached object would fetch the rest of it one
		// small origin request after another -- start a background fill
		// from here to the next block present (or the end of this reader's
		// range), which this and every other reader then wait on.
		if last, ok := rr.fillLimit(); ok && block <= last && rr.startFill != nil {
			if covered, _ := rr.startFill(block, last, overDownload); covered {
				if rr.blockState.WaitForBlock(ctx, block) {
					continue
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := rr.blockState.Condemned(); err != nil {
					return errors.Wrap(err, "the cached copy was dropped")
				}
				// The fill ended without writing the block (it failed,
				// or stopped); fetch it directly.
			}
		}

		// Block still not available and no background download in
		// progress — fall back to fetching from origin.
		if rr.fetchBlocks == nil {
			return errors.Errorf("block %d not available and no fetch callback", block)
		}
		// Find contiguous range of missing blocks
		fetchStart := block
		fetchEnd := block
		for fetchEnd < endBlock && !rr.blockState.Contains(fetchEnd+1) {
			fetchEnd++
		}

		log.Debugf("Fetching blocks %d-%d for range read", fetchStart, fetchEnd)
		if err := rr.fetchBlocks(ctx, fetchStart, fetchEnd); err != nil {
			return errors.Wrapf(err, "failed to fetch blocks %d-%d", fetchStart, fetchEnd)
		}

		// The shared block state is updated by the BlockWriter,
		// so we don't need to manually update here.
		block = fetchEnd
	}
	return nil
}

// waitForBlock waits for a block as WaitForBlock does, for at most bound
// when bound is positive.  It reports whether the block is present, and
// whether the wait gave up because bound ran out.
func (rr *RangeReader) waitForBlock(ctx context.Context, block uint32, bound time.Duration) (found, late bool) {
	if bound <= 0 {
		return rr.blockState.WaitForBlock(ctx, block), false
	}
	boundCtx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	found = rr.blockState.WaitForBlock(boundCtx, block)
	return found, !found && ctx.Err() == nil && errors.Is(boundCtx.Err(), context.DeadlineExceeded)
}

// LimitFill bounds the background fills this reader may start (see
// ensureBlocks) to the given byte ranges of the object: a fill stays within
// the range the reader is reading, and none starts outside every range (so
// no ranges at all means no fills).  The cache's HTTP handler reads every
// object through a reader of the whole object and lets http.ServeContent
// seek it to each requested range in turn, so it states the ranges here: a
// request for a few bytes of a large, partly cached object must not start a
// fill of everything after them, and a multi-range request -- a vector read
// -- fills each of its ranges with one request.
func (rr *RangeReader) LimitFill(ranges []RangeRequest) {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.fillRanges = ranges
	rr.fillLimited = true
}

// fillLimit returns the last block a fill started by this reader, at its
// current position, may reach, or false if it may start none.  The caller
// holds rr.mu.
func (rr *RangeReader) fillLimit() (uint32, bool) {
	end := rr.end
	if rr.fillLimited {
		found := false
		for _, r := range rr.fillRanges {
			if r.Start <= rr.position && rr.position <= r.End {
				end, found = min(end, r.End), true
				break
			}
		}
		if !found {
			return 0, false
		}
	}
	if end < 0 {
		return 0, false
	}
	return ContentOffsetToBlock(end), true
}

// maxRepairBlocks is the maximum number of blocks repaired in a single
// auto-repair pass (~32 MB of payload data).  For very large objects (e.g.
// 100 GB) the entire block bitmap could be flagged corrupt when the data
// file is missing, and re-fetching all of it in one go would be impractical.
// Instead we cap each pass and clear repairAttempted on success so that
// subsequent Read calls can repair the next batch.
const maxRepairBlocks = 32 * 1024 * 1024 / BlockDataSize // ~8 224

// repairAndRetry is called when ReadBlocks returns a decryption/corruption
// error.  It serializes repair through the shared ObjectBlockState.repairMu
// so that concurrent readers don't race.  After acquiring the lock, it
// re-checks whether the blocks are actually corrupt (another goroutine may
// have already repaired them).
//
// Repair is capped at maxRepairBlocks per invocation.  After a successful
// (partial or full) repair the repairAttempted flag is cleared so later
// reads can heal additional blocks progressively.
func (rr *RangeReader) repairAndRetry(ctx context.Context, startBlock, endBlock uint32, toRead int, origErr error) ([]byte, error) {
	// Circuit breaker: only attempt auto-repair once per reader between
	// successful repairs.  Persistent disk corruption (e.g. a bad sector)
	// would otherwise cause an unbounded re-fetch loop.
	if rr.repairAttempted {
		return nil, errors.Wrap(origErr, "auto-repair already attempted for this reader; refusing to retry")
	}
	rr.repairAttempted = true

	if rr.fetchBlocks == nil {
		log.Warnf("Auto-repair: skipping repair for %s — no fetch callback available", rr.instanceHash)
		return nil, origErr // can't repair without a fetch callback
	}
	if err := rr.blockState.Condemned(); err != nil {
		return nil, errors.Wrap(err, "the cached copy was dropped")
	}

	// Serialize repair operations for this object.  If another goroutine is
	// already repairing, we wait and then re-try the read — the corruption
	// may have been fixed.
	rr.blockState.LockRepair()
	defer rr.blockState.UnlockRepair()

	// After acquiring repairMu, re-try the read first.  A concurrent repair
	// may have already fixed the blocks while we were waiting.
	data, retryErr := rr.storage.ReadBlocks(rr.instanceHash, rr.position, toRead)
	if retryErr == nil {
		log.Debugf("Auto-repair: blocks %d-%d in %s were fixed by concurrent repair", startBlock, endBlock, rr.instanceHash)
		rr.repairAttempted = false
		return data, nil
	}

	// Still failing — identify exactly which blocks are corrupt
	corrupt, idErr := rr.storage.IdentifyCorruptBlocks(rr.instanceHash, startBlock, endBlock)
	if idErr != nil {
		log.Warnf("Auto-repair: failed to identify corrupt blocks for %s: %v", rr.instanceHash, idErr)
		return nil, origErr
	}
	if len(corrupt) == 0 {
		// IdentifyCorruptBlocks found nothing wrong — the on-disk data
		// decrypts fine.  The original error was likely a stale bitmap entry.
		// Re-try the read with current shared state.
		log.Debugf("Auto-repair: no corrupt blocks found in %s (blocks %d-%d), retrying read",
			rr.instanceHash, startBlock, endBlock)
		data, err := rr.storage.ReadBlocks(rr.instanceHash, rr.position, toRead)
		if err != nil {
			return nil, errors.Wrap(err, "auto-repair: read fails even after corruption check found no issues")
		}
		rr.repairAttempted = false
		return data, nil
	}

	// Cap the number of blocks we repair in one pass.  When the file is
	// missing, IdentifyCorruptBlocks returns EVERY block in the bitmap,
	// which could be millions for a large object.  We limit to ~32 MB so
	// the re-fetch stays bounded and clear the circuit breaker on success
	// so the next Read can heal further blocks.
	capped := false
	if len(corrupt) > maxRepairBlocks {
		log.Warnf("Auto-repair: %d corrupt blocks in %s exceeds per-pass limit of %d; repairing first %d",
			len(corrupt), rr.instanceHash, maxRepairBlocks, maxRepairBlocks)
		corrupt = corrupt[:maxRepairBlocks]
		capped = true
	}

	log.Warnf("Auto-repair: detected %d corrupt block(s) in %s; re-downloading from origin",
		len(corrupt), rr.instanceHash)

	// Clear corrupt blocks from the persistent bitmap and the shared block
	// state so the fetcher treats them as missing -- unless the object has
	// been deleted since this reader opened it, when they may be blocks of
	// a new instance under the same hash.
	if cleared, err := rr.storage.clearCorruptBlocks(rr.instanceHash, rr.meta.DataKey, rr.blockState, corrupt); err != nil {
		log.Warnf("Failed to clear corrupt block state for %s: %v", rr.instanceHash, err)
		return nil, origErr
	} else if !cleared {
		return nil, errors.Wrap(origErr, "the cached copy was deleted")
	}

	// Re-fetch the corrupt blocks.  Expand [startBlock, endBlock] to cover
	// all blocks we just cleared so ensureBlocks can find and fetch them.
	fetchStart := startBlock
	fetchEnd := endBlock
	for _, b := range corrupt {
		if b < fetchStart {
			fetchStart = b
		}
		if b > fetchEnd {
			fetchEnd = b
		}
	}
	if err := rr.ensureBlocks(ctx, fetchStart, fetchEnd); err != nil {
		return nil, errors.Wrap(err, "auto-repair: failed to re-fetch corrupt blocks")
	}

	// Retry the read
	data, err := rr.storage.ReadBlocks(rr.instanceHash, rr.position, toRead)
	if err != nil {
		if capped {
			// More corrupt blocks remain beyond the cap.  The next Read()
			// should be allowed to repair further.
			rr.repairAttempted = false
		}
		return nil, errors.Wrap(err, "auto-repair: read still fails after re-download")
	}

	// Repair succeeded — allow future reads to repair additional blocks if
	// the corrupt set was capped.
	rr.repairAttempted = false

	// Re-open the file handle if it was nil (file was recreated on disk).
	if rr.file == nil && !rr.meta.IsChunked() {
		if rc, err := rr.storage.getFile(rr.instanceHash, rr.meta.StorageID); err == nil {
			rr.file = rc
		}
	}

	return data, nil
}

// repairAndRetryInto is like repairAndRetry but copies the re-read data
// into dst instead of returning a fresh allocation.  The repair path is
// cold so the extra copy from the internal ReadBlocks is acceptable.
func (rr *RangeReader) repairAndRetryInto(ctx context.Context, dst []byte, startBlock, endBlock uint32, origErr error) (int, error) {
	data, err := rr.repairAndRetry(ctx, startBlock, endBlock, len(dst), origErr)
	if err != nil {
		return 0, err
	}
	return copy(dst, data), nil
}

// readDiskDirect reads and decrypts blocks directly into dst using the
// RangeReader's cached encryptor, blockState, and (for non-chunked objects)
// file handle.  This bypasses the per-call TTL cache lookups that
// ReadBlocksInto performs (getDiskCrypto, GetSharedBlockState, getFile).
func (rr *RangeReader) readDiskDirect(dst []byte, off int64) (int, error) {
	meta := rr.meta
	encryptor := rr.encryptor

	endOffset := off + int64(len(dst))
	if endOffset > meta.ContentLength {
		endOffset = meta.ContentLength
	}
	actualLen := int(endOffset - off)
	if actualLen <= 0 {
		return 0, nil
	}

	startBlock := ContentOffsetToBlock(off)
	endBlock := ContentOffsetToBlock(endOffset - 1)

	if !rr.blockState.ContainsRange(startBlock, endBlock) {
		missing := rr.blockState.MissingInRange(startBlock, endBlock)
		if len(missing) > 0 {
			return 0, errors.Errorf("block %d not yet downloaded", missing[0])
		}
		return 0, errors.New("blocks not yet downloaded")
	}

	if meta.IsChunked() {
		return rr.storage.readBlocksChunkedInto(rr.instanceHash, meta, encryptor, dst[:actualLen], off)
	}

	if rr.file == nil {
		return 0, errors.New("object file is missing from disk")
	}

	return decryptBlocksFromFile(rr.file.File(), meta.ContentLength, encryptor, dst[:actualLen], off, rr.storage.ptCache, rr.instanceHash, 0)
}

// Close closes the range reader
func (rr *RangeReader) Close() error {
	if rr.file != nil {
		rr.file.Release()
		rr.file = nil
	}
	var err error
	if rr.stopReadCtx != nil {
		rr.stopReadCtx()
		rr.stopReadCtx = nil
	}
	if rr.noStoreReader != nil {
		err = rr.noStoreReader.Close()
	}
	if rr.remoteStream != nil {
		err = rr.remoteStream.Close()
	}
	if rr.detach != nil {
		rr.detach()
	}
	if rr.onClose != nil {
		rr.onClose()
	}
	return err
}

// WaitForCompletion returns the terminal error of the backing download (if
// any).  Intended to be called by the serving path *after* the body has
// finished streaming, so that a post-download verification failure -- e.g.
// the origin's reported digest disagreeing with the bytes received -- can be
// surfaced to the client through the X-Transfer-Status trailer rather than
// being silently masked by an otherwise-successful read of the cached blocks.
//
// Behavior depends on what the reader was asked to read:
//
//   - Full-object reads block until the download finishes (subject to ctx).
//     The client is already waiting for the whole body, so the small extra
//     wait for the post-body digest comparison is acceptable and necessary
//     to detect verification failures.
//
//   - Partial-range reads do NOT block.  The client only asked for a slice
//     (which may be a few KB of a multi-GB object); the backing download
//     may still have far more body to fetch.  We only surface an error if
//     verification has *already* completed -- never make the range response
//     wait for the rest of the download.
//
// Returns nil when there is no backing download, the download completed
// successfully, ctx is cancelled while waiting, or (in the partial-range
// case) verification hasn't completed yet.
func (rr *RangeReader) WaitForCompletion(ctx context.Context) error {
	if rr == nil {
		return nil
	}
	if rr.completionDone != nil {
		if rr.isFullRead() {
			select {
			case <-rr.completionDone:
			case <-ctx.Done():
				return nil
			}
			if err := rr.completionErr(); err != nil {
				return err
			}
		} else {
			// Partial range: non-blocking peek.
			select {
			case <-rr.completionDone:
				if err := rr.completionErr(); err != nil {
					return err
				}
			default:
			}
		}
	}
	// The reader's blocks may have come from fills -- its own or another
	// reader's -- or from a whole-object download it joined as a cache hit.
	// A block counts as written once it is flushed, before its writer's
	// transfer has reported, and a writer's verdict, which comes after its
	// last block, drops the object if it condemns the data.  Whether the
	// reader had to wait for a block says nothing about whether its writer
	// had finished, so ask the block state what is still writing any block
	// the reader served, and wait for the verdict of every such fill: a fill
	// is bounded by the range its reader asked for, so this is cheap even
	// for a small range read.  A whole-object read also waits for a
	// whole-object download in progress; a partial range does not wait for
	// a whole download, as above.  Then the reader knows whether its bytes
	// came from a copy found bad, and a whole-object read that succeeds
	// leaves the object cached.
	if rr.blockState == nil {
		return nil
	}
	rr.mu.Lock()
	served := slices.Clone(rr.served)
	full := rr.isFullRead() && !rr.fillLimited
	rr.mu.Unlock()
	var writers []<-chan struct{}
	if len(served) > 0 {
		fills, download := rr.blockState.writersOver(served)
		writers = fills
		if full && download != nil {
			writers = append(writers, download)
		}
	}
	for _, done := range writers {
		select {
		case <-done:
		case <-ctx.Done():
			return nil
		}
	}
	if err := rr.blockState.Condemned(); err != nil {
		return errors.Wrap(err, "the cached copy was dropped")
	}
	return nil
}

// isFullRead reports whether this reader's range covers the entire object,
// which is the condition under which WaitForCompletion may block.  An object
// with unknown ContentLength (chunked / -1) is conservatively treated as
// "not full" so we never block indefinitely waiting for a size we don't know.
func (rr *RangeReader) isFullRead() bool {
	return rr.meta != nil &&
		rr.meta.ContentLength > 0 &&
		rr.start == 0 &&
		rr.end == rr.meta.ContentLength-1
}

// Seek implements io.Seeker (limited to within the range)
func (rr *RangeReader) Seek(offset int64, whence int) (int64, error) {
	rr.mu.Lock()
	defer rr.mu.Unlock()

	// Streaming no-store mode: cannot seek a pipe
	if rr.noStoreReader != nil {
		return 0, errors.New("seek not supported on streaming no-store response")
	}

	// Tiering proxy mode: the remote stream is seekable
	if rr.remoteStream != nil {
		return rr.remoteStream.Seek(offset, whence)
	}

	var newPos int64
	switch whence {
	case io.SeekStart:
		newPos = rr.start + offset
	case io.SeekCurrent:
		newPos = rr.position + offset
	case io.SeekEnd:
		newPos = rr.end + 1 + offset
	default:
		return 0, errors.New("invalid whence")
	}

	if newPos < rr.start {
		newPos = rr.start
	}
	if newPos > rr.end+1 {
		newPos = rr.end + 1
	}

	rr.position = newPos
	return newPos - rr.start, nil
}

// ContentLength returns the length of the range
func (rr *RangeReader) ContentLength() int64 {
	if rr.noStoreReader != nil {
		return rr.size
	}
	return rr.end - rr.start + 1
}

// ContentRange returns the Content-Range header value
func (rr *RangeReader) ContentRange() string {
	return FormatContentRange(rr.start, rr.end, rr.meta.ContentLength)
}

// IsRangeRequest checks if a request contains a Range header
func IsRangeRequest(req *http.Request) bool {
	return req.Header.Get("Range") != ""
}
