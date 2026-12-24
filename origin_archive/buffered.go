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

package origin_archive

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
)

// An origin-buffered export (§5.3 of the design) keeps its online copies
// itself, in the origin's storage cache, and recalls an object by copying it
// there from its source: a backend that can produce an object's bytes, but
// slowly, distantly or at a cost.  A read never makes a copy; only a recall
// does, and the copy stays while a stage request pins it.

// OnlineTier is the origin's own online tier for one export.
type OnlineTier interface {
	// Stat describes the object at its source.  Its locality is online and
	// nearline when the tier holds a complete copy of the object's current
	// version, and nearline otherwise.  The error is fs.ErrNotExist when
	// there is no such object.
	//
	// The copy of an object reported online cannot be evicted until
	// release is called; release is nil for any other object.  That keeps
	// the copy for the service to pin, when it finds the object online
	// already and so makes no recall.
	Stat(ctx context.Context, path string) (info ObjectInfo, release func(), err error)
	// Fill copies the current version of the object into the tier and
	// returns once the copy is complete.  A version larger than maxSize is
	// refused with ErrCannotCopy, since the room for the copy was admitted
	// at maxSize.  The copy cannot be evicted until
	// release is called, which gives the service time to record its pins.
	// The error is fs.ErrNotExist when the source no longer has the object,
	// and wraps ErrCannotCopy when the copy could never be made.
	//
	// The tier must have room for every pinned object, which the export's
	// MaxPinnedBytes ensures, since a recall is admitted only within it.
	Fill(ctx context.Context, path string, maxSize int64) (release func(), err error)
}

// ErrCannotCopy is the error of a copy into the online tier that no retry
// can make, such as of an object that its source gives no strong entity tag.
// Its recall fails.
var ErrCannotCopy = errors.New("the object cannot be copied into the online tier")

// bufferedHold is how long a copy stays held against eviction after the
// service has been told it is online, by a recall or a Stat, which is ample
// for the service to record the pins that keep it from then on.
const bufferedHold = 5 * time.Minute

// BufferedBackend recalls objects into an origin's online tier.  It holds
// no state the service needs across a restart: a recall it no longer knows
// is reported stopped, and the service submits it again.
type BufferedBackend struct {
	tier OnlineTier
	slot chan struct{}
	// hold is how long a finished copy stays held once reported; see
	// bufferedHold.
	hold time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu    sync.Mutex
	fills map[string]*bufferedFill // by path
	// holds are the holds handed over to a timer (see holdLocked), one for
	// each path, ended by their timers or, early, at Close.
	holds map[string]*bufferedHoldTimer
}

// bufferedHoldTimer is the hold on a copy, ended by a timer or Close.
type bufferedHoldTimer struct {
	timer   *time.Timer
	release func()
	// until is when the timer ends the hold.
	until time.Time
}

type bufferedFill struct {
	ref    string
	cancel context.CancelFunc
	done   bool
	err    error
	// release ends the hold on a finished copy; see bufferedHold.
	release func()
}

// NewBufferedBackend returns a backend that recalls objects into tier, at
// most concurrency at a time.  Close stops it.
func NewBufferedBackend(tier OnlineTier, concurrency int) *BufferedBackend {
	if concurrency <= 0 {
		concurrency = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &BufferedBackend{
		tier:   tier,
		slot:   make(chan struct{}, concurrency),
		hold:   bufferedHold,
		ctx:    ctx,
		cancel: cancel,
		fills:  map[string]*bufferedFill{},
		holds:  map[string]*bufferedHoldTimer{},
	}
}

// holdLocked keeps a hold on the copy at path for b.hold, or until Close.
// A copy already held keeps its one hold, for b.hold from now, and release,
// the new hold, is let go.  The caller holds b.mu.
func (b *BufferedBackend) holdLocked(path string, release func()) {
	if b.ctx.Err() != nil {
		release()
		return
	}
	if h := b.holds[path]; h != nil && h.timer.Stop() {
		release()
		h.until = time.Now().Add(b.hold)
		h.timer.Reset(b.hold)
		return
	}
	// A hold whose timer has fired already is ended by the timer's
	// function, which waits for b.mu; this one takes its place.
	h := &bufferedHoldTimer{release: release, until: time.Now().Add(b.hold)}
	b.holds[path] = h
	h.timer = time.AfterFunc(b.hold, func() {
		b.mu.Lock()
		if b.holds[path] == h {
			delete(b.holds, path)
		}
		b.mu.Unlock()
		h.release()
	})
}

// HeldCopies counts the copies in the tier that the backend holds against
// eviction, each once: finished copies not yet reported, and those held for
// a while after being reported online, by a recall or a lookup to stage.
func (b *BufferedBackend) HeldCopies() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.holds)
	for p, f := range b.fills {
		if _, held := b.holds[p]; f.release != nil && !held {
			n++
		}
	}
	return n
}

// Close stops every recall in progress, ends every hold, and waits for the
// recalls to return.
func (b *BufferedBackend) Close() {
	b.cancel()
	b.wg.Wait()
	b.mu.Lock()
	defer b.mu.Unlock()
	for p, f := range b.fills {
		if f.release != nil {
			f.release()
		}
		delete(b.fills, p)
	}
	for p, h := range b.holds {
		// A timer that has fired ends its hold itself.
		if h.timer.Stop() {
			h.release()
		}
		delete(b.holds, p)
	}
}

// Capabilities reports that a recall can be stopped, and that a release
// lets the tier evict the copy.
func (b *BufferedBackend) Capabilities() Capabilities {
	return Capabilities{Cancel: true, ReleaseFreesSpace: true}
}

// Stat asks the tier, and holds nothing.
func (b *BufferedBackend) Stat(ctx context.Context, path string) (ObjectInfo, error) {
	info, release, err := b.tier.Stat(ctx, path)
	if release != nil {
		release()
	}
	return info, err
}

// StatToStage asks the tier, and keeps an object it reports online so for
// bufferedHold, so that the service can pin it: an object found online when
// it is staged is never recalled, and nothing else would keep its copy from
// eviction until its pins are recorded.  Asking again about an object
// already held extends its one hold.
func (b *BufferedBackend) StatToStage(ctx context.Context, path string) (ObjectInfo, error) {
	info, release, err := b.tier.Stat(ctx, path)
	if release != nil {
		b.mu.Lock()
		b.holdLocked(path, release)
		b.mu.Unlock()
	}
	return info, err
}

// ValidateHints accepts any hints: the tier has no use for them, and they
// are opaque.
func (b *BufferedBackend) ValidateHints(map[string]string) error { return nil }

// SubmitRecalls starts a copy of each object that is not already being
// copied.  It refuses nothing.
func (b *BufferedBackend) SubmitRecalls(_ context.Context, batch []RecallSpec) (string, []RecallStatus, error) {
	ref := uuid.NewString()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return "", nil, ErrUnavailable
	}
	for _, spec := range batch {
		if f := b.fills[spec.Path]; f != nil && !f.done {
			f.ref = ref
			continue
		} else if f != nil && f.release != nil {
			// A finished copy submitted again: drop the old hold, as the
			// new copy takes one of its own.
			f.release()
		}
		ctx, cancel := context.WithCancel(b.ctx)
		f := &bufferedFill{ref: ref, cancel: cancel}
		b.fills[spec.Path] = f
		b.wg.Add(1)
		go b.fill(ctx, spec.Path, spec.AdmittedSize, f)
	}
	return ref, nil, nil
}

// fill copies one object into the tier, once a slot is free.
func (b *BufferedBackend) fill(ctx context.Context, path string, maxSize int64, f *bufferedFill) {
	defer b.wg.Done()
	defer f.cancel()
	release, err := func() (func(), error) {
		select {
		case b.slot <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		defer func() { <-b.slot }()
		return b.tier.Fill(ctx, path, maxSize)
	}()
	b.mu.Lock()
	defer b.mu.Unlock()
	f.done, f.err = true, err
	if err != nil {
		return
	}
	if b.fills[path] != f || b.ctx.Err() != nil {
		// Replaced or closed while copying.
		release()
		return
	}
	f.release = release
}

// RecallStatus reports each object's copy.  An object it knows nothing of,
// as after a restart, is reported stopped so that the service submits it
// again.  A finished copy is reported once, and then forgotten.
func (b *BufferedBackend) RecallStatus(_ context.Context, ref string, paths []string) ([]RecallStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RecallStatus, 0, len(paths))
	for _, p := range paths {
		st := RecallStatus{Path: p}
		f := b.fills[p]
		switch {
		case f == nil || f.ref != ref:
			st.Progress = RecallStopped
		case !f.done:
			st.Progress = RecallInProgress
		case f.err == nil:
			st.Progress = RecallOnline
			if release := f.release; release != nil {
				f.release = nil
				b.holdLocked(p, release)
			}
			delete(b.fills, p)
		case errors.Is(f.err, fs.ErrNotExist):
			st.Progress = RecallFailed
			st.Error = "the object no longer exists at its source"
			delete(b.fills, p)
		case errors.Is(f.err, ErrCannotCopy):
			st.Progress = RecallFailed
			st.Error = f.err.Error()
			delete(b.fills, p)
		default:
			// Cancelled, or the source failed: worth trying again, which
			// the service does a bounded number of times.
			st.Progress = RecallStopped
			log.Infof("Archive: copying %s into the online tier failed: %v", p, f.err)
			delete(b.fills, p)
		}
		out = append(out, st)
	}
	return out, nil
}

// CancelRecalls stops the copies submitted under ref.
func (b *BufferedBackend) CancelRecalls(_ context.Context, ref string, paths []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range paths {
		if f := b.fills[p]; f != nil && f.ref == ref && !f.done {
			f.cancel()
			delete(b.fills, p)
		}
	}
	return nil
}

// Release needs to do nothing: the tier keeps a copy only while the service
// reports it pinned (see Service.Pinned), so a released copy is already
// free to be evicted.
func (b *BufferedBackend) Release(context.Context, []string) error { return nil }

var _ Backend = (*BufferedBackend)(nil)

// Pinned reports whether a stage request holds the object at the federation
// path online.  An origin-buffered export's tier asks this of every copy it
// considers evicting.
func (s *Service) Pinned(fedPath string) (bool, error) {
	return s.engine.Pinned(fedPath)
}

// Pinned reports whether a stage request holds the object at the federation
// path online.
func (e *Engine) Pinned(fedPath string) (bool, error) {
	ex, _ := e.exportFor(fedPath)
	if ex == nil {
		return false, nil
	}
	var n int64
	err := e.db.Model(&stageFile{}).
		Where("export = ? AND path = ? AND state = ? AND released_at IS NULL AND pin_expires_at > ?",
			ex.FederationPrefix, fedPath, archive.StateCompleted, e.now()).
		Limit(1).Count(&n).Error
	return n > 0, err
}
