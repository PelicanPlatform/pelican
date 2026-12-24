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
	"fmt"
	"io/fs"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/metrics"
)

// fakeTier is an online tier whose copies finish only when the test says.
type fakeTier struct {
	mu      sync.Mutex
	objects map[string]*fakeTierObject
}

type fakeTierObject struct {
	size   int64
	online bool
	// fillErr, when set, is the error of every copy.
	fillErr error
	// gate, while open, holds a copy of the object back; closing it lets
	// the copy finish.
	gate chan struct{}
	// fills counts copies started; held, holds not yet released;
	// cancelled, copies that gave up because their context ended.
	fills, held, cancelled int
	// maxSize is the limit the last copy was given.
	maxSize int64
}

func newFakeTier() *fakeTier { return &fakeTier{objects: map[string]*fakeTierObject{}} }

func (t *fakeTier) put(p string, size int64, online bool) *fakeTierObject {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := &fakeTierObject{size: size, online: online, gate: make(chan struct{})}
	t.objects[p] = o
	return o
}

func (t *fakeTier) object(p string) (fakeTierObject, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.objects[p]
	if !ok {
		return fakeTierObject{}, false
	}
	return *o, true
}

func (t *fakeTier) Stat(_ context.Context, p string) (ObjectInfo, func(), error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.objects[p]
	if !ok {
		return ObjectInfo{}, nil, fs.ErrNotExist
	}
	if !o.online {
		return ObjectInfo{Size: o.size, Locality: archive.LocalityNearline}, nil, nil
	}
	return ObjectInfo{Size: o.size, Locality: archive.LocalityOnlineNearline}, t.holdLocked(o), nil
}

// holdLocked holds o, until the returned function is called.  The caller
// holds t.mu.
func (t *fakeTier) holdLocked(o *fakeTierObject) func() {
	o.held++
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			o.held--
		})
	}
}

func (t *fakeTier) Fill(ctx context.Context, p string, maxSize int64) (func(), error) {
	t.mu.Lock()
	o, ok := t.objects[p]
	if ok {
		o.fills++
		o.maxSize = maxSize
	}
	t.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fill %s: %w", p, fs.ErrNotExist)
	}
	if o.fillErr != nil {
		return nil, o.fillErr
	}
	select {
	case <-o.gate:
	case <-ctx.Done():
		t.mu.Lock()
		o.cancelled++
		t.mu.Unlock()
		return nil, ctx.Err()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	o.online = true
	return t.holdLocked(o), nil
}

// newBufferedFixture is an engine whose one export, /tape, is
// origin-buffered over a fake tier.
func newBufferedFixture(t *testing.T) (*engineFixture, *fakeTier, *BufferedBackend) {
	t.Helper()
	f := newEngineFixture(t, nil)
	tier := newFakeTier()
	b := NewBufferedBackend(tier, 4)
	b.hold = 0
	t.Cleanup(b.Close)
	f.export.Backend = b
	return f, tier, b
}

func pinned(t *testing.T, f *engineFixture, fedPath string) bool {
	t.Helper()
	ok, err := f.engine.Pinned(fedPath)
	require.NoError(t, err)
	return ok
}

// TestBufferedRecall follows a stage request through an origin-buffered
// export: the object is copied into the tier, held until the service has
// recorded its pin, and pinned until the request releases it.
func TestBufferedRecall(t *testing.T) {
	f, tier, b := newBufferedFixture(t)
	b.hold = time.Hour // ended by Close, below
	obj := tier.put("/cold", 10, false)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	f.settle(t)
	require.Eventually(t, func() bool { o, _ := tier.object("/cold"); return o.fills == 1 },
		10*time.Second, 10*time.Millisecond, "the recall must start a copy")
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"], "a copy in progress is a recall in progress")
	assert.False(t, pinned(t, f, "/tape/cold"))

	close(obj.gate)
	require.Eventually(t, func() bool { o, _ := tier.object("/cold"); return o.online },
		10*time.Second, 10*time.Millisecond)
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/cold"])
	assert.True(t, pinned(t, f, "/tape/cold"), "a completed file pins its object")
	assert.False(t, pinned(t, f, "/tape/other"))
	o, _ := tier.object("/cold")
	assert.NotZero(t, o.held, "the copy is still held once its pin is recorded")
	b.Close()
	o, _ = tier.object("/cold")
	assert.Zero(t, o.held, "Close ends every hold")

	require.NoError(t, f.engine.Release(context.Background(), s.ID, []string{"/tape/cold"}))
	assert.False(t, pinned(t, f, "/tape/cold"), "a released file pins nothing")
	o, _ = tier.object("/cold")
	assert.Equal(t, 1, o.fills, "an object is copied once")
	assert.EqualValues(t, 10, o.maxSize, "the copy may be no larger than the object was admitted at")
}

// TestBufferedOnlineObjectIsNotCopied checks that staging an object the tier
// already holds pins it without copying it again, and that the copy is held
// from when it is found until its pin is recorded.
func TestBufferedOnlineObjectIsNotCopied(t *testing.T) {
	f, tier, b := newBufferedFixture(t)
	b.hold = time.Hour // ended by Close, below
	tier.put("/warm", 10, true)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/warm")
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/warm"])
	assert.True(t, pinned(t, f, "/tape/warm"))
	f.settle(t)
	o, _ := tier.object("/warm")
	assert.Zero(t, o.fills)
	assert.NotZero(t, o.held, "the copy found online is held until it is pinned")
	assert.Positive(t, b.HeldCopies())
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))
	t.Cleanup(f.engine.withdrawMetrics)
	held := metrics.OriginArchiveTierHeldCopies.WithLabelValues("/tape")
	assert.Equal(t, float64(b.HeldCopies()), testutil.ToFloat64(held), "the gauge reports the backend's holds")
	b.Close()
	o, _ = tier.object("/warm")
	assert.Zero(t, o.held, "Close ends every hold")
	assert.Zero(t, b.HeldCopies())
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))
	assert.Zero(t, testutil.ToFloat64(held))
}

// TestBufferedPinExpires checks that a pin lasts only its lifetime.
func TestBufferedPinExpires(t *testing.T) {
	f, tier, _ := newBufferedFixture(t)
	tier.put("/warm", 10, true)
	alice := f.user(t, "alice")
	f.submit(t, alice, "/tape/warm")
	f.step(t)
	require.True(t, pinned(t, f, "/tape/warm"))
	f.clock.advance(f.export.Settings.DefaultPinLifetime + time.Second)
	assert.False(t, pinned(t, f, "/tape/warm"))
}

// TestBufferedCancelStopsTheCopy checks that cancelling the only request for
// an object stops its copy.
func TestBufferedCancelStopsTheCopy(t *testing.T) {
	f, tier, _ := newBufferedFixture(t)
	tier.put("/cold", 10, false)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	f.settle(t)
	require.Eventually(t, func() bool { o, _ := tier.object("/cold"); return o.fills == 1 },
		10*time.Second, 10*time.Millisecond)

	require.NoError(t, f.engine.Cancel(context.Background(), s.ID, []string{"/tape/cold"}))
	require.Eventually(t, func() bool { o, _ := tier.object("/cold"); return o.cancelled == 1 },
		10*time.Second, 10*time.Millisecond, "nobody waits for the copy, so it must stop")
	assert.Equal(t, archive.StateCancelled, f.states(t, s.ID)["/tape/cold"])
}

// TestBufferedSourceLosesTheObject checks that an object gone from its
// source fails its recall rather than being retried.
func TestBufferedSourceLosesTheObject(t *testing.T) {
	f, tier, _ := newBufferedFixture(t)
	tier.put("/cold", 10, false)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	tier.mu.Lock()
	delete(tier.objects, "/cold")
	tier.mu.Unlock()
	require.Eventually(t, func() bool {
		f.settle(t)
		return f.states(t, s.ID)["/tape/cold"] == archive.StateFailed
	}, 10*time.Second, 10*time.Millisecond)
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	require.Len(t, st.Files, 1)
	assert.Equal(t, archive.StateFailed, st.Files[0].State)
	assert.Contains(t, st.Files[0].Error, "no longer exists")
}

// TestBufferedCopyThatCannotBeMade checks that a copy no retry can make
// fails its recall at once, saying why, rather than being tried again.
func TestBufferedCopyThatCannotBeMade(t *testing.T) {
	f, tier, _ := newBufferedFixture(t)
	obj := tier.put("/weak", 10, false)
	obj.fillErr = fmt.Errorf("%w: no strong entity tag", ErrCannotCopy)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/weak")
	require.Eventually(t, func() bool {
		f.settle(t)
		return f.states(t, s.ID)["/tape/weak"] == archive.StateFailed
	}, 10*time.Second, 10*time.Millisecond)
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	require.Len(t, st.Files, 1)
	assert.Contains(t, st.Files[0].Error, "no strong entity tag")
	o, _ := tier.object("/weak")
	assert.Equal(t, 1, o.fills, "the copy is not tried again")
}

// TestBufferedBackendForgetsOnRestart checks that a backend reports a recall
// it does not know as stopped, so that the service submits it again after a
// restart, and that Close ends its copies and holds.
func TestBufferedBackendForgetsOnRestart(t *testing.T) {
	tier := newFakeTier()
	obj := tier.put("/a", 1, false)
	tier.put("/b", 1, false)
	b := NewBufferedBackend(tier, 4)
	b.hold = time.Hour // ended by Close, below

	st, err := b.RecallStatus(context.Background(), "unknown-ref", []string{"/a"})
	require.NoError(t, err)
	assert.Equal(t, []RecallStatus{{Path: "/a", Progress: RecallStopped}}, st)

	ref, refused, err := b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/a"}, {Path: "/b"}})
	require.NoError(t, err)
	assert.Empty(t, refused)
	close(obj.gate)
	require.Eventually(t, func() bool { o, _ := tier.object("/a"); return o.held == 1 },
		10*time.Second, 10*time.Millisecond)
	st, err = b.RecallStatus(context.Background(), ref, []string{"/a", "/b"})
	require.NoError(t, err)
	assert.Equal(t, RecallOnline, st[0].Progress)
	assert.Equal(t, RecallInProgress, st[1].Progress)

	o, _ := tier.object("/a")
	assert.Equal(t, 1, o.held, "a finished copy stays held once reported")

	b.Close()
	o, _ = tier.object("/a")
	assert.Zero(t, o.held, "Close ends the hold of a finished copy")
	o, _ = tier.object("/b")
	assert.Equal(t, 1, o.cancelled, "Close stops a copy in progress")
	_, _, err = b.SubmitRecalls(context.Background(), []RecallSpec{{Path: "/a"}})
	assert.ErrorIs(t, err, ErrUnavailable)
}

// TestBufferedHoldsOnlyToStage checks that only a lookup made to stage an
// object holds its copy: reporting an object's locality holds nothing.
func TestBufferedHoldsOnlyToStage(t *testing.T) {
	f, tier, b := newBufferedFixture(t)
	b.hold = time.Hour // ended by Close, below
	tier.put("/warm", 10, true)

	entries := f.engine.ArchiveInfo(context.Background(), []string{"/tape/warm"})
	require.Len(t, entries, 1)
	assert.Equal(t, archive.LocalityOnlineNearline.TapeREST(), entries[0].Locality)
	info, err := b.Stat(context.Background(), "/warm")
	require.NoError(t, err)
	assert.Equal(t, archive.LocalityOnlineNearline, info.Locality)
	o, _ := tier.object("/warm")
	assert.Zero(t, o.held, "a locality lookup holds nothing")
	assert.Empty(t, b.holds)

	_, err = b.StatToStage(context.Background(), "/warm")
	require.NoError(t, err)
	o, _ = tier.object("/warm")
	assert.Equal(t, 1, o.held, "a lookup to stage holds the copy")
	b.Close()
	o, _ = tier.object("/warm")
	assert.Zero(t, o.held)
}

// TestBufferedHoldsACopyOnce checks that looking an object up to stage it
// again extends the one hold on its copy rather than adding another.
func TestBufferedHoldsACopyOnce(t *testing.T) {
	_, tier, b := newBufferedFixture(t)
	b.hold = time.Hour // ended by Close, below
	tier.put("/warm", 10, true)

	_, err := b.StatToStage(context.Background(), "/warm")
	require.NoError(t, err)
	b.mu.Lock()
	first := b.holds["/warm"]
	require.NotNil(t, first)
	until := first.until
	b.mu.Unlock()

	for range 3 {
		_, err = b.StatToStage(context.Background(), "/warm")
		require.NoError(t, err)
	}
	o, _ := tier.object("/warm")
	assert.Equal(t, 1, o.held, "the copy is held once")
	b.mu.Lock()
	assert.Len(t, b.holds, 1)
	assert.Same(t, first, b.holds["/warm"], "the one hold is kept")
	assert.False(t, b.holds["/warm"].until.Before(until), "and extended")
	b.mu.Unlock()

	b.Close()
	o, _ = tier.object("/warm")
	assert.Zero(t, o.held, "Close ends the hold")
}
