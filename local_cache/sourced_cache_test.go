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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/param"
)

// fakeBlockSource serves versions of one object from memory and counts what
// it serves.
type fakeBlockSource struct {
	mu       sync.Mutex
	versions map[string][]byte
	current  string
	// truncate, when positive, ends every read after that many bytes,
	// with failWith (nil: without an error).
	truncate int
	failWith error

	bytesServed atomic.Int64
	reads       atomic.Int64
}

func newFakeBlockSource(etag string, data []byte) *fakeBlockSource {
	return &fakeBlockSource{versions: map[string][]byte{etag: data}, current: etag}
}

func (s *fakeBlockSource) replace(etag string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.versions[etag] = data
	s.current = etag
}

func (s *fakeBlockSource) ReadRange(ctx context.Context, w io.Writer, start, end int64, etag string) error {
	s.reads.Add(1)
	s.mu.Lock()
	data, current, truncate, failWith := s.versions[etag], s.current, s.truncate, s.failWith
	s.mu.Unlock()
	if etag != current {
		return errors.Wrapf(ErrSourceVersionChanged, "now %s", current)
	}
	chunk := data[start : end+1]
	truncated := truncate > 0 && truncate < len(chunk)
	if truncated {
		chunk = chunk[:truncate]
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := w.Write(chunk)
	s.bytesServed.Add(int64(n))
	if err == nil && truncated {
		err = failWith
	}
	return err
}

func testData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*7 + i/251)
	}
	return data
}

func openTestSourcedCache(t *testing.T, dir string) *SourcedCache {
	t.Helper()
	InitIssuerKeyForTests(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	egrp, _ := errgroup.WithContext(ctx)
	c, err := OpenSourcedCache(ctx, egrp, SourcedCacheConfig{Dir: dir, MaxSize: 1 << 30})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// publishTestObject records and publishes version etag of key, of size
// bytes.
func publishTestObject(t *testing.T, c *SourcedCache, key, etag string, size int) InstanceHash {
	t.Helper()
	ns, err := c.Namespace("test")
	require.NoError(t, err)
	now := time.Now()
	ih, meta, err := c.Init(key, ns, SourceObject{Size: int64(size), ETag: etag}, now)
	require.NoError(t, err)
	require.Equal(t, int64(size), meta.ContentLength)
	applied, err := c.Publish(key, etag, now)
	require.NoError(t, err)
	require.True(t, applied)
	return ih
}

func readAllFrom(t *testing.T, c *SourcedCache, ih InstanceHash, src BlockSource) []byte {
	t.Helper()
	rr, err := c.NewReader(ih, src, "test")
	require.NoError(t, err)
	defer rr.Close()
	rr.SetReadContext(t.Context())
	got, err := io.ReadAll(rr)
	require.NoError(t, err)
	return got
}

// waitForFills waits for the background fills that reads started to end.
// A fill can outlive the read that started it, and it pins the object until
// it ends, so a test that then evicts the object must wait for it.  No other
// read may start a fill meanwhile.
func waitForFills(c *SourcedCache) {
	c.fills.Wait()
}

func TestSourcedCacheFillsOnceAndServesFromDisk(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(300_000)
	src := newFakeBlockSource(`"v1"`, data)
	const key = "test://scope/obj"
	ih := publishTestObject(t, c, key, `"v1"`, len(data))

	assert.Equal(t, data, readAllFrom(t, c, ih, src))
	served := src.bytesServed.Load()
	assert.Equal(t, int64(len(data)), served, "the first read fetches the object once")

	found, meta, err := c.Lookup(key)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, ih, found)

	assert.Equal(t, data, readAllFrom(t, c, ih, src))
	assert.Equal(t, served, src.bytesServed.Load(), "a second read is served from disk")
}

func TestSourcedCacheLimitedFillFetchesOnlyTheRange(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(4 << 20)
	src := newFakeBlockSource(`"v1"`, data)
	ih := publishTestObject(t, c, "test://scope/big", `"v1"`, len(data))

	rr, err := c.NewReader(ih, src, "test")
	require.NoError(t, err)
	defer rr.Close()
	rr.SetReadContext(t.Context())

	// A 100-byte range in the middle of the object.
	const off = 2_000_000
	rr.LimitFill([]RangeRequest{{Start: off, End: off + 99}})
	_, err = rr.Seek(off, io.SeekStart)
	require.NoError(t, err)
	buf := make([]byte, 100)
	_, err = io.ReadFull(rr, buf)
	require.NoError(t, err)
	assert.Equal(t, data[off:off+100], buf)
	assert.LessOrEqual(t, src.bytesServed.Load(), int64(2*BlockDataSize),
		"a small range fetches its blocks, not the object")

	// What http.ServeContent does to sniff a content type: read the
	// first 512 bytes with no range to fill.
	rr2, err := c.NewReader(ih, src, "test")
	require.NoError(t, err)
	defer rr2.Close()
	rr2.SetReadContext(t.Context())
	rr2.LimitFill(nil)
	before := src.bytesServed.Load()
	_, err = io.ReadFull(rr2, buf[:100])
	require.NoError(t, err)
	assert.LessOrEqual(t, src.bytesServed.Load()-before, int64(BlockDataSize))
}

func TestSourcedCacheDropsAVersionTheSourceReplaced(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(50_000)
	src := newFakeBlockSource(`"v1"`, data)
	const key = "test://scope/changing"
	ih := publishTestObject(t, c, key, `"v1"`, len(data))

	src.replace(`"v2"`, testData(60_000))
	rr, err := c.NewReader(ih, src, "test")
	require.NoError(t, err)
	rr.SetReadContext(t.Context())
	_, err = io.ReadAll(rr)
	require.Error(t, err, "no bytes of another version are served")
	require.NoError(t, rr.Close())

	require.Eventually(t, func() bool {
		meta, err := c.storage.GetMetadata(ih)
		return err == nil && meta == nil
	}, 5*time.Second, 10*time.Millisecond, "the version that can never be completed is dropped")
}

func TestSourcedCacheShortSourceReadIsNotSuccess(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(50_000)
	src := newFakeBlockSource(`"v1"`, data)
	src.truncate = 1000
	ih := publishTestObject(t, c, "test://scope/short", `"v1"`, len(data))

	rr, err := c.NewReader(ih, src, "test")
	require.NoError(t, err)
	defer rr.Close()
	rr.SetReadContext(t.Context())
	rr.LimitFill(nil)
	_, err = io.ReadAll(rr)
	require.Error(t, err)
	complete, err := c.storage.IsComplete(ih)
	require.NoError(t, err)
	assert.False(t, complete)
}

func TestSourcedCachePublishKeepsTheLaterObservation(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	const key = "test://scope/obj"
	t0 := time.Now()
	applied, err := c.Publish(key, `"new"`, t0.Add(time.Second))
	require.NoError(t, err)
	require.True(t, applied)
	applied, err = c.Publish(key, `"old"`, t0)
	require.NoError(t, err)
	assert.False(t, applied, "an older observation does not replace a newer one")
}

func TestSourcedCacheRevalidatedReplacesDirectives(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	ns, err := c.Namespace("test")
	require.NoError(t, err)
	t0 := time.Now()
	ih, meta, err := c.Init("test://scope/cc", ns, SourceObject{Size: 10, ETag: `"v1"`, CacheControl: "no-cache, max-age=60"}, t0)
	require.NoError(t, err)
	require.NotZero(t, meta.CCFlags)

	require.NoError(t, c.Revalidated(ih, "", t0.Add(time.Second)))
	meta, err = c.storage.GetMetadata(ih)
	require.NoError(t, err)
	assert.Zero(t, meta.CCFlags, "a directive the source dropped is dropped")
	assert.Zero(t, meta.CCMaxAge)

	require.NoError(t, c.Revalidated(ih, "no-store", t0))
	meta, err = c.storage.GetMetadata(ih)
	require.NoError(t, err)
	assert.Zero(t, meta.CCFlags, "an older confirmation changes nothing")
	assert.True(t, meta.LastValidated.Equal(t0.Add(time.Second)) || meta.LastValidated.After(t0))
}

func TestSourcedCacheForget(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	publishTestObject(t, c, "test://scope/dir/a", `"a"`, 10)
	publishTestObject(t, c, "test://scope/dir/b", `"b"`, 10)
	publishTestObject(t, c, "test://scope/other", `"o"`, 10)

	require.NoError(t, c.Forget("test://scope/other"))
	_, meta, err := c.Lookup("test://scope/other")
	require.NoError(t, err)
	assert.Nil(t, meta)

	n, err := c.ForgetPrefix("test://scope/dir/")
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	for _, key := range []string{"test://scope/dir/a", "test://scope/dir/b"} {
		_, meta, err := c.Lookup(key)
		require.NoError(t, err)
		assert.Nil(t, meta, key)
	}
}

func TestSourcedCacheRefusesAForeignDirectory(t *testing.T) {
	InitIssuerKeyForTests(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "precious"), []byte("data"), 0600))
	egrp, _ := errgroup.WithContext(t.Context())
	_, err := OpenSourcedCache(t.Context(), egrp, SourcedCacheConfig{Dir: dir, MaxSize: 1 << 30})
	require.Error(t, err)
	_, err = os.Stat(filepath.Join(dir, "precious"))
	assert.NoError(t, err)
}

func TestSourcedCacheStartsAfreshWhenItsKeyIsGone(t *testing.T) {
	dir := t.TempDir()
	c := openTestSourcedCache(t, dir)
	const key = "test://scope/obj"
	publishTestObject(t, c, key, `"v1"`, 10)
	require.NoError(t, c.Close())

	// Every key that wrapped the master key has been rotated out.
	path := filepath.Join(dir, masterKeyFileName)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var mk MasterKeyFile
	require.NoError(t, json.Unmarshal(raw, &mk))
	rotated := MasterKeyFile{Keys: map[string][]byte{}}
	for _, v := range mk.Keys {
		rotated.Keys["rotated-out"] = v
	}
	raw, err = json.Marshal(rotated)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0600))

	c = openTestSourcedCache(t, dir)
	_, meta, err := c.Lookup(key)
	require.NoError(t, err)
	assert.Nil(t, meta, "the cache started empty")
	assert.FileExists(t, filepath.Join(dir, sourcedCacheMarker))
}

func TestSourcedCacheSharesAFillBetweenReaders(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(1 << 20)
	src := newFakeBlockSource(`"v1"`, data)
	ih := publishTestObject(t, c, "test://scope/shared", `"v1"`, len(data))

	var wg sync.WaitGroup
	results := make([][]byte, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = readAllFrom(t, c, ih, src)
		}()
	}
	wg.Wait()
	for _, got := range results {
		assert.True(t, bytes.Equal(data, got))
	}
	// Readers that start together may each fetch a little before they see
	// one another's fill, but not the object each.
	assert.Less(t, src.bytesServed.Load(), int64(2*len(data)))
}

// TestSourcedCacheCountsNoCacheMetrics checks that a SourcedCache's fills,
// and the drop of a version its source replaced, are not counted in the
// cache server's pelican_cache_* metrics, and, as a control, that the same
// work would be counted were the store a cache's.
func TestSourcedCacheCountsNoCacheMetrics(t *testing.T) {
	run := func(t *testing.T, countAsCache bool) (fills, fillEnds, condemned float64) {
		c := openTestSourcedCache(t, t.TempDir())
		if countAsCache {
			c.storage.fences.uncounted.Store(false)
		}
		started := counterDelta(cacheFillsStartedTotal)
		ended := counterDelta(allFillEnds()...)
		dropped := counterDelta(allCondemned()...)

		data := testData(300_000)
		src := newFakeBlockSource(`"v1"`, data)
		ih := publishTestObject(t, c, "test://scope/obj", `"v1"`, len(data))
		assert.Equal(t, data, readAllFrom(t, c, ih, src))

		data2 := testData(50_000)
		src2 := newFakeBlockSource(`"v1"`, data2)
		ih2 := publishTestObject(t, c, "test://scope/changing", `"v1"`, len(data2))
		src2.replace(`"v2"`, testData(60_000))
		rr, err := c.NewReader(ih2, src2, "test")
		require.NoError(t, err)
		rr.SetReadContext(t.Context())
		_, err = io.ReadAll(rr)
		require.Error(t, err)
		require.NoError(t, rr.Close())
		require.Eventually(t, func() bool {
			meta, err := c.storage.GetMetadata(ih2)
			return err == nil && meta == nil
		}, 5*time.Second, 10*time.Millisecond)

		// Close waits for the background fills, which count as they end.
		require.NoError(t, c.Close())
		return started(), ended(), dropped()
	}

	t.Run("control", func(t *testing.T) {
		fills, fillEnds, condemned := run(t, true)
		assert.Positive(t, fills)
		assert.Equal(t, fills, fillEnds)
		assert.Equal(t, 1.0, condemned)
	})
	t.Run("suppressed", func(t *testing.T) {
		fills, fillEnds, condemned := run(t, false)
		assert.Zero(t, fills)
		assert.Zero(t, fillEnds)
		assert.Zero(t, condemned)
	})
}

// A fetch from the source that fails for any reason but the version going
// away keeps the whole blocks it wrote: the read was pinned to the version,
// so the failure says nothing against them, and the reader goes on to fetch
// only the rest.
func TestSourcedCacheKeepsBlocksAfterAFailedRead(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	data := testData(4*BlockDataSize + 100)
	src := newFakeBlockSource(`"v1"`, data)
	// Every read fails after two blocks and a bit.
	src.truncate = 2*BlockDataSize + 10
	src.failWith = errors.New("stream reset by peer")
	ih := publishTestObject(t, c, "test://scope/flaky", `"v1"`, len(data))

	assert.Equal(t, data, readAllFrom(t, c, ih, src), "the copy is not dropped")
	assert.Less(t, src.bytesServed.Load(), int64(len(data)+BlockDataSize),
		"the whole blocks a failed read wrote are not fetched again")
	complete, err := c.storage.IsComplete(ih)
	require.NoError(t, err)
	assert.True(t, complete)
}

// A cache with no size of its own takes its filesystem's, not the size
// configured for the cache server.
func TestSourcedCacheIgnoresTheCacheServersSize(t *testing.T) {
	require.NoError(t, param.Set(param.LocalCache_Size, "1MB"))
	t.Cleanup(func() { require.NoError(t, param.Set(param.LocalCache_Size, "")) })
	InitIssuerKeyForTests(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	egrp, _ := errgroup.WithContext(ctx)
	c, err := OpenSourcedCache(ctx, egrp, SourcedCacheConfig{Dir: t.TempDir()})
	require.NoError(t, err)
	defer c.Close()
	for _, dir := range c.eviction.GetStats().DirStats {
		assert.Greater(t, dir.MaxSize, uint64(1<<20))
	}
}

// TestSourcedCacheEvictionSparesRetainedObjects checks that eviction leaves
// alone the objects a retainer names, and those Pin holds, however hard it is
// pressed, and takes the rest.
func TestSourcedCacheEvictionSparesRetainedObjects(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	keys := []string{"test://scope/kept", "test://scope/pinned", "test://scope/free"}
	hashes := map[string]InstanceHash{}
	for _, key := range keys {
		data := testData(100_000)
		ih := publishTestObject(t, c, key, `"v1"`, len(data))
		assert.Equal(t, data, readAllFrom(t, c, ih, newFakeBlockSource(`"v1"`, data)))
		hashes[key] = ih
	}
	waitForFills(c)
	c.SetRetainer(func(key string) bool { return key == "test://scope/kept" })
	unpin := c.Pin(hashes["test://scope/pinned"])
	defer unpin()

	_, _, err := c.eviction.ForcePurgeToBytes(0)
	require.NoError(t, err)

	for key, want := range map[string]bool{
		"test://scope/kept":   true,
		"test://scope/pinned": true,
		"test://scope/free":   false,
	} {
		_, meta, err := c.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, want, meta != nil, "after a full purge, is %s still there?", key)
	}

	// Without the retainer, only the pin protects.
	c.SetRetainer(nil)
	_, _, err = c.eviction.ForcePurgeToBytes(0)
	require.NoError(t, err)
	_, meta, err := c.Lookup("test://scope/kept")
	require.NoError(t, err)
	assert.Nil(t, meta, "an object no longer retained is evicted")
}

// TestSourcedCacheRetainerFromTheStart checks that a retainer given when the
// cache is opened is in place, so that objects kept across a restart are
// kept from the first eviction on.
func TestSourcedCacheRetainerFromTheStart(t *testing.T) {
	dir := t.TempDir()
	c := openTestSourcedCache(t, dir)
	for _, key := range []string{"test://scope/kept", "test://scope/free"} {
		data := testData(100_000)
		ih := publishTestObject(t, c, key, `"v1"`, len(data))
		assert.Equal(t, data, readAllFrom(t, c, ih, newFakeBlockSource(`"v1"`, data)))
	}
	require.NoError(t, c.Close())

	InitIssuerKeyForTests(t)
	ctx, cancel := context.WithCancel(context.Background())
	egrp, _ := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})
	c, err := OpenSourcedCache(ctx, egrp, SourcedCacheConfig{
		Dir:      dir,
		MaxSize:  1 << 30,
		Retainer: func(key string) bool { return key == "test://scope/kept" },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_, _, err = c.eviction.ForcePurgeToBytes(0)
	require.NoError(t, err)
	for key, want := range map[string]bool{"test://scope/kept": true, "test://scope/free": false} {
		_, meta, err := c.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, want, meta != nil, "after a full purge, is %s still there?", key)
	}
}

// TestSourcedCacheRetainedObjectsDoNotStallEviction checks that objects a
// retainer keeps, however many of them sit at the head of the LRU order, do
// not stop eviction from reaching the objects behind them, and that a pass
// asks about each of them at most once.
func TestSourcedCacheRetainedObjectsDoNotStallEviction(t *testing.T) {
	c := openTestSourcedCache(t, t.TempDir())
	c.db.skipBudget = 3 // fewer than the retained objects in front
	var free []string
	for i := range 8 {
		key := fmt.Sprintf("test://scope/kept%d", i)
		if i >= 6 {
			key = fmt.Sprintf("test://scope/free%d", i)
			free = append(free, key)
		}
		data := testData(100_000)
		ih := publishTestObject(t, c, key, `"v1"`, len(data))
		assert.Equal(t, data, readAllFrom(t, c, ih, newFakeBlockSource(`"v1"`, data)))
		// Each object is used after the one before it.
		start := time.Now()
		require.Eventually(t, func() bool { return time.Since(start) > 2*time.Millisecond }, time.Second, time.Millisecond)
	}
	waitForFills(c)
	var mu sync.Mutex
	asked := map[string]int{}
	c.SetRetainer(func(key string) bool {
		mu.Lock()
		defer mu.Unlock()
		asked[key]++
		return strings.Contains(key, "/kept")
	})

	_, n, err := c.eviction.ForcePurgeToBytes(0)
	require.NoError(t, err)
	assert.EqualValues(t, len(free), n, "the objects behind the retained ones are evicted")
	for i := range 8 {
		key := fmt.Sprintf("test://scope/kept%d", i)
		want := i < 6
		if !want {
			key = fmt.Sprintf("test://scope/free%d", i)
		}
		_, meta, err := c.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, want, meta != nil, "is %s still there?", key)
	}
	for key, n := range asked {
		assert.Equal(t, 1, n, "a pass asks once about %s", key)
	}

	// A namespace of nothing but retained objects ends the pass rather than
	// moving them round and round.
	clear(asked)
	_, n, err = c.eviction.ForcePurgeToBytes(0)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Len(t, asked, 6)
	for key, n := range asked {
		assert.Equal(t, 1, n, "a pass asks once about %s", key)
	}
}
