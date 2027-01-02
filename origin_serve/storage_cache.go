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

// Storage cache: a webdav.FileSystem layer that keeps local copies of
// objects read from a remote origin backend (S3, HTTPS, Globus).
//
// An origin outside its storage provider pays egress for every byte it reads
// from the backend, so a local disk can absorb repeat reads.  The copies live
// in the cache server's block store (local_cache.SourcedCache), which fetches
// each object's blocks as readers need them, shares one fetch among the
// readers of an object, pins every fetch to the version's entity tag so a
// copy never mixes two versions, verifies every block it reads back, and
// evicts least-recently-used objects.  This layer decides what the store is
// asked for: which version of an object is current, when a copy may be served
// without asking the backend, and when an origin-side write has made one
// stale.
//
// Freshness follows the standard Cache-Control rules (the cache_control
// package): the backend's own Cache-Control -- an S3 object's metadata or an
// HTTPS response header -- says how long a copy may be served without asking
// the backend.  Without one, Origin.StorageCacheDefaultMaxAge applies,
// jittered per object; it also caps what a backend may claim, so whoever can
// write an object's metadata cannot pin it in the cache.  A stale copy is
// revalidated with one metadata request; if the entity tag still matches it
// is served again, and otherwise the new version is cached in its place.
// no-store and private objects are never cached.
//
// Only objects whose backend reports a strong entity tag are cached, since
// that is what pins each block fetch to one version.  Requests for others go
// straight to the backend.
//
// A read never depends on the layer: when the cache cannot serve it, or is
// already fetching as much as it may, it goes straight to the backend.  A
// write does, in one way: it drops the copies of what it changes before it
// touches the backend (see beginChange), and fails if it cannot.
package origin_serve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/cache_control"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/utils"
)

const (
	// storageCacheMutationWindow is how long the cache remembers an
	// origin-side write once it has ended.  A backend stat older than this
	// is never used to publish a version, so the window bounds how long the
	// memory is needed; see storageCache.mayPublish.
	storageCacheMutationWindow = 10 * time.Minute

	// storageCacheEnumerationCap bounds the object list a directory mutation
	// buffers while unrolling a subtree invalidation, and
	// storageCacheMaxEnumDepth bounds how deep the walk recurses.  Beyond
	// either, invalidation falls back to a scan of the cache.
	storageCacheEnumerationCap = 65536
	storageCacheMaxEnumDepth   = 64
)

// versionRangeReader is a backend filesystem that can read part of one
// version of an object; see local_cache.BlockSource.  The cache layers only
// backends that implement it.
type versionRangeReader interface {
	ReadVersionRange(ctx context.Context, name string, w io.Writer, start, end int64, etag string) error

	// ShowsEntityTag reports whether the backend shows clients its own
	// entity tag for an object -- the one sourceETag reads from its Stat --
	// through a webdav.ETager on the information of the opened file.  If it
	// does not, the WebDAV handler derives a tag from the size and
	// modification time.  A copy shows clients what the backend would, so
	// that a client's conditional requests mean the same with or without
	// the cache.  The answer must agree with what clientEntityTag, which a
	// write's preconditions are checked with, finds in the backend's Stat.
	ShowsEntityTag() bool
}

// storageCacheConfig is what newStorageCache takes from Origin.StorageCache*.
type storageCacheConfig struct {
	Dir                  string
	MaxSize              uint64 // 0 sizes the cache to its filesystem
	DefaultMaxAge        time.Duration
	JitterPercent        int
	MaxConcurrentFetches int
}

// storageCache is shared by every export's layer, so one size bound covers
// them all.
type storageCache struct {
	store  *local_cache.SourcedCache
	policy cache_control.Policy

	// fetchSem bounds the backend reads filling the cache.  A request for
	// an object not fully cached when it is full goes to the backend
	// instead of queueing.
	fetchSem chan struct{}

	// mu guards mutations, and orders publishing a version against an
	// origin-side write; see publish.
	mu        sync.Mutex
	mutations []*storageCacheMutation

	// maxSize is the configured bound, or 0 when sized to the filesystem.
	maxSize uint64

	// tiers are the layers that are an archive's online tier, by scope,
	// and scopes counts the layers of each scope; tiersKnown is set once
	// every export has its layer.  See storage_cache_archive.go.
	tiersMu    sync.Mutex
	tiers      map[string]*cacheOnlineTier
	scopes     map[string]int
	tiersKnown bool
}

// storageCacheMutation records that a write through this origin is changing,
// or has changed, an object, or everything below a directory.
type storageCacheMutation struct {
	scope   string
	path    string
	subtree bool
	ended   time.Time // zero while the write is under way
}

func (m *storageCacheMutation) covers(scope, p string) bool {
	if m.scope != scope {
		return false
	}
	if p == m.path {
		return true
	}
	return m.subtree && (m.path == "/" || strings.HasPrefix(p, m.path+"/"))
}

// newStorageCache opens the cache.  It is closed when ctx is done; egrp runs
// its background work.
func newStorageCache(ctx context.Context, egrp *errgroup.Group, cfg storageCacheConfig) (*storageCache, error) {
	c := &storageCache{
		policy: cache_control.Policy{
			DefaultMaxAge: cfg.DefaultMaxAge,
			JitterPercent: cfg.JitterPercent,
			// A backend may shorten its objects' freshness but not extend it
			// beyond the operator's configured window.
			MaxFreshness: cfg.DefaultMaxAge,
		},
		fetchSem: make(chan struct{}, max(cfg.MaxConcurrentFetches, 1)),
		maxSize:  cfg.MaxSize,
	}
	// The retainer is in place before eviction first runs, so that the
	// pinned copies of online tiers survive a restart; see knowTiers.
	store, err := local_cache.OpenSourcedCache(ctx, egrp, local_cache.SourcedCacheConfig{
		Dir:      cfg.Dir,
		MaxSize:  cfg.MaxSize,
		Retainer: c.retains,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open the storage cache in %s: %w", cfg.Dir, err)
	}
	egrp.Go(func() error {
		<-ctx.Done()
		return store.Close()
	})
	c.store = store
	return c, nil
}

// isFresh reports whether a copy may be served without asking the backend.
func (c *storageCache) isFresh(meta *local_cache.CacheMetadata) bool {
	// A zero default max-age means "revalidate every read".  Honour that
	// literally: a backend-supplied max-age must not re-enable serving
	// without an upstream check.
	if c.policy.DefaultMaxAge <= 0 {
		return false
	}
	directives := meta.GetCacheDirectives()
	return directives.ShouldStore() && !directives.IsStaleFor(meta.LastValidated, c.policy, meta.SourceURL)
}

// beginMutation records that a write through this origin is about to change p
// (and, with subtree, everything below it).  Until endMutation, no version of
// what it covers is published; afterwards, none is on the strength of a
// backend stat sent before the write ended.
func (c *storageCache) beginMutation(scope, p string, subtree bool) *storageCacheMutation {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneMutationsLocked()
	m := &storageCacheMutation{scope: scope, path: p, subtree: subtree}
	c.mutations = append(c.mutations, m)
	return m
}

func (c *storageCache) endMutation(m *storageCacheMutation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m.ended = time.Now()
}

func (c *storageCache) pruneMutationsLocked() {
	cutoff := time.Now().Add(-storageCacheMutationWindow)
	c.mutations = slices.DeleteFunc(c.mutations, func(m *storageCacheMutation) bool {
		return !m.ended.IsZero() && !m.ended.After(cutoff)
	})
}

// mayPublish reports whether a backend stat of p sent at statSent can be
// relied on to say which version is current: no write through this origin is
// changing p, or has since the stat was sent.  A stat older than the window
// over which writes are remembered cannot.
func (c *storageCache) mayPublish(scope, p string, statSent time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mayPublishLocked(scope, p, statSent)
}

func (c *storageCache) mayPublishLocked(scope, p string, statSent time.Time) bool {
	c.pruneMutationsLocked()
	if time.Since(statSent) >= storageCacheMutationWindow {
		return false
	}
	return !slices.ContainsFunc(c.mutations, func(m *storageCacheMutation) bool {
		return m.covers(scope, p) && (m.ended.IsZero() || !m.ended.Before(statSent))
	})
}

// publish makes version etag of the object at p current, as a backend stat
// sent at statSent reported it, and reports whether it did.
//
// It does not if a write through this origin may have changed the object
// since the stat was sent (see mayPublish): the stat may describe the object
// before the write, and publishing it would undo the write's invalidation.  A
// write records itself (beginMutation) before it drops the cached pointer, and
// this checks the record and publishes under the same lock, so either the
// write's record is seen here or its drop comes after the publication.
func (c *storageCache) publish(scope, p, key, etag string, statSent time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mayPublishLocked(scope, p, statSent) {
		return false, nil
	}
	return c.store.Publish(key, etag, statSent)
}

// newLayer returns the caching filesystem for one export.  backendID names
// the storage the export reads (type, endpoint, prefix) and is the scope every
// object is cached under: repointing an export at other storage cannot serve
// copies made from the old, and exports of the same storage share its copies,
// so that a write through one is seen through the other.
//
// An archive's online tier has a scope of its own; see newTierLayer.
func (c *storageCache) newLayer(federationPrefix, backendID string, upstream webdav.FileSystem) (*storageCacheFS, error) {
	return c.newScopedLayer(federationPrefix, backendID, upstream, false)
}

// newScopedLayer returns a layer whose scope is derived from scopeID; with
// tier, the online tier of the export's archive (see newTierLayer), whose
// scope may be shared with no other layer.
func (c *storageCache) newScopedLayer(federationPrefix, scopeID string, upstream webdav.FileSystem, tier bool) (*storageCacheFS, error) {
	ranger, ok := upstream.(versionRangeReader)
	if !ok {
		return nil, fmt.Errorf("the storage backend of %s cannot be cached", federationPrefix)
	}
	sum := sha256.Sum256([]byte(scopeID))
	scope := hex.EncodeToString(sum[:8])
	if tier {
		scope = tierScopePrefix + scope
	}
	c.tiersMu.Lock()
	defer c.tiersMu.Unlock()
	if c.tiers[scope] != nil || (tier && c.scopes[scope] > 0) {
		return nil, fmt.Errorf("the storage cache of %s would share the online tier of an archive export", federationPrefix)
	}
	ns, err := c.store.Namespace(scope)
	if err != nil {
		return nil, err
	}
	if c.scopes == nil {
		c.scopes = map[string]int{}
	}
	c.scopes[scope]++
	l := &storageCacheFS{
		cache:     c,
		upstream:  upstream,
		ranger:    ranger,
		scope:     scope,
		namespace: ns,
		showETag:  ranger.ShowsEntityTag(),
	}
	if tier {
		c.addTierLocked(l, federationPrefix)
	}
	return l, nil
}

// ---------------------------------------------------------------------------
// storageCacheFS -- the per-export webdav.FileSystem layer
// ---------------------------------------------------------------------------

type storageCacheFS struct {
	cache     *storageCache
	upstream  webdav.FileSystem
	ranger    versionRangeReader
	scope     string
	namespace local_cache.NamespaceID
	showETag  bool // see versionRangeReader.ShowsEntityTag
	// tier is set when the layer is an archive's online tier, which reads
	// never fill; see storage_cache_archive.go.
	tier *cacheOnlineTier
}

// key names an object in the cache.  It is a URL only because the store
// keys objects by one.
func (l *storageCacheFS) key(p string) string {
	return (&url.URL{Scheme: "origin-cache", Host: l.scope, Path: p}).String()
}

func cleanObjectPath(name string) string {
	return path.Clean("/" + name)
}

// lookupFresh returns the object's copy if it may be served without asking
// the backend.
func (l *storageCacheFS) lookupFresh(p string) (local_cache.InstanceHash, *local_cache.CacheMetadata) {
	ih, meta, err := l.cache.store.Lookup(l.key(p))
	if err != nil {
		log.Warningf("Storage cache: lookup of %s failed: %v", p, err)
		return local_cache.InstanceHash{}, nil
	}
	if meta == nil || !l.cache.isFresh(meta) {
		return local_cache.InstanceHash{}, nil
	}
	return ih, meta
}

func (l *storageCacheFS) fileInfo(p string, meta *local_cache.CacheMetadata) *cachedFileInfo {
	fi := &cachedFileInfo{
		name:    path.Base(p),
		size:    meta.ContentLength,
		modTime: meta.LastModified,
	}
	if l.showETag {
		fi.etag = meta.ETag
	}
	return fi
}

// passthrough serves a request straight from the backend.
func (l *storageCacheFS) passthrough(ctx context.Context, name string, flag int, perm os.FileMode, reason string, err error) (webdav.File, error) {
	if err != nil {
		log.Warningf("Storage cache: %s for %s (%v); serving directly from the backend", reason, name, err)
	} else {
		log.Debugf("Storage cache: %s for %s; serving directly from the backend", reason, name)
	}
	return l.upstream.OpenFile(ctx, name, flag, perm)
}

func (l *storageCacheFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	return l.upstream.Mkdir(ctx, name, perm)
}

func (l *storageCacheFS) RemoveAll(ctx context.Context, name string) error {
	defer l.beginChange(name, true)()
	targets, enumerated := l.enumerateSubtree(ctx, name)
	if err := l.dropSubtree(name, targets, enumerated); err != nil {
		return err
	}
	return l.upstream.RemoveAll(ctx, name)
}

func (l *storageCacheFS) Rename(ctx context.Context, oldName, newName string) error {
	// The source moves away, and the destination may have held objects that
	// are now overwritten.
	defer l.beginChange(oldName, true)()
	defer l.beginChange(newName, true)()
	oldTargets, oldEnumerated := l.enumerateSubtree(ctx, oldName)
	newTargets, newEnumerated := l.enumerateSubtree(ctx, newName)
	// What moves also lands on names the destination does not list now, but
	// of which there may be copies: of objects deleted in the backend
	// directly, say.
	from, to := cleanObjectPath(oldName), cleanObjectPath(newName)
	for _, t := range oldTargets {
		newTargets = append(newTargets, path.Join(to, strings.TrimPrefix(t, from)))
	}
	if err := l.dropSubtree(oldName, oldTargets, oldEnumerated); err != nil {
		return err
	}
	if err := l.dropSubtree(newName, newTargets, oldEnumerated && newEnumerated); err != nil {
		return err
	}
	return l.upstream.Rename(ctx, oldName, newName)
}

// beginChange marks an object -- with subtree, everything below a directory
// too -- as being changed by a write through this origin, until the returned
// function is called.
//
// Every write follows the same order: it marks what it changes, drops the
// copies of it, and only then touches the backend.  The drop is durable and
// the mark keeps a concurrent read from publishing the old version again, so
// no pointer to it exists from before the backend can change until after it
// has.  Dropping the copies only once the write had ended would leave the old
// version fresh, across a restart, if the process died between the two or
// the store closed, at shutdown, under a write still in flight.
func (l *storageCacheFS) beginChange(name string, subtree bool) (end func()) {
	m := l.cache.beginMutation(l.scope, cleanObjectPath(name), subtree)
	return func() { l.cache.endMutation(m) }
}

// errDropFailed is the failure of a write whose copies could not be dropped.
func errDropFailed(p string, err error) error {
	return fmt.Errorf("the storage cache cannot drop its copy of %s, which would outlive the change: %w", p, err)
}

// drop drops the copy of one object that a write is about to change; see
// beginChange.
func (l *storageCacheFS) drop(name string) error {
	p := cleanObjectPath(name)
	if err := l.cache.store.Forget(l.key(p)); err != nil {
		return errDropFailed(p, err)
	}
	return nil
}

// dropSubtree drops the copies under a directory that a write is about to
// change: per enumerated path when the subtree could be listed, otherwise by
// scanning the cache.
func (l *storageCacheFS) dropSubtree(name string, targets []string, enumerated bool) error {
	p := cleanObjectPath(name)
	if enumerated {
		for _, t := range targets {
			if err := l.drop(t); err != nil {
				return err
			}
		}
		return nil
	}
	prefix := l.key(p)
	if p != "/" {
		if err := l.drop(p); err != nil {
			return err
		}
		prefix += "/"
	}
	if _, err := l.cache.store.ForgetPrefix(prefix); err != nil {
		return errDropFailed(p, err)
	}
	return nil
}

// enumerateSubtree lists the object paths under name in the backend, so a
// directory mutation can be unrolled into per-object invalidations instead of
// a scan of the whole cache.  The listing is metadata-only.
//
// It returns (paths, true) on success, and (nil, false) when the backend
// cannot enumerate (e.g. a plain-HTTP upstream with no listing support) or the
// subtree exceeds the enumeration cap or depth limit; callers then fall back
// to the scan.
func (l *storageCacheFS) enumerateSubtree(ctx context.Context, name string) ([]string, bool) {
	clean := cleanObjectPath(name)
	info, err := l.upstream.Stat(ctx, clean)
	if err != nil {
		if os.IsNotExist(err) {
			// Nothing (visible) upstream: only the exact entry could need
			// dropping.
			return []string{clean}, true
		}
		return nil, false
	}
	if !info.IsDir() {
		return []string{clean}, true
	}

	errCapExceeded := errors.New("enumeration cap exceeded")
	errTooDeep := errors.New("enumeration depth limit exceeded")
	paths := []string{clean}
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if depth > storageCacheMaxEnumDepth {
			return errTooDeep
		}
		f, err := l.upstream.OpenFile(ctx, dir, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		for {
			ents, rdErr := f.Readdir(1024)
			for _, e := range ents {
				// A backend that lists "." or ".." (or an empty name) would
				// otherwise send this walk into unbounded recursion.
				switch e.Name() {
				case "", ".", "..":
					continue
				}
				child := path.Join(dir, e.Name())
				if child == dir {
					continue
				}
				// Count directories against the cap too: a prefix made of
				// millions of empty "directories" costs as much to walk as
				// one made of objects.
				if len(paths) >= storageCacheEnumerationCap {
					return errCapExceeded
				}
				paths = append(paths, child)
				if e.IsDir() {
					if err := walk(child, depth+1); err != nil {
						return err
					}
				}
			}
			if rdErr == io.EOF || (rdErr == nil && len(ents) == 0) {
				return nil
			}
			if rdErr != nil {
				return rdErr
			}
		}
	}
	if err := walk(clean, 0); err != nil {
		log.Debugf("Storage cache: subtree enumeration of %s failed (%v); falling back to a scan", clean, err)
		return nil, false
	}
	return paths, true
}

// Stat answers from a fresh copy without asking the backend; otherwise it
// asks the backend, and renews the copy if the backend still has its
// version.
//
// Results carry a Content-Type: without one, a PROPFIND opens every file it
// lists and reads its first bytes to sniff one.
func (l *storageCacheFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	info, err := l.stat(ctx, name)
	if l.tier != nil && err == nil && info != nil && !info.IsDir() {
		// An archive's object may be nearline, and cannot be read to
		// guess its type.
		return tierFileInfo{contentTypedInfo{info}}, nil
	}
	return info, err
}

func (l *storageCacheFS) stat(ctx context.Context, name string) (os.FileInfo, error) {
	p := cleanObjectPath(name)
	if _, meta := l.lookupFresh(p); meta != nil {
		return l.fileInfo(p, meta), nil
	}
	statSent := time.Now()
	info, err := l.upstream.Stat(ctx, name)
	if err != nil || info == nil || info.IsDir() {
		return info, err
	}
	cacheControl := upstreamCacheControl(info)
	if !cache_control.Parse(cacheControl).ShouldStore() {
		// no-store / private now: the copy, if any, must not be renewed.
		// An online tier's copy was asked for by a stage request, which
		// keeps it whatever the source says of caching it.
		if l.tier == nil {
			l.forgetUnstorable(p)
		}
	} else if etag, ok := sourceETag(info); ok {
		if ih, meta, err := l.cache.store.Lookup(l.key(p)); err == nil && meta != nil && meta.ETag == etag && meta.ContentLength == info.Size() {
			if err := l.cache.store.Revalidated(ih, cacheControl, statSent); err != nil {
				log.Debugf("Storage cache: failed to renew %s: %v", p, err)
			}
		}
	}
	return contentTypedInfo{info}, nil
}

// forgetUnstorable drops the copy of an object its backend now marks no-store
// or private.
func (l *storageCacheFS) forgetUnstorable(p string) {
	if err := l.cache.store.Forget(l.key(p)); err != nil {
		log.Warningf("Storage cache: failed to drop %s, which may no longer be cached: %v", p, err)
	}
}

func (l *storageCacheFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	// Writes pass through.  One ends when it is closed (a blob upload
	// commits then), successfully or not, since a failed upload may still
	// have changed the object; until then reads go to the backend.
	if utils.OpenReplacesObject(flag) {
		end := l.beginChange(name, false)
		if err := l.drop(name); err != nil {
			end()
			return nil, err
		}
		wf, err := l.upstream.OpenFile(ctx, name, flag, perm)
		if err != nil {
			end()
			return nil, err
		}
		return &writeThroughFile{File: wf, onClose: end}, nil
	}
	// O_RDWR alone changes an object's properties (PROPPATCH), which are the
	// backend's to keep, and leaves its data -- and so the cached copy --
	// alone.  See utils.OpenReplacesObject.
	if flag&os.O_RDWR != 0 {
		return l.upstream.OpenFile(ctx, name, flag, perm)
	}

	if l.tier != nil {
		return l.openOnline(ctx, name, flag, perm)
	}

	p := cleanObjectPath(name)
	key := l.key(p)

	// A fresh copy is served with no backend request at all: the common
	// repeat read, which costs neither egress nor a metadata round trip.
	if ih, meta := l.lookupFresh(p); meta != nil {
		if f, err := l.open(ctx, ih, meta, p); err == nil {
			return f, nil
		} else {
			log.Debugf("Storage cache: cannot read the copy of %s: %v", p, err)
		}
	}

	// Stale or missing: one metadata request says which version is current.
	statSent := time.Now()
	info, err := l.upstream.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		dir, err := l.upstream.OpenFile(ctx, name, flag, perm)
		if err != nil {
			return nil, err
		}
		return &contentTypedDir{File: dir}, nil
	}
	cacheControl := upstreamCacheControl(info)
	if !cache_control.Parse(cacheControl).ShouldStore() {
		// no-store / private: keep no copy.
		l.forgetUnstorable(p)
		return l.upstream.OpenFile(ctx, name, flag, perm)
	}
	etag, ok := sourceETag(info)
	if !ok {
		return l.passthrough(ctx, name, flag, perm, "no strong entity tag", nil)
	}

	ih, meta, err := l.cache.store.Lookup(key)
	if err != nil {
		return l.passthrough(ctx, name, flag, perm, "lookup failed", err)
	}
	if meta != nil && meta.ETag == etag && meta.ContentLength == info.Size() {
		// Revalidated: the backend still has the cached version.
		if err := l.cache.store.Revalidated(ih, cacheControl, statSent); err != nil {
			log.Debugf("Storage cache: failed to renew %s: %v", p, err)
		}
	} else {
		if hint, ok := ctx.Value(readHintKey{}).(readHint); ok && !hint.readsBody() {
			// A HEAD or PROPFIND needs nothing but the stat.  Making a
			// copy for it would take up the object's whole size, and
			// evict others; a PROPFIND of a directory would do that for
			// every object in it.
			return &headFile{ctx: ctx, ranger: l.ranger, name: p, etag: etag, info: l.fileInfo(p, &local_cache.CacheMetadata{
				ETag:          etag,
				ContentLength: info.Size(),
				LastModified:  info.ModTime(),
			})}, nil
		}
		if !l.cache.mayPublish(l.scope, p, statSent) {
			// Do not make room for a version that cannot be published.
			return l.passthrough(ctx, name, flag, perm, "the object is being changed", nil)
		}
		previous := ih
		ih, meta, err = l.cache.store.Init(key, l.namespace, local_cache.SourceObject{
			Size:         info.Size(),
			ETag:         etag,
			LastModified: info.ModTime(),
			CacheControl: cacheControl,
		}, statSent)
		if err != nil {
			return l.passthrough(ctx, name, flag, perm, "cannot make room", err)
		}
		applied, err := l.cache.publish(l.scope, p, key, etag, statSent)
		if err != nil {
			return l.passthrough(ctx, name, flag, perm, "cannot record the version", err)
		}
		if !applied {
			// A write changed the object since the stat, or a later stat
			// was published first; either way this one may be stale.
			return l.passthrough(ctx, name, flag, perm, "the object changed while it was looked up", nil)
		}
		if !previous.IsZero() && previous != ih {
			l.cache.store.Discard(previous)
		}
	}

	if complete, _ := l.cache.store.Complete(ih); !complete && len(l.cache.fetchSem) == cap(l.cache.fetchSem) {
		return l.passthrough(ctx, name, flag, perm, "fetch pool saturated", nil)
	}
	f, err := l.open(ctx, ih, meta, p)
	if err != nil {
		return l.passthrough(ctx, name, flag, perm, "cannot read the copy", err)
	}
	return f, nil
}

// open returns a reader of the copy, fetching what it lacks.
func (l *storageCacheFS) open(ctx context.Context, ih local_cache.InstanceHash, meta *local_cache.CacheMetadata, p string) (webdav.File, error) {
	info := l.fileInfo(p, meta)
	if meta.ContentLength == 0 {
		return &cachedReadFile{ReadSeekCloser: nopReadSeekCloser{strings.NewReader("")}, info: info}, nil
	}
	rr, err := l.cache.store.NewReader(ih, &storageCacheSource{cache: l.cache, ranger: l.ranger, name: p}, l.key(p))
	if err != nil {
		return nil, err
	}
	// Reads take the request's context, so a client that goes away stops
	// waiting; any background fill goes on for a while without it.
	rr.SetReadContext(ctx)
	// The first byte the response will send; -1 when it sends none.
	first := int64(0)
	if hint, ok := ctx.Value(readHintKey{}).(readHint); ok {
		switch {
		case !hint.readsBody():
			// A HEAD or PROPFIND reads no body.
			rr.LimitFill(nil)
			first = -1
		case hint.rangeHeader != "" && !hint.conditionalRange:
			// Fill only the ranges asked for, so a few bytes of a large
			// object do not fetch the rest of it.  When If-Range fails the
			// whole object is sent, so with If-Range the whole object may
			// be filled.
			ranges := satisfiableRanges(hint.rangeHeader, meta.ContentLength)
			rr.LimitFill(ranges)
			first = -1
			if len(ranges) > 0 {
				first = ranges[0].Start
			}
		}
	}
	if first >= 0 {
		if complete, _ := l.cache.store.Complete(ih); !complete {
			if err := readAheadOf(rr, first); err != nil {
				_ = rr.Close()
				return nil, err
			}
		}
	}
	return &cachedReadFile{ReadSeekCloser: rr, info: info}, nil
}

// readAheadOf reads the byte at offset off, fetching the block that holds
// it if the copy lacks it, and leaves the reader at the start.
//
// The webdav handler serves a file with http.ServeContent, which sends its
// status and headers before it reads, and ignores a failed read when it
// sniffs the type.  A backend that fails to send the bytes after answering
// the stat -- an archived object, an expired credential, a server error --
// would otherwise get a 200 with the full Content-Length and a truncated
// body.  Reading the first byte here turns that failure into an open
// error, which the caller answers as it would without the cache.  A
// failure later in a large object still cuts the body short, as it does
// without the cache.
func readAheadOf(rr io.ReadSeeker, off int64) error {
	if _, err := rr.Seek(off, io.SeekStart); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(rr, b[:]); err != nil {
		return err
	}
	_, err := rr.Seek(0, io.SeekStart)
	return err
}

// satisfiableRanges returns the ranges of a Range header that fall within an
// object of size bytes.  Like http.ServeContent, it passes over one that
// starts beyond the end; a malformed header, which is refused, has none.
func satisfiableRanges(header string, size int64) []local_cache.RangeRequest {
	specs, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return nil
	}
	var ranges []local_cache.RangeRequest
	for spec := range strings.SplitSeq(specs, ",") {
		if r, err := local_cache.ParseRangeHeader("bytes="+strings.TrimSpace(spec), size); err == nil {
			ranges = append(ranges, r...)
		}
	}
	return ranges
}

// sourceETag returns the backend's own strong entity tag for an object, if
// it has one.  A weak tag ("W/") marks payloads the backend considers
// equivalent, not identical, and cannot pin a ranged read to one version.
func sourceETag(info os.FileInfo) (string, bool) {
	var etag string
	if et, ok := info.(webdav.ETager); ok {
		etag, _ = et.ETag(context.Background())
	} else if et, ok := info.(interface{ ETag() string }); ok {
		// gowebdav's FileInfo (the WebDAV-mode HTTPS and Globus backends).
		etag = et.ETag()
	} else {
		switch sys := info.Sys().(type) {
		case *BlobFileSysInfo:
			etag = sys.ETag
		case *HTTPSFileSysInfo:
			etag = sys.ETag
		}
	}
	if etag == "" || strings.HasPrefix(etag, "W/") || strings.HasPrefix(etag, "w/") {
		return "", false
	}
	return etag, true
}

// upstreamCacheControl extracts the backend's Cache-Control value for the
// object, when the backend surfaces one (S3 object metadata, HTTPS response
// header).  Empty means the configured default freshness policy applies.
func upstreamCacheControl(info os.FileInfo) string {
	switch sys := info.Sys().(type) {
	case *BlobFileSysInfo:
		return sys.CacheControl
	case *HTTPSFileSysInfo:
		return sys.CacheControl
	}
	return ""
}

// storageCacheSource is where the store fetches an object's blocks: ranged
// reads of its backend, bounded by the cache's fetch pool.
type storageCacheSource struct {
	cache  *storageCache
	ranger versionRangeReader
	name   string
}

func (s *storageCacheSource) ReadRange(ctx context.Context, w io.Writer, start, end int64, etag string) error {
	select {
	case s.cache.fetchSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.cache.fetchSem }()
	return s.ranger.ReadVersionRange(ctx, s.name, w, start, end, etag)
}

// ---------------------------------------------------------------------------
// Request hints
// ---------------------------------------------------------------------------

// readHint is what the layer needs to know of a read request that the
// webdav.FileSystem interface does not carry: whether it reads a body, and
// which bytes of it.  It travels in the request context, as the
// content-length hint for uploads does.
type readHint struct {
	method           string
	rangeHeader      string
	conditionalRange bool
}

type readHintKey struct{}

// readsBody reports whether the request sends the object's body.  A HEAD
// or a PROPFIND reads at most its first bytes, to sniff a content type.  A
// read without a hint reads it all.
func (h readHint) readsBody() bool {
	return h.method != http.MethodHead && h.method != "PROPFIND"
}

// withReadHint attaches a GET, HEAD or PROPFIND request's read hint to its
// context.
func withReadHint(req *http.Request) *http.Request {
	if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != "PROPFIND" {
		return req
	}
	return req.WithContext(context.WithValue(req.Context(), readHintKey{}, readHint{
		method:           req.Method,
		rangeHeader:      req.Header.Get("Range"),
		conditionalRange: req.Header.Get("If-Range") != "",
	}))
}

// ---------------------------------------------------------------------------
// Files and file information
// ---------------------------------------------------------------------------

// writeThroughFile runs onClose once the write it wraps has ended.
type writeThroughFile struct {
	webdav.File
	onClose func()
	once    sync.Once
}

func (w *writeThroughFile) Close() error {
	err := w.File.Close()
	w.once.Do(w.onClose)
	return err
}

// cachedReadFile serves a copy, reporting the backend's metadata for it.
type cachedReadFile struct {
	io.ReadSeekCloser
	info os.FileInfo
}

func (f *cachedReadFile) Stat() (os.FileInfo, error) { return f.info, nil }

func (f *cachedReadFile) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("write not supported on cached read file")
}

func (f *cachedReadFile) Readdir(_ int) ([]os.FileInfo, error) {
	return nil, fmt.Errorf("readdir not supported on file")
}

// headFile answers a HEAD or PROPFIND of an object that is not cached, from
// the metadata the backend has just reported.  The WebDAV handler may still
// read the first 512 bytes, to sniff a content type; that is all a Read
// fetches, and it is not stored.
type headFile struct {
	ctx    context.Context
	ranger versionRangeReader
	name   string
	etag   string
	info   os.FileInfo
	offset int64
}

func (f *headFile) Stat() (os.FileInfo, error) { return f.info, nil }
func (f *headFile) Close() error               { return nil }

func (f *headFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := min(int64(len(p)), f.info.Size()-f.offset)
	if n <= 0 {
		return 0, io.EOF
	}
	var buf bytes.Buffer
	if err := f.ranger.ReadVersionRange(f.ctx, f.name, &buf, f.offset, f.offset+n-1, f.etag); err != nil {
		return 0, err
	}
	copied := copy(p, buf.Bytes())
	f.offset += int64(copied)
	return copied, nil
}

func (f *headFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		offset += f.info.Size()
	}
	if offset < 0 {
		return 0, fmt.Errorf("seek before the start of %s", f.name)
	}
	f.offset = offset
	return offset, nil
}

func (f *headFile) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("write not supported on a file opened to read")
}

func (f *headFile) Readdir(_ int) ([]os.FileInfo, error) {
	return nil, fmt.Errorf("readdir not supported on file")
}

type nopReadSeekCloser struct{ io.ReadSeeker }

func (nopReadSeekCloser) Close() error { return nil }

// contentTypedInfo adds a Content-Type to an upstream FileInfo.  The WebDAV
// handler asks a FileInfo for its content type first and only falls back to
// opening the file and sniffing its first bytes when the FileInfo can't say --
// which, over this layer, would mean a backend round trip for every file in
// a listing.
type contentTypedInfo struct {
	os.FileInfo
}

func (fi contentTypedInfo) ContentType(_ context.Context) (string, error) {
	return contentTypeByName(fi.Name())
}

// ETag forwards to the wrapped FileInfo so wrapping doesn't change the ETag a
// client sees.  Backends that expose no ETag get webdav's default, as before.
func (fi contentTypedInfo) ETag(ctx context.Context) (string, error) {
	if et, ok := fi.FileInfo.(webdav.ETager); ok {
		return et.ETag(ctx)
	}
	return "", webdav.ErrNotImplemented
}

// contentTypedDir wraps a backend directory handle so the entries a PROPFIND
// lists carry content types for the same reason.
type contentTypedDir struct {
	webdav.File
}

func (d *contentTypedDir) Readdir(count int) ([]os.FileInfo, error) {
	infos, err := d.File.Readdir(count)
	for i, fi := range infos {
		if fi != nil && !fi.IsDir() {
			infos[i] = contentTypedInfo{fi}
		}
	}
	return infos, err
}

// contentTypeByName returns the content type of a name's extension, as the
// WebDAV handler would find it.  For a name without a known one the handler
// sniffs the object's first bytes, as it does when it serves the backend.
func contentTypeByName(name string) (string, error) {
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct, nil
	}
	return "", webdav.ErrNotImplemented
}

// cachedFileInfo is the backend's metadata for a copy.
type cachedFileInfo struct {
	name    string
	size    int64
	modTime time.Time
	etag    string
}

func (fi *cachedFileInfo) Name() string       { return fi.name }
func (fi *cachedFileInfo) Size() int64        { return fi.size }
func (fi *cachedFileInfo) Mode() os.FileMode  { return 0644 }
func (fi *cachedFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *cachedFileInfo) IsDir() bool        { return false }
func (fi *cachedFileInfo) Sys() interface{}   { return nil }

// ETag shows the backend's entity tag when the backend shows it to clients;
// otherwise the WebDAV handler derives its default from the preserved size
// and modification time, as it does for the backend.
func (fi *cachedFileInfo) ETag(_ context.Context) (string, error) {
	if fi.etag != "" {
		return fi.etag, nil
	}
	return "", webdav.ErrNotImplemented
}

// ContentType keeps PROPFIND and GET from opening the object to sniff one.
func (fi *cachedFileInfo) ContentType(_ context.Context) (string, error) {
	return contentTypeByName(fi.name)
}

// ---------------------------------------------------------------------------
// cachedBackend -- OriginBackend wrapper installing the caching filesystem
// ---------------------------------------------------------------------------

type cachedBackend struct {
	inner server_utils.OriginBackend
	layer *storageCacheFS
}

func newCachedBackend(inner server_utils.OriginBackend, layer *storageCacheFS) *cachedBackend {
	return &cachedBackend{inner: inner, layer: layer}
}

func (b *cachedBackend) CheckAvailability() error      { return b.inner.CheckAvailability() }
func (b *cachedBackend) FileSystem() webdav.FileSystem { return b.layer }

// Uncached returns the backend the cache is layered over, for a caller that
// must see the storage as it is now -- a write's preconditions, say.
func (b *cachedBackend) Uncached() server_utils.OriginBackend { return b.inner }

func (b *cachedBackend) Checksummer() server_utils.OriginChecksummer {
	inner := b.inner.Checksummer()
	if inner == nil {
		return nil
	}
	return &cachedChecksummer{inner: inner, layer: b.layer}
}

// cachedChecksummer suppresses the Digest header for objects served from a
// fresh copy.
//
// The backend computes digests of the object as it is now, but the copy was
// taken when it was fetched.  Had the object changed since, the two would
// disagree, and a client checking the digest against the body it received
// would see corruption rather than staleness.  Reporting no digest is honest:
// the origin cannot vouch for one without reading the object it is not
// reading.
type cachedChecksummer struct {
	inner server_utils.OriginChecksummer
	layer *storageCacheFS
}

func (c *cachedChecksummer) GetDigests(relativePath string, wantDigest string) ([]string, error) {
	if c.layer.tier != nil {
		// An archive's source may have to read a nearline object to digest
		// it, which only a recall may do.
		return nil, nil
	}
	if _, meta := c.layer.lookupFresh(cleanObjectPath(relativePath)); meta != nil {
		return nil, nil
	}
	return c.inner.GetDigests(relativePath, wantDigest)
}

// uncachedBackend returns the storage a backend serves, beneath any cache.
func uncachedBackend(backend server_utils.OriginBackend) server_utils.OriginBackend {
	if b, ok := backend.(interface {
		Uncached() server_utils.OriginBackend
	}); ok {
		return b.Uncached()
	}
	return backend
}
