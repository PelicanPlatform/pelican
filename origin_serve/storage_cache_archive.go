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

package origin_serve

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/origin_archive"
)

// The storage cache as an archive's online tier.
//
// An origin-buffered export (an export with an Archive block whose storage
// type server_utils.ArchiveIsOriginBuffered names; see
// docs/archival-storage-design.md, §5.3 and §9.2) keeps its online
// copies in the storage cache.  Its layer then behaves differently from a
// plain cache in three ways:
//
//   - A read never fills.  An object with a complete copy of its current
//     version is online and served from the copy; any other object is
//     nearline, and a read of it is refused with archive.ErrNearline, which
//     the handlers answer with a 409.  Only a recall (cacheOnlineTier.Fill)
//     makes a copy.
//   - Eviction leaves alone every copy a stage request pins, asking the
//     archive service, whose database is the only record of pins.
//   - Responses report the object's locality, as an archive export's do.

// cacheOnlineTier is one export's online tier in the storage cache.
type cacheOnlineTier struct {
	layer *storageCacheFS
	// prefix is the export's federation prefix, without a trailing slash,
	// which turns a path in the export into the federation path pins are
	// recorded under.
	prefix string
	// pinned asks the archive service whether a federation path is pinned;
	// nil until the service is running.
	pinned atomic.Pointer[func(fedPath string) (bool, error)]
	// warned is when a failure to ask was last logged as a warning, in
	// Unix nanoseconds; see retains.
	warned atomic.Int64
}

// pinnedWarnInterval is how often a tier warns that it cannot learn what is
// pinned.  Eviction asks about every candidate, so each pass could fail for
// up to a thousand of them.
const pinnedWarnInterval = time.Minute

// newTierLayer returns the layer of an origin-buffered export, which is the
// online tier of its archive.
//
// The tier's copies are its own: its scope is that of the storage it reads
// (backendID) and of the export, so that no other export's reads can fill
// it, which would make objects online that were never staged, and so that
// two archives over the same storage keep their pinned copies apart.  The
// price is that a write through another export of the same storage does not
// drop the tier's copy; the tier sees the change, as it sees one made at the
// source directly, once its copy is no longer fresh.
func (c *storageCache) newTierLayer(federationPrefix, backendID string, upstream webdav.FileSystem) (*storageCacheFS, *cacheOnlineTier, error) {
	scopeID := backendID + "\x00archive\x00" + strings.TrimSuffix(federationPrefix, "/")
	l, err := c.newScopedLayer(federationPrefix, scopeID, upstream, true)
	if err != nil {
		return nil, nil, err
	}
	return l, l.tier, nil
}

// tierScopePrefix begins the scope of every online tier, so that its copies
// are known for what they are before the exports are: after a restart,
// eviction may run before the tiers are made again.
const tierScopePrefix = "tier-"

// addTierLocked makes the layer the online tier of its export's archive.
// The caller holds tiersMu.
func (c *storageCache) addTierLocked(l *storageCacheFS, federationPrefix string) {
	t := &cacheOnlineTier{layer: l, prefix: strings.TrimSuffix(federationPrefix, "/")}
	l.tier = t
	if c.tiers == nil {
		c.tiers = map[string]*cacheOnlineTier{}
		// knowTiers may have removed it.
		c.store.SetRetainer(c.retains)
	}
	c.tiers[l.scope] = t
}

// knowTiers records that every export has its layer.  Until then, every
// copy in the scope of an online tier is kept, as one may be pinned; from
// then on, a copy of a tier that no export has any more is not.  Without
// tiers, eviction is spared the retainer altogether.
func (c *storageCache) knowTiers() {
	c.tiersMu.Lock()
	defer c.tiersMu.Unlock()
	c.tiersKnown = true
	if len(c.tiers) == 0 {
		c.store.SetRetainer(nil)
	}
}

// setPinned tells the tier how to learn whether an object is pinned.
func (t *cacheOnlineTier) setPinned(pinned func(fedPath string) (bool, error)) {
	t.pinned.Store(&pinned)
}

// retains reports whether eviction must keep the copy stored under key: a
// copy in an online tier that a stage request pins.
func (c *storageCache) retains(key string) bool {
	u, err := url.Parse(key)
	if err != nil || u.Scheme != "origin-cache" || !strings.HasPrefix(u.Host, tierScopePrefix) {
		return false
	}
	c.tiersMu.Lock()
	t, known := c.tiers[u.Host], c.tiersKnown
	c.tiersMu.Unlock()
	if t == nil {
		return !known
	}
	return t.retains(u.Path)
}

// retains reports whether a stage request pins the copy of the object at p.
// Until the archive service can say, and when it cannot, every copy is kept:
// evicting a pinned copy breaks a promise, and keeping an unpinned one costs
// only space until the next pass.
func (t *cacheOnlineTier) retains(p string) bool {
	pinned := t.pinned.Load()
	if pinned == nil {
		return true
	}
	ok, err := (*pinned)(t.prefix + p)
	if err != nil {
		now, last := time.Now().UnixNano(), t.warned.Load()
		if now-last >= int64(pinnedWarnInterval) && t.warned.CompareAndSwap(last, now) {
			log.Warningf("Archive: cannot tell whether %s%s is pinned, so keeping it (and not warning of the like again for %s): %v",
				t.prefix, p, pinnedWarnInterval, err)
		} else {
			log.Debugf("Archive: cannot tell whether %s%s is pinned, so keeping it: %v", t.prefix, p, err)
		}
		return true
	}
	return ok
}

// currentCopy returns the tier's copy of the object at p if it is complete
// and of the version the source describes in info.
func (l *storageCacheFS) currentCopy(p string, info os.FileInfo) (local_cache.InstanceHash, *local_cache.CacheMetadata, bool) {
	etag, ok := sourceETag(info)
	if !ok {
		return "", nil, false
	}
	ih, meta, err := l.cache.store.Lookup(l.key(p))
	if err != nil || meta == nil || meta.ETag != etag || meta.ContentLength != info.Size() {
		return "", nil, false
	}
	if complete, err := l.cache.store.Complete(ih); err != nil || !complete {
		return "", nil, false
	}
	return ih, meta, true
}

// Stat describes an object at its source, with its locality in the tier,
// and holds the copy of an object that is online until release is called.
func (t *cacheOnlineTier) Stat(ctx context.Context, name string) (oi origin_archive.ObjectInfo, release func(), err error) {
	l := t.layer
	info, err := l.upstream.Stat(ctx, name)
	if err != nil {
		return origin_archive.ObjectInfo{}, nil, err
	}
	oi = origin_archive.ObjectInfo{Size: info.Size(), IsDir: info.IsDir()}
	if info.IsDir() {
		return oi, nil, nil
	}
	oi.Locality = archive.LocalityNearline
	if ih, _, ok := l.currentCopy(cleanObjectPath(name), info); ok {
		// Held first, then checked again: eviction may have taken the
		// copy since it was found.
		release = l.cache.store.Pin(ih)
		if complete, err := l.cache.store.Complete(ih); err == nil && complete {
			oi.Locality = archive.LocalityOnlineNearline
			return oi, release, nil
		}
		release()
	}
	return oi, nil, nil
}

// Fill copies the current version of an object into the tier, and holds
// it against eviction until release is called.  A version larger than
// maxSize, the size the recall was admitted at, is refused: its pin would
// hold more of the cache than the export's MaxPinnedBytes accounts for.
func (t *cacheOnlineTier) Fill(ctx context.Context, name string, maxSize int64) (release func(), err error) {
	l := t.layer
	p := cleanObjectPath(name)
	key := l.key(p)
	statSent := time.Now()
	info, err := l.upstream.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", p)
	}
	if info.Size() > maxSize {
		return nil, fmt.Errorf("%w: %s has grown to %d bytes since it was staged at %d; stage it again",
			origin_archive.ErrCannotCopy, p, info.Size(), maxSize)
	}
	ih, _, ok := l.currentCopy(p, info)
	if !ok {
		etag, strong := sourceETag(info)
		if !strong {
			return nil, fmt.Errorf("%w: its source gives %s no strong entity tag", origin_archive.ErrCannotCopy, p)
		}
		if !l.cache.mayPublish(l.scope, p, statSent) {
			return nil, fmt.Errorf("%s is being changed", p)
		}
		previous, _, err := l.cache.store.Lookup(key)
		if err != nil {
			return nil, err
		}
		ih, _, err = l.cache.store.Init(key, l.namespace, local_cache.SourceObject{
			Size:         info.Size(),
			ETag:         etag,
			LastModified: info.ModTime(),
			CacheControl: upstreamCacheControl(info),
		}, statSent)
		if err != nil {
			return nil, err
		}
		applied, err := l.cache.publish(l.scope, p, key, etag, statSent)
		if err != nil {
			return nil, err
		}
		if !applied {
			return nil, fmt.Errorf("%s changed while it was being copied", p)
		}
		if previous != "" && previous != ih {
			l.cache.store.Discard(previous)
		}
	}

	release = l.cache.store.Pin(ih)
	if complete, _ := l.cache.store.Complete(ih); complete || info.Size() == 0 {
		return release, nil
	}
	rr, err := l.cache.store.NewReader(ih, &storageCacheSource{cache: l.cache, ranger: l.ranger, name: p}, key)
	if err != nil {
		release()
		return nil, err
	}
	rr.SetReadContext(ctx)
	_, err = io.Copy(io.Discard, rr)
	_ = rr.Close()
	if err == nil {
		if complete, cerr := l.cache.store.Complete(ih); cerr != nil || !complete {
			err = fmt.Errorf("the copy of %s is incomplete after reading it all (%v)", p, cerr)
		}
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// openOnline opens an object of an online tier's export for reading: its
// copy, when the tier holds a complete one of the current version, and
// otherwise, for a request that wants only metadata, a handle that cannot
// be read.  It never fetches the object.
func (l *storageCacheFS) openOnline(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	p := cleanObjectPath(name)

	// A fresh complete copy is served without asking the source.
	if ih, meta := l.lookupFresh(p); meta != nil {
		if complete, _ := l.cache.store.Complete(ih); complete {
			if f, err := l.openCopy(ctx, ih, meta, p); err == nil {
				return f, nil
			}
		}
	}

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
	if ih, meta, ok := l.currentCopy(p, info); ok {
		if err := l.cache.store.Revalidated(ih, upstreamCacheControl(info), statSent); err != nil {
			log.Debugf("Archive: failed to renew the copy of %s: %v", p, err)
		}
		f, err := l.openCopy(ctx, ih, meta, p)
		if err == nil {
			return f, nil
		}
		log.Warningf("Archive: cannot read the copy of %s: %v", p, err)
	}

	// Not online.  Reading the source would be a recall, which only a
	// stage request may make.
	if !wantsMetadataOnly(ctx) {
		return nil, fmt.Errorf("%s: %w", p, archive.ErrNearline)
	}
	etag, _ := sourceETag(info)
	fi := tierFileInfo{contentTypedInfo{l.fileInfo(p, &local_cache.CacheMetadata{
		ETag:          etag,
		ContentLength: info.Size(),
		LastModified:  info.ModTime(),
	})}}
	recordObjectLocality(ctx, archive.LocalityNearline)
	if h := objectHeaders(ctx); h != nil && h.Get("Content-Type") == "" {
		// http.ServeContent would otherwise try to read the object to
		// guess one.
		ct, _ := fi.ContentType(ctx)
		h.Set("Content-Type", ct)
	}
	return &nearlineFile{name: p, info: fi, locality: archive.LocalityNearline}, nil
}

// tierFileInfo describes an object of an online tier's export.  Its content
// type is never left for webdav to guess, since guessing reads the object,
// which may be nearline.
type tierFileInfo struct {
	contentTypedInfo
}

func (fi tierFileInfo) ContentType(ctx context.Context) (string, error) {
	if ct, err := fi.contentTypedInfo.ContentType(ctx); err == nil {
		return ct, nil
	}
	return "application/octet-stream", nil
}

// openCopy opens the tier's complete copy of an object.
func (l *storageCacheFS) openCopy(ctx context.Context, ih local_cache.InstanceHash, meta *local_cache.CacheMetadata, p string) (webdav.File, error) {
	f, err := l.open(ctx, ih, meta, p)
	if err != nil {
		return nil, err
	}
	loc := archive.LocalityOnlineNearline
	recordObjectLocality(ctx, loc)
	return &onlineCopyFile{File: f, locality: loc}, nil
}

// onlineCopyFile is an online tier's copy of an object, reporting its
// locality as a property.
type onlineCopyFile struct {
	webdav.File
	locality archive.Locality
}

func (f *onlineCopyFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	return localityDeadProps(f.locality), nil
}

// Patch refuses every change: the locality is computed, and the copy holds
// no other properties.
func (f *onlineCopyFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	return forbidPatches(patches), nil
}

var (
	_ webdav.ContentTyper       = tierFileInfo{}
	_ webdav.ETager             = tierFileInfo{}
	_ webdav.DeadPropsHolder    = (*onlineCopyFile)(nil)
	_ origin_archive.OnlineTier = (*cacheOnlineTier)(nil)
)
