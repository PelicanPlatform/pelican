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
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// Lot lineages: one accounting bucket per namespace, across renewals.
//
// Renewal never extends a lot.  It mints a successor with a fresh UUID name on
// the same path, every Lotman.DefaultLotExpirationLifetime, and the lot store
// keeps each generation for Lotman.LotRecordRetention after it is deleted.
// Were the cache's bucket the lot's name, every generation would open a new
// bucket -- a namespace-map entry, usage and count keys, and merge-operator
// goroutines per storage directory, without end -- and each generation would
// be measured against its quota on the objects it happened to ingest, so a
// namespace spread over many generations would never look over quota.
//
// So the bucket of an expiring lot is its lineage: its tier and its paths,
// which every generation of a renewed lot shares.  All of a namespace's
// objects in a tier share one bucket however often its lot is renewed, and
// the bucket is attributed to one lot at a time, its owner (see
// lotIndex.bucketOwnersAt): the generation live now.  The owner carries the
// whole namespace's usage, so its quota is measured against all of it;
// retired generations hold nothing.
//
// Non-expiring lots (root, default, monitoring, lots an operator created
// without a lifetime) are never renewed; their bucket is their name, as is a
// lot's that has no paths.
//
// A lineage changes when a lot's tier or paths do: an operator edits them, or
// the planner renews a lot an operator made -- with an exclusion, a second
// path, a non-recursive path -- into a successor holding only the namespace's
// path.  A lineage with no live lot whose paths a live lot of its tier now
// covers is attributed to that lot, which is where its objects would be
// stored today; the same goes for a child lot that expires inside its
// namespace.  Otherwise the namespace would be split again, its old objects
// measured against a retired lot's quota and never against the live one's.
//
// A database written before lineages has a bucket per generation, named after
// the generation's lot.  Such a bucket is attributed to its lot's lineage
// owner too, so the namespace's usage is whole at once; eviction drains those
// buckets before the lineage's own, and they empty out as their objects go.
// A bucket whose lot the store has since garbage-collected belongs to no lot,
// as before.

// lineageKeyPrefix marks a bucket key that names a lineage rather than a lot
// or a namespace prefix (which starts with "/").
const lineageKeyPrefix = "lot-lineage:"

// retiredLotRefresh is how long, at least, the facts of a lot past its
// expiration are reused before the index reads the lot again.  Such a lot no
// longer resolves any path and the planner never changes it, so reading every
// retired generation on every rebuild -- the store keeps two months of them --
// would be load for nothing.  A retired lot the store has since changed back
// into a live one is read again at once (see buildLotIndex).
const retiredLotRefresh = time.Hour

// retiredRefreshDue reports whether the retired lot name, last read at
// fetchedMs, is due to be read again at nowMs.  Each lot waits
// retiredLotRefresh plus a fixed share of another retiredLotRefresh taken
// from its name, so that lots read together -- all of them, at startup -- are
// read again spread over an hour rather than in one rebuild.
func retiredRefreshDue(name string, fetchedMs, nowMs int64) bool {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	period := retiredLotRefresh.Milliseconds()
	return nowMs-fetchedMs >= period+int64(h.Sum32())%period
}

// lotFacts is what the index keeps about every lot the store knows, live or
// retired.
type lotFacts struct {
	tier         core.Tier
	paths        []lotPathEntry
	creationMs   int64
	expirationMs int64
	deletionMs   int64
	// bucketKey is the key of the accounting bucket the lot's objects go to.
	bucketKey string
	// fed is the federation host its paths are qualified with ("" if none).
	fed string
	// fetchedMs is when the lot was last read from the store.
	fetchedMs int64
}

func (f *lotFacts) nonExpiring() bool {
	return core.IsNonExpiring(f.creationMs, f.expirationMs, f.deletionMs)
}

// retiredAt reports whether the lot can no longer resolve a path at nowMs: it
// expires, and has expired.
func (f *lotFacts) retiredAt(nowMs int64) bool {
	return !f.nonExpiring() && f.expirationMs <= nowMs
}

// newLotFacts derives a lot's facts from its path entries.
func newLotFacts(name string, tier core.Tier, creationMs, expirationMs, deletionMs int64, paths []lotPathEntry) lotFacts {
	f := lotFacts{
		tier:         tier,
		paths:        paths,
		creationMs:   creationMs,
		expirationMs: expirationMs,
		deletionMs:   deletionMs,
	}
	f.bucketKey = lineageBucketKey(name, &f)
	for _, p := range paths {
		if host, _, _ := strings.Cut(strings.TrimPrefix(p.path, "/"), "/"); host != "" {
			f.fed = host
			break
		}
	}
	return f
}

// lineageBucketKey returns the bucket key of a lot: its lineage if it expires
// and has paths, its name otherwise.
func lineageBucketKey(name string, f *lotFacts) string {
	if f.nonExpiring() || len(f.paths) == 0 {
		return name
	}
	parts := make([]string, 0, len(f.paths))
	for _, p := range f.paths {
		parts = append(parts, fmt.Sprintf("%s|r=%t|x=%t", p.path, p.recursive, p.exclude))
	}
	sort.Strings(parts)
	return lineageKeyPrefix + string(f.tier) + ":" + strings.Join(parts, ",")
}

// factsFromEntries builds lot facts from path entries (and the tiers of lots
// without paths), for an index set up directly rather than from a manager.
func factsFromEntries(entries []lotPathEntry, tiers map[string]core.Tier) map[string]lotFacts {
	byLot := make(map[string][]lotPathEntry)
	order := make([]string, 0)
	for _, e := range entries {
		if _, ok := byLot[e.lotName]; !ok {
			order = append(order, e.lotName)
		}
		byLot[e.lotName] = append(byLot[e.lotName], e)
	}
	facts := make(map[string]lotFacts, len(byLot)+len(tiers))
	for name, tier := range tiers {
		facts[name] = newLotFacts(name, tier, 0, 0, 0, nil)
	}
	for _, name := range order {
		es := byLot[name]
		facts[name] = newLotFacts(name, es[0].tier, es[0].creationMs, es[0].expirationMs, es[0].deletionMs, es)
	}
	return facts
}

// bucketKeyOf returns the bucket key for the named lot.  A name the index
// does not know is its own key.
func (li *lotIndex) bucketKeyOf(lotName string) string {
	li.mu.RLock()
	defer li.mu.RUnlock()
	if f, ok := li.facts[lotName]; ok {
		return f.bucketKey
	}
	return lotName
}

// factsOf returns what the index knows of the named lot.
func (li *lotIndex) factsOf(lotName string) (lotFacts, bool) {
	li.mu.RLock()
	defer li.mu.RUnlock()
	f, ok := li.facts[lotName]
	return f, ok
}

// bucketOwnersAt returns, for every bucket key the known lots use, the lot
// the bucket is attributed to at nowMs: the lot of the lineage that is live
// then, chosen as resolution chooses among lots on one path (latest
// creation, then lowest name), so objects stored now go to the bucket of the
// lot that owns it.  A lineage with no live lot goes to the live lot that
// resolves its paths now, if one does (see the package comment above);
// failing that, the generation that started last owns it (it is the one the
// eviction planner retires), or failing that the one that starts first.
func (li *lotIndex) bucketOwnersAt(nowMs int64) map[string]string {
	li.mu.RLock()
	defer li.mu.RUnlock()
	type pick struct {
		name     string
		rank     int // 0 live, 1 started, 2 not yet started
		creation int64
	}
	best := make(map[string]pick, len(li.facts))
	better := func(a, b pick) bool {
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.rank == 2 { // earliest upcoming
			if a.creation != b.creation {
				return a.creation < b.creation
			}
			return a.name < b.name
		}
		if a.creation != b.creation {
			return a.creation > b.creation
		}
		return a.name < b.name
	}
	for name, f := range li.facts {
		p := pick{name: name, creation: f.creationMs}
		switch {
		case core.LotActiveAt(f.creationMs, f.expirationMs, f.deletionMs, nowMs):
			p.rank = 0
		case f.creationMs <= nowMs:
			p.rank = 1
		default:
			p.rank = 2
		}
		if cur, ok := best[f.bucketKey]; !ok || better(p, cur) {
			best[f.bucketKey] = p
		}
	}
	owners := make(map[string]string, len(best))
	for key, p := range best {
		owners[key] = p.name
		if p.rank != 0 {
			if heir := li.heirLocked(p.name, nowMs); heir != "" {
				if owner, ok := best[li.facts[heir].bucketKey]; ok && owner.rank == 0 {
					owners[key] = owner.name
				}
			}
		}
	}
	return owners
}

// heirLocked returns the live lot that now resolves the paths of the named
// lot, which is not live: the owner of the first of its included paths, in
// order, that a live lot of its tier other than the tier's default covers.
// It returns "" if there is none.  The caller holds li.mu.
func (li *lotIndex) heirLocked(name string, nowMs int64) string {
	f, ok := li.facts[name]
	if !ok {
		return ""
	}
	paths := make([]string, 0, len(f.paths))
	for _, p := range f.paths {
		if !p.exclude {
			paths = append(paths, p.path)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		if owner := li.resolveNameAtLocked(p, f.tier, nowMs); owner != name && owner != core.DefaultLotFor(f.tier) {
			return owner
		}
	}
	return ""
}

// lotBucket is one accounting bucket attributed to a lot.
type lotBucket struct {
	id NamespaceID
	// legacy marks a bucket that is not its lot's own: one left over from
	// before lineages, named after a single generation's lot, or a lineage
	// the lot inherited (see bucketOwnersAt).  Its objects are older than any
	// in the lot's own bucket.
	legacy bool
}

// bucketOwners attributes every accounting bucket the cache has assigned to
// the lot that owns it now, and returns each lot's buckets, legacy buckets
// first.  Buckets that belong to no known lot -- namespace prefixes from
// before lot tracking, lots since garbage-collected -- are left out.  Without
// a lot index every bucket is named after its lot.
func (pc *PersistentCache) bucketOwners() (map[NamespaceID]string, map[string][]lotBucket) {
	pc.namespaceMapMu.RLock()
	names := make(map[string]NamespaceID, len(pc.namespaceMap))
	for name, id := range pc.namespaceMap {
		names[name] = id
	}
	pc.namespaceMapMu.RUnlock()

	byID := make(map[NamespaceID]string, len(names))
	byLot := make(map[string][]lotBucket)
	if pc.lotIndex == nil {
		for name, id := range names {
			byID[id] = name
			byLot[name] = append(byLot[name], lotBucket{id: id})
		}
		return byID, byLot
	}
	owners := pc.lotIndex.bucketOwnersAt(time.Now().UnixMilli())
	for name, id := range names {
		key := pc.lotIndex.bucketKeyOf(name)
		owner, ok := owners[key]
		if !ok {
			continue
		}
		byID[id] = owner
		// A bucket that is not the owner's own -- a generation's from before
		// lineages, or a lineage the owner inherited -- holds older objects.
		byLot[owner] = append(byLot[owner], lotBucket{id: id, legacy: key != name || key != pc.lotIndex.bucketKeyOf(owner)})
	}
	for lot, buckets := range byLot {
		sort.Slice(buckets, func(i, j int) bool {
			if buckets[i].legacy != buckets[j].legacy {
				return buckets[i].legacy
			}
			return buckets[i].id < buckets[j].id
		})
		byLot[lot] = buckets
	}
	return byID, byLot
}
