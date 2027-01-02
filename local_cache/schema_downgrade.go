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

// Going back to an older schema version.
//
// An older binary refuses a database stamped with a newer schema version (see
// CurrentSchemaVersion).  DowngradeSchema is how an operator who has to go back
// to that binary makes the database one it can open: run from the newer
// binary, with the server stopped, it rewrites what the older one would
// misread and then stamps the older version.  Nothing does this on its own.
//
// Version 3 differs from version 2 in three things, all of them left by
// promotions from a cold tiering target (see tier_promote.go), so only in a
// cache:
//
//   - CacheMetadata.ColdCopy, the copy a promoted object kept on its target.
//     A version-2 binary does not know the field, so it would lose it the
//     first time it rewrote the record, and the target's usage counter would
//     stay charged for it.  The downgrade clears the field and refunds the
//     charge, and the object stays cached.  The copy itself is left on the
//     target, where nothing refers to it any more: the target's sweep, in
//     either version, deletes objects the cache has no record of there.
//   - An object that is Completed but still missing blocks, which its cold
//     copy was to supply.  A version-2 binary would fail every read of it at
//     the first missing block.  The downgrade points the object back at its
//     cold copy, which is whole, as eviction would: it is then resident on
//     the target in the form version 2 has, and its local file is deleted.
//     Only an object whose copy is on a target the database has no record
//     of is removed, to be fetched again when it is next requested.
//   - PrefixTierPromote records, which a version-2 binary ignores, and so
//     would never remove.
//
// Everything else has the same form in both, including an object that lives
// on the target, and an upload intent.
//
// The work is done a batch at a time, with every usage counter changed in the
// same transaction as the records it counts, and the version stamped last.  An
// interrupted run therefore leaves a database that version 3 reads correctly
// and that a second run finishes.

import (
	"context"
	"os"
	"path/filepath"

	"github.com/dgraph-io/badger/v4"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/vmihailenco/msgpack/v5"
)

const (
	// downgradeSchemaVersion is the one version DowngradeSchema goes back to.
	downgradeSchemaVersion SchemaVersion = 2
	// downgradeBatch is how many records a downgrade rewrites at a time.
	downgradeBatch = 200
)

// SchemaDowngrade reports what DowngradeSchema did.
type SchemaDowngrade struct {
	// Found is the schema version the database had, and Versioned whether it
	// carried one at all.
	Found     SchemaVersion
	Versioned bool
	// Changed is whether the database was downgraded.  It is false when the
	// database was already at the version asked for, or an older one, and
	// then nothing was written to it.
	Changed bool

	// CopiesForgotten counts the objects that stay cached on local storage
	// and lost the copy they kept on a cold tiering target, and
	// ForgottenBytes the size of those copies, which stay on their targets
	// until the older version deletes them.
	CopiesForgotten int
	ForgottenBytes  int64
	// ObjectsMovedBack counts the objects that were only partly copied back
	// from a cold tiering target, and are on that target again.
	ObjectsMovedBack int
	// ObjectsRemoved counts the objects that were only partly copied back
	// from a cold tiering target the database has no record of, and so
	// were removed.
	ObjectsRemoved int
	// FilesLeft lists the local files of objects moved back or removed that
	// could not be deleted.  The cache's consistency scan removes them later.
	FilesLeft []string
}

// DowngradeSchema takes the database under baseDir, which belongs to a store
// of the given mode, back to schema version to.  The server must be stopped.
//
// A database that is already at that version, or an older one, or that carries
// no version, is left as it is.  One from a newer binary than this is refused,
// as is any version to go back to other than 2.
//
// A pstore has no cold tiering, so there only the version changes.
//
// Like NewCacheDB, this requires issuer keys to be initialized.  Unlike it, it
// never creates a database or a master key.
func DowngradeSchema(ctx context.Context, baseDir string, mode StoreMode, to SchemaVersion) (*SchemaDowngrade, error) {
	d := schemaDowngrader{batch: downgradeBatch}
	return d.run(ctx, baseDir, mode, to)
}

// schemaDowngrader is one run of DowngradeSchema.
type schemaDowngrader struct {
	cdb    *CacheDB
	batch  int
	report SchemaDowngrade
	// dirs is the directory holding the objects of each local storage ID,
	// and targets the storage IDs of the tiering targets.
	dirs    map[StorageID]string
	targets map[StorageID]bool

	// afterBatch, set only by tests, runs after each batch of records.
	afterBatch func()
}

func (d *schemaDowngrader) run(ctx context.Context, baseDir string, mode StoreMode, to SchemaVersion) (report *SchemaDowngrade, err error) {
	if to != downgradeSchemaVersion {
		return nil, errors.Errorf("cannot go back to schema version %d: this build of Pelican can only "+
			"downgrade a database to schema version %d", to, downgradeSchemaVersion)
	}
	if d.cdb, err = openForDowngrade(baseDir); err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := d.cdb.Close(); closeErr != nil && err == nil {
			report, err = nil, errors.Wrap(closeErr, "failed to close the database")
		}
	}()

	if err := d.cdb.db.View(func(txn *badger.Txn) (err error) {
		if d.report.Found, d.report.Versioned, err = readSchemaVersion(txn); err != nil {
			return err
		}
		if d.report.Found > CurrentSchemaVersion {
			return d.cdb.errSchemaTooNew(d.report.Found)
		}
		return checkStoreModeInTxn(txn, baseDir, mode)
	}); err != nil {
		return nil, err
	}
	if !d.report.Versioned || d.report.Found <= to {
		return &d.report, nil
	}

	if mode == StoreModeCache {
		if err := d.removeColdTiering(ctx); err != nil {
			return nil, errors.Wrapf(err, "the downgrade of the database at %s did not finish; it is still at "+
				"schema version %d, and can be downgraded again or used by this version of Pelican", baseDir, d.report.Found)
		}
	}
	// The version says that everything before it is done, so all of that has
	// to be on disk first.
	if err := d.cdb.db.Sync(); err != nil {
		return nil, errors.Wrap(err, "failed to write the database to disk")
	}
	if err := d.cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set([]byte(KeySchemaVersion), formatSchemaVersion(to))
	}); err != nil {
		return nil, errors.Wrap(err, "failed to record the schema version")
	}
	if err := d.cdb.db.Sync(); err != nil {
		return nil, errors.Wrap(err, "failed to write the database to disk")
	}
	d.report.Changed = true
	return &d.report, nil
}

// openForDowngrade opens the database under baseDir for writing, without
// settling its schema version as NewCacheDB does, which would stamp the
// current one.
func openForDowngrade(baseDir string) (*CacheDB, error) {
	dbPath := filepath.Join(baseDir, dbSubDir)
	// Opening it would create an empty database where there is none.
	if info, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil, errors.Errorf("there is no database at %s", dbPath)
	} else if err != nil {
		return nil, errors.Wrapf(err, "failed to inspect the database at %s", dbPath)
	} else if !info.IsDir() {
		return nil, errors.Errorf("%s is not a directory, so it does not hold a database", dbPath)
	}

	encMgr, err := loadEncryptionManager(baseDir)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to load the key of the database at %s", dbPath)
	}
	dbKey, err := encMgr.DeriveDBKey()
	if err != nil {
		return nil, errors.Wrap(err, "failed to derive database encryption key")
	}
	db, err := badger.Open(cacheDBOptions(dbPath, dbKey))
	if err != nil {
		if isDirectoryLocked(err) {
			return nil, errors.Wrapf(err, "the database at %s is in use, which almost always means that the "+
				"server is still running; stop it and run this again", dbPath)
		}
		return nil, errors.Wrapf(err, "failed to open the database at %s", dbPath)
	}
	return &CacheDB{
		db:            db,
		encMgr:        encMgr,
		baseDir:       baseDir,
		usageMergeOps: make(map[StorageUsageKey]*badger.MergeOperator),
	}, nil
}

// checkStoreModeInTxn checks that the database belongs to a store of the given
// mode, without claiming one that carries no marker (see EnsureStoreMode): that
// is a cache older than the marker.
func checkStoreModeInTxn(txn *badger.Txn, baseDir string, mode StoreMode) error {
	found := StoreModeCache
	item, err := txn.Get([]byte(KeyStoreMode))
	if err == nil {
		err = item.Value(func(val []byte) error {
			found = StoreMode(val)
			return nil
		})
	} else if errors.Is(err, badger.ErrKeyNotFound) {
		err = nil
	}
	if err != nil {
		return errors.Wrap(err, "failed to read store mode marker")
	}
	if found != mode {
		return errors.Errorf("the database at %s belongs to a %q store, not a %q store", baseDir, string(found), string(mode))
	}
	return nil
}

// removeColdTiering rewrites every record that promotions from cold tiering
// targets left in a form version 2 does not have; see the comment at the top
// of this file.
func (d *schemaDowngrader) removeColdTiering(ctx context.Context) error {
	salt, err := d.cdb.loadSalt()
	if err != nil {
		return errors.Wrap(err, "failed to load the hash salt")
	}
	d.cdb.setSalt(salt)
	if err := d.loadStorage(); err != nil {
		return err
	}
	if err := d.flattenUsage(); err != nil {
		return err
	}

	var after InstanceHash
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		hashes, err := d.nextColdCopies(after)
		if err != nil {
			return errors.Wrap(err, "failed to look for copies kept on cold tiering targets")
		}
		if len(hashes) == 0 {
			break
		}
		after = hashes[len(hashes)-1]
		unlinked, err := d.forgetColdCopies(hashes)
		if err != nil {
			return err
		}
		if err := d.removeFiles(unlinked); err != nil {
			return err
		}
		if d.afterBatch != nil {
			d.afterBatch()
		}
	}

	intents, err := d.cdb.ListTierPromoteIntents()
	if err != nil {
		return errors.Wrap(err, "failed to list unfinished promotions")
	}
	batch := d.cdb.NewBatch()
	defer batch.Cancel()
	for _, hash := range intents {
		if err := batch.Delete(TierPromoteKey(hash)); err != nil {
			return errors.Wrap(err, "failed to remove the record of an unfinished promotion")
		}
	}
	return errors.Wrap(batch.Flush(), "failed to remove the records of unfinished promotions")
}

// loadStorage reads which storage IDs are local directories, and where, and
// which are tiering targets.
func (d *schemaDowngrader) loadStorage() error {
	mappings, err := d.cdb.LoadDiskMappings()
	if err != nil {
		return err
	}
	d.dirs = make(map[StorageID]string, len(mappings))
	d.targets = make(map[StorageID]bool)
	for _, dm := range mappings {
		if dm.Backend == BackendPosix {
			d.dirs[dm.ID] = filepath.Join(dm.Directory, objectsSubDir)
		} else {
			d.targets[dm.ID] = true
		}
	}
	return nil
}

// flattenUsage replaces each usage counter, which a crash can leave as a series
// of deltas, by its value, so that the counters can be changed in the same
// transaction as the records they count.
func (d *schemaDowngrader) flattenUsage() error {
	var keys []StorageUsageKey
	if err := d.cdb.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = []byte(PrefixUsage)
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			if sid, nsID, err := ParseUsageKey(it.Item().Key()); err == nil {
				keys = append(keys, StorageUsageKey{StorageID: sid, NamespaceID: nsID})
			}
		}
		return nil
	}); err != nil {
		return errors.Wrap(err, "failed to list the usage counters")
	}
	for _, key := range keys {
		// GetUsage adds the deltas up only for a counter in use.
		d.cdb.getUsageMergeOp(key.StorageID, key.NamespaceID)
		usage, err := d.cdb.GetUsage(key.StorageID, key.NamespaceID)
		if err != nil {
			return err
		}
		if err := d.cdb.SetUsage(key.StorageID, key.NamespaceID, usage); err != nil {
			return errors.Wrap(err, "failed to write a usage counter")
		}
	}
	return nil
}

// nextColdCopies returns the next batch, after the given hash, of objects
// whose records name a copy kept on a cold tiering target.
func (d *schemaDowngrader) nextColdCopies(after InstanceHash) ([]InstanceHash, error) {
	enough := errors.New("enough records found")
	var hashes []InstanceHash
	err := d.cdb.ScanMetadataFrom(after, func(hash InstanceHash, meta *CacheMetadata) error {
		if meta.ColdCopy != nil {
			hashes = append(hashes, hash)
		}
		if len(hashes) == d.batch {
			return enough
		}
		return nil
	})
	if err != nil && !errors.Is(err, enough) {
		return nil, err
	}
	return hashes, nil
}

// forgetColdCopies rewrites the records of the given objects without the copy
// each keeps on a cold tiering target, points those that are missing blocks
// back at that copy, as eviction would, and adjusts the usage counters to
// match, all in one transaction.  An object missing blocks whose copy is on a
// target the database has no record of is removed instead.  It returns the
// local metadata of the objects moved back or removed, whose local files are
// still there.
func (d *schemaDowngrader) forgetColdCopies(hashes []InstanceHash) (unlinked map[InstanceHash]*CacheMetadata, err error) {
	var report SchemaDowngrade
	var counts objectCountDeltas
	err = d.cdb.db.Update(func(txn *badger.Txn) error {
		unlinked = make(map[InstanceHash]*CacheMetadata)
		report = SchemaDowngrade{}
		counts = objectCountDeltas{}
		released := make(map[StorageUsageKey]int64)
		release := func(bytes map[StorageUsageKey]int64) {
			for key, n := range bytes {
				released[key] += n
			}
		}
		// What the object is charged on its local storage, in its own bucket.
		resident := func(meta *CacheMetadata) map[StorageUsageKey]int64 {
			bytes := make(map[StorageUsageKey]int64)
			for sid, n := range meta.ResidentBytes() {
				bytes[StorageUsageKey{StorageID: sid, NamespaceID: meta.NamespaceID}] += n
			}
			return bytes
		}
		for _, hash := range hashes {
			meta, err := readMetadataInTxn(txn, hash)
			if err != nil {
				return err
			}
			if meta == nil || meta.ColdCopy == nil {
				continue
			}
			partial, err := partlyPresentInTxn(txn, hash, meta.ContentLength)
			if err != nil {
				log.Warnf("Treating object %s as partly present: its record of what it holds cannot be read: %v", hash, err)
				partial = true
			}
			if partial && d.targets[meta.ColdCopy.StorageID] {
				// Its cold copy is whole, and stays charged to the target,
				// where the object now lives again.
				demoted, err := demoteToColdCopyInTxn(txn, hash, meta)
				if err != nil {
					return errors.Wrapf(err, "failed to move object %s back to its cold tiering target", hash)
				}
				counts.move(meta, demoted)
				release(resident(meta))
				unlinked[hash] = meta
				report.ObjectsMovedBack++
				continue
			}
			if partial {
				log.Warnf("Removing object %s, whose copy is on storage %d, which this cache has no record of", hash, meta.ColdCopy.StorageID)
				if _, err := deleteObjectWithMetaInTxn(txn, d.cdb.Salt(), hash, meta); err != nil {
					return errors.Wrapf(err, "failed to remove object %s", hash)
				}
				counts.move(meta, nil)
				release(meta.UsageByBucket())
				unlinked[hash] = meta
				report.ObjectsRemoved++
				continue
			}
			release(map[StorageUsageKey]int64{
				{StorageID: meta.ColdCopy.StorageID, NamespaceID: meta.coldCopyBucket()}: CalculateFileSize(meta.ContentLength),
			})
			updated := *meta
			updated.ColdCopy = nil
			data, err := msgpack.Marshal(&updated)
			if err != nil {
				return errors.Wrap(err, "failed to marshal metadata")
			}
			if err := txn.Set(MetaKey(hash), data); err != nil {
				return err
			}
			report.CopiesForgotten++
			report.ForgottenBytes += meta.ContentLength
		}
		for key, n := range released {
			if err := lowerUsageInTxn(txn, key, n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to rewrite object records")
	}
	// Object counts are kept apart from the records, as everywhere else (see
	// applyObjectCountDeltas); one missed here is corrected by the next
	// metadata scan of a binary that keeps them.
	d.cdb.applyObjectCountDeltas(counts)
	d.report.CopiesForgotten += report.CopiesForgotten
	d.report.ForgottenBytes += report.ForgottenBytes
	d.report.ObjectsMovedBack += report.ObjectsMovedBack
	d.report.ObjectsRemoved += report.ObjectsRemoved
	return unlinked, nil
}

// lowerUsageInTxn takes n bytes off a usage counter that flattenUsage has
// flattened.
func lowerUsageInTxn(txn *badger.Txn, key StorageUsageKey, n int64) error {
	dbKey := UsageKey(key.StorageID, key.NamespaceID)
	item, err := txn.Get(dbKey)
	if errors.Is(err, badger.ErrKeyNotFound) {
		return nil
	} else if err != nil {
		return errors.Wrap(err, "failed to read a usage counter")
	}
	var usage int64
	if err := item.Value(func(val []byte) error {
		if len(val) < 8 {
			return errors.New("invalid usage value")
		}
		usage = decodeUsage(val)
		return nil
	}); err != nil {
		return errors.Wrap(err, "failed to read a usage counter")
	}
	// WithDiscard makes it the whole value, not a delta; see SetUsage.
	return txn.SetEntry(badger.NewEntry(dbKey, encodeUsage(max(usage-n, 0))).WithDiscard())
}

// removeFiles deletes the local files of objects whose records no longer name
// them.  A file that cannot be deleted, or that is left because the downgrade
// is interrupted, is one the cache has no record of, which its consistency
// scan removes.
func (d *schemaDowngrader) removeFiles(unlinked map[InstanceHash]*CacheMetadata) error {
	if len(unlinked) == 0 {
		return nil
	}
	// A record must not come back after a crash when its file is gone.
	if err := d.cdb.db.Sync(); err != nil {
		return errors.Wrap(err, "failed to write the database to disk")
	}
	// Reach the files through a root per directory, as the cache does (see
	// storage_root.go).  A directory that cannot be opened -- an unmounted
	// disk -- leaves its files for the consistency scan.
	roots, err := openStorageRoots(d.dirs, false)
	if err != nil {
		return err
	}
	defer closeStorageRoots(roots)
	for hash, meta := range unlinked {
		r, ok := roots[meta.StorageID]
		if !ok {
			log.Warnf("Object %s was on storage %d, which this cache has no directory for", hash, meta.StorageID)
			continue
		}
		// A promoted object is always a single file.
		rel := chunkRelPath(hash, 0)
		path := filepath.Join(d.dirs[meta.StorageID], rel)
		err := r.err
		if r.root != nil {
			err = removeInRoot(r.root, rel)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warnf("Failed to delete %s: %v", path, err)
			d.report.FilesLeft = append(d.report.FilesLeft, path)
		}
	}
	return nil
}
