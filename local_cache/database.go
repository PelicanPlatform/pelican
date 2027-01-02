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

// Multi-Storage Architecture — Status
//
// The following items are already implemented in the current codebase:
//   - Usage keys are composite: PrefixUsage + storageID + namespaceID (see UsageKey)
//   - Inline data is tracked as a separate storage resource (StorageIDInline = 0)
//   - CacheMetadata includes StorageID to distinguish storage backends
//   - Block-state and usage updates are atomic (MergeBlockStateWithUsage)
//
// Future work for true multi-storage (multiple disk directories):
//   - Allow multiple storage directories with independent size limits
//   - Support device balancing (e.g., fast SSD vs large HDD)
//   - Make ConsistencyChecker and EvictionManager operate per-directory
//   - Add configurable InlineStorageMaxBytes limit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RoaringBitmap/roaring"
	"github.com/dgraph-io/badger/v4"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/vmihailenco/msgpack/v5"
	"golang.org/x/sync/errgroup"
)

const (
	dbSubDir = "db"
)

// CacheDB wraps BadgerDB with cache-specific operations
type CacheDB struct {
	db      *badger.DB
	encMgr  *EncryptionManager
	baseDir string
	// salt is the random salt for hashing object/instance names.  Reads are
	// on the hot path (every ObjectHash and InstanceHash call, from arbitrary
	// goroutines) while writes happen twice at most -- at open, and again if
	// a catalog restore replaces the database underneath us -- so it is held
	// as an atomic pointer rather than under a lock.  A write publishes a
	// whole new slice; the slice a reader already loaded is never mutated,
	// which is what lets Salt hand it out directly.
	salt      atomic.Pointer[[]byte]
	closeOnce sync.Once
	// latestETagObserver, when set, hears about every change of an
	// object's latest ETag; see ObserveLatestETag.
	latestETagObserver func(objectHash ObjectHash, oldETag, newETag string)

	// usageMu protects usageMergeOps and countMergeOps for lazy creation of
	// merge operators, and usageClosed, which Close sets so that none is
	// created once it has stopped them: each runs a goroutine that would
	// read the closed database.
	usageMu       sync.RWMutex
	usageMergeOps map[StorageUsageKey]*badger.MergeOperator
	// countMergeOps are the merge operators of the per-bucket object counts
	// (PrefixObjectCount), kept the same way as the byte counters.
	countMergeOps map[StorageUsageKey]*badger.MergeOperator
	usageClosed   bool

	// objectCounts is whether this store keeps the per-bucket object counts
	// (PrefixObjectCount).  Only lot tracking reads them, so a store opened
	// without WithObjectCounts -- a cache without lots, a pstore, a sourced
	// cache -- spends nothing on them.  Fixed at construction.
	objectCounts bool
	// objectCountsSettled is set once a complete metadata scan of this
	// process has written every count.  Until then the stored counts may be
	// missing or stale: a previous run, or an older binary, may have changed
	// records without keeping them.  See ObjectCountsSettled.
	objectCountsSettled atomic.Bool

	// skipBudget overrides evictionSkipBudget when non-zero.  Set only by
	// tests, so that budget exhaustion can be exercised without building a
	// thousand protected objects.
	skipBudget int

	// readOnly marks a handle opened for offline introspection.  The
	// underlying BadgerDB is writable -- see OpenCacheDBReadOnly for why --
	// so this flag is what actually keeps an inspection tool from modifying
	// the database: every mutating entry point checks it first.
	readOnly bool

	// redirectHold is how long after a pre-signed URL was handed out an
	// object is protected from eviction (0 = no protection).  Set during
	// single-threaded init via setRedirectHold; read-only afterwards.
	redirectHold time.Duration
}

// ErrReadOnly is returned by every mutating CacheDB method when the handle was
// opened for introspection.  Callers can test for it with errors.Is.
var ErrReadOnly = errors.New("the cache database is open read-only")

// checkWritable reports an error when this handle may not write.
func (cdb *CacheDB) checkWritable() error {
	if cdb.readOnly {
		return errors.Wrapf(ErrReadOnly, "refusing to modify the cache database at %s", cdb.baseDir)
	}
	return nil
}

// ReadOnly reports whether this handle refuses mutations.
func (cdb *CacheDB) ReadOnly() bool { return cdb.readOnly }

// setRedirectHold configures the eviction protection window for objects with
// a recently issued pre-signed URL.  Must be called during single-threaded
// initialization.  It only sets an in-memory field (it is not a database
// write), so it is unexported and needs no read-only guard.
func (cdb *CacheDB) setRedirectHold(d time.Duration) {
	cdb.redirectHold = d
}

// cacheDBOptions builds the BadgerDB options shared by every way of opening a
// cache database.  Both the writable open and the introspection open must use
// identical settings: they differ in what Pelican allows, not in how the
// on-disk database is interpreted.
func cacheDBOptions(dbPath string, dbKey []byte) badger.Options {
	opts := badger.DefaultOptions(dbPath)

	// Performance: Disable synchronous writes for cache data
	// Risk: Power loss may lose last few seconds of 'access history' or 'download state'
	// Mitigation: Cache is self-healing; missing blocks will simply be re-downloaded
	opts.SyncWrites = false

	// Storage: Force small values into LSM tree
	// Bitmaps and usage counters need fast merge speeds
	opts.ValueThreshold = 4096

	// Reduce logging noise
	opts.Logger = newBadgerLogger()

	// Encrypt BadgerDB at rest so that metadata (ETags, URLs, timestamps)
	// stored in LSM tree and WAL files is not readable without the key.
	// We derive a separate key from the master key using HKDF for proper
	// key separation (the master key itself encrypts data blocks).
	opts.EncryptionKey = dbKey
	opts.EncryptionKeyRotationDuration = 0 // Disable rotation; we manage keys ourselves
	// BadgerDB requires IndexCacheSize > 0 when encryption is enabled
	opts.IndexCacheSize = 64 << 20 // 64 MB

	return opts
}

// CacheDBOption configures a CacheDB at construction.
type CacheDBOption func(*CacheDB)

// WithObjectCounts makes the store keep a count of the object records in each
// (storage, bucket) pair (PrefixObjectCount), which lot tracking reads.  It
// costs a write per record created, removed or moved, so stores that do not
// track lots leave it off.
func WithObjectCounts() CacheDBOption {
	return func(cdb *CacheDB) { cdb.objectCounts = true }
}

// NewCacheDB creates and initializes a new cache database.
//
// Requires issuer keys to be initialized via config.GetIssuerPublicJWKS() or
// InitIssuerKeyForTests() before calling this function.
func NewCacheDB(ctx context.Context, baseDir string, opts ...CacheDBOption) (*CacheDB, error) {
	dbPath := filepath.Join(baseDir, dbSubDir)

	// Ensure directory exists
	if err := os.MkdirAll(dbPath, 0750); err != nil {
		return nil, errors.Wrap(err, "failed to create database directory")
	}

	// Initialize encryption manager first
	encMgr, err := NewEncryptionManager(baseDir)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize encryption manager")
	}

	// Derive the database encryption key
	dbKey, err := encMgr.DeriveDBKey()
	if err != nil {
		return nil, errors.Wrap(err, "failed to derive database encryption key")
	}

	// Open the database
	db, err := badger.Open(cacheDBOptions(dbPath, dbKey))
	if err != nil {
		return nil, errors.Wrap(err, "failed to open BadgerDB")
	}

	cdb := &CacheDB{
		db:            db,
		encMgr:        encMgr,
		baseDir:       baseDir,
		usageMergeOps: make(map[StorageUsageKey]*badger.MergeOperator),
	}
	for _, opt := range opts {
		opt(cdb)
	}

	// Settle the schema version before writing anything else: a database
	// written by a newer binary must be refused untouched, not amended with a
	// salt or a store-mode marker on the way to failing.
	if err := cdb.ensureSchemaVersion(); err != nil {
		db.Close()
		return nil, err
	}

	// Load or generate the hash salt.  The salt is persisted in the DB
	// so that object/instance hashes are stable across restarts.
	salt, err := cdb.loadOrCreateSalt()
	if err != nil {
		db.Close()
		return nil, errors.Wrap(err, "failed to initialize hash salt")
	}
	cdb.setSalt(salt)

	log.Infof("Cache database initialized at %s", dbPath)
	return cdb, nil
}

// Close closes the database.  All usage MergeOperators are stopped first
// (blocking until their background goroutines exit) so that accumulated
// deltas are flushed before the DB is closed.
func (cdb *CacheDB) Close() error {
	var closeErr error
	cdb.closeOnce.Do(func() {
		cdb.usageMu.Lock()
		cdb.usageClosed = true
		for key, op := range cdb.usageMergeOps {
			op.Stop()
			delete(cdb.usageMergeOps, key)
		}
		for key, op := range cdb.countMergeOps {
			op.Stop()
			delete(cdb.countMergeOps, key)
		}
		cdb.usageMu.Unlock()

		closeErr = cdb.db.Close()
	})
	return closeErr
}

// OpenCacheDBReadOnly opens an existing cache database for introspection.
// This is suitable for CLI tools that need to inspect cache contents without
// modifying anything.
//
// Like NewCacheDB, this requires issuer keys to be available for decrypting
// the database encryption key.
//
// "Read-only" is enforced by Pelican, not by BadgerDB.  BadgerDB's own
// ReadOnly mode cannot be used here:
//
//   - On Linux and macOS it aborts the process.  Opening an *encrypted*
//     database that has flushed at least one SST file read-only drives
//     Table.fetchIndex into y.Check(err) -> log.Fatalf, which prints
//     "err: invalid argument" and exits without returning an error or running
//     a single defer.  Every database NewCacheDB creates is encrypted and
//     every cache that has served an object has an SST, so this fired on
//     every real cache.
//   - On Windows it is refused outright ("Read-only mode is not supported on
//     Windows").
//
// So the database is opened the ordinary way and mutation is refused in Go
// instead, via the readOnly flag that checkWritable guards every writing entry
// point with.  This is the same trade pstore.OpenMaintenance makes.
//
// What that costs is BadgerDB's exclusive directory lock, which an ordinary
// open takes: introspection now fails while a cache is running rather than
// opening alongside it.  That is acceptable -- offline introspection is only
// reached when the cache is not running, since the CLI routes to the live
// service otherwise -- and it is arguably better, because holding the lock
// stops a cache from starting up underneath an introspection in progress.
// A lock failure is translated into an explanation of exactly that, since
// "another process is using this Badger database" is not something an operator
// should have to decode.
//
// What it does not cost is the guarantee the read-only path exists for: this
// open still never stamps a schema version (VerifySchemaVersion only checks)
// and never claims a store mode (EnsureStoreMode is not called), so
// inspecting a database leaves its header exactly as it was found.
func OpenCacheDBReadOnly(baseDir string) (*CacheDB, error) {
	dbPath := filepath.Join(baseDir, dbSubDir)

	// An introspection open must not bring a database into existence.
	// badger.Open would happily create the directory and an empty database in
	// it, leaving the operator to wonder why their cache looks empty; a
	// mistyped path should say so instead.
	if info, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil, errors.Errorf("no cache database at %s; check that this is a cache "+
				"storage location (Cache.StorageLocation)", dbPath)
		}
		return nil, errors.Wrapf(err, "failed to inspect the cache database at %s", dbPath)
	} else if !info.IsDir() {
		return nil, errors.Errorf("%s is not a directory, so it does not hold a cache database", dbPath)
	}

	// Initialize encryption manager to get the database key
	encMgr, err := NewEncryptionManager(baseDir)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize encryption manager")
	}

	// Derive the database encryption key
	dbKey, err := encMgr.DeriveDBKey()
	if err != nil {
		return nil, errors.Wrap(err, "failed to derive database encryption key")
	}

	db, err := badger.Open(cacheDBOptions(dbPath, dbKey))
	if err != nil {
		if locked := explainDirectoryLock(baseDir, err); locked != nil {
			return nil, locked
		}
		return nil, errors.Wrap(err, "failed to open BadgerDB for introspection")
	}

	cdb := &CacheDB{
		db:            db,
		encMgr:        encMgr,
		baseDir:       baseDir,
		readOnly:      true,
		usageMergeOps: make(map[StorageUsageKey]*badger.MergeOperator),
	}

	// Refuse a database whose layout this binary does not understand before
	// reading a single record out of it.  Unlike NewCacheDB this only
	// verifies: an introspection tool must leave no fingerprints on a database
	// it is merely looking at, so it neither stamps a version nor claims a
	// store mode.  That is the same reasoning that keeps EnsureStoreMode out
	// of this path.
	if err := cdb.VerifySchemaVersion(); err != nil {
		db.Close()
		return nil, err
	}

	// Load the hash salt.  Unlike loadOrCreateSalt this refuses to generate
	// one: without the original salt no stored hash can be recomputed, so a
	// fresh salt would make every object in the database unfindable while
	// looking like success -- and writing it would be a modification besides.
	salt, err := cdb.loadSalt()
	if err != nil {
		db.Close()
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, errors.Errorf("the database at %s carries no hash salt, so it holds no "+
				"cache contents to inspect", dbPath)
		}
		return nil, errors.Wrap(err, "failed to load hash salt")
	}
	cdb.setSalt(salt)

	log.Debugf("Cache database opened for introspection at %s", dbPath)
	return cdb, nil
}

// explainDirectoryLock recognizes BadgerDB's directory-lock failure and
// restates it in terms an operator can act on.  It returns nil when err is
// some other failure.
//
// BadgerDB reports this as "Cannot acquire directory lock on %q.  Another
// process is using this Badger database." (dir_unix.go) or "Cannot create lock
// file %q.  Another process is using this Badger database" (dir_windows.go),
// wrapping the underlying EWOULDBLOCK or sharing violation.  Neither says the
// one thing the operator needs to know: the cache server is running, and the
// same information is available from it.
func explainDirectoryLock(baseDir string, err error) error {
	if !isDirectoryLocked(err) {
		return nil
	}
	return errors.Wrapf(err,
		"the cache database at %s is locked by another process, which almost always means "+
			"the cache server is running; offline introspection requires the cache to be "+
			"stopped, so either stop it or let the command query the running cache instead "+
			"-- drop --offline if you passed it, and otherwise the running cache could not "+
			"be found automatically, which usually means its address file is unreadable",
		baseDir)
}

// isDirectoryLocked recognizes BadgerDB's directory-lock failure by its text,
// which is all there is to recognize it by; see explainDirectoryLock.
func isDirectoryLocked(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Another process is using this Badger database")
}

// StartGC starts the background garbage collection goroutine.
//
// Value-log GC rewrites the value log, so a read-only handle starts nothing.
func (cdb *CacheDB) StartGC(ctx context.Context, egrp *errgroup.Group) {
	if cdb.readOnly {
		return
	}
	egrp.Go(func() error {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				err := cdb.db.RunValueLogGC(0.5)
				if err != nil && !errors.Is(err, badger.ErrNoRewrite) {
					log.Warnf("BadgerDB GC error: %v", err)
				}
			}
		}
	})
}

// GetEncryptionManager returns the encryption manager
func (cdb *CacheDB) GetEncryptionManager() *EncryptionManager {
	return cdb.encMgr
}

// loadOrCreateSalt reads the hash salt from the DB, or generates a new
// random salt and persists it if none exists yet.
func (cdb *CacheDB) loadOrCreateSalt() ([]byte, error) {
	salt, err := cdb.loadSalt()
	if err == nil {
		return salt, nil
	}
	if !errors.Is(err, badger.ErrKeyNotFound) {
		return nil, err
	}

	// No salt yet — generate one.
	salt = make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, errors.Wrap(err, "failed to generate random salt")
	}
	if err := cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set([]byte(KeySalt), salt)
	}); err != nil {
		return nil, errors.Wrap(err, "failed to persist hash salt")
	}
	return salt, nil
}

// loadSalt reads the hash salt from the DB; it fails with
// badger.ErrKeyNotFound if there is none.
func (cdb *CacheDB) loadSalt() ([]byte, error) {
	var salt []byte
	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(KeySalt))
		if err != nil {
			return err
		}
		return item.Value(func(val []byte) error {
			salt = append([]byte(nil), val...)
			return nil
		})
	})
	return salt, err
}

// Salt returns the per-database random salt used for hashing.
//
// The returned slice is shared with every other caller and with the database
// itself; callers must treat it as read-only.  Nothing in the tree writes
// through it -- both consumers hand it straight to hmac.New, which copies --
// and a caller that did would corrupt every hash computed concurrently.
func (cdb *CacheDB) Salt() []byte {
	if p := cdb.salt.Load(); p != nil {
		return *p
	}
	return nil
}

// setSalt publishes a new salt.
func (cdb *CacheDB) setSalt(salt []byte) {
	cdb.salt.Store(&salt)
}

// ReloadSalt re-reads the hash salt from the database.
//
// The salt is cached at open because it is on the hot path, which is fine
// until something replaces the database's contents underneath it.  Restoring
// a backup does exactly that: the restored salt is the one every instance
// hash in that catalog was derived from, so a consumer still holding the salt
// generated at open computes different hashes and finds none of its objects.
func (cdb *CacheDB) ReloadSalt() error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	salt, err := cdb.loadOrCreateSalt()
	if err != nil {
		return errors.Wrap(err, "failed to reload the hash salt")
	}
	cdb.setSalt(salt)
	return nil
}

// DB exposes the underlying BadgerDB handle.
//
// This exists for sibling subsystems that store their own records in this
// key space and need transactional semantics the typed helpers above do not
// provide — read-your-writes transactions spanning several keys, and prefix
// iteration with seeks.  The pstore origin backend
// (see docs/pstore-design.md) is the only such consumer today.
//
// Callers must confine themselves to prefixes they own, and must call
// EnsureStoreMode first so that a cache and a pstore can never operate on the
// same database.
//
// This is the one way past the read-only guard: the handle it returns is a
// writable BadgerDB even when ReadOnly reports true (see OpenCacheDBReadOnly
// for why the underlying database is not opened read-only).  A consumer that
// honors read-only opens must consult ReadOnly before writing through it --
// pstore does, in Store.checkWritable.
func (cdb *CacheDB) DB() *badger.DB { return cdb.db }

// EnsureStoreMode records which subsystem owns this database, or verifies that
// a previously recorded owner matches.
//
// Caches and pstore origins share one key space (see the prefix constants in
// schema.go), so opening one as the other would silently corrupt it.  Every
// consumer must call this immediately after opening.
//
// A database with no marker is adopted when it is empty.  A non-empty database
// with no marker is necessarily a legacy cache — pstore always writes the
// marker — so adopting it is allowed only for StoreModeCache.
//
// The other half of the database header, the schema version, is settled by
// NewCacheDB before this runs: a layout this binary cannot read is refused
// before anyone asks who owns it, because the ownership marker is itself just
// another record written under that layout.
func (cdb *CacheDB) EnsureStoreMode(mode StoreMode) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(KeyStoreMode))
		if err == nil {
			var found StoreMode
			if vErr := item.Value(func(val []byte) error {
				found = StoreMode(val)
				return nil
			}); vErr != nil {
				return errors.Wrap(vErr, "failed to read store mode marker")
			}
			if found != mode {
				return errors.Errorf(
					"database at %s belongs to a %q store but was opened as a %q store; "+
						"refusing to continue because the two share a key space",
					cdb.baseDir, string(found), string(mode))
			}
			return nil
		}
		if !errors.Is(err, badger.ErrKeyNotFound) {
			return errors.Wrap(err, "failed to read store mode marker")
		}

		// No marker.  Adopt it only if that cannot mislabel existing data.
		if mode != StoreModeCache {
			empty, cErr := txnIsEmptyApartFromHeader(txn)
			if cErr != nil {
				return cErr
			}
			if !empty {
				return errors.Errorf(
					"database at %s holds data but no store mode marker, so it is a "+
						"pre-existing cache; refusing to open it as a %q store",
					cdb.baseDir, string(mode))
			}
		}
		return txn.Set([]byte(KeyStoreMode), []byte(mode))
	})
}

// ensureSchemaVersion records the schema version of this database, or verifies
// that a previously recorded version is one this binary can work with.
//
// Called from NewCacheDB, so it covers every writable consumer of the block
// store — the cache and the pstore origin backend alike — before either of
// them interprets a record.
//
// Four cases:
//
//   - No version key.  Every database created before versioning existed is in
//     this state, as is a brand new one.  Both are stamped with
//     CurrentSchemaVersion: the layout an unversioned database holds is, by
//     definition, the one the last unversioned binary wrote, which is the
//     layout this binary reads.  Adopting rather than refusing is deliberate;
//     the alternative would break every deployed cache on upgrade.  This
//     mirrors how EnsureStoreMode adopts an unmarked database as a cache.
//   - Version equals CurrentSchemaVersion.  Nothing to do.
//   - Version is older.  Handed to migrateSchema, and re-stamped once that
//     succeeds.  From then on an older binary refuses the database;
//     DowngradeSchema is the way back.  migrateSchema refuses a version no
//     release ever wrote, which only a hand-edited or damaged marker holds.
//   - Version is newer.  Refused: this binary would read the records with the
//     wrong rules, which is precisely the corruption versioning exists to
//     prevent.
func (cdb *CacheDB) ensureSchemaVersion() error {
	return cdb.db.Update(func(txn *badger.Txn) error {
		found, ok, err := readSchemaVersion(txn)
		if err != nil {
			return err
		}
		switch {
		case !ok:
			empty, cErr := txnIsEmptyApartFromHeader(txn)
			if cErr != nil {
				return cErr
			}
			if !empty {
				log.Infof("Block store database at %s predates schema versioning; "+
					"adopting it as schema version %d", cdb.baseDir, CurrentSchemaVersion)
			}
		case found == CurrentSchemaVersion:
			return nil
		case found > CurrentSchemaVersion:
			return cdb.errSchemaTooNew(found)
		default:
			if err := migrateSchema(txn, found); err != nil {
				return errors.Wrapf(err, "failed to migrate the block store database at %s "+
					"from schema version %d to %d", cdb.baseDir, found, CurrentSchemaVersion)
			}
			log.Infof("Migrated the block store database at %s from schema version %d to %d",
				cdb.baseDir, found, CurrentSchemaVersion)
		}
		return txn.Set([]byte(KeySchemaVersion), formatSchemaVersion(CurrentSchemaVersion))
	})
}

// VerifySchemaVersion is the read-only counterpart of ensureSchemaVersion: it
// refuses a database written under a newer schema but never writes, so it can
// run inside a read-only BadgerDB handle (see OpenCacheDBReadOnly).
//
// A database with no version key is accepted as CurrentSchemaVersion for the
// same reason ensureSchemaVersion adopts one, minus the stamp — introspecting
// a cache must not require write access to it.  An older version is likewise
// accepted: the writable open is where migration happens, and refusing to
// *look* at a database that a normal start would quietly upgrade helps nobody.
//
// It is exported for the same reason EnsureStoreMode is: a consumer that
// replaces this database's contents wholesale — restoring a backup catalog
// into it — has a database whose header keys came from wherever the backup did
// and no longer describe what was checked at open, and should re-verify.
func (cdb *CacheDB) VerifySchemaVersion() error {
	return cdb.db.View(func(txn *badger.Txn) error {
		found, ok, err := readSchemaVersion(txn)
		if err != nil {
			return err
		}
		if ok && found > CurrentSchemaVersion {
			return cdb.errSchemaTooNew(found)
		}
		return nil
	})
}

// errSchemaTooNew builds the error returned when the database was written by a
// binary that understands a later layout than this one does.
func (cdb *CacheDB) errSchemaTooNew(found SchemaVersion) error {
	return errors.Errorf(
		"database at %s uses block store schema version %d, but this build of Pelican "+
			"supports up to version %d; refusing to open it because reading a newer "+
			"layout with older rules would corrupt it -- upgrade Pelican to a release "+
			"that supports schema version %d",
		cdb.baseDir, found, CurrentSchemaVersion, found)
}

// readSchemaVersion reads the schema version marker.  ok is false when the
// database carries no marker at all.
func readSchemaVersion(txn *badger.Txn) (version SchemaVersion, ok bool, err error) {
	item, err := txn.Get([]byte(KeySchemaVersion))
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return 0, false, nil
		}
		return 0, false, errors.Wrap(err, "failed to read the schema version marker")
	}
	if err = item.Value(func(val []byte) error {
		parsed, pErr := strconv.ParseUint(string(val), 10, 32)
		if pErr != nil {
			return errors.Errorf("schema version marker holds %q, which is not a version number", string(val))
		}
		version = SchemaVersion(parsed)
		return nil
	}); err != nil {
		return 0, false, errors.Wrap(err, "failed to read the schema version marker")
	}
	return version, true, nil
}

// formatSchemaVersion renders a version for storage, matching the plain-text
// style of the other header keys.
func formatSchemaVersion(v SchemaVersion) []byte {
	return []byte(strconv.FormatUint(uint64(v), 10))
}

// migrateSchema brings a database written under schema version `from` up to
// CurrentSchemaVersion.  Its caller re-stamps the marker once it returns.
//
// It goes one version at a time, so that a database several versions behind is
// carried through every step in between and no step needs to know where the
// database started.  A step with no case is refused, rather than shrugged off:
// whoever bumps CurrentSchemaVersion without teaching this function about the
// step gets a loud, specific failure instead of a binary that reads old records
// under new rules.
//
// The step to version N is expected to rewrite, in place, every record whose
// layout changed between N-1 and N — and to be idempotent, since a crash
// part-way through leaves the old stamp in place and the migration runs again
// on the next open.  DowngradeSchema is the way back, and whoever adds a step
// has to decide what it does about that step too.
//
// A migration too large for one BadgerDB transaction should not be forced into
// this txn: give it a method on CacheDB that batches its own writes, call that
// from ensureSchemaVersion before the stamping transaction, and leave this
// function for the cheap in-place cases.
func migrateSchema(txn *badger.Txn, from SchemaVersion) error {
	// No step has had anything to rewrite so far: stamping the new version is
	// the whole migration.  See CurrentSchemaVersion for why the stamp matters
	// even so.
	for v := from; v < CurrentSchemaVersion; v++ {
		switch v {
		case 1:
			// 1 -> 2 only adds key prefixes (up:, ps:) that a version-1
			// database has none of, and the DiskMapping.Backend field, which
			// decodes as BackendPosix when absent -- what every mapping
			// written under version 1 is.
		case 2:
			// 2 -> 3 only adds a key prefix (tp:), the optional
			// CacheMetadata.ColdCopy field, and a new state for an object
			// that has one; a version-2 database has no such object.
		default:
			return errors.Errorf("no migration is available from schema version %d", v)
		}
	}
	return nil
}

// txnIsEmptyApartFromHeader reports whether the database holds no records
// other than the header keys that describe the database itself (the hash salt,
// which NewCacheDB writes before any consumer runs, the schema version stamped
// alongside it, and the store mode marker).  None of those says anything about
// which subsystem's records the database holds, so a database carrying only
// them is still up for adoption.
func txnIsEmptyApartFromHeader(txn *badger.Txn) (bool, error) {
	opts := badger.DefaultIteratorOptions
	opts.PrefetchValues = false
	it := txn.NewIterator(opts)
	defer it.Close()

	for it.Rewind(); it.Valid(); it.Next() {
		switch string(it.Item().Key()) {
		case KeySalt, KeySchemaVersion, KeyStoreMode:
			continue
		default:
			return false, nil
		}
	}
	return true, nil
}

// ObjectHash computes the salted SHA-256 hash for a pelican URL.
func (cdb *CacheDB) ObjectHash(pelicanURL string) ObjectHash {
	return ComputeObjectHash(cdb.Salt(), pelicanURL)
}

// InstanceHash computes the salted SHA-256 hash for (etag, objectHash).
func (cdb *CacheDB) InstanceHash(etag string, objectHash ObjectHash) InstanceHash {
	return ComputeInstanceHash(cdb.Salt(), etag, objectHash)
}

// --- Metadata Operations ---

// GetMetadata retrieves cache metadata for a file
func (cdb *CacheDB) GetMetadata(instanceHash InstanceHash) (*CacheMetadata, error) {
	var meta CacheMetadata

	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(MetaKey(instanceHash))
		if err != nil {
			return err
		}

		return item.Value(func(val []byte) error {
			return msgpack.Unmarshal(val, &meta)
		})
	})

	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "failed to get metadata")
	}

	return &meta, nil
}

// SetMetadata stores cache metadata for a file, unconditionally replacing
// any previously stored metadata.  Use this only for initial creation of a
// metadata entry (e.g. InitDiskStorage, StoreInline); for subsequent updates
// prefer MergeMetadata which applies field-level merge semantics.
func (cdb *CacheDB) SetMetadata(instanceHash InstanceHash, meta *CacheMetadata) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	data, err := msgpack.Marshal(meta)
	if err != nil {
		return errors.Wrap(err, "failed to marshal metadata")
	}

	// The record being replaced, for the object counts, is read in a
	// transaction of its own so that the write stays blind: reading it in
	// the writing transaction would make a concurrent merge of the same
	// record fail this write with a conflict, which it never has.  A record
	// created or removed in between leaves a count off by one until the
	// next metadata scan.
	if !cdb.objectCounts {
		return cdb.db.Update(func(txn *badger.Txn) error {
			return txn.Set(MetaKey(instanceHash), data)
		})
	}
	prev, err := cdb.GetMetadata(instanceHash)
	if err != nil {
		return err
	}
	if err := cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(MetaKey(instanceHash), data)
	}); err != nil {
		return err
	}
	deltas := objectCountDeltas{}
	deltas.move(prev, meta)
	cdb.applyObjectCountDeltas(deltas)
	return nil
}

// MergeMetadata performs an atomic read-modify-update of the metadata for
// instanceHash.  If no metadata exists yet, incoming is written as-is (initial
// creation).
//
// Field-level merge rules:
//
//   - Max-time (LastModified, LastValidated, LastAccessTime, Expires,
//     Completed): keep the later of existing vs incoming.
//   - Additive (Checksums): union by ChecksumType; if both sides provide the
//     same Type, prefer the OriginVerified entry.
//   - Last-writer-wins (ContentType, ContentLength, VaryHeaders, CCFlags,
//     CCMaxAge): incoming replaces existing when the incoming value is non-zero /
//     non-empty, or, for CCMaxAge, when incoming CCFlags says max-age was set.
//   - Set-once (ETag, SourceURL, DataKey, StorageID, NamespaceID): may transition
//     from zero-value to a value, but changing a non-zero value to a different
//     non-zero value returns an error.  ETag is set-once because it is part of
//     the instance hash; a changed ETag produces a different instance.
//
// The method retries on BadgerDB transaction conflicts, which can occur when
// multiple concurrent callers merge metadata for the same instance (e.g.
// concurrent range-on-miss initialization via initObjectFromStat).
//
// When no record exists, MergeMetadata creates one from incoming; see
// MergeExistingMetadata for a merge that never does.
func (cdb *CacheDB) MergeMetadata(instanceHash InstanceHash, incoming *CacheMetadata) error {
	_, err := cdb.mergeMetadata(instanceHash, incoming, true)
	return err
}

// MergeExistingMetadata merges incoming into an object's record as
// MergeMetadata does, but only if the record exists; it reports whether it
// did.  It is for a writer that only annotates an object -- the consistency
// scan recording what it verified -- and must not make a bare record for
// one deleted meanwhile, which a later miss would take for a cached copy.
func (cdb *CacheDB) MergeExistingMetadata(instanceHash InstanceHash, incoming *CacheMetadata) (bool, error) {
	return cdb.mergeMetadata(instanceHash, incoming, false)
}

func (cdb *CacheDB) mergeMetadata(instanceHash InstanceHash, incoming *CacheMetadata, create bool) (found bool, err error) {
	return cdb.updateMetadata(instanceHash, create, func(existing *CacheMetadata) (*CacheMetadata, error) {
		if existing == nil {
			return incoming, nil
		}
		if err := mergeMetadataFields(existing, incoming); err != nil {
			return nil, err
		}
		return existing, nil // existing was mutated in place
	})
}

// UpdateExistingMetadata applies update to an object's record, if it exists,
// in one transaction, and reports whether it did.  Unlike a merge, update
// may set any field to any value -- clear a Cache-Control directive the
// source no longer sends, say -- so it suits a caller that knows the
// record's current state better than the merge rules can.
func (cdb *CacheDB) UpdateExistingMetadata(instanceHash InstanceHash, update func(*CacheMetadata)) (bool, error) {
	return cdb.updateMetadata(instanceHash, false, func(existing *CacheMetadata) (*CacheMetadata, error) {
		update(existing)
		return existing, nil
	})
}

// updateMetadata replaces instanceHash's record with what update makes of it
// (nil when there is none, which happens only with create), retrying on
// transaction conflicts, and reports whether a record was written.
func (cdb *CacheDB) updateMetadata(instanceHash InstanceHash, create bool, update func(existing *CacheMetadata) (*CacheMetadata, error)) (found bool, err error) {
	if err := cdb.checkWritable(); err != nil {
		return false, err
	}
	const maxRetries = 20
	backoff := 100 * time.Microsecond
	for attempt := 0; ; attempt++ {
		found = false
		deltas := objectCountDeltas{}
		err := cdb.db.Update(func(txn *badger.Txn) error {
			existing, err := getMetadataInTxn(txn, instanceHash)
			if err != nil {
				return errors.Wrap(err, "failed to read existing metadata for merge")
			}
			if existing == nil && !create {
				return nil
			}
			found = true

			// The update may set StorageID or NamespaceID, which moves the
			// record between buckets; it may mutate existing in place, so
			// keep what the record was before calling it.
			var before *CacheMetadata
			if existing != nil && cdb.objectCounts {
				snapshot := *existing
				before = &snapshot
			}
			merged, err := update(existing)
			if err != nil {
				return err
			}
			if cdb.objectCounts {
				deltas.move(before, merged)
			}

			data, err := msgpack.Marshal(merged)
			if err != nil {
				return errors.Wrap(err, "failed to marshal merged metadata")
			}
			return txn.Set(MetaKey(instanceHash), data)
		})
		if err == nil {
			cdb.applyObjectCountDeltas(deltas)
			return found, nil
		}
		if errors.Is(err, badger.ErrConflict) && attempt < maxRetries-1 {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff)))
			jitter := time.Duration(n.Int64())
			time.Sleep(backoff + jitter)
			backoff *= 2
			if backoff > 50*time.Millisecond {
				backoff = 50 * time.Millisecond
			}
			continue
		}
		return false, err
	}
}

// mergeMetadataFields applies incoming field values into existing according to
// the merge semantics documented on CacheMetadata.  It mutates existing in place.
func mergeMetadataFields(existing, incoming *CacheMetadata) error {
	// --- Max-time fields ---
	if incoming.LastModified.After(existing.LastModified) {
		existing.LastModified = incoming.LastModified
	}
	if incoming.LastValidated.After(existing.LastValidated) {
		existing.LastValidated = incoming.LastValidated
	}
	if incoming.LastAccessTime.After(existing.LastAccessTime) {
		existing.LastAccessTime = incoming.LastAccessTime
	}
	if incoming.Expires.After(existing.Expires) {
		existing.Expires = incoming.Expires
	}
	if incoming.Completed.After(existing.Completed) {
		existing.Completed = incoming.Completed
	}
	if incoming.DataVerified.After(existing.DataVerified) {
		existing.DataVerified = incoming.DataVerified
	}

	// --- Additive: Checksums ---
	existing.Checksums = mergeChecksums(existing.Checksums, incoming.Checksums)

	// --- Last-writer-wins (non-zero incoming replaces existing) ---
	if incoming.ContentType != "" {
		existing.ContentType = incoming.ContentType
	}
	if incoming.ContentLength != 0 {
		existing.ContentLength = incoming.ContentLength
	}
	if len(incoming.VaryHeaders) > 0 {
		existing.VaryHeaders = incoming.VaryHeaders
	}
	if incoming.CCFlags != 0 {
		existing.CCFlags = incoming.CCFlags
	}
	if incoming.CCMaxAge != 0 || incoming.CCFlags&ccMaxAgeSet != 0 {
		// A set max-age of 0 replaces an earlier max-age too.
		existing.CCMaxAge = incoming.CCMaxAge
	}

	// --- Set-once fields ---
	if err := mergeSetOnce("ETag", &existing.ETag, incoming.ETag); err != nil {
		return err
	}
	if err := mergeSetOnce("SourceURL", &existing.SourceURL, incoming.SourceURL); err != nil {
		return err
	}
	if err := mergeSetOnceBytes("DataKey", &existing.DataKey, incoming.DataKey); err != nil {
		return err
	}
	if err := mergeSetOnceComparable("StorageID", &existing.StorageID, incoming.StorageID); err != nil {
		return err
	}
	if err := mergeSetOnceComparable("NamespaceID", &existing.NamespaceID, incoming.NamespaceID); err != nil {
		return err
	}

	return nil
}

// mergeChecksums returns the union of two checksum slices.  If both sides
// contain the same ChecksumType, the OriginVerified entry wins; ties go to
// incoming.
func mergeChecksums(existing, incoming []Checksum) []Checksum {
	if len(incoming) == 0 {
		return existing
	}
	if len(existing) == 0 {
		return incoming
	}

	// Build map keyed by ChecksumType.
	byType := make(map[ChecksumType]Checksum, len(existing)+len(incoming))
	for _, c := range existing {
		byType[c.Type] = c
	}
	for _, c := range incoming {
		prev, ok := byType[c.Type]
		if !ok || c.OriginVerified || !prev.OriginVerified {
			byType[c.Type] = c
		}
	}

	result := make([]Checksum, 0, len(byType))
	for _, c := range byType {
		result = append(result, c)
	}
	return result
}

// mergeSetOnce enforces set-once semantics for a string field.
func mergeSetOnce(name string, existing *string, incoming string) error {
	if incoming == "" {
		return nil // incoming is zero-value, no change
	}
	if *existing == "" {
		*existing = incoming
		return nil
	}
	if *existing != incoming {
		return errors.Errorf("set-once field %s: cannot change %q to %q", name, *existing, incoming)
	}
	return nil
}

// mergeSetOnceBytes enforces set-once semantics for a []byte field.
func mergeSetOnceBytes(name string, existing *[]byte, incoming []byte) error {
	if len(incoming) == 0 {
		return nil
	}
	if len(*existing) == 0 {
		*existing = incoming
		return nil
	}
	if !bytes.Equal(*existing, incoming) {
		return errors.Errorf("set-once field %s: cannot change non-zero value", name)
	}
	return nil
}

// mergeSetOnceComparable enforces set-once semantics for a comparable field.
func mergeSetOnceComparable[T comparable](name string, existing *T, incoming T) error {
	var zero T
	if incoming == zero {
		return nil
	}
	if *existing == zero {
		*existing = incoming
		return nil
	}
	if *existing != incoming {
		return errors.Errorf("set-once field %s: cannot change value", name)
	}
	return nil
}

// DeleteMetadata removes metadata for a file
func (cdb *CacheDB) DeleteMetadata(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	if !cdb.objectCounts {
		return cdb.db.Update(func(txn *badger.Txn) error {
			return txn.Delete(MetaKey(instanceHash))
		})
	}
	var prev *CacheMetadata
	if err := cdb.db.Update(func(txn *badger.Txn) error {
		var err error
		if prev, err = readMetadataInTxn(txn, instanceHash); err != nil {
			return err
		}
		return txn.Delete(MetaKey(instanceHash))
	}); err != nil {
		return err
	}
	deltas := objectCountDeltas{}
	deltas.move(prev, nil)
	cdb.applyObjectCountDeltas(deltas)
	return nil
}

// --- ETag Operations ---

// GetLatestETag retrieves the latest ETag for an object.
// Returns (etag, found, err).  An object cached without an ETag will
// return ("", true, nil); an object not in the cache returns ("", false, nil).
func (cdb *CacheDB) GetLatestETag(objectHash ObjectHash) (string, bool, error) {
	var etag string

	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(ETagKey(objectHash))
		if err != nil {
			return err
		}

		return item.Value(func(val []byte) error {
			etag, _ = decodeETagEntry(val)
			return nil
		})
	})

	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return "", false, nil
		}
		return "", false, errors.Wrap(err, "failed to get latest ETag")
	}

	return etag, true, nil
}

// SetLatestETag stores the latest ETag for an object, but only if
// observedAt is more recent than the already-stored timestamp.  This
// prevents a slow download that finishes late from clobbering a newer
// ETag written by a more recent request.
func (cdb *CacheDB) SetLatestETag(objectHash ObjectHash, etag string, observedAt time.Time) error {
	_, err := cdb.SetLatestETagIfNewer(objectHash, etag, observedAt)
	return err
}

// SetLatestETagIfNewer is SetLatestETag, reporting whether it stored etag:
// it does not when the stored entry was observed at observedAt or later.
func (cdb *CacheDB) SetLatestETagIfNewer(objectHash ObjectHash, etag string, observedAt time.Time) (applied bool, err error) {
	if err := cdb.checkWritable(); err != nil {
		return false, err
	}
	key := ETagKey(objectHash)
	var previous string
	err = cdb.db.Update(func(txn *badger.Txn) error {
		previous = ""
		applied = false
		// Read-modify-write: only update if newer.
		item, err := txn.Get(key)
		if err == nil {
			var existing time.Time
			_ = item.Value(func(val []byte) error {
				previous, existing = decodeETagEntry(val)
				return nil
			})
			if !existing.IsZero() && !observedAt.After(existing) {
				previous = etag // nothing written, so nothing changed
				return nil      // existing entry is at least as recent
			}
		} else if !errors.Is(err, badger.ErrKeyNotFound) {
			return err
		} else {
			previous = etag // a first sighting replaces nothing
		}
		applied = true
		return txn.Set(key, encodeETagEntry(etag, observedAt))
	})
	if err == nil && previous != etag && cdb.latestETagObserver != nil {
		cdb.latestETagObserver(objectHash, previous, etag)
	}
	return applied, err
}

// ObserveLatestETag registers fn to be called, after the write commits,
// whenever SetLatestETag replaces an object's latest ETag with a different
// one.  It must be set during initialization.
func (cdb *CacheDB) ObserveLatestETag(fn func(objectHash ObjectHash, oldETag, newETag string)) {
	cdb.latestETagObserver = fn
}

// DeleteLatestETag removes the ETag entry for an object
func (cdb *CacheDB) DeleteLatestETag(objectHash ObjectHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Delete(ETagKey(objectHash))
	})
}

// encodeETagEntry packs an ETag and observation timestamp into a single
// byte slice: [8-byte big-endian Unix-nano timestamp][etag bytes].
func encodeETagEntry(etag string, observedAt time.Time) []byte {
	buf := make([]byte, 8+len(etag))
	binary.BigEndian.PutUint64(buf[:8], uint64(observedAt.UnixNano()))
	copy(buf[8:], etag)
	return buf
}

// decodeETagEntry unpacks an encoded ETag entry.  For legacy entries
// (no timestamp prefix), the returned time is zero.
func decodeETagEntry(val []byte) (string, time.Time) {
	if len(val) < 8 {
		return string(val), time.Time{}
	}
	nanos := int64(binary.BigEndian.Uint64(val[:8]))
	return string(val[8:]), time.Unix(0, nanos)
}

// --- Namespace Mapping Operations ---

// SetNamespaceMapping persists the mapping from a namespace prefix string
// to a numeric ID.  This ensures the IDs survive restarts so that LRU
// keys and usage counters remain valid.
func (cdb *CacheDB) SetNamespaceMapping(prefix string, id NamespaceID) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	val := make([]byte, 4)
	binary.LittleEndian.PutUint32(val, uint32(id))
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(NamespaceKey(prefix), val)
	})
}

// LoadNamespaceMappings loads all persisted namespace mappings and returns
// them as a map[prefix]->id, along with the highest ID seen (so the
// caller can resume the counter).
func (cdb *CacheDB) LoadNamespaceMappings() (map[string]NamespaceID, NamespaceID, error) {
	result := make(map[string]NamespaceID)
	var maxID NamespaceID

	err := cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixNamespace)
		opts := badger.DefaultIteratorOptions
		opts.Prefix = prefix
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			key := string(item.Key()[len(prefix):])

			err := item.Value(func(val []byte) error {
				if len(val) != 4 {
					return errors.Errorf("invalid namespace ID value for %s", key)
				}
				id := NamespaceID(binary.LittleEndian.Uint32(val))
				result[key] = id
				if id > maxID {
					maxID = id
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})

	if err != nil {
		return nil, 0, errors.Wrap(err, "failed to load namespace mappings")
	}
	return result, maxID, nil
}

// --- Disk Mapping Operations ---

// DiskMappingKey returns the BadgerDB key for a disk mapping entry.
func DiskMappingKey(storageID StorageID) []byte {
	return []byte(fmt.Sprintf("%s%d", PrefixDiskMap, storageID))
}

// SaveDiskMapping persists a single storageID → (UUID, directory) mapping.
func (cdb *CacheDB) SaveDiskMapping(dm DiskMapping) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	data, err := msgpack.Marshal(&dm)
	if err != nil {
		return errors.Wrap(err, "failed to marshal disk mapping")
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(DiskMappingKey(dm.ID), data)
	})
}

// LoadDiskMappings loads all persisted disk mappings.
func (cdb *CacheDB) LoadDiskMappings() ([]DiskMapping, error) {
	var mappings []DiskMapping
	err := cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixDiskMap)
		opts := badger.DefaultIteratorOptions
		opts.Prefix = prefix
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			err := it.Item().Value(func(val []byte) error {
				var dm DiskMapping
				if err := msgpack.Unmarshal(val, &dm); err != nil {
					return err
				}
				mappings = append(mappings, dm)
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to load disk mappings")
	}
	return mappings, nil
}

// --- Block State Operations ---

// GetBlockState retrieves the bitmap of downloaded blocks for a file.
//
// If the block-state key is absent but the object's metadata indicates a
// completed download, a fully-populated bitmap is returned.  This allows
// callers to treat completed objects uniformly without requiring a
// separate completion check.  The block-state key is removed on
// completion to save database space (see BlockWriter.Close).
func (cdb *CacheDB) GetBlockState(instanceHash InstanceHash) (*roaring.Bitmap, error) {
	bitmap := roaring.New()

	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(StateKey(instanceHash))
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				// No block state key.  If the metadata says the
				// download is complete, synthesize a full bitmap.
				meta, metaErr := getMetadataInTxn(txn, instanceHash)
				if metaErr != nil || meta == nil {
					return nil // truly empty — no metadata either
				}
				if !meta.Completed.IsZero() && meta.ContentLength > 0 {
					totalBlocks := CalculateBlockCount(meta.ContentLength)
					bitmap.AddRange(0, uint64(totalBlocks))
				}
				return nil
			}
			return err
		}

		return item.Value(func(val []byte) error {
			_, err := bitmap.FromBuffer(val)
			return err
		})
	})

	if err != nil {
		return nil, errors.Wrap(err, "failed to get block state")
	}

	return bitmap, nil
}

// SetBlockState stores the bitmap of downloaded blocks
func (cdb *CacheDB) SetBlockState(instanceHash InstanceHash, bitmap *roaring.Bitmap) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	data, err := bitmap.ToBytes()
	if err != nil {
		return errors.Wrap(err, "failed to serialize bitmap")
	}

	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(StateKey(instanceHash), data)
	})
}

// MergeBlockStateWithUsage atomically merges new blocks into the existing bitmap
// AND updates usage statistics based on the number of newly-enabled bits.
//
// contentLength controls how the usage delta is calculated:
//   - If >= 0, the supplied contentLength, storageID, and namespaceID are used
//     directly, avoiding a metadata DB read.
//   - If < 0 (typically -1), the metadata is read within the transaction
//     to obtain the content length, storage ID, and namespace ID.
//
// The method retries on BadgerDB transaction conflicts, which can occur when
// multiple concurrent block fetchers write to the same object's bitmap.
func (cdb *CacheDB) MergeBlockStateWithUsage(instanceHash InstanceHash, newBlocks *roaring.Bitmap, storageID StorageID, namespaceID NamespaceID, contentLength int64) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	newData, err := newBlocks.ToBytes()
	if err != nil {
		return errors.Wrap(err, "failed to serialize new blocks bitmap")
	}

	const maxRetries = 20
	backoff := 100 * time.Microsecond
	for attempt := 0; ; attempt++ {
		err := cdb.db.Update(func(txn *badger.Txn) error {
			return cdb.mergeBlockStateWithUsageTxn(txn, instanceHash, newData, newBlocks, storageID, namespaceID, contentLength)
		})
		if err == nil {
			return nil
		}
		if errors.Is(err, badger.ErrConflict) && attempt < maxRetries-1 {
			// Exponential backoff with jitter to avoid thundering herd
			// when many concurrent writers conflict on the same bitmap.
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff)))
			jitter := time.Duration(n.Int64())
			time.Sleep(backoff + jitter)
			backoff *= 2
			if backoff > 50*time.Millisecond {
				backoff = 50 * time.Millisecond
			}
			continue
		}
		return err
	}
}

func (cdb *CacheDB) mergeBlockStateWithUsageTxn(txn *badger.Txn, instanceHash InstanceHash, newData []byte, newBlocks *roaring.Bitmap, storageID StorageID, namespaceID NamespaceID, contentLength int64) error {
	// Only merge the block bitmap.  Usage is now charged upfront at
	// file-creation time (InitDiskStorage / AllocateChunk / StoreInline)
	// to match the filesystem's pre-allocation.
	//
	// The function is kept separate from mergeBlocKStateInTxn in case we
	// ever want to do some interesting usage accounting.
	_, err := mergeBlockStateInTxn(txn, instanceHash, newData)
	return err
}

// mergeBlockStateInTxn performs the bitmap merge within an existing transaction.
// Returns the number of newly-enabled bits (blocks that were not previously set).
func mergeBlockStateInTxn(txn *badger.Txn, instanceHash InstanceHash, newData []byte) (uint64, error) {
	key := StateKey(instanceHash)

	// Get existing bitmap
	existing := roaring.New()
	item, err := txn.Get(key)
	if err == nil {
		err = item.Value(func(val []byte) error {
			_, err := existing.FromBuffer(val)
			return err
		})
		if err != nil {
			return 0, errors.Wrap(err, "failed to deserialize existing bitmap")
		}
	} else if !errors.Is(err, badger.ErrKeyNotFound) {
		return 0, err
	}

	previousCardinality := existing.GetCardinality()

	// Merge bitmaps using OR operation
	newBitmap := roaring.New()
	if _, err := newBitmap.FromBuffer(newData); err != nil {
		return 0, errors.Wrap(err, "failed to deserialize new bitmap")
	}
	existing.Or(newBitmap)

	newCardinality := existing.GetCardinality()

	// Save merged result
	mergedData, err := existing.ToBytes()
	if err != nil {
		return 0, errors.Wrap(err, "failed to serialize merged bitmap")
	}

	if err := txn.Set(key, mergedData); err != nil {
		return 0, err
	}

	return newCardinality - previousCardinality, nil
}

// getMetadataInTxn reads CacheMetadata within an existing transaction.
// Returns nil (not an error) if the key does not exist.
func getMetadataInTxn(txn *badger.Txn, instanceHash InstanceHash) (*CacheMetadata, error) {
	item, err := txn.Get(MetaKey(instanceHash))
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, err
	}

	var meta CacheMetadata
	err = item.Value(func(val []byte) error {
		return msgpack.Unmarshal(val, &meta)
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal metadata in txn")
	}
	return &meta, nil
}

// encodeUsage serializes an int64 usage value into 8 little-endian bytes.
func encodeUsage(v int64) []byte {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(v))
	return buf
}

// decodeUsage deserializes 8 little-endian bytes into an int64 usage value,
// clamping negative values to zero.  Returns 0 if the slice is too short.
func decodeUsage(b []byte) int64 {
	if len(b) < 8 {
		return 0
	}
	v := int64(binary.LittleEndian.Uint64(b))
	if v < 0 {
		return 0
	}
	return v
}

// decodeUsageRaw is like decodeUsage but does not clamp negative values.
// It is used by usageMergeFunc where intermediate negative totals must
// be preserved so that out-of-order deltas eventually converge.
func decodeUsageRaw(b []byte) int64 {
	if len(b) < 8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b))
}

// usageMergeFunc is the merge function for BadgerDB MergeOperators.
// Both existingVal and newVal are 8-byte little-endian int64 values.
// The result is their sum.  Intermediate negative totals are allowed
// (e.g. when deletion deltas arrive before the corresponding charge)
// and are clamped to zero at read time.
func usageMergeFunc(existingVal, newVal []byte) []byte {
	return encodeUsage(decodeUsageRaw(existingVal) + decodeUsageRaw(newVal))
}

// usageCompactionInterval controls how often the MergeOperator background
// goroutine compacts accumulated delta versions into a single value.
const usageCompactionInterval = 1 * time.Second

// getUsageMergeOp returns the MergeOperator for the given usage key,
// creating one lazily if it does not yet exist.  Once Close has begun it
// returns badger.ErrDBClosed instead: the operator's compaction goroutine
// would otherwise run against the closed database and panic.
func (cdb *CacheDB) getUsageMergeOp(storageID StorageID, namespaceID NamespaceID) (*badger.MergeOperator, error) {
	key := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}

	cdb.usageMu.RLock()
	op, ok := cdb.usageMergeOps[key]
	cdb.usageMu.RUnlock()
	if ok {
		return op, nil
	}

	cdb.usageMu.Lock()
	defer cdb.usageMu.Unlock()
	if cdb.usageClosed {
		return nil, badger.ErrDBClosed
	}
	// Double-check after acquiring write lock
	if op, ok = cdb.usageMergeOps[key]; ok {
		return op, nil
	}
	op = cdb.db.GetMergeOperator(UsageKey(storageID, namespaceID), usageMergeFunc, usageCompactionInterval)
	cdb.usageMergeOps[key] = op
	return op, nil
}

// AddUsage atomically adjusts the namespace-scoped usage counter by delta
// bytes.  Internally this uses BadgerDB's MergeOperator so that the write
// is append-only (no read-modify-write cycle) and cannot conflict with
// concurrent transactions.
func (cdb *CacheDB) AddUsage(storageID StorageID, namespaceID NamespaceID, delta int64) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	if delta == 0 {
		return nil
	}
	op, err := cdb.getUsageMergeOp(storageID, namespaceID)
	if err != nil {
		return err
	}
	return op.Add(encodeUsage(delta))
}

// ChargeUsage is an alias for AddUsage for backward compatibility.
func (cdb *CacheDB) ChargeUsage(storageID StorageID, namespaceID NamespaceID, delta int64) error {
	return cdb.AddUsage(storageID, namespaceID, delta)
}

// StorageUsageKey combines storage ID and namespace ID for usage tracking
type StorageUsageKey struct {
	StorageID   StorageID
	NamespaceID NamespaceID
}

// MarkBlocksDownloaded marks specific blocks as downloaded and atomically
// updates usage statistics based on the number of newly-added blocks.
// Usage tracking requires metadata to be set for the instanceHash;
// if metadata is not yet available, the bitmap is still updated but
// usage tracking is skipped.
func (cdb *CacheDB) MarkBlocksDownloaded(instanceHash InstanceHash, startBlock, endBlock uint32, storageID StorageID, namespaceID NamespaceID, contentLength int64) error {
	newBlocks := roaring.New()
	newBlocks.AddRange(uint64(startBlock), uint64(endBlock)+1)
	return cdb.MergeBlockStateWithUsage(instanceHash, newBlocks, storageID, namespaceID, contentLength)
}

// ClearBlocks removes the specified blocks from the downloaded bitmap so they
// will be re-fetched on the next read.  This is used during auto-repair when
// corruption is detected.
func (cdb *CacheDB) ClearBlocks(instanceHash InstanceHash, blocks []uint32) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	if len(blocks) == 0 {
		return nil
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		key := StateKey(instanceHash)
		bitmap := roaring.New()

		item, err := txn.Get(key)
		if err == nil {
			err = item.Value(func(val []byte) error {
				_, err := bitmap.FromBuffer(val)
				return err
			})
			if err != nil {
				return errors.Wrap(err, "failed to deserialize bitmap")
			}
		} else if !errors.Is(err, badger.ErrKeyNotFound) {
			return err
		}

		for _, b := range blocks {
			bitmap.Remove(b)
		}

		data, err := bitmap.ToBytes()
		if err != nil {
			return errors.Wrap(err, "failed to serialize bitmap")
		}
		return txn.Set(key, data)
	})
}

// IsBlockDownloaded checks if a specific block has been downloaded
func (cdb *CacheDB) IsBlockDownloaded(instanceHash InstanceHash, blockNum uint32) (bool, error) {
	bitmap, err := cdb.GetBlockState(instanceHash)
	if err != nil {
		return false, err
	}
	return bitmap.Contains(blockNum), nil
}

// GetDownloadedBlockCount returns the number of downloaded blocks
func (cdb *CacheDB) GetDownloadedBlockCount(instanceHash InstanceHash) (uint64, error) {
	bitmap, err := cdb.GetBlockState(instanceHash)
	if err != nil {
		return 0, err
	}
	return bitmap.GetCardinality(), nil
}

// DeleteBlockState removes block state for a file
func (cdb *CacheDB) DeleteBlockState(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Delete(StateKey(instanceHash))
	})
}

// --- Inline Data Operations ---

// GetInlineData retrieves encrypted inline data for a small file
func (cdb *CacheDB) GetInlineData(instanceHash InstanceHash) ([]byte, error) {
	var data []byte

	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(InlineKey(instanceHash))
		if err != nil {
			return err
		}

		return item.Value(func(val []byte) error {
			data = make([]byte, len(val))
			copy(data, val)
			return nil
		})
	})

	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "failed to get inline data")
	}

	return data, nil
}

// SetInlineData stores encrypted inline data for a small file.
// The caller (StoreInline) is responsible for usage accounting via
// ChargeUsage; this function does NOT adjust usage counters.
// DeleteRelocatedInlineData removes the inline data an object kept before it
// was tiered, unless the object's record says it is inline now: deleted and
// fetched again since, the data belongs to the new copy.  The check and the
// delete are one transaction, so no new copy can slip in between.
func (cdb *CacheDB) DeleteRelocatedInlineData(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get(MetaKey(instanceHash))
		switch {
		case errors.Is(err, badger.ErrKeyNotFound):
		case err != nil:
			return err
		default:
			var meta CacheMetadata
			if err := item.Value(func(val []byte) error { return msgpack.Unmarshal(val, &meta) }); err != nil {
				return errors.Wrap(err, "failed to unmarshal metadata")
			}
			if meta.IsInline() {
				return nil
			}
		}
		if err := txn.Delete(InlineKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return err
		}
		return nil
	})
}

func (cdb *CacheDB) SetInlineData(instanceHash InstanceHash, encryptedData []byte) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(InlineKey(instanceHash), encryptedData)
	})
}

// --- Append intent operations ---

// SetAppendIntent records that a streaming append is in flight for the given
// object version.  See PrefixAppendIntent for why the record exists.
func (cdb *CacheDB) SetAppendIntent(instanceHash InstanceHash, intent AppendIntent) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	encoded, err := msgpack.Marshal(&intent)
	if err != nil {
		return errors.Wrap(err, "failed to encode append intent")
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(AppendIntentKey(instanceHash), encoded)
	})
}

// DeleteAppendIntent removes an append-in-flight record.
func (cdb *CacheDB) DeleteAppendIntent(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Delete(AppendIntentKey(instanceHash))
	})
}

// GetAppendIntent returns the append-in-flight record for an object version,
// or nil when there is none.
func (cdb *CacheDB) GetAppendIntent(instanceHash InstanceHash) (*AppendIntent, error) {
	var intent AppendIntent
	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(AppendIntentKey(instanceHash))
		if err != nil {
			return err
		}
		return item.Value(func(val []byte) error {
			return msgpack.Unmarshal(val, &intent)
		})
	})
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "failed to read append intent")
	}
	return &intent, nil
}

// ScanAppendIntents calls fn for every append-in-flight record.  Returning an
// error from fn stops the scan and is returned to the caller.
func (cdb *CacheDB) ScanAppendIntents(fn func(InstanceHash, AppendIntent) error) error {
	return cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixAppendIntent)
		opts := badger.DefaultIteratorOptions
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			hash := InstanceHash(string(item.Key())[len(PrefixAppendIntent):])
			if hash == "" {
				continue
			}
			var intent AppendIntent
			if err := item.Value(func(val []byte) error {
				return msgpack.Unmarshal(val, &intent)
			}); err != nil {
				log.Warnf("Skipping unreadable append intent for %s: %v", hash, err)
				continue
			}
			if err := fn(hash, intent); err != nil {
				return err
			}
		}
		return nil
	})
}

// --- LRU Operations ---

// UpdateLRU updates the LRU access time for a file
// Uses debouncing: only updates if last access was more than debounceTime ago
// This is optimized to avoid iteration by storing the last access time in metadata
func (cdb *CacheDB) UpdateLRU(instanceHash InstanceHash, debounceTime time.Duration) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		// Get metadata to find prefixID and last access time
		item, err := txn.Get(MetaKey(instanceHash))
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				return nil // No metadata, nothing to update
			}
			return errors.Wrap(err, "failed to get metadata for LRU update")
		}

		var meta CacheMetadata
		err = item.Value(func(val []byte) error {
			return msgpack.Unmarshal(val, &meta)
		})
		if err != nil {
			return errors.Wrap(err, "failed to unmarshal metadata")
		}

		now := time.Now()

		// Check debounce using metadata's last access time
		if !meta.LastAccessTime.IsZero() && now.Sub(meta.LastAccessTime) < debounceTime {
			return nil // Too recent, skip update
		}

		// Delete old LRU key if we have a previous access time
		if !meta.LastAccessTime.IsZero() {
			oldKey := LRUKey(meta.StorageID, meta.NamespaceID, meta.LastAccessTime, instanceHash)
			if err := txn.Delete(oldKey); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
				return errors.Wrap(err, "failed to delete old LRU key")
			}
		}

		// Set new LRU key
		newKey := LRUKey(meta.StorageID, meta.NamespaceID, now, instanceHash)
		if err := txn.Set(newKey, nil); err != nil {
			return errors.Wrap(err, "failed to set new LRU key")
		}

		// Update metadata with new access time
		meta.LastAccessTime = now
		metaData, err := msgpack.Marshal(&meta)
		if err != nil {
			return errors.Wrap(err, "failed to marshal updated metadata")
		}
		return txn.Set(MetaKey(instanceHash), metaData)
	})
}

// --- Usage Counter Operations ---

// GetUsage retrieves the total bytes used by a storage+namespace combination.
// If a MergeOperator is active for the key, its Get() method is used to
// replay all accumulated deltas; otherwise a raw read is performed.
func (cdb *CacheDB) GetUsage(storageID StorageID, namespaceID NamespaceID) (int64, error) {
	key := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}

	cdb.usageMu.RLock()
	op, hasOp := cdb.usageMergeOps[key]
	cdb.usageMu.RUnlock()

	if hasOp {
		val, err := op.Get()
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				return 0, nil
			}
			return 0, errors.Wrap(err, "failed to get usage")
		}
		return decodeUsage(val), nil
	}

	// No active merge operator — raw read (dormant key from prior run).
	var usage int64
	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(UsageKey(storageID, namespaceID))
		if err != nil {
			return err
		}
		return item.Value(func(val []byte) error {
			if len(val) < 8 {
				return errors.New("invalid usage value")
			}
			usage = decodeUsage(val)
			return nil
		})
	})
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return 0, nil
		}
		return 0, errors.Wrap(err, "failed to get usage")
	}
	return usage, nil
}

// GetAllUsage returns usage for all storage+namespace combinations
func (cdb *CacheDB) GetAllUsage() (map[StorageUsageKey]int64, error) {
	return cdb.getUsageByPrefix([]byte(PrefixUsage))
}

// ComputeInlineDataSize scans all inline data entries (d: prefix) and sums
// the stored value sizes.  This gives the actual bytes consumed in BadgerDB
// for inline object data (excluding metadata overhead).
func (cdb *CacheDB) ComputeInlineDataSize() (int64, error) {
	var total int64
	err := cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixInline)
		opts := badger.DefaultIteratorOptions
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			total += int64(it.Item().ValueSize())
		}
		return nil
	})
	return total, err
}

// GetDirUsage returns usage for all namespaces within a single storage directory.
func (cdb *CacheDB) GetDirUsage(storageID StorageID) (map[NamespaceID]int64, error) {
	prefix := []byte(fmt.Sprintf("%s%d:", PrefixUsage, storageID))
	full, err := cdb.getUsageByPrefix(prefix)
	if err != nil {
		return nil, err
	}
	result := make(map[NamespaceID]int64, len(full))
	for key, usage := range full {
		result[key.NamespaceID] = usage
	}
	return result, nil
}

// --- Object Count Operations ---
//
// Each (storage, bucket) pair has a count of the object records (m: keys) whose
// StorageID and NamespaceID name it; the object-cap trim and the lot usage sync
// read it.  It is kept like the byte counters: every write that creates,
// removes or moves a record adds its delta through a MergeOperator after the
// transaction commits, and the periodic metadata scan corrects any drift.
//
// The delta cannot be written in the record's own transaction.  A
// read-modify-write of the counter there would make every ingest and every
// deletion in a bucket conflict with every other, and BadgerDB offers no
// blind, mergeable write inside a user transaction (MergeOperator.Add runs its
// own).  So a crash between the commit and the Add can leave a count off until
// the next scan, which is why the trim checks a count against the LRU index
// before acting on it.

// objectCountDeltas accumulates the object-count changes made by one
// transaction, to be applied once it has committed.
type objectCountDeltas map[StorageUsageKey]int64

// move records an object record going from before to after; either may be nil
// (created or removed).  A record that keeps its bucket changes nothing.
func (d objectCountDeltas) move(before, after *CacheMetadata) {
	if before != nil && after != nil &&
		before.StorageID == after.StorageID && before.NamespaceID == after.NamespaceID {
		return
	}
	if before != nil {
		d[StorageUsageKey{StorageID: before.StorageID, NamespaceID: before.NamespaceID}]--
	}
	if after != nil {
		d[StorageUsageKey{StorageID: after.StorageID, NamespaceID: after.NamespaceID}]++
	}
}

// applyObjectCountDeltas adds the accumulated deltas to the stored counts.  A
// failure is logged rather than returned: the records are already committed,
// and the metadata scan corrects the count.
func (cdb *CacheDB) applyObjectCountDeltas(d objectCountDeltas) {
	if !cdb.objectCounts {
		return
	}
	for key, delta := range d {
		if delta == 0 {
			continue
		}
		op, err := cdb.getObjectCountMergeOp(key.StorageID, key.NamespaceID)
		if err == nil {
			err = op.Add(encodeUsage(delta))
		}
		if err != nil {
			log.Warnf("Failed to adjust the object count for storage %d namespace %d: %v", key.StorageID, key.NamespaceID, err)
		}
	}
}

// getObjectCountMergeOp returns the MergeOperator for the given object-count
// key, creating one lazily if it does not yet exist.  Once Close has begun it
// returns badger.ErrDBClosed instead, as getUsageMergeOp does.
func (cdb *CacheDB) getObjectCountMergeOp(storageID StorageID, namespaceID NamespaceID) (*badger.MergeOperator, error) {
	key := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}

	cdb.usageMu.RLock()
	op, ok := cdb.countMergeOps[key]
	cdb.usageMu.RUnlock()
	if ok {
		return op, nil
	}

	cdb.usageMu.Lock()
	defer cdb.usageMu.Unlock()
	if cdb.usageClosed {
		return nil, badger.ErrDBClosed
	}
	if op, ok = cdb.countMergeOps[key]; ok {
		return op, nil
	}
	if cdb.countMergeOps == nil {
		cdb.countMergeOps = make(map[StorageUsageKey]*badger.MergeOperator)
	}
	op = cdb.db.GetMergeOperator(ObjectCountKey(storageID, namespaceID), usageMergeFunc, usageCompactionInterval)
	cdb.countMergeOps[key] = op
	return op, nil
}

// stopObjectCountMergeOps stops the merge operators of the keys that match and
// forgets them, so that the next write starts from what is stored.
func (cdb *CacheDB) stopObjectCountMergeOps(match func(StorageUsageKey) bool) {
	cdb.usageMu.Lock()
	defer cdb.usageMu.Unlock()
	for key, op := range cdb.countMergeOps {
		if match(key) {
			op.Stop()
			delete(cdb.countMergeOps, key)
		}
	}
}

// KeepsObjectCounts reports whether the store was opened WithObjectCounts.
func (cdb *CacheDB) KeepsObjectCounts() bool {
	return cdb.objectCounts
}

// ObjectCountsSettled reports whether the stored object counts can be trusted:
// the store keeps them and a complete metadata scan of this process has
// written them all.  Before that, a count may be missing (the store ran
// without counts, or under a binary that never kept them) or stale, so a
// reader must count the LRU index instead and must not publish the counts.
func (cdb *CacheDB) ObjectCountsSettled() bool {
	return cdb.objectCounts && cdb.objectCountsSettled.Load()
}

// SetObjectCount stores the object count for a (storage, bucket) pair,
// replacing whatever deltas were pending, as SetUsage does for bytes.  The
// metadata scan uses it to correct drift.
func (cdb *CacheDB) SetObjectCount(storageID StorageID, namespaceID NamespaceID, count int64) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	key := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}
	cdb.stopObjectCountMergeOps(func(k StorageUsageKey) bool { return k == key })
	if count < 0 {
		count = 0
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.SetEntry(badger.NewEntry(ObjectCountKey(storageID, namespaceID), encodeUsage(count)).WithDiscard())
	})
}

// GetObjectCount returns the stored object count for a (storage, bucket) pair
// (0 if absent).
func (cdb *CacheDB) GetObjectCount(storageID StorageID, namespaceID NamespaceID) (int64, error) {
	counts, err := cdb.getObjectCountsByPrefix(ObjectCountKey(storageID, namespaceID))
	if err != nil {
		return 0, err
	}
	return counts[StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}], nil
}

// GetAllObjectCounts returns the object count for every (storage, bucket) pair.
func (cdb *CacheDB) GetAllObjectCounts() (map[StorageUsageKey]int64, error) {
	return cdb.getObjectCountsByPrefix([]byte(PrefixObjectCount))
}

// getObjectCountsByPrefix is getUsageByPrefix for object counts: active
// MergeOperators first, then a scan for the keys without one.
func (cdb *CacheDB) getObjectCountsByPrefix(prefix []byte) (map[StorageUsageKey]int64, error) {
	result := make(map[StorageUsageKey]int64)
	active := make(map[string]bool)

	cdb.usageMu.RLock()
	for key, op := range cdb.countMergeOps {
		dbKey := ObjectCountKey(key.StorageID, key.NamespaceID)
		if !bytes.HasPrefix(dbKey, prefix) {
			continue
		}
		active[string(dbKey)] = true
		val, err := op.Get()
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				continue
			}
			cdb.usageMu.RUnlock()
			return nil, errors.Wrap(err, "failed to get object count from merge operator")
		}
		result[key] = decodeUsage(val)
	}
	cdb.usageMu.RUnlock()

	err := cdb.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			if active[string(item.Key())] {
				continue
			}
			sid, nid, perr := parseObjectCountKey(item.Key())
			if perr != nil {
				continue
			}
			if verr := item.Value(func(val []byte) error {
				result[StorageUsageKey{StorageID: sid, NamespaceID: nid}] = decodeUsage(val)
				return nil
			}); verr != nil {
				return verr
			}
		}
		return nil
	})
	return result, err
}

// CountLRUEntries counts the objects of a (storage, bucket) pair in the LRU
// index, which is what eviction can remove from it.  It reads keys only, but
// it is O(objects in the bucket): the object-cap trim uses it to confirm a
// count before evicting on it, not to find which lots are over their cap.
func (cdb *CacheDB) CountLRUEntries(storageID StorageID, namespaceID NamespaceID) (int64, error) {
	prefix := []byte(fmt.Sprintf("%s%d:%d:", PrefixLRU, storageID, namespaceID))
	var n int64
	err := cdb.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			n++
		}
		return nil
	})
	return n, err
}

// parseObjectCountKey extracts the storage and namespace ids from an
// object-count key (oc:<sid>:<nid>).
func parseObjectCountKey(key []byte) (StorageID, NamespaceID, error) {
	var sid StorageID
	var nid NamespaceID
	_, err := fmt.Sscanf(string(key), PrefixObjectCount+"%d:%d", &sid, &nid)
	return sid, nid, err
}

// getUsageByPrefix returns usage for all keys matching the given prefix.
// Active MergeOperators are consulted first; dormant keys (no operator)
// are read via a normal prefix scan.
func (cdb *CacheDB) getUsageByPrefix(prefix []byte) (map[StorageUsageKey]int64, error) {
	usage := make(map[StorageUsageKey]int64)

	// Phase 1: read from active merge operators whose keys match prefix.
	activeKeys := make(map[string]bool)
	cdb.usageMu.RLock()
	for suk, op := range cdb.usageMergeOps {
		dbKey := UsageKey(suk.StorageID, suk.NamespaceID)
		if !bytes.HasPrefix(dbKey, prefix) {
			continue
		}
		val, err := op.Get()
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				continue
			}
			cdb.usageMu.RUnlock()
			return nil, errors.Wrap(err, "failed to get usage from merge operator")
		}
		if len(val) >= 8 {
			usage[suk] = decodeUsage(val)
		}
		activeKeys[string(dbKey)] = true
	}
	cdb.usageMu.RUnlock()

	// Phase 2: scan the DB for keys without active operators.
	err := cdb.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			key := item.Key()

			if activeKeys[string(key)] {
				continue
			}

			storageID, namespaceID, err := ParseUsageKey(key)
			if err != nil {
				continue
			}

			err = item.Value(func(val []byte) error {
				if len(val) >= 8 {
					usageKey := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}
					usage[usageKey] = decodeUsage(val)
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})

	return usage, err
}

// SetUsage sets the absolute usage counter for a (storageID, namespaceID)
// pair.  Any active MergeOperator for the key is stopped first (flushing
// pending deltas) and then the value is overwritten.
//
// The entry is written with WithDiscard() so that BadgerDB marks all
// earlier versions of the key as eligible for garbage collection.
// Without this flag, the MergeOperator's iterateAndMerge would still
// see the old compacted entry (which carries bitDiscardEarlierVersions)
// and sum it into the total, causing the counter to include both the
// new baseline and the old accumulated value — a compounding overcount
// that grows with every reconciliation cycle.
//
// The next AddUsage call will lazily create a fresh MergeOperator.
func (cdb *CacheDB) SetUsage(storageID StorageID, namespaceID NamespaceID, value int64) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	suk := StorageUsageKey{StorageID: storageID, NamespaceID: namespaceID}

	cdb.usageMu.Lock()
	if op, ok := cdb.usageMergeOps[suk]; ok {
		op.Stop()
		delete(cdb.usageMergeOps, suk)
	}
	cdb.usageMu.Unlock()

	if value < 0 {
		value = 0
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.SetEntry(badger.NewEntry(UsageKey(storageID, namespaceID), encodeUsage(value)).WithDiscard())
	})
}

// ComputeActualUsage performs a full scan of the metadata table to compute
// the real byte-level usage per (StorageID, NamespaceID).
//
// Completed objects contribute their full ContentLength.  In-progress
// objects contribute the bytes implied by their block bitmap.
//
// This is an expensive read-only operation.  The consistency checker
// accumulates usage during its metadata scan instead of calling this;
// it is retained for ad-hoc diagnostics and tests.
func (cdb *CacheDB) ComputeActualUsage() (map[StorageUsageKey]int64, error) {
	actual := make(map[StorageUsageKey]int64)

	err := cdb.db.View(func(txn *badger.Txn) error {
		metaPrefix := []byte(PrefixMeta)
		opts := badger.DefaultIteratorOptions
		it := txn.NewIterator(opts)
		defer it.Close()

		for it.Seek(metaPrefix); it.ValidForPrefix(metaPrefix); it.Next() {
			item := it.Item()
			metaKey := item.Key()
			instanceHash := InstanceHash(metaKey[len(PrefixMeta):])

			// Decode metadata to get StorageID, NamespaceID, ContentLength.
			var meta CacheMetadata
			err := item.Value(func(val []byte) error {
				return msgpack.Unmarshal(val, &meta)
			})
			if err != nil {
				log.Warnf("ComputeActualUsage: failed to unmarshal metadata for %s: %v", instanceHash, err)
				continue
			}

			key := StorageUsageKey{StorageID: meta.StorageID, NamespaceID: meta.NamespaceID}

			// Both completed and in-progress objects are charged at their
			// full ContentLength, matching the upfront-charge model where
			// usage is reserved at file-creation time.
			if meta.ContentLength > 0 {
				actual[key] += meta.ContentLength
			}
		}
		return nil
	})

	return actual, err
}

// --- Tiering Operations ---

// SetTierUploadIntent records an in-progress upload to a tiering target.  Written
// before the first byte reaches the bucket so that a crash never leaves an
// untracked object on the target.
//
// This and DeleteTierUploadIntent perform a single blind Set/Delete with no
// prior read, so their transaction read-set is empty and BadgerDB's
// serializable-snapshot conflict detection can never flag them — no retry
// loop is required (unlike RecordRedirectIssued or RelocateObject, which read
// before writing).
func (cdb *CacheDB) SetTierUploadIntent(instanceHash InstanceHash, intent *TierUploadIntent) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	data, err := msgpack.Marshal(intent)
	if err != nil {
		return errors.Wrap(err, "failed to marshal upload intent")
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(TierUploadIntentKey(instanceHash), data)
	})
}

// tierIntentRelocatedInTxn reports whether an object has a tiering upload
// intent whose relocation has committed.  An unreadable intent reports false,
// so the caller falls back to dropping it, as before.
func tierIntentRelocatedInTxn(txn *badger.Txn, instanceHash InstanceHash) bool {
	item, err := txn.Get(TierUploadIntentKey(instanceHash))
	if err != nil {
		return false
	}
	var intent TierUploadIntent
	if err := item.Value(func(v []byte) error { return msgpack.Unmarshal(v, &intent) }); err != nil {
		return false
	}
	return !intent.RelocatedAt.IsZero()
}

// DeleteTierUploadIntent removes an upload intent record.
func (cdb *CacheDB) DeleteTierUploadIntent(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		err := txn.Delete(TierUploadIntentKey(instanceHash))
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		return err
	})
}

// GetTierUploadIntent returns an object's upload intent, or nil if it has
// none.  An unreadable intent is returned as an error.
func (cdb *CacheDB) GetTierUploadIntent(instanceHash InstanceHash) (*TierUploadIntent, error) {
	var intent *TierUploadIntent
	err := cdb.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(TierUploadIntentKey(instanceHash))
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		intent = &TierUploadIntent{}
		return item.Value(func(v []byte) error { return msgpack.Unmarshal(v, intent) })
	})
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read upload intent for %s", instanceHash)
	}
	return intent, nil
}

// TierUploadIntentEntry is one intent returned by ListTierUploadIntents.
type TierUploadIntentEntry struct {
	Hash   InstanceHash
	Intent *TierUploadIntent
}

// ListTierUploadIntents returns up to limit upload intents whose hashes sort
// after the given one ("" to start from the beginning), in hash order.  Pass
// the last hash returned to fetch the next page.  Intents that fail to
// unmarshal are skipped with a warning.
func (cdb *CacheDB) ListTierUploadIntents(after InstanceHash, limit int) ([]TierUploadIntentEntry, error) {
	var entries []TierUploadIntentEntry
	err := cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixTierUpload)
		opts := badger.DefaultIteratorOptions
		opts.Prefix = prefix
		it := txn.NewIterator(opts)
		defer it.Close()

		start := prefix
		if after != "" {
			start = TierUploadIntentKey(after)
		}
		for it.Seek(start); it.ValidForPrefix(prefix) && len(entries) < limit; it.Next() {
			item := it.Item()
			hash := InstanceHash(item.Key()[len(PrefixTierUpload):])
			if hash == after {
				continue
			}
			var intent TierUploadIntent
			if err := item.Value(func(val []byte) error { return msgpack.Unmarshal(val, &intent) }); err != nil {
				log.Warnf("Failed to unmarshal tiering upload intent for %s: %v", hash, err)
				continue
			}
			entries = append(entries, TierUploadIntentEntry{Hash: hash, Intent: &intent})
		}
		return nil
	})
	return entries, err
}

// redirectRecordRetries bounds retries of RecordRedirectIssued on BadgerDB
// write conflicts (the debounce read makes it a read-modify-write, so two
// presigns racing on the same object can conflict).
const redirectRecordRetries = 5

// RecordRedirectIssued stamps the current time on an object's redirect-hold key.
// Objects with a stamp newer than the configured redirect hold window are
// skipped by eviction, so a client holding a fresh pre-signed URL never has
// the object deleted out from under it.
//
// The write is debounced so that a hot object being redirected repeatedly does
// not stamp the same key on every request.  The debounce window is bounded by
// how much slack the hold has over a URL's lifetime: skipping a write leaves
// the stamp up to one window old, so the protection a caller can still count
// on is hold-minus-window, which must remain at least as long as the URL it
// just handed out.  redirectHoldHeadroom is the slack the cache guarantees when
// it resolves the hold, and a quarter of the hold is the cheaper bound, so the
// debounce is the smaller of the two.
func (cdb *CacheDB) RecordRedirectIssued(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	now := time.Now()
	debounce := cdb.redirectHold / 4
	if slack := cdb.redirectHold - tierRedirectExpiry(); slack < debounce {
		debounce = slack
	}
	val := make([]byte, 8)
	binary.BigEndian.PutUint64(val, uint64(now.UnixNano()))

	for attempt := 0; ; attempt++ {
		err := cdb.db.Update(func(txn *badger.Txn) error {
			if debounce > 0 {
				if item, gErr := txn.Get(RedirectHoldKey(instanceHash)); gErr == nil {
					var prev int64
					_ = item.Value(func(v []byte) error {
						if len(v) >= 8 {
							prev = int64(binary.BigEndian.Uint64(v))
						}
						return nil
					})
					if prev > 0 && now.Sub(time.Unix(0, prev)) < debounce {
						return nil // recent enough; skip the write
					}
				}
			}
			return txn.Set(RedirectHoldKey(instanceHash), val)
		})
		if err == nil {
			return nil
		}
		if errors.Is(err, badger.ErrConflict) && attempt < redirectRecordRetries {
			continue
		}
		return err
	}
}

// redirectHeldInTxn reports whether the object's redirect-hold stamp is within the
// eviction protection window.
func (cdb *CacheDB) redirectHeldInTxn(txn *badger.Txn, instanceHash InstanceHash) bool {
	if cdb.redirectHold <= 0 {
		return false
	}
	item, err := txn.Get(RedirectHoldKey(instanceHash))
	if err != nil {
		return false
	}
	var issuedAt int64
	_ = item.Value(func(val []byte) error {
		if len(val) >= 8 {
			issuedAt = int64(binary.BigEndian.Uint64(val))
		}
		return nil
	})
	return issuedAt > 0 && time.Since(time.Unix(0, issuedAt)) < cdb.redirectHold
}

// RelocateObject atomically moves a completed object's metadata onto the
// given tiering target.  The StorageID is rewritten (bypassing the
// set-once merge rule — this is the one sanctioned transition) and the LRU
// index entry is moved from the object's base storage ID to the new one.
//
// Chunked objects are supported: because a tiering target holds the object as a
// single contiguous blob, relocation flattens the chunk layout
// (ChunkSizeCode / ChunkLocations are cleared).  The returned pre-relocation
// metadata still carries the original chunk layout so the caller can delete
// every local chunk file and refund each contributing directory's usage.
//
// newNamespaceID is the accounting bucket the object belongs to on the target
// (with lot tracking, the tiered lot owning its path); zero keeps the object's
// bucket.  The object's LRU entry and object count follow it there.
//
// The caller is responsible for moving the object *data* and for adjusting
// usage counters after the transaction commits (AddUsage cannot run inside
// a transaction).  Returns the pre-relocation metadata.
func (cdb *CacheDB) RelocateObject(instanceHash InstanceHash, newStorageID StorageID, newNamespaceID NamespaceID, remote *TierObjectInfo) (*CacheMetadata, error) {
	if err := cdb.checkWritable(); err != nil {
		return nil, err
	}
	var prev CacheMetadata
	err := cdb.db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get(MetaKey(instanceHash))
		if err != nil {
			return errors.Wrap(err, "object metadata not found")
		}
		if err := item.Value(func(val []byte) error {
			return msgpack.Unmarshal(val, &prev)
		}); err != nil {
			return errors.Wrap(err, "failed to unmarshal metadata")
		}

		if prev.Completed.IsZero() {
			return errors.New("cannot relocate an incomplete object")
		}
		if prev.StorageID == newStorageID {
			return errors.New("object already resides on the target storage")
		}
		if newNamespaceID == 0 {
			newNamespaceID = prev.NamespaceID
		}

		// Move the LRU index entry, preserving the access timestamp.  The
		// LRU is keyed by the object's base StorageID (chunk 0's directory
		// for chunked objects), which is what deleteObjectInTxn also uses.
		if !prev.LastAccessTime.IsZero() {
			oldKey := LRUKey(prev.StorageID, prev.NamespaceID, prev.LastAccessTime, instanceHash)
			if err := txn.Delete(oldKey); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
				return errors.Wrap(err, "failed to delete old LRU key")
			}
			newKey := LRUKey(newStorageID, newNamespaceID, prev.LastAccessTime, instanceHash)
			if err := txn.Set(newKey, nil); err != nil {
				return errors.Wrap(err, "failed to set new LRU key")
			}
		}

		updated := prev
		updated.StorageID = newStorageID
		updated.NamespaceID = newNamespaceID
		if prev.LotID != 0 {
			// With lot tracking the bucket is the lot.
			updated.LotID = LotID(newNamespaceID)
		}
		// Recorded atomically with the move, so metadata that names the
		// target always says which copy of the object it means.
		updated.Remote = remote
		// The bucket holds one contiguous blob; drop the chunk layout so the
		// object is a plain single-storage object on the tiering target.
		updated.ChunkSizeCode = ChunkingDisabled
		updated.ChunkLocations = nil
		data, err := msgpack.Marshal(&updated)
		if err != nil {
			return errors.Wrap(err, "failed to marshal relocated metadata")
		}
		return txn.Set(MetaKey(instanceHash), data)
	})
	if err != nil {
		return nil, err
	}
	deltas := objectCountDeltas{}
	deltas.move(&prev, &CacheMetadata{StorageID: newStorageID, NamespaceID: newNamespaceID})
	cdb.applyObjectCountDeltas(deltas)
	return &prev, nil
}

// tierPromoteRetries bounds retries of the promotion transactions on BadgerDB
// write conflicts (they read before writing, so they can race an LRU update).
const tierPromoteRetries = 5

// deleteObjectRetries bounds DeleteObject's retries on write conflicts.
const deleteObjectRetries = 5

// updateWithRetry runs fn in a read-write transaction, retrying a bounded
// number of times on write conflicts.
func (cdb *CacheDB) updateWithRetry(retries int, fn func(txn *badger.Txn) error) error {
	for attempt := 0; ; attempt++ {
		err := cdb.db.Update(fn)
		if err == nil || !errors.Is(err, badger.ErrConflict) || attempt >= retries {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * time.Millisecond)
	}
}

// PromoteObject moves an object resident on the cold tiering target coldID
// back to the local directory localID, keeping the cold copy (see ColdCopy).
// It is the inverse of RelocateObject, done in one transaction so that the
// metadata always names exactly one place the object lives:
//
//   - StorageID becomes localID, with dataKey (a fresh, wrapped DEK) as the
//     key for the local blocks;
//   - the copy on the cold target is recorded in ColdCopy, and Remote cleared;
//     the copy stays charged to the bucket the object had there, which is
//     recorded with it;
//   - the object moves to bucket localNS (zero keeps its bucket), which with
//     lot tracking is the local lot owning its path, where the object
//     counts from now on;
//   - the LRU entry moves to localID and localNS, keeping its timestamp; and
//   - an empty block bitmap is stored.  The object stays Completed -- its
//     content and freshness are unchanged -- so without an explicit bitmap
//     GetBlockState would report every block present.
//
// The caller has already created the local file and charged localID for it,
// to localNS.  The local blocks are filled from the cold copy as they are read.
func (cdb *CacheDB) PromoteObject(instanceHash InstanceHash, coldID, localID StorageID, localNS NamespaceID, dataKey []byte) (*CacheMetadata, error) {
	if err := cdb.checkWritable(); err != nil {
		return nil, err
	}
	empty, err := roaring.New().ToBytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize empty block bitmap")
	}
	var before, updated CacheMetadata
	err = cdb.updateWithRetry(tierPromoteRetries, func(txn *badger.Txn) error {
		meta, err := readMetadataInTxn(txn, instanceHash)
		if err != nil {
			return err
		}
		if meta == nil {
			return errors.New("object metadata not found")
		}
		if meta.StorageID != coldID {
			return errors.Errorf("object is not resident on cold target %d", coldID)
		}
		if meta.Completed.IsZero() || meta.ContentLength <= 0 {
			return errors.New("only a completed, non-empty object can be promoted")
		}
		ns := localNS
		if ns == 0 {
			ns = meta.NamespaceID
		}
		if !meta.LastAccessTime.IsZero() {
			if err := txn.Delete(LRUKey(coldID, meta.NamespaceID, meta.LastAccessTime, instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
				return errors.Wrap(err, "failed to delete old LRU key")
			}
			if err := txn.Set(LRUKey(localID, ns, meta.LastAccessTime, instanceHash), nil); err != nil {
				return errors.Wrap(err, "failed to set new LRU key")
			}
		}
		remote := TierObjectInfo{Size: meta.ContentLength}
		if meta.Remote != nil {
			remote = *meta.Remote
		}
		before = *meta
		updated = *meta
		updated.StorageID = localID
		updated.NamespaceID = ns
		if meta.LotID != 0 {
			// With lot tracking the bucket is the lot.
			updated.LotID = LotID(ns)
		}
		updated.DataKey = dataKey
		updated.Remote = nil
		// The target stays charged for the copy where the upload charged it.
		updated.ColdCopy = &ColdCopy{StorageID: coldID, Remote: remote, NamespaceID: meta.NamespaceID}
		updated.ChunkSizeCode = ChunkingDisabled
		updated.ChunkLocations = nil
		data, err := msgpack.Marshal(&updated)
		if err != nil {
			return errors.Wrap(err, "failed to marshal promoted metadata")
		}
		if err := txn.Set(MetaKey(instanceHash), data); err != nil {
			return err
		}
		return txn.Set(StateKey(instanceHash), empty)
	})
	if err != nil {
		return nil, err
	}
	deltas := objectCountDeltas{}
	deltas.move(&before, &updated)
	cdb.applyObjectCountDeltas(deltas)
	return &updated, nil
}

// DropColdCopy forgets the cold copy a promoted object kept on target coldID,
// because that copy is gone or no longer the one the cache uploaded.  The
// object itself stays local.  Returns false when the metadata no longer
// records such a copy (the object was deleted, demoted, or already dropped
// it), in which case the caller has nothing to release.
func (cdb *CacheDB) DropColdCopy(instanceHash InstanceHash, coldID StorageID, expect TierObjectInfo) (*CacheMetadata, bool, error) {
	if err := cdb.checkWritable(); err != nil {
		return nil, false, err
	}
	var dropped *CacheMetadata
	err := cdb.updateWithRetry(tierPromoteRetries, func(txn *badger.Txn) error {
		dropped = nil
		meta, err := readMetadataInTxn(txn, instanceHash)
		if err != nil || meta == nil || !meta.keptColdCopy(coldID, expect) {
			return err
		}
		updated := *meta
		updated.ColdCopy = nil
		// A promotion still missing blocks keeps its completion time only
		// because the cold copy could supply them.  Without that copy it is
		// an ordinary partly cached object, whose missing blocks come from
		// the origin, so it is no longer Completed.  The completion time
		// dated the content, and still dates it for freshness.
		partial, err := partlyPresentInTxn(txn, instanceHash, meta.ContentLength)
		if err != nil {
			return err
		}
		if partial && !updated.Completed.IsZero() {
			if updated.LastValidated.IsZero() {
				updated.LastValidated = updated.Completed
			}
			updated.Completed = time.Time{}
		}
		data, err := msgpack.Marshal(&updated)
		if err != nil {
			return errors.Wrap(err, "failed to marshal metadata")
		}
		if err := txn.Set(MetaKey(instanceHash), data); err != nil {
			return err
		}
		// Without its cold copy, nothing will finish the background fill.
		_ = txn.Delete(TierPromoteKey(instanceHash))
		dropped = meta
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return dropped, dropped != nil, nil
}

// partlyPresentInTxn reports whether an object has an explicit block bitmap
// that is missing some of its blocks.  A complete object has none: its bitmap
// is removed once the last block arrives (see BlockWriter.completeIfWhole).
func partlyPresentInTxn(txn *badger.Txn, instanceHash InstanceHash, contentLength int64) (bool, error) {
	item, err := txn.Get(StateKey(instanceHash))
	if errors.Is(err, badger.ErrKeyNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var present uint64
	err = item.Value(func(val []byte) error {
		bitmap := roaring.New()
		if _, err := bitmap.FromBuffer(val); err != nil {
			return err
		}
		present = bitmap.GetCardinality()
		return nil
	})
	if err != nil {
		return false, errors.Wrap(err, "failed to read block state")
	}
	return present < uint64(CalculateBlockCount(contentLength)), nil
}

// MarkCompleted records that every block of an object is present, at t,
// unless its record already has a completion time -- one being repaired, or
// promoted back from a cold tiering target, keeps it: it dates the content,
// and freshness falls back to it for an object never revalidated.  The
// record is read in the same transaction, not taken from a writer's copy of
// it, which may predate the completion time being cleared (see
// DropColdCopy).  Nothing is written for an object that has no record.
// Returns the object's completion time.
func (cdb *CacheDB) MarkCompleted(instanceHash InstanceHash, t time.Time) (time.Time, error) {
	if err := cdb.checkWritable(); err != nil {
		return time.Time{}, err
	}
	// As many retries as a metadata merge gets: a completion races every
	// other writer of the record.
	const markCompletedRetries = 20
	var completed time.Time
	err := cdb.updateWithRetry(markCompletedRetries, func(txn *badger.Txn) error {
		completed = time.Time{}
		meta, err := readMetadataInTxn(txn, instanceHash)
		if err != nil || meta == nil {
			return err
		}
		if !meta.Completed.IsZero() {
			completed = meta.Completed
			return nil
		}
		meta.Completed = t
		data, err := msgpack.Marshal(meta)
		if err != nil {
			return errors.Wrap(err, "failed to marshal metadata")
		}
		completed = t
		return txn.Set(MetaKey(instanceHash), data)
	})
	return completed, err
}

// SetTierPromoteIntent records that a promoted object's background copy has
// started; see PrefixTierPromote.  A blind write, so it cannot conflict.
func (cdb *CacheDB) SetTierPromoteIntent(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	val := make([]byte, 8)
	binary.BigEndian.PutUint64(val, uint64(time.Now().UnixNano()))
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Set(TierPromoteKey(instanceHash), val)
	})
}

// DeleteTierPromoteIntent removes a promotion intent.
func (cdb *CacheDB) DeleteTierPromoteIntent(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		err := txn.Delete(TierPromoteKey(instanceHash))
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		return err
	})
}

// DeleteTierPromoteIntentIfUnchanged removes a promotion intent, as
// DeleteTierPromoteIntent does, but only if the object's record is still the
// one seen -- in the same place with the same data key, or still absent --
// and reports whether it did.  It is for a caller that judged the intent
// stale from that record, read earlier: a promotion committed since gives
// the object a new local life, whose background copy's intent is not stale.
// The record is read in the same transaction as the delete, so a promotion
// committing in between makes the transaction conflict and look again.
func (cdb *CacheDB) DeleteTierPromoteIntentIfUnchanged(instanceHash InstanceHash, seen *CacheMetadata) (bool, error) {
	if err := cdb.checkWritable(); err != nil {
		return false, err
	}
	deleted := false
	err := cdb.updateWithRetry(tierPromoteRetries, func(txn *badger.Txn) error {
		deleted = false
		meta, err := readMetadataInTxn(txn, instanceHash)
		if err != nil {
			return err
		}
		if (meta == nil) != (seen == nil) ||
			meta != nil && (meta.StorageID != seen.StorageID || !bytes.Equal(meta.DataKey, seen.DataKey)) {
			return nil
		}
		if err := txn.Delete(TierPromoteKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

// ListTierPromoteIntents returns the hashes of every object with a promotion
// intent.  They exist only for background copies interrupted by a restart, so
// the list is short.
func (cdb *CacheDB) ListTierPromoteIntents() ([]InstanceHash, error) {
	var hashes []InstanceHash
	err := cdb.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = []byte(PrefixTierPromote)
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			hashes = append(hashes, InstanceHash(it.Item().Key()[len(PrefixTierPromote):]))
		}
		return nil
	})
	return hashes, err
}

// --- Bulk Operations ---

// deleteObjectInTxn removes all DB keys for a cached object within an
// existing transaction.  It returns the decoded metadata (if present) so
// the caller can decide what to do with filesystem files and usage
// counters.  The caller is responsible for usage adjustments — this
// function does NOT modify usage counters.
//
// salt is required to recompute the ObjectHash from SourceURL for
// ETag-table cleanup.
func deleteObjectInTxn(txn *badger.Txn, salt []byte, instanceHash InstanceHash) (*CacheMetadata, error) {
	meta, err := readMetadataInTxn(txn, instanceHash)
	if err != nil {
		return nil, err
	}
	return deleteObjectWithMetaInTxn(txn, salt, instanceHash, meta)
}

// readMetadataInTxn decodes an object's metadata record inside an existing
// transaction.  A missing or undecodable record yields (nil, nil): the object
// still has keys and files worth reclaiming, and the deletion path is written
// to proceed without metadata.  Only a genuine read failure is an error.
func readMetadataInTxn(txn *badger.Txn, instanceHash InstanceHash) (*CacheMetadata, error) {
	item, err := txn.Get(MetaKey(instanceHash))
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "failed to get metadata for deletion")
	}
	var meta CacheMetadata
	if err := item.Value(func(val []byte) error {
		return msgpack.Unmarshal(val, &meta)
	}); err != nil {
		log.Warnf("Failed to unmarshal metadata during object deletion: %v", err)
		return nil, nil
	}
	return &meta, nil
}

// deleteObjectWithMetaInTxn is deleteObjectInTxn for a caller that has already
// decoded the object's metadata.
//
// Every phase of EvictByLRU but the plain LRU walk reads that record first, to
// decide whether the object touches the storage directory being freed.  Passing
// it in spares a second Get and a second msgpack decode of the same key inside
// the same transaction -- BadgerDB does not memoize reads, so it really is a
// repeat of both.
//
// known may be nil, meaning there is no usable metadata for the object; the
// keys that do not depend on it are still removed.
func deleteObjectWithMetaInTxn(txn *badger.Txn, salt []byte, instanceHash InstanceHash, known *CacheMetadata) (*CacheMetadata, error) {
	var meta CacheMetadata
	hasMetadata := known != nil
	if hasMetadata {
		meta = *known
	}

	// Delete LRU entry using metadata (before deleting metadata)
	if hasMetadata && !meta.LastAccessTime.IsZero() {
		lruKey := LRUKey(meta.StorageID, meta.NamespaceID, meta.LastAccessTime, instanceHash)
		if err := txn.Delete(lruKey); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return nil, errors.Wrap(err, "failed to delete LRU key")
		}
	}

	// Clean up ETag table if this was the latest version.
	//
	// ObjectHash is derived from SourceURL + salt rather than stored
	// redundantly in metadata.  The record is needed anyway -- for the LRU key
	// above and for the caller's usage accounting -- so this costs one HMAC
	// and one read of the e: key, not a metadata lookup of its own.
	//
	// The e: entry is deleted only when it names the version being removed;
	// an older version going away must leave the pointer to the current one
	// alone.  That comparison has to decode the entry (see decodeETagEntry) --
	// the raw value carries an 8-byte timestamp prefix, so comparing it to
	// meta.ETag byte-for-byte matches nothing and would leave a dangling e:
	// key behind for every object the cache ever evicts.
	if hasMetadata && meta.SourceURL != "" {
		objectHash := ComputeObjectHash(salt, meta.SourceURL)
		etagItem, err := txn.Get(ETagKey(objectHash))
		if err == nil {
			var currentETag string
			err = etagItem.Value(func(val []byte) error {
				currentETag, _ = decodeETagEntry(val)
				return nil
			})
			if err == nil && currentETag == meta.ETag {
				if err := txn.Delete(ETagKey(objectHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
					log.Warnf("Failed to delete ETag entry for %s: %v", objectHash, err)
				}
			}
		}
	}

	// Delete metadata
	if err := txn.Delete(MetaKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return nil, err
	}

	// Delete block state
	if err := txn.Delete(StateKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return nil, err
	}

	// Delete inline data if stored inline
	if hasMetadata && meta.IsInline() {
		if err := txn.Delete(InlineKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return nil, err
		}
	}

	// Delete purge-first marker, redirect-hold stamp, and the tiering upload
	// intent if present (best-effort, ignore not-found) -- with one
	// exception for the intent.
	//
	// Dropping an intent for an upload still in flight is safe and
	// necessary: an intent outliving its object would make the tiering
	// consistency sweep skip that hash in both directions, on the assumption
	// that the uploader owns it, and the uploader detects the deletion when
	// its relocation fails and cleans up the remote copy itself.
	//
	// An intent whose relocation has committed is different, and is kept.
	// It exists only because the object's *local* copy was still under a
	// reader when it was tiered, and it is the only remaining record of that
	// copy's layout: this deletion removes the remote copy and refunds the
	// target, since the metadata names only the target by now, but never
	// sees the local files or their charge.  Dropping the intent here leaked
	// both until the daily data scan.  The tiering uploader's release loop
	// clears it as soon as the reader lets go.
	_ = txn.Delete(PurgeFirstKey(instanceHash))
	_ = txn.Delete(RedirectHoldKey(instanceHash))
	_ = txn.Delete(TierPromoteKey(instanceHash))
	if !tierIntentRelocatedInTxn(txn, instanceHash) {
		_ = txn.Delete(TierUploadIntentKey(instanceHash))
	}

	// Likewise the append-in-flight marker: whatever removed the object also
	// removed the thing the marker exists to let us reclaim.
	_ = txn.Delete(AppendIntentKey(instanceHash))

	if hasMetadata {
		return &meta, nil
	}
	return nil, nil
}

// DeleteObject removes all data for a cached object.
// Uses metadata to compute exact LRU key for efficient deletion.
// Also cleans up ETag table, purge-first marker, and adjusts usage
// counters.  Usage is decremented via AddUsage after the transaction
// commits so that the write cannot conflict.
//
// The transaction reads the object's record before deleting it, so it
// conflicts with a concurrent write to the record -- a read stamping the
// object's access time, for one -- and is retried: the retry deletes
// whatever the record says then.
func (cdb *CacheDB) DeleteObject(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	var meta *CacheMetadata
	err := cdb.updateWithRetry(deleteObjectRetries, func(txn *badger.Txn) error {
		var txnErr error
		meta, txnErr = deleteObjectInTxn(txn, cdb.Salt(), instanceHash)
		return txnErr
	})
	if err != nil {
		return err
	}
	if meta != nil {
		deltas := objectCountDeltas{}
		deltas.move(meta, nil)
		cdb.applyObjectCountDeltas(deltas)
		// Deduct the on-disk size (content + per-block MAC overhead)
		// to match what was charged in InitDiskStorage / AllocateChunk.
		// Inline objects have no MAC overhead.
		for key, bytes := range meta.UsageByBucket() {
			if err := cdb.AddUsage(key.StorageID, key.NamespaceID, -bytes); err != nil {
				log.Warnf("Failed to decrease usage for storage %d namespace %d: %v",
					key.StorageID, key.NamespaceID, err)
			}
		}
	}
	return nil
}

// evictedObject holds the information needed to clean up the filesystem
// after the DB transaction commits.
type evictedObject struct {
	instanceHash   InstanceHash
	storageID      StorageID
	contentLen     int64
	namespaceID    NamespaceID
	chunkSizeCode  ChunkSizeCode   // For chunked objects
	chunkLocations []ChunkLocation // Locations of chunks 1, 2, ...
	// sourceURL and etag name the object, for withdrawing it from a
	// shared-filesystem target's names view.
	sourceURL string
	etag      string
	// coldCopy is the retained cold copy that went with a deleted object,
	// and so has to be removed from its target too.  Nil when there was
	// none, and for a demoted object, whose cold copy is now the object.
	coldCopy *ColdCopy
	// demotedTo is the cold target a demoted object was pointed back at
	// (see EvictOptions.ColdTarget); zero for an object that was deleted.
	// Only the local copy described above is gone.
	demotedTo StorageID
}

// layout reconstructs the parts of the object's metadata that say where its
// bytes were and what they were charged, for cleanup after the transaction.
func (e *evictedObject) layout() *CacheMetadata {
	return &CacheMetadata{
		StorageID:      e.storageID,
		ContentLength:  e.contentLen,
		NamespaceID:    e.namespaceID,
		ChunkSizeCode:  e.chunkSizeCode,
		ChunkLocations: e.chunkLocations,
		SourceURL:      e.sourceURL,
		ETag:           e.etag,
		ColdCopy:       e.coldCopy,
	}
}

// demoteVerdict is a demotion hook's answer about one eviction candidate.
type demoteVerdict int

const (
	// demoteNo: the object cannot be demoted; evict it normally.
	demoteNo demoteVerdict = iota
	// demoteQueued: the object was handed to the uploader, which will move
	// it to a cold target and release the local copy.  The pass counts its
	// bytes as freed and leaves it in place.
	demoteQueued
	// demotePending: an earlier pass already handed the object over.  It is
	// left alone and counts for nothing, since its bytes were counted then.
	demotePending
)

// EvictOptions tunes an eviction pass.  The zero value evicts by deletion
// only, as before cold tiering.
type EvictOptions struct {
	// Skip, when non-nil, is consulted for every candidate; returning true
	// leaves the object in place.  It is how a caller protects objects that
	// must not disappear right now -- see StorageManager.EvictByLRU, which
	// uses it to spare objects under a live reader.  A skipped object is
	// not counted against maxObjects, because skipping frees nothing and
	// counting it would let eviction report a full batch while returning
	// under target.
	Skip func(InstanceHash) bool

	// Retain, when non-nil, is consulted for every candidate that Skip
	// does not spare; returning true leaves the object in place for as
	// long as the caller needs it, which may be days -- an archive's
	// pinned copies, say.  Such objects would collect at the head of the
	// LRU index and use up the skip budget on every pass, so the LRU walk
	// instead gives a retained object the access time RetainedAt, which
	// moves it behind the objects it was blocking, and counts it in
	// EvictResult.Retained rather than against the skip budget.  At most
	// evictionSkipBudget objects are moved per pass, so that a pass stays
	// bounded.  A purge-first candidate that is retained is skipped.
	Retain func(InstanceHash) bool

	// RetainedAt is the access time the LRU walk gives a retained object.
	// The walk ends at the first object last accessed at or after it, so
	// that a caller who evicts in several passes with the same RetainedAt
	// never walks the objects it has already moved.  It must be set when
	// Retain is.
	RetainedAt time.Time

	// ColdTarget, when non-nil, reports whether a storage ID is a cold
	// tiering target.  The LRU walk then demotes, rather than deletes, an
	// object that was promoted from such a target and kept its copy there:
	// the object is pointed back at that copy within the eviction
	// transaction, and only its local bytes are released.
	ColdTarget func(StorageID) bool

	// Demote, when non-nil, is offered every other LRU candidate before it
	// is deleted, with its metadata, and may take it for demotion by upload
	// instead.  It runs inside the eviction transaction, so it must not
	// block or touch the database.
	Demote func(InstanceHash, *CacheMetadata) demoteVerdict

	// Claim, when non-nil, is called with each object, inside the
	// transaction, just before it is deleted, or pointed back at its kept
	// cold copy, which ends its local life just the same.
	// StorageManager.EvictByLRU uses it to shut the object's writers out
	// (see instanceFences).  It may be called for an object whose deletion
	// then fails, or whose transaction does not commit.  An object handed
	// to Demote is not claimed: nothing of it is deleted in this pass.
	Claim func(InstanceHash)
}

// EvictResult reports what one eviction pass did.
type EvictResult struct {
	// Evicted lists the objects removed from their storage target, whether
	// deleted or demoted to a retained cold copy.  Their records are already
	// gone or rewritten; the caller removes the bytes.
	Evicted []evictedObject
	// Skipped counts candidates left in place because they are protected.
	Skipped int
	// Retained counts candidates left in place because EvictOptions.Retain
	// kept them, and moved behind the others in the LRU index.
	Retained int
	// Queued counts candidates handed to EvictOptions.Demote, and
	// QueuedBytes what they hold on the storage being evicted; that space is
	// freed once the upload finishes.
	Queued      int
	QueuedBytes int64
}

// demoteToColdCopyInTxn points a promoted object back at the cold copy it
// kept, the inverse of PromoteObject.  The object becomes resident on the cold
// target again exactly as it was before it was promoted, in the bucket the
// copy is charged to there (see ColdCopy.NamespaceID); the object's LRU entry
// and record move to it.  Its local bytes are left for the caller to release:
// meta is the local layout they had.  Returns the demoted record.
func demoteToColdCopyInTxn(txn *badger.Txn, instanceHash InstanceHash, meta *CacheMetadata) (*CacheMetadata, error) {
	cold := meta.ColdCopy
	if cold == nil {
		return nil, errors.New("object has no cold copy to demote to")
	}
	bucket := meta.coldCopyBucket()
	if !meta.LastAccessTime.IsZero() {
		if err := txn.Delete(LRUKey(meta.StorageID, meta.NamespaceID, meta.LastAccessTime, instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return nil, errors.Wrap(err, "failed to delete old LRU key")
		}
		if err := txn.Set(LRUKey(cold.StorageID, bucket, meta.LastAccessTime, instanceHash), nil); err != nil {
			return nil, errors.Wrap(err, "failed to set new LRU key")
		}
	}
	updated := *meta
	remote := cold.Remote
	updated.StorageID = cold.StorageID
	updated.NamespaceID = bucket
	if meta.LotID != 0 {
		// With lot tracking the bucket is the lot.
		updated.LotID = LotID(bucket)
	}
	updated.Remote = &remote
	updated.ColdCopy = nil
	updated.ChunkSizeCode = ChunkingDisabled
	updated.ChunkLocations = nil
	data, err := msgpack.Marshal(&updated)
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal demoted metadata")
	}
	if err := txn.Set(MetaKey(instanceHash), data); err != nil {
		return nil, err
	}
	// The local block bitmap described the local copy, which is going; a
	// partly promoted object has one, and a completed one has none.
	if err := txn.Delete(StateKey(instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return nil, err
	}
	// Nothing is promoting it any more.
	_ = txn.Delete(TierPromoteKey(instanceHash))
	return &updated, nil
}

// evictionSkipBudget bounds how many protected objects the LRU walk (phases 2
// and 3) will step over before giving up.
//
// A skipped object frees nothing, so without a bound a long run of protected
// objects at the head of the LRU index would turn a bounded eviction into a
// full index scan.  Reaching this budget means something pathological is
// happening -- readers do not normally accumulate on the least-recently-used
// objects -- so the right response is to stop and let the next pass retry,
// not to keep scanning.
//
// The budget deliberately does NOT gate the purge-first drain.  That phase
// walks the pf: index, which is not the LRU order but an explicit list an
// operator (or the emergency low-space purge) asked to be removed; its length
// is bounded by that request, and stopping it because unrelated LRU candidates
// were pinned would silently ignore the admin evict API.
const evictionSkipBudget = 1024

// EvictByLRU evicts objects from a storage+namespace combination, draining
// purge-first items before walking the regular LRU index — all within a
// single BadgerDB transaction.
//
// Eviction stops when either maxObjects have been removed or maxBytes of
// content has been freed — whichever comes first.  A value of 0 for
// either limit means "no limit on that dimension".  The method is allowed
// to go one object over the byte threshold so that progress is always
// made even when only large objects remain.
//
// opts (nil for the defaults) protects objects and enables cold-tier
// demotion; see EvictOptions.  Demotion applies only to the LRU walk: a
// purge-first marker is an explicit request to remove the object, and is
// honoured by deleting every copy of it.
func (cdb *CacheDB) EvictByLRU(storageID StorageID, namespaceID NamespaceID, maxObjects int, maxBytes int64, opts *EvictOptions) (EvictResult, error) {
	if err := cdb.checkWritable(); err != nil {
		return EvictResult{}, err
	}
	if opts == nil {
		opts = &EvictOptions{}
	}
	if opts.Retain != nil && opts.RetainedAt.IsZero() {
		withTime := *opts
		withTime.RetainedAt = time.Now()
		opts = &withTime
	}

	var res EvictResult
	// lruSkipped counts skips charged against evictionSkipBudget; pfSkipped
	// counts purge-first skips, which are reported but never end a pass.
	// retained counts the objects moved behind the others; see
	// EvictOptions.Retain.
	var lruSkipped, pfSkipped, retained int
	usageDeltas := make(map[StorageUsageKey]int64)
	countDeltas := objectCountDeltas{}

	skipBudget := evictionSkipBudget
	if cdb.skipBudget > 0 {
		skipBudget = cdb.skipBudget
	}
	// The LRU walk needs each candidate's metadata up front when it may
	// demote rather than delete.
	demoting := opts.ColdTarget != nil || opts.Demote != nil

	err := cdb.db.Update(func(txn *badger.Txn) error {
		var freedBytes int64

		// --- helper: returns true when the caller's targets are met ---
		quotaReached := func() bool {
			if maxObjects > 0 && len(res.Evicted)+res.Queued >= maxObjects {
				return true
			}
			if maxBytes > 0 && freedBytes >= maxBytes {
				return true
			}
			return false
		}

		// --- helper: returns true when the LRU walk should stop ---
		limitReached := func() bool {
			return lruSkipped >= skipBudget || retained >= skipBudget || quotaReached()
		}

		// --- helper: reports whether the LRU walk has reached the objects
		// it moved, or that were used since; see EvictOptions.RetainedAt ---
		walkedPast := func(accessed time.Time) bool {
			return opts.Retain != nil && !accessed.Before(opts.RetainedAt)
		}

		// --- helper: remove one object by hash, record results ---
		//
		// known is the object's metadata when the caller has already read it,
		// and nil when it has not — in which case the record is read here.
		// allowDemote is false for purge-first candidates, which are not
		// in the LRU walk.
		evictOne := func(hash InstanceHash, known *CacheMetadata, skipCounter *int, allowDemote bool) error {
			// Checked before the metadata read: a protected object is not
			// going anywhere this pass, so there is nothing to learn about it.
			if opts.Skip != nil && opts.Skip(hash) {
				*skipCounter++
				return nil
			}
			if opts.Retain != nil && opts.Retain(hash) {
				if !allowDemote {
					*skipCounter++
					return nil
				}
				retained++
				return touchInTxn(txn, hash, opts.RetainedAt)
			}
			// Objects with a recently issued pre-signed URL are protected the
			// same way: a client may still be downloading directly from the
			// bucket.  Counts against the skip budget so a namespace full of
			// held objects cannot spin the LRU walk.
			if cdb.redirectHeldInTxn(txn, hash) {
				log.Debugf("Skipping eviction of %s: pre-signed URL issued within hold window", hash)
				*skipCounter++
				return nil
			}

			if allowDemote && demoting {
				if known == nil {
					var err error
					if known, err = readMetadataInTxn(txn, hash); err != nil {
						return err
					}
				}
				if known != nil {
					demoted, err := cdb.tryDemoteInTxn(txn, storageID, hash, known, opts, &res, usageDeltas, countDeltas)
					if err != nil {
						log.Warnf("Failed to demote object %s during eviction: %v", hash, err)
						return nil
					}
					if demoted > 0 {
						freedBytes += demoted
					}
					if demoted != 0 {
						return nil
					}
				}
			}

			if opts.Claim != nil {
				opts.Claim(hash)
			}
			var meta *CacheMetadata
			var err error
			if known != nil {
				meta, err = deleteObjectWithMetaInTxn(txn, cdb.Salt(), hash, known)
			} else {
				meta, err = deleteObjectInTxn(txn, cdb.Salt(), hash)
			}
			if err != nil {
				log.Warnf("Failed to delete object %s during eviction: %v", hash, err)
				return nil
			}
			if meta == nil {
				return nil
			}
			countDeltas.move(meta, nil)
			res.Evicted = append(res.Evicted, evictedObject{
				instanceHash:   hash,
				storageID:      meta.StorageID,
				contentLen:     meta.ContentLength,
				namespaceID:    meta.NamespaceID,
				chunkSizeCode:  meta.ChunkSizeCode,
				chunkLocations: meta.ChunkLocations,
				sourceURL:      meta.SourceURL,
				etag:           meta.ETag,
				coldCopy:       meta.ColdCopy,
			})
			// Refund every copy the object was charged for: each directory
			// holding a chunk, and a retained cold copy's target, each in
			// the bucket it was charged to.
			for key, bytes := range meta.UsageByBucket() {
				usageDeltas[key] -= bytes
			}
			if meta.StorageID == StorageIDInline {
				freedBytes += meta.ContentLength
			} else {
				freedBytes += CalculateFileSize(meta.ContentLength)
			}
			return nil
		}

		// objectUsesDir reports whether an object touches the given
		// storage directory — either as its base or via any chunk.
		objectUsesDir := func(meta *CacheMetadata, sid StorageID) bool {
			if meta.StorageID == sid {
				return true
			}
			for _, loc := range meta.ChunkLocations {
				if loc.StorageID == sid {
					return true
				}
			}
			return false
		}

		// Phase 1: drain purge-first items for this storageID.
		// Walk the pf: prefix; for each item whose metadata matches
		// the requested storageID (base or chunk), evict it immediately.
		{
			pfPrefix := []byte(PrefixPurgeFirst)
			itOpts := badger.DefaultIteratorOptions
			itOpts.PrefetchValues = false

			it := txn.NewIterator(itOpts)
			defer it.Close()

			for it.Seek(pfPrefix); it.ValidForPrefix(pfPrefix); it.Next() {
				// Only the caller's own targets end this phase; the skip
				// budget is reserved for the LRU walk below.
				if quotaReached() {
					break
				}
				keyStr := string(it.Item().Key())
				hash := InstanceHash(keyStr[len(PrefixPurgeFirst):])
				if hash == "" {
					continue
				}

				// Peek at metadata to check storageID.  The same record
				// decides what has to be deleted, so it is handed to
				// evictOne rather than read again.
				meta, err := readMetadataInTxn(txn, hash)
				if err != nil {
					return err
				}
				if meta == nil {
					// Nothing this marker can act on -- the object is gone,
					// or its record does not decode and the consistency
					// checker owns it.  Either way the marker is stale.
					_ = txn.Delete(it.Item().KeyCopy(nil))
					continue
				}
				if !objectUsesDir(meta, storageID) {
					continue
				}

				if err := evictOne(hash, meta, &pfSkipped, false); err != nil {
					return err
				}
			}
		}

		// Phase 2: walk the LRU index for the requested storage+namespace.
		// This finds objects whose base (chunk 0) is in storageID.
		if !limitReached() {
			lruPrefix := []byte(fmt.Sprintf("%s%d:%d:", PrefixLRU, storageID, namespaceID))
			itOpts := badger.DefaultIteratorOptions
			itOpts.PrefetchValues = false

			it := txn.NewIterator(itOpts)
			defer it.Close()

			for it.Seek(lruPrefix); it.ValidForPrefix(lruPrefix); it.Next() {
				_, _, accessed, hash, err := ParseLRUKey(it.Item().Key())
				if err != nil {
					continue
				}
				if walkedPast(accessed) {
					break
				}
				// This phase has no reason of its own to read the record:
				// the LRU key already says the object's base chunk is in
				// this storage+namespace.
				if err := evictOne(hash, nil, &lruSkipped, true); err != nil {
					return err
				}
				if limitReached() {
					break
				}
			}
		}

		// Phase 3: cross-directory scan for chunked objects.
		// If Phase 2 was not sufficient, scan ALL LRU entries for
		// the requested namespace.  For each candidate whose base
		// lives in another directory, check whether any of its chunk
		// locations reference storageID.  Skip entries that were
		// already evicted in Phase 2 (their metadata will be gone).
		if !limitReached() {
			nsLRUPrefix := fmt.Appendf(nil, "%s", PrefixLRU)
			itOpts := badger.DefaultIteratorOptions
			itOpts.PrefetchValues = false

			it := txn.NewIterator(itOpts)
			defer it.Close()

			for it.Seek(nsLRUPrefix); it.ValidForPrefix(nsLRUPrefix); it.Next() {
				if limitReached() {
					break
				}
				lruSID, lruNS, accessed, hash, err := ParseLRUKey(it.Item().Key())
				if err != nil {
					continue
				}
				if walkedPast(accessed) {
					continue
				}
				// Skip the namespace we already scanned in Phase 2,
				// or different namespaces.
				if lruNS != namespaceID {
					continue
				}
				if lruSID == storageID {
					continue // already covered by Phase 2
				}

				// Peek at metadata to check chunk locations.  As in phase 1,
				// the record read here is the one the deletion needs.
				meta, err := readMetadataInTxn(txn, hash)
				if err != nil {
					return err
				}
				if meta == nil {
					continue
				}
				if !meta.IsChunked() {
					continue
				}
				if !objectUsesDir(meta, storageID) {
					continue
				}
				if err := evictOne(hash, meta, &lruSkipped, true); err != nil {
					return err
				}
			}
		}

		return nil
	})

	// Apply accumulated usage decrements via MergeOperator (outside
	// the eviction transaction so they cannot cause conflicts).  A pass
	// that failed to commit changed nothing, so there is nothing to refund.
	if err == nil {
		for key, delta := range usageDeltas {
			if aErr := cdb.AddUsage(key.StorageID, key.NamespaceID, delta); aErr != nil {
				log.Warnf("Failed to decrease usage for storage %d namespace %d: %v",
					key.StorageID, key.NamespaceID, aErr)
			}
		}
	}
	if err == nil {
		cdb.applyObjectCountDeltas(countDeltas)
	}

	res.Skipped = lruSkipped + pfSkipped
	res.Retained = retained
	return res, err
}

// touchInTxn gives an object the access time at, moving its entry in the LRU
// index to match.
func touchInTxn(txn *badger.Txn, instanceHash InstanceHash, at time.Time) error {
	meta, err := readMetadataInTxn(txn, instanceHash)
	if err != nil || meta == nil {
		return err
	}
	if !meta.LastAccessTime.IsZero() {
		if err := txn.Delete(LRUKey(meta.StorageID, meta.NamespaceID, meta.LastAccessTime, instanceHash)); err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
			return errors.Wrap(err, "failed to delete old LRU key")
		}
	}
	if err := txn.Set(LRUKey(meta.StorageID, meta.NamespaceID, at, instanceHash), nil); err != nil {
		return errors.Wrap(err, "failed to set new LRU key")
	}
	meta.LastAccessTime = at
	data, err := msgpack.Marshal(meta)
	if err != nil {
		return errors.Wrap(err, "failed to marshal metadata")
	}
	return txn.Set(MetaKey(instanceHash), data)
}

// tryDemoteInTxn demotes an eviction candidate instead of deleting it, when
// the options allow it: an object with a retained cold copy is pointed back at
// that copy right here, and any other is offered to opts.Demote.  It returns
// the bytes the demotion frees on the storage being evicted, or 0 when the
// object was not demoted and should be deleted.  A candidate already queued
// by an earlier pass is not demoted again and not deleted either; it reports
// -1, which frees nothing.
func (cdb *CacheDB) tryDemoteInTxn(txn *badger.Txn, storageID StorageID, hash InstanceHash, meta *CacheMetadata, opts *EvictOptions,
	res *EvictResult, usageDeltas map[StorageUsageKey]int64, countDeltas objectCountDeltas) (int64, error) {
	if meta.ColdCopy != nil {
		if opts.ColdTarget == nil || !opts.ColdTarget(meta.ColdCopy.StorageID) {
			return 0, nil // the copy's target is not a configured cold target; delete both
		}
		// The local life of the object ends here, as for a deletion: its
		// writers are shut out before its record is rewritten.
		if opts.Claim != nil {
			opts.Claim(hash)
		}
		demoted, err := demoteToColdCopyInTxn(txn, hash, meta)
		if err != nil {
			return 0, err
		}
		// The object now counts where it lives again: on the cold target,
		// in its copy's bucket.
		countDeltas.move(meta, demoted)
		res.Evicted = append(res.Evicted, evictedObject{
			instanceHash:   hash,
			storageID:      meta.StorageID,
			contentLen:     meta.ContentLength,
			namespaceID:    meta.NamespaceID,
			chunkSizeCode:  meta.ChunkSizeCode,
			chunkLocations: meta.ChunkLocations,
			demotedTo:      meta.ColdCopy.StorageID,
		})
		// Only the local copy is released, from the object's local bucket;
		// the cold target was charged for its copy all along.
		var freed int64
		for sid, bytes := range meta.ResidentBytes() {
			usageDeltas[StorageUsageKey{StorageID: sid, NamespaceID: meta.NamespaceID}] -= bytes
			freed += bytes
		}
		return max(freed, 1), nil
	}
	if opts.Demote == nil {
		return 0, nil
	}
	switch opts.Demote(hash, meta) {
	case demoteQueued:
		// What it frees here is what it holds on this storage: a chunked
		// object may hold more elsewhere.
		size := meta.PerDirectoryBytes()[storageID]
		res.Queued++
		res.QueuedBytes += size
		return max(size, 1), nil
	case demotePending:
		return -1, nil
	}
	return 0, nil
}

// badgerLogger adapts Pelican's logrus to BadgerDB's logger interface
type badgerLogger struct {
	log *log.Entry
}

func newBadgerLogger() *badgerLogger {
	return &badgerLogger{log: log.WithField("component", "BadgerDB")}
}

func (l *badgerLogger) Errorf(format string, args ...interface{}) {
	l.log.Errorf(format, args...)
}

func (l *badgerLogger) Warningf(format string, args ...interface{}) {
	l.log.Warnf(format, args...)
}

func (l *badgerLogger) Infof(format string, args ...interface{}) {
	l.log.Debugf(format, args...)
}

func (l *badgerLogger) Debugf(format string, args ...interface{}) {
	l.log.Tracef(format, args...)
}

// Verify badgerLogger satisfies the interface
var _ badger.Logger = (*badgerLogger)(nil)

// ScanMetadata iterates over all metadata entries
func (cdb *CacheDB) ScanMetadata(fn func(instanceHash InstanceHash, meta *CacheMetadata) error) error {
	return cdb.ScanMetadataFrom("", fn)
}

// ScanMetadataFrom scans metadata starting from the given instanceHash (empty string = start from beginning)
func (cdb *CacheDB) ScanMetadataFrom(startKey InstanceHash, fn func(instanceHash InstanceHash, meta *CacheMetadata) error) error {
	return cdb.db.View(func(txn *badger.Txn) error {
		prefix := []byte(PrefixMeta)
		opts := badger.DefaultIteratorOptions

		it := txn.NewIterator(opts)
		defer it.Close()

		// Seek to the starting position
		seekKey := prefix
		if startKey != "" {
			seekKey = MetaKey(startKey)
		}

		for it.Seek(seekKey); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			key := string(item.Key())
			instanceHash := InstanceHash(key[len(PrefixMeta):])

			// Skip the start key itself if resuming (we already processed it)
			if startKey != "" && instanceHash == startKey {
				continue
			}

			var meta CacheMetadata
			err := item.Value(func(val []byte) error {
				return msgpack.Unmarshal(val, &meta)
			})
			if err != nil {
				log.Warnf("Failed to unmarshal metadata for %s: %v", instanceHash, err)
				continue
			}

			if err := fn(instanceHash, &meta); err != nil {
				return err
			}
		}
		return nil
	})
}

// HasMetadata checks if metadata exists for a file
func (cdb *CacheDB) HasMetadata(instanceHash InstanceHash) (bool, error) {
	var exists bool
	err := cdb.db.View(func(txn *badger.Txn) error {
		_, err := txn.Get(MetaKey(instanceHash))
		if err == nil {
			exists = true
		} else if errors.Is(err, badger.ErrKeyNotFound) {
			exists = false
		} else {
			return err
		}
		return nil
	})
	return exists, err
}

// Batch allows batching multiple writes for efficiency
type Batch struct {
	wb *badger.WriteBatch
	// cdb is retained so the batch inherits the handle's read-only status;
	// NewBatch cannot report the refusal itself, having no error to return.
	cdb *CacheDB
}

// NewBatch creates a new write batch.
//
// A batch taken from a read-only handle refuses at Set, Delete, and Flush
// rather than here, because there is no error to return from this call.
func (cdb *CacheDB) NewBatch() *Batch {
	return &Batch{wb: cdb.db.NewWriteBatch(), cdb: cdb}
}

// Set adds a key-value pair to the batch
func (b *Batch) Set(key, value []byte) error {
	if err := b.cdb.checkWritable(); err != nil {
		return err
	}
	return b.wb.Set(key, value)
}

// Delete adds a delete operation to the batch
func (b *Batch) Delete(key []byte) error {
	if err := b.cdb.checkWritable(); err != nil {
		return err
	}
	return b.wb.Delete(key)
}

// Flush commits the batch
func (b *Batch) Flush() error {
	if err := b.cdb.checkWritable(); err != nil {
		return err
	}
	return b.wb.Flush()
}

// Cancel discards the batch
func (b *Batch) Cancel() {
	b.wb.Cancel()
}

// --- Purge First Operations ---

// MarkPurgeFirst marks a file hash for priority eviction
func (cdb *CacheDB) MarkPurgeFirst(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		// Check if metadata exists first
		_, err := txn.Get(MetaKey(instanceHash))
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				return errors.New("object not found in cache")
			}
			return err
		}
		// Set the purge first marker
		return txn.Set(PurgeFirstKey(instanceHash), []byte{1})
	})
}

// UnmarkPurgeFirst removes the purge first marker for a file hash
func (cdb *CacheDB) UnmarkPurgeFirst(instanceHash InstanceHash) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	return cdb.db.Update(func(txn *badger.Txn) error {
		return txn.Delete(PurgeFirstKey(instanceHash))
	})
}

// IsPurgeFirst checks if a file hash is marked for priority eviction
func (cdb *CacheDB) IsPurgeFirst(instanceHash InstanceHash) (bool, error) {
	var isPurgeFirst bool
	err := cdb.db.View(func(txn *badger.Txn) error {
		_, err := txn.Get(PurgeFirstKey(instanceHash))
		if err == nil {
			isPurgeFirst = true
		} else if errors.Is(err, badger.ErrKeyNotFound) {
			isPurgeFirst = false
		} else {
			return err
		}
		return nil
	})
	return isPurgeFirst, err
}

// FindRecyclableStorageID searches persisted disk mappings for the
// unmounted storageID with the least usage.  mountedDirs maps storageID
// to directory path for IDs currently assigned to live directories —
// those are excluded.  Returns the storageID and nil on success, or an
// error if no recyclable ID exists.
func (cdb *CacheDB) FindRecyclableStorageID(mountedDirs map[StorageID]string) (StorageID, error) {
	mappings, err := cdb.LoadDiskMappings()
	if err != nil {
		return 0, errors.Wrap(err, "failed to load disk mappings")
	}

	bestID := StorageID(0)
	bestUsage := int64(-1)
	found := false

	for _, dm := range mappings {
		if _, mounted := mountedDirs[dm.ID]; mounted {
			continue // still in use
		}
		if dm.Backend != BackendPosix {
			// tiering targets are never in mountedDirs; they must not be
			// recycled out from under a configured bucket.
			continue
		}

		// Sum usage across all namespaces for this storageID.
		dirUsage, err := cdb.GetDirUsage(dm.ID)
		if err != nil {
			log.Warnf("Failed to read usage for storage %d during recycle scan: %v", dm.ID, err)
			continue
		}
		var total int64
		for _, u := range dirUsage {
			total += u
		}

		if !found || total < bestUsage || (total == bestUsage && dm.ID < bestID) {
			bestID = dm.ID
			bestUsage = total
			found = true
		}
	}

	if !found {
		return 0, errors.New("no recyclable storage IDs available")
	}

	log.Infof("Selected storage ID %d (usage %d bytes) for recycling", bestID, bestUsage)
	return bestID, nil
}

// PurgeStorageID removes all database entries associated with a storageID:
// object metadata, block state, inline data, LRU entries, purge-first
// markers, ETag entries, usage counters, and the disk mapping itself.
//
// This is used during storage ID recycling to reclaim an ID that was
// previously assigned to a directory that is no longer mounted.
//
// Objects are deleted in batches to avoid exceeding BadgerDB's
// transaction size limit.
func (cdb *CacheDB) PurgeStorageID(storageID StorageID) error {
	if err := cdb.checkWritable(); err != nil {
		return err
	}
	const batchSize = 500

	lruPrefix := []byte(fmt.Sprintf("%s%d:", PrefixLRU, storageID))
	totalDeleted := 0

	// Iterate the LRU in batch-sized chunks.  After deleting a batch the
	// iterator is invalidated, so we re-seek from the prefix on each pass.
	// The loop terminates when a scan finds no more keys.
	for {
		var hashes []InstanceHash
		err := cdb.db.View(func(txn *badger.Txn) error {
			opts := badger.DefaultIteratorOptions
			opts.PrefetchValues = false
			it := txn.NewIterator(opts)
			defer it.Close()

			for it.Seek(lruPrefix); it.ValidForPrefix(lruPrefix); it.Next() {
				_, _, _, hash, err := ParseLRUKey(it.Item().Key())
				if err != nil {
					continue
				}
				hashes = append(hashes, hash)
				if len(hashes) >= batchSize {
					break
				}
			}
			return nil
		})
		if err != nil {
			return errors.Wrap(err, "failed to scan LRU entries for purge")
		}
		if len(hashes) == 0 {
			break
		}

		err = cdb.db.Update(func(txn *badger.Txn) error {
			for _, hash := range hashes {
				if _, err := deleteObjectInTxn(txn, cdb.Salt(), hash); err != nil {
					log.Warnf("Failed to delete object %s during storage purge: %v", hash, err)
				}
			}
			return nil
		})
		if err != nil {
			return errors.Wrapf(err, "failed to delete object batch during purge of storage %d", storageID)
		}
		totalDeleted += len(hashes)
	}

	// Clean up usage counters, object counts, any straggler LRU keys, and the
	// disk mapping.  The object counts' merge operators are stopped first so
	// that none writes the deleted keys back.
	cdb.stopObjectCountMergeOps(func(k StorageUsageKey) bool { return k.StorageID == storageID })
	err := cdb.db.Update(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false

		// Delete all usage keys for this storageID.
		usagePrefix := []byte(fmt.Sprintf("%s%d:", PrefixUsage, storageID))
		it := txn.NewIterator(opts)
		defer it.Close()

		var usageKeys [][]byte
		for it.Seek(usagePrefix); it.ValidForPrefix(usagePrefix); it.Next() {
			usageKeys = append(usageKeys, it.Item().KeyCopy(nil))
		}
		for _, key := range usageKeys {
			if err := txn.Delete(key); err != nil {
				log.Warnf("Failed to delete usage key during purge: %v", err)
			}
		}

		// Delete the object counts for this storageID.
		countPrefix := []byte(fmt.Sprintf("%s%d:", PrefixObjectCount, storageID))
		countIt := txn.NewIterator(opts)
		defer countIt.Close()
		var countKeys [][]byte
		for countIt.Seek(countPrefix); countIt.ValidForPrefix(countPrefix); countIt.Next() {
			countKeys = append(countKeys, countIt.Item().KeyCopy(nil))
		}
		for _, key := range countKeys {
			if err := txn.Delete(key); err != nil {
				log.Warnf("Failed to delete object-count key during purge: %v", err)
			}
		}

		// Delete any remaining LRU keys (should already be gone from
		// object deletions, but clean up in case of inconsistency).
		lruIt := txn.NewIterator(opts)
		defer lruIt.Close()

		var lruKeys [][]byte
		for lruIt.Seek(lruPrefix); lruIt.ValidForPrefix(lruPrefix); lruIt.Next() {
			lruKeys = append(lruKeys, lruIt.Item().KeyCopy(nil))
		}
		for _, key := range lruKeys {
			if err := txn.Delete(key); err != nil {
				log.Warnf("Failed to delete LRU key during purge: %v", err)
			}
		}

		// Delete the disk mapping entry.
		return txn.Delete(DiskMappingKey(storageID))
	})
	if err != nil {
		return errors.Wrapf(err, "failed to clean up usage/mapping for storage %d", storageID)
	}

	log.Infof("Purged storage ID %d: deleted %d objects", storageID, totalDeleted)
	return nil
}
