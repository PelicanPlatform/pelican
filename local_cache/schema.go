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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/pkg/errors"
	"github.com/vmihailenco/msgpack/v5"

	"github.com/pelicanplatform/pelican/cache_control"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/utils"
)

// ObjectHash is an HMAC-SHA-256 digest that identifies a logical object
// (URL) regardless of version or ETag.
//
// It is a struct, not a defined string type, so that the only way to hold one
// is to compute it (ComputeObjectHash): a string cannot be converted into an
// ObjectHash, so arbitrary input can never be mistaken for one, nor can an
// ObjectHash be confused with an InstanceHash.  It is comparable and may be
// used as a map key; the zero value is "no hash".
type ObjectHash struct {
	hex string
}

// String returns the hash as 64 lowercase hex digits -- the form used in
// database keys.  fmt's %s and %v print the same.
func (h ObjectHash) String() string { return h.hex }

// IsZero reports whether h is the zero value rather than a computed hash.
func (h ObjectHash) IsZero() bool { return h.hex == "" }

// MarshalText encodes the hash as its hex text.  It, UnmarshalText,
// EncodeMsgpack and DecodeMsgpack make an ObjectHash serialize exactly as the
// string type it replaced: see the matching InstanceHash methods.
func (h ObjectHash) MarshalText() ([]byte, error) { return []byte(h.hex), nil }

// UnmarshalText decodes hex text, validating it.  Empty is the zero value.
func (h *ObjectHash) UnmarshalText(text []byte) error {
	s, err := parseHashHex("object", string(text))
	if err != nil {
		return err
	}
	*h = ObjectHash{hex: s}
	return nil
}

// EncodeMsgpack writes the hash as a msgpack str.
func (h ObjectHash) EncodeMsgpack(enc *msgpack.Encoder) error { return enc.EncodeString(h.hex) }

// DecodeMsgpack reads a hash written as a msgpack str, validating it.
func (h *ObjectHash) DecodeMsgpack(dec *msgpack.Decoder) error {
	s, err := dec.DecodeString()
	if err != nil {
		return err
	}
	return h.UnmarshalText([]byte(s))
}

// InstanceHash is an HMAC-SHA-256 digest that identifies a specific
// version (ETag) of an object.  It names the object's files on disk
// (GetInstanceStoragePath), its keys on a tiering target, and its records in
// the database.
//
// It is a struct rather than a defined string type so that an InstanceHash
// cannot be made without validation: a defined string type converts from any
// string in one token, and an unchecked string that reaches a path or key
// constructor (a "../" in a request, a stray key in a listing) names the wrong
// file.  Every non-zero InstanceHash is therefore 64 lowercase hex digits,
// and comes from one of:
//
//   - ComputeInstanceHash / InstanceHashFromSHA256, for a hash the caller
//     derives itself;
//   - ParseInstanceHash, for one read from anywhere else -- a request, a
//     directory listing, a bucket key;
//   - InstanceHashFromKey, for one read back out of a database key.
//
// The hex text is kept rather than the raw digest because every consumer --
// database keys, paths, logs -- wants the text, and because ordering by the
// text (Compare) is the order the database keys and the tiering target's
// listings sort in.
//
// It is comparable and may be used as a map key.  The zero value means "no
// hash"; it sorts before every real hash, so it is also the natural start
// cursor for a paged scan.
type InstanceHash struct {
	hex string
}

// String returns the hash as 64 lowercase hex digits (or "" for the zero
// value) -- the encoding used in database keys and on disk.  fmt's %s and %v
// print the same.
func (h InstanceHash) String() string { return h.hex }

// IsZero reports whether h is the zero value rather than a real hash.
func (h InstanceHash) IsZero() bool { return h.hex == "" }

// Compare orders two hashes, returning -1, 0, or +1.  It is the order of the
// hex text, which is the order database keys and tiering-target listings
// sort in (the hex digits are ASCII-ordered, so this is also the order of
// the underlying digests); merge-joins over those depend on it.
func (h InstanceHash) Compare(other InstanceHash) int {
	return strings.Compare(h.hex, other.hex)
}

// MarshalText encodes the hash as its hex text, so an InstanceHash in JSON or
// a structured log field is the string it always was rather than "{}".
//
// Together with EncodeMsgpack this makes a hash field serialize byte for byte
// as a string field would: a record written with one can be read with the
// other, so a field may change between the two types without a schema
// change.
func (h InstanceHash) MarshalText() ([]byte, error) {
	return []byte(h.hex), nil
}

// UnmarshalText decodes hex text, validating it as ParseInstanceHash does.
// An empty input decodes to the zero value.
func (h *InstanceHash) UnmarshalText(text []byte) error {
	s, err := parseHashHex("instance", string(text))
	if err != nil {
		return err
	}
	*h = InstanceHash{hex: s}
	return nil
}

// EncodeMsgpack writes the hash as a msgpack str.  Without it msgpack would
// use MarshalText and write bin, which a string field does not decode.
func (h InstanceHash) EncodeMsgpack(enc *msgpack.Encoder) error {
	return enc.EncodeString(h.hex)
}

// DecodeMsgpack reads a hash written as a msgpack str (or nil, the zero
// value), validating it.
func (h *InstanceHash) DecodeMsgpack(dec *msgpack.Decoder) error {
	s, err := dec.DecodeString()
	if err != nil {
		return err
	}
	return h.UnmarshalText([]byte(s))
}

// parseHashHex validates the text form shared by both hash types: empty (the
// zero value) or 64 lowercase hex digits.
func parseHashHex(kind, s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if len(s) != instanceHashLen {
		return "", errors.Errorf("invalid %s hash %q: want %d hex digits", kind, s, instanceHashLen)
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", errors.Errorf("invalid %s hash %q: want %d hex digits", kind, s, instanceHashLen)
		}
	}
	return s, nil
}

// instanceHashLen is the length of an instance hash: hex-encoded SHA-256.
const instanceHashLen = 2 * sha256.Size

// ParseInstanceHash checks that s has the form of an instance hash -- 64
// lowercase hex digits -- before treating it as one.  An instance hash names
// files and remote objects, so one taken from outside the cache (a request,
// a directory listing, a bucket key) must go through here.
func ParseInstanceHash(s string) (InstanceHash, error) {
	if s == "" {
		return InstanceHash{}, errors.Errorf("invalid instance hash %q: want %d hex digits", s, instanceHashLen)
	}
	hexText, err := parseHashHex("instance", s)
	if err != nil {
		return InstanceHash{}, err
	}
	return InstanceHash{hex: hexText}, nil
}

// InstanceHashFromKey extracts the instance hash from a database key of the
// form prefix + hash (MetaKey, StateKey, TierUploadIntentKey, ...).
//
// These are keys the cache wrote itself, but the hash is validated anyway,
// for the same price as ParseInstanceHash (64 byte compares, nothing next to
// reading the key out of BadgerDB).  The database is shared with pstore and
// survives across binary versions, and a key that is not what this code
// expects -- corruption, a bug, a different writer -- would otherwise become
// a path under a storage directory.  Validating here keeps the type's
// invariant unconditional: there is no way at all to hold an unchecked
// InstanceHash, so nothing downstream has to wonder.
func InstanceHashFromKey(key []byte, prefix string) (InstanceHash, error) {
	if len(key) < len(prefix) || string(key[:len(prefix)]) != prefix {
		return InstanceHash{}, errors.Errorf("key %q does not have prefix %q", key, prefix)
	}
	return ParseInstanceHash(string(key[len(prefix):]))
}

// InstanceHashFromSHA256 wraps a SHA-256 (or HMAC-SHA-256) digest the caller
// computed itself.  The array type guarantees the length, so this cannot
// fail.  ComputeInstanceHash uses it; pstore, which derives its storage keys
// from a generation token rather than an ETag, does too.
func InstanceHashFromSHA256(digest [sha256.Size]byte) InstanceHash {
	return InstanceHash{hex: hex.EncodeToString(digest[:])}
}

// sha256 returns the digest h encodes, the inverse of InstanceHashFromSHA256,
// for callers that keep many hashes and want them at half the size of the hex
// text.  ok is false only for the zero value: every other InstanceHash is 64
// hex digits by construction.
func (h InstanceHash) sha256() (digest [sha256.Size]byte, ok bool) {
	if n, err := hex.Decode(digest[:], []byte(h.hex)); err != nil || n != len(digest) {
		return [sha256.Size]byte{}, false
	}
	return digest, true
}

// Key prefixes for BadgerDB.
//
// This block is the authoritative registry of every key namespace used in
// the cache database; when adding a new namespace, document it here (and add
// a key constructor next to the others below).  Per-object keys must also be
// removed in deleteObjectInTxn and PurgeStorageID or they will leak on
// eviction / storage recycling.
const (
	// PrefixMeta stores CacheMetadata (headers, validation info, storage mode)
	PrefixMeta = "m:"
	// PrefixState stores Roaring Bitmap tracking downloaded blocks
	PrefixState = "s:"
	// PrefixInline stores encrypted inline data for small objects (< 4KB)
	PrefixInline = "d:"
	// PrefixLRU stores sorted index for eviction candidates: l:<storage_id>:<namespace_id>:<ts>:<instance_hash>
	PrefixLRU = "l:"
	// PrefixUsage stores total bytes used per storage+namespace: u:<storage_id>:<namespace_id>
	PrefixUsage = "u:"
	// PrefixObjectCount stores the object count per storage+bucket:
	// oc:<storage_id>:<namespace_id> -> int64. Like PrefixUsage it is adjusted
	// through a MergeOperator whenever an object record is created, removed or
	// moved, and the periodic metadata scan corrects any drift. This avoids an
	// O(objects) LRU scan to count a lot's objects.
	PrefixObjectCount = "oc:"
	// PrefixDiskMap stores the mapping of disk IDs to directories
	PrefixDiskMap = "di:"
	// PrefixPurgeFirst stores instance hashes marked for priority eviction
	PrefixPurgeFirst = "pf:"
	// PrefixETag stores the latest ETag for an object: e:<object_hash> -> etag
	PrefixETag = "e:"
	// PrefixNamespace stores namespace prefix -> ID mappings: n:<prefix> -> uint32
	PrefixNamespace = "n:"
	// PrefixAppendIntent records that an AppendWriter is part-way through
	// building an object: aw:<instance_hash> -> msgpack(AppendIntent).
	//
	// A streaming append charges capacity for every chunk it allocates but has
	// no LRU entry until it finishes, so an interrupted one would otherwise be
	// invisible to both eviction and the consistency checker -- it has metadata
	// *and* files, so neither half of RunMetadataScan fires.  This marker is
	// the reclamation handle: NewAppendWriter writes it, Finalize and Abort
	// remove it, and anything left over belongs to a writer that did not
	// survive.  See StorageManager.ReclaimAbandonedAppends.
	PrefixAppendIntent = "aw:"
	// PrefixTierUpload tracks in-progress uploads to tiering targets:
	// up:<instance_hash> -> msgpack(TierUploadIntent).  An intent is written
	// before the first byte reaches S3 and removed only after the object
	// has been relocated (or the partial upload aborted), so a crash never
	// leaves untracked objects in the bucket.
	PrefixTierUpload = "up:"
	// PrefixRedirectHold records when a pre-signed URL was last handed out for
	// an object: ps:<instance_hash> -> 8-byte big-endian UnixNano.
	// Eviction skips objects with a recent redirect timestamp.
	PrefixRedirectHold = "ps:"
	// PrefixTierPromote marks an object whose promotion from a cold tiering
	// target is being completed in the background:
	// tp:<instance_hash> -> 8-byte big-endian UnixNano of when it started.
	// Written when a whole-object read starts the background copy and
	// removed when the copy finishes, so a restart can resume a copy it
	// interrupted.  Everything else about the promotion is in the object's
	// metadata (ColdCopy and the block bitmap); see tier_promote.go.
	PrefixTierPromote = "tp:"
	// The keys below describe the database as a whole rather than any one
	// object.  They are single, underscore-prefixed keys, they are written at
	// open before any consumer touches a record, and none of them is ever
	// evicted; the prefixes above never collide with them.

	// KeySalt is the single DB key that stores the random salt used when
	// hashing object/instance names.  The salt prevents an attacker with
	// DB access from correlating hashes with known URLs.
	KeySalt = "_salt"

	// KeyStoreMode records whether this database belongs to a cache or to a
	// pstore-backed origin.  The two share this key space, so opening one as
	// the other would silently corrupt it; both check this marker on open.
	KeyStoreMode = "_mode"

	// KeySchemaVersion records the layout of the records in this database:
	// which keys exist, how their values are encoded, and how the hashes that
	// name them are derived.  The value is the decimal ASCII form of a
	// SchemaVersion, so a dump of the database reads plainly.
	//
	// KeyStoreMode says *who* owns the database; this says *what layout* the
	// owner wrote.  See CurrentSchemaVersion and CacheDB.ensureSchemaVersion.
	KeySchemaVersion = "_schema"
)

// SchemaVersion identifies one revision of the on-disk layout of a block store
// database (both the cache and the pstore origin backend share it, since they
// share the key space).
type SchemaVersion uint32

const (
	// CurrentSchemaVersion is the layout this binary reads and writes.
	//
	// Bump it whenever a change makes records written by an older binary
	// unreadable — or, worse, silently misread — by a newer one: a new or
	// renamed key prefix, a different value encoding, or a change to how
	// object/instance hashes are derived — normalizeURL, which decides which
	// spellings of a URL name one object, is exactly that sort of key
	// derivation, and a change there has no other way to announce itself.
	// Purely additive changes that older binaries can ignore do not need a
	// bump.
	//
	// Whoever bumps it is responsible for teaching migrateSchema how to bring
	// a database written under every still-supported older version forward.
	//
	// Version 2 added the S3 storage-target layout: the up: and ps: prefixes
	// and DiskMapping.Backend.  Nothing needs rewriting to read it -- both
	// prefixes are additive and an absent Backend means BackendPosix -- but
	// the bump is not cosmetic.  It is what stops a version-1 binary from
	// opening the database: that binary's FindRecyclableStorageID predates
	// the "never recycle a non-POSIX mapping" rule, so it would hand an S3
	// target's storage ID to a local directory and PurgeStorageID would take
	// every tiered object's metadata with it.  Refusing the database is the
	// mechanism that turns a silent, unrecoverable data loss into a
	// startup error telling the operator to upgrade again.
	//
	// Version 3 added promotion from cold tiering targets: the tp: prefix,
	// CacheMetadata.ColdCopy, and objects that are Completed although some of
	// their blocks are only in that cold copy.  Nothing needs rewriting to
	// read it here either, but a version-2 binary would fail reads of such an
	// object at its first missing block, and lose the record of a cold copy --
	// with the room it is charged for -- whenever it rewrote the object's
	// record.  DowngradeSchema takes a database back to version 2.
	CurrentSchemaVersion SchemaVersion = 3
)

// Prefixes reserved by the pstore origin backend (see docs/pstore-design.md).
// A pstore shares this key space but never opens a cache database and vice
// versa (enforced via KeyStoreMode), so the prefixes cannot collide at
// runtime.  They are declared here so that future cache features do not claim
// them.
const (
	// PrefixDirent stores pstore directory entries, keyed by parent path and
	// name: pd:<parent path>\x00<name>
	PrefixDirent = "pd:"
	// PrefixGarbage stores pstore instances and subtrees awaiting reclamation
	PrefixGarbage = "pg:"
)

// StoreMode identifies which subsystem owns a database.
type StoreMode string

const (
	// StoreModeCache marks a database owned by the local cache.
	StoreModeCache StoreMode = "cache"
	// StoreModePStore marks a database owned by a pstore origin backend.
	StoreModePStore StoreMode = "pstore"
	// StoreModeSourcedCache marks a database owned by a SourcedCache, such
	// as an origin's cache of its remote storage.
	StoreModeSourcedCache StoreMode = "sourced-cache"
)

// StorageID identifies a storage location.  0 means inline (data in BadgerDB),
// 1–255 mean disk-backed storage in the directory mapped to that ID.
// Using a dedicated type prevents accidental confusion with NamespaceID or
// arbitrary uint8 values.
type StorageID uint8

// NamespaceID identifies a namespace prefix.  Each distinct prefix registered
// in the cache is assigned a monotonically increasing ID for efficient
// storage and lookup.  Using a dedicated type prevents accidental confusion
// with StorageID or arbitrary uint32 values.
type NamespaceID uint32

const (
	// StorageIDInline is the storage ID for inline data stored in BadgerDB
	StorageIDInline StorageID = 0
	// StorageIDFirstDisk is the storage ID for the first configured disk directory.
	// Additional directories use StorageIDFirstDisk+1, +2, etc.
	StorageIDFirstDisk StorageID = 1
)

// StorageDirConfig describes one disk-backed storage directory.
// Multiple directories can be configured to spread data across devices;
// each directory has its own maximum size and optional watermark overrides.
type StorageDirConfig struct {
	// Path is the directory that will hold an "objects/" subdirectory
	// and, for the first directory, the database.
	Path string
	// MaxSize is the maximum number of bytes stored on this directory.
	// If 0, auto-detected from the filesystem at startup.
	MaxSize uint64
	// HighWaterMarkPercentage overrides the global high-water mark for this
	// directory.  0 means use the global default.
	HighWaterMarkPercentage int
	// LowWaterMarkPercentage overrides the global low-water mark for this
	// directory.  0 means use the global default.
	LowWaterMarkPercentage int
}

// ParseStorageDirsConfig reads the LocalCache.StorageDirs setting from Viper
// and returns parsed StorageDirConfig values.  It accepts two formats for
// backward compatibility:
//
//  1. A list of strings (paths only):
//     LocalCache:
//     StorageDirs:
//     - /mnt/cache1
//     - /mnt/cache2
//
//  2. A list of objects with per-directory configuration:
//     LocalCache:
//     StorageDirs:
//     - Path: /mnt/cache1
//     MaxSize: 500GB
//     HighWaterMarkPercentage: 95
//     LowWaterMarkPercentage: 85
//     - Path: /mnt/cache2
//     MaxSize: 2TB
//
// Returns nil (not an error) when the key is unset or empty.
func ParseStorageDirsConfig() ([]StorageDirConfig, error) {
	return ParseStorageDirsValue(param.LocalCache_StorageDirs.GetRaw(), param.LocalCache_StorageDirs.GetName())
}

// ParseStorageDirsValue parses an already-fetched StorageDirs setting.  It
// exists so another subsystem configuring the same block store -- the pstore
// origin backend, via Origin.PStoreStorageDirs -- accepts exactly the same two
// formats without duplicating the parsing.
//
// name identifies the setting in error messages.
func ParseStorageDirsValue(raw any, name string) ([]StorageDirConfig, error) {
	if raw == nil {
		return nil, nil
	}

	switch v := raw.(type) {
	case []interface{}:
		if len(v) == 0 {
			return nil, nil
		}
		configs := make([]StorageDirConfig, 0, len(v))
		for i, elem := range v {
			switch e := elem.(type) {
			case string:
				// Plain string path (backward-compat format)
				if e == "" {
					return nil, fmt.Errorf("%s[%d]: empty path", name, i)
				}
				configs = append(configs, StorageDirConfig{Path: e})
			case map[string]interface{}:
				// Structured entry
				cfg, err := parseStorageDirEntry(name, i, e)
				if err != nil {
					return nil, err
				}
				configs = append(configs, cfg)
			case map[interface{}]interface{}:
				// YAML sometimes produces map[interface{}]interface{}
				converted := make(map[string]interface{}, len(e))
				for k, val := range e {
					converted[fmt.Sprint(k)] = val
				}
				cfg, err := parseStorageDirEntry(name, i, converted)
				if err != nil {
					return nil, err
				}
				configs = append(configs, cfg)
			default:
				return nil, fmt.Errorf("%s[%d]: unsupported type %T", name, i, elem)
			}
		}
		return configs, nil
	case []string:
		// Viper sometimes resolves stringSlice directly
		if len(v) == 0 {
			return nil, nil
		}
		configs := make([]StorageDirConfig, len(v))
		for i, p := range v {
			if p == "" {
				return nil, fmt.Errorf("%s[%d]: empty path", name, i)
			}
			configs[i] = StorageDirConfig{Path: p}
		}
		return configs, nil
	default:
		return nil, fmt.Errorf("%s: unsupported type %T; expected list of paths or objects", name, raw)
	}
}

// parseStorageDirEntry converts a map entry into a StorageDirConfig.
func parseStorageDirEntry(name string, idx int, m map[string]interface{}) (StorageDirConfig, error) {
	var cfg StorageDirConfig

	// Path (required)
	switch p := m["Path"].(type) {
	case string:
		cfg.Path = p
	default:
		// Try lowercase key as fallback
		if p2, ok := m["path"].(string); ok {
			cfg.Path = p2
		}
	}
	if cfg.Path == "" {
		return cfg, fmt.Errorf("%s[%d]: missing or empty Path", name, idx)
	}

	// MaxSize (optional, string like "500GB" or number of bytes)
	if _, ok := m["MaxSize"]; !ok {
		if v, ok := m["maxsize"]; ok {
			m["MaxSize"] = v
		}
	}
	if v, ok := m["MaxSize"]; ok && v != nil {
		switch s := v.(type) {
		case string:
			if s != "" && s != "0" {
				n, err := utils.ParseBytes(s)
				if err != nil {
					return cfg, fmt.Errorf("%s[%d].MaxSize: %w", name, idx, err)
				}
				cfg.MaxSize = n
			}
		case int:
			cfg.MaxSize = uint64(s)
		case int64:
			cfg.MaxSize = uint64(s)
		case float64:
			cfg.MaxSize = uint64(s)
		}
	}

	// HighWaterMarkPercentage (optional)
	if _, ok := m["HighWaterMarkPercentage"]; !ok {
		if v, ok := m["highwatermarkpercentage"]; ok {
			m["HighWaterMarkPercentage"] = v
		}
	}
	if v, ok := m["HighWaterMarkPercentage"]; ok && v != nil {
		switch n := v.(type) {
		case int:
			cfg.HighWaterMarkPercentage = n
		case int64:
			cfg.HighWaterMarkPercentage = int(n)
		case float64:
			cfg.HighWaterMarkPercentage = int(n)
		}
	}

	// LowWaterMarkPercentage (optional)
	if _, ok := m["LowWaterMarkPercentage"]; !ok {
		if v, ok := m["lowwatermarkpercentage"]; ok {
			m["LowWaterMarkPercentage"] = v
		}
	}
	if v, ok := m["LowWaterMarkPercentage"]; ok && v != nil {
		switch n := v.(type) {
		case int:
			cfg.LowWaterMarkPercentage = n
		case int64:
			cfg.LowWaterMarkPercentage = int(n)
		case float64:
			cfg.LowWaterMarkPercentage = int(n)
		}
	}

	return cfg, nil
}

// Block size constants for encryption and storage
const (
	// BlockDataSize is the size of data in each encrypted block (before encryption)
	BlockDataSize = 4080
	// AuthTagSize is the size of the AES-GCM authentication tag
	AuthTagSize = 16
	// BlockTotalSize is the total size of an encrypted block on disk
	BlockTotalSize = BlockDataSize + AuthTagSize
	// InlineThreshold is the max size for inline storage (< 4KB stored in DB)
	InlineThreshold = 4096
	// NonceSize is the standard size for AES-GCM nonce
	NonceSize = 12
	// KeySize is the size for AES-256 key
	KeySize = 32
)

// Cache-Control flag bits — canonical definitions are in cache_control.go
// (ccNoStore, ccNoCache, ccPrivate, ccMustRevalidate).  These aliases are
// kept for any callers that reference the CCFlag* names directly.
const (
	CCFlagNoStore        = ccNoStore
	CCFlagNoCache        = ccNoCache
	CCFlagPrivate        = ccPrivate
	CCFlagMustRevalidate = ccMustRevalidate
)

// ChecksumType identifies the type of checksum
type ChecksumType uint8

const (
	ChecksumMD5    ChecksumType = 0
	ChecksumSHA1   ChecksumType = 1
	ChecksumSHA256 ChecksumType = 2
	ChecksumCRC32  ChecksumType = 3
	ChecksumCRC32C ChecksumType = 4
)

// Checksum holds a checksum type and its value
type Checksum struct {
	Type            ChecksumType `msgpack:"t"`
	Value           []byte       `msgpack:"v"`
	OriginVerified  bool         `msgpack:"ov"`           // True if checksum came from origin
	VerifyAttempted bool         `msgpack:"va,omitempty"` // True if we tried to get origin checksum
}

// CacheMetadata stores all metadata about a cached object
// Serialized using MessagePack for efficiency
//
// # Merge semantics (see CacheDB.MergeMetadata)
//
// Fields are classified into groups that govern how concurrent updates
// are reconciled:
//
//   - Max-time: LastModified, LastValidated, LastAccessTime, Expires,
//     Completed, DataVerified — only advance forward (keep the later
//     timestamp).
//   - Additive: Checksums — union by algorithm; prefer OriginVerified.
//   - Last-writer-wins: ContentType, ContentLength, VaryHeaders,
//     CCFlags, CCMaxAge — the incoming value always replaces the old one.
//   - Set-once: ETag, SourceURL, DataKey, StorageID, NamespaceID,
//     ChunkSizeCode, ChunkLocations — may transition from zero-value to
//     set, but changing a non-zero value to a different non-zero value
//     is an error.  ETag is set-once because it is part of the instance
//     hash; a changed ETag produces a different instance.  Chunking
//     fields are set-once because changing them would invalidate
//     existing chunk files.
type CacheMetadata struct {
	// Validation fields
	ETag          string     `msgpack:"etag"`         // HTTP ETag header
	LastModified  time.Time  `msgpack:"lm"`           // HTTP Last-Modified header
	Expires       time.Time  `msgpack:"exp"`          // HTTP Expires header
	LastValidated time.Time  `msgpack:"lv"`           // When we last validated with origin
	Completed     time.Time  `msgpack:"c"`            // When download was completed
	Checksums     []Checksum `msgpack:"ck,omitempty"` // Object checksums
	DataVerified  time.Time  `msgpack:"dv,omitempty"` // When the on-disk data was last read back and checksum-verified

	// Identification fields
	ContentType   string   `msgpack:"ct"`            // MIME type
	ContentLength int64    `msgpack:"cl"`            // Total object size in bytes
	VaryHeaders   []string `msgpack:"vh,omitempty"`  // Headers that affect caching
	SourceURL     string   `msgpack:"url,omitempty"` // Original URL including federation

	// Cache-Control directives (efficient packed representation)
	CCFlags  uint8 `msgpack:"ccf,omitempty"`  // Bitset: 0x01=no-store, 0x02=no-cache, 0x04=private, 0x08=must-revalidate, 0x10=max-age given
	CCMaxAge int32 `msgpack:"ccma,omitempty"` // Merged max-age/s-maxage freshness lifetime (seconds, 0 = not set unless CCFlags has 0x10, max of both if both specified)

	// Storage fields.
	// StorageID encodes both location type and directory identity:
	//   0         = inline (data stored directly in BadgerDB)
	//   1 .. 255  = disk-backed (directory identified by this ID)
	// For chunked objects, this is the location of chunk 0.
	StorageID StorageID `msgpack:"sid"`
	DataKey   []byte    `msgpack:"key"` // Encrypted DEK (Data Encryption Key)

	// Chunking fields for large objects spread across multiple storage directories.
	// ChunkSizeCode encodes the chunk size (0 = chunking disabled, see chunking.go).
	// ChunkLocations stores the StorageID for chunks 1, 2, ... (chunk 0 uses StorageID above).
	ChunkSizeCode  ChunkSizeCode   `msgpack:"csc,omitempty"` // 0 = disabled, see ChunkSizeCodeToBytes()
	ChunkLocations []ChunkLocation `msgpack:"chl,omitempty"` // Locations for chunks after chunk 0

	// Namespace and storage tracking for fairness-aware eviction
	NamespaceID NamespaceID `msgpack:"ns"` // ID of the namespace prefix
	// Usage is tracked per (StorageID, NamespaceID) pair for multi-storage fairness

	// LotID identifies the storage lot that owns this object, resolved at ingest
	// by longest-prefix match over federation-qualified lot paths. It is the
	// accounting bucket for lot-aware usage and eviction. 0 means no lot (lot
	// tracking disabled, or no lotman manager configured).
	LotID LotID `msgpack:"lot,omitempty"`

	// LRU tracking
	LastAccessTime time.Time `msgpack:"la"` // Last access time for LRU index

	// Remote describes the copy a tiering target holds, as the target
	// reported it at upload: its entity tag, version and size.  Nil for an
	// object that is not tiered.  Reads are pinned to it and the integrity
	// scan checks the target against it; see TierObjectInfo.
	Remote *TierObjectInfo `msgpack:"rmt,omitempty"`

	// ColdCopy, when set, records that a cold tiering target still holds a
	// copy of an object that has been promoted back to local storage.  The
	// object itself is local (StorageID names a directory) and may still be
	// filling from this copy; see tier_promote.go.  The copy is kept after the
	// promotion finishes, so evicting the object again only has to point it
	// back here.  Only CacheDB's promotion, demotion and drop transactions
	// set or clear it.
	ColdCopy *ColdCopy `msgpack:"cold,omitempty"`
}

// ColdCopy is the copy of a promoted object that a cold tiering target holds.
type ColdCopy struct {
	// StorageID is the cold target holding the copy.
	StorageID StorageID `msgpack:"sid"`
	// Remote is the copy as the target reported it at upload; every read of
	// it is pinned to this record, exactly as for an object resident there.
	Remote TierObjectInfo `msgpack:"rmt"`
	// NamespaceID is the accounting bucket the target is charged to for the
	// copy: the bucket the object had while it lived there, which with lot
	// tracking is a tiered lot's, while the object's own bucket is now a
	// local lot's.  Recorded so that releasing the copy refunds the bucket
	// that was charged, whatever the lots say by then.  Zero, as in a record
	// written before the bucket was recorded, means the object's own bucket;
	// see CacheMetadata.coldCopyBucket.  Older binaries ignore the field.
	NamespaceID NamespaceID `msgpack:"ns,omitempty"`
}

// coldCopyBucket returns the accounting bucket the object's kept cold copy is
// charged to (see ColdCopy.NamespaceID).  Only meaningful when ColdCopy is set.
func (m *CacheMetadata) coldCopyBucket() NamespaceID {
	if m.ColdCopy != nil && m.ColdCopy.NamespaceID != 0 {
		return m.ColdCopy.NamespaceID
	}
	return m.NamespaceID
}

// TierCopyOn returns the record of the copy that the tiering target sid holds
// of this object, if this metadata says it holds one: either the object lives
// there, or the object was promoted from there and kept its cold copy.  The
// bool is false when the target holds nothing of this object's.
//
// An object tiered before copies were recorded has no Remote; its record is
// then just its size.
func (m *CacheMetadata) TierCopyOn(sid StorageID) (TierObjectInfo, bool) {
	switch {
	case m.StorageID == sid:
		if m.Remote != nil {
			return *m.Remote, true
		}
		return TierObjectInfo{Size: m.ContentLength}, true
	case m.ColdCopy != nil && m.ColdCopy.StorageID == sid:
		return m.ColdCopy.Remote, true
	}
	return TierObjectInfo{}, false
}

// keptColdCopy reports whether the object still keeps, on cold target sid, the
// very copy that remote describes.
func (m *CacheMetadata) keptColdCopy(sid StorageID, remote TierObjectInfo) bool {
	return m.ColdCopy != nil && m.ColdCopy.StorageID == sid && m.ColdCopy.Remote.same(remote)
}

// IsInline returns true when the object data is stored directly in BadgerDB.
// A chunked object is never inline, even if its base StorageID is still 0 (unallocated).
func (m *CacheMetadata) IsInline() bool {
	return m.StorageID == StorageIDInline && m.ChunkSizeCode == ChunkingDisabled
}

// IsDisk returns true when the object data is (or will be) stored on disk.
// Chunked objects are always disk-based, even when chunk 0 has not yet been allocated.
func (m *CacheMetadata) IsDisk() bool {
	return m.StorageID != StorageIDInline || m.ChunkSizeCode != ChunkingDisabled
}

// IsChunked returns true when the object is stored across multiple chunk files.
func (m *CacheMetadata) IsChunked() bool {
	return m.ChunkSizeCode != ChunkingDisabled
}

// ChunkCount returns the number of chunks for this object.
// Returns 1 for non-chunked objects.
func (m *CacheMetadata) ChunkCount() int {
	return CalculateChunkCount(m.ContentLength, m.ChunkSizeCode)
}

// GetChunkStorageID returns the StorageID for a specific chunk (0-indexed).
// Chunk 0 uses the base StorageID, chunks 1+ use ChunkLocations.
// Returns StorageIDInline (0) for unallocated chunks (lazy allocation).
func (m *CacheMetadata) GetChunkStorageID(chunkIndex int) StorageID {
	if chunkIndex <= 0 || m.ChunkSizeCode == ChunkingDisabled {
		return m.StorageID
	}
	if chunkIndex-1 < len(m.ChunkLocations) {
		return m.ChunkLocations[chunkIndex-1].StorageID
	}
	// Return 0 (unallocated) if ChunkLocations is incomplete
	return StorageIDInline
}

// IsChunkAllocated returns true if the specified chunk has a storage ID assigned.
// For chunked objects, StorageIDInline (0) means the chunk is not yet allocated.
// For non-chunked objects, always returns true (single storage).
func (m *CacheMetadata) IsChunkAllocated(chunkIndex int) bool {
	if m.ChunkSizeCode == ChunkingDisabled {
		// Non-chunked always uses base StorageID
		return true
	}
	if chunkIndex == 0 {
		// Chunk 0 is allocated if base StorageID is non-zero
		// (0 = inline or unallocated; chunked objects can't be inline, so 0 = unallocated)
		return m.StorageID != StorageIDInline
	}
	if chunkIndex-1 < len(m.ChunkLocations) {
		return m.ChunkLocations[chunkIndex-1].StorageID != StorageIDInline
	}
	return false
}

// SetChunkStorageID sets the StorageID for a specific chunk (0-indexed).
// For chunk 0, sets the base StorageID. For chunks 1+, sets ChunkLocations.
// The ChunkLocations slice must be pre-allocated to the correct size.
func (m *CacheMetadata) SetChunkStorageID(chunkIndex int, storageID StorageID) {
	if chunkIndex <= 0 {
		m.StorageID = storageID
		return
	}
	if chunkIndex-1 < len(m.ChunkLocations) {
		m.ChunkLocations[chunkIndex-1].StorageID = storageID
	}
}

// GetChunkInfo returns information about all chunks for this object.
func (m *CacheMetadata) GetChunkInfo() []ChunkInfo {
	return GetChunkInfo(m.ContentLength, m.ChunkSizeCode, m.ChunkLocations, m.StorageID)
}

// AllStorageIDs returns a deduplicated list of all StorageIDs used by this object.
// For non-chunked objects, returns just the base StorageID.
func (m *CacheMetadata) AllStorageIDs() []StorageID {
	if !m.IsChunked() {
		return []StorageID{m.StorageID}
	}

	seen := make(map[StorageID]bool)
	var result []StorageID

	// Include base StorageID if allocated (non-zero)
	if m.StorageID != StorageIDInline {
		result = append(result, m.StorageID)
		seen[m.StorageID] = true
	}

	for _, loc := range m.ChunkLocations {
		// Skip unallocated chunks (StorageID 0)
		if loc.StorageID != StorageIDInline && !seen[loc.StorageID] {
			result = append(result, loc.StorageID)
			seen[loc.StorageID] = true
		}
	}

	return result
}

// PerDirectoryBytes returns a map from StorageID to the number of bytes the
// object is charged on each storage target.  For non-chunked objects the
// entire object is attributed to the base StorageID.  For chunked objects the
// byte count is split according to each chunk's assigned directory.
// Unallocated chunks (StorageID 0) are skipped.  A retained cold copy (see
// ColdCopy) is charged to its cold target as well, since it occupies room
// there.  UsageByBucket says which bucket each of those bytes is charged to.
func (m *CacheMetadata) PerDirectoryBytes() map[StorageID]int64 {
	result := m.ResidentBytes()
	if m.ColdCopy != nil && m.ContentLength > 0 {
		result[m.ColdCopy.StorageID] += CalculateFileSize(m.ContentLength)
	}
	return result
}

// UsageByBucket returns the bytes the object is charged, by storage target and
// accounting bucket -- the single definition of an object's usage, which every
// charge, refund and usage recount of a whole object goes through.  It is
// PerDirectoryBytes split by bucket: the object's resident bytes are charged
// to its own bucket, and a retained cold copy's to the bucket recorded with
// the copy, which with lot tracking is a different lot's.
func (m *CacheMetadata) UsageByBucket() map[StorageUsageKey]int64 {
	resident := m.ResidentBytes()
	result := make(map[StorageUsageKey]int64, len(resident)+1)
	for sid, bytes := range resident {
		result[StorageUsageKey{StorageID: sid, NamespaceID: m.NamespaceID}] += bytes
	}
	if m.ColdCopy != nil && m.ContentLength > 0 {
		result[StorageUsageKey{StorageID: m.ColdCopy.StorageID, NamespaceID: m.coldCopyBucket()}] += CalculateFileSize(m.ContentLength)
	}
	return result
}

// ResidentBytes is PerDirectoryBytes without any retained cold copy: what the
// object is charged where its StorageID (and chunk layout) say it lives.
func (m *CacheMetadata) ResidentBytes() map[StorageID]int64 {
	result := make(map[StorageID]int64)
	if !m.IsChunked() {
		if m.ContentLength > 0 {
			if m.StorageID == StorageIDInline {
				result[m.StorageID] = m.ContentLength
			} else {
				result[m.StorageID] = CalculateFileSize(m.ContentLength)
			}
		}
		return result
	}
	for _, ci := range m.GetChunkInfo() {
		if ci.StorageID == StorageIDInline {
			continue // unallocated
		}
		result[ci.StorageID] += CalculateFileSize(ci.Size)
	}
	return result
}

// SetCacheControl parses a Cache-Control header and stores the directives efficiently
func (m *CacheMetadata) SetCacheControl(header string) {
	if header == "" {
		return
	}
	cd := ParseCacheControl(header)

	// The storage flags use the same bit layout as CacheDirectives.flags:
	// the directive booleans and ccMaxAgeSet.  The latter is what tells
	// max-age=0 ("revalidate on every use") from no max-age at all, which
	// CCMaxAge alone cannot.
	m.CCFlags = cd.Flags() & ccPersistedFlags

	if cd.MaxAgeSet() {
		age := cd.MaxAge()
		if age >= 0 && age <= time.Duration(0x7FFFFFFF)*time.Second {
			m.CCMaxAge = int32(age / time.Second)
		}
	}
}

// GetCacheDirectives returns the parsed cache directives
func (m *CacheMetadata) GetCacheDirectives() CacheDirectives {
	// Restore the flags.  A positive CCMaxAge implies ccMaxAgeSet, which
	// records written before that bit was persisted lack.
	return CacheDirectives{
		cache_control.FromFlags(m.CCFlags&ccPersistedFlags, time.Duration(m.CCMaxAge)*time.Second),
	}
}

// maxAgeSet reports whether the origin gave a max-age, 0 included.
func (m *CacheMetadata) maxAgeSet() bool {
	return m.CCMaxAge > 0 || m.CCFlags&ccMaxAgeSet != 0
}

// GetCacheControlHeader reconstructs the Cache-Control header string for HTTP responses.
// It returns the origin's directives verbatim when present; when the origin did not
// specify any Cache-Control, it returns "" (callers should use ResponseCacheControl
// instead to get a header that reflects the default policy).
func (m *CacheMetadata) GetCacheControlHeader() string {
	if m.CCFlags == 0 && m.CCMaxAge == 0 {
		return "" // No cache-control directives set
	}

	var parts []string
	if m.CCFlags&ccNoStore != 0 {
		parts = append(parts, "no-store")
	}
	if m.CCFlags&ccNoCache != 0 {
		parts = append(parts, "no-cache")
	}
	if m.CCFlags&ccPrivate != 0 {
		parts = append(parts, "private")
	}
	if m.CCFlags&ccMustRevalidate != 0 {
		parts = append(parts, "must-revalidate")
	}
	if m.maxAgeSet() {
		parts = append(parts, fmt.Sprintf("max-age=%d", m.CCMaxAge))
	}
	return strings.Join(parts, ", ")
}

// ResponseCacheControl returns the Cache-Control header value the cache should
// send to downstream clients.  When the origin specified directives, those are
// forwarded.  When it did not, the cache advertises the remaining freshness
// lifetime (derived from LocalCache_DefaultMaxAge + jitter) as max-age so that
// downstream clients can cache the response without re-contacting the cache
// until revalidation is due.
func (m *CacheMetadata) ResponseCacheControl() string {
	// If the origin specified Cache-Control, build the response header.
	if cc := m.GetCacheControlHeader(); cc != "" {
		// When the origin sets max-age, also advertise s-maxage with the
		// same value so that downstream shared caches honor the
		// directive (RFC 7234 §5.2.2.9).  Skip if s-maxage is already
		// present or the response should not be stored.
		if m.CCMaxAge > 0 && m.CCFlags&ccNoStore == 0 {
			if !strings.Contains(cc, "s-maxage") {
				cc = fmt.Sprintf("s-maxage=%d, %s", m.CCMaxAge, cc)
			}
		}
		return cc
	}

	// No origin directives — compute remaining freshness from the default
	// policy and expose it as max-age.
	remaining := RemainingFreshness(m.LastValidated)
	seconds := int64(remaining / time.Second)
	if seconds <= 0 {
		// Object is stale (or just about to be); tell clients to revalidate.
		return "no-cache, must-revalidate"
	}
	return fmt.Sprintf("max-age=%d", seconds)
}

// ComputeExpires returns the absolute time at which this object expires.
// It uses the origin-supplied max-age when available, otherwise the
// configured default freshness policy.  The result is based on
// LastValidated (or Completed if LastValidated is zero).
func (m *CacheMetadata) ComputeExpires() time.Time {
	base := m.LastValidated
	if base.IsZero() {
		base = m.Completed
	}
	if base.IsZero() {
		return time.Time{}
	}
	if m.maxAgeSet() {
		return base.Add(time.Duration(m.CCMaxAge) * time.Second)
	}
	return base.Add(DefaultFreshness(base))
}

// EnsureExpires sets the Expires field if it is currently zero.
// Call this after SetCacheControl and after LastValidated is set.
func (m *CacheMetadata) EnsureExpires() {
	if m.Expires.IsZero() {
		m.Expires = m.ComputeExpires()
	}
}

// Backend types for DiskMapping.  The zero value ("") means a local POSIX
// directory for backward compatibility with existing databases.
const (
	// BackendPosix is a local directory-backed storage target.
	BackendPosix = ""
	// BackendTier is an S3 bucket-backed storage target.
	BackendTier = "s3"
)

// DiskMapping stores the mapping of a storage ID to its directory path
// and UUID.  The UUID file is dropped in the directory root so that
// directories can be remounted at different paths and re-associated.
//
// For tiering targets (Backend == BackendTier), Directory holds a display URL
// (s3://<endpoint-host>/<bucket>/<prefix>) and the UUID is stored in an
// identity object inside the bucket, so the same re-association logic
// applies when a bucket is reconfigured under a different endpoint.
type DiskMapping struct {
	ID        StorageID `msgpack:"id"`
	UUID      string    `msgpack:"uuid"`
	Directory string    `msgpack:"dir"`
	Backend   string    `msgpack:"be,omitempty"`
}

// TierUploadIntent records an in-progress upload of a completed object to an
// tiering target.  Serialized with msgpack under up:<instance_hash>.
type TierUploadIntent struct {
	// TargetStorageID is the tiering target being uploaded to.
	TargetStorageID StorageID `msgpack:"tid"`
	// OriginalStorageID is the local (POSIX) storage the object's base
	// (chunk 0) lives on; used by crash recovery to clean up the local
	// file(s) when the upload committed but local deletion did not happen.
	OriginalStorageID StorageID `msgpack:"oid"`
	// OriginalChunkSizeCode and OriginalChunkLocations capture the object's
	// pre-relocation chunk layout so crash recovery can delete every local
	// chunk file after relocation flattened the metadata to a single S3
	// object.  Both are zero/empty for non-chunked objects.
	OriginalChunkSizeCode  ChunkSizeCode   `msgpack:"ocsc,omitempty"`
	OriginalChunkLocations []ChunkLocation `msgpack:"ocl,omitempty"`
	// Key is the full object key inside the bucket (including prefix).
	Key string `msgpack:"key"`
	// Size is the object ContentLength at upload time.
	Size int64 `msgpack:"sz"`
	// NamespaceID is the object's accounting bucket on local storage, which
	// the local copy is refunded to.
	NamespaceID NamespaceID `msgpack:"ns"`
	// TargetNamespaceID is the bucket charged on the target, which differs
	// from NamespaceID when lots are tracked per tier.  Zero (an intent
	// written before it existed) means NamespaceID.
	TargetNamespaceID NamespaceID `msgpack:"tns,omitempty"`
	// StartedAt is when the upload began.
	StartedAt time.Time `msgpack:"st"`
	// RelocatedAt is set once the relocation transaction has committed, i.e.
	// once the remote copy -- not the local one -- is the object's
	// authoritative storage.  It is what lets crash recovery tell the two
	// halves of the lifecycle apart when the metadata record is gone: before
	// relocation the remote bytes and their capacity charge belong to this
	// intent and must be reclaimed, while afterwards they belong to the
	// object, so whatever deleted it has already accounted for them and only
	// the leftover local copy needs cleaning up.  Zero means "not yet".
	RelocatedAt time.Time `msgpack:"rat,omitempty"`
}

// targetNamespace returns the bucket the intent charged on its target.
func (i *TierUploadIntent) targetNamespace() NamespaceID {
	if i.TargetNamespaceID != 0 {
		return i.TargetNamespaceID
	}
	return i.NamespaceID
}

// MasterKeyFile represents the encrypted master key file format
// The master key is encrypted with each issuer private key
type MasterKeyFile struct {
	// Keys maps public key fingerprint to encrypted master key
	Keys map[string][]byte `json:"keys"`
}

const (
	// SaltSize is the number of random bytes prepended to object/instance
	// names before hashing.  32 bytes (256 bits) provides a comfortable
	// security margin.
	SaltSize = 32
)

// ComputeObjectHash computes HMAC-SHA-256(salt, normalized URL).
// This identifies the logical object (URL) regardless of version/ETag.
// The salt is generated once per cache database and prevents offline
// correlation of hashes with known URLs.
func ComputeObjectHash(salt []byte, pelicanURL string) ObjectHash {
	normalized := normalizeURL(pelicanURL)
	h := hmac.New(sha256.New, salt)
	h.Write([]byte(normalized))
	return ObjectHash{hex: hex.EncodeToString(h.Sum(nil))}
}

// ComputeInstanceHash computes HMAC-SHA-256(salt, etag + ":" + objectHash).
// This identifies a specific version of an object.
// If etag is empty, uses empty string (for objects without ETag support).
func ComputeInstanceHash(salt []byte, etag string, objectHash ObjectHash) InstanceHash {
	h := hmac.New(sha256.New, salt)
	h.Write([]byte(etag))
	h.Write([]byte{':'})
	h.Write([]byte(objectHash.hex))
	return InstanceHashFromSHA256([sha256.Size]byte(h.Sum(nil)))
}

// normalizeURL normalizes a pelican URL for consistent hashing.
//
// Only the scheme and host are folded.  Those are case-insensitive per
// RFC 3986 §6.2.2.1, so folding them makes equivalent URLs hash alike.  The
// path is left exactly as written: object paths are case-sensitive on every
// backend Pelican serves (POSIX, S3, HTTPS), so /ns/Data.txt and /ns/data.txt
// are different objects, and folding them together would give them one cache
// entry from which whichever was fetched last is served for both — a
// collision nothing on the read path detects.  See docs/pstore-design.md §12.
func normalizeURL(pelicanURL string) string {
	// Parse the URL
	u, err := url.Parse(pelicanURL)
	if err != nil {
		// If parsing fails, just clean the path
		return path.Clean(pelicanURL)
	}

	// Rebuild with normalized components
	return strings.ToLower(u.Scheme) + "://" + normalizeHost(u.Host) + path.Clean(u.Path)
}

// normalizeHost folds the authority of a URL so that every spelling of one
// host hashes to one object.
//
// strings.ToLower is the right fold only for an ASCII host.  A domain name may
// be internationalized, and an IDN has two equally valid spellings — the
// Unicode form and its punycode A-label — that no amount of lowercasing brings
// together, with a case fold of its own that IDNA defines and ASCII does not.
// idna.Lookup.ToASCII collapses all of them, so BÜCHER.example,
// bücher.example, and xn--bcher-kva.example name the same cached object.
//
// Three things are deliberately kept away from IDNA:
//
//   - The port is not part of the domain name.  It is split off, left exactly
//     as written, and reattached.
//   - IP literals are not domain names.  A bracketed IPv6 literal in
//     particular is rejected outright by IDNA (both the brackets and the
//     colons are disallowed runes), so literals are only lowercased.
//   - A host IDNA rejects for any other reason — an underscore, say — is
//     lowercased instead.  This function has no error to return and must
//     answer deterministically; a name that cannot be an IDN has no
//     alternative spelling to collapse in the first place.
func normalizeHost(host string) string {
	if host == "" {
		return ""
	}

	hostname, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, port = h, ":"+p
		// SplitHostPort strips the brackets from an IPv6 literal; the host
		// is not spellable without them, so put them back.
		if strings.ContainsRune(hostname, ':') {
			return "[" + strings.ToLower(hostname) + "]" + port
		}
	} else if strings.HasPrefix(hostname, "[") {
		// A bracketed IPv6 literal carrying no port.
		return strings.ToLower(hostname)
	}

	if net.ParseIP(hostname) != nil {
		return strings.ToLower(hostname) + port
	}

	ascii, err := idna.Lookup.ToASCII(hostname)
	if err != nil {
		return strings.ToLower(hostname) + port
	}
	return ascii + port
}

// GetInstanceStoragePath returns the 2-level directory path for storing a file
// Given hash "42561abfe18be...", returns "42/56/1abfe18be..."
func GetInstanceStoragePath(hash InstanceHash) string {
	h := hash.hex
	if len(h) < 4 {
		return h
	}
	return h[0:2] + "/" + h[2:4] + "/" + h[4:]
}

// MetaKey returns the BadgerDB key for metadata
func MetaKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixMeta + instanceHash.hex)
}

// StateKey returns the BadgerDB key for block state bitmap
func StateKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixState + instanceHash.hex)
}

// InlineKey returns the BadgerDB key for inline data
func InlineKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixInline + instanceHash.hex)
}

// ETagKey returns the BadgerDB key for ETag lookup
// Maps objectHash -> latest ETag for that object
func ETagKey(objectHash ObjectHash) []byte {
	return []byte(PrefixETag + objectHash.hex)
}

// NamespaceKey returns the BadgerDB key for a namespace prefix mapping
func NamespaceKey(prefix string) []byte {
	return []byte(PrefixNamespace + prefix)
}

// AppendIntentKey returns the BadgerDB key for an in-flight streaming append.
func AppendIntentKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixAppendIntent + instanceHash.hex)
}

// AppendIntent is the record written while an AppendWriter is building an
// object.  StartedAt lets a reclamation pass leave very recent appends alone
// even when it cannot consult the in-process registry of live writers.
type AppendIntent struct {
	StartedAt   time.Time   `msgpack:"started_at"`
	NamespaceID NamespaceID `msgpack:"namespace_id"`
}

// LRUKey returns the BadgerDB key for LRU tracking
// Format: l:<storage_id>:<namespace_id>:<timestamp_ns>:<instance_hash>
func LRUKey(storageID StorageID, namespaceID NamespaceID, timestamp time.Time, instanceHash InstanceHash) []byte {
	return []byte(fmt.Sprintf("%s%d:%d:%019d:%s", PrefixLRU, storageID, namespaceID, timestamp.UnixNano(), instanceHash.hex))
}

// ParseLRUKey parses an LRU key and returns storageID, namespaceID, timestamp, and instanceHash
func ParseLRUKey(key []byte) (storageID StorageID, namespaceID NamespaceID, timestamp time.Time, instanceHash InstanceHash, err error) {
	keyStr := string(key)
	if !strings.HasPrefix(keyStr, PrefixLRU) {
		err = fmt.Errorf("invalid LRU key prefix: %s", keyStr)
		return
	}
	keyStr = keyStr[len(PrefixLRU):]

	parts := strings.SplitN(keyStr, ":", 4)
	if len(parts) != 4 {
		err = fmt.Errorf("invalid LRU key format: %s", keyStr)
		return
	}

	var sid, nid uint32
	var n int
	_, err = fmt.Sscanf(parts[0], "%d", &sid)
	if err != nil {
		return
	}
	storageID = StorageID(sid)

	_, err = fmt.Sscanf(parts[1], "%d", &nid)
	if err != nil {
		return
	}
	namespaceID = NamespaceID(nid)

	var tsNano int64
	n, err = fmt.Sscanf(parts[2], "%d", &tsNano)
	if err != nil || n != 1 {
		err = fmt.Errorf("invalid timestamp in LRU key: %s", parts[2])
		return
	}
	timestamp = time.Unix(0, tsNano)

	instanceHash, err = ParseInstanceHash(parts[3])
	return
}

// UsageKey returns the BadgerDB key for namespace usage counter per storage
// Format: u:<storage_id>:<namespace_id>
func UsageKey(storageID StorageID, namespaceID NamespaceID) []byte {
	return []byte(fmt.Sprintf("%s%d:%d", PrefixUsage, storageID, namespaceID))
}

// ObjectCountKey returns the BadgerDB key for the object-count counter per
// storage+bucket. Format: oc:<storage_id>:<namespace_id>
func ObjectCountKey(storageID StorageID, namespaceID NamespaceID) []byte {
	return []byte(fmt.Sprintf("%s%d:%d", PrefixObjectCount, storageID, namespaceID))
}

// ParseUsageKey extracts the storage ID and namespace ID from a usage key
func ParseUsageKey(key []byte) (storageID StorageID, namespaceID NamespaceID, err error) {
	keyStr := string(key)
	if !strings.HasPrefix(keyStr, PrefixUsage) {
		err = fmt.Errorf("invalid usage key prefix: %s", keyStr)
		return
	}
	var sid, nid uint32
	_, err = fmt.Sscanf(keyStr[len(PrefixUsage):], "%d:%d", &sid, &nid)
	if err != nil {
		return
	}
	storageID = StorageID(sid)
	namespaceID = NamespaceID(nid)
	return
}

// CalculateBlockCount returns the number of blocks needed for a given content length
func CalculateBlockCount(contentLength int64) uint32 {
	if contentLength <= 0 {
		return 0
	}
	return uint32((contentLength + BlockDataSize - 1) / BlockDataSize)
}

// CalculateFileSize returns the exact on-disk file size for a given content
// length.  The last block is only as large as the remaining data plus its
// AES-GCM authentication tag — it is not padded to a full BlockTotalSize.
func CalculateFileSize(contentLength int64) int64 {
	totalBlocks := CalculateBlockCount(contentLength)
	if totalBlocks == 0 {
		return 0
	}
	lastBlockData := contentLength % int64(BlockDataSize)
	if lastBlockData == 0 {
		lastBlockData = int64(BlockDataSize)
	}
	return BlockOffset(totalBlocks-1) + lastBlockData + int64(AuthTagSize)
}

// BlockOffset returns the byte offset in the file for a given block number
func BlockOffset(blockNum uint32) int64 {
	return int64(blockNum) * BlockTotalSize
}

// ContentOffsetToBlock converts a content byte offset to a block number
func ContentOffsetToBlock(contentOffset int64) uint32 {
	if contentOffset < 0 {
		return 0
	}
	return uint32(contentOffset / BlockDataSize)
}

// ContentOffsetWithinBlock returns the offset within a block for a content offset
func ContentOffsetWithinBlock(contentOffset int64) int {
	return int(contentOffset % BlockDataSize)
}

// PurgeFirstKey returns the BadgerDB key for purge first tracking
func PurgeFirstKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixPurgeFirst + instanceHash.hex)
}

// TierUploadIntentKey returns the BadgerDB key tracking an in-progress upload
// of an object to a tiering target.
func TierUploadIntentKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixTierUpload + instanceHash.hex)
}

// RedirectHoldKey returns the BadgerDB key recording the last time a pre-signed
// URL was handed out for an object.
func RedirectHoldKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixRedirectHold + instanceHash.hex)
}

// TierPromoteKey returns the BadgerDB key marking an object whose promotion
// from a cold tiering target is being completed in the background.
func TierPromoteKey(instanceHash InstanceHash) []byte {
	return []byte(PrefixTierPromote + instanceHash.hex)
}

// TierTargetConfig describes one remote storage target the cache tiers
// completed objects to.
//
// A target is named by a gocloud.dev/blob provider URL, by the explicit S3
// fields for S3-compatible services, or by a WebDAV collection URL.  Nothing
// above this struct is S3-specific: the fields are kept because naming an S3
// endpoint, region and credential files separately is how the origin's
// exports are configured too, and operators should not have to learn a
// second spelling.
type TierTargetConfig struct {
	// ProviderURL names the backend in gocloud.dev/blob form --
	// "s3://bucket", "gs://bucket", "azblob://container", "mem://" -- or,
	// as "file:///absolute/path", a directory on a filesystem the cache
	// shares with its clients (see posixTierBackend).  When set it takes
	// precedence over the S3-specific fields.
	ProviderURL string
	// ServiceUrl is the S3 endpoint (e.g. https://s3.us-east-1.amazonaws.com).
	ServiceUrl string
	// Region is the S3 region; defaults to us-east-1 when empty.
	Region string
	// Bucket is the bucket name.
	Bucket string
	// Prefix is an optional key prefix under which cache objects live.
	Prefix string
	// UrlStyle is "path" (default) or "virtual".
	UrlStyle string
	// AccessKeyfile / SecretKeyfile point at files holding static
	// credentials.  Both must be set together; when empty the ambient
	// credential chain is used.
	AccessKeyfile string
	SecretKeyfile string
	// WebDavUrl names a WebDAV collection (https://door.example.org:2880/data/pelican)
	// to tier to instead of an object store.  It is a separate key rather
	// than a ProviderURL scheme because a provider URL is opened through
	// gocloud.dev/blob, which has no WebDAV driver, and because it takes
	// different credentials.
	WebDavUrl string
	// TokenFile names a file holding the bearer token presented to the
	// WebDAV server.  It is re-read for every request, so a token rotated
	// in place is picked up.
	TokenFile string
	// DisableMacaroons stops the cache from asking a WebDAV target (dCache)
	// for macaroons, so its objects are always proxied.
	DisableMacaroons bool
	// MaxSize is the maximum bytes of cache data stored on the target.
	// Required -- remote capacity cannot be auto-detected.
	MaxSize uint64
	// Watermark overrides (percent of MaxSize); 0 means use the global default.
	HighWaterMarkPercentage int
	LowWaterMarkPercentage  int
	// AdoptExisting lets the cache take over a target whose identity object
	// it does not recognise -- one another cache wrote, or this cache wrote
	// before its database was lost.  Without it such a target is refused:
	// the cache assumes it owns everything under the prefix, so adopting a
	// target another cache is still using would have each delete the
	// other's objects.
	AdoptExisting bool
	// Cold marks a target that is larger but slower than local storage.
	// Objects reach it only when eviction pushes them off local disk, and a
	// read of one is never redirected: it is served through the cache and
	// the object is promoted back to local storage as it streams.  See
	// tier_promote.go.
	Cold bool

	// The remaining fields apply only to a shared-filesystem (file://)
	// target, whose objects every user of that filesystem can read.

	// NamesView chooses whether and how the cache keeps a browsable tree of
	// logical names beside the objects: "versioned" (the default), "exact"
	// or "none"; see tierNameView.
	NamesView string
	// ExposedNamespaces lists namespace prefixes whose objects may be
	// tiered to -- and named on -- the shared filesystem even though
	// reading them through Pelican requires a token.  Without an entry
	// here only publicly readable objects go to such a target, because
	// putting an object there makes it readable by every local user.
	ExposedNamespaces []string
	// AllObjects makes the target take every completed object it may hold,
	// whatever its size: those below Cache.TieringThreshold, and the small
	// ones the cache otherwise keeps inside its database, too.  The shared
	// filesystem then holds a copy of everything the cache serves from it.
	AllObjects bool
}

// Values of TierTargetConfig.NamesView.
const (
	tierNamesVersioned = "versioned"
	tierNamesExact     = "exact"
	tierNamesNone      = "none"
)

// namesViewEnabled reports whether the target keeps a names view.
func (c *TierTargetConfig) namesViewEnabled() bool { return c.NamesView != tierNamesNone }

// exactNames reports whether the target's names view spells exact names.
func (c *TierTargetConfig) exactNames() bool { return c.NamesView == tierNamesExact }

// tierFileScheme is the ProviderURL scheme of a shared-filesystem target.
const tierFileScheme = "file"

// IsSharedFilesystem reports whether the target is a directory on a shared
// filesystem rather than an object store.
func (c *TierTargetConfig) IsSharedFilesystem() bool {
	u, err := url.Parse(c.ProviderURL)
	return c.ProviderURL != "" && err == nil && strings.EqualFold(u.Scheme, tierFileScheme)
}

// SharedFilesystemDir returns the directory a shared-filesystem target
// stores its data in: the URL's path with any Prefix appended.  The result
// is cleaned and absolute.
func (c *TierTargetConfig) SharedFilesystemDir() string {
	u, err := url.Parse(c.ProviderURL)
	if err != nil {
		return ""
	}
	dir := utils.FileURLToPath(u)
	if prefix := trimTierPrefix(c.Prefix); prefix != "" {
		dir = filepath.Join(dir, filepath.FromSlash(prefix))
	}
	return filepath.Clean(dir)
}

// exposesNamespace reports whether objectPath falls under one of the
// operator's ExposedNamespaces, matching whole path components.
func (c *TierTargetConfig) exposesNamespace(objectPath string) bool {
	for _, prefix := range c.ExposedNamespaces {
		if prefix == "/" || objectPath == prefix || strings.HasPrefix(objectPath, prefix+"/") {
			return true
		}
	}
	return false
}

// validateSharedFilesystem checks the keys particular to a file:// target.
func (cfg *TierTargetConfig) validateSharedFilesystem() error {
	// The target's safety rests on POSIX ownership and mode bits -- that
	// only the cache can write what other users trust -- and on symlinks
	// for the names view.  Neither holds on Windows.
	if runtime.GOOS == "windows" {
		return errors.New("a shared-filesystem (file://) tiering target is not supported on Windows")
	}
	u, err := url.Parse(cfg.ProviderURL)
	if err != nil {
		return fmt.Errorf("ProviderURL is not a valid URL: %w", err)
	}
	// A host would name some other machine's filesystem, which the cache
	// cannot write to; "localhost" is RFC 8089's spelling of this one.
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return fmt.Errorf("ProviderURL %s names a remote host; a file:// target must be a local (or mounted) directory, "+
			"spelled file:///path", cfg.DisplayURL())
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("ProviderURL %s: a file:// target takes no query or fragment", cfg.DisplayURL())
	}
	if !filepath.IsAbs(utils.FileURLToPath(u)) {
		return fmt.Errorf("ProviderURL %s must name an absolute directory (file:///path)", cfg.DisplayURL())
	}
	for _, component := range strings.Split(trimTierPrefix(cfg.Prefix), "/") {
		if component == ".." {
			return errors.New("Prefix must not contain \"..\"")
		}
	}
	for i, prefix := range cfg.ExposedNamespaces {
		cleaned := path.Clean(prefix)
		if !strings.HasPrefix(cleaned, "/") {
			return fmt.Errorf("ExposedNamespaces entry %q must be an absolute namespace path such as /ns", prefix)
		}
		cfg.ExposedNamespaces[i] = cleaned
	}
	return nil
}

// UsesVirtualHostStyle reports whether S3 virtual-host addressing was asked
// for.  Path style is the default because most S3-compatible services and
// custom endpoints require it.
func (c *TierTargetConfig) UsesVirtualHostStyle() bool {
	return strings.EqualFold(c.UrlStyle, "virtual")
}

// TransportScheme returns the URL scheme object data travels over, defaulting
// to https.  For the S3 fields that is the endpoint's scheme; for a provider
// URL it is the scheme of an explicit endpoint override when one is given
// (s3://bucket?endpoint=http://...), since the cloud providers' own
// endpoints are https.
func (c *TierTargetConfig) TransportScheme() string {
	if c.IsSharedFilesystem() {
		return tierFileScheme // no network transport at all
	}
	if c.WebDavUrl != "" {
		if u, err := url.Parse(c.WebDavUrl); err == nil && u.Scheme != "" {
			return strings.ToLower(u.Scheme)
		}
		return "https"
	}
	endpoint := c.ServiceUrl
	if c.ProviderURL != "" {
		endpoint = ""
		if u, err := url.Parse(c.ProviderURL); err == nil {
			endpoint = u.Query().Get("endpoint")
		}
	}
	if u, err := url.Parse(endpoint); err == nil && u.Scheme != "" {
		return strings.ToLower(u.Scheme)
	}
	return "https"
}

// DisplayURL returns a human-readable identity string for the target.  It is
// persisted in the DiskMapping.Directory field, written to logs and used as
// a metric label, so it must never carry credentials.  A provider URL that
// embeds them is refused when the configuration is parsed; the redaction here
// keeps that true for any value that reaches it some other way.
func (c *TierTargetConfig) DisplayURL() string {
	if c.WebDavUrl != "" {
		s := strings.TrimRight(c.WebDavUrl, "/")
		if prefix := trimTierPrefix(c.Prefix); prefix != "" {
			s += "/" + prefix
		}
		return utils.RedactURLCredentials(s)
	}
	if c.ProviderURL != "" {
		return utils.RedactURLCredentials(c.ProviderURL)
	}
	host := c.ServiceUrl
	if u, err := url.Parse(c.ServiceUrl); err == nil && u.Host != "" {
		host = u.Host
	}
	s := "s3://" + host + "/" + c.Bucket
	if prefix := trimTierPrefix(c.Prefix); prefix != "" {
		s += "/" + prefix
	}
	return s
}

// trimTierPrefix normalises a configured key prefix (no leading or trailing
// slashes, so callers can join it unconditionally).
func trimTierPrefix(prefix string) string {
	return strings.Trim(prefix, "/")
}

// validateWebDAV checks a WebDavUrl target.  The object-store keys are
// refused rather than ignored: an operator who set them meant something by
// them, and a target that quietly is not what was configured is worse than
// one that refuses to start.
func (cfg *TierTargetConfig) validateWebDAV() error {
	if cfg.ProviderURL != "" || cfg.ServiceUrl != "" || cfg.Bucket != "" || cfg.Region != "" ||
		cfg.UrlStyle != "" || cfg.AccessKeyfile != "" || cfg.SecretKeyfile != "" {
		return errors.New("WebDavUrl cannot be combined with the object-store keys " +
			"(ProviderURL, ServiceUrl, Bucket, Region, UrlStyle, AccessKeyfile, SecretKeyfile)")
	}
	if err := utils.CheckNoURLCredentials(cfg.WebDavUrl); err != nil {
		return fmt.Errorf("WebDavUrl %w: put the token in a file and name it with TokenFile", err)
	}
	u, err := url.Parse(cfg.WebDavUrl)
	if err != nil {
		return errors.New("WebDavUrl is not a valid URL")
	}
	if scheme := strings.ToLower(u.Scheme); (scheme != "https" && scheme != "http") || u.Host == "" {
		return errors.New("WebDavUrl must be an http or https URL naming a host")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("WebDavUrl must not have a query or fragment")
	}
	return nil
}

// ParseTierTargetsConfig reads the Cache.TieringTargets setting and returns
// the parsed target configurations.  Returns nil (not an error) when the key
// is unset or empty.
func ParseTierTargetsConfig() ([]TierTargetConfig, error) {
	var configs []TierTargetConfig
	if err := param.Cache_TieringTargets.Decode(&configs, byteSizeHook); err != nil {
		return nil, err
	}
	for i := range configs {
		if err := configs[i].validate(); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", param.Cache_TieringTargets.GetName(), i, err)
		}
	}
	// Cold and ordinary targets give local storage opposite roles: an
	// ordinary target receives every object as soon as it completes, which
	// leaves local disk a staging area, while a cold target receives only
	// what eviction pushes off local disk, which makes local disk the hot
	// tier.  Run together, a promoted object would be shipped straight back
	// out to the ordinary target, so a configuration has to pick one.
	for i := 1; i < len(configs); i++ {
		if configs[i].Cold != configs[0].Cold {
			return nil, fmt.Errorf("%s: either every target is Cold or none is; %s and %s disagree",
				param.Cache_TieringTargets.GetName(), configs[0].DisplayURL(), configs[i].DisplayURL())
		}
	}
	return configs, nil
}

// byteSizeHook decodes a size written as a string ("5TB", "512MB") into an
// unsigned integer field.  TierTargetConfig's only such field is MaxSize.
func byteSizeHook(from, to reflect.Type, data any) (any, error) {
	if from.Kind() != reflect.String || to.Kind() != reflect.Uint64 {
		return data, nil
	}
	return utils.ParseBytes(data.(string))
}

// validate checks a decoded entry and fills in defaults.
func (cfg *TierTargetConfig) validate() error {
	cfg.Prefix = trimTierPrefix(cfg.Prefix)
	if cfg.Cold && cfg.IsSharedFilesystem() {
		// A shared-filesystem target exists so that local users can read
		// its objects by path; a cold target's objects are read only
		// through the cache and come and go with eviction.
		return errors.New("Cold does not apply to a shared-filesystem (file://) target")
	}
	if cfg.WebDavUrl == "" && (cfg.TokenFile != "" || cfg.DisableMacaroons) {
		// They would be silently ignored on an object-store target.
		return errors.New("TokenFile and DisableMacaroons apply only to a WebDavUrl target")
	}
	if cfg.WebDavUrl != "" {
		if err := cfg.validateWebDAV(); err != nil {
			return err
		}
	} else if cfg.ProviderURL != "" {
		// Credentials belong in the keyfile settings, never in the URL.
		// Embedded ones do not work through gocloud anyway -- the S3 driver
		// silently ignores userinfo and uses ambient credentials instead --
		// and a URL that carries one ends up in errors and logs.
		if err := utils.CheckNoURLCredentials(cfg.ProviderURL); err != nil {
			return fmt.Errorf("ProviderURL %w: a provider URL takes its "+
				"credentials from the provider's ambient credential chain, or use the S3 keys "+
				"(ServiceUrl, Bucket) with AccessKeyfile and SecretKeyfile", err)
		}
		// Keyfiles are read only on the S3-keys path; a provider URL is opened
		// through gocloud, which takes credentials from the provider's own
		// chain.  Accepting both would silently ignore the keyfiles -- and
		// quietly run with whatever ambient identity the host happens to have.
		if cfg.AccessKeyfile != "" || cfg.SecretKeyfile != "" {
			return errors.New("AccessKeyfile and SecretKeyfile apply only to the " +
				"S3 keys (ServiceUrl, Bucket), not to ProviderURL, which uses the provider's ambient credential chain")
		}
		if cfg.IsSharedFilesystem() {
			if err := cfg.validateSharedFilesystem(); err != nil {
				return err
			}
		}
	} else {
		// Fall back to the explicit S3 spelling, which then has to be complete.
		if cfg.ServiceUrl == "" {
			return errors.New("set WebDavUrl, ProviderURL, or both ServiceUrl and Bucket")
		}
		if cfg.Bucket == "" {
			return errors.New("missing required Bucket")
		}
		if cfg.Region == "" {
			cfg.Region = "us-east-1"
		}
		if cfg.UrlStyle == "" {
			cfg.UrlStyle = "path"
		}
	}
	if (cfg.AccessKeyfile == "") != (cfg.SecretKeyfile == "") {
		return errors.New("AccessKeyfile and SecretKeyfile must be set together")
	}

	if !cfg.IsSharedFilesystem() && (cfg.NamesView != "" || len(cfg.ExposedNamespaces) > 0 || cfg.AllObjects) {
		return errors.New("NamesView, ExposedNamespaces and AllObjects apply only to a shared-filesystem (file://) target")
	}
	switch strings.ToLower(cfg.NamesView) {
	case "", tierNamesVersioned, tierNamesExact, tierNamesNone:
		cfg.NamesView = strings.ToLower(cfg.NamesView)
	default:
		return fmt.Errorf("NamesView %q is not one of %q, %q or %q", cfg.NamesView, tierNamesVersioned, tierNamesExact, tierNamesNone)
	}

	if cfg.MaxSize == 0 {
		return errors.New("MaxSize is required (remote capacity cannot be auto-detected)")
	}
	return nil
}
