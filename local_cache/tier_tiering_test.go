//go:build !windows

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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	badger "github.com/dgraph-io/badger/v4"
	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// setTierTargets configures the Cache.TieringTargets parameter through the
// param API (rather than touching viper directly) for tests.
func setTierTargets(t *testing.T, targets []interface{}) {
	t.Helper()
	require.NoError(t, param.Cache_TieringTargets.Set(targets))
}

func TestParseTierTargetsConfig(t *testing.T) {
	t.Run("Unset", func(t *testing.T) {
		server_utils.ResetTestState()
		targets, err := ParseTierTargetsConfig()
		require.NoError(t, err)
		assert.Nil(t, targets)
	})

	t.Run("Valid", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ServiceUrl": "https://s3.example.com",
				"Bucket":     "pelican-cache",
				"Prefix":     "/objects/",
				"MaxSize":    "10GB",
			},
		})
		targets, err := ParseTierTargetsConfig()
		require.NoError(t, err)
		require.Len(t, targets, 1)
		assert.Equal(t, "https://s3.example.com", targets[0].ServiceUrl)
		assert.Equal(t, "pelican-cache", targets[0].Bucket)
		assert.Equal(t, "objects", targets[0].Prefix, "prefix should be slash-trimmed")
		assert.Equal(t, "us-east-1", targets[0].Region, "region should default")
		assert.Equal(t, "path", targets[0].UrlStyle, "url style should default")
		assert.Equal(t, uint64(10*1024*1024*1024), targets[0].MaxSize)
		assert.Equal(t, "s3://s3.example.com/pelican-cache/objects", targets[0].DisplayURL())
	})

	t.Run("MissingBucket", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ServiceUrl": "https://s3.example.com",
				"MaxSize":    "10GB",
			},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "Bucket")
	})

	t.Run("MissingMaxSize", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ServiceUrl": "https://s3.example.com",
				"Bucket":     "b",
			},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "MaxSize")
	})

	t.Run("KeyfilesMustBePaired", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ServiceUrl":    "https://s3.example.com",
				"Bucket":        "b",
				"MaxSize":       "1GB",
				"AccessKeyfile": "/etc/access",
			},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "must be set together")
	})

	t.Run("ProviderURLAccepted", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ProviderURL": "s3://pelican-cache?region=us-west-2",
				"MaxSize":     "1GB",
			},
		})
		targets, err := ParseTierTargetsConfig()
		require.NoError(t, err)
		require.Len(t, targets, 1)
		assert.Equal(t, "s3://pelican-cache?region=us-west-2", targets[0].ProviderURL)
	})

	// Credentials embedded in a provider URL are refused outright: gocloud's
	// S3 driver would silently ignore userinfo and fall back to ambient
	// credentials, and any embedded secret ends up in errors and logs.  The
	// refusal itself must not quote the secret.
	for name, providerURL := range map[string]string{
		"UserinfoRejected":    "s3://AKIDEXAMPLE:SUPERSECRET@pelican-cache",
		"SecretParamRejected": "s3://pelican-cache?awssecretkey=SUPERSECRET",
		"SASTokenRejected":    "azblob://container?sas_token=SUPERSECRET",
	} {
		t.Run("ProviderURL"+name, func(t *testing.T) {
			server_utils.ResetTestState()
			setTierTargets(t, []interface{}{
				map[string]interface{}{"ProviderURL": providerURL, "MaxSize": "1GB"},
			})
			_, err := ParseTierTargetsConfig()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "outside the URL")
			assert.Contains(t, err.Error(), "AccessKeyfile", "the refusal should say where credentials go instead")
			assert.NotContains(t, err.Error(), "SUPERSECRET")
			assert.NotContains(t, err.Error(), "AKIDEXAMPLE")
		})
	}

	// Keyfiles are read only on the S3-keys path, so pairing them with a
	// provider URL would silently ignore them.
	t.Run("ProviderURLWithKeyfilesRejected", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ProviderURL":   "s3://pelican-cache",
				"MaxSize":       "1GB",
				"AccessKeyfile": "/etc/access",
				"SecretKeyfile": "/etc/secret",
			},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "apply only to the S3 keys")
	})

	t.Run("AdoptExisting", func(t *testing.T) {
		for raw, want := range map[interface{}]bool{true: true, false: false, "true": true, "False": false} {
			server_utils.ResetTestState()
			setTierTargets(t, []interface{}{
				map[string]interface{}{"ProviderURL": "s3://b", "MaxSize": "1GB", "AdoptExisting": raw},
			})
			targets, err := ParseTierTargetsConfig()
			require.NoError(t, err, "value %v", raw)
			assert.Equal(t, want, targets[0].AdoptExisting, "value %v", raw)
		}

		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{"ProviderURL": "s3://b", "MaxSize": "1GB", "AdoptExisting": "sometimes"},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "AdoptExisting")
	})

	// A misspelled key used to be ignored, leaving the setting at its
	// default without a word -- for AdoptExisting or a watermark, silently.
	t.Run("UnknownKeyRejected", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"ServiceUrl":          "https://s3.example.com",
				"Bucket":              "b",
				"MaxSize":             "1GB",
				"AdoptExistingBucket": true,
			},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "AdoptExistingBucket")
	})

	// Viper lowercases keys on some paths, and environment variables and form
	// posts deliver every value as a string; all of it decodes the same.
	t.Run("LowercaseKeysAndStringValues", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{
				"providerurl":             "s3://bucket",
				"maxsize":                 "2TB",
				"highwatermarkpercentage": "95",
				"adoptexisting":           "true",
			},
		})
		targets, err := ParseTierTargetsConfig()
		require.NoError(t, err)
		require.Len(t, targets, 1)
		assert.Equal(t, "s3://bucket", targets[0].ProviderURL)
		assert.Equal(t, uint64(2)<<40, targets[0].MaxSize)
		assert.Equal(t, 95, targets[0].HighWaterMarkPercentage)
		assert.True(t, targets[0].AdoptExisting)
	})

	t.Run("NumericMaxSize", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{"ProviderURL": "s3://bucket", "MaxSize": 1048576},
		})
		targets, err := ParseTierTargetsConfig()
		require.NoError(t, err)
		require.Len(t, targets, 1)
		assert.Equal(t, uint64(1048576), targets[0].MaxSize)
	})

	t.Run("BadMaxSize", func(t *testing.T) {
		server_utils.ResetTestState()
		setTierTargets(t, []interface{}{
			map[string]interface{}{"ProviderURL": "s3://bucket", "MaxSize": "lots"},
		})
		_, err := ParseTierTargetsConfig()
		require.ErrorContains(t, err, "MaxSize")
	})
}

func TestTierKeyLayout(t *testing.T) {
	hash := InstanceHash("42561abfe18be8fca1dcd5b6ac0f6b6d42561abfe18be8fca1dcd5b6ac0f6b6d")
	target := &tierTarget{cfg: TierTargetConfig{Bucket: "b", Prefix: "objects"}}

	// Keys are prefix-relative even when a prefix is configured: the backend
	// applies it on write and strips it on list (blob.PrefixedBucket), so
	// nothing above the backend has to account for one.
	key := target.objectKey(hash)
	assert.Equal(t, "42/56/1abfe18be8fca1dcd5b6ac0f6b6d42561abfe18be8fca1dcd5b6ac0f6b6d", key)
	assert.Equal(t, hash, target.hashFromKey(key))

	// The leading bytes of the key are the leading bytes of the hash, which
	// is what makes a key-ordered listing also a hash-ordered one and lets
	// the consistency sweep merge-join it against metadata.
	lower := target.objectKey(InstanceHash("0" + string(hash)[1:]))
	assert.Less(t, lower, key, "key order must follow hash order")

	// Non-object keys are ignored rather than mistaken for objects.
	for _, notAnObject := range []string{
		tierIdentityKey,
		tierRedirectProbeKey,
		"42/56/not-hex-suffix",
		"42/56",
		"4/256/1abfe18be8fca1dcd5b6ac0f6b6d42561abfe18be8fca1dcd5b6ac0f6b6d",
	} {
		assert.Equal(t, InstanceHash(""), target.hashFromKey(notAnObject), "key %q", notAnObject)
	}
}

// setupTierTestEnv starts minio, registers one S3 target alongside one local
// directory, and wires an eviction manager + uploader (no background
// goroutines are started; tests drive the pieces synchronously).
func setupTierTestEnv(t *testing.T, ctx context.Context) *tierTestEnv {
	test_utils.SkipIfNoMinio(t)
	endpoint, accessKey, secretKey := test_utils.StartMinio(t, "pelican-cache-test")

	InitIssuerKeyForTests(t)
	tmpDir := t.TempDir()

	keyDir := t.TempDir()
	accessKeyfile := filepath.Join(keyDir, "access")
	secretKeyfile := filepath.Join(keyDir, "secret")
	require.NoError(t, os.WriteFile(accessKeyfile, []byte(accessKey+"\n"), 0600))
	require.NoError(t, os.WriteFile(secretKeyfile, []byte(secretKey+"\n"), 0600))

	db, err := NewCacheDB(ctx, tmpDir)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	egrp, _ := errgroup.WithContext(ctx)
	storage, err := NewStorageManager(db, []string{tmpDir}, 0, egrp)
	require.NoError(t, err)
	t.Cleanup(func() { storage.Close() })

	targetCfg := TierTargetConfig{
		ServiceUrl:    endpoint,
		Region:        "us-east-1",
		Bucket:        "pelican-cache-test",
		Prefix:        "cache",
		UrlStyle:      "path",
		AccessKeyfile: accessKeyfile,
		SecretKeyfile: secretKeyfile,
		MaxSize:       1 << 30,
	}
	registered, err := storage.RegisterTierTargets(ctx, []TierTargetConfig{targetCfg})
	require.NoError(t, err)
	require.Len(t, registered, 1)

	env := &tierTestEnv{db: db, storage: storage}
	for id := range registered {
		env.tierID = id
	}
	env.target = storage.getTierTarget(env.tierID)
	require.NotNil(t, env.target)
	for id := range storage.GetDirs() {
		env.diskID = id
	}
	require.NotEqual(t, env.diskID, env.tierID)

	env.eviction = NewEvictionManager(db, storage, EvictionConfig{
		DirConfigs: map[StorageID]EvictionDirConfig{
			env.diskID: {MaxSize: 1 << 30},
			env.tierID: {MaxSize: targetCfg.MaxSize, NoPlacement: true},
		},
	})
	env.uploader = newTierUploader(db, storage, env.eviction, 1024)
	return env
}

func TestTierLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 3*BlockDataSize+123) // multi-block, above the 1KB threshold
	for i := range data {
		data[i] = byte(i % 251)
	}
	hash := InstanceHash(fmt.Sprintf("%064d", 1))
	nsID := NamespaceID(1)
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)
	fileSize := CalculateFileSize(int64(len(data)))

	// Tier the object to S3.
	require.NoError(t, env.uploader.processObject(ctx, hash))

	// Metadata now points at the S3 target and the intent is gone.
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, env.tierID, meta.StorageID)
	intents := allTierIntents(t, env.db)
	assert.Empty(t, intents)

	// The local file is gone; usage moved from the directory to the bucket.
	localPath := env.storage.getObjectPathForDir(env.diskID, hash)
	_, statErr := os.Stat(localPath)
	assert.True(t, os.IsNotExist(statErr), "local file should be deleted after tiering")
	diskUsage, err := env.db.GetUsage(env.diskID, nsID)
	require.NoError(t, err)
	assert.Zero(t, diskUsage)
	tierUsage, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)
	assert.Equal(t, fileSize, tierUsage)

	// The bucket object is the plaintext content.
	stream, err := env.target.openStream(ctx, hash, 0, nil)
	require.NoError(t, err)
	fetched, err := io.ReadAll(stream)
	stream.Close()
	require.NoError(t, err)
	assert.Equal(t, data, fetched)

	// Ranged reads through the proxy-mode stream work.
	objStream := newTierObjectStream(ctx, env.target, hash, int64(len(data)))
	defer objStream.Close()
	_, err = objStream.Seek(int64(BlockDataSize), io.SeekStart)
	require.NoError(t, err)
	buf := make([]byte, 100)
	_, err = io.ReadFull(objStream, buf)
	require.NoError(t, err)
	assert.Equal(t, data[BlockDataSize:BlockDataSize+100], buf)

	// A pre-signed URL serves the object without credentials.
	presigned, err := env.target.redirectURL(ctx, hash, 5*time.Minute, nil)
	require.NoError(t, err)
	resp, err := http.Get(presigned)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, data, body)

	// A fresh presign stamp protects the object from eviction...
	require.NoError(t, env.db.UpdateLRU(hash, 0)) // create the LRU entry under the S3 storage ID
	env.db.setRedirectHold(time.Hour)
	require.NoError(t, env.db.RecordRedirectIssued(hash))
	evicted, _, _, err := env.storage.EvictByLRU(env.tierID, nsID, 0, 0)
	require.NoError(t, err)
	assert.Empty(t, evicted, "presign hold should block eviction")

	// ...and once the hold lapses, eviction removes DB entry and bucket object.
	env.db.setRedirectHold(time.Nanosecond)
	evicted, _, _, err = env.storage.EvictByLRU(env.tierID, nsID, 0, 0)
	require.NoError(t, err)
	require.Len(t, evicted, 1)
	exists, err := env.target.objectExists(ctx, hash)
	require.NoError(t, err)
	assert.False(t, exists, "bucket object should be deleted on eviction")
	meta, err = env.storage.GetMetadata(hash)
	require.NoError(t, err)
	assert.Nil(t, meta)
}

// TestTierChunkedObject verifies that a large chunked object — whose
// data is spread across multiple local directories in multiple chunk files —
// migrates to S3 as a single flattened blob, with every local chunk file
// removed and each contributing directory's usage released.  Large objects
// are exactly the ones chunking splits up, so this is the primary tiering
// case once chunking is enabled.
func TestTierChunkedObject(t *testing.T) {
	test_utils.SkipIfNoMinio(t)
	endpoint, accessKey, secretKey := test_utils.StartMinio(t, "pelican-cache-chunked")
	InitIssuerKeyForTests(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir1, dir2, dbDir := t.TempDir(), t.TempDir(), t.TempDir()
	keyDir := t.TempDir()
	accessKeyfile := filepath.Join(keyDir, "access")
	secretKeyfile := filepath.Join(keyDir, "secret")
	require.NoError(t, os.WriteFile(accessKeyfile, []byte(accessKey), 0600))
	require.NoError(t, os.WriteFile(secretKeyfile, []byte(secretKey), 0600))

	db, err := NewCacheDB(ctx, dbDir)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	egrp, _ := errgroup.WithContext(ctx)
	storage, err := NewStorageManager(db, []string{dir1, dir2}, 0, egrp)
	require.NoError(t, err)
	t.Cleanup(func() { storage.Close() })

	registered, err := storage.RegisterTierTargets(ctx, []TierTargetConfig{{
		ServiceUrl:    endpoint,
		Region:        "us-east-1",
		Bucket:        "pelican-cache-chunked",
		Prefix:        "cache",
		UrlStyle:      "path",
		AccessKeyfile: accessKeyfile,
		SecretKeyfile: secretKeyfile,
		MaxSize:       1 << 30,
	}})
	require.NoError(t, err)
	require.Len(t, registered, 1)
	var tierID StorageID
	for id := range registered {
		tierID = id
	}
	target := storage.getTierTarget(tierID)
	require.NotNil(t, target)

	dirCfgs := map[StorageID]EvictionDirConfig{tierID: {MaxSize: 1 << 30, NoPlacement: true}}
	for id := range storage.GetDirs() {
		dirCfgs[id] = EvictionDirConfig{MaxSize: 1 << 30}
	}
	eviction := NewEvictionManager(db, storage, EvictionConfig{DirConfigs: dirCfgs})
	uploader := newTierUploader(db, storage, eviction, 1024)

	// A two-chunk object; the chunks round-robin across dir1 and dir2.
	chunkSizeCode := BytesToChunkSizeCode(2 * 1024 * 1024)
	chunkSize := int64(ChunkSizeCodeToBytes(chunkSizeCode))
	objectSize := chunkSize*2 - 37 // just under two full chunks
	data := make([]byte, objectSize)
	for i := range data {
		data[i] = byte(i % 251)
	}
	nsID := NamespaceID(7)
	hash := InstanceHash(fmt.Sprintf("%064x", 0xC0FFEE))

	meta, err := storage.InitLazyChunkedStorage(ctx, hash, objectSize, chunkSizeCode)
	require.NoError(t, err)
	chunkCount := CalculateChunkCount(objectSize, chunkSizeCode)
	require.GreaterOrEqual(t, chunkCount, 2, "test needs a multi-chunk object")
	for i := 0; i < chunkCount; i++ {
		meta, err = storage.AllocateChunk(ctx, hash, meta, i)
		require.NoError(t, err)
	}
	require.NoError(t, storage.WriteBlocks(hash, 0, data))
	meta.Completed = time.Now().Add(-10 * time.Minute)
	meta.NamespaceID = nsID
	require.NoError(t, storage.SetMetadata(hash, meta))
	require.True(t, meta.IsChunked())

	// Record chunk file paths so we can confirm every one is removed.
	var chunkPaths []string
	for i := 0; i < chunkCount; i++ {
		sid := meta.GetChunkStorageID(i)
		chunkPaths = append(chunkPaths, storage.getChunkPath(sid, hash, i))
	}

	// Tier the chunked object.
	require.NoError(t, uploader.processObject(ctx, hash))

	// Metadata is now a single flattened S3 object.
	got, err := storage.GetMetadata(hash)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, tierID, got.StorageID)
	assert.False(t, got.IsChunked(), "relocation must flatten the chunk layout")
	assert.Equal(t, objectSize, got.ContentLength)

	// Every local chunk file is gone and each directory's usage is released.
	for _, p := range chunkPaths {
		_, statErr := os.Stat(p)
		assert.Truef(t, os.IsNotExist(statErr), "chunk file should be deleted: %s", p)
	}
	for id := range storage.GetDirs() {
		usage, err := db.GetUsage(id, nsID)
		require.NoError(t, err)
		assert.Zerof(t, usage, "disk usage should be released for storage %d", id)
	}
	tierUsage, err := db.GetUsage(tierID, nsID)
	require.NoError(t, err)
	assert.Equal(t, CalculateFileSize(objectSize), tierUsage)

	// The bucket holds the full contiguous plaintext object.
	stream, err := target.openStream(ctx, hash, 0, nil)
	require.NoError(t, err)
	fetched, err := io.ReadAll(stream)
	stream.Close()
	require.NoError(t, err)
	assert.Equal(t, data, fetched)

	// No upload intent left behind.
	intents := allTierIntents(t, db)
	assert.Empty(t, intents)
}

// tierWithReaderOpen stores an object, opens a reader on it, and tiers it, so
// the relocation commits while the local copy's release has to wait.  It
// returns the open reader and the local path.
func tierWithReaderOpen(t *testing.T, ctx context.Context, env *tierTestEnv, hash InstanceHash, nsID NamespaceID) (*ObjectReader, string, []byte) {
	t.Helper()
	data := make([]byte, 3*BlockDataSize+7)
	for i := range data {
		data[i] = byte(i % 251)
	}
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)
	reader, err := env.storage.NewObjectReader(hash)
	require.NoError(t, err)
	require.NoError(t, env.uploader.processObject(ctx, hash))
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, env.tierID, meta.StorageID, "relocation should commit while the reader is open")
	localPath := env.storage.getObjectPathForDir(env.diskID, hash)
	_, statErr := os.Stat(localPath)
	require.NoError(t, statErr, "the local copy is held for the reader")
	return reader, localPath, data
}

// TestTierDeferredReleaseSurvivesEviction reproduces a leak a reviewer found
// with a probe: the reader closes, and the object is evicted from the target
// before the deferred release runs.  Eviction deleted the upload intent along
// with the object, and the intent was the only record of the local copy's
// layout -- so the local files and their usage charge leaked until the daily
// data scan, invisible to local eviction because their LRU key had already
// moved to the target.
func TestTierDeferredReleaseSurvivesEviction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	hash := InstanceHash(fmt.Sprintf("%064d", 31))
	nsID := NamespaceID(5)
	reader, localPath, _ := tierWithReaderOpen(t, ctx, env, hash, nsID)
	require.NoError(t, env.db.UpdateLRU(hash, 0)) // give it an LRU entry on the target to evict by
	require.NoError(t, reader.Close())

	// Evicted from the target before any release has run.
	evicted, _, _, err := env.storage.EvictByLRU(env.tierID, nsID, 0, 0)
	require.NoError(t, err)
	require.Len(t, evicted, 1)

	intents := allTierIntents(t, env.db)
	require.Contains(t, intents, hash, "eviction must keep a committed relocation's intent")

	env.uploader.finishDeferredReleases(ctx)

	_, statErr := os.Stat(localPath)
	assert.True(t, os.IsNotExist(statErr), "the deferred local copy must be released after eviction")
	diskUsage, err := env.db.GetUsage(env.diskID, nsID)
	require.NoError(t, err)
	assert.Zero(t, diskUsage, "the local directory's charge must be refunded")
	tierUsage, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)
	assert.Zero(t, tierUsage, "eviction refunded the target once; nothing may refund it again")
	intents = allTierIntents(t, env.db)
	assert.Empty(t, intents)
}

// TestTierDeferredReleaseRunsWhenReaderCloses covers the timing half.  The
// release used to wait for the hourly rescan, and finishing an upload before
// the first reader is the normal order for a large object read over a WAN,
// so local copies routinely sat charged, and invisible to local eviction, for
// up to an hour.  The release now follows the reader's close directly.
// Nothing here calls finishDeferredReleases: only the production wiring runs.
func TestTierDeferredReleaseRunsWhenReaderCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		env.uploader.releaseLoop(ctx)
	}()
	t.Cleanup(func() { cancel(); <-loopDone })

	hash := InstanceHash(fmt.Sprintf("%064d", 32))
	nsID := NamespaceID(6)
	reader, localPath, _ := tierWithReaderOpen(t, ctx, env, hash, nsID)
	require.NoError(t, reader.Close())

	require.Eventually(t, func() bool {
		_, statErr := os.Stat(localPath)
		return os.IsNotExist(statErr)
	}, 10*time.Second, 20*time.Millisecond, "the local copy should be released once its reader closes")
	require.Eventually(t, func() bool {
		usage, err := env.db.GetUsage(env.diskID, nsID)
		return err == nil && usage == 0
	}, 10*time.Second, 20*time.Millisecond, "and its charge refunded")
}

// TestTierDeferredReleaseLeavesARebornCopyAlone: if a tiered object is deleted
// and fetched again under the same instance hash before its deferred release
// runs, the files at the recorded layout now belong to the new copy.  The
// release must drop its intent without touching them, and without refunding
// a target the deletion already refunded.
func TestTierDeferredReleaseLeavesARebornCopyAlone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	hash := InstanceHash(fmt.Sprintf("%064d", 33))
	nsID := NamespaceID(7)
	reader, localPath, data := tierWithReaderOpen(t, ctx, env, hash, nsID)

	require.NoError(t, env.storage.Delete(hash))
	require.NoError(t, reader.Close())
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID) // fetched again
	tierUsageBefore, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)

	env.uploader.finishDeferredReleases(ctx)

	_, statErr := os.Stat(localPath)
	assert.NoError(t, statErr, "the new copy's files must not be deleted")
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, env.diskID, meta.StorageID)
	tierUsageAfter, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)
	assert.Equal(t, tierUsageBefore, tierUsageAfter, "the target must not be refunded a second time")
	intents := allTierIntents(t, env.db)
	assert.Empty(t, intents, "the stale intent should be dropped")
}

// tierObjectForIntegrity stores and tiers a multi-block object with no reader
// open, returning its data and the metadata the relocation recorded.
func tierObjectForIntegrity(t *testing.T, ctx context.Context, env *tierTestEnv, hash InstanceHash) ([]byte, *CacheMetadata) {
	t.Helper()
	data := make([]byte, 2*BlockDataSize+99)
	for i := range data {
		data[i] = byte(i % 241)
	}
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, NamespaceID(8))
	require.NoError(t, env.uploader.processObject(ctx, hash))
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, env.tierID, meta.StorageID)
	return data, meta
}

// overwriteTieredCopy replaces a tiered object's bytes in the bucket with
// different bytes of the same length -- the substitution that size checks
// alone cannot see.
func overwriteTieredCopy(t *testing.T, ctx context.Context, env *tierTestEnv, hash InstanceHash, size int) {
	t.Helper()
	forged := bytes.Repeat([]byte{0xAB}, size)
	require.NoError(t, discardInfo(env.target.backend.Put(ctx, env.target.objectKey(hash), "", int64(size), bytes.NewReader(forged))))
}

// TestTierRecordsTheUploadedCopy: tiering records what the target stored --
// its entity tag, size and write time -- atomically with the relocation.
func TestTierRecordsTheUploadedCopy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	label := env.target.metricLabel()
	uploads := testutil.ToFloat64(tierUploadsTotal.WithLabelValues(label, tierUploadSucceeded))
	uploadBytes := testutil.ToFloat64(tierUploadBytesTotal.WithLabelValues(label, tierUploadSucceeded))

	data, meta := tierObjectForIntegrity(t, ctx, env, InstanceHash(fmt.Sprintf("%064d", 41)))
	assert.Equal(t, uploads+1, testutil.ToFloat64(tierUploadsTotal.WithLabelValues(label, tierUploadSucceeded)))
	assert.Equal(t, uploadBytes+float64(len(data)), testutil.ToFloat64(tierUploadBytesTotal.WithLabelValues(label, tierUploadSucceeded)))
	require.NotNil(t, meta.Remote, "the uploaded copy should be recorded")
	assert.NotEmpty(t, meta.Remote.ETag)
	assert.Equal(t, int64(len(data)), meta.Remote.Size)
	assert.False(t, meta.Remote.ModTime.IsZero())
}

// TestTierDetectsSubstitution covers the integrity gap a tiered object had:
// stored in plaintext and checked by size alone, a same-length replacement in
// the bucket was served with the origin's checksums attached and never
// noticed.  Now a proxied read refuses the changed copy and drops the entry,
// and the integrity scan finds it too.
func TestTierDetectsSubstitution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)
	checker := NewConsistencyChecker(env.db, env.storage, ConsistencyConfig{})

	t.Run("ProxiedReadRefusesTheChangedCopy", func(t *testing.T) {
		hash := InstanceHash(fmt.Sprintf("%064d", 42))
		data, meta := tierObjectForIntegrity(t, ctx, env, hash)
		overwriteTieredCopy(t, ctx, env, hash, len(data))

		changed := false
		stream := newTierObjectStream(ctx, env.target, hash, int64(len(data)))
		stream.expect = meta.Remote
		stream.onChanged = func() { changed = true }
		defer stream.Close()
		_, err := io.ReadAll(stream)
		require.Error(t, err, "the substituted bytes must not be served")
		assert.Contains(t, err.Error(), "changed on backing storage")
		assert.True(t, changed, "the change should be reported so the entry can be dropped")
		// The metric is counted by the cache's own onChanged hook (see
		// openTierStream), which this stream bypasses; ChangedCopyIsRefusedAndDropped
		// in TestTierRedirectServing checks it.
	})

	t.Run("IntegrityScanFindsIt", func(t *testing.T) {
		hash := InstanceHash(fmt.Sprintf("%064d", 43))
		data, meta := tierObjectForIntegrity(t, ctx, env, hash)

		ok, err := checker.VerifyObject(hash)
		require.NoError(t, err)
		assert.True(t, ok, "an untouched tiered object verifies")

		overwriteTieredCopy(t, ctx, env, hash, len(data))
		ok, err = checker.VerifyObject(hash)
		require.NoError(t, err)
		assert.False(t, ok, "a same-length substitution must fail verification")

		var mismatches, inconsistent, verified int64
		seen := tierChangedObjectsTotal.WithLabelValues(env.target.metricLabel(), tierChangeSeenByScan)
		before := testutil.ToFloat64(seen)
		require.NoError(t, checker.verifyTieredObject(ctx, hash, meta, &mismatches, &inconsistent, &verified))
		assert.Equal(t, int64(1), mismatches)
		assert.Equal(t, before+1, testutil.ToFloat64(seen))
		assert.Equal(t, int64(len(data)), inconsistent)
		gone, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		assert.Nil(t, gone, "the entry is dropped so the object is fetched from the origin again")
	})
}

// TestTierPinsReadsToTheUploadedVersion: when the bucket keeps versions, the
// recorded version names the exact bytes uploaded, so both proxied reads and
// redirects keep returning them even after the key is overwritten.
func TestTierPinsReadsToTheUploadedVersion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	backend, ok := env.target.backend.(*blobTierBackend)
	require.True(t, ok)
	require.NotNil(t, backend.s3Client)
	_, err := backend.s3Client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: &backend.s3Bucket,
		VersioningConfiguration: &s3types.VersioningConfiguration{
			Status: s3types.BucketVersioningStatusEnabled,
		},
	})
	if err != nil {
		t.Skipf("this MinIO cannot enable bucket versioning: %v", err)
	}

	hash := InstanceHash(fmt.Sprintf("%064d", 44))
	data, meta := tierObjectForIntegrity(t, ctx, env, hash)
	require.NotNil(t, meta.Remote)
	require.NotEmpty(t, meta.Remote.Version, "a versioned bucket should report the uploaded version")
	overwriteTieredCopy(t, ctx, env, hash, len(data))

	// Proxied read: pinned to the version, so still the original bytes.
	stream := newTierObjectStream(ctx, env.target, hash, int64(len(data)))
	stream.expect = meta.Remote
	got, err := io.ReadAll(stream)
	stream.Close()
	require.NoError(t, err)
	assert.Equal(t, data, got, "a version-pinned read returns the uploaded bytes")

	// Redirect: the version is signed into the URL.
	signed, err := env.target.redirectURL(ctx, hash, time.Minute, meta.Remote)
	require.NoError(t, err)
	resp, err := http.Get(signed)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, data, body, "a client sent to the bucket receives the uploaded bytes, not the overwrite")
}

func TestTierSkipsSmallAndInlineObjects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	t.Run("BelowThreshold", func(t *testing.T) {
		data := []byte("small object below the threshold")
		hash := InstanceHash(fmt.Sprintf("%064d", 2))
		storeTestObject(t, ctx, env.storage, hash, data, env.diskID, 1)

		require.NoError(t, env.uploader.processObject(ctx, hash))

		meta, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		require.NotNil(t, meta)
		assert.Equal(t, env.diskID, meta.StorageID, "small object must stay local")
	})

	t.Run("Inline", func(t *testing.T) {
		// An inline object lives in BadgerDB, not on a storage directory, so
		// there is nothing to upload even if it were large enough.  Give it a
		// content length above the threshold to prove the inline check, not
		// the size check, is what excludes it.
		data := []byte("inline object")
		hash := InstanceHash(fmt.Sprintf("%064d", 3))
		meta := &CacheMetadata{
			ETag:          "inline-etag",
			ContentLength: int64(len(data)),
			NamespaceID:   1,
			Completed:     time.Now().Add(-10 * time.Minute),
			LastValidated: time.Now(),
		}
		require.NoError(t, env.storage.StoreInline(ctx, hash, meta, data))

		stored, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		require.NotNil(t, stored)
		require.True(t, stored.IsInline(), "object should be stored inline")
		assert.False(t, env.uploader.eligible(stored), "an inline object is never a tiering candidate")

		require.NoError(t, env.uploader.processObject(ctx, hash))
		stored, err = env.storage.GetMetadata(hash)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Equal(t, StorageIDInline, stored.StorageID, "inline object must stay inline")
	})
}

// TestTierRelocationMovesLRUEntry pins the LRU bookkeeping that relocation
// depends on: the index entry has to move from the local storage ID to the
// bucket's, keeping its access timestamp, or the object becomes invisible to
// eviction on its new target (and leaves a phantom entry behind on the old
// one).  The rest of the suite stores objects without ever recording an
// access, which leaves LastAccessTime zero and skips this path entirely.
func TestTierRelocationMovesLRUEntry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 2*BlockDataSize)
	hash := InstanceHash(fmt.Sprintf("%064d", 11))
	nsID := NamespaceID(3)
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)

	// Record an access so the object has an LRU entry to move.
	require.NoError(t, env.db.UpdateLRU(hash, 0))
	before, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.False(t, before.LastAccessTime.IsZero(), "access time should be recorded")
	require.True(t, lruKeyExists(t, env.db, env.diskID, nsID, before.LastAccessTime, hash),
		"the object should start in the local LRU index")

	require.NoError(t, env.uploader.processObject(ctx, hash))

	after, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, env.tierID, after.StorageID)
	assert.Equal(t, before.LastAccessTime.UnixNano(), after.LastAccessTime.UnixNano(),
		"relocation must preserve the access time, not reset the object's LRU position")
	assert.False(t, lruKeyExists(t, env.db, env.diskID, nsID, before.LastAccessTime, hash),
		"the local LRU entry must be gone")
	assert.True(t, lruKeyExists(t, env.db, env.tierID, nsID, before.LastAccessTime, hash),
		"the object must appear in the S3 target's LRU index")
}

// TestTierDefersReleaseWhileReaderOpen covers the window between an
// object completing and a client finishing with it: tiering must not delete
// the local copy a reader is working from.  A chunked object is used because
// its reads reopen chunk files by path, so an early unlink breaks the transfer
// outright rather than surviving on an already-open descriptor.
func TestTierDefersReleaseWhileReaderOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 3*BlockDataSize+7)
	for i := range data {
		data[i] = byte(i % 251)
	}
	hash := InstanceHash(fmt.Sprintf("%064d", 12))
	nsID := NamespaceID(4)
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)
	localPath := env.storage.getObjectPathForDir(env.diskID, hash)

	// A client is part-way through the object.
	reader, err := env.storage.NewObjectReader(hash)
	require.NoError(t, err)
	head := make([]byte, BlockDataSize)
	_, err = io.ReadFull(reader, head)
	require.NoError(t, err)

	require.NoError(t, env.uploader.processObject(ctx, hash))

	// The bucket copy is authoritative, but the local file survives while the
	// reader holds it -- and the reader can still finish.
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, env.tierID, meta.StorageID, "relocation should still commit")
	_, statErr := os.Stat(localPath)
	require.NoError(t, statErr, "local file must survive while a reader holds the object")

	rest, err := io.ReadAll(reader)
	require.NoError(t, err, "the in-flight read must not be broken by tiering")
	assert.Equal(t, data[BlockDataSize:], rest)
	require.NoError(t, reader.Close())

	// The intent is kept so the cleanup can be retried, and the retry pass
	// finishes it once the reader is gone.
	intents := allTierIntents(t, env.db)
	require.Contains(t, intents, hash, "the deferred cleanup must stay recorded")

	env.uploader.finishDeferredReleases(ctx)

	_, statErr = os.Stat(localPath)
	assert.True(t, os.IsNotExist(statErr), "local file should be removed once unpinned")
	intents = allTierIntents(t, env.db)
	assert.Empty(t, intents, "the intent should be cleared after cleanup completes")
	diskUsage, err := env.db.GetUsage(env.diskID, nsID)
	require.NoError(t, err)
	assert.Zero(t, diskUsage, "the deferred release must still refund the local capacity")
}

// TestTierUploaderRecoveryAccounting covers the two recovery branches that run
// after a relocation has committed.  Both are pure accounting: getting them
// wrong silently drives a usage counter away from reality, which shows up much
// later as a bucket that will not fill or one that never drains.
func TestTierUploaderRecoveryAccounting(t *testing.T) {
	t.Run("ObjectDeletedAfterRelocation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		env := setupTierTestEnv(t, ctx)

		nsID := NamespaceID(5)
		hash := InstanceHash(fmt.Sprintf("%064d", 13))
		size := int64(4 * BlockDataSize)

		// The state a crash leaves behind when the object was deleted after
		// its relocation committed: the deletion already refunded the bucket
		// charge, so recovery must not refund it a second time.
		require.NoError(t, env.db.SetTierUploadIntent(hash, &TierUploadIntent{
			TargetStorageID:   env.tierID,
			OriginalStorageID: env.diskID,
			Key:               env.target.objectKey(hash),
			Size:              size,
			NamespaceID:       nsID,
			StartedAt:         time.Now().Add(-time.Minute),
			RelocatedAt:       time.Now().Add(-30 * time.Second),
		}))

		require.NoError(t, env.uploader.recover(ctx))

		tierUsage, err := env.db.GetUsage(env.tierID, nsID)
		require.NoError(t, err)
		assert.Zero(t, tierUsage, "recovery must not refund a charge the deletion already returned")
		intents := allTierIntents(t, env.db)
		assert.Empty(t, intents)
	})

	t.Run("LocalCleanupUnfinished", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		env := setupTierTestEnv(t, ctx)

		data := make([]byte, 2*BlockDataSize)
		hash := InstanceHash(fmt.Sprintf("%064d", 14))
		nsID := NamespaceID(6)
		storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)
		localPath := env.storage.getObjectPathForDir(env.diskID, hash)
		fileSize := CalculateFileSize(int64(len(data)))

		// Relocation committed, local cleanup did not: the object is on the
		// bucket, the local file and its charge are still there.
		require.NoError(t, env.db.AddUsage(env.tierID, nsID, fileSize))
		require.NoError(t, env.db.SetTierUploadIntent(hash, &TierUploadIntent{
			TargetStorageID:   env.tierID,
			OriginalStorageID: env.diskID,
			Key:               env.target.objectKey(hash),
			Size:              int64(len(data)),
			NamespaceID:       nsID,
			StartedAt:         time.Now().Add(-time.Minute),
			RelocatedAt:       time.Now().Add(-30 * time.Second),
		}))
		_, err := env.db.RelocateObject(hash, env.tierID, 0, nil)
		require.NoError(t, err)

		require.NoError(t, env.uploader.recover(ctx))

		_, statErr := os.Stat(localPath)
		assert.True(t, os.IsNotExist(statErr), "the leftover local file should be removed")
		diskUsage, err := env.db.GetUsage(env.diskID, nsID)
		require.NoError(t, err)
		assert.Zero(t, diskUsage, "the local charge must be refunded, not leaked")
		tierUsage, err := env.db.GetUsage(env.tierID, nsID)
		require.NoError(t, err)
		assert.Equal(t, fileSize, tierUsage, "the bucket charge belongs to the object and must remain")
	})
}

// TestTierConcurrentWorkers runs several workers at one object, the way
// repeated completion notifications can.  Exactly one may tier it, and the
// bucket copy must survive: an earlier version of the in-flight guard let the
// losing worker delete the winner's object.
func TestTierConcurrentWorkers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 2*BlockDataSize)
	for i := range data {
		data[i] = byte(i % 251)
	}
	hash := InstanceHash(fmt.Sprintf("%064d", 15))
	nsID := NamespaceID(7)
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = env.uploader.processObject(ctx, hash)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		assert.NoError(t, err, "worker %d", i)
	}

	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, env.tierID, meta.StorageID)

	// The object is in the bucket exactly once, with the right bytes, and the
	// bucket is charged for exactly one copy.
	stream, err := env.target.openStream(ctx, hash, 0, nil)
	require.NoError(t, err)
	fetched, err := io.ReadAll(stream)
	stream.Close()
	require.NoError(t, err)
	assert.Equal(t, data, fetched, "the surviving bucket object must hold the real bytes")

	tierUsage, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)
	assert.Equal(t, CalculateFileSize(int64(len(data))), tierUsage,
		"only one worker's charge may stick")
	intents := allTierIntents(t, env.db)
	assert.Empty(t, intents)
}

// TestEvictionDrainsPastHeldNamespace covers the interaction between presign
// holds and the eviction driver.  A namespace whose LRU head is entirely held
// must not stop the storage target from draining: if it did, a bucket over its
// high-water mark would never recover, and tiering would stop as soon as no
// target had room.  Driving checkAndEvict (rather than EvictByLRU directly) is
// the point -- the namespace-selection loop is where the starvation lives.
func TestEvictionDrainsPastHeldNamespace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 2*BlockDataSize)
	fileSize := CalculateFileSize(int64(len(data)))

	// Two namespaces on the bucket.  The greedier one is entirely protected by
	// presign holds; the other is evictable.
	heldNS, freeNS := NamespaceID(21), NamespaceID(22)
	var heldHashes []InstanceHash
	for i := 0; i < 3; i++ {
		h := InstanceHash(fmt.Sprintf("%064d", 30+i))
		storeTestObject(t, ctx, env.storage, h, data, env.diskID, heldNS)
		require.NoError(t, env.uploader.processObject(ctx, h))
		require.NoError(t, env.db.UpdateLRU(h, 0))
		heldHashes = append(heldHashes, h)
	}
	freeHash := InstanceHash(fmt.Sprintf("%064d", 40))
	storeTestObject(t, ctx, env.storage, freeHash, data, env.diskID, freeNS)
	require.NoError(t, env.uploader.processObject(ctx, freeHash))
	require.NoError(t, env.db.UpdateLRU(freeHash, 0))

	env.db.setRedirectHold(time.Hour)
	for _, h := range heldHashes {
		require.NoError(t, env.db.RecordRedirectIssued(h))
	}

	// Rebuild the eviction manager with a limit that forces it to evict: the
	// bucket now holds four objects and may keep one.
	eviction := NewEvictionManager(env.db, env.storage, EvictionConfig{
		DirConfigs: map[StorageID]EvictionDirConfig{
			env.diskID: {MaxSize: 1 << 30},
			env.tierID: {MaxSize: uint64(fileSize) * 4, HighWaterPercentage: 30, LowWaterPercentage: 20, NoPlacement: true},
		},
	})
	eviction.recalculateDirUsage()
	eviction.checkAndEvict()

	// The held namespace is untouched, and the evictable one was drained
	// rather than skipped along with it.
	for _, h := range heldHashes {
		meta, err := env.storage.GetMetadata(h)
		require.NoError(t, err)
		assert.NotNil(t, meta, "an object under a presign hold must survive eviction")
	}
	meta, err := env.storage.GetMetadata(freeHash)
	require.NoError(t, err)
	assert.Nil(t, meta, "eviction must move past the held namespace and drain the evictable one")
}

// TestParseInstanceHash: an instance hash names a file and a remote object,
// so one that arrives from outside the cache must have the only form a real
// one can -- 64 lowercase hex digits -- before it is used as either.
func TestParseInstanceHash(t *testing.T) {
	valid := strings.Repeat("0123456789abcdef", 4)
	hash, err := ParseInstanceHash(valid)
	require.NoError(t, err)
	assert.Equal(t, InstanceHash(valid), hash)

	for _, bad := range []string{
		"",
		valid[:63],
		valid + "0",
		strings.ToUpper(valid),
		"../" + valid[3:],
		valid[:30] + "/" + valid[31:],
		valid[:63] + "\x00",
	} {
		_, err := ParseInstanceHash(bad)
		assert.Error(t, err, "%q must be refused", bad)
	}
}

// TestParseChunkFilenameRefusesStrayFiles: a file in a storage directory
// whose name is not an instance hash is not a cache object, whatever its
// suffix.
func TestParseChunkFilenameRefusesStrayFiles(t *testing.T) {
	valid := strings.Repeat("ab", 32)
	for _, tt := range []struct {
		name  string
		hash  InstanceHash
		chunk int
		ok    bool
	}{
		{valid, InstanceHash(valid), 0, true},
		{valid + "-3", InstanceHash(valid), 2, true},
		{"notes.txt", "", 0, false},
		{"notes-2", "", 0, false},
		{valid + ".tmp", "", 0, false},
	} {
		hash, chunk, ok := ParseChunkFilename(tt.name)
		assert.Equal(t, tt.ok, ok, tt.name)
		assert.Equal(t, tt.hash, hash, tt.name)
		assert.Equal(t, tt.chunk, chunk, tt.name)
	}
}

// lruKeyExists reports whether the LRU index holds the exact entry for an
// object on a storage target.
func lruKeyExists(t *testing.T, db *CacheDB, sid StorageID, nsID NamespaceID, ts time.Time, hash InstanceHash) bool {
	t.Helper()
	var found bool
	require.NoError(t, db.db.View(func(txn *badger.Txn) error {
		_, err := txn.Get(LRUKey(sid, nsID, ts, hash))
		if err == nil {
			found = true
			return nil
		}
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		return err
	}))
	return found
}

func TestTierTargetIdentityStable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	// Re-register against the same database and bucket: the storage ID
	// must be re-associated via the bucket identity object, not reassigned.
	cfg := env.target.cfg
	registered, err := env.storage.RegisterTierTargets(ctx, []TierTargetConfig{cfg})
	require.NoError(t, err)
	require.Len(t, registered, 1)
	for id := range registered {
		assert.Equal(t, env.tierID, id)
	}
}

// newSecondCacheStorage builds a second, independent cache -- its own
// database and directory -- for tests about two caches meeting at one target.
func newSecondCacheStorage(t *testing.T, ctx context.Context) *StorageManager {
	t.Helper()
	dir := t.TempDir()
	db, err := NewCacheDB(ctx, dir)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	egrp, _ := errgroup.WithContext(ctx)
	storage, err := NewStorageManager(db, []string{dir}, 0, egrp)
	require.NoError(t, err)
	t.Cleanup(func() { storage.Close() })
	return storage
}

// TestTierTargetRefusesForeignIdentity covers two caches pointed at one
// bucket and prefix.  The cache assumes it owns everything under the prefix
// -- its sweep deletes objects it has no record of, and recovery aborts every
// incomplete upload there -- so a second cache adopting the first's target
// would have each deleting the other's objects.  It must be refused unless
// the operator explicitly takes the target over.
func TestTierTargetRefusesForeignIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx) // cache A owns the target

	cfg := env.target.cfg
	other := newSecondCacheStorage(t, ctx)
	_, err := other.RegisterTierTargets(ctx, []TierTargetConfig{cfg})
	require.Error(t, err, "a second cache must not silently share the target")
	assert.Contains(t, err.Error(), "already belongs to another cache")
	assert.Contains(t, err.Error(), "AdoptExisting")

	// Told to take it over -- after losing its database, say -- it may.
	cfg.AdoptExisting = true
	adopter := newSecondCacheStorage(t, ctx)
	registered, err := adopter.RegisterTierTargets(ctx, []TierTargetConfig{cfg})
	require.NoError(t, err)
	assert.Len(t, registered, 1)
}

// TestTierTargetRefusesInvalidIdentity: an identity object that is present
// but not a valid UUID used to be rewritten silently, which is a takeover by
// another name.  It is now refused the same way unless adopted.
func TestTierTargetRefusesInvalidIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	junk := "not-a-uuid"
	require.NoError(t, discardInfo(env.target.backend.Put(ctx, tierIdentityKey, "text/plain", int64(len(junk)), strings.NewReader(junk))))

	cfg := env.target.cfg
	_, err := newSecondCacheStorage(t, ctx).RegisterTierTargets(ctx, []TierTargetConfig{cfg})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a valid cache identity")

	cfg.AdoptExisting = true
	_, err = newSecondCacheStorage(t, ctx).RegisterTierTargets(ctx, []TierTargetConfig{cfg})
	require.NoError(t, err)
	uid, fresh, err := env.target.resolveIdentity(ctx, false)
	require.NoError(t, err)
	assert.False(t, fresh)
	_, parseErr := uuid.Parse(uid)
	assert.NoError(t, parseErr, "adopting should leave a valid identity behind")
}

func TestTierUploaderRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)

	data := make([]byte, 8192)
	hash := InstanceHash(fmt.Sprintf("%064d", 3))
	nsID := NamespaceID(1)
	storeTestObject(t, ctx, env.storage, hash, data, env.diskID, nsID)
	fileSize := CalculateFileSize(int64(len(data)))

	// Simulate a crash mid-upload: usage charged, intent recorded, object
	// bytes (fully) uploaded — but the relocation never committed.
	require.NoError(t, env.db.AddUsage(env.tierID, nsID, fileSize))
	require.NoError(t, env.db.SetTierUploadIntent(hash, &TierUploadIntent{
		TargetStorageID:   env.tierID,
		OriginalStorageID: env.diskID,
		Key:               env.target.objectKey(hash),
		Size:              int64(len(data)),
		NamespaceID:       nsID,
		StartedAt:         time.Now(),
	}))
	require.NoError(t, discardInfo(env.target.uploadObject(ctx, hash, "", int64(len(data)), newZeroReader(len(data)))))

	require.NoError(t, env.uploader.recover(ctx))

	// The uncommitted bucket object is removed, the charge refunded, the
	// intent dropped, and the object re-queued for upload.
	exists, err := env.target.objectExists(ctx, hash)
	require.NoError(t, err)
	assert.False(t, exists, "uncommitted upload should be deleted during recovery")
	tierUsage, err := env.db.GetUsage(env.tierID, nsID)
	require.NoError(t, err)
	assert.Zero(t, tierUsage)
	intents := allTierIntents(t, env.db)
	assert.Empty(t, intents)
	select {
	case queued := <-env.uploader.queue:
		assert.Equal(t, hash, queued)
	default:
		t.Fatal("expected the recovered object to be re-queued for tiering")
	}
}

// TestTierRedirectDropsAuthorizationCrossHost pins the safety property that
// makes the S3 presigned-URL redirect safe by default: a spec-compliant
// HTTP client — specifically the one Pelican itself uses (config.GetClient,
// which sets no CheckRedirect) — does NOT forward the Authorization header
// to the redirect target when that target is a different hostname, as a
// real S3 provider always is.  The cross-host redirect is exactly what the
// cache issues in tryTierRedirect, so this guarantees a client's bearer token
// is never disclosed to the S3 endpoint.
//
// The same-hostname case (different port) shows the converse, and is why the
// cache cannot simply redirect everything: net/http compares hostnames and
// ignores ports, so an endpoint co-located with the cache does receive the
// header.  redirectRetainsAuthorization is what detects that arrangement --
// including the subdomain form, which this loopback-only test cannot stage --
// and tryTierRedirect proxies those targets instead.  See
// TestRedirectRetainsAuthorization.
func TestTierRedirectDropsAuthorizationCrossHost(t *testing.T) {
	// s3Backend stands in for the S3 provider (the redirect target); it
	// records whether the Authorization header survived the hop.
	var sawAuth string
	s3Backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Backend.Close()
	backendURL, err := url.Parse(s3Backend.URL)
	require.NoError(t, err)

	// cache stands in for the cache endpoint; it 307s to the "S3 provider"
	// on a chosen hostname, mirroring http.Redirect in tryTierRedirect.
	var redirectHost string // set per subtest
	cache := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := *backendURL
		target.Host = redirectHost + ":" + backendURL.Port()
		http.Redirect(w, r, target.String(), http.StatusTemporaryRedirect)
	}))
	defer cache.Close()

	// The Pelican client's redirect policy: config.GetClient sets no
	// CheckRedirect, so this mirrors exactly how a real transfer follows the
	// cache's redirect.  (Use a bare client with the same policy to avoid
	// pulling in TLS/federation setup.)
	client := &http.Client{}

	tests := []struct {
		name         string
		redirectHost string
		wantStripped bool
	}{
		// A real S3 provider is always a different hostname than the cache.
		{"cross-host (real S3)", "localhost", true},
		// Documents the residual same-hostname exposure.
		{"same-host different-port", "127.0.0.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sawAuth = ""
			redirectHost = tt.redirectHost
			req, err := http.NewRequest(http.MethodGet, cache.URL, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer super-secret-token")
			resp, err := client.Do(req)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			if tt.wantStripped {
				assert.Empty(t, sawAuth,
					"Authorization must be stripped on the cross-host redirect to S3")
			} else {
				assert.Equal(t, "Bearer super-secret-token", sawAuth,
					"a same-hostname redirect preserves Authorization, which is what the guard is for")
			}
		})
	}
}

// TestRedirectRetainsAuthorization pins the guard that decides whether an S3
// target may be served by redirect at all.  It has to match net/http's rule
// (isDomainOrSubdomain), and the subdomain cases are the ones worth pinning:
// an endpoint like s3.cache.example.org beside a cache on cache.example.org
// keeps the client's Authorization header, and getting this wrong hands
// federation tokens to the object store.
func TestRedirectRetainsAuthorization(t *testing.T) {
	tests := []struct {
		name       string
		dest       string
		cache      string
		wantRetain bool
	}{
		{"unrelated host", "https://s3.amazonaws.com", "cache.example.org", false},
		{"same host", "https://cache.example.org", "cache.example.org", true},
		{"same host, different port", "https://cache.example.org:9000", "cache.example.org", true},
		{"endpoint is a subdomain of the cache", "https://s3.cache.example.org", "cache.example.org", true},
		{"virtual-host bucket under a subdomain", "https://bucket.s3.cache.example.org", "cache.example.org", true},
		{"cache is a subdomain of the endpoint", "https://example.org", "cache.example.org", false},
		{"shared suffix but not a subdomain", "https://s3-cache.example.org", "cache.example.org", false},
		{"sibling subdomains", "https://s3.example.org", "cache.example.org", false},
		{"IP literal endpoint", "https://192.0.2.10:9000", "cache.example.org", false},
		{"case and trailing dot folded", "https://S3.CACHE.example.org", "cache.example.org", true},
		{"unknown cache host is treated as unsafe", "https://s3.amazonaws.com", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantRetain, redirectRetainsAuthorization(tt.dest, tt.cache))
		})
	}
}

// TestTierRedirectServing is a handler-level end-to-end test: it stands up a
// real persistent cache with an S3 target (minio), lets the tiering
// pipeline move a completed object into the bucket, and asserts that a GET
// through serveObject is answered with a 307 to a working pre-signed URL —
// and with the proxied bytes when redirect is disabled.
func TestTierRedirectServing(t *testing.T) {
	test_utils.SkipIfNoMinio(t)
	endpoint, accessKey, secretKey := test_utils.StartMinio(t, "pelican-redirect-test")

	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	InitIssuerKeyForTests(t)

	ctx, cancel := context.WithCancel(context.Background())
	egrp, _ := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})

	// Stub federation so NewPersistentCache resolves offline.
	config.SetFederation(pelican_url.FederationDiscovery{
		DiscoveryEndpoint: "https://cache.example:8443",
		DirectorEndpoint:  "https://cache.example:8443",
	})

	keyDir := t.TempDir()
	accessKeyfile := filepath.Join(keyDir, "access")
	secretKeyfile := filepath.Join(keyDir, "secret")
	require.NoError(t, os.WriteFile(accessKeyfile, []byte(accessKey), 0600))
	require.NoError(t, os.WriteFile(secretKeyfile, []byte(secretKey), 0600))

	setTierTargets(t, []interface{}{
		map[string]interface{}{
			"ServiceUrl":    endpoint,
			"Bucket":        "pelican-redirect-test",
			"Prefix":        "cache",
			"MaxSize":       "1GB",
			"AccessKeyfile": accessKeyfile,
			"SecretKeyfile": secretKeyfile,
		},
	})
	require.NoError(t, param.Cache_TieringThreshold.Set("1KB"))

	tmpDir := t.TempDir()
	pc, err := NewPersistentCache(ctx, egrp, PersistentCacheConfig{
		Mode:        CacheModeServer,
		BaseDir:     tmpDir,
		StorageDirs: []StorageDirConfig{{Path: tmpDir}},
		DeferConfig: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	require.NotNil(t, pc.tierUploader, "uploader should be wired when S3 targets are configured")

	var tierID StorageID
	for id := range pc.storage.tierTargets {
		tierID = id
	}

	// Inject a public namespace so the tokenless GET authorizes.
	require.NoError(t, pc.ac.updateConfig([]server_structs.NamespaceAd{{
		Path: "/test",
		Caps: server_structs.Capabilities{PublicReads: true, Reads: true},
	}}))

	// Store an object; the completion hook enqueues it for tiering and a
	// background worker moves it into the bucket.
	const objectPath = "/test/redirected_object.bin"
	const etag = "redirect-test-etag"
	normalized := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(normalized)
	instanceHash := pc.db.InstanceHash(etag, objectHash)
	var diskID StorageID
	for id := range pc.storage.GetDirs() {
		diskID = id
	}
	data := bytes.Repeat([]byte("s3-redirect-test-data\n"), 700) // ~15 KiB
	storeTestObject(t, ctx, pc.storage, instanceHash, data, diskID, NamespaceID(1))
	require.NoError(t, pc.db.SetLatestETag(objectHash, etag, time.Now()))
	// Carry the origin's ETag, as a fetched object would.  Merge it in rather
	// than rewriting the whole record: storing the object already fired the
	// completion hook, so an upload may be relocating the object right now,
	// and writing back a copy read before that relocation would point the
	// metadata at the local copy the upload has just deleted.
	require.NoError(t, pc.db.MergeMetadata(instanceHash, &CacheMetadata{ETag: etag}))

	// Nudge the queue directly (storeTestObject bypasses some completion
	// paths) and wait for the relocation to land.
	pc.tierUploader.MaybeEnqueue(instanceHash)
	require.Eventually(t, func() bool {
		meta, err := pc.storage.GetMetadata(instanceHash)
		return err == nil && meta != nil && meta.StorageID == tierID
	}, 15*time.Second, 50*time.Millisecond, "object should be tiered to the S3 target")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pc.serveObject(w, r)
	}))
	t.Cleanup(srv.Close)

	// Each way of answering is counted against the target, so an operator
	// can see how much of its traffic bypasses the cache.
	label := pc.storage.getTierTarget(tierID).metricLabel()
	assert.Equal(t, 1.0, testutil.ToFloat64(tierRedirectCapable.WithLabelValues(label)))
	served := func(mode string) float64 {
		return testutil.ToFloat64(tierRequestsTotal.WithLabelValues(label, mode))
	}
	redirectedBytes := func() float64 {
		return testutil.ToFloat64(tierRedirectedBytesTotal.WithLabelValues(label))
	}

	// Default mode: the GET is answered with a 307 to a pre-signed URL.
	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	redirects, handedOff := served(tierServedByRedirect), redirectedBytes()
	resp, err := noRedirectClient.Get(srv.URL + objectPath)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	assert.Equal(t, redirects+1, served(tierServedByRedirect))
	assert.Equal(t, handedOff+float64(len(data)), redirectedBytes(), "a whole-object redirect hands off the whole object")
	location := resp.Header.Get("Location")
	require.NotEmpty(t, location)
	assert.Contains(t, location, "pelican-redirect-test", "redirect should point at the bucket")
	assert.Contains(t, location, "X-Amz-Signature", "redirect should be pre-signed")

	// The pre-signed URL serves the object bytes without credentials.
	resp, err = http.Get(location)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, data, body)

	// A default http.Client follows the redirect transparently.
	resp, err = http.Get(srv.URL + objectPath)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, data, body)

	// Range requests survive the redirect (the client re-applies Range to
	// the pre-signed URL and S3 honors it).
	handedOff = redirectedBytes()
	req, err := http.NewRequest(http.MethodGet, srv.URL+objectPath, nil)
	require.NoError(t, err)
	req.Header.Set("Range", "bytes=100-199")
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Equal(t, data[100:200], body)
	assert.Equal(t, handedOff+100, redirectedBytes(), "a ranged redirect hands off only the range")

	// A revalidation with the ETag the client holds is answered by the cache
	// with a 304, not redirected: the target's own ETag never matches.
	notModified := served(tierServedNotModified)
	req, err = http.NewRequest(http.MethodGet, srv.URL+objectPath, nil)
	require.NoError(t, err)
	req.Header.Set("If-None-Match", etag)
	resp, err = noRedirectClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusNotModified, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("Location"))
	assert.Equal(t, notModified+1, served(tierServedNotModified))

	// With redirect disabled, the same GET proxies the bytes through the
	// cache (S3 stream mode) with a plain 200.
	require.NoError(t, param.Cache_TieringDisableRedirect.Set(true))
	t.Cleanup(func() { _ = param.Cache_TieringDisableRedirect.Set(false) })
	proxied := served(tierServedByProxy)
	resp, err = noRedirectClient.Get(srv.URL + objectPath)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "proxy-mode GET failed: %s", string(body))
	assert.Equal(t, data, body)
	assert.Equal(t, proxied+1, served(tierServedByProxy))

	// Proxy-mode range request is served by the cache itself.
	req, err = http.NewRequest(http.MethodGet, srv.URL+objectPath, nil)
	require.NoError(t, err)
	req.Header.Set("Range", "bytes=4000-4999")
	resp, err = noRedirectClient.Do(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Equal(t, data[4000:5000], body)

	// The credential check runs against the redirect host the target reported
	// at startup, before a URL is minted.  A URL that comes back pointing
	// anywhere else must not be handed out on the strength of a check made
	// about somewhere else; the cache proxies instead.
	t.Run("RedirectToUnprobedHostIsRefused", func(t *testing.T) {
		require.NoError(t, param.Cache_TieringDisableRedirect.Set(false))
		t.Cleanup(func() { _ = param.Cache_TieringDisableRedirect.Set(true) })

		target := pc.storage.getTierTarget(tierID)
		require.NotNil(t, target)
		original := target.backend
		target.backend = fixedURLBackend{TierBackend: original, url: "https://elsewhere.example.net/k"}
		t.Cleanup(func() { target.backend = original })

		resp, err := noRedirectClient.Get(srv.URL + objectPath)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode,
			"a URL for an unprobed host must be proxied, not redirected to")
		assert.Empty(t, resp.Header.Get("Location"))
		assert.Equal(t, data, body)
	})

	// A target that hands out a non-HTTP URL is gated on the client saying it
	// can follow one.  Make the target look like one whose storage the client
	// shares -- it reports file:// at startup and mints file:// URLs -- and
	// check both directions.  Everything else about it is unchanged, so a
	// request that is refused the redirect still gets its bytes.
	t.Run("FileRedirectRequiresClientOptIn", func(t *testing.T) {
		require.NoError(t, param.Cache_TieringDisableRedirect.Set(false))
		t.Cleanup(func() { _ = param.Cache_TieringDisableRedirect.Set(true) })

		target := pc.storage.getTierTarget(tierID)
		require.NotNil(t, target)
		original, scheme, host, shared := target.backend, target.redirectScheme, target.redirectHost, target.shared
		target.backend = fixedURLBackend{TierBackend: original, url: "file:///srv/shared/objects/obj.dat"}
		target.redirectScheme, target.redirectHost = "file", ""
		// What a client checks the directory it reaches against.
		target.shared = &posixTierBackend{dir: "/srv/shared", rootIno: 42}
		t.Cleanup(func() {
			target.backend, target.redirectScheme, target.redirectHost, target.shared = original, scheme, host, shared
		})

		// No advertisement: the file:// URL must not be sent, and the cache
		// serves the object itself -- and says why.
		schemeSkips := testutil.ToFloat64(tierRedirectSkippedTotal.WithLabelValues(target.metricLabel(), tierSkipSchemeNotAccepted))
		plainResp, err := noRedirectClient.Get(srv.URL + objectPath)
		require.NoError(t, err)
		plainBody, err := io.ReadAll(plainResp.Body)
		plainResp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, plainResp.StatusCode,
			"without the advertisement the cache must serve the bytes itself")
		assert.Equal(t, data, plainBody)
		assert.Equal(t, schemeSkips+1,
			testutil.ToFloat64(tierRedirectSkippedTotal.WithLabelValues(target.metricLabel(), tierSkipSchemeNotAccepted)))

		advertising := func(advertisement string) *http.Response {
			req, err := http.NewRequest(http.MethodGet, srv.URL+objectPath, nil)
			require.NoError(t, err)
			req.Header.Set(server_structs.AcceptRedirectHeader, advertisement)
			resp, err := noRedirectClient.Do(req)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp
		}

		// A client that would follow file:// without checking the directory
		// it reaches is served the bytes too.
		resp := advertising(server_structs.RedirectSchemeFile)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "a client that does not check the directory is not redirected")
		assert.Equal(t, schemeSkips+2,
			testutil.ToFloat64(tierRedirectSkippedTotal.WithLabelValues(target.metricLabel(), tierSkipSchemeNotAccepted)))

		// Advertised: the redirect is issued, naming the directory.  (That a
		// file:// destination raises no Authorization concern is covered by
		// TestRedirectSendsCredentials.)
		resp = advertising(server_structs.RedirectSchemeFileVerified)
		assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
		assert.Equal(t, "file:///srv/shared/objects/obj.dat", resp.Header.Get("Location"))
		named, err := server_structs.ParseFileTarget(resp.Header.Get(server_structs.FileTargetHeader))
		require.NoError(t, err)
		assert.Equal(t, server_structs.FileTarget{Root: "/srv/shared", Inode: 42, ID: target.identity}, named)
	})

	// The redirect stamped a presign hold: eviction must skip the object.
	evicted, _, _, err := pc.storage.EvictByLRU(tierID, NamespaceID(1), 0, 0)
	require.NoError(t, err)
	assert.Empty(t, evicted, "presign hold should protect the object from eviction")

	// Last, since it destroys the object: overwrite the bucket copy and read
	// through Get (the prestage path), which proxies with its own stream.  The
	// read must refuse the replacement and drop the entry, so the next
	// request goes back to the origin.
	t.Run("ChangedCopyIsRefusedAndDropped", func(t *testing.T) {
		target := pc.storage.getTierTarget(tierID)
		require.NotNil(t, target)
		forged := bytes.Repeat([]byte{0xAB}, len(data))
		require.NoError(t, discardInfo(target.backend.Put(ctx, target.objectKey(instanceHash), "", int64(len(forged)), bytes.NewReader(forged))))

		seenOnRead := tierChangedObjectsTotal.WithLabelValues(label, tierChangeSeenOnRead)
		before := testutil.ToFloat64(seenOnRead)
		rc, err := pc.Get(ctx, objectPath, "")
		require.NoError(t, err)
		got, err := io.ReadAll(rc)
		rc.Close()
		require.Error(t, err, "the replaced bytes must not be served")
		assert.Equal(t, before+1, testutil.ToFloat64(seenOnRead))
		assert.NotEqual(t, forged, got)
		require.Eventually(t, func() bool {
			meta, err := pc.storage.GetMetadata(instanceHash)
			return err == nil && meta == nil
		}, 10*time.Second, 50*time.Millisecond, "the entry should be dropped once the change is seen")
	})
}

// allTierIntents returns every recorded upload intent, keyed by hash.
func allTierIntents(t *testing.T, db *CacheDB) map[InstanceHash]*TierUploadIntent {
	t.Helper()
	page, err := db.ListTierUploadIntents("", 1<<20)
	require.NoError(t, err)
	intents := make(map[InstanceHash]*TierUploadIntent, len(page))
	for _, e := range page {
		intents[e.Hash] = e.Intent
	}
	return intents
}

// discardInfo drops the object info an upload reports, for call sites that
// only care whether it succeeded.
func discardInfo(_ TierObjectInfo, err error) error { return err }

// fixedURLBackend wraps a real backend but hands out a fixed redirect URL,
// so a test can make the target point somewhere other than it reported at
// startup.  Everything else is delegated, so the proxy path still works.
type fixedURLBackend struct {
	TierBackend
	url string
}

func (f fixedURLBackend) RedirectURL(_ context.Context, _ string, _ time.Duration, _ *TierObjectInfo) (string, error) {
	return f.url, nil
}

// TestClientAcceptsRedirectScheme covers the advertisement parser, including
// the forms a client might reasonably send.
func TestClientAcceptsRedirectScheme(t *testing.T) {
	tests := []struct {
		name   string
		header string
		scheme string
		want   bool
	}{
		{"exact", "file", "file", true},
		{"list", "file, unix", "unix", true},
		{"padded", "  file  ", "file", true},
		{"case-insensitive", "FILE", "file", true},
		{"absent", "", "file", false},
		{"different scheme", "unix", "file", false},
		{"empty scheme never matches", "file", "", false},
		{"substring must not match", "filesystem", "file", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://cache.example.org/ns/obj", nil)
			if tt.header != "" {
				r.Header.Set(server_structs.AcceptRedirectHeader, tt.header)
			}
			assert.Equal(t, tt.want, clientAcceptsRedirectScheme(r, tt.scheme))
		})
	}
}

// TestRedirectSendsCredentials covers the scheme half of the decision: the
// host comparison only means something for a destination the client will
// make an HTTP request to.
func TestRedirectSendsCredentials(t *testing.T) {
	tests := []struct {
		name   string
		scheme string
		host   string
		cache  string
		want   bool
	}{
		{"unrelated https host", "https", "s3.amazonaws.com", "cache.example.org", false},
		{"subdomain of the cache", "https", "s3.cache.example.org", "cache.example.org", true},
		{"plain http subdomain", "http", "s3.cache.example.org", "cache.example.org", true},
		// The client reads a file:// URL locally; no request is made to a
		// host, so there is no header on the wire to forward.
		{"file URL", "file", "", "cache.example.org", false},
		// Nothing was learned at startup: fail closed so the caller proxies.
		{"unknown destination", "", "", "cache.example.org", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := &tierTarget{redirectScheme: tt.scheme, redirectHost: tt.host}
			assert.Equal(t, tt.want, target.redirectSendsCredentials(tt.cache))
		})
	}
}

// newZeroReader returns a reader yielding n zero bytes.
func newZeroReader(n int) io.Reader {
	return io.LimitReader(zeroReader{}, int64(n))
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestTierConsistencySweep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := setupTierTestEnv(t, ctx)
	nsID := NamespaceID(1)

	checker := NewConsistencyChecker(env.db, env.storage, ConsistencyConfig{
		MinAgeForCleanup: 0, // disable the grace period for the test
	})

	// A valid tiered object that must survive both sweeps.
	keepData := make([]byte, 4096)
	keepHash := InstanceHash(fmt.Sprintf("%064d", 4))
	storeTestObject(t, ctx, env.storage, keepHash, keepData, env.diskID, nsID)
	require.NoError(t, env.uploader.processObject(ctx, keepHash))

	// A stray bucket object with no metadata.
	strayHash := InstanceHash(fmt.Sprintf("%064d", 5))
	require.NoError(t, discardInfo(env.target.uploadObject(ctx, strayHash, "", 128, newZeroReader(128))))

	// An S3-resident DB entry whose bucket object is missing.
	ghostHash := InstanceHash(fmt.Sprintf("%064d", 6))
	require.NoError(t, env.db.SetMetadata(ghostHash, &CacheMetadata{
		ContentLength: 2048,
		SourceURL:     "pelican://example.com/ghost",
		StorageID:     env.tierID,
		NamespaceID:   nsID,
		Completed:     time.Now().Add(-time.Hour),
	}))

	// The regular metadata scan must NOT treat S3-resident entries as
	// orphaned DB entries (they have no local chunk files by design).
	require.NoError(t, checker.RunMetadataScan(ctx, nil))
	meta, err := env.storage.GetMetadata(keepHash)
	require.NoError(t, err)
	require.NotNil(t, meta, "metadata scan must not delete S3-resident entries")
	assert.Equal(t, env.tierID, meta.StorageID)

	// The S3 sweep removes the stray bucket object and the ghost DB entry
	// while leaving the valid object alone.
	label := env.target.metricLabel()
	removedRemote := testutil.ToFloat64(tierSweepRemovedTotal.WithLabelValues(label, tierSweepRemovedRemoteObject))
	removedEntries := testutil.ToFloat64(tierSweepRemovedTotal.WithLabelValues(label, tierSweepRemovedEntry))
	sweepStart := float64(time.Now().Unix())
	require.NoError(t, checker.RunTierScan(ctx))
	assert.Equal(t, removedRemote+1, testutil.ToFloat64(tierSweepRemovedTotal.WithLabelValues(label, tierSweepRemovedRemoteObject)))
	assert.Equal(t, removedEntries+1, testutil.ToFloat64(tierSweepRemovedTotal.WithLabelValues(label, tierSweepRemovedEntry)))
	assert.GreaterOrEqual(t, testutil.ToFloat64(tierSweepLastSuccess.WithLabelValues(label)), sweepStart)

	exists, err := env.target.objectExists(ctx, strayHash)
	require.NoError(t, err)
	assert.False(t, exists, "stray bucket object should be removed")

	ghostMeta, err := env.storage.GetMetadata(ghostHash)
	require.NoError(t, err)
	assert.Nil(t, ghostMeta, "DB entry without a bucket object should be removed")

	exists, err = env.target.objectExists(ctx, keepHash)
	require.NoError(t, err)
	assert.True(t, exists, "valid tiered object should survive the sweep")
	meta, err = env.storage.GetMetadata(keepHash)
	require.NoError(t, err)
	require.NotNil(t, meta)
}
