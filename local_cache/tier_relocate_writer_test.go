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
	"context"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/error_codes"
)

// The tests here check a download whose object is uploaded to an ordinary
// tiering target, and its record moved there, between its last block and its
// transfer's result -- which the transfer reports only once it has checked
// the body it received.

// endAfterTiering runs a download that writes its whole object and then
// waits for its transfer's result, which is result; in between, the object is
// tiered, and then afterTiering runs if it is not nil.  It returns the
// download's environment and the target once the download has ended.
func endAfterTiering(t *testing.T, result *client.TransferResults, afterTiering func(env *tornBlockEnv)) (env *tornBlockEnv, target *tierTarget) {
	t.Helper()
	h := startAdoptHarness(t, time.Nanosecond, result, func(h *adoptHarness) {
		env = h.env
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		registered, err := env.storage.RegisterTierTargets(ctx, []TierTargetConfig{{ProviderURL: "mem://", Prefix: "t", MaxSize: 1 << 30}})
		require.NoError(t, err)
		diskID := env.diskID()
		dirs := map[StorageID]EvictionDirConfig{diskID: {MaxSize: 1 << 30}}
		for id := range registered {
			dirs[id] = EvictionDirConfig{MaxSize: 1 << 30, NoPlacement: true}
			target = env.storage.getTierTarget(id)
		}
		eviction := NewEvictionManager(env.db, env.storage, EvictionConfig{DirConfigs: dirs})
		env.storage.SetChooseDir(eviction.ChooseDiskStorage)
		uploader := newTierUploader(env.db, env.storage, eviction, 1024)

		_, err = h.inner.Write(env.data[tornCut:])
		require.NoError(t, err)
		require.NoError(t, h.inner.Close())
		require.NoError(t, uploader.processObject(ctx, env.hash))
		meta, err := env.db.GetMetadata(env.hash)
		require.NoError(t, err)
		require.NotNil(t, meta)
		require.Equal(t, target.id, meta.StorageID, "the object should be on the tiering target")
		if afterTiering != nil {
			afterTiering(env)
		}

		pc := &PersistentCache{storage: env.storage, db: env.db}
		dl := &persistentDownload{instanceHash: env.hash, completionDone: make(chan struct{})}
		h.onExit = func(err error) { pc.endAdoptedDownload(dl, h.dw.diskFence(), h.state, err) }
	})
	_ = <-h.exitErr
	h.wg.Wait()
	assert.Zero(t, env.storage.fences.size(), "the download's fence must be released")
	return env, target
}

// condemningResult is a transfer that received its whole body and then found
// it bad.
func condemningResult() *client.TransferResults {
	return &client.TransferResults{Error: error_codes.NewTransferError(
		errors.New("download error after server response started: 500: upstream verification failed"))}
}

// TestDownloadRecordsChecksumsOfATieredObject checks that the checksums a
// download's transfer reports are recorded although the object was tiered
// first: they are the object's wherever it is held, and without them a later
// request for the object's digest, and the integrity scan, have none.
func TestDownloadRecordsChecksumsOfATieredObject(t *testing.T) {
	env, target := endAfterTiering(t, checksummedResult(), nil)
	meta, err := env.db.GetMetadata(env.hash)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.NotEmpty(t, meta.Checksums, "the result's checksums must be recorded")
	assert.Equal(t, target.id, meta.StorageID, "and the object left where it is")
	assert.NotNil(t, meta.Remote)
	assert.False(t, meta.Completed.IsZero())
	assert.Nil(t, blockStateRow(t, env.db, env.hash))
}

// TestDownloadRecordsNoChecksumsOnceATieredObjectIsDeleted checks the same
// when the tiered object is deleted before the result: nothing is recorded,
// neither where no record is left nor in the record of a new fetch.
func TestDownloadRecordsNoChecksumsOnceATieredObjectIsDeleted(t *testing.T) {
	env, _ := endAfterTiering(t, checksummedResult(), func(env *tornBlockEnv) {
		require.NoError(t, env.storage.Delete(env.hash))
	})
	meta, err := env.db.GetMetadata(env.hash)
	require.NoError(t, err)
	assert.Nil(t, meta, "a record of the deleted object made from its checksums")

	env, _ = endAfterTiering(t, checksummedResult(), func(env *tornBlockEnv) {
		require.NoError(t, env.storage.Delete(env.hash))
		env.reinit(t)
	})
	meta, err = env.db.GetMetadata(env.hash)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Empty(t, meta.Checksums, "the checksums were recorded for an object fetched since")
}

// TestCondemnedDownloadDropsATieredObject checks that a transfer that finds
// its body bad drops the object although it was tiered first -- the target
// holds the same bad bytes -- and that it drops nothing that was fetched
// since.
func TestCondemnedDownloadDropsATieredObject(t *testing.T) {
	env, target := endAfterTiering(t, condemningResult(), nil)
	meta, err := env.db.GetMetadata(env.hash)
	require.NoError(t, err)
	assert.Nil(t, meta, "an object its own download condemned is still cached")
	_, exists, err := target.objectInfo(context.Background(), env.hash)
	require.NoError(t, err)
	assert.False(t, exists, "the bad copy is still on the tiering target")

	env, _ = endAfterTiering(t, condemningResult(), func(env *tornBlockEnv) {
		require.NoError(t, env.storage.Delete(env.hash))
		env.reinit(t)
	})
	meta, err = env.db.GetMetadata(env.hash)
	require.NoError(t, err)
	assert.NotNil(t, meta, "the download dropped an object fetched since")
}
