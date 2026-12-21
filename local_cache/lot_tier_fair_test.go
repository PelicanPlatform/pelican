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
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/lotman"
	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// These tests tier to a shared-filesystem target, which the cache does not
// support on Windows; hence the build constraint.

// initLotmanForTieringTest starts lotman the way the V2 cache launcher does,
// for a cache with one tiering target of targetSize bytes, and returns the lot
// manager it built.
func initLotmanForTieringTest(t *testing.T, ctx context.Context, targetSize uint64, ads []server_structs.NamespaceAd) *core.Manager {
	t.Helper()
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	discovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/pelican-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"director_endpoint": "https://%[1]s/director", "namespace_registration_endpoint": "https://%[1]s/registry", "jwks_uri": "https://%[1]s/jwks"}`, r.Host)
	}))
	t.Cleanup(discovery.Close)

	// The discovery URL has to be in place before InitServer, which resolves
	// the federation once.
	require.NoError(t, param.Federation_DiscoveryUrl.Set(discovery.URL))
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))
	_ = config.InitServer(ctx, server_structs.CacheType)
	require.NoError(t, param.Cache_EnableV2.Set(true))
	require.NoError(t, param.Cache_HighWaterMark.Set("100g"))
	require.NoError(t, param.Cache_LowWaterMark.Set("50g"))
	require.NoError(t, param.Lotman_LotHome.Set(t.TempDir()))
	require.NoError(t, param.Lotman_DefaultLotExpirationLifetime.Set(168*time.Hour))
	require.NoError(t, param.Lotman_DefaultLotDeletionLifetime.Set(168*time.Hour))

	sdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "server.sqlite")+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"), &gorm.Config{})
	require.NoError(t, err)
	database.ServerDatabase = sdb
	t.Cleanup(func() {
		database.ServerDatabase = nil
		if sqlDB, err := sdb.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	lotman.SetFederationPrefix("/" + lotTierTestFed)
	lotman.SetLotDiskPaths([]string{t.TempDir()})
	lotman.SetTieringTargets([]uint64{targetSize})
	t.Cleanup(func() {
		lotman.SetFederationPrefix("")
		lotman.SetLotDiskPaths(nil)
		lotman.SetTieringTargets(nil)
	})

	require.True(t, lotman.InitLotman(ads), "InitLotman")
	m := lotman.GetManager()
	require.NotNil(t, m)
	return m
}

// TestTieredNamespacesEvictFairly fills a tiering target from two namespaces,
// one of them busy. Each namespace gets a lot on the target of its own, so
// freeing space there takes it from the namespace over its share; the quiet
// namespace's objects stay, even though they are the least recently used.
func TestTieredNamespacesEvictFairly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const targetSize = 1 << 20
	m := initLotmanForTieringTest(t, ctx, targetSize, []server_structs.NamespaceAd{{Path: "/busy"}, {Path: "/quiet"}})

	env := newPosixTierEnv(t, ctx, TierTargetConfig{MaxSize: targetSize})
	env.public["/busy"] = true
	env.public["/quiet"] = true
	pc := &PersistentCache{
		db:           env.db,
		storage:      env.storage,
		eviction:     env.eviction,
		lotMgr:       m,
		lotIndex:     newLotIndex(),
		namespaceMap: map[string]NamespaceID{},
		defaultFed:   lotTierTestFed,
	}
	require.NoError(t, pc.lotIndex.rebuildFromManager(m))
	env.uploader.targetBucket = func(meta *CacheMetadata) NamespaceID {
		return pc.bucketInTier(meta, core.TierTiered)
	}
	env.eviction.SetLotPlanner(pc)

	// The quiet namespace's objects go first, so they are the least recently
	// used on the target; the busy namespace then fills it past its high
	// watermark.
	const size = 64 << 10
	tier := func(path string) InstanceHash {
		hash := ingestForLotTierTest(t, ctx, pc, env, path, size)
		require.NoError(t, env.uploader.processObject(ctx, hash))
		meta, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		require.Equal(t, env.tierID, meta.StorageID, "%s should have been tiered", path)
		return hash
	}
	var quiet, busy []InstanceHash
	for i := 0; i < 2; i++ {
		quiet = append(quiet, tier(fmt.Sprintf("/quiet/%d.bin", i)))
	}
	for i := 0; i < 13; i++ {
		busy = append(busy, tier(fmt.Sprintf("/busy/%d.bin", i)))
	}
	limits := env.eviction.dirLimits[env.tierID]
	require.Greater(t, env.eviction.getDirUsage(env.tierID), limits.highWater, "the target should need eviction")

	env.eviction.checkAndEvict()

	assert.LessOrEqual(t, env.eviction.getDirUsage(env.tierID), limits.lowWater, "eviction should bring the target to its low watermark")
	for _, hash := range quiet {
		meta, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		assert.NotNil(t, meta, "the quiet namespace's object was flushed off the target")
	}
	evicted := 0
	for _, hash := range busy {
		if meta, err := env.storage.GetMetadata(hash); err == nil && meta == nil {
			evicted++
		}
	}
	assert.Positive(t, evicted, "the space should come from the busy namespace")
}
