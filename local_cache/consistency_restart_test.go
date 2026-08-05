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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RoaringBitmap/roaring"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

// TestMetadataScanRestartStillZeroesEmptyBuckets covers a metadata scan that
// restarts its transaction part-way, as every scan of a real cache does (every
// five seconds, and after each batch of a thousand deletions).  A restart
// resumes where the scan left off, so the scan still sees the whole keyspace
// and may zero the usage of a bucket that holds nothing; treating the restart
// as truncation left phantom usage in such a bucket forever.
func TestMetadataScanRestartStillZeroesEmptyBuckets(t *testing.T) {
	InitIssuerKeyForTests(t)
	tmpDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := NewCacheDB(ctx, tmpDir)
	require.NoError(t, err)
	defer db.Close()
	egrp, _ := errgroup.WithContext(ctx)
	storage, err := NewStorageManager(db, []string{tmpDir}, 0, egrp)
	require.NoError(t, err)
	defer storage.Close()
	var diskID StorageID
	for id := range storage.GetDirs() {
		diskID = id
	}

	// One real object, so the scan has an entry to stop at.
	hash := InstanceHash("ffff111111111111111111111111111111111111111111111111111111111111")
	contentLen := int64(BlockDataSize)
	require.NoError(t, db.SetMetadata(hash, &CacheMetadata{
		ContentLength: contentLen, StorageID: diskID, NamespaceID: 1, Completed: time.Now().Add(-time.Hour)}))
	bm := roaring.NewBitmap()
	bm.AddRange(0, 1)
	require.NoError(t, db.SetBlockState(hash, bm))
	p := filepath.Join(tmpDir, objectsSubDir, GetInstanceStoragePath(hash))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0755))
	require.NoError(t, os.WriteFile(p, make([]byte, contentLen), 0644))

	// More orphan files sorting before it than one transaction may delete,
	// so the scan restarts its transaction at that entry.
	for i := 0; i < 1001; i++ {
		h := InstanceHash(fmt.Sprintf("0000%060x", i))
		op := filepath.Join(tmpDir, objectsSubDir, GetInstanceStoragePath(h))
		require.NoError(t, os.MkdirAll(filepath.Dir(op), 0755))
		require.NoError(t, os.WriteFile(op, []byte("x"), 0644))
	}

	// Usage charged to a bucket that holds no objects.
	require.NoError(t, db.SetUsage(diskID, 99, 1<<30))

	checker := NewConsistencyChecker(db, storage, ConsistencyConfig{MetadataScanActiveMs: 1000, DataScanBytesPerSec: 100 << 20})
	require.NoError(t, checker.RunMetadataScan(ctx, nil))

	u, err := db.GetUsage(diskID, 99)
	require.NoError(t, err)
	require.Equal(t, int64(0), u, "a restarted scan still covers the keyspace and must zero an empty bucket's usage")
	u, err = db.GetUsage(diskID, 1)
	require.NoError(t, err)
	require.Equal(t, CalculateFileSize(contentLen), u)
}
