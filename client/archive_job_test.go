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

package client

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
)

// putObject writes an object where both the listings and the downloads find
// it, and tells the archive where its data is.
func (f *archiveFed) putObject(t *testing.T, p string, data string, loc archive.Locality) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.files.Stat(ctx, "/protected"); err != nil {
		require.NoError(t, f.files.Mkdir(ctx, "/protected", 0700))
	}
	file, err := f.files.OpenFile(ctx, "/protected"+p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	require.NoError(t, err)
	_, err = file.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	f.backend.put(p, int64(len(data)), loc)
}

// transferClient returns a transfer client of the federation's engine holding
// a token that may stage and read.
func (f *archiveFed) transferClient(t *testing.T, te *TransferEngine) *TransferClient {
	tc, err := te.NewClient(WithToken(f.token(t, stageAndRead)), WithAcquireToken(false))
	require.NoError(t, err)
	return tc
}

// stagingGoroutines counts the goroutines staging for jobs.
func stagingGoroutines() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	return strings.Count(string(buf), "client.(*TransferEngine).runStaging(")
}

// A job given WithStage stages its nearline source, downloads it once it is
// online, and then deletes its stage request; meanwhile other jobs go ahead.
func TestWithStageStagesDownloadsAndReleases(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.putObject(t, "/cold", "frozen data", archive.LocalityNearline)
	f.putObject(t, "/warm", "warm data", archive.LocalityOnline)
	dir := t.TempDir()
	tc := f.transferClient(t, f.te)

	var mu sync.Mutex
	var last StageProgress
	coldURL, err := url.Parse(f.url("/protected/cold"))
	require.NoError(t, err)
	cold, err := tc.NewTransferJob(ctx, coldURL, filepath.Join(dir, "cold"), false, false,
		WithStage(time.Hour), WithStageProgress(func(p StageProgress) {
			mu.Lock()
			defer mu.Unlock()
			last = p
		}))
	require.NoError(t, err)
	warmURL, err := url.Parse(f.url("/protected/warm"))
	require.NoError(t, err)
	warm, err := tc.NewTransferJob(ctx, warmURL, filepath.Join(dir, "warm"), false, false)
	require.NoError(t, err)
	require.NoError(t, tc.Submit(cold))
	require.NoError(t, tc.Submit(warm))
	tc.Close()

	results := tc.Results()
	select {
	case r := <-results:
		require.NoError(t, r.Error)
		assert.Equal(t, warm.ID(), r.ID(), "the job that waits for nothing does not wait for the one staging")
	case <-ctx.Done():
		t.Fatal("no job finished")
	}
	require.Eventually(t, func() bool { return f.backend.asked("/cold") }, 10*time.Second, time.Millisecond)
	assert.Zero(t, f.deletes.Load())

	f.backend.finish("/cold")
	select {
	case r := <-results:
		require.NoError(t, r.Error)
		assert.Equal(t, cold.ID(), r.ID())
	case <-ctx.Done():
		t.Fatal("the staged job did not finish")
	}
	got, err := os.ReadFile(filepath.Join(dir, "cold"))
	require.NoError(t, err)
	assert.Equal(t, "frozen data", string(got))
	mu.Lock()
	assert.Equal(t, StageProgress{Total: 1, Online: 1}, last)
	mu.Unlock()
	f.backend.mu.Lock()
	assert.Equal(t, int64(3600), f.backend.pins["/cold"])
	f.backend.mu.Unlock()
	require.Eventually(t, func() bool { return f.deletes.Load() == 1 }, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return stagingGoroutines() == 0 }, 10*time.Second, time.Millisecond)
}

// Only a download reads what the archive could stage.
func TestWithStageOnlyForDownloads(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	tc := f.transferClient(t, f.te)
	remote, err := url.Parse(f.url("/protected/a"))
	require.NoError(t, err)
	local := filepath.Join(t.TempDir(), "a")

	_, err = tc.NewTransferJob(ctx, remote, local, true, false, WithStage(0))
	require.ErrorIs(t, err, errStageNotApplicable)
	_, err = tc.NewCopyJob(ctx, remote, remote, false, WithStage(0))
	require.ErrorIs(t, err, errStageNotApplicable)
	_, err = tc.NewPrestageJob(ctx, remote, WithStage(0))
	require.ErrorIs(t, err, errStageNotApplicable)
	_, err = tc.NewTransferJob(ctx, remote, local, false, false, WithStage(-time.Hour))
	require.ErrorContains(t, err, "must not be negative")
}

// Cancelling a job while it waits for staging deletes what it staged, and
// leaves nothing running.
func TestWithStageCancelledJobDeletesRequests(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	f.putObject(t, "/cold", "frozen data", archive.LocalityNearline)
	tc := f.transferClient(t, f.te)
	remote, err := url.Parse(f.url("/protected/cold"))
	require.NoError(t, err)
	tj, err := tc.NewTransferJob(ctx, remote, filepath.Join(t.TempDir(), "cold"), false, false, WithStage(0))
	require.NoError(t, err)
	require.NoError(t, tc.Submit(tj))
	tc.Close()

	require.Eventually(t, func() bool { return f.backend.asked("/cold") }, 10*time.Second, time.Millisecond)
	assert.Equal(t, 1, stagingGoroutines())
	tj.Cancel()
	for r := range tc.Results() {
		t.Errorf("a cancelled job transferred something: %+v", r)
	}
	done, lookupErr := tj.GetLookupStatus()
	assert.True(t, done)
	assert.ErrorIs(t, lookupErr, context.Canceled)
	require.Eventually(t, func() bool { return f.deletes.Load() == 1 }, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return stagingGoroutines() == 0 }, 10*time.Second, time.Millisecond)
}

// Shutting down an engine that has been cancelled waits for staging to stop
// and its requests to be deleted.
func TestWithStageEngineCancelDeletesRequests(t *testing.T) {
	f := newArchiveFed(t)
	f.putObject(t, "/cold", "frozen data", archive.LocalityNearline)
	ctx, cancel := context.WithCancel(testContext(t))
	defer cancel()
	te, err := NewTransferEngine(ctx)
	require.NoError(t, err)
	tc := f.transferClient(t, te)
	remote, err := url.Parse(f.url("/protected/cold"))
	require.NoError(t, err)
	tj, err := tc.NewTransferJob(ctx, remote, filepath.Join(t.TempDir(), "cold"), false, false, WithStage(0))
	require.NoError(t, err)
	require.NoError(t, tc.Submit(tj))
	require.Eventually(t, func() bool { return f.backend.asked("/cold") }, 10*time.Second, time.Millisecond)

	cancel()
	require.NoError(t, te.Shutdown())
	assert.Equal(t, int32(1), f.deletes.Load(), "Shutdown returned before the request was deleted")
	assert.Zero(t, stagingGoroutines())
}

// Staging many sources together makes one request of their origin, which the
// handle then releases, or keeps after a download that failed.
func TestStageSourcesMakesOneRequest(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	ac := f.client(t, stageAndRead)
	var sources []string
	for _, p := range []string{"/a", "/b", "/c"} {
		f.putObject(t, p, "frozen", archive.LocalityNearline)
		f.backend.finish(p)
		sources = append(sources, f.url("/protected"+p))
	}
	var last StageProgress
	staged, err := ac.StageSources(ctx, sources, StageSourcesOptions{Lifetime: time.Hour, Report: func(p StageProgress) { last = p }})
	require.NoError(t, err)
	assert.Equal(t, int32(1), f.posts.Load(), "the origin takes three files in a request")
	assert.Equal(t, StageProgress{Total: 3, Online: 3}, last)

	require.NoError(t, staged.Release(ctx))
	assert.Equal(t, int32(1), f.deletes.Load())
	staged.Keep()
	require.NoError(t, staged.Release(ctx), "only the first call does anything")
	assert.Equal(t, int32(1), f.deletes.Load())

	staged, err = ac.StageSources(ctx, sources[:1], StageSourcesOptions{})
	require.NoError(t, err)
	staged.Keep()
	require.NoError(t, staged.Release(ctx))
	assert.Equal(t, int32(1), f.deletes.Load(), "kept, so not deleted")

	// A nil handle, as when nothing was asked to be staged, holds nothing.
	var none *StagedSources
	none.Keep()
	require.NoError(t, none.Release(ctx))
}

// A job whose download fails keeps what it staged online, so that another try
// need not wait for it.
func TestWithStageKeepsAfterAFailedDownload(t *testing.T) {
	f := newArchiveFed(t)
	ctx := testContext(t)
	// Archived, but the origin cannot serve it.
	f.backend.put("/broken", 10, archive.LocalityNearline)
	f.backend.finish("/broken")
	tc := f.transferClient(t, f.te)
	remote, err := url.Parse(f.url("/protected/broken"))
	require.NoError(t, err)
	tj, err := tc.NewTransferJob(ctx, remote, filepath.Join(t.TempDir(), "broken"), false, false, WithStage(0))
	require.NoError(t, err)
	require.NoError(t, tc.Submit(tj))
	tc.Close()

	failed := false
	for r := range tc.Results() {
		failed = failed || r.Error != nil
	}
	require.True(t, failed, "the download was to fail")
	assert.True(t, f.backend.asked("/broken"))
	require.Eventually(t, func() bool { return stagingGoroutines() == 0 }, 10*time.Second, time.Millisecond)
	assert.Zero(t, f.deletes.Load())
}
