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

package origin_archive

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
)

func (f *apiFixture) startRecall(t *testing.T, token, fedPath string, opts archive.RecallOptions) *ReadRecall {
	t.Helper()
	reader, err := f.service.AuthorizeReader([]string{token}, fedPath)
	require.NoError(t, err)
	r := f.service.BeginRead(reader)
	require.NoError(t, r.Recall(context.Background(), opts))
	return r
}

// done ends a read and waits for what that sets off.
func (f *apiFixture) done(r *ReadRecall, finished bool) {
	r.Done(finished)
	f.service.bg.Wait()
}

func requireProblem(t *testing.T, err error, status int, problemType string) {
	t.Helper()
	var re *RequestError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, status, re.Status)
	assert.Equal(t, problemType, re.Type)
}

func (f *apiFixture) released(t *testing.T, id string) bool {
	t.Helper()
	var file stageFile
	require.NoError(t, f.db.Where("request_id = ?", id).Take(&file).Error)
	return file.ReleasedAt != nil
}

func TestRecallOnReadNeedsStageScope(t *testing.T) {
	f := newAPIFixture(t)
	for name, tokens := range map[string][]string{
		"no token":       nil,
		"read only":      {"reader-jwt"},
		"another path":   {"partial-jwt"},
		"unknown tokens": {"forged-jwt", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.service.AuthorizeReader(tokens, "/tape/public/cold")
			requireProblem(t, err, http.StatusForbidden, archive.ProblemRecallForbidden)
		})
	}
	reader, err := f.service.AuthorizeReader([]string{"reader-jwt", "alice-jwt"}, "/tape/cold")
	require.NoError(t, err, "any of the request's tokens may carry the scope")
	var alice database.User
	require.NoError(t, f.db.Where("username = ?", "alice").Take(&alice).Error)
	assert.Equal(t, alice.ID, reader.userID)
}

func TestRecallsOnReadFollowsTheExport(t *testing.T) {
	f := newAPIFixture(t)
	assert.True(t, f.service.RecallsOnRead("/tape/cold"))
	assert.False(t, f.service.RecallsOnRead("/elsewhere/cold"))
	f.export.Settings.DisableRecallOnRead = true
	assert.False(t, f.service.RecallsOnRead("/tape/cold"))
}

func TestReadsShareARecallUnderWay(t *testing.T) {
	f := newAPIFixture(t)
	hour := archive.RecallOptions{Lifetime: time.Hour}

	// Reads that arrive together make one request.
	var wg sync.WaitGroup
	recalls := make([]*ReadRecall, 8)
	reader, err := f.service.AuthorizeReader([]string{"alice-jwt"}, "/tape/cold")
	require.NoError(t, err)
	for i := range recalls {
		wg.Go(func() {
			r := f.service.BeginRead(reader)
			if assert.NoError(t, r.Recall(context.Background(), hour)) {
				recalls[i] = r
			}
		})
	}
	wg.Wait()
	first := recalls[0]
	capabilities := 0
	for _, r := range recalls {
		require.NotNil(t, r)
		assert.Equal(t, first.id, r.id)
		if r.Capability != "" {
			capabilities++
		}
	}
	assert.Equal(t, 1, capabilities, "only the read that made the request gets its capability")

	later := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{Lifetime: time.Minute})
	assert.Equal(t, first.id, later.id, "a shorter lifetime is met by the request under way")
	assert.Empty(t, later.Capability, "the capability is not kept, so only the request's creator gets it")

	longer := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{Lifetime: 2 * time.Hour})
	assert.NotEqual(t, first.id, longer.id, "a longer lifetime needs a pin of its own")
	assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(longer.Capability))
	bob := f.startRecall(t, "bob-jwt", "/tape/cold", hour)
	assert.NotEqual(t, first.id, bob.id, "each user's request is their own")

	// A request the user made through the API is not shared: finishing a
	// read would release it.
	staged := f.stage(t, "/tape/other")
	read := f.startRecall(t, "alice-jwt", "/tape/other", hour)
	assert.NotEqual(t, staged.RequestID, read.id)
}

func TestCheckRecall(t *testing.T) {
	t.Run("under way", func(t *testing.T) {
		f := newAPIFixture(t)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		requireProblem(t, r.Check(context.Background()), http.StatusConflict, archive.ProblemNearline)
		url := "https://origin.example:8443/api/v1.0/archive/stage/" + r.id
		status, ok := r.Status()
		require.True(t, ok)
		assert.Equal(t, archive.RecallStatus{State: archive.StateSubmitted, RequestURL: url}, status)
		f.settle(t)
		requireProblem(t, r.Check(context.Background()), http.StatusConflict, archive.ProblemNearline)
		status, _ = r.Status()
		assert.Equal(t, archive.StateStarted, status.State)
	})

	t.Run("comes online", func(t *testing.T) {
		f := newAPIFixture(t)
		f.backend.setProgress("/cold", RecallOnline)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		f.settle(t)
		f.clock.advance(f.cfg.PollInterval)
		f.step(t)
		require.NoError(t, r.Check(context.Background()))
	})

	t.Run("fails", func(t *testing.T) {
		f := newAPIFixture(t)
		f.backend.refuse["/cold"] = "the robot dropped it"
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		f.settle(t)
		err := r.Check(context.Background())
		requireProblem(t, err, http.StatusBadGateway, archive.ProblemRecallFailed)
		assert.ErrorContains(t, err, "the robot dropped it")
	})

	t.Run("is lost", func(t *testing.T) {
		f := newAPIFixture(t)
		f.backend.put("/cold", 10, archive.Locality{Condition: archive.ConditionLost})
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		requireProblem(t, r.Check(context.Background()), http.StatusGone, archive.ProblemObjectLost)
	})

	t.Run("is cancelled or deleted", func(t *testing.T) {
		f := newAPIFixture(t)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		require.NoError(t, f.engine.Cancel(context.Background(), r.id, []string{"/tape/cold"}))
		requireProblem(t, r.Check(context.Background()), http.StatusConflict, archive.ProblemNearline)
		require.NoError(t, f.engine.Delete(context.Background(), r.id))
		requireProblem(t, r.Check(context.Background()), http.StatusConflict, archive.ProblemNearline)
	})

	t.Run("can never fit the quota", func(t *testing.T) {
		f := newAPIFixture(t)
		f.export.Settings.MaxPinnedBytes = 5
		reader, err := f.service.AuthorizeReader([]string{"alice-jwt"}, "/tape/cold")
		require.NoError(t, err)
		err = f.service.BeginRead(reader).Recall(context.Background(), archive.RecallOptions{})
		requireProblem(t, err, http.StatusInsufficientStorage, "")
	})
}

func TestRetryAfterFollowsThePollInterval(t *testing.T) {
	f := newAPIFixture(t)
	f.engine.cfg.PollInterval = 90 * time.Second
	assert.Equal(t, 90*time.Second, f.service.RetryAfter())
	f.engine.cfg.PollInterval = time.Millisecond
	assert.Equal(t, time.Second, f.service.RetryAfter(), "never less than a second")
}

func TestFinishedReadReleasesItsPin(t *testing.T) {
	f := newAPIFixture(t)
	f.backend.setProgress("/cold", RecallOnline)
	f.backend.setProgress("/other", RecallOnline)
	a := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
	b := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
	require.Equal(t, a.id, b.id)
	c := f.startRecall(t, "alice-jwt", "/tape/other", archive.RecallOptions{})
	f.settle(t)
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	require.Equal(t, archive.StateCompleted, f.states(t, a.id)["/tape/cold"])
	require.Equal(t, archive.StateCompleted, f.states(t, c.id)["/tape/other"])

	f.done(a, true)
	assert.False(t, f.released(t, a.id), "another read still needs the object")
	f.done(b, true)
	assert.True(t, f.released(t, a.id))
	f.done(c, false)
	assert.False(t, f.released(t, c.id), "a read cut short may be resumed")
	assert.Empty(t, f.service.readers.active)
}

// recalled has an object recalled for alice, and returns the request.
func (f *apiFixture) recalled(t *testing.T, fedPath, backendPath string) string {
	t.Helper()
	f.backend.setProgress(backendPath, RecallOnline)
	r := f.startRecall(t, "alice-jwt", fedPath, archive.RecallOptions{})
	f.settle(t)
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	require.Equal(t, archive.StateCompleted, f.states(t, r.id)[fedPath])
	f.done(r, false)
	require.False(t, f.released(t, r.id))
	return r.id
}

func (f *apiFixture) beginRead(t *testing.T, fedPath string) *ReadRecall {
	t.Helper()
	reader, err := f.service.AuthorizeReader([]string{"alice-jwt"}, fedPath)
	require.NoError(t, err)
	return f.service.BeginRead(reader)
}

func TestReadOfOnlineObjectReleasesIt(t *testing.T) {
	// The documented flow: ask without waiting, follow the request, then
	// read.  That last read finds the object online, and still releases it.
	f := newAPIFixture(t)
	id := f.recalled(t, "/tape/cold", "/cold")
	f.done(f.beginRead(t, "/tape/cold"), true)
	assert.True(t, f.released(t, id))
}

func TestReadThatJoinsIsCountedBeforeItLooks(t *testing.T) {
	f := newAPIFixture(t)
	id := f.recalled(t, "/tape/cold", "/cold")
	a := f.beginRead(t, "/tape/cold")
	joiner := f.beginRead(t, "/tape/cold") // has not yet found the request
	f.done(a, true)
	assert.False(t, f.released(t, id), "a read under way, if not yet joined, still needs the object")

	f.done(joiner, true)
	assert.True(t, f.released(t, id))
}

func TestReadThatBeginsDuringAReleaseWaitsForIt(t *testing.T) {
	f := newAPIFixture(t)
	id := f.recalled(t, "/tape/cold", "/cold")
	f.beginRead(t, "/tape/cold").Done(true) // releases in the background
	later := f.beginRead(t, "/tape/cold")
	// Had the later read begun first, the release would have taken the pin
	// it may be about to use.
	assert.True(t, f.released(t, id), "the read began before the release was done")
	f.done(later, true)
	assert.Empty(t, f.service.readers.active)
}

func TestPartialReadKeepsThePinWhicheverEndsFirst(t *testing.T) {
	for _, partialFirst := range []bool{true, false} {
		f := newAPIFixture(t)
		id := f.recalled(t, "/tape/cold", "/cold")
		whole, partial := f.beginRead(t, "/tape/cold"), f.beginRead(t, "/tape/cold")
		if partialFirst {
			f.done(partial, false)
			f.done(whole, true)
		} else {
			f.done(whole, true)
			f.done(partial, false)
		}
		assert.False(t, f.released(t, id), "partial first: %v", partialFirst)
	}
}

func TestReleaseAfterReadDoesNotHoldTheRead(t *testing.T) {
	f := newAPIFixture(t)
	f.backend.caps.ReleaseFreesSpace = true
	id := f.recalled(t, "/tape/cold", "/cold")
	gate := make(chan struct{})
	f.backend.mu.Lock()
	f.backend.releaseGate = gate
	f.backend.mu.Unlock()

	ended := make(chan struct{})
	go func() {
		f.beginRead(t, "/tape/cold").Done(true)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("the read waited for the archive to release the object")
	}
	close(gate)
	f.service.bg.Wait()
	assert.True(t, f.released(t, id))
	assert.Equal(t, []string{"/cold"}, f.backend.released)
}

func TestRecallStartIsBounded(t *testing.T) {
	f := newAPIFixture(t)
	f.service.readers.limits = startLimits{timeout: 200 * time.Millisecond, wait: 10 * time.Millisecond}
	f.backend.hangStat = true

	// A read whose client has gone stops waiting for the start.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := f.beginRead(t, "/tape/cold").Recall(ctx, archive.RecallOptions{})
	assert.ErrorIs(t, err, context.Canceled)

	// A read is told the archive is slow.
	err = f.beginRead(t, "/tape/cold").Recall(context.Background(), archive.RecallOptions{})
	requireProblem(t, err, http.StatusServiceUnavailable, "")

	// And the start itself ends.  Waiting for it is bounded only by the
	// start's own timeout; this one fails the test should that be lost.
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = f.beginRead(t, "/tape/cold").Recall(ctx, archive.RecallOptions{})
	requireProblem(t, err, http.StatusServiceUnavailable, "")
}

func TestReadAfterASlowStartJoinsIt(t *testing.T) {
	f := newAPIFixture(t)
	f.service.readers.limits = startLimits{timeout: time.Hour, wait: 10 * time.Millisecond}
	gate := make(chan struct{})
	f.backend.set(func() { f.backend.statGate = gate })

	err := f.beginRead(t, "/tape/cold").Recall(context.Background(), archive.RecallOptions{})
	requireProblem(t, err, http.StatusServiceUnavailable, "")
	assert.ErrorContains(t, err, "may still start", "the read is not told that nothing was staged")

	// The start goes on and makes a request, which a later read joins.
	close(gate)
	var id string
	require.Eventually(t, func() bool {
		return f.db.Model(&stageRequest{}).Select("id").Take(&id).Error == nil
	}, 20*time.Second, time.Millisecond)
	r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
	assert.Equal(t, id, r.id)
}

func TestStopEndsRecallStarts(t *testing.T) {
	f := newAPIFixture(t)
	f.service.readers.limits = startLimits{timeout: time.Hour, wait: time.Hour}
	f.backend.hangStat = true
	f.service.Start(context.Background())
	r := f.beginRead(t, "/tape/cold")
	done := make(chan error, 1)
	go func() { done <- r.Recall(context.Background(), archive.RecallOptions{}) }()
	require.Eventually(t, func() bool { return f.backend.hangingStats() == 1 }, 20*time.Second, time.Millisecond)

	f.service.Stop()
	assert.Zero(t, f.backend.hangingStats(), "starting a recall went on after the service stopped")
	// No request was made, so the read cannot be told of one.
	requireProblem(t, <-done, http.StatusServiceUnavailable, "")
	_, ok := r.Status()
	assert.False(t, ok)

	err := f.beginRead(t, "/tape/cold").Recall(context.Background(), archive.RecallOptions{})
	requireProblem(t, err, http.StatusServiceUnavailable, "")
}
