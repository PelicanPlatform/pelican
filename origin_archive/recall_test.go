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
)

func (f *apiFixture) startRecall(t *testing.T, token, fedPath string, opts archive.RecallOptions) *ReadRecall {
	t.Helper()
	reader, err := f.service.AuthorizeReader([]string{token}, fedPath)
	require.NoError(t, err)
	r, err := f.service.StartRecall(context.Background(), reader, opts)
	require.NoError(t, err)
	return r
}

func requireProblem(t *testing.T, err error, status int, problemType string) {
	t.Helper()
	var re *RequestError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, status, re.Status)
	assert.Equal(t, problemType, re.Type)
}

func noReport(archive.RecallStatus) {}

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
	assert.Equal(t, "alice", reader.subject)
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
			r, err := f.service.StartRecall(context.Background(), reader, hour)
			if assert.NoError(t, err) {
				recalls[i] = r
			}
		})
	}
	wg.Wait()
	first := recalls[0]
	for _, r := range recalls {
		require.NotNil(t, r)
		assert.Equal(t, first.id, r.id)
	}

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

func TestAwaitRecall(t *testing.T) {
	wait := archive.RecallOptions{Wait: time.Hour}

	t.Run("comes online", func(t *testing.T) {
		f := newAPIFixture(t)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		reports := make(chan archive.RecallStatus, 100)
		done := make(chan error, 1)
		go func() {
			done <- r.Await(context.Background(), func(s archive.RecallStatus) { reports <- s })
			close(reports) // so that a missing report cannot hang the test
		}()
		url := "https://origin.example:8443/api/v1.0/archive/stage/" + r.id
		assert.Equal(t, archive.RecallStatus{State: archive.StateSubmitted, RequestURL: url}, <-reports)
		f.settle(t)
		assert.Equal(t, archive.RecallStatus{State: archive.StateStarted, RequestURL: url}, <-reports)
		f.backend.setProgress("/cold", RecallOnline)
		f.settle(t)
		require.NoError(t, <-done)
	})

	t.Run("reports regularly", func(t *testing.T) {
		f := newAPIFixture(t)
		f.service.opts.KeepAlive = time.Millisecond
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		n := 0
		err := r.Await(ctx, func(archive.RecallStatus) {
			if n++; n == 5 {
				cancel()
			}
		})
		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, archive.StateSubmitted, f.states(t, r.id)["/tape/cold"], "a client's leaving does not cancel the recall")
	})

	t.Run("no wait", func(t *testing.T) {
		f := newAPIFixture(t)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", archive.RecallOptions{})
		err := r.Await(context.Background(), func(archive.RecallStatus) { t.Error("nothing to report") })
		requireProblem(t, err, http.StatusConflict, archive.ProblemNearline)
	})

	t.Run("wait is capped", func(t *testing.T) {
		f := newAPIFixture(t)
		f.export.Settings.MaxRecallWait = time.Millisecond
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		requireProblem(t, r.Await(context.Background(), noReport), http.StatusConflict, archive.ProblemNearline)
		assert.Equal(t, archive.StateSubmitted, f.states(t, r.id)["/tape/cold"], "staging continues")
	})

	t.Run("fails", func(t *testing.T) {
		f := newAPIFixture(t)
		f.backend.refuse["/cold"] = "the robot dropped it"
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		f.settle(t)
		err := r.Await(context.Background(), noReport)
		requireProblem(t, err, http.StatusBadGateway, archive.ProblemRecallFailed)
		assert.ErrorContains(t, err, "the robot dropped it")
	})

	t.Run("is lost", func(t *testing.T) {
		f := newAPIFixture(t)
		f.backend.put("/cold", 10, archive.Locality{Condition: archive.ConditionLost})
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		requireProblem(t, r.Await(context.Background(), noReport), http.StatusGone, archive.ProblemObjectLost)
	})

	t.Run("is cancelled or deleted", func(t *testing.T) {
		f := newAPIFixture(t)
		r := f.startRecall(t, "alice-jwt", "/tape/cold", wait)
		require.NoError(t, f.engine.Cancel(context.Background(), r.id, []string{"/tape/cold"}))
		requireProblem(t, r.Await(context.Background(), noReport), http.StatusConflict, archive.ProblemNearline)
		require.NoError(t, f.engine.Delete(context.Background(), r.id))
		requireProblem(t, r.Await(context.Background(), noReport), http.StatusConflict, archive.ProblemNearline)
	})

	t.Run("can never fit the quota", func(t *testing.T) {
		f := newAPIFixture(t)
		f.export.Settings.MaxPinnedBytes = 5
		reader, err := f.service.AuthorizeReader([]string{"alice-jwt"}, "/tape/cold")
		require.NoError(t, err)
		_, err = f.service.StartRecall(context.Background(), reader, wait)
		requireProblem(t, err, http.StatusInsufficientStorage, "")
	})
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

	a.Done(true)
	assert.False(t, f.released(t, a.id), "another read still needs the object")
	b.Done(true)
	assert.True(t, f.released(t, a.id))
	c.Done(false)
	assert.False(t, f.released(t, c.id), "a read cut short may be resumed")
	assert.Empty(t, f.service.readers.active)
}
