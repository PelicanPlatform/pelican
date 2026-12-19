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
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
)

// fakeBackend is an archive whose every answer the test scripts.
type fakeBackend struct {
	mu        sync.Mutex
	caps      Capabilities
	objects   map[string]ObjectInfo
	progress  map[string]RecallProgress // default RecallInProgress
	refuse    map[string]string
	submitErr error
	batches   [][]RecallSpec
	cancelled []string
	released  []string
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		objects:  map[string]ObjectInfo{},
		progress: map[string]RecallProgress{},
		refuse:   map[string]string{},
	}
}

func (b *fakeBackend) put(p string, size int64, loc archive.Locality) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[p] = ObjectInfo{Size: size, Locality: loc}
}

func (b *fakeBackend) setProgress(p string, pr RecallProgress) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.progress[p] = pr
}

func (b *fakeBackend) submitted() [][]RecallSpec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([][]RecallSpec(nil), b.batches...)
}

func (b *fakeBackend) Capabilities() Capabilities { return b.caps }

func (b *fakeBackend) Stat(_ context.Context, p string) (ObjectInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	info, ok := b.objects[p]
	if !ok {
		return ObjectInfo{}, fmt.Errorf("%s: %w", p, fs.ErrNotExist)
	}
	return info, nil
}

func (b *fakeBackend) ValidateHints(hints map[string]string) error {
	if hints["site.forbidden"] != "" {
		return fmt.Errorf("%w: site.forbidden", ErrInvalidHint)
	}
	return nil
}

func (b *fakeBackend) SubmitRecalls(_ context.Context, batch []RecallSpec) (string, []RecallStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.submitErr != nil {
		return "", nil, b.submitErr
	}
	b.batches = append(b.batches, batch)
	var refused []RecallStatus
	for _, s := range batch {
		if msg, ok := b.refuse[s.Path]; ok {
			refused = append(refused, RecallStatus{Path: s.Path, Progress: RecallFailed, Error: msg})
		}
	}
	return fmt.Sprintf("batch-%d", len(b.batches)), refused, nil
}

func (b *fakeBackend) RecallStatus(_ context.Context, _ string, paths []string) ([]RecallStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RecallStatus, len(paths))
	for i, p := range paths {
		out[i] = RecallStatus{Path: p, Progress: b.progress[p]}
	}
	return out, nil
}

func (b *fakeBackend) CancelRecalls(_ context.Context, ref string, paths []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range paths {
		b.cancelled = append(b.cancelled, ref+":"+p)
	}
	return nil
}

func (b *fakeBackend) Release(_ context.Context, paths []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.released = append(b.released, paths...)
	return nil
}

// testClock is a clock the test moves by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type engineFixture struct {
	db      *gorm.DB
	engine  *Engine
	backend *fakeBackend
	clock   *testClock
	export  *Export
	cfg     Config
}

func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := dbutils.InitSQLiteDB(filepath.Join(t.TempDir(), "archive.sqlite"))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"))
	require.NoError(t, dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"))
	return db
}

// newEngineFixture builds an engine over one export, /tape, whose settings
// the caller may adjust before the engine sees them.
func newEngineFixture(t *testing.T, adjust func(*Settings, *Config)) *engineFixture {
	t.Helper()
	f := &engineFixture{
		db:      newTestDB(t),
		backend: newFakeBackend(),
		clock:   &testClock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)},
	}
	settings := Settings{
		DefaultPinLifetime: time.Hour,
		MaxPinLifetime:     24 * time.Hour,
		MaxFilesPerRequest: 100,
	}
	f.cfg = Config{
		BatchWindow:  30 * time.Second,
		PollInterval: time.Minute,
		Retention:    time.Hour,
		MaxAttempts:  2,
		Now:          f.clock.Now,
	}
	if adjust != nil {
		adjust(&settings, &f.cfg)
	}
	f.export = &Export{FederationPrefix: "/tape", Backend: f.backend, Settings: settings}
	f.engine = NewEngine(f.db, []*Export{f.export}, f.cfg)
	return f
}

func (f *engineFixture) user(t *testing.T, name string) string {
	t.Helper()
	u, err := database.GetOrCreateUser(f.db, name, name, "https://issuer.example", database.CreatorSelf())
	require.NoError(t, err)
	return u.ID
}

// step runs one round of the engine, as Run would.
func (f *engineFixture) step(t *testing.T) {
	t.Helper()
	require.NoError(t, f.engine.step(context.Background()))
}

// settle steps, as a submission prompts the engine to, then moves past the
// batch window and the poll interval and steps again: enough for anything
// waiting to be admitted, submitted and checked.
func (f *engineFixture) settle(t *testing.T) {
	t.Helper()
	f.step(t)
	f.clock.advance(f.cfg.PollInterval + f.cfg.BatchWindow)
	f.step(t)
}

// submit makes a request with default settings.  It first moves the clock a
// little, so that requests are admitted in the order the test makes them.
func (f *engineFixture) submit(t *testing.T, user string, paths ...string) *Submitted {
	t.Helper()
	f.clock.advance(time.Millisecond)
	files := make([]SubmitFile, len(paths))
	for i, p := range paths {
		files[i] = SubmitFile{Path: p}
	}
	s, err := f.engine.Submit(context.Background(), user, files)
	require.NoError(t, err)
	return s
}

func (f *engineFixture) states(t *testing.T, id string) map[string]archive.FileState {
	t.Helper()
	st, err := f.engine.Status(id)
	require.NoError(t, err)
	out := map[string]archive.FileState{}
	for _, file := range st.Files {
		out[file.Path] = file.State
	}
	return out
}

func requestStatus(t *testing.T, err error) int {
	t.Helper()
	var re *RequestError
	require.True(t, errors.As(err, &re), "want a RequestError, got %v", err)
	return re.Status
}

func TestSubmitRefusesMalformedRequests(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxFilesPerRequest = 2 })
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.put("/b", 10, archive.LocalityNearline)
	f.backend.put("/c", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")

	for name, files := range map[string][]SubmitFile{
		"empty":             nil,
		"relative path":     {{Path: "tape/a"}},
		"uncanonical path":  {{Path: "/tape/../tape/a"}},
		"duplicate path":    {{Path: "/tape/a"}, {Path: "/tape/a"}},
		"too many files":    {{Path: "/tape/a"}, {Path: "/tape/b"}, {Path: "/tape/c"}},
		"negative lifetime": {{Path: "/tape/a", PinLifetime: -time.Second}},
		"undefined pelican hint": {{Path: "/tape/a", Hints: map[string]string{
			"pelican.notAHint": "x",
		}}},
		"hint the backend refuses": {{Path: "/tape/a", Hints: map[string]string{"site.forbidden": "yes"}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.engine.Submit(context.Background(), alice, files)
			assert.Equal(t, http.StatusBadRequest, requestStatus(t, err))
		})
	}
}

func TestSubmitFailsFilesThatCannotBeStaged(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/lost", 10, archive.Locality{Condition: archive.ConditionLost})
	f.backend.put("/unavailable", 10, archive.Locality{Condition: archive.ConditionUnavailable})
	f.backend.put("/empty", 0, archive.LocalityEmpty)
	f.backend.mu.Lock()
	f.backend.objects["/dir"] = ObjectInfo{IsDir: true}
	f.backend.mu.Unlock()
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/lost", "/tape/unavailable", "/tape/empty", "/tape/dir", "/tape/missing", "/elsewhere/x")
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	require.Len(t, st.Files, 6)
	for _, file := range st.Files {
		assert.Equal(t, archive.StateFailed, file.State, file.Path)
		assert.NotEmpty(t, file.Error, file.Path)
		assert.NotNil(t, file.FinishedAt, file.Path)
	}
	assert.NotNil(t, st.CompletedAt, "a request with nothing to do is complete at once")
	assert.Empty(t, f.backend.submitted())
}

func TestOnlineObjectCompletesWithoutARecall(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/warm", 10, archive.LocalityOnline)
	f.backend.put("/thawed", 10, archive.LocalityOnlineNearline)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/warm", "/tape/thawed")
	f.step(t)
	assert.Equal(t, map[string]archive.FileState{
		"/tape/warm":   archive.StateCompleted,
		"/tape/thawed": archive.StateCompleted,
	}, f.states(t, s.ID))
	f.settle(t)
	assert.Empty(t, f.backend.submitted())
}

func TestOnlineCopyThatExpiresIsRecalledAgain(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.LifetimeIsDeadline = true
	f.backend.put("/thawed", 10, archive.LocalityOnlineNearline)
	f.backend.put("/warm", 10, archive.LocalityOnline)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/thawed", "/tape/warm")
	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	require.Len(t, batches[0], 1)
	assert.Equal(t, "/thawed", batches[0][0].Path, "only the copy that expires is recalled")
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/warm"])
}

func TestRecallLifecycle(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")

	s, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{
		Path: "/tape/cold", PinLifetime: 2 * time.Hour, Hints: map[string]string{"site.color": "blue"},
	}})
	require.NoError(t, err)

	// Within the batch window the recall waits for company.
	f.step(t)
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/cold"])
	assert.Empty(t, f.backend.submitted())

	f.clock.advance(f.cfg.BatchWindow)
	f.step(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	assert.Equal(t, []RecallSpec{{
		Path: "/cold", PinLifetimeSeconds: 7200, Hints: map[string]string{"site.color": "blue"},
	}}, batches[0])
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateStarted, st.Files[0].State)
	assert.NotNil(t, st.StartedAt)
	assert.Nil(t, st.CompletedAt)

	// Still in progress: nothing changes.
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])

	f.backend.setProgress("/cold", RecallOnline)
	f.settle(t)
	st, err = f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateCompleted, st.Files[0].State)
	assert.NotNil(t, st.CompletedAt)
	assert.Len(t, f.backend.submitted(), 1, "a recall is submitted once")

	var file stageFile
	require.NoError(t, f.db.Where("request_id = ?", s.ID).Take(&file).Error)
	require.NotNil(t, file.PinExpiresAt)
	assert.Equal(t, f.clock.Now().Add(2*time.Hour), file.PinExpiresAt.UTC())
	var recalls int64
	require.NoError(t, f.db.Model(&recallRow{}).Count(&recalls).Error)
	assert.Zero(t, recalls, "a finished recall is forgotten")
}

func TestPinLifetimeIsCapped(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")

	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/cold", PinLifetime: 1000 * time.Hour}})
	require.NoError(t, err)
	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	assert.Equal(t, int64(24*3600), batches[0][0].PinLifetimeSeconds)
}

func TestRequestsShareARecall(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice, bob, carol := f.user(t, "alice"), f.user(t, "bob"), f.user(t, "carol")

	a, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/cold", PinLifetime: time.Hour}})
	require.NoError(t, err)
	b, err := f.engine.Submit(context.Background(), bob, []SubmitFile{{Path: "/tape/cold", PinLifetime: 3 * time.Hour}})
	require.NoError(t, err)
	f.settle(t)

	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	require.Len(t, batches[0], 1, "two requests for one object make one recall")
	assert.Equal(t, int64(3*3600), batches[0][0].PinLifetimeSeconds, "the recall serves the longest pin")

	// A request arriving while the recall is under way joins it.
	c := f.submit(t, carol, "/tape/cold")
	f.step(t)
	assert.Equal(t, archive.StateStarted, f.states(t, c.ID)["/tape/cold"])
	assert.Len(t, f.backend.submitted(), 1)

	f.backend.setProgress("/cold", RecallOnline)
	f.settle(t)
	for _, id := range []string{a.ID, b.ID, c.ID} {
		assert.Equal(t, archive.StateCompleted, f.states(t, id)["/tape/cold"])
	}
}

func TestRefusedRecallFails(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/bad", 10, archive.LocalityNearline)
	f.backend.refuse["/bad"] = "the archive says no"
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold", "/tape/bad")
	f.settle(t)
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateStarted, st.Files[0].State)
	assert.Equal(t, archive.StateFailed, st.Files[1].State)
	assert.Equal(t, "the archive says no", st.Files[1].Error)
}

func TestFailedRecallFails(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	f.settle(t)
	f.backend.mu.Lock()
	f.backend.progress["/cold"] = RecallFailed
	f.backend.mu.Unlock()
	f.settle(t)
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateFailed, st.Files[0].State)
	assert.NotNil(t, st.CompletedAt)
}

func TestStoppedRecallIsRetriedThenFails(t *testing.T) {
	f := newEngineFixture(t, nil) // MaxAttempts is 2
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.setProgress("/cold", RecallStopped)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	f.settle(t) // submitted, then found stopped and queued again
	assert.Len(t, f.backend.submitted(), 1)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
	f.settle(t) // submitted again, then found stopped for the last time
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateFailed, st.Files[0].State)
	assert.Contains(t, st.Files[0].Error, "2 times")
	assert.Len(t, f.backend.submitted(), 2)
}

func TestSubmitFailureLeavesRecallQueued(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.submitErr = errors.New("archive down")
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/cold")
	f.step(t)
	f.clock.advance(f.cfg.BatchWindow + f.cfg.PollInterval)
	require.Error(t, f.engine.step(context.Background()))
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/cold"])

	f.backend.mu.Lock()
	f.backend.submitErr = nil
	f.backend.mu.Unlock()
	f.step(t)
	assert.Len(t, f.backend.submitted(), 1)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
}

func TestFullBatchIsSubmittedEarly(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.MaxBatch = 2 })
	for _, p := range []string{"/a", "/b", "/c"} {
		f.backend.put(p, 10, archive.LocalityNearline)
	}
	alice := f.user(t, "alice")

	f.submit(t, alice, "/tape/a", "/tape/b", "/tape/c")
	f.step(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1, "a full batch does not wait for the window")
	assert.Len(t, batches[0], 2)
	f.step(t)
	assert.Len(t, f.backend.submitted(), 1, "the remainder waits for the window")
}

func TestQuotaHoldsBackLaterFiles(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedObjectsPerIdentity = 2 })
	for _, p := range []string{"/a", "/b", "/c"} {
		f.backend.put(p, 10, archive.LocalityOnline)
	}
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	first := f.submit(t, alice, "/tape/a", "/tape/b")
	second := f.submit(t, alice, "/tape/c")
	other := f.submit(t, bob, "/tape/c")
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, first.ID)["/tape/b"])
	assert.Equal(t, archive.StateSubmitted, f.states(t, second.ID)["/tape/c"], "alice is at her quota")
	assert.Equal(t, archive.StateCompleted, f.states(t, other.ID)["/tape/c"], "bob's quota is his own")

	require.NoError(t, f.engine.Release(context.Background(), first.ID, []string{"/tape/a"}))
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, second.ID)["/tape/c"])
}

func TestExpiredPinsFreeQuota(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedBytes = 15 })
	f.backend.put("/a", 10, archive.LocalityOnline)
	f.backend.put("/b", 10, archive.LocalityOnline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	f.submit(t, alice, "/tape/a")
	waiting := f.submit(t, bob, "/tape/b")
	f.step(t)
	assert.Equal(t, archive.StateSubmitted, f.states(t, waiting.ID)["/tape/b"])

	f.clock.advance(time.Hour) // the default pin lifetime
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, waiting.ID)["/tape/b"])
}

func TestRequestThatCanNeverFitIsRefused(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedBytesPerIdentity = 15 })
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.put("/b", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")

	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/a"}, {Path: "/tape/b"}})
	assert.Equal(t, http.StatusInsufficientStorage, requestStatus(t, err))
}

func TestCancelStopsARecallNobodyWants(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.Cancel = true
	f.backend.put("/shared", 10, archive.LocalityNearline)
	f.backend.put("/mine", 10, archive.LocalityNearline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	a := f.submit(t, alice, "/tape/shared", "/tape/mine")
	f.submit(t, bob, "/tape/shared")
	f.settle(t)

	require.NoError(t, f.engine.Cancel(context.Background(), a.ID, []string{"/tape/shared", "/tape/mine"}))
	assert.Equal(t, map[string]archive.FileState{
		"/tape/shared": archive.StateCancelled,
		"/tape/mine":   archive.StateCancelled,
	}, f.states(t, a.ID))
	f.backend.mu.Lock()
	cancelled := append([]string(nil), f.backend.cancelled...)
	f.backend.mu.Unlock()
	assert.Equal(t, []string{"batch-1:/mine"}, cancelled, "bob still wants /shared")

	st, err := f.engine.Status(a.ID)
	require.NoError(t, err)
	assert.NotNil(t, st.CompletedAt)
}

func TestCancelRefusesForeignPaths(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/cold")

	err := f.engine.Cancel(context.Background(), s.ID, []string{"/tape/other"})
	assert.Equal(t, http.StatusBadRequest, requestStatus(t, err))
	err = f.engine.Cancel(context.Background(), "no-such-id", []string{"/tape/cold"})
	assert.ErrorIs(t, err, ErrRequestNotFound)
}

func TestReleaseOfLastPinTellsTheBackend(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.ReleaseFreesSpace = true
	f.backend.put("/warm", 10, archive.LocalityOnline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	a := f.submit(t, alice, "/tape/warm")
	b := f.submit(t, bob, "/tape/warm")
	f.step(t)

	require.NoError(t, f.engine.Release(context.Background(), a.ID, []string{"/tape/warm"}))
	assert.Empty(t, f.backend.released, "bob still pins it")
	assert.Equal(t, archive.StateCompleted, f.states(t, a.ID)["/tape/warm"], "a release ends the pin, not the file")
	require.NoError(t, f.engine.Release(context.Background(), b.ID, []string{"/tape/warm"}))
	assert.Equal(t, []string{"/warm"}, f.backend.released)
}

func TestDeleteForgetsTheRequest(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.Cancel = true
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/cold")
	f.settle(t)

	require.NoError(t, f.engine.Delete(context.Background(), s.ID))
	_, err := f.engine.Lookup(s.ID)
	assert.ErrorIs(t, err, ErrRequestNotFound)
	assert.Equal(t, []string{"batch-1:/cold"}, f.backend.cancelled)
	assert.ErrorIs(t, f.engine.Delete(context.Background(), s.ID), ErrRequestNotFound)
}

func TestFinishedRequestsAreForgotten(t *testing.T) {
	f := newEngineFixture(t, nil) // retention one hour, default pin one hour
	f.backend.put("/warm", 10, archive.LocalityOnline)
	f.backend.put("/gone", 10, archive.Locality{Condition: archive.ConditionLost})
	alice := f.user(t, "alice")

	pinned, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/warm", PinLifetime: 3 * time.Hour}})
	require.NoError(t, err)
	failed := f.submit(t, alice, "/tape/gone")
	f.step(t)

	f.clock.advance(2 * time.Hour)
	f.step(t)
	_, err = f.engine.Lookup(failed.ID)
	assert.ErrorIs(t, err, ErrRequestNotFound)
	_, err = f.engine.Lookup(pinned.ID)
	assert.NoError(t, err, "a request is kept while its pin holds")

	f.clock.advance(2 * time.Hour)
	f.step(t)
	_, err = f.engine.Lookup(pinned.ID)
	assert.ErrorIs(t, err, ErrRequestNotFound)
}

func TestLookupReturnsCapabilityHashes(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/cold")

	r, err := f.engine.Lookup(s.ID)
	require.NoError(t, err)
	assert.Equal(t, alice, r.UserID)
	assert.Equal(t, archive.HashCapability(s.ManageCapability), r.ManageCapHash)
	status, err := archive.StatusCapability(s.ManageCapability)
	require.NoError(t, err)
	assert.Equal(t, archive.HashCapability(status), r.StatusCapHash)
}

func TestArchiveInfo(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/both", 10, archive.LocalityOnlineNearline)
	f.backend.put("/unknown", 10, archive.Locality{})

	got := f.engine.ArchiveInfo(context.Background(), []string{
		"/tape/cold", "/tape/both", "/tape/missing", "/tape/unknown", "/elsewhere/x", "relative",
	})
	require.Len(t, got, 6)
	assert.Equal(t, "TAPE", got[0].Locality)
	assert.Equal(t, "DISK_AND_TAPE", got[1].Locality)
	for _, e := range got[2:] {
		assert.Empty(t, e.Locality, e.Path)
		assert.NotEmpty(t, e.Error, e.Path)
	}
}

func TestSequenceAdvancesWithEachChange(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/a", 10, archive.LocalityNearline)
	f.backend.put("/b", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/a", "/tape/b")

	seq := func() []int64 {
		var files []stageFile
		require.NoError(t, f.db.Where("request_id = ?", s.ID).Find(&files).Error)
		out := []int64{}
		for _, file := range files {
			out = append(out, file.Seq)
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}
	f.settle(t)
	assert.Equal(t, []int64{1, 2}, seq())
	f.backend.setProgress("/a", RecallOnline)
	f.settle(t)
	assert.Equal(t, []int64{2, 3}, seq())
}
