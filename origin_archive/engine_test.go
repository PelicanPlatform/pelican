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
	"os"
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
	"github.com/pelicanplatform/pelican/server_utils"
)

// fakeBackend is an archive whose every answer the test scripts.
type fakeBackend struct {
	mu        sync.Mutex
	caps      Capabilities
	objects   map[string]ObjectInfo
	progress  map[string]RecallProgress // default RecallInProgress
	refuse    map[string]string
	decline   map[string]bool // declined for now, as if throttled
	submitErr error
	// hang makes lookups, submissions and status checks wait until their
	// context ends, as calls to an archive that never answers would.
	hang    bool
	statErr map[string]error
	until   map[string]time.Time // when recalled copies expire
	// Each is called, once, without the lock, while the engine waits for
	// the answer to the call it is named for.
	duringSubmit func()
	duringStatus func()
	batches      [][]RecallSpec
	cancelled    []string
	released     []string
	// hangStat makes Stat wait for its context to end; hanging counts the
	// calls waiting.
	hangStat bool
	hanging  int
	// statGate, if set, holds Stat until it is closed.
	statGate chan struct{}
	// releaseGate, if set, holds Release until it is closed.
	releaseGate chan struct{}
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		objects:  map[string]ObjectInfo{},
		progress: map[string]RecallProgress{},
		refuse:   map[string]string{},
		decline:  map[string]bool{},
		statErr:  map[string]error{},
		until:    map[string]time.Time{},
	}
}

// interrupt runs and clears a duringX hook.
func (b *fakeBackend) interrupt(hook *func()) {
	b.mu.Lock()
	f := *hook
	*hook = nil
	b.mu.Unlock()
	if f != nil {
		f()
	}
}

// hung waits until ctx ends if the backend hangs, and returns why it ended.
func (b *fakeBackend) hung(ctx context.Context) error {
	b.mu.Lock()
	hang := b.hang
	b.mu.Unlock()
	if !hang {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

// set changes the backend under its lock.
func (b *fakeBackend) set(f func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f()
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

func (b *fakeBackend) hangingStats() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hanging
}

func (b *fakeBackend) submitted() [][]RecallSpec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([][]RecallSpec(nil), b.batches...)
}

func (b *fakeBackend) Capabilities() Capabilities { return b.caps }

func (b *fakeBackend) Stat(ctx context.Context, p string) (ObjectInfo, error) {
	if err := b.hung(ctx); err != nil {
		return ObjectInfo{}, err
	}
	b.mu.Lock()
	if b.hangStat {
		b.hanging++
		b.mu.Unlock()
		<-ctx.Done()
		b.set(func() { b.hanging-- })
		return ObjectInfo{}, ctx.Err()
	}
	if gate := b.statGate; gate != nil {
		b.mu.Unlock()
		select {
		case <-gate:
		case <-ctx.Done():
			return ObjectInfo{}, ctx.Err()
		}
		b.mu.Lock()
	}
	defer b.mu.Unlock()
	if err := b.statErr[p]; err != nil {
		return ObjectInfo{}, err
	}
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

func (b *fakeBackend) SubmitRecalls(ctx context.Context, batch []RecallSpec) (string, []RecallStatus, error) {
	if err := b.hung(ctx); err != nil {
		return "", nil, err
	}
	b.interrupt(&b.duringSubmit)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.submitErr != nil {
		return "", nil, b.submitErr
	}
	b.batches = append(b.batches, batch)
	var declined []RecallStatus
	for _, s := range batch {
		if msg, ok := b.refuse[s.Path]; ok {
			declined = append(declined, RecallStatus{Path: s.Path, Progress: RecallFailed, Error: msg})
		} else if b.decline[s.Path] {
			declined = append(declined, RecallStatus{Path: s.Path, Progress: RecallUnknown})
		}
	}
	return fmt.Sprintf("batch-%d", len(b.batches)), declined, nil
}

func (b *fakeBackend) RecallStatus(ctx context.Context, _ string, paths []string) ([]RecallStatus, error) {
	if err := b.hung(ctx); err != nil {
		return nil, err
	}
	b.mu.Lock()
	out := make([]RecallStatus, len(paths))
	for i, p := range paths {
		out[i] = RecallStatus{Path: p, Progress: b.progress[p], OnlineUntil: b.until[p]}
	}
	b.mu.Unlock()
	b.interrupt(&b.duringStatus)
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
	gate := b.releaseGate
	b.mu.Unlock()
	if gate != nil {
		<-gate
	}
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

// migratedDB is an empty, migrated database file, made once and copied for
// each test, since migrating takes far longer than most tests do.
var migratedDB = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "archive-db")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "template.sqlite")
	db, err := dbutils.InitSQLiteDB(file)
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	if err := dbutils.MigrateDB(sqlDB, database.EmbedUniversalMigrations, "universal_migrations"); err != nil {
		return nil, err
	}
	if err := dbutils.MigrateServerSpecificDB(sqlDB, database.EmbedOriginMigrations, "origin_migrations", "origin"); err != nil {
		return nil, err
	}
	// Closing the last connection folds the write-ahead log into the file.
	if err := sqlDB.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(file)
})

func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	template, err := migratedDB()
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "archive.sqlite")
	require.NoError(t, os.WriteFile(file, template, 0600))
	db, err := dbutils.InitSQLiteDB(file)
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

// newEngineFixture builds an engine over one export, /tape, whose settings
// the caller may adjust before the engine sees them.
func newEngineFixture(t *testing.T, adjust func(*Settings, *Config)) *engineFixture {
	t.Helper()
	verifyNoLeaks(t)
	return buildEngineFixture(t, adjust)
}

// buildEngineFixture is newEngineFixture for a test that already checks for
// leaks, from a fixture whose cleanups must run before the check.
func buildEngineFixture(t *testing.T, adjust func(*Settings, *Config)) *engineFixture {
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
		"dotted path":       {{Path: "/tape/../tape/a"}},
		"duplicate path":    {{Path: "/tape/a"}, {Path: "/tape//a"}},
		"too many foreign":  {{Path: "/x/a"}, {Path: "/x/b"}, {Path: "/x/c"}},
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
	f.backend.put("/empty", 0, archive.LocalityEmpty)
	f.backend.mu.Lock()
	f.backend.objects["/dir"] = ObjectInfo{IsDir: true}
	f.backend.mu.Unlock()
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/lost", "/tape/empty", "/tape/dir", "/tape/missing", "/elsewhere/x")
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	require.Len(t, st.Files, 5)
	for _, file := range st.Files {
		assert.Equal(t, archive.StateFailed, file.State, file.Path)
		assert.NotEmpty(t, file.Error, file.Path)
		assert.NotNil(t, file.FinishedAt, file.Path)
	}
	assert.NotNil(t, st.CompletedAt, "a request with nothing to do is complete at once")
	assert.Empty(t, f.backend.submitted())
}

func TestObjectUnavailableAtSubmissionWaits(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.GiveUpAfter = 5 * time.Hour })
	f.backend.put("/later", 10, archive.LocalityUnavailable)
	f.backend.put("/never", 10, archive.LocalityUnavailable)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/later", "/tape/never")
	assert.Equal(t, map[string]archive.FileState{
		"/tape/later": archive.StateSubmitted,
		"/tape/never": archive.StateSubmitted,
	}, f.states(t, s.ID), "an object that is only temporarily unavailable is waited for")

	require.ErrorIs(t, f.engine.step(context.Background()), ErrUnavailable)
	f.backend.put("/later", 10, archive.LocalityNearline)
	for range 2 {
		f.clock.advance(time.Hour)
		// Each step still reports that /never cannot be looked up.
		_ = f.engine.step(context.Background())
	}
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/later"], "it is recalled once the archive can reach it")
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/never"])

	f.clock.advance(4 * time.Hour)
	_ = f.engine.step(context.Background())
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateFailed, st.Files[1].State, "but not without end")
	assert.Equal(t, msgGaveUp, st.Files[1].Error)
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
	f.backend.put("/thawed", 10, archive.LocalityOnlineNearline)
	f.backend.objects["/thawed"] = ObjectInfo{Size: 10, Locality: archive.LocalityOnlineNearline,
		OnlineUntil: f.clock.Now().Add(30 * time.Minute)} // the default pin is an hour
	f.backend.put("/thawed-long", 10, archive.LocalityOnlineNearline)
	f.backend.objects["/thawed-long"] = ObjectInfo{Size: 10, Locality: archive.LocalityOnlineNearline,
		OnlineUntil: f.clock.Now().Add(48 * time.Hour)}
	f.backend.put("/warm", 10, archive.LocalityOnline)
	alice := f.user(t, "alice")

	s := f.submit(t, alice, "/tape/thawed", "/tape/thawed-long", "/tape/warm")
	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	require.Len(t, batches[0], 1)
	assert.Equal(t, "/thawed", batches[0][0].Path, "only the copy that expires too soon is recalled")
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/warm"])
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/thawed-long"])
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
		AdmittedSize: 10,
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

func TestDeclinedRecallCostsNoAttempt(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.GiveUpAfter = 5 * time.Hour }) // MaxAttempts is 2
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/throttled", 10, archive.LocalityNearline)
	f.backend.decline["/throttled"] = true
	alice := f.user(t, "alice")
	attempts := func() int {
		var rc recallRow
		require.NoError(t, f.db.Where("path = ?", "/tape/throttled").Take(&rc).Error)
		return rc.Attempts
	}

	s := f.submit(t, alice, "/tape/cold", "/tape/throttled")
	f.settle(t)
	for range 3 {
		f.step(t)
	}
	assert.Len(t, f.backend.submitted(), 4, "a declined recall is submitted again")
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/throttled"], "the archive has not taken it on")
	assert.Zero(t, attempts(), "the archive never tried it")

	f.backend.set(func() { f.backend.decline["/throttled"] = false })
	f.step(t)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/throttled"])
	assert.Equal(t, 1, attempts())

	// A recall that is declined for too long is given up on.
	f.backend.put("/stuck", 10, archive.LocalityNearline)
	f.backend.set(func() { f.backend.decline["/stuck"] = true })
	stuck := f.submit(t, alice, "/tape/stuck")
	f.settle(t)
	f.clock.advance(6 * time.Hour)
	f.step(t)
	assert.Equal(t, archive.StateFailed, f.states(t, stuck.ID)["/tape/stuck"])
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

	f.backend.set(func() { f.backend.submitErr = nil })
	f.step(t)
	assert.Empty(t, f.backend.submitted(), "a failing archive is given time")
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	assert.Len(t, f.backend.submitted(), 1)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
}

// An archive that never answers fails each call once its time is up, as an
// unavailable archive would, instead of holding up the engine; nothing it was
// asked is counted against the recall, and the work goes on once it answers.
func TestHungArchiveDoesNotHoldUpTheEngine(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.BackendTimeout = 50 * time.Millisecond })
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	hang := func(h bool) { f.backend.set(func() { f.backend.hang = h }) }
	attempts := func() int {
		var rc recallRow
		require.NoError(t, f.db.Where("path = ?", "/tape/cold").Take(&rc).Error)
		return rc.Attempts
	}

	// A lookup that goes unanswered refuses the request for now, rather
	// than failing its files as if the archive had said they could not be
	// staged.
	hang(true)
	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/cold"}})
	assert.Equal(t, http.StatusServiceUnavailable, requestStatus(t, err))
	hang(false)

	s := f.submit(t, alice, "/tape/cold")
	f.step(t)
	f.clock.advance(f.cfg.BatchWindow)
	hang(true)
	require.ErrorIs(t, f.engine.step(context.Background()), ErrUnavailable)
	assert.Empty(t, f.backend.submitted())
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/cold"])

	hang(false)
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	require.Len(t, f.backend.submitted(), 1)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
	assert.Equal(t, 1, attempts(), "the call that went unanswered cost no attempt")

	// A status check that goes unanswered leaves the recall as it was.
	f.backend.setProgress("/cold", RecallOnline)
	hang(true)
	f.clock.advance(f.cfg.PollInterval)
	require.ErrorIs(t, f.engine.step(context.Background()), ErrUnavailable)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])

	hang(false)
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/cold"])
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
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedObjectsPerUser = 2 })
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

func TestExportQuotaCountsSharedObjectsOnce(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedBytes = 15 })
	f.backend.put("/shared", 10, archive.LocalityNearline)
	f.backend.put("/other", 10, archive.LocalityNearline)
	alice, bob, carol := f.user(t, "alice"), f.user(t, "bob"), f.user(t, "carol")

	a := f.submit(t, alice, "/tape/shared")
	b := f.submit(t, bob, "/tape/shared")
	c := f.submit(t, carol, "/tape/other")
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, a.ID)["/tape/shared"])
	assert.Equal(t, archive.StateStarted, f.states(t, b.ID)["/tape/shared"], "one recall of /shared is all that bob adds")
	assert.Equal(t, archive.StateSubmitted, f.states(t, c.ID)["/tape/other"], "a second object would exceed the export's quota")
}

func TestRequestThatCanNeverFitIsRefused(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedBytesPerUser = 15 })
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

func TestExpiredPinTellsTheBackend(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.ReleaseFreesSpace = true
	f.backend.put("/warm", 10, archive.LocalityOnline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	released := func() []string {
		f.backend.mu.Lock()
		defer f.backend.mu.Unlock()
		return append([]string(nil), f.backend.released...)
	}

	f.submitFor(t, alice, "/tape/warm", time.Hour)
	a := f.submitFor(t, bob, "/tape/warm", 3*time.Hour)
	f.step(t)

	f.clock.advance(time.Hour + time.Minute)
	f.step(t)
	assert.Empty(t, released(), "bob's pin still holds")

	f.clock.advance(2 * time.Hour)
	f.step(t)
	assert.Equal(t, []string{"/warm"}, released(), "the last pin has expired")
	f.step(t)
	assert.Equal(t, []string{"/warm"}, released(), "the backend is told once")
	assert.Equal(t, archive.StateCompleted, f.states(t, a.ID)["/tape/warm"], "an expired pin leaves the file as it was")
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

func TestRetentionStartsWhenTheLastPinEnds(t *testing.T) {
	f := newEngineFixture(t, nil) // retention one hour
	f.backend.put("/warm", 10, archive.LocalityOnline)
	f.backend.put("/other", 10, archive.LocalityOnline)
	alice := f.user(t, "alice")

	pinned := f.submitFor(t, alice, "/tape/warm", 3*time.Hour)
	released := f.submitFor(t, alice, "/tape/other", 3*time.Hour)
	f.step(t)
	require.Equal(t, archive.StateCompleted, f.states(t, pinned.ID)["/tape/warm"])
	require.NoError(t, f.engine.Release(context.Background(), released.ID, []string{"/tape/other"}))

	// The pin ended half an hour ago, well within the retention period,
	// although the request finished three and a half hours ago.
	f.clock.advance(3*time.Hour + 30*time.Minute)
	f.step(t)
	_, err := f.engine.Status(pinned.ID)
	assert.NoError(t, err, "the outcome can be read for the retention period after the pin ends")
	_, err = f.engine.Status(released.ID)
	assert.ErrorIs(t, err, ErrRequestNotFound, "a release ends the pin, and so starts the retention period")

	f.clock.advance(time.Hour)
	f.step(t)
	_, err = f.engine.Status(pinned.ID)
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

// restoring makes the backend one whose online copies last a fixed number of
// days, whatever becomes of their pins, as S3's do.
func (f *engineFixture) restoring() {
	f.backend.caps.RecallLasts = func(pin time.Duration) time.Duration {
		return (pin/(24*time.Hour) + 1) * 24 * time.Hour
	}
}

func (f *engineFixture) submitFor(t *testing.T, user, path string, lifetime time.Duration) *Submitted {
	t.Helper()
	f.clock.advance(time.Millisecond)
	s, err := f.engine.Submit(context.Background(), user, []SubmitFile{{Path: path, PinLifetime: lifetime}})
	require.NoError(t, err)
	return s
}

func (f *engineFixture) pinEnds(t *testing.T, id string) time.Time {
	t.Helper()
	var file stageFile
	require.NoError(t, f.db.Where("request_id = ?", id).Take(&file).Error)
	require.NotNil(t, file.PinExpiresAt)
	return file.PinExpiresAt.UTC()
}

func TestRecallDoesNotShortenOtherPin(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.setProgress("/cold", RecallOnline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	f.submitFor(t, alice, "/tape/cold", 20*time.Hour)
	f.settle(t)

	f.submitFor(t, bob, "/tape/cold", time.Hour)
	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 2)
	assert.InDelta(t, (20 * time.Hour).Seconds(), batches[1][0].PinLifetimeSeconds, 300,
		"the second recall must last as long as alice's pin still needs")
}

func TestCopyThatExpiresTooSoonIsExtended(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	a := f.submitFor(t, alice, "/tape/cold", time.Hour)
	f.settle(t)
	b := f.submitFor(t, bob, "/tape/cold", 20*time.Hour) // joins alice's recall
	f.step(t)
	require.Equal(t, archive.StateStarted, f.states(t, b.ID)["/tape/cold"])

	f.backend.set(func() {
		f.backend.progress["/cold"] = RecallOnline
		f.backend.until["/cold"] = f.clock.Now().Add(5 * time.Hour)
	})
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, a.ID)["/tape/cold"])
	assert.Equal(t, archive.StateStarted, f.states(t, b.ID)["/tape/cold"], "the copy will not last for bob's pin")

	f.backend.set(func() { f.backend.until["/cold"] = f.clock.Now().Add(48 * time.Hour) })
	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 2, "the copy is extended for bob")
	assert.Equal(t, int64((20 * time.Hour).Seconds()), batches[1][0].PinLifetimeSeconds)
	assert.Equal(t, archive.StateCompleted, f.states(t, b.ID)["/tape/cold"])
	assert.Equal(t, f.clock.Now().Add(20*time.Hour), f.pinEnds(t, b.ID))
}

func TestPinEndsWithACopyThatCannotBeExtended(t *testing.T) {
	f := newEngineFixture(t, nil) // MaxAttempts is 2
	f.backend.put("/cold", 10, archive.LocalityNearline)
	until := f.clock.Now().Add(3 * time.Hour)
	f.backend.set(func() {
		f.backend.progress["/cold"] = RecallOnline
		f.backend.until["/cold"] = until
	})
	s := f.submitFor(t, f.user(t, "alice"), "/tape/cold", 20*time.Hour)
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/cold"], "the object is online, after all")
	assert.Equal(t, until, f.pinEnds(t, s.ID), "but the pin does not claim more than the archive gives")
	assert.Len(t, f.backend.submitted(), 2)
}

func TestOneObjectInTroubleDoesNotHoldUpTheRest(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.GiveUpAfter = 5 * time.Hour })
	f.backend.put("/good", 10, archive.LocalityNearline)
	f.backend.put("/odd", 10, archive.LocalityNearline)
	s := f.submit(t, f.user(t, "alice"), "/tape/good", "/tape/odd")
	f.backend.setProgress("/good", RecallOnline)
	f.backend.setProgress("/odd", RecallUnknown)
	f.settle(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, s.ID)["/tape/good"])
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/odd"])
	f.clock.advance(6 * time.Hour)
	f.step(t)
	assert.Equal(t, archive.StateFailed, f.states(t, s.ID)["/tape/odd"], "it is not waited for without end")
}

func TestObjectThatCannotBeLookedUpDoesNotHoldUpRecalls(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/odd", 10, archive.LocalityOnline)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	f.submit(t, alice, "/tape/odd")
	f.backend.set(func() { f.backend.statErr["/odd"] = ErrUnavailable })
	s := f.submit(t, alice, "/tape/cold")
	for range 3 {
		require.ErrorIs(t, f.engine.step(context.Background()), ErrUnavailable)
		f.clock.advance(5 * f.cfg.PollInterval)
	}
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/cold"])
}

func TestSubmitToleratesOneRefusedObject(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/good", 10, archive.LocalityOnline)
	f.backend.statErr["/odd"] = errors.New("access denied")
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/good", "/tape/odd")
	st, err := f.engine.Status(s.ID)
	require.NoError(t, err)
	assert.Equal(t, archive.StateSubmitted, st.Files[0].State)
	assert.Equal(t, archive.StateFailed, st.Files[1].State)
	assert.Equal(t, "access denied", st.Files[1].Error)

	f.backend.statErr["/odd"] = fmt.Errorf("%w: at 10.1.2.3", ErrUnavailable)
	_, err = f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/odd"}})
	assert.Equal(t, http.StatusServiceUnavailable, requestStatus(t, err))
	assert.NotContains(t, err.Error(), "10.1.2.3", "the archive's own errors go to the log")
}

func TestDeadArchiveIsGivenUpOn(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) {
		c.GiveUpAfter = 5 * time.Hour
		c.Retention = 24 * time.Hour
	})
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/warm", 10, archive.LocalityOnline)
	s := f.submit(t, f.user(t, "alice"), "/tape/cold", "/tape/warm")
	f.backend.set(func() {
		f.backend.submitErr = errors.New("archive down")
		f.backend.statErr["/warm"] = ErrUnavailable
	})
	tries := 0
	count := func() { tries++ }
	for range 8 * 60 { // minutes
		f.backend.set(func() { f.backend.duringSubmit = count })
		_ = f.engine.step(context.Background())
		f.clock.advance(time.Minute)
	}
	assert.Equal(t, map[string]archive.FileState{
		"/tape/cold": archive.StateFailed,
		"/tape/warm": archive.StateFailed,
	}, f.states(t, s.ID))
	assert.Less(t, tries, 40, "tries are spaced out")
}

func TestObjectThatLeftOnlineStorageWhileWaitingIsRecalled(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedObjectsPerUser = 1 })
	f.backend.put("/a", 10, archive.LocalityOnline)
	f.backend.put("/b", 10, archive.LocalityOnline)
	alice := f.user(t, "alice")
	first := f.submit(t, alice, "/tape/a")
	second := f.submit(t, alice, "/tape/b")
	f.step(t)
	f.backend.put("/b", 10, archive.LocalityNearline)
	require.NoError(t, f.engine.Release(context.Background(), first.ID, []string{"/tape/a"}))
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, second.ID)["/tape/b"])
	assert.Len(t, f.backend.submitted(), 1)
}

func TestConfigurationChangesDoNotStrandRequests(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/waiting", 10, archive.LocalityNearline)
	f.backend.put("/large", 100, archive.LocalityNearline)
	f.backend.put("/small", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/waiting")
	f.settle(t)

	// The export is replaced by another.
	other := &Export{FederationPrefix: "/other", Backend: f.backend, Settings: f.export.Settings}
	f.engine = NewEngine(f.db, []*Export{other}, f.cfg)
	f.step(t)
	assert.Equal(t, archive.StateFailed, f.states(t, s.ID)["/tape/waiting"])
	var recalls int64
	require.NoError(t, f.db.Model(&recallRow{}).Count(&recalls).Error)
	assert.Zero(t, recalls)

	// Its quota is lowered below the size of a file that is waiting.
	f.engine = NewEngine(f.db, []*Export{f.export}, f.cfg)
	s = f.submit(t, alice, "/tape/large", "/tape/small")
	f.export.Settings.MaxPinnedBytes = 50
	f.settle(t)
	assert.Equal(t, archive.StateFailed, f.states(t, s.ID)["/tape/large"])
	assert.Equal(t, archive.StateStarted, f.states(t, s.ID)["/tape/small"])
}

func TestStaleAnswersDoNotTouchALaterRecall(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.caps.Cancel = true
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	var b *Submitted
	replace := func(a *Submitted) func() {
		return func() {
			require.NoError(t, f.engine.Delete(context.Background(), a.ID))
			b = f.submit(t, bob, "/tape/cold")
			require.NoError(t, f.engine.admit(f.clock.Now()))
		}
	}

	// While the archive is being asked how alice's recall is going.
	a := f.submit(t, alice, "/tape/cold")
	f.settle(t)
	f.backend.set(func() {
		f.backend.progress["/cold"] = RecallFailed
		f.backend.duringStatus = replace(a)
	})
	f.clock.advance(f.cfg.PollInterval)
	f.step(t)
	assert.Equal(t, archive.StateSubmitted, f.states(t, b.ID)["/tape/cold"])
	require.NoError(t, f.engine.Delete(context.Background(), b.ID))

	// While it is being handed to the archive.
	f.backend.setProgress("/cold", RecallInProgress)
	a = f.submit(t, alice, "/tape/cold")
	f.step(t)
	f.backend.set(func() {
		f.backend.cancelled = nil
		f.backend.duringSubmit = replace(a)
	})
	f.clock.advance(f.cfg.BatchWindow)
	f.step(t)
	assert.Equal(t, archive.StateSubmitted, f.states(t, b.ID)["/tape/cold"])
	assert.Len(t, f.backend.cancelled, 1, "the archive is told that nobody wants alice's recall")
}

func TestRecallThatCannotBeStoppedGoesOnCounting(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedObjectsPerUser = 1 })
	f.restoring()
	alice := f.user(t, "alice")
	for i := range 5 {
		f.backend.put(fmt.Sprintf("/cold%d", i), 10, archive.LocalityNearline)
	}
	for i := range 5 {
		s := f.submit(t, alice, fmt.Sprintf("/tape/cold%d", i))
		f.settle(t)
		require.NoError(t, f.engine.Delete(context.Background(), s.ID))
		_, err := f.engine.Lookup(s.ID)
		require.ErrorIs(t, err, ErrRequestNotFound)
		_, err = f.engine.Status(s.ID)
		require.ErrorIs(t, err, ErrRequestNotFound)
	}
	assert.Len(t, f.backend.submitted(), 1, "deleting a request does not undo what it cost")

	// Asking again for the object already paid for costs nothing more.
	again := f.submit(t, alice, "/tape/cold0")
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, again.ID)["/tape/cold0"])
	require.NoError(t, f.engine.Delete(context.Background(), again.ID))

	f.clock.advance(25 * time.Hour)
	last := f.submit(t, alice, "/tape/cold4")
	f.settle(t)
	assert.Equal(t, archive.StateStarted, f.states(t, last.ID)["/tape/cold4"], "the charge ends with the copy")
	var kept int64
	require.NoError(t, f.db.Model(&stageRequest{}).Count(&kept).Error)
	assert.EqualValues(t, 1, kept, "deleted requests go once they stop counting")
}

func TestReleaseOfARestoredCopyKeepsCounting(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxPinnedObjectsPerUser = 1 })
	f.restoring()
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/warm", 10, archive.LocalityOnline)
	f.backend.setProgress("/cold", RecallOnline)
	alice := f.user(t, "alice")
	ctx := context.Background()

	// An object that was online already cost nothing, so releasing it frees
	// the quota at once.
	warm := f.submit(t, alice, "/tape/warm")
	f.step(t)
	require.Equal(t, archive.StateCompleted, f.states(t, warm.ID)["/tape/warm"])
	require.NoError(t, f.engine.Release(ctx, warm.ID, []string{"/tape/warm"}))
	cold := f.submit(t, alice, "/tape/cold")
	f.settle(t)
	require.Equal(t, archive.StateCompleted, f.states(t, cold.ID)["/tape/cold"])
	require.NoError(t, f.engine.Release(ctx, cold.ID, []string{"/tape/cold"}))
	warm = f.submit(t, alice, "/tape/warm")
	f.step(t)
	assert.Equal(t, archive.StateSubmitted, f.states(t, warm.ID)["/tape/warm"])
	f.clock.advance(25 * time.Hour)
	f.step(t)
	assert.Equal(t, archive.StateCompleted, f.states(t, warm.ID)["/tape/warm"])
}

func TestReleaseNamingAPathTwiceRefundsNothing(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.restoring()
	f.backend.put("/x", 10, archive.LocalityOnline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/x")
	// The object leaves online storage before the file is admitted, so it
	// is recalled for a file that was submitted as needing no recall.
	f.backend.put("/x", 10, archive.LocalityNearline)
	f.step(t)

	f.backend.set(func() {
		f.backend.duringSubmit = func() {
			require.NoError(t, f.engine.Release(context.Background(), s.ID, []string{"/tape/x", "/tape//x"}))
		}
	})
	f.clock.advance(f.cfg.BatchWindow)
	f.step(t)
	require.Len(t, f.backend.submitted(), 1)
	assert.Equal(t, archive.StateCancelled, f.states(t, s.ID)["/tape/x"])

	var file stageFile
	require.NoError(t, f.db.Where("request_id = ?", s.ID).Take(&file).Error)
	require.NotNil(t, file.ChargedUntil)
	assert.True(t, file.ChargedUntil.After(f.clock.Now().Add(time.Hour)),
		"a recall that may have begun goes on counting, however often the file is named")
}

func TestTooManyWaitingFiles(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) {
		s.MaxFilesPerRequest = 1
		s.MaxPinnedObjectsPerUser = 1
	})
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	for i := range maxWaitingRequests {
		f.backend.put(fmt.Sprintf("/cold%d", i), 10, archive.LocalityNearline)
		f.submit(t, alice, fmt.Sprintf("/tape/cold%d", i))
	}
	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/cold0"}})
	assert.Equal(t, http.StatusTooManyRequests, requestStatus(t, err))
	f.submit(t, bob, "/tape/cold0")
	failed := f.submit(t, alice, "/tape/missing")
	assert.Equal(t, archive.StateFailed, f.states(t, failed.ID)["/tape/missing"], "a file that fails at once does not wait")
}

func TestSharedRecallTakesTheFirstRequestsHints(t *testing.T) {
	f := newEngineFixture(t, nil)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	for i := range 8 {
		p := fmt.Sprintf("/cold%d", i)
		f.backend.put(p, 10, archive.LocalityNearline)
		for _, who := range []string{alice, bob} {
			f.clock.advance(time.Millisecond)
			_, err := f.engine.Submit(context.Background(), who, []SubmitFile{{Path: "/tape" + p, Hints: map[string]string{"who": who}}})
			require.NoError(t, err)
		}
	}
	f.settle(t)
	for _, spec := range f.backend.submitted()[0] {
		assert.Equal(t, alice, spec.Hints["who"], spec.Path)
	}
}

func TestPathsAreCleaned(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/dir/cold", 10, archive.LocalityNearline)
	s := f.submit(t, f.user(t, "alice"), "//tape//dir/cold/")
	assert.Equal(t, archive.StateSubmitted, f.states(t, s.ID)["/tape/dir/cold"])
	info := f.engine.ArchiveInfo(context.Background(), []string{"/tape//dir/cold", "/tape/dir/cold"})
	assert.Equal(t, []archive.ArchiveInfoEntry{
		{Path: "/tape//dir/cold", Locality: "TAPE"},
		{Path: "/tape/dir/cold", Locality: "TAPE"},
	}, info, "answers name paths as the client did")
	require.NoError(t, f.engine.Cancel(context.Background(), s.ID, []string{"/tape//dir/cold"}))
	assert.Equal(t, archive.StateCancelled, f.states(t, s.ID)["/tape/dir/cold"])
}

func TestExportHints(t *testing.T) {
	backend := newFakeBackend()
	// Configuration keys arrive in lower case.
	ex, err := NewExport("/tape", backend, &server_utils.OriginExportArchive{Hints: map[string]string{"pelican.restoretier": "Standard", "family": "raw"}})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{HintRestoreTier: "Standard", "family": "raw"}, ex.Settings.Hints)
	// The administrator's hints win; a request may only add others.
	hints, err := mergeHints(ex, map[string]string{"Pelican.RestoreTier": "Bulk", "Family": "cooked", "activity": "t0"})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{HintRestoreTier: "Standard", "family": "raw", "activity": "t0"}, hints)

	for _, bad := range []string{"pelican.restoreteir", "site.forbidden"} {
		_, err = NewExport("/tape", backend, &server_utils.OriginExportArchive{Hints: map[string]string{bad: "x"}})
		assert.ErrorIs(t, err, ErrInvalidHint, bad)
	}
}
