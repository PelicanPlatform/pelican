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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/server_utils"
)

// Defaults for an export's Archive block.
const (
	DefaultPinLifetime        = 24 * time.Hour
	DefaultMaxPinLifetime     = 7 * 24 * time.Hour
	DefaultMaxFilesPerRequest = 10000
)

// Settings are an export's archive limits; see server_utils.OriginExportArchive.
// A zero quota means no limit.
type Settings struct {
	DefaultPinLifetime      time.Duration
	MaxPinLifetime          time.Duration
	MaxFilesPerRequest      int
	MaxPinnedBytesPerUser   uint64
	MaxPinnedObjectsPerUser int64
	MaxPinnedBytes          uint64
	DisableRecallOnRead     bool
	Hints                   map[string]string
}

// pinLifetime is the lifetime a pin gets when the request asks for this one,
// zero meaning it did not say.
func (s Settings) pinLifetime(asked time.Duration) time.Duration {
	if asked == 0 {
		asked = s.DefaultPinLifetime
	}
	return min(asked, s.MaxPinLifetime)
}

// SettingsFromConfig fills in the defaults for an export's Archive block.
func SettingsFromConfig(cfg *server_utils.OriginExportArchive) Settings {
	s := Settings{
		DefaultPinLifetime:      cfg.DefaultPinLifetime,
		MaxPinLifetime:          cfg.MaxPinLifetime,
		MaxFilesPerRequest:      cfg.MaxFilesPerRequest,
		MaxPinnedBytesPerUser:   uint64(cfg.MaxPinnedBytesPerUser),
		MaxPinnedObjectsPerUser: cfg.MaxPinnedObjectsPerUser,
		MaxPinnedBytes:          uint64(cfg.MaxPinnedBytes),
		DisableRecallOnRead:     cfg.DisableRecallOnRead,
		Hints:                   cfg.Hints,
	}
	if s.DefaultPinLifetime <= 0 {
		s.DefaultPinLifetime = DefaultPinLifetime
	}
	if s.MaxPinLifetime <= 0 {
		s.MaxPinLifetime = DefaultMaxPinLifetime
	}
	if s.DefaultPinLifetime > s.MaxPinLifetime {
		s.DefaultPinLifetime = s.MaxPinLifetime
	}
	if s.MaxFilesPerRequest <= 0 {
		s.MaxFilesPerRequest = DefaultMaxFilesPerRequest
	}
	return s
}

// Export is an archive-enabled export as the engine sees it.
type Export struct {
	FederationPrefix string
	Backend          Backend
	Settings         Settings
}

// NewExport builds an export from its Archive block.
func NewExport(federationPrefix string, backend Backend, cfg *server_utils.OriginExportArchive) (*Export, error) {
	settings := SettingsFromConfig(cfg)
	hints, err := CanonicalHints(cfg.Hints)
	if err == nil {
		err = backend.ValidateHints(hints)
	}
	if err != nil {
		return nil, fmt.Errorf("the Hints of export %s: %w", federationPrefix, err)
	}
	settings.Hints = hints
	return &Export{FederationPrefix: federationPrefix, Backend: backend, Settings: settings}, nil
}

// Config tunes the engine.  Zero values take the defaults below.
type Config struct {
	// BatchWindow is how long a recall waits for others to join its batch,
	// since a backend can order recalls only within one.
	BatchWindow time.Duration
	// MaxBatch closes a batch early once it holds this many objects.
	MaxBatch int
	// PollInterval is how often recalls in flight are checked.
	PollInterval time.Duration
	// Retention is how long a request is kept once every file of it has
	// finished and its last pin, and whatever it is charged for, has ended.
	Retention time.Duration
	// MaxAttempts bounds how often a recall that stopped without bringing
	// its object online is submitted.
	MaxAttempts int
	// GiveUpAfter bounds how long the engine keeps trying to have a recall
	// accepted, or to learn how one is going, from an archive that does not
	// answer.
	GiveUpAfter time.Duration
	// BackendTimeout bounds a call to an archive, together with
	// backendTimePerObject for each object the call names.  A call that
	// runs out of time fails as one to an unavailable archive would, and is
	// tried again, so that an archive that never answers does not hold up
	// the engine's work for every export.
	BackendTimeout time.Duration
	// Now replaces the clock, for tests.
	Now func() time.Time
	// metricsInterval replaces metricsInterval, for tests.
	metricsInterval time.Duration
}

const (
	defaultBatchWindow  = 30 * time.Second
	defaultMaxBatch     = 10000
	defaultPollInterval = time.Minute
	defaultRetention    = 7 * 24 * time.Hour
	defaultMaxAttempts  = 3
	defaultGiveUpAfter  = 72 * time.Hour
	// defaultBackendTimeout is the base of the time limit on an archive call;
	// see Config.BackendTimeout.
	defaultBackendTimeout = 2 * time.Minute
	// backendTimePerObject is added to the limit for each object a call
	// names, so that a large batch has time to be submitted.
	backendTimePerObject = 100 * time.Millisecond
	// maxRetryDelay caps the wait between tries of an archive that fails.
	maxRetryDelay = 15 * time.Minute
	// maxWaitingRequests bounds the files one user may have waiting, as a
	// multiple of the most files one request may have.
	maxWaitingRequests = 10
	// statConcurrency bounds the backend lookups one request makes at once.
	statConcurrency = 32
	// sqlChunk bounds the parameters of one IN clause.
	sqlChunk = 500
)

// RequestError is a failure the client caused, or one it should be told
// about with a specific status.
type RequestError struct {
	Status int
	// Type is the problem type, if the error has one of its own.
	Type   string
	Title  string
	Detail string
}

func (e *RequestError) Error() string {
	if e.Detail == "" {
		return e.Title
	}
	return e.Title + ": " + e.Detail
}

// Problem is the error as a problem document.
func (e *RequestError) Problem() archive.Problem {
	return archive.Problem{Type: e.Type, Title: e.Title, Status: e.Status, Detail: e.Detail}
}

func badRequest(format string, args ...any) error {
	return &RequestError{Status: http.StatusBadRequest, Title: "Bad request", Detail: fmt.Sprintf(format, args...)}
}

// ErrRequestNotFound reports an unknown stage request ID.
var ErrRequestNotFound = &RequestError{Status: http.StatusNotFound, Title: "No such stage request"}

// Engine runs stage requests.  Their state is in the database; what the
// engine holds in memory -- backoff, poll times and the like -- only paces its
// work, and is lost harmlessly on a restart.
type Engine struct {
	db      *gorm.DB
	exports []*Export // longest federation prefix first
	cfg     Config

	// mu serializes database changes.  Backend calls are made without it,
	// so a slow archive never holds up submissions or cancellations.
	mu   sync.Mutex
	wake chan struct{}
	// afterCommit is what update does once its change is committed:
	// counting what the change did, in metrics.  Guarded by mu.
	afterCommit []func()

	// The rest is touched only by the Run goroutine.

	// lastPoll is when each export's recalls were last checked.
	lastPoll map[string]time.Time
	// retry holds the tasks that are failing, by name.
	retry map[string]*backoff
	// reconciled is set once requests left from an earlier configuration
	// have been dealt with.
	reconciled bool
	// infoSlots bounds the lookups all archive info requests make at once,
	// since anyone who may read can make them.
	infoSlots chan struct{}

	// dueMu guards due, the exports whose backends have said that their
	// recalls have made progress, which are checked at once.
	dueMu sync.Mutex
	due   map[string]bool

	watchers watchers
}

// backoff spaces out tries of something that is failing.
type backoff struct {
	until time.Time
	delay time.Duration
}

// NewEngine returns an engine over the given exports.
func NewEngine(db *gorm.DB, exports []*Export, cfg Config) *Engine {
	if cfg.BatchWindow <= 0 {
		cfg.BatchWindow = defaultBatchWindow
	}
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = defaultMaxBatch
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.Retention <= 0 {
		cfg.Retention = defaultRetention
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.GiveUpAfter <= 0 {
		cfg.GiveUpAfter = defaultGiveUpAfter
	}
	if cfg.BackendTimeout <= 0 {
		cfg.BackendTimeout = defaultBackendTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.metricsInterval <= 0 {
		cfg.metricsInterval = metricsInterval
	}
	sorted := append([]*Export(nil), exports...)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i].FederationPrefix) > len(sorted[j].FederationPrefix)
	})
	e := &Engine{
		db:       db,
		exports:  sorted,
		cfg:      cfg,
		wake:     make(chan struct{}, 1),
		lastPoll: map[string]time.Time{},
		retry:    map[string]*backoff{},

		infoSlots: make(chan struct{}, 2*statConcurrency),
		watchers:  watchers{limits: defaultWatchLimits},
		due:       map[string]bool{},
	}
	for _, ex := range sorted {
		if pn, ok := ex.Backend.(ProgressNotifier); ok {
			prefix := ex.FederationPrefix
			pn.SetProgressNotifier(func() { e.pollSoon(prefix) })
		}
	}
	return e
}

// pollSoon has Run check an export's recalls at once.
func (e *Engine) pollSoon(prefix string) {
	e.dueMu.Lock()
	e.due[prefix] = true
	e.dueMu.Unlock()
	e.kick()
}

// takeDue reports whether an export's recalls are to be checked at once.
func (e *Engine) takeDue(prefix string) bool {
	e.dueMu.Lock()
	defer e.dueMu.Unlock()
	due := e.due[prefix]
	delete(e.due, prefix)
	return due
}

func (e *Engine) now() time.Time { return e.cfg.Now().UTC() }

// Run processes requests until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	interval := min(e.cfg.BatchWindow, e.cfg.PollInterval)
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// The gauges keep a schedule of their own, so that a step held up by an
	// archive that does not answer does not hold them up too.
	var published sync.WaitGroup
	published.Go(func() { e.publishMetricsUntil(ctx) })
	defer func() {
		published.Wait()
		e.withdrawMetrics()
	}()

	for {
		if err := e.step(ctx); err != nil && ctx.Err() == nil {
			log.Warnf("Archive service: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-e.wake:
		}
	}
}

// limit bounds a backend call that names n objects; see Config.BackendTimeout.
// The call is made with the returned context, and its error passed through
// end, which releases the limit and, if it ran out, reports the archive as
// unavailable whatever the backend said, so that the call is tried again
// rather than taken as the archive's answer.
func (e *Engine) limit(ctx context.Context, n int) (context.Context, func(error) error) {
	d := e.cfg.BackendTimeout + time.Duration(n)*backendTimePerObject
	callCtx, cancel := context.WithTimeout(ctx, d)
	return callCtx, func(err error) error {
		expired := errors.Is(callCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		cancel()
		if err != nil && expired && !errors.Is(err, ErrUnavailable) {
			return fmt.Errorf("%w: no answer within %v: %w", ErrUnavailable, d, err)
		}
		return err
	}
}

// backendCall bounds a call of ex's backend, op, that names n objects, as limit
// does, and counts and times it for the metrics.  Every call of a backend
// goes through it.  A call whose caller gave up on it, as when a client goes
// away or a sibling call has failed, is not counted: how it ended says
// nothing about the archive.
func (e *Engine) backendCall(ctx context.Context, ex *Export, op string, n int) (context.Context, func(error) error) {
	callCtx, end := e.limit(ctx, n)
	start := time.Now()
	return callCtx, func(err error) error {
		err = end(err)
		if ctx.Err() != nil {
			return err
		}
		export := ex.FederationPrefix
		metrics.OriginArchiveBackendRequests.WithLabelValues(export, op, backendResult(err)).Inc()
		metrics.OriginArchiveBackendRequestSeconds.WithLabelValues(export, op).Observe(time.Since(start).Seconds())
		return err
	}
}

// backendResult classifies a backend call's error for the metrics.
func backendResult(err error) string {
	switch {
	case err == nil:
		return metrics.ArchiveResultOK
	case errors.Is(err, fs.ErrNotExist):
		return metrics.ArchiveResultNotFound
	case errors.Is(err, ErrUnavailable):
		return metrics.ArchiveResultUnavailable
	default:
		return metrics.ArchiveResultError
	}
}

// kick asks Run to process requests now rather than at its next tick.
func (e *Engine) kick() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// exportFor returns the export holding a federation path and the path within
// it, or nil when no archive-enabled export does.
func (e *Engine) exportFor(fedPath string) (*Export, string) {
	for _, ex := range e.exports {
		prefix := strings.TrimSuffix(ex.FederationPrefix, "/")
		if fedPath == prefix || strings.HasPrefix(fedPath, prefix+"/") || prefix == "" {
			rel := strings.TrimPrefix(fedPath, prefix)
			if rel == "" {
				rel = "/"
			}
			return ex, rel
		}
	}
	return nil, ""
}

// ExportFor reports whether a federation path is in an archive-enabled export.
func (e *Engine) ExportFor(fedPath string) bool {
	ex, _ := e.exportFor(fedPath)
	return ex != nil
}

// SubmitFile is one file of a stage request.
type SubmitFile struct {
	// Path is a federation path.
	Path string
	// PinLifetime is how long the online copy is wanted; zero takes the
	// export's default.
	PinLifetime time.Duration
	// Hints are passed to the backend, over the export's own.
	Hints map[string]string
}

// Submitted is the result of a successful Submit.
type Submitted struct {
	ID               string
	ManageCapability string
}

// CleanFederationPath puts a client-supplied path in canonical form, without
// the repeated slashes and trailing slash that clients are apt to leave in.
// It refuses a path that is not absolute or that has "." or ".." in it.
func CleanFederationPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", badRequest("path %q is not absolute", p)
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return "", badRequest("path %q has a %q in it", p, seg)
		}
	}
	return path.Clean(p), nil
}

// maxFiles is the most files any one request may name.
func (e *Engine) maxFiles() int {
	n := 0
	for _, ex := range e.exports {
		n = max(n, ex.Settings.MaxFilesPerRequest)
	}
	return n
}

// Submit creates a stage request for userID.  The caller has already checked
// that userID may stage every path.
func (e *Engine) Submit(ctx context.Context, userID string, files []SubmitFile) (*Submitted, error) {
	return e.submit(ctx, func() (string, error) { return userID, nil }, files, false)
}

// SubmitAs is Submit for a caller who may have no account yet.  owner returns
// the caller's account ID, creating the account if need be; it is called only
// once the request has been found valid and some file in it is in an export
// with archival storage, so that a request that could stage nothing leaves no
// account behind.
func (e *Engine) SubmitAs(ctx context.Context, owner func() (string, error), files []SubmitFile) (*Submitted, error) {
	return e.submit(ctx, owner, files, false)
}

// submit is SubmitAs; onRead marks a request that a read of its one file
// made.
func (e *Engine) submit(ctx context.Context, owner func() (string, error), files []SubmitFile, onRead bool) (*Submitted, error) {
	if len(files) == 0 {
		return nil, badRequest("a stage request needs at least one file")
	}
	files = append([]SubmitFile(nil), files...)
	seen := make(map[string]bool, len(files))
	perExport := map[*Export]int{}
	for i := range files {
		clean, err := CleanFederationPath(files[i].Path)
		if err != nil {
			return nil, err
		}
		if seen[clean] {
			return nil, badRequest("path %q appears more than once", clean)
		}
		seen[clean] = true
		files[i].Path = clean
		ex, _ := e.exportFor(clean)
		perExport[ex]++
	}
	for ex, n := range perExport {
		where, limit := "no archive-enabled export", e.maxFiles()
		if ex != nil {
			where, limit = ex.FederationPrefix, ex.Settings.MaxFilesPerRequest
		}
		if n > limit {
			return nil, badRequest("%d files in %s exceed the limit of %d per request", n, where, limit)
		}
	}

	now := e.now()
	rows := make([]stageFile, len(files))
	// failures holds, for each row failed at once, why, for metrics.
	failures := make([]string, len(files))
	eg, egCtx := errgroup.WithContext(ctx)
	eg.SetLimit(statConcurrency)
	for i, f := range files {
		row := &rows[i]
		row.Path = f.Path
		row.Ordinal = i
		row.State = archive.StateSubmitted
		row.Hints = "{}"
		ex, rel := e.exportFor(f.Path)
		if ex == nil {
			e.failRow(row, "the path is not in an export with archival storage", now)
			continue
		}
		row.Export = ex.FederationPrefix

		hints, err := mergeHints(ex, f.Hints)
		if err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(hints)
		if err != nil {
			return nil, err
		}
		row.Hints = string(encoded)

		if f.PinLifetime < 0 {
			return nil, badRequest("the pin lifetime of %q is negative", f.Path)
		}
		row.PinLifetimeSeconds = int64(math.Ceil(ex.Settings.pinLifetime(f.PinLifetime).Seconds()))

		eg.Go(func() error {
			callCtx, end := e.backendCall(egCtx, ex, metrics.ArchiveOpStat, 1)
			info, err := statToStage(callCtx, ex.Backend, rel)
			err = end(err)
			if errors.Is(err, ErrUnavailable) || egCtx.Err() != nil {
				return errors.Join(err, egCtx.Err())
			}
			reason, msg := cannotStage(info, err)
			switch {
			case msg != "":
				e.failRow(row, msg, now)
				failures[i] = reason
			case info.Locality.Condition == archive.ConditionUnavailable:
				// The archive answers, but cannot reach the object's data
				// just now.  As checkOnline does for a file already
				// admitted, look again once it is admitted, and keep
				// looking until GiveUpAfter.
				row.Size = info.Size
				row.NeedsRecall = false
			default:
				row.Size = info.Size
				row.NeedsRecall = !info.onlineFor(now, row.pinLifetime())
			}
			return nil
		})
	}
	if err := eg.Wait(); err != nil {
		log.Warnf("Archive service: looking up the files of a stage request: %v", err)
		return nil, &RequestError{Status: http.StatusServiceUnavailable, Title: "Archival storage is unavailable", Detail: "Try again later."}
	}
	if err := e.checkCouldFit(rows); err != nil {
		return nil, err
	}
	archived := false
	for i := range rows {
		archived = archived || rows[i].Export != ""
	}
	if !archived {
		return nil, badRequest("no path in the request is in an export with archival storage")
	}
	userID, err := owner()
	if err != nil {
		return nil, err
	}

	manage, err := archive.NewManageCapability()
	if err != nil {
		return nil, err
	}
	status, err := archive.StatusCapability(manage)
	if err != nil {
		return nil, err
	}
	req := stageRequest{
		ID:            uuid.NewString(),
		UserID:        userID,
		CreatedAt:     now,
		ManageCapHash: archive.HashCapability(manage),
		StatusCapHash: archive.HashCapability(status),
		OnRead:        onRead,
	}
	waits := 0
	for i := range rows {
		rows[i].RequestID = req.ID
		if rows[i].State != archive.StateFailed {
			waits++
		}
	}

	// refused says the last attempt at the change was refused for the files
	// already waiting, which is counted once, whatever attempts came before.
	refused := false
	err = e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		touched[req.ID] = true
		refused = false
		if err := e.checkWaiting(tx, userID, waits); err != nil {
			var re *RequestError
			refused = errors.As(err, &re) && re.Status == http.StatusTooManyRequests
			return err
		}
		if err := tx.Create(&req).Error; err != nil {
			return err
		}
		if err := tx.CreateInBatches(rows, sqlChunk).Error; err != nil {
			return err
		}
		source := metrics.ArchiveSourceAPI
		if onRead {
			source = metrics.ArchiveSourceRead
		}
		perExport := map[string]float64{}
		type failure struct{ export, reason string }
		failed := map[failure]float64{}
		for i := range rows {
			if rows[i].Export != "" {
				perExport[rows[i].Export]++
				if failures[i] != "" {
					failed[failure{rows[i].Export, failures[i]}]++
				}
			}
		}
		e.onCommit(func() {
			for export, n := range perExport {
				metrics.OriginArchiveFilesSubmitted.WithLabelValues(export, source).Add(n)
			}
			for f, n := range failed {
				metrics.OriginArchiveRecallFailures.WithLabelValues(f.export, f.reason).Add(n)
			}
		})
		return nil
	})
	if err != nil {
		if refused {
			// Too many files waiting is a limit on a user, not an export.
			metrics.OriginArchiveRejections.WithLabelValues("", metrics.ArchiveRejectWaiting).Inc()
		}
		return nil, err
	}
	e.kick()
	return &Submitted{ID: req.ID, ManageCapability: manage}, nil
}

// checkWaiting refuses n more waiting files of a user if, with those that
// already wait, they would be too many.  Files that failed at submission do
// not wait, so they do not count.
func (e *Engine) checkWaiting(tx *gorm.DB, userID string, n int) error {
	if n == 0 {
		return nil
	}
	limit := maxWaitingRequests * e.maxFiles()
	if n > limit {
		return badRequest("%d files would wait to be staged, and the limit is %d", n, limit)
	}
	waiting, err := e.filesWaiting(tx, userID)
	if err != nil {
		return err
	}
	if int(waiting)+n > limit {
		return &RequestError{
			Status: http.StatusTooManyRequests,
			Title:  "Too many files are waiting to be staged",
			Detail: fmt.Sprintf("%d files already wait, and the limit is %d; try again when some have been staged", waiting, limit),
		}
	}
	return nil
}

// cannotStage says why an object, as Stat described it, can never be staged:
// the reason, for metrics, and a message.  It returns "" for both if it can
// be, or might be later.
func cannotStage(info ObjectInfo, err error) (reason, msg string) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return metrics.ArchiveFailureNotStageable, "no such object"
	case errors.Is(err, ErrUnavailable):
		return "", ""
	case err != nil:
		return metrics.ArchiveFailureError, err.Error()
	case info.IsDir:
		return metrics.ArchiveFailureNotStageable, "the path is a directory"
	case info.Locality.Condition == archive.ConditionLost:
		return metrics.ArchiveFailureLost, "no recoverable copy of the object exists"
	case info.Locality.Condition == archive.ConditionUnavailable:
		return "", ""
	case info.Size == 0 || info.Locality.Condition == archive.ConditionEmpty:
		return metrics.ArchiveFailureNotStageable, "the object is empty"
	}
	return "", ""
}

// onlineFor reports whether the object is online and will stay so for a time.
func (o ObjectInfo) onlineFor(now time.Time, lifetime time.Duration) bool {
	return o.Locality.Online && lastsFor(o.OnlineUntil, now, lifetime)
}

// lastsFor reports whether an online copy that expires at until, or never if
// that is zero, lasts for a time from now.
func lastsFor(until, now time.Time, lifetime time.Duration) bool {
	return until.IsZero() || !until.Before(now.Add(lifetime))
}

func (e *Engine) failRow(row *stageFile, msg string, now time.Time) {
	row.State = archive.StateFailed
	row.Error = msg
	row.FinishedAt = &now
}

// mergeHints adds a request's hints to its export's and validates them.  The
// export's hints are the administrator's, so they win: a request may add
// hints the export does not set, but not change one it does, in any case of
// its name, since configuration keys arrive in lower case.
func mergeHints(ex *Export, requested map[string]string) (map[string]string, error) {
	hints, err := CanonicalHints(requested)
	if err != nil {
		return nil, badRequest("%v", err)
	}
	for k, v := range ex.Settings.Hints {
		for asked := range hints {
			if strings.EqualFold(asked, k) {
				delete(hints, asked)
			}
		}
		hints[k] = v
	}
	if err := ex.Backend.ValidateHints(hints); err != nil {
		return nil, badRequest("%v", err)
	}
	return hints, nil
}

// checkCouldFit refuses a request that alone exceeds a quota, which no amount
// of waiting would let it fit.
func (e *Engine) checkCouldFit(rows []stageFile) error {
	charges := map[string]pinCharge{}
	for _, r := range rows {
		if r.State == archive.StateFailed {
			continue
		}
		c := charges[r.Export]
		c.Bytes += uint64(r.Size)
		c.Objects++
		charges[r.Export] = c
	}
	for _, ex := range e.exports {
		c, ok := charges[ex.FederationPrefix]
		if !ok {
			continue
		}
		s := ex.Settings
		var limit string
		switch {
		case s.MaxPinnedBytesPerUser > 0 && c.Bytes > s.MaxPinnedBytesPerUser:
			limit = fmt.Sprintf("MaxPinnedBytesPerUser (%d bytes; the request needs %d)", s.MaxPinnedBytesPerUser, c.Bytes)
		case s.MaxPinnedObjectsPerUser > 0 && c.Objects > s.MaxPinnedObjectsPerUser:
			limit = fmt.Sprintf("MaxPinnedObjectsPerUser (%d objects; the request needs %d)", s.MaxPinnedObjectsPerUser, c.Objects)
		case s.MaxPinnedBytes > 0 && c.Bytes > s.MaxPinnedBytes:
			limit = fmt.Sprintf("MaxPinnedBytes (%d bytes; the request needs %d)", s.MaxPinnedBytes, c.Bytes)
		}
		if limit != "" {
			metrics.OriginArchiveRejections.WithLabelValues(ex.FederationPrefix, metrics.ArchiveRejectQuota).Inc()
			return &RequestError{
				Status: http.StatusInsufficientStorage,
				Title:  "The request can never fit the export's pin quota",
				Detail: fmt.Sprintf("%s: %s", ex.FederationPrefix, limit),
			}
		}
	}
	return nil
}

// fits reports whether a user charged for user, on an export charged for
// total, is within quota.
func fits(s Settings, user, total pinCharge) bool {
	if s.MaxPinnedBytesPerUser > 0 && user.Bytes > s.MaxPinnedBytesPerUser {
		return false
	}
	if s.MaxPinnedObjectsPerUser > 0 && user.Objects > s.MaxPinnedObjectsPerUser {
		return false
	}
	if s.MaxPinnedBytes > 0 && total.Bytes > s.MaxPinnedBytes {
		return false
	}
	return true
}

func (c pinCharge) plus(o pinCharge) pinCharge {
	return pinCharge{Bytes: c.Bytes + o.Bytes, Objects: c.Objects + o.Objects}
}

// step does one round of work: admits what quotas allow, submits batches
// whose window has closed, checks recalls in flight, ends expired pins, and
// forgets old requests.
func (e *Engine) step(ctx context.Context) error {
	var errs []error
	if !e.reconciled {
		if err := e.reconcile(e.now()); err != nil {
			errs = append(errs, fmt.Errorf("failing files no export holds: %w", err))
		} else {
			e.reconciled = true
		}
	}
	if err := e.admit(e.now()); err != nil {
		errs = append(errs, fmt.Errorf("admitting files: %w", err))
	}
	for _, ex := range e.exports {
		// These back off separately, so that objects that cannot be looked
		// up do not hold up the recall of others.
		for _, task := range []struct {
			name string
			do   func(context.Context, *Export) error
		}{{"looking up objects", e.checkOnline}, {"submitting recalls", e.submitBatch}} {
			key := task.name + " in " + ex.FederationPrefix
			if r := e.retry[key]; r != nil && e.now().Before(r.until) {
				continue
			}
			err := task.do(ctx, ex)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", key, err))
			}
			e.backOff(key, err)
		}
		now := e.now()
		due := e.takeDue(ex.FederationPrefix)
		if last, ok := e.lastPoll[ex.FederationPrefix]; due || !ok || now.Sub(last) >= e.cfg.PollInterval {
			e.lastPoll[ex.FederationPrefix] = now
			if err := e.poll(ctx, ex); err != nil {
				errs = append(errs, fmt.Errorf("checking recalls for %s: %w", ex.FederationPrefix, err))
			}
		}
	}
	if err := e.expirePins(ctx, e.now()); err != nil {
		errs = append(errs, fmt.Errorf("ending expired pins: %w", err))
	}
	e.mu.Lock()
	err := e.forgetOld(e.now())
	e.mu.Unlock()
	if err != nil {
		errs = append(errs, fmt.Errorf("removing old requests: %w", err))
	}
	return errors.Join(errs...)
}

// expirePins ends the pins whose lifetimes have run out, as a release would,
// and tells the backends of objects no pin holds any more.  A pin that ends
// by itself is marked released as of when it expired, so it is seen once.
func (e *Engine) expirePins(ctx context.Context, now time.Time) error {
	var unwanted orphans
	err := e.update(now, func(tx *gorm.DB, _ map[string]bool) error {
		expired := func() *gorm.DB {
			return tx.Model(&stageFile{}).Where("state = ? AND released_at IS NULL AND pin_expires_at <= ?",
				archive.StateCompleted, now)
		}
		var objects []stageFile
		if err := expired().Distinct("export", "path").Find(&objects).Error; err != nil || len(objects) == 0 {
			return err
		}
		if err := expired().Update("released_at", gorm.Expr("pin_expires_at")).Error; err != nil {
			return err
		}
		affected := make(map[objectRef]bool, len(objects))
		for _, o := range objects {
			affected[objectRef{o.Export, o.Path}] = true
		}
		var err error
		unwanted, err = dropUnwanted(tx, affected, now)
		return err
	})
	if err != nil {
		return err
	}
	e.notifyBackends(ctx, unwanted)
	return nil
}

// backOff puts off the next try of a task that ended with err, for longer each
// time, until it succeeds.
func (e *Engine) backOff(task string, err error) {
	if err == nil {
		delete(e.retry, task)
		return
	}
	r := e.retry[task]
	if r == nil {
		r = &backoff{delay: e.cfg.PollInterval / 2}
		e.retry[task] = r
	}
	r.delay = min(2*r.delay, max(maxRetryDelay, e.cfg.PollInterval))
	r.until = e.now().Add(r.delay)
}

// reconcile fails the files waiting in exports that are no longer configured,
// or no longer have an Archive block.
func (e *Engine) reconcile(now time.Time) error {
	prefixes := make([]string, len(e.exports))
	for i, ex := range e.exports {
		prefixes[i] = ex.FederationPrefix
	}
	return e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		var stranded []stageFile
		if err := tx.Where("export NOT IN ? AND state IN ?", prefixes,
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted}).Find(&stranded).Error; err != nil {
			return err
		}
		for i := range stranded {
			touched[stranded[i].RequestID] = true
			if err := failFile(tx, &stranded[i], "the origin no longer has archival storage at this path", now); err != nil {
				return err
			}
		}
		return tx.Where("export NOT IN ?", prefixes).Delete(&recallRow{}).Error
	})
}

// admit lets waiting files in, in submission order per user, as far as
// quotas allow.  A file that does not fit holds back its user's later
// files, so that a large file is not starved by its own user's small ones
// submitted after it.  Other users' files are not held back, so when the
// export-wide MaxPinnedBytes is what stops it, their smaller files may still
// go ahead of it.
func (e *Engine) admit(now time.Time) error {
	return e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		for _, ex := range e.exports {
			if err := e.admitExport(tx, ex, now, touched); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) admitExport(tx *gorm.DB, ex *Export, now time.Time, touched map[string]bool) error {
	var pending []stageFile
	err := tx.Model(&stageFile{}).
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
		Where("archive_stage_files.export = ? AND archive_stage_files.state = ? AND archive_stage_files.admitted = ?",
			ex.FederationPrefix, archive.StateSubmitted, false).
		Order("archive_stage_requests.created_at, archive_stage_files.request_id, archive_stage_files.ordinal").
		Find(&pending).Error
	if err != nil || len(pending) == 0 {
		return err
	}
	owners, err := requestOwners(tx, pending)
	if err != nil {
		return err
	}
	charges, err := loadCharges(tx, ex.FederationPrefix, now)
	if err != nil {
		return err
	}
	usage := map[string]pinCharge{}
	for user := range charges {
		usage[user] = charges.of(user)
	}
	// The export's total counts each object once, however many users
	// are charged for it, since it is recalled and kept online once.
	total := charges.total()
	held := map[string]bool{}
	for i := range pending {
		p := &pending[i]
		owner := owners[p.RequestID]
		add := pinCharge{Bytes: uint64(p.Size), Objects: 1}
		if !fits(ex.Settings, add, add) {
			// The quota has been lowered since it was submitted.
			touched[p.RequestID] = true
			if err := failFile(tx, p, "the object is larger than the export's pin quota", now); err != nil {
				return err
			}
			export := ex.FederationPrefix
			e.onCommit(func() { metrics.OriginArchiveRejections.WithLabelValues(export, metrics.ArchiveRejectQuota).Inc() })
			continue
		}
		if held[owner] {
			continue
		}
		addTotal := add
		if charges.anyHas(p.Path) {
			addTotal = pinCharge{}
		}
		if charges.has(owner, p.Path) {
			add = pinCharge{}
		}
		u := usage[owner].plus(add)
		t := total.plus(addTotal)
		if !fits(ex.Settings, u, t) {
			held[owner] = true
			continue
		}
		usage[owner], total = u, t
		charges.add(owner, p.Path, p.Size)

		if err := tx.Model(&stageFile{}).
			Where("request_id = ? AND path = ?", p.RequestID, p.Path).
			Update("admitted", true).Error; err != nil {
			return err
		}
		var rc recallRow
		err := tx.Where("export = ? AND path = ?", p.Export, p.Path).Take(&rc).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			rc = recallRow{ID: uuid.NewString(), Export: p.Export, Path: p.Path, State: recallQueued, QueuedAt: now}
			if !p.NeedsRecall {
				rc.State = recallUnchecked
			}
			if err := tx.Create(&rc).Error; err != nil {
				return err
			}
		case err != nil:
			return err
		case rc.State == recallSubmitted:
			// The object's recall is already under way, for another
			// request; this file joins it.
			touched[p.RequestID] = true
			if err := startFile(tx, p, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// requestOwners maps the requests of the given files to the users who made
// them.
func requestOwners(tx *gorm.DB, files []stageFile) (map[string]string, error) {
	ids := map[string]bool{}
	for _, f := range files {
		ids[f.RequestID] = true
	}
	owners := make(map[string]string, len(ids))
	for _, chunk := range chunks(keys(ids)) {
		var reqs []stageRequest
		if err := tx.Select("id", "user_id").Where("id IN ?", chunk).Find(&reqs).Error; err != nil {
			return nil, err
		}
		for _, r := range reqs {
			owners[r.ID] = r.UserID
		}
	}
	return owners, nil
}

// checkOnline looks again at objects that were online when they were asked for,
// now that their files are admitted.  It completes the files whose objects are
// online for long enough and queues recalls of the others.
func (e *Engine) checkOnline(ctx context.Context, ex *Export) error {
	var rows []recallRow
	if err := e.db.Where("export = ? AND state = ?", ex.FederationPrefix, recallUnchecked).
		Order("queued_at, path").Limit(e.cfg.MaxBatch).Find(&rows).Error; err != nil || len(rows) == 0 {
		return err
	}
	infos := make([]ObjectInfo, len(rows))
	statErrs := make([]error, len(rows))
	var eg errgroup.Group
	eg.SetLimit(statConcurrency)
	for i, rc := range rows {
		eg.Go(func() error {
			callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpStat, 1)
			infos[i], statErrs[i] = statToStage(callCtx, ex.Backend, relPath(ex, rc.Path))
			statErrs[i] = end(statErrs[i])
			return nil
		})
	}
	_ = eg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}

	now := e.now()
	unavailable := 0
	err := e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		for i := range rows {
			rc, info := &rows[i], infos[i]
			if current, err := isCurrent(tx, rc); err != nil || !current {
				if err != nil {
					return err
				}
				continue
			}
			var err error
			reason, msg := cannotStage(info, statErrs[i])
			switch {
			case msg != "":
				err = e.failObject(tx, rc, reason, msg, now, touched)
			case statErrs[i] != nil || info.Locality.Condition == archive.ConditionUnavailable:
				unavailable++
				if now.Sub(rc.QueuedAt) > e.cfg.GiveUpAfter {
					err = e.failObject(tx, rc, metrics.ArchiveFailureUnavailable, msgGaveUp, now, touched)
				}
			case info.Locality.Online:
				err = e.objectOnline(tx, ex, rc, info.OnlineUntil, now, touched)
			default:
				err = requeue(tx, rc, rc.Attempts, now)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && unavailable == len(rows) {
		err = errors.Join(append([]error{ErrUnavailable}, statErrs...)...)
	}
	return err
}

const msgGaveUp = "the archive has been unavailable for too long"

// isCurrent reports whether a recall read earlier is still there and in the
// same state.  If not, then while the lock was not held its files were
// cancelled, and perhaps another recall of the object begun, to which nothing
// learnt about this one applies.
func isCurrent(tx *gorm.DB, rc *recallRow) (bool, error) {
	var n int64
	err := tx.Model(&recallRow{}).Where("id = ? AND state = ?", rc.ID, rc.State).Count(&n).Error
	return n > 0, err
}

// requeue puts a recall in line for the next batch.
func requeue(tx *gorm.DB, rc *recallRow, attempts int, now time.Time) error {
	return tx.Model(&recallRow{}).Where("id = ?", rc.ID).
		Updates(map[string]any{"state": recallQueued, "queued_at": now, "attempts": attempts}).Error
}

// submitBatch hands the export's queued recalls to its backend, once the
// oldest has waited out the batch window or the batch is full.
func (e *Engine) submitBatch(ctx context.Context, ex *Export) error {
	now := e.now()
	var specs []RecallSpec
	var recalls []recallRow // one for each of specs
	err := e.update(now, func(tx *gorm.DB, _ map[string]bool) error {
		// A recall still marked as being submitted is one that the origin
		// was submitting when it stopped.
		var queued []recallRow
		if err := tx.Where("export = ? AND state IN ?", ex.FederationPrefix, []recallState{recallQueued, recallSubmitting}).
			Order("queued_at, path").Limit(e.cfg.MaxBatch).Find(&queued).Error; err != nil {
			return err
		}
		if len(queued) == 0 {
			return nil
		}
		if len(queued) < e.cfg.MaxBatch && queued[0].QueuedAt.After(now.Add(-e.cfg.BatchWindow)) {
			return nil
		}
		for _, rc := range queued {
			waiting, err := waitingFiles(tx, ex.FederationPrefix, rc.Path)
			if err != nil {
				return err
			}
			if len(waiting) == 0 {
				// Every request that wanted it has gone.
				if err := tx.Where("id = ?", rc.ID).Delete(&recallRow{}).Error; err != nil {
					return err
				}
				continue
			}
			// The first to ask says how; the longest need says for how long.
			// That includes pins already in place, since a recall may cut
			// short the online copy they rely on.
			spec := RecallSpec{Path: relPath(ex, rc.Path), Hints: waiting[0].hintMap()}
			for _, f := range waiting {
				spec.PinLifetimeSeconds = max(spec.PinLifetimeSeconds, f.PinLifetimeSeconds)
				spec.AdmittedSize = max(spec.AdmittedSize, f.Size)
			}
			pins, err := pinsOn(tx, ex.FederationPrefix, rc.Path, now)
			if err != nil {
				return err
			}
			for _, f := range pins {
				spec.PinLifetimeSeconds = max(spec.PinLifetimeSeconds, int64(math.Ceil(f.PinExpiresAt.Sub(now).Seconds())))
			}
			rc.State = recallSubmitting
			if err := tx.Model(&recallRow{}).Where("id = ?", rc.ID).Update("state", rc.State).Error; err != nil {
				return err
			}
			specs = append(specs, spec)
			recalls = append(recalls, rc)
		}
		return nil
	})
	if err != nil || len(specs) == 0 {
		return err
	}

	callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpSubmit, len(specs))
	ref, declinedList, submitErr := ex.Backend.SubmitRecalls(callCtx, specs)
	submitErr = end(submitErr)

	declined := map[string]RecallStatus{}
	for _, r := range declinedList {
		declined[r.Path] = r
	}
	var abandoned []recallRow
	now = e.now()
	err = e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		for i := range recalls {
			rc := &recalls[i]
			current, err := isCurrent(tx, rc)
			if err != nil {
				return err
			}
			st, wasDeclined := declined[specs[i].Path]
			notNow := submitErr != nil || (wasDeclined && st.Progress != RecallFailed)
			switch {
			case notNow && !current:
			case notNow && now.Sub(rc.QueuedAt) > e.cfg.GiveUpAfter:
				err = e.failObject(tx, rc, metrics.ArchiveFailureUnavailable, msgGaveUp, now, touched)
			case notNow:
				// Keeps its place in the queue for the next try, which
				// costs no attempt: the archive never took this one on.
				err = tx.Model(&recallRow{}).Where("id = ?", rc.ID).Update("state", recallQueued).Error
			case !current && !wasDeclined:
				// Cancelled while the batch was being submitted.
				rc.BatchRef = ref
				abandoned = append(abandoned, *rc)
			case !current:
			case wasDeclined:
				err = e.failObject(tx, rc, metrics.ArchiveFailureRefused, st.Error, now, touched)
			default:
				err = recallAccepted(tx, rc, ref, now, touched)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		e.notifyBackends(ctx, orphans{recalls: abandoned})
	}
	return errors.Join(submitErr, err)
}

// recallAccepted records that the backend has taken on a recall.
func recallAccepted(tx *gorm.DB, rc *recallRow, ref string, now time.Time, touched map[string]bool) error {
	if err := tx.Model(&recallRow{}).Where("id = ?", rc.ID).Updates(map[string]any{
		"state":        recallSubmitted,
		"batch_ref":    ref,
		"attempts":     rc.Attempts + 1,
		"submitted_at": now,
	}).Error; err != nil {
		return err
	}
	waiting, err := waitingFiles(tx, rc.Export, rc.Path)
	if err != nil {
		return err
	}
	for i := range waiting {
		if waiting[i].State != archive.StateSubmitted {
			continue
		}
		touched[waiting[i].RequestID] = true
		if err := startFile(tx, &waiting[i], now); err != nil {
			return err
		}
	}
	return nil
}

// poll checks the export's recalls in flight and applies what it learns.
func (e *Engine) poll(ctx context.Context, ex *Export) error {
	var inFlight []recallRow
	if err := e.db.Where("export = ? AND state = ?", ex.FederationPrefix, recallSubmitted).
		Order("batch_ref, path").Find(&inFlight).Error; err != nil {
		return err
	}
	byRef := map[string][]recallRow{}
	for _, rc := range inFlight {
		byRef[rc.BatchRef] = append(byRef[rc.BatchRef], rc)
	}

	var errs []error
	for ref, recalls := range byRef {
		paths := make([]string, len(recalls))
		byPath := make(map[string]*recallRow, len(recalls))
		for i := range recalls {
			paths[i] = relPath(ex, recalls[i].Path)
			byPath[paths[i]] = &recalls[i]
		}
		callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpStatus, len(paths))
		statuses, err := ex.Backend.RecallStatus(callCtx, ref, paths)
		err = end(err)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		now := e.now()
		if err := e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
			for _, st := range statuses {
				rc := byPath[st.Path]
				if rc == nil {
					continue
				}
				if current, err := isCurrent(tx, rc); err != nil || !current {
					if err != nil {
						return err
					}
					continue
				}
				if err := e.applyStatus(tx, ex, rc, st, now, touched); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// applyStatus acts on what the backend says of a recall in flight.
func (e *Engine) applyStatus(tx *gorm.DB, ex *Export, rc *recallRow, st RecallStatus, now time.Time, touched map[string]bool) error {
	switch st.Progress {
	case RecallOnline:
		return e.objectOnline(tx, ex, rc, st.OnlineUntil, now, touched)
	case RecallFailed:
		return e.failObject(tx, rc, metrics.ArchiveFailureFailed, st.Error, now, touched)
	case RecallUnknown:
		if rc.SubmittedAt != nil && now.Sub(*rc.SubmittedAt) > e.cfg.GiveUpAfter {
			return e.failObject(tx, rc, metrics.ArchiveFailureUnavailable, msgGaveUp, now, touched)
		}
	case RecallStopped:
		if rc.Attempts < e.cfg.MaxAttempts {
			return requeue(tx, rc, rc.Attempts, now)
		}
		msg := fmt.Sprintf("the archive stopped recalling the object %d times without bringing it online", rc.Attempts)
		if st.Error != "" {
			msg += ": " + st.Error
		}
		return e.failObject(tx, rc, metrics.ArchiveFailureStopped, msg, now, touched)
	}
	return nil
}

// waitingFiles returns the files waiting for an object to come online, in the
// order they were asked for.
func waitingFiles(tx *gorm.DB, export, p string) ([]stageFile, error) {
	var files []stageFile
	err := tx.Where("export = ? AND path = ? AND admitted = ? AND released_at IS NULL AND state IN ?",
		export, p, true, []archive.FileState{archive.StateSubmitted, archive.StateStarted}).
		Order("(SELECT r.created_at FROM archive_stage_requests r WHERE r.id = request_id), request_id").
		Find(&files).Error
	return files, err
}

// pinsOn returns the files whose pins hold an object online.
func pinsOn(tx *gorm.DB, export, p string, now time.Time) ([]stageFile, error) {
	var files []stageFile
	err := tx.Where("export = ? AND path = ? AND state = ? AND released_at IS NULL AND pin_expires_at > ?",
		export, p, archive.StateCompleted, now).Find(&files).Error
	return files, err
}

// failObject ends an object's recall by failing every file waiting for it.
// reason classifies the failure for metrics.
func (e *Engine) failObject(tx *gorm.DB, rc *recallRow, reason, msg string, now time.Time, touched map[string]bool) error {
	export := rc.Export
	e.onCommit(func() { metrics.OriginArchiveRecallFailures.WithLabelValues(export, reason).Inc() })
	waiting, err := waitingFiles(tx, rc.Export, rc.Path)
	if err != nil {
		return err
	}
	for i := range waiting {
		touched[waiting[i].RequestID] = true
		if err := failFile(tx, &waiting[i], msg, now); err != nil {
			return err
		}
	}
	return tx.Where("id = ?", rc.ID).Delete(&recallRow{}).Error
}

// objectOnline completes the files waiting for an object that is online until
// the given time, or for good if that is zero, and ends its recall.
//
// The copy may not last as long as some file asked: the file may have joined a
// recall made for a shorter pin, or the origin may have been down while the
// copy aged.  Such a file goes on waiting, and the object is recalled again to
// extend the copy, so that a completed file means the object will stay online
// for its pin.  If the archive will not extend it, the pin is cut short.
func (e *Engine) objectOnline(tx *gorm.DB, ex *Export, rc *recallRow, until, now time.Time, touched map[string]bool) error {
	waiting, err := waitingFiles(tx, rc.Export, rc.Path)
	if err != nil {
		return err
	}
	if rc.SubmittedAt != nil {
		// The archive brought the object online; an object found online
		// without a recall is not counted.
		export, took := rc.Export, now.Sub(*rc.SubmittedAt).Seconds()
		var size int64
		for i := range waiting {
			size = max(size, waiting[i].Size)
		}
		e.onCommit(func() {
			metrics.OriginArchiveRecallsCompleted.WithLabelValues(export).Inc()
			metrics.OriginArchiveRecallSeconds.WithLabelValues(export).Observe(took)
			metrics.OriginArchiveRecalledBytes.WithLabelValues(export).Add(float64(size))
		})
	}
	lastTry := rc.Attempts >= e.cfg.MaxAttempts
	completed, short := 0, 0
	var done []string // the requests of the files completed
	for i := range waiting {
		f := &waiting[i]
		if !lastsFor(until, now, f.pinLifetime()) {
			if !lastTry {
				short++
				continue
			}
			log.Warnf("Archive service: the archive does not keep %s online past %s, so a pin on it ends early", rc.Path, until)
		}
		completed++
		touched[f.RequestID] = true
		if err := completeFile(tx, ex, f, until, now); err != nil {
			return err
		}
		done = append(done, f.RequestID)
	}
	if err := e.observeStageWaits(tx, rc.Export, done, now); err != nil {
		return err
	}
	if short == 0 {
		return tx.Where("id = ?", rc.ID).Delete(&recallRow{}).Error
	}
	attempts := rc.Attempts
	if completed > 0 {
		attempts = 0 // it worked for some, so the rest start afresh
	}
	return requeue(tx, rc, attempts, now)
}

// observeStageWaits records, once the change commits, how long the files of
// requests waited to come online from when the requests were made.
func (e *Engine) observeStageWaits(tx *gorm.DB, export string, requests []string, now time.Time) error {
	if len(requests) == 0 {
		return nil
	}
	createdAt := make(map[string]time.Time, len(requests))
	for _, chunk := range chunks(requests) {
		var made []stageRequest
		if err := tx.Select("id", "created_at").Where("id IN ?", chunk).Find(&made).Error; err != nil {
			return err
		}
		for _, r := range made {
			createdAt[r.ID] = r.CreatedAt
		}
	}
	waits := make([]float64, 0, len(requests))
	for _, id := range requests {
		if t, ok := createdAt[id]; ok {
			waits = append(waits, now.Sub(t).Seconds())
		}
	}
	e.onCommit(func() {
		h := metrics.OriginArchiveStageWaitSeconds.WithLabelValues(export)
		for _, w := range waits {
			h.Observe(w)
		}
	})
	return nil
}

// startFile marks a file's recall as under way.
func startFile(tx *gorm.DB, f *stageFile, now time.Time) error {
	return setFileState(tx, f, archive.StateStarted, "", now, map[string]any{"started_at": now, "needs_recall": true})
}

// failFile marks a file as one that will not come online.
func failFile(tx *gorm.DB, f *stageFile, msg string, now time.Time) error {
	return setFileState(tx, f, archive.StateFailed, msg, now, map[string]any{"finished_at": now})
}

// completeFile marks a file online, with its pin in place, given when the
// online copy expires.
func completeFile(tx *gorm.DB, ex *Export, f *stageFile, until, now time.Time) error {
	recalled := f.State == archive.StateStarted
	pinEnds := now.Add(f.pinLifetime())
	if !until.IsZero() && until.Before(pinEnds) {
		pinEnds = until
	}
	extra := map[string]any{
		"finished_at":    now,
		"pin_expires_at": pinEnds,
		"charged_until":  pinEnds,
		"needs_recall":   recalled,
	}
	if recalled {
		extra["charged_until"] = maxTime(pinEnds, recallCharge(ex, f, now))
	}
	if f.StartedAt == nil {
		extra["started_at"] = now
	}
	return setFileState(tx, f, archive.StateCompleted, "", now, extra)
}

// recallCharge is how long a recall made for a file costs, from now, however
// soon the file is released: not at all, for an archive that can end it early.
func recallCharge(ex *Export, f *stageFile, now time.Time) time.Time {
	if ex == nil {
		return now
	}
	lasts := ex.Backend.Capabilities().RecallLasts
	if lasts == nil {
		return now
	}
	return now.Add(lasts(f.pinLifetime()))
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// setFileState changes a file's state and advances its request's event
// sequence, recording the new sequence number on the file.
func setFileState(tx *gorm.DB, f *stageFile, state archive.FileState, msg string, now time.Time, extra map[string]any) error {
	var startedArg any
	if state == archive.StateStarted || state == archive.StateCompleted {
		startedArg = now
	}
	var seq int64
	if err := tx.Raw("UPDATE archive_stage_requests SET seq = seq + 1, started_at = COALESCE(started_at, ?) WHERE id = ? RETURNING seq",
		startedArg, f.RequestID).Scan(&seq).Error; err != nil {
		return err
	}
	updates := map[string]any{"state": state, "error": msg, "seq": seq}
	for k, v := range extra {
		updates[k] = v
	}
	if err := tx.Model(&stageFile{}).Where("request_id = ? AND path = ?", f.RequestID, f.Path).
		Updates(updates).Error; err != nil {
		return err
	}
	f.State = state
	f.Error = msg
	f.Seq = seq
	return nil
}

// completeRequests marks finished any of the requests whose files are all in
// a final state.
func completeRequests(tx *gorm.DB, ids []string, now time.Time) error {
	for _, id := range ids {
		var open int64
		if err := tx.Model(&stageFile{}).Where("request_id = ? AND state IN ?", id,
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted}).Count(&open).Error; err != nil {
			return err
		}
		if open > 0 {
			continue
		}
		if err := tx.Model(&stageRequest{}).Where("id = ? AND completed_at IS NULL", id).
			Update("completed_at", now).Error; err != nil {
			return err
		}
	}
	return nil
}

// forgetOld deletes requests that their owners have deleted, once they no
// longer pin anything or count against quotas, and requests whose files all
// finished, and whose last pin and charge ended, more than the retention period
// ago.  A file's charge lasts at least as long as its pin (see completeFile and
// endFile), so the end of the last charge is when the request stops mattering.
func (e *Engine) forgetOld(now time.Time) error {
	cutoff := now.Add(-e.cfg.Retention)
	return dbutils.WriteTx(e.db, func(tx *gorm.DB) error {
		return purge(tx, now, tx.Where("deleted_at IS NOT NULL").
			Or("completed_at IS NOT NULL AND completed_at < ? AND NOT EXISTS ("+
				"SELECT 1 FROM archive_stage_files f WHERE f.request_id = archive_stage_requests.id AND f.charged_until > ?)",
				cutoff, cutoff))
	})
}

// purge deletes those of the selected requests that neither pin anything nor
// count against quotas.
func purge(tx *gorm.DB, now time.Time, which *gorm.DB) error {
	var ids []string
	err := tx.Model(&stageRequest{}).Where(which).
		Where("NOT EXISTS (SELECT 1 FROM archive_stage_files f WHERE f.request_id = archive_stage_requests.id "+
			"AND (f.state IN ? OR f.charged_until > ?))",
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted}, now).
		Pluck("id", &ids).Error
	if err != nil {
		return err
	}
	for _, chunk := range chunks(ids) {
		// Files first: they refer to the request.
		if err := tx.Where("request_id IN ?", chunk).Delete(&stageFile{}).Error; err != nil {
			return err
		}
		if err := tx.Where("id IN ?", chunk).Delete(&stageRequest{}).Error; err != nil {
			return err
		}
	}
	return nil
}

// findRequest reads a request that has not been deleted.
func findRequest(tx *gorm.DB, id string) (*stageRequest, error) {
	var r stageRequest
	err := tx.Where("id = ? AND deleted_at IS NULL", id).Take(&r).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrRequestNotFound
	}
	return &r, err
}

// Request is a stage request's identity and capability hashes, for deciding
// who may act on it.
type Request struct {
	ID            string
	UserID        string
	ManageCapHash string
	StatusCapHash string
}

// Lookup returns a request, or ErrRequestNotFound.
func (e *Engine) Lookup(id string) (*Request, error) {
	r, err := findRequest(e.db, id)
	if err != nil {
		return nil, err
	}
	return &Request{ID: r.ID, UserID: r.UserID, ManageCapHash: r.ManageCapHash, StatusCapHash: r.StatusCapHash}, nil
}

// requestPaths returns the federation paths of a request's files.
func (e *Engine) requestPaths(id string) ([]string, error) {
	var paths []string
	err := e.db.Model(&stageFile{}).Where("request_id = ?", id).Pluck("path", &paths).Error
	return paths, err
}

// Status reports a request in Tape REST's shape.
func (e *Engine) Status(id string) (*archive.StageStatus, error) {
	p, err := e.progress(id, -1)
	if err != nil {
		return nil, err
	}
	return &p.Status, nil
}

// Cancel cancels the named files of a request.  Files already in a final
// state are left as they are.
func (e *Engine) Cancel(ctx context.Context, id string, paths []string) error {
	return e.endNamed(ctx, id, paths, false)
}

// Release drops the request's pins on the named files.  A file still waiting
// for its object is cancelled, since nothing would hold it once it arrived.
func (e *Engine) Release(ctx context.Context, id string, paths []string) error {
	return e.endNamed(ctx, id, paths, true)
}

func (e *Engine) endNamed(ctx context.Context, id string, paths []string, release bool) error {
	if len(paths) == 0 {
		return badRequest("no paths given")
	}
	return e.endFiles(ctx, id, release, func(_ *gorm.DB, files []stageFile) ([]*stageFile, error) {
		byPath := make(map[string]*stageFile, len(files))
		for i := range files {
			byPath[files[i].Path] = &files[i]
		}
		// Each file is ended once, however often it is named: endFile
		// relies on the state it read before the first change.
		named := make([]*stageFile, 0, len(paths))
		seen := make(map[string]bool, len(paths))
		for _, p := range paths {
			clean, err := CleanFederationPath(p)
			if err != nil {
				return nil, err
			}
			f := byPath[clean]
			if f == nil {
				return nil, badRequest("path %q is not part of request %s", p, id)
			}
			if !seen[clean] {
				seen[clean] = true
				named = append(named, f)
			}
		}
		return named, nil
	})
}

// Delete cancels a request and forgets it, with its pins and capabilities.
// What it still counts for against quotas is remembered for as long as it
// does.
func (e *Engine) Delete(ctx context.Context, id string) error {
	return e.endFiles(ctx, id, true, func(tx *gorm.DB, files []stageFile) ([]*stageFile, error) {
		all := make([]*stageFile, len(files))
		for i := range files {
			all[i] = &files[i]
		}
		return all, tx.Model(&stageRequest{}).Where("id = ?", id).Update("deleted_at", e.now()).Error
	})
}

// endFiles cancels the files of a request that pick chooses, if they are still
// waiting, and if release is true drops their pins otherwise.
func (e *Engine) endFiles(ctx context.Context, id string, release bool, pick func(*gorm.DB, []stageFile) ([]*stageFile, error)) error {
	now := e.now()
	var unwanted orphans
	err := e.update(now, func(tx *gorm.DB, touched map[string]bool) error {
		touched[id] = true
		if _, err := findRequest(tx, id); err != nil {
			return err
		}
		var files []stageFile
		if err := tx.Where("request_id = ?", id).Find(&files).Error; err != nil {
			return err
		}
		picked, err := pick(tx, files)
		if err != nil {
			return err
		}
		affected := map[objectRef]bool{}
		for _, f := range picked {
			changed, err := e.endFile(tx, f, release, now)
			if err != nil {
				return err
			}
			if changed {
				affected[objectRef{f.Export, f.Path}] = true
			}
		}
		if unwanted, err = dropUnwanted(tx, affected, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	e.notifyBackends(ctx, unwanted)
	return nil
}

// endFile cancels a file that is waiting or, if release is true, drops its pin.
func (e *Engine) endFile(tx *gorm.DB, f *stageFile, release bool, now time.Time) (changed bool, err error) {
	ex, _ := e.exportFor(f.Path)
	if !f.State.Terminal() {
		// Once the backend may be working on the recall, it costs what it
		// costs.
		charge := now
		if f.State == archive.StateStarted {
			charge = recallCharge(ex, f, now)
		} else if f.Admitted {
			var rc recallRow
			err := tx.Where("export = ? AND path = ?", f.Export, f.Path).Take(&rc).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return false, err
			}
			if err == nil && rc.begun() {
				charge = recallCharge(ex, f, now)
			}
		}
		return true, setFileState(tx, f, archive.StateCancelled, "", now, map[string]any{
			"finished_at": now, "released_at": now, "charged_until": charge,
		})
	}
	if !release || f.ReleasedAt != nil {
		return false, nil
	}
	updates := map[string]any{"released_at": now}
	if f.NeedsRecall && ex != nil && ex.Backend.Capabilities().RecallLasts != nil {
		// Its recall goes on costing as much as before.
	} else {
		updates["charged_until"] = now
	}
	return true, tx.Model(&stageFile{}).Where("request_id = ? AND path = ?", f.RequestID, f.Path).Updates(updates).Error
}

// objectRef names an object.
type objectRef struct{ export, path string }

// orphans is what the backend need not trouble with any more: recalls no file
// is waiting for, and objects no pin holds.
type orphans struct {
	recalls  []recallRow
	unpinned []objectRef
}

// dropUnwanted forgets the recalls of objects no file is waiting for any
// more, and returns them with the objects that are no longer pinned at all, so
// the backend can be told.
func dropUnwanted(tx *gorm.DB, affected map[objectRef]bool, now time.Time) (orphans, error) {
	var out orphans
	for obj := range affected {
		waiting, err := waitingFiles(tx, obj.export, obj.path)
		if err != nil {
			return out, err
		}
		if len(waiting) > 0 {
			continue
		}
		var rc recallRow
		err = tx.Where("export = ? AND path = ?", obj.export, obj.path).Take(&rc).Error
		if err == nil {
			if err := tx.Where("id = ?", rc.ID).Delete(&recallRow{}).Error; err != nil {
				return out, err
			}
			if rc.State == recallSubmitted {
				out.recalls = append(out.recalls, rc)
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return out, err
		}
		pins, err := pinsOn(tx, obj.export, obj.path, now)
		if err != nil {
			return out, err
		}
		if len(pins) == 0 {
			out.unpinned = append(out.unpinned, obj)
		}
	}
	return out, nil
}

// notifyBackends tells backends about recalls nobody wants and objects nobody
// pins, where they can use the news.  Failures cost only the backend's time
// or space, so they are logged rather than returned.
func (e *Engine) notifyBackends(ctx context.Context, unwanted orphans) {
	for _, ex := range e.exports {
		caps := ex.Backend.Capabilities()
		if caps.Cancel {
			byRef := map[string][]string{}
			for _, rc := range unwanted.recalls {
				if rc.Export == ex.FederationPrefix {
					byRef[rc.BatchRef] = append(byRef[rc.BatchRef], relPath(ex, rc.Path))
				}
			}
			for ref, paths := range byRef {
				callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpCancel, len(paths))
				if err := end(ex.Backend.CancelRecalls(callCtx, ref, paths)); err != nil {
					log.Warnf("Archive service: cancelling %d recalls in %s: %v", len(paths), ex.FederationPrefix, err)
				}
			}
		}
		if caps.ReleaseFreesSpace {
			var paths []string
			for _, o := range unwanted.unpinned {
				if o.export == ex.FederationPrefix {
					paths = append(paths, relPath(ex, o.path))
				}
			}
			if len(paths) == 0 {
				continue
			}
			callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpRelease, len(paths))
			if err := end(ex.Backend.Release(callCtx, paths)); err != nil {
				log.Warnf("Archive service: releasing %d objects in %s: %v", len(paths), ex.FederationPrefix, err)
			}
		}
	}
}

// ArchiveInfo reports the locality of each path, in Tape REST's vocabulary.
// Each entry has the path as the client gave it.
func (e *Engine) ArchiveInfo(ctx context.Context, paths []string) []archive.ArchiveInfoEntry {
	cleaned := make([]string, len(paths))
	answers := map[string]*archive.ArchiveInfoEntry{}
	var wg sync.WaitGroup
	for i, p := range paths {
		clean, err := CleanFederationPath(p)
		if err != nil {
			cleaned[i] = p
			answers[p] = &archive.ArchiveInfoEntry{Error: err.(*RequestError).Detail}
			continue
		}
		cleaned[i] = clean
		if answers[clean] != nil {
			continue
		}
		entry := &archive.ArchiveInfoEntry{}
		answers[clean] = entry
		ex, rel := e.exportFor(clean)
		if ex == nil {
			entry.Error = "the path is not in an export with archival storage"
			continue
		}
		select {
		case e.infoSlots <- struct{}{}:
		case <-ctx.Done():
			entry.Error = "the client has gone"
			continue
		}
		wg.Go(func() {
			defer func() { <-e.infoSlots }()
			entry.Locality, entry.Error = e.lookupLocality(ctx, ex, rel)
		})
	}
	wg.Wait()
	out := make([]archive.ArchiveInfoEntry, len(paths))
	for i, p := range paths {
		out[i] = *answers[cleaned[i]]
		out[i].Path = p
	}
	return out
}

func (e *Engine) lookupLocality(ctx context.Context, ex *Export, rel string) (locality, problem string) {
	callCtx, end := e.backendCall(ctx, ex, metrics.ArchiveOpStat, 1)
	info, err := ex.Backend.Stat(callCtx, rel)
	err = end(err)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", "no such object"
	case errors.Is(err, ErrUnavailable):
		log.Warnf("Archive service: looking up %s in %s: %v", rel, ex.FederationPrefix, err)
		return "", "the archive is unavailable"
	case err != nil:
		return "", err.Error()
	case info.IsDir:
		return "", "the path is a directory"
	case !info.Locality.Known():
		return "", "the archive does not report this object's locality"
	}
	return info.Locality.TapeREST(), ""
}

func relPath(ex *Export, fed string) string {
	rel := strings.TrimPrefix(fed, strings.TrimSuffix(ex.FederationPrefix, "/"))
	if rel == "" {
		return "/"
	}
	return rel
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func chunks(ids []string) [][]string {
	var out [][]string
	for len(ids) > sqlChunk {
		out = append(out, ids[:sqlChunk])
		ids = ids[sqlChunk:]
	}
	if len(ids) > 0 {
		out = append(out, ids)
	}
	return out
}
