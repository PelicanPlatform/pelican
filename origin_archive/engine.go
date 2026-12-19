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
	DefaultPinLifetime          time.Duration
	MaxPinLifetime              time.Duration
	MaxFilesPerRequest          int
	MaxPinnedBytesPerIdentity   uint64
	MaxPinnedObjectsPerIdentity int64
	MaxPinnedBytes              uint64
	Hints                       map[string]string
}

// SettingsFromConfig fills in the defaults for an export's Archive block.
func SettingsFromConfig(cfg *server_utils.OriginExportArchive) Settings {
	s := Settings{
		DefaultPinLifetime:          cfg.DefaultPinLifetime,
		MaxPinLifetime:              cfg.MaxPinLifetime,
		MaxFilesPerRequest:          cfg.MaxFilesPerRequest,
		MaxPinnedBytesPerIdentity:   uint64(cfg.MaxPinnedBytesPerIdentity),
		MaxPinnedObjectsPerIdentity: cfg.MaxPinnedObjectsPerIdentity,
		MaxPinnedBytes:              uint64(cfg.MaxPinnedBytes),
		Hints:                       cfg.Hints,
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

// Config tunes the engine.  Zero values take the defaults below.
type Config struct {
	// BatchWindow is how long a recall waits for others to join its batch,
	// since a backend can order recalls only within one.
	BatchWindow time.Duration
	// MaxBatch closes a batch early once it holds this many objects.
	MaxBatch int
	// PollInterval is how often recalls in flight are checked.
	PollInterval time.Duration
	// Retention is how long a finished request is kept once no pin of it
	// holds.
	Retention time.Duration
	// MaxAttempts bounds how often a recall that stopped without bringing
	// its object online is submitted.
	MaxAttempts int
	// Now replaces the clock, for tests.
	Now func() time.Time
}

const (
	defaultBatchWindow  = 30 * time.Second
	defaultMaxBatch     = 10000
	defaultPollInterval = time.Minute
	defaultRetention    = 7 * 24 * time.Hour
	defaultMaxAttempts  = 3
	// statConcurrency bounds the backend lookups one request makes at once.
	statConcurrency = 32
	// sqlChunk bounds the parameters of one IN clause.
	sqlChunk = 500
)

// RequestError is a failure the client caused, or one it should be told
// about with a specific status.
type RequestError struct {
	Status int
	Title  string
	Detail string
}

func (e *RequestError) Error() string {
	if e.Detail == "" {
		return e.Title
	}
	return e.Title + ": " + e.Detail
}

func badRequest(format string, args ...any) error {
	return &RequestError{Status: http.StatusBadRequest, Title: "Bad request", Detail: fmt.Sprintf(format, args...)}
}

// ErrRequestNotFound reports an unknown stage request ID.
var ErrRequestNotFound = &RequestError{Status: http.StatusNotFound, Title: "No such stage request"}

// Engine runs stage requests.  Its state is in the database; the engine
// itself holds only a lock that serializes changes to it.
type Engine struct {
	db      *gorm.DB
	exports []*Export // longest federation prefix first
	cfg     Config

	// mu serializes database changes.  Backend calls are made without it,
	// so a slow archive never holds up submissions or cancellations.
	mu   sync.Mutex
	wake chan struct{}

	// lastPoll is when each export's recalls were last checked; only the
	// Run goroutine touches it.
	lastPoll map[string]time.Time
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
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sorted := append([]*Export(nil), exports...)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i].FederationPrefix) > len(sorted[j].FederationPrefix)
	})
	return &Engine{
		db:       db,
		exports:  sorted,
		cfg:      cfg,
		wake:     make(chan struct{}, 1),
		lastPoll: map[string]time.Time{},
	}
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

// CleanFederationPath checks that a client-supplied path is absolute and
// already in canonical form, so that nothing about it is reinterpreted later.
func CleanFederationPath(p string) (string, error) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", badRequest("path %q is not absolute", p)
	}
	if path.Clean(p) != p {
		return "", badRequest("path %q is not in canonical form", p)
	}
	return p, nil
}

// Submit creates a stage request for userID.  The caller has already checked
// that userID may stage every path.
func (e *Engine) Submit(ctx context.Context, userID string, files []SubmitFile) (*Submitted, error) {
	if len(files) == 0 {
		return nil, badRequest("a stage request needs at least one file")
	}
	seen := make(map[string]bool, len(files))
	perExport := map[*Export]int{}
	for _, f := range files {
		if _, err := CleanFederationPath(f.Path); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, badRequest("path %q appears more than once", f.Path)
		}
		seen[f.Path] = true
		if ex, _ := e.exportFor(f.Path); ex != nil {
			perExport[ex]++
		}
	}
	for ex, n := range perExport {
		if n > ex.Settings.MaxFilesPerRequest {
			return nil, badRequest("%d files in %s exceed the limit of %d per request",
				n, ex.FederationPrefix, ex.Settings.MaxFilesPerRequest)
		}
	}

	now := e.now()
	rows := make([]stageFile, len(files))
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

		lifetime := f.PinLifetime
		if lifetime < 0 {
			return nil, badRequest("the pin lifetime of %q is negative", f.Path)
		}
		if lifetime == 0 {
			lifetime = ex.Settings.DefaultPinLifetime
		}
		if lifetime > ex.Settings.MaxPinLifetime {
			lifetime = ex.Settings.MaxPinLifetime
		}
		row.PinLifetimeSeconds = int64(math.Ceil(lifetime.Seconds()))

		eg.Go(func() error {
			info, err := ex.Backend.Stat(egCtx, rel)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				e.failRow(row, "no such object", now)
			case err != nil:
				return err
			case info.IsDir:
				e.failRow(row, "the path is a directory", now)
			case info.Locality.Condition == archive.ConditionLost:
				e.failRow(row, "no recoverable copy of the object exists", now)
			case info.Locality.Condition == archive.ConditionUnavailable:
				e.failRow(row, "the object is temporarily unavailable", now)
			case info.Size == 0 || info.Locality.Condition == archive.ConditionEmpty:
				e.failRow(row, "the object is empty", now)
			default:
				row.Size = info.Size
				// An object only online, or online with an online copy
				// that will not expire under the pin, needs nothing from
				// the backend.
				lifetimeIsDeadline := ex.Backend.Capabilities().LifetimeIsDeadline
				row.NeedsRecall = !info.Locality.Online || (info.Locality.Nearline && lifetimeIsDeadline)
			}
			return nil
		})
	}
	if err := eg.Wait(); err != nil {
		return nil, &RequestError{Status: http.StatusServiceUnavailable, Title: "Archival storage is unavailable", Detail: err.Error()}
	}
	if err := e.checkCouldFit(rows); err != nil {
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
	}
	for i := range rows {
		rows[i].RequestID = req.ID
	}

	e.mu.Lock()
	err = e.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&req).Error; err != nil {
			return err
		}
		if err := tx.CreateInBatches(rows, sqlChunk).Error; err != nil {
			return err
		}
		return completeRequests(tx, []string{req.ID}, now)
	})
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	e.kick()
	return &Submitted{ID: req.ID, ManageCapability: manage}, nil
}

func (e *Engine) failRow(row *stageFile, msg string, now time.Time) {
	row.State = archive.StateFailed
	row.Error = msg
	row.FinishedAt = &now
}

// mergeHints overlays a request's hints on its export's and validates them.
func mergeHints(ex *Export, requested map[string]string) (map[string]string, error) {
	hints := map[string]string{}
	for k, v := range ex.Settings.Hints {
		hints[k] = v
	}
	for k, v := range requested {
		if strings.HasPrefix(k, reservedHintPrefix) && !knownPelicanHints[k] {
			return nil, badRequest("hint %q is in the reserved %q namespace but is not defined", k, reservedHintPrefix)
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
		case s.MaxPinnedBytesPerIdentity > 0 && c.Bytes > s.MaxPinnedBytesPerIdentity:
			limit = fmt.Sprintf("MaxPinnedBytesPerIdentity (%d bytes; the request needs %d)", s.MaxPinnedBytesPerIdentity, c.Bytes)
		case s.MaxPinnedObjectsPerIdentity > 0 && c.Objects > s.MaxPinnedObjectsPerIdentity:
			limit = fmt.Sprintf("MaxPinnedObjectsPerIdentity (%d objects; the request needs %d)", s.MaxPinnedObjectsPerIdentity, c.Objects)
		case s.MaxPinnedBytes > 0 && c.Bytes > s.MaxPinnedBytes:
			limit = fmt.Sprintf("MaxPinnedBytes (%d bytes; the request needs %d)", s.MaxPinnedBytes, c.Bytes)
		}
		if limit != "" {
			return &RequestError{
				Status: http.StatusInsufficientStorage,
				Title:  "The request can never fit the export's pin quota",
				Detail: fmt.Sprintf("%s: %s", ex.FederationPrefix, limit),
			}
		}
	}
	return nil
}

// fits reports whether adding a file keeps its submitter and the export
// within quota.
func fits(s Settings, user, total pinCharge, size int64) bool {
	if s.MaxPinnedBytesPerIdentity > 0 && user.Bytes+uint64(size) > s.MaxPinnedBytesPerIdentity {
		return false
	}
	if s.MaxPinnedObjectsPerIdentity > 0 && user.Objects+1 > s.MaxPinnedObjectsPerIdentity {
		return false
	}
	if s.MaxPinnedBytes > 0 && total.Bytes+uint64(size) > s.MaxPinnedBytes {
		return false
	}
	return true
}

// step does one round of work: admits what quotas allow, submits batches
// whose window has closed, checks recalls in flight, and forgets old
// requests.
func (e *Engine) step(ctx context.Context) error {
	var errs []error
	e.mu.Lock()
	err := e.admit(e.now())
	e.mu.Unlock()
	if err != nil {
		errs = append(errs, fmt.Errorf("admitting files: %w", err))
	}
	for _, ex := range e.exports {
		if err := e.submitBatch(ctx, ex); err != nil {
			errs = append(errs, fmt.Errorf("submitting recalls for %s: %w", ex.FederationPrefix, err))
		}
		now := e.now()
		if last, ok := e.lastPoll[ex.FederationPrefix]; !ok || now.Sub(last) >= e.cfg.PollInterval {
			e.lastPoll[ex.FederationPrefix] = now
			if err := e.poll(ctx, ex); err != nil {
				errs = append(errs, fmt.Errorf("checking recalls for %s: %w", ex.FederationPrefix, err))
			}
		}
	}
	e.mu.Lock()
	err = e.forgetOld(e.now())
	e.mu.Unlock()
	if err != nil {
		errs = append(errs, fmt.Errorf("removing old requests: %w", err))
	}
	return errors.Join(errs...)
}

// admit lets waiting files in, in submission order per identity, as far as
// quotas allow.  A file that does not fit holds back its identity's later
// files, so that a large file is not starved by small ones submitted after it.
func (e *Engine) admit(now time.Time) error {
	return e.db.Transaction(func(tx *gorm.DB) error {
		touched := map[string]bool{}
		for _, ex := range e.exports {
			var pending []stageFile
			err := tx.Model(&stageFile{}).
				Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
				Where("archive_stage_files.export = ? AND archive_stage_files.state = ? AND archive_stage_files.admitted = ?",
					ex.FederationPrefix, archive.StateSubmitted, false).
				Order("archive_stage_requests.created_at, archive_stage_files.request_id, archive_stage_files.ordinal").
				Find(&pending).Error
			if err != nil {
				return err
			}
			if len(pending) == 0 {
				continue
			}
			owners, err := requestOwners(tx, pending)
			if err != nil {
				return err
			}
			usage, err := usageByUser(tx, ex.FederationPrefix, now)
			if err != nil {
				return err
			}
			var total pinCharge
			for _, u := range usage {
				total.Bytes += u.Bytes
				total.Objects += u.Objects
			}
			held := map[string]bool{}
			for i := range pending {
				p := &pending[i]
				owner := owners[p.RequestID]
				if held[owner] {
					continue
				}
				if !fits(ex.Settings, usage[owner], total, p.Size) {
					held[owner] = true
					continue
				}
				u := usage[owner]
				u.Bytes += uint64(p.Size)
				u.Objects++
				usage[owner] = u
				total.Bytes += uint64(p.Size)
				total.Objects++

				if err := tx.Model(&stageFile{}).
					Where("request_id = ? AND path = ?", p.RequestID, p.Path).
					Update("admitted", true).Error; err != nil {
					return err
				}
				touched[p.RequestID] = true
				if !p.NeedsRecall {
					if err := completeFile(tx, p, now); err != nil {
						return err
					}
					continue
				}
				var rc recallRow
				err := tx.Where("export = ? AND path = ?", p.Export, p.Path).Take(&rc).Error
				switch {
				case errors.Is(err, gorm.ErrRecordNotFound):
					rc = recallRow{Export: p.Export, Path: p.Path, State: recallQueued, QueuedAt: now}
					if err := tx.Create(&rc).Error; err != nil {
						return err
					}
				case err != nil:
					return err
				case rc.State == recallSubmitted:
					// The object's recall is already under way, for
					// another request; this file joins it.
					if err := setFileState(tx, p, archive.StateStarted, "", now,
						map[string]any{"started_at": now}); err != nil {
						return err
					}
				}
			}
		}
		return completeRequests(tx, keys(touched), now)
	})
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

// submitBatch hands the export's queued recalls to its backend, once the
// oldest has waited out the batch window or the batch is full.
func (e *Engine) submitBatch(ctx context.Context, ex *Export) error {
	now := e.now()
	var specs []RecallSpec
	e.mu.Lock()
	err := e.db.Transaction(func(tx *gorm.DB) error {
		var queued []recallRow
		if err := tx.Where("export = ? AND state = ?", ex.FederationPrefix, recallQueued).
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
				if err := tx.Delete(&rc).Error; err != nil {
					return err
				}
				continue
			}
			spec := RecallSpec{Path: relPath(ex, rc.Path), Hints: waiting[0].hintMap()}
			for _, f := range waiting {
				spec.PinLifetimeSeconds = max(spec.PinLifetimeSeconds, f.PinLifetimeSeconds)
			}
			specs = append(specs, spec)
		}
		return nil
	})
	e.mu.Unlock()
	if err != nil || len(specs) == 0 {
		return err
	}

	ref, refused, err := ex.Backend.SubmitRecalls(ctx, specs)
	if err != nil {
		// Left queued, so the next round tries again.
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	return e.db.Transaction(func(tx *gorm.DB) error {
		failed := map[string]string{}
		for _, r := range refused {
			failed[fedPath(ex, r.Path)] = r.Error
		}
		touched := map[string]bool{}
		for _, spec := range specs {
			p := fedPath(ex, spec.Path)
			if msg, ok := failed[p]; ok {
				if err := finishObject(tx, ex.FederationPrefix, p, archive.StateFailed, msg, now, touched); err != nil {
					return err
				}
				continue
			}
			res := tx.Model(&recallRow{}).
				Where("export = ? AND path = ? AND state = ?", ex.FederationPrefix, p, recallQueued).
				Updates(map[string]any{
					"state":        recallSubmitted,
					"batch_ref":    ref,
					"attempts":     gorm.Expr("attempts + 1"),
					"submitted_at": now,
				})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				// Cancelled while the batch was being submitted.
				continue
			}
			waiting, err := waitingFiles(tx, ex.FederationPrefix, p)
			if err != nil {
				return err
			}
			for i := range waiting {
				if waiting[i].State != archive.StateSubmitted {
					continue
				}
				touched[waiting[i].RequestID] = true
				if err := setFileState(tx, &waiting[i], archive.StateStarted, "", now,
					map[string]any{"started_at": now}); err != nil {
					return err
				}
			}
		}
		return completeRequests(tx, keys(touched), now)
	})
}

// poll checks the export's recalls in flight and applies what it learns.
func (e *Engine) poll(ctx context.Context, ex *Export) error {
	var inFlight []recallRow
	e.mu.Lock()
	err := e.db.Where("export = ? AND state = ?", ex.FederationPrefix, recallSubmitted).
		Order("batch_ref, path").Find(&inFlight).Error
	e.mu.Unlock()
	if err != nil || len(inFlight) == 0 {
		return err
	}
	byRef := map[string][]recallRow{}
	for _, rc := range inFlight {
		byRef[rc.BatchRef] = append(byRef[rc.BatchRef], rc)
	}

	var errs []error
	for ref, recalls := range byRef {
		paths := make([]string, len(recalls))
		attempts := map[string]int{}
		for i, rc := range recalls {
			paths[i] = relPath(ex, rc.Path)
			attempts[rc.Path] = rc.Attempts
		}
		statuses, err := ex.Backend.RecallStatus(ctx, ref, paths)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		now := e.now()
		e.mu.Lock()
		err = e.db.Transaction(func(tx *gorm.DB) error {
			touched := map[string]bool{}
			for _, s := range statuses {
				p := fedPath(ex, s.Path)
				var err error
				switch s.Progress {
				case RecallOnline:
					err = finishObject(tx, ex.FederationPrefix, p, archive.StateCompleted, "", now, touched)
				case RecallFailed:
					err = finishObject(tx, ex.FederationPrefix, p, archive.StateFailed, s.Error, now, touched)
				case RecallStopped:
					if attempts[p] >= e.cfg.MaxAttempts {
						msg := fmt.Sprintf("the archive stopped recalling the object %d times without bringing it online", attempts[p])
						if s.Error != "" {
							msg += ": " + s.Error
						}
						err = finishObject(tx, ex.FederationPrefix, p, archive.StateFailed, msg, now, touched)
					} else {
						err = tx.Model(&recallRow{}).
							Where("export = ? AND path = ? AND state = ?", ex.FederationPrefix, p, recallSubmitted).
							Updates(map[string]any{"state": recallQueued, "queued_at": now}).Error
					}
				}
				if err != nil {
					return err
				}
			}
			return completeRequests(tx, keys(touched), now)
		})
		e.mu.Unlock()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// waitingFiles returns the files waiting for an object to come online.
func waitingFiles(tx *gorm.DB, export, p string) ([]stageFile, error) {
	var files []stageFile
	err := tx.Where("export = ? AND path = ? AND admitted = ? AND released_at IS NULL AND state IN ?",
		export, p, true, []archive.FileState{archive.StateSubmitted, archive.StateStarted}).
		Order("request_id").Find(&files).Error
	return files, err
}

// finishObject ends an object's recall: every file waiting for it completes or
// fails, and the recall is forgotten.
func finishObject(tx *gorm.DB, export, p string, state archive.FileState, msg string, now time.Time, touched map[string]bool) error {
	waiting, err := waitingFiles(tx, export, p)
	if err != nil {
		return err
	}
	for i := range waiting {
		touched[waiting[i].RequestID] = true
		if state == archive.StateCompleted {
			err = completeFile(tx, &waiting[i], now)
		} else {
			err = setFileState(tx, &waiting[i], state, msg, now, map[string]any{"finished_at": now})
		}
		if err != nil {
			return err
		}
	}
	return tx.Where("export = ? AND path = ?", export, p).Delete(&recallRow{}).Error
}

// completeFile marks a file online with its pin in place.
func completeFile(tx *gorm.DB, f *stageFile, now time.Time) error {
	extra := map[string]any{
		"finished_at":    now,
		"pin_expires_at": now.Add(time.Duration(f.PinLifetimeSeconds) * time.Second),
	}
	if f.StartedAt == nil {
		extra["started_at"] = now
	}
	return setFileState(tx, f, archive.StateCompleted, "", now, extra)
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

// forgetOld deletes requests that finished more than the retention period ago
// and no longer pin anything.
func (e *Engine) forgetOld(now time.Time) error {
	return e.db.Transaction(func(tx *gorm.DB) error {
		var ids []string
		err := tx.Model(&stageRequest{}).
			Where("completed_at IS NOT NULL AND completed_at < ?", now.Add(-e.cfg.Retention)).
			Where("NOT EXISTS (SELECT 1 FROM archive_stage_files f WHERE f.request_id = archive_stage_requests.id "+
				"AND f.state = ? AND f.released_at IS NULL AND f.pin_expires_at > ?)", archive.StateCompleted, now).
			Pluck("id", &ids).Error
		if err != nil || len(ids) == 0 {
			return err
		}
		for _, chunk := range chunks(ids) {
			if err := tx.Where("request_id IN ?", chunk).Delete(&stageFile{}).Error; err != nil {
				return err
			}
			if err := tx.Where("id IN ?", chunk).Delete(&stageRequest{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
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
	var r stageRequest
	err := e.db.Where("id = ?", id).Take(&r).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrRequestNotFound
	}
	if err != nil {
		return nil, err
	}
	return &Request{ID: r.ID, UserID: r.UserID, ManageCapHash: r.ManageCapHash, StatusCapHash: r.StatusCapHash}, nil
}

// Status reports a request in Tape REST's shape.
func (e *Engine) Status(id string) (*archive.StageStatus, error) {
	var r stageRequest
	err := e.db.Where("id = ?", id).Take(&r).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrRequestNotFound
	}
	if err != nil {
		return nil, err
	}
	var files []stageFile
	if err := e.db.Where("request_id = ?", id).Order("ordinal").Find(&files).Error; err != nil {
		return nil, err
	}
	st := &archive.StageStatus{
		ID:          r.ID,
		CreatedAt:   r.CreatedAt.Unix(),
		StartedAt:   unixPtr(r.StartedAt),
		CompletedAt: unixPtr(r.CompletedAt),
		Files:       make([]archive.StageFileStatus, len(files)),
	}
	for i, f := range files {
		st.Files[i] = archive.StageFileStatus{
			Path:       f.Path,
			State:      f.State,
			Error:      f.Error,
			StartedAt:  unixPtr(f.StartedAt),
			FinishedAt: unixPtr(f.FinishedAt),
		}
	}
	return st, nil
}

// objectRef names an object whose recall may no longer be wanted.
type objectRef struct{ export, path string }

// Cancel cancels the named files of a request.  Files already in a final
// state are left as they are.
func (e *Engine) Cancel(ctx context.Context, id string, paths []string) error {
	return e.endFiles(ctx, id, paths, false)
}

// Release drops the request's pins on the named files.  A file still waiting
// for its object is cancelled, since nothing would hold it once it arrived.
func (e *Engine) Release(ctx context.Context, id string, paths []string) error {
	return e.endFiles(ctx, id, paths, true)
}

func (e *Engine) endFiles(ctx context.Context, id string, paths []string, release bool) error {
	if len(paths) == 0 {
		return badRequest("no paths given")
	}
	now := e.now()
	var orphans []objectRef
	e.mu.Lock()
	err := e.db.Transaction(func(tx *gorm.DB) error {
		var r stageRequest
		if err := tx.Where("id = ?", id).Take(&r).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrRequestNotFound
			}
			return err
		}
		var files []stageFile
		if err := tx.Where("request_id = ?", id).Find(&files).Error; err != nil {
			return err
		}
		byPath := make(map[string]*stageFile, len(files))
		for i := range files {
			byPath[files[i].Path] = &files[i]
		}
		for _, p := range paths {
			if byPath[p] == nil {
				return badRequest("path %q is not part of request %s", p, id)
			}
		}
		affected := map[objectRef]bool{}
		for _, p := range paths {
			f := byPath[p]
			if !f.State.Terminal() {
				if err := setFileState(tx, f, archive.StateCancelled, "", now, map[string]any{
					"finished_at": now, "released_at": now,
				}); err != nil {
					return err
				}
				affected[objectRef{f.Export, f.Path}] = true
			} else if release && f.ReleasedAt == nil {
				if err := tx.Model(&stageFile{}).Where("request_id = ? AND path = ?", id, p).
					Update("released_at", now).Error; err != nil {
					return err
				}
				affected[objectRef{f.Export, f.Path}] = true
			}
		}
		var err error
		orphans, err = dropUnwanted(tx, affected, now)
		if err != nil {
			return err
		}
		return completeRequests(tx, []string{id}, now)
	})
	e.mu.Unlock()
	if err != nil {
		return err
	}
	e.notifyBackends(ctx, orphans)
	return nil
}

// Delete cancels a request and forgets it, with its pins and capabilities.
func (e *Engine) Delete(ctx context.Context, id string) error {
	now := e.now()
	var orphans []objectRef
	e.mu.Lock()
	err := e.db.Transaction(func(tx *gorm.DB) error {
		var files []stageFile
		if err := tx.Where("request_id = ?", id).Find(&files).Error; err != nil {
			return err
		}
		// Files first: they refer to the request.
		if err := tx.Where("request_id = ?", id).Delete(&stageFile{}).Error; err != nil {
			return err
		}
		res := tx.Where("id = ?", id).Delete(&stageRequest{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrRequestNotFound
		}
		affected := map[objectRef]bool{}
		for _, f := range files {
			if f.Export != "" {
				affected[objectRef{f.Export, f.Path}] = true
			}
		}
		var err error
		orphans, err = dropUnwanted(tx, affected, now)
		return err
	})
	e.mu.Unlock()
	if err != nil {
		return err
	}
	e.notifyBackends(ctx, orphans)
	return nil
}

// dropUnwanted forgets the recalls of objects no file is waiting for any
// more, and returns the objects that are no longer pinned at all, so the
// backend can be told.
func dropUnwanted(tx *gorm.DB, affected map[objectRef]bool, now time.Time) ([]objectRef, error) {
	var orphans []objectRef
	for obj := range affected {
		waiting, err := waitingFiles(tx, obj.export, obj.path)
		if err != nil {
			return nil, err
		}
		if len(waiting) > 0 {
			continue
		}
		var rc recallRow
		err = tx.Where("export = ? AND path = ?", obj.export, obj.path).Take(&rc).Error
		if err == nil {
			if err := tx.Delete(&rc).Error; err != nil {
				return nil, err
			}
			if rc.State == recallSubmitted {
				orphans = append(orphans, objectRef{obj.export, obj.path + "\x00" + rc.BatchRef})
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
		var pinned int64
		if err := chargedFiles(tx, now).Where("archive_stage_files.export = ? AND archive_stage_files.path = ?", obj.export, obj.path).
			Count(&pinned).Error; err != nil {
			return nil, err
		}
		if pinned == 0 {
			orphans = append(orphans, objectRef{obj.export, obj.path})
		}
	}
	return orphans, nil
}

// notifyBackends tells backends about recalls nobody wants and objects nobody
// pins, where they can use the news.  Failures cost only the backend's time
// or space, so they are logged rather than returned.
func (e *Engine) notifyBackends(ctx context.Context, orphans []objectRef) {
	for _, ex := range e.exports {
		caps := ex.Backend.Capabilities()
		cancels := map[string][]string{}
		var releases []string
		for _, o := range orphans {
			if o.export != ex.FederationPrefix {
				continue
			}
			if p, ref, isRecall := strings.Cut(o.path, "\x00"); isRecall {
				cancels[ref] = append(cancels[ref], relPath(ex, p))
			} else {
				releases = append(releases, relPath(ex, o.path))
			}
		}
		if caps.Cancel {
			for ref, paths := range cancels {
				if err := ex.Backend.CancelRecalls(ctx, ref, paths); err != nil {
					log.Warnf("Archive service: cancelling %d recalls in %s: %v", len(paths), ex.FederationPrefix, err)
				}
			}
		}
		if caps.ReleaseFreesSpace && len(releases) > 0 {
			if err := ex.Backend.Release(ctx, releases); err != nil {
				log.Warnf("Archive service: releasing %d objects in %s: %v", len(releases), ex.FederationPrefix, err)
			}
		}
	}
}

// ArchiveInfo reports the locality of each path, in Tape REST's vocabulary.
func (e *Engine) ArchiveInfo(ctx context.Context, paths []string) []archive.ArchiveInfoEntry {
	out := make([]archive.ArchiveInfoEntry, len(paths))
	var eg errgroup.Group
	eg.SetLimit(statConcurrency)
	for i, p := range paths {
		out[i].Path = p
		if _, err := CleanFederationPath(p); err != nil {
			out[i].Error = err.(*RequestError).Detail
			continue
		}
		ex, rel := e.exportFor(p)
		if ex == nil {
			out[i].Error = "the path is not in an export with archival storage"
			continue
		}
		eg.Go(func() error {
			info, err := ex.Backend.Stat(ctx, rel)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				out[i].Error = "no such object"
			case err != nil:
				out[i].Error = "the archive could not be asked: " + err.Error()
			case info.IsDir:
				out[i].Error = "the path is a directory"
			case !info.Locality.Known():
				out[i].Error = "the archive does not report this object's locality"
			default:
				out[i].Locality = info.Locality.TapeREST()
			}
			return nil
		})
	}
	_ = eg.Wait()
	return out
}

func relPath(ex *Export, fed string) string {
	rel := strings.TrimPrefix(fed, strings.TrimSuffix(ex.FederationPrefix, "/"))
	if rel == "" {
		return "/"
	}
	return rel
}

func fedPath(ex *Export, rel string) string {
	return path.Join(ex.FederationPrefix, rel)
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
