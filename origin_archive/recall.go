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
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// Reader is a client allowed to have an object recalled by reading it.
type Reader struct {
	issuer, subject string
	fedPath         string
	settings        Settings
}

// RecallsOnRead reports whether a read of a federation path may ask for a
// recall: whether it is in an archive-enabled export that has not turned this
// off.
func (s *Service) RecallsOnRead(fedPath string) bool {
	ex, _ := s.engine.exportFor(fedPath)
	return ex != nil && !ex.Settings.DisableRecallOnRead
}

// AuthorizeReader decides whether a read of fedPath, which RecallsOnRead has
// accepted, may recall it.  That takes a token with storage.stage; permission
// to read is never enough.
func (s *Service) AuthorizeReader(tokens []string, fedPath string) (*Reader, error) {
	ex, _ := s.engine.exportFor(fedPath)
	for _, token := range tokens {
		if ex == nil || !s.opts.Authorizer.Allowed(token, token_scopes.Wlcg_Storage_Stage, fedPath) {
			continue
		}
		if issuer, subject, ok := s.opts.Authorizer.Identity(token); ok {
			return &Reader{issuer: issuer, subject: subject, fedPath: fedPath, settings: ex.Settings}, nil
		}
	}
	return nil, &RequestError{
		Status: http.StatusForbidden,
		Type:   archive.ProblemRecallForbidden,
		Title:  "Recall not authorized",
		Detail: "Asking for a recall with " + archive.RecallHeader + " needs a token with the storage.stage scope for the object, as well as permission to read it.",
	}
}

// ReadRecall is one read of an object by a Reader: one that may have it
// recalled, and that releases it once read.
type ReadRecall struct {
	// Capability is the request's manage capability, for the one read that
	// created the request; reads that join it do not get it.
	Capability string

	svc    *Service
	reader *Reader
	key    readKey
	// id is the stage request, once Recall has found or made one, and
	// userID the reader's user, who owns it.
	id, userID string
	wait       time.Duration
	// state is the object's last known state in the request.
	state archive.FileState
}

// Status describes the recall, for archive.RecallStatusHeader.  It returns
// false if the read has no stage request to describe.
func (r *ReadRecall) Status() (archive.RecallStatus, bool) {
	return archive.RecallStatus{State: r.state, RequestURL: r.svc.requestURL(r.id)}, r.id != ""
}

// BeginRead starts a read by a Reader, whether or not its object proves to
// need a recall.  Call Done when the read ends.
//
// The reader's reads of an object are counted from before any of them looks
// for a stage request until after the last ends, so that one ending cannot
// release a pin that another has just found.  A read that begins while the
// release set off by the last ones is under way waits for it to finish, so
// that the release cannot undo what this read finds.
func (s *Service) BeginRead(reader *Reader) *ReadRecall {
	key := readKey{issuer: reader.issuer, subject: reader.subject, path: reader.fedPath}
	s.readers.enter(key)
	return &ReadRecall{svc: s, reader: reader, key: key, state: archive.StateSubmitted}
}

// startedRecall is what reads that start a recall together share.
type startedRecall struct {
	userID string
	sub    *Submitted
	// claimed is set by the first read to take the capability.
	claimed atomic.Bool
}

// recallStartTimeout bounds the archive lookups that starting a recall makes.
const recallStartTimeout = time.Minute

// minStartWait is the least a read waits for its recall to start, even one
// that asked not to wait: without a request, it has nothing to follow.
const minStartWait = 30 * time.Second

// startLimits bound how long starting a recall may take.
type startLimits struct {
	timeout time.Duration
	minWait time.Duration
}

// Recall has the object recalled.  The result is an ordinary stage request
// owned by the reader, which the reader's other reads of the object share
// while it is under way.  The time this takes counts against the read's wait.
//
// Starting the recall can take a while.  If the read is to wait at all,
// Recall calls keepAlive regularly meanwhile, so that the read can show it is
// still alive before it has anything to report.
func (r *ReadRecall) Recall(ctx context.Context, opts archive.RecallOptions, keepAlive func()) error {
	s := r.svc
	begun := time.Now()
	settings := r.reader.settings
	r.wait = min(opts.Wait, settings.MaxRecallWait)
	lifetime := settings.pinLifetime(opts.Lifetime)
	// Reads that arrive together, such as a client's parallel ranges, must
	// find each other's request.
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d", r.key.issuer, r.key.subject, r.key.path, lifetime)
	started := s.readers.starting.DoChan(key, func() (any, error) {
		// It uses the database, so Stop waits for it.
		end, ok := s.track()
		if !ok {
			return nil, errShuttingDown
		}
		defer end()
		// One read's disconnecting must not fail the others', but an
		// archive that does not answer must not hold them all for ever,
		// nor hold up the origin's shutdown.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.readers.limits.timeout)
		defer cancel()
		defer context.AfterFunc(s.life, cancel)()
		userID, err := s.lookupUser(r.key.issuer, r.key.subject, true)
		if err != nil {
			return nil, err
		}
		sub, err := s.engine.recallForRead(ctx, userID, r.key.path, lifetime)
		if err != nil {
			return nil, err
		}
		return &startedRecall{userID: userID, sub: sub}, nil
	})
	slow := time.NewTimer(max(r.wait, s.readers.limits.minWait))
	defer slow.Stop()
	var alive <-chan time.Time
	if r.wait > 0 {
		t := time.NewTicker(s.opts.KeepAlive)
		defer t.Stop()
		alive = t.C
	}
	var res singleflight.Result
	for waiting := true; waiting; {
		select {
		case res = <-started:
			waiting = false
		case <-alive:
			keepAlive()
		case <-ctx.Done():
			return ctx.Err() // the start carries on for any other read
		case <-s.done:
			return errShuttingDown
		case <-slow.C:
			// The start goes on, and may yet make a request, which a
			// later read joins.
			return &RequestError{Status: http.StatusServiceUnavailable, Title: "Archive is slow to answer",
				Detail: "The archive is slow to answer the lookups that start staging the object; staging may still start, and reading again later joins it."}
		}
	}
	if res.Err != nil {
		return res.Err
	}
	st := res.Val.(*startedRecall)
	r.id, r.userID = st.sub.ID, st.userID
	if st.claimed.CompareAndSwap(false, true) {
		r.Capability = st.sub.ManageCapability
	}
	r.wait -= time.Since(begun)
	return nil
}

// errShuttingDown refuses a read that would start a recall while the origin
// shuts down.  It made no stage request.
var errShuttingDown = &RequestError{Status: http.StatusServiceUnavailable, Title: "Origin is shutting down",
	Detail: "The origin is shutting down; try again later."}

// recallForRead returns a stage request for one object, either a new one or
// one that an earlier read by the same user made and that is still under way.
// Without this, a client that retries its read would leave a request behind each
// time, until it had as many files waiting as it may have.
func (e *Engine) recallForRead(ctx context.Context, userID, fedPath string, lifetime time.Duration) (*Submitted, error) {
	var r stageRequest
	err := e.db.
		Joins("JOIN archive_stage_files f ON f.request_id = archive_stage_requests.id").
		Where("archive_stage_requests.user_id = ? AND archive_stage_requests.on_read = ? AND archive_stage_requests.deleted_at IS NULL", userID, true).
		Where("f.path = ? AND f.state IN ? AND f.pin_lifetime_seconds >= ?", fedPath,
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted}, int64(math.Ceil(lifetime.Seconds()))).
		Order("archive_stage_requests.created_at").
		Take(&r).Error
	if err == nil {
		return &Submitted{ID: r.ID}, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	return e.submit(ctx, userID, []SubmitFile{{Path: fedPath, PinLifetime: lifetime}}, true)
}

// Await waits for the object to come online, for as long as the read asked and
// its export allows.  It calls report, if the read is to wait at all, at once
// and then regularly, and at each change of state.
//
// It returns nil once the object is online, the context's error if that ends
// first, and otherwise a *RequestError to answer the read with.
func (r *ReadRecall) Await(ctx context.Context, report func(archive.RecallStatus)) error {
	changed, stop, err := r.svc.engine.Watch(r.id, r.userID)
	if err == nil {
		defer stop()
	} else {
		// Enough are waiting already; this read is told how things
		// stand, and may follow the request.
		r.wait = 0
	}
	deadline := time.NewTimer(max(r.wait, 0))
	defer deadline.Stop()
	keepAlive := time.NewTicker(r.svc.opts.KeepAlive)
	defer keepAlive.Stop()

	for {
		st, err := r.svc.engine.Status(r.id)
		if errors.Is(err, ErrRequestNotFound) {
			r.state = archive.StateCancelled
			return nearlineError("The request to stage the object was deleted.")
		}
		if err != nil {
			return err
		}
		f := st.Files[0]
		r.state = f.State
		switch f.State {
		case archive.StateCompleted:
			return nil
		case archive.StateCancelled:
			return nearlineError("The request to stage the object was cancelled.")
		case archive.StateFailed:
			return r.svc.engine.recallFailure(ctx, r.key.path, f.Error)
		}
		if r.wait <= 0 {
			return nearlineError("The object is being staged; read it again once that completes.")
		}
		status, _ := r.Status()
		report(status)
		select {
		case <-changed:
		case <-keepAlive.C:
		case <-ctx.Done():
			return ctx.Err()
		case <-r.svc.done:
			return nearlineError("The origin is shutting down; staging continues when it restarts.")
		case <-deadline.C:
			return nearlineError("The object was not staged in the time allowed for waiting; staging continues.")
		}
	}
}

// nearlineError refuses a read of an object that is still nearline.
func nearlineError(detail string) error {
	return &RequestError{Status: http.StatusConflict, Type: archive.ProblemNearline, Title: "Object is nearline", Detail: detail}
}

// recallFailure is the error for a read whose recall failed with msg.
func (e *Engine) recallFailure(ctx context.Context, fedPath, msg string) error {
	if ex, rel := e.exportFor(fedPath); ex != nil {
		callCtx, end := e.limit(ctx, 1)
		info, err := ex.Backend.Stat(callCtx, rel)
		if end(err) == nil && info.Locality.Condition == archive.ConditionLost {
			return &RequestError{Status: http.StatusGone, Type: archive.ProblemObjectLost,
				Title: "Object is lost", Detail: "No recoverable copy of the object exists."}
		}
	}
	return &RequestError{Status: http.StatusBadGateway, Type: archive.ProblemRecallFailed,
		Title: "The object could not be staged", Detail: msg}
}

// Done ends the read.  finished says that it read the whole object.  Once the
// reader's last read of the object ends, the reader's requests to recall it
// for reading are released if every read was finished.  Otherwise the pins
// keep their lifetime, since a client that has read only part is likely to be
// back for the rest.
func (r *ReadRecall) Done(finished bool) {
	if !r.svc.readers.leave(r.key, finished) {
		return
	}
	// After the response, which this would otherwise hold up: on HTTP/2,
	// the client sees the end of the body only when the handler returns.
	r.svc.background(func() {
		defer r.svc.readers.released(r.key)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := r.svc.releaseReadRecalls(ctx, r.key); err != nil {
			log.Warnf("Archive service: releasing %s after reading it: %v", r.key.path, err)
		}
	})
}

// releaseReadRecalls releases a reader's requests to recall an object for
// reading.
func (s *Service) releaseReadRecalls(ctx context.Context, key readKey) error {
	userID, err := s.lookupUser(key.issuer, key.subject, false)
	if err != nil || userID == "" {
		return err
	}
	var ids []string
	err = s.db.Model(&stageRequest{}).
		Joins("JOIN archive_stage_files f ON f.request_id = archive_stage_requests.id").
		Where("archive_stage_requests.user_id = ? AND archive_stage_requests.on_read = ? AND archive_stage_requests.deleted_at IS NULL", userID, true).
		Where("f.path = ? AND f.state IN ?", key.path,
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted, archive.StateCompleted}).
		Distinct().Pluck("archive_stage_requests.id", &ids).Error
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.engine.Release(ctx, id, []string{key.path}); err != nil && !errors.Is(err, ErrRequestNotFound) {
			return err
		}
	}
	return nil
}

// readKey is a reader's reads of one object.
type readKey struct {
	issuer, subject, path string
}

// readers counts the reads under way of each object by each reader.  It does
// not survive a restart, and need not: the pins it would have released early
// expire instead.
type readers struct {
	starting singleflight.Group
	limits   startLimits

	mu     sync.Mutex
	active map[readKey]*readState
}

type readState struct {
	count int
	// partial is set if any of the reads did not read the whole object.
	partial bool
	// releasing is set while the release that the last read's end set off
	// runs, and closed when it is done.
	releasing chan struct{}
}

// enter begins a read, first waiting for any release of the object's pins
// that is under way: it decided that no read needed them, and must not take
// them from this one.
func (rs *readers) enter(key readKey) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.active == nil {
		rs.active = map[readKey]*readState{}
	}
	st := rs.active[key]
	for st != nil && st.releasing != nil {
		done := st.releasing
		rs.mu.Unlock()
		<-done
		rs.mu.Lock()
		st = rs.active[key]
	}
	if st == nil {
		st = &readState{}
		rs.active[key] = st
	}
	st.count++
}

// leave ends a read, and reports whether it was the last and every read was
// of the whole object.  If so, the caller must release the pins and then call
// released; reads that begin meanwhile wait.
func (rs *readers) leave(key readKey, finished bool) (release bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	st := rs.active[key]
	st.partial = st.partial || !finished
	if st.count--; st.count > 0 {
		return false
	}
	if st.partial {
		delete(rs.active, key)
		return false
	}
	st.releasing = make(chan struct{})
	return true
}

// released ends the release that leave asked for.
func (rs *readers) released(key readKey) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	close(rs.active[key].releasing)
	delete(rs.active, key)
}
