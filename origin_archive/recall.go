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

// ReadRecall is one read's hold on the stage request that recalls its object.
type ReadRecall struct {
	// Capability is the request's manage capability, if this read created
	// the request rather than joining one.
	Capability string

	svc  *Service
	id   string
	path string
	wait time.Duration
	// state is the object's last known state in the request.
	state archive.FileState
}

// Status describes the recall, for archive.RecallStatusHeader.
func (r *ReadRecall) Status() archive.RecallStatus {
	return archive.RecallStatus{State: r.state, RequestURL: r.svc.requestURL(r.id)}
}

// StartRecall has an object recalled for a read of it.  The result is an
// ordinary stage request owned by the reader, which the reader's other reads
// of the object share while it is under way.  Call Done when the read ends.
func (s *Service) StartRecall(ctx context.Context, reader *Reader, opts archive.RecallOptions) (*ReadRecall, error) {
	userID, err := s.lookupUser(reader.issuer, reader.subject, true)
	if err != nil {
		return nil, err
	}
	lifetime := reader.settings.pinLifetime(opts.Lifetime)
	// Reads that arrive together, such as a client's parallel ranges, must
	// find each other's request.
	key := fmt.Sprintf("%s\x00%s\x00%d", userID, reader.fedPath, lifetime)
	v, err, _ := s.readers.starting.Do(key, func() (any, error) {
		// One read's disconnecting must not fail the others'.
		return s.engine.recallForRead(context.WithoutCancel(ctx), userID, reader.fedPath, lifetime)
	})
	if err != nil {
		return nil, err
	}
	sub := v.(*Submitted)
	s.readers.add(sub.ID)
	return &ReadRecall{
		Capability: sub.ManageCapability,
		svc:        s,
		id:         sub.ID,
		path:       reader.fedPath,
		wait:       min(opts.Wait, reader.settings.MaxRecallWait),
		state:      archive.StateSubmitted,
	}, nil
}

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
	changed, stop := r.svc.engine.Watch(r.id)
	defer stop()
	deadline := time.NewTimer(r.wait)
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
			return r.svc.engine.recallFailure(ctx, r.path, f.Error)
		}
		if r.wait <= 0 {
			return nearlineError("The object is being staged; read it again once that completes.")
		}
		report(r.Status())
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

// Done ends the read.  finished says that it read the whole object, in which
// case the object need not be kept online, unless another read of this request
// is still under way.  Otherwise the pin keeps its lifetime, since a client
// that has read only part is likely to be back for the rest.
func (r *ReadRecall) Done(finished bool) {
	if last := r.svc.readers.remove(r.id); !last || !finished {
		return
	}
	// The client may already have gone, and this must happen all the same.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := r.svc.engine.Release(ctx, r.id, []string{r.path}); err != nil && !errors.Is(err, ErrRequestNotFound) {
		log.Warnf("Archive service: releasing %s after reading it: %v", r.path, err)
	}
}

// readers counts the reads under way on each request made by reading.  It does
// not survive a restart, and need not: the pins it would have released early
// expire instead.
type readers struct {
	starting singleflight.Group

	mu     sync.Mutex
	active map[string]int
}

func (rs *readers) add(id string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.active == nil {
		rs.active = map[string]int{}
	}
	rs.active[id]++
}

// remove reports whether that was the last read of the request.
func (rs *readers) remove(id string) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.active[id]--
	if rs.active[id] > 0 {
		return false
	}
	delete(rs.active, id)
	return true
}
