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
	"fmt"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	dbutils "github.com/pelicanplatform/pelican/database/utils"
	"github.com/pelicanplatform/pelican/metrics"
)

// update changes the database in one transaction, with the engine's lock held.
// fn names in touched the requests whose files it changes.  update marks
// finished any of them with nothing left to do and, once the change is
// committed, tells whoever is watching them.
//
// Every change to a file's state goes through here, so that none can be made
// without its watchers hearing of it.
func (e *Engine) update(now time.Time, fn func(tx *gorm.DB, touched map[string]bool) error) error {
	touched := map[string]bool{}
	e.mu.Lock()
	e.afterCommit = nil
	err := dbutils.WriteTx(e.db, func(tx *gorm.DB) error {
		if err := fn(tx, touched); err != nil {
			return err
		}
		return completeRequests(tx, keys(touched), now)
	})
	committed := e.afterCommit
	e.afterCommit = nil
	e.mu.Unlock()
	if err == nil {
		for _, f := range committed {
			f()
		}
		e.watchers.notify(touched)
	}
	return err
}

// onCommit has update do f once the change it is making is committed, and
// not at all if it is not.  It is called only from within update.
func (e *Engine) onCommit(f func()) {
	e.afterCommit = append(e.afterCommit, f)
}

// Bounds on the event streams open at once, each of which
// holds a connection, possibly for hours.  A user may have many requests, and
// many may follow each with its capability, so bounding each request is not
// enough.
const (
	// maxWatchersPerRequest bounds those on one request, each of which is
	// woken by every change to it.
	maxWatchersPerRequest = 64
	// maxWatchersPerUser bounds those on the requests of one user, however
	// they were authorized.
	maxWatchersPerUser = 1000
	// maxWatchers bounds those on the whole origin.
	maxWatchers = 10000
)

// watchLimits are the bounds a watchers enforces.
type watchLimits struct {
	perRequest, perUser, total int
}

var defaultWatchLimits = watchLimits{perRequest: maxWatchersPerRequest, perUser: maxWatchersPerUser, total: maxWatchers}

// watchers holds the channels to signal when a request changes.  A signal
// says only that something changed; the watcher reads what.
type watchers struct {
	limits watchLimits

	mu    sync.Mutex
	byReq map[string]*requestWatchers
	// byUser counts the watchers of each user's requests, and total those
	// of all.
	byUser map[string]int
	total  int
	// changes counts the changes to watched requests.
	changes uint64
	// reads lets the watchers a change wakes together share one read of
	// the request.
	reads singleflight.Group
}

// requestWatchers are the watchers of one request.
type requestWatchers struct {
	chans map[chan struct{}]struct{}
	// change numbers the request's last change, among all that changes
	// counts.  Reads of the request are shared only by callers that ask
	// after the same change, so that none is given one begun before the
	// change it was woken for.
	change uint64
}

func (w *watchers) notify(touched map[string]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id := range touched {
		rw := w.byReq[id]
		if rw == nil {
			continue
		}
		w.changes++
		rw.change = w.changes
		for ch := range rw.chans {
			select {
			case ch <- struct{}{}:
			default: // already has a signal it has not acted on
			}
		}
	}
}

// progressKey names a read of a request's progress that callers may share.
// It returns false if the request is not watched, and there is nothing to
// share.
func (w *watchers) progressKey(id string, since int64) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rw := w.byReq[id]
	if rw == nil {
		return "", false
	}
	return fmt.Sprintf("%s\x00%d\x00%d", id, since, rw.change), true
}

// Watch returns a channel that is signalled after each change to a request,
// and a function that ends the watch.  Changes close together may share a
// signal.  To miss nothing, start the watch and then read the request.  The
// watch counts against owner's share of watchers, unless owner is "": a
// watcher who is not the request's owner, such as one following with a
// capability, counts only against the request's and the origin's.
//
// If the request, its owner or the origin already has as many watchers as it
// may, Watch returns a *RequestError, of 429 or for the origin 503, and
// nothing to end.  kind says what is watching, for metrics: an event stream
// or a waiting read.
func (e *Engine) Watch(id, owner, kind string) (changed <-chan struct{}, stop func(), err error) {
	w := &e.watchers
	ch := make(chan struct{}, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.byReq == nil {
		w.byReq = map[string]*requestWatchers{}
		w.byUser = map[string]int{}
	}
	rw := w.byReq[id]
	reject := func() { metrics.OriginArchiveRejections.WithLabelValues(metrics.ArchiveRejectWatchers).Inc() }
	switch {
	case w.total >= w.limits.total:
		reject()
		return nil, nil, &RequestError{Status: http.StatusServiceUnavailable, Title: "Too many watchers",
			Detail: "The origin has as many event streams open as it may; poll the request's status instead."}
	case owner != "" && w.byUser[owner] >= w.limits.perUser:
		reject()
		return nil, nil, &RequestError{Status: http.StatusTooManyRequests, Title: "Too many watchers",
			Detail: "The requests of this request's owner have as many event streams open as they may; poll the request's status instead."}
	case rw != nil && len(rw.chans) >= w.limits.perRequest:
		reject()
		return nil, nil, &RequestError{Status: http.StatusTooManyRequests, Title: "Too many watchers",
			Detail: "This request has as many event streams as it may; poll its status instead."}
	}
	w.total++
	if owner != "" {
		w.byUser[owner]++
	}
	if rw == nil {
		// A number of its own, which no read begun earlier can have.
		w.changes++
		rw = &requestWatchers{chans: map[chan struct{}]struct{}{}, change: w.changes}
		w.byReq[id] = rw
	}
	rw.chans[ch] = struct{}{}
	gauge := metrics.OriginArchiveWatchers.WithLabelValues(kind)
	gauge.Inc()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			gauge.Dec()
			w.mu.Lock()
			defer w.mu.Unlock()
			delete(rw.chans, ch)
			if len(rw.chans) == 0 {
				delete(w.byReq, id)
			}
			w.total--
			if owner == "" {
				return
			}
			if w.byUser[owner]--; w.byUser[owner] == 0 {
				delete(w.byUser, owner)
			}
		})
	}, nil
}

// requestProgress is a request's state, or what has changed in it.
type requestProgress struct {
	// Seq is the request's sequence number, which advances with each change
	// to one of its files.
	Seq int64
	// Status describes the request.  Its Files may be only those changed
	// since some sequence number.
	Status archive.StageStatus
	// FileSeqs holds, for each of Status.Files, the sequence number of its
	// last change.
	FileSeqs []int64
}

// progress reads a request with the files changed after the sequence number
// since, in the order they changed; or, if since is negative, with every file,
// in the order they were submitted.
//
// Watchers asking the same at the same time, such as those one change wakes,
// share one read, which began after the last change to the request.  Each
// gets its own requestProgress, but its slices are shared and must not be
// changed.
func (e *Engine) progress(id string, since int64) (*requestProgress, error) {
	key, ok := e.watchers.progressKey(id, since)
	if !ok {
		return e.readProgress(id, since)
	}
	v, err, _ := e.watchers.reads.Do(key, func() (any, error) {
		return e.readProgress(id, since)
	})
	if err != nil {
		return nil, err
	}
	p := *v.(*requestProgress)
	return &p, nil
}

func (e *Engine) readProgress(id string, since int64) (*requestProgress, error) {
	var r *stageRequest
	var files []stageFile
	// One read-only transaction, so the request and its files agree.
	err := dbutils.ReadTx(e.db, func(tx *gorm.DB) error {
		var err error
		if r, err = findRequest(tx, id); err != nil {
			return err
		}
		q := tx.Where("request_id = ?", id)
		if since >= 0 {
			q = q.Where("seq > ?", since).Order("seq")
		} else {
			q = q.Order("ordinal")
		}
		return q.Find(&files).Error
	})
	if err != nil {
		return nil, err
	}
	p := &requestProgress{
		Seq: r.Seq,
		Status: archive.StageStatus{
			ID:          r.ID,
			CreatedAt:   r.CreatedAt.Unix(),
			StartedAt:   unixPtr(r.StartedAt),
			CompletedAt: unixPtr(r.CompletedAt),
			Files:       make([]archive.StageFileStatus, len(files)),
		},
		FileSeqs: make([]int64, len(files)),
	}
	for i, f := range files {
		p.FileSeqs[i] = f.Seq
		p.Status.Files[i] = archive.StageFileStatus{
			Path:       f.Path,
			State:      f.State,
			Error:      f.Error,
			StartedAt:  unixPtr(f.StartedAt),
			FinishedAt: unixPtr(f.FinishedAt),
		}
	}
	return p, nil
}
