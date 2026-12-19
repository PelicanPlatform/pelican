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
	"database/sql"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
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
	err := e.db.Transaction(func(tx *gorm.DB) error {
		if err := fn(tx, touched); err != nil {
			return err
		}
		return completeRequests(tx, keys(touched), now)
	})
	e.mu.Unlock()
	if err == nil {
		e.watchers.notify(touched)
	}
	return err
}

// maxWatchersPerRequest bounds the event streams and waiting reads on one
// request.  Each is woken by every change to the request, and a client that
// holds a request's capability could otherwise open them without limit.
const maxWatchersPerRequest = 64

// watchers holds the channels to signal when a request changes.  A signal
// says only that something changed; the watcher reads what.
type watchers struct {
	mu    sync.Mutex
	byReq map[string]map[chan struct{}]struct{}
	// reads lets the watchers a change wakes together share one read of
	// the request.
	reads singleflight.Group
}

func (w *watchers) notify(touched map[string]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id := range touched {
		for ch := range w.byReq[id] {
			select {
			case ch <- struct{}{}:
			default: // already has a signal it has not acted on
			}
		}
	}
}

// Watch returns a channel that is signalled after each change to a request,
// and a function that ends the watch.  Changes close together may share a
// signal.  To miss nothing, start the watch and then read the request.
//
// It returns ok false, and nothing to end, if the request already has as many
// watchers as it may.
func (e *Engine) Watch(id string) (changed <-chan struct{}, stop func(), ok bool) {
	w := &e.watchers
	ch := make(chan struct{}, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.byReq == nil {
		w.byReq = map[string]map[chan struct{}]struct{}{}
	}
	if len(w.byReq[id]) >= maxWatchersPerRequest {
		return nil, nil, false
	}
	if w.byReq[id] == nil {
		w.byReq[id] = map[chan struct{}]struct{}{}
	}
	w.byReq[id][ch] = struct{}{}
	return ch, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.byReq[id], ch)
		if len(w.byReq[id]) == 0 {
			delete(w.byReq, id)
		}
	}, true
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
// Callers asking the same at the same time, such as the watchers one change
// wakes, share one read.  Each gets its own requestProgress, but its slices
// are shared and must not be changed.
func (e *Engine) progress(id string, since int64) (*requestProgress, error) {
	v, err, _ := e.watchers.reads.Do(id+"\x00"+strconv.FormatInt(since, 10), func() (any, error) {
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
	err := e.db.Transaction(func(tx *gorm.DB) error {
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
	}, &sql.TxOptions{ReadOnly: true})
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
