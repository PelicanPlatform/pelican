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

package storage_plugin

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
)

const (
	// tapeMaxFilesPerRequest bounds a stage request and an archive info
	// query.  The origin batches far fewer.
	tapeMaxFilesPerRequest = 100000
	// tapeMaxBody bounds a request body: room for the files above with
	// long paths and hints.
	tapeMaxBody = 64 << 20
	// tapeDefaultPinLifetime is the pin lifetime of a file whose request
	// gives none.  The origin always gives one.
	tapeDefaultPinLifetime = 24 * time.Hour
	// tapeRetention is how long a finished request that holds no pins is
	// kept for the origin to read, after which it is forgotten.
	tapeRetention = time.Hour
	// tapeKeepAlive is how often an idle event stream sends a comment, so
	// that it is not taken for a dead connection.
	tapeKeepAlive = 15 * time.Second
	// tapeWriteTimeout bounds one write to an event stream.
	tapeWriteTimeout = time.Minute
)

// tapeServer is the Tape REST API of an archive plugin: stage requests, their
// event streams, and archive info, over an Archiver.  It keeps every request
// in memory.  Paths are names in the plugin's namespace.
//
// The rules follow the origin's own Tape REST facade (package origin_archive):
// an object already online completes at once and is pinned; a directory, an
// empty object or a missing one fails; requests for the same object share
// one recall; cancel and release end only the named files of one request,
// release also dropping their pins; and events resume after Last-Event-ID.
type tapeServer struct {
	ctx       context.Context
	fs        webdav.FileSystem
	archiver  Archiver
	mux       *http.ServeMux
	now       func() time.Time
	keepAlive time.Duration

	mu       sync.Mutex
	requests map[string]*tapeRequest
	// recalls are the objects the Archiver is recalling, by name.
	recalls map[string]*tapeRecall
	// pins are the files holding each object online, by name.
	pins map[string]map[*tapeFile]struct{}
	// admitting counts, by name, the files whose objects are being looked
	// at by admit.  They count as pinned, so that an object found online
	// is not evicted before its pin is in place.
	admitting map[string]int
}

type tapeRequest struct {
	id        string
	createdAt time.Time
	startedAt *time.Time
	doneAt    *time.Time
	files     []*tapeFile
	byPath    map[string]*tapeFile
	// seq counts the request's changes; it is the ID of the last event.
	seq int64
	// changed is closed, and replaced, at each change.
	changed chan struct{}
}

type tapeFile struct {
	req      *tapeRequest
	path     string
	lifetime time.Duration
	hints    map[string]string

	state      archive.FileState
	err        string
	startedAt  *time.Time
	finishedAt *time.Time
	// seq is the request's seq at the file's last change.
	seq int64
	// pinUntil is when the file's pin ends, once it has completed and
	// until it is released.
	pinUntil time.Time
	pinned   bool
}

// tapeRecall is one object being recalled, for every file waiting on it.
type tapeRecall struct {
	batch   *tapeBatch
	waiting map[*tapeFile]struct{}
}

// tapeBatch is one call of Archiver.Recall.
type tapeBatch struct {
	cancel context.CancelFunc
	// wanted counts the batch's objects that some file still waits for.
	wanted int
}

func newTapeServer(ctx context.Context, fs webdav.FileSystem, a Archiver) *tapeServer {
	s := &tapeServer{
		ctx:       ctx,
		fs:        fs,
		archiver:  a,
		now:       time.Now,
		keepAlive: tapeKeepAlive,
		requests:  map[string]*tapeRequest{},
		recalls:   map[string]*tapeRecall{},
		pins:      map[string]map[*tapeFile]struct{}{},
		admitting: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+archive.TapeRESTDiscoveryPath, s.discovery)
	mux.HandleFunc("POST "+TapeRESTPath+"/stage", s.stage)
	mux.HandleFunc("GET "+TapeRESTPath+"/stage/{id}", s.status)
	mux.HandleFunc("GET "+TapeRESTPath+"/stage/{id}/events", s.events)
	mux.HandleFunc("POST "+TapeRESTPath+"/stage/{id}/cancel", s.cancel)
	mux.HandleFunc("DELETE "+TapeRESTPath+"/stage/{id}", s.delete)
	mux.HandleFunc("POST "+TapeRESTPath+"/release/{id}", s.release)
	mux.HandleFunc("POST "+TapeRESTPath+"/archiveinfo", s.archiveInfo)
	mux.HandleFunc(TapeRESTPath+"/", func(w http.ResponseWriter, r *http.Request) {
		tapeProblem(w, http.StatusNotFound, "Not found", "no such Tape REST operation")
	})
	s.mux = mux
	return s
}

// handles reports whether r is for the Tape REST API rather than the
// plugin's namespace.
func (s *tapeServer) handles(r *http.Request) bool {
	p := r.URL.Path
	return p == archive.TapeRESTDiscoveryPath || p == TapeRESTPath || strings.HasPrefix(p, TapeRESTPath+"/")
}

func (s *tapeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func tapeProblem(w http.ResponseWriter, status int, title, detail string) {
	archive.WriteProblem(w, archive.Problem{Title: title, Status: status, Detail: detail})
}

func (s *tapeServer) discovery(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = "storage-plugin"
	}
	writeJSON(w, http.StatusOK, archive.TapeRESTDiscovery{
		Sitename:    TapeRESTSitename,
		Description: "Pelican storage plugin archive endpoint",
		Endpoints: []archive.TapeRESTDiscoveryEndpoint{{
			URI:     "http://" + host + TapeRESTPath,
			Version: "v1",
			Metadata: map[string]any{"pelican": map[string]any{
				"maxFilesPerRequest": tapeMaxFilesPerRequest,
				"events":             true,
			}},
		}},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		tapeProblem(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// readBody decodes a JSON body into v, answering for it if it cannot.
func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, tapeMaxBody))
	if err := dec.Decode(v); err != nil {
		tapeProblem(w, http.StatusBadRequest, "Bad request", "the body is not valid JSON of the expected shape: "+err.Error())
		return false
	}
	return true
}

// newRequestID returns a random (version 4) UUID.
func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// targetedHints extracts the plugin's entry from a file's targetedMetadata:
// an object whose values become hints.  Strings are taken as they are; other
// values as their JSON text.
func targetedHints(md map[string]json.RawMessage) (map[string]string, error) {
	raw, ok := md[TapeRESTSitename]
	if !ok {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("the entry for %q is not an object", TapeRESTSitename)
	}
	hints := make(map[string]string, len(fields))
	for k, v := range fields {
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			hints[k] = str
			continue
		}
		hints[k] = string(v)
	}
	return hints, nil
}

func (s *tapeServer) stage(w http.ResponseWriter, r *http.Request) {
	var body archive.StageRequest
	if !readBody(w, r, &body) {
		return
	}
	switch {
	case len(body.Files) == 0:
		tapeProblem(w, http.StatusBadRequest, "Bad request", "the request names no files")
		return
	case len(body.Files) > tapeMaxFilesPerRequest:
		tapeProblem(w, http.StatusBadRequest, "Bad request",
			fmt.Sprintf("the request names %d files, more than the %d allowed", len(body.Files), tapeMaxFilesPerRequest))
		return
	}
	now := s.now()
	req := &tapeRequest{
		id:        newRequestID(),
		createdAt: now,
		byPath:    make(map[string]*tapeFile, len(body.Files)),
		changed:   make(chan struct{}),
	}
	for _, f := range body.Files {
		if !strings.HasPrefix(f.Path, "/") {
			tapeProblem(w, http.StatusBadRequest, "Bad request", fmt.Sprintf("path %q is not absolute", f.Path))
			return
		}
		name := cleanName(f.Path)
		if _, dup := req.byPath[name]; dup {
			tapeProblem(w, http.StatusBadRequest, "Bad request", fmt.Sprintf("path %q appears more than once", f.Path))
			return
		}
		lifetime := tapeDefaultPinLifetime
		if f.DiskLifetime != "" {
			d, err := archive.ParseISO8601Duration(f.DiskLifetime)
			if err != nil {
				tapeProblem(w, http.StatusBadRequest, "Bad request", err.Error())
				return
			}
			lifetime = d
		}
		hints, err := targetedHints(f.TargetedMetadata)
		if err != nil {
			tapeProblem(w, http.StatusBadRequest, "Bad request", fmt.Sprintf("targetedMetadata of %q: %v", f.Path, err))
			return
		}
		tf := &tapeFile{req: req, path: name, lifetime: lifetime, hints: hints, state: archive.StateSubmitted}
		req.files = append(req.files, tf)
		req.byPath[name] = tf
	}

	s.mu.Lock()
	s.forgetOldLocked(now)
	s.requests[req.id] = req
	s.mu.Unlock()

	// Finding out what each object needs may take a while for a plugin in
	// front of a remote archive, so it happens after the answer.
	go s.admit(req)

	w.Header().Set("Location", TapeRESTPath+"/stage/"+req.id)
	writeJSON(w, http.StatusCreated, archive.StageResponse{RequestID: req.id})
}

// admit decides what each file of a new request needs: nothing, because it
// cannot be staged or is online already, or a recall, which it shares with
// any other file waiting for the same object.
func (s *tapeServer) admit(req *tapeRequest) {
	s.mu.Lock()
	for _, f := range req.files {
		s.admitting[f.path]++
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		for _, f := range req.files {
			if s.admitting[f.path]--; s.admitting[f.path] == 0 {
				delete(s.admitting, f.path)
			}
		}
		s.mu.Unlock()
	}()

	type verdict struct {
		file  *tapeFile
		fail  string
		ready bool
	}
	verdicts := make([]verdict, 0, len(req.files))
	for _, f := range req.files {
		v := verdict{file: f}
		info, err := s.fs.Stat(s.ctx, f.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			v.fail = "no such object"
		case err != nil:
			v.fail = err.Error()
		case info.IsDir():
			v.fail = "the path is a directory"
		case info.Size() == 0:
			v.fail = "the object is empty, so there is nothing to stage"
		}
		if v.fail == "" {
			loc, err := s.archiver.Locality(s.ctx, f.path)
			switch {
			case errors.Is(err, os.ErrNotExist):
				v.fail = "no such object"
			case err != nil:
				v.fail = err.Error()
			case loc.Condition == archive.ConditionLost:
				v.fail = "the object is lost: no recoverable copy exists"
			case loc.Condition == archive.ConditionUnavailable:
				v.fail = "the object is temporarily unavailable"
			case loc.Readable():
				v.ready = true
			}
		}
		verdicts = append(verdicts, v)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var batch []RecallItem
	b := &tapeBatch{}
	for _, v := range verdicts {
		f := v.file
		if f.state != archive.StateSubmitted {
			// Cancelled or released while we looked.
			continue
		}
		switch {
		case v.fail != "":
			s.finishLocked(f, archive.StateFailed, v.fail, now)
		case v.ready:
			s.startLocked(f, now)
			s.finishLocked(f, archive.StateCompleted, "", now)
		default:
			s.startLocked(f, now)
			if rc := s.recalls[f.path]; rc != nil {
				// A recall in the map always has a file waiting, so
				// its batch already counts it as wanted.
				rc.waiting[f] = struct{}{}
				continue
			}
			s.recalls[f.path] = &tapeRecall{batch: b, waiting: map[*tapeFile]struct{}{f: {}}}
			b.wanted++
			batch = append(batch, RecallItem{Name: f.path, PinLifetime: f.lifetime, Hints: f.hints})
		}
	}
	s.changedLocked(req)
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	b.cancel = cancel
	go s.runBatch(ctx, b, batch)
}

// runBatch hands a batch to the Archiver and records how each object ends.
func (s *tapeServer) runBatch(ctx context.Context, b *tapeBatch, items []RecallItem) {
	defer b.cancel()
	s.archiver.Recall(ctx, items, func(name string, err error) {
		s.recallDone(b, name, err)
	})
	for _, it := range items {
		s.recallDone(b, it.Name, errors.New("the archive stopped recalling the object without saying why"))
	}
}

// recallDone ends the recall of name in batch b, if that is still the
// object's recall, completing or failing every file waiting for it.
func (s *tapeServer) recallDone(b *tapeBatch, name string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rc := s.recalls[name]
	if rc == nil || rc.batch != b {
		return
	}
	delete(s.recalls, name)
	now := s.now()
	touched := map[*tapeRequest]bool{}
	for f := range rc.waiting {
		if err != nil {
			s.finishLocked(f, archive.StateFailed, err.Error(), now)
		} else {
			s.finishLocked(f, archive.StateCompleted, "", now)
		}
		touched[f.req] = true
	}
	for req := range touched {
		s.changedLocked(req)
	}
}

func (s *tapeServer) startLocked(f *tapeFile, now time.Time) {
	f.state = archive.StateStarted
	f.startedAt = &now
	if f.req.startedAt == nil {
		f.req.startedAt = &now
	}
	s.touchLocked(f)
}

// finishLocked moves f to a final state, pinning its object if it
// completed.
func (s *tapeServer) finishLocked(f *tapeFile, state archive.FileState, msg string, now time.Time) {
	f.state = state
	f.err = msg
	f.finishedAt = &now
	if state == archive.StateCompleted {
		f.pinUntil = now.Add(f.lifetime)
		f.pinned = true
		if s.pins[f.path] == nil {
			s.pins[f.path] = map[*tapeFile]struct{}{}
		}
		s.pins[f.path][f] = struct{}{}
	}
	s.touchLocked(f)
}

// touchLocked gives f the request's next sequence number.
func (s *tapeServer) touchLocked(f *tapeFile) {
	f.req.seq++
	f.seq = f.req.seq
}

// changedLocked wakes the watchers of req, and marks it done once every file
// is final.
func (s *tapeServer) changedLocked(req *tapeRequest) {
	if req.doneAt == nil {
		done := true
		for _, f := range req.files {
			if !f.state.Terminal() {
				done = false
				break
			}
		}
		if done {
			now := s.now()
			req.doneAt = &now
		}
	}
	close(req.changed)
	req.changed = make(chan struct{})
}

// unpinLocked drops f's pin, returning the object's name if nothing else
// holds it online now.
func (s *tapeServer) unpinLocked(f *tapeFile, now time.Time) (string, bool) {
	if !f.pinned {
		return "", false
	}
	f.pinned = false
	holders := s.pins[f.path]
	delete(holders, f)
	if len(holders) == 0 {
		delete(s.pins, f.path)
	}
	return f.path, !s.pinnedLocked(f.path, now)
}

// pinnedLocked reports whether a stage request holds name online at now.
// An object being recalled, or being looked at for a new request, counts:
// once online, it is about to be pinned.
func (s *tapeServer) pinnedLocked(name string, now time.Time) bool {
	if s.recalls[name] != nil || s.admitting[name] > 0 {
		return true
	}
	for f := range s.pins[name] {
		if now.Before(f.pinUntil) {
			return true
		}
	}
	return false
}

// pinned reports whether a stage request holds name online now.  It is the
// function a PinWatcher is given.
func (s *tapeServer) pinned(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pinnedLocked(name, s.now())
}

// stopWaitingLocked takes f off its object's recall, and returns that
// recall if nothing waits for it any more.  The caller stops such recalls.
func (s *tapeServer) stopWaitingLocked(f *tapeFile) (*tapeRecall, bool) {
	rc := s.recalls[f.path]
	if rc == nil {
		return nil, false
	}
	if _, ok := rc.waiting[f]; !ok {
		return nil, false
	}
	delete(rc.waiting, f)
	if len(rc.waiting) > 0 {
		return nil, false
	}
	// Nothing wants it now.  A later request starts a recall of its own
	// rather than joining one that is being stopped.
	delete(s.recalls, f.path)
	rc.batch.wanted--
	return rc, true
}

// lookupLocked returns the request named in the URL, answering for it if
// there is none.
func (s *tapeServer) lookupLocked(w http.ResponseWriter, r *http.Request) *tapeRequest {
	req := s.requests[r.PathValue("id")]
	if req == nil {
		tapeProblem(w, http.StatusNotFound, "Not found", "no such stage request")
	}
	return req
}

func unixPtr(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := t.Unix()
	return &v
}

func (f *tapeFile) status() archive.StageFileStatus {
	return archive.StageFileStatus{
		Path:       f.path,
		State:      f.state,
		Error:      f.err,
		StartedAt:  unixPtr(f.startedAt),
		FinishedAt: unixPtr(f.finishedAt),
	}
}

// statusLocked describes req, with only the files changed after since, or
// all of them if since is negative.
func statusLocked(req *tapeRequest, since int64) archive.StageStatus {
	st := archive.StageStatus{
		ID:          req.id,
		CreatedAt:   req.createdAt.Unix(),
		StartedAt:   unixPtr(req.startedAt),
		CompletedAt: unixPtr(req.doneAt),
		Files:       []archive.StageFileStatus{},
	}
	for _, f := range req.files {
		if f.seq > since {
			st.Files = append(st.Files, f.status())
		}
	}
	return st
}

func (s *tapeServer) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	req := s.lookupLocked(w, r)
	if req == nil {
		s.mu.Unlock()
		return
	}
	st := statusLocked(req, -1)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

func (s *tapeServer) cancel(w http.ResponseWriter, r *http.Request) {
	s.endNamed(w, r, false)
}

func (s *tapeServer) release(w http.ResponseWriter, r *http.Request) {
	s.endNamed(w, r, true)
}

func (s *tapeServer) endNamed(w http.ResponseWriter, r *http.Request, release bool) {
	var body archive.PathsRequest
	if !readBody(w, r, &body) {
		return
	}
	if len(body.Paths) == 0 {
		tapeProblem(w, http.StatusBadRequest, "Bad request", "no paths given")
		return
	}
	s.mu.Lock()
	req := s.lookupLocked(w, r)
	if req == nil {
		s.mu.Unlock()
		return
	}
	files := make([]*tapeFile, len(body.Paths))
	for i, p := range body.Paths {
		if files[i] = req.byPath[cleanName(p)]; files[i] == nil {
			s.mu.Unlock()
			tapeProblem(w, http.StatusBadRequest, "Bad request", fmt.Sprintf("path %q is not part of request %s", p, req.id))
			return
		}
	}
	after := s.endFilesLocked(req, files, release)
	s.mu.Unlock()
	after()
	w.WriteHeader(http.StatusOK)
}

func (s *tapeServer) delete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	req := s.lookupLocked(w, r)
	if req == nil {
		s.mu.Unlock()
		return
	}
	after := s.endFilesLocked(req, req.files, true)
	delete(s.requests, req.id)
	s.mu.Unlock()
	after()
	w.WriteHeader(http.StatusOK)
}

// endFilesLocked cancels those of files still waiting and, if release is
// true, drops the pins of the others.  It returns what must be done once
// s.mu is released: stopping recalls nothing waits for, and telling the
// Archiver about objects nothing holds online any more.
func (s *tapeServer) endFilesLocked(req *tapeRequest, files []*tapeFile, release bool) func() {
	now := s.now()
	var unwanted []string
	var batches []*tapeBatch
	var released []string
	for _, f := range files {
		if !f.state.Terminal() {
			if rc, idle := s.stopWaitingLocked(f); idle {
				if rc.batch.wanted == 0 {
					batches = append(batches, rc.batch)
				} else {
					unwanted = append(unwanted, f.path)
				}
			}
			s.finishLocked(f, archive.StateCancelled, "", now)
			continue
		}
		if release {
			if name, free := s.unpinLocked(f, now); free {
				released = append(released, name)
			}
		}
	}
	s.changedLocked(req)
	return func() {
		for _, b := range batches {
			if b.cancel != nil {
				b.cancel()
			}
		}
		if rc, ok := s.archiver.(RecallCanceler); ok && len(unwanted) > 0 {
			rc.CancelRecall(unwanted)
		}
		if len(released) > 0 {
			if err := s.archiver.Release(s.ctx, released); err != nil {
				fmt.Fprintf(os.Stderr, "storage plugin: releasing %d objects: %v\n", len(released), err)
			}
		}
	}
}

// forgetOldLocked drops finished requests that hold no pins and finished
// more than tapeRetention ago, so that a long-running plugin does not
// accumulate them.  The origin deletes the requests it is done with; this is
// for those it never comes back to.
func (s *tapeServer) forgetOldLocked(now time.Time) {
	for id, req := range s.requests {
		if req.doneAt == nil || now.Sub(*req.doneAt) < tapeRetention {
			continue
		}
		holding := false
		for _, f := range req.files {
			if f.pinned && now.Before(f.pinUntil) {
				holding = true
				break
			}
		}
		if holding {
			continue
		}
		for _, f := range req.files {
			s.unpinLocked(f, now)
		}
		delete(s.requests, id)
	}
}

func (s *tapeServer) archiveInfo(w http.ResponseWriter, r *http.Request) {
	var body archive.PathsRequest
	if !readBody(w, r, &body) {
		return
	}
	paths := body.Paths
	if len(paths) > tapeMaxFilesPerRequest {
		// The specification forbids refusing a large query; answer for
		// the first paths.
		paths = paths[:tapeMaxFilesPerRequest]
	}
	out := make([]archive.ArchiveInfoEntry, len(paths))
	for i, p := range paths {
		out[i].Path = p
		loc, err := s.archiver.Locality(r.Context(), cleanName(p))
		switch {
		case errors.Is(err, os.ErrNotExist):
			out[i].Error = "no such object"
		case err != nil:
			out[i].Error = err.Error()
		case !loc.Known():
			out[i].Error = "the locality of the object is not known"
		default:
			out[i].Locality = loc.TapeREST()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// events streams a request's progress as server-sent events, as the origin's
// own Tape REST API does: a snapshot, then a file event per change, then a
// complete event, whose ID is one past the last file event's.  A client that
// reconnects with Last-Event-ID gets only what it missed, and one that saw
// the complete event gets 204.
func (s *tapeServer) events(w http.ResponseWriter, r *http.Request) {
	since := int64(-1)
	if id, err := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64); err == nil && id >= 0 {
		since = id
	}
	s.mu.Lock()
	req := s.lookupLocked(w, r)
	if req == nil {
		s.mu.Unlock()
		return
	}
	if req.doneAt != nil && since == req.seq+1 {
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if since > req.seq {
		// Not an ID this request has issued, so start afresh.
		since = -1
	}
	st, seq, changed := statusLocked(req, since), req.seq, req.changed
	s.mu.Unlock()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	if since < 0 {
		if !s.sendEvent(w, archive.EventSnapshot, seq, st) {
			return
		}
		since = seq // the snapshot had every file
	}
	keepAlive := time.NewTicker(s.keepAlive)
	defer keepAlive.Stop()
	for {
		// The files that changed after since and by seq, in the order
		// they changed.  A file that changed again since seq is left for
		// the next round, which reports its newer state.
		s.mu.Lock()
		var files []*tapeFile
		for _, f := range req.files {
			if f.seq > since && f.seq <= seq {
				files = append(files, f)
			}
		}
		slices.SortFunc(files, func(a, b *tapeFile) int { return cmp.Compare(a.seq, b.seq) })
		statuses := make([]archive.StageFileStatus, len(files))
		seqs := make([]int64, len(files))
		for i, f := range files {
			statuses[i], seqs[i] = f.status(), f.seq
		}
		s.mu.Unlock()
		for i := range statuses {
			if !s.sendEvent(w, archive.EventFile, seqs[i], statuses[i]) {
				return
			}
		}
		if st.CompletedAt != nil {
			s.sendEvent(w, archive.EventComplete, seq+1, archive.StageComplete{CompletedAt: *st.CompletedAt})
			return
		}
		since = seq

		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-changed:
		case <-keepAlive.C:
			if !writeWithin(w, func() error {
				_, err := io.WriteString(w, ": keepalive\n\n")
				return err
			}) {
				return
			}
		}
		s.mu.Lock()
		if s.requests[req.id] != req {
			// Deleted; reconnecting tells the client so.
			s.mu.Unlock()
			return
		}
		st, seq, changed = statusLocked(req, since), req.seq, req.changed
		s.mu.Unlock()
	}
}

// sendEvent writes one event, reporting whether the client is still there.
func (s *tapeServer) sendEvent(w http.ResponseWriter, kind string, id int64, data any) bool {
	encoded, err := json.Marshal(data) // never contains a newline
	if err != nil {
		return false
	}
	return writeWithin(w, func() error {
		_, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", id, kind, encoded)
		return err
	})
}

// writeWithin runs write and flushes, failing if that takes longer than
// tapeWriteTimeout, and reports whether all went well.
func writeWithin(w http.ResponseWriter, write func() error) bool {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(tapeWriteTimeout)) // not every writer supports one
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if err := write(); err != nil {
		return false
	}
	return rc.Flush() == nil
}
