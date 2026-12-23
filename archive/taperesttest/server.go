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

// Package taperesttest is a fake WLCG Tape REST server for tests, in the
// spirit of net/http/httptest: a tape system whose objects come online only
// when a test says so.
//
// It serves the discovery document, stage, status, cancel, release, delete
// and archiveinfo, answers errors with RFC 7807 problems, and can offer
// Pelican's event streams.  Mount Handler at the root of a server.
package taperesttest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pelicanplatform/pelican/archive"
)

// APIPath is where the fake serves the API.
const APIPath = "/api/v1/tape"

// Server is a fake Tape REST server.  Its exported fields may be set before
// it serves anything.
type Server struct {
	// Sitename is published in the discovery document.
	Sitename string
	// Events offers Pelican's event streams.
	Events bool
	// MaxFilesPerRequest, if set, is published as Pelican metadata and
	// enforced with 413.
	MaxFilesPerRequest int
	// Token, if set, is the only bearer token accepted.
	Token string
	// OnDisk reports file progress with the specification's onDisk flag
	// in place of a state.
	OnDisk bool
	// Reorder answers archiveinfo, and lists a request's files, in
	// reverse order, as dCache, which keeps them in hash maps, answers in
	// an order of its own.
	Reorder bool
	// PathForm, if set, rewrites the paths in answers, as a server that
	// echoes paths in a form of its own does.
	PathForm func(string) string
	// StagesDiskCopies accepts stages of objects with no archive copy
	// yet, completing and pinning them, as a tape system does for files it
	// has still to migrate.  Without it the fake fails them, as dCache does
	// for files it will never put on tape.
	StagesDiskCopies bool

	mu       sync.Mutex
	objects  map[string]*object
	requests map[string]*request
	order    []string // request IDs, in submission order
	// changed is closed and replaced at every change, waking event streams.
	changed chan struct{}
	// fail, when set, answers every API call with this status.
	fail int
}

type object struct {
	locality archive.Locality
	// pins counts requests that completed the object and have not
	// released it.
	pins int
}

type request struct {
	id      string
	created int64
	files   []*file
	deleted bool
}

type file struct {
	path     string
	state    archive.FileState
	err      string
	lifetime string
	metadata map[string]json.RawMessage
	released bool
	started  *int64
	finished *int64
	seq      int
}

// New returns a fake with no objects.
func New() *Server {
	return &Server{
		Sitename: "FAKE_TAPE",
		objects:  map[string]*object{},
		requests: map[string]*request{},
		changed:  make(chan struct{}),
	}
}

// Put creates or replaces an object with the given locality.
func (s *Server) Put(path string, loc archive.Locality) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[path] = &object{locality: loc}
}

// Locality reports an object's locality, or the zero value if there is no
// such object.
func (s *Server) Locality(path string) archive.Locality {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.objects[path]; o != nil {
		return o.locality
	}
	return archive.Locality{}
}

// Pins reports how many requests hold an object online.
func (s *Server) Pins(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.objects[path]; o != nil {
		return o.pins
	}
	return 0
}

// Evict takes an object's online copy away, as a tape system's disk cache
// does when nothing pins it.  It refuses, returning false, while a request
// pins the object.
func (s *Server) Evict(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.objects[path]
	if o == nil || o.pins > 0 {
		return false
	}
	o.locality.Online = false
	return true
}

// Unpin drops every pin on an object, as a tape system does when it caps pin
// lifetimes or an administrator unpins the object, without telling the
// requests that hold them.
func (s *Server) Unpin(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.objects[path]; o != nil {
		o.pins = 0
	}
}

// Fail makes every API call answer with status, or stops doing so if status
// is zero.
func (s *Server) Fail(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = status
}

// File is a file of a stage request, as the fake holds it.
type File struct {
	Path         string
	State        archive.FileState
	Error        string
	DiskLifetime string
	// Metadata is the file's targetedMetadata entry for the fake's
	// Sitename, if it had one.
	Metadata map[string]string
	Released bool
}

// Request is a stage request, as the fake holds it.
type Request struct {
	ID      string
	Files   []File
	Deleted bool
}

// Requests returns every request ever submitted, in order, including
// deleted ones.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, 0, len(s.order))
	for _, id := range s.order {
		r := s.requests[id]
		req := Request{ID: r.id, Deleted: r.deleted}
		for _, f := range r.files {
			out := File{Path: f.path, State: f.state, Error: f.err, DiskLifetime: f.lifetime, Released: f.released}
			if raw, ok := f.metadata[s.Sitename]; ok {
				_ = json.Unmarshal(raw, &out.Metadata)
			}
			req.Files = append(req.Files, out)
		}
		out = append(out, req)
	}
	return out
}

// Start marks a path STARTED in every request waiting for it.
func (s *Server) Start(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eachWaiting(path, func(r *request, f *file) {
		now := time.Now().Unix()
		f.state, f.started = archive.StateStarted, &now
	})
	s.notify()
}

// Finish brings an object online and completes every request waiting for
// it.
func (s *Server) Finish(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.objects[path]; o != nil {
		o.locality.Online = true
	}
	s.eachWaiting(path, func(r *request, f *file) { s.complete(f) })
	s.notify()
}

// FailStage fails a path in every request waiting for it.
func (s *Server) FailStage(path, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eachWaiting(path, func(r *request, f *file) {
		now := time.Now().Unix()
		f.state, f.err, f.finished = archive.StateFailed, msg, &now
	})
	s.notify()
}

func (s *Server) eachWaiting(path string, do func(*request, *file)) {
	for _, id := range s.order {
		r := s.requests[id]
		if r.deleted {
			continue
		}
		for _, f := range r.files {
			if f.path == path && !f.state.Terminal() {
				do(r, f)
				f.seq++
			}
		}
	}
}

func (s *Server) complete(f *file) {
	now := time.Now().Unix()
	f.state, f.finished = archive.StateCompleted, &now
	if f.started == nil {
		f.started = &now
	}
	s.objects[f.path].pins++
}

// unpin drops a file's pin, if it holds one.
func (s *Server) unpin(f *file) {
	if f.state == archive.StateCompleted && !f.released {
		f.released = true
		if o := s.objects[f.path]; o != nil && o.pins > 0 {
			o.pins--
		}
	}
}

func (s *Server) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// Handler serves the discovery document at its well-known path and the API
// under APIPath.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+archive.TapeRESTDiscoveryPath, s.discovery)
	mux.HandleFunc("POST "+APIPath+"/stage", s.auth(s.stage))
	mux.HandleFunc("GET "+APIPath+"/stage/{id}", s.auth(s.status))
	mux.HandleFunc("GET "+APIPath+"/stage/{id}/events", s.auth(s.events))
	mux.HandleFunc("POST "+APIPath+"/stage/{id}/cancel", s.auth(s.cancel))
	mux.HandleFunc("DELETE "+APIPath+"/stage/{id}", s.auth(s.delete))
	mux.HandleFunc("POST "+APIPath+"/release/{id}", s.auth(s.release))
	mux.HandleFunc("POST "+APIPath+"/archiveinfo", s.auth(s.archiveInfo))
	return mux
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	md := map[string]any{"events": s.Events}
	if s.MaxFilesPerRequest > 0 {
		md["maxFilesPerRequest"] = s.MaxFilesPerRequest
	}
	doc := archive.TapeRESTDiscovery{
		Sitename: s.Sitename,
		Endpoints: []archive.TapeRESTDiscoveryEndpoint{
			{URI: "https://elsewhere.invalid/api/v0", Version: "v0"},
			// Relative, so that the fake works over any transport.
			{URI: APIPath, Version: "v1", Metadata: map[string]any{"pelican": md}},
		},
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		fail := s.fail
		s.mu.Unlock()
		if fail != 0 {
			problem(w, fail, "Failing on purpose", "")
			return
		}
		if s.Token != "" && r.Header.Get("Authorization") != "Bearer "+s.Token {
			problem(w, http.StatusUnauthorized, "Unauthorized", "")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, title, detail string) {
	archive.WriteProblem(w, archive.Problem{Title: title, Status: status, Detail: detail})
}

func (s *Server) stage(w http.ResponseWriter, r *http.Request) {
	var req archive.StageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Files) == 0 {
		problem(w, http.StatusBadRequest, "Bad request", "the request names no files")
		return
	}
	if s.MaxFilesPerRequest > 0 && len(req.Files) > s.MaxFilesPerRequest {
		problem(w, http.StatusRequestEntityTooLarge, "Too many files", "")
		return
	}
	for _, f := range req.Files {
		if !strings.HasPrefix(f.Path, "/") {
			problem(w, http.StatusBadRequest, "Bad request", fmt.Sprintf("%q is not an absolute path", f.Path))
			return
		}
		if f.DiskLifetime != "" {
			if _, err := archive.ParseISO8601Duration(f.DiskLifetime); err != nil {
				problem(w, http.StatusBadRequest, "Bad request", err.Error())
				return
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rq := &request{id: uuid.NewString(), created: time.Now().Unix()}
	for _, f := range req.Files {
		fl := &file{path: f.Path, state: archive.StateSubmitted, lifetime: f.DiskLifetime, metadata: f.TargetedMetadata}
		switch o := s.objects[f.Path]; {
		case o == nil:
			now := time.Now().Unix()
			fl.state, fl.err, fl.finished = archive.StateFailed, "no such file", &now
		case !o.locality.Nearline && !s.StagesDiskCopies:
			// As dCache does for a file it will never put on tape.
			now := time.Now().Unix()
			fl.state, fl.err, fl.finished = archive.StateFailed, "Cannot stage DISK only files", &now
		case o.locality.Online:
			s.complete(fl)
		}
		rq.files = append(rq.files, fl)
	}
	s.requests[rq.id] = rq
	s.order = append(s.order, rq.id)
	s.notify()
	w.Header().Set("Location", APIPath+"/stage/"+rq.id)
	writeJSON(w, http.StatusCreated, archive.StageResponse{RequestID: rq.id})
}

// lookup finds a request, answering 404 itself if there is none.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request) *request {
	rq := s.requests[r.PathValue("id")]
	if rq == nil || rq.deleted {
		problem(w, http.StatusNotFound, "Not found", "no such stage request")
		return nil
	}
	return rq
}

func (s *Server) statusOf(rq *request) archive.StageStatus {
	st := archive.StageStatus{ID: rq.id, CreatedAt: rq.created}
	done := true
	for _, f := range rq.files {
		st.Files = append(st.Files, s.fileStatus(f))
		done = done && f.state.Terminal()
	}
	if s.Reorder {
		slices.Reverse(st.Files)
	}
	if done {
		now := time.Now().Unix()
		st.CompletedAt = &now
	}
	return st
}

func (s *Server) fileStatus(f *file) archive.StageFileStatus {
	fs := archive.StageFileStatus{Path: s.form(f.path), State: f.state, Error: f.err, StartedAt: f.started, FinishedAt: f.finished}
	if s.OnDisk {
		onDisk := f.state == archive.StateCompleted
		fs.State, fs.OnDisk = "", &onDisk
	}
	return fs
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rq := s.lookup(w, r); rq != nil {
		writeJSON(w, http.StatusOK, s.statusOf(rq))
	}
}

// pathsOf reads a PathsRequest and checks that every path belongs to rq, as
// the specification requires of cancel and release.
func pathsOf(w http.ResponseWriter, r *http.Request, rq *request) ([]*file, bool) {
	var req archive.PathsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 {
		problem(w, http.StatusBadRequest, "Bad request", "the request names no paths")
		return nil, false
	}
	var out []*file
	for _, p := range req.Paths {
		i := slices.IndexFunc(rq.files, func(f *file) bool { return f.path == p })
		if i < 0 {
			problem(w, http.StatusBadRequest, "File missing from stage request", fmt.Sprintf("%s does not belong to request %s", p, rq.id))
			return nil, false
		}
		out = append(out, rq.files[i])
	}
	return out, true
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rq := s.lookup(w, r)
	if rq == nil {
		return
	}
	files, ok := pathsOf(w, r, rq)
	if !ok {
		return
	}
	for _, f := range files {
		if !f.state.Terminal() {
			now := time.Now().Unix()
			f.state, f.finished = archive.StateCancelled, &now
			f.seq++
		}
	}
	s.notify()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rq := s.lookup(w, r)
	if rq == nil {
		return
	}
	files, ok := pathsOf(w, r, rq)
	if !ok {
		return
	}
	for _, f := range files {
		s.unpin(f)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rq := s.lookup(w, r)
	if rq == nil {
		return
	}
	for _, f := range rq.files {
		if !f.state.Terminal() {
			f.state = archive.StateCancelled
		}
	}
	rq.deleted = true
	s.notify()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) archiveInfo(w http.ResponseWriter, r *http.Request) {
	var req archive.PathsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "Bad request", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []archive.ArchiveInfoEntry{}
	for _, p := range req.Paths {
		e := archive.ArchiveInfoEntry{Path: s.form(p)}
		if o := s.objects[p]; o == nil {
			e.Error = "USER ERROR: file does not exist or is not accessible to you"
		} else {
			e.Locality = o.locality.TapeREST()
		}
		out = append(out, e)
	}
	if s.Reorder {
		slices.Reverse(out)
	}
	writeJSON(w, http.StatusOK, out)
}

// form is how the fake writes a path in an answer.
func (s *Server) form(p string) string {
	if s.PathForm != nil {
		return s.PathForm(p)
	}
	return p
}

// events streams a request's progress: a snapshot, a file event for each
// change, and complete once every file is terminal.  It ignores
// Last-Event-ID and always starts with a snapshot, which a client must
// accept in any case.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if !s.Events {
		problem(w, http.StatusNotFound, "Not found", "")
		return
	}
	s.mu.Lock()
	rq := s.lookup(w, r)
	if rq == nil {
		s.mu.Unlock()
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	seq := 0
	send := func(event string, data any) {
		body, _ := json.Marshal(data)
		_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", seq, event, body)
		seq++
	}
	st := s.statusOf(rq)
	send(archive.EventSnapshot, st)
	seen := make([]int, len(rq.files))
	for i, f := range rq.files {
		seen[i] = f.seq
	}
	for {
		done := true
		for i, f := range rq.files {
			if f.seq != seen[i] {
				seen[i] = f.seq
				send(archive.EventFile, s.fileStatus(f))
			}
			done = done && f.state.Terminal()
		}
		if done {
			send(archive.EventComplete, archive.StageComplete{CompletedAt: time.Now().Unix()})
			s.mu.Unlock()
			return
		}
		changed := s.changed
		s.mu.Unlock()
		w.(http.Flusher).Flush()
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		}
		s.mu.Lock()
	}
}

// ParseLifetime reads a DiskLifetime the fake recorded, in seconds.
func ParseLifetime(diskLifetime string) (int64, error) {
	d, err := archive.ParseISO8601Duration(diskLifetime)
	if err != nil {
		return 0, err
	}
	return int64(d / time.Second), nil
}
