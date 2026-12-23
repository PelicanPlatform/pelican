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
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
)

// An archive behind another server's WLCG Tape REST API: a tape site such as
// dCache, EOS+CTA or StoRM, or a storage plugin that serves the API on its
// socket (§7.2 and §7.5 of the design).  The upstream has its own online
// tier, so the export is backend-buffered: a recall is an upstream stage
// request, and the origin reads an object from the upstream once the stage
// has completed.
//
// The upstream's pins are what keep its online copies, so the backend
// remembers which upstream request pinned each object, to release it when no
// pin of the origin's holds it any more.  It remembers only in memory: after
// a restart, upstream pins it no longer knows end with their lifetimes.

// TapeRESTConnect returns a client of the upstream endpoint and what the
// upstream's discovery document says of it.  It is called when the backend
// first needs the upstream, and again after it fails, so that an upstream
// that is down when the origin starts does not stop it.
type TapeRESTConnect func(ctx context.Context) (*archive.TapeRESTClient, *archive.TapeRESTEndpoint, error)

// DiscoverTapeRESTEndpoint returns a TapeRESTConnect that reads the
// discovery document at discoveryURL with hc and cred, and talks to the
// endpoint it names.
func DiscoverTapeRESTEndpoint(hc *http.Client, discoveryURL string, cred archive.TapeRESTCredential, opts archive.TapeRESTOptions) TapeRESTConnect {
	return func(ctx context.Context) (*archive.TapeRESTClient, *archive.TapeRESTEndpoint, error) {
		ep, err := archive.DiscoverTapeREST(ctx, hc, discoveryURL, cred, opts)
		if err != nil {
			return nil, nil, err
		}
		return archive.NewTapeRESTClient(hc, ep.URI, cred, opts), ep, nil
	}
}

// TapeRESTBackendOptions configures a TapeRESTBackend.
type TapeRESTBackendOptions struct {
	// Connect reaches the upstream endpoint, with the origin's own
	// credential: a client's token never reaches the upstream.
	Connect TapeRESTConnect
	// PathPrefix is the upstream path of the export's root: the object at
	// path p in the export is PathPrefix joined with p.
	PathPrefix string
	// Stat describes an object without reading it, by its path in the
	// export: whether it exists (fs.ErrNotExist if not), its size, and
	// whether it is a directory.  Tape REST says only where an object's
	// data is.
	Stat func(ctx context.Context, path string) (fs.FileInfo, error)
	// Capabilities says what the upstream can do.  A Tape REST server can
	// cancel stages and release pins; a plugin may say otherwise.
	// RecallLasts must be nil: the upstream's copies last as long as its
	// pins.
	Capabilities Capabilities
	// Sitename keys the hints sent in targetedMetadata; when empty, the
	// upstream's discovery document names it.
	Sitename string
	// MaxFilesPerRequest bounds one upstream stage request; when zero,
	// the upstream's discovery document says, or else 1000.
	MaxFilesPerRequest int
	// LocalityTTL is how long the locality of an object is remembered (10s).
	LocalityTTL time.Duration
	// PinSlack is added to the pin lifetime the backend asks the upstream
	// for (1h), so that the upstream's pin outlasts the origin's although
	// the origin learns of it late.  The backend releases the upstream's
	// pin as soon as the origin's ends, so the slack costs nothing then.
	PinSlack time.Duration
	// DisableEvents polls an upstream that offers Pelican's event streams
	// rather than following them.
	DisableEvents bool
	// Now replaces the clock, for tests.
	Now func() time.Time
}

const (
	defaultTapeRESTBatch = 1000
	defaultLocalityTTL   = 10 * time.Second
	defaultPinSlack      = time.Hour
	// maxLocalities bounds the localities remembered.
	maxLocalities = 100000
	// maxFollowers bounds the upstream event streams followed at once;
	// requests beyond it are polled.
	maxFollowers = 64
	// eventSkew is how stale a completion learnt from an event stream may
	// be, which shortens what the backend reports of the upstream's pin.
	eventSkew = time.Minute
)

// TapeRESTBackend is a Backend over an upstream Tape REST endpoint.  It is
// safe for concurrent use.  Close stops it.
type TapeRESTBackend struct {
	opts TapeRESTBackendOptions
	now  func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	connMu   sync.Mutex
	client   *archive.TapeRESTClient
	endpoint *archive.TapeRESTEndpoint

	mu sync.Mutex
	// requests are the upstream stage requests the backend made, by ID.
	requests map[string]*upstreamRequest
	// pins are the upstream requests that pin each object, by upstream
	// path, with the earliest each pin may end.
	pins      map[string]map[string]time.Time
	notify    func()
	following int

	loc localityCache
}

// upstreamRequest is what the backend knows of a stage request it made.
type upstreamRequest struct {
	// paths are the request's paths, in the order the backend sent them;
	// empty for a request made before a restart.
	paths []string
	// lifetime is the diskLifetime asked for each path.
	lifetime map[string]time.Duration
	// cancelled are the paths the origin has cancelled.
	cancelled map[string]bool
	// waitingSeen is when each path was last known not to be online, which
	// bounds when the upstream's pin of it began.
	waitingSeen map[string]time.Time
	// status is the latest status from an event stream, when one is being
	// followed; nil otherwise.
	status    *archive.StageStatus
	following bool
	// done is set once the upstream request will change no further.
	done bool
}

// NewTapeRESTBackend returns a backend over the upstream opts.Connect
// reaches.
func NewTapeRESTBackend(opts TapeRESTBackendOptions) *TapeRESTBackend {
	if opts.LocalityTTL <= 0 {
		opts.LocalityTTL = defaultLocalityTTL
	}
	if opts.PinSlack <= 0 {
		opts.PinSlack = defaultPinSlack
	}
	opts.Capabilities.RecallLasts = nil
	if opts.Now == nil {
		opts.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &TapeRESTBackend{
		opts:     opts,
		now:      opts.Now,
		ctx:      ctx,
		cancel:   cancel,
		requests: map[string]*upstreamRequest{},
		pins:     map[string]map[string]time.Time{},
		loc:      localityCache{entries: map[string]localityEntry{}, calls: map[string]*localityCall{}},
	}
}

// Close stops following the upstream's event streams.
func (b *TapeRESTBackend) Close() {
	// follow starts a follower under b.mu once it has checked b.ctx, so
	// cancelling under b.mu leaves no wg.Add to race the Wait.
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	b.wg.Wait()
}

// SetProgressNotifier implements ProgressNotifier.
func (b *TapeRESTBackend) SetProgressNotifier(notify func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.notify = notify
}

// connect returns the upstream client and endpoint, reaching the upstream
// if that has not yet worked.
func (b *TapeRESTBackend) connect(ctx context.Context) (*archive.TapeRESTClient, *archive.TapeRESTEndpoint, error) {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	if b.client != nil {
		return b.client, b.endpoint, nil
	}
	c, ep, err := b.opts.Connect(ctx)
	if err != nil {
		return nil, nil, unavailable(err)
	}
	b.client, b.endpoint = c, ep
	return c, ep, nil
}

func (b *TapeRESTBackend) sitename(ep *archive.TapeRESTEndpoint) string {
	if b.opts.Sitename != "" {
		return b.opts.Sitename
	}
	return ep.Sitename
}

func (b *TapeRESTBackend) batchSize(ep *archive.TapeRESTEndpoint) int {
	switch {
	case b.opts.MaxFilesPerRequest > 0:
		return b.opts.MaxFilesPerRequest
	case ep.MaxFilesPerRequest > 0:
		return ep.MaxFilesPerRequest
	}
	return defaultTapeRESTBatch
}

// UpstreamPath is the path the upstream knows the object at path p in the
// export by.
func (b *TapeRESTBackend) UpstreamPath(p string) string {
	return path.Join("/", b.opts.PathPrefix, path.Clean("/"+p))
}

// Capabilities implements Backend.
func (b *TapeRESTBackend) Capabilities() Capabilities { return b.opts.Capabilities }

// ValidateHints implements Backend.  Hints are opaque, and go to the
// upstream as the targetedMetadata of each file, except Pelican's own,
// none of which means anything to a tape system.
func (b *TapeRESTBackend) ValidateHints(hints map[string]string) error {
	for k := range hints {
		if strings.HasPrefix(k, reservedHintPrefix) {
			return fmt.Errorf("%w: %s does not apply to an upstream tape system", ErrInvalidHint, k)
		}
	}
	return nil
}

// Stat implements Backend.  An object that is online but that no upstream
// pin of the origin's holds may go at any moment, so it is reported as
// expiring now: the service then stages it upstream, which pins it, before it
// pins it itself.  That holds for an object with no archive copy too, which
// the upstream may yet migrate and evict; one the upstream will never put on
// tape fails the stage, and RecallStatus then finds it online for good.  So
// a remembered locality never completes a stage by itself: the upstream's
// answer, or a fresh look at the object, does.
func (b *TapeRESTBackend) Stat(ctx context.Context, p string) (ObjectInfo, error) {
	fi, err := b.opts.Stat(ctx, p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ObjectInfo{}, fmt.Errorf("%s: %w", p, fs.ErrNotExist)
	case err != nil:
		return ObjectInfo{}, unavailable(err)
	case fi.IsDir():
		return ObjectInfo{IsDir: true}, nil
	case fi.Size() == 0:
		return ObjectInfo{Locality: archive.LocalityEmpty}, nil
	}
	loc, err := b.Locality(ctx, p)
	if err != nil {
		return ObjectInfo{}, err
	}
	info := ObjectInfo{Size: fi.Size(), Locality: loc}
	if loc.Online {
		info.OnlineUntil = b.now()
		if until := b.pinnedUntil(b.UpstreamPath(p)); until.After(info.OnlineUntil) {
			info.OnlineUntil = until
		}
	}
	return info, nil
}

// pinnedUntil is the earliest the last upstream pin of the origin's on an
// object may end, or zero if it holds none.
func (b *TapeRESTBackend) pinnedUntil(up string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	var until time.Time
	for _, t := range b.pins[up] {
		if t.After(until) {
			until = t
		}
	}
	return until
}

// Locality reports where an object's data is, by its path in the export.  It
// remembers what it learns for a short while, so that the reads and
// metadata requests of busy objects do not each ask the upstream.  An error
// wraps ErrUnavailable: the upstream could not say.
func (b *TapeRESTBackend) Locality(ctx context.Context, p string) (archive.Locality, error) {
	return b.locality(ctx, b.UpstreamPath(p))
}

// LocalityForRead is Locality for a read of the object's data, which must
// not reach the upstream for an object that is not online: the upstream
// might stage it.  It trusts what it remembers for no longer than
// LocalityTTL, whatever pins the origin believes it holds upstream, since
// the upstream may shorten or drop a pin without saying so.  An object can
// still leave the upstream's disk between the answer and the read; only an
// upstream credential for reads that cannot stage closes that window.
func (b *TapeRESTBackend) LocalityForRead(ctx context.Context, p string) (archive.Locality, error) {
	return b.locality(ctx, b.UpstreamPath(p))
}

func (b *TapeRESTBackend) locality(ctx context.Context, up string) (archive.Locality, error) {
	return b.loc.get(ctx, up, b.now, b.opts.LocalityTTL, func(ctx context.Context) (archive.Locality, error) {
		got, err := b.lookup(ctx, []string{up})
		if err != nil {
			return archive.Locality{}, err
		}
		r := got[up]
		return r.loc, r.err
	})
}

// PrefetchLocality learns the localities of many objects at once, as for a
// listing, so that looking each up afterwards costs nothing.  Failures are
// left for those lookups to meet.
func (b *TapeRESTBackend) PrefetchLocality(ctx context.Context, paths []string) {
	var want []string
	now := b.now()
	for _, p := range paths {
		if up := b.UpstreamPath(p); !b.loc.fresh(up, now) {
			want = append(want, up)
		}
	}
	if len(want) == 0 {
		return
	}
	got, err := b.lookup(ctx, want)
	if err != nil {
		log.Debugf("Archive: looking up the locality of %d objects: %v", len(want), err)
		return
	}
	for up, r := range got {
		if r.err == nil {
			b.loc.put(up, r.loc, now.Add(b.opts.LocalityTTL))
		}
	}
}

type lookupResult struct {
	loc archive.Locality
	err error
}

// lookup asks the upstream for the localities of upstream paths, a batch at
// a time.  An upstream may answer for fewer paths than it was asked about,
// so those it leaves out are asked about again.
func (b *TapeRESTBackend) lookup(ctx context.Context, ups []string) (map[string]lookupResult, error) {
	c, ep, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]lookupResult, len(ups))
	for rest := ups; len(rest) > 0; {
		n := min(len(rest), b.batchSize(ep))
		batch := rest[:n]
		entries, err := c.ArchiveInfoByPath(ctx, batch)
		if err != nil {
			return nil, unavailable(err)
		}
		var again []string
		for _, up := range batch {
			e, ok := entries[up]
			if !ok {
				again = append(again, up)
				continue
			}
			r := lookupResult{}
			if e.Error != "" {
				r.err = fmt.Errorf("%w: the archive cannot say where the object's data is: %s", ErrUnavailable, e.Error)
			} else if r.loc, err = archive.LocalityFromTapeREST(e.Locality); err != nil {
				r.err = fmt.Errorf("%w: %w", ErrUnavailable, err)
			}
			out[up] = r
		}
		if len(again) == len(batch) {
			return nil, fmt.Errorf("%w: the archive answered for none of %d objects", ErrUnavailable, len(batch))
		}
		rest = append(again, rest[n:]...)
	}
	return out, nil
}

// encodeRef and decodeRef turn the upstream request IDs of a batch into the
// reference the service keeps.
func encodeRef(ids []string) string {
	b, _ := json.Marshal(ids)
	return string(b)
}

func decodeRef(ref string) []string {
	var ids []string
	if err := json.Unmarshal([]byte(ref), &ids); err != nil {
		return nil
	}
	return ids
}

// SubmitRecalls implements Backend: the batch becomes as few upstream stage
// requests as the upstream allows.  A request the upstream refuses outright
// is tried again in halves, to find which objects it refuses, which it then
// reports refused; one it fails to answer leaves its objects to be found
// stopped, and submitted again.
func (b *TapeRESTBackend) SubmitRecalls(ctx context.Context, batch []RecallSpec) (string, []RecallStatus, error) {
	if len(batch) == 0 {
		return encodeRef(nil), nil, nil
	}
	c, ep, err := b.connect(ctx)
	if err != nil {
		return "", nil, err
	}
	var ids []string
	var refused []RecallStatus
	var firstErr error
	size := b.batchSize(ep)
	for start := 0; start < len(batch); start += size {
		got, bad, err := b.stage(ctx, c, ep, batch[start:min(start+size, len(batch))])
		ids = append(ids, got...)
		refused = append(refused, bad...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(ids) == 0 && len(refused) == 0 {
		return "", nil, unavailable(firstErr)
	}
	if firstErr != nil {
		log.Warnf("Archive: the archive did not take some recalls, which will be tried again: %v", firstErr)
	}
	return encodeRef(ids), refused, nil
}

// stage submits one upstream stage request, splitting it if the upstream
// refuses it whole.
func (b *TapeRESTBackend) stage(ctx context.Context, c *archive.TapeRESTClient, ep *archive.TapeRESTEndpoint, specs []RecallSpec) (ids []string, refused []RecallStatus, err error) {
	sitename := b.sitename(ep)
	req := archive.StageRequest{Files: make([]archive.StageRequestFile, len(specs))}
	lifetimes := make(map[string]time.Duration, len(specs))
	for i, s := range specs {
		up := b.UpstreamPath(s.Path)
		lifetime := time.Duration(s.PinLifetimeSeconds)*time.Second + b.opts.PinSlack
		lifetimes[up] = lifetime
		f := archive.StageRequestFile{Path: up, DiskLifetime: archive.FormatISO8601Duration(lifetime)}
		if len(s.Hints) > 0 && sitename != "" {
			hints, _ := json.Marshal(s.Hints)
			f.TargetedMetadata = map[string]json.RawMessage{sitename: hints}
		}
		req.Files[i] = f
	}
	submitted := b.now()
	resp, err := c.Stage(ctx, req)
	var te *archive.TapeRESTError
	status := 0
	if errors.As(err, &te) {
		status = te.Status
	}
	switch {
	case err == nil:
	case len(specs) > 1 && (status == http.StatusRequestEntityTooLarge || refusedForGood(status)):
		// Too many at once, or something in it the upstream will not
		// stage: halve it until the culprits are alone.
		half := len(specs) / 2
		ids1, bad1, err1 := b.stage(ctx, c, ep, specs[:half])
		ids2, bad2, err2 := b.stage(ctx, c, ep, specs[half:])
		return append(ids1, ids2...), append(bad1, bad2...), errors.Join(err1, err2)
	case refusedForGood(status):
		log.Warnf("Archive: the archive refused to stage %s: %v", specs[0].Path, err)
		msg := "the archive refused to stage the object"
		if te.Problem.Title != "" {
			msg += ": " + te.Problem.Title
		}
		return nil, []RecallStatus{{Path: specs[0].Path, Progress: RecallFailed, Error: msg}}, nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		log.Errorf("Archive: the archive refused the origin's credential; it needs the storage.stage scope: %v", err)
		return nil, nil, err
	default:
		return nil, nil, err
	}
	r := &upstreamRequest{lifetime: lifetimes, waitingSeen: make(map[string]time.Time, len(lifetimes))}
	for _, f := range req.Files {
		r.paths = append(r.paths, f.Path)
		r.waitingSeen[f.Path] = submitted
	}
	b.mu.Lock()
	b.requests[resp.RequestID] = r
	b.mu.Unlock()
	if ep.Events && !b.opts.DisableEvents {
		b.follow(c, resp.RequestID)
	}
	return []string{resp.RequestID}, nil, nil
}

// refusedForGood reports whether an answer refuses a request for what it
// asks, rather than for the time being or for who asks.
func refusedForGood(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusRequestEntityTooLarge:
		return false
	}
	return status >= 400 && status < 500
}

// follow starts following an upstream request's event stream, if there is
// room for another.
func (b *TapeRESTBackend) follow(c *archive.TapeRESTClient, id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.requests[id]
	if r == nil || r.following || r.done || b.following >= maxFollowers || b.ctx.Err() != nil {
		return
	}
	r.following = true
	b.following++
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		_, err := c.Follow(b.ctx, id, func(st *archive.StageStatus) { b.observe(id, st, true) })
		b.mu.Lock()
		defer b.mu.Unlock()
		b.following--
		r.following = false
		if err != nil {
			// What it last said may be stale now.
			r.status = nil
			if b.ctx.Err() == nil {
				log.Debugf("Archive: stopped following upstream request %s: %v", id, err)
			}
		}
	}()
}

// observe records what the upstream says of one of its requests, and tells
// the service if it came by an event stream.  It returns the status with the
// paths the backend sent, and whether the request has files still to finish.
func (b *TapeRESTBackend) observe(id string, st *archive.StageStatus, live bool) (*archive.StageStatus, bool) {
	now := b.now()
	b.mu.Lock()
	r := b.requests[id]
	if r == nil && live {
		// Forgotten while its events were followed.
		b.mu.Unlock()
		return st, false
	}
	if r == nil {
		r = &upstreamRequest{lifetime: map[string]time.Duration{}, waitingSeen: map[string]time.Time{}}
		b.requests[id] = r
	}
	st = ownPaths(r, st)
	done := true
	for _, f := range st.Files {
		if f.State != archive.StateCompleted {
			r.waitingSeen[f.Path] = now
		} else if live && r.status != nil {
			// Learnt as it happened, give or take the stream's delay.
			if prev := statusOf(r.status, f.Path); prev != nil && prev.State != archive.StateCompleted {
				r.waitingSeen[f.Path] = now.Add(-eventSkew)
			}
		}
		done = done && f.State.Terminal()
	}
	r.done = done
	var notify func()
	if live {
		r.status = st
		notify = b.notify
	}
	b.mu.Unlock()
	if notify != nil {
		notify()
	}
	return st, !done
}

// ownPaths returns a copy of a status of r, with its files' paths written as
// the backend sent them: an upstream may write them in a form of its own,
// and list them in an order of its own.
func ownPaths(r *upstreamRequest, st *archive.StageStatus) *archive.StageStatus {
	copied := *st
	copied.Files = append([]archive.StageFileStatus(nil), st.Files...)
	if len(r.paths) == 0 {
		return &copied
	}
	answered := make([]string, len(copied.Files))
	for i, f := range copied.Files {
		answered[i] = f.Path
	}
	for i, at := range archive.MatchPaths(r.paths, answered) {
		if at >= 0 {
			copied.Files[i].Path = r.paths[at]
		}
	}
	return &copied
}

func statusOf(st *archive.StageStatus, up string) *archive.StageFileStatus {
	for i := range st.Files {
		if st.Files[i].Path == up {
			return &st.Files[i]
		}
	}
	return nil
}

// RecallStatus implements Backend, from the upstream requests' event
// streams where they are followed and by asking the upstream otherwise.
func (b *TapeRESTBackend) RecallStatus(ctx context.Context, ref string, paths []string) ([]RecallStatus, error) {
	c, ep, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]archive.StageFileStatus{}
	unsure := false
	var gone []string
	for _, id := range decodeRef(ref) {
		b.mu.Lock()
		var st *archive.StageStatus
		if r := b.requests[id]; r != nil && r.status != nil {
			st = r.status
		}
		b.mu.Unlock()
		if st == nil {
			fetched, err := c.Status(ctx, id)
			var te *archive.TapeRESTError
			switch {
			case errors.As(err, &te) && te.Status == http.StatusNotFound:
				// The upstream has forgotten it.
				gone = append(gone, id)
				continue
			case err != nil:
				log.Debugf("Archive: reading upstream request %s: %v", id, err)
				unsure = true
				continue
			}
			own, pending := b.observe(id, fetched, false)
			if pending && ep.Events && !b.opts.DisableEvents {
				// A request made before a restart, perhaps.
				b.follow(c, id)
			}
			st = own
		}
		for _, f := range st.Files {
			known[f.Path] = f
		}
	}
	if len(gone) > 0 {
		b.mu.Lock()
		for _, id := range gone {
			delete(b.requests, id)
		}
		b.mu.Unlock()
	}

	out := make([]RecallStatus, len(paths))
	for i, p := range paths {
		up := b.UpstreamPath(p)
		f, ok := known[up]
		out[i] = RecallStatus{Path: p}
		switch {
		case !ok && unsure:
			out[i].Progress = RecallUnknown
		case !ok:
			// In no request the upstream remembers.
			out[i].Progress = RecallStopped
		case f.State == archive.StateCompleted:
			out[i].Progress = RecallOnline
			out[i].OnlineUntil = b.pinned(ref, up)
		case f.State == archive.StateFailed, f.State == archive.StateCancelled:
			// Tape failures are often passing ones; the service tries a
			// few times before it gives up.
			out[i].Progress = RecallStopped
			out[i].Error = f.Error
			if f.State == archive.StateCancelled {
				out[i].Error = "the archive cancelled the recall"
			}
		default:
			out[i].Progress = RecallInProgress
		}
	}
	b.onlineForGood(ctx, known, out)
	b.tidy(ctx, c, decodeRef(ref))
	return out, nil
}

// onlineForGood finds, among the recalls the upstream failed, the objects it
// will never put on tape: those still online with no archive copy, as a
// fresh look, not a remembered one, shows.  They have nothing to be evicted
// to, so they are online for good.  dCache fails stages of such files
// ("Cannot stage DISK only files"), as the Tape REST specification says a
// server should for files it would not store on tape.
func (b *TapeRESTBackend) onlineForGood(ctx context.Context, known map[string]archive.StageFileStatus, out []RecallStatus) {
	var ups []string
	for i := range out {
		up := b.UpstreamPath(out[i].Path)
		if f, ok := known[up]; ok && f.State == archive.StateFailed {
			ups = append(ups, up)
		}
	}
	if len(ups) == 0 {
		return
	}
	got, err := b.lookup(ctx, ups)
	if err != nil {
		// The recalls stay stopped, and are tried again.
		log.Debugf("Archive: looking up %d objects whose recalls failed: %v", len(ups), err)
		return
	}
	now := b.now()
	for i := range out {
		up := b.UpstreamPath(out[i].Path)
		r, ok := got[up]
		if !ok || r.err != nil {
			continue
		}
		b.loc.put(up, r.loc, now.Add(b.opts.LocalityTTL))
		if r.loc.Online && !r.loc.Nearline {
			out[i] = RecallStatus{Path: out[i].Path, Progress: RecallOnline}
		}
	}
}

// pinned records that an upstream request of the batch ref pins an object,
// and returns the earliest the pin may end.
func (b *TapeRESTBackend) pinned(ref, up string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	var until time.Time
	for _, id := range decodeRef(ref) {
		r := b.requests[id]
		if r == nil {
			continue
		}
		lifetime, ok := r.lifetime[up]
		if !ok {
			// A request made before a restart: its lifetime is unknown,
			// so the pin is taken to end now, and the service stages
			// the object again.
			continue
		}
		end := r.waitingSeen[up].Add(lifetime)
		if b.pins[up] == nil {
			b.pins[up] = map[string]time.Time{}
		}
		b.pins[up][id] = end
		until = end
	}
	if until.IsZero() {
		until = b.now()
	}
	b.loc.put(up, archive.LocalityOnlineNearline, b.now().Add(b.opts.LocalityTTL))
	return until
}

// tidy forgets pins that have certainly ended, and deletes those of the
// given upstream requests that are finished and pin nothing.  Only requests
// whose outcome the service has been told are given, so that a request is
// never deleted before the service has learnt that it completed.
func (b *TapeRESTBackend) tidy(ctx context.Context, c *archive.TapeRESTClient, ids []string) {
	now := b.now()
	b.mu.Lock()
	for up, byID := range b.pins {
		for id, end := range byID {
			if end.Before(now) {
				delete(byID, id)
			}
		}
		if len(byID) == 0 {
			delete(b.pins, up)
		}
	}
	var finished []string
	for _, id := range ids {
		if r := b.requests[id]; r != nil && r.done && !r.following && !b.pinsHeldBy(id) {
			finished = append(finished, id)
			delete(b.requests, id)
		}
	}
	b.mu.Unlock()
	for _, id := range finished {
		if err := c.Delete(ctx, id); err != nil {
			log.Debugf("Archive: deleting finished upstream request %s: %v", id, err)
		}
	}
}

// pinsHeldBy reports whether an upstream request holds any pin the origin
// has not released.  b.mu must be held.
func (b *TapeRESTBackend) pinsHeldBy(id string) bool {
	for _, byID := range b.pins {
		if _, ok := byID[id]; ok {
			return true
		}
	}
	return false
}

// CancelRecalls implements Backend.  Anything already staged is released
// too, since nothing will pin it.
func (b *TapeRESTBackend) CancelRecalls(ctx context.Context, ref string, paths []string) error {
	c, _, err := b.connect(ctx)
	if err != nil {
		return err
	}
	ups := make(map[string]bool, len(paths))
	for _, p := range paths {
		ups[b.UpstreamPath(p)] = true
	}
	var errs []error
	for _, id := range decodeRef(ref) {
		mine, err := b.pathsOf(ctx, c, id, ups)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(mine) == 0 {
			continue
		}
		if err := c.Cancel(ctx, id, mine); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := c.Release(ctx, id, mine); err != nil {
			log.Debugf("Archive: releasing cancelled files of upstream request %s: %v", id, err)
		}
		if b.cancelled(id, mine) {
			// Nothing polls a request whose recalls are all cancelled, so
			// it is deleted now.
			if err := c.Delete(ctx, id); err != nil {
				log.Debugf("Archive: deleting cancelled upstream request %s: %v", id, err)
			}
		}
	}
	return errors.Join(errs...)
}

// cancelled records that the origin cancelled some paths of an upstream
// request, dropping their pins.  When the origin wants nothing more of the
// request, it forgets it and reports true.
func (b *TapeRESTBackend) cancelled(id string, ups []string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, up := range ups {
		delete(b.pins[up], id)
		if len(b.pins[up]) == 0 {
			delete(b.pins, up)
		}
	}
	r := b.requests[id]
	if r == nil || len(r.paths) == 0 {
		// Made before a restart: what else it holds is unknown.
		return false
	}
	if r.cancelled == nil {
		r.cancelled = map[string]bool{}
	}
	for _, up := range ups {
		r.cancelled[up] = true
	}
	for _, up := range r.paths {
		if !r.cancelled[up] {
			return false
		}
	}
	if b.pinsHeldBy(id) {
		return false
	}
	delete(b.requests, id)
	return true
}

// pathsOf returns the paths among want that an upstream request holds,
// asking the upstream if the backend does not know the request.
func (b *TapeRESTBackend) pathsOf(ctx context.Context, c *archive.TapeRESTClient, id string, want map[string]bool) ([]string, error) {
	b.mu.Lock()
	r := b.requests[id]
	var have []string
	if r != nil && len(r.lifetime) > 0 {
		for up := range r.lifetime {
			have = append(have, up)
		}
	}
	b.mu.Unlock()
	if r == nil || len(have) == 0 {
		st, err := c.Status(ctx, id)
		var te *archive.TapeRESTError
		if errors.As(err, &te) && te.Status == http.StatusNotFound {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		for _, f := range st.Files {
			have = append(have, f.Path)
		}
	}
	var out []string
	for _, up := range have {
		if want[up] {
			out = append(out, up)
		}
	}
	return out, nil
}

// Release implements Backend, releasing the upstream pins the backend holds
// on the objects.  Pins it does not know of, as after a restart, end with
// their lifetimes.
func (b *TapeRESTBackend) Release(ctx context.Context, paths []string) error {
	byID := map[string][]string{}
	b.mu.Lock()
	for _, p := range paths {
		up := b.UpstreamPath(p)
		for id := range b.pins[up] {
			byID[id] = append(byID[id], up)
		}
		delete(b.pins, up)
		b.loc.forget(up)
	}
	b.mu.Unlock()
	if len(byID) == 0 {
		return nil
	}
	c, _, err := b.connect(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for id, ups := range byID {
		if err := c.Release(ctx, id, ups); err != nil {
			errs = append(errs, fmt.Errorf("upstream request %s: %w", id, err))
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	b.tidy(ctx, c, ids)
	return errors.Join(errs...)
}

var (
	_ Backend          = (*TapeRESTBackend)(nil)
	_ ProgressNotifier = (*TapeRESTBackend)(nil)
)

// localityCache remembers localities for a short while, and has concurrent
// lookups of one object share a call.
type localityCache struct {
	mu      sync.Mutex
	entries map[string]localityEntry
	calls   map[string]*localityCall
}

type localityEntry struct {
	loc     archive.Locality
	expires time.Time
}

type localityCall struct {
	done chan struct{}
	loc  archive.Locality
	err  error
}

func (c *localityCache) fresh(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return ok && now.Before(e.expires)
}

func (c *localityCache) put(key string, loc archive.Locality, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(key, loc, expires)
}

func (c *localityCache) putLocked(key string, loc archive.Locality, expires time.Time) {
	if len(c.entries) >= maxLocalities {
		// Entries live for seconds, so starting afresh costs little.
		clear(c.entries)
	}
	c.entries[key] = localityEntry{loc: loc, expires: expires}
}

func (c *localityCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

// get returns the remembered locality of key, or looks it up.  Only
// successful lookups are remembered.  Concurrent
// lookups of one key share the first one's call, which therefore runs on
// past the first caller's leaving, for at most a minute.
func (c *localityCache) get(ctx context.Context, key string, now func() time.Time, ttl time.Duration,
	lookup func(context.Context) (archive.Locality, error)) (archive.Locality, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now().Before(e.expires) {
		c.mu.Unlock()
		return e.loc, nil
	}
	call := c.calls[key]
	if call == nil {
		call = &localityCall{done: make(chan struct{})}
		c.calls[key] = call
		go func() {
			lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			loc, err := lookup(lctx)
			c.mu.Lock()
			defer c.mu.Unlock()
			call.loc, call.err = loc, err
			delete(c.calls, key)
			if err == nil {
				c.putLocked(key, loc, now().Add(ttl))
			}
			close(call.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.loc, call.err
	case <-ctx.Done():
		return archive.Locality{}, ctx.Err()
	}
}
