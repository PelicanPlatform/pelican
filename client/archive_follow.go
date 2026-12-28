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

package client

import (
	"bufio"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
)

const (
	// maxEventSize bounds one event.  The largest is the snapshot of a
	// request that names every object it may.
	maxEventSize = 64 << 20
	// maxReconnectDelay caps the wait between tries of an origin that does
	// not answer, and followGiveUp how long that may go on.  Staging takes
	// hours, so a restart of the origin should not end the wait.
	maxReconnectDelay = time.Minute
	followGiveUp      = 30 * time.Minute
)

// StageProgress counts the objects of one or more stage requests.  Those in
// none of its other counts are still waiting.
type StageProgress struct {
	Total, Online, Failed, Cancelled int
}

// Waiting is the number of objects yet to be staged.
func (p StageProgress) Waiting() int {
	return p.Total - p.Online - p.Failed - p.Cancelled
}

// Add counts a request's files.
func (p *StageProgress) Add(st *archive.StageStatus) {
	if st == nil {
		return
	}
	p.Total += len(st.Files)
	for _, f := range st.Files {
		switch f.State {
		case archive.StateCompleted:
			p.Online++
		case archive.StateFailed:
			p.Failed++
		case archive.StateCancelled:
			p.Cancelled++
		}
	}
}

// Follow waits until no file of a stage request will change further, and
// returns its final status.  It calls changed, if that is not nil, when it
// first learns the request's state and at each change; the status it passes is
// valid only during the call.
//
// It rides out lost connections and restarts of the origin.
func (ac *ArchiveClient) Follow(ctx context.Context, req ArchiveRequest, changed func(*archive.StageStatus)) (*archive.StageStatus, error) {
	if changed == nil {
		changed = func(*archive.StageStatus) {}
	}
	s := &eventStream{ac: ac, req: req, changed: changed}
	delay := ac.reconnectDelay
	lastHeard := time.Now()
	for {
		heard, status, err := s.read(ctx)
		if s.complete {
			return s.status, nil
		}
		if ctx.Err() != nil {
			return s.status, ctx.Err()
		}
		switch {
		case errors.Is(err, errBadEvents), errors.Is(err, errCannotFollow):
			// Connecting again would only bring the same.
			return s.status, err
		case heard:
			delay = ac.reconnectDelay
			lastHeard = time.Now()
		case s.status == nil && (status == http.StatusNotFound || status == http.StatusMethodNotAllowed):
			// Either there is no such request, or the origin does not
			// offer events.  Asking for the request's status tells which.
			return ac.poll(ctx, req, changed)
		case status == http.StatusTooManyRequests || status == http.StatusNoContent:
			// The request has as many watchers as it may, or has no
			// more events to send; either way, its status says the rest.
			return ac.poll(ctx, req, changed)
		case status != http.StatusOK && !IsRetryable(err):
			// A stream that was answered with http.StatusOK broke off.
			return s.status, errors.Wrap(err, "failed to follow the stage request")
		case time.Since(lastHeard) > followGiveUp:
			return s.status, errors.Wrap(err, "gave up following the stage request")
		}
		log.Debugf("Archival storage: reconnecting to the events of %s in %s: %v", req.URL, delay, err)
		if err := sleep(ctx, delay); err != nil {
			return s.status, err
		}
		delay = min(2*delay, maxReconnectDelay)
	}
}

// poll is Follow for an origin that does not offer events.  Like Follow, it
// rides out lost connections and restarts of the origin, trying again sooner
// than it would poll, until it has heard nothing for followGiveUp.
func (ac *ArchiveClient) poll(ctx context.Context, req ArchiveRequest, changed func(*archive.StageStatus)) (*archive.StageStatus, error) {
	var last *StageProgress
	lastHeard := time.Now()
	delay := ac.reconnectDelay
	for {
		st, err := ac.status(ctx, req)
		wait := ac.pollInterval
		switch {
		case err == nil:
			lastHeard = time.Now()
			delay = ac.reconnectDelay
			var p StageProgress
			p.Add(st)
			if last == nil || p != *last {
				changed(st)
				last = &p
			}
			if p.Waiting() == 0 {
				return st, nil
			}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !IsRetryable(err):
			return nil, err
		case time.Since(lastHeard) > followGiveUp:
			return nil, errors.Wrap(err, "gave up following the stage request")
		default:
			log.Debugf("Archival storage: asking again about %s in %s: %v", req.URL, delay, err)
			wait = min(delay, wait)
			delay = min(2*delay, maxReconnectDelay)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// eventStream reads a stage request's events, over as many connections as it
// takes, and keeps the request's state up to date with them.
type eventStream struct {
	ac      *ArchiveClient
	req     ArchiveRequest
	changed func(*archive.StageStatus)

	status   *archive.StageStatus
	index    map[string]int // of each path in status.Files
	lastID   string
	complete bool
}

var (
	// errBadEvents reports a stream that makes no sense.
	errBadEvents = errors.New("the origin sent events this client cannot use")
	// errCannotFollow reports that there is no credential to follow with.
	errCannotFollow = errors.New("cannot follow the stage request")
)

// read connects and reads events until the stream ends.  heard is true if any
// of the stream arrived, and otherwise status is the origin's answer, if any.
func (s *eventStream) read(ctx context.Context) (heard bool, status int, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	header := map[string]string{"Accept": "text/event-stream"}
	if s.lastID != "" {
		header["Last-Event-ID"] = s.lastID
	}
	// A token, unlike a capability, may have expired since the last time.
	credential, err := s.ac.credential(ctx, s.req)
	if err != nil {
		return false, 0, fmt.Errorf("%w: %w", errCannotFollow, err)
	}
	resp, err := s.ac.send(ctx, http.MethodGet, s.req.URL+"/events", credential, nil, header)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, resp.StatusCode, archiveError(resp)
	}

	// The origin sends a comment now and then when it has nothing else to
	// say, so silence means the connection is dead.
	idle := time.AfterFunc(s.ac.idleTimeout, cancel)
	defer idle.Stop()

	r := bufio.NewReader(resp.Body)
	var event, id string
	var data strings.Builder
	for {
		line, err := readLine(r, maxEventSize-data.Len())
		if err != nil {
			return heard, resp.StatusCode, err
		}
		heard = true
		idle.Reset(s.ac.idleTimeout)
		if line == "" {
			if data.Len() > 0 {
				if err := s.apply(event, data.String()); err != nil {
					return true, resp.StatusCode, err
				}
				if id != "" {
					s.lastID = id
				}
				if s.complete {
					return true, resp.StatusCode, nil
				}
			}
			event, id = "", ""
			data.Reset()
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event = value
		case "id":
			id = value
		case "data":
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(value)
		}
	}
}

// readLine reads a line of at most limit bytes, without its ending.
func readLine(r *bufio.Reader, limit int) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > limit {
			return "", errors.Wrap(errBadEvents, "an event is too large")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		return strings.TrimRight(string(line), "\r\n"), nil
	}
}

// apply brings the request's state up to date with an event.
func (s *eventStream) apply(event, data string) error {
	switch event {
	case archive.EventSnapshot:
		var st archive.StageStatus
		if err := json.Unmarshal([]byte(data), &st); err != nil {
			return errors.Wrap(errBadEvents, err.Error())
		}
		s.status = &st
		s.index = make(map[string]int, len(st.Files))
		for i, f := range st.Files {
			s.index[f.Path] = i
		}
		s.changed(s.status)
	case archive.EventFile:
		var f archive.StageFileStatus
		if err := json.Unmarshal([]byte(data), &f); err != nil {
			return errors.Wrap(errBadEvents, err.Error())
		}
		if i, ok := s.index[f.Path]; ok {
			s.status.Files[i] = f
			s.changed(s.status)
		}
	case archive.EventComplete:
		var c archive.StageComplete
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return errors.Wrap(errBadEvents, err.Error())
		}
		if s.status == nil {
			return errors.Wrap(errBadEvents, "it ended a request it had not described")
		}
		s.status.CompletedAt = &c.CompletedAt
		s.complete = true
	}
	return nil
}

// FollowAll follows several stage requests at once and returns their final
// statuses, in the same order.  It calls report, if that is not nil, as their
// combined progress changes, never twice at once.  It stops following them all
// when it fails to follow one.
func (ac *ArchiveClient) FollowAll(ctx context.Context, reqs []ArchiveRequest, report func(StageProgress)) ([]*archive.StageStatus, error) {
	out, _, err := ac.followAll(ctx, reqs, report, true)
	return out, err
}

// followAll is FollowAll, also returning the error of following each request.
// Unless stopOnError is true, failing to follow one request does not stop the
// others.  err is the first failure, or the cancellation of ctx.
func (ac *ArchiveClient) followAll(ctx context.Context, reqs []ArchiveRequest, report func(StageProgress), stopOnError bool) (out []*archive.StageStatus, errs []error, err error) {
	out = make([]*archive.StageStatus, len(reqs))
	errs = make([]error, len(reqs))
	followCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	each := make([]StageProgress, len(reqs))
	var last StageProgress
	var wg sync.WaitGroup
	for i, req := range reqs {
		wg.Go(func() {
			st, ferr := ac.Follow(followCtx, req, func(st *archive.StageStatus) {
				mu.Lock()
				defer mu.Unlock()
				each[i] = StageProgress{}
				each[i].Add(st)
				var sum StageProgress
				for _, p := range each {
					sum.Total += p.Total
					sum.Online += p.Online
					sum.Failed += p.Failed
					sum.Cancelled += p.Cancelled
				}
				if report != nil && sum != last {
					last = sum
					report(sum)
				}
			})
			mu.Lock()
			defer mu.Unlock()
			out[i], errs[i] = st, ferr
			if ferr != nil && err == nil && followCtx.Err() == nil {
				err = ferr
				if stopOnError {
					cancel()
				}
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return out, errs, err
}

// stageForDownload stages whichever of some download sources are nearline and
// not online, with everything beneath them if recursive is true, and waits
// until they can be read.  It returns the requests that hold them online,
// which the caller should delete once it has read them.  It returns none if
// there was nothing to stage.  It is what WithStage does for a job.
//
// Staging only spares the download a wait, so whatever stops an object being
// staged, from failing to find its origin to the origin refusing to stage it,
// is logged and otherwise left for the download, so that it does not stop the
// rest.  The only error is the cancellation of ctx, when it deletes the
// requests it had made, so that nothing it is no longer waiting for is held
// online.
func (ac *ArchiveClient) stageForDownload(ctx context.Context, sources []string, recursive bool, opts StageOptions, report func(StageProgress)) (reqs []ArchiveRequest, err error) {
	defer func() {
		if err != nil {
			_ = ac.deleteAbandoned(ctx, reqs)
			reqs = nil
		}
	}()
	notStaging := func(what string, err error) {
		log.Warningf("Not bringing %s online first: %v", what, err)
	}
	objects := sources
	if recursive {
		objects = nil
		for _, source := range sources {
			found, err := ac.expand(ctx, []string{source})
			if ctx.Err() != nil {
				return nil, ctx.Err()
			} else if err != nil {
				notStaging(source, err)
			}
			objects = append(objects, found...)
		}
	}
	groups, err := ac.group(ctx, objects, notStaging)
	if err != nil {
		return nil, err
	}
	var nearline []*archiveGroup
	for _, g := range groups {
		if g.endpoint == nil {
			// Nothing there is archived.
			continue
		}
		info, err := ac.infoOf(ctx, []*archiveGroup{g})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		} else if err != nil {
			notStaging(describeObjects(g.objects), err)
			continue
		}
		wanted := *g
		wanted.objects = nil
		for _, o := range g.objects {
			// Objects already online are left alone: staging needs a
			// permission that reading them does not.
			if i := info[o.name]; i.Err != nil {
				notStaging(o.name, i.Err)
			} else if i.Locality.Nearline && !i.Locality.Online {
				wanted.objects = append(wanted.objects, o)
			}
		}
		if len(wanted.objects) > 0 {
			nearline = append(nearline, &wanted)
		}
	}
	for _, g := range nearline {
		made, err := ac.stageGroups(ctx, []*archiveGroup{g}, opts)
		reqs = append(reqs, made...)
		if ctx.Err() != nil {
			return reqs, ctx.Err()
		} else if err != nil {
			notStaging(describeObjects(g.objects), err)
		}
	}
	if len(reqs) == 0 {
		return nil, nil
	}
	statuses, errs, err := ac.followAll(ctx, reqs, report, false)
	if ctx.Err() != nil {
		return reqs, err
	}
	for i, st := range statuses {
		if errs[i] != nil {
			log.Warningf("Stopped waiting for objects to come online: %v", errs[i])
			continue
		}
		for _, f := range st.Files {
			if f.State != archive.StateCompleted {
				log.Warningf("%s was not staged: %s", f.Path, stageOutcome(f))
			}
		}
	}
	return reqs, nil
}

// abandonedDeleteTimeout bounds deleting requests no longer wanted, once the
// wait for them has been called off.
const abandonedDeleteTimeout = 30 * time.Second

// deleteAbandoned deletes stage requests, whether or not ctx is done, taking
// at most abandonedDeleteTimeout, and names those it cannot.  It returns the
// failures, joined.
func (ac *ArchiveClient) deleteAbandoned(ctx context.Context, reqs []ArchiveRequest) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonedDeleteTimeout)
	defer cancel()
	var errs []error
	for _, r := range reqs {
		if err := ac.Delete(ctx, r); err != nil {
			log.Warningf("Failed to delete the stage request %s, whose objects stay online for their lifetime: %v", r.URL, err)
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

func stageOutcome(f archive.StageFileStatus) string {
	if f.Error != "" {
		return f.Error
	}
	return strings.ToLower(string(f.State))
}

// expand lists the objects beneath each source, leaving out empty ones, which
// have no data to stage.
func (ac *ArchiveClient) expand(ctx context.Context, sources []string) ([]string, error) {
	var objects []string
	options := append(append([]TransferOption{}, ac.options...), WithRecursive(true))
	for _, source := range sources {
		base, err := ParseRemoteAsPUrl(ctx, source)
		if err != nil {
			return nil, err
		}
		err = ac.te.Walk(ctx, source, func(info FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsCollection && info.Size > 0 {
				u := *base
				u.Path, u.RawQuery = info.Name, ""
				objects = append(objects, u.GetRawUrl().String())
			}
			return nil
		}, options...)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to list %s", source)
		}
	}
	return objects, nil
}
