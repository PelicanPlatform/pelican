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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/metrics"
)

// stageEvents streams a request's progress as server-sent events: a snapshot
// of the request, then each file's changes, then its completion.  A client
// that reconnects with Last-Event-ID gets what it missed in place of the
// snapshot.
func (s *Service) stageEvents(c *gin.Context) {
	req, byOwner, ok := s.authorizeRequest(c, accessStatus)
	if !ok {
		return
	}
	// Only the owner's own streams count against the owner's share, so
	// that those who follow with a capability cannot use it up.
	charge := ""
	if byOwner {
		charge = req.UserID
	}
	// Watch before reading, so that no change falls between the two.
	changed, stop, err := s.engine.Watch(req.ID, charge, metrics.ArchiveWatcherEvents)
	if err != nil {
		fail(c, err)
		return
	}
	defer stop()

	since := lastEventID(c)
	p, err := s.engine.progress(req.ID, since)
	if err == nil && p.Status.CompletedAt != nil && since == completeEventID(p) {
		// The client saw the end before it reconnected.  204 is what tells
		// an EventSource to stop reconnecting.
		c.Status(http.StatusNoContent)
		return
	}
	if err == nil && since > p.Seq {
		// Not an ID this request has issued, so start afresh.
		since = -1
		p, err = s.engine.progress(req.ID, since)
	}
	if err != nil {
		fail(c, err)
		return
	}

	h := c.Writer.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // disable proxy buffering
	c.Writer.WriteHeader(http.StatusOK)

	if since < 0 {
		if !sendEvent(c, archive.EventSnapshot, p.Seq, p.Status) {
			return
		}
		p.Status.Files = nil // the snapshot had them
	}

	keepAlive := time.NewTicker(s.opts.KeepAlive)
	defer keepAlive.Stop()
	for {
		for i, f := range p.Status.Files {
			if !sendEvent(c, archive.EventFile, p.FileSeqs[i], f) {
				return
			}
		}
		if p.Status.CompletedAt != nil {
			sendEvent(c, archive.EventComplete, completeEventID(p), archive.StageComplete{CompletedAt: *p.Status.CompletedAt})
			return
		}
		since = p.Seq

		select {
		case <-c.Request.Context().Done():
			return
		case <-s.done:
			return
		case <-changed:
		case <-keepAlive.C:
			if !WriteWithin(c.Writer, func() error {
				_, err := fmt.Fprint(c.Writer, ": keepalive\n\n")
				return err
			}) {
				return
			}
		}
		if p, err = s.engine.progress(req.ID, since); err != nil {
			// The status line is long gone.  Ending the stream makes the
			// client reconnect, which reports the error properly: a 404
			// when the request has been deleted.
			if !errors.Is(err, ErrRequestNotFound) {
				log.Warnf("Archive API: ending the event stream of request %s: %v", req.ID, err)
			}
			return
		}
	}
}

// completeEventID is the ID of a finished request's complete event.  It is
// one past the last file event's, so that a client which missed only the end
// can be told it apart from one which saw it.
func completeEventID(p *requestProgress) int64 { return p.Seq + 1 }

// lastEventID is the sequence number a reconnecting client last saw, or -1.
func lastEventID(c *gin.Context) int64 {
	id, err := strconv.ParseInt(c.GetHeader("Last-Event-ID"), 10, 64)
	if err != nil || id < 0 {
		return -1
	}
	return id
}

// sendEvent writes one event, reporting whether the client is still there.
func sendEvent(c *gin.Context, kind string, id int64, data any) bool {
	encoded, err := json.Marshal(data) // never contains a newline
	if err != nil {
		log.Errorf("Archive API: encoding a %s event: %v", kind, err)
		return false
	}
	return WriteWithin(c.Writer, func() error {
		_, err := fmt.Fprintf(c.Writer, "id: %d\nevent: %s\ndata: %s\n\n", id, kind, encoded)
		return err
	})
}

// WriteTimeout is the longest a streamed response may take to send one
// message.  A client that has vanished without closing its connection would
// otherwise hold its handler in a write until TCP gave up on it.
const WriteTimeout = time.Minute

// WriteWithin runs write, which writes to w, and flushes, failing if that
// takes more than WriteTimeout.  It reports whether all went well.
//
// The deadline is lifted afterwards: on HTTP/2, one that passes while the
// response is idle ends the stream.
func WriteWithin(w http.ResponseWriter, write func() error) bool {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(WriteTimeout)) // not every writer supports one
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if err := write(); err != nil {
		return false
	}
	return rc.Flush() == nil
}
