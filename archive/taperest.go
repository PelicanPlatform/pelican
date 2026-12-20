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

package archive

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

// The WLCG Tape REST API, version 1, as Pelican serves it.  These are the
// wire shapes only; field names follow the specification, so the tape-specific
// ones (diskLifetime, DISK, TAPE) stay confined to this file and to
// Locality.TapeREST.

// TapeRESTDiscoveryPath is where a server publishes its Tape REST endpoints.
const TapeRESTDiscoveryPath = "/.well-known/wlcg-tape-rest-api"

// FileState is the state of one file in a stage request.
type FileState string

const (
	StateSubmitted FileState = "SUBMITTED"
	StateStarted   FileState = "STARTED"
	StateCompleted FileState = "COMPLETED"
	StateFailed    FileState = "FAILED"
	StateCancelled FileState = "CANCELLED"
)

// Terminal reports whether a file in this state will change no further.
func (s FileState) Terminal() bool {
	switch s {
	case StateCompleted, StateFailed, StateCancelled:
		return true
	}
	return false
}

// TapeRESTDiscovery is the document at TapeRESTDiscoveryPath.
type TapeRESTDiscovery struct {
	Sitename    string                      `json:"sitename"`
	Description string                      `json:"description,omitempty"`
	Endpoints   []TapeRESTDiscoveryEndpoint `json:"endpoints"`
}

// TapeRESTDiscoveryEndpoint is one API version a server offers.
type TapeRESTDiscoveryEndpoint struct {
	URI      string         `json:"uri"`
	Version  string         `json:"version"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// StageRequest is the body of POST stage.
type StageRequest struct {
	Files []StageRequestFile `json:"files"`
}

// StageRequestFile is one file of a stage request.
type StageRequestFile struct {
	Path string `json:"path"`
	// DiskLifetime is an ISO 8601 duration: how long the online copy is
	// needed.  Pelican calls this the pin lifetime.
	DiskLifetime string `json:"diskLifetime,omitempty"`
	// TargetedMetadata is keyed by site name; an endpoint uses only its own
	// entry.
	TargetedMetadata map[string]json.RawMessage `json:"targetedMetadata,omitempty"`
}

// StageResponse is the body of a 201 answer to POST stage.
type StageResponse struct {
	RequestID string `json:"requestId"`
	// Capability is Pelican's addition: a secret that by itself authorizes
	// managing the request.  See NewManageCapability.
	Capability string `json:"capability,omitempty"`
}

// StageStatus is the body of GET stage/{id}.  Times are seconds since the
// epoch.
type StageStatus struct {
	ID          string            `json:"id"`
	CreatedAt   int64             `json:"createdAt"`
	StartedAt   *int64            `json:"startedAt,omitempty"`
	CompletedAt *int64            `json:"completedAt,omitempty"`
	Files       []StageFileStatus `json:"files"`
}

// StageFileStatus is one file of a StageStatus.  Pelican always reports
// State, never the specification's alternative onDisk, because State also
// reports failure and cancellation.  Other servers may send onDisk instead,
// which TapeRESTClient translates into a State.
type StageFileStatus struct {
	Path       string    `json:"path"`
	State      FileState `json:"state"`
	OnDisk     *bool     `json:"onDisk,omitempty"`
	Error      string    `json:"error,omitempty"`
	StartedAt  *int64    `json:"startedAt,omitempty"`
	FinishedAt *int64    `json:"finishedAt,omitempty"`
}

// PathsRequest is the body of POST stage/{id}/cancel, POST release/{id} and
// POST archiveinfo.
type PathsRequest struct {
	Paths []string `json:"paths"`
}

// ArchiveInfoEntry is one element of the answer to POST archiveinfo.  Locality
// is in Tape REST's vocabulary; see Locality.TapeREST.
type ArchiveInfoEntry struct {
	Path     string `json:"path"`
	Locality string `json:"locality,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Problem is an RFC 7807 (RFC 9457) problem document, which Tape REST uses
// for errors and Pelican uses for archive errors generally.
type Problem struct {
	Type   string `json:"type,omitempty"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	// SourceStatus, an extension member, is the status with which a
	// third-party copy's source answered the destination's GET, on the
	// destination's answer to a copy that the source refused.
	SourceStatus int `json:"sourceStatus,omitempty"`
}

// ProblemContentType is the media type of a Problem.
const ProblemContentType = "application/problem+json"

// WriteProblem answers a request with a problem document.  An answer of 429
// or 503 also asks the client to wait a minute before it tries again.
func WriteProblem(w http.ResponseWriter, p Problem) {
	body, _ := json.Marshal(p)
	w.Header().Set("Content-Type", ProblemContentType)
	if p.Status == http.StatusTooManyRequests || p.Status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(p.Status)
	_, _ = w.Write(body)
}

// The events of a stage request's event stream, GET stage/{id}/events, which
// is Pelican's addition.  The stream's event IDs are the request's sequence
// numbers: a client that reconnects with Last-Event-ID gets later changes only.
const (
	// EventSnapshot opens a stream; its data is a StageStatus.
	EventSnapshot = "snapshot"
	// EventFile reports a file's new state; its data is a StageFileStatus.
	EventFile = "file"
	// EventComplete ends a stream, once no file will change further; its
	// data is a StageComplete.
	EventComplete = "complete"
)

// StageComplete is the data of EventComplete.
type StageComplete struct {
	CompletedAt int64 `json:"completedAt"`
}

// FormatISO8601Duration writes a duration for ParseISO8601Duration, rounding a
// fraction of a second up.
func FormatISO8601Duration(d time.Duration) string {
	return fmt.Sprintf("PT%dS", int64((d+time.Second-1)/time.Second))
}

var iso8601Duration = regexp.MustCompile(`^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$`)

// maxISO8601Duration bounds what ParseISO8601Duration accepts, about 146
// years, well inside what a time.Duration can hold.
const maxISO8601Duration = time.Duration(1 << 62)

// ParseISO8601Duration parses the subset of ISO 8601 durations that names an
// exact length of time: weeks, days, hours, minutes and seconds, such as
// "P1D", "PT12H" or "P1DT30M".  Years and months are refused, since they have
// no fixed length, and so is a duration longer than about 146 years.
func ParseISO8601Duration(s string) (time.Duration, error) {
	invalid := fmt.Errorf("invalid ISO 8601 duration %q", s)
	m := iso8601Duration.FindStringSubmatch(s)
	if m == nil || s == "P" || s == "PT" || (len(s) > 0 && s[len(s)-1] == 'T') {
		return 0, invalid
	}
	// Each part, and the running sum, stays within maxISO8601Duration, so
	// nothing overflows.
	var d time.Duration
	add := func(part time.Duration) bool {
		if part > maxISO8601Duration-d {
			return false
		}
		d += part
		return true
	}
	units := []time.Duration{7 * 24 * time.Hour, 24 * time.Hour, time.Hour, time.Minute}
	for i, unit := range units {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.ParseInt(m[i+1], 10, 64)
		if err != nil || n > int64(maxISO8601Duration/unit) || !add(time.Duration(n)*unit) {
			return 0, invalid
		}
	}
	if m[5] != "" {
		secs, err := strconv.ParseFloat(m[5], 64)
		if err != nil || secs > float64(maxISO8601Duration)/float64(time.Second) ||
			!add(time.Duration(secs*float64(time.Second))) {
			return 0, invalid
		}
	}
	return d, nil
}
