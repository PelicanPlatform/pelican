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

// Package origin_archive is the origin's archive service: stage requests,
// pins and their quotas, recalls from archival storage, and the WLCG Tape
// REST API in front of them.  See docs/archival-storage-design.md.
//
// The service holds all client-facing state -- requests, pins, capabilities,
// quotas and recalls in flight -- in the server database.  A Backend sees only
// batches of objects to recall, which keeps backends simple, lets requests
// from different users share one recall, and makes the service the one place
// that enforces fairness.
package origin_archive

import (
	"context"
	"errors"

	"github.com/pelicanplatform/pelican/archive"
)

// ObjectInfo is what a backend knows about one object without reading it.
type ObjectInfo struct {
	Size     int64
	IsDir    bool
	Locality archive.Locality
}

// Capabilities says what a backend can do beyond the minimum.
type Capabilities struct {
	// Cancel is true when a recall in progress can be stopped.
	Cancel bool
	// ReleaseFreesSpace is true when releasing a pin lets the backend drop
	// the online copy early; otherwise a release only drops the pin.
	ReleaseFreesSpace bool
	// LifetimeIsDeadline is true when an online copy made by a recall
	// expires by itself, as an S3 restore does.  An object already online
	// is then recalled again, so that its online copy outlives the pin.
	LifetimeIsDeadline bool
}

// RecallSpec asks for one object to be brought online.
type RecallSpec struct {
	// Path is the object's path within its export.
	Path string
	// PinLifetime is how long the online copy is needed, in seconds.
	PinLifetimeSeconds int64
	// Hints are opaque to the service; keys beginning "pelican." are
	// Pelican's own.
	Hints map[string]string
}

// RecallProgress is where a recall stands.
type RecallProgress int

const (
	// RecallInProgress means the backend is still working on the object.
	RecallInProgress RecallProgress = iota
	// RecallOnline means the object is online.
	RecallOnline
	// RecallStopped means the backend is not working on the object and it
	// is not online: the recall was lost or failed silently.  The service
	// submits it again a bounded number of times.
	RecallStopped
	// RecallFailed means the recall failed and will not succeed if retried.
	RecallFailed
)

// RecallStatus is the progress of the recall of one object.
type RecallStatus struct {
	Path     string
	Progress RecallProgress
	// Error explains a failure, for the client.
	Error string
}

// Backend is an archive system behind an export.  All paths are relative to
// the export.  Implementations must be safe for concurrent use.
type Backend interface {
	Capabilities() Capabilities
	// Stat describes an object without reading it, returning an error
	// satisfying errors.Is(err, fs.ErrNotExist) when there is none.
	Stat(ctx context.Context, path string) (ObjectInfo, error)
	// ValidateHints refuses hints the backend would reject, such as a
	// restore tier the export does not allow, so that a request carrying
	// them fails when submitted rather than when recalled.
	ValidateHints(hints map[string]string) error
	// SubmitRecalls hands the backend a batch, which it may order as it
	// likes.  It returns a reference for later calls, and the objects it
	// refused outright, each with Progress RecallFailed.  An error means
	// nothing was submitted.
	SubmitRecalls(ctx context.Context, batch []RecallSpec) (ref string, refused []RecallStatus, err error)
	// RecallStatus reports the progress of objects submitted under ref.
	RecallStatus(ctx context.Context, ref string, paths []string) ([]RecallStatus, error)
	// CancelRecalls stops recalls no request is waiting for any more.  It
	// is called only when Capabilities().Cancel is true.
	CancelRecalls(ctx context.Context, ref string, paths []string) error
	// Release tells the backend no pin holds these objects online any
	// more.  It is called only when Capabilities().ReleaseFreesSpace is
	// true.
	Release(ctx context.Context, paths []string) error
}

// ErrInvalidHint reports a hint the backend or the service refuses.
var ErrInvalidHint = errors.New("invalid archive hint")

// Hints Pelican defines.  Every other key beginning with the reserved prefix
// is refused, so that later versions can define more without colliding with
// what a site already sends.
const (
	reservedHintPrefix = "pelican."
	// HintRestoreTier selects an S3 restore tier: Bulk, Standard or
	// Expedited.
	HintRestoreTier = "pelican.restoreTier"
)

var knownPelicanHints = map[string]bool{
	HintRestoreTier: true,
}
