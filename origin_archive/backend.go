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
	"fmt"
	"strings"
	"time"

	"github.com/pelicanplatform/pelican/archive"
)

// ObjectInfo is what a backend knows about one object without reading it.
type ObjectInfo struct {
	Size     int64
	IsDir    bool
	Locality archive.Locality
	// OnlineUntil is when the online copy will expire by itself, or zero if
	// it will not or the backend does not know.
	OnlineUntil time.Time
}

// Capabilities says what a backend can do beyond the minimum.
type Capabilities struct {
	// Cancel is true when a recall in progress can be stopped.
	Cancel bool
	// ReleaseFreesSpace is true when releasing a pin lets the backend drop
	// the online copy early; otherwise a release only drops the pin.
	ReleaseFreesSpace bool
	// RecallLasts is set when the online copy a recall makes lasts for a
	// fixed time, as an S3 restore's does, however soon its pins end.  It
	// gives that time for a pin of the given lifetime.  Cancelling or
	// releasing such a recall saves nothing, so it goes on counting against
	// quotas until then.
	RecallLasts func(pinLifetime time.Duration) time.Duration
}

// RecallSpec asks for one object to be brought online.
type RecallSpec struct {
	// Path is the object's path within its export.
	Path string
	// PinLifetimeSeconds is how long the online copy is needed.
	PinLifetimeSeconds int64
	// Hints are opaque to the service; keys beginning "pelican." are
	// Pelican's own.
	Hints map[string]string
	// AdmittedSize is the size the object was admitted at: the largest of
	// those of the files waiting for it, which is what their quotas were
	// charged.  A backend whose online copies the quotas must account for
	// may refuse a larger object.
	AdmittedSize int64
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
	// RecallUnknown means the backend could not say this time.  The service
	// asks again.
	RecallUnknown
	// RecallFailed means the recall failed and will not succeed if retried.
	RecallFailed
)

// RecallStatus is the progress of the recall of one object.
type RecallStatus struct {
	Path     string
	Progress RecallProgress
	// OnlineUntil is when the copy of an object that is online will expire;
	// see ObjectInfo.
	OnlineUntil time.Time
	// Error explains a failure, for the client.
	Error string
}

// Backend is an archive system behind an export.  All paths are relative to
// the export.  Implementations must be safe for concurrent use.
//
// Each call has a time limit (see Config.BackendTimeout), and must return
// soon after its context ends.  A call cut short may have done part of its
// work before it was, so submitting a recall that was already taken on must
// be harmless.
type Backend interface {
	Capabilities() Capabilities
	// Stat describes an object without reading it.  Its error is
	// fs.ErrNotExist when there is no such object and ErrUnavailable when
	// asking again later may help; any other is final, and is shown to the
	// client.
	Stat(ctx context.Context, path string) (ObjectInfo, error)
	// ValidateHints refuses hints the backend would reject, such as a
	// restore tier the export does not allow, so that a request carrying
	// them fails when submitted rather than when recalled.
	ValidateHints(hints map[string]string) error
	// SubmitRecalls hands the backend a batch, which it may order as it
	// likes.  It returns a reference for later calls, and the objects it did
	// not take on: those it refused outright, each with Progress
	// RecallFailed, and those it could not submit this time but may later,
	// each with Progress RecallUnknown.  The service fails the first and
	// submits the second again without counting an attempt.  An error means
	// the batch was not taken on, and the service will submit it again.
	SubmitRecalls(ctx context.Context, batch []RecallSpec) (ref string, declined []RecallStatus, err error)
	// RecallStatus reports the progress of objects submitted under ref.
	// Trouble with one object belongs in its status, not in the error, so
	// that it does not hold up the rest.
	RecallStatus(ctx context.Context, ref string, paths []string) ([]RecallStatus, error)
	// CancelRecalls stops recalls no request is waiting for any more.  It
	// is called only when Capabilities().Cancel is true.
	CancelRecalls(ctx context.Context, ref string, paths []string) error
	// Release tells the backend no pin holds these objects online any
	// more, because the pins were released or expired.  It is called only
	// when Capabilities().ReleaseFreesSpace is true.
	Release(ctx context.Context, paths []string) error
}

// StageStatter is a Backend that keeps an object it finds online until
// the service has recorded the pins on it.  The service looks objects up with
// StatToStage when it stages them, and with Stat for everything else, such as
// reporting their locality.
type StageStatter interface {
	// StatToStage is Stat, for an object being staged.
	StatToStage(ctx context.Context, path string) (ObjectInfo, error)
}

// statToStage looks up an object being staged.
func statToStage(ctx context.Context, b Backend, path string) (ObjectInfo, error) {
	if ss, ok := b.(StageStatter); ok {
		return ss.StatToStage(ctx, path)
	}
	return b.Stat(ctx, path)
}

// ProgressNotifier is a Backend that learns of the progress of recalls as it
// happens, as from an event stream.  The service gives it a function to call
// then, which has the service check the export's recalls at once rather than
// at its next poll.
type ProgressNotifier interface {
	SetProgressNotifier(notify func())
}

// ErrUnavailable reports that a backend could not be asked just now.
var ErrUnavailable = errors.New("archival storage is unavailable")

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

var knownPelicanHints = []string{HintRestoreTier}

// CanonicalHints spells Pelican's own hints as this package does, whatever
// their case, and refuses any it does not know.  Hints from configuration
// always need this, because configuration keys arrive in lower case.
func CanonicalHints(hints map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(hints))
	for k, v := range hints {
		if len(k) >= len(reservedHintPrefix) && strings.EqualFold(k[:len(reservedHintPrefix)], reservedHintPrefix) {
			known := false
			for _, name := range knownPelicanHints {
				if strings.EqualFold(k, name) {
					k, known = name, true
				}
			}
			if !known {
				return nil, fmt.Errorf("%w: %q is in the reserved %q namespace but is not defined", ErrInvalidHint, k, reservedHintPrefix)
			}
		}
		out[k] = v
	}
	return out, nil
}
