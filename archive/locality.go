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

// Package archive holds the vocabulary Pelican uses for objects whose storage
// is not always online: tape, cloud archive tiers, and other nearline media.
//
// It is a leaf package -- it imports nothing from Pelican -- because both the
// origin, which reports locality, and the client, which acts on it, need the
// same words.  The design is in docs/archival-storage-design.md.
//
// The vocabulary is deliberately medium-neutral.  The WLCG Tape REST API calls
// the same states DISK and TAPE; those names appear only on that API's wire,
// through TapeREST and LocalityFromTapeREST, and nowhere else.
package archive

import (
	"errors"
	"fmt"
	"strings"
)

// Condition qualifies a Locality: whether the object's copies are what they
// normally are, or whether something exceptional is true of the object.
type Condition uint8

const (
	// ConditionNormal means the object's copies are as Locality's Online and
	// Nearline fields say.
	ConditionNormal Condition = iota
	// ConditionLost means no recoverable copy of the object exists.
	ConditionLost
	// ConditionUnavailable means the object's data is temporarily
	// unreachable, for example during hardware maintenance.
	ConditionUnavailable
	// ConditionEmpty means the object has no data: there is nothing to
	// archive and nothing to recall.
	ConditionEmpty
)

// Locality says where an object's data is.
//
// It is a set of copies plus a condition, so that "is there an archive copy?"
// is a field test rather than a comparison against several enumerated values.
// The zero value means "not reported": a backend that cannot tell leaves it
// alone, and nothing is said about the object.
type Locality struct {
	// Online is true when the object can be read now.
	Online bool
	// Nearline is true when an archive copy exists, which may have to be
	// recalled before it can be read.
	Nearline bool
	// Condition qualifies the copies; see Condition.
	Condition Condition
}

var (
	// LocalityOnline is an object that can be read now and has no archive
	// copy, or none the backend can report.
	LocalityOnline = Locality{Online: true}
	// LocalityNearline is an object that exists only as an archive copy and
	// must be recalled before it can be read.
	LocalityNearline = Locality{Nearline: true}
	// LocalityOnlineNearline is an object that can be read now and also has
	// an archive copy.
	LocalityOnlineNearline = Locality{Online: true, Nearline: true}
	// LocalityLost is an object with no recoverable copy.
	LocalityLost = Locality{Condition: ConditionLost}
	// LocalityUnavailable is an object whose data is temporarily unreachable.
	LocalityUnavailable = Locality{Condition: ConditionUnavailable}
	// LocalityEmpty is a zero-length object.
	LocalityEmpty = Locality{Condition: ConditionEmpty}
)

// Wire forms of the locality terms, as they appear in the X-Pelican-Locality
// header and the WebDAV locality property.
const (
	termOnline      = "online"
	termNearline    = "nearline"
	termLost        = "lost"
	termUnavailable = "unavailable"
	termEmpty       = "empty"
)

// ErrInvalidLocality is returned when a locality string cannot be parsed.
var ErrInvalidLocality = errors.New("invalid locality")

// Known reports whether the locality was reported at all.
func (l Locality) Known() bool {
	return l != Locality{}
}

// Readable reports whether a read of the object can be served now.  An empty
// object is readable: there is nothing to recall.
func (l Locality) Readable() bool {
	switch l.Condition {
	case ConditionEmpty:
		return true
	case ConditionNormal:
		return l.Online
	default:
		return false
	}
}

// String returns the wire form: a comma-separated list of copies, such as
// "online, nearline", or the name of the condition.  The zero value returns
// the empty string, which means "not reported".
func (l Locality) String() string {
	switch l.Condition {
	case ConditionLost:
		return termLost
	case ConditionUnavailable:
		return termUnavailable
	case ConditionEmpty:
		return termEmpty
	}
	switch {
	case l.Online && l.Nearline:
		return termOnline + ", " + termNearline
	case l.Online:
		return termOnline
	case l.Nearline:
		return termNearline
	}
	return ""
}

// ParseLocality parses the wire form produced by String.  Terms are matched
// case-insensitively and may appear in any order; a condition term cannot be
// combined with anything else.
func ParseLocality(s string) (Locality, error) {
	var l Locality
	var sawCopy, sawCondition bool
	for _, raw := range strings.Split(s, ",") {
		term := strings.ToLower(strings.TrimSpace(raw))
		switch term {
		case termOnline:
			l.Online = true
			sawCopy = true
		case termNearline:
			l.Nearline = true
			sawCopy = true
		case termLost, termUnavailable, termEmpty:
			if sawCondition {
				return Locality{}, fmt.Errorf("%w: more than one condition in %q", ErrInvalidLocality, s)
			}
			sawCondition = true
			switch term {
			case termLost:
				l.Condition = ConditionLost
			case termUnavailable:
				l.Condition = ConditionUnavailable
			default:
				l.Condition = ConditionEmpty
			}
		default:
			return Locality{}, fmt.Errorf("%w: unknown term %q in %q", ErrInvalidLocality, term, s)
		}
	}
	if sawCondition && sawCopy {
		return Locality{}, fmt.Errorf("%w: a condition cannot be combined with copies in %q", ErrInvalidLocality, s)
	}
	if !l.Known() {
		return Locality{}, fmt.Errorf("%w: %q", ErrInvalidLocality, s)
	}
	return l, nil
}

// WLCG Tape REST API locality values.  They are used only by TapeREST and
// LocalityFromTapeREST; everything else speaks Pelican's own vocabulary.
const (
	tapeDisk        = "DISK"
	tapeTape        = "TAPE"
	tapeDiskAndTape = "DISK_AND_TAPE"
	tapeLost        = "LOST"
	tapeNone        = "NONE"
	tapeUnavailable = "UNAVAILABLE"
)

// TapeREST returns the WLCG Tape REST API's name for the locality, or the
// empty string when the locality is not reported.
func (l Locality) TapeREST() string {
	switch l.Condition {
	case ConditionLost:
		return tapeLost
	case ConditionUnavailable:
		return tapeUnavailable
	case ConditionEmpty:
		return tapeNone
	}
	switch {
	case l.Online && l.Nearline:
		return tapeDiskAndTape
	case l.Online:
		return tapeDisk
	case l.Nearline:
		return tapeTape
	}
	return ""
}

// LocalityFromTapeREST parses a WLCG Tape REST API locality value.
func LocalityFromTapeREST(s string) (Locality, error) {
	switch s {
	case tapeDisk:
		return LocalityOnline, nil
	case tapeTape:
		return LocalityNearline, nil
	case tapeDiskAndTape:
		return LocalityOnlineNearline, nil
	case tapeLost:
		return LocalityLost, nil
	case tapeNone:
		return LocalityEmpty, nil
	case tapeUnavailable:
		return LocalityUnavailable, nil
	}
	return Locality{}, fmt.Errorf("%w: unknown Tape REST locality %q", ErrInvalidLocality, s)
}
