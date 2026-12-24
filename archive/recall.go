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
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/dunglas/httpsfv"
)

const (
	// RecallHeader on a GET asks the origin to recall the object if it is
	// nearline.  It holds a RecallOptions.
	RecallHeader = "X-Pelican-Recall"
	// RecallStatusHeader tells the client of such a GET, on the 409 that
	// refuses it while the object is staged, how its recall stands.  It
	// holds a RecallStatus.
	RecallStatusHeader = "X-Pelican-Recall-Status"
	// RequestCapabilityHeader carries the manage capability of the stage
	// request a GET created; see NewManageCapability.
	RequestCapabilityHeader = "X-Pelican-Request-Capability"
)

// RFC 9457 problem types of a GET that asked for a recall.
const (
	// ProblemRecallForbidden: the client may not stage the object.
	ProblemRecallForbidden = "https://pelicanplatform.org/errors/recall-forbidden"
	// ProblemRecallFailed: the archive could not bring the object online.
	ProblemRecallFailed = "https://pelicanplatform.org/errors/recall-failed"
	// ProblemObjectLost: no recoverable copy of the object exists.
	ProblemObjectLost = "https://pelicanplatform.org/errors/object-lost"
)

// RecallOptions is the value of RecallHeader, an RFC 9651 dictionary such as
// "lifetime=3600", in seconds.  The header may be empty.
type RecallOptions struct {
	// Lifetime is how long to keep the object online once recalled; zero
	// leaves it to the origin.
	Lifetime time.Duration
}

// ParseRecallOptions parses the values of RecallHeader.  Keys it does not know
// are ignored, so that more can be defined; among them is "wait", which once
// asked the origin to hold the GET open for the recall.
func ParseRecallOptions(values []string) (RecallOptions, error) {
	var o RecallOptions
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return o, fmt.Errorf("invalid %s header: %w", RecallHeader, err)
	}
	if member, ok := dict.Get("lifetime"); ok {
		item, _ := member.(httpsfv.Item)
		secs, ok := item.Value.(int64)
		if !ok || secs < 1 {
			return o, fmt.Errorf("invalid %s header: lifetime is not a whole number of seconds, 1 or more", RecallHeader)
		}
		o.Lifetime = time.Duration(min(secs, math.MaxInt64/int64(time.Second))) * time.Second
	}
	return o, nil
}

// String formats the options as the value of RecallHeader, rounding up to
// whole seconds.  Options that leave everything to the origin are "".
func (o RecallOptions) String() string {
	dict := httpsfv.NewDictionary()
	if o.Lifetime > 0 {
		dict.Add("lifetime", httpsfv.NewItem(int64(math.Ceil(o.Lifetime.Seconds()))))
	}
	s, _ := httpsfv.Marshal(dict) // whole numbers always marshal
	return s
}

// RecallStatus is the value of RecallStatusHeader, an RFC 9651 dictionary
// such as `state="STARTED", request="https://..."`.
type RecallStatus struct {
	// State is the state of the object in the stage request.
	State FileState
	// RequestURL is the stage request's URL.
	RequestURL string
}

// String formats the status as the value of RecallStatusHeader.
func (s RecallStatus) String() string {
	dict := httpsfv.NewDictionary()
	dict.Add("state", httpsfv.NewItem(string(s.State)))
	dict.Add("request", httpsfv.NewItem(s.RequestURL))
	v, _ := httpsfv.Marshal(dict) // a state and a URL are both ASCII
	return v
}

// ParseRecallStatus parses the values of RecallStatusHeader.
func ParseRecallStatus(values []string) (RecallStatus, error) {
	var s RecallStatus
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return s, fmt.Errorf("invalid %s header: %w", RecallStatusHeader, err)
	}
	str := func(key string) string {
		member, _ := dict.Get(key)
		item, _ := member.(httpsfv.Item)
		v, _ := item.Value.(string)
		return v
	}
	s.State, s.RequestURL = FileState(str("state")), str("request")
	if s.State == "" {
		return s, errors.New("invalid " + RecallStatusHeader + " header: no state")
	}
	return s, nil
}
