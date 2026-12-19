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
	// RecallStatusHeader tells the client of such a GET how its recall is
	// going, on the 409 that ends a wait too soon and on interim responses,
	// where it is left out if nothing has changed.  It holds a RecallStatus.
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
// "wait=21600, lifetime=3600", in seconds.
type RecallOptions struct {
	// Wait is how long the client will hold its GET open for the recall.
	Wait time.Duration
	// Lifetime is how long to keep the object online once recalled; zero
	// leaves it to the origin.
	Lifetime time.Duration
}

// ParseRecallOptions parses the values of RecallHeader.  Keys it does not know
// are ignored, so that more can be defined.
func ParseRecallOptions(values []string) (RecallOptions, error) {
	var o RecallOptions
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return o, fmt.Errorf("invalid %s header: %w", RecallHeader, err)
	}
	for _, f := range []struct {
		key string
		min int64
		to  *time.Duration
	}{{"wait", 0, &o.Wait}, {"lifetime", 1, &o.Lifetime}} {
		member, ok := dict.Get(f.key)
		if !ok {
			continue
		}
		item, _ := member.(httpsfv.Item)
		secs, ok := item.Value.(int64)
		if !ok || secs < f.min {
			return o, fmt.Errorf("invalid %s header: %s is not a whole number of seconds, %d or more", RecallHeader, f.key, f.min)
		}
		*f.to = time.Duration(min(secs, math.MaxInt64/int64(time.Second))) * time.Second
	}
	return o, nil
}

// String formats the options as the value of RecallHeader, rounding up to
// whole seconds.
func (o RecallOptions) String() string {
	dict := httpsfv.NewDictionary()
	dict.Add("wait", httpsfv.NewItem(int64(math.Ceil(o.Wait.Seconds()))))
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
