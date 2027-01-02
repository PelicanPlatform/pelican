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
	"sort"
	"strconv"
	"strings"

	"github.com/dunglas/httpsfv"
)

// HintsHeader carries archive hints on a PUT: an RFC 9651 dictionary such as
// `family="raw-o4", activity="t0_export"`.  Hints are opaque to Pelican; the
// origin passes them to the archive, which may use them to place data.
const HintsHeader = "X-Pelican-Archive-Hints"

// ErrInvalidHints reports a HintsHeader that cannot be used.
var ErrInvalidHints = errors.New("invalid " + HintsHeader + " header")

// ParseHints parses the values of HintsHeader into hints.  Every value
// becomes a string: a string or token as it is, a number or boolean as its
// text ("true", "false").  Byte sequences, inner lists and parameters have no
// string form here and are refused.
//
// Structured Field keys are lower case, so a hint Pelican defines with
// capitals, such as "pelican.restoreTier", arrives in lower case; the
// origin's archive service restores its spelling.
func ParseHints(values []string) (map[string]string, error) {
	hints := map[string]string{}
	if len(values) == 0 {
		return hints, nil
	}
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHints, err)
	}
	for _, key := range dict.Names() {
		member, _ := dict.Get(key)
		item, ok := member.(httpsfv.Item)
		if !ok {
			return nil, fmt.Errorf("%w: %s is not a single value", ErrInvalidHints, key)
		}
		if item.Params != nil && len(item.Params.Names()) > 0 {
			return nil, fmt.Errorf("%w: %s has parameters, which hints do not take", ErrInvalidHints, key)
		}
		switch v := item.Value.(type) {
		case string:
			hints[key] = v
		case httpsfv.Token:
			hints[key] = string(v)
		case int64:
			hints[key] = strconv.FormatInt(v, 10)
		case float64:
			hints[key] = strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			hints[key] = strconv.FormatBool(v)
		default:
			return nil, fmt.Errorf("%w: %s has a value of a kind hints do not take", ErrInvalidHints, key)
		}
	}
	return hints, nil
}

// FormatHints writes hints as the value of HintsHeader, in key order, every
// value as a string.  Keys are lowered, as the header requires; a key or value
// the header cannot carry is an error.
func FormatHints(hints map[string]string) (string, error) {
	keys := make([]string, 0, len(hints))
	for k := range hints {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	dict := httpsfv.NewDictionary()
	for _, k := range keys {
		dict.Add(strings.ToLower(k), httpsfv.NewItem(hints[k]))
	}
	v, err := httpsfv.Marshal(dict)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidHints, err)
	}
	return v, nil
}
