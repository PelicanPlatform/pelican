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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every reportable locality, with its Pelican and Tape REST wire forms.  The
// mapping between the two vocabularies is the whole contract of this package,
// so it is spelled out once here and checked in both directions.
var localityForms = []struct {
	locality Locality
	wire     string
	tapeREST string
	readable bool
}{
	{LocalityOnline, "online", "DISK", true},
	{LocalityNearline, "nearline", "TAPE", false},
	{LocalityOnlineNearline, "online, nearline", "DISK_AND_TAPE", true},
	{LocalityLost, "lost", "LOST", false},
	{LocalityUnavailable, "unavailable", "UNAVAILABLE", false},
	{LocalityEmpty, "empty", "NONE", true},
}

func TestLocalityForms(t *testing.T) {
	for _, tc := range localityForms {
		t.Run(tc.wire, func(t *testing.T) {
			assert.True(t, tc.locality.Known())
			assert.Equal(t, tc.wire, tc.locality.String())
			assert.Equal(t, tc.tapeREST, tc.locality.TapeREST())
			assert.Equal(t, tc.readable, tc.locality.Readable())

			parsed, err := ParseLocality(tc.wire)
			require.NoError(t, err)
			assert.Equal(t, tc.locality, parsed)

			fromTape, err := LocalityFromTapeREST(tc.tapeREST)
			require.NoError(t, err)
			assert.Equal(t, tc.locality, fromTape)
		})
	}
}

func TestLocalityZeroValueIsUnreported(t *testing.T) {
	var l Locality
	assert.False(t, l.Known())
	assert.False(t, l.Readable())
	assert.Empty(t, l.String())
	assert.Empty(t, l.TapeREST())
}

func TestParseLocalityTolerance(t *testing.T) {
	// Order, spacing and case do not matter for the copies.
	for _, s := range []string{"nearline,online", " Online ,NEARLINE ", "online,nearline,online"} {
		l, err := ParseLocality(s)
		require.NoError(t, err, s)
		assert.Equal(t, LocalityOnlineNearline, l, s)
	}
}

func TestParseLocalityRejects(t *testing.T) {
	for _, s := range []string{
		"",
		"disk",          // the Tape REST name is not the Pelican one
		"online, lost",  // a condition says what the copies cannot
		"lost, empty",   // only one condition at a time
		"online,,",      // an empty term is not a term
		"hot",           // rejected vocabulary
		"offline",       // reserved, not yet reported by anything
		"DISK_AND_TAPE", // likewise a Tape REST name
	} {
		_, err := ParseLocality(s)
		assert.ErrorIs(t, err, ErrInvalidLocality, "%q", s)
	}
}

func TestLocalityFromTapeRESTRejects(t *testing.T) {
	for _, s := range []string{"", "disk", "online", "OFFLINE"} {
		_, err := LocalityFromTapeREST(s)
		assert.ErrorIs(t, err, ErrInvalidLocality, "%q", s)
	}
}
