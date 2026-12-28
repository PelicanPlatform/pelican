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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseISO8601Duration(t *testing.T) {
	good := map[string]time.Duration{
		"P1D":        24 * time.Hour,
		"PT12H":      12 * time.Hour,
		"P1DT30M":    24*time.Hour + 30*time.Minute,
		"P2W":        14 * 24 * time.Hour,
		"PT90S":      90 * time.Second,
		"PT0.5S":     500 * time.Millisecond,
		"P1DT1H1M1S": 25*time.Hour + time.Minute + time.Second,
		"PT0S":       0,
	}
	for s, want := range good {
		got, err := ParseISO8601Duration(s)
		require.NoError(t, err, s)
		assert.Equal(t, want, got, s)
	}
	for _, s := range []string{"", "P", "PT", "P1DT", "1D", "P1Y", "P1M", "PT-1H", "P1H", "P99999999999999999999D",
		// Each part is in range, but not their sum.
		"P7000W50000DT1000000H", "P7000W50000DT1000000000S"} {
		_, err := ParseISO8601Duration(s)
		assert.Error(t, err, "%q", s)
	}
}

func TestFileStateTerminal(t *testing.T) {
	assert.False(t, StateSubmitted.Terminal())
	assert.False(t, StateStarted.Terminal())
	assert.True(t, StateCompleted.Terminal())
	assert.True(t, StateFailed.Terminal())
	assert.True(t, StateCancelled.Terminal())
}

func TestCapabilities(t *testing.T) {
	manage, err := NewManageCapability()
	require.NoError(t, err)
	assert.Equal(t, CapabilityManage, ClassifyCapability(manage))

	other, err := NewManageCapability()
	require.NoError(t, err)
	assert.NotEqual(t, manage, other)

	status, err := StatusCapability(manage)
	require.NoError(t, err)
	assert.Equal(t, CapabilityStatus, ClassifyCapability(status))
	assert.True(t, strings.HasPrefix(status, StatusCapabilityPrefix))

	// Derivation is deterministic, so a holder can compute it offline, and
	// distinct per request.
	again, err := StatusCapability(manage)
	require.NoError(t, err)
	assert.Equal(t, status, again)
	otherStatus, err := StatusCapability(other)
	require.NoError(t, err)
	assert.NotEqual(t, status, otherStatus)

	// A status capability cannot be promoted, or used to derive anything.
	_, err = StatusCapability(status)
	assert.ErrorIs(t, err, ErrNotManageCapability)

	assert.Equal(t, CapabilityNone, ClassifyCapability("eyJhbGciOiJFUzI1NiJ9.e30.sig"))
	assert.Equal(t, CapabilityNone, ClassifyCapability(ManageCapabilityPrefix))
	assert.Equal(t, CapabilityNone, ClassifyCapability(""))

	assert.NotEqual(t, manage, HashCapability(manage))
	assert.Equal(t, HashCapability(manage), HashCapability(manage))
	assert.NotEqual(t, HashCapability(manage), HashCapability(status))
}

func TestFormatISO8601Duration(t *testing.T) {
	for _, d := range []time.Duration{time.Second, 90 * time.Minute, 7 * 24 * time.Hour} {
		back, err := ParseISO8601Duration(FormatISO8601Duration(d))
		require.NoError(t, err)
		assert.Equal(t, d, back)
	}
	assert.Equal(t, "PT2S", FormatISO8601Duration(1500*time.Millisecond), "a pin must not be shorter than asked")
}
