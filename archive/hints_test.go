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

func TestParseHints(t *testing.T) {
	hints, err := ParseHints([]string{`family="raw-o4", activity=t0_export`, `copies=2, fast=?1, ratio=0.5`})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"family": "raw-o4", "activity": "t0_export", "copies": "2", "fast": "true", "ratio": "0.5",
	}, hints)

	hints, err = ParseHints(nil)
	require.NoError(t, err)
	assert.Empty(t, hints)

	for _, bad := range []string{`Family="x"`, `family=(a b)`, `family="x";p=1`, `blob=:aGk=:`, `family="unterminated`} {
		_, err := ParseHints([]string{bad})
		assert.ErrorIs(t, err, ErrInvalidHints, bad)
	}
}

func TestFormatHints(t *testing.T) {
	v, err := FormatHints(map[string]string{"pelican.restoreTier": "Bulk", "family": `raw "o4"`})
	require.NoError(t, err)
	assert.Equal(t, `family="raw \"o4\"", pelican.restoretier="Bulk"`, v)

	back, err := ParseHints([]string{v})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"pelican.restoretier": "Bulk", "family": `raw "o4"`}, back)

	_, err = FormatHints(map[string]string{"family": "naïve"})
	assert.ErrorIs(t, err, ErrInvalidHints)
	_, err = FormatHints(map[string]string{"has space": "x"})
	assert.ErrorIs(t, err, ErrInvalidHints)

	v, err = FormatHints(nil)
	require.NoError(t, err)
	assert.Empty(t, v)
}
