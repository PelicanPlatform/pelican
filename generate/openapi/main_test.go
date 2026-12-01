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

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSpecUpToDate fails when an endpoint changed without regenerating the
// committed OpenAPI document.
func TestSpecUpToDate(t *testing.T) {
	want, err := render()
	require.NoError(t, err)

	got, err := os.ReadFile(filepath.Join(repoRoot(), specPath))
	require.NoError(t, err)

	assert.True(t, string(want) == string(got),
		"%s is out of date; run `go generate ./generate/openapi` and commit the result", specPath)
}

// TestSpecIsDeterministic guards against map-ordering differences, which
// would make TestSpecUpToDate flaky.
func TestSpecIsDeterministic(t *testing.T) {
	first, err := render()
	require.NoError(t, err)
	for range 5 {
		again, err := render()
		require.NoError(t, err)
		require.Equal(t, string(first), string(again))
	}
}
