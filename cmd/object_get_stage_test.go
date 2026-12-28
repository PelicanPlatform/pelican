//go:build client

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
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pelicanplatform/pelican/client"
)

// get --stage reports the staging of all its sources together, as it did when
// it staged them all at once, and only when that changes.
func TestStagingProgressSumsJobs(t *testing.T) {
	var seen []client.StageProgress
	s := &stagingProgress{report: func(p client.StageProgress) { seen = append(seen, p) }}
	first, second := s.reporter(), s.reporter()
	first(client.StageProgress{Total: 2})
	second(client.StageProgress{Total: 3, Online: 1})
	first(client.StageProgress{Total: 2, Online: 1, Failed: 1})
	second(client.StageProgress{Total: 3, Online: 1})
	assert.Equal(t, []client.StageProgress{
		{Total: 2},
		{Total: 5, Online: 1},
		{Total: 5, Online: 2, Failed: 1},
	}, seen)
}
