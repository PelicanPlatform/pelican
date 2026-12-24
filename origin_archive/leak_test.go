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

package origin_archive

import (
	"testing"

	"go.uber.org/goleak"
)

// verifyNoLeaks fails t if a goroutine started during it is still running
// once it and its cleanups are done.  Call it before anything else that
// registers a cleanup, so that it runs last.  Goroutines already running are
// ignored, so that one test's leak is not blamed on the next.
func verifyNoLeaks(t *testing.T) {
	t.Helper()
	before := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, before) })
}

// TestMain also catches goroutines left behind by tests without a fixture.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
