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

package local_cache

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// errQuotingToken and censoredErrText are defined in
// persistent_cache_api_test.go.
func TestPrestageMessageCensorsCredentials(t *testing.T) {
	req := newPrestageRequest("/public/object", "")
	req.SetDone(500, errQuotingToken().Error())
	assert.Equal(t, censoredErrText, req.message)
}
