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

package issuer

import (
	"encoding/json"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminErrorResponseBytes checks that AdminErrorResponse serializes
// exactly like the gin.H error bodies it replaced, with and without a
// description.
func TestAdminErrorResponseBytes(t *testing.T) {
	for _, tc := range []struct {
		name string
		old  gin.H
		new  AdminErrorResponse
	}{
		{"with-description", gin.H{"error": "not_found", "error_description": "Client not found"}, AdminErrorResponse{Error: "not_found", ErrorDescription: "Client not found"}},
		{"without-description", gin.H{"error": "server_error"}, AdminErrorResponse{Error: "server_error"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := json.Marshal(tc.old)
			require.NoError(t, err)
			got, err := json.Marshal(tc.new)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(got))
		})
	}
}
