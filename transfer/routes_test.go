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

package transfer

import (
	"encoding/json"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTransferJobCancelResponseBytes checks that both shapes of the cancel
// response serialize exactly like the gin.H maps they replaced, including
// zero counts.
func TestTransferJobCancelResponseBytes(t *testing.T) {
	cancelled, completed := 0, 3
	for _, tc := range []struct {
		name string
		old  gin.H
		new  TransferJobCancelResponse
	}{
		{"evicted", gin.H{"job_id": "j1", "message": "Job cancelled"}, TransferJobCancelResponse{JobID: "j1", Message: "Job cancelled"}},
		{"counts", gin.H{"job_id": "j1", "transfers_cancelled": cancelled, "transfers_completed": completed},
			TransferJobCancelResponse{JobID: "j1", TransfersCancelled: &cancelled, TransfersCompleted: &completed}},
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
