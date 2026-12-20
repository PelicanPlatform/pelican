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
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client_agent"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
)

// TestListTransferJobsStatusFilter verifies that the status filter applies
// before paging: a page holds up to limit jobs of the requested status and
// total counts only those, however the statuses interleave.
func TestListTransferJobsStatusFilter(t *testing.T) {
	engine, db := setupTestEnvironment(t)
	tok := generateTransferToken(t, "filter-user")
	issuer := param.Server_ExternalWebUrl.GetString()
	user, err := database.GetOrCreateUser(db, "filter-user", "filter-user", issuer, database.CreatorSelf())
	require.NoError(t, err)

	// Newest first: 15 failed jobs interleaved with 15 completed ones, plus a
	// failed row from before the status column was filled in.
	base := time.Now().Add(-time.Hour)
	addJob := func(i int, status, errMsg string) {
		done := base.Add(time.Duration(i) * time.Second)
		require.NoError(t, db.Create(&TransferJob{
			ID:          uuid.NewString(),
			UserID:      user.ID,
			Status:      status,
			Error:       errMsg,
			CreatedAt:   done,
			UpdatedAt:   done,
			CompletedAt: &done,
		}).Error)
	}
	for i := 0; i < 30; i++ {
		if i%2 == 0 {
			addJob(i, client_agent.StatusFailed, "boom")
		} else {
			addJob(i, client_agent.StatusCompleted, "")
		}
	}
	addJob(30, "", "legacy failure")

	list := func(query string) TransferJobListResponse {
		w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs?"+query, nil, tok)
		require.Equal(t, http.StatusOK, w.Code, "Body: %s", w.Body.String())
		var resp TransferJobListResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		return resp
	}

	first := list("status=failed&limit=10")
	assert.Equal(t, 16, first.Total)
	require.Len(t, first.Jobs, 10)
	for _, j := range first.Jobs {
		assert.Equal(t, client_agent.StatusFailed, j.Status)
	}
	second := list("status=failed&limit=10&offset=10")
	assert.Len(t, second.Jobs, 6)

	completed := list("status=completed&limit=100")
	assert.Equal(t, 15, completed.Total)
	assert.Len(t, completed.Jobs, 15)

	all := list("limit=100")
	assert.Equal(t, 31, all.Total)

	w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs?status=complete", nil, tok)
	assert.Equal(t, http.StatusBadRequest, w.Code, "a misspelled status must be refused, not match nothing")
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errResp))
	assert.Equal(t, "INVALID_REQUEST", errResp.Code)
	assert.Contains(t, errResp.Error, `"complete"`)
}
