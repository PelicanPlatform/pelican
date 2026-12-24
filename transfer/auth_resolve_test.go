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

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/client_agent"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

const testIdP = "https://idp.example.org"

// generateTransferTokenForUser mints a local-issuer transfer token that names
// its account by user_id, as the embedded issuer's tokens do.
func generateTransferTokenForUser(t *testing.T, subject, userID string) string {
	t.Helper()
	tk := token.NewWLCGToken()
	tk.Issuer = param.Server_ExternalWebUrl.GetString()
	tk.Subject = subject
	tk.Lifetime = 5 * time.Minute
	tk.AddAudienceAny()
	tk.AddScopes(token_scopes.Pelican_Transfer)
	tk.Claims = map[string]string{"user_id": userID}
	tok, err := tk.CreateToken()
	require.NoError(t, err)
	return tok
}

// addOwnedJob records a finished job for userID and returns its ID, so a job
// listing shows which account a request was resolved to.
func addOwnedJob(t *testing.T, db *gorm.DB, userID string) string {
	t.Helper()
	now := time.Now()
	id := uuid.NewString()
	require.NoError(t, db.Create(&TransferJob{
		ID: id, UserID: userID, Status: client_agent.StatusCompleted,
		CreatedAt: now, UpdatedAt: now, CompletedAt: &now,
	}).Error)
	return id
}

// listedJobIDs lists the caller's jobs and returns their IDs, requiring the
// request to succeed.
func listedJobIDs(t *testing.T, engine *gin.Engine, tok string) []string {
	t.Helper()
	w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs", nil, tok)
	require.Equal(t, http.StatusOK, w.Code, "Body: %s", w.Body.String())
	var resp TransferJobListResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	ids := make([]string, 0, len(resp.Jobs))
	for _, j := range resp.Jobs {
		ids = append(ids, j.JobID)
	}
	return ids
}

// A local-issuer token without a user_id names whoever holds its subject as a
// username now, whatever identity that account was enrolled under.
func TestTransferAuthResolvesLocalTokenByUsername(t *testing.T) {
	t.Run("federated-account", func(t *testing.T) {
		engine, db := setupTestEnvironment(t)
		fed, err := database.CreateUser(db, "fed-user", "idp-sub-123", testIdP, database.CreatorSelf())
		require.NoError(t, err)
		job := addOwnedJob(t, db, fed.ID)

		assert.Equal(t, []string{job}, listedJobIDs(t, engine, generateTransferToken(t, "fed-user")),
			"the token resolves to the federated account holding the name, not a second account")
	})

	// A rename leaves the local account's internal identity at its old name.
	// The name then names whoever takes it next, never the renamed account.
	t.Run("renamed-local-account", func(t *testing.T) {
		engine, db := setupTestEnvironment(t)
		local, err := database.GetOrCreateLocalUser(db, "shared-name", database.CreatorSelf())
		require.NoError(t, err)
		localJob := addOwnedJob(t, db, local.ID)
		require.NoError(t, database.RenameUser(db, local.ID, "renamed-local"))

		// Nobody holds the name: enrolling it would collide with the renamed
		// account's identity, and handing that account over is the mix-up.
		w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs", nil, generateTransferToken(t, "shared-name"))
		assert.NotEqual(t, http.StatusOK, w.Code, "Body: %s", w.Body.String())

		fed, err := database.CreateUser(db, "shared-name", "idp-sub-456", testIdP, database.CreatorSelf())
		require.NoError(t, err)
		fedJob := addOwnedJob(t, db, fed.ID)

		ids := listedJobIDs(t, engine, generateTransferToken(t, "shared-name"))
		assert.Equal(t, []string{fedJob}, ids)
		assert.NotContains(t, ids, localJob)
		assert.Equal(t, []string{localJob}, listedJobIDs(t, engine, generateTransferToken(t, "renamed-local")))
	})

	t.Run("unknown-name-enrolls", func(t *testing.T) {
		engine, db := setupTestEnvironment(t)
		assert.Empty(t, listedJobIDs(t, engine, generateTransferToken(t, "brand-new")))
		user, err := database.GetUserByUsername(db, "brand-new")
		require.NoError(t, err)
		identity, err := database.GetUserByIdentity(db, "brand-new", database.InternalIssuer)
		require.NoError(t, err)
		assert.Equal(t, user.ID, identity.ID)
	})
}

// A token carrying user_id resolves by it alone; the subject does not matter.
func TestTransferAuthResolvesUserIDClaim(t *testing.T) {
	engine, db := setupTestEnvironment(t)
	fed, err := database.CreateUser(db, "claimed-user", "idp-sub-789", testIdP, database.CreatorSelf())
	require.NoError(t, err)
	job := addOwnedJob(t, db, fed.ID)
	other, err := database.GetOrCreateLocalUser(db, "someone-else", database.CreatorSelf())
	require.NoError(t, err)
	addOwnedJob(t, db, other.ID)

	tok := generateTransferTokenForUser(t, "someone-else", fed.ID)
	assert.Equal(t, []string{job}, listedJobIDs(t, engine, tok))

	require.NoError(t, database.DeleteUser(db, fed.ID, "", true))
	w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs", nil, tok)
	assert.Equal(t, http.StatusForbidden, w.Code, "Body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), `"UNAUTHORIZED"`)
}

// An account made inactive cannot use the transfer API, whichever way its
// token names it, until it is reactivated.
func TestTransferAuthRefusesInactiveAccounts(t *testing.T) {
	engine, db := setupTestEnvironment(t)
	user, err := database.CreateUser(db, "paused-user", "idp-sub-paused", testIdP, database.CreatorSelf())
	require.NoError(t, err)
	job := addOwnedJob(t, db, user.ID)
	byID := generateTransferTokenForUser(t, "paused-user", user.ID)
	byName := generateTransferToken(t, "paused-user")

	require.NoError(t, db.Model(&database.User{}).Where("id = ?", user.ID).Update("status", database.UserStatusInactive).Error)
	for _, tok := range []string{byID, byName} {
		w := doRequest(t, engine, "GET", "/api/v1.0/transfer/jobs", nil, tok)
		assert.Equal(t, http.StatusForbidden, w.Code, "Body: %s", w.Body.String())
		assert.Contains(t, w.Body.String(), "inactive")
	}

	require.NoError(t, db.Model(&database.User{}).Where("id = ?", user.ID).Update("status", database.UserStatusActive).Error)
	assert.Equal(t, []string{job}, listedJobIDs(t, engine, byID))
	assert.Equal(t, []string{job}, listedJobIDs(t, engine, byName))
}
