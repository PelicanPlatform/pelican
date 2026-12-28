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

package registry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// The registry names a registration's owner and approver only to its owner
// and to registry admins; everyone else gets no cards.
func TestRegistrationUsers(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() { server_utils.ResetTestState() })
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	owner := database.User{ID: "u-owner", Username: "owner", DisplayName: "Olive Owner", Sub: "sub-owner", Issuer: "https://issuer.example", Status: database.UserStatusActive}
	other := database.User{ID: "u-other", Username: "other", DisplayName: "Otto Other", Sub: "sub-other", Issuer: "https://issuer.example", Status: database.UserStatusActive}
	require.NoError(t, database.ServerDatabase.Create(&owner).Error)
	approver := database.User{ID: "u-approver", Username: "approver", DisplayName: "Ada Approver", Sub: "sub-approver", Issuer: "https://issuer.example", Status: database.UserStatusActive}
	require.NoError(t, database.ServerDatabase.Create(&other).Error)
	require.NoError(t, database.ServerDatabase.Create(&approver).Error)
	reg := mockNamespace("/foo", "", "", server_structs.AdminMetadata{
		UserID:     owner.ID,
		Status:     server_structs.RegApproved,
		ApproverID: approver.ID,
	})
	require.NoError(t, insertMockDBData([]server_structs.Registration{reg}))
	id, err := getLastNamespaceId()
	require.NoError(t, err)

	ownerCard := &database.UserCard{ID: owner.ID, Username: owner.Username, DisplayName: owner.DisplayName}
	approverCard := &database.UserCard{ID: approver.ID, Username: approver.Username, DisplayName: approver.DisplayName}
	want := RegistrationUsers{OwnerUser: ownerCard, ApproverUser: approverCard}

	newRouter := func(user, userId string) *gin.Engine {
		router := gin.Default()
		setUser := func(ctx *gin.Context) {
			ctx.Set("User", user)
			ctx.Set("UserId", userId)
		}
		router.GET("/namespaces", setUser, listNamespaces)
		router.GET("/namespaces/:id", setUser, getNamespace)
		return router
	}
	get := func(t *testing.T, router *gin.Engine, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", path, nil)
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		return w
	}
	listed := func(t *testing.T, router *gin.Engine) RegistrationUsers {
		got := []NamespaceWOPubkey{}
		require.NoError(t, json.Unmarshal(get(t, router, "/namespaces").Body.Bytes(), &got))
		require.Len(t, got, 1)
		return got[0].RegistrationUsers
	}
	fetched := func(t *testing.T, router *gin.Engine) RegistrationUsers {
		got := registrationGetResponse{}
		require.NoError(t, json.Unmarshal(get(t, router, "/namespaces/"+strconv.Itoa(id)).Body.Bytes(), &got))
		return got.RegistrationUsers
	}

	t.Run("owner-sees-both", func(t *testing.T) {
		router := newRouter(owner.Username, owner.ID)
		assert.Equal(t, want, listed(t, router))
		assert.Equal(t, want, fetched(t, router))
	})

	t.Run("admin-sees-both", func(t *testing.T) {
		router := newRouter("admin", "u-admin-id")
		assert.Equal(t, want, listed(t, router))
		assert.Equal(t, want, fetched(t, router))
	})

	t.Run("non-owner-sees-neither", func(t *testing.T) {
		assert.Equal(t, RegistrationUsers{}, listed(t, newRouter(other.Username, other.ID)))
	})

	t.Run("anonymous-sees-neither", func(t *testing.T) {
		assert.Equal(t, RegistrationUsers{}, listed(t, newRouter("", "")))
	})

	t.Run("unknown-ids-have-no-cards", func(t *testing.T) {
		users, err := lookupRegistrationUsers([]server_structs.AdminMetadata{
			{UserID: "u-deleted", ApproverID: "u-gone"},
		}, "", true)
		require.NoError(t, err)
		assert.Equal(t, []RegistrationUsers{{}}, users)
	})
}
