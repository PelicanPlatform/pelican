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

package web_ui

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
)

// newIdentityTestContext returns a gin test context for a GET request.
// When user is non-empty it sets the "User", "UserId" and "Groups"
// context keys, as AuthHandler does after it accepts a cookie or token.
func newIdentityTestContext(user, userID string, groups []string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1.0/test", nil)
	if user != "" {
		ctx.Set("User", user)
		ctx.Set("UserId", userID)
		if groups != nil {
			ctx.Set("Groups", groups)
		}
	}
	return ctx, w
}

func TestIdentityFromContext(t *testing.T) {
	t.Run("anonymous caller gets an empty identity and no error", func(t *testing.T) {
		setupScopesTestDB(t)
		ctx, _ := newIdentityTestContext("", "", nil)

		identity, err := IdentityFromContext(ctx)
		require.NoError(t, err)
		assert.Equal(t, UserIdentity{}, identity)
	})

	t.Run("reads the identity set by AuthHandler", func(t *testing.T) {
		setupScopesTestDB(t)
		ctx, _ := newIdentityTestContext("alice", "u-alice", []string{"physics", "chem"})

		identity, err := IdentityFromContext(ctx)
		require.NoError(t, err)
		assert.Equal(t, UserIdentity{
			Username: "alice",
			ID:       "u-alice",
			Groups:   []string{"physics", "chem"},
		}, identity)
	})

	t.Run("an unparsable login cookie is an error", func(t *testing.T) {
		setupScopesTestDB(t)
		ctx, _ := newIdentityTestContext("", "", nil)
		ctx.Request.AddCookie(&http.Cookie{Name: "login", Value: "not-a-jwt"})

		identity, err := IdentityFromContext(ctx)
		assert.Error(t, err)
		assert.Empty(t, identity.Username)
	})
}

func TestCheckAuthenticatedUserAdmin(t *testing.T) {
	t.Run("anonymous caller is not an admin and not an error", func(t *testing.T) {
		setupScopesTestDB(t)
		ctx, _ := newIdentityTestContext("", "", nil)

		isAdmin, identity, err := CheckAuthenticatedUserAdmin(ctx)
		require.NoError(t, err)
		assert.False(t, isAdmin)
		assert.Empty(t, identity.Username)
	})

	t.Run("plain user is not an admin", func(t *testing.T) {
		setupScopesTestDB(t)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"alice"}))
		require.NoError(t, param.Server_AdminGroups.Set([]string{"sysadmins"}))
		ctx, _ := newIdentityTestContext("bob", "u-bob", []string{"physics"})

		isAdmin, identity, err := CheckAuthenticatedUserAdmin(ctx)
		require.NoError(t, err)
		assert.False(t, isAdmin)
		assert.Equal(t, "bob", identity.Username)
		assert.Equal(t, "u-bob", identity.ID)
	})

	t.Run("admin by username", func(t *testing.T) {
		setupScopesTestDB(t)
		require.NoError(t, param.Server_UIAdminUsers.Set([]string{"alice"}))
		ctx, _ := newIdentityTestContext("alice", "u-alice", nil)

		isAdmin, identity, err := CheckAuthenticatedUserAdmin(ctx)
		require.NoError(t, err)
		assert.True(t, isAdmin)
		assert.Equal(t, "alice", identity.Username)
		assert.Equal(t, "u-alice", identity.ID)
	})

	t.Run("admin by group", func(t *testing.T) {
		setupScopesTestDB(t)
		require.NoError(t, param.Server_AdminGroups.Set([]string{"sysadmins"}))
		ctx, _ := newIdentityTestContext("carol", "u-carol", []string{"physics", "sysadmins"})

		isAdmin, identity, err := CheckAuthenticatedUserAdmin(ctx)
		require.NoError(t, err)
		assert.True(t, isAdmin)
		assert.Equal(t, []string{"physics", "sysadmins"}, identity.Groups)
	})

	t.Run("an unparsable login cookie is an error, not an admin", func(t *testing.T) {
		setupScopesTestDB(t)
		ctx, _ := newIdentityTestContext("", "", nil)
		ctx.Request.AddCookie(&http.Cookie{Name: "login", Value: "not-a-jwt"})

		isAdmin, _, err := CheckAuthenticatedUserAdmin(ctx)
		assert.Error(t, err)
		assert.False(t, isAdmin)
	})
}

// TestAdminAuthHandlersUseIdentityFromContext checks the status codes of
// the two admin gates now that they resolve the caller through
// IdentityFromContext: 401 for an anonymous caller, 403 for a plain
// user, and pass-through for an admin.
func TestAdminAuthHandlersUseIdentityFromContext(t *testing.T) {
	handlers := map[string]gin.HandlerFunc{
		"AdminAuthHandler":     AdminAuthHandler,
		"UserAdminAuthHandler": UserAdminAuthHandler,
	}
	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			t.Run("anonymous caller gets 401", func(t *testing.T) {
				setupScopesTestDB(t)
				ctx, w := newIdentityTestContext("", "", nil)

				handler(ctx)
				assert.True(t, ctx.IsAborted())
				assert.Equal(t, http.StatusUnauthorized, w.Code)
			})

			t.Run("plain user gets 403", func(t *testing.T) {
				setupScopesTestDB(t)
				require.NoError(t, param.Server_UIAdminUsers.Set([]string{"alice"}))
				ctx, w := newIdentityTestContext("bob", "u-bob", nil)

				handler(ctx)
				assert.True(t, ctx.IsAborted())
				assert.Equal(t, http.StatusForbidden, w.Code)
			})

			t.Run("admin by group passes", func(t *testing.T) {
				setupScopesTestDB(t)
				require.NoError(t, param.Server_AdminGroups.Set([]string{"sysadmins"}))
				ctx, _ := newIdentityTestContext("carol", "u-carol", []string{"sysadmins"})

				handler(ctx)
				assert.False(t, ctx.IsAborted())
			})
		})
	}
}
