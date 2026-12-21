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

package database

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const guardTestIdP = "https://idp.example.test"

// setupBuiltinAdmin returns a database holding the built-in admin, with a
// password so the last-credential guard never stands in for the admin guard,
// and the admin's internal identity.
func setupBuiltinAdmin(t *testing.T) (*gorm.DB, *User, UserIdentity) {
	t.Helper()
	db := setupCollectionTestDB(t)
	require.NoError(t, BootstrapAdminAndBackfillOwners(db))
	admin, err := BuiltinAdminUser(db)
	require.NoError(t, err)
	require.NotNil(t, admin)
	require.NoError(t, SetUserPassword(db, admin.ID, "correct horse battery staple"))
	var internal UserIdentity
	require.NoError(t, db.Where("user_id = ? AND sub = ? AND issuer = ?", admin.ID, builtinAdminUsername, InternalIssuer).
		First(&internal).Error)
	return db, admin, internal
}

// assertAdminIntact checks that the built-in admin still holds its name and
// exactly its internal identity.
func assertAdminIntact(t *testing.T, db *gorm.DB, admin *User, internal UserIdentity) {
	t.Helper()
	still, err := BuiltinAdminUser(db)
	require.NoError(t, err)
	require.NotNil(t, still)
	assert.Equal(t, admin.ID, still.ID)
	identities, err := ListUserIdentities(db, admin.ID)
	require.NoError(t, err)
	require.Len(t, identities, 1)
	assert.Equal(t, internal.ID, identities[0].ID)
}

func TestBuiltinAdminCannotBeRenamed(t *testing.T) {
	db, admin, internal := setupBuiltinAdmin(t)
	assert.ErrorIs(t, RenameUser(db, admin.ID, "root"), ErrBuiltinAdminProtected)
	assertAdminIntact(t, db, admin, internal)
}

func TestNoAccountMayBeRenamedToAdmin(t *testing.T) {
	db := setupCollectionTestDB(t)
	// Even with no built-in admin row to collide with, the name is reserved:
	// the web layer grants admin privileges by it.
	other, err := CreateUser(db, "bob", "bob-sub", guardTestIdP, CreatorSelf())
	require.NoError(t, err)
	assert.ErrorIs(t, RenameUser(db, other.ID, builtinAdminUsername), ErrBuiltinAdminProtected)
	got, err := GetUserByID(db, other.ID)
	require.NoError(t, err)
	assert.Equal(t, "bob", got.Username)
}

func TestBuiltinAdminCannotBeLinked(t *testing.T) {
	db, admin, internal := setupBuiltinAdmin(t)

	_, err := CreateUserIdentity(db, admin.ID, "someone", guardTestIdP)
	assert.ErrorIs(t, err, ErrBuiltinAdminProtected)

	// Nor can an existing identity be moved onto it.
	other, err := CreateUser(db, "bob", "bob-sub", guardTestIdP, CreatorSelf())
	require.NoError(t, err)
	_, err = AdoptUserIdentity(db, admin.ID, "bob-sub", guardTestIdP)
	assert.ErrorIs(t, err, ErrBuiltinAdminProtected)
	owner, err := GetUserByIdentity(db, "bob-sub", guardTestIdP)
	require.NoError(t, err)
	assert.Equal(t, other.ID, owner.ID)

	assertAdminIntact(t, db, admin, internal)
}

func TestBuiltinAdminInternalIdentityCannotBeUnlinked(t *testing.T) {
	db, admin, internal := setupBuiltinAdmin(t)

	assert.ErrorIs(t, DeleteUserIdentity(db, internal.ID, admin.ID), ErrBuiltinAdminProtected)

	// Nor moved to another account.
	other, err := CreateUser(db, "bob", "bob-sub", guardTestIdP, CreatorSelf())
	require.NoError(t, err)
	_, err = AdoptUserIdentity(db, other.ID, builtinAdminUsername, InternalIssuer)
	assert.ErrorIs(t, err, ErrBuiltinAdminProtected)

	assertAdminIntact(t, db, admin, internal)
}

// The guard keys on the internal issuer, not on the subject: an IdP is free to
// issue a subject of "admin", and the account holding it is an ordinary one.
func TestAdminSubjectAtAnIdPIsNotProtected(t *testing.T) {
	db := setupCollectionTestDB(t)
	user, err := CreateUser(db, "carol", builtinAdminUsername, guardTestIdP, CreatorSelf())
	require.NoError(t, err)

	require.NoError(t, RenameUser(db, user.ID, "carol2"))
	_, err = CreateUserIdentity(db, user.ID, "carol-sub", "https://other-idp.example.test")
	require.NoError(t, err)
	var first UserIdentity
	require.NoError(t, db.Where("user_id = ? AND issuer = ?", user.ID, guardTestIdP).First(&first).Error)
	require.NoError(t, DeleteUserIdentity(db, first.ID, user.ID))
}
