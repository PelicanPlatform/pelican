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
	"time"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	tokenTestLocalIssuer = "https://server.example.test"
	tokenTestIdP         = "https://idp.example.test"
)

// claimsToken builds the claims of a token as ResolveTokenUser sees them once
// it has been verified; nothing here is signed.
func claimsToken(t *testing.T, issuer, subject string, iat time.Time, userID string) jwt.Token {
	t.Helper()
	b := jwt.NewBuilder().Issuer(issuer).Subject(subject)
	if !iat.IsZero() {
		b = b.IssuedAt(iat)
	}
	if userID != "" {
		b = b.Claim("user_id", userID)
	}
	tok, err := b.Build()
	require.NoError(t, err)
	return tok
}

// setUsernameAssignedAt backdates when an account took its name, so a test
// can issue a token between that and a later change to the name.
func setUsernameAssignedAt(t *testing.T, db *gorm.DB, userID string, at time.Time) {
	t.Helper()
	require.NoError(t, db.Model(&User{}).Where("id = ?", userID).Update("username_assigned_at", at).Error)
}

func setupTokenUserTest(t *testing.T) *gorm.DB {
	t.Helper()
	setExternalWebURL(t, tokenTestLocalIssuer)
	return setupCollectionTestDB(t)
}

// This server's token names its account by user_id, which outlives a rename
// and is refused once the account is gone.
func TestResolveTokenUserByUserID(t *testing.T) {
	db := setupTokenUserTest(t)
	alice, err := GetOrCreateLocalUser(db, "alice", CreatorSelf())
	require.NoError(t, err)
	tok := claimsToken(t, tokenTestLocalIssuer, "alice", time.Now(), alice.ID)

	require.NoError(t, RenameUser(db, alice.ID, "alicia"))
	got, err := ResolveTokenUser(db, tok, false)
	require.NoError(t, err)
	assert.Equal(t, alice.ID, got.ID, "the ID, not the subject, names the account")

	require.NoError(t, DeleteUser(db, alice.ID, "", true))
	_, err = ResolveTokenUser(db, tok, true)
	assert.ErrorIs(t, err, ErrTokenUserRejected)
}

// Without user_id, this server's token names its account by username, so a
// federated account is reached by its name and not by any identity.
func TestResolveTokenUserByUsername(t *testing.T) {
	db := setupTokenUserTest(t)
	fed, err := CreateUser(db, "fed", "opaque-idp-sub", tokenTestIdP, CreatorSelf())
	require.NoError(t, err)

	got, err := ResolveTokenUser(db, claimsToken(t, tokenTestLocalIssuer, "fed", time.Now(), ""), true)
	require.NoError(t, err)
	assert.Equal(t, fed.ID, got.ID)
}

// A username that passes to another account does not take the earlier
// holder's tokens with it, whichever way it passed.
func TestResolveTokenUserRefusesTokensOlderThanTheName(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour)
	issued := time.Now().Add(-time.Hour)

	t.Run("renamed-away-and-taken", func(t *testing.T) {
		db := setupTokenUserTest(t)
		sam, err := GetOrCreateLocalUser(db, "sam", CreatorSelf())
		require.NoError(t, err)
		setUsernameAssignedAt(t, db, sam.ID, past)
		tok := claimsToken(t, tokenTestLocalIssuer, "sam", issued, "")

		got, err := ResolveTokenUser(db, tok, false)
		require.NoError(t, err)
		require.Equal(t, sam.ID, got.ID, "the token is sam's while sam holds the name")

		require.NoError(t, RenameUser(db, sam.ID, "samuel"))
		_, err = CreateUser(db, "sam", "new-sam", tokenTestIdP, CreatorSelf())
		require.NoError(t, err)
		_, err = ResolveTokenUser(db, tok, true)
		assert.ErrorIs(t, err, ErrTokenUserRejected, "the new sam must not inherit the old sam's token")
	})

	t.Run("deleted-and-re-enrolled", func(t *testing.T) {
		db := setupTokenUserTest(t)
		old, err := CreateUser(db, "pat", "pat-1", tokenTestIdP, CreatorSelf())
		require.NoError(t, err)
		setUsernameAssignedAt(t, db, old.ID, past)
		tok := claimsToken(t, tokenTestLocalIssuer, "pat", issued, "")

		require.NoError(t, DeleteUser(db, old.ID, "", true))
		_, err = CreateUser(db, "pat", "pat-2", tokenTestIdP, CreatorSelf())
		require.NoError(t, err)
		_, err = ResolveTokenUser(db, tok, true)
		assert.ErrorIs(t, err, ErrTokenUserRejected)
	})

	t.Run("renamed-away-and-free", func(t *testing.T) {
		db := setupTokenUserTest(t)
		sam, err := GetOrCreateLocalUser(db, "sam", CreatorSelf())
		require.NoError(t, err)
		require.NoError(t, RenameUser(db, sam.ID, "samuel"))

		// Enrolling "sam" afresh would need (sam, internal), which samuel
		// still holds: refused, not an internal error.
		_, err = ResolveTokenUser(db, claimsToken(t, tokenTestLocalIssuer, "sam", time.Now(), ""), true)
		assert.ErrorIs(t, err, ErrTokenUserRejected)
	})

	t.Run("no-iat", func(t *testing.T) {
		db := setupTokenUserTest(t)
		_, err := GetOrCreateLocalUser(db, "nia", CreatorSelf())
		require.NoError(t, err)
		_, err = ResolveTokenUser(db, claimsToken(t, tokenTestLocalIssuer, "nia", time.Time{}, ""), false)
		assert.ErrorIs(t, err, ErrTokenUserRejected)
	})
}

// A token of this server's for a name nobody holds is given a local account
// under it only when asked to, and goes on naming that account in later
// requests, however long after it was issued it was first used.
func TestResolveTokenUserEnrollsUnknownName(t *testing.T) {
	db := setupTokenUserTest(t)
	tok := claimsToken(t, tokenTestLocalIssuer, "newcomer", time.Now().Add(-time.Hour), "")

	got, err := ResolveTokenUser(db, tok, false)
	require.NoError(t, err)
	assert.Nil(t, got)

	got, err = ResolveTokenUser(db, tok, true)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "newcomer", got.Username)
	byIdentity, err := GetUserByIdentity(db, "newcomer", InternalIssuer)
	require.NoError(t, err)
	assert.Equal(t, got.ID, byIdentity.ID)

	again, err := ResolveTokenUser(db, tok, true)
	require.NoError(t, err)
	assert.Equal(t, got.ID, again.ID, "the token made the account, so it may name it")
	again, err = ResolveTokenUser(db, tok, false)
	require.NoError(t, err)
	assert.Equal(t, got.ID, again.ID)

	// So may a token for the name issued since; not one issued before.
	_, err = ResolveTokenUser(db, claimsToken(t, tokenTestLocalIssuer, "newcomer", time.Now(), ""), false)
	require.NoError(t, err)
	_, err = ResolveTokenUser(db, claimsToken(t, tokenTestLocalIssuer, "newcomer", time.Now().Add(-2*time.Hour), ""), false)
	assert.ErrorIs(t, err, ErrTokenUserRejected)
}

// A token issued while a since-deleted account held its name is that
// account's, and must not bring the name back as a new account. One issued
// after the deletion may.
func TestResolveTokenUserDoesNotReviveDeletedHolder(t *testing.T) {
	db := setupTokenUserTest(t)
	gone, err := GetOrCreateLocalUser(db, "gone", CreatorSelf())
	require.NoError(t, err)
	setUsernameAssignedAt(t, db, gone.ID, time.Now().Add(-2*time.Hour))
	before := claimsToken(t, tokenTestLocalIssuer, "gone", time.Now().Add(-time.Hour), "")
	require.NoError(t, DeleteUser(db, gone.ID, "", true))

	_, err = ResolveTokenUser(db, before, true)
	assert.ErrorIs(t, err, ErrTokenUserRejected)
	_, err = GetUserByUsername(db, "gone")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound, "the refused token must not have made an account")

	after := claimsToken(t, tokenTestLocalIssuer, "gone", time.Now().Add(time.Second), "")
	got, err := ResolveTokenUser(db, after, true)
	require.NoError(t, err)
	assert.NotEqual(t, gone.ID, got.ID)
}

// Any other issuer's token names its account by identity, linked or not, and
// cannot choose its account with a user_id claim.
func TestResolveTokenUserForeignIssuer(t *testing.T) {
	db := setupTokenUserTest(t)
	alice, err := CreateUser(db, "alice", "alice-sub", tokenTestIdP, CreatorSelf())
	require.NoError(t, err)
	_, err = CreateUserIdentity(db, alice.ID, "alice-elsewhere", "https://other.example.test")
	require.NoError(t, err)
	mallory, err := CreateUser(db, "mallory", "mallory-sub", tokenTestIdP, CreatorSelf())
	require.NoError(t, err)

	got, err := ResolveTokenUser(db, claimsToken(t, "https://other.example.test", "alice-elsewhere", time.Now(), ""), false)
	require.NoError(t, err)
	assert.Equal(t, alice.ID, got.ID, "a linked identity reaches its account")

	got, err = ResolveTokenUser(db, claimsToken(t, tokenTestIdP, "mallory-sub", time.Now(), alice.ID), false)
	require.NoError(t, err)
	assert.Equal(t, mallory.ID, got.ID, "an IdP's user_id claim must not choose the account")

	// The subject of an IdP's token is not a username either.
	got, err = ResolveTokenUser(db, claimsToken(t, tokenTestIdP, "alice", time.Now(), ""), false)
	require.NoError(t, err)
	assert.Nil(t, got)
}

// Renaming records when the account took its new name.
func TestRenameUserStampsUsernameAssignedAt(t *testing.T) {
	db := setupTokenUserTest(t)
	u, err := GetOrCreateLocalUser(db, "before", CreatorSelf())
	require.NoError(t, err)
	assert.False(t, u.UsernameAssignedAt.IsZero(), "a new account holds its name from creation")
	past := time.Now().Add(-time.Hour)
	setUsernameAssignedAt(t, db, u.ID, past)

	require.NoError(t, RenameUser(db, u.ID, "after"))
	got, err := GetUserByID(db, u.ID)
	require.NoError(t, err)
	assert.True(t, got.UsernameAssignedAt.After(past))
}

// An inactive account is refused however a token names it, and is let through
// again once it is reactivated.
func TestResolveTokenUserRefusesInactiveAccounts(t *testing.T) {
	db := setupTokenUserTest(t)
	alice, err := GetOrCreateLocalUser(db, "alice", CreatorSelf())
	require.NoError(t, err)
	fed, err := CreateUser(db, "fed", "fed-sub", tokenTestIdP, CreatorSelf())
	require.NoError(t, err)
	tokens := map[string]jwt.Token{
		"user_id":  claimsToken(t, tokenTestLocalIssuer, "alice", time.Now(), alice.ID),
		"username": claimsToken(t, tokenTestLocalIssuer, "alice", time.Now(), ""),
		"identity": claimsToken(t, tokenTestIdP, "fed-sub", time.Now(), ""),
	}
	owner := map[string]string{"user_id": alice.ID, "username": alice.ID, "identity": fed.ID}
	setStatus := func(st UserStatus) {
		require.NoError(t, db.Model(&User{}).Where("id IN ?", []string{alice.ID, fed.ID}).Update("status", st).Error)
	}

	setStatus(UserStatusInactive)
	for how, tok := range tokens {
		_, err := ResolveTokenUser(db, tok, true)
		assert.ErrorIs(t, err, ErrAccountInactive, how)
		assert.ErrorIs(t, err, ErrTokenUserRejected, "%s: an inactive account is one of the refusals", how)
		active, err := UserIsActive(db, owner[how])
		require.NoError(t, err)
		assert.False(t, active, how)
	}

	setStatus(UserStatusActive)
	for how, tok := range tokens {
		got, err := ResolveTokenUser(db, tok, false)
		require.NoError(t, err, how)
		assert.Equal(t, owner[how], got.ID, how)
		active, err := UserIsActive(db, owner[how])
		require.NoError(t, err)
		assert.True(t, active, how)
	}

	require.NoError(t, DeleteUser(db, fed.ID, "", true))
	active, err := UserIsActive(db, fed.ID)
	require.NoError(t, err)
	assert.False(t, active, "a deleted account is not active")
}
