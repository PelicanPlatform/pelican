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
	"fmt"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/server_structs"
)

// The registry recorded approvers by login name: the CILogon subject for
// most approvals, and "admin" for the built-in account. The migration moves
// each onto the approver's user ID without crediting an approval to an
// account that could not have made it.
func TestMigrateLegacyRegistrationApprovers(t *testing.T) {
	const cilogon = "https://cilogon.org"
	approvedAt := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	before := approvedAt.Add(-24 * time.Hour)
	after := approvedAt.Add(24 * time.Hour)
	sub := func(n int) string { return fmt.Sprintf("http://cilogon.org/serverA/users/%d", n) }

	setup := func(t *testing.T) (*gorm.DB, *User) {
		db := setupCollectionTestDB(t)
		require.NoError(t, db.AutoMigrate(&server_structs.Registration{}))
		// The built-in admin is created now, long after the approvals it made
		admin := withExternalWebURL(t, db)
		return db, admin
	}
	addUser := func(t *testing.T, db *gorm.DB, id, username, subject, issuer string, createdAt time.Time) User {
		u := User{ID: id, Username: username, Sub: subject, Issuer: issuer,
			Status: UserStatusActive, CreatedBy: CreatorSelfEnrolled, CreatedAt: createdAt}
		require.NoError(t, db.Create(&u).Error)
		return u
	}
	addRegistration := func(t *testing.T, db *gorm.DB, prefix, approver string) int {
		reg := server_structs.Registration{
			Prefix: prefix,
			Pubkey: "mock-pubkey",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:   "example-site",
				Status:     server_structs.RegApproved,
				ApproverID: approver,
				ApprovedAt: approvedAt,
			},
		}
		require.NoError(t, db.Create(&reg).Error)
		return reg.ID
	}
	// warningAbout runs the migration and returns the one warning it logs
	// about the registration with the given prefix
	warningAbout := func(t *testing.T, db *gorm.DB, prefix string) string {
		hook := logrustest.NewLocal(log.StandardLogger())
		defer hook.Reset()
		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		found := []string{}
		for _, entry := range hook.AllEntries() {
			if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "("+prefix+")") {
				found = append(found, entry.Message)
			}
		}
		require.Len(t, found, 1, "warnings about %s", prefix)
		return found[0]
	}
	approverOf := func(t *testing.T, db *gorm.DB, id int) server_structs.AdminMetadata {
		var reg server_structs.Registration
		require.NoError(t, db.First(&reg, "id = ?", id).Error)
		return reg.AdminMetadata
	}

	t.Run("cilogon-subject-resolves-through-the-account", func(t *testing.T) {
		db, _ := setup(t)
		// One account still uses its subject as its username; the other
		// was renamed to an email address and keeps the subject in sub
		subjectNamed := addUser(t, db, "u-subject", sub(1), sub(1), cilogon, before)
		renamed := addUser(t, db, "u-renamed", "someone@example.org", sub(2), cilogon, after)
		first := addRegistration(t, db, "/first", sub(1))
		second := addRegistration(t, db, "/second", sub(2))

		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Equal(t, subjectNamed.ID, approverOf(t, db, first).ApproverID)
		// A subject is never reassigned, so an account created after the
		// approval is still the approver
		assert.Equal(t, renamed.ID, approverOf(t, db, second).ApproverID)
		// Only approver_id changes
		assert.Equal(t, "example-site", approverOf(t, db, first).SiteName)
		assert.True(t, approverOf(t, db, first).ApprovedAt.Equal(approvedAt))
	})

	t.Run("linked-identity-subject-resolves", func(t *testing.T) {
		db, _ := setup(t)
		u := addUser(t, db, "u-linked", "linked", "github-123", "https://github.com", before)
		require.NoError(t, db.Create(&UserIdentity{ID: "ident-1", UserID: u.ID, Sub: sub(3), Issuer: cilogon}).Error)
		id := addRegistration(t, db, "/linked", sub(3))

		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Equal(t, u.ID, approverOf(t, db, id).ApproverID)
	})

	t.Run("builtin-admin-resolves-though-created-later", func(t *testing.T) {
		db, admin := setup(t)
		id := addRegistration(t, db, "/by-admin", "admin")

		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Equal(t, admin.ID, approverOf(t, db, id).ApproverID)
	})

	t.Run("local-username-needs-an-account-from-before-the-approval", func(t *testing.T) {
		db, _ := setup(t)
		existing := addUser(t, db, "u-carol", "carol", "carol", testExternalWebURL, before)
		// "bob" was released and reclaimed after the approval: the new
		// holder must not be credited, even though their subject matches
		addUser(t, db, "u-new-bob", "bob", "bob", testExternalWebURL, after)
		carols := addRegistration(t, db, "/carol", "carol")
		bobs := addRegistration(t, db, "/bob", "bob")

		warning := warningAbout(t, db, "/bob")
		assert.Equal(t, existing.ID, approverOf(t, db, carols).ApproverID)
		assert.Equal(t, "bob", approverOf(t, db, bobs).ApproverID)
		// The warning names the newer account, so an operator can check it
		assert.Contains(t, warning, "u-new-bob")
		assert.Contains(t, warning, "after the approval")
	})

	t.Run("unknown-subject-waits-for-first-login", func(t *testing.T) {
		db, _ := setup(t)
		id := addRegistration(t, db, "/later", sub(4))

		warning := warningAbout(t, db, "/later")
		assert.Equal(t, sub(4), approverOf(t, db, id).ApproverID)
		assert.Contains(t, warning, sub(4))
		assert.Contains(t, warning, "no account")

		// The approver signs in, and the next startup picks them up
		u := addUser(t, db, "u-later", sub(4), sub(4), cilogon, after)
		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Equal(t, u.ID, approverOf(t, db, id).ApproverID)
	})

	t.Run("subject-under-two-issuers-is-left-alone", func(t *testing.T) {
		db, _ := setup(t)
		addUser(t, db, "u-one", "one", sub(5), cilogon, before)
		addUser(t, db, "u-two", "two", sub(5), "https://other-idp.example", before)
		id := addRegistration(t, db, "/ambiguous", sub(5))

		warning := warningAbout(t, db, "/ambiguous")
		assert.Equal(t, sub(5), approverOf(t, db, id).ApproverID)
		// Both accounts are named, with what tells them apart
		assert.Contains(t, warning, `user u-one (username "one"`)
		assert.Contains(t, warning, `user u-two (username "two"`)
		assert.Contains(t, warning, "https://other-idp.example")
	})

	t.Run("user-ids-are-kept-including-deleted-accounts", func(t *testing.T) {
		db, _ := setup(t)
		live := addUser(t, db, "u-live", "live", sub(6), cilogon, before)
		gone := addUser(t, db, "u-gone", "gone", sub(7), cilogon, before)
		require.NoError(t, db.Delete(&gone).Error)
		liveReg := addRegistration(t, db, "/live", live.ID)
		goneReg := addRegistration(t, db, "/gone", gone.ID)

		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Equal(t, live.ID, approverOf(t, db, liveReg).ApproverID)
		assert.Equal(t, gone.ID, approverOf(t, db, goneReg).ApproverID)
	})

	t.Run("unapproved-registrations-are-ignored", func(t *testing.T) {
		db, _ := setup(t)
		id := addRegistration(t, db, "/pending", "")

		require.NoError(t, migrateLegacyRegistrationApprovers(db))
		assert.Empty(t, approverOf(t, db, id).ApproverID)
	})
}
