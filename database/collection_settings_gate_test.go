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

// Regression for issue #4021. A `write` grant gives access to a
// collection's data; it must not let the holder change the collection
// itself. UpdateCollection and the two metadata writers used to accept
// any caller who satisfied Collection_Modify, which `write` does, so a
// writer could rename a collection, make it public, or turn on the
// owner's sharing switch and then hand access to outsiders.
//
// The rule these tests pin: a collection's settings and metadata can
// be changed by its owner, by a member of its admin group, or by a
// collection / server admin. No ACL row is enough.

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const settingsGateCollectionID = "c-alpha"

// setupSettingsGateFixture builds one private collection with every
// kind of caller the gate has to tell apart:
//
//	alice  owner
//	bob    member of the admin group
//	carol  `write`, granted to her directly
//	wendy  `write`, through membership in a group
//	dave   `read`
//	lou    a legacy `owner` ACL row, from before collections had an owner
//	eve    no relationship to the collection
//	sam    no relationship either; the tests pass isAdmin=true for sam
//	       to stand in for a collection / server admin
func setupSettingsGateFixture(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupCollectionTestDB(t)

	for _, name := range []string{"alice", "bob", "carol", "wendy", "dave", "lou", "eve", "sam"} {
		require.NoError(t, db.Create(&User{
			ID: "u-" + name, Username: name, Sub: name + "@oidc",
			Issuer: "https://idp.example.com", Status: UserStatusActive,
		}).Error)
	}
	for _, g := range []struct{ id, name, member string }{
		{"g-admins", "alpha-admins", "u-bob"},
		{"g-writers", "alpha-writers", "u-wendy"},
	} {
		require.NoError(t, db.Create(&Group{
			ID: g.id, Name: g.name, CreatedBy: "u-alice", OwnerID: "u-alice",
		}).Error)
		require.NoError(t, db.Create(&GroupMember{
			GroupID: g.id, UserID: g.member, AddedBy: "u-alice",
		}).Error)
	}

	acl := func(subjectType ACLSubjectType, subjectID string, role AclRole) CollectionACL {
		return CollectionACL{
			CollectionID: settingsGateCollectionID,
			SubjectType:  subjectType,
			SubjectID:    subjectID,
			Role:         role,
			GrantedBy:    "u-alice",
		}
	}
	require.NoError(t, db.Create(&Collection{
		ID:          settingsGateCollectionID,
		Name:        "alpha",
		Description: "owner's text",
		OwnerID:     "u-alice",
		AdminID:     "g-admins",
		Namespace:   "/data/alpha",
		Visibility:  VisibilityPrivate,
		ACLs: []CollectionACL{
			acl(ACLSubjectUser, "u-carol", AclRoleWrite),
			acl(ACLSubjectGroup, "g-writers", AclRoleWrite),
			acl(ACLSubjectUser, "u-dave", AclRoleRead),
			acl(ACLSubjectUser, "u-lou", AclRoleOwner),
		},
	}).Error)
	require.NoError(t, db.Create(&CollectionMetadata{
		CollectionID: settingsGateCollectionID, Key: "doi", Value: "10.1/original",
	}).Error)
	return db
}

// settingsGateSnapshot is everything the gated calls can change.
type settingsGateSnapshot struct {
	Name, Description, OwnerID, AdminID string
	Visibility                          Visibility
	EnableSharing                       bool
	Metadata                            map[string]string
}

func takeSettingsGateSnapshot(t *testing.T, db *gorm.DB) settingsGateSnapshot {
	t.Helper()
	var c Collection
	require.NoError(t, db.Where("id = ?", settingsGateCollectionID).First(&c).Error)
	var rows []CollectionMetadata
	require.NoError(t, db.Where("collection_id = ?", settingsGateCollectionID).Find(&rows).Error)
	md := map[string]string{}
	for _, r := range rows {
		md[r.Key] = r.Value
	}
	return settingsGateSnapshot{
		Name: c.Name, Description: c.Description, OwnerID: c.OwnerID, AdminID: c.AdminID,
		Visibility: c.Visibility, EnableSharing: c.EnableSharing, Metadata: md,
	}
}

func TestCollectionSettingsGate(t *testing.T) {
	type caller struct {
		label, username, userID string
		// isAdmin is what the handlers pass down for a caller who
		// holds server.admin or server.collection_admin.
		isAdmin bool
		// canManage: may change the settings and metadata.
		canManage bool
		// canTransfer: may also hand the collection to another owner.
		canTransfer bool
	}
	callers := []caller{
		{label: "owner", username: "alice", userID: "u-alice", canManage: true, canTransfer: true},
		{label: "admin group member", username: "bob", userID: "u-bob", canManage: true},
		{label: "collection admin with no tie to the row", username: "sam", userID: "u-sam", isAdmin: true, canManage: true, canTransfer: true},
		{label: "write granted to the user", username: "carol", userID: "u-carol"},
		{label: "write granted through a group", username: "wendy", userID: "u-wendy"},
		{label: "read", username: "dave", userID: "u-dave"},
		// Ownership moved onto the row's owner and admin group; a
		// left-over `owner` ACL row is not either of those, and the
		// `canEdit` flag the API reports does not count it.
		{label: "legacy owner ACL row", username: "lou", userID: "u-lou"},
		{label: "no grant", username: "eve", userID: "u-eve"},
	}

	str := func(v string) *string { return &v }
	public := VisibilityPublic
	on := true
	update := func(db *gorm.DB, c caller, name, description *string, visibility *Visibility, ownerID, adminID *string, enableSharing *bool) error {
		return UpdateCollection(db, settingsGateCollectionID, c.username, c.userID, nil,
			name, description, visibility, ownerID, adminID, enableSharing, c.isAdmin)
	}
	operations := []struct {
		label string
		// ownerOnly marks the one change an admin group member is
		// refused: handing the collection to someone else.
		ownerOnly bool
		run       func(db *gorm.DB, c caller) error
	}{
		{label: "rename", run: func(db *gorm.DB, c caller) error {
			return update(db, c, str("renamed"), nil, nil, nil, nil, nil)
		}},
		{label: "change the description", run: func(db *gorm.DB, c caller) error {
			return update(db, c, nil, str("new text"), nil, nil, nil, nil)
		}},
		{label: "make public", run: func(db *gorm.DB, c caller) error {
			return update(db, c, nil, nil, &public, nil, nil, nil)
		}},
		{label: "turn on sharing", run: func(db *gorm.DB, c caller) error {
			return update(db, c, nil, nil, nil, nil, nil, &on)
		}},
		{label: "change the admin group", run: func(db *gorm.DB, c caller) error {
			return update(db, c, nil, nil, nil, nil, str("g-writers"), nil)
		}},
		{label: "transfer ownership", ownerOnly: true, run: func(db *gorm.DB, c caller) error {
			return update(db, c, nil, nil, nil, str("u-eve"), nil, nil)
		}},
		{label: "write metadata", run: func(db *gorm.DB, c caller) error {
			return UpsertCollectionMetadata(db, settingsGateCollectionID, c.username, c.userID, nil, "doi", "10.1/changed", c.isAdmin)
		}},
		{label: "add metadata", run: func(db *gorm.DB, c caller) error {
			return UpsertCollectionMetadata(db, settingsGateCollectionID, c.username, c.userID, nil, "license", "CC0", c.isAdmin)
		}},
		{label: "delete metadata", run: func(db *gorm.DB, c caller) error {
			return DeleteCollectionMetadata(db, settingsGateCollectionID, c.username, c.userID, nil, "doi", c.isAdmin)
		}},
	}

	for _, c := range callers {
		for _, op := range operations {
			allowed := c.canManage
			if op.ownerOnly {
				allowed = c.canTransfer
			}
			verdict := "is refused"
			if allowed {
				verdict = "is allowed"
			}
			t.Run(c.label+"/"+op.label+" "+verdict, func(t *testing.T) {
				db := setupSettingsGateFixture(t)
				before := takeSettingsGateSnapshot(t, db)

				err := op.run(db, c)

				after := takeSettingsGateSnapshot(t, db)
				if allowed {
					require.NoError(t, err)
					assert.NotEqual(t, before, after, "an allowed change must reach the row")
					return
				}
				require.ErrorIs(t, err, ErrForbidden)
				assert.Equal(t, before, after, "a refused call must leave the collection as it was")
			})
		}
	}
}

// The fix must not take away what `write` is for. A writer still reads
// the collection and its ACL list and still changes the member list;
// a reader still cannot.
func TestCollectionSettingsGateLeavesContentsToWriters(t *testing.T) {
	member := []string{"pelican://federation.example.com/data/alpha/object-1"}

	for _, writer := range []struct{ label, username, userID string }{
		{"write granted to the user", "carol", "u-carol"},
		{"write granted through a group", "wendy", "u-wendy"},
	} {
		t.Run(writer.label, func(t *testing.T) {
			db := setupSettingsGateFixture(t)

			_, err := GetCollection(db, settingsGateCollectionID, writer.username, writer.userID, nil, false)
			assert.NoError(t, err, "a writer can read the collection")
			_, err = GetCollectionMetadata(db, settingsGateCollectionID, writer.username, writer.userID, nil)
			assert.NoError(t, err, "a writer can read the metadata it can no longer change")
			_, err = GetCollectionAcls(db, settingsGateCollectionID, writer.username, writer.userID, nil, false)
			assert.NoError(t, err, "a writer can read the ACL list")

			require.NoError(t,
				AddCollectionMembers(db, settingsGateCollectionID, member, writer.username, writer.userID, nil, false),
				"a writer can add to the member list")
			require.NoError(t,
				RemoveCollectionMembers(db, settingsGateCollectionID, member, writer.username, writer.userID, nil, false),
				"a writer can remove from the member list")
		})
	}

	t.Run("read", func(t *testing.T) {
		db := setupSettingsGateFixture(t)
		_, err := GetCollection(db, settingsGateCollectionID, "dave", "u-dave", nil, false)
		assert.NoError(t, err, "a reader can read the collection")
		assert.ErrorIs(t,
			AddCollectionMembers(db, settingsGateCollectionID, member, "dave", "u-dave", nil, false),
			ErrForbidden, "a reader cannot change the member list")
	})
}

// The path that made #4021 more than a cosmetic bug: shares are an
// opt-in the owner controls, and a share lets its creator hand access
// to people the owner never approved. A writer must not be able to
// turn that opt-in on.
func TestWriterCannotOpenCollectionToShares(t *testing.T) {
	db := setupSettingsGateFixture(t)
	on := true
	carolsShare := CreateShareReq{
		ParentCollectionID: settingsGateCollectionID,
		Name:               "carols-share",
		Visibility:         VisibilityPrivate,
		OwnerID:            "u-carol",
	}

	_, err := CreateShare(db, carolsShare)
	require.ErrorIs(t, err, ErrSharingDisabled, "setup: sharing starts off")

	err = UpdateCollection(db, settingsGateCollectionID, "carol", "u-carol", nil,
		nil, nil, nil, nil, nil, &on, false)
	require.ErrorIs(t, err, ErrForbidden, "a writer cannot turn sharing on")

	_, err = CreateShare(db, carolsShare)
	require.ErrorIs(t, err, ErrSharingDisabled, "so the writer still cannot create a share")

	// The switch is the owner's. Once the owner turns it on, the same
	// writer can create a share, which is the designed behaviour.
	require.NoError(t, UpdateCollection(db, settingsGateCollectionID, "alice", "u-alice", nil,
		nil, nil, nil, nil, nil, &on, false))
	_, err = CreateShare(db, carolsShare)
	require.NoError(t, err)
}
