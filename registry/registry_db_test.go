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
	"context"
	"fmt"
	"testing"
	"time"

	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"

	"github.com/glebarez/sqlite"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func migrateTopologyTestTable() error {
	err := database.ServerDatabase.AutoMigrate(&Topology{})
	if err != nil {
		return fmt.Errorf("failed to migrate topology table: %v", err)
	}
	return nil
}

func setupMockRegistryDB(t *testing.T) {
	mockDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	database.ServerDatabase = mockDB
	require.NoError(t, err, "Error setting up mock namespace DB")

	// A ":memory:" SQLite database is private to the connection that created it. Tests
	// like the inactive registration cleanup run a goroutine that queries the DB
	// concurrently with the main test, so if the pool opens a second connection it lands
	// on a fresh, table-less database and queries fail intermittently with "no such
	// table". Pin the pool to a single connection so every caller shares one DB.
	sqlDB, err := mockDB.DB()
	require.NoError(t, err, "Error getting underlying sql.DB from mock registry DB")
	sqlDB.SetMaxOpenConns(1)

	// Enable foreign key constraints for SQLite
	err = database.ServerDatabase.Exec("PRAGMA foreign_keys = ON").Error
	require.NoError(t, err, "Error enabling foreign key constraints")

	err = database.ServerDatabase.AutoMigrate(
		&server_structs.Registration{},
		&Topology{},
		&server_structs.Server{},
		&server_structs.Service{},
		&server_structs.Contact{},
		&server_structs.Endpoint{},
		&server_structs.Downtime{},
		&database.User{},
		&database.Group{},
		&database.GroupMember{},
		&database.GroupInviteLink{},
		&database.UserIdentity{},
	)
	require.NoError(t, err, "Failed to migrate DB tables")
	// User.AfterFind reads the password_hash column, which only the
	// (unexported) credential projection declares; add it the way the real
	// migrations do so loading a *database.User works here too.
	require.NoError(t, database.ServerDatabase.Exec("ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''").Error)
}

func resetMockRegistryDB(t *testing.T) {
	tablesToClear := map[string]interface{}{
		"namespace": &server_structs.Registration{},
		"topology":  &Topology{},
		"server":    &server_structs.Server{},
		"service":   &server_structs.Service{},
		"contact":   &server_structs.Contact{},
		"endpoint":  &server_structs.Endpoint{},
		"downtimes": &server_structs.Downtime{},
	}

	for name, model := range tablesToClear {
		err := database.ServerDatabase.Where("1 = 1").Delete(model).Error
		require.NoError(t, err, "Error resetting %s DB", name)
	}
}

// addMockUser creates a live user with the given ID, if there isn't one, so
// it can be recorded as a registration's approver. resetMockRegistryDB
// leaves users in place, so repeat calls are harmless.
func addMockUser(t *testing.T, id string) {
	t.Helper()
	user := database.User{ID: id, Username: id, Sub: id, Issuer: "https://issuer.example", Status: database.UserStatusActive}
	require.NoError(t, database.ServerDatabase.Where(database.User{ID: id}).FirstOrCreate(&user).Error)
}

func teardownMockRegistryDB(t *testing.T) {
	err := database.ShutdownDB()
	require.NoError(t, err, "Error tearing down mock Registry DB")
}

func insertMockDBData(nss []server_structs.Registration) error {
	return database.ServerDatabase.Create(&nss).Error
}

func getLastNamespaceId() (int, error) {
	var namespace server_structs.Registration
	result := database.ServerDatabase.Select("id").Order("id DESC").First(&namespace)
	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return 0, errors.New("Empty database table.")
		} else {
			return 0, result.Error
		}
	}
	return namespace.ID, nil
}

// Compares expected Namespace slice against either a slice of Namespace ptr or just Namespace
func compareNamespaces(execpted []server_structs.Registration, returned interface{}, woPubkey bool) bool {
	var normalizedReturned []server_structs.Registration

	switch v := returned.(type) {
	case []server_structs.Registration:
		normalizedReturned = v
	case []*server_structs.Registration:
		for _, ptr := range v {
			if ptr != nil {
				normalizedReturned = append(normalizedReturned, *ptr)
			} else {
				// Handle nil pointers if necessary
				normalizedReturned = append(normalizedReturned, server_structs.Registration{}) // or some default value
			}
		}
	default:
		return false
	}

	if len(execpted) != len(normalizedReturned) {
		return false
	}
	for idx, nssEx := range execpted {
		nssRt := normalizedReturned[idx]
		if nssEx.Prefix != nssRt.Prefix ||
			(!woPubkey && nssEx.Pubkey != nssRt.Pubkey) ||
			nssEx.Identity != nssRt.Identity ||
			nssEx.AdminMetadata != nssRt.AdminMetadata {
			return false
		}
	}
	return true
}

func mockNamespace(prefix, pubkey, identity string, adminMetadata server_structs.AdminMetadata) server_structs.Registration {
	return server_structs.Registration{
		Prefix:        prefix,
		Pubkey:        pubkey,
		Identity:      identity,
		AdminMetadata: adminMetadata,
	}
}

// Some genertic mock data function to be shared with other test
// functions in this package. Please treat them as "constants"
var (
	mockNssWithNamespaces []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/test1", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
		mockNamespace("/test2", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
	}
	mockNssWithOrigins []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/origins/example.com", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
		mockNamespace("/origins/mockorigin.org", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
	}
	mockNssWithCaches []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/caches/random1", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
		mockNamespace("/caches/random2", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegApproved}),
	}
	mockNssWithNamespacesNotApproved []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/pending1", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
		mockNamespace("/pending2", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
	}
	mockNssWithOriginsNotApproved []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/origins/example.com", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
		mockNamespace("/origins/mockorigin.org", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
	}
	mockNssWithCachesNotApproved []server_structs.Registration = []server_structs.Registration{
		mockNamespace("/caches/pending1", "pubkey1", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
		mockNamespace("/caches/pending2", "pubkey2", "", server_structs.AdminMetadata{Status: server_structs.RegPending}),
	}
	mockNssWithMixed []server_structs.Registration = func() (mixed []server_structs.Registration) {
		mixed = append(mixed, mockNssWithNamespaces...)
		mixed = append(mixed, mockNssWithOrigins...)
		mixed = append(mixed, mockNssWithCaches...)
		return
	}()

	mockNssWithMixedNotApproved []server_structs.Registration = func() (mixed []server_structs.Registration) {
		mixed = append(mixed, mockNssWithNamespacesNotApproved...)
		mixed = append(mixed, mockNssWithOriginsNotApproved...)
		mixed = append(mixed, mockNssWithCachesNotApproved...)
		return
	}()

	mockCustomFields = map[string]interface{}{
		"key1": "value1",
		"key2": 2,
		"key3": true,
	}
)

func TestGetNamespaceById(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("return-error-with-empty-db", func(t *testing.T) {
		_, err := getRegistrationById(1)
		assert.Error(t, err)
	})

	t.Run("return-error-with-invalid-id", func(t *testing.T) {
		_, err := getRegistrationById(0)
		assert.Error(t, err)

		_, err = getRegistrationById(-1)
		assert.Error(t, err)
	})

	t.Run("return-namespace-with-correct-id", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockNs := mockNamespace("/test", "", "", server_structs.AdminMetadata{UserID: "foo"})
		mockNs.CustomFields = mockCustomFields
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)
		nss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(nss))

		got, err := getRegistrationById(nss[0].ID)
		require.NoError(t, err, "Error getting namespace by ID")
		mockNs.ID = nss[0].ID
		assert.Equal(t, mockNs, *got)
	})

	t.Run("return-error-with-id-dne", func(t *testing.T) {
		err := insertMockDBData(mockNssWithNamespaces)
		require.NoError(t, err)
		defer resetMockRegistryDB(t)
		_, err = getRegistrationById(100)
		assert.Error(t, err)
	})
}

func TestAddNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("set-default-fields", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone", SiteName: "test-site-name"})
		err := AddRegistration(&mockNs)
		require.NoError(t, err)
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		// We can do this because we pass the pointer of mockNs to AddRegistration which
		// then modify the fields and insert into database
		assert.Equal(t, mockNs.AdminMetadata.CreatedAt.Unix(), got[0].AdminMetadata.CreatedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.UpdatedAt.Unix(), got[0].AdminMetadata.UpdatedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.Status, got[0].AdminMetadata.Status)
	})

	t.Run("override-restricted-fields", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockCreateAt := time.Now().Add(time.Hour * 10)
		mockUpdatedAt := time.Now().Add(time.Minute * 20)
		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone", CreatedAt: mockCreateAt, UpdatedAt: mockUpdatedAt, SiteName: "test-site-name"})
		err := AddRegistration(&mockNs)
		require.NoError(t, err)
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)

		assert.NotEqual(t, mockCreateAt.Unix(), mockNs.AdminMetadata.CreatedAt.Unix())
		assert.NotEqual(t, mockUpdatedAt.Unix(), mockNs.AdminMetadata.UpdatedAt.Unix())
		// We can do this because we pass the pointer of mockNs to AddRegistration which
		// then modify the fields and insert into database
		assert.Equal(t, mockNs.AdminMetadata.CreatedAt.Unix(), got[0].AdminMetadata.CreatedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.UpdatedAt.Unix(), got[0].AdminMetadata.UpdatedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.Status, got[0].AdminMetadata.Status)
	})

	t.Run("insert-data-integrity", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockNs := mockNamespace(
			"/test",
			"pubkey",
			"identity",
			server_structs.AdminMetadata{
				UserID:                "someone",
				Description:           "Some description",
				SiteName:              "OSG",
				SecurityContactUserID: "security-001",
			})
		mockNs.CustomFields = mockCustomFields
		err := AddRegistration(&mockNs)
		require.NoError(t, err)
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		assert.Equal(t, mockNs.Pubkey, got[0].Pubkey)
		assert.Equal(t, mockNs.Identity, got[0].Identity)
		assert.Equal(t, mockNs.AdminMetadata.Description, got[0].AdminMetadata.Description)
		assert.Equal(t, mockNs.AdminMetadata.SiteName, got[0].AdminMetadata.SiteName)
		assert.Equal(t, mockNs.AdminMetadata.SecurityContactUserID, got[0].AdminMetadata.SecurityContactUserID)
		assert.Equal(t, mockCustomFields, got[0].CustomFields)
	})
}

func TestUpdateNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("update-on-dne-entry-returns-error", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockNs := mockNamespace("/test", "", "", server_structs.AdminMetadata{})
		err := updateRegistration(&mockNs, false, time.Time{})
		assert.Error(t, err)
	})

	t.Run("update-preserve-internal-fields", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		mockNs := mockNamespace("/test", "", "", server_structs.AdminMetadata{UserID: "foo"})
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)
		initialNss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(initialNss))
		initialNs := initialNss[0]
		assert.Equal(t, mockNs.Prefix, initialNs.Prefix)
		observedUpdatedAt := initialNs.AdminMetadata.UpdatedAt
		initialNs.AdminMetadata.UserID = "bar"
		initialNs.AdminMetadata.CreatedAt = time.Now().Add(10 * time.Hour)
		initialNs.AdminMetadata.UpdatedAt = time.Now().Add(10 * time.Hour)
		initialNs.AdminMetadata.Status = server_structs.RegApproved
		initialNs.AdminMetadata.ApproverID = "hacker"
		initialNs.AdminMetadata.ApprovedAt = time.Now().Add(10 * time.Hour)
		err = updateRegistration(initialNs, false, observedUpdatedAt)
		require.NoError(t, err)
		finalNss, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(finalNss))
		finalNs := finalNss[0]
		assert.Equal(t, mockNs.Prefix, finalNs.Prefix)
		assert.Equal(t, initialNs.AdminMetadata.UserID, finalNs.AdminMetadata.UserID) // we now allow changes to UserID
		assert.Equal(t, mockNs.AdminMetadata.CreatedAt.Unix(), finalNs.AdminMetadata.CreatedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.Status, finalNs.AdminMetadata.Status)
		assert.Equal(t, mockNs.AdminMetadata.ApprovedAt.Unix(), finalNs.AdminMetadata.ApprovedAt.Unix())
		assert.Equal(t, mockNs.AdminMetadata.ApproverID, finalNs.AdminMetadata.ApproverID)
		// DB first changes initialNs.AdminMetadata.UpdatedAt then commit
		assert.Equal(t, initialNs.AdminMetadata.UpdatedAt.Unix(), finalNs.AdminMetadata.UpdatedAt.Unix())
	})
}

func TestUpdateNamespaceOwnerEditPinsToRowInTransaction(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)
	defer resetMockRegistryDB(t)

	storedKey, err := test_utils.GenerateJWKS()
	require.NoError(t, err)
	rotatedKey, err := test_utils.GenerateJWKS()
	require.NoError(t, err)

	mockNs := mockNamespace("/foo", storedKey, "", server_structs.AdminMetadata{
		UserID:      "owner",
		Description: "old description",
		Institution: "1000",
		Status:      server_structs.RegApproved,
	})
	require.NoError(t, insertMockDBData([]server_structs.Registration{mockNs}))
	id, err := getLastNamespaceId()
	require.NoError(t, err)

	// The handler reads the row, then builds the owner's edit from it...
	edit, err := getRegistrationById(id)
	require.NoError(t, err)
	edit.AdminMetadata.Description = "new description"
	edit.AuthState = &server_structs.NamespaceAuthState{Capabilities: server_structs.Capabilities{Reads: true}}

	// ...and before it writes, the server pushes a rotated key for the prefix
	require.NoError(t, setRegistrationPubKey("/foo", rotatedKey))

	require.NoError(t, updateRegistration(edit, true, edit.AdminMetadata.UpdatedAt))

	got, err := getRegistrationById(id)
	require.NoError(t, err)
	assert.Equal(t, "new description", got.AdminMetadata.Description, "the owner's edit lands")
	assert.Equal(t, edit.AuthState, got.AuthState, "the owner's auth state lands")
	assert.Equal(t, rotatedKey, got.Pubkey, "the key rotated in between is not reverted by the owner's stale copy")
	assert.Equal(t, "owner", got.AdminMetadata.UserID)
	assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)
}

func TestUpdateNamespaceRefusesRowChangedSinceRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)
	defer resetMockRegistryDB(t)

	mockNs := mockNamespace("/foo", "pubkey", "", server_structs.AdminMetadata{
		UserID:      "owner",
		Description: "old description",
		Institution: "1000",
		Status:      server_structs.RegPending,
	})
	require.NoError(t, insertMockDBData([]server_structs.Registration{mockNs}))
	id, err := getLastNamespaceId()
	require.NoError(t, err)

	// The handler reads a Pending row, so it lets the owner edit every field...
	stale, err := getRegistrationById(id)
	require.NoError(t, err)
	edit := *stale
	edit.Prefix = "/bar"
	edit.AdminMetadata.Description = "new description"

	// ...and an admin approves the registration before the write lands
	addMockUser(t, "u-admin")
	require.NoError(t, updateRegistrationStatusById(id, server_structs.RegApproved, "u-admin"))

	err = updateRegistration(&edit, false, stale.AdminMetadata.UpdatedAt)
	require.ErrorIs(t, err, errRegistrationModified)

	got, err := getRegistrationById(id)
	require.NoError(t, err)
	assert.Equal(t, "/foo", got.Prefix, "an edit decided on the stale status is not written")
	assert.Equal(t, "old description", got.AdminMetadata.Description)
	assert.Equal(t, server_structs.RegApproved, got.AdminMetadata.Status)

	// A retry from a fresh read goes through
	fresh, err := getRegistrationById(id)
	require.NoError(t, err)
	retry := *fresh
	retry.AdminMetadata.Description = "new description"
	require.NoError(t, updateRegistration(&retry, true, fresh.AdminMetadata.UpdatedAt))
	got, err = getRegistrationById(id)
	require.NoError(t, err)
	assert.Equal(t, "new description", got.AdminMetadata.Description)
	assert.Equal(t, "/foo", got.Prefix)
}

func TestUpdateNamespaceStatusById(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)
	t.Run("return-error-if-id-dne", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		err := insertMockDBData(mockNssWithNamespaces)
		require.NoError(t, err)
		err = updateRegistrationStatusById(100, server_structs.RegApproved, "random")
		assert.Error(t, err)
	})

	t.Run("return-error-if-invalid-approver-userId", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone"})
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		err = updateRegistrationStatusById(got[0].ID, server_structs.RegApproved, "")
		assert.Error(t, err)
	})

	t.Run("return-error-if-approver-is-not-a-user", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		addMockUser(t, "deleted-approver")
		require.NoError(t, database.ServerDatabase.Delete(&database.User{ID: "deleted-approver"}).Error)
		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone"})
		require.NoError(t, insertMockDBData([]server_structs.Registration{mockNs}))
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))

		// Neither an unknown ID nor a deleted account can approve
		for _, approver := range []string{"no-such-user", "deleted-approver"} {
			err = updateRegistrationStatusById(got[0].ID, server_structs.RegApproved, approver)
			assert.Error(t, err, approver)
		}
		got, err = getAllRegistrations()
		require.NoError(t, err)
		assert.NotEqual(t, server_structs.RegApproved, got[0].AdminMetadata.Status)
		assert.Empty(t, got[0].AdminMetadata.ApproverID)
	})

	t.Run("update-status-with-valid-input-for-approval", func(t *testing.T) {
		defer resetMockRegistryDB(t)
		addMockUser(t, "approver1")

		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone"})
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)
		got, err := getAllRegistrations()
		require.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		err = updateRegistrationStatusById(got[0].ID, server_structs.RegApproved, "approver1")
		assert.NoError(t, err)
		got, err = getAllRegistrations()
		assert.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		assert.Equal(t, server_structs.RegApproved, got[0].AdminMetadata.Status)
		assert.Equal(t, "approver1", got[0].AdminMetadata.ApproverID)
		assert.NotEqual(t, time.Time{}, got[0].AdminMetadata.ApprovedAt)
	})

	t.Run("deny-does-not-modify-approval-fields", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		mockNs := mockNamespace("/test", "pubkey", "identity", server_structs.AdminMetadata{UserID: "someone"})
		err := insertMockDBData([]server_structs.Registration{mockNs})
		assert.NoError(t, err)
		got, err := getAllRegistrations()
		assert.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		err = updateRegistrationStatusById(got[0].ID, server_structs.RegDenied, "approver1")
		assert.NoError(t, err)
		got, err = getAllRegistrations()
		assert.NoError(t, err)
		require.Equal(t, 1, len(got))
		assert.Equal(t, mockNs.Prefix, got[0].Prefix)
		assert.Equal(t, server_structs.RegDenied, got[0].AdminMetadata.Status)
		assert.Equal(t, "", got[0].AdminMetadata.ApproverID)
		assert.Equal(t, time.Time{}, got[0].AdminMetadata.ApprovedAt)
	})
}

func TestGetNamespacesByFilter(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	_, cancel, egrp := test_utils.TestContext(context.Background(), t)
	defer func() { require.NoError(t, egrp.Wait()) }()
	defer cancel()

	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("return-error-for-unsupported-operations", func(t *testing.T) {
		filterNsID := server_structs.Registration{
			ID: 123,
		}

		_, err := getRegistrationsByFilter(filterNsID, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field ID")

		filterNsCF := server_structs.Registration{
			CustomFields: mockCustomFields,
		}
		_, err = getRegistrationsByFilter(filterNsCF, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported custom fields")

		filterNsIdentity := server_structs.Registration{
			Identity: "someIdentity",
		}

		_, err = getRegistrationsByFilter(filterNsIdentity, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field Identity")

		filterNsPubKey := server_structs.Registration{
			Pubkey: "somePubkey",
		}

		_, err = getRegistrationsByFilter(filterNsPubKey, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field PubKey")

		// Now, for AdminMetadata filters to work, we need to have a valid object
		resetMockRegistryDB(t)
		err = insertMockDBData([]server_structs.Registration{{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				SiteName:              "UW-Madison",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}})
		require.NoError(t, err)

		filterNsCreateAt := server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				CreatedAt: time.Now(),
			},
		}

		_, err = getRegistrationsByFilter(filterNsCreateAt, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field CreatedAt")

		filterNsUpdateAt := server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				UpdatedAt: time.Now(),
			},
		}

		_, err = getRegistrationsByFilter(filterNsUpdateAt, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field UpdatedAt")

		filterNsApproveAt := server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				ApprovedAt: time.Now(),
			},
		}

		_, err = getRegistrationsByFilter(filterNsApproveAt, "", false)
		require.Error(t, err, "Should return error for filtering against unsupported field ApprovedAt")
	})

	t.Run("filter-by-prefix-type", func(t *testing.T) {
		// Assuming mock data and insertMockDBData function exist
		resetMockRegistryDB(t)
		err := insertMockDBData(mockNssWithMixed)
		require.NoError(t, err)

		filterNs := server_structs.Registration{}
		gotNss, err := getRegistrationsByFilter(filterNs, prefixForNamespace, false)
		require.NoError(t, err)
		assert.NotEmpty(t, gotNss, "Should return non-empty result for namespacePrefix")
		assert.True(t, compareNamespaces(mockNssWithNamespaces, gotNss, true), "Returned nssOrigins does not match")

		gotOrigins, err := getRegistrationsByFilter(filterNs, prefixForOrigin, false)
		require.NoError(t, err)
		assert.NotEmpty(t, gotOrigins, "Should return non-empty result for originPrefix")
		assert.True(t, compareNamespaces(mockNssWithOrigins, gotOrigins, true), "Returned nssOrigins does not match")

		gotCaches, err := getRegistrationsByFilter(filterNs, prefixForCache, false)
		require.NoError(t, err)
		assert.NotEmpty(t, gotCaches, "Should return non-empty result for cachePrefix")
		assert.True(t, compareNamespaces(mockNssWithCaches, gotCaches, true))
	})

	t.Run("auth-state-is-loaded", func(t *testing.T) {
		// The list query names its columns, so a column added to the table is
		// invisible to every listing until it is named here too.
		resetMockRegistryDB(t)
		authState := &server_structs.NamespaceAuthState{
			Capabilities: server_structs.Capabilities{Reads: true, Listings: true},
			TokenIssuer: []server_structs.TokenIssuerResponse{{
				IssuerUrl: "https://issuer.example.org",
				BasePaths: []string{"/with-auth-state"},
			}},
		}
		err := insertMockDBData([]server_structs.Registration{
			{
				Prefix:        "/with-auth-state",
				AuthState:     authState,
				AdminMetadata: server_structs.AdminMetadata{Description: "has one", Status: server_structs.RegApproved},
			},
			{
				Prefix:        "/without-auth-state",
				AdminMetadata: server_structs.AdminMetadata{Description: "has none", Status: server_structs.RegApproved},
			},
		})
		require.NoError(t, err)

		got, err := getRegistrationsByFilter(server_structs.Registration{}, prefixForNamespace, false)
		require.NoError(t, err)
		require.Len(t, got, 2)
		byPrefix := map[string]server_structs.Registration{}
		for _, reg := range got {
			byPrefix[reg.Prefix] = reg
		}
		assert.Equal(t, authState, byPrefix["/with-auth-state"].AuthState, "the listing carries the stored auth state")
		assert.Nil(t, byPrefix["/without-auth-state"].AuthState, "a row without one lists nil")
	})

	t.Run("filter-by-admin-metadata", func(t *testing.T) {
		resetMockRegistryDB(t)
		err := insertMockDBData([]server_structs.Registration{{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				SiteName:              "UW-Madison",
				UserID:                "mockUserID",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}})
		require.NoError(t, err)

		filterNs := server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				Description: "description",
			},
		}

		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for Description")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				SiteName: "Madison",
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for SiteName")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "123456",
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for Institution")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				SecurityContactUserID: "contactUserID",
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for SecurityContactUserID")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				ApproverID: "mockApproverID",
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for ApproverID")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				Status: server_structs.RegPending,
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for Status")

		filterNs = server_structs.Registration{
			AdminMetadata: server_structs.AdminMetadata{
				UserID: "mockUserID",
			},
		}
		namespaces, err = getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for UserID")
	})

	t.Run("multiple-AND-match", func(t *testing.T) {
		resetMockRegistryDB(t)
		err := insertMockDBData([]server_structs.Registration{{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				SiteName:              "UW-Madison",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}})
		require.NoError(t, err)

		filterNs := server_structs.Registration{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}
		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for non-empty database without condition")
	})

	t.Run("fully-match", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockNs := server_structs.Registration{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				SiteName:              "UW-Madison",
				UserID:                "mockUserID",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		filterNs := mockNs
		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.NotEmpty(t, namespaces, "Should return non-empty result for non-empty database without condition")
	})

	t.Run("no-match", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockNs := server_structs.Registration{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				UserID:                "mockUserID",
				SiteName:              "UW-Madison",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}
		err := insertMockDBData([]server_structs.Registration{mockNs})
		require.NoError(t, err)

		filterNs := mockNs
		filterNs.AdminMetadata.Status = server_structs.RegDenied
		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.Empty(t, namespaces)
	})

	t.Run("empty-db-returns-empty-results", func(t *testing.T) {
		resetMockRegistryDB(t)

		filterNs := server_structs.Registration{}
		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.Empty(t, namespaces, "Should return empty result for empty database")
	})

	t.Run("filter-legacy-result", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockLeg := server_structs.Registration{
			Prefix: "/legacy/1",
		}
		mockNs := server_structs.Registration{
			Prefix: "/bar",
			AdminMetadata: server_structs.AdminMetadata{
				Description:           "Mock description",
				UserID:                "mockUserID",
				SiteName:              "UW-Madison",
				Institution:           "123456",
				SecurityContactUserID: "contactUserID",
				ApproverID:            "mockApproverID",
				Status:                server_structs.RegPending,
			},
		}
		err := insertMockDBData([]server_structs.Registration{mockLeg, mockNs})
		require.NoError(t, err)

		filterNs := server_structs.Registration{}
		// Filter out legacy namespaces
		namespaces, err := getRegistrationsByFilter(filterNs, "", false)
		require.NoError(t, err)
		assert.Len(t, namespaces, 1)
		assert.Equal(t, mockNs.Prefix, namespaces[0].Prefix)
		assert.EqualValues(t, mockNs.AdminMetadata, namespaces[0].AdminMetadata)

		// Want legacy namespaces
		namespaces, err = getRegistrationsByFilter(filterNs, "", true)
		require.NoError(t, err)
		assert.Len(t, namespaces, 1)
		assert.Equal(t, mockLeg.Prefix, namespaces[0].Prefix)
		assert.EqualValues(t, mockLeg.AdminMetadata, namespaces[0].AdminMetadata)
	})
}

// TestGetAllowedPrefixesForCaches verifies if the function
// getAllowedPrefixesForCaches correctly constructs the mapping
// from cache hostnames to allowed prefixes.
func TestGetAllowedPrefixesForCaches(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	mockCache1 := mockNamespace("/caches/cache1", "pubkey", "identity", server_structs.AdminMetadata{})
	err := insertMockDBData([]server_structs.Registration{mockCache1})
	assert.NoError(t, err)

	mockCache2 := mockNamespace("/caches/cache2", "pubkey", "identity", server_structs.AdminMetadata{})
	cache2CustomFields := map[string]interface{}{
		"AllowedPrefixes": []string{"*"},
	}
	mockCache2.CustomFields = cache2CustomFields
	err = insertMockDBData([]server_structs.Registration{mockCache2})
	assert.NoError(t, err)

	mockCache3 := mockNamespace("/caches/cache3", "pubkey", "identity", server_structs.AdminMetadata{})
	cache3CustomFields := map[string]interface{}{
		"AllowedPrefixes": []string{"/ns1", "/ns2/ns3"},
	}
	mockCache3.CustomFields = cache3CustomFields
	err = insertMockDBData([]server_structs.Registration{mockCache3})
	assert.NoError(t, err)

	allowedPrefixesForCachesMap, err := getAllowedPrefixesForCaches()
	require.NoError(t, err)

	_, exists := allowedPrefixesForCachesMap["cache1"]
	assert.False(t, exists)

	_, exists = allowedPrefixesForCachesMap["cache2"]
	assert.False(t, exists)

	actualPrefixes, exists := allowedPrefixesForCachesMap["cache3"]
	assert.True(t, exists)
	assert.ElementsMatch(t, cache3CustomFields["AllowedPrefixes"], actualPrefixes)
}

func TestGetAdvertisedNamespaceAds(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("empty-db-gives-an-empty-list", func(t *testing.T) {
		resetMockRegistryDB(t)
		ads, err := getAdvertisedNamespaceAds()
		require.NoError(t, err)
		require.NotNil(t, ads)
		assert.Empty(t, ads)
	})

	t.Run("only-approved-namespaces-with-an-auth-state-are-advertised", func(t *testing.T) {
		resetMockRegistryDB(t)

		approved := mockNamespace("/foo", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})
		approved.AuthState = mockAuthState()

		// Inserted in reverse prefix order to show the listing is sorted
		alsoApproved := mockNamespace("/bar", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})
		alsoApproved.AuthState = &server_structs.NamespaceAuthState{
			Capabilities: server_structs.Capabilities{PublicReads: true, Reads: true},
		}

		pending := mockNamespace("/pending", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegPending})
		pending.AuthState = mockAuthState()

		noState := mockNamespace("/no-state", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})

		// A server registration never gets an auth state through the API; one
		// written directly to the database must still not be advertised
		origin := mockNamespace("/origins/example.org", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})
		origin.AuthState = mockAuthState()

		// A stored auth state that no longer converts is skipped, not fatal
		broken := mockNamespace("/broken", "pubkey", "", server_structs.AdminMetadata{Status: server_structs.RegApproved})
		broken.AuthState = &server_structs.NamespaceAuthState{
			Capabilities: server_structs.Capabilities{Reads: true},
			TokenIssuer:  []server_structs.TokenIssuerResponse{{IssuerUrl: "not a url", BasePaths: []string{"/broken"}}},
		}

		require.NoError(t, insertMockDBData([]server_structs.Registration{approved, alsoApproved, pending, noState, origin, broken}))

		ads, err := getAdvertisedNamespaceAds()
		require.NoError(t, err)
		require.Len(t, ads, 2)

		assert.Equal(t, "/bar", ads[0].Path)
		assert.True(t, ads[0].Caps.PublicReads)
		assert.Empty(t, ads[0].Generation)
		assert.Empty(t, ads[0].Issuer)

		assert.Equal(t, "/foo", ads[1].Path)
		assert.Equal(t, server_structs.Capabilities{Reads: true, Listings: true}, ads[1].Caps)
		require.Len(t, ads[1].Generation, 1)
		assert.Equal(t, server_structs.OAuthStrategy, ads[1].Generation[0].Strategy)
		assert.Equal(t, "https://issuer.example.org", ads[1].Generation[0].CredentialIssuer.String())
		require.Len(t, ads[1].Issuer, 1)
		assert.Equal(t, "https://issuer.example.org", ads[1].Issuer[0].IssuerUrl.String())
		assert.Equal(t, []string{"/foo"}, ads[1].Issuer[0].BasePaths)
	})
}

func TestGetNamespaceJwksByPrefix(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	t.Run("db-query-error", func(t *testing.T) {
		resetMockRegistryDB(t)
		_, _, err := getRegistrationJwksByPrefix("/")
		require.Error(t, err)
	})

	t.Run("valid-prefix-empty-admin-metadata", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockJwks := jwk.NewSet()
		jwksByte, err := json.Marshal(mockJwks)
		require.NoError(t, err)

		err = insertMockDBData([]server_structs.Registration{mockNamespace("/foo", string(jwksByte), "", server_structs.AdminMetadata{})})
		require.NoError(t, err)
		_, admin_meta, err := getRegistrationJwksByPrefix("/foo")
		require.NoError(t, err)
		assert.Equal(t, server_structs.AdminMetadata{}, *admin_meta)
	})

	t.Run("valid-prefix-non-empty-admin-metadata", func(t *testing.T) {
		resetMockRegistryDB(t)
		mockJwks := jwk.NewSet()
		jwksByte, err := json.Marshal(mockJwks)
		require.NoError(t, err)

		err = insertMockDBData([]server_structs.Registration{mockNamespace("/foo", string(jwksByte), "", server_structs.AdminMetadata{Status: server_structs.RegApproved})})
		require.NoError(t, err)
		_, admin_meta, err := getRegistrationJwksByPrefix("/foo")
		require.NoError(t, err)
		assert.Equal(t, server_structs.RegApproved, admin_meta.Status)
	})
}

func topologyMockup(t *testing.T, namespaces []string) *httptest.Server {
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var namespaceList []map[string]string
		for _, ns := range namespaces {
			namespaceList = append(namespaceList, map[string]string{"path": ns})
		}

		jsonData, err := json.Marshal(map[string][]map[string]string{"namespaces": namespaceList})
		if err != nil {
			t.Fatal(err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(jsonData))
	}))

	return svr
}

func TestRegistryTopology(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	topoNamespaces := []string{"/topo/foo", "/topo/bar"}
	svr := topologyMockup(t, topoNamespaces)
	defer svr.Close()

	registryDB := t.TempDir()
	require.NoError(t, param.Server_DbLocation.Set(filepath.Join(registryDB, "test.sqlite")))
	require.NoError(t, param.Federation_TopologyNamespaceUrl.Set(svr.URL))
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))

	err := database.InitServerDatabase(server_structs.RegistryType)
	require.NoError(t, err)
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
	}()

	// Set value so that config.GetPreferredPrefix() returns "OSDF"
	_, err = config.SetPreferredPrefix(config.OsdfPrefix)
	assert.NoError(t, err)

	//Test topology table population
	err = migrateTopologyTestTable()
	require.NoError(t, err)
	err = PopulateTopology(context.Background())
	require.NoError(t, err)

	// Check that topology namespace exists
	exists, err := topologyNamespaceExistsByPrefix("/topo/foo")
	require.NoError(t, err)
	require.True(t, exists)

	// Check that topology namespace exists
	exists, err = topologyNamespaceExistsByPrefix("/topo/bar")
	require.NoError(t, err)
	require.True(t, exists)

	// Add a test namespace so we can test that checkExists still works
	ns := server_structs.Registration{
		ID:       0,
		Prefix:   "/regular/foo",
		Pubkey:   "",
		Identity: "",
		AdminMetadata: server_structs.AdminMetadata{
			SiteName: "test-sitename",
		},
	}
	err = AddRegistration(&ns)
	require.NoError(t, err)

	// Check that the regular namespace exists
	exists, err = topologyNamespaceExistsByPrefix("/regular/foo")
	require.NoError(t, err)
	require.False(t, exists)

	// Check that a bad namespace doesn't exist
	exists, err = registrationExistsByPrefix("/bad/namespace")
	require.NoError(t, err)
	require.False(t, exists)

	// No kill the old topo server, and remove a namespace
	svr.Close()
	svr.CloseClientConnections()

	topoNamespaces = []string{"/topo/foo", "/topo/baz"}
	svr = topologyMockup(t, topoNamespaces)
	require.NoError(t, param.Federation_TopologyNamespaceUrl.Set(svr.URL))
	defer svr.Close()

	// Re-populate topo
	//Test topology table population
	err = PopulateTopology(context.Background())
	require.NoError(t, err)

	// Check that /topo/foo still exists
	exists, err = topologyNamespaceExistsByPrefix("/topo/foo")
	require.NoError(t, err)
	require.True(t, exists)

	// And that /topo/baz was added
	exists, err = topologyNamespaceExistsByPrefix("/topo/baz")
	require.NoError(t, err)
	require.True(t, exists)

	// Check that /topo/bar is gone
	exists, err = topologyNamespaceExistsByPrefix("/topo/bar")
	require.NoError(t, err)
	require.False(t, exists)

	server_utils.ResetTestState()
}

func TestGetTopoPrefixString(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	t.Run("empty-arr", func(t *testing.T) {
		re := GetTopoPrefixString([]Topology{})
		assert.Empty(t, re)
	})

	t.Run("one-item", func(t *testing.T) {
		re := GetTopoPrefixString([]Topology{{Prefix: "/foo"}})
		assert.Equal(t, "/foo", re)
	})

	t.Run("multiple-items", func(t *testing.T) {
		re := GetTopoPrefixString([]Topology{{Prefix: "/foo"}, {Prefix: "/bar"}, {Prefix: "/barz"}})
		assert.Equal(t, "/foo, /bar, /barz", re)
	})
}

// TestClaimRegistration pins the contract of the one place ownership is
// written: only unowned rows can be claimed, only for a non-empty owner, and
// a repeated claim conflicts instead of silently overwriting the first owner.
func TestClaimRegistration(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	defer teardownMockRegistryDB(t)

	insertUnowned := func(t *testing.T) int {
		require.NoError(t, insertMockDBData([]server_structs.Registration{{Prefix: "/foo", Pubkey: "mock-key"}}))
		id, err := getLastNamespaceId()
		require.NoError(t, err)
		return id
	}

	t.Run("empty-owner-is-refused", func(t *testing.T) {
		resetMockRegistryDB(t)
		id := insertUnowned(t)

		require.Error(t, claimRegistration(id, ""))

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "", got.AdminMetadata.UserID, "a refused claim must not write an owner")
	})

	t.Run("unowned-row-is-claimed", func(t *testing.T) {
		resetMockRegistryDB(t)
		id := insertUnowned(t)

		require.NoError(t, claimRegistration(id, "u-owner-id"))

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-owner-id", got.AdminMetadata.UserID)
	})

	t.Run("second-claim-conflicts-and-does-not-overwrite", func(t *testing.T) {
		resetMockRegistryDB(t)
		id := insertUnowned(t)

		require.NoError(t, claimRegistration(id, "u-first-id"))
		require.ErrorIs(t, claimRegistration(id, "u-second-id"), errRegistrationAlreadyOwned)

		got, err := getRegistrationById(id)
		require.NoError(t, err)
		assert.Equal(t, "u-first-id", got.AdminMetadata.UserID, "the losing claim must not overwrite the first owner")
	})

	t.Run("missing-registration", func(t *testing.T) {
		resetMockRegistryDB(t)
		require.ErrorIs(t, claimRegistration(404404, "u-owner-id"), errRegistrationNotFound)
	})
}

// TestOwnerIdFromOidcIdentity covers the mapping the CLI --with-identity
// registration path uses so the owner column only ever holds Pelican user IDs.
func TestOwnerIdFromOidcIdentity(t *testing.T) {
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	const issA = "https://idp-a.example"
	const issB = "https://idp-b.example"
	alice, err := database.CreateUser(database.ServerDatabase, "alice", "sub-alice", issA, database.CreatorSelf())
	require.NoError(t, err)
	// A secondary identity linked to alice's account (inserted directly: the
	// mock DB lacks the credential view database.CreateUserIdentity consults)
	require.NoError(t, database.ServerDatabase.Create(&database.UserIdentity{
		ID: "ident-alice-b", UserID: alice.ID, Sub: "sub-alice-linked", Issuer: issB,
	}).Error)
	// The same subject under two providers belongs to two distinct accounts
	bobA, err := database.CreateUser(database.ServerDatabase, "bob-a", "sub-bob", issA, database.CreatorSelf())
	require.NoError(t, err)
	bobB, err := database.CreateUser(database.ServerDatabase, "bob-b", "sub-bob", issB, database.CreatorSelf())
	require.NoError(t, err)
	// A deactivated account
	carol, err := database.CreateUser(database.ServerDatabase, "carol", "sub-carol", issA, database.CreatorSelf())
	require.NoError(t, err)
	require.NoError(t, database.ServerDatabase.Model(&database.User{}).Where("id = ?", carol.ID).Update("status", database.UserStatusInactive).Error)

	assert.Equal(t, "", ownerIdFromOidcIdentity("", issA), "no subject, no owner")
	assert.Equal(t, "", ownerIdFromOidcIdentity("sub-alice", ""), "no issuer, no owner")
	assert.Equal(t, "", ownerIdFromOidcIdentity("sub-nobody", issA), "unknown identity stays unowned")
	assert.Equal(t, "", ownerIdFromOidcIdentity("sub-alice", issB), "same subject under another issuer is a different identity")

	assert.Equal(t, alice.ID, ownerIdFromOidcIdentity("sub-alice", issA), "primary identity resolves")
	assert.Equal(t, alice.ID, ownerIdFromOidcIdentity("sub-alice-linked", issB), "linked identity resolves to its account")
	assert.Equal(t, bobA.ID, ownerIdFromOidcIdentity("sub-bob", issA), "issuer disambiguates a shared subject")
	assert.Equal(t, bobB.ID, ownerIdFromOidcIdentity("sub-bob", issB), "issuer disambiguates a shared subject")

	assert.Equal(t, "", ownerIdFromOidcIdentity("sub-carol", issA), "an inactive account cannot become owner")
}
