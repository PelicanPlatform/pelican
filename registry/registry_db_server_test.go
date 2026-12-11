/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

func createTestNamespaces(t *testing.T) []server_structs.Registration {
	testNamespaces := []server_structs.Registration{
		{
			Prefix:   "/origins/test-origin-1.edu",
			Pubkey:   "test-pubkey-1",
			Identity: "test-identity-1",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "test-origin-1.edu",
				Institution: "Test University 1",
				Description: "Test origin server 1",
				Status:      server_structs.RegApproved,
				UserID:      "user1",
				CreatedAt:   time.Now(),
				UpdatedAt:   time.Now(),
			},
		},
		{
			Prefix:   "/caches/test-cache-1.edu",
			Pubkey:   "test-pubkey-2",
			Identity: "test-identity-2",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "test-cache-1.edu",
				Institution: "Test University 2",
				Description: "Test cache server 1",
				Status:      server_structs.RegApproved,
				UserID:      "user2",
				CreatedAt:   time.Now(),
				UpdatedAt:   time.Now(),
			},
		},
		{
			Prefix:   "/origins/test-origin-2.edu",
			Pubkey:   "test-pubkey-3",
			Identity: "test-identity-3",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "test-origin-2.edu",
				Institution: "Test University 1", // Same institution as first
				Description: "Test origin server 2",
				Status:      server_structs.RegApproved,
				UserID:      "user1",
				CreatedAt:   time.Now(),
				UpdatedAt:   time.Now(),
			},
		},
	}

	// Add namespaces which will automatically create servers
	for i := range testNamespaces {
		err := AddRegistration(&testNamespaces[i])
		require.NoError(t, err)
	}

	return testNamespaces
}

func TestServerNamespaceOperations(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	testNamespaces := createTestNamespaces(t)

	t.Run("getServerByRegistrationID", func(t *testing.T) {
		server, err := getServerByRegistrationID(testNamespaces[0].ID)
		require.NoError(t, err)
		require.NotNil(t, server)
		assert.Equal(t, "test-origin-1.edu", server.Name)
		assert.True(t, server.IsOrigin)
		assert.False(t, server.IsCache)
		require.Len(t, server.Registration, 1, "Expected exactly one registration")
		assert.Equal(t, "/origins/test-origin-1.edu", server.Registration[0].Prefix)
		assert.Equal(t, "Test University 1", server.Registration[0].AdminMetadata.Institution)
	})

	t.Run("GetServerByID", func(t *testing.T) {
		// First get the server ID
		serverByNs, err := getServerByRegistrationID(testNamespaces[0].ID)
		require.NoError(t, err)

		// Now get by server ID
		server, err := getServerByID(serverByNs.ID)
		require.NoError(t, err)
		require.NotNil(t, server)
		assert.Equal(t, serverByNs.ID, server.ID)
		assert.Equal(t, "test-origin-1.edu", server.Name)
	})

	t.Run("ListServers", func(t *testing.T) {
		servers, err := listServers()
		require.NoError(t, err)
		assert.Len(t, servers, 3) // Should have 3 servers

		// Verify server types
		originCount := 0
		cacheCount := 0
		for _, server := range servers {
			if server.IsOrigin {
				originCount++
			}
			if server.IsCache {
				cacheCount++
			}
		}
		assert.Equal(t, 2, originCount)
		assert.Equal(t, 1, cacheCount)
	})

	t.Run("GetServerByNonExistentNamespaceID", func(t *testing.T) {
		server, err := getServerByRegistrationID(999)
		require.NoError(t, err) // The function doesn't return an error for non-existent records
		// Instead, it returns a server with empty ID
		assert.Empty(t, server.ID)
	})

	t.Run("GetServerByNonExistentID", func(t *testing.T) {
		server, err := getServerByID("nonexist")
		require.NoError(t, err) // The function doesn't return an error for non-existent records
		// Instead, it returns a server with empty ID
		assert.Empty(t, server.ID)
	})
}

func TestAddNamespaceCreatesServers(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("AddOriginServer", func(t *testing.T) {
		ns := server_structs.Registration{
			Prefix: "/origins/new-origin.edu",
			Pubkey: "test-pubkey",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "new-origin.edu",
				Institution: "New University",
				Status:      server_structs.RegApproved,
			},
		}

		err := AddRegistration(&ns)
		require.NoError(t, err)

		// Verify server was created
		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)
		assert.True(t, server.IsOrigin)
		assert.False(t, server.IsCache)
		assert.Equal(t, "new-origin.edu", server.Name)
	})

	t.Run("AddCacheServer", func(t *testing.T) {
		ns := server_structs.Registration{
			Prefix: "/caches/new-cache.edu",
			Pubkey: "test-pubkey",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "new-cache.edu",
				Institution: "New University",
				Status:      server_structs.RegApproved,
			},
		}

		err := AddRegistration(&ns)
		require.NoError(t, err)

		// Verify server was created
		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)
		assert.False(t, server.IsOrigin)
		assert.True(t, server.IsCache)
		assert.Equal(t, "new-cache.edu", server.Name)
	})

	t.Run("AddDualServerType", func(t *testing.T) {
		// Generate a proper JWKS for the dual server test
		dualServerJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Create first namespace as origin
		originNs := server_structs.Registration{
			Prefix: "/origins/dual-server.edu",
			Pubkey: dualServerJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "dual-server.edu",
				Institution: "Dual University",
				Status:      server_structs.RegApproved,
			},
		}

		err = AddRegistration(&originNs)
		require.NoError(t, err)

		// Create second namespace as cache for same server
		cacheNs := server_structs.Registration{
			Prefix: "/caches/dual-server.edu",
			Pubkey: dualServerJWKS, // Same JWKS since it's the same server
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "dual-server.edu",
				Institution: "Dual University",
				Status:      server_structs.RegApproved,
			},
		}

		err = AddRegistration(&cacheNs)
		require.NoError(t, err)

		// Verify server has both origin and cache capabilities
		server, err := getServerByRegistrationID(originNs.ID)
		require.NoError(t, err)
		assert.True(t, server.IsOrigin)
		assert.True(t, server.IsCache)

		// Verify both namespaces map to same server
		server2, err := getServerByRegistrationID(cacheNs.ID)
		require.NoError(t, err)
		assert.Equal(t, server.ID, server2.ID)
	})

	t.Run("SkipNonServerNamespace", func(t *testing.T) {
		ns := server_structs.Registration{
			Prefix: "/regular/namespace",
			Pubkey: "test-pubkey",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "regular-namespace",
				Institution: "Regular University",
				Status:      server_structs.RegApproved,
			},
		}

		err := AddRegistration(&ns)
		require.NoError(t, err) // Should not error, just skip

		// Verify no server was created
		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)    // Function doesn't error for non-existent records
		assert.Empty(t, server.ID) // But returns empty server
	})

	t.Run("EmptySiteNameShouldFail", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		testJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Try to create registration with empty site name
		reg := server_structs.Registration{
			Prefix: "/origins/empty-sitename.edu",
			Pubkey: testJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "testuser",
				SiteName:    "", // Empty site name
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&reg)
		assert.Error(t, err, "Should fail with empty site name")
		assert.Contains(t, err.Error(), "Site Name is required", "Error should mention site name requirement")
	})
}

func TestUpdateNamespaceWithServerTables(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	// Create initial namespace
	ns := server_structs.Registration{
		Prefix: "/origins/update-test.edu",
		Pubkey: "test-pubkey",
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    "update-test.edu",
			Institution: "Update University",
			Status:      server_structs.RegApproved,
		},
	}

	err := AddRegistration(&ns)
	require.NoError(t, err)

	t.Run("UpdateNamespaceAndServer", func(t *testing.T) {
		// Update the namespace
		ns.AdminMetadata.SiteName = "updated-test.edu"
		ns.AdminMetadata.Description = "Updated description"

		err := updateRegistration(&ns, false, ns.AdminMetadata.UpdatedAt)
		require.NoError(t, err)

		// Verify server was updated
		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)
		assert.Equal(t, "updated-test.edu", server.Name)
		require.Len(t, server.Registration, 1, "Expected exactly one registration")
		assert.Equal(t, "Updated description", server.Registration[0].AdminMetadata.Description)
	})

	t.Run("UpdateServerTypeFlags", func(t *testing.T) {
		// Change to cache prefix (this would normally not happen in practice)
		ns.Prefix = "/caches/updated-test.edu"

		err := updateRegistration(&ns, false, ns.AdminMetadata.UpdatedAt)
		require.NoError(t, err)

		// Verify server flags were updated
		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)
		assert.False(t, server.IsOrigin)
		assert.True(t, server.IsCache)
	})
}

func TestServerTableConstraints(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("ServerNameUniqueness", func(t *testing.T) {
		// Generate a proper JWKS for the unique server test
		uniqueServerJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Create first namespace
		ns1 := server_structs.Registration{
			Prefix: "/origins/unique-server.edu",
			Pubkey: uniqueServerJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "unique-server.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&ns1)
		require.NoError(t, err)

		// Try to create another namespace with same site name but different prefix
		ns2 := server_structs.Registration{
			Prefix: "/caches/unique-server.edu", // Different prefix but same site name
			Pubkey: uniqueServerJWKS,            // Same JWKS since it's the same server
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "unique-server.edu", // Same site name
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}

		// This should succeed and update the existing server to be both origin and cache
		err = AddRegistration(&ns2)
		require.NoError(t, err)

		// Verify the server has both capabilities
		server, err := getServerByRegistrationID(ns1.ID)
		require.NoError(t, err)
		assert.True(t, server.IsOrigin)
		assert.True(t, server.IsCache)
	})

	t.Run("ForeignKeyConstraints", func(t *testing.T) {
		// Try to create service with non-existent namespace ID
		service := server_structs.Service{
			ServerID:       "test123",
			RegistrationID: 999, // Non-existent namespace
		}
		err := database.ServerDatabase.Create(&service).Error
		assert.Error(t, err) // Should fail due to foreign key constraint

		// Try to create endpoint with non-existent server ID
		endpoint := server_structs.Endpoint{
			ServerID: "nonexist",
			Endpoint: "https://test.edu:8443",
		}
		err = database.ServerDatabase.Create(&endpoint).Error
		assert.Error(t, err) // Should fail due to foreign key constraint

		// Try to create contact with non-existent server ID
		contact := server_structs.Contact{
			ServerID:    "nonexist",
			FullName:    "Test User",
			ContactInfo: "test@test.edu",
		}
		err = database.ServerDatabase.Create(&contact).Error
		assert.Error(t, err) // Should fail due to foreign key constraint
	})
}

func TestServerTableCascadeDelete(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	// Create a namespace which will create a server
	ns := server_structs.Registration{
		Prefix: "/origins/cascade-test.edu",
		Pubkey: "test-pubkey",
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    "cascade-test.edu",
			Institution: "Test University",
			Status:      server_structs.RegApproved,
		},
	}

	err := AddRegistration(&ns)
	require.NoError(t, err)

	// Get the server to create related records
	server, err := getServerByRegistrationID(ns.ID)
	require.NoError(t, err)

	// Create related records
	endpoint := server_structs.Endpoint{
		ServerID: server.ID,
		Endpoint: "https://cascade-test.edu:8443",
	}
	err = database.ServerDatabase.Create(&endpoint).Error
	require.NoError(t, err)

	contact := server_structs.Contact{
		ServerID:    server.ID,
		FullName:    "Test Admin",
		ContactInfo: "admin@cascade-test.edu",
	}
	err = database.ServerDatabase.Create(&contact).Error
	require.NoError(t, err)

	t.Run("CascadeDeleteOnServerDeletion", func(t *testing.T) {
		// Delete the server
		err := database.ServerDatabase.Delete(&server_structs.Server{}, "id = ?", server.ID).Error
		require.NoError(t, err)

		// Verify all related records were deleted
		var serviceCount, endpointCount, contactCount int64

		err = database.ServerDatabase.Model(&server_structs.Service{}).Where("server_id = ?", server.ID).Count(&serviceCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), serviceCount)

		err = database.ServerDatabase.Model(&server_structs.Endpoint{}).Where("server_id = ?", server.ID).Count(&endpointCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), endpointCount)

		err = database.ServerDatabase.Model(&server_structs.Contact{}).Where("server_id = ?", server.ID).Count(&contactCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), contactCount)
	})
}

func TestServerWithMultipleServices(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("ServerWithBothOriginAndCacheWithSameName", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		testJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Create an origin registration for a server
		originReg := server_structs.Registration{
			Prefix: "/origins/dual-service.edu",
			Pubkey: testJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "testuser",
				SiteName:    "dual-service.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&originReg)
		require.NoError(t, err, "Failed to add origin namespace")

		// Create a cache registration for the same server
		cacheReg := server_structs.Registration{
			Prefix: "/caches/dual-service.edu",
			Pubkey: testJWKS, // Same pubkey since it's the same server
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "testuser",
				SiteName:    "dual-service.edu", // Same site name
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&cacheReg)
		require.NoError(t, err, "Failed to add cache namespace")

		// Verify only one server was created (since they have the same site name)
		var serverCount int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Count(&serverCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), serverCount, "Expected exactly one server for both services")

		// Verify the server has both origin and cache flags set
		var server server_structs.Server
		err = database.ServerDatabase.Where("name = ?", "dual-service.edu").First(&server).Error
		require.NoError(t, err)
		assert.True(t, server.IsOrigin, "Server should be marked as origin")
		assert.True(t, server.IsCache, "Server should be marked as cache")

		// Verify two services were created
		var serviceCount int64
		err = database.ServerDatabase.Model(&server_structs.Service{}).Where("server_id = ?", server.ID).Count(&serviceCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(2), serviceCount, "Expected exactly two services for the server")

		// Test getServerByID returns both registrations
		serverReg, err := getServerByID(server.ID)
		require.NoError(t, err)
		require.NotNil(t, serverReg)
		assert.Equal(t, server.ID, serverReg.ID)
		assert.Equal(t, "dual-service.edu", serverReg.Name)
		assert.True(t, serverReg.IsOrigin)
		assert.True(t, serverReg.IsCache)

		// Verify both registrations are present
		require.Len(t, serverReg.Registration, 2, "Expected exactly two registrations")

		// Sort registrations by prefix for consistent testing
		registrations := serverReg.Registration
		if registrations[0].Prefix > registrations[1].Prefix {
			registrations[0], registrations[1] = registrations[1], registrations[0]
		}

		// Verify cache registration (comes first alphabetically)
		assert.Equal(t, "/caches/dual-service.edu", registrations[0].Prefix)
		assert.Equal(t, testJWKS, registrations[0].Pubkey)
		assert.Equal(t, "Test University", registrations[0].AdminMetadata.Institution)

		// Verify origin registration
		assert.Equal(t, "/origins/dual-service.edu", registrations[1].Prefix)
		assert.Equal(t, testJWKS, registrations[1].Pubkey)
		assert.Equal(t, "Test University", registrations[1].AdminMetadata.Institution)

		// Test getServerByRegistrationID works for both registrations
		originServer, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)
		require.Len(t, originServer.Registration, 2, "Expected both registrations when querying by origin ID")

		cacheServer, err := getServerByRegistrationID(cacheReg.ID)
		require.NoError(t, err)
		require.Len(t, cacheServer.Registration, 2, "Expected both registrations when querying by cache ID")

		// Both should return the same server
		assert.Equal(t, originServer.ID, cacheServer.ID)
		assert.Equal(t, serverReg.ID, originServer.ID)

		// Test listServers includes both registrations
		servers, err := listServers()
		require.NoError(t, err)
		require.Len(t, servers, 1, "Expected exactly one server in list")

		listedServer := servers[0]
		assert.Equal(t, server.ID, listedServer.ID)
		assert.True(t, listedServer.IsOrigin)
		assert.True(t, listedServer.IsCache)
		require.Len(t, listedServer.Registration, 2, "Listed server should have both registrations")
	})

	t.Run("DifferentPublicKeysForSameServerName", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// Generate two different JWKS
		firstJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		secondJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Create first registration
		firstReg := server_structs.Registration{
			Prefix: "/origins/conflicted-server.edu",
			Pubkey: firstJWKS,
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "user1",
				SiteName:    "conflicted-server.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&firstReg)
		require.NoError(t, err, "First registration should succeed")

		// Try to create second registration with same site name but different pubkey
		secondReg := server_structs.Registration{
			Prefix: "/caches/conflicted-server.edu",
			Pubkey: secondJWKS, // Different pubkey
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "user2",                 // Different user
				SiteName:    "conflicted-server.edu", // Same site name
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&secondReg)
		assert.Error(t, err, "Should fail when trying to register same server name with different pubkey")
		assert.Contains(t, err.Error(), "already exists", "Error should mention server already exists")
	})

	// The same public key is not enough to join an existing server when the caller
	// names a requester: that user has to own every service already on that server.
	t.Run("JoinNeedsServerOwner", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		serverJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		otherJWKS, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		const site = "owned-server.edu"
		newReg := func(prefix, pubkey, owner string) server_structs.Registration {
			return server_structs.Registration{
				Prefix: prefix,
				Pubkey: pubkey,
				AdminMetadata: server_structs.AdminMetadata{
					UserID:      owner,
					SiteName:    site,
					Institution: "Test University",
					Status:      server_structs.RegPending,
				},
			}
		}
		// requireRefused checks that reg is refused for its owner and that nothing was written
		requireRefused := func(reg server_structs.Registration, wantIsOrigin bool, wantRegs int) {
			t.Helper()
			err := AddRegistration(&reg, reg.AdminMetadata.UserID)
			require.ErrorIs(t, err, errNotServerOwner)
			exists, err := registrationExistsByPrefix(reg.Prefix)
			require.NoError(t, err)
			assert.False(t, exists, "A refused registration should not be saved")
			server, err := getServerByName(site)
			require.NoError(t, err)
			assert.Equal(t, wantIsOrigin, server.IsOrigin, "A refused registration should not change the server's flags")
			assert.True(t, server.IsCache)
			require.Len(t, server.Registration, wantRegs)
		}

		// A new server name has no owner to compare with
		cacheReg := newReg("/caches/"+site, serverJWKS, "user1")
		require.NoError(t, AddRegistration(&cacheReg, "user1"))

		// A different public key is a name conflict, whoever asks
		conflictReg := newReg("/origins/"+site, otherJWKS, "user1")
		err = AddRegistration(&conflictReg, "user1")
		require.Error(t, err)
		assert.NotErrorIs(t, err, errNotServerOwner)

		// The same public key from another user, and from a request with no user
		requireRefused(newReg("/origins/"+site, serverJWKS, "user2"), false, 1)
		requireRefused(newReg("/origins/"+site, serverJWKS, ""), false, 1)

		// The requester is what is checked, not the owner written in the registration
		spoofReg := newReg("/origins/"+site, serverJWKS, "user1")
		err = AddRegistration(&spoofReg, "user2")
		require.ErrorIs(t, err, errNotServerOwner)

		// More than one requester is a mistake by the caller
		err = AddRegistration(&spoofReg, "user1", "user1")
		require.Error(t, err)
		assert.NotErrorIs(t, err, errNotServerOwner)
		exists, err := registrationExistsByPrefix(spoofReg.Prefix)
		require.NoError(t, err)
		assert.False(t, exists, "A refused registration should not be saved")

		// The same public key from the server's owner joins the server
		ownerReg := newReg("/origins/"+site, serverJWKS, "user1")
		require.NoError(t, AddRegistration(&ownerReg, "user1"))
		server, err := getServerByName(site)
		require.NoError(t, err)
		assert.True(t, server.IsOrigin)
		assert.True(t, server.IsCache)
		require.Len(t, server.Registration, 2)

		// A caller that verified the private key joins without the check, the way
		// the server registers another service of its own. That registration is
		// unclaimed, so user1 no longer owns every registration on the server.
		unclaimedReg := newReg("/origins/second."+site, serverJWKS, "")
		require.NoError(t, AddRegistration(&unclaimedReg))
		requireRefused(newReg("/origins/third."+site, serverJWKS, "user1"), true, 3)
	})

	t.Run("MultipleServersWithDifferentNames", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		jwks1, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		jwks2, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Create first server
		server1Reg := server_structs.Registration{
			Prefix: "/origins/server1.edu",
			Pubkey: jwks1,
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "user1",
				SiteName:    "server1.edu",
				Institution: "University 1",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&server1Reg)
		require.NoError(t, err, "First server registration should succeed")

		// Create second server with different name
		server2Reg := server_structs.Registration{
			Prefix: "/caches/server2.edu",
			Pubkey: jwks2,
			AdminMetadata: server_structs.AdminMetadata{
				UserID:      "user2",
				SiteName:    "server2.edu", // Different site name
				Institution: "University 2",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&server2Reg)
		require.NoError(t, err, "Second server registration should succeed")

		// Verify two servers were created
		var serverCount int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Count(&serverCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(2), serverCount, "Expected exactly two servers")

		// Verify servers have correct flags
		var servers []server_structs.Server
		err = database.ServerDatabase.Find(&servers).Error
		require.NoError(t, err)
		require.Len(t, servers, 2)

		// Find each server and verify flags
		var server1, server2 server_structs.Server
		for _, s := range servers {
			if s.Name == "server1.edu" {
				server1 = s
			} else if s.Name == "server2.edu" {
				server2 = s
			}
		}

		assert.True(t, server1.IsOrigin, "Server1 should be marked as origin")
		assert.False(t, server1.IsCache, "Server1 should not be marked as cache")

		assert.False(t, server2.IsOrigin, "Server2 should not be marked as origin")
		assert.True(t, server2.IsCache, "Server2 should be marked as cache")
	})
}

func testDowntimeForServer(serverID, serverName string) server_structs.Downtime {
	now := time.Now().UnixMilli()
	return server_structs.Downtime{
		UUID:        uuid.NewString(),
		ServerID:    serverID,
		ServerName:  serverName,
		CreatedBy:   "test-user",
		UpdatedBy:   "test-user",
		Source:      "registry",
		Class:       server_structs.SCHEDULED,
		Description: "unit test downtime",
		Severity:    server_structs.NoSignificantOutageExpected,
		StartTime:   now,
		EndTime:     now + 3600000,
	}
}

// createPendingServerReg creates a Registration with RegPending status and returns it.
// The AddRegistration call creates the server row automatically for /origins/ and /caches/ prefixes.
// If pubkeyOpt is provided, that key is used; otherwise a fresh JWKS is generated automatically.
func createPendingServerReg(t *testing.T, prefix, siteName string, pubkeyOpt ...string) server_structs.Registration {
	t.Helper()
	var pubkey string
	if len(pubkeyOpt) > 0 {
		pubkey = pubkeyOpt[0]
	} else {
		var err error
		pubkey, err = test_utils.GenerateJWKS()
		require.NoError(t, err)
	}
	reg := server_structs.Registration{
		Prefix: prefix,
		Pubkey: pubkey,
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    siteName,
			Institution: "Test University",
			Status:      server_structs.RegPending,
		},
	}
	err := AddRegistration(&reg)
	require.NoError(t, err)
	return reg
}

// createPendingNamespaceReg adds a Pending data-namespace registration (a non-server prefix,
// e.g. "/apple/juice") with the given SiteName and pubkey, mimicking what an origin
// auto-registers for the namespaces it hosts. AddRegistration does not create a servers/services
// row for such a prefix, so it is exactly the orphan that reapOrphanedPendingNamespaces targets.
func createPendingNamespaceReg(t *testing.T, prefix, siteName, pubkey string) server_structs.Registration {
	t.Helper()
	reg := server_structs.Registration{
		Prefix: prefix,
		Pubkey: pubkey,
		AdminMetadata: server_structs.AdminMetadata{
			SiteName:    siteName,
			Institution: "Test University",
			Status:      server_structs.RegPending,
		},
	}
	require.NoError(t, AddRegistration(&reg))
	return reg
}

// registrationExists reports whether a registration row with the given ID is still present.
func registrationExists(t *testing.T, id int) bool {
	t.Helper()
	var count int64
	err := database.ServerDatabase.Model(&server_structs.Registration{}).Where("id = ?", id).Count(&count).Error
	require.NoError(t, err)
	return count > 0
}

// setServerLastSeenDirect directly updates the last_seen column in the DB.
func setServerLastSeenDirect(t *testing.T, serverID string, ts time.Time) {
	t.Helper()
	err := database.ServerDatabase.Model(&server_structs.Server{}).
		Where("id = ?", serverID).
		Update("last_seen", ts).Error
	require.NoError(t, err)
}

// TestDeleteRegistrationByID_RemovesDowntimes covers explicit downtime cleanup when the last
// service for a server is removed (no FK from downtimes to servers).
func TestDeleteRegistrationByID_RemovesDowntimes(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("deletes-downtimes-when-last-service-removed", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		ns := server_structs.Registration{
			Prefix: "/origins/downtime-reg-delete.edu",
			Pubkey: "test-pubkey",
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "downtime-reg-delete.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err := AddRegistration(&ns)
		require.NoError(t, err)

		server, err := getServerByRegistrationID(ns.ID)
		require.NoError(t, err)
		require.NotEmpty(t, server.ID)

		dt := testDowntimeForServer(server.ID, server.Name)
		err = database.ServerDatabase.Create(&dt).Error
		require.NoError(t, err)

		err = deleteRegistrationByID(ns.ID)
		require.NoError(t, err)

		var downtimeCount int64
		err = database.ServerDatabase.Model(&server_structs.Downtime{}).Where("server_id = ?", server.ID).Count(&downtimeCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), downtimeCount)

		var serverCount int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", server.ID).Count(&serverCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), serverCount)
	})

	t.Run("keeps-downtimes-when-other-service-remains", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		jwks, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		originReg := server_structs.Registration{
			Prefix: "/origins/downtime-dual.edu",
			Pubkey: jwks,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "downtime-dual.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&originReg)
		require.NoError(t, err)

		cacheReg := server_structs.Registration{
			Prefix: "/caches/downtime-dual.edu",
			Pubkey: jwks,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "downtime-dual.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&cacheReg)
		require.NoError(t, err)

		server, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)
		dt := testDowntimeForServer(server.ID, server.Name)
		err = database.ServerDatabase.Create(&dt).Error
		require.NoError(t, err)

		err = deleteRegistrationByID(originReg.ID)
		require.NoError(t, err)

		var downtimeCount int64
		err = database.ServerDatabase.Model(&server_structs.Downtime{}).Where("server_id = ?", server.ID).Count(&downtimeCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), downtimeCount)

		var serverCount int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", server.ID).Count(&serverCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), serverCount)
	})
}

func TestUpdateServerLastSeen(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("ErrorOnEmptyID", func(t *testing.T) {
		err := updateServerLastSeen("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server ID is required")
	})

	t.Run("NoErrorOnNonExistentServerID", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// A 0-row update is not an error: GORM emits "UPDATE ... WHERE id = ?",
		// which matches nothing, returns no error, and crucially does NOT insert.
		// This is what keeps getServerByPrefixHandler race-safe: if the server row
		// is deleted (e.g. by the inactive-registration cleanup goroutine) between
		// the read and this last_seen refresh, the refresh silently no-ops instead
		// of erroring or resurrecting the deleted server as a phantom row.
		err := updateServerLastSeen("doesnotexist")
		assert.NoError(t, err)

		// No phantom row should have been created by the no-op update.
		var count int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).
			Where("id = ?", "doesnotexist").Count(&count).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), count, "update on a non-existent ID must not insert a row")
	})

	t.Run("UpdatesTimestampForExistingServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/ts-update.edu", "ts-update.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)
		require.NotEmpty(t, srv.ID)

		// Push last_seen far into the past so we can detect a change.
		past := time.Now().UTC().Add(-1 * time.Hour)
		setServerLastSeenDirect(t, srv.ID, past)

		before := time.Now().UTC()
		err = updateServerLastSeen(srv.ID)
		require.NoError(t, err)

		var updated server_structs.Server
		err = database.ServerDatabase.Where("id = ?", srv.ID).First(&updated).Error
		require.NoError(t, err)

		assert.True(t, updated.LastSeen.After(before) || updated.LastSeen.Equal(before),
			"last_seen should be updated to now, got %v", updated.LastSeen)
	})

	t.Run("TimestampIncreasesWithRepeatedCalls", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/ts-progress.edu", "ts-progress.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)

		err = updateServerLastSeen(srv.ID)
		require.NoError(t, err)

		var first server_structs.Server
		err = database.ServerDatabase.Where("id = ?", srv.ID).First(&first).Error
		require.NoError(t, err)

		// Small sleep so clock advances.
		time.Sleep(10 * time.Millisecond)

		err = updateServerLastSeen(srv.ID)
		require.NoError(t, err)

		var second server_structs.Server
		err = database.ServerDatabase.Where("id = ?", srv.ID).First(&second).Error
		require.NoError(t, err)

		assert.True(t, second.LastSeen.After(first.LastSeen),
			"second last_seen (%v) should be after first (%v)", second.LastSeen, first.LastSeen)
	})
}

func TestDeleteServerByID(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	t.Run("DeletesServerAndCascadedRecords", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/del-cascade.edu", "del-cascade.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)
		require.NotEmpty(t, srv.ID)

		// Add an endpoint and contact so cascade deletes can be verified.
		ep := server_structs.Endpoint{ServerID: srv.ID, Endpoint: "https://del-cascade.edu:8443"}
		err = database.ServerDatabase.Create(&ep).Error
		require.NoError(t, err)

		ct := server_structs.Contact{ServerID: srv.ID, FullName: "Admin", ContactInfo: "admin@del-cascade.edu"}
		err = database.ServerDatabase.Create(&ct).Error
		require.NoError(t, err)

		err = deleteServerByID(srv.ID)
		require.NoError(t, err)

		// Server row gone.
		var serverCount int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", srv.ID).Count(&serverCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), serverCount)

		// Registration row gone.
		var regCount int64
		err = database.ServerDatabase.Model(&server_structs.Registration{}).Where("id = ?", reg.ID).Count(&regCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), regCount)

		// Cascaded records gone.
		var epCount, ctCount int64
		err = database.ServerDatabase.Model(&server_structs.Endpoint{}).Where("server_id = ?", srv.ID).Count(&epCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), epCount)
		err = database.ServerDatabase.Model(&server_structs.Contact{}).Where("server_id = ?", srv.ID).Count(&ctCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), ctCount)
	})

	t.Run("DeletesDualServiceServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// Different services on a server must share the same key
		originReg := createPendingServerReg(t, "/origins/dual-del.edu", "dual-del.edu")
		cacheReg := createPendingServerReg(t, "/caches/dual-del.edu", "dual-del.edu", originReg.Pubkey)

		srv, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)

		err = deleteServerByID(srv.ID)
		require.NoError(t, err)

		// Both registrations should be gone.
		var regCount int64
		err = database.ServerDatabase.Model(&server_structs.Registration{}).
			Where("id IN ?", []int{originReg.ID, cacheReg.ID}).Count(&regCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), regCount)

		// Services should be gone.
		var svcCount int64
		err = database.ServerDatabase.Model(&server_structs.Service{}).Where("server_id = ?", srv.ID).Count(&svcCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), svcCount)
	})
}

// withApprovalRequired turns on both registry approval flags for the duration of the
// test and restores their prior values on cleanup. deleteStaleServerRegistrations is a
// no-op unless both are set, so the deletion-path tests rely on this.
func withApprovalRequired(t *testing.T) {
	t.Helper()
	origOrigin := param.Registry_RequireOriginApproval.GetBool()
	origCache := param.Registry_RequireCacheApproval.GetBool()
	require.NoError(t, param.Registry_RequireOriginApproval.Set(true))
	require.NoError(t, param.Registry_RequireCacheApproval.Set(true))
	t.Cleanup(func() {
		require.NoError(t, param.Registry_RequireOriginApproval.Set(origOrigin))
		require.NoError(t, param.Registry_RequireCacheApproval.Set(origCache))
	})
}

func TestDeleteStaleServerRegistrations(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })
	withApprovalRequired(t)

	t.Run("EmptyDatabase", func(t *testing.T) {
		regs, servers, err := deleteStaleServerRegistrations(time.Now().UTC())
		require.NoError(t, err)
		assert.Equal(t, int(0), regs)
		assert.Equal(t, int(0), servers)
	})

	t.Run("DeletesPendingStaleServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/stale-pending.edu", "stale-pending.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)

		// Set last_seen well in the past.
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		cutoff := time.Now().UTC().Add(-1 * time.Hour) // older than 1h is stale
		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(cutoff)
		require.NoError(t, err)
		assert.Equal(t, int(1), regsDeleted)
		assert.Equal(t, int(1), serversDeleted)

		// Verify removal.
		var count int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", srv.ID).Count(&count).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), count)
	})

	t.Run("PreservesApprovedServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		pubkey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		reg := server_structs.Registration{
			Prefix: "/origins/approved-server.edu",
			Pubkey: pubkey,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "approved-server.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&reg)
		require.NoError(t, err)

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)

		// Make it look stale.
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		cutoff := time.Now().UTC().Add(-1 * time.Hour)
		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(cutoff)
		require.NoError(t, err)
		assert.Equal(t, int(0), regsDeleted, "approved server should not be deleted")
		assert.Equal(t, int(0), serversDeleted)

		var count int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", srv.ID).Count(&count).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), count)
	})

	t.Run("PreservesDeniedServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		pubkey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		reg := server_structs.Registration{
			Prefix: "/origins/denied-server.edu",
			Pubkey: pubkey,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "denied-server.edu",
				Institution: "Test University",
				Status:      server_structs.RegDenied,
			},
		}
		err = AddRegistration(&reg)
		require.NoError(t, err)

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(0), serversDeleted, "denied server should not be deleted")
	})

	t.Run("PreservesRecentPendingServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/recent-pending.edu", "recent-pending.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)

		// last_seen is recent (5 minutes ago), cutoff is 1 hour ago.
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-5*time.Minute))

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(0), serversDeleted, "recently active pending server should not be deleted")
	})

	// A pending server registration migrated from a DB version before the last_seen column
	// was introduced will have a zero timestamp for last_seen. Such registrations should not
	// be treated as stale.
	t.Run("SkipsServerWithZeroLastSeen", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg := createPendingServerReg(t, "/origins/zero-lastseen.edu", "zero-lastseen.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)

		// Explicitly zero out last_seen.
		err = database.ServerDatabase.Model(&server_structs.Server{}).
			Where("id = ?", srv.ID).
			Update("last_seen", time.Time{}).Error
		require.NoError(t, err)

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC())
		require.NoError(t, err)
		assert.Equal(t, int(0), serversDeleted, "server with zero last_seen should be skipped")
	})

	t.Run("MixedStatusPreservesServerWithAnyNonPending", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// Register origin as pending, then cache as approved (same server name → same server row).
		pendingReg := createPendingServerReg(t, "/origins/mixed-status.edu", "mixed-status.edu")

		approvedReg := server_structs.Registration{
			Prefix: "/caches/mixed-status.edu",
			Pubkey: pendingReg.Pubkey,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "mixed-status.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err := AddRegistration(&approvedReg)
		require.NoError(t, err)

		srv, err := getServerByRegistrationID(pendingReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(0), serversDeleted,
			"server with at least one approved registration must not be deleted")
	})

	t.Run("DeletesMultipleStaleServers", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		reg1 := createPendingServerReg(t, "/origins/stale1.edu", "stale1.edu")
		reg2 := createPendingServerReg(t, "/origins/stale2.edu", "stale2.edu")

		srv1, err := getServerByRegistrationID(reg1.ID)
		require.NoError(t, err)
		srv2, err := getServerByRegistrationID(reg2.ID)
		require.NoError(t, err)

		setServerLastSeenDirect(t, srv1.ID, time.Now().UTC().Add(-3*time.Hour))
		setServerLastSeenDirect(t, srv2.ID, time.Now().UTC().Add(-3*time.Hour))

		cutoff := time.Now().UTC().Add(-1 * time.Hour)
		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(cutoff)
		require.NoError(t, err)
		assert.Equal(t, int(2), regsDeleted)
		assert.Equal(t, int(2), serversDeleted)
	})

	t.Run("ReturnCountsForDualServiceStaleServer", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// Same server, two registrations (both pending).
		reg1 := createPendingServerReg(t, "/origins/dual-stale.edu", "dual-stale.edu")
		createPendingServerReg(t, "/caches/dual-stale.edu", "dual-stale.edu", reg1.Pubkey)

		srv, err := getServerByRegistrationID(reg1.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		cutoff := time.Now().UTC().Add(-1 * time.Hour)
		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(cutoff)
		require.NoError(t, err)
		assert.Equal(t, int(1), serversDeleted)
		assert.Equal(t, int(2), regsDeleted, "both registrations for the dual server should be counted")
	})

	t.Run("ReapsOrphanedPendingNamespaces", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		key, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Stale, all-pending origin and the two namespaces it auto-registered for itself
		// (same SiteName + key, no services link).
		originReg := createPendingServerReg(t, "/origins/apple.edu", "apple.edu", key)
		juice := createPendingNamespaceReg(t, "/apple/juice", "apple.edu", key)
		cider := createPendingNamespaceReg(t, "/apple/cider", "apple.edu", key)

		// Control: an unrelated namespace under a different site name must survive.
		otherKey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		banana := createPendingNamespaceReg(t, "/banana/bread", "banana.edu", otherKey)

		srv, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		// Only the server's own registration is counted; reaped namespaces are not.
		assert.Equal(t, int(1), regsDeleted, "reaped namespaces must not be counted as regsDeleted")
		assert.Equal(t, int(1), serversDeleted)

		assert.False(t, registrationExists(t, juice.ID), "orphaned pending namespace /apple/juice should be reaped")
		assert.False(t, registrationExists(t, cider.ID), "orphaned pending namespace /apple/cider should be reaped")
		assert.True(t, registrationExists(t, banana.ID), "namespace of a different site must be preserved")
	})

	t.Run("PreservesApprovedNamespaceOnReap", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		key, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		originReg := createPendingServerReg(t, "/origins/apple.edu", "apple.edu", key)

		// Same SiteName + key, but the namespace was independently approved: it must survive even
		// though its origin is reaped.
		approvedNs := server_structs.Registration{
			Prefix: "/apple/juice",
			Pubkey: key,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "apple.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		require.NoError(t, AddRegistration(&approvedNs))

		srv, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(1), serversDeleted)
		assert.True(t, registrationExists(t, approvedNs.ID), "approved namespace must not be reaped")
	})

	t.Run("PreservesNamespaceWithDifferentKey", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		originKey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		nsKey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		originReg := createPendingServerReg(t, "/origins/apple.edu", "apple.edu", originKey)
		// Same SiteName but a different key — not owned by this origin, must survive.
		ns := createPendingNamespaceReg(t, "/apple/juice", "apple.edu", nsKey)

		srv, err := getServerByRegistrationID(originReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		_, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(1), serversDeleted)
		assert.True(t, registrationExists(t, ns.ID), "namespace registered under a different key must not be reaped")
	})

	t.Run("SkipsCleanupWhenApprovalNotRequired", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// With approval turned off, a healthy server's registration stays Pending for its
		// whole lifetime (the approval check reports Approved regardless of stored status),
		// so a stale Pending registration is no longer a signal of abandonment. Disabling
		// either flag must short-circuit the whole cleanup.
		require.NoError(t, param.Registry_RequireOriginApproval.Set(false))
		t.Cleanup(func() { require.NoError(t, param.Registry_RequireOriginApproval.Set(true)) })

		reg := createPendingServerReg(t, "/origins/no-approval.edu", "no-approval.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-2*time.Hour))

		regsDeleted, serversDeleted, err := deleteStaleServerRegistrations(time.Now().UTC().Add(-1 * time.Hour))
		require.NoError(t, err)
		assert.Equal(t, int(0), regsDeleted)
		assert.Equal(t, int(0), serversDeleted, "cleanup must be skipped when approval is not required")

		var count int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).Where("id = ?", srv.ID).Count(&count).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), count, "stale pending server must survive when approval is off")
	})
}

func TestReapOrphanedPendingNamespaces(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })

	parseKeys := func(t *testing.T, jwks string) jwk.Set {
		t.Helper()
		set, err := jwk.ParseString(jwks)
		require.NoError(t, err)
		return set
	}

	t.Run("SkipsEmptySiteNameIdentity", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		key, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// A pending namespace with an empty SiteName, inserted directly because AddRegistration
		// rejects an empty SiteName. An identity with an empty SiteName must never match it,
		// otherwise one stale server with a blank name would sweep up unrelated rows.
		ns := server_structs.Registration{
			Prefix: "/apple/juice",
			Pubkey: key,
			AdminMetadata: server_structs.AdminMetadata{
				Institution: "Test University",
				Status:      server_structs.RegPending,
			},
		}
		require.NoError(t, database.ServerDatabase.Create(&ns).Error)

		err = reapOrphanedPendingNamespaces([]serverIdentity{{siteName: "", keys: parseKeys(t, key)}})
		require.NoError(t, err)
		assert.True(t, registrationExists(t, ns.ID), "namespace must survive an empty-SiteName identity")
	})
}

func TestLaunchInactiveRegistrationCleanup(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	setupMockRegistryDB(t)
	t.Cleanup(func() { teardownMockRegistryDB(t) })
	withApprovalRequired(t)

	t.Run("StopsCleanlyOnContextCancellation", func(t *testing.T) {
		// Use a long interval so the ticker never fires during this subtest.
		require.NoError(t, param.Registry_InactiveRegistrationCleanupInterval.Set(time.Minute))
		require.NoError(t, param.Registry_InactiveRegistrationTimeout.Set(20*time.Minute))

		ctx, cancel := context.WithCancel(context.Background())
		egrp, _ := errgroup.WithContext(ctx)

		LaunchInactiveRegistrationCleanup(ctx, egrp)

		cancel()
		assert.NoError(t, egrp.Wait())
	})

	t.Run("RemovesStaleRegistrationsOnTick", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		// Fire the ticker every 10 ms; consider servers inactive after 1 ms so
		// any server whose last_seen is in the past qualifies immediately.
		require.NoError(t, param.Registry_InactiveRegistrationCleanupInterval.Set(10*time.Millisecond))
		require.NoError(t, param.Registry_InactiveRegistrationTimeout.Set(time.Millisecond))

		reg := createPendingServerReg(t, "/origins/cleanup-goroutine.edu", "cleanup-goroutine.edu")

		srv, err := getServerByRegistrationID(reg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, srv.ID, time.Now().UTC().Add(-time.Hour))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		egrp, _ := errgroup.WithContext(ctx)

		LaunchInactiveRegistrationCleanup(ctx, egrp)

		// Poll until the server row disappears, or fail after 5 s.
		require.Eventually(t, func() bool {
			var count int64
			err := database.ServerDatabase.Model(&server_structs.Server{}).
				Where("id = ?", srv.ID).Count(&count).Error
			return err == nil && count == 0
		}, 5*time.Second, 20*time.Millisecond, "stale pending server was not removed")

		// Registration row must be gone too.
		var regCount int64
		err = database.ServerDatabase.Model(&server_structs.Registration{}).
			Where("id = ?", reg.ID).Count(&regCount).Error
		require.NoError(t, err)
		assert.Equal(t, int64(0), regCount, "registration linked to deleted server must be removed")

		cancel()
		assert.NoError(t, egrp.Wait())
	})

	t.Run("PreservesApprovedRegistrationOnTick", func(t *testing.T) {
		defer resetMockRegistryDB(t)

		require.NoError(t, param.Registry_InactiveRegistrationCleanupInterval.Set(10*time.Millisecond))
		require.NoError(t, param.Registry_InactiveRegistrationTimeout.Set(time.Millisecond))

		approvedKey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)
		pendingKey, err := test_utils.GenerateJWKS()
		require.NoError(t, err)

		// Approved server — must survive.
		approvedReg := server_structs.Registration{
			Prefix: "/origins/approved-goroutine.edu",
			Pubkey: approvedKey,
			AdminMetadata: server_structs.AdminMetadata{
				SiteName:    "approved-goroutine.edu",
				Institution: "Test University",
				Status:      server_structs.RegApproved,
			},
		}
		err = AddRegistration(&approvedReg)
		require.NoError(t, err)
		approvedSrv, err := getServerByRegistrationID(approvedReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, approvedSrv.ID, time.Now().UTC().Add(-time.Hour))

		// Witness pending server — used to confirm the cleanup goroutine has
		// fired at least once before we assert the approved server is still present.
		witnessReg := createPendingServerReg(t, "/origins/witness-goroutine.edu", "witness-goroutine.edu", pendingKey)
		witnessSrv, err := getServerByRegistrationID(witnessReg.ID)
		require.NoError(t, err)
		setServerLastSeenDirect(t, witnessSrv.ID, time.Now().UTC().Add(-time.Hour))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		egrp, _ := errgroup.WithContext(ctx)

		LaunchInactiveRegistrationCleanup(ctx, egrp)

		// Wait until the witness is gone — this proves cleanup ran at least once.
		require.Eventually(t, func() bool {
			var count int64
			err := database.ServerDatabase.Model(&server_structs.Server{}).
				Where("id = ?", witnessSrv.ID).Count(&count).Error
			return err == nil && count == 0
		}, 5*time.Second, 20*time.Millisecond, "witness pending server was not removed")

		// Approved server must still be present.
		var count int64
		err = database.ServerDatabase.Model(&server_structs.Server{}).
			Where("id = ?", approvedSrv.ID).Count(&count).Error
		require.NoError(t, err)
		assert.Equal(t, int64(1), count, "approved server must not be removed by cleanup")

		cancel()
		assert.NoError(t, egrp.Wait())
	})
}
