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

package director

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jellydator/ttlcache/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

const mockPathPreix string = "/foo/bar/"

func mockNamespaceAds(size int, serverPrefix string) []server_structs.NamespaceAd {
	namespaceAds := make([]server_structs.NamespaceAd, size)
	for i := 0; i < size; i++ {
		namespaceAds[i] = server_structs.NamespaceAd{
			Caps: server_structs.Capabilities{
				PublicReads: false,
			},
			Path: mockPathPreix + serverPrefix + "/" + fmt.Sprint(i),
			Issuer: []server_structs.TokenIssuer{{
				IssuerUrl: url.URL{},
			}},
			Generation: []server_structs.TokenGen{{
				MaxScopeDepth: 1,
				Strategy:      "",
				VaultServer:   "",
			}},
		}
	}
	return namespaceAds
}

func namespaceAdContainsPath(ns []server_structs.NamespaceAd, path string) bool {
	for _, v := range ns {
		if v.Path == path {
			return true
		}
	}
	return false
}

func TestListNamespaces(t *testing.T) {
	setup := func() {
		serverAds.DeleteAll()
	}

	mockOriginServerAd := server_structs.ServerAd{
		URL:       url.URL{Host: "origin.com", Scheme: "https"},
		Type:      server_structs.OriginType.String(),
		Latitude:  123.05,
		Longitude: 456.78,
	}
	mockOriginServerAd.Initialize("test-origin-server")

	mockCacheServerAd := server_structs.ServerAd{
		URL:       url.URL{Host: "cache.com", Scheme: "https"},
		Type:      server_structs.CacheType.String(),
		Latitude:  45.67,
		Longitude: 123.05,
	}
	mockCacheServerAd.Initialize("test-cache-server")

	t.Run("empty-entry", func(t *testing.T) {
		setup()
		ns := listNamespacesFromOrigins()

		// Initially there should be 0 namespaces registered
		assert.Equal(t, 0, len(ns), "List is not empty for empty namespace cache.")
	})
	t.Run("one-origin-namespace-entry", func(t *testing.T) {
		setup()
		serverAds.Set(mockOriginServerAd.URL.String(), &server_structs.Advertisement{
			ServerAd:     mockOriginServerAd,
			NamespaceAds: mockNamespaceAds(1, "origin1"),
		}, ttlcache.DefaultTTL)
		ns := listNamespacesFromOrigins()

		// Only one entry added
		assert.Equal(t, 1, len(ns), "List has length not equal to 1 for namespace cache with 1 entry.")
		assert.True(t, namespaceAdContainsPath(ns, mockPathPreix+"origin1/"+fmt.Sprint(0)), "Returned namespace path does not match what's added")
	})
	t.Run("multiple-origin-namespace-entries-from-same-origin", func(t *testing.T) {
		setup()
		serverAds.Set(mockOriginServerAd.URL.String(), &server_structs.Advertisement{
			ServerAd:     mockOriginServerAd,
			NamespaceAds: mockNamespaceAds(10, "origin1"),
		}, ttlcache.DefaultTTL)
		ns := listNamespacesFromOrigins()

		assert.Equal(t, 10, len(ns), "List has length not equal to 10 for namespace cache with 10 entries.")
		assert.True(t, namespaceAdContainsPath(ns, mockPathPreix+"origin1/"+fmt.Sprint(5)), "Returned namespace path does not match what's added")
	})
	t.Run("multiple-origin-namespace-entries-from-different-origins", func(t *testing.T) {
		setup()

		serverAds.Set(mockOriginServerAd.URL.String(), &server_structs.Advertisement{
			ServerAd:     mockOriginServerAd,
			NamespaceAds: mockNamespaceAds(10, "origin1"),
		}, ttlcache.DefaultTTL)
		// change the name field of serverAD as same name will cause cache to merge
		oldServerUrl := mockOriginServerAd.URL
		mockOriginServerAd.URL.Host = "origin2.com"

		serverAds.Set(mockOriginServerAd.URL.String(), &server_structs.Advertisement{
			ServerAd:     mockOriginServerAd,
			NamespaceAds: mockNamespaceAds(10, "origin2"),
		}, ttlcache.DefaultTTL)
		ns := listNamespacesFromOrigins()

		assert.Equal(t, 20, len(ns), "List has length not equal to 10 for namespace cache with 10 entries.")
		assert.True(t, namespaceAdContainsPath(ns, mockPathPreix+"origin1/"+fmt.Sprint(5)), "Returned namespace path does not match what's added")
		assert.True(t, namespaceAdContainsPath(ns, mockPathPreix+"origin2/"+fmt.Sprint(9)), "Returned namespace path does not match what's added")
		mockOriginServerAd.URL = oldServerUrl
	})
	t.Run("one-cache-namespace-entry", func(t *testing.T) {
		setup()
		serverAds.Set(mockCacheServerAd.URL.String(), &server_structs.Advertisement{
			ServerAd:     mockCacheServerAd,
			NamespaceAds: mockNamespaceAds(1, "cache1"),
		}, ttlcache.DefaultTTL)
		ns := listNamespacesFromOrigins()

		// Should not show namespace from cache server
		assert.Equal(t, 0, len(ns), "List is not empty for namespace cache with entry from cache server.")
	})
}

func TestListServerAds(t *testing.T) {

	mockOriginServerAd := server_structs.ServerAd{
		URL:       url.URL{Host: "origin.com", Scheme: "https"},
		Type:      server_structs.OriginType.String(),
		Latitude:  123.05,
		Longitude: 456.78,
	}
	mockOriginServerAd.Initialize("test-origin-server")

	mockCacheServerAd := server_structs.ServerAd{
		URL:       url.URL{Host: "cache.com", Scheme: "https"},
		Type:      server_structs.CacheType.String(),
		Latitude:  45.67,
		Longitude: 123.05,
	}
	mockCacheServerAd.Initialize("test-cache-server")

	t.Run("empty-cache", func(t *testing.T) {
		func() {
			serverAds.DeleteAll()
		}()
		ads := listAdvertisement([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType})
		assert.Equal(t, 0, len(ads))
	})

	t.Run("get-by-server-type", func(t *testing.T) {
		func() {
			serverAds.DeleteAll()
		}()
		mockOriginAd := server_structs.Advertisement{
			ServerAd:     mockOriginServerAd,
			NamespaceAds: []server_structs.NamespaceAd{},
		}
		mockCacheAd := server_structs.Advertisement{
			ServerAd:     mockCacheServerAd,
			NamespaceAds: []server_structs.NamespaceAd{},
		}

		serverAds.Set(mockOriginServerAd.URL.String(),
			&mockOriginAd, ttlcache.DefaultTTL)
		serverAds.Set(mockCacheServerAd.URL.String(),
			&mockCacheAd,
			ttlcache.DefaultTTL)

		adsAll := listAdvertisement([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType})
		assert.Equal(t, 2, len(adsAll))

		adsOrigin := listAdvertisement([]server_structs.ServerType{server_structs.OriginType})
		require.Equal(t, 1, len(adsOrigin))
		assert.EqualValues(t, &mockOriginAd, adsOrigin[0])

		adsCache := listAdvertisement([]server_structs.ServerType{server_structs.CacheType})
		require.Equal(t, 1, len(adsCache))
		assert.EqualValues(t, &mockCacheAd, adsCache[0])
	})
}

func TestCheckFilter(t *testing.T) {
	testCases := []struct {
		name         string
		mapItems     map[string]filterType
		serverToTest string
		filtered     bool
		ft           filterType
	}{
		{
			name:         "empty-list-return-false",
			serverToTest: "mock",
			filtered:     false,
		},
		{
			name:         "dne-return-false",
			serverToTest: "mock",
			mapItems:     map[string]filterType{"no-your-server": permFiltered},
			filtered:     false,
		},
		{
			name:         "perm-return-true",
			serverToTest: "mock",
			mapItems:     map[string]filterType{"mock": permFiltered, "no-your-server": tempFiltered},
			filtered:     true,
			ft:           permFiltered,
		},
		{
			name:         "temp-filter-return-true",
			serverToTest: "mock",
			mapItems:     map[string]filterType{"mock": tempFiltered, "no-your-server": permFiltered},
			filtered:     true,
			ft:           tempFiltered,
		},
		{
			name:         "temp-allow-return-false",
			serverToTest: "mock",
			mapItems:     map[string]filterType{"mock": tempAllowed, "no-your-server": permFiltered},
			filtered:     false,
			ft:           tempAllowed,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			filteredServersMutex.Lock()
			tmpMap := filteredServers
			filteredServers = tc.mapItems
			filteredServersMutex.Unlock()

			defer func() {
				filteredServersMutex.Lock()
				filteredServers = tmpMap
				filteredServersMutex.Unlock()
			}()

			getFilter, getType := checkFilter(tc.serverToTest)
			assert.Equal(t, tc.filtered, getFilter)
			assert.Equal(t, tc.ft, getType)

			// getAdsForPath answers this question from a snapshot instead of
			// re-locking per ad; the two must not be able to disagree.
			snapFilter, snapType := getFilteredServersSnapshot().check(tc.serverToTest)
			assert.Equal(t, getFilter, snapFilter, "snapshot disagreed with checkFilter")
			assert.Equal(t, getType, snapType, "snapshot disagreed with checkFilter")
		})
	}
}

// getFilteredServersSnapshot must be a copy, not a view: getAdsForPath walks it
// without the lock, so a concurrent writer editing the live map through the
// returned value would be a data race and would change the answer mid-request.
func TestFilteredServersSnapshotIsDetached(t *testing.T) {
	filteredServersMutex.Lock()
	tmpMap := filteredServers
	filteredServers = map[string]filterType{"mock": permFiltered}
	filteredServersMutex.Unlock()
	defer func() {
		filteredServersMutex.Lock()
		filteredServers = tmpMap
		filteredServersMutex.Unlock()
	}()

	snapshot := getFilteredServersSnapshot()
	filtered, ft := snapshot.check("mock")
	require.True(t, filtered)
	require.Equal(t, permFiltered, ft)

	// Mutating the live map must not reach a snapshot already handed out...
	filteredServersMutex.Lock()
	delete(filteredServers, "mock")
	filteredServers["later"] = tempFiltered
	filteredServersMutex.Unlock()

	filtered, ft = snapshot.check("mock")
	assert.True(t, filtered, "snapshot should still report the instant it was taken")
	assert.Equal(t, permFiltered, ft)
	laterFiltered, _ := snapshot.check("later")
	assert.False(t, laterFiltered, "snapshot should not see entries added after it was taken")

	// ...and writing through the snapshot must not reach the live map.
	snapshot["injected"] = permFiltered
	injected, _ := checkFilter("injected")
	assert.False(t, injected, "the snapshot aliased the live filteredServers map")
}

func TestListNamespacesFromRegistry(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	resetRegistryQueryState()
	t.Cleanup(resetRegistryQueryState)

	public := server_structs.Capabilities{PublicReads: true, Reads: true}
	ns := func(path string) server_structs.NamespaceAd {
		return server_structs.NamespaceAd{Path: path, Caps: public}
	}
	// What the poller stores for three registry-backed namespaces; the ingest
	// cleans the trailing slash off the third
	registry := ingestRegistryNamespaceAds([]server_structs.NamespaceAd{ns("/foo"), ns("/foo/bar"), ns("/baz/")})
	expected := []string{"/foo", "/foo/bar", "/baz"}

	tests := []struct {
		name    string
		origins []server_structs.NamespaceAd
		want    []string
	}{
		{name: "no-origins-lists-every-registry-namespace", want: expected},
		{name: "a-live-origin-shadows-its-path", origins: []server_structs.NamespaceAd{ns("/foo")}, want: []string{"/foo/bar", "/baz"}},
		{name: "a-trailing-slash-on-either-side-still-shadows", origins: []server_structs.NamespaceAd{ns("/foo/"), ns("/baz")}, want: []string{"/foo/bar"}},
		{name: "a-parent-or-child-path-is-a-different-namespace", origins: []server_structs.NamespaceAd{ns("/foo/bar")}, want: []string{"/foo", "/baz"}},
		{name: "an-unrelated-origin-shadows-nothing", origins: []server_structs.NamespaceAd{ns("/other")}, want: expected},
		{name: "two-origins-with-the-same-path-shadow-it-once", origins: []server_structs.NamespaceAd{ns("/foo"), ns("/foo")}, want: []string{"/foo/bar", "/baz"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registryNamespaceAds.Store(&registry)
			origins := slices.Clone(tt.origins)

			got := listNamespacesFromRegistry(origins)

			assert.Equal(t, tt.want, adPaths(got))
			for _, ad := range got {
				assert.True(t, ad.FromRegistry, "%s keeps its provenance", ad.Path)
			}
			assert.Equal(t, tt.origins, origins, "the origin list is left untouched")
			assert.Equal(t, expected, adPaths(getRegistryNamespaceAds()), "the snapshot is left untouched")
		})
	}

	t.Run("an-empty-snapshot-gives-an-empty-list", func(t *testing.T) {
		resetRegistryQueryState()
		assert.Empty(t, listNamespacesFromRegistry([]server_structs.NamespaceAd{ns("/foo")}))
	})
}

func TestListNamespacesV2IncludesRegistryAds(t *testing.T) {
	setGinTestMode()
	t.Cleanup(test_utils.SetupTestLogging(t))
	serverAds.DeleteAll()
	t.Cleanup(serverAds.DeleteAll)
	resetRegistryQueryState()
	t.Cleanup(resetRegistryQueryState)

	public := server_structs.Capabilities{PublicReads: true, Reads: true}
	issuer := server_structs.TokenIssuer{IssuerUrl: url.URL{Scheme: "https", Host: "issuer.example.org"}, BasePaths: []string{"/offline"}}

	origin := server_structs.ServerAd{URL: url.URL{Host: "origin.com", Scheme: "https"}, Type: server_structs.OriginType.String(), FromTopology: true}
	origin.Initialize("test-origin")
	originNs := []server_structs.NamespaceAd{{Path: "/served", Caps: public, FromTopology: true}}
	recordAd(context.Background(), origin, &originNs)

	registry := ingestRegistryNamespaceAds([]server_structs.NamespaceAd{
		{Path: "/served/", Caps: public}, // the live origin wins, trailing slash or not
		{Path: "/offline", Caps: server_structs.Capabilities{Reads: true}, Issuer: []server_structs.TokenIssuer{issuer}},
	})
	registryNamespaceAds.Store(&registry)

	router := gin.New()
	router.GET("/listNamespaces", listNamespacesV2)
	w := httptest.NewRecorder()
	req, err := http.NewRequest(http.MethodGet, "/listNamespaces", nil)
	require.NoError(t, err)
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// The response round-trips through the same struct caches read it into
	var got []server_structs.NamespaceAd
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, []string{"/served", "/offline", server_utils.MonitoringBaseNs}, adPaths(got))

	assert.True(t, got[0].FromTopology, "the origin's provenance survives")
	assert.False(t, got[0].FromRegistry)
	assert.True(t, got[1].FromRegistry)
	assert.False(t, got[1].FromTopology)
	require.Len(t, got[1].Issuer, 1)
	assert.Equal(t, "https://issuer.example.org", got[1].Issuer[0].IssuerUrl.String())
	assert.False(t, got[2].FromRegistry, "the monitoring namespace is the director's own")
}
