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

package director

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jellydator/ttlcache/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestClientLocationHint checks that the X-Pelican-Client-Location header
// changes where the director sorts servers for, and nothing else.
func TestClientLocationHint(t *testing.T) {
	setGinTestMode()
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	resetHealthTests()
	shutdownStatUtils()
	serverAds.DeleteAll()
	t.Cleanup(func() {
		shutdownHealthTests()
		shutdownStatUtils()
		serverAds.DeleteAll()
		server_utils.ResetTestState()
	})
	SetStartupTime(time.Now().Add(-10 * time.Minute))
	t.Cleanup(func() { SetStartupTime(time.Now()) })

	require.NoError(t, param.Director_CacheSortMethod.Set(server_structs.DistanceType.String()))
	require.NoError(t, param.Director_CheckCachePresence.Set(false))
	require.NoError(t, param.Director_CheckOriginPresence.Set(false))
	require.NoError(t, param.Director_EnableClientLocationHint.Set(true))

	madison := server_structs.Coordinate{Lat: 43.07, Long: -89.40}
	amsterdam := server_structs.Coordinate{Lat: 52.37, Long: 4.90}

	// The request comes from an address in Amsterdam; the hinted address is in
	// Madison, and the third address is one MaxMind cannot place
	const connIP = "192.0.2.10"
	const hintIP = "203.0.113.7"
	const unknownIP = "198.51.100.200"
	oldMaxMind := getMaxMindCoordinate
	t.Cleanup(func() { getMaxMindCoordinate = oldMaxMind })
	getMaxMindCoordinate = func(addr netip.Addr) (server_structs.Coordinate, error) {
		switch addr.String() {
		case connIP:
			c := amsterdam
			c.Source = server_structs.CoordinateSourceMaxMind
			return c, nil
		case hintIP:
			c := madison
			c.Source = server_structs.CoordinateSourceMaxMind
			return c, nil
		default:
			return server_structs.Coordinate{}, maxmindError{Kind: MaxMindNullLatLonError, Message: "not found in maxmind db"}
		}
	}
	// ipFromOverride (192.168.1.4) is configured to sit in Madison
	setupOverrideCache(t)
	oldRand := clientIpRandAssignmentCache
	clientIpRandAssignmentCache = ttlcache.New(ttlcache.WithTTL[netip.Addr, server_structs.Coordinate](time.Minute))
	t.Cleanup(func() { clientIpRandAssignmentCache = oldRand })

	ns := server_structs.NamespaceAd{Path: "/loc", Caps: server_structs.Capabilities{PublicReads: true, Reads: true}}
	newAd := func(name, sType string, at server_structs.Coordinate) server_structs.ServerAd {
		u, err := url.Parse("https://" + name + ".example.org:8443")
		require.NoError(t, err)
		ad := server_structs.ServerAd{URL: *u, Type: sType, Latitude: at.Lat, Longitude: at.Long,
			Caps: server_structs.Capabilities{PublicReads: true, Reads: true}}
		ad.Initialize(name)
		return ad
	}
	for _, ad := range []server_structs.ServerAd{
		newAd("origin", server_structs.OriginType.String(), madison),
		newAd("cache-madison", server_structs.CacheType.String(), madison),
		newAd("cache-amsterdam", server_structs.CacheType.String(), amsterdam),
	} {
		serverAds.Set(ad.URL.String(), &server_structs.Advertisement{ServerAd: ad, NamespaceAds: []server_structs.NamespaceAd{ns}}, ttlcache.DefaultTTL)
	}

	const object = "/api/v1.0/director/object/loc/obj.txt"
	newCtx := func(headers map[string]string) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, object, nil)
		c.Request.RemoteAddr = connIP + ":40000"
		c.Request.Header.Set("User-Agent", "pelican-client/7.20.0")
		for k, v := range headers {
			c.Request.Header.Set(k, v)
		}
		return c, w
	}
	firstCache := func(t *testing.T, headers map[string]string) string {
		c, _ := newCtx(headers)
		_, cAds, _, err := getSortedAds(c, uuid.New())
		require.NoError(t, err)
		require.Len(t, cAds, 2)
		return cAds[0].ServerAd.Name
	}
	hint := func(v string) map[string]string {
		return map[string]string{"X-Pelican-Client-Location": v}
	}

	t.Run("without-a-hint-the-connection-address-decides", func(t *testing.T) {
		assert.Equal(t, "cache-amsterdam", firstCache(t, nil))
	})

	t.Run("an-ip-hint-decides", func(t *testing.T) {
		assert.Equal(t, "cache-madison", firstCache(t, hint("ip="+hintIP)))
	})

	t.Run("coordinates-decide", func(t *testing.T) {
		assert.Equal(t, "cache-madison", firstCache(t, hint("lat=43.1,long=-89.4")))
		assert.Equal(t, "cache-amsterdam", firstCache(t, hint("lat=52.4,long=4.9")))
	})

	t.Run("an-ip-hint-goes-through-geoip-overrides", func(t *testing.T) {
		assert.Equal(t, "cache-madison", firstCache(t, hint("ip="+ipFromOverride.String())))
	})

	t.Run("a-hint-outranks-the-callers-own-coordinate", func(t *testing.T) {
		headers := hint("ip=" + hintIP)
		headers["X-Pelican-Coordinate"] = "lat=52.37,long=4.90"
		assert.Equal(t, "cache-madison", firstCache(t, headers))
	})

	t.Run("the-adaptive-sort-uses-the-hint", func(t *testing.T) {
		require.NoError(t, param.Director_CacheSortMethod.Set(server_structs.AdaptiveType.String()))
		t.Cleanup(func() {
			require.NoError(t, param.Director_CacheSortMethod.Set(server_structs.DistanceType.String()))
		})
		// The adaptive sort is stochastic; it keeps only the closest server when
		// the working set is one
		require.NoError(t, param.Director_AdaptiveSortTruncateConstant.Set(1))
		t.Cleanup(func() { require.NoError(t, param.Director_AdaptiveSortTruncateConstant.Set(2)) })
		for range 5 {
			c, _ := newCtx(nil)
			_, cAds, _, err := getSortedAds(c, uuid.New())
			require.NoError(t, err)
			require.NotEmpty(t, cAds)
			assert.Equal(t, "cache-amsterdam", cAds[0].ServerAd.Name)

			c, _ = newCtx(hint("ip=" + hintIP))
			_, cAds, _, err = getSortedAds(c, uuid.New())
			require.NoError(t, err)
			require.NotEmpty(t, cAds)
			assert.Equal(t, "cache-madison", cAds[0].ServerAd.Name)
		}
	})

	t.Run("the-knob-turns-the-hint-off", func(t *testing.T) {
		require.NoError(t, param.Director_EnableClientLocationHint.Set(false))
		t.Cleanup(func() { require.NoError(t, param.Director_EnableClientLocationHint.Set(true)) })
		assert.Equal(t, "cache-amsterdam", firstCache(t, hint("ip="+hintIP)))

		// With the knob off the header is not read at all, malformed or not
		c, w := newCtx(hint("ip=bogus"))
		redirectToCache(c)
		assert.Equal(t, http.StatusTemporaryRedirect, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "cache-amsterdam")
	})

	t.Run("a-malformed-hint-is-refused", func(t *testing.T) {
		for _, bad := range []string{"ip=bogus", "203.0.113.7", "lat=43", "lat=100,long=0", "ip=203.0.113.7,lat=1,long=2"} {
			t.Run(bad, func(t *testing.T) {
				c, w := newCtx(hint(bad))
				redirectToCache(c)
				assert.Equal(t, http.StatusBadRequest, w.Code)
				assert.Contains(t, w.Body.String(), "X-Pelican-Client-Location")
				assert.Empty(t, w.Header().Get("Location"))
			})
		}
	})

	t.Run("the-redirect-follows-the-hint", func(t *testing.T) {
		c, w := newCtx(hint("ip=" + hintIP))
		redirectToCache(c)
		require.Equal(t, http.StatusTemporaryRedirect, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "cache-madison")
	})

	t.Run("the-recorded-client-is-the-connection", func(t *testing.T) {
		redirects := func() float64 {
			return testutil.ToFloat64(metrics.PelicanDirectorRedirectsTotal.With(prometheus.Labels{
				"destination": "cache", "status_code": "307", "version": "7.20.0", "network": "192.0.2.0",
			}))
		}
		hintedRedirects := func() float64 {
			return testutil.ToFloat64(metrics.PelicanDirectorRedirectsTotal.With(prometheus.Labels{
				"destination": "cache", "status_code": "307", "version": "7.20.0", "network": "203.0.113.0",
			}))
		}
		before, beforeHinted := redirects(), hintedRedirects()

		headers := hint("ip=" + hintIP)
		headers["X-Pelican-Debug"] = "true"
		c, w := newCtx(headers)
		redirectToCache(c)
		require.Equal(t, http.StatusTemporaryRedirect, w.Code)

		var info server_structs.RedirectInfo
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &info))
		assert.Equal(t, connIP, info.ClientInfo.IpAddr)
		assert.Equal(t, "ip="+hintIP, info.ClientInfo.LocationHint)
		assert.Equal(t, madison.Lat, info.ClientInfo.Coordinate.Lat)
		assert.Equal(t, madison.Long, info.ClientInfo.Coordinate.Long)

		assert.Equal(t, before+1, redirects(), "the redirect is counted for the connection's network")
		assert.Equal(t, beforeHinted, hintedRedirects(), "the redirect is not counted for the hinted network")
	})

	t.Run("a-geoip-miss-is-counted-for-the-connection", func(t *testing.T) {
		misses := func(network string) float64 {
			return testutil.ToFloat64(metrics.PelicanDirectorMaxMindClientErrorsTotal.With(prometheus.Labels{
				"network": network, "project": "unknown",
			}))
		}
		before, beforeHinted := misses("192.0.2.0"), misses("198.51.100.0")
		_ = firstCache(t, hint("ip="+unknownIP))
		assert.Equal(t, before+1, misses("192.0.2.0"))
		assert.Equal(t, beforeHinted, misses("198.51.100.0"))
		// The random placement is remembered for the hinted address, not the connection's
		assert.NotNil(t, clientIpRandAssignmentCache.Get(netip.MustParseAddr(unknownIP)))
		assert.Nil(t, clientIpRandAssignmentCache.Get(netip.MustParseAddr(connIP)))
	})

	t.Run("the-applied-hint-is-echoed", func(t *testing.T) {
		const applied = "X-Pelican-Client-Location-Applied"
		redirect := func(t *testing.T, handler func(*gin.Context), headers map[string]string) *httptest.ResponseRecorder {
			c, w := newCtx(headers)
			handler(c)
			require.Equal(t, http.StatusTemporaryRedirect, w.Code)
			return w
		}

		// The canonical form of the hint the sort used, on cache and origin
		// redirects alike
		w := redirect(t, redirectToCache, hint("ip="+hintIP))
		assert.Equal(t, "ip="+hintIP, w.Header().Get(applied))
		assert.NotEmpty(t, w.Header().Get("Link"))
		w = redirect(t, redirectToCache, hint("lat=43.10,long=-89.400"))
		assert.Equal(t, "lat=43.1,long=-89.4", w.Header().Get(applied))
		w = redirect(t, redirectToOrigin, hint("ip="+hintIP))
		assert.Equal(t, "ip="+hintIP, w.Header().Get(applied))

		// Absent without a hint
		w = redirect(t, redirectToCache, nil)
		assert.Empty(t, w.Header().Values(applied))

		// Absent when the knob is off
		require.NoError(t, param.Director_EnableClientLocationHint.Set(false))
		w = redirect(t, redirectToCache, hint("ip="+hintIP))
		require.NoError(t, param.Director_EnableClientLocationHint.Set(true))
		assert.Empty(t, w.Header().Values(applied))

		// Absent when the sort does not use the client's location
		require.NoError(t, param.Director_CacheSortMethod.Set(server_structs.RandomType.String()))
		w = redirect(t, redirectToCache, hint("ip="+hintIP))
		require.NoError(t, param.Director_CacheSortMethod.Set(server_structs.DistanceType.String()))
		assert.Empty(t, w.Header().Values(applied))
	})
}
