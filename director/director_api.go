/***************************************************************
 *
 * Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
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
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// List all namespaces from origins registered at the director
func listNamespacesFromOrigins() []server_structs.NamespaceAd {
	ads := getServerAdsSnapshot()
	namespaces := make([]server_structs.NamespaceAd, 0, len(ads))
	for _, ad := range ads {
		if ad.Type == server_structs.OriginType.String() {
			namespaces = append(namespaces, ad.NamespaceAds...)
		}
	}
	return namespaces
}

// listNamespacesFromRegistry retrieves the namespaces advertised by the registry and
// filters out every path that is already advertised by a live origin.
func listNamespacesFromRegistry(originNs []server_structs.NamespaceAd) []server_structs.NamespaceAd {
	registryNs := getRegistryNamespaceAds()
	if len(registryNs) == 0 {
		return registryNs
	}
	advertised := make(map[string]struct{}, len(originNs))
	for _, ns := range originNs {
		advertised[path.Clean(ns.Path)] = struct{}{}
	}
	// getRegistryNamespaceAds returned a copy, so filtering it in place is safe
	kept := registryNs[:0]
	for _, ns := range registryNs {
		if _, shadowed := advertised[path.Clean(ns.Path)]; shadowed {
			continue
		}
		kept = append(kept, ns)
	}
	return kept
}

// List all advertisements in the TTL cache that match the serverType array
func listAdvertisement(serverTypes []server_structs.ServerType) []*server_structs.Advertisement {
	ads := make([]*server_structs.Advertisement, 0)
	for _, ad := range getServerAdsSnapshot() {
		for _, serverType := range serverTypes {
			if ad.Type == serverType.String() {
				ads = append(ads, ad)
			}
		}
	}
	return ads
}

// evalFilterStatus turns an entry read out of filteredServers into the
// (filtered, why) answer callers want.  It is pure so that the same decision
// can be made from a snapshot of the map as from the map itself, without
// either copy of the switch drifting from the other.
func evalFilterStatus(status filterType, exists bool) (bool, filterType) {
	// No filter entry
	if !exists {
		return false, ""
	}
	// Has filter entry
	switch status {
	case permFiltered:
		return true, permFiltered
	case tempFiltered:
		return true, tempFiltered
	case topoFiltered:
		return true, topoFiltered
	case serverFiltered:
		return true, serverFiltered
	case shutdownFiltered:
		return true, shutdownFiltered
	case tempAllowed:
		return false, tempAllowed
	default:
		log.Error("Unknown filterType: ", status)
		return false, ""
	}
}

// Check if a server is filtered from "production" servers by
// checking if a serverName is in the filteredServers map
//
// Prefer getFilteredServersSnapshot when asking about more than one server at
// a time: this takes filteredServersMutex on every call, and that mutex also
// guards serverDowntimes, topologyDowntimes and federationDowntimes.
func checkFilter(serverName string) (bool, filterType) {
	filteredServersMutex.RLock()
	defer filteredServersMutex.RUnlock()
	status, exists := filteredServers[serverName]
	return evalFilterStatus(status, exists)
}

// filteredServerSnapshot is a point-in-time copy of the filtered-server map,
// answering the same question checkFilter does without re-taking the lock.
type filteredServerSnapshot map[string]filterType

// getFilteredServersSnapshot returns a point-in-time copy of the filtered-server
// map.
//
// This is the same bargain getServerAdsSnapshot makes, for the same reason: a
// caller that asks about every advertised server -- getAdsForPath does, on
// every redirect -- would otherwise acquire filteredServersMutex once per ad,
// and that mutex is shared with the three downtime maps, so the traffic lands
// on bookkeeping that has nothing to do with the request.  The map holds only
// servers that are disabled, so it is far smaller than the ad list it is
// consulted for.
//
// A snapshot may go stale while the caller walks it.  So could the per-ad
// lookups it replaces: each one answered for a different instant, and nothing
// held them to a consistent view of the map.  One instant for the whole
// request is the better of the two.
func getFilteredServersSnapshot() filteredServerSnapshot {
	filteredServersMutex.RLock()
	defer filteredServersMutex.RUnlock()
	snapshot := make(filteredServerSnapshot, len(filteredServers))
	for name, status := range filteredServers {
		snapshot[name] = status
	}
	return snapshot
}

// check reports whether serverName is filtered, and why, as of the instant the
// snapshot was taken.
func (s filteredServerSnapshot) check(serverName string) (bool, filterType) {
	status, exists := s[serverName]
	return evalFilterStatus(status, exists)
}

// Configure TTL caches to enable cache eviction and other additional cache events handling logic
//
// The `ctx` is the context for listening to server shutdown event in order to cleanup internal cache eviction goroutine
func LaunchTTLCache(ctx context.Context, egrp *errgroup.Group) {
	// Start automatic expired item deletion
	go serverAds.Start()
	go namespaceKeys.Start()
	go clientIpRandAssignmentCache.Start()
	go clientIpGeoOverrideCache.Start()
	go directorAds.Start()
	go registeredNameCache.Start()

	// ttlcache runs each eviction handler on a goroutine of its own, outside the
	// cache's lock, and does not wait for it. The functions OnEviction returns
	// unregister a handler and wait for any of its calls still running; the
	// shutdown below uses them so that no handler outlives the director.
	stopServerAdsEvictions := serverAds.OnEviction(func(ctx context.Context, er ttlcache.EvictionReason, i *ttlcache.Item[string, *server_structs.Advertisement]) {
		serverAd := i.Value().ServerAd
		serverUrl := i.Key()
		log.Debugf("serverAds for %s server %s is evicted. Clean up started.", string(serverAd.Type), serverAd.Name)

		// Always lock statUtilsMutex first then healthTestUtilsMutex to avoid cyclic dependency
		func() {
			statUtilsMutex.Lock()
			defer statUtilsMutex.Unlock()
			statUtil, ok := statUtils[serverUrl]
			if ok {
				statUtil.Cancel()
				if err := statUtil.Errgroup.Wait(); err != nil {
					log.Info(fmt.Sprintf("Error happened when stopping origin %q stat goroutine group: %v", serverAd.Name, err))
				}
				delete(statUtils, serverUrl)
				log.Debugf("Stat util for %s server %s is deleted.", string(serverAd.Type), serverAd.Name)
				statUtil.ResultCache.DeleteAll()
				statUtil.ResultCache.Stop()
			} else {
				log.Debugf("Stat util not found for %s server %s when evicting the serverAd", string(serverAd.Type), serverAd.Name)
			}
		}()

		// Always lock statUtilsMutex first then healthTestUtilsMutex to avoid cyclic dependency
		var util *healthTestUtil
		var exists bool
		func() {
			healthTestUtilsMutex.RLock()
			defer healthTestUtilsMutex.RUnlock()
			util, exists = healthTestUtils[serverUrl]
		}()
		if exists && util != nil {
			log.Debugf("healthTestUtils: start clean up for %s server %s", string(serverAd.Type), serverAd.Name)
			// Only call cancel instead of deleting the util to make sure there's no nil ptr reference
			util.Cancel()
			if util.ErrGrp != nil {
				// Wait for the health-test goroutines to see the cancellation and
				// exit. This handler runs on its own goroutine, not under the
				// serverAds lock, so a health test that reads serverAds can still
				// finish its cycle and return.
				err := util.ErrGrp.Wait()
				if err != nil {
					log.Debugf("healthTestUtils: Errgroup returns error for %s %s %s", string(serverAd.Type), serverAd.Name, err.Error())
				} else {
					log.Debugf("healthTestUtils: Errgroup successfully emptied at TTL cache eviction for %s %s", string(serverAd.Type), serverAd.Name)
				}
			} else {
				log.Debugf("healthTestUtils: errgroup is nil when evict the registration from TTL cache for %s %s", string(serverAd.Type), serverAd.Name)
			}
		} else {
			log.Debugf("healthTestUtil: not found for %s when evicting TTL cache item", serverAd.Name)
		}
	})

	stopDirectorAdsEvictions := directorAds.OnEviction(func(ctx context.Context, er ttlcache.EvictionReason, i *ttlcache.Item[string, *directorInfo]) {
		info := i.Value()
		if info.cancel != nil {
			info.cancel()
		}
	})

	// Put stop logic in a separate goroutine so that parent function is not blocking
	egrp.Go(func() error {
		<-ctx.Done()
		log.Info("Gracefully stopping director TTL cache eviction...")
		serverAds.DeleteAll()
		serverAds.Stop()
		// DeleteAll started an eviction handler for every server ad; wait for
		// them, so their cleanup (and logging) finishes before shutdown does.
		stopServerAdsEvictions()
		namespaceKeys.DeleteAll()
		namespaceKeys.Stop()
		clientIpRandAssignmentCache.DeleteAll()
		clientIpRandAssignmentCache.Stop()
		clientIpGeoOverrideCache.DeleteAll()
		clientIpGeoOverrideCache.Stop()
		directorAdMutex.Lock()
		directorAds.DeleteAll()
		directorAds.Stop()
		directorAdMutex.Unlock()
		stopDirectorAdsEvictions()
		registeredNameCache.DeleteAll()
		registeredNameCache.Stop()
		log.Info("Director TTL cache eviction has been stopped")
		return nil
	})

}

// Launch a goroutine to scrape metrics from various TTL caches and maps in the director
func LaunchMapMetrics(ctx context.Context, egrp *errgroup.Group) {
	// Scrape TTL cache and map metrics for Prometheus
	egrp.Go(func() error {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				// serverAds
				sAdMetrics := serverAds.Metrics()
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "serverAds", "type": "insersions"}).Set(float64(sAdMetrics.Insertions))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "serverAds", "type": "evictions"}).Set(float64(sAdMetrics.Evictions))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "serverAds", "type": "hits"}).Set(float64(sAdMetrics.Hits))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "serverAds", "type": "misses"}).Set(float64(sAdMetrics.Misses))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "serverAds", "type": "total"}).Set(float64(serverAds.Len()))

				// JWKS
				jwksMetrics := namespaceKeys.Metrics()
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "jwks", "type": "insersions"}).Set(float64(jwksMetrics.Insertions))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "jwks", "type": "evictions"}).Set(float64(jwksMetrics.Evictions))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "jwks", "type": "hits"}).Set(float64(jwksMetrics.Hits))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "jwks", "type": "misses"}).Set(float64(jwksMetrics.Misses))
				metrics.PelicanDirectorTTLCache.With(prometheus.Labels{"name": "jwks", "type": "total"}).Set(float64(namespaceKeys.Len()))

				// Maps
				metrics.PelicanDirectorMapItemsTotal.WithLabelValues("filteredServers").Set(float64(len(filteredServers)))
				metrics.PelicanDirectorMapItemsTotal.WithLabelValues("healthTestUtils").Set(float64(len(healthTestUtils)))
				statUtilsLen := 0
				statUtilsEntries := 0
				func() {
					statUtilsMutex.RLock()
					defer statUtilsMutex.RUnlock()
					// Note we must call len(statUtils) with the read-lock held to ensure
					// a consistent value.
					statUtilsLen = len(statUtils)
					for _, info := range statUtils {
						statUtilsEntries += info.ResultCache.Len()
					}
				}()
				metrics.PelicanDirectorMapItemsTotal.WithLabelValues("serverStatUtils").Set(float64(statUtilsLen))
				metrics.PelicanDirectorMapItemsTotal.WithLabelValues("serverStatEntries").Set(float64(statUtilsEntries))
			}
		}
	})
}

func hookServerAdsCache() {
	// Hook into server ads cache
	// By hooking into the insertion and eviction events, we can keep track of the number of servers in the director
	// The metric is updated based on the server type, server name, and whether the server is from the topology
	// At any given moment, the metric represents the number of servers in the director

	serverAds.OnInsertion(func(ctx context.Context, ad *ttlcache.Item[string, *server_structs.Advertisement]) {
		serverAd := ad.Value()
		metrics.PelicanDirectorServerCount.With(prometheus.Labels{
			"server_name":   serverAd.Name,
			"server_type":   string(serverAd.Type),
			"from_topology": strconv.FormatBool(serverAd.FromTopology),
		}).Inc()
	})

	serverAds.OnEviction(func(ctx context.Context, er ttlcache.EvictionReason, ad *ttlcache.Item[string, *server_structs.Advertisement]) {
		serverAd := ad.Value()
		metrics.PelicanDirectorServerCount.With(prometheus.Labels{
			"server_name":   serverAd.Name,
			"server_type":   string(serverAd.Type),
			"from_topology": strconv.FormatBool(serverAd.FromTopology),
		}).Dec()

		// If the server has gone, it's safe to drop the cache.
		serverUrl := ad.Key()
		serverType := serverAd.Type
		statUtilsMutex.Lock()
		statUtilsEntry, ok := statUtils[ad.Key()]
		if ok {
			delete(statUtils, ad.Key())
		}
		statUtilsMutex.Unlock()
		if ok {
			// Run the stat cleanup in the background. (ttlcache already runs
			// this handler on its own goroutine, outside the cache's lock, so
			// this is not needed to release a lock.)
			go func() {
				// Note we don't call statUtilsEntry.Cancel() here; instead, let any running
				// query go to completion to prevent disrupting any last-ditch stat's.
				if err := statUtilsEntry.Errgroup.Wait(); err != nil {
					log.Infoln("Error happened when stopping", serverType, serverUrl, "stat routines:", err)
				}
				statUtilsEntry.ResultCache.DeleteAll()
				statUtilsEntry.ResultCache.Stop()
			}()
		}
	})
}

// Populate internal filteredServers map using Director.FilteredServers param and director db
func ConfigFilteredServers() {
	filteredServersMutex.Lock()
	defer filteredServersMutex.Unlock()

	if param.Director_FilteredServers.IsSet() {
		for _, sn := range param.Director_FilteredServers.GetStringSlice() {
			filteredServers[sn] = permFiltered
		}
		log.Debugln("Loaded server downtime configuration from the Director.FilteredServers parameter:", filteredServers)
	}
}

// Start a goroutine to query director's Prometheus endpoint for origin/cache server I/O stats
// and save the value to the corresponding serverAd.
// If ever we cannot determine the I/O stat, we set the IOLoad to -1 to indicate unknown state.
// The IOLoad value is used by the director to determine the best server to route a client request to.
func LaunchServerIOQuery(ctx context.Context, egrp *errgroup.Group) {
	serverIOQueryLoop := func(ctx context.Context) error {
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				// Requests expires before the next round starts
				ddlCtx, cancel := context.WithDeadline(ctx, time.Now().Add(10*time.Second))
				defer cancel()

				// Query all the servers and filter them out later
				// We are interested in the derivative/rate of the total server IO over the past 5min
				query := `rate(xrootd_server_io_total{job="origin_cache_servers"}[5m])`
				queryResult, err := server_utils.QueryMyPrometheus(ddlCtx, query)
				if err != nil || queryResult.ResultType != "vector" {
					// If the query failed or returned the wrong type, set IOLoad=-1 for all servers
					for _, ad := range getServerAdsSnapshot() {
						ad.SetIOLoad(-1)
					}
					if err != nil {
						log.Debugf("Failed to update IO stat: querying Prometheus responded with an error: %v", err)
					} else {
						log.Debugf("Failed to update IO stat: Prometheus response returns %s type, expected a vector", queryResult.ResultType)
					}
					continue
				}

				// Track which servers were updated -- any that exist in the server ad cache
				// but that don't produce an update here will have their IOLoad set to -1
				updated := make(map[string]struct{})
				for _, result := range queryResult.Result {
					serverUrlRaw, ok := result.Metric["server_url"]
					if !ok {
						log.Debugf("Failed to update IO stat: Prometheus query response does not contain server_url metric: %#v", result)
						continue
					}
					serverUrl, ok := serverUrlRaw.(string)
					if !ok {
						log.Debugf("Failed to update IO stat: Prometheus query response contains invalid server_url: %#v", result)
						continue
					}

					// NOTE: We may reach this spot if the server previously succeeded in advertising, but starts to fail
					// while still remaining resoponsive to the Prometheus queries fired by this routine. Because of this,
					// we MUST disable the touch on hit behavior of the cache or the ads may never expire while the server
					// is still running.
					serverAd := serverAds.Get(serverUrl, ttlcache.WithDisableTouchOnHit[string, *server_structs.Advertisement]())
					if serverAd == nil {
						log.Debugf("Failed to update IO stat for server %s: server does not exist in the director", serverUrl)
						continue
					}

					ioDerivStr := result.Values[0].Value
					if ioDerivStr == "" {
						log.Debugf("Cannot set IO stat for server %s: Prometheus query responded with empty I/O value: %#v", serverUrl, result)
						continue
					}

					ioDeriv, err := strconv.ParseFloat(ioDerivStr, 64)
					if err != nil {
						log.Debugf("Failed to update IO stat for server %s: failed to convert Prometheus response to a float number: %s", serverUrl, ioDerivStr)
						continue
					}

					serverAd.Value().SetIOLoad(ioDeriv)
					updated[serverAd.Key()] = struct{}{}
				}

				// Set IOLoad=-1 for any server not updated in this round
				for _, item := range serverAds.Items() {
					if _, ok := updated[item.Key()]; !ok {
						item.Value().SetIOLoad(-1)
					}
				}
				log.Debugf("Successfully updated server IO stat. Received %d updates.", len(queryResult.Result))
			}
		}
	}

	egrp.Go(func() error {
		return serverIOQueryLoop(ctx)
	})
}
