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
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/features"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/utils"
)

type (
	// Holds all the stuff, minus a few globals, needed to perform a given sort
	// alg that aren't a part of the server ads themselves.
	SortContext struct {
		Ctx context.Context
		// ClientAddr is the address the request came from. A location hint
		// in GinCtx's X-Pelican-Client-Location header, when honored, decides
		// where the client is placed instead (see getClientCoordinate).
		ClientAddr netip.Addr
		// AvailabilityMap is an optional override for the availability map. In production,
		// this is left nil and AdaptiveSort generates the map internally after truncating to
		// the working set. Set this in tests to inject a pre-built map without stat queries.
		AvailabilityMap map[string]bool
		RedirectInfo    *server_structs.RedirectInfo
		// Fields used by AdaptiveSort to generate the availability map after truncation.
		GinCtx       *gin.Context
		NamespaceAd  server_structs.NamespaceAd
		RequestId    uuid.UUID
		IsOriginSort bool
	}

	// A function type for filtering ads -- given a request and an ad, it should
	// determine whether the server ad is capable of fulfilling the predicate, and
	// thus should be included in the list of ads to be returned.
	// A collection of these are used during Director matchmaking to produce the list of
	// caches/origins that can fulfill the request.
	AdPredicate func(ctx *gin.Context, ad copyAd) bool
)

// Constants for director sorting algorithms
const (
	sourceServerAdsLimit = 6 // Number of servers sent to the client after all sorting operations complete
)

// The all-in-one method to sort serverAds based on the Director.CacheSortMethod configuration parameter
//   - distance: sort serverAds by the distance between the geolocation of the servers and the client
//   - distanceAndLoad: sort serverAds by the distance with gated halving factor (see details in the adaptive method)
//     and the server IO load
//   - random: sort serverAds randomly
//   - adaptive:  sort serverAds based on rules discussed in these places:
//   - https://github.com/PelicanPlatform/pelican/discussions/1198
//   - https://docs.google.com/document/d/e/2PACX-1vQg9biPzp3RbC5qVuJFvgMZHgIM-nw92JzjHkGl-h7djeNNXa68ckv2rAqtXEDYe8QvXL3oX0Fr0-bp/pub
//
// Note that if the client IP isn't overridden and MaxMind cannot resolve accurate coordinates for it, the client's
// coordinate is randomly assigned within the contiguous US and cached for re-use. This means that distance-based sorts
// will be effectively random the first time, but subsequent requests within a short time period will still likely
// generate cache hits.
func sortServerAds(ctx context.Context, ginCtx *gin.Context, clientAddr netip.Addr, ads []server_structs.ServerAd, nsAd server_structs.NamespaceAd, requestId uuid.UUID, isOriginSort bool, precomputedAvailMap map[string]bool, redirectInfo *server_structs.RedirectInfo) ([]server_structs.ServerAd, error) {
	sortMethod := server_structs.SortType(param.Director_CacheSortMethod.GetString())
	redirectInfo.DirectorSortMethod = sortMethod.String()
	redirectInfo.ClientInfo.IpAddr = clientAddr.String()

	sortContext := SortContext{
		Ctx:             ctx,
		ClientAddr:      clientAddr,
		AvailabilityMap: precomputedAvailMap,
		RedirectInfo:    redirectInfo,
		GinCtx:          ginCtx,
		NamespaceAd:     nsAd,
		RequestId:       requestId,
		IsOriginSort:    isOriginSort,
	}
	var sortAlg SortAlgorithm
	switch sortMethod {
	case server_structs.DistanceType:
		sortAlg = &DistanceSort{}
	case server_structs.DistanceAndLoadType: // currently a place holder for distance (per our parameters.yaml docs)
		sortAlg = &DistanceSort{}
	case server_structs.AdaptiveType:
		sortAlg = &AdaptiveSort{}
	case server_structs.RandomType:
		sortAlg = &RandomSort{}
	default:
		// Never say never, but this should never get hit because we validate the value on Director startup.
		// The only real way to get here is through writing bad unit tests.
		return nil, errors.Errorf("invalid sort method '%s' set in %s", param.Director_CacheSortMethod.GetString(), param.Director_CacheSortMethod.GetName())
	}

	sortedAds, err := sortAlg.Sort(ads, sortContext)
	if err != nil {
		// Use fallbacks that are less likely to produce errors (Distance, then Random)
		var fallbackMethod server_structs.SortType
		if sortMethod != server_structs.DistanceType && sortMethod != server_structs.RandomType {
			fallbackMethod = server_structs.DistanceType
			sortAlg = &DistanceSort{}
		} else if sortMethod != server_structs.RandomType {
			fallbackMethod = server_structs.RandomType
			sortAlg = &RandomSort{}
		} else {
			return nil, errors.Wrapf(err, "failed to sort server ads using %s", sortMethod.String())
		}

		sortedAds, err = sortAlg.Sort(ads, sortContext)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to sort server ads using both %s and fallback %s algorithms", sortMethod.String(), fallbackMethod.String())
		}
	}

	return truncateAds(sortedAds, sourceServerAdsLimit), nil
}

// newRedirectInfo starts the record of a request's sort: the address the
// request came from and, when the sort honors one, the location hint it was
// given in that address's place.
func newRedirectInfo(ctx *gin.Context) *server_structs.RedirectInfo {
	redirectInfo := server_structs.NewRedirectInfoFromIP(utils.ClientIPAddr(ctx).String())
	if hint, ok, _ := clientLocationHint(ctx); ok {
		redirectInfo.ClientInfo.LocationHint = hint.String()
	}
	return redirectInfo
}

// Given a request path, find all the ads that express willingness to work with
// a prefix that best matches (i.e. is the longest prefix of) the path. We return
// a copy ad at this point instead of a pointer to the ad in the TTL cache because
// we want to be able to modify the ad without modifying the original ad in the cache.
func getAdsForPath(reqPath string) (oAds []copyAd, cAds []copyAd) {
	// Clean the path, but make sure we re-add the trailing / --> this makes it easier to compare
	// paths like /foo and /foobar with basic prefix matching because without the trailing /, these
	// two would match.
	reqPath = path.Clean(reqPath) + "/"

	ads := getServerAdsSnapshot()

	// One lookup table for the whole request rather than one lock acquisition
	// per ad; filteredServersMutex is shared with the downtime maps, so the
	// per-ad traffic was landing on unrelated bookkeeping.
	filtered := getFilteredServersSnapshot()

	// Move topo sorted ads to the end of our slice
	sortServerAdsByTopo(ads)

	// Length of the longest matched namespace prefix seen so far, with -1
	// meaning "nothing matched yet" -- a root export matches with length 0, so
	// 0 cannot serve as that sentinel.
	bestNSLen := -1
	for _, ad := range ads {
		// Skip over any ads that are filtered out or marked in downtime
		if isFiltered, fType := filtered.check(ad.Name); isFiltered {
			// Guard the Tracef explicitly: the level gate rejects the entry,
			// but the variadic argument boxing would still heap-allocate on
			// this per-ad hot path without the guard.
			if log.IsLevelEnabled(log.TraceLevel) {
				log.Tracef("Skipping '%s' server '%s' as it's in the filtered server list with type %s", ad.Type, ad.Name, fType)
			}
			continue
		}

		nsIdx := server_structs.LongestNSMatchIndex(reqPath, ad.NamespaceAds)
		if nsIdx < 0 {
			// This server doesn't support the requested namespace, skip it
			continue
		}

		// Rank ads by how specific their matched prefix is. Two equal-length
		// prefixes of the same request path are the same string, so the
		// trimmed path's length orders ads by specificity without comparing
		// paths. TrimSuffix returns a substring, so ranking a candidate reads
		// the cached ad without copying or allocating.
		nsPath := strings.TrimSuffix(ad.NamespaceAds[nsIdx].Path, "/")
		nsLen := len(nsPath)

		// if the current ad's path matches but is shorter than the best path, skip
		if nsLen < bestNSLen {
			continue
		}

		// Take the copy once, here: ad.NamespaceAds is live TTL-cache memory
		// read concurrently by other goroutines, so nothing below may hold a
		// pointer into it or write through one. We also want returned
		// namespace paths to forgo any trailing / that might come from
		// topology, which is a mutation the cached ad must not see.
		//
		// Indexing it a second time, after the scan above, is safe because a
		// published advertisement is replaced rather than edited; see
		// getServerAdsSnapshot for the invariant and what depends on it.
		//
		// This sits below the discard above so that an ad already beaten by a
		// more specific prefix is ranked and dropped without being copied --
		// the scan reaches here only for an ad that is about to be kept.
		nsCopy := ad.NamespaceAds[nsIdx]
		nsCopy.Path = nsPath

		// If the current nsAd's path has the same best prefix as the longest known,
		// append the ad
		if nsLen == bestNSLen {
			if ad.Type == server_structs.OriginType.String() {
				// Replace topology origins with Pelican origins if needed
				if len(oAds) == 0 || (oAds[len(oAds)-1].ServerAd.FromTopology && !ad.ServerAd.FromTopology) {
					oAds = []copyAd{{ServerAd: ad.ServerAd, NamespaceAd: nsCopy}}
				} else if !ad.ServerAd.FromTopology || oAds[len(oAds)-1].ServerAd.FromTopology == ad.ServerAd.FromTopology {
					oAds = append(oAds, copyAd{ServerAd: ad.ServerAd, NamespaceAd: nsCopy})
				}
			} else if ad.Type == server_structs.CacheType.String() {
				cAds = append(cAds, copyAd{ServerAd: ad.ServerAd, NamespaceAd: nsCopy})
			}
			continue
		}

		// Otherwise we've found a better match. Overwrite slices we're tracking and
		// set the new best prefix
		bestNSLen = nsLen
		if ad.Type == server_structs.OriginType.String() {
			oAds = []copyAd{{ServerAd: ad.ServerAd, NamespaceAd: nsCopy}}
			cAds = []copyAd{}
		} else if ad.Type == server_structs.CacheType.String() {
			oAds = []copyAd{}
			cAds = []copyAd{{ServerAd: ad.ServerAd, NamespaceAd: nsCopy}}
		}
	}

	return oAds, cAds
}

// allPass returns true if the ad satisfies all predicates.
func allPredicatesPass(ctx *gin.Context, ad copyAd, preds ...AdPredicate) bool {
	for _, pred := range preds {
		if !pred(ctx, ad) {
			return false
		}
	}
	return true
}

// ORIGIN FILTERING PREDICATES

// Filter out origins that don't support the incoming request verb. For example,
// if the client is trying to do a PUT, only send them to origins that are willing
// to support writes on the namespace's behalf.
func originSupportsVerb(verb string) AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		switch verb {
		case http.MethodGet, http.MethodHead:
			return (ad.ServerAd.Caps.Reads && ad.NamespaceAd.Caps.Reads) ||
				(ad.ServerAd.Caps.PublicReads && ad.NamespaceAd.Caps.PublicReads)
		case http.MethodPut:
			return ad.ServerAd.Caps.Writes && ad.NamespaceAd.Caps.Writes
		case http.MethodDelete:
			return ad.ServerAd.Caps.Writes && ad.NamespaceAd.Caps.Writes
		case "PROPFIND":
			// PROPFIND with Depth: 0 (or no Depth header) is a stat operation that only requires Reads capability
			// PROPFIND with Depth: 1+ is a listing operation that requires Listings capability
			depthHeader := ""
			if ctx != nil && ctx.Request != nil {
				depthHeader = ctx.Request.Header.Get("Depth")
			}
			if depthHeader == "" || depthHeader == "0" {
				// Stat operation - requires Reads
				return (ad.ServerAd.Caps.Reads && ad.NamespaceAd.Caps.Reads) ||
					(ad.ServerAd.Caps.PublicReads && ad.NamespaceAd.Caps.PublicReads)
			}
			// Default to listing for other Depth values
			return ad.ServerAd.Caps.Listings && ad.NamespaceAd.Caps.Listings
		case "COPY":
			return ad.ServerAd.Caps.Copies && ad.NamespaceAd.Caps.Copies
		default:
			return false
		}
	}
}

// Filter out origins that don't support the incoming request query. For example,
// if the client is trying to do a direct read, only send them to origins that enable
// that capability.
func originSupportsQuery() AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		q := ctx.Request.URL.Query()
		if q.Has(pelican_url.QueryDirectRead) && !(ad.ServerAd.Caps.DirectReads && ad.NamespaceAd.Caps.DirectReads) {
			return false
		}
		if q.Has(pelican_url.QueryRecursive) && !(ad.ServerAd.Caps.Listings && ad.NamespaceAd.Caps.Listings) {
			return false
		}
		return true
	}
}

// Compute the union of required features between all of the origins. We're not able
// to do individual origin-cache feature compatibility checks for client redirects,
// because we don't know which origin a cache may be given at this level.
func computeFeaturesUnion(origins []copyAd) map[string]features.Feature {
	featureSet := make(map[string]features.Feature)
	for _, ad := range origins {
		for _, featureStr := range ad.ServerAd.RequiredFeatures {
			feature, err := features.GetFeature(featureStr)
			if err != nil {
				log.Warningf("Unable to get feature '%s' for server '%s': %v", featureStr, ad.ServerAd.Name, err)
				continue
			}
			featureSet[feature.GetName()] = feature
		}
	}
	return featureSet
}

// Given a gin request, a slice of ads and a set of filter predicates, return only
// the ads that pass all the predicates.
func filterOrigins(ctx *gin.Context, ads []copyAd, predicates ...AdPredicate) []copyAd {
	filtered := make([]copyAd, 0, len(ads))
	for _, ad := range ads {
		if allPredicatesPass(ctx, ad, predicates...) {
			filtered = append(filtered, ad)
		}
	}
	return filtered
}

// CACHE FILTERING PREDICATES

// Given the union set of required features for all origins that may fulfill the request,
// determine which caches support the required features.
func cacheSupportsFeature(requiredFeatures map[string]features.Feature) AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		if len(requiredFeatures) == 0 {
			return true
		}
		// Skip feature checks when server type is unknown to avoid noisy debug logging in tests.
		if ad.ServerAd.Type == "" {
			return false
		}
		for _, feature := range requiredFeatures {
			if features.ServerSupportsFeature(feature, ad.ServerAd) == utils.Tern_True {
				return true
			}
		}
		return false
	}
}

// Given the union set of required features for all origins that may fulfill the request,
// determine which caches _might_ support the required features. This is used to highlight
// the fact that some information may be missing for us to concretely determine whether
// the cache can fulfill the request. Such caches are ultimately put at the end of the
// sorted slice because we don't know if they'll work.
func cacheMightSupportFeature(requiredFeatures map[string]features.Feature) AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		if len(requiredFeatures) == 0 {
			return false
		}
		for _, feature := range requiredFeatures {
			if features.ServerSupportsFeature(feature, ad.ServerAd) == utils.Tern_Unknown {
				return true
			}
		}
		return false
	}
}

// If the request is for a publicly-readable object, prevent redirection to the public
// HTTP endpoint from topology-only caches.
func cacheNotFromTopoIfPubReads() AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		return !(ad.NamespaceAd.Caps.PublicReads && ad.ServerAd.FromTopology)
	}
}

// If the cache is in an error state, we shouldn't send traffic to it.
func cacheNotInErrorState() AdPredicate {
	return func(ctx *gin.Context, ad copyAd) bool {
		return metrics.ParseHealthStatus(ad.ServerAd.Status) > metrics.StatusCritical
	}
}

// classifyAds is a generic helper to classify ads into groups in a single pass.
// It first applies the common predicates (for example, topology, err state) to every ad.
// Then, for each ad that passes the common check, it tests a list of group predicates.
// If the ad passes all predicates for a given group, it is added to that group.
// Here, we use it to split caches into "supported" and "unknown" groups.
func filterCaches(
	ctx *gin.Context,
	ads []copyAd,
	commonPreds []AdPredicate,
	supportedPreds []AdPredicate,
	unknownPreds []AdPredicate,
) (supported, unknown []copyAd) {
	for _, ad := range ads {
		// Apply common predicates.
		if !allPredicatesPass(ctx, ad, commonPreds...) {
			continue
		}
		// Check supported group.
		if allPredicatesPass(ctx, ad, supportedPreds...) {
			supported = append(supported, ad)
		} else if allPredicatesPass(ctx, ad, unknownPreds...) {
			// Otherwise check unknown group.
			unknown = append(unknown, ad)
		}
	}
	return
}

// sortCachesHoldingObject picks the caches for a read when a registry-backed
// namespace has no live origin. It returns only the caches that confirm a
// copy of the object. See PR #3971 for details.
func sortCachesHoldingObject(ctx *gin.Context, requestId uuid.UUID, reqPath string, nsAd server_structs.NamespaceAd, cacheAds []copyAd) ([]copyAd, error) {
	reqParams := getRequestParameters(ctx.Request)
	reqVerb := ctx.Request.Method

	// Only a read served by a cache can succeed: an origin request, a direct
	// read, a write or a listing needs the origin itself
	if isOriginRequest(ctx) || reqParams.Has(pelican_url.QueryDirectRead) || (reqVerb != http.MethodGet && reqVerb != http.MethodHead) {
		return nil, noOriginsForNsErr{reqPath}
	}

	outcome := func(result metrics.DirectorOriginlessResult) {
		metrics.PelicanDirectorOriginlessRedirectsTotal.WithLabelValues(string(result)).Inc()
	}

	token := reqParams.Get("authz")

	// The predicates every cache must pass on the normal path
	commonPredicates := []AdPredicate{cacheNotFromTopoIfPubReads()}
	if param.Director_FilterCachesInErrorState.GetBool() {
		commonPredicates = append(commonPredicates, cacheNotInErrorState())
	}
	candidates := make([]server_structs.ServerAd, 0, len(cacheAds))
	byUrl := make(map[string]copyAd, len(cacheAds))
	for _, ad := range cacheAds {
		if !allPredicatesPass(ctx, ad, commonPredicates...) {
			continue
		}
		candidates = append(candidates, ad.ServerAd)
		byUrl[ad.ServerAd.URL.String()] = ad
	}
	if len(candidates) == 0 {
		outcome(metrics.OriginlessNoCopy)
		return nil, noCopyInOutageErr{nsAd.Path, "no cache advertises the namespace"}
	}

	// Closest caches first, and only the working set is asked, as the adaptive
	// sort does on the normal path
	clientAddr := utils.ClientIPAddr(ctx)
	redirectInfo := newRedirectInfo(ctx)
	redirectInfo.DirectorSortMethod = server_structs.DistanceType.String()
	redirectInfo.ClientInfo.IpAddr = clientAddr.String()
	sortCtx := SortContext{
		Ctx:          context.WithValue(context.Background(), ProjectContextKey{}, utils.ExtractProjectFromUserAgent(ctx.Request.Header.Values("User-Agent"))),
		ClientAddr:   clientAddr,
		RedirectInfo: redirectInfo,
		GinCtx:       ctx,
		NamespaceAd:  nsAd,
		RequestId:    requestId,
	}
	sorted, err := (&DistanceSort{}).Sort(candidates, sortCtx)
	if err != nil {
		return nil, errors.Wrap(err, "failed to sort the caches by distance")
	}
	setClientLocationAppliedHeader(ctx)
	if ctx.GetHeader("X-Pelican-Debug") == "true" {
		ctx.Set("redirectInfo", redirectInfo)
	}

	// Two kinds of request go to the closest caches without the check. One
	// carries no token for a namespace that needs one: the caches would
	// refuse the check, and the client learns the issuer from this response
	// and asks again with a token. The other asked to skip the check.
	skipCheck := reqParams.Has(pelican_url.QuerySkipStat)
	if skipCheck || (!nsAd.Caps.PublicReads && token == "") {
		closest := make([]copyAd, 0, len(sorted))
		for _, cache := range sorted {
			closest = append(closest, byUrl[cache.URL.String()])
		}
		why := "carries no token"
		if skipCheck {
			why = "asked to skip the presence check"
		}
		log.Debugf("Request %s: no origin is online for %s and the request %s, redirecting to %d cache(s) without a presence check", requestId.String(), reqPath, why, len(closest))
		outcome(metrics.OriginlessUnchecked)
		return closest, nil
	}
	// Ask the closest caches first, as many as the adaptive sort would, and
	// the rest only when none of them holds a copy: with no origin to fall
	// back on, a copy far away is better than none
	closest := truncateAds(sorted, param.Director_AdaptiveSortTruncateConstant.GetInt())
	rounds := [][]server_structs.ServerAd{closest, sorted[len(closest):]}
	asked, denied := 0, 0
	var holders []copyAd
	for i, round := range rounds {
		if len(round) == 0 {
			continue
		}
		if i > 0 {
			log.Debugf("Request %s: none of the %d closest cache(s) holds %s, asking the other %d", requestId.String(), asked, reqPath, len(round))
		}
		// A cache holds the object only when its answer carries a positive Age,
		// the rule generateAvailabilityMaps applies: a cache also answers a HEAD
		// for an object it would first have to fetch
		qr := NewObjectStat().Query(context.Background(), reqPath, server_structs.CacheType, 1, len(round), withCacheAds(round), WithToken(token))
		if qr.Status == queryFailed && qr.ErrorType != queryNoSourcesErr && qr.ErrorType != queryInsufficientResErr {
			// The query cannot fail this way from here (fresh context, at least
			// one cache); if it ever does, the round simply yields no holder
			log.Warningf("Request %s: the presence check for %s did not run: %s", requestId.String(), reqPath, qr.Msg)
		}
		asked += len(round)
		denied += len(qr.DeniedServers)
		for _, cache := range round {
			for _, obj := range qr.Objects {
				if (cache.URL.Host == obj.URL.Host || cache.AuthURL.Host == obj.URL.Host) && obj.CacheAge > 0 {
					holders = append(holders, byUrl[cache.URL.String()])
					break
				}
			}
		}
		if len(holders) > 0 {
			break
		}
	}
	if len(holders) == 0 {
		// A cache that refuses the check (403) is reported as a denial, not as a missing copy:
		// it may well hold the object, but this request cannot read it due to lack of permissions.
		if denied > 0 {
			outcome(metrics.OriginlessDenied)
			what := "denied access to the object"
			if token != "" {
				what = "rejected the request's token"
			}
			return nil, deniedInOutageErr{nsAd.Path, fmt.Sprintf("%d of the %d cache(s) asked %s", denied, asked, what)}
		}
		outcome(metrics.OriginlessNoCopy)
		return nil, noCopyInOutageErr{nsAd.Path, fmt.Sprintf("none of the %d cache(s) asked confirmed a copy", asked)}
	}
	log.Debugf("Request %s: no origin is online for %s, redirecting to %d cache(s) that confirmed a copy", requestId.String(), reqPath, len(holders))
	outcome(metrics.OriginlessRedirected)
	return holders, nil
}

// Find and return a sorted list of all the origins/caches that may
// be able to fulfill the request, together with the namespace ad the
// request resolved to.
func getSortedAds(ctx *gin.Context, requestId uuid.UUID) (sortedOrigins, sortedCaches []copyAd, nsAd server_structs.NamespaceAd, err error) {
	// Start off by getting all ads that support the given request path. In this case, an "ad" is a struct
	// containing the server ad and the namespace ad for the request path. We track both to treat matchmaking
	// as a function over the coupling of server+namespace.
	reqPath := getObjectPathFromRequest(ctx)
	reqParams := getRequestParameters(ctx.Request)
	reqVerb := ctx.Request.Method
	originAds, cacheAds := getAdsForPath(reqPath)

	// If there are no matching origin ads, then we also assume no caches should be serving the object as shutting
	// down the origin(s) is the same as unplugging from the federation. The one exception is a namespace whose
	// owner stored an auth state in the registry: it stays served by the caches that hold a copy.
	if len(originAds) == 0 {
		// If the director restarted recently, tell the client to try again soon by sending a 429
		if inStartupSequence() {
			return nil, nil, server_structs.NamespaceAd{}, directorStartupErr{reqPath}
		}
		regNs := server_structs.LongestNSMatch(reqPath, getRegistryNamespaceAds())
		if regNs == nil {
			return nil, nil, server_structs.NamespaceAd{}, noOriginsForNsErr{reqPath}
		}
		holders, err := sortCachesHoldingObject(ctx, requestId, reqPath, *regNs, cacheAds)
		if err != nil {
			return nil, nil, server_structs.NamespaceAd{}, err
		}
		return nil, holders, *regNs, nil
	}

	// Of the origins supporting the path, filter out those that don't support some other
	// aspect of this request, e.g. trying to PUT to an origin/namespace that only supports
	// GETs.
	originPredicates := []AdPredicate{
		originSupportsVerb(reqVerb),
		originSupportsQuery(),
	}
	sortedOrigins = filterOrigins(ctx, originAds, originPredicates...)
	if len(sortedOrigins) == 0 {
		// Since caches are supposed to act on behalf of origins, the fact that there are no
		// origins capable of supporting the request means we can fail early.
		return nil, nil, server_structs.NamespaceAd{}, noOriginsForReqErr{verb: mapHTTPVerbToPelVerbWithContext(reqVerb, ctx), queries: mapQueriesToCaps(ctx)}
	}

	// Some of the Origins we're keeping track of up to this point may require specific features
	// that restrict which caches they can communicate with, e.g. CacheAuthz. Because we have no way
	// of knowing which Origin a specific cache miss might be sent to, we restrict potential caches to
	// only those that support the union of all required features for all Origins.
	requiredFeatures := computeFeaturesUnion(sortedOrigins)
	log.Tracef("Request %s for path %s requires features %v", requestId, reqPath, requiredFeatures)

	// Now use predicate filtering against caches. This is more nuanced than origins,
	// and the predicates are broken into three groups:
	// 1. Common predicatse: every cache no matter what must pass this to be considered.
	// 2. Supported predicates: if the cache passes the common predicate, we can mark whether we know it supports a feature.
	// 3. Unknown predicates: if the cache passes the common predicate but we don't know if it supports a feature, we can
	//    mark it as unknown.
	commonPredicates := []AdPredicate{cacheNotFromTopoIfPubReads()}
	if param.Director_FilterCachesInErrorState.GetBool() {
		commonPredicates = append(commonPredicates, cacheNotInErrorState())
	}
	supportedPredicates := []AdPredicate{cacheSupportsFeature(requiredFeatures)}
	unknownPredicates := []AdPredicate{cacheMightSupportFeature(requiredFeatures)}
	sortedCaches, unknownCaches := filterCaches(ctx, cacheAds, commonPredicates, supportedPredicates, unknownPredicates)

	// Avoid sorting any slices we don't need to
	shouldSortOrigins := isOriginRequest(ctx)
	shouldSortCaches := isCacheRequest(ctx)
	if reqParams.Has(pelican_url.QueryDirectRead) {
		shouldSortOrigins = true
		shouldSortCaches = false
	}

	// From here on, some functions only need to observe actual server ads, not pairings of server ads
	// and namespace ads. Split those out
	cServAds := make([]server_structs.ServerAd, 0, len(sortedCaches))
	oServAds := make([]server_structs.ServerAd, 0, len(sortedOrigins))
	for _, c := range sortedCaches {
		cServAds = append(cServAds, c.ServerAd)
	}
	for _, o := range sortedOrigins {
		oServAds = append(oServAds, o.ServerAd)
	}

	if requiresCacheChaining(ctx, oServAds) {
		log.Tracef("The Director determine cache chaining was needed for request %s for path %s", requestId.String(), reqPath)
		shouldSortCaches = true
	}

	// All sorted Origins share the same namespace prefix by definition; grab it once.
	nsAd = sortedOrigins[0].NamespaceAd

	// Generate availability maps for Origins eagerly (before sorting). This is needed because:
	//  1. For read requests, Origins that don't have the object must be filtered out entirely.
	//     Unlike caches, Origins won't acquire objects they don't already possess.
	//  2. Origin counts are typically small (often 1-3 for a namespace), so statting all of them
	//     is cheap — no distance-based truncation needed.
	//
	// Cache availability maps are generated lazily inside AdaptiveSort.Sort AFTER the distance-based
	// truncation to the working set, so stat requests only go to the N closest caches.
	originAvailabilityMap, _, err := generateAvailabilityMaps(ctx, oServAds, nil, nsAd, requestId)
	if err != nil {
		if _, ok := err.(objectNotFoundErr); ok {
			return nil, nil, server_structs.NamespaceAd{}, err
		}
		// Non-objectNotFound stat errors should not be surfaced to the client.
		// Log the error and proceed with a neutral (all-available) map so the sort
		// uses whatever other information it has.
		log.Warningf("Request %s: Origin stat failed, proceeding with neutral availability: %v", requestId.String(), err)
		originAvailabilityMap = make(map[string]bool, len(oServAds))
		for _, ad := range oServAds {
			originAvailabilityMap[ad.URL.String()] = true
		}
	}

	// For read requests (GET, HEAD), filter out Origins that stat determined do NOT have the object
	// because the Director must not redirect clients to Origins that definitively
	// lack the requested object. We only do this for read verbs because:
	//  - PUT/DELETE: the Origin doesn't need to already have the object
	//  - PROPFIND: handled separately and stats are skipped (shouldStatOrigins returns false)
	if reqVerb == http.MethodGet || reqVerb == http.MethodHead {
		filteredOrigins := make([]copyAd, 0, len(sortedOrigins))
		filteredOServAds := make([]server_structs.ServerAd, 0, len(oServAds))
		for i, o := range sortedOrigins {
			if originAvailabilityMap[o.ServerAd.URL.String()] {
				filteredOrigins = append(filteredOrigins, o)
				filteredOServAds = append(filteredOServAds, oServAds[i])
			}
		}
		if len(filteredOrigins) > 0 {
			sortedOrigins = filteredOrigins
			oServAds = filteredOServAds
		} else {
			// If stat ran and filtered everything out, generateAvailabilityMaps would have
			// already returned an objectNotFoundErr. But defensively, if we get here with no
			// origins, keep the original set (stat may have been skipped or inconclusive).
			log.Debugf("Request %s: Origin availability filtering removed all origins; keeping original set", requestId.String())
		}
	}

	// Finally, sort everything as needed
	pCtx := context.WithValue(context.Background(), ProjectContextKey{},
		utils.ExtractProjectFromUserAgent(ctx.Request.Header.Values("User-Agent")))
	var wg sync.WaitGroup
	var lastError error
	redirectInfo := newRedirectInfo(ctx)
	if shouldSortOrigins {
		log.Tracef("Sorting origins for request %s for path %s", requestId.String(), reqPath)
		wg.Add(1)
		go func() {
			defer wg.Done()

			sortedServerAds, err := sortServerAds(pCtx, ctx, utils.ClientIPAddr(ctx), oServAds, nsAd, requestId, true, originAvailabilityMap, redirectInfo)
			if err != nil {
				lastError = errors.Wrap(err, "failed to sort origins")
				return
			}

			// Map server ads to copyAds for sorting
			copyAdMap := make(map[string]copyAd, len(sortedOrigins))
			for _, o := range sortedOrigins {
				copyAdMap[o.ServerAd.URL.String()] = o
			}

			// Reconstruct sortedOrigins as []copyAd
			sortedOrigins = make([]copyAd, 0, len(sortedServerAds))
			for _, sortedAd := range sortedServerAds {
				if copyAd, exists := copyAdMap[sortedAd.URL.String()]; exists {
					sortedOrigins = append(sortedOrigins, copyAd)
				}
			}
		}()
	}

	if shouldSortCaches {
		log.Tracef("Sorting caches for request %s for path %s", requestId.String(), reqPath)
		wg.Add(1)
		go func() {
			defer wg.Done()

			sortedServerAds, err := sortServerAds(pCtx, ctx, utils.ClientIPAddr(ctx), cServAds, nsAd, requestId, false, nil, redirectInfo)
			if err != nil {
				lastError = errors.Wrap(err, "failed to sort caches")
				return
			}

			// Map server ads to copyAds for sorting
			copyAdMap := make(map[string]copyAd, len(sortedCaches))
			for _, c := range sortedCaches {
				copyAdMap[c.ServerAd.URL.String()] = c
			}

			// Reconstruct sortedCaches as []copyAd
			sortedCaches = make([]copyAd, 0, len(sortedServerAds))
			for _, sortedAd := range sortedServerAds {
				if copyAd, exists := copyAdMap[sortedAd.URL.String()]; exists {
					sortedCaches = append(sortedCaches, copyAd)
				}
			}
		}()
	}
	wg.Wait()
	if lastError != nil {
		return nil, nil, server_structs.NamespaceAd{}, lastError
	}
	setClientLocationAppliedHeader(ctx)

	// Provide redirect debugging info if asked to. This gets set in the context and should be retrieved
	// by redirectTo{Cache/Origin}
	if ctx.GetHeader("X-Pelican-Debug") == "true" {
		ctx.Set("redirectInfo", redirectInfo)
	}

	// Append unknown caches to the end of the sorted caches list since we don't know whether they'll
	// function or not.
	sortedCaches = append(sortedCaches, unknownCaches...)

	return sortedOrigins, sortedCaches, nsAd, nil
}
