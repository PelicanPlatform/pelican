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
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/hashicorp/go-version"
	"github.com/jellydator/ttlcache/v3"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

type (
	// status of director-based health tests to origins and caches
	HealthTestStatus string

	// Prometheus HTTP discovery endpoint struct, used by director
	// to dynamically return available origin/cache servers for Prometheus to scrape
	PromDiscoveryItem struct {
		Targets []string          `json:"targets" doc:"The host:port of the server's web interface"`
		Labels  map[string]string `json:"labels" doc:"Labels describing the server: server_type, server_name, server_auth_url, server_url, server_web_url, server_lat and server_long"`
	}

	// advertiseApprovalError is the body of the 403 a server advertisement
	// gets when its registration is not approved. It replaces a map, so the
	// fields are in JSON key order.
	advertiseApprovalError struct {
		ApprovalError bool   `json:"approval_error" doc:"Always true: distinguishes a missing approval from other rejections"`
		Error         string `json:"error" doc:"What was not approved, and where to get help"`
	}

	// Util struct to keep track of director-based health tests it created
	healthTestUtil struct {
		ErrGrp        *errgroup.Group
		ErrGrpContext context.Context
		Cancel        context.CancelFunc
		Status        HealthTestStatus
	}
	// Utility struct to keep track of the `stat` call the director made to the origin/cache servers
	serverStatUtil struct {
		Context     context.Context
		Cancel      context.CancelFunc
		Errgroup    *utils.Group
		ResultCache *ttlcache.Cache[string, *objectMetadata]
	}

	// Context key for the project name
	ProjectContextKey struct{}

	// An internal struct for holding advertisements without any mutexing.
	// We assume these are copies from the internal ttlcache. Note that we
	// only store a single namespace ad for each server ad because there can
	// be at most one supported namespace for each server that's the "best match"
	copyAd struct {
		ServerAd    server_structs.ServerAd
		NamespaceAd server_structs.NamespaceAd
	}

	// Special Director redirect errors
	noOriginsForNsErr struct {
		ns string
	}
	noOriginsForReqErr struct {
		verb    string
		queries string
	}
	objectNotFoundErr struct {
		msg    string
		object string
	}
	directorStartupErr struct {
		ns string
	}
)

func (e noOriginsForNsErr) Error() string {
	return fmt.Sprintf("no origins found for the requested namespace '%s'", e.ns)
}
func (e noOriginsForReqErr) Error() string {
	return fmt.Sprintf("no origins found that support the '%s' request type with queries '%s'", e.verb, e.queries)
}
func (e objectNotFoundErr) Error() string {
	return fmt.Sprintf("object %s could not be found: %s", e.object, e.msg)
}
func (e directorStartupErr) Error() string {
	return fmt.Sprintf("no servers were found for the requested path '%s'; director just restarted, try again shortly", e.ns)
}

const (
	HealthStatusDisabled HealthTestStatus = "Health Test Disabled"
	HealthStatusUnknown  HealthTestStatus = "Unknown"
	HealthStatusInit     HealthTestStatus = "Initializing"
	HealthStatusOK       HealthTestStatus = "OK"
	HealthStatusError    HealthTestStatus = "Error"
)

const (
	// The number of caches to send in the Link header. As discussed in issue
	// https://github.com/PelicanPlatform/pelican/issues/1247, the client stops
	// after three attempts, so there's really no need to send every cache we know
	serverResLimit = 6
)

var (
	minClientVersion, _ = version.NewVersion("7.0.0")
	// Origins >= 7.9.0 and caches >= 7.8.2 report their registry prefix in the
	// advertisement; older versions do not and can no longer be verified, so the
	// version gate rejects them here with an accurate "please update" message
	// (the missing-registry-prefix check later is a defensive fallback).
	minOriginVersion, _ = version.NewVersion("7.9.0")
	minCacheVersion, _  = version.NewVersion("7.8.2")
	// TODO: Consolidate the two maps into server_structs.Advertisement. [#1391]
	healthTestUtils      = make(map[string]*healthTestUtil) // The utilities for the director file tests. The key is string form of ServerAd.URL
	healthTestUtilsMutex = sync.RWMutex{}

	statUtils      = make(map[string]*serverStatUtil) // The utilities for the stat call. The key is string form of ServerAd.URL
	statUtilsMutex = sync.RWMutex{}

	startupTime = time.Now()
)

func init() {
	hookServerAdsCache()
}

// shutdownHealthTests cancels and waits for all active health test errgroups. Intended for tests to prevent
// goroutine leaks when LaunchPeriodicDirectorTest has been started.
func shutdownHealthTests() {
	// Snapshot and clear under write lock
	healthTestUtilsMutex.Lock()
	utils := make([]*healthTestUtil, 0, len(healthTestUtils))
	for _, util := range healthTestUtils {
		utils = append(utils, util)
	}
	healthTestUtils = make(map[string]*healthTestUtil)
	healthTestUtilsMutex.Unlock()

	// Cancel and wait outside the lock
	for _, util := range utils {
		if util == nil {
			continue
		}
		if util.Cancel != nil {
			util.Cancel()
		}
		if util.ErrGrp != nil {
			if err := util.ErrGrp.Wait(); err != nil {
				log.Debugf("health test errgroup wait returned error: %v", err)
			}
		}
	}
}

// resetHealthTests cancels all active health test goroutines and clears state. Prefer this over manually
// resetting the map in tests so that goroutines spawned by LaunchPeriodicDirectorTest are stopped.
func resetHealthTests() {
	shutdownHealthTests()
}

// shutdownStatUtils cancels and waits for all active stat utility goroutines and clears the statUtils map.
// This is used by tests to avoid leaking goroutines that hold on to cached result watchers.
func shutdownStatUtils() {
	statUtilsMutex.Lock()
	utils := make([]*serverStatUtil, 0, len(statUtils))
	for _, util := range statUtils {
		utils = append(utils, util)
	}
	statUtils = make(map[string]*serverStatUtil)
	statUtilsMutex.Unlock()

	for _, util := range utils {
		if util == nil {
			continue
		}
		if util.Cancel != nil {
			util.Cancel()
		}
		if util.ResultCache != nil {
			util.ResultCache.Stop()
		}
		if util.Errgroup != nil {
			if err := util.Errgroup.Wait(); err != nil {
				log.Debugf("stat util errgroup wait returned error: %v", err)
			}
		}
	}
}

// Used for testing, where the Director has pretty much _always_ been started in the
// last 5 minutes.
func SetStartupTime(t time.Time) {
	startupTime = t
}

func inStartupSequence() bool {
	return time.Since(startupTime) <= 5*time.Minute
}

func getRedirectURL(reqPath string, ad server_structs.ServerAd, requiresAuth bool) (redirectURL url.URL) {
	var serverURL url.URL
	if requiresAuth && ad.AuthURL.String() != "" {
		serverURL = ad.AuthURL
		if ad.AuthURL == (url.URL{}) {
			serverURL = ad.URL
		}
	} else {
		serverURL = ad.URL
	}
	reqPath = path.Clean("/" + reqPath)
	// If the server URL has a path component, we need to prepend it to the request path.
	// A non-empty path is used by the POSIXv2 origin which serves objects from
	// the same server as the director.
	if serverURL.Path != "" && serverURL.Path != "/" {
		reqPath = path.Clean(serverURL.Path + reqPath)
	}

	if requiresAuth {
		redirectURL.Scheme = "https"
	} else {
		redirectURL.Scheme = "https"
		if ad.FromTopology {
			redirectURL.Scheme = "http"
		}
	}
	redirectURL.Host = serverURL.Host
	redirectURL.Path = reqPath
	return
}

// Calculate the depth attribute of Link header given the path to the file
// and the prefix of the namespace that can serve the file
//
// Ref: https://www.rfc-editor.org/rfc/rfc6249.html#section-3.4
func getLinkDepth(filepath, prefix string) (int, error) {
	if filepath == "" || prefix == "" {
		return 0, errors.New("either filepath or prefix is an empty path")
	}
	if !strings.HasPrefix(filepath, prefix) {
		return 0, errors.New("filepath does not contain the prefix")
	}
	// We want to remove shared prefix between filepath and prefix, then split the remaining string by slash.
	// To make the final calculation easier, we also remove the head slash from the file path.
	// e.g. filepath = /foo/bar/barz.txt   prefix = /foo
	// we want commonPath = bar/barz.txt
	commonPath := strings.TrimPrefix(filepath, prefix)
	commonPath = strings.TrimPrefix(commonPath, "/")
	if len(commonPath) == 0 {
		return 0, nil
	}
	pathDepth := len(strings.Split(commonPath, "/"))
	return pathDepth, nil
}

// Given a gin request for either the object or origin endpoint, extract the object path
// from the request URL.
func getObjectPathFromRequest(ctx *gin.Context) (oPath string) {
	objectPath := "/api/v1.0/director/object"
	originPath := "/api/v1.0/director/origin"
	statPath := "/api/v1.0/director_ui/servers/origins/stat"

	oPath = path.Clean("/" + ctx.Request.URL.Path)
	// Trim prefixes as needed to get the actual object path
	if strings.HasPrefix(oPath, objectPath) {
		return strings.TrimPrefix(oPath, objectPath)
	}

	if strings.HasPrefix(oPath, originPath) {
		return strings.TrimPrefix(oPath, originPath)
	}

	if strings.HasPrefix(oPath, statPath) {
		return strings.TrimPrefix(oPath, statPath)
	}

	return oPath
}

// Given a raw gin request, determine whether it's an object/cache request
func isCacheRequest(ctx *gin.Context) bool {
	return strings.HasPrefix(ctx.Request.URL.Path, "/api/v1.0/director/object")
}

// Given a raw gin request, determine whether it's a source/origin request
func isOriginRequest(ctx *gin.Context) bool {
	return strings.HasPrefix(ctx.Request.URL.Path, "/api/v1.0/director/origin") ||
		strings.HasPrefix(ctx.Request.URL.Path, "/api/v1.0/director_ui/servers/origins/stat")
}

// Aggregate various request parameters from header and query to a single url.Values struct
func getRequestParameters(req *http.Request) (requestParams url.Values) {
	requestParams = url.Values{}

	// Start off by passing along any generic query params. If we have any reserved query params
	// that we specifically handle from both queries and headers, we'll overwrite them later with a Set().
	for key, vals := range req.URL.Query() {
		for _, val := range vals {
			requestParams.Add(key, val)
		}
	}

	authz := ""
	if authzQuery := req.URL.Query()["authz"]; len(authzQuery) > 0 {
		authz = authzQuery[0]
		// if the authz URL query is coming from XRootD, it probably has a "Bearer " tacked in front
		// even though it's coming via a URL
		authz = strings.TrimPrefix(authz, "Bearer ")
	} else if authzHeader := req.Header["Authorization"]; len(authzHeader) > 0 {
		authz = strings.TrimPrefix(authzHeader[0], "Bearer ")
	}

	timeout := ""
	if timeoutQuery := req.URL.Query()["pelican.timeout"]; len(timeoutQuery) > 0 {
		timeout = timeoutQuery[0]
	} else if timeoutHeader := req.Header["X-Pelican-Timeout"]; len(timeoutHeader) > 0 {
		timeout = timeoutHeader[0]
	}

	directRead := req.URL.Query().Has(pelican_url.QueryDirectRead)
	skipStat := req.URL.Query().Has(pelican_url.QuerySkipStat)
	preferCached := req.URL.Query().Has(pelican_url.QueryPreferCached)

	// url.Values.Encode will help us escape all them
	if authz != "" {
		requestParams.Set("authz", authz)
	}
	if timeout != "" {
		requestParams.Set("pelican.timeout", timeout)
	}
	if skipStat {
		requestParams.Set(pelican_url.QuerySkipStat, "")
	}
	if preferCached {
		requestParams.Set(pelican_url.QueryPreferCached, "")
	}
	if directRead {
		requestParams.Set(pelican_url.QueryDirectRead, "")
	}
	return
}

// Generate the link header for the response, which encodes our metalink-prioritized list of redirect servers
func generateLinkHeader(ctx *gin.Context, sAds []server_structs.ServerAd, nsAd server_structs.NamespaceAd) {
	reqPath := getObjectPathFromRequest(ctx)

	// if err != nil, depth == 0, which is the default value for depth
	// so we can use it as the value for the header even with err
	depth, err := getLinkDepth(reqPath, nsAd.Path)
	if err != nil {
		log.Errorf("Failed to get depth attribute for the redirecting request to %q, with best match namespace prefix %q", reqPath, nsAd.Path)
	}

	linkHeader := ""
	first := true
	serversToSend := serverResLimit
	if numAds := len(sAds); numAds < serverResLimit {
		serversToSend = numAds
	}
	for idx, ad := range sAds[:serversToSend] {
		if first {
			first = false
		} else {
			linkHeader += ", "
		}
		redirectURL := getRedirectURL(reqPath, ad, !nsAd.Caps.PublicReads)
		linkHeader += fmt.Sprintf(`<%s>; rel="duplicate"; pri=%d; depth=%d`, redirectURL.String(), idx+1, depth)
	}
	ctx.Writer.Header()["Link"] = []string{linkHeader}
}

// Generates the CORS headers needed to enable communication with web client
func corsHeadersMiddleware(ginCtx *gin.Context) {
	ginCtx.Writer.Header().Set("Access-Control-Allow-Origin", "*")
	ginCtx.Writer.Header().Set("Access-Control-Allow-Methods", "GET, PUT, OPTIONS, PROPFIND")
	ginCtx.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Depth") // TODO: , X-Pelican-User, X-Pelican-Timeout, X-Pelican-Token-Generation, X-Pelican-Authorization, X-Pelican-Namespace
	ginCtx.Writer.Header().Set("Access-Control-Expose-Headers", "Content-Type, Authorization, X-Pelican-User, X-Pelican-Timeout, X-Pelican-Token-Generation, X-Pelican-Authorization, X-Pelican-Namespace")
}

// Generates the X-Pelican-Authorization header (when applicable) for responses that have
// issued a request where token generation may be needed. This header informs the client
// of the issuer that can be used to generate a token for the requested resource.
func generateXAuthHeader(ginCtx *gin.Context, namespaceAd server_structs.NamespaceAd) {
	server_structs.SetXAuthHeader(ginCtx.Writer.Header(), namespaceAd)
}

// Generates the X-Pelican-Token-Generation header (when applicable) for responses that have
// issued a request where token generation may be needed.
func generateXTokenGenHeader(ginCtx *gin.Context, namespaceAd server_structs.NamespaceAd) {
	server_structs.SetXTokenGenHeader(ginCtx.Writer.Header(), namespaceAd)
}

// Generate the X-Pelican-Namespace header, which includes information about the namespace and whether token auth is required
// for reading from this namespace
func generateXNamespaceHeader(ginCtx *gin.Context, oAds []server_structs.ServerAd, bestNSAd server_structs.NamespaceAd) {
	server_structs.SetXNamespaceHeader(ginCtx.Writer.Header(), oAds, bestNSAd)
}

// Generate the X-Pelican-Broker header using the first origin ad we find supporting
// a broker URL.
// NOTE -- while we don't distinguish between origin/cache server ads, this function
// really must be passed origin ads, as no cache ad would be expected to contain a
// broker URL.
func generateXBrokerHeader(ginCtx *gin.Context, oAds []server_structs.ServerAd) {
	for _, ad := range oAds {
		if brokerUrl := ad.BrokerURL.String(); brokerUrl != "" {
			ginCtx.Writer.Header()["X-Pelican-Broker"] = []string{brokerUrl}
			return
		}
	}
}

// Populate the X-Pelican-JobId header with the request ID. This is used for tracking
// requests through the system.
func generateXJobIdHeader(ginCtx *gin.Context, requestId uuid.UUID) {
	ginCtx.Writer.Header()["X-Pelican-JobId"] = []string{requestId.String()}
}

// Given a URL and a set of query params, add the query params to the URL. This is
// used in Director's redirect logic, where we only populate the final redirect URL
// with query params (and not the URLs generated for metalink headers).
func getFinalRedirectURL(rurl url.URL, requestParams url.Values) string {
	rQuery := rurl.Query()
	for key, vals := range requestParams {
		for _, val := range vals {
			rQuery.Add(key, val)
		}
	}
	rurl.RawQuery = rQuery.Encode()
	if rurl.Path != "" {
		rurl.Path = path.Clean(rurl.Path)
	}
	return rurl.String()
}

// Helper function to extract version and service from User-Agent
func extractVersionAndService(ginCtx *gin.Context) (reqVer *version.Version, service string, err error) {
	userAgentSlc := ginCtx.Request.Header["User-Agent"]
	if len(userAgentSlc) < 1 {
		return nil, "", errors.New("No user agent could be found")
	}

	userAgent := userAgentSlc[0]
	reqVerStr, service := utils.ExtractVersionAndServiceFromUserAgent(userAgent)
	if reqVerStr == "" || service == "" {
		return nil, "", nil
	}
	reqVer, err = version.NewVersion(reqVerStr)
	if err != nil {
		return nil, "", errors.Wrapf(err, "Could not parse service version as a semantic version: %s\n", reqVerStr)
	}
	return reqVer, service, nil
}

func validateVersionCompat(reqVer *version.Version, service string) error {
	var minCompatVer *version.Version
	switch service {
	case "client":
		minCompatVer = minClientVersion
	case "origin":
		minCompatVer = minOriginVersion
	case "cache":
		minCompatVer = minCacheVersion
	case "": // service not provided, ie: using curl
		return nil
	default:
		return errors.Errorf("Invalid version format. The director does not support your %s version (%s).", service, reqVer.String())
	}

	if reqVer == nil { // version not provided, ie: using curl
		return nil
	}

	if reqVer.LessThan(minCompatVer) {
		return errors.Errorf("The director does not support your %s version (%s). Please update to %s or newer.", service, reqVer.String(), minCompatVer.String())
	}

	return nil
}

// Validate the director-specific query params from the redirect request
func validateQueryParams(query url.Values) error {
	_, hasDirectRead := query[pelican_url.QueryDirectRead]
	_, hasPreferCached := query[pelican_url.QueryPreferCached]

	if hasDirectRead && hasPreferCached {
		return errors.New("cannot have both directread and prefercached query parameters")
	}
	return nil
}

// Given a gin request, make sure there are no conflicting query params or other issues.
func validateIncomingRequest(ctx *gin.Context) (err error) {
	serviceVersion, service, _ := extractVersionAndService(ctx)

	// TODO: Move this version compat check into the new feature compat code
	if err = validateVersionCompat(serviceVersion, service); err != nil {
		return errors.Wrap(err, "version compatibility check failed")
	}

	// Validate the incoming request doesn't have competing query params
	if err = validateQueryParams(ctx.Request.URL.Query()); err != nil {
		return errors.Wrap(err, "invalid query parameter combination")
	}

	return nil
}

// Generate the relevant Prometheus metrics based on the redirect. We should always record the client
// information, but we should only record the redirection if we're sure the Director isn't responding
// with an error, 404, etc.
func collectRedirectMetrics(ctx *gin.Context, chosenService string, redirectSucceeded bool) {
	serviceVersion, service, _ := extractVersionAndService(ctx)
	collectClientVersionMetric(serviceVersion, service)
	if redirectSucceeded {
		collectDirectorRedirectionMetric(ctx, chosenService)
	}
}

// Determine whether this request may require redirecting a cache to another cache.
// TODO: At the time of comment writing, this feature has never been turned on in production
// and it's likely we'll need to revisit this in the future when we're ready to flip
// the switch.
// NOTE: Again, while there's no typed distinction between origin/cache ServerAds, this
// function should only be passed the slice of origin ads that may fulfill the request's needs
// because we count those and use them in decision making.
func requiresCacheChaining(ctx *gin.Context, oAds []server_structs.ServerAd) bool {
	reqParams := getRequestParameters(ctx.Request)
	// Can be enabled by query param and director param, but with the following exceptions:
	// - Number of available Origins >= serverResLimit
	// - This is a non-read request
	// - The request has directread, which means direct read to the origin
	if len(oAds) < serverResLimit &&
		param.Director_CachesPullFromCaches.GetBool() &&
		reqParams.Has(pelican_url.QueryPreferCached) &&
		ctx.Request.Method == http.MethodGet {
		return true
	}

	return false
}

// Given an HTTP verb and optional request context, return the corresponding Pelican verb.
// Used for creating more user-friendly error messages.
// For PROPFIND, checks the Depth header to determine if it's a "stat" or "ls" operation.
func mapHTTPVerbToPelVerbWithContext(httpVerb string, ctx *gin.Context) string {
	switch httpVerb {
	case http.MethodGet:
		return "get"
	case http.MethodPut:
		return "put"
	case http.MethodDelete:
		return "delete"
	case "PROPFIND":
		// PROPFIND with Depth: 0 (or missing Depth) is a stat operation; otherwise listing
		depth := ""
		if ctx != nil && ctx.Request != nil {
			depth = ctx.Request.Header.Get("Depth")
		}
		if depth == "" || depth == "0" {
			return "stat"
		}
		return "ls"
	default:
		return "unknown"
	}
}

// Given a gin request context, determine which capabilities are requested by the client.
func mapQueriesToCaps(ctx *gin.Context) string {
	var caps []string
	if ctx.Request.URL.Query().Has(pelican_url.QueryDirectRead) {
		caps = append(caps, "DirectReads")
	}
	if ctx.Request.URL.Query().Has(pelican_url.QueryRecursive) {
		caps = append(caps, "Listings")
	}

	var capsStr string
	for i, cap := range caps {
		if i == 0 {
			capsStr = cap
		} else {
			capsStr += " AND " + cap
		}
	}
	return capsStr
}

func generateRedirectResponse(ctx *gin.Context, chosenAds []server_structs.ServerAd, oAds []server_structs.ServerAd, nsAd server_structs.NamespaceAd, requestId uuid.UUID) {
	reqPath := getObjectPathFromRequest(ctx)
	if len(chosenAds) == 0 {
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("No servers found for the requested path '%s': Request ID: %s", reqPath, requestId.String()),
		})
		return
	}

	generateLinkHeader(ctx, chosenAds, nsAd)
	generateXAuthHeader(ctx, nsAd)
	generateXTokenGenHeader(ctx, nsAd)
	generateXNamespaceHeader(ctx, oAds, nsAd)
	generateXBrokerHeader(ctx, chosenAds)
	generateXJobIdHeader(ctx, requestId)

	redirectURL := getRedirectURL(reqPath, chosenAds[0], !nsAd.Caps.PublicReads)
	reqParams := getRequestParameters(ctx.Request)

	// Use debugging redirect info if available and it was asked for
	if redirectInfo, exists := ctx.Get("redirectInfo"); exists && ctx.GetHeader("X-Pelican-Debug") == "true" {
		ctx.Writer.Header().Set("Location", getFinalRedirectURL(redirectURL, reqParams))
		ctx.Header("Content-Type", "application/json")
		ctx.JSON(http.StatusTemporaryRedirect, redirectInfo)
		return
	}

	// Check if the request has asked to not be redirected and return directly if so
	if (reqParams.Has("redirect") && reqParams.Get("redirect") == "false") || ctx.Request.Method == http.MethodOptions {
		ctx.Status(http.StatusOK)
		return
	}

	// Note we only append the `authz` query parameter in the case of the redirect response and not the
	// duplicate link metadata above.  This is purposeful: the Link header might get too long if we repeat
	// the token 20 times for 20 caches.  This means a "normal HTTP client" will correctly redirect but
	// anything parsing the `Link` header for metalinks will need logic for redirecting appropriately.
	ctx.Redirect(http.StatusTemporaryRedirect, getFinalRedirectURL(redirectURL, reqParams))
}

// validateClientToken inspects the client's bearer token, if one is present, and
// returns 401 Unauthorized if the token is expired. This enables clients like rclone
// to re-run their bearer_token_command to obtain a fresh token.
//
// If no token is present, the request is allowed through — the Director does not
// require tokens. The origin or cache will enforce authorization as needed.
//
// Returns (http.StatusOK, nil) if no token is present or the token is not expired.
// Returns (http.StatusUnauthorized, err) if a token is present but expired.
func validateClientToken(ctx *gin.Context, requestId uuid.UUID) (int, error) {
	// Extract a bearer token from Authorization header or authz query parameter.
	// If none is present, pass through — the Director does not require tokens.
	var rawToken string
	if authzHeader := ctx.Request.Header.Get("Authorization"); authzHeader != "" {
		rawToken, _ = strings.CutPrefix(authzHeader, "Bearer ")
	} else if authzQuery := ctx.Query("authz"); authzQuery != "" {
		rawToken = strings.TrimPrefix(authzQuery, "Bearer ")
	}

	if rawToken == "" {
		return http.StatusOK, nil
	}

	// Parse the token without signature verification — we only need the expiration claim.
	// Not all bearer tokens are JWTs (e.g., opaque tokens, SciTokens v1); if parsing
	// fails, treat the token as valid and let the origin/cache decide.
	parsed, err := token.UnsafeParseClaims(rawToken)
	if err != nil {
		return http.StatusOK, nil
	}

	// Check if the token has expired or is about to expire. We add a grace
	// period because the token could expire between the redirect and the
	// client reaching the origin/cache. Use 10 seconds, or half the token
	// lifetime if the lifetime is shorter than 10 seconds, to also account
	// for clock skew.
	exp := parsed.Expiration()
	if !exp.IsZero() {
		iat := parsed.IssuedAt()
		grace := 10 * time.Second
		if !iat.IsZero() {
			lifetime := exp.Sub(iat)
			if lifetime <= 0 {
				// Malformed token: expiration is at or before issued-at.
				// Treat as expired.
				reqPath := getObjectPathFromRequest(ctx)
				log.Debugf("Client token for path %s has non-positive lifetime (iat=%s, exp=%s) (Request ID: %s)", reqPath, iat.String(), exp.String(), requestId.String())
				ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="token has expired"`)
				return http.StatusUnauthorized, errors.New("bearer token has expired")
			}
			if halfLife := lifetime / 2; halfLife < grace {
				grace = halfLife
			}
		}
		if time.Now().Add(grace).After(exp) {
			reqPath := getObjectPathFromRequest(ctx)
			log.Debugf("Client token for path %s expired (or within grace period) at %s (Request ID: %s)", reqPath, exp.String(), requestId.String())
			// RFC 7235 §3.1 requires a WWW-Authenticate header with any 401 response.
			ctx.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="token has expired"`)
			return http.StatusUnauthorized, errors.New("bearer token has expired")
		}
	}

	return http.StatusOK, nil
}

// Get or create a taint we can use for tracking the behavior of this request
// through the system.
func getRequestID(ctx *gin.Context) uuid.UUID {
	// Canonicalize the header key to avoid any issues with case sensitivity
	canonicalKey := http.CanonicalHeaderKey("X-Pelican-JobId")
	if jobID := ctx.Request.Header[canonicalKey]; len(jobID) > 0 {
		if id, err := uuid.Parse(jobID[0]); err == nil {
			return id
		}
	}

	// If request doesn't tell us its identity, assign one
	return uuid.New()
}

// If `getSortedAds` returns an error, determine which type it is and respond
// to the client with a sensible explanation of what went wrong.
func processSortedAdsErr(ginCtx *gin.Context, err error, requestId uuid.UUID) {
	switch err.(type) {
	case noOriginsForNsErr:
		msg := fmt.Sprintf("No sources found for the requested path: %v: Request ID: %s", err, requestId.String())
		log.Debugln(msg)
		ginCtx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    msg,
		})
	case noOriginsForReqErr:
		msg := fmt.Sprintf("Discovered sources for the namespace, but none support the request: %v: "+
			"See '%s' to troubleshoot available origins/caches and their capabilities: Request ID: %s", err, param.Server_ExternalWebUrl.GetString(), requestId.String())
		log.Debugln(msg)
		ginCtx.JSON(http.StatusMethodNotAllowed, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    msg,
		})
	case objectNotFoundErr:
		msg := fmt.Sprintf("No sources reported possession of the object: %v: Are you sure it exists?: Request ID: %s", err, requestId.String())
		log.Debugln(msg)
		ginCtx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    msg,
		})
	case directorStartupErr:
		msg := fmt.Sprintf("%v: Request ID: %s", err, requestId.String())
		log.Debugln(msg)
		ginCtx.JSON(http.StatusTooManyRequests, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    msg,
		})
	default:
		msg := fmt.Sprintf("Failed to get/sort server ads for the requested path: %v: Request ID: %s", err, requestId.String())
		log.Debugln(msg)
		ginCtx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    msg,
		})
	}
}

func redirectToCache(ginCtx *gin.Context) {
	// Later we'll collect metrics for which service we sent the user to. For now, assume
	// we're sending them to a cache.
	chosenService := "cache"
	redirectSucceeded := false
	defer func(chosenService *string, redirectSucceeded *bool) {
		collectRedirectMetrics(ginCtx, *chosenService, *redirectSucceeded)
	}(&chosenService, &redirectSucceeded)

	// Assign this request an ID (which may come from the client) so we can use it to track
	// the request through the Director.
	requestId := getRequestID(ginCtx)

	// Make sure the user hasn't asked us to do anything too goofy
	if err := validateIncomingRequest(ginCtx); err != nil {
		log.Debugf("Failed to validate incoming request: %v", err)
		ginCtx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to validate incoming request: %v: Request ID: %s", err, requestId.String()),
		})
		return
	}

	// Get the sorted origins/caches for the request. All returned ads should be capable of serving the request,
	// as matchmaking is handled within.
	oAds, cAds, err := getSortedAds(ginCtx, requestId)
	if err != nil {
		processSortedAdsErr(ginCtx, err, requestId)
		return
	}

	// If the namespace prefix is exported by at least one functioning origin but there are no supporting
	// caches, fallback to the origin if able.
	if len(cAds) == 0 {
		for _, oAd := range oAds {
			// Find the first origin that enables direct reads as the fallback
			if oAd.ServerAd.Caps.DirectReads && oAd.NamespaceAd.Caps.DirectReads {
				cAds = append(cAds, oAd)
				break
			}
		}
		if len(cAds) == 0 {
			msg := "No caches can fulfill this request and no fallback origins with the 'DirectReads' capability found for this object. Request ID: " + requestId.String()
			log.Debugln(msg)
			ginCtx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    msg,
			})
			return
		}

		// At this point, the cacheAds is full of originAds
		// We need to indicate that we are redirecting to an origin and not a cache
		// This is for the purpose of metrics
		// See collectDirectorRedirectionMetric
		chosenService = "origin"
	}

	chosenServers := make([]server_structs.ServerAd, 0, len(cAds))
	for _, ad := range cAds {
		chosenServers = append(chosenServers, ad.ServerAd)
	}

	oServers := make([]server_structs.ServerAd, 0, len(oAds))
	for _, ad := range oAds {
		oServers = append(oServers, ad.ServerAd)
	}

	// Validate client token if required for this namespace
	if status, err := validateClientToken(ginCtx, requestId); err != nil {
		ginCtx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("%v: Request ID: %s", err, requestId.String()),
		})
		return
	}

	redirectSucceeded = true
	generateRedirectResponse(ginCtx, chosenServers, oServers, oAds[0].NamespaceAd, requestId)
}

func redirectToOrigin(ginCtx *gin.Context) {
	chosenService := "origin"
	redirectSucceeded := false
	defer func(chosenService *string, redirectSucceeded *bool) {
		collectRedirectMetrics(ginCtx, *chosenService, *redirectSucceeded)
	}(&chosenService, &redirectSucceeded)

	// Assign this request an ID (which may come from the client) so we can use it to track
	// the request through the Director.
	requestId := getRequestID(ginCtx)

	// Make sure the user hasn't asked us to do anything too goofy
	if err := validateIncomingRequest(ginCtx); err != nil {
		log.Debugf("Failed to validate incoming request: %v", err)
		ginCtx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to validate incoming request: %v: Request ID: %s", err, requestId.String()),
		})
		return
	}

	// /pelican/monitoring is the path for director-based health test
	// where we have /director/healthTest API to mock a test object for caches to pull (as if it's from an origin)
	reqPath := getObjectPathFromRequest(ginCtx)
	if strings.HasPrefix(reqPath, server_utils.MonitoringBaseNs+"/") {
		// Build a synthetic server ad pointing at the director's
		// healthTest endpoint so the redirect carries the full set of
		// X-Pelican-* and Link headers that clients/caches expect.
		extURL, err := url.Parse(param.Server_ExternalWebUrl.GetString())
		if err != nil {
			log.Errorf("Failed to parse Server_ExternalWebUrl for health-test redirect: %v", err)
			ginCtx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Internal configuration error",
			})
			return
		}
		healthAd := server_structs.ServerAd{
			URL: url.URL{
				Scheme: extURL.Scheme,
				Host:   extURL.Host,
				Path:   "/api/v1.0/director/healthTest",
			},
		}
		monitoringNs := server_structs.NamespaceAd{
			Path: server_utils.MonitoringBaseNs,
			Caps: server_structs.Capabilities{
				PublicReads: true,
				Reads:       true,
			},
		}
		redirectSucceeded = true
		generateRedirectResponse(ginCtx, []server_structs.ServerAd{healthAd}, []server_structs.ServerAd{healthAd}, monitoringNs, requestId)
		return
	}

	// Get the sorted origins/caches for the request. All returned ads should be capable of serving the request,
	// as matchmaking is handled here.
	oAds, cAds, err := getSortedAds(ginCtx, requestId)
	if err != nil {
		processSortedAdsErr(ginCtx, err, requestId)
		return
	}

	chosenServers := make([]server_structs.ServerAd, 0, serverResLimit)
	for idx, ad := range oAds {
		if idx >= serverResLimit {
			break
		}
		chosenServers = append(chosenServers, ad.ServerAd)
	}

	if requiresCacheChaining(ginCtx, chosenServers) {
		chosenCaches := make([]server_structs.ServerAd, 0, serverResLimit-len(oAds))
		for i, ad := range cAds {
			if i+len(oAds) < serverResLimit {
				chosenCaches = append(chosenCaches, ad.ServerAd)
			} else {
				break
			}
		}

		chosenServers = append(chosenCaches, chosenServers...)
	}

	oServers := make([]server_structs.ServerAd, 0, len(oAds))
	for _, ad := range oAds {
		oServers = append(oServers, ad.ServerAd)
	}

	// Validate client token if required for this namespace
	if status, err := validateClientToken(ginCtx, requestId); err != nil {
		ginCtx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("%v: Request ID: %s", err, requestId.String()),
		})
		return
	}

	redirectSucceeded = true
	generateRedirectResponse(ginCtx, chosenServers, oServers, oAds[0].NamespaceAd, requestId)
}

func checkHostnameRedirects(c *gin.Context, incomingHost string) {
	oRedirectHosts := param.Director_OriginResponseHostnames.GetStringSlice()
	cRedirectHosts := param.Director_CacheResponseHostnames.GetStringSlice()

	for _, hostname := range oRedirectHosts {
		if hostname == incomingHost {
			if !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/") {
				c.Request.URL.Path = "/api/v1.0/director/origin" + c.Request.URL.Path
				redirectToOrigin(c)
				c.Abort()
				log.Debugln("Director is serving an origin based on incoming 'Host' header value of '" + hostname + "'")
				return
			}
		}
	}
	for _, hostname := range cRedirectHosts {
		if hostname == incomingHost {
			if !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/") {
				c.Request.URL.Path = "/api/v1.0/director/object" + c.Request.URL.Path
				redirectToCache(c)
				c.Abort()
				log.Debugln("Director is serving a cache based on incoming 'Host' header value of '" + hostname + "'")
				return
			}
		}
	}
}

// Middleware sends GET /foo/bar to the RedirectToCache function, as if the
// original request had been made to /api/v1.0/director/object/foo/bar
func ShortcutMiddleware(defaultResponse string) gin.HandlerFunc {
	return func(c *gin.Context) {
		web_ui.ServerHeaderMiddleware(c)
		corsHeadersMiddleware(c)

		// If this is a OPTIONS request, we should just return OK
		if c.Request.Method == http.MethodOptions {
			c.Status(http.StatusOK)
			c.Header("Allow", "HEAD,GET,PUT,PROPFIND,COPY,OPTIONS,POST")
			c.Abort()
			return
		}

		// If this is a request for getting public key, don't modify the path
		// If this is a request to the Prometheus API, don't modify the path
		if strings.HasPrefix(c.Request.URL.Path, "/.well-known/") ||
			(strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/") && !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/")) {
			c.Next()
			return
		}
		// Regardless of the remainder of the settings, we currently handle PUT, DELETE, or COPY as a query to the origin endpoint
		if c.Request.Method == http.MethodPut || c.Request.Method == http.MethodDelete || c.Request.Method == "COPY" {
			c.Request.URL.Path = "/api/v1.0/director/origin" + c.Request.URL.Path
			redirectToOrigin(c)
			c.Abort()
			return
		}

		// We grab the host and x-forwarded-host headers, which can be set by a client with the intent of changing the
		// Director's default behavior (eg the director normally forwards to caches, but if it receives a request with
		// a pre-configured hostname in its x-forwarded-host header, that indicates we should actually serve an origin.)
		host, hostPresent := c.Request.Header["Host"]
		xForwardedHost, xForwardedHostPresent := c.Request.Header["X-Forwarded-Host"]

		if hostPresent {
			checkHostnameRedirects(c, host[0])
		} else if xForwardedHostPresent {
			checkHostnameRedirects(c, xForwardedHost[0])
		}

		// If we are doing a PROPFIND, we should always redirect to the origin
		if c.Request.Method == "PROPFIND" {
			if !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/") && (c.Request.Method == "PROPFIND" || c.Request.Method == http.MethodHead) {
				c.Request.URL.Path = "/api/v1.0/director/origin" + c.Request.URL.Path
				redirectToOrigin(c)
				c.Abort()
				return
			}
		}

		// Check for the DirectRead query parameter and redirect to the origin if it's set if the origin allows DirectReads
		if c.Request.URL.Query().Has(pelican_url.QueryDirectRead) {
			log.Debugln("directread query parameter detected, redirecting to origin")
			// We'll redirect to origin here and the origin will decide if it can serve the request (if direct reads are enabled)
			redirectToOrigin(c)
			c.Abort()
			return
		}

		// If we're configured for cache mode or we haven't set the flag,
		// we should use cache middleware
		if defaultResponse == "cache" {
			if !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/") && (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead) {
				c.Request.URL.Path = "/api/v1.0/director/object" + c.Request.URL.Path
				redirectToCache(c)
				c.Abort()
				return
			}

			// If the path starts with the correct prefix, continue with the next handler
			c.Next()
		} else if defaultResponse == "origin" {
			if !strings.HasPrefix(c.Request.URL.Path, "/api/v1.0/director/") && (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead) {
				c.Request.URL.Path = "/api/v1.0/director/origin" + c.Request.URL.Path
				redirectToOrigin(c)
				c.Abort()
				return
			}
			c.Next()
		}
	}
}

// resolveRegisteredServerName returns the server name registered under prefix at
// the registry. It is a package variable so tests can stub it.
var resolveRegisteredServerName = func(ctx context.Context, prefix string) (string, error) {
	reg, err := server_utils.GetServerMetadataFromReg(ctx, prefix)
	if err != nil {
		return "", err
	}
	return reg.Name, nil
}

// registeredNameCache caches prefix → registered-name lookups so that
// downtimeNameAuthorized doesn't cost a registry round-trip on every
// advertisement. Registered names change rarely; lookup errors are not cached.
var registeredNameCache = ttlcache.New(
	ttlcache.WithTTL[string, string](10*time.Minute),
	ttlcache.WithDisableTouchOnHit[string, string](),
)

// downtimeNameAuthorized guards the name-keyed downtime/routing filter against a
// cross-server manipulation attack: the advertise token only authenticates the
// server's registry prefix, not its free-form Name, so a server holding a valid
// token for its own prefix could otherwise advertise another server's name and
// mutate the victim's filter state — suppress it with a shutdown status or a
// downtime entry, or clear the victim's active downtime by advertising its name
// with an empty downtime list.
func downtimeNameAuthorized(ctx context.Context, adName string, registryPrefix string) bool {
	// The downtime/routing filter is a server concept; only a genuine origin or
	// cache prefix may touch it. A namespace prefix (e.g. /foo/bar) must never
	// mutate a server's downtime state, even one the caller legitimately controls
	// and holds a valid advertise token for
	if !server_structs.IsOriginNS(registryPrefix) && !server_structs.IsCacheNS(registryPrefix) {
		log.Warningf("Ignoring downtime/status in advertisement from %q: registry prefix %q is not a server (origin/cache) prefix", adName, registryPrefix)
		return false
	}

	var registeredName string
	if item := registeredNameCache.Get(registryPrefix); item != nil {
		registeredName = item.Value()
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		name, err := resolveRegisteredServerName(lookupCtx, registryPrefix)
		if err != nil || name == "" {
			// Fail closed: without a positively-resolved registered name we cannot
			// confirm the advertiser owns adName, so we do not let it mutate another
			// server's filter state. Do not cache this non-result.
			if err != nil {
				log.Warningf("Ignoring downtime/status in advertisement from %q: could not resolve the server registered under %q: %v", adName, registryPrefix, err)
			} else {
				log.Warningf("Ignoring downtime/status in advertisement from %q: no server name is registered under %q", adName, registryPrefix)
			}
			return false
		}
		registeredNameCache.Set(registryPrefix, name, ttlcache.DefaultTTL)
		registeredName = name
	}
	if registeredName != adName {
		log.Warningf("Ignoring downtime/status in advertisement from %q: it does not match the name %q registered under prefix %q", adName, registeredName, registryPrefix)
		return false
	}
	return true
}

const directorRegisterServerDescription = "The body is the server's advertisement; the `Authorization: Bearer` token must be an advertise token " +
	"for the server's registry prefix (and, for an origin, for each advertised namespace), issued with a key registered at the federation registry.\n\n" +
	"A registration that is not approved by a federation administrator is rejected with a 403 whose body has `approval_error: true`. " +
	"If the advertised broker URL cannot be parsed, a 400 error body is written and the request then fails with a server error."

var directorRegisterOriginRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "directorRegisterOrigin",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/director/registerOrigin",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "Advertise an origin to the director",
	Description: directorRegisterServerDescription,
}, httpapi.RequestBody[server_structs.OriginAdvertise](true),
	httpapi.ResponseBody[advertiseApprovalError](http.StatusForbidden, "The token is missing or invalid, or the origin or one of its namespaces is not approved"),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

var directorRegisterCacheRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "directorRegisterCache",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/director/registerCache",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "Advertise a cache to the director",
	Description: directorRegisterServerDescription + "\n\n" +
		"The advertised namespaces are filtered to the prefixes the registry allows the cache to serve. " +
		"If the director has not yet fetched those from the registry, the response is a 503 with `Retry-After: 1`.",
}, httpapi.RequestBody[server_structs.OriginAdvertise](true),
	httpapi.ResponseBody[advertiseApprovalError](http.StatusForbidden, "The token is missing or invalid, or the cache is not approved"),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError, http.StatusServiceUnavailable))

// registerServerAdHandler returns the typed handler of the registerOrigin or
// registerCache route.
func registerServerAdHandler(engineCtx context.Context, sType server_structs.ServerType) httpapi.Handler[struct{}, httpapi.Response[server_structs.SimpleApiResp]] {
	return func(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
		return registerServerAd(engineCtx, httpapi.GinContext(reqCtx), sType)
	}
}

// registerServerAd handles a server advertisement. On success,
// finishRegisterServeAd writes the response through ctx and it returns
// (nil, nil).
func registerServerAd(engineCtx context.Context, ctx *gin.Context, sType server_structs.ServerType) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx.Set("serverType", sType.String())
	tokens, present := ctx.Request.Header["Authorization"]
	if !present || len(tokens) == 0 {
		return nil, httpapi.Error(http.StatusForbidden, "Bearer token not present in the 'Authorization' header")
	}

	reqVer, service, _ := extractVersionAndService(ctx)
	err := validateVersionCompat(reqVer, service)
	if err != nil {
		log.Warningf("A version incompatibility was encountered while registering %s and no response was served: %v", sType, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Incompatible versions detected: "+fmt.Sprintf("%v", err))
	}

	// Check if the allowed prefixes for caches data from the registry
	// has been initialized in the director
	if sType == server_structs.CacheType {
		// A cache ad that arrives before the director has its allowed prefixes
		// cannot be judged yet, so hold it rather than turning it away. The
		// registry fetch behind this retries every second until it succeeds,
		// but a cache whose ad is refused does not offer itself again until
		// its next advertisement -- Server.AdvertisementInterval, a minute by
		// default, with no retry in between. Refusing therefore costs the
		// federation a minute without this cache to settle a condition that
		// usually clears in seconds.
		if !waitForAllowedPrefixesForCaches(ctx.Request.Context()) {
			log.Error("Allowed prefixes for caches data was not initialized before this cache advertisement had to be answered")
			// Distinct from the stale case below: nothing is known to be
			// wrong, the director is simply not ready, so say so with a
			// retryable status rather than a 500.
			//
			// Note that Pelican's own advertiser does not read this hint --
			// doAdvertise treats any failure alike and waits for its next
			// cycle -- so this is correct HTTP for other clients rather than
			// something that shortens the retry today.
			ctx.Header("Retry-After", "1")
			return nil, httpapi.Error(http.StatusServiceUnavailable, "The Director has not yet fetched this cache's allowed prefixes from the Registry; please retry shortly.")
		}

		// If the allowed prefix for caches data is stale (older than 15 minutes),
		// fail the server registration.
		if time.Since(time.Unix(allowedPrefixesForCachesLastSetTimestamp.Load(), 0)) >= 15*time.Minute {
			log.Error("Allowed prefixes for caches data is outdated, rejecting cache server ad.")
			return nil, httpapi.Error(http.StatusInternalServerError, "Something is wrong with the director or registry. The Director is unable to fetch required information about this cache's allowed prefixes from the Registry.")
		}
	}

	ad := server_structs.OriginAdvertise{}
	err = ctx.ShouldBindBodyWith(&ad, binding.JSON)
	if err != nil {
		log.Debugf("Failed to parse %s registration from service %q at %s: %v", sType, service, ctx.RemoteIP(), err)
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("invalid %s registration: %v", sType, err))
	}

	// Check every namespace path to strip the trailing slash
	for i := range ad.Namespaces {
		ad.Namespaces[i].Path = server_utils.RemoveTrailingSlash(ad.Namespaces[i].Path)
	}

	// Filter the advertised prefixes in the cache server ad
	// based on the allowed prefixes for caches data.
	if sType == server_structs.CacheType {
		// Parse URL to extract hostname
		parsedURL, err := url.Parse(ad.DataURL)
		if err != nil {
			log.Debugln("Failed to parse data URL for cache:", err)
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid Cache URL %s (config parameter: Cache.Url): %s", ad.DataURL, err.Error()))
		}
		cacheHostname := parsedURL.Hostname()

		allowedPrefixesMap := allowedPrefixesForCaches.Load()

		// If the cache hostname is present in the allowed prefixes map,
		// filter the advertised prefixes. If the cache hostname is not present,
		// do nothing. This is the default behavior where all prefixes are allowed.
		//
		// Variable `prefixes` is a set of prefixes that the given cache is allowed to serve.
		if prefixes, exists := (*allowedPrefixesMap)[cacheHostname]; exists {
			filteredNamespaces := []server_structs.NamespaceAd{}
			filteredPaths := []string{} // Collect filtered prefixes

			for _, namespace := range ad.Namespaces {
				// Default allow for paths starting with "/pelican/"
				if strings.HasPrefix(namespace.Path, "/pelican/") {
					filteredNamespaces = append(filteredNamespaces, namespace)
					continue
				}

				// Check if the namespace path exists in the allowed set
				if _, allowed := prefixes[namespace.Path]; allowed {
					filteredNamespaces = append(filteredNamespaces, namespace)
				} else {
					filteredPaths = append(filteredPaths, namespace.Path) // Collect the filtered path
				}
			}

			// Log all filtered prefixes at once
			if len(filteredPaths) > 0 {
				log.Infof("Filtered out prefixes: %v in the server ad for cache %s", filteredPaths, cacheHostname)
			}

			ad.Namespaces = filteredNamespaces
		}
	}

	// Set to ctx for metrics handler downstream
	ctx.Set("serverName", ad.Name)
	ctx.Set("serverWebUrl", ad.WebURL)

	// Iterate over each advertised namespace and join the paths together
	// into a string where each path is separated by a space
	// i.e. "<path> <path> <path>"
	var namespacePaths string
	for _, namespace := range ad.Namespaces {
		path := namespace.Path
		namespacePaths = fmt.Sprintf("%s %s", namespacePaths, path)
	}
	namespacePaths = strings.TrimSpace(namespacePaths)
	ctx.Set("namespacePaths", namespacePaths)

	// Verify server registration
	token := strings.TrimPrefix(tokens[0], "Bearer ")

	registryPrefix := server_utils.RemoveTrailingSlash(ad.RegistryPrefix)
	if registryPrefix == "" {
		// Every supported server (Pelican >= 7.9.0 origins, >= 7.8.2 caches) registers
		// itself and reports its registry prefix in the ad; without the prefix the
		// advertise token cannot be verified.
		log.Warningf("Rejecting %s advertisement from %q: no registry prefix present in the ad", sType.String(), ad.Name)
		// This rejection happens before the advertise token is verified, so ad.Name
		// is unauthenticated and attacker-controllable. Record it under a fixed label
		// to avoid unbounded Prometheus label cardinality from bogus advertisements.
		metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": "unverified"}).Inc()
		return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("%s advertisement rejected: no registry prefix present in the ad. Ensure the server runs a supported Pelican version and is registered at the federation registry", sType.String()))
	}

	// The advertise token only proves the caller holds an approved key for the
	// prefix it named; it does not prove that registry prefix is a server prefix.
	// This ensures a caller cannot enroll an origin/cache with a namespace prefix,
	// also cannot cross-register origin using cache's identity (or vice versa).
	var prefixTypeOK bool
	switch sType {
	case server_structs.OriginType:
		prefixTypeOK = server_structs.IsOriginNS(registryPrefix)
	case server_structs.CacheType:
		prefixTypeOK = server_structs.IsCacheNS(registryPrefix)
	}
	if !prefixTypeOK {
		log.Warningf("Rejecting %s advertisement from %q: registry prefix %q is not a %s server prefix", sType.String(), ad.Name, registryPrefix, sType.String())
		// Reached before the advertise token is verified, so ad.Name is
		// unauthenticated; use a fixed label to bound Prometheus cardinality.
		metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": "unverified"}).Inc()
		return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("%s advertisement rejected: registry prefix %q is not a valid %s registration prefix", sType.String(), registryPrefix, sType.String()))
	}

	approvalErrMsg := "You may find more information on " + param.Server_ExternalWebUrl.GetString()
	// Prepare the admin approval error message
	if param.Director_SupportContactEmail.GetString() != "" && param.Director_SupportContactUrl.GetString() != "" {
		approvalErrMsg = fmt.Sprintf("Contact %s or visit %s for help.", param.Director_SupportContactEmail.GetString(), param.Director_SupportContactUrl.GetString())
	} else if param.Director_SupportContactEmail.GetString() != "" {
		approvalErrMsg = fmt.Sprintf("Contact %s for help.", param.Director_SupportContactEmail.GetString())
	} else if param.Director_SupportContactUrl.GetString() != "" {
		approvalErrMsg = fmt.Sprintf("Visit %s for help.", param.Director_SupportContactUrl.GetString())
	}

	ok, err := verifyAdvertiseToken(engineCtx, token, registryPrefix)
	if err != nil {
		if err == adminApprovalErr {
			log.Warningf("Failed to verify token. %s %q was not approved", sType.String(), ad.Name)
			metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
			return nil, httpapi.ErrorWithBody(http.StatusForbidden, advertiseApprovalError{ApprovalError: true, Error: fmt.Sprintf("%s %q was not approved by an administrator. %s", sType.String(), ad.Name, approvalErrMsg)})
		} else {
			log.Warningf("Failed to verify advertise token for %s %q (prefix %q): %v", sType.String(), ad.Name, registryPrefix, err)
			metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
			return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("Authorization token verification failed %v", err))
		}
	}
	if !ok {
		log.Warningf("%s %v advertised without valid token scope\n", sType, ad.Name)
		metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
		return nil, httpapi.Error(http.StatusForbidden, "Authorization token verification failed. Token missing required scope")
	}

	// For origin, also verify namespace registrations
	if sType == server_structs.OriginType {
		for _, namespace := range ad.Namespaces {
			// We're assuming there's only one token in the slice
			token := strings.TrimPrefix(tokens[0], "Bearer ")
			ok, err := verifyAdvertiseToken(engineCtx, token, namespace.Path)
			if err != nil {
				if err == adminApprovalErr {
					log.Warningf("Failed to verify advertise token. Namespace %q requires administrator approval", namespace.Path)
					metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
					return nil, httpapi.ErrorWithBody(http.StatusForbidden, advertiseApprovalError{ApprovalError: true, Error: fmt.Sprintf("The namespace %q was not approved by an administrator. %s", namespace.Path, approvalErrMsg)})
				} else {
					log.Warningf("Failed to verify advertise token for namespace %q from %s %q: %v", namespace.Path, sType.String(), ad.Name, err)
					metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
					return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("Authorization token verification failed: %v", err))
				}
			}
			if !ok {
				log.Warningf("%s %v advertised to namespace %v without valid token scope\n",
					sType, ad.Name, namespace.Path)
				metrics.PelicanDirectorRejectedAdvertisements.With(prometheus.Labels{"hostname": ad.Name}).Inc()
				return nil, httpapi.Error(http.StatusForbidden, "Authorization token verification failed. Token missing required scope")
			}
		}
	}

	// if we didn't receive a version from the ad but we were able to extract the request version from the user agent,
	// then we can fallback to the request version
	// otherwise, we set the version to unknown because our sources of truth are not available
	if ad.Version == "" && reqVer != nil {
		ad.Version = reqVer.String()
	} else if ad.Version != "" && reqVer != nil {
		parsedAdVersion, err := version.NewVersion(ad.Version)
		if err != nil {
			// ad version was not a valid version, so we fallback to the request version
			ad.Version = reqVer.String()
		} else if !parsedAdVersion.Equal(reqVer) {
			// if the reqVer doesn't match the ad.version, we should use the ad.version
			ad.Version = parsedAdVersion.String()
		}
	} else if ad.Version == "" {
		ad.Version = "unknown"
	}

	// The downtime/routing filter below is keyed by the advertised server name,
	// which the advertise token does not authenticate — it only authenticates the
	// registry prefix. downtimeNameAuthorized gates BOTH the downtime handling and
	// the Status-driven shutdownFiltered entry: when the advertised name doesn't
	// match the name registered under that prefix, we still accept the ad (a
	// legitimate server may have a local sitename that differs from its
	// registration) but skip all filter mutation, so a server can neither suppress
	// nor resurrect routing for a name it doesn't own.
	sn := ad.Name
	if downtimeNameAuthorized(engineCtx, sn, registryPrefix) {
		// Process received server(origin/cache) downtimes and toggle the director's in-memory downtime tracker
		applyServerDowntimes(sn, ad.Downtimes)

		// "Status" represents the server's overall health status. It is introduced in Pelican 7.17.0
		if ad.Status != "" { // For backward compatibility, we only process this if it is set
			// If the server is about to shutdown, we silently put it into downtime.
			// Then it will not receive new requests from the Director, but it will still be able to serve the existing ones.
			if metrics.ParseHealthStatus(ad.Status) == metrics.StatusShuttingDown {
				filteredServersMutex.Lock()
				// Inspect the existing downtime status for this server
				existingFilterType, isServerFiltered := filteredServers[sn]

				// Put the server in downtime only if no filter (downtime) exists or it was tempAllowed
				if !isServerFiltered || existingFilterType == tempAllowed {
					filteredServers[sn] = shutdownFiltered
					log.Debugf("Server %s is shutting down, applying downtime to prevent new transfer requests", sn)
				}
				filteredServersMutex.Unlock()
			} else {
				// If the server is back online, we flush out existing shutdown filter if it exists
				filteredServersMutex.Lock()
				if existingFilterType, isServerFiltered := filteredServers[sn]; isServerFiltered {
					if existingFilterType == shutdownFiltered {
						delete(filteredServers, sn)
						log.Debugf("Removed the active downtime for server %s as it has come back online", sn)
					}
				}
				filteredServersMutex.Unlock()
			}
		}
	} else {
		// Name unauthorized for this prefix: do not touch filteredServers/serverDowntimes
		// above, and clear the ad's Downtimes so they aren't persisted or forwarded to
		// peer directors. Note ad.Status is intentionally left intact — it is still the
		// server's own health report and is forwarded/stored — it just cannot drive a
		// shutdownFiltered entry under an unverified name (that path is skipped above).
		ad.Downtimes = nil
	}

	// Forward to other directors, if applicable
	forwardServiceAd(engineCtx, &ad, sType, nil)

	// Correct any clock skews detected in the client
	now := time.Now()
	if skew := now.Sub(ad.Now); !ad.Now.IsZero() && (skew > 100*time.Millisecond || skew < -100*time.Millisecond) {
		lifetime := ad.GetExpiration().Sub(ad.Now)
		if lifetime > 0 {
			ad.Expiration = now.Add(lifetime)
		}
	}
	ad.Now = time.Time{}

	// finishRegisterServeAd writes the response through ctx; it is shared
	// with registerDirectorAd, which writes a second body after it.
	finishRegisterServeAd(engineCtx, ctx, &ad, sType)
	return nil, nil
}

// Finish registering the provided service ad (cache or origin) after authorization was completed.
func finishRegisterServeAd(engineCtx context.Context, ctx *gin.Context, ad *server_structs.OriginAdvertise, sType server_structs.ServerType) {
	log.Debugf("finishRegisterServeAd received %+v", ad)
	st := ad.StorageType
	// Defaults to POSIX
	if st == "" {
		st = server_structs.OriginStoragePosix
	}
	// Disable director test if the server isn't POSIX-like (posix / posixv2).
	// Remote-protocol backends (S3, HTTPS, Globus, etc.) cannot accept the
	// probe-file write/read that the director test relies on.
	if !st.SupportsSelfTest() && !ad.DisableDirectorTest {
		log.Warningf("%s server '%s' with storage type '%s' enabled director test. This is not supported.", sType, ad.Name, string(st))
		ad.DisableDirectorTest = true
	}

	adUrl, err := url.Parse(ad.DataURL)
	if err != nil {
		log.Warningf("Failed to parse %s URL %v: %v\n", sType, ad.DataURL, err)
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid %s registration. %s.URL %s is not a valid URL", sType, sType, ad.DataURL), // Origin.URL / Cache.URL
		})
		return
	}

	adWebUrl, err := url.Parse(ad.WebURL)
	if err != nil && ad.WebURL != "" { // We allow empty WebURL string for backward compatibility
		log.Warningf("Failed to parse server Web URL %v: %v\n", ad.WebURL, err)
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid %s registration. %s %s is not a valid URL", param.Server_ExternalWebUrl.GetName(), sType, ad.WebURL),
		})
		return
	}

	brokerUrl, err := url.Parse(ad.BrokerURL)
	if err != nil {
		log.Warningf("Failed to parse broker URL %s: %s", ad.BrokerURL, err)
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid %s registration. BrokerURL %s is not a valid URL", sType, ad.BrokerURL),
		})
	}

	sAd := server_structs.ServerAd{
		ServerID:            ad.ServerID,
		RegistryPrefix:      ad.RegistryPrefix,
		StorageType:         st,
		DisableDirectorTest: ad.DisableDirectorTest,
		URL:                 *adUrl,
		WebURL:              *adWebUrl,
		BrokerURL:           *brokerUrl,
		Type:                sType.String(),
		Caps:                ad.Caps,
		RequiredFeatures:    ad.RequiredFeatures,
		IOLoad:              0.0, // Explicitly set to 0. The sort algorithm takes 0.0 as unknown load
		Downtimes:           ad.Downtimes,
		Status:              ad.Status,
	}
	// If the server declared its own geolocation via GeoLocation config, honor it.
	if ad.Coordinate != nil {
		sAd.Coordinate = *ad.Coordinate
	}
	sAd.CopyFrom(ad)

	recordAd(engineCtx, sAd, &ad.Namespaces)

	ctx.JSON(http.StatusOK, server_structs.SimpleApiResp{Status: server_structs.RespOK, Msg: "Successful registration"})
}

func serverAdMetricMiddleware(ctx *gin.Context) {
	ctx.Next()

	serverName := "Unknown"
	serverWebUrl := ctx.ClientIP()
	statusCode := ctx.Writer.Status()

	if ctx.GetString("serverName") != "" {
		serverName = ctx.GetString("serverName")
	}
	if ctx.GetString("serverWebUrl") != "" {
		serverWebUrl = ctx.GetString("serverWebUrl")
	}

	// Separate each path by the space separator
	namespacePaths := strings.Split(ctx.GetString("namespacePaths"), " ")
	// Update metrics for each path
	for _, namespacePath := range namespacePaths {
		if len(namespacePath) == 0 {
			continue
		}
		metrics.PelicanDirectorAdvertisementsReceivedTotal.With(
			prometheus.Labels{
				"server_name":      serverName,
				"server_web_url":   serverWebUrl,
				"server_type":      ctx.GetString("serverType"),
				"status_code":      strconv.Itoa(statusCode),
				"namespace_prefix": namespacePath,
			}).Inc()
	}
}

// Return a list of registered origins and caches in Prometheus HTTP SD format
// for director's Prometheus service discovery
var directorDiscoverServersRoute = httpapi.Define[struct{}, httpapi.Response[[]PromDiscoveryItem]](huma.Operation{
	OperationID: "directorDiscoverServers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director/discoverServers",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "List the federation's servers for Prometheus service discovery",
	Description: "Returns the origins and caches known to the director (except topology servers, which have no web URL) in the " +
		"[Prometheus HTTP service discovery](https://prometheus.io/docs/prometheus/latest/http_sd/) format. " +
		"Requires an `Authorization: Bearer` token with the `pelican.director_service_discovery` scope, issued by this server, " +
		"by the federation, or as an API token; a failed check is answered with the status the verification produced.",
}, httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

func discoverOriginCache(reqCtx context.Context, _ *struct{}) (*httpapi.Response[[]PromDiscoveryItem], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer, token.FederationIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Pelican_DirectorServiceDiscovery},
	}

	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		log.Warningf("Cannot verify token for accessing director's service discovery: %v", err)
		return nil, httpapi.Error(status, err.Error())
	}

	promDiscoveryRes := make([]PromDiscoveryItem, 0)
	for _, serverAd := range getServerAdsSnapshot() {
		if serverAd.WebURL.String() == "" {
			// Origins and caches fetched from topology can't be scraped as they
			// don't have a WebURL
			continue
		}
		var auth_url string
		if serverAd.AuthURL == (url.URL{}) {
			auth_url = serverAd.URL.String()
		} else {
			auth_url = serverAd.AuthURL.String()
		}
		promDiscoveryRes = append(promDiscoveryRes, PromDiscoveryItem{
			Targets: []string{serverAd.WebURL.Hostname() + ":" + serverAd.WebURL.Port()},
			Labels: map[string]string{
				"server_type":     string(serverAd.Type),
				"server_name":     serverAd.Name,
				"server_auth_url": auth_url,
				"server_url":      serverAd.URL.String(),
				"server_web_url":  serverAd.WebURL.String(),
				"server_lat":      fmt.Sprintf("%.4f", serverAd.Latitude),
				"server_long":     fmt.Sprintf("%.4f", serverAd.Longitude),
			},
		})
	}
	return httpapi.OK(promDiscoveryRes), nil
}

// listNamespacesV1Deprecated keeps the removed V1 namespace-listing path plumbed so it
// returns a deprecation notice instead of a 404, and so no future handler is accidentally
// bound to it. The V1 ad format is gone; this endpoint serves no data.
var directorListNamespacesV1Route = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID:   "directorListNamespacesV1",
	Method:        http.MethodGet,
	Path:          "/api/v1.0/director/listNamespaces",
	Tags:          []string{httpapi.TagDirector},
	Summary:       "Removed: list namespaces (V1)",
	Description:   "No longer returns data. Always answers with status 299, a `Warning` header and an error body pointing to `GET /api/v2.0/director/listNamespaces`.",
	DefaultStatus: 299,
	Deprecated:    true,
}, httpapi.ResponseBody[server_structs.SimpleApiResp](299, "Deprecated: the endpoint no longer returns data"))

func listNamespacesV1Deprecated(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	ctx.Header("Warning", `299 - "Deprecated API: use GET /api/v2.0/director/listNamespaces"`)
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespFailed,
		Msg:    "the GET /api/v1.0/director/listNamespaces endpoint is deprecated and no longer returns data; use GET /api/v2.0/director/listNamespaces",
	}), nil
}

var directorListNamespacesV2Route = httpapi.Define[struct{}, httpapi.Response[[]server_structs.NamespaceAd]](huma.Operation{
	OperationID: "directorListNamespacesV2",
	Method:      http.MethodGet,
	Path:        "/api/v2.0/director/listNamespaces",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "List the namespaces advertised to the director",
	Description: "Returns the namespace advertisements of all origins, plus the director's monitoring namespace.",
})

func listNamespacesV2(context.Context, *struct{}) (*httpapi.Response[[]server_structs.NamespaceAd], error) {
	namespacesAds := listNamespacesFromOrigins()
	namespacesAds = append(namespacesAds, server_structs.NamespaceAd{
		Caps: server_structs.Capabilities{
			PublicReads: true,
			Reads:       true,
		},
		Path: server_utils.MonitoringBaseNs,
	})
	return httpapi.OK(namespacesAds), nil
}

// directorPrefixByPathInput is the path of GET /namespaces/prefix/{path}.
type directorPrefixByPathInput struct {
	Path string `path:"path" doc:"The path to an object or directory to get the namespace prefix for"`
}

var directorGetPrefixByPathRoute = httpapi.Define[directorPrefixByPathInput, httpapi.Response[server_structs.GetPrefixByPathRes]](huma.Operation{
	OperationID: "directorGetPrefixByPath",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director/namespaces/prefix/{path}",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "Get the longest matched namespace prefix of a path",
}, httpapi.Wildcard("path"), httpapi.Errors(http.StatusBadRequest, http.StatusNotFound))

func getPrefixByPath(reqCtx context.Context, _ *directorPrefixByPathInput) (*httpapi.Response[server_structs.GetPrefixByPathRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	pathParam := ctx.Param("path")
	if pathParam == "" || pathParam == "/" {
		return nil, httpapi.Error(http.StatusBadRequest, "Bad request. Path is empty or '/' ")
	}

	oAds, _ := getAdsForPath(pathParam)
	if len(oAds) == 0 {
		return nil, httpapi.Error(http.StatusNotFound, "No server is currently advertising the path")
	}
	ns := oAds[0].NamespaceAd
	// If originNs.Path is an empty value, then the namespace is not found
	if ns.Path == "" {
		return nil, httpapi.Error(http.StatusNotFound, "Namespace prefix not found for "+pathParam)
	}

	res := server_structs.GetPrefixByPathRes{Prefix: ns.Path}
	return httpapi.OK(res), nil
}

// Given a request for a health test file, validate the incoming path, the file extension and the timestamp.
func validateHealthTestRequest(fPath string) (string, error) {
	// Incoming paths might look like
	//   - /pelican/monitoring/directorTest/director-test-2006-01-02T15:04:10Z.txt
	//   - /pelican/monitoring/selfTest/self-test-2006-01-02T15:04:10Z.txt
	// These paths/prefixes are defined by the file transfer test utilities in server_utils/test_file_transfer.go
	if fPath == "" || !strings.HasPrefix(fPath, server_utils.MonitoringBaseNs+"/") {
		return "", fmt.Errorf("Path parameter is not a valid health test path: %s", fPath)
	}
	fName := strings.TrimPrefix(fPath, server_utils.MonitoringBaseNs+"/")
	if fName == "" {
		return "", fmt.Errorf("Path parameter is not a valid health test path because it contains no file name: %s", fPath)
	}
	fNameSplit := strings.Split(fName, "/")
	if len(fNameSplit) == 0 {
		return "", fmt.Errorf("Path parameter is not a valid health test path because it contains no file name: %s", fPath)
	}
	// Grab the filename from the remaining components
	fName = fNameSplit[len(fNameSplit)-1]

	// Validate the file extension
	extSplit := strings.SplitN(fName, ".", 2)
	if len(extSplit) != 2 {
		return "", fmt.Errorf("Test file name is missing file extension: %s", fPath)
	}

	// validate the timestamp in the file name
	var tStampStr string
	if strings.HasPrefix(fName, server_utils.DirectorTest.String()) {
		tStampStr = strings.TrimPrefix(fName, server_utils.DirectorTest.String()+"-")
	} else if strings.HasPrefix(fName, server_utils.ServerSelfTest.String()) {
		tStampStr = strings.TrimPrefix(fName, server_utils.ServerSelfTest.String()+"-")
	} else {
		return "", fmt.Errorf("File name does not have a valid prefix: %s", fName)
	}
	tStampStr = strings.TrimSuffix(tStampStr, "."+extSplit[1])
	tStamp, err := time.Parse("2006-01-02T15:04:05Z07:00", tStampStr)
	if err != nil {
		return "", fmt.Errorf("Invalid timestamp in file name: '%s'. Should conform to 2006-01-02T15:04:05Z07:00 format (RFC 3339)", tStampStr)
	}
	formatted := tStamp.Format("Mon, 02 Jan 2006 15:04:05 GMT")
	return formatted, nil
}

// Generate a PROPFIND response for a health test file. This is important for caches, where xrdcl-pelican's first query
// will always be a PROPFIND request to check whether the requested resource is an object or a collection.
func generatePROPFINDResponse(fPath string, size int, tStamp string) string {
	// Generate the XML content. This template was obtained by sending a curl command to a real cache to query for a known test file:
	//   curl -v -X PROPFIND -i -H "Depth: 0" https://osdf-uw-cache.svc.osg-htc.org:8443/pelican/monitoring/directorTest/director-test-2025-01-24T12:16:59Z.txt
	xmlContent := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
	<D:multistatus xmlns:D="DAV:" xmlns:ns1="http://apache.org/dav/props/" xmlns:ns0="DAV:">
		<D:response xmlns:lp1="DAV:" xmlns:lp2="http://apache.org/dav/props/" xmlns:lp3="LCGDM:">
			<D:href>%s</D:href>
			<D:propstat>
				<D:prop>
					<lp1:getcontentlength>%d</lp1:getcontentlength>
					<lp1:getlastmodified>%s</lp1:getlastmodified>
					<lp1:iscollection>0</lp1:iscollection>
					<lp1:executable>F</lp1:executable>
				</D:prop>
				<D:status>HTTP/1.1 200 OK</D:status>
			</D:propstat>
		</D:response>
	</D:multistatus>`, fPath, size, tStamp)

	return xmlContent
}

// Generate a mock file for caches to fetch. This is for director-based health tests for caches
// So that we don't require an origin to feed the test file to the cache
func getHealthTestFile(ctx *gin.Context) {
	pathParam := ctx.Param("path")
	cleanedPath := path.Clean(pathParam)
	tStamp, err := validateHealthTestRequest(cleanedPath)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}

	fileContent := server_utils.DirectorTestBody + "\n"

	method := ctx.Request.Method
	switch method {
	case "PROPFIND":
		var buf bytes.Buffer
		if err := xml.EscapeText(&buf, []byte(cleanedPath)); err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    errors.Wrapf(err, "Unable to properly escape XML content for path: %s", cleanedPath).Error(),
			})
		}

		// Respond with the special Multi Status 207 code. Technically we're only sending a
		// single XML response in our "multi-status" xml (notice the 200 OK in the XML body),
		// but this is the PROPFIND status code clients will typically expect to see.
		ctx.String(http.StatusMultiStatus, generatePROPFINDResponse(cleanedPath, len(fileContent), tStamp))
	case "HEAD":
		ctx.Header("Content-Length", strconv.Itoa(len(fileContent)))
	case "GET":
		ctx.String(http.StatusOK, fileContent)
	default:
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Unsupported method: " + method})
	}
}

// collectClientVersionMetric will get the user agent of an incoming request
// parse out the version from it and update the pelican_director_client_requests_total metric
//
// In the case that parser fails, then metric is not updated
func collectClientVersionMetric(reqVer *version.Version, service string) {
	if reqVer == nil || service == "" {
		metrics.PelicanDirectorClientRequestsTotal.With(prometheus.Labels{"version": "other", "service": "other"}).Inc()
		return
	}

	directorVersion, err := version.NewVersion(config.GetVersion())
	if err != nil {
		return
	}

	if reqVer.GreaterThan(directorVersion) {
		metrics.PelicanDirectorClientRequestsTotal.With(prometheus.Labels{"version": "pelican-future", "service": service}).Inc()
	}

	versionSegments := reqVer.Segments()
	if len(versionSegments) < 2 {
		return
	}

	strSegments := []string{
		fmt.Sprintf("%d", versionSegments[0]),
		fmt.Sprintf("%d", versionSegments[1]),
	}

	shortenedVersion := strings.Join(strSegments, ".")

	metrics.PelicanDirectorClientRequestsTotal.With(prometheus.Labels{"version": shortenedVersion, "service": service}).Inc()
}

func collectDirectorRedirectionMetric(ctx *gin.Context, destination string) {
	labels := prometheus.Labels{
		"destination": destination,
		"status_code": strconv.Itoa(ctx.Writer.Status()),
		"version":     "",
		"network":     "",
	}

	version, _, err := extractVersionAndService(ctx)
	if err != nil {
		log.Warningf("Failed to extract version and service from request: %v", err)
		return
	}
	if version != nil {
		labels["version"] = version.String()
	} else {
		labels["version"] = "unknown"
	}

	maskedIp, ok := utils.ApplyIPMask(ctx.ClientIP())
	if ok {
		labels["network"] = maskedIp
	} else {
		labels["network"] = "unknown"
	}
	metrics.PelicanDirectorRedirectsTotal.With(labels).Inc()
}

func RegisterDirectorAPI(ctx context.Context, router *gin.RouterGroup) {
	egrp := ctx.Value(config.EgrpKey).(*errgroup.Group)

	directorAPIV1 := router.Group("/api/v1.0/director", web_ui.ServerHeaderMiddleware)
	{
		// Answer CORS preflight requests, trivial response inlined
		directorAPIV1.OPTIONS("/*any", corsHeadersMiddleware, func(ctx *gin.Context) {
			ctx.String(http.StatusOK, "")
		})

		// Establish the routes used for cache/origin redirection
		directorAPIV1.GET("/object/*any", corsHeadersMiddleware, redirectToCache)
		directorAPIV1.HEAD("/object/*any", corsHeadersMiddleware, redirectToCache)
		directorAPIV1.GET("/origin/*any", corsHeadersMiddleware, redirectToOrigin)
		directorAPIV1.HEAD("/origin/*any", corsHeadersMiddleware, redirectToOrigin)
		directorAPIV1.PUT("/origin/*any", corsHeadersMiddleware, redirectToOrigin)
		directorAPIV1.DELETE("/origin/*any", corsHeadersMiddleware, redirectToOrigin)
		directorAPIV1.Handle("PROPFIND", "/origin/*any", corsHeadersMiddleware, redirectToOrigin)
		directorAPIV1.Handle("COPY", "/origin/*any", corsHeadersMiddleware, redirectToOrigin)

		// Other API endpoints
		directorListDirectorsRoute.Mount(directorAPIV1, listDirectors)
		directorRegisterDirectorRoute.Mount(directorAPIV1, registerDirectorAdHandler(ctx, egrp), serverAdMetricMiddleware)
		directorRegisterOriginRoute.Mount(directorAPIV1, registerServerAdHandler(ctx, server_structs.OriginType), serverAdMetricMiddleware)
		directorRegisterCacheRoute.Mount(directorAPIV1, registerServerAdHandler(ctx, server_structs.CacheType), serverAdMetricMiddleware)
		directorGetFedTokenRoute.Mount(directorAPIV1, getFedToken)
		directorListNamespacesV1Route.Mount(directorAPIV1, listNamespacesV1Deprecated)
		directorGetPrefixByPathRoute.Mount(directorAPIV1, getPrefixByPath)
		directorAPIV1.GET("/healthTest/*path", getHealthTestFile)
		directorAPIV1.HEAD("/healthTest/*path", getHealthTestFile)
		directorAPIV1.Handle("PROPFIND", "/healthTest/*path", getHealthTestFile)

		// In the foreseeable feature, director will scrape all servers in Pelican ecosystem (including registry)
		// so that director can be our point of contact for collecting system-level metrics.
		// Rename the endpoint to reflect such plan.
		directorDiscoverServersRoute.Mount(directorAPIV1, discoverOriginCache)

	}

	directorAPIV2 := router.Group("/api/v2.0/director", web_ui.ServerHeaderMiddleware)
	{
		directorListNamespacesV2Route.Mount(directorAPIV2, listNamespacesV2)
	}
}
