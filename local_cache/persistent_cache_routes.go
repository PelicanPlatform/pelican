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

package local_cache

// HTTP contract of the persistent cache's management, prestage/evict and
// introspection APIs. Handlers live in persistent_cache_api.go and
// prestage_evict_api.go; Register and RegisterCacheHandlers mount them. The
// object data routes (/api/v1.0/cache/data/...) are not JSON APIs and are
// not declared here.

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/server_structs"
)

// abortError aborts the Gin chain and returns an error that sends
// SimpleApiResp{status: error, msg}, matching the AbortWithStatusJSON calls
// it replaced.
func abortError(ginCtx *gin.Context, status int, msg string) error {
	ginCtx.Abort()
	return httpapi.Error(status, msg)
}

// IntrospectErrorResponse is the error body of the cache introspection API.
type IntrospectErrorResponse struct {
	Error string `json:"error" doc:"Error message"`
}

// introspectError returns an error that sends IntrospectErrorResponse with
// the given status, as c.JSON(status, gin.H{"error": msg}) did.
func introspectError(status int, msg string) error {
	return httpapi.ErrorWithBody(status, IntrospectErrorResponse{Error: msg})
}

// PurgeToTargetResponse is the body of a successful POST /api/v1.0/cache/purge_to_target.
type PurgeToTargetResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	EvictedObjects int64  `json:"evicted_objects" doc:"Number of objects evicted"`
	FreedBytes     uint64 `json:"freed_bytes" doc:"Total bytes freed during the purge cycle"`
	Status         string `json:"status" doc:"Always \"ok\"" example:"ok"`
}

// purgeFirstRequest is the body of the purge_first endpoints.
type purgeFirstRequest struct {
	Path string `json:"path" doc:"Object path (or pelican:// URL) of the cached object to purge first"`
}

// purgeToTargetRequest is the body of POST /api/v1.0/cache/purge_to_target.
type purgeToTargetRequest struct {
	TargetBytes uint64 `json:"target_bytes" doc:"Target total cache usage in bytes; must be non-zero" example:"107374182400"`
}

type introspectListInput struct {
	Limit   string `query:"limit" doc:"Maximum number of objects to return: a positive integer (default 100; invalid values mean 100)"`
	Pattern string `query:"pattern" doc:"Only return objects whose source URL matches: a glob pattern (with ** matching across slashes) if it contains *, ? or [, otherwise a substring"`
}

type introspectURLInput struct {
	URL string `query:"url" doc:"The object URL to look up, e.g. pelican://origin.example.com/data/file.dat (required)"`
}

type introspectInstanceInput struct {
	Instance string `query:"instance" doc:"Instance hash (if provided, url and etag are ignored)"`
	URL      string `query:"url" doc:"Object URL (required if instance is not provided)"`
	ETag     string `query:"etag" doc:"ETag of the desired version (optional; defaults to the latest cached version)"`
}

type introspectConsistencyInput struct {
	Metadata string `query:"metadata" doc:"Whether to run the metadata scan; any value other than \"true\" disables it (default \"true\")"`
	Data     string `query:"data" doc:"Whether to run the data scan; any value other than \"true\" disables it (default \"true\")"`
}

type introspectChaosInput struct {
	Op        string `query:"op" doc:"Fault to inject: \"corrupt\" or \"truncate\" (required)"`
	Instance  string `query:"instance" doc:"Instance hash (if provided, url and etag are ignored)"`
	URL       string `query:"url" doc:"Object URL (required if instance is not provided)"`
	ETag      string `query:"etag" doc:"ETag of the desired version (optional; defaults to the latest cached version)"`
	Block     string `query:"block" doc:"corrupt: block number to corrupt (unsigned 32-bit integer, default 0)"`
	Bytes     string `query:"bytes" doc:"corrupt: number of bytes to corrupt (32-bit integer, default 0)"`
	Chunk     string `query:"chunk" doc:"truncate: chunk index to truncate (32-bit integer, default -1)"`
	DropBytes string `query:"drop-bytes" doc:"truncate: number of bytes to drop (64-bit integer)"`
}

type prestageInput struct {
	Path  string `query:"path" doc:"Absolute, URL-encoded namespace path of the object to prestage (required)"`
	Authz string `query:"authz" doc:"Bearer token, as an alternative to the Authorization header"`
}

type evictInput struct {
	Path      string `query:"path" doc:"Absolute namespace path of the object to evict (e.g. /data/file.dat) or a prefix (e.g. /data/project/). All objects whose path matches or starts with this value are selected. (required)"`
	Immediate string `query:"immediate" doc:"When \"true\", deletes matching objects immediately instead of marking them for priority eviction (purge-first)"`
	Authz     string `query:"authz" doc:"Bearer token, as an alternative to the Authorization header"`
}

// ---- /api/v1.0/localcache/* (local cache module, served on the Unix socket) ----

const localCachePurgeAuthNote = "Requires a bearer token with the `localcache.purge` scope issued by this server"

var localCachePurgeRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "localCachePurge",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/localcache/purge",
	Tags:        []string{httpapi.TagCache},
	Summary:     "Trigger LRU eviction to the configured low water mark",
	Description: "Triggers an immediate eviction cycle of the local cache. " + localCachePurgeAuthNote + " (or an API token).",
}, httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

var localCachePurgeFirstRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "localCachePurgeFirst",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/localcache/purge_first",
	Tags:        []string{httpapi.TagCache},
	Summary:     "Mark a cached object for priority purge",
	Description: "Marks the latest cached version of an object to be evicted first in the next eviction cycle. " +
		localCachePurgeAuthNote + ".",
}, httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	httpapi.RequestBody[purgeFirstRequest](true))

var localCacheStatsRoute = httpapi.Define[struct{}, httpapi.Response[PersistentCacheStats]](huma.Operation{
	OperationID: "localCacheStats",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/localcache/stats",
	Tags:        []string{httpapi.TagCache},
	Summary:     "Get local cache usage statistics",
	Description: "Returns eviction, per-namespace usage and consistency-check statistics. Unauthenticated.",
})

// ---- /api/v1.0/cache/* management (cache server, served on the web port) ----

var localCacheServerStatsRoute = httpapi.Define[struct{}, httpapi.Response[PersistentCacheStats]](huma.Operation{
	OperationID: "localCacheServerStats",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/cache/stats",
	Tags:        []string{httpapi.TagCache},
	Summary:     "Get cache usage statistics",
	Description: "Returns eviction, per-namespace usage and consistency-check statistics. Unauthenticated.",
})

const cachePurgeAuthNote = "Requires both a server-admin login and a bearer token with the `localcache.purge` scope"

var localCacheServerPurgeRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "localCacheServerPurge",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/purge",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Trigger LRU eviction to the configured low water mark",
	Description: "Triggers an immediate eviction cycle, evicting objects until the cache usage drops below the configured " +
		"low water mark. " + cachePurgeAuthNote + " (issued by this server, or an API token).",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

var localCacheServerPurgeFirstRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "localCacheServerPurgeFirst",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/purge_first",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Mark a cached object for priority purge",
	Description: "Marks the latest cached version of an object to be evicted first in the next eviction cycle. " +
		cachePurgeAuthNote + " (issued by this server).",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	httpapi.RequestBody[purgeFirstRequest](true))

var localCacheServerPurgeToTargetRoute = httpapi.Define[struct{}, httpapi.Response[PurgeToTargetResponse]](huma.Operation{
	OperationID: "localCacheServerPurgeToTarget",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/purge_to_target",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Trigger LRU eviction to a specified target size",
	Description: "Triggers an immediate eviction cycle, evicting objects until the total cache usage drops to or below " +
		"`target_bytes`, overriding the configured low water mark. " + cachePurgeAuthNote + " (issued by this server, or an API token).",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	httpapi.RequestBody[purgeToTargetRequest](true))

// ---- Prestage and eviction (xrdhttp-pelican compatible, plain-text responses) ----

var localCachePrestageRoute = httpapi.Define[prestageInput, struct{}](huma.Operation{
	OperationID: "localCachePrestage",
	Method:      http.MethodGet,
	Path:        "/pelican/api/v1.0/prestage",
	Tags:        []string{httpapi.TagCache},
	Summary:     "Prestage an object into the cache",
	Description: "Queues the object for download into the cache and streams `text/plain` progress lines " +
		"(`status: queued`, `status: active,offset=N`) until a final `success: ok` or `failure: CODE(TEXT): message` line. " +
		"The 200 status is sent before the outcome is known. Authorized by a token with `storage.read` for the path " +
		"(Authorization header or `authz` query parameter). Errors before streaming starts are plain text.",
	DefaultStatus: http.StatusOK,
}, httpapi.ResponseBody[httpapi.NoBody](http.StatusOK, "A chunked text/plain progress stream"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusBadRequest, "Missing, undecodable or relative path (text/plain)"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusForbidden, "Permission denied to prestage path (text/plain)"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusTooManyRequests, "Too many prestage requests at server; see Retry-After (text/plain)"))

const evictDescription = "Evicts all cached objects whose path matches or starts with `path`. By default, matching objects " +
	"are marked for priority eviction (purge-first) so they are removed during the next eviction cycle; pass `immediate=true` " +
	"to delete them right away. Objects currently being downloaded are skipped. Authorized by a token with `storage.modify` " +
	"for the path (Authorization header or `authz` query parameter). Responses are `text/plain`: " +
	"\"Evicted N objects under PATH\" or \"Marked N objects for priority eviction under PATH\"."

var evictOptions = []httpapi.Option{
	httpapi.ResponseBody[httpapi.NoBody](http.StatusOK, "Eviction successful (text/plain summary)"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusBadRequest, "Missing, undecodable or relative path (text/plain)"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusForbidden, "Permission denied to evict path (text/plain)"),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusInternalServerError, "Eviction operation failed (text/plain)"),
}

var localCacheEvictGetRoute = httpapi.Define[evictInput, struct{}](huma.Operation{
	OperationID:   "localCacheEvictGet",
	Method:        http.MethodGet,
	Path:          "/pelican/api/v1.0/evict",
	Tags:          []string{httpapi.TagCache},
	Summary:       "Evict cached objects by path or prefix (GET)",
	Description:   evictDescription + " GET is accepted for compatibility with the xrdhttp-pelican plugin; prefer POST or DELETE.",
	DefaultStatus: http.StatusOK,
}, evictOptions...)

var localCacheEvictPostRoute = httpapi.Define[evictInput, struct{}](huma.Operation{
	OperationID:   "localCacheEvictPost",
	Method:        http.MethodPost,
	Path:          "/pelican/api/v1.0/evict",
	Tags:          []string{httpapi.TagCache},
	Summary:       "Evict cached objects by path or prefix",
	Description:   evictDescription,
	DefaultStatus: http.StatusOK,
}, evictOptions...)

var localCacheEvictDeleteRoute = httpapi.Define[evictInput, struct{}](huma.Operation{
	OperationID:   "localCacheEvictDelete",
	Method:        http.MethodDelete,
	Path:          "/pelican/api/v1.0/evict",
	Tags:          []string{httpapi.TagCache},
	Summary:       "Evict cached objects by path or prefix (DELETE)",
	Description:   evictDescription,
	DefaultStatus: http.StatusOK,
}, evictOptions...)

// ---- /api/v1.0/cache/introspect/* (admin) ----

// introspectOptions documents admin access plus the given error statuses,
// each with an IntrospectErrorResponse body.
func introspectOptions(statuses ...int) []httpapi.Option {
	opts := []httpapi.Option{httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden)}
	for _, status := range statuses {
		opts = append(opts, httpapi.ResponseBody[IntrospectErrorResponse](status, http.StatusText(status)))
	}
	return opts
}

var localCacheIntrospectListRoute = httpapi.Define[introspectListInput, httpapi.Response[[]ObjectInstance]](huma.Operation{
	OperationID: "localCacheIntrospectList",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/cache/introspect/list",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "List cached objects",
	Description: "Returns cached object instances with basic metadata.",
}, introspectOptions(http.StatusInternalServerError)...)

var localCacheIntrospectEtagsRoute = httpapi.Define[introspectURLInput, httpapi.Response[[]ObjectInstance]](huma.Operation{
	OperationID: "localCacheIntrospectEtags",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/cache/introspect/etags",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "List cached versions (ETags) for an object URL",
	Description: "Returns all cached instances for a given object URL, including different ETag versions; `null` when there are none.",
}, introspectOptions(http.StatusBadRequest, http.StatusInternalServerError)...)

var localCacheIntrospectMetadataRoute = httpapi.Define[introspectInstanceInput, httpapi.Response[*ObjectDetails]](huma.Operation{
	OperationID: "localCacheIntrospectMetadata",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/cache/introspect/metadata",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Get detailed metadata for a cached object instance",
	Description: "Returns detailed metadata including checksums, block status, and chunk info. " +
		"Identify the instance by `instance` hash directly, or by `url` and optional `etag`.",
}, introspectOptions(http.StatusBadRequest, http.StatusNotFound)...)

var localCacheIntrospectVerifyRoute = httpapi.Define[introspectInstanceInput, httpapi.Response[*VerificationResult]](huma.Operation{
	OperationID: "localCacheIntrospectVerify",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/introspect/verify",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Verify checksum integrity of a cached object",
	Description: "Triggers checksum verification for a cached object instance, identified by `instance` hash or by `url` " +
		"and optional `etag`. A verification that could not run (incomplete download, read failure) is still a 200 " +
		"with the reason in `error`.",
}, introspectOptions(http.StatusBadRequest, http.StatusNotFound)...)

var localCacheIntrospectStatsRoute = httpapi.Define[struct{}, httpapi.Response[*CacheStats]](huma.Operation{
	OperationID: "localCacheIntrospectStats",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/cache/introspect/stats",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Get aggregate cache size statistics",
	Description: "Returns aggregate size statistics: total inline bytes, metadata entry count, bytes per metadata, and a " +
		"per-storage-directory breakdown. Only scans metadata.",
}, introspectOptions(http.StatusInternalServerError)...)

var localCacheIntrospectDiskUsageRoute = httpapi.Define[struct{}, httpapi.Response[*DiskUsageResult]](huma.Operation{
	OperationID: "localCacheIntrospectDiskUsage",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/introspect/disk-usage",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Compute actual disk usage by walking storage directories",
	Description: "Walks all storage directories and sums the actual file sizes on disk. This is an expensive operation.",
}, introspectOptions(http.StatusInternalServerError)...)

var localCacheIntrospectConsistencyRoute = httpapi.Define[introspectConsistencyInput, struct{}](huma.Operation{
	OperationID: "localCacheIntrospectConsistency",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/introspect/consistency",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Run a cache consistency check (SSE stream)",
	Description: "Runs a consistency check between the database and disk: a metadata scan (orphaned files and DB entries) " +
		"and a data scan (reads and verifies checksums), each optional. The response is a `text/event-stream`: " +
		"`metadata_progress`/`data_progress` and `metadata_done`/`data_done` events carry a ScanProgressEvent JSON payload, " +
		"and the final `done` event carries a ConsistencyCheckResult JSON payload.",
	DefaultStatus: http.StatusOK,
}, append(introspectOptions(http.StatusBadRequest),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusOK, "A text/event-stream of scan progress events ending with a `done` event"))...)

var localCacheIntrospectChaosRoute = httpapi.Define[introspectChaosInput, httpapi.Response[*ChaosResult]](huma.Operation{
	OperationID: "localCacheIntrospectChaos",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/cache/introspect/chaos",
	Tags:        []string{httpapi.TagCacheUI},
	Summary:     "Inject a fault into a cached object (testing only)",
	Description: "Corrupts a block of, or truncates, a cached object for fault-injection testing. " +
		"Only registered when `Cache.EnableChaosAPI` is true; it deliberately corrupts cached data.",
}, introspectOptions(http.StatusBadRequest)...)
