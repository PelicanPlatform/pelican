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

package origin_serve

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/afero"
	"golang.org/x/net/webdav"
	"golang.org/x/oauth2"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/blobstore"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/identity"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/ssh_posixv2"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
)

var (
	backends            map[string]server_utils.OriginBackend
	webdavHandlers      map[string]*webdav.Handler
	exportPrefixMap     map[string]string // Maps federation prefix to storage prefix
	copyEnabledPrefixes map[string]bool   // Set of federation prefixes that have the Copies capability
	handlersRegistered  bool              // Tracks whether handlers have been registered

	// globusBackends stores Globus v2 backends for token refresh management.
	globusBackends map[string]*globusBackendGroup

	// storagePluginSupervisor runs the storage plugin of a "plugin" origin
	// that starts its own; every export shares it.
	storagePluginSupervisor *pluginSupervisor

	// poscFilesystems holds the per-export POSC layer so it can be shut
	// down via ResetHandlers in tests and via cancellation in production.
	poscFilesystems map[string]*poscFileSystem

	// metadataCtl is the singleton metadata-publish controller.
	// nil when Origin.Metadata.Enabled is false.
	metadataCtl *metadataController

	// objectMetaBatcher is the singleton write-behind batcher
	// shared by both the publish-queue insert path and the
	// object-metadata tracking DAO. nil when no feature that needs
	// it (webhook publishing OR per-namespace object tracking) is
	// enabled. Owns its own goroutine — stopped via ResetHandlers.
	objectMetaBatcher *sqliteBatcher

	// objectMetaDAO is the singleton object-metadata DAO. nil when
	// no namespace has TrackAccess enabled. Shared across exports
	// (it's stateless; per-namespace policy comes from the
	// per-export observationConfig).
	objectMetaDAO *objectMetadataDAO

	// objectMetaPruner is the background goroutine that trims
	// object_metadata_history per the configured retention. nil
	// when no namespace has TrackAccess + a positive retention.
	objectMetaPruner *objectMetadataPruner

	// objectMetaAccess is the origin-wide atime debouncer. Same
	// nil-when-disabled rule as objectMetaDAO.
	objectMetaAccess *accessDebouncer
)

const (
	// xfrReportInterval is the minimum number of bytes that must be
	// transferred between intermediate isXfr monitoring reports.
	xfrReportInterval int64 = 100 * 1024 * 1024 // 100 MB

	// Gin context keys for sharing I/O wrappers between middlewares.
	ctxKeyRequestReader  = "origin_serve.metricsRequestReader"
	ctxKeyResponseWriter = "origin_serve.metricsResponseWriter"
)

// monitoringTracker is shared between the request reader and response writer
// for a single HTTP request. It periodically emits isXfr monitoring records
// as bytes flow through the I/O wrappers.
type monitoringTracker struct {
	mon             *metrics.TransferMonitor
	bytesAtLastXfr  atomic.Int64
	totalReadBytes  atomic.Int64
	totalWriteBytes atomic.Int64
}

// maybeEmitXfr checks whether enough new bytes have been transferred since
// the last isXfr record and emits one if so.
func (mt *monitoringTracker) maybeEmitXfr() {
	if mt == nil || mt.mon == nil {
		return
	}
	totalBytes := mt.totalReadBytes.Load() + mt.totalWriteBytes.Load()
	lastReport := mt.bytesAtLastXfr.Load()
	if totalBytes-lastReport >= xfrReportInterval {
		// CAS to avoid duplicate reports from concurrent Read/Write
		if mt.bytesAtLastXfr.CompareAndSwap(lastReport, totalBytes) {
			mt.mon.EmitXfr(mt.totalReadBytes.Load(), mt.totalWriteBytes.Load())
		}
	}
}

// metricsResponseWriter wraps gin.ResponseWriter to track bytes written
type metricsResponseWriter struct {
	gin.ResponseWriter
	bytesWritten int64
	tracker      *monitoringTracker
}

func (mrw *metricsResponseWriter) Write(data []byte) (int, error) {
	n, err := mrw.ResponseWriter.Write(data)
	mrw.bytesWritten += int64(n)
	if mrw.tracker != nil {
		mrw.tracker.totalReadBytes.Add(int64(n))
		mrw.tracker.maybeEmitXfr()
	}
	return n, err
}

func (mrw *metricsResponseWriter) WriteString(s string) (int, error) {
	n, err := mrw.ResponseWriter.WriteString(s)
	mrw.bytesWritten += int64(n)
	if mrw.tracker != nil {
		mrw.tracker.totalReadBytes.Add(int64(n))
		mrw.tracker.maybeEmitXfr()
	}
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (mrw *metricsResponseWriter) Unwrap() http.ResponseWriter { return mrw.ResponseWriter }

// metricsRequestReader wraps http.Request.Body to track bytes read
type metricsRequestReader struct {
	reader    io.ReadCloser
	bytesRead int64
	tracker   *monitoringTracker
}

func (mrr *metricsRequestReader) Read(p []byte) (int, error) {
	n, err := mrr.reader.Read(p)
	mrr.bytesRead += int64(n)
	if mrr.tracker != nil {
		mrr.tracker.totalWriteBytes.Add(int64(n))
		mrr.tracker.maybeEmitXfr()
	}
	return n, err
}

func (mrr *metricsRequestReader) Close() error {
	return mrr.reader.Close()
}

// etagResponseWriter wraps http.ResponseWriter to ensure ETag, Last-Modified,
// and Cache-Control headers are set before response headers are flushed.
// The Cache-Control value is driven by the Origin.CacheControl configuration
// parameter.  When empty (the default), no Cache-Control header is set,
// matching the behavior of a plain XRootD origin.
type etagResponseWriter struct {
	http.ResponseWriter
	etag         string
	lastModified string
	cacheControl string
	wroteHeader  bool
}

func (w *etagResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		if w.etag != "" {
			w.Header().Set("ETag", w.etag)
		}
		if w.lastModified != "" {
			w.Header().Set("Last-Modified", w.lastModified)
		}
		// Set Cache-Control for successful responses (2xx) and 304,
		// but only when the operator has configured a policy.
		if w.cacheControl != "" && ((code >= 200 && code < 300) || code == http.StatusNotModified) {
			w.Header().Set("Cache-Control", w.cacheControl)
		}
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *etagResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func init() {
	// Register the reset callback with server_utils
	server_utils.RegisterPOSIXv2Reset(ResetHandlers)
}

// BackendForPrefix returns the storage backend serving a federation prefix, or
// nil if no export claims it.
//
// The backend is how this process reaches its own storage.  Anything that wants
// to read an export -- listing it to measure disk usage, say -- should go
// through here rather than addressing the origin over the network: the bytes
// are already local, and a request that leaves the process needs a federation,
// a credential, and an initialized client to come back.
func BackendForPrefix(prefix string) server_utils.OriginBackend {
	if backends == nil {
		return nil
	}
	return backends[prefix]
}

// ResetHandlers resets the handler state (for testing)
func ResetHandlers() {
	for _, p := range poscFilesystems {
		p.Stop()
	}
	poscFilesystems = nil
	if metadataCtl != nil {
		metadataCtl.Stop()
		metadataCtl = nil
	}
	if objectMetaPruner != nil {
		objectMetaPruner.Stop()
		objectMetaPruner = nil
	}
	if objectMetaAccess != nil {
		// Final atime flush BEFORE the batcher shuts down (the
		// debouncer's Flush enqueues through the batcher).
		objectMetaAccess.Stop()
		objectMetaAccess = nil
	}
	if objectMetaBatcher != nil {
		// Drain in-flight writes before discarding the singleton.
		objectMetaBatcher.Stop()
		objectMetaBatcher = nil
	}
	objectMetaDAO = nil
	backends = nil
	webdavHandlers = nil
	exportPrefixMap = nil
	copyEnabledPrefixes = nil
	handlersRegistered = false
	globusBackends = nil
	if storagePluginSupervisor != nil {
		storagePluginSupervisor.Stop()
		storagePluginSupervisor = nil
	}
}

// extractTokens extracts the bearer tokens of a request, as token.FromRequest
// describes.
func extractTokens(r *http.Request) []string {
	return token.FromRequest(r)
}

// getActionFromMethod determines the token scope action from HTTP method.
//
// Scopes by mutation effect:
//   - read:   no mutation (GET, HEAD, OPTIONS, PROPFIND)
//   - create: mutation without data loss -- adds new state but does not
//     destroy existing data (PUT, POST, MKCOL, LOCK, UNLOCK, PROPPATCH,
//     and COPY: COPY only adds a resource at the destination; RFC 4918's
//     Overwrite header would make it destructive but Pelican does not
//     currently honor it, so today's COPY is purely additive. Promote
//     to modify if we ever wire up overwrite-aware COPY.)
//   - modify: mutation that may cause data loss (DELETE, MOVE, and any
//     unknown method)
func getActionFromMethod(method string) token_scopes.TokenScope {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "PROPFIND":
		return token_scopes.Wlcg_Storage_Read
	case http.MethodPut, http.MethodPost, "MKCOL", "LOCK", "UNLOCK", "PROPPATCH", "COPY":
		return token_scopes.Wlcg_Storage_Create
	case http.MethodDelete, "MOVE":
		return token_scopes.Wlcg_Storage_Modify
	default:
		// Unknown methods default to the most restrictive scope
		return token_scopes.Wlcg_Storage_Modify
	}
}

// authMiddleware handles token-based authorization
func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Log the request, including the request ID if provided
		reqLog := log.WithFields(log.Fields{
			"method": c.Request.Method,
			"path":   c.Request.URL.Path,
			"client": c.ClientIP(),
		})
		if reqId := c.Request.Header.Get("X-Pelican-JobId"); reqId != "" {
			reqLog = reqLog.WithField("reqId", reqId)
		}
		reqLog.Info("Request received")

		tokens := extractTokens(c.Request)
		action := getActionFromMethod(c.Request.Method)
		// Clean the request path to prevent path-traversal attacks
		// via URL-encoded dot segments (e.g., %2e%2e). Gin and Go's
		// net/http do NOT normalize these before reaching handlers.
		resource := path.Clean(c.Request.URL.Path)
		// Strip the /api/v1.0/origin/data prefix if present
		// This happens when the director is co-located with the origin
		// Token scopes are always for the federation prefix (e.g., /test/...),
		// not the HTTP route prefix
		const apiPrefix = server_structs.OriginDataRoutePrefix
		resource = strings.TrimPrefix(resource, apiPrefix)
		ac := GetAuthConfig()
		if ac == nil {
			reqLog.Error("Auth config not initialized")
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error":  "internal_error",
				"detail": "auth config not initialized",
			})
			return
		}

		// A standalone origin is the only thing a client can ask about its own
		// namespaces: with no director in the federation, the client resolves an
		// object by requesting it here and reading this metadata off the reply.
		// It therefore has to ride on every response -- a success, a 404, or a
		// rejection -- because the client's very first request for an object may
		// be any of those. On a federated origin the director already supplied
		// this, so the headers stay off.
		if config.IsStandaloneOrigin() {
			ac.SetTokenHintHeaders(c.Writer.Header(), resource)
		}

		// Check for public reads first
		isPublicRead := false
		exports := ac.exports.Load()
		if exports != nil && action == token_scopes.Wlcg_Storage_Read {
			for _, export := range *exports {
				if export.Capabilities.PublicReads && hasPathPrefix(resource, export.FederationPrefix) {
					isPublicRead = true
					break
				}
			}
		}

		disableDirectClients := param.Origin_DisableDirectClients.GetBool()

		// If DisableDirectClients is enabled, validate federation token presence
		var fedIssuers map[string]bool
		if disableDirectClients {
			fedInfo, err := config.GetFederation(c.Request.Context())
			if err != nil {
				reqLog.Errorf("DisableDirectClients enabled but failed to get federation info: %v", err)
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"error":  "internal_error",
					"detail": "failed to retrieve federation info",
				})
				return
			}
			fedIssuers = make(map[string]bool)
			if fedInfo.DiscoveryEndpoint != "" {
				fedIssuers[fedInfo.DiscoveryEndpoint] = true
			}
			// Also accept DirectorEndpoint because the director may create
			// federation tokens before the canonical discovery URL has been
			// established.  This is safe because the origin's own issuer URL
			// is now a distinct sub-path when co-located with the director.
			if fedInfo.DirectorEndpoint != "" {
				fedIssuers[fedInfo.DirectorEndpoint] = true
			}
			if len(fedIssuers) == 0 {
				reqLog.Error("DisableDirectClients enabled but no federation issuer URLs configured")
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"error":  "internal_error",
					"detail": "no federation issuer URLs configured",
				})
				return
			}
		}

		// Try each token and collect authorization results.
		// When DisableDirectClients is enabled, we need both a user token
		// (authorizedContext) and a federation token (federationCtx).  The
		// federation token's issuer matches a known federation URL; any
		// other valid token is treated as the user token.
		var authorizedContext context.Context
		var federationCtx context.Context

		for _, tok := range tokens {
			ctx, authorized := ac.authorizeWithContext(c.Request.Context(), action, resource, tok)
			if authorized {
				isFedToken := false
				if disableDirectClients && len(fedIssuers) > 0 {
					issuer, ok := ctx.Value(issuerContextKey{}).(string)
					if ok && fedIssuers[issuer] {
						federationCtx = ctx
						isFedToken = true
					}
				}
				if !isFedToken {
					authorizedContext = ctx
				}
				if authorizedContext != nil && (!disableDirectClients || federationCtx != nil) {
					break // No need to check more tokens
				}
			}
		}

		// When DisableDirectClients is enabled and the main loop didn't find
		// a federation token, perform a fallback check.  This handles the
		// case where the federation token's issuer (e.g. the director URL)
		// doesn't match any of the origin's export issuers (e.g. the
		// origin-specific /api/v1.0/origin path).  The federation token
		// only needs to be valid & signed by a trusted issuer — it does
		// not need scopes matching the origin's exports.
		if disableDirectClients && federationCtx == nil && len(fedIssuers) > 0 {
			for _, tok := range tokens {
				_, issuer, _, fedErr := ac.getResourceScopes(tok)
				if fedErr != nil {
					continue
				}
				if fedIssuers[issuer] {
					federationCtx = context.WithValue(c.Request.Context(), issuerContextKey{}, issuer)
					break
				}
			}
		}

		// If DisableDirectClients is enabled, validate federation token requirements
		if disableDirectClients && federationCtx == nil {
			reqLog.Debugf("DisableDirectClients requires federation token for %s %s", c.Request.Method, resource)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":  "unauthorized",
				"detail": "request must be routed through a registered cache; direct client access is disabled for this origin",
			})
			return
		}

		// For non-public reads, require an authorized context
		// For public reads, the authorizedContext may be nil
		if !isPublicRead && authorizedContext == nil {
			reqLog.Warningf("Authorization failed for %s %s - tried %d token(s)", c.Request.Method, resource, len(tokens))
			// The namespace/issuer hints were already attached above for a
			// standalone origin; a federated one deliberately sends none,
			// because its director owns that answer.
			//
			// On a standalone origin, distinguish "you brought nothing" from
			// "what you brought is not enough": a client that presented a
			// token has already been told which issuer to use, so repeating
			// the 401 would just loop, whereas the 403 drives the token-hint
			// retry in client/handle_http.go.
			//
			// Federated origins keep answering 401 in both cases.  A 401 is
			// what tells rclone and similar clients to re-run their
			// bearer_token_command and try again -- the same reason the
			// director returns 401 for an expired token (see
			// validateClientToken in director/director.go).  Promoting it to
			// 403 federation-wide would turn a refreshable rejection into a
			// permanent one for every existing deployment.
			status := http.StatusUnauthorized
			if len(tokens) > 0 && config.IsStandaloneOrigin() {
				status = http.StatusForbidden
			}
			c.AbortWithStatusJSON(status, gin.H{
				"error":  "unauthorized",
				"detail": fmt.Sprintf("authorization failed for %s %s; tried %d token(s)", action, resource, len(tokens)),
			})
			return
		} else if authorizedContext != nil {
			c.Request = c.Request.WithContext(authorizedContext)
		}

		// For HTTPS passthrough backends, stash the client token in context
		// so the backend filesystem can forward it to the upstream server.
		if len(tokens) > 0 {
			ctx := WithClientToken(c.Request.Context(), tokens[0])
			c.Request = c.Request.WithContext(ctx)
		}

		c.Next()
	}
}

// httpMetricsMiddleware tracks Prometheus HTTP metrics for WebDAV requests.
// It runs before authMiddleware so that rejected requests are still counted
// in the Prometheus dashboard (total requests, duration, errors, bytes).
func httpMetricsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		method := c.Request.Method
		serverTypeOrigin := strings.ToLower(server_structs.OriginType.String())

		// Track active requests
		metrics.HttpActiveRequests.WithLabelValues(serverTypeOrigin, method).Inc()
		defer metrics.HttpActiveRequests.WithLabelValues(serverTypeOrigin, method).Dec()

		// Wrap request body and response writer to track bytes.
		// Store the wrappers in the gin context so that
		// xrdMonitoringMiddleware (which runs later, after auth)
		// can attach its monitoringTracker.
		mrr := &metricsRequestReader{reader: c.Request.Body}
		c.Request.Body = mrr
		c.Set(ctxKeyRequestReader, mrr)

		mrw := &metricsResponseWriter{ResponseWriter: c.Writer}
		c.Writer = mrw
		c.Set(ctxKeyResponseWriter, mrw)

		// Process request (auth + xrd monitoring + handler all run inside)
		c.Next()

		// Calculate duration
		duration := time.Since(start).Seconds()
		status := c.Writer.Status()
		statusStr := fmt.Sprintf("%d", status)

		// Extract username from context (set by authMiddleware)
		username := ""
		if ui := getUserInfo(c.Request.Context()); ui != nil {
			username = ui.User
		}

		// Track request completion
		metrics.HttpRequestsTotal.WithLabelValues(serverTypeOrigin, method, statusStr, username).Inc()
		metrics.HttpRequestDuration.WithLabelValues(serverTypeOrigin, method, statusStr, username).Observe(duration)

		// Track bytes in (actual bytes read from request body)
		if mrr.bytesRead > 0 {
			metrics.HttpBytesTotal.WithLabelValues(serverTypeOrigin, metrics.DirectionIn, method, username).Add(float64(mrr.bytesRead))
		}

		// Track bytes out
		if mrw.bytesWritten > 0 {
			metrics.HttpBytesTotal.WithLabelValues(serverTypeOrigin, metrics.DirectionOut, method, username).Add(float64(mrw.bytesWritten))
		}

		// Track large transfers (>100MB)
		if mrr.bytesRead >= metrics.LargeTransferThreshold {
			metrics.HttpLargeTransfersTotal.WithLabelValues(serverTypeOrigin, method, username).Inc()
			metrics.HttpLargeTransferBytes.WithLabelValues(serverTypeOrigin, metrics.DirectionIn, method, username).Add(float64(mrr.bytesRead))
		}
		if mrw.bytesWritten >= metrics.LargeTransferThreshold {
			metrics.HttpLargeTransfersTotal.WithLabelValues(serverTypeOrigin, method, username).Inc()
			metrics.HttpLargeTransferBytes.WithLabelValues(serverTypeOrigin, metrics.DirectionOut, method, username).Add(float64(mrw.bytesWritten))
		}

		// Track errors (5xx status codes)
		if status >= 500 && status < 600 {
			metrics.HttpErrorsTotal.WithLabelValues(serverTypeOrigin, method, statusStr, username).Inc()
		}
	}
}

// xrdMonitoringMiddleware emits XRootD-compatible monitoring packets for
// data transfer requests (GET/PUT). It runs after authMiddleware so that
// the authenticated user's DN and issuer are available for the 'u' packet.
// listingModeMiddleware tags PROPFIND-with-Depth>=1 requests as
// "directory enumeration." The object-metadata observation layer
// reads the resulting context flag in aferoFileSystem.Stat and
// short-circuits, so that listing a large cold directory stays as
// cheap as today (no per-entry cache lookup, SELECT, or enqueue).
// Single-target Stats (HEAD, GET, PROPFIND Depth:0) are *not*
// marked — they drive change detection normally.
func listingModeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == "PROPFIND" {
			// RFC 4918 §10.2: the Depth header is `"0"`, `"1"`,
			// or `"infinity"`. Absence defaults to "infinity"
			// for PROPFIND. We treat anything that isn't
			// explicitly `"0"` as a listing.
			depth := c.Request.Header.Get("Depth")
			if depth != "0" {
				c.Request = c.Request.WithContext(withListingMode(c.Request.Context()))
			}
		}
		c.Next()
	}
}

func xrdMonitoringMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		method := c.Request.Method
		if method != "GET" && method != "PUT" {
			c.Next()
			return
		}

		start := time.Now()
		event := buildTransferEvent(c, method, start)
		mon := metrics.BeginTransferMonitor(event)
		if mon == nil {
			c.Next()
			return
		}

		// Attach a monitoringTracker to the I/O wrappers (already
		// installed by httpMetricsMiddleware) so that periodic isXfr
		// records are emitted during long-running transfers.
		var tracker *monitoringTracker
		knownSize := c.Request.ContentLength // PUT size; -1 if unknown
		if knownSize < 0 || knownSize >= xfrReportInterval {
			tracker = &monitoringTracker{mon: mon}
			if v, ok := c.Get(ctxKeyRequestReader); ok {
				v.(*metricsRequestReader).tracker = tracker
			}
			if v, ok := c.Get(ctxKeyResponseWriter); ok {
				v.(*metricsResponseWriter).tracker = tracker
			}
		}

		c.Next()

		// Read final byte counts from the I/O wrappers. These are the
		// same wrappers that httpMetricsMiddleware created; they have been
		// accumulating bytes throughout the entire handler chain.
		var bytesIn, bytesOut int64
		if v, ok := c.Get(ctxKeyRequestReader); ok {
			bytesIn = v.(*metricsRequestReader).bytesRead
		}
		if v, ok := c.Get(ctxKeyResponseWriter); ok {
			bytesOut = v.(*metricsResponseWriter).bytesWritten
		}

		status := c.Writer.Status()
		var readBytes, writeBytes int64
		var readOps, writeOps int32
		if status >= 200 && status < 300 {
			switch method {
			case "GET":
				readBytes = bytesOut
				readOps = 1
			case "PUT":
				writeBytes = bytesIn
				writeOps = 1
			}
		}
		mon.Close(readBytes, writeBytes, readOps, writeOps)
	}
}

// InitializeHandlers initializes the WebDAV handlers for each export.  egrp
// owns any background task the handlers start (currently the storage cache's)
// so it is awaited at shutdown; it may be nil in tests that do not
// exercise those tasks.
//
// It returns the origin's archive service, behind stage requests, the Tape
// REST API and recalls on read, running until ctx ends; or nil when no export
// has an Archive block.  Pass it to RegisterHandlers.  The caller holds it:
// nothing in this package keeps it.
func InitializeHandlers(ctx context.Context, egrp *errgroup.Group, exports []server_utils.OriginExport) (*origin_archive.Service, error) {
	var archiveSvc *origin_archive.Service
	err := initializeHandlers(ctx, egrp, exports, &archiveSvc)
	return archiveSvc, err
}

// initializeHandlers is InitializeHandlers, leaving the archive service in
// *archiveOut.
func initializeHandlers(ctx context.Context, egrp *errgroup.Group, exports []server_utils.OriginExport, archiveOut **origin_archive.Service) error {
	// Validate that if DisableDirectClients is enabled, no exports have DirectReads
	if param.Origin_DisableDirectClients.GetBool() {
		for _, export := range exports {
			if export.Capabilities.DirectReads {
				return fmt.Errorf("cannot enable DisableDirectClients with exports that have DirectReads capability (export: %s)", export.FederationPrefix)
			}
		}
	}

	backends = make(map[string]server_utils.OriginBackend)
	webdavHandlers = make(map[string]*webdav.Handler)
	exportPrefixMap = make(map[string]string) // Initialize the global map
	copyEnabledPrefixes = make(map[string]bool)
	globusBackends = make(map[string]*globusBackendGroup)
	poscFilesystems = make(map[string]*poscFileSystem)
	// A plugin from an earlier initialization belongs to that origin's
	// context, which may already have ended; start fresh.
	if storagePluginSupervisor != nil {
		storagePluginSupervisor.Stop()
		storagePluginSupervisor = nil
	}

	// preMultiuserFs maps a federation prefix to the wrapped
	// FileSystem captured *before* the multiuser layer wraps it. The
	// metadata-publish worker uses this for its skip-if-deleted Stat
	// because the worker runs in goroutines without any user identity
	// on its context — Stat'ing through the multiuser layer there
	// would either fail or run as the wrong identity.
	preMultiuserFs := make(map[string]webdav.FileSystem)

	// Spin up the shared write-behind batcher first if anyone
	// needs it: either the publish-queue insert path (when webhook
	// publishing is on) or the object-metadata DAO (when
	// TrackAccess is on for any namespace). Both routes go through
	// the same goroutine so concurrent commits coalesce into one
	// fsync. The metadata controller below consumes this batcher
	// for its publish-queue inserts.
	needBatcher := anyTrackAccessEnabled(exports) || shouldEnableMetadataController(exports)
	if needBatcher {
		if database.ServerDatabase == nil {
			log.Warn("Metadata features enabled but ServerDatabase is nil; batcher disabled.")
		} else {
			bufferSize := param.Origin_Metadata_BatchBufferSize.GetInt()
			flushInterval := param.Origin_Metadata_BatchFlushInterval.GetDuration()
			objectMetaBatcher = newSQLiteBatcher(ctx, database.ServerDatabase, bufferSize, flushInterval)
			objectMetaBatcher.SetHooks(batcherMetricsHooks())
			log.Infof("Metadata SQLite batcher started (buffer=%d, flush=%s)", bufferSize, flushInterval)

			if anyTrackAccessEnabled(exports) {
				objectMetaDAO = newObjectMetadataDAO(database.ServerDatabase, objectMetaBatcher)
				// Start the history pruner. It iterates exports
				// per its own schedule and skips namespaces with
				// retention=0.
				pruneInterval := param.Origin_Metadata_History_PruneInterval.GetDuration()
				pruneBatch := param.Origin_Metadata_History_PruneBatchSize.GetInt()
				objectMetaPruner = newObjectMetadataPruner(objectMetaDAO, exports, pruneInterval, pruneBatch)
				objectMetaPruner.SetHooks(prunerMetricsHooks())
				objectMetaPruner.Start(ctx)
				log.Infof("Object-metadata history pruner started (interval=%s, batch=%d)", pruneInterval, pruneBatch)

				// Origin-wide atime debouncer: one instance per
				// process; the namespace travels in each Note key
				// so a single goroutine handles every export.
				accessInterval := param.Origin_Metadata_AccessFlushInterval.GetDuration()
				objectMetaAccess = newAccessDebouncer(objectMetaDAO, accessInterval)
				objectMetaAccess.Start(ctx)
				log.Infof("Object-metadata atime debouncer started (flush=%s)", accessInterval)
			}
		}
	}

	// If the metadata-publish feature is enabled (origin-wide or
	// any export turns it on), construct the controller now. The
	// controller is shared across exports; per-export endpoint /
	// mode overrides are resolved per event.
	if shouldEnableMetadataController(exports) {
		opts := metadataControllerOptions{
			OriginEnabled:  param.Origin_Metadata_Enabled.GetBool(),
			OriginEndpoint: param.Origin_Metadata_Endpoint.GetString(),
			OriginMode:     PublishMode(param.Origin_Metadata_Mode.GetString()),
			Exports:        exports,
			RequestTimeout: param.Origin_Metadata_RequestTimeout.GetDuration(),
			TokenLifetime:  param.Origin_Metadata_TokenLifetime.GetDuration(),
			MinBackoff:     param.Origin_Metadata_MinBackoff.GetDuration(),
			MaxBackoff:     param.Origin_Metadata_MaxBackoff.GetDuration(),
			MaxInflight:    param.Origin_Metadata_MaxInflight.GetInt(),
			RatePerSecond:  param.Origin_Metadata_RatePerSecond.GetInt(),
			WarnAfter:      param.Origin_Metadata_WarnAfter.GetDuration(),
			ErrorAfter:     param.Origin_Metadata_ErrorAfter.GetDuration(),

			MaxQueuedPerNamespace:      param.Origin_Metadata_MaxQueuedPerNamespace.GetInt(),
			MaxQueuedBytesPerNamespace: param.Origin_Metadata_MaxQueuedBytesPerNamespace.GetInt(),
			// preMultiuserFs is populated below in the per-export
			// loop; the closure captures the map by reference so
			// late-arriving entries are visible at call time.
			FilesystemForExists: func(namespace string) webdav.FileSystem {
				if fs, ok := preMultiuserFs[namespace]; ok {
					return fs
				}
				return nil
			},
			// Share the same write-behind batcher object-metadata
			// tracking uses; concurrent commits coalesce into one tx.
			Batcher: objectMetaBatcher,

			// TrackingDAO (nil unless TrackAccess is on somewhere) enables the
			// publish watermark + the crash-recovery reconcile sweep.
			TrackingDAO:           objectMetaDAO,
			ReconcileEnabled:      param.Origin_Metadata_ReconcileEnabled.GetBool(),
			ReconcileInterval:     param.Origin_Metadata_ReconcileInterval.GetDuration(),
			ReconcileSettleWindow: param.Origin_Metadata_ReconcileSettleWindow.GetDuration(),
		}
		// Construct the controller now (the per-export loop below needs it
		// to wire close hooks), but do NOT Start its worker pool yet: the
		// workers' FilesystemForExists closure reads preMultiuserFs, which
		// the loop is still populating. Starting here would race the map
		// write (fatal "concurrent map read and map write") the moment a
		// worker claims a due row on restart. Start() is deferred until
		// after the loop, once preMultiuserFs is fully built.
		metadataCtl = newMetadataController(opts)
		log.Infof("metadata publishing enabled (mode=%s)", param.Origin_Metadata_Mode.GetString())
	}

	// Get optional rate limit for testing
	readRateLimit := param.Origin_TransferRateLimit.GetByteRate()
	if readRateLimit > 0 {
		log.Infof("Applying read rate limit: %s", readRateLimit.String())
	}

	// Determine storage type for filesystem creation
	storageType := server_structs.OriginStorageType(param.Origin_StorageType.GetString())

	// The storage cache keeps local copies of objects fetched from remote
	// backends (avoiding repeated provider egress).  It is shared across
	// exports so the configured size bound applies to the whole tree.
	var storageCacheMgr *storageCache
	if loc := param.Origin_StorageCacheLocation.GetString(); loc != "" {
		switch {
		case storageType.SupportsStorageCache():
			// With token passthrough the upstream, not Pelican, decides what
			// each client may read, and it decides per credential.  A shared
			// cache has no credential dimension: one user's copy would be
			// served to every other user who clears the origin's own
			// namespace check.  Refuse the combination rather than silently
			// widening access.
			if param.Origin_HttpAuthTokenPassthrough.GetBool() {
				return fmt.Errorf("Origin.StorageCacheLocation cannot be used with Origin.HttpAuthTokenPassthrough: " +
					"the cache is shared across clients, but passthrough makes the upstream authorize each client's " +
					"token individually; unset one of the two")
			}
			// In multiuser mode the operating system decides what each
			// user may read, by the file's owner and mode; the cache would
			// serve one user's copy to every other user the origin's own
			// namespace check lets through.
			if storageType == server_structs.OriginStoragePosixv2 && param.Origin_Multiuser.GetBool() {
				return fmt.Errorf("Origin.StorageCacheLocation cannot be used with Origin.Multiuser: " +
					"the cache is shared across users, but multiuser mode lets the file system decide what " +
					"each user may read; unset one of the two")
			}
			if egrp == nil {
				return fmt.Errorf("the origin storage cache needs a server error group")
			}
			cfg := storageCacheConfig{
				Dir:                  loc,
				DefaultMaxAge:        param.Origin_StorageCacheDefaultMaxAge.GetDuration(),
				JitterPercent:        param.Origin_StorageCacheRevalidationJitter.GetInt(),
				MaxConcurrentFetches: param.Origin_StorageCacheMaxConcurrentFetches.GetInt(),
			}
			if sizeStr := param.Origin_StorageCacheSize.GetString(); sizeStr != "" {
				size, err := utils.ParseBytes(sizeStr)
				if err != nil {
					return fmt.Errorf("failed to parse Origin.StorageCacheSize %q: %w", sizeStr, err)
				}
				cfg.MaxSize = size
			}
			if cfg.JitterPercent < 0 || cfg.JitterPercent > 100 {
				return fmt.Errorf("Origin.StorageCacheRevalidationJitter must be a percentage between 0 and 100, got %d", cfg.JitterPercent)
			}
			if cfg.DefaultMaxAge < 0 {
				return fmt.Errorf("Origin.StorageCacheDefaultMaxAge must not be negative, got %s", cfg.DefaultMaxAge)
			}
			if cfg.MaxConcurrentFetches <= 0 {
				return fmt.Errorf("Origin.StorageCacheMaxConcurrentFetches must be positive, got %d", cfg.MaxConcurrentFetches)
			}
			var err error
			if storageCacheMgr, err = newStorageCache(ctx, egrp, cfg); err != nil {
				return err
			}
			log.Infof("Origin storage cache enabled at %s (up to %d concurrent fetches)", loc, cfg.MaxConcurrentFetches)
		default:
			log.Warningf("Origin.StorageCacheLocation is set but storage type %q does not support the origin storage cache; ignoring it", storageType)
		}
	}

	var archiveExports []*origin_archive.Export
	// The online tiers of origin-buffered archive exports, which learn
	// what is pinned once the archive service is running, and the bytes
	// all of them may pin.
	var onlineTiers []*cacheOnlineTier
	var bufferedPinnedBytes uint64
	for _, export := range exports {
		var backend server_utils.OriginBackend

		// Create logger function
		logger := func(r *http.Request, err error) {
			if err != nil {
				log.Debugf("WebDAV error for %s %s: %v", r.Method, r.URL.Path, err)
			}
		}

		switch storageType {
		case server_structs.OriginStorageSSH:
			// Use SSH filesystem that proxies to the remote helper
			sshBackend, err := ssh_posixv2.GetSSHBackend(export.FederationPrefix, export.StoragePrefix)
			if err != nil {
				return fmt.Errorf("failed to create SSH backend for %s: %w", export.FederationPrefix, err)
			}
			backend = sshBackend

		case server_structs.OriginStoragePStore:
			// Pelican store: an encrypted block store on local disk, served
			// through the same afero adapter as the POSIX backend.
			psBackend, psErr := newPStoreBackend(ctx, export, logger)
			if psErr != nil {
				return fmt.Errorf("failed to create pstore backend for %s: %w", export.FederationPrefix, psErr)
			}
			backend = psBackend
			log.Infof("Initialized pstore backend for %s", export.FederationPrefix)

		case server_structs.OriginStorageS3v2:
			// Native blob backend (S3, GCS, Azure) via gocloud.dev/blob
			blobURL := param.Origin_ObjectProviderURL.GetString()

			var blobOpts BlobBackendOptions
			if blobURL != "" {
				blobOpts = BlobBackendOptions{
					BlobURL:       blobURL,
					StoragePrefix: export.StoragePrefix,
				}
			} else {
				accessKey, secretKey, err := blobstore.ReadKeyfilePair(export.S3AccessKeyfile, export.S3SecretKeyfile)
				if err != nil {
					return fmt.Errorf("failed to load S3 credentials for %s: %w", export.FederationPrefix, err)
				}
				s3ServiceURL := param.Origin_S3ServiceUrl.GetString()
				s3Region := param.Origin_S3Region.GetString()
				s3UrlStyle := param.Origin_S3UrlStyle.GetString()
				if s3UrlStyle == "" {
					s3UrlStyle = "path"
				}
				blobOpts = BlobBackendOptions{
					ServiceURL:    s3ServiceURL,
					Region:        s3Region,
					Bucket:        export.S3Bucket,
					AccessKey:     accessKey,
					SecretKey:     secretKey,
					URLStyle:      s3UrlStyle,
					StoragePrefix: export.StoragePrefix,
				}
			}
			blobOpts.ReportLocality = export.Archive != nil
			blobBe, blobErr := newBlobBackend(blobOpts)
			if blobErr != nil {
				return fmt.Errorf("failed to create blob backend for %s: %w", export.FederationPrefix, blobErr)
			}
			backend = blobBe
			if export.Archive != nil {
				ae, err := newArchiveExport(export, blobBe)
				if err != nil {
					return err
				}
				archiveExports = append(archiveExports, ae)
			}
			if blobURL != "" {
				log.Infof("Initialized blob backend for %s (url: %s)", export.FederationPrefix, utils.RedactURLCredentials(blobURL))
			} else {
				log.Infof("Initialized native S3 backend for %s (bucket: %s, region: %s)", export.FederationPrefix, export.S3Bucket, param.Origin_S3Region.GetString())
			}

		case server_structs.OriginStorageHTTPSv2:
			// Native HTTPS/WebDAV backend (no XRootD)
			httpServiceURL := param.Origin_HttpServiceUrl.GetString()
			tokenMode := HTTPSTokenNone
			staticTokenFile := ""
			var oauth2Cfg *oauth2.Config
			var oauth2Tok *oauth2.Token

			// Determine token mode
			if param.Origin_HttpAuthTokenPassthrough.GetBool() {
				tokenMode = HTTPSTokenPassthrough
			} else if param.Origin_HttpAuthOAuth2ClientID.GetString() != "" {
				tokenMode = HTTPSTokenOAuth2

				secretFile := param.Origin_HttpAuthOAuth2ClientSecretFile.GetString()
				if secretFile == "" {
					return fmt.Errorf("Origin.HttpAuthOAuth2ClientSecretFile must be set when Origin.HttpAuthOAuth2ClientID is configured")
				}
				secretBytes, rErr := os.ReadFile(secretFile)
				if rErr != nil {
					return fmt.Errorf("failed to read OAuth2 client secret file %s: %w", secretFile, rErr)
				}

				issuerUrl := param.Origin_HttpAuthOAuth2Issuer.GetString()
				if issuerUrl == "" {
					return fmt.Errorf("Origin.HttpAuthOAuth2Issuer must be set when Origin.HttpAuthOAuth2ClientID is configured")
				}
				issuerMeta, dErr := config.GetIssuerMetadata(issuerUrl)
				if dErr != nil {
					return fmt.Errorf("failed to discover OAuth2 metadata from issuer %s: %w", issuerUrl, dErr)
				}
				if issuerMeta.TokenURL == "" {
					return fmt.Errorf("OAuth2 issuer %s did not advertise a token_endpoint", issuerUrl)
				}

				oauth2Cfg = &oauth2.Config{
					ClientID:     param.Origin_HttpAuthOAuth2ClientID.GetString(),
					ClientSecret: strings.TrimSpace(string(secretBytes)),
					Endpoint: oauth2.Endpoint{
						TokenURL: issuerMeta.TokenURL,
					},
				}
				// For client_credentials flow, create an initial token that will be refreshed
				oauth2Tok = &oauth2.Token{}
			} else if param.Origin_HttpAuthTokenFile.GetString() != "" {
				tokenMode = HTTPSTokenStatic
				staticTokenFile = param.Origin_HttpAuthTokenFile.GetString()
			}

			hb := newHTTPSBackend(HTTPSBackendOptions{
				ServiceURL:      httpServiceURL,
				StoragePrefix:   export.StoragePrefix,
				TokenMode:       tokenMode,
				StaticTokenFile: staticTokenFile,
				OAuth2Config:    oauth2Cfg,
				OAuth2Token:     oauth2Tok,
				EnableAutoMkdir: true,
			})
			backend = hb
			log.Infof("Initialized native HTTPS backend for %s (upstream: %s, token mode: %d)", export.FederationPrefix, httpServiceURL, tokenMode)
			if server_utils.ArchiveUsesTapeREST(storageType, export.Archive) {
				ae, guarded, err := newTapeRESTArchiveExport(ctx, egrp, export, hb)
				if err != nil {
					return err
				}
				backend = guarded
				archiveExports = append(archiveExports, ae)
				log.Infof("Archive of %s is the upstream's Tape REST API", export.FederationPrefix)
			}

		case server_structs.OriginStoragePlugin:
			// Out-of-process storage plugin on a Unix socket.  All exports
			// share one plugin, started here on the first export when the
			// origin runs it.
			socketPath := param.Origin_StoragePluginSocket.GetString()
			if argv := param.Origin_StoragePluginCommand.GetStringSlice(); len(argv) > 0 {
				if storagePluginSupervisor == nil {
					runAs, userErr := pluginRunAs()
					if userErr != nil {
						return fmt.Errorf("failed to start the storage plugin for %s: %w", export.FederationPrefix, userErr)
					}
					envVars, envErr := server_utils.ParseStoragePluginEnv(param.Origin_StoragePluginEnv.GetStringSlice())
					if envErr != nil {
						return fmt.Errorf("failed to start the storage plugin for %s: %w", export.FederationPrefix, envErr)
					}
					env := pluginEnvironment(os.Environ(), envVars, runAs)
					sup, supErr := startPluginSupervisor(ctx, argv, env, runAs)
					if supErr != nil {
						return fmt.Errorf("failed to start the storage plugin for %s: %w", export.FederationPrefix, supErr)
					}
					storagePluginSupervisor = sup
				}
				socketPath = storagePluginSupervisor.SocketPath()
			}
			pb := newPluginBackend(pluginBackendOptions{
				SocketPath:    socketPath,
				StoragePrefix: export.StoragePrefix,
				Supervisor:    storagePluginSupervisor,
			})
			backend = pb
			if export.Archive != nil {
				caps, err := pb.enableArchive(ctx, export.FederationPrefix, export.Archive)
				if err != nil {
					return err
				}
				ae, err := newPluginArchiveExport(ctx, egrp, export, pb, caps)
				if err != nil {
					return err
				}
				archiveExports = append(archiveExports, ae)
				log.Infof("The storage plugin behind %s fronts archival storage (%s)", export.FederationPrefix, caps)
			}
			log.Infof("Initialized storage plugin backend for %s (socket: %s)", export.FederationPrefix, socketPath)

		case server_structs.OriginStorageGlobusv2:
			// Native Globus backend (no XRootD)
			// The Globus backend is initialized in two phases:
			// 1. Here we create the backend structure
			// 2. In OriginServe, Globus tokens are loaded and the backend is activated
			gb := NewGlobusBackend(GlobusBackendConfig{
				CollectionID:  export.GlobusCollectionID,
				StoragePrefix: export.StoragePrefix,
			})
			backend = gb
			if globusBackends[export.GlobusCollectionID] == nil {
				globusBackends[export.GlobusCollectionID] = &globusBackendGroup{}
			}
			globusBackends[export.GlobusCollectionID].add(gb)
			log.Infof("Initialized native Globus backend for %s (collection: %s)", export.FederationPrefix, export.GlobusCollectionID)

		default:
			// Use local filesystem (POSIXv2)
			// Create a filesystem for this export with auto-directory creation
			// Use OsRootFs to prevent symlink traversal attacks
			// OsRootFs is already rooted at StoragePrefix, so we don't need BasePathFs
			osRootFs, err := server_utils.NewOsRootFs(export.StoragePrefix)
			if err != nil {
				return fmt.Errorf("failed to create OsRootFs for %s: %w", export.StoragePrefix, err)
			}

			// Apply rate limiting if configured (for testing)
			var localFs afero.Fs = osRootFs
			if readRateLimit > 0 {
				localFs = newRateLimitedFs(localFs, readRateLimit)
			}

			autoFs := newAutoCreateDirFs(localFs)
			aferoFs := newAferoFileSystem(autoFs, "", logger)
			var fs webdav.FileSystem = aferoFs

			// If TrackAccess is enabled for this namespace, wire
			// the object-metadata observation hooks into the base
			// aferoFileSystem. Resolution: per-export override
			// wins over the origin-wide default.
			if objectMetaDAO != nil && resolveTrackAccess(export) {
				obs := &observationConfig{
					namespace:       export.FederationPrefix,
					trackExtra:      resolveTrackExtra(export),
					dao:             objectMetaDAO,
					cache:           newObservationCache(0),
					accessDebouncer: objectMetaAccess,
				}
				// When publishing is also enabled, publish object.deleted /
				// object.updated as the tracking layer observes deletes and
				// out-of-band modifications.
				if metadataCtl != nil {
					obs.onDelete = metadataCtl.PublishDeleteHook(export.FederationPrefix)
					obs.onUpdate = metadataCtl.PublishUpdateHook(export.FederationPrefix)
				}
				aferoFs.setObservation(obs)
				log.Infof("Object-metadata tracking enabled for %s (TrackExtra=%t)",
					export.FederationPrefix, obs.trackExtra)
			}

			// Wrap with POSC layer if enabled. POSC sits between the
			// (optional) multiuser layer and the base aferoFileSystem so
			// that staged temp files inherit the authenticated user's
			// uid/gid and so that the expiry goroutine — which runs
			// without a request context — bypasses multiuser entirely.
			// Compose the close hook from any of: (a) the publish
			// controller (metadataCtl), (b) the local object-
			// metadata DAO (objectMetaDAO + per-export TrackAccess).
			// Either, both, or neither may be active. closeHook is
			// nil iff no one wants to be told.
			trackEnabled := objectMetaDAO != nil && resolveTrackAccess(export)
			// Choose the commit close hook:
			//   - publish + track: overwrite-aware hook — probes the tracking
			//     DB (create vs overwrite → object.committed / object.updated),
			//     then folds the tracking-commit into the same durable tx as
			//     the queue INSERT (crash-atomic) and publishes (publish error
			//     gates the close for transactional rollback).
			//   - publish only: always object.committed (no DB to tell create
			//     from overwrite).
			//   - track only: just record the commit.
			var closeHook closeHookFn
			switch {
			case metadataCtl != nil && trackEnabled:
				closeHook = metadataCtl.CommitEventFromCloseHookTracked(export.FederationPrefix, objectMetaDAO, resolveTrackExtra(export))
			case metadataCtl != nil:
				closeHook = metadataCtl.CommitEventFromCloseHook(export.FederationPrefix)
			case trackEnabled:
				closeHook = RecordCommitCloseHook(objectMetaDAO, export.FederationPrefix, resolveTrackExtra(export))
			}

			poscEnabled := param.Origin_Posc_Enabled.GetBool()
			if poscEnabled {
				poscPrefix := param.Origin_Posc_Prefix.GetString()
				poscTimeout := param.Origin_Posc_FileTimeout.GetDuration()
				poscKA := param.Origin_Posc_KeepaliveInterval.GetDuration()
				posc := newPoscFileSystem(ctx, fs, poscPrefix, poscTimeout, poscKA)
				// Hand POSC a direct afero.Fs handle so the
				// keepalive goroutine can Chtimes — webdav.FileSystem
				// has no utimes-equivalent.
				posc.SetTouchFS(autoFs)
				posc.SetMetricsHooks(poscMetricsHooks(export.FederationPrefix))
				// Wire the origin-supplied ETag policy. Today the
				// only non-empty value is "sha256"; the empty
				// default leaves the backend ETag in charge.
				posc.SetEtagPolicy(param.Origin_Metadata_EtagPolicy.GetString())
				if closeHook != nil {
					posc.SetCloseHook(closeHook)
				}
				poscFilesystems[export.FederationPrefix] = posc
				fs = posc
				log.Infof("POSC enabled for %s (prefix=%s, fileTimeout=%s, keepalive=%s)",
					export.FederationPrefix, poscPrefix, poscTimeout, poscKA)
			} else if closeHook != nil {
				// POSC is off but at least one of publish/track
				// is on. Use the thin close-notify wrapper so the
				// hook still fires only on a successful Close().
				fs = newCloseNotifyFs(fs, closeHook)
				log.Infof("Close-hook enabled for %s (without POSC; publish=%t, track=%t)",
					export.FederationPrefix, metadataCtl != nil, trackEnabled)
			}

			// Capture the pre-multiuser FileSystem for the metadata
			// worker's skip-if-deleted check. It must be the layer
			// just below multiuser so the worker (which has no user
			// identity on its goroutine context) can Stat without
			// triggering setuid/setgid.
			preMultiuserFs[export.FederationPrefix] = fs

			// Wrap with multiuser filesystem if configured
			if param.Origin_Multiuser.GetBool() {
				hasCaps, capErr := config.HasMultiuserCaps()
				if capErr != nil {
					return fmt.Errorf("failed to check multiuser capabilities for %s: %w", export.FederationPrefix, capErr)
				}
				if !hasCaps {
					return fmt.Errorf("multiuser mode requires CAP_SETUID and CAP_SETGID capabilities (export: %s)", export.FederationPrefix)
				}
				minIDVal := param.Origin_MultiuserMinID.GetInt()
				if minIDVal < 0 {
					return fmt.Errorf("Origin.MultiuserMinID must be non-negative, got %d", minIDVal)
				}
				minID := uint32(minIDVal)
				umask := param.Origin_MultiuserUmask.GetInt()
				lookup := identity.NewLookup(identity.WithMinID(minID))
				fs, err = newMultiuserFileSystem(ctx, fs, lookup, umask)
				if err != nil {
					return fmt.Errorf("failed to create multiuser filesystem for %s: %w", export.FederationPrefix, err)
				}
				log.Infof("Multiuser filesystem enabled for %s (minID=%d, umask=%04o)", export.FederationPrefix, minID, umask)
			}

			backend = newLocalBackend(fs, export.StoragePrefix)
		}

		// Interpose the storage cache between the handler and the backend.
		// The backend identity folded into the cache scope covers everything
		// that changes which bytes a given object path resolves to, so
		// repointing an export at other storage cannot serve entries cached
		// from the previous one.
		if why := storageCacheRefusal(storageType, export.Archive); storageCacheMgr != nil && why != "" {
			log.Infof("Not layering the storage cache over %s: %s", export.FederationPrefix, why)
		} else if storageCacheMgr != nil {
			backendID := storageCacheBackendID(storageType, export)
			buffered := server_utils.ArchiveIsOriginBuffered(storageType, export.Archive)
			upstream := backend.FileSystem()
			if storageType == server_structs.OriginStoragePosixv2 {
				upstream = posixVersionReads{upstream}
			}
			var layer *storageCacheFS
			var tier *cacheOnlineTier
			var err error
			if buffered {
				layer, tier, err = storageCacheMgr.newTierLayer(export.FederationPrefix, backendID, upstream)
			} else {
				layer, err = storageCacheMgr.newLayer(export.FederationPrefix, backendID, upstream)
			}
			if err != nil {
				return err
			}
			backend = newCachedBackend(backend, layer)
			log.Infof("Storage cache layered over backend for %s", export.FederationPrefix)
			if buffered {
				ae, err := newBufferedArchiveExport(ctx, egrp, export, tier)
				if err != nil {
					return err
				}
				archiveExports = append(archiveExports, ae)
				onlineTiers = append(onlineTiers, tier)
				bufferedPinnedBytes += uint64(export.Archive.MaxPinnedBytes)
				log.Infof("Storage cache is the online tier of the archive behind %s", export.FederationPrefix)
			}
		} else if server_utils.ArchiveIsOriginBuffered(storageType, export.Archive) {
			return fmt.Errorf("export %s has an Archive block, which needs the origin storage cache (Origin.StorageCacheLocation) as its online tier", export.FederationPrefix)
		}

		// Create a WebDAV handler
		handler := &webdav.Handler{
			FileSystem: backend.FileSystem(),
			LockSystem: webdav.NewMemLS(),
			Logger:     logger,
		}

		// Keyed by federation prefix, so two exports declaring the same one
		// leave only the last standing -- silently, and with whichever storage
		// prefix happened to be configured last.  Nothing upstream rejects the
		// duplicate; if that is ever tightened, it belongs in export validation
		// rather than here, and applies to federated origins just as much.
		backends[export.FederationPrefix] = backend
		webdavHandlers[export.FederationPrefix] = handler
		exportPrefixMap[export.FederationPrefix] = export.StoragePrefix
		if export.Capabilities.Copies {
			copyEnabledPrefixes[export.FederationPrefix] = true
		}
		log.Infof("Initialized WebDAV handler for %s -> %s (storage: %s)", export.FederationPrefix, export.StoragePrefix, storageType)
	}

	// Now that preMultiuserFs is fully populated, it is safe to start the
	// publish worker pool: FilesystemForExists can no longer observe a
	// half-built map while a worker resumes queued rows on restart.
	if metadataCtl != nil {
		metadataCtl.Start(ctx)
	}

	if storageCacheMgr != nil {
		storageCacheMgr.knowTiers()
	}

	// Pins in an online tier cannot be evicted, so the storage cache must be
	// able to hold everything the exports may pin below the level eviction
	// brings it down to; otherwise every pass would evict all else, and
	// still not get there.
	// An online tier exists only in the storage cache.
	if len(onlineTiers) > 0 {
		if storageCacheMgr.maxSize == 0 {
			return fmt.Errorf("the archive exports keep their pinned copies in the storage cache, which needs a size (Origin.StorageCacheSize)")
		}
		if pinnable := storageCacheMgr.maxSize / 100 * local_cache.SourcedCacheLowWaterPercentage; bufferedPinnedBytes > pinnable {
			return fmt.Errorf("the archive exports may pin %d bytes in all (Archive.MaxPinnedBytes), more than the %d%% of Origin.StorageCacheSize (%d bytes) that the storage cache can keep pinned",
				bufferedPinnedBytes, local_cache.SourcedCacheLowWaterPercentage, pinnable)
		}
	}

	if len(archiveExports) > 0 {
		svc, err := newArchiveService(archiveExports)
		if err != nil {
			return err
		}
		for _, tier := range onlineTiers {
			tier.setPinned(svc.Pinned)
		}
		svc.Start(ctx)
		*archiveOut = svc
	}

	return nil
}

// exportRequestHandler builds the Gin handler that serves one export.
//
// It is a named function rather than a closure inside RegisterHandlers so that
// the dispatch it performs -- path cleaning, the capacity and precondition
// pre-flight, destination validation, and the choice of WebDAV entry point --
// can be exercised on a test engine without standing up a federation.
func exportRequestHandler(backend server_utils.OriginBackend, handler *webdav.Handler,
	federationPrefix, routePrefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Everything served from an export is stored content, served on the
		// web UI's host and port; keep a browser from running it as the
		// web UI. The directory listing is ours, but it needs no script.
		utils.SetUntrustedContentHeaders(c.Writer.Header())

		// Ask the backend whether it can serve requests right now.
		if err := backend.CheckAvailability(); err != nil {
			statusCode := http.StatusServiceUnavailable
			if sc, ok := err.(server_utils.HTTPStatusCoder); ok {
				statusCode = sc.HTTPStatusCode()
			}
			c.AbortWithStatusJSON(statusCode, gin.H{"error": err.Error()})
			return
		}

		// Get the path relative to the export (strip the federation prefix)
		wildcardPath := c.Param("path")

		// Clean the path to prevent traversal attacks via
		// URL-encoded dot-dot sequences (%2e%2e). Without
		// this, a request like /prefix/%2e%2e/secret reaches
		// the backend with ".." intact, potentially escaping
		// the storage root.
		newPath := path.Clean(wildcardPath)
		// path.Clean("") == "." and path.Clean("/") == "/"; collapse the
		// degenerate "." back to "/" so the URL we hand the WebDAV
		// handler stays well-formed.
		if newPath == "." {
			newPath = "/"
		}

		// path.Clean also strips a trailing separator, which the WebDAV
		// handler does not care about but a directory URL does: the browser
		// listing titles itself with this path and a client resolves relative
		// links against it, so "/dir" and "/dir/" are not interchangeable.
		// Restore the slash for the handlers that render it. Doing so cannot
		// reintroduce traversal -- the dot-segments are already gone by here,
		// and "/a/../b/" has become "/b/".
		relPath := newPath
		if newPath != "/" && strings.HasSuffix(wildcardPath, "/") {
			relPath += "/"
		}

		// Create a shallow copy of the request and modify its URL.
		// The WebDAV handler's stripPrefix relies on URL.Path still
		// starting with handler.Prefix (= routePrefix), so put the
		// route prefix back on. Keeping the prefix here also keeps
		// PROPFIND href values aligned with the public URL.
		modifiedReq := c.Request.Clone(c.Request.Context())
		modifiedURL := *c.Request.URL
		modifiedURL.Path = routePrefix + newPath
		modifiedReq.URL = &modifiedURL

		// Stash client tracing headers (X-Pelican-JobId,
		// X-Pelican-Timeout) in the request context so backends
		// that forward requests can propagate them.
		modifiedReq = server_utils.StashPelicanHeaders(modifiedReq)

		// Tell the storage cache, if any, which bytes a read wants.
		modifiedReq = withReadHint(modifiedReq)

		// For PUT requests, pass the Content-Length as a size hint
		// so the blob backend can optimize upload part sizes.
		if c.Request.Method == http.MethodPut && c.Request.ContentLength > 0 {
			ctx := ContextWithContentLength(modifiedReq.Context(), c.Request.ContentLength)
			modifiedReq = modifiedReq.WithContext(ctx)
		}

		// Parse the optional X-Pelican-Object-Metadata header so the close
		// hook can inline uploader-supplied custom fields into the webhook.
		modifiedReq = extractObjectMetadataFromRequest(modifiedReq)

		// When the upload is multipart/form-data, peel the metadata part now
		// (capped, into memory) and rewire the body to stream the object part
		// into the webdav pipeline. Shape violations terminate the request
		// with a 4xx; in that case we must NOT fall through to the webdav
		// handler.
		if c.Request.Method == http.MethodPut {
			var ok bool
			modifiedReq, ok = rewriteMultipartPUT(c.Writer, modifiedReq, loadMultipartConfig())
			if !ok {
				c.Abort()
				return
			}
		}

		// Flag Pelican-initiated mutations so the object-metadata observation
		// layer does not misread the write/delete path's own internal Stat and
		// publish a spurious object.updated / object.deleted on top of the
		// authoritative commit-hook / RemoveAll event.
		if c.Request.Method == http.MethodPut || c.Request.Method == http.MethodDelete {
			modifiedReq = modifiedReq.WithContext(withInbandWrite(modifiedReq.Context()))
		}

		// Every one of these is handed newPath, the cleaned path, rather
		// than the raw wildcard: a request for "/%2e%2e/other" arrives
		// with its dot-segments intact (Gin and net/http do not normalize
		// them), and a backend that joins the path onto a storage prefix
		// resolves them into a neighbouring export.
		if isTPCRequest(c.Request) {
			handleCopyTPC(c, backend, federationPrefix)
		} else if c.Request.Method == http.MethodHead {
			// For HEAD requests, pass the modified request to the WebDAV
			// handler (it needs the full URL so its Prefix stripping works
			// correctly). newPath is used only for checksum lookup.
			// A HEAD reads no data, so it may open a nearline object, and
			// the backend may record what it learns about the object, such
			// as its locality, on the response.
			ctx := contextWithMetadataOnly(modifiedReq.Context())
			modifiedReq = modifiedReq.WithContext(contextWithObjectHeaders(ctx, c.Writer.Header()))
			handleHeadWithChecksum(c, handler, modifiedReq, relPath, backend)
		} else if c.Request.Method == http.MethodGet {
			// The backend records what it learns about the object on the
			// response.  Opening a nearline object fails, as for every
			// method that is not marked as reading only metadata, and
			// serveWebDAVStreaming turns that into a 409.
			modifiedReq = modifiedReq.WithContext(contextWithObjectHeaders(modifiedReq.Context(), c.Writer.Header()))
			var ok bool
			if modifiedReq, ok = checkRecallHeader(c, modifiedReq, path.Join(federationPrefix, newPath)); !ok {
				return
			}
			// For GET requests, add ETag header based on file metadata
			handleGetWithETag(c, handler, modifiedReq, relPath, backend, exportPrefixMap[federationPrefix])
			countNearlineRefusal(c, federationPrefix)
		} else if c.Request.Method == http.MethodPut {
			// Refuse a PUT that cannot fit before the client streams a
			// body the backend would only discard.  A mid-stream write
			// failure would otherwise surface only once the body had been
			// sent; catching it here yields a 507 with a reason up front.
			if !checkBackendCapacity(c, backend) {
				return
			}
			// Evaluate If-Match / If-None-Match, which the WebDAV
			// handler does not implement. Ignoring them silently would
			// leave a client believing it had compare-and-swap
			// protection it never got.
			cond, ok := checkPutPreconditions(c, backend, newPath)
			if !ok {
				return
			}
			if cond.isSet() {
				// Carry the condition to the backend so it can re-check it
				// at commit; the check above is only the fast path.
				modifiedReq = modifiedReq.WithContext(
					contextWithWriteCondition(modifiedReq.Context(), cond))
			}
			// Archive hints go on to a backend that takes them.
			if hw, ok := backend.(archiveHintsWriter); ok {
				if modifiedReq, ok = checkArchiveHints(c.Writer, modifiedReq, hw); !ok {
					c.Abort()
					return
				}
			}
			// Expose the response header to the close hook so it can stamp
			// X-Pelican-Metadata-* result headers on the PUT response (the
			// deferred-header writer flushes them after webdav returns).
			// Harmless when metadata publishing is disabled.
			modifiedReq = modifiedReq.WithContext(withResponseHeader(modifiedReq.Context(), c.Writer.Header()))
			// For PUT requests, return ETag of the newly written file
			handlePutWithETag(c, handler, modifiedReq, relPath, backend,
				exportPrefixMap[federationPrefix], cond.isSet())
		} else {
			// COPY and MOVE name their target in a header the WebDAV
			// handler neither cleans nor authorizes, so both have to
			// happen here.
			// A MOVE replaces its destination before it reads the source;
			// see refuseNearlineMove.  The answer says no more about the
			// source, which the request is authorized for, than a HEAD
			// would.
			if c.Request.Method == "MOVE" {
				if fs := blobFileSystemOf(backend); fs != nil {
					src := strings.TrimPrefix(modifiedReq.URL.Path, handler.Prefix)
					if err := fs.refuseNearlineMove(modifiedReq.Context(), src); err != nil {
						log.Debugf("Refusing MOVE of %s: %v", src, err)
						writeNearlineProblem(c.Writer)
						return
					}
				}
			}
			if c.Request.Method == "COPY" || c.Request.Method == "MOVE" {
				if !checkCopyMoveDestination(c, routePrefix, federationPrefix) {
					return
				}
			}
			// PROPFIND and PROPPATCH read and write only properties, so
			// they may open a nearline object.  Every other method is
			// refused one; see openNearline.
			if c.Request.Method == "PROPFIND" || c.Request.Method == "PROPPATCH" {
				modifiedReq = modifiedReq.WithContext(contextWithMetadataOnly(modifiedReq.Context()))
			}
			// For all other methods (including PROPFIND), pass the modified
			// request to the WebDAV handler. The handler's Prefix field
			// ensures it strips the route prefix for filesystem access
			// while using it to construct correct href values in responses.
			serveWebDAVMethod(c, handler, modifiedReq)
		}
	}
}

// registerRootOptions answers OPTIONS on the server root with the WebDAV verbs
// this origin supports.
//
// Clients probe an endpoint's capabilities once per host and cache the answer
// for every path on it -- xrdcl-curl keys its verbs cache by scheme, host and
// port, and probes exactly scheme://host:port. Serving 405 there told such a
// client "this origin does not do PROPFIND", even though every namespace route
// advertises it, because the root carries no export and so matched no route.
//
// The reply is deliberately unauthenticated: OPTIONS asks what the server can
// do, not what the caller may do, and a 401 is as useless to a capability
// probe as a 405. Per-path authorization is unaffected.
func registerRootOptions(engine *gin.Engine) {
	verbs := []string{
		"OPTIONS", "GET", "HEAD", "PUT", "DELETE",
		"PROPFIND", "PROPPATCH", "MKCOL", "MOVE", "LOCK", "UNLOCK",
	}
	// COPY is per-export, so advertise it only when some export allows it.
	for _, enabled := range copyEnabledPrefixes {
		if enabled {
			verbs = append(verbs, "COPY")
			break
		}
	}
	sort.Strings(verbs)

	allow := strings.Join(verbs, ", ")
	engine.Handle(http.MethodOptions, "/", func(c *gin.Context) {
		c.Header("Allow", allow)
		c.Header("DAV", "1, 2")
		c.Status(http.StatusOK)
	})
}

// RegisterHandlers registers the HTTP handlers with the Gin engine.
// When the director is also running in the same server, handlers are registered
// under /api/v1.0/origin/<prefix> so the director can distinguish between its routing
// and the origin's file serving. Otherwise, handlers are registered directly at the
// federation prefix for standalone origins.  archiveSvc is the archive service
// InitializeHandlers returned, or nil: its Tape REST API is mounted too, and
// the exports' handlers are given it for recalls on read.
func RegisterHandlers(engine *gin.Engine, directorEnabled bool, archiveSvc *origin_archive.Service) error {
	// Prevent double registration when both director and POSIXv2 origin are running
	if handlersRegistered {
		log.Debug("POSIXv2 handlers already registered, skipping")
		return nil
	}

	// Register handlers for each export
	for prefix, handler := range webdavHandlers {
		backend := backends[prefix]

		// When director is enabled, register under /api/v1.0/origin/data/<prefix>
		// This allows the director to distinguish between routing requests and origin file serving
		var routePrefix string
		if directorEnabled {
			routePrefix = server_structs.OriginDataRoutePrefix + prefix
		} else {
			routePrefix = prefix
		}

		// Set the Prefix on the WebDAV handler so that:
		// 1. stripPrefix correctly removes the route prefix to get the filesystem path
		// 2. PROPFIND responses include the full route prefix in href elements,
		//    which is required for WebDAV clients like rclone to properly resolve paths
		handler.Prefix = routePrefix

		// Create a route group for this prefix
		group := engine.Group(routePrefix)
		group.Use(httpMetricsMiddleware())
		group.Use(authMiddleware())
		group.Use(xrdMonitoringMiddleware())
		group.Use(listingModeMiddleware())
		if archiveSvc != nil {
			group.Use(withArchiveService(archiveSvc))
		}

		// Create a handler function for all requests
		handleRequest := exportRequestHandler(backend, handler, prefix, routePrefix)

		// Register handler for standard HTTP methods
		group.Any("/*path", handleRequest)

		// Register handler for WebDAV methods (not covered by Any())
		group.Handle("PROPFIND", "/*path", handleRequest)
		group.Handle("PROPPATCH", "/*path", handleRequest)
		group.Handle("MKCOL", "/*path", handleRequest)
		if copyEnabledPrefixes[prefix] {
			group.Handle("COPY", "/*path", handleRequest)
		}
		group.Handle("MOVE", "/*path", handleRequest)
		group.Handle("LOCK", "/*path", handleRequest)
		group.Handle("UNLOCK", "/*path", handleRequest)

		log.Infof("Registered HTTP handlers for prefix: %s (route: %s)", prefix, routePrefix)
	}

	registerRootOptions(engine)

	if archiveSvc != nil {
		archiveSvc.RegisterRoutes(engine)
	}

	handlersRegistered = true
	return nil
}

// checkCopyMoveDestination validates and authorizes the Destination header of
// a COPY or MOVE.  It returns true when the request should proceed and
// otherwise writes the response itself.
//
// golang.org/x/net/webdav does neither. Its handleCopyMove takes the
// destination's URL path, strips the handler's prefix with a bare
// strings.TrimPrefix, and hands the remainder to Rename, OpenFile, and --
// because RFC 4918 §9.9.3 requires MOVE to delete an existing destination
// first -- RemoveAll. Nothing along that path cleans the dot-segments or asks
// whether the caller may write where they point. A client holding
// storage.modify on one export could therefore aim a MOVE at another export's
// subtree and have it deleted, and COPY defaults to Overwrite: T so it needed
// no header at all.
//
// aferoFileSystem.fullPath now refuses such a path outright, which is the
// durable fix; this adds the two things only the handler knows. First, the
// destination must lie inside this export's route, since the WebDAV handler is
// bound to a single export's filesystem and a path outside it cannot be served
// correctly under any interpretation. Second, the destination is authorized in
// its own right: authMiddleware only ever authorized the request path, so a
// token scoped to one subtree could write to another, including one whose
// export is configured Writes: false.
func checkCopyMoveDestination(c *gin.Context, routePrefix, federationPrefix string) bool {
	hdr := c.GetHeader("Destination")
	if hdr == "" {
		// The WebDAV handler reports the missing header itself (400).
		return true
	}
	u, err := url.Parse(hdr)
	if err != nil || u.Path == "" {
		// Likewise for an unparsable or empty destination (400 / 502).
		return true
	}
	if u.Host != "" && u.Host != c.Request.Host {
		// Likewise for a foreign host (502).
		return true
	}

	dst := path.Clean(u.Path)
	if !hasPathPrefix(dst, routePrefix) {
		log.Warnf("Refusing %s to %q: destination is outside the export at %s",
			c.Request.Method, hdr, routePrefix)
		c.String(http.StatusForbidden, "Destination is outside the export")
		return false
	}

	ac := GetAuthConfig()
	if ac == nil {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
			"error":  "internal_error",
			"detail": "auth config not initialized",
		})
		return false
	}

	// Token scopes are expressed against federation paths, so map the route
	// path back before asking.
	resource := path.Join(federationPrefix, strings.TrimPrefix(dst, routePrefix))
	action := getActionFromMethod(c.Request.Method)
	for _, tok := range extractTokens(c.Request) {
		if ac.authorize(action, resource, tok) {
			return true
		}
	}

	log.Warnf("Refusing %s to %s: no token authorizes %s on the destination",
		c.Request.Method, resource, action)
	c.String(http.StatusForbidden, "Not authorized to write to the destination")
	return false
}

// serveWebDAVMethod runs the WebDAV handler for a method other than GET, HEAD,
// or PUT, correcting the status where the handler's own mapping is wrong.
//
// Methods whose response body is small and bounded are held whole.  PROPFIND
// can enumerate an entire subtree, so for it and the rest only an error
// response is held (see serveWebDAVStreaming).
func serveWebDAVMethod(c *gin.Context, handler *webdav.Handler, req *http.Request) {
	switch req.Method {
	case http.MethodDelete, "COPY", "MOVE", "MKCOL":
		dw := &deferredHeaderWriter{ResponseWriter: c.Writer}
		serveWebDAV(dw, handler, req, false)
		dw.Flush()
	default:
		// webdav serves a POST as it does a GET, so it is refused a
		// nearline object the same way.
		serveWebDAVStreaming(c.Writer, handler, req)
	}
}

// serveWebDAV runs the WebDAV handler against a deferred writer and rewrites
// the status when the underlying error carries a more specific one.
//
// webdav.Handler does not expose the error behind its status, but it does hand
// it to Logger on the way out, which is enough: the handler is shallow-copied
// per request so its Logger can capture the error without disturbing the
// shared one. The status is then still open, because deferredHeaderWriter has
// not flushed it.
//
// Without this, none of the origin's error mapping reached a client: ENOSPC
// came out as 405 Method Not Allowed, ErrDraining as 404, and
// ErrPreconditionFailed was unreachable.
func serveWebDAV(dw *deferredHeaderWriter, handler *webdav.Handler, req *http.Request, conditional bool) {
	var captured error
	perRequest := *handler
	perRequest.Logger = func(r *http.Request, err error) {
		if err != nil {
			captured = err
		}
		if handler.Logger != nil {
			handler.Logger(r, err)
		}
	}

	perRequest.ServeHTTP(dw, req)

	if dw.code < 400 || captured == nil {
		return
	}
	status := statusForBackendError(captured, conditional)
	if status == 0 && req.Method == http.MethodPut && dw.code == http.StatusMethodNotAllowed {
		// handlePut answers 405 for exactly one thing: writing, stat-ing or
		// closing the new file failed.  The method is allowed; the server
		// failed to store the object, and a client must be told so.
		status = http.StatusInternalServerError
	}
	if status == 0 || status == dw.code {
		return
	}
	log.Debugf("Reporting %d rather than the WebDAV handler's %d for %s %s: %v",
		status, dw.code, req.Method, req.URL.Path, captured)
	dw.code = status
	dw.Header().Del("Content-Length")
	setRetryAfter(dw.Header(), retryAfterForBackendError(captured))
	// The handler wrote StatusText for the status it chose, which is now the
	// wrong text for the wrong code.
	dw.buf = []byte(http.StatusText(status))
}

// localRootProvider is implemented by a backend that can hand out an os.Root
// for the export, because its storage really is a directory on this host.
type localRootProvider interface {
	LocalStorageRoot() (*os.Root, error)
}

// errNotHostFilesystem reports that an export's storage is not a directory on
// this machine, so the host-filesystem fast paths do not apply to it.
var errNotHostFilesystem = errors.New("the export's storage is not on the host filesystem")

// openLocalStorageRoot opens the export's storage prefix as an os.Root, but
// only when that prefix actually names a directory on this host.
//
// An export's StoragePrefix means whatever its backend says it means. For
// POSIX it is a host path. For pstore it is a logical path inside the store's
// namespace -- server_utils/origin_pstore.go says so explicitly -- and for the
// S3, HTTPS, and Globus backends it names a remote subtree. Resolving those
// against the local filesystem is not merely useless: "/" is the natural
// StoragePrefix for a single-export pstore origin, and os.OpenRoot("/")
// succeeds, which turned a browser GET into an HTML index of the origin host's
// root directory and made ETag and Last-Modified an existence-and-mtime oracle
// for host files. handlePutWithETag was worse still, running InvalidateChecksums
// -- which opens O_RDWR and strips xattrs -- against unrelated local files.
//
// Backends opt in by implementing localRootProvider; the POSIX backend is
// recognized directly, since its whole contract is that StoragePrefix is a
// host path.
func openLocalStorageRoot(backend server_utils.OriginBackend, storagePrefix string) (*os.Root, error) {
	switch b := backend.(type) {
	case localRootProvider:
		return b.LocalStorageRoot()
	case *localBackend:
		return os.OpenRoot(storagePrefix)
	}
	return nil, errNotHostFilesystem
}

// handleHeadWithChecksum handles HEAD requests and adds checksum headers per RFC 3230
func handleHeadWithChecksum(c *gin.Context, handler *webdav.Handler, req *http.Request, relativePath string, backend server_utils.OriginBackend) {
	// Check if client requested checksums via Want-Digest header. When the
	// client does not specify, fall back to the first algorithm in
	// Origin.DefaultChecksumTypes -- which itself defaults to CRC32C, matching
	// the Pelican client's preferred algorithm. The previous behavior (always
	// MD5) forced an extra hash pass on the server and caused HEAD responses
	// to ignore the operator's DefaultChecksumTypes setting.
	wantDigest := c.GetHeader("Want-Digest")
	if wantDigest == "" {
		wantDigest = string(ChecksumTypeCRC32C)
		if cfg := param.Origin_DefaultChecksumTypes.GetStringSlice(); len(cfg) > 0 {
			wantDigest = cfg[0]
		}
	}

	// Ask the backend for digest values.  Backends that do not support
	// checksums (e.g. SSH) return a nil Checksummer.
	if cs := backend.Checksummer(); cs != nil {
		digests, err := cs.GetDigests(relativePath, wantDigest)
		if err != nil {
			log.Debugf("Failed to compute checksums for %s: %v", relativePath, err)
		} else if len(digests) > 0 {
			c.Header("Digest", strings.Join(digests, ","))
		}
	}

	// Now let the WebDAV handler process the HEAD request
	serveWebDAVStreaming(c.Writer, handler, req)
}

// checkBackendCapacity refuses a PUT the backend has already said will not
// fit, writing 507 Insufficient Storage.  It returns true when the request
// should proceed.
//
// Only fixed-size backends implement server_utils.CapacityReporter, and the
// check needs a declared Content-Length: a chunked-encoding PUT has no length
// to test, so it proceeds and is enforced by the write path instead.
//
// The check is advisory. A concurrent write may take the headroom between here
// and the reservation, so the store enforces its own limit regardless; this
// only improves the common case.
func checkBackendCapacity(c *gin.Context, backend server_utils.OriginBackend) bool {
	reporter, ok := backend.(server_utils.CapacityReporter)
	if !ok || c.Request.ContentLength <= 0 {
		return true
	}
	if err := reporter.HasCapacityFor(c.Request.ContentLength); err != nil {
		log.Warnf("Refusing PUT of %d bytes to %s: %v", c.Request.ContentLength, c.Request.URL.Path, err)
		c.String(http.StatusInsufficientStorage, "Insufficient storage: %v", err)
		return false
	}
	return true
}

// handlePutWithETag handles PUT requests and returns the ETag of the newly
// written file in the response headers.  For a host-filesystem backend the
// ETag is computed from the file's mtime and size after the WebDAV handler
// finishes writing, using the same formula as handleGetWithETag so that GET
// after PUT returns the same ETag; other backends mint their own, which the
// WebDAV handler has already set from webdav.ETager.
//
// Because PUT responses are typically header-only (201 Created or 204 No
// Content), we wrap the response writer to defer the header flush until after
// we have had a chance to stat the new file.
//
// The request body is wrapped so that a read failure -- a client that
// disconnects halfway through an overwrite, most often -- reaches the file
// before it is closed.  webdav.handlePut closes the file before it examines
// the error from io.Copy, so a backend that commits at Close (pstore) would
// otherwise install the truncated body over a complete object.  See
// writeGuard.
func handlePutWithETag(c *gin.Context, handler *webdav.Handler, req *http.Request, relativePath string,
	backend server_utils.OriginBackend, storagePrefix string, conditional bool) {
	guard := &writeGuard{}
	req = req.WithContext(contextWithWriteGuard(req.Context(), guard))
	req.Body = &guardedBody{ReadCloser: req.Body, guard: guard}

	dw := &deferredHeaderWriter{ResponseWriter: c.Writer}
	serveWebDAV(dw, handler, req, conditional)

	// A body that failed mid-stream must never be reported as a success, even
	// if the backend could not be told to discard it.  Nor is it the server's
	// failure: the write failed because the body did, so a 5xx becomes a 400.
	if failed := guard.failed(); failed != nil && ((dw.code >= 200 && dw.code < 300) || dw.code >= 500) {
		log.Warnf("PUT of %s failed while reading the request body: %v", req.URL.Path, failed)
		dw.code = http.StatusBadRequest
		dw.buf = []byte("Request body ended prematurely")
	}

	// On success (2xx), stat the written file and compute ETag.
	if dw.code >= 200 && dw.code < 300 {
		root, err := openLocalStorageRoot(backend, storagePrefix)
		if err == nil {
			defer root.Close()
			normalizedPath := strings.TrimPrefix(relativePath, "/")
			if normalizedPath == "" {
				normalizedPath = "."
			}
			// Drop any cached checksum xattrs: this write may have overwritten
			// the file within the same wall-clock second as a prior write, in
			// which case the (mtime-second-validated) cached checksum would look
			// fresh but describe the old content. See InvalidateChecksums.
			if invErr := InvalidateChecksums(root, normalizedPath); invErr != nil {
				log.Debugf("Failed to invalidate cached checksums for %s after PUT: %v", normalizedPath, invErr)
			}
			if info, statErr := root.Stat(normalizedPath); statErr == nil {
				etag := computeETag(info)
				dw.Header().Set("ETag", etag)
			}
		}
	}

	// Flush the deferred status code (and any body) to the client.
	dw.Flush()
}

// deferredHeaderWriter wraps http.ResponseWriter to defer the WriteHeader call
// until Flush is invoked.  This lets callers inspect / amend headers after the
// upstream handler has finished but before the response is sent to the client.
type deferredHeaderWriter struct {
	http.ResponseWriter
	code int
	buf  []byte // captures any body written before Flush
}

func (d *deferredHeaderWriter) WriteHeader(code int) {
	if d.code == 0 {
		d.code = code
	}
}

func (d *deferredHeaderWriter) Write(b []byte) (int, error) {
	if d.code == 0 {
		d.code = http.StatusOK
	}
	d.buf = append(d.buf, b...)
	return len(b), nil
}

func (d *deferredHeaderWriter) Flush() {
	if d.code == 0 {
		d.code = http.StatusOK
	}
	d.ResponseWriter.WriteHeader(d.code)
	if len(d.buf) > 0 {
		d.ResponseWriter.Write(d.buf) //nolint:errcheck
	}
}

// handleGetWithETag handles GET requests and adds ETag header for HTTP caching.
// It also handles conditional requests (If-None-Match, If-Modified-Since) returning 304 Not Modified.
// Per RFC 7232:
// - If-None-Match takes precedence over If-Modified-Since when both are present
// - If-None-Match compares ETags (strong or weak comparison depending on method)
// - If-Modified-Since compares modification times (only for GET/HEAD)
//
// The ETag and directory-listing fast paths below read the host filesystem
// directly, so they only apply to a backend whose storage really is on this
// host.  Everything else -- pstore, S3, HTTPS, Globus -- falls through to the
// WebDAV handler, whose findETag already asks the backend for its own entity
// tag through webdav.ETager.
func handleGetWithETag(c *gin.Context, handler *webdav.Handler, req *http.Request, relativePath string,
	backend server_utils.OriginBackend, storagePrefix string) {
	// Use os.Root to prevent symlink attacks
	root, err := openLocalStorageRoot(backend, storagePrefix)
	if err != nil {
		log.Debugf("Not serving %s from a host-filesystem root: %v", relativePath, err)
		serveWebDAVStreaming(c.Writer, handler, req)
		return
	}
	defer root.Close()

	// Normalize the path for os.Root (remove leading slash)
	normalizedPath := relativePath
	if len(normalizedPath) > 0 && normalizedPath[0] == '/' {
		normalizedPath = normalizedPath[1:]
	}
	// Empty path means root directory
	if normalizedPath == "" {
		normalizedPath = "."
	}

	// Stat the file to get mtime and size for ETag
	info, err := root.Stat(normalizedPath)
	if err != nil {
		// File doesn't exist or can't be accessed, let WebDAV handle the error
		serveWebDAVStreaming(c.Writer, handler, req)
		return
	}

	// Handle directory listing for browser requests
	if info.IsDir() {
		// Check if the client accepts HTML (browser request)
		if acceptsHTML(req) {
			streamDirectoryListing(c, root, normalizedPath, relativePath, storagePrefix)
			return
		}
		// Non-browser clients get the standard WebDAV response (405 Method Not Allowed)
		serveWebDAVStreaming(c.Writer, handler, req)
		return
	}

	modTime := info.ModTime()
	// Compute ETag from inode + size + mtime so that two files with the same
	// size and modification timestamp (e.g. batches of fixed-size records, or
	// freshly-created files on a filesystem with second-precision mtime) still
	// receive distinct ETags.
	etag := computeETag(info)
	lastModifiedStr := modTime.UTC().Format(http.TimeFormat)

	// Check for conditional request (If-None-Match) - takes precedence per RFC 7232
	ifNoneMatch := req.Header.Get("If-None-Match")
	if ifNoneMatch != "" {
		// Parse If-None-Match header (may contain multiple ETags)
		for _, match := range strings.Split(ifNoneMatch, ",") {
			match = strings.TrimSpace(match)
			// Handle weak ETag comparison (W/"..." prefix)
			// For GET/HEAD, weak comparison is used - strip W/ prefix for comparison
			compareETag := etag
			compareMatch := match
			if strings.HasPrefix(match, "W/") {
				compareMatch = match[2:]
			}
			if strings.HasPrefix(etag, "W/") {
				compareETag = etag[2:]
			}
			if match == "*" || compareMatch == compareETag {
				// ETag matches, return 304 Not Modified
				c.Header("ETag", etag)
				c.Header("Last-Modified", lastModifiedStr)
				if cc := param.Origin_CacheControl.GetString(); cc != "" {
					c.Header("Cache-Control", cc)
				}
				c.Writer.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}

	// Check for If-Modified-Since (only if If-None-Match not present or didn't match)
	// Per RFC 7232, If-Modified-Since is only evaluated if If-None-Match is absent
	ifModifiedSince := req.Header.Get("If-Modified-Since")
	if ifNoneMatch == "" && ifModifiedSince != "" {
		// Parse the If-Modified-Since header (HTTP date format)
		ifModifiedTime, err := http.ParseTime(ifModifiedSince)
		if err == nil {
			// Truncate to seconds for comparison (HTTP dates have second precision)
			// Per RFC 7232: resource is considered not modified if the Last-Modified
			// time is less than or equal to the If-Modified-Since time
			if !modTime.Truncate(time.Second).After(ifModifiedTime.Truncate(time.Second)) {
				// Resource has not been modified
				c.Header("ETag", etag)
				c.Header("Last-Modified", lastModifiedStr)
				if cc := param.Origin_CacheControl.GetString(); cc != "" {
					c.Header("Cache-Control", cc)
				}
				c.Writer.WriteHeader(http.StatusNotModified)
				return
			}
		}
		// If parsing fails, ignore the header and serve content normally
	}

	// Use a wrapper to ensure ETag and Last-Modified headers are set before response
	// This is needed because the WebDAV handler may write headers before we can
	wrapper := &etagResponseWriter{
		ResponseWriter: c.Writer,
		etag:           etag,
		lastModified:   lastModifiedStr,
		cacheControl:   param.Origin_CacheControl.GetString(),
	}

	// Let WebDAV handler serve the content with our wrapped writer
	serveWebDAVStreaming(wrapper, handler, req)
}

// buildTransferEvent constructs a TransferEvent from the current request context.
// It extracts user/auth information, project name, and path. Byte counts and ops
// are left at zero; the caller fills them in when the transfer completes.
func buildTransferEvent(c *gin.Context, method string, start time.Time) metrics.TransferEvent {
	// Determine the federation path from the request URL
	requestPath := c.Request.URL.Path

	// Strip the /api/v1.0/origin/data prefix if present (director co-located mode)
	const apiPrefix = server_structs.OriginDataRoutePrefix
	requestPath = strings.TrimPrefix(requestPath, apiPrefix)

	event := metrics.TransferEvent{
		Path:      requestPath,
		ClientIP:  c.ClientIP(),
		StartTime: start,
		EndTime:   time.Now(),
	}

	// Extract auth info from context (populated by authMiddleware)
	ctx := c.Request.Context()
	if ui := getUserInfo(ctx); ui != nil {
		event.UserDN = ui.User
	}
	if issuer, ok := ctx.Value(issuerContextKey{}).(string); ok {
		event.Issuer = issuer
		event.AuthProtocol = "https"
	}
	if event.AuthProtocol == "" && event.UserDN == "" {
		// Public/unauthenticated access
		event.AuthProtocol = "https"
		event.UserDN = ""
	}

	// Extract project from User-Agent (e.g. "�project/myproject ...")
	event.Project = utils.ExtractProjectFromUserAgent(c.Request.Header.Values("User-Agent"))

	// Preserve the full User-Agent for the 'i' (appinfo) monitoring packet
	event.UserAgent = c.Request.UserAgent()

	return event
}

// acceptsHTML returns true if the request's Accept header indicates
// the client prefers HTML (i.e., a browser request).
func acceptsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	// Check if text/html appears before other major types
	// This handles "text/html,application/xhtml+xml,..." style Accept headers
	return strings.Contains(accept, "text/html")
}

// streamDirectoryListing writes an HTML directory listing to the response
// without buffering the entire response. This handles large directories
// by streaming entries as they are read.
func streamDirectoryListing(c *gin.Context, root *os.Root, normalizedPath, relativePath, storagePrefix string) {
	// Set headers before writing body
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Writer.WriteHeader(http.StatusOK)

	// Get the flusher for streaming
	flusher, canFlush := c.Writer.(http.Flusher)

	// Determine the display path (the URL path the user sees)
	displayPath := relativePath
	if displayPath == "" || displayPath == "/" {
		displayPath = "/"
	}

	// Write HTML header
	writeDirectoryHeader(c.Writer, displayPath)
	if canFlush {
		flusher.Flush()
	}

	// Read directory entries
	dirPath := normalizedPath
	if dirPath == "" {
		dirPath = "."
	}

	// Open directory
	dir, err := root.Open(dirPath)
	if err != nil {
		writeDirectoryError(c.Writer, "Failed to open directory", err)
		writeDirectoryFooter(c.Writer)
		return
	}
	defer dir.Close()

	// Read entries in batches to avoid blocking on huge directories
	const batchSize = 100
	var allEntries []os.DirEntry

	for {
		entries, err := dir.ReadDir(batchSize)
		if len(entries) > 0 {
			allEntries = append(allEntries, entries...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			writeDirectoryError(c.Writer, "Failed to read directory", err)
			break
		}
	}

	// Sort entries: directories first, then files, alphabetically within each group
	sort.Slice(allEntries, func(i, j int) bool {
		iIsDir := allEntries[i].IsDir()
		jIsDir := allEntries[j].IsDir()
		if iIsDir != jIsDir {
			return iIsDir // directories come first
		}
		return allEntries[i].Name() < allEntries[j].Name()
	})

	// Write parent directory link if not at root
	if relativePath != "" && relativePath != "/" {
		// Strip trailing slash before computing parent directory
		cleanPath := strings.TrimSuffix(relativePath, "/")
		parentPath := path.Dir(cleanPath)
		if parentPath == "." {
			parentPath = "/"
		}
		writeDirectoryEntry(c.Writer, parentPath, "..", true, 0, time.Time{})
	}

	// Write each entry
	entryCount := 0
	for _, entry := range allEntries {
		info, err := entry.Info()
		if err != nil {
			continue // Skip entries we can't stat
		}

		name := entry.Name()
		isDir := entry.IsDir()
		size := info.Size()
		modTime := info.ModTime()

		// Build the URL path for this entry
		entryPath := path.Join(relativePath, name)
		if isDir {
			entryPath += "/"
		}

		writeDirectoryEntry(c.Writer, entryPath, name, isDir, size, modTime)
		entryCount++

		// Flush periodically to stream large directories
		if canFlush && entryCount%batchSize == 0 {
			flusher.Flush()
		}
	}

	writeDirectoryFooter(c.Writer)
	if canFlush {
		flusher.Flush()
	}
}

// writeDirectoryHeader writes the HTML header for directory listing
func writeDirectoryHeader(w io.Writer, displayPath string) {
	escapedPath := html.EscapeString(displayPath)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Index of %s</title>
<style>
:root {
  --bg-color: #f8f9fa;
  --text-color: #212529;
  --link-color: #0d6efd;
  --border-color: #dee2e6;
  --header-bg: #e9ecef;
  --row-hover: #f1f3f5;
  --dir-color: #0d6efd;
  --file-color: #495057;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: 'Poppins', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg-color);
  color: var(--text-color);
  line-height: 1.6;
  padding: 20px;
}
.container {
  max-width: 1200px;
  margin: 0 auto;
  background: white;
  border-radius: 8px;
  box-shadow: 0 1px 3px rgba(0,0,0,0.1);
  overflow: hidden;
}
header {
  background: linear-gradient(135deg, #0d6efd 0%%, #0a58ca 100%%);
  color: white;
  padding: 20px 24px;
}
header h1 {
  font-size: 1.25rem;
  font-weight: 500;
  word-break: break-all;
}
header .pelican-badge {
  font-size: 0.75rem;
  opacity: 0.8;
  margin-top: 4px;
}
table {
  width: 100%%;
  border-collapse: collapse;
}
th, td {
  text-align: left;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border-color);
}
th {
  background: var(--header-bg);
  font-weight: 600;
  font-size: 0.875rem;
  color: #495057;
}
tr:hover td {
  background: var(--row-hover);
}
.name { width: 50%%; }
.size { width: 15%%; text-align: right; }
.modified { width: 35%%; }
a {
  color: var(--link-color);
  text-decoration: none;
}
a:hover { text-decoration: underline; }
.icon {
  display: inline-block;
  width: 20px;
  margin-right: 8px;
  text-align: center;
}
.dir .icon::before { content: "📁"; }
.file .icon::before { content: "📄"; }
.parent .icon::before { content: "⬆️"; }
footer {
  padding: 16px 24px;
  text-align: center;
  font-size: 0.75rem;
  color: #6c757d;
  border-top: 1px solid var(--border-color);
}
@media (max-width: 600px) {
  .modified { display: none; }
  .name { width: 70%%; }
  .size { width: 30%%; }
  th, td { padding: 10px 12px; }
}
</style>
</head>
<body>
<div class="container">
<header>
<h1>Index of %s</h1>
<div class="pelican-badge">Pelican Origin</div>
</header>
<table>
<thead>
<tr><th class="name">Name</th><th class="size">Size</th><th class="modified">Modified</th></tr>
</thead>
<tbody>
`, escapedPath, escapedPath)
}

// writeDirectoryEntry writes a single directory entry row
func writeDirectoryEntry(w io.Writer, href, name string, isDir bool, size int64, modTime time.Time) {
	escapedName := html.EscapeString(name)
	escapedHref := html.EscapeString(href)

	var class, sizeStr, modTimeStr string
	if name == ".." {
		class = "parent"
		sizeStr = "-"
		modTimeStr = "-"
	} else if isDir {
		class = "dir"
		escapedName += "/"
		sizeStr = "-"
		if !modTime.IsZero() {
			modTimeStr = modTime.Format("2006-01-02 15:04:05")
		} else {
			modTimeStr = "-"
		}
	} else {
		class = "file"
		sizeStr = formatSize(size)
		if !modTime.IsZero() {
			modTimeStr = modTime.Format("2006-01-02 15:04:05")
		} else {
			modTimeStr = "-"
		}
	}

	fmt.Fprintf(w, `<tr class="%s"><td class="name"><span class="icon"></span><a href="%s">%s</a></td><td class="size">%s</td><td class="modified">%s</td></tr>
`, class, escapedHref, escapedName, sizeStr, modTimeStr)
}

// writeDirectoryError writes an error message row
func writeDirectoryError(w io.Writer, msg string, err error) {
	fmt.Fprintf(w, `<tr><td colspan="3" style="color: #dc3545;">%s: %s</td></tr>
`, html.EscapeString(msg), html.EscapeString(err.Error()))
}

// writeDirectoryFooter writes the HTML footer
func writeDirectoryFooter(w io.Writer) {
	fmt.Fprint(w, `</tbody>
</table>
<footer>Powered by Pelican Platform</footer>
</div>
</body>
</html>
`)
}

// formatSize formats a file size in human-readable form
func formatSize(size int64) string {
	const (
		_        = iota
		KB int64 = 1 << (10 * iota)
		MB
		GB
		TB
	)
	switch {
	case size >= TB:
		return fmt.Sprintf("%.1f TB", float64(size)/float64(TB))
	case size >= GB:
		return fmt.Sprintf("%.1f GB", float64(size)/float64(GB))
	case size >= MB:
		return fmt.Sprintf("%.1f MB", float64(size)/float64(MB))
	case size >= KB:
		return fmt.Sprintf("%.1f KB", float64(size)/float64(KB))
	default:
		return fmt.Sprintf("%d B", size)
	}
}

// storageCacheRefusal says why the origin's storage cache must not sit in
// front of an export, or "" if it may.
func storageCacheRefusal(storageType server_structs.OriginStorageType, a *server_utils.OriginExportArchive) string {
	switch {
	case server_utils.ArchiveUsesTapeREST(storageType, a):
		// A cache fill reads the upstream, which a read of a nearline
		// object must never do.
		return "its archive is the upstream's own"
	case a != nil && storageType == server_structs.OriginStoragePlugin:
		// The plugin holds the archive's online copies and reports each
		// object's locality as it opens it.  A copy in the cache would
		// be served without that report, so a client would not learn an
		// object had gone nearline, and would outlive the pins and
		// releases that govern the plugin's copies.
		return "its storage plugin holds the archive's online copies"
	}
	return ""
}

// storageCacheBackendID names the storage an export reads, for the storage
// cache's scope (see storageCache.newLayer).  It must change whenever the
// bytes a given object path resolves to may change, and must not change
// otherwise: a new identity orphans every copy made under the old one.
func storageCacheBackendID(storageType server_structs.OriginStorageType, export server_utils.OriginExport) string {
	if storageType == server_structs.OriginStoragePlugin {
		// The plugin decides what a path means, so it is identified by how
		// it is reached.  An origin-run plugin's socket is in a new
		// temporary directory each time the origin starts, so it is
		// identified by its command line instead.
		how := "socket\x00" + param.Origin_StoragePluginSocket.GetString()
		if argv := param.Origin_StoragePluginCommand.GetStringSlice(); len(argv) > 0 {
			how = "command\x00" + strings.Join(argv, "\x00")
		}
		return fmt.Sprintf("%s\x00%s\x00%s", storageType, export.StoragePrefix, how)
	}
	if storageType == server_structs.OriginStorageSSH {
		// The same path on another host, or as another account, is other
		// storage.
		return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", storageType, export.StoragePrefix,
			param.Origin_SSH_Host.GetString(), param.Origin_SSH_Port.GetInt(), param.Origin_SSH_User.GetString())
	}
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s", storageType, export.StoragePrefix,
		param.Origin_S3ServiceUrl.GetString()+param.Origin_HttpServiceUrl.GetString(),
		export.S3Bucket+export.GlobusCollectionID)
}
