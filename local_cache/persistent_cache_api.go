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

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

// requestLogger builds a structured logrus entry for an incoming HTTP
// request.  It always includes method and path; the request ID
// (X-Pelican-JobId) is added when present.

func requestLogger(r *http.Request, objectPath string) *log.Entry {
	entry := log.WithFields(log.Fields{
		"method": r.Method,
		"path":   objectPath,
	})
	if reqId := r.Header.Get("X-Pelican-JobId"); reqId != "" {
		entry = entry.WithField("reqId", reqId)
	}
	return entry
}

// formatDigestHeader formats a slice of Checksum values as an RFC 3230
// Digest header value.  If there are no checksums, it returns an empty string.
// Example output: "md5=rL0Y20zC+Fzt72VPzMSk2A==, crc32c=abcd1234"
func formatDigestHeader(checksums []Checksum) string {
	return FormatDigestHeader(checksums)
}

// isConnectionError checks if an error is a connection error (reset, refused, etc.)
// that should be treated as a gateway timeout
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	// Check for common connection error patterns
	return strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "no route to host") ||
		strings.Contains(errStr, "i/o timeout")
}

// trailerWriter wraps http.ResponseWriter to track write errors for trailer support.
// When sendTrailer is true, it suppresses the Content-Length header that
// http.ServeContent sets.  Without Content-Length, Go's HTTP server uses
// chunked transfer-encoding, which is required for HTTP/1.1 trailers.
type trailerWriter struct {
	http.ResponseWriter
	writeErr     *error
	sendTrailer  bool
	bytesWritten int64
}

func (tw *trailerWriter) Header() http.Header {
	return tw.ResponseWriter.Header()
}

func (tw *trailerWriter) WriteHeader(code int) {
	if tw.sendTrailer {
		// Remove Content-Length to force chunked transfer-encoding,
		// which is required for HTTP/1.1 trailers.
		tw.ResponseWriter.Header().Del("Content-Length")
	}
	tw.ResponseWriter.WriteHeader(code)
}

func (tw *trailerWriter) Write(p []byte) (int, error) {
	n, err := tw.ResponseWriter.Write(p)
	tw.bytesWritten += int64(n)
	if err != nil && *tw.writeErr == nil {
		*tw.writeErr = err
	}
	return n, err
}

// Unwrap exposes the underlying ResponseWriter so that Go's HTTP server can
// discover optional interfaces (http.Flusher, http.Hijacker, etc.) even
// when the writer is wrapped.
func (tw *trailerWriter) Unwrap() http.ResponseWriter {
	return tw.ResponseWriter
}

// errorTrackingReader wraps an io.ReadSeeker and records the first read error.
// This is needed because http.ServeContent uses io.CopyN internally and
// discards the return value, so read-side errors (e.g. AES-GCM authentication
// failures from corrupted data) are silently lost.  By wrapping the reader we
// can surface these errors in the X-Transfer-Status trailer.
type errorTrackingReader struct {
	io.ReadSeeker
	readErr *error
}

func (etr *errorTrackingReader) Read(p []byte) (int, error) {
	n, err := etr.ReadSeeker.Read(p)
	if err != nil && err != io.EOF && *etr.readErr == nil {
		*etr.readErr = err
	}
	return n, err
}

// retryAfterValue returns the whole-seconds Retry-After header value
// advertised on shed (429) responses, from Cache.Throttle.RetryAfter.
// Unset or non-positive values fall back to 60 seconds.
func retryAfterValue() string {
	d := param.Cache_Throttle_RetryAfter.GetDuration()
	if d <= 0 {
		d = 60 * time.Second
	}
	secs := int64((d + time.Second - 1) / time.Second)
	return strconv.FormatInt(secs, 10)
}

// onlyThrottled reports whether err represents throttling and nothing else.
//
// A download accumulates one error per object server it tried
// (client.TransferErrors implements Unwrap() []error), so a plain
// errors.Is(err, ErrTooManyRequests) is true when *any* single attempt was
// shed. Answering 429 on that basis would let one throttled origin mask a
// definitive answer from another: a namespace served by origins A and B where
// A returns 404 and B is throttled would be reported to the client as "retry
// later", and it would retry forever for an object that does not exist. Only
// take the throttle path when there is no more specific failure to report.
//
// Note this only helps where the errors are actually accumulated. statHttp
// keeps just the first error across its endpoints rather than building a
// multi-error, so on the HEAD/stat path a throttle from whichever endpoint
// answered first still hides another endpoint's not-found. Fixing that means
// changing how stat aggregates, not how the result is classified here.
func onlyThrottled(err error) bool {
	if err == nil {
		return false
	}
	// Walk down the single-error wrappers looking for an accumulator. The
	// chain can be several links long -- github.com/pkg/errors.Wrap alone adds
	// two -- so this has to loop rather than peek one level down, or a wrapped
	// accumulator would collapse into the errors.Is below and lose the
	// per-attempt detail this function exists to inspect.
	for cur := err; cur != nil; {
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			children := multi.Unwrap()
			if len(children) == 0 {
				return false
			}
			for _, child := range children {
				if !onlyThrottled(child) {
					return false
				}
			}
			return true
		}
		single, ok := cur.(interface{ Unwrap() error })
		if !ok {
			break
		}
		cur = single.Unwrap()
	}
	return errors.Is(err, client.ErrTooManyRequests)
}

// anyAttemptNotFound reports whether any attempt in err definitively found the
// object missing.
//
// errors.As stops at the first PelicanError in tree order, which for an
// accumulator is whatever the first object server happened to return. When one
// origin was throttled and another answered "not found", that ordering decides
// whether the client is told 404 or something far less useful, so the
// definitive answer is searched for explicitly instead.
//
// This only ranks not-found above the *unclassified* remainder. A status code
// relayed from upstream, and an authorization failure, still win: they say
// something about the object that a sibling's 404 does not.
func anyAttemptNotFound(err error) bool {
	for cur := err; cur != nil; {
		if pe, ok := cur.(*error_codes.PelicanError); ok && pe.Code() == fileNotFoundErrorCode {
			return true
		}
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range multi.Unwrap() {
				if anyAttemptNotFound(child) {
					return true
				}
			}
			return false
		}
		single, ok := cur.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		cur = single.Unwrap()
	}
	return false
}

// fileNotFoundErrorCode is error_codes' Specification.FileNotFound.
const fileNotFoundErrorCode = 5011

// validShedReason returns reason if it is one of the known shed reasons, and
// the generic "too_many_requests" otherwise.
//
// The value is written to the machine-parseable "error" field of a 429 body,
// so it must come from a fixed vocabulary. Callers can reach here holding a
// reason that arrived from an upstream server, and an arbitrary string echoed
// to a client would flow onward into its logs and job ads.
func validShedReason(reason string) string {
	switch client.ShedReason(reason) {
	case client.ShedOriginUnresponsive, client.ShedOriginSlow, client.ShedCacheOverloaded:
		return reason
	}
	return "too_many_requests"
}

// handleError writes a structured JSON error response based on the error type.
// The reqLog entry carries request-scoped fields (method, path, reqId) so that
// every log line emitted here is correlated with the original request.
//
// objectPath names what was asked for, so that a refusal can carry the token
// hints for its namespace (see authConfig.SetTokenHintHeaders).
func (pc *PersistentCache) handleError(w http.ResponseWriter, getErr error, objectPath string, sendTrailer bool, reqLog *log.Entry) {
	// writeJSON is a small helper that sends a JSON object with "error" and
	// "detail" keys.  It sets Content-Type before WriteHeader so Go does
	// not fall back to content-sniffing.
	writeJSON := func(status int, errCode, detail string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		resp, _ := json.Marshal(map[string]string{
			"error":  errCode,
			"detail": detail,
		})
		if _, err := w.Write(resp); err != nil {
			reqLog.Errorln("Failed to write error response to client:", err)
		}
	}

	var authErr *AuthorizationError
	if errors.As(getErr, &authErr) {
		reqLog.WithField("reason", authErr.Reason).Warn("Authorization denied")
		pc.ac.SetTokenHintHeaders(w.Header(), objectPath)
		writeJSON(http.StatusForbidden, "authorization_denied", authErr.Reason)
		return
	} else if errors.Is(getErr, authorizationDenied) {
		// Fallback for the plain sentinel (shouldn't happen with new code paths).
		reqLog.Warn("Authorization denied (no detail available)")
		pc.ac.SetTokenHintHeaders(w.Header(), objectPath)
		writeJSON(http.StatusForbidden, "authorization_denied", "authorization denied")
		return
	} else if errors.Is(getErr, context.DeadlineExceeded) {
		reqLog.Warn("Upstream response timeout")
		writeJSON(http.StatusGatewayTimeout, "upstream_timeout", "upstream response timeout")
		return
	} else if onlyThrottled(getErr) {
		// Either the cache's own fair scheduler refused to admit this
		// upstream fetch (SchedulerRejection), or the upstream server
		// answered the fetch with a 429 of its own (CacheThrottleError).
		// Ask the client to retry after a moment, and surface the specific
		// reason so the client can distinguish an unresponsive origin from a
		// merely-slow one or a cache-wide overload.  The "error" field is the
		// machine-parseable reason; the client maps it to a Pelican error code.
		errCode := "too_many_requests"
		var rej *client.SchedulerRejection
		var throttled *client.CacheThrottleError
		if errors.As(getErr, &rej) {
			errCode = validShedReason(string(rej.Reason))
		} else if errors.As(getErr, &throttled) && throttled.Reason != "" {
			// This reason originated at whatever upstream answered our fetch.
			// It is validated where the response is parsed, but it reaches here
			// through an exported field on an exported type, so re-check it
			// rather than trusting a caller elsewhere to have done so: it is
			// about to be echoed to a client as a machine-parseable value.
			errCode = validShedReason(throttled.Reason)
		}
		reqLog.Warnf("Rejecting fetch with 429 (%s): %v", errCode, getErr)
		w.Header().Set("Retry-After", retryAfterValue())
		writeJSON(http.StatusTooManyRequests, errCode, getErr.Error())
		return
	}

	status, errCode, detail := classifyFetchError(getErr)
	if status == http.StatusNotFound {
		// The origin answered definitively that the object does not exist;
		// that is the requester's problem, not the cache's.
		reqLog.Infoln("Object not found upstream:", getErr)
	} else {
		reqLog.Errorln("Failed to get file from cache:", getErr)
	}
	writeJSON(status, errCode, detail)
}

// classifyFetchError maps an error from fetching an object to the status,
// machine-parseable code and detail of the response the requester gets.
func classifyFetchError(getErr error) (status int, errCode, detail string) {
	var sce *client.StatusCodeError
	var pe *error_codes.PelicanError
	var netErr net.Error
	if errors.As(getErr, &sce) {
		code := int(*sce)
		return code, http.StatusText(code), getErr.Error()
	} else if errors.As(getErr, &pe) {
		// Map Pelican error codes to HTTP status codes
		switch {
		case pe.Code()/1000 == 4: // Authorization family (4000, 4010, ...)
			// Ranked above not-found: "you may not read this" is actionable
			// (refresh a credential) and, unlike a sibling's 404, does not
			// claim the object is absent.
			return http.StatusForbidden, "authorization_denied", getErr.Error()
		case pe.Code() == fileNotFoundErrorCode || anyAttemptNotFound(getErr):
			// A definitive "the object is not here" from any attempt beats a
			// sibling attempt's transient failure, whichever one errors.As
			// happened to reach first. Without the second test, a throttle
			// recorded ahead of the not-found decides the response and the
			// client is told to come back for an object that will never exist.
			return http.StatusNotFound, "not_found", getErr.Error()
		default:
			return http.StatusInternalServerError, "internal_error", getErr.Error()
		}
	} else if errors.As(getErr, &netErr) && netErr.Timeout() {
		return http.StatusGatewayTimeout, "upstream_timeout", "upstream timeout"
	} else if isConnectionError(getErr) {
		return http.StatusGatewayTimeout, "upstream_connection_error", "upstream connection error"
	} else {
		return http.StatusInternalServerError, "internal_error", "unexpected internal error"
	}
}

// ifRangeHolds reports whether a request's If-Range precondition, if any,
// holds for the cached object, as http.ServeContent judges it: a strong
// entity tag equal to the object's, or a date equal to its modification time
// (to the second).  When it does not, ServeContent ignores the Range header
// and sends the whole object.
func ifRangeHolds(r *http.Request, meta *CacheMetadata) bool {
	ir := r.Header.Get("If-Range")
	if ir == "" {
		return true
	}
	if strings.HasPrefix(ir, `"`) || strings.HasPrefix(ir, "W/") {
		return !strings.HasPrefix(ir, "W/") && !strings.HasPrefix(meta.ETag, "W/") && ir == meta.ETag
	}
	t, err := http.ParseTime(ir)
	return err == nil && !meta.LastModified.IsZero() && meta.LastModified.Truncate(time.Second).Equal(t)
}

// requestOnlyIfCached returns true when the client indicates it only wants a
// stored (cached) response.  This is signalled by the standard
// Cache-Control: only-if-cached directive (RFC 7234 §5.2.1.7) or by the
// legacy X-Pelican-NoDownload: true header.
func requestOnlyIfCached(r *http.Request) bool {
	if r.Header.Get("X-Pelican-NoDownload") == "true" {
		return true
	}
	for _, v := range r.Header.Values("Cache-Control") {
		for _, dir := range strings.Split(v, ",") {
			if strings.TrimSpace(dir) == "only-if-cached" {
				return true
			}
		}
	}
	return false
}

// serveObject is the shared request handler for both the Unix-socket listener
// and the Gin-based cache endpoint.  It handles GET, HEAD, and PROPFIND
// requests for cached objects including:
//   - Authorization checking
//   - X-Transfer-Status trailer support
//   - X-Pelican-Timeout request timeout
//   - HEAD: stat-only (never downloads); with Cache-Control: only-if-cached returns 504 on miss
//   - If-None-Match / ETag conditional responses (304)
//   - Cache-Control / Age response headers from stored metadata
//   - No-store streaming (io.Copy) for non-seekable responses
//   - Range requests via http.ServeContent for seekable responses
func (pc *PersistentCache) serveObject(w http.ResponseWriter, r *http.Request) {
	// Every response from here carries object bytes the cache did not author
	// and whose type it does not know: the origin's Content-Type is not
	// recorded anywhere, so the stored path (http.ServeContent) types the
	// object by its extension or by sniffing, either of which makes a .html
	// or .svg a document. This handler is mounted on the same Gin engine as
	// the web UI, so that document would run on the origin holding the admin
	// session cookie. nosniff alone does not stop that, since the type is
	// declared; the sandbox policy does. Set once here, before any branch
	// writes, so it covers GET, HEAD, and PROPFIND on both listeners.
	utils.SetUntrustedContentHeaders(w.Header())

	authzHeader := r.Header.Get("Authorization")
	bearerToken := ""
	if strings.HasPrefix(authzHeader, "Bearer ") {
		bearerToken = authzHeader[7:] // len("Bearer ") == 7
	}
	// Fall back to the ?authz query parameter. The director's redirect
	// passes the client token this way so it survives the 307 redirect
	// (browsers and many HTTP clients strip the Authorization header on
	// cross-origin redirects).
	if bearerToken == "" {
		if authzQuery := r.URL.Query().Get("authz"); authzQuery != "" {
			bearerToken = strings.TrimPrefix(authzQuery, "Bearer ")
		}
	}
	objectPath := path.Clean(r.URL.Path)

	// Extract client request ID for end-to-end tracing.  The same ID is
	// forwarded to the origin on cache-miss fetches and proxy requests.
	requestId := r.Header.Get("X-Pelican-JobId")
	reqLog := requestLogger(r, objectPath)
	startTime := time.Now()

	// Handle PROPFIND requests.
	// Depth: 1 → always proxy to origin (directory listing).
	// Depth: 0 (or unset) → if the object is cached, synthesize the
	// response from local metadata instead of hitting the origin.
	if r.Method == "PROPFIND" {
		depth := r.Header.Get("Depth")
		if depth != "1" {
			// Try to answer from cache metadata (implies it's a file,
			// not a directory, because only files get cached).
			if served := pc.servePropfindFromCache(w, r, objectPath, bearerToken); served {
				return
			}
		}
		// Fall through to proxy if the object is not cached or Depth is 1.
		pc.proxyPropfind(w, r, objectPath, bearerToken)
		return
	}

	// Handle write-through requests (PUT, DELETE) - proxy to origin
	if r.Method == "PUT" || r.Method == "DELETE" {
		pc.proxyWrite(w, r, objectPath, bearerToken)
		return
	}

	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	transferStatusStr := r.Header.Get("X-Transfer-Status")
	sendTrailer := false
	if transferStatusStr == "true" {
		// HTTP/2 natively supports trailers; HTTP/1.1 requires TE: trailers.
		if r.ProtoMajor >= 2 {
			sendTrailer = true
			w.Header().Set("Trailer", "X-Transfer-Status")
		} else {
			for _, encoding := range r.Header.Values("TE") {
				if encoding == "trailers" {
					sendTrailer = true
					w.Header().Set("Trailer", "X-Transfer-Status")
					break
				}
			}
		}
	}

	var headerTimeout time.Duration
	timeoutStr := r.Header.Get("X-Pelican-Timeout")
	if timeoutStr != "" {
		if ht, parseErr := time.ParseDuration(timeoutStr); parseErr != nil {
			reqLog.Debugln("Invalid X-Pelican-Timeout value:", timeoutStr)
		} else {
			// Reduce the client's timeout to leave headroom for response
			// framing.  The cache must finish before the client gives up.
			if ht < 1000*time.Millisecond {
				headerTimeout = ht / 2
			} else {
				headerTimeout = ht - 1000*time.Millisecond
			}
		}
	}
	if headerTimeout > 0 {
		reqLog.WithField("headerTimeout", headerTimeout.String()).Debug("Applying client header timeout")
	}

	// Handle HEAD requests: never trigger a download.
	// With only-if-cached: return 504 on cache miss (RFC 7234 §5.2.1.7).
	// Without: query the origin for size if not cached.
	if r.Method == "HEAD" {
		if requestOnlyIfCached(r) {
			size, statErr := pc.StatCachedOnly(objectPath, bearerToken)
			if errors.Is(statErr, ErrNotCached) {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			} else if statErr != nil {
				pc.handleError(w, statErr, objectPath, sendTrailer, reqLog)
				return
			}
			w.Header().Set("Content-Length", strconv.FormatUint(size, 10))
			w.Header().Set("Accept-Ranges", "bytes")
			w.WriteHeader(http.StatusOK)
			return
		}

		// Plain HEAD — stat only, no download.
		result, headErr := pc.HeadObject(objectPath, bearerToken)
		if headErr != nil {
			pc.handleError(w, headErr, objectPath, sendTrailer, reqLog)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(result.ContentLength, 10))
		w.Header().Set("Accept-Ranges", "bytes")
		// Relay checksums as an RFC 3230 Digest header so clients can verify
		// downloads -- they fetch checksums via HEAD. This applies whether the
		// object is cached (checksums from metadata) or not (checksums from the
		// origin's stat response); without it a client's WithRequireChecksum
		// download through the cache has nothing to verify against.
		if digest := formatDigestHeader(result.Checksums); digest != "" {
			w.Header().Set("Digest", digest)
		}
		if result.Meta != nil {
			if result.Meta.ETag != "" {
				w.Header().Set("ETag", result.Meta.ETag)
			}
			w.Header().Set("Cache-Control", result.Meta.ResponseCacheControl())
			if !result.Meta.Completed.IsZero() {
				age := int(time.Since(result.Meta.Completed).Seconds())
				if age >= 0 {
					w.Header().Set("Age", strconv.Itoa(age))
				}
			}
		} else {
			w.Header().Set("Cache-Control", "no-cache, must-revalidate")
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Handle Cache-Control: only-if-cached for GET requests (RFC 7234 §5.2.1.7).
	// Return the cached object if present, or 504 Gateway Timeout if not.
	if requestOnlyIfCached(r) {
		size, statErr := pc.StatCachedOnly(objectPath, bearerToken)
		if errors.Is(statErr, ErrNotCached) {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		} else if statErr != nil {
			pc.handleError(w, statErr, objectPath, sendTrailer, reqLog)
			return
		}
		// Object is cached — fall through to the normal GET path which will
		// serve it from cache without contacting the origin.
		_ = size
	}

	// Objects tiered to a tiering target are served by redirecting the
	// client to a pre-signed bucket URL (unless disabled).  Presigned URLs
	// are self-authenticating; the client's bearer token is dropped on the
	// cross-host hop, which is exactly what we want.
	if pc.tryTierRedirect(w, r, objectPath, bearerToken, reqLog, startTime) {
		return
	}

	// Get seekable reader for the object (handles on-demand fetching).
	// When the client sent a Range header, tell the cache so that on a
	// miss it can use a lightweight HEAD + on-demand block fetch instead
	// of a full sequential download from the origin.
	//
	// The timeout is NOT placed on the context given to GetSeekableReader
	// because a context cancellation would abort the background download
	// to the origin.  Instead, we race GetSeekableReader against a timer
	// so only the *waiter* gives up while the download continues.
	type readerResult struct {
		reader *SeekableReader
		meta   *CacheMetadata
		err    error
	}
	resCh := make(chan readerResult, 1)
	go func() {
		// Build a context carrying the client's request ID so the
		// download path can propagate it to the origin via
		// X-Pelican-JobId.  We deliberately do NOT derive from
		// r.Context() because the reader outlives the HTTP handler
		// when the background download continues.
		dlCtx := context.Background()
		if requestId != "" {
			dlCtx = client.ContextWithRequestId(dlCtx, requestId)
		}
		// Same reason as the request ID: this context is not derived from
		// r.Context(), so anything the request carries has to be re-attached
		// explicitly or lot attribution falls back to the primary federation.
		dlCtx = WithFederationHost(dlCtx, FederationHostFrom(r.Context()))
		rd, md, err := pc.GetSeekableReader(dlCtx, objectPath, bearerToken, r.Header.Get("Range") != "")
		resCh <- readerResult{rd, md, err}
	}()

	var reader *SeekableReader
	var meta *CacheMetadata
	var getErr error
	if headerTimeout > 0 {
		timer := time.NewTimer(headerTimeout)
		defer timer.Stop()
		select {
		case res := <-resCh:
			reader, meta, getErr = res.reader, res.meta, res.err
		case <-timer.C:
			// Client timeout expired.  The download continues in the
			// background; close the reader if/when it eventually arrives.
			go func() {
				res := <-resCh
				if res.reader != nil {
					res.reader.Close()
				}
			}()
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
	} else {
		res := <-resCh
		reader, meta, getErr = res.reader, res.meta, res.err
	}
	if getErr != nil {
		pc.handleError(w, getErr, objectPath, sendTrailer, reqLog)
		return
	}
	defer reader.Close()
	// The reader was made under a context that outlives this request,
	// because a miss's download must; but http.ServeContent reads it
	// through io.Reader, so its reads take this request's context from the
	// reader.  When the client goes, a read waiting for a block from a
	// stalled download or fill gives up, the reader is closed and detaches
	// from the object, and the transfer can go idle.
	if reader.RangeReader != nil {
		reader.SetReadContext(r.Context())
	}

	// The reader covers the whole object, and http.ServeContent seeks it to
	// each range requested; tell it the ranges, so that reading a few bytes
	// of a partly cached object does not start a fill of all the rest.  When
	// an If-Range precondition fails, ServeContent sends the whole object,
	// so the whole object is what may be filled.
	if rangeHeader := r.Header.Get("Range"); rangeHeader != "" && meta != nil && reader.RangeReader != nil && ifRangeHolds(r, meta) {
		ranges, err := ParseRangeHeader(rangeHeader, meta.ContentLength)
		if err != nil {
			ranges = nil // a malformed range starts no fills
		}
		reader.LimitFill(ranges)
	}

	// Set cache-related headers from metadata
	if meta != nil {
		// Set Age header (time since object was cached)
		if !meta.Completed.IsZero() {
			age := int(time.Since(meta.Completed).Seconds())
			if age >= 0 {
				w.Header().Set("Age", strconv.Itoa(age))
			}
		}

		// Set ETag header if available
		if meta.ETag != "" {
			w.Header().Set("ETag", meta.ETag)
		}

		// Set Digest header with checksums if available (RFC 3230)
		if digest := formatDigestHeader(meta.Checksums); digest != "" {
			w.Header().Set("Digest", digest)
		}

		// Handle If-None-Match conditional request (http.ServeContent doesn't handle this)
		if meta.ETag != "" {
			ifNoneMatch := r.Header.Get("If-None-Match")
			if ifNoneMatch != "" {
				// Parse If-None-Match header (may contain multiple ETags)
				for _, match := range strings.Split(ifNoneMatch, ",") {
					match = strings.TrimSpace(match)
					if match == "*" || match == meta.ETag {
						// ETag matches, return 304 Not Modified
						w.Header().Set("Cache-Control", meta.ResponseCacheControl())
						w.WriteHeader(http.StatusNotModified)
						reqLog.WithFields(log.Fields{
							"status":   304,
							"cache":    "hit",
							"duration": time.Since(startTime).Round(time.Millisecond).String(),
						}).Info("Request complete")
						return
					}
				}
			}
		}
		w.Header().Set("Cache-Control", meta.ResponseCacheControl())
	} else {
		w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	}

	// For no-store streaming responses the reader is not seekable, so we
	// cannot use http.ServeContent (which calls Seek).  Stream directly
	// with io.Copy and set the response headers manually.
	if reader.IsNoStore() {
		contentLen := reader.ContentLength()
		if contentLen > 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(contentLen, 10))
		}
		w.Header().Set("Accept-Ranges", "none")
		// The stored path gets its content type from http.ServeContent; this
		// path has to say so itself. Without it net/http sniffs the body, and
		// an origin's directory listing -- the reason this path exists -- is
		// HTML, which would then be typed as such and run as a document on the
		// cache's own web origin. What the origin sent is not recorded, so the
		// honest answer is the opaque one.
		contentType := meta.ContentType
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)

		var writeErr error
		nServed, err := io.Copy(w, reader)
		if err != nil {
			writeErr = err
		}
		if sendTrailer {
			trailerVal := "200: OK"
			if writeErr != nil {
				trailerVal = fmt.Sprintf("%d: %s", 500, writeErr)
			}
			w.Header().Set("X-Transfer-Status", trailerVal)
		}
		pc.emitTransferMonitoring(r, objectPath, nServed, startTime, bearerToken)
		reqLog.WithFields(log.Fields{
			"status":   200,
			"cache":    "pass-through",
			"duration": time.Since(startTime).Round(time.Millisecond).String(),
		}).Info("Request complete")
		return
	}

	// Use http.ServeContent which handles:
	// - Range requests (bytes=start-end)
	// - If-Modified-Since conditional requests
	// - Content-Length, Content-Type detection
	// - Proper status codes (200, 206, 304, 416)
	// Note: It does NOT handle If-None-Match (ETag-based), which we handle above
	var modTime time.Time
	if meta != nil && !meta.LastModified.IsZero() {
		modTime = meta.LastModified
	}

	// Create wrappers that track errors for trailer support.
	// - trailerWriter captures write-side errors (e.g. client disconnect)
	//   and suppresses Content-Length when sendTrailer is true so that
	//   Go uses chunked transfer-encoding (required for HTTP/1.1 trailers).
	// - errorTrackingReader captures read-side errors (e.g. AES-GCM
	//   authentication failure from corrupted data) that http.ServeContent
	//   would otherwise silently discard.
	var writeErr, readErr error
	wrappedWriter := &trailerWriter{
		ResponseWriter: w,
		writeErr:       &writeErr,
		sendTrailer:    sendTrailer,
	}
	wrappedReader := &errorTrackingReader{
		ReadSeeker: reader,
		readErr:    &readErr,
	}

	http.ServeContent(wrappedWriter, r, objectPath, modTime, wrappedReader)

	// After the body has streamed, surface any post-download verification
	// failure -- e.g. an origin/local checksum mismatch detected only after
	// the body fully arrives from the origin -- in the trailer.  This blocks
	// only for full-object reads (where the client was already waiting for
	// the whole download); for partial range reads it returns immediately so
	// a tiny range of a multi-GB object doesn't have to wait for the rest of
	// the backing fill to complete.  See RangeReader.WaitForCompletion.
	verifyErr := reader.WaitForCompletion(r.Context())

	if sendTrailer {
		trailerVal := "200: OK"
		if writeErr != nil {
			trailerVal = fmt.Sprintf("%d: %s", 500, writeErr)
		} else if readErr != nil {
			trailerVal = fmt.Sprintf("%d: %s", 500, readErr)
		} else if verifyErr != nil {
			trailerVal = fmt.Sprintf("%d: %s", 500, verifyErr)
		}
		w.Header().Set("X-Transfer-Status", trailerVal)
	}

	// Determine cache hit/miss from metadata: if the object was already
	// fully cached before this request started it's a hit; otherwise a miss
	// (the download was triggered on-demand).
	cacheStatus := "miss"
	if meta != nil && !meta.Completed.IsZero() && meta.Completed.Before(startTime) {
		cacheStatus = "hit"
	}
	pc.emitTransferMonitoring(r, objectPath, wrappedWriter.bytesWritten, startTime, bearerToken)
	reqLog.WithFields(log.Fields{
		"cache":    cacheStatus,
		"duration": time.Since(startTime).Round(time.Millisecond).String(),
	}).Info("Request complete")
}

// emitTransferMonitoring emits an XRootD-style monitoring record for a served
// GET, mirroring what the POSIXv2 origin emits.  It is a no-op when the
// monitoring shoveler is disabled or when no bytes were served (e.g. a 304).
// The packets flow to the shoveler's internal channel and on to the configured
// monitoring collectors.
func (pc *PersistentCache) emitTransferMonitoring(r *http.Request, objectPath string, bytesServed int64, start time.Time, bearerToken string) {
	if bytesServed <= 0 || !param.Shoveler_Enable.GetBool() {
		return
	}

	event := metrics.TransferEvent{
		Path:         objectPath,
		ReadBytes:    bytesServed,
		ReadOps:      1,
		ClientIP:     cacheClientIP(r),
		AuthProtocol: "https",
		UserAgent:    r.UserAgent(),
		Project:      utils.ExtractProjectFromUserAgent(r.Header.Values("User-Agent")),
		StartTime:    start,
		EndTime:      time.Now(),
	}

	// Best-effort user attribution from the (already-authorized) token.  The
	// token signature is not re-verified here; it is used only for monitoring.
	if bearerToken != "" {
		if tok, err := token.UnsafeParseClaims(bearerToken); err == nil {
			event.UserDN = tok.Subject()
			event.Issuer = tok.Issuer()
		}
	}

	metrics.EmitTransferEvent(event)
}

// cacheClientIP extracts the client IP from a request, preferring the
// X-Forwarded-For / X-Real-IP headers set by a fronting proxy and falling back
// to the connection's remote address.
func cacheClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if idx := strings.IndexByte(xff, ','); idx >= 0 {
			return strings.TrimSpace(xff[:idx])
		}
		return strings.TrimSpace(xff)
	}
	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		return strings.TrimSpace(xrip)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// servePropfindFromCache synthesizes a WebDAV multistatus response from
// cached metadata.  It returns true if the response was served, false if
// the object is not in the cache and the caller should fall through to
// proxyPropfind.
func (pc *PersistentCache) servePropfindFromCache(w http.ResponseWriter, r *http.Request, objectPath string, bearerToken string) bool {
	meta, err := pc.GetMetadata(objectPath, bearerToken)
	if err != nil || meta == nil {
		// Not cached (or auth failure) — let the caller proxy.
		return false
	}

	body := buildPropfindMultistatus(objectPath, meta)

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusMultiStatus)
	if _, err := w.Write(body); err != nil {
		log.Errorln("Failed to write PROPFIND response:", err)
	}
	return true
}

// writeXMLText writes s to buf as XML character data, escaping anything that
// would otherwise be read as markup.  xml.EscapeText can only fail when the
// writer fails, and a bytes.Buffer never does, so the error is logged rather
// than plumbed through the callers.
func writeXMLText(buf *bytes.Buffer, s string) {
	if err := xml.EscapeText(buf, []byte(s)); err != nil {
		log.Errorln("Failed to escape XML text for PROPFIND response:", err)
	}
}

// buildPropfindMultistatus renders the WebDAV multistatus body describing a
// single cached object.
//
// Every interpolated value is escaped rather than concatenated: the path comes
// from the client, and ContentType and ETag are copied verbatim from the
// upstream origin's response headers.  A hostile origin that answers with an
// ETag such as `</D:getetag><D:resourcetype><D:collection/></D:resourcetype>`
// would otherwise forge properties in a document the cache serves to its own
// clients under its own name — a forged resourcetype in particular now steers
// client behavior, since clients use it to decide whether a path is a
// collection.
func buildPropfindMultistatus(objectPath string, meta *CacheMetadata) []byte {
	// Format Last-Modified per RFC 7232 §2.2 / HTTP-date.
	var lastMod string
	if !meta.LastModified.IsZero() {
		lastMod = meta.LastModified.UTC().Format(http.TimeFormat)
	}

	// Build the multistatus XML body.
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	buf.WriteString("\n")
	buf.WriteString(`<D:multistatus xmlns:D="DAV:">`)
	buf.WriteString("\n  <D:response>\n    <D:href>")
	writeXMLText(&buf, objectPath)
	buf.WriteString("</D:href>\n    <D:propstat>\n      <D:prop>\n")
	buf.WriteString("        <D:resourcetype/>\n")
	if meta.ContentLength > 0 {
		fmt.Fprintf(&buf, "        <D:getcontentlength>%d</D:getcontentlength>\n", meta.ContentLength)
	}
	if lastMod != "" {
		buf.WriteString("        <D:getlastmodified>")
		writeXMLText(&buf, lastMod)
		buf.WriteString("</D:getlastmodified>\n")
	}
	if meta.ContentType != "" {
		buf.WriteString("        <D:getcontenttype>")
		writeXMLText(&buf, meta.ContentType)
		buf.WriteString("</D:getcontenttype>\n")
	}
	if meta.ETag != "" {
		buf.WriteString("        <D:getetag>")
		writeXMLText(&buf, meta.ETag)
		buf.WriteString("</D:getetag>\n")
	}
	buf.WriteString("      </D:prop>\n")
	buf.WriteString("      <D:status>HTTP/1.1 200 OK</D:status>\n")
	buf.WriteString("    </D:propstat>\n  </D:response>\n</D:multistatus>\n")

	return buf.Bytes()
}

// proxyPropfind forwards a PROPFIND request to the origin server.
// Directory listings are NOT cached; they always go to the origin.
func (pc *PersistentCache) proxyPropfind(w http.ResponseWriter, r *http.Request, objectPath string, bearerToken string) {
	reqLog := requestLogger(r, objectPath)

	// Check authorization
	if ok, reason := pc.ac.authorize(token_scopes.Wlcg_Storage_Read, objectPath, bearerToken); !ok {
		reqLog.WithField("reason", reason).Warn("PROPFIND authorization denied")
		w.Header().Set("Content-Type", "application/json")
		pc.ac.SetTokenHintHeaders(w.Header(), objectPath)
		w.WriteHeader(http.StatusForbidden)
		resp, _ := json.Marshal(map[string]string{"error": "authorization_denied", "reason": reason})
		if _, err := w.Write(resp); err != nil {
			reqLog.Errorln("Failed to write authorization denied to client")
		}
		return
	}

	// Build origin URL from director URL
	if pc.directorURL == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		if _, err := w.Write([]byte("Cache not configured")); err != nil {
			reqLog.Errorln("Failed to write service unavailable to client")
		}
		return
	}

	// Route through the director's origin endpoint so it redirects to the
	// origin without requiring the DirectReads capability.
	originURL := *pc.directorURL
	originURL.Path = path.Join("/api/v1.0/director/origin", objectPath)
	originURL.Scheme = "https"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Buffer the (small, XML) request body so it can be sent again: to the
	// origin after the director's redirect, and on a retry if the pooled
	// connection the request went out on turns out to have been closed.
	const maxPropfindBody = 1 << 20
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxPropfindBody+1))
	if err != nil {
		reqLog.Errorln("Failed to read PROPFIND request body:", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(reqBody) > maxPropfindBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	proxyReq, err := http.NewRequestWithContext(ctx, "PROPFIND", originURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		reqLog.Errorln("Failed to create PROPFIND request:", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Send the user's token to the director via Authorization header.
	// The federation token is added to the redirect URL (not the
	// director request) in CheckRedirect below.
	if bearerToken != "" {
		proxyReq.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	fedToken := pc.getFedToken()
	if depth := r.Header.Get("Depth"); depth != "" {
		proxyReq.Header.Set("Depth", depth)
	}
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		proxyReq.Header.Set("Content-Type", contentType)
	}
	if jobId := r.Header.Get("X-Pelican-JobId"); jobId != "" {
		proxyReq.Header.Set("X-Pelican-JobId", jobId)
	}

	// Make the request.  The director 307-redirects to the origin (a
	// different host), so Go's default redirect policy strips the
	// Authorization header.  Use a custom CheckRedirect that preserves it
	// and adds the federation token as access_token on the origin URL.
	httpClient := &http.Client{
		// PROPFIND is safe to resend on a stale pooled connection; see
		// utils.MarkRetryableIfSafe.
		Transport: utils.RetrySafeMethods(config.GetTransport()),
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if auth := via[0].Header.Get("Authorization"); auth != "" {
				req.Header.Set("Authorization", auth)
			}
			if jid := via[0].Header.Get("X-Pelican-JobId"); jid != "" {
				req.Header.Set("X-Pelican-JobId", jid)
			}
			if fedToken != "" {
				q := req.URL.Query()
				q.Set("access_token", fedToken)
				req.URL.RawQuery = q.Encode()
			}
			return nil
		},
	}

	resp, err := httpClient.Do(proxyReq)
	if err != nil {
		reqLog.Errorln("Failed to proxy PROPFIND request:", err)
		if isConnectionError(err) || errors.Is(err, context.DeadlineExceeded) {
			w.WriteHeader(http.StatusGatewayTimeout)
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	// Write status code
	w.WriteHeader(resp.StatusCode)

	// Copy response body
	if _, err := io.Copy(w, resp.Body); err != nil {
		reqLog.Debugln("Error copying PROPFIND response body:", err)
	}
}

// proxyWrite forwards a PUT or DELETE request to the origin server (write-through).
// On success, any locally-cached copy of the object is invalidated so that
// subsequent GETs retrieve the new version from the origin.
//
// NOTE: this function duplicates boilerplate that the client transfer engine
// (client.DoStat, client.DoPut, etc.) already handles: director discovery,
// 307 redirect following with auth header preservation, federation-token
// injection, and connection-error classification.  Switching to the transfer
// engine would eliminate ~80 lines of manual HTTP plumbing here and in
// proxyPropfind.  The trade-off is that proxyWrite needs cache-specific
// behavior the engine doesn't (yet) support: scope-aware authorization
// (storage.create vs storage.modify), streaming the origin's full response
// back to the caller (status + headers + body), and post-success cache
// invalidation with ETag-aware instance management.  Until the engine
// exposes hooks for those, the manual approach is the pragmatic choice.
func (pc *PersistentCache) proxyWrite(w http.ResponseWriter, r *http.Request, objectPath string, bearerToken string) {
	reqLog := requestLogger(r, objectPath)

	// Check authorization — PUT requires storage.create, DELETE requires storage.modify
	var requiredScope token_scopes.TokenScope
	if r.Method == "DELETE" {
		requiredScope = token_scopes.Wlcg_Storage_Modify
	} else {
		requiredScope = token_scopes.Wlcg_Storage_Create
	}
	if ok, reason := pc.ac.authorize(requiredScope, objectPath, bearerToken); !ok {
		reqLog.WithField("reason", reason).Warn("Write authorization denied")
		w.Header().Set("Content-Type", "application/json")
		pc.ac.SetTokenHintHeaders(w.Header(), objectPath)
		w.WriteHeader(http.StatusForbidden)
		resp, _ := json.Marshal(map[string]string{"error": "authorization_denied", "reason": reason})
		if _, err := w.Write(resp); err != nil {
			reqLog.Errorln("Failed to write authorization denied to client")
		}
		return
	}

	if pc.directorURL == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		if _, err := w.Write([]byte("Cache not configured")); err != nil {
			reqLog.Errorln("Failed to write service unavailable to client")
		}
		return
	}

	// Route through the director's origin endpoint so it redirects to the
	// origin without requiring the DirectReads capability.
	originURL := *pc.directorURL
	originURL.Path = path.Join("/api/v1.0/director/origin", objectPath)
	originURL.Scheme = "https"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Buffer the request body so that Go's http.Client can re-send it across
	// 307/308 redirects (the default redirect policy only re-sends bodies for
	// types that implement io.Seeker or have GetBody set, which r.Body does not).
	var bodyReader io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			reqLog.Errorln("Failed to read write-through request body:", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		bodyReader = bytes.NewReader(bodyBytes)
	}

	proxyReq, err := http.NewRequestWithContext(ctx, r.Method, originURL.String(), bodyReader)
	if err != nil {
		reqLog.Errorln("Failed to create write-through request:", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Send the user's token to the director via Authorization header.
	// The federation token is added to the redirect URL (not the
	// director request) in CheckRedirect below.
	if bearerToken != "" {
		proxyReq.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	fedToken := pc.getFedToken()
	if ct := r.Header.Get("Content-Type"); ct != "" {
		proxyReq.Header.Set("Content-Type", ct)
	}
	if cl := r.Header.Get("Content-Length"); cl != "" {
		proxyReq.Header.Set("Content-Length", cl)
	}
	// Forward checksum headers
	for _, hdr := range []string{"Digest", "Want-Digest", "Content-MD5"} {
		if v := r.Header.Get(hdr); v != "" {
			proxyReq.Header.Set(hdr, v)
		}
	}
	if jobId := r.Header.Get("X-Pelican-JobId"); jobId != "" {
		proxyReq.Header.Set("X-Pelican-JobId", jobId)
	}

	// The director 307-redirects to the origin (a different host), so Go's
	// default redirect policy strips the Authorization header.  Use a
	// custom CheckRedirect that preserves it and adds the federation
	// token as access_token on the origin URL.
	httpClient := &http.Client{
		Transport: config.GetTransport(),
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if auth := via[0].Header.Get("Authorization"); auth != "" {
				req.Header.Set("Authorization", auth)
			}
			if jid := via[0].Header.Get("X-Pelican-JobId"); jid != "" {
				req.Header.Set("X-Pelican-JobId", jid)
			}
			if fedToken != "" {
				q := req.URL.Query()
				q.Set("access_token", fedToken)
				req.URL.RawQuery = q.Encode()
			}
			return nil
		},
	}

	resp, err := httpClient.Do(proxyReq)
	if err != nil {
		reqLog.Errorln("Failed to proxy write-through request:", err)
		if isConnectionError(err) || errors.Is(err, context.DeadlineExceeded) {
			w.WriteHeader(http.StatusGatewayTimeout)
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()

	// On successful write, invalidate any cached version of this object.
	// This ensures subsequent GETs fetch the new version from the origin.
	// If the origin responded with an ETag, only the stale instance is
	// deleted and the ETag mapping is updated to point to the (future)
	// new instance; otherwise the entire ETag mapping is removed.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		pc.invalidateCachedObject(objectPath, resp.Header.Get("ETag"))
	}

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	w.WriteHeader(resp.StatusCode)

	if _, err := io.Copy(w, resp.Body); err != nil {
		reqLog.Debugln("Error copying write-through response body:", err)
	}
}

// invalidateCachedObject removes any locally-cached version of the given
// object path.  Called after a successful write-through PUT or DELETE so
// that subsequent GETs retrieve the new version from the origin.
//
// If newETag is non-empty (origin responded with an ETag after PUT), only
// the stale instance is deleted and the ETag mapping is updated to point
// at the new version.  If newETag is empty, the entire ETag mapping is
// removed so the next GET forces a fresh download.
func (pc *PersistentCache) invalidateCachedObject(objectPath, newETag string) {
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	// If there's an active download for this object, wait for it to finish
	// so that the ETag and metadata are committed before we try to delete.
	pc.activeDownloadsMu.RLock()
	dl, downloading := pc.activeDownloads[objectHash]
	pc.activeDownloadsMu.RUnlock()
	if downloading {
		log.Debugf("Waiting for active download of %s to complete before invalidation", objectPath)
		<-dl.completionDone
	}

	// Look up the latest ETag for this object
	oldETag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil || !found {
		// Not in cache — nothing to invalidate.
		// If the origin gave us a new ETag, record it so the next GET
		// knows which instance to look for.
		if newETag != "" {
			if err := pc.db.SetLatestETag(objectHash, newETag, time.Now()); err != nil {
				log.Warnf("Failed to record new ETag for %s: %v", objectPath, err)
			}
		}
		return
	}

	// Delete the stale instance.
	instanceHash := pc.db.InstanceHash(oldETag, objectHash)
	if err := pc.storage.Delete(instanceHash); err != nil {
		log.Warnf("Failed to invalidate cached object %s: %v", objectPath, err)
	} else {
		log.Debugf("Invalidated cached object %s after write-through", objectPath)
	}

	// Update the ETag mapping: if the origin told us the new ETag, record
	// it so the next GET skips a conditional request.  Otherwise remove the
	// mapping entirely so the next GET does a fresh download.
	if newETag != "" {
		if err := pc.db.SetLatestETag(objectHash, newETag, time.Now()); err != nil {
			log.Warnf("Failed to update ETag for %s: %v", objectPath, err)
		}
	} else {
		if err := pc.db.DeleteLatestETag(objectHash); err != nil {
			log.Warnf("Failed to delete ETag for %s: %v", objectPath, err)
		}
	}
}

// LaunchListener launches the unix socket listener for the persistent cache
func (pc *PersistentCache) LaunchListener(ctx context.Context, egrp *errgroup.Group) (err error) {
	socketName := param.LocalCache_Socket.GetString()
	socketDir := filepath.Dir(socketName)

	if err = os.MkdirAll(socketDir, fs.FileMode(0755)); err != nil {
		err = errors.Wrap(err, "failed to create socket directory")
		return
	}

	var startupDir string
	// Create a temporary directory for the socket; once we are listening on the socket, we rename
	// the temporary directory to the final socket name. This allows us to avoid outages if multiple
	// processes are trying to create the socket at the same time (or if the socket already exists
	// from a previous startup that didn't clean up properly).
	//
	// Note: Linux has relatively short limits on the name length of a Unix socket.
	// We use the terse "pc-*" prefix to avoid exceeding the limit.
	if startupDir, err = os.MkdirTemp(socketDir, "pc-*"); err != nil {
		err = errors.Wrap(err, "failed to create temporary directory for launching persistent cache socket")
		return
	}
	// Allow other users to access the socket
	if err = os.Chmod(startupDir, 0755); err != nil {
		err = errors.Wrap(err, "failed to set permissions on temporary directory for persistent cache socket")
		return
	}
	defer func() {
		var matches []string
		matches, err2 := filepath.Glob(filepath.Join(socketDir, "pc-*"))
		if err2 != nil {
			err2 = errors.Wrap(err2, "failed to list temporary directories for cleaning up persistent cache socket")
			if err == nil {
				err = err2
			}
			return
		}
		for _, dir := range matches {
			if err2 := os.RemoveAll(dir); err2 != nil {
				log.Warningf("Failed to remove temporary directory %s: %v", dir, err2)
			}
		}
	}()

	startupSockName := filepath.Join(startupDir, filepath.Base(socketName))
	var listener *net.UnixListener
	if listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: startupSockName, Net: "unix"}); err != nil {
		err = errors.Wrap(err, "failed to create unix socket for persistent cache")
		log.Warningf("Failed to create socket %s: %v", startupSockName, err)
		return err
	}

	// Allow other users to write to the socket
	if err = os.Chmod(startupSockName, 0777); err != nil {
		err = errors.Wrap(err, "failed to set permissions on persistent cache socket")
		if err2 := listener.Close(); err2 != nil {
			log.Errorf("Failed to close socket listener: %v", err2)
		}
		return err
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/pelican/api/v1.0/prestage":
			pc.prestageHandler(w, r)
		case r.URL.Path == "/pelican/api/v1.0/evict":
			pc.evictHandler(w, r)
		default:
			pc.serveObject(w, r)
		}
	}

	srv := http.Server{
		Handler: http.HandlerFunc(handler),
	}
	egrp.Go(func() error {
		return srv.Serve(listener)
	})
	egrp.Go(func() error {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return nil
	})

	if err = os.Rename(startupSockName, socketName); err != nil {
		err = errors.Wrap(err, "failed to rename temporary socket to final socket name for persistent cache")
	}
	return
}

// Register registers the control & monitoring routines with Gin
func (pc *PersistentCache) Register(ctx context.Context, router *gin.RouterGroup) {
	router.POST("/api/v1.0/localcache/purge", func(ginCtx *gin.Context) { pc.purgeCmd(ginCtx) })
	router.POST("/api/v1.0/localcache/purge_first", func(ginCtx *gin.Context) { pc.purgeFirstCmd(ginCtx) })
	router.GET("/api/v1.0/localcache/stats", func(ginCtx *gin.Context) { pc.statsCmd(ginCtx) })
}

// decodeDiscoveryHost decodes a URL-encoded discovery host:port from a URL path
func decodeDiscoveryHost(encoded string) (string, error) {
	return url.PathUnescape(encoded)
}

// isFederationAllowed returns true when discoveryHost should be served by this cache.
//
// Rules:
//   - If allowList contains "*", every federation is accepted.
//   - If allowList is empty (the default), only primaryFed is accepted.
//   - Otherwise, the discoveryHost must appear in allowList (case-insensitive).
//
// The primaryFed is always implicitly allowed regardless of the list contents.
func isFederationAllowed(discoveryHost, primaryFed string, allowList []string) bool {
	if strings.EqualFold(discoveryHost, primaryFed) {
		return true
	}
	if len(allowList) == 0 {
		// Default: only the primary federation is allowed.
		return false
	}
	for _, entry := range allowList {
		if entry == "*" {
			return true
		}
		if strings.EqualFold(entry, discoveryHost) {
			return true
		}
	}
	return false
}

// purgeCmd handles the purge API command
func (pc *PersistentCache) purgeCmd(ginCtx *gin.Context) {
	status, verified, err := token.Verify(ginCtx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Localcache_Purge},
	})
	if err != nil {
		if status == http.StatusOK {
			status = http.StatusInternalServerError
		}
		ginCtx.AbortWithStatusJSON(
			status,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: err.Error()})
		return
	} else if !verified {
		ginCtx.AbortWithStatusJSON(
			http.StatusInternalServerError,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Unknown verification error"})
		return
	}

	err = pc.Purge()
	if err != nil {
		ginCtx.AbortWithStatusJSON(
			http.StatusInternalServerError,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Failed to successfully run purge"})
		return
	}
	ginCtx.JSON(
		http.StatusOK,
		server_structs.SimpleApiResp{Status: server_structs.RespOK})
}

// purgeFirstCmd handles the purge_first API command
func (pc *PersistentCache) purgeFirstCmd(ginCtx *gin.Context) {
	log.Infoln("Received request to mark object for priority purge")
	status, verified, err := token.Verify(ginCtx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Localcache_Purge},
	})
	if err != nil {
		if status == http.StatusOK {
			status = http.StatusInternalServerError
		}
		ginCtx.AbortWithStatusJSON(
			status,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: err.Error()})
		return
	} else if !verified {
		ginCtx.AbortWithStatusJSON(
			http.StatusInternalServerError,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Unknown verification error"})
		return
	}

	var req struct {
		Path string `json:"path"`
	}

	if err = ginCtx.ShouldBindJSON(&req); err != nil {
		log.Warningln("Received invalid JSON request")
		ginCtx.AbortWithStatusJSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed, Msg: "Invalid request format"})
		return
	}

	log.Debugf("Request received to mark object for priority purge (path: %s)", req.Path)
	err = pc.MarkPurgeFirst(req.Path)
	if err != nil {
		log.Warningf("Failed to mark object for priority purge (path: %s, error: %v)", req.Path, err)
		ginCtx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed, Msg: err.Error()})
		return
	}

	log.Infof("Successfully marked object for priority purge (path: %s)", req.Path)
	ginCtx.JSON(http.StatusOK, server_structs.SimpleApiResp{Status: server_structs.RespOK})
}

// statsCmd returns cache statistics
func (pc *PersistentCache) statsCmd(ginCtx *gin.Context) {
	stats := pc.GetStats()
	ginCtx.JSON(http.StatusOK, stats)
}

// Purge triggers the eviction manager to purge old entries
func (pc *PersistentCache) Purge() error {
	return pc.eviction.ForcePurge()
}

// PurgeToBytes triggers the eviction manager to purge down to the specified
// total usage target.  Returns (bytes freed, objects evicted, error).
func (pc *PersistentCache) PurgeToBytes(targetBytes uint64) (uint64, int64, error) {
	return pc.eviction.ForcePurgeToBytes(targetBytes)
}

// purgeToTargetCmd handles POST /api/v1.0/cache/purge_to_target
func (pc *PersistentCache) purgeToTargetCmd(ginCtx *gin.Context) {
	status, verified, err := token.Verify(ginCtx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Localcache_Purge},
	})
	if err != nil {
		if status == http.StatusOK {
			status = http.StatusInternalServerError
		}
		ginCtx.AbortWithStatusJSON(status,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: err.Error()})
		return
	} else if !verified {
		ginCtx.AbortWithStatusJSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Unknown verification error"})
		return
	}

	var req struct {
		TargetBytes uint64 `json:"target_bytes"`
	}
	if err := ginCtx.ShouldBindJSON(&req); err != nil || req.TargetBytes == 0 {
		ginCtx.AbortWithStatusJSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Request must include a non-zero target_bytes field"})
		return
	}

	freedBytes, freedObjects, purgeErr := pc.PurgeToBytes(req.TargetBytes)
	if purgeErr != nil {
		ginCtx.AbortWithStatusJSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: purgeErr.Error()})
		return
	}

	ginCtx.JSON(http.StatusOK, gin.H{
		"status":          "ok",
		"freed_bytes":     freedBytes,
		"evicted_objects": freedObjects,
	})
}

// MarkPurgeFirst marks an object to be purged first during next eviction
func (pc *PersistentCache) MarkPurgeFirst(objectPath string) error {
	// Compute object hash from URL
	pelicanURL := pc.normalizePath(objectPath)
	objectHash := pc.db.ObjectHash(pelicanURL)

	// Look up latest ETag for this object
	etag, found, err := pc.db.GetLatestETag(objectHash)
	if err != nil {
		return errors.Wrap(err, "failed to look up ETag")
	}
	if !found {
		return errors.New("object not in cache")
	}

	// Compute file hash
	instanceHash := pc.db.InstanceHash(etag, objectHash)

	// Mark in eviction manager
	return pc.eviction.MarkPurgeFirst(instanceHash)
}

// RegisterCacheHandlers registers HTTP handlers for the persistent cache on the Gin engine.
// This is used for the XRootD-free cache implementation where the cache serves content
// directly via the web server instead of using XRootD.
//
// Unlike LaunchListener (which creates a Unix socket), this registers handlers on the
// existing Gin web server, allowing it to serve cache requests on the standard HTTP/HTTPS ports.
//
// The /api/v1.0/cache/data/:discovery/*path routes are always registered regardless
// of whether a director is in use.  When running standalone (directorEnabled=false),
// a NoRoute fallback is also registered so that bare object paths (without the /api
// prefix) are served.  The /api namespace is always reserved and never served by the
// NoRoute fallback.
// setupDiscoveryContext validates the federation named in a multi-federation
// request, records it on the request context, and rewrites the URL to the bare
// object path. It reports whether the request may proceed; on rejection it has
// already written the response.
func (pc *PersistentCache) setupDiscoveryContext(c *gin.Context) bool {

	encodedDiscovery := c.Param("discovery")
	pathParam := c.Param("path")
	discoveryHost, err := decodeDiscoveryHost(encodedDiscovery)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid discovery host encoding"})
		return false
	}

	// Validate the discovery host against the federation allow-list.
	// Default (empty list): only the primary federation is allowed.
	// A list containing "*" means all federations are accepted (open proxy).
	allowed := param.Cache_AllowedFederations.GetStringSlice()
	if !isFederationAllowed(discoveryHost, pc.defaultFed, allowed) {
		log.WithFields(log.Fields{
			"discovery": discoveryHost,
			"primary":   pc.defaultFed,
		}).Warn("Rejected request for non-allowed federation")
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":  "federation_not_allowed",
			"reason": fmt.Sprintf("federation %q is not in the cache allow-list; this cache serves federation %q by default", discoveryHost, pc.defaultFed),
		})
		return false
	}

	// Store discovery host in context for use by handlers. It goes on the
	// *request* context as well as gin's: serveObject is a plain
	// http.Handler and never sees the gin context, and the discovery host
	// is about to be stripped out of the URL below -- so the request
	// context is the only thing that carries it to the lot resolution.
	c.Set("discoveryHost", discoveryHost)
	c.Request = c.Request.WithContext(WithFederationHost(c.Request.Context(), discoveryHost))
	// Set the object path (strip the discovery prefix)
	c.Request.URL.Path = pathParam
	return true
}

func (pc *PersistentCache) RegisterCacheHandlers(engine *gin.Engine, directorEnabled bool) error {
	log.Info("Registering persistent cache HTTP handlers")

	// Create a handler function for all cache requests
	handleCacheRequest := func(c *gin.Context) {
		pc.serveObject(c.Writer, c.Request)
	}

	// Always register the /api/v1.0/cache/data routes regardless of
	// director state.  The /api namespace is reserved.
	group := engine.Group("/api/v1.0/cache/data")
	group.GET("/:discovery/*path", func(c *gin.Context) {
		if pc.setupDiscoveryContext(c) {
			handleCacheRequest(c)
		}
	})
	group.HEAD("/:discovery/*path", func(c *gin.Context) {
		if pc.setupDiscoveryContext(c) {
			handleCacheRequest(c)
		}
	})
	// Register PROPFIND for directory listings (passthrough to origin)
	group.Handle("PROPFIND", "/:discovery/*path", func(c *gin.Context) {
		if pc.setupDiscoveryContext(c) {
			handleCacheRequest(c)
		}
	})
	// Register PUT for write-through caching (proxy to origin)
	group.PUT("/:discovery/*path", func(c *gin.Context) {
		if pc.setupDiscoveryContext(c) {
			handleCacheRequest(c)
		}
	})
	// Register DELETE for write-through deletion (proxy to origin)
	group.DELETE("/:discovery/*path", func(c *gin.Context) {
		if pc.setupDiscoveryContext(c) {
			handleCacheRequest(c)
		}
	})
	log.Info("Persistent cache HTTP handlers registered at /api/v1.0/cache/data/:discovery/*path")

	if !directorEnabled {
		// When running standalone, use NoRoute to catch non-API requests
		// so bare object paths (e.g. /data/foo) are served.
		// Never intercept the /api namespace — those routes are handled
		// by explicit registrations above.
		engine.NoRoute(func(c *gin.Context) {
			if strings.HasPrefix(c.Request.URL.Path, "/api") {
				return // let Gin's 404 handle unregistered /api routes
			}
			handleCacheRequest(c)
		})
		log.Info("Persistent cache standalone fallback registered for non-API paths")
	}

	// Register the management/monitoring API endpoints for the cache server.
	// These are normally registered by pc.Register() for the local cache module,
	// but the cache server module needs them too. Use NoRoute-safe individual
	// registrations to avoid conflicts if the local cache module also registers them.
	engine.GET("/api/v1.0/cache/stats", func(c *gin.Context) { pc.statsCmd(c) })

	// Expose purge routes on TCP behind admin auth.  On the Unix socket
	// (Register method) the same purge handlers are available with only
	// Localcache_Purge token scope — no admin check.
	adminPurge := engine.Group("/api/v1.0/cache", web_ui.AuthHandler, web_ui.AdminAuthHandler)
	adminPurge.POST("/purge", func(c *gin.Context) { pc.purgeCmd(c) })
	adminPurge.POST("/purge_first", func(c *gin.Context) { pc.purgeFirstCmd(c) })
	adminPurge.POST("/purge_to_target", func(c *gin.Context) { pc.purgeToTargetCmd(c) })

	// Prestage and eviction API — compatible with the xrdhttp-pelican
	// C++ plugin.
	engine.GET("/pelican/api/v1.0/prestage", func(c *gin.Context) {
		pc.prestageHandler(c.Writer, c.Request)
	})
	// Eviction modifies state, so POST or DELETE would be the correct HTTP
	// semantics.  However, the original xrdhttp-pelican C++ implementation
	// only supported GET, and production caches still use that code.  We
	// accept all three methods for forward compatibility; once the Go-based
	// cache is ubiquitous, clients can switch to POST/DELETE and GET support
	// can be deprecated.
	evictHandler := func(c *gin.Context) {
		pc.evictHandler(c.Writer, c.Request)
	}
	engine.GET("/pelican/api/v1.0/evict", evictHandler)
	engine.POST("/pelican/api/v1.0/evict", evictHandler)
	engine.DELETE("/pelican/api/v1.0/evict", evictHandler)
	log.Info("Prestage and eviction API registered at /pelican/api/v1.0/{prestage,evict}")

	// Register introspection endpoints behind admin auth.
	adminIntrospect := engine.Group("/api/v1.0/cache/introspect", web_ui.AuthHandler, web_ui.AdminAuthHandler)
	adminIntrospect.GET("/list", pc.introspectListHandler)
	adminIntrospect.GET("/etags", pc.introspectEtagsHandler)
	adminIntrospect.GET("/metadata", pc.introspectMetadataHandler)
	adminIntrospect.POST("/verify", pc.introspectVerifyHandler)
	adminIntrospect.GET("/stats", pc.introspectStatsHandler)
	adminIntrospect.POST("/disk-usage", pc.introspectDiskUsageHandler)
	adminIntrospect.POST("/consistency", pc.introspectConsistencyHandler)
	log.Info("Cache introspection API registered at /api/v1.0/cache/introspect/")

	// Register the destructive chaos/fault-injection endpoint only when
	// explicitly enabled (Cache.EnableChaosAPI), since it deliberately corrupts
	// cached data.  It is admin-authenticated like the rest of introspect.
	if param.Cache_EnableChaosAPI.GetBool() {
		adminIntrospect.POST("/chaos", pc.introspectChaosHandler)
		chaosAPIEnabled.Set(1)
		log.Warn("Cache chaos/fault-injection API is ENABLED at /api/v1.0/cache/introspect/chaos (Cache.EnableChaosAPI); this can corrupt cached data and should only be used for testing")
	} else {
		chaosAPIEnabled.Set(0)
	}

	return nil
}

// introspectListHandler returns a list of cached objects, optionally filtered.
//
// GET /api/v1.0/cache/introspect/list?limit=100&pattern=*.bin
func (pc *PersistentCache) introspectListHandler(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "100")
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 {
		limit = 100
	}
	pattern := c.Query("pattern")

	api := &IntrospectAPIOpen{db: pc.db, storage: pc.storage}
	instances, listErr := api.ListAllObjects(limit, pattern)
	if listErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": listErr.Error()})
		return
	}

	c.JSON(http.StatusOK, instances)
}

// introspectEtagsHandler returns all cached instances for an object URL.
//
// GET /api/v1.0/cache/introspect/etags?url=pelican://...
func (pc *PersistentCache) introspectEtagsHandler(c *gin.Context) {
	objectURL := c.Query("url")
	if objectURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url query parameter is required"})
		return
	}

	normalized := NormalizePelicanURL(objectURL)
	if normalized == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid object URL"})
		return
	}

	objectHash := pc.db.ObjectHash(normalized)
	latestETag, _, _ := pc.db.GetLatestETag(objectHash)

	var instances []ObjectInstance
	scanErr := pc.db.ScanMetadata(func(instanceHash InstanceHash, meta *CacheMetadata) error {
		if meta.SourceURL != normalized && meta.SourceURL != objectURL {
			if NormalizePelicanURL(meta.SourceURL) != normalized {
				return nil
			}
		}
		expires := meta.Expires
		if expires.IsZero() {
			expires = meta.ComputeExpires()
		}
		instances = append(instances, ObjectInstance{
			InstanceHash:  string(instanceHash),
			ETag:          meta.ETag,
			SourceURL:     meta.SourceURL,
			ContentLength: meta.ContentLength,
			ContentType:   meta.ContentType,
			LastModified:  meta.LastModified,
			Completed:     meta.Completed,
			LastAccessed:  meta.LastAccessTime,
			Expires:       expires,
			IsLatest:      meta.ETag == latestETag,
			IsInline:      meta.IsInline(),
		})
		return nil
	})
	if scanErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": scanErr.Error()})
		return
	}

	c.JSON(http.StatusOK, instances)
}

// introspectMetadataHandler returns detailed metadata for a cached object.
//
// GET /api/v1.0/cache/introspect/metadata?url=pelican://...&etag=abc&instance=hash
func (pc *PersistentCache) introspectMetadataHandler(c *gin.Context) {
	instanceHashStr := c.Query("instance")

	if instanceHashStr == "" {
		objectURL := c.Query("url")
		if objectURL == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "url or instance query parameter is required"})
			return
		}

		normalized := NormalizePelicanURL(objectURL)
		if normalized == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid object URL"})
			return
		}

		objectHash := pc.db.ObjectHash(normalized)
		etag := c.Query("etag")
		if etag == "" {
			var found bool
			var err error
			etag, found, err = pc.db.GetLatestETag(objectHash)
			if err != nil || !found {
				c.JSON(http.StatusNotFound, gin.H{"error": "no cached version found for this object"})
				return
			}
		}
		instanceHashStr = string(pc.db.InstanceHash(etag, objectHash))
	}

	hash, err := ParseInstanceHash(instanceHashStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	meta, err := pc.storage.GetMetadata(hash)
	if err != nil || meta == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "object instance not found"})
		return
	}

	expires := meta.Expires
	if expires.IsZero() {
		expires = meta.ComputeExpires()
	}

	details := &ObjectDetails{
		ObjectInstance: ObjectInstance{
			InstanceHash:  instanceHashStr,
			ETag:          meta.ETag,
			SourceURL:     meta.SourceURL,
			ContentLength: meta.ContentLength,
			ContentType:   meta.ContentType,
			LastModified:  meta.LastModified,
			Completed:     meta.Completed,
			LastAccessed:  meta.LastAccessTime,
			Expires:       expires,
			IsInline:      meta.IsInline(),
		},
		NamespaceID:   uint16(meta.NamespaceID),
		StorageID:     uint8(meta.StorageID),
		LastValidated: meta.LastValidated,
	}

	cc := meta.GetCacheDirectives()
	if cc.HasDirectives() {
		details.CacheControl = formatCacheDirectives(cc)
	}

	for _, cksum := range meta.Checksums {
		details.Checksums = append(details.Checksums, ChecksumInfo{
			Type:           checksumTypeString(cksum.Type),
			Value:          hex.EncodeToString(cksum.Value),
			OriginVerified: cksum.OriginVerified,
		})
	}

	if !meta.IsInline() {
		summary, bsErr := pc.getBlockSummaryLive(hash, meta.ContentLength)
		if bsErr != nil {
			summary = &BlockSummary{TotalBlocks: uint32(CalculateBlockCount(meta.ContentLength))}
		}
		details.BlockSummary = summary
	}

	if meta.IsChunked() {
		chunkSize := ChunkSizeCodeToBytes(meta.ChunkSizeCode)
		chunkCount := meta.ChunkCount()
		locations := make([]uint8, chunkCount)
		locations[0] = uint8(meta.StorageID)
		for i := 1; i < chunkCount && i-1 < len(meta.ChunkLocations); i++ {
			locations[i] = uint8(meta.ChunkLocations[i-1].StorageID)
		}
		details.ChunkSummary = &ChunkInfoSummary{
			ChunkSizeBytes: int64(chunkSize),
			ChunkCount:     chunkCount,
			ChunkLocations: locations,
		}
	}

	objectHash := pc.db.ObjectHash(meta.SourceURL)
	latestETag, _, _ := pc.db.GetLatestETag(objectHash)
	details.IsLatest = meta.ETag == latestETag

	c.JSON(http.StatusOK, details)
}

// introspectVerifyHandler triggers checksum verification for a cached object.
//
// POST /api/v1.0/cache/introspect/verify?url=pelican://...&etag=abc&instance=hash
func (pc *PersistentCache) introspectVerifyHandler(c *gin.Context) {
	instanceHashStr := c.Query("instance")

	if instanceHashStr == "" {
		objectURL := c.Query("url")
		if objectURL == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "url or instance query parameter is required"})
			return
		}

		normalized := NormalizePelicanURL(objectURL)
		if normalized == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid object URL"})
			return
		}

		objectHash := pc.db.ObjectHash(normalized)
		etag := c.Query("etag")
		if etag == "" {
			var found bool
			var err error
			etag, found, err = pc.db.GetLatestETag(objectHash)
			if err != nil || !found {
				c.JSON(http.StatusNotFound, gin.H{"error": "no cached version found for this object"})
				return
			}
		}
		instanceHashStr = string(pc.db.InstanceHash(etag, objectHash))
	}

	hash, err := ParseInstanceHash(instanceHashStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	meta, err := pc.storage.GetMetadata(hash)
	if err != nil || meta == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "object instance not found"})
		return
	}

	result := &VerificationResult{InstanceHash: instanceHashStr}

	if !meta.IsInline() {
		complete, completeErr := pc.storage.IsComplete(hash)
		if completeErr != nil {
			result.Error = fmt.Sprintf("failed to check completeness: %v", completeErr)
			c.JSON(http.StatusOK, result)
			return
		}
		if !complete {
			result.Error = "object download is not complete, cannot verify"
			c.JSON(http.StatusOK, result)
			return
		}
	}

	valid, verifyErr := pc.consistency.VerifyObject(hash)
	if verifyErr != nil {
		result.Error = fmt.Sprintf("verification failed: %v", verifyErr)
		c.JSON(http.StatusOK, result)
		return
	}

	result.Valid = valid
	if len(meta.Checksums) > 0 {
		for _, cksum := range meta.Checksums {
			result.ChecksumStatus = append(result.ChecksumStatus, ChecksumStatus{
				Type:     checksumTypeString(cksum.Type),
				Expected: hex.EncodeToString(cksum.Value),
				Match:    valid,
			})
		}
	}

	c.JSON(http.StatusOK, result)
}

// introspectChaosHandler injects corruption into a cached object for
// fault-injection testing.  It is only registered when Cache.EnableChaosAPI is
// true and is admin-authenticated.
//
// POST /api/v1.0/cache/introspect/chaos?op=corrupt|truncate&url=...&etag=...&instance=...
//
//	corrupt:  &block=<n>&bytes=<n>
//	truncate: &chunk=<n>&drop-bytes=<n>
func (pc *PersistentCache) introspectChaosHandler(c *gin.Context) {
	op := c.Query("op")
	objectURL := c.Query("url")
	etag := c.Query("etag")
	instance := c.Query("instance")

	if objectURL == "" && instance == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url or instance query parameter is required"})
		return
	}

	// Parsing helpers that bound each value to its target type's width via the
	// bitSize argument, so the subsequent narrowing conversion is provably safe.
	parseU32 := func(name string, def uint32) (uint32, error) {
		v := c.Query(name)
		if v == "" {
			return def, nil
		}
		n, perr := strconv.ParseUint(v, 10, 32)
		if perr != nil {
			return 0, errors.Errorf("invalid %s parameter", name)
		}
		return uint32(n), nil
	}
	parseI32 := func(name string, def int32) (int32, error) {
		v := c.Query(name)
		if v == "" {
			return def, nil
		}
		n, perr := strconv.ParseInt(v, 10, 32)
		if perr != nil {
			return 0, errors.Errorf("invalid %s parameter", name)
		}
		return int32(n), nil
	}

	injector := NewChaosInjector(pc.db, pc.storage)

	var result *ChaosResult
	var err error
	switch op {
	case "corrupt":
		var block uint32
		var nbytes int32
		if block, err = parseU32("block", 0); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if nbytes, err = parseI32("bytes", 0); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		result, err = injector.CorruptBlock(objectURL, etag, instance, block, int(nbytes))
	case "truncate":
		var chunk int32
		if chunk, err = parseI32("chunk", -1); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var drop int64
		if v := c.Query("drop-bytes"); v != "" {
			if drop, err = strconv.ParseInt(v, 10, 64); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid drop-bytes parameter"})
				return
			}
		}
		result, err = injector.TruncateObject(objectURL, etag, instance, int(chunk), drop)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "op must be 'corrupt' or 'truncate'"})
		return
	}

	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

// getBlockSummaryLive computes block status using the live database.
func (pc *PersistentCache) getBlockSummaryLive(instanceHash InstanceHash, contentLength int64) (*BlockSummary, error) {
	if contentLength <= 0 {
		return &BlockSummary{IsComplete: true, PercentComplete: 100.0}, nil
	}

	totalBlocks := uint32(CalculateBlockCount(contentLength))
	bitmap, err := pc.db.GetBlockState(instanceHash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get block state")
	}

	downloadedBlocks := uint32(bitmap.GetCardinality())
	isComplete := downloadedBlocks >= totalBlocks

	summary := &BlockSummary{
		TotalBlocks:      totalBlocks,
		DownloadedBlocks: downloadedBlocks,
		IsComplete:       isComplete,
		PercentComplete:  float64(downloadedBlocks) / float64(totalBlocks) * 100.0,
	}

	if !isComplete {
		for blockNum := uint32(0); blockNum < totalBlocks && len(summary.MissingBlocks) < 100; blockNum++ {
			if !bitmap.Contains(blockNum) {
				summary.MissingBlocks = append(summary.MissingBlocks, blockNum)
			}
		}
	}

	return summary, nil
}

// introspectStatsHandler returns aggregate cache size statistics.
// GetCacheStats returns aggregate cache size statistics by scanning metadata
// and reading usage counters.  This is the same data returned by the
// introspect/stats HTTP endpoint.
func (pc *PersistentCache) GetCacheStats() (*CacheStats, error) {
	stats := &CacheStats{
		StorageBreakdown: make(map[string]*StorageDirStats),
	}

	// Scan metadata for counts and byte totals
	if err := pc.db.ScanMetadata(func(instanceHash InstanceHash, meta *CacheMetadata) error {
		stats.TotalMetadataEntries++
		stats.TotalBytesMetadata += meta.ContentLength

		dirKey := fmt.Sprintf("storage-%d", meta.StorageID)
		ds, ok := stats.StorageBreakdown[dirKey]
		if !ok {
			ds = &StorageDirStats{StorageID: uint8(meta.StorageID)}
			stats.StorageBreakdown[dirKey] = ds
		}
		ds.ObjectCount++
		ds.TotalBytes += meta.ContentLength

		if meta.IsInline() {
			ds.InlineCount++
			ds.InlineBytes += meta.ContentLength
		} else {
			ds.OnDiskCount++
			ds.OnDiskBytes += CalculateFileSize(meta.ContentLength)
		}
		return nil
	}); err != nil {
		return nil, errors.Wrap(err, "failed to scan metadata")
	}

	// Inline data size
	inlineBytes, err := pc.db.ComputeInlineDataSize()
	if err != nil {
		return nil, errors.Wrap(err, "failed to compute inline data size")
	}
	stats.TotalInlineBytes = inlineBytes

	// Usage counters
	usage, usageErr := pc.db.GetAllUsage()
	if usageErr == nil && len(usage) > 0 {
		stats.UsageCounters = make(map[string]int64, len(usage))
		for k, v := range usage {
			key := fmt.Sprintf("s%d:ns%d", k.StorageID, k.NamespaceID)
			stats.UsageCounters[key] = v
		}
	}

	// Populate human-readable mappings for storage directories and namespaces.
	if mappings, err := pc.db.LoadDiskMappings(); err == nil && len(mappings) > 0 {
		stats.DirPaths = make(map[uint8]string, len(mappings))
		for _, dm := range mappings {
			stats.DirPaths[uint8(dm.ID)] = dm.Directory
		}
	}
	if nsMappings, _, err := pc.db.LoadNamespaceMappings(); err == nil && len(nsMappings) > 0 {
		stats.NamespaceNames = make(map[uint32]string, len(nsMappings))
		for prefix, id := range nsMappings {
			stats.NamespaceNames[uint32(id)] = prefix
		}
	}

	return stats, nil
}

// GET /api/v1.0/cache/introspect/stats
func (pc *PersistentCache) introspectStatsHandler(c *gin.Context) {
	stats := &CacheStats{
		StorageBreakdown: make(map[string]*StorageDirStats),
	}

	// Scan metadata for counts and byte totals
	scanErr := pc.db.ScanMetadata(func(instanceHash InstanceHash, meta *CacheMetadata) error {
		stats.TotalMetadataEntries++
		stats.TotalBytesMetadata += meta.ContentLength

		dirKey := fmt.Sprintf("storage-%d", meta.StorageID)
		ds, ok := stats.StorageBreakdown[dirKey]
		if !ok {
			ds = &StorageDirStats{StorageID: uint8(meta.StorageID)}
			stats.StorageBreakdown[dirKey] = ds
		}
		ds.ObjectCount++
		ds.TotalBytes += meta.ContentLength

		if meta.IsInline() {
			ds.InlineCount++
			ds.InlineBytes += meta.ContentLength
		} else {
			ds.OnDiskCount++
			ds.OnDiskBytes += CalculateFileSize(meta.ContentLength)
		}
		return nil
	})
	if scanErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": scanErr.Error()})
		return
	}

	// Inline data size
	inlineBytes, inlineErr := pc.db.ComputeInlineDataSize()
	if inlineErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": inlineErr.Error()})
		return
	}
	stats.TotalInlineBytes = inlineBytes

	// Usage counters
	usage, usageErr := pc.db.GetAllUsage()
	if usageErr == nil && len(usage) > 0 {
		stats.UsageCounters = make(map[string]int64, len(usage))
		for k, v := range usage {
			key := fmt.Sprintf("s%d:ns%d", k.StorageID, k.NamespaceID)
			stats.UsageCounters[key] = v
		}
	}

	// Populate human-readable mappings for storage directories and namespaces.
	if mappings, err := pc.db.LoadDiskMappings(); err == nil && len(mappings) > 0 {
		stats.DirPaths = make(map[uint8]string, len(mappings))
		for _, dm := range mappings {
			stats.DirPaths[uint8(dm.ID)] = dm.Directory
		}
	}
	if nsMappings, _, err := pc.db.LoadNamespaceMappings(); err == nil && len(nsMappings) > 0 {
		stats.NamespaceNames = make(map[uint32]string, len(nsMappings))
		for prefix, id := range nsMappings {
			stats.NamespaceNames[uint32(id)] = prefix
		}
	}

	c.JSON(http.StatusOK, stats)
}

// introspectDiskUsageHandler walks storage directories to compute actual disk usage.
//
// POST /api/v1.0/cache/introspect/disk-usage
func (pc *PersistentCache) introspectDiskUsageHandler(c *gin.Context) {
	start := time.Now()
	result := &DiskUsageResult{
		Directories: make(map[string]*DirDiskStat),
	}

	dirs := pc.storage.GetDirs()
	for storageID, objectsDir := range dirs {
		dirKey := fmt.Sprintf("storage-%d", storageID)
		ds := &DirDiskStat{
			StorageID: uint8(storageID),
			Path:      objectsDir,
		}

		walkErr := filepath.WalkDir(objectsDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, infoErr := d.Info()
			if infoErr != nil {
				return nil
			}
			ds.FileCount++
			ds.BytesUsed += info.Size()
			return nil
		})
		if walkErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": walkErr.Error()})
			return
		}

		result.Directories[dirKey] = ds
		result.TotalBytesOnDisk += ds.BytesUsed
		result.TotalFiles += ds.FileCount
	}

	result.Duration = time.Since(start).String()
	c.JSON(http.StatusOK, result)
}

// introspectConsistencyHandler triggers a consistency check and streams
// progress via Server-Sent Events (SSE).
//
// POST /api/v1.0/cache/introspect/consistency?metadata=true&data=true
//
// The response is a stream of SSE events:
//
//	event: metadata_progress / data_progress
//	data: {"phase":"metadata","percent_complete":42.5,...}
//
//	event: metadata_done / data_done
//	data: {"phase":"metadata","percent_complete":100,...}
//
//	event: done
//	data: {"metadata_scan_ran":true,...}   (ConsistencyCheckResult JSON)
//
//	event: error
//	data: {"message":"..."}
func (pc *PersistentCache) introspectConsistencyHandler(c *gin.Context) {
	metadataScan := c.DefaultQuery("metadata", "true") == "true"
	dataScan := c.DefaultQuery("data", "true") == "true"

	if !metadataScan && !dataScan {
		c.JSON(http.StatusBadRequest, gin.H{"error": "at least one of metadata or data scan must be enabled"})
		return
	}

	// Set SSE headers before writing any data.
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no") // Disable nginx buffering
	c.Writer.WriteHeader(http.StatusOK)

	// Progress channel — scans write updates here; we stream them below.
	progressCh := make(chan ScanProgressEvent, 16)

	start := time.Now()
	result := &ConsistencyCheckResult{}

	// Run scans on a background goroutine so we can stream progress to
	// the client without blocking.
	go func() {
		defer close(progressCh)

		if metadataScan {
			if err := pc.consistency.RunMetadataScan(c.Request.Context(), progressCh); err != nil {
				result.Error = fmt.Sprintf("metadata scan failed: %v", err)
			}
			result.MetadataScanRan = true
			// Send the "phase done" event.
			select {
			case progressCh <- ScanProgressEvent{Phase: "metadata", PercentComplete: 100, Message: "metadata scan complete"}:
			case <-c.Request.Context().Done():
				return
			}
		}

		if dataScan {
			if err := pc.consistency.RunDataScan(c.Request.Context(), progressCh); err != nil {
				if result.Error != "" {
					result.Error += "; "
				}
				result.Error += fmt.Sprintf("data scan failed: %v", err)
			}
			result.DataScanRan = true
			select {
			case progressCh <- ScanProgressEvent{Phase: "data", PercentComplete: 100, Message: "data scan complete"}:
			case <-c.Request.Context().Done():
				return
			}
		}
	}()

	ctx := c.Request.Context()
	flusher, canFlush := c.Writer.(http.Flusher)

	// Stream events as they arrive.
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-progressCh:
			if !ok {
				// Channel closed — scans finished. Send final result.
				stats := pc.consistency.GetStats()
				result.OrphanedFiles = stats.OrphanedFiles
				result.OrphanedDBEntries = stats.OrphanedDBEntries
				result.ChecksumMismatches = stats.ChecksumMismatches
				result.BytesVerified = stats.BytesVerified
				result.ObjectsVerified = stats.ObjectsVerified
				result.MetadataScanErrors = stats.MetadataScanErrors
				result.DataScanErrors = stats.DataScanErrors
				result.Duration = time.Since(start).String()

				data, _ := json.Marshal(result)
				fmt.Fprintf(c.Writer, "event: done\ndata: %s\n\n", data)
				if canFlush {
					flusher.Flush()
				}
				return
			}

			// Determine SSE event name from progress phase.
			eventName := evt.Phase + "_progress"
			if evt.PercentComplete >= 100 {
				eventName = evt.Phase + "_done"
			}

			data, _ := json.Marshal(evt)
			fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", eventName, data)
			if canFlush {
				flusher.Flush()
			}
		}
	}
}
