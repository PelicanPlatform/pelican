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
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	goversion "github.com/hashicorp/go-version"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/version"
)

// Pelican clients older than this accept only 201 Created as the start of a copy.
var minClientVersionFor202 = goversion.Must(goversion.NewVersion("26.1.1"))

// tpcStartStatus returns the status that starts a copy whose progress is
// streamed in the body.  The WLCG HTTP-TPC specification gives 202 Accepted;
// a Pelican client too old to accept it gets 201 Created instead.
func tpcStartStatus(userAgent string) int {
	product, _, _ := strings.Cut(userAgent, " ")
	clientVersion, isPelicanClient := strings.CutPrefix(product, "pelican-client/")
	if !isPelicanClient {
		return http.StatusAccepted
	}
	parsed, err := goversion.NewVersion(clientVersion)
	if err != nil || !parsed.LessThan(minClientVersionFor202) {
		return http.StatusAccepted
	}
	return http.StatusCreated
}

// tpcProgressWriter wraps an io.Writer and tracks bytes written and
// transfer rate using an exponentially weighted moving average, mirroring
// the approach used by the client's progressWriter.
type tpcProgressWriter struct {
	writer         io.Writer
	bytesWritten   atomic.Int64
	firstByteTime  time.Time
	bytesPerSecond atomic.Int64
	lastRateSample time.Time
}

func (pw *tpcProgressWriter) Write(p []byte) (n int, err error) {
	if pw.firstByteTime.IsZero() && len(p) > 0 {
		pw.firstByteTime = time.Now()
	}
	now := time.Now()
	startupTime := now.Sub(pw.firstByteTime)
	startupTimeUS := startupTime.Microseconds()
	if startupTime < 5*time.Second && startupTimeUS > 0 {
		pw.bytesPerSecond.Store(1000000 * pw.bytesWritten.Load() / startupTimeUS)
		pw.lastRateSample = now
	} else {
		elapsed := now.Sub(pw.lastRateSample)
		pw.lastRateSample = now
		elapsedUS := elapsed.Microseconds()
		if elapsedUS > 0 {
			oldBPS := pw.bytesPerSecond.Load()
			alpha := math.Exp(-1 * float64(elapsed) / float64(10*time.Second))
			recentRate := 1000000 * int64(len(p)) / elapsedUS
			pw.bytesPerSecond.Store(int64(float64(oldBPS)*alpha + float64(recentRate)*(1-alpha)))
		}
	}
	n, err = pw.writer.Write(p)
	pw.bytesWritten.Add(int64(n))
	return n, err
}

func (pw *tpcProgressWriter) BytesComplete() int64 {
	return pw.bytesWritten.Load()
}

func (pw *tpcProgressWriter) BytesPerSecond() int64 {
	return pw.bytesPerSecond.Load()
}

// copyWithContext performs an io.Copy from src to dst, wrapping any
// error with context indicating whether it was a read or write failure.
func copyWithContext(dst io.Writer, src io.Reader) error {
	buf := make([]byte, 32*1024)
	for {
		nr, readErr := src.Read(buf)
		if nr > 0 {
			nw, writeErr := dst.Write(buf[:nr])
			if writeErr != nil {
				return fmt.Errorf("write to destination failed: %w", writeErr)
			}
			if nw != nr {
				return fmt.Errorf("write to destination failed: short write")
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("read from source failed: %w", readErr)
		}
	}
}

// writeTPCSourceRefusal answers a COPY whose source refused the destination's
// GET, passing on the refusal so that the client can tell what failed, and
// where:
//
//   - A nearline source object (409 with X-Pelican-Locality) is answered
//     with the same 409, nearline problem and locality, so that the copy is
//     classified as reading a nearline object, which retrying cannot fix.
//   - Any other refusal the source would give again (a 4xx other than 408
//     and 429) is answered with 424 Failed Dependency: the copy depended on
//     a read that failed.  It is not the destination's own 403 or 404, which
//     would say the destination refused the write or lacks its parent.
//   - A failure that may pass (5xx, 408, 429) stays 502 Bad Gateway, which
//     clients retry.
//
// Every answer is an RFC 9457 problem document whose SourceStatus is the
// source's status, as every structured Pelican error is a body.
func writeTPCSourceRefusal(w http.ResponseWriter, resp *http.Response) {
	code := resp.StatusCode
	if code == http.StatusConflict {
		if loc, err := archive.ParseLocality(resp.Header.Get(archive.LocalityHeader)); err == nil && loc.Nearline && !loc.Online {
			w.Header().Set(archive.LocalityHeader, loc.String())
			archive.WriteProblem(w, archive.Problem{
				Type: archive.ProblemNearline, Title: "Source object is nearline", Status: http.StatusConflict,
				Detail:       "The copy's source object is in archival storage and must be staged before it can be copied.",
				SourceStatus: code,
			})
			return
		}
	}
	status := http.StatusBadGateway
	if code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests {
		status = http.StatusFailedDependency
	}
	archive.WriteProblem(w, archive.Problem{
		Type: archive.ProblemTPCSourceRefused, Title: "Copy source refused the read", Status: status,
		Detail:       fmt.Sprintf("The copy's source answered the destination's GET with HTTP %d.", code),
		SourceStatus: code,
	})
}

// handleCopyTPC implements HTTP third-party copy (TPC) in "pull" mode,
// as described in the WLCG HTTP TPC specification:
//
//	https://twiki.cern.ch/twiki/bin/view/LCG/HttpTpc
//
// The client sends an HTTP COPY request to the destination origin with:
//   - Source header: URL of the source object
//   - Authorization header: bearer token authorizing writes on this destination
//   - TransferHeader* headers: any header prefixed with "TransferHeader" is
//     forwarded to the source GET with the prefix stripped (e.g.
//     TransferHeaderAuthorization becomes Authorization).  Hop-by-hop and
//     framing headers (Host, Content-Length, Transfer-Encoding, …) are
//     excluded for safety.
//
// The handler GETs the object from the source, writes it to the local
// backend filesystem, and streams WLCG HTTP-TPC performance markers back
// to the client so it can monitor progress.  The stream starts with the
// status from tpcStartStatus.
//
// Performance marker format (one or more):
//
//	Perf Marker
//	Stripe Index: 0
//	Stripe Bytes Transferred: <N>
//	Total Stripe Count: 1
//	End
//
// Followed, on success, by:
//
//	success: Created
//
// Or on failure:
//
//	failure: <error description>
func handleCopyTPC(c *gin.Context, backend server_utils.OriginBackend, exportPrefix string) {
	sourceHeader := c.GetHeader("Source")
	if sourceHeader == "" {
		c.String(http.StatusBadRequest, "Missing required Source header for third-party copy")
		return
	}

	// Validate the Source URL.
	// Both http and https are accepted for compatibility with XRootD TPC implementations;
	// SSRF protection is enforced by the SSRF transport (see config.GetSSRFHttpTransport).
	sourceURL, err := url.Parse(sourceHeader)
	if err != nil || (sourceURL.Scheme != "http" && sourceURL.Scheme != "https") {
		c.String(http.StatusBadRequest, "Invalid Source URL: must be an http or https URL")
		return
	}

	destPath := c.Param("path")
	if destPath == "" {
		c.String(http.StatusBadRequest, "Missing destination path")
		return
	}

	// Normalize and constrain the destination path to the active export prefix.
	cleanDestPath := path.Clean("/" + strings.TrimPrefix(destPath, "/"))
	cleanExportPrefix := path.Clean("/" + strings.TrimPrefix(exportPrefix, "/"))
	if _, ok := exportPrefixMap[cleanExportPrefix]; !ok {
		c.String(http.StatusBadRequest, "Invalid destination prefix")
		return
	}
	fullDestPath := path.Clean(path.Join(cleanExportPrefix, strings.TrimPrefix(cleanDestPath, "/")))
	if !hasPathPrefix(fullDestPath, cleanExportPrefix) {
		c.String(http.StatusBadRequest, "Destination path is outside export prefix")
		return
	}

	fields := log.Fields{
		"component": "origin",
		"method":    "COPY",
		"source":    sourceHeader,
		"dest":      cleanDestPath,
		"client":    c.ClientIP(),
	}
	log.WithFields(fields).Info("Starting third-party copy")

	// Build the GET request to pull the object from the source.
	ctx, cancel := context.WithCancel(c.Request.Context())
	defer cancel()
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceHeader, nil)
	if err != nil {
		log.WithFields(fields).Errorf("Failed to create GET request to source: %v", err)
		c.String(http.StatusInternalServerError, "Failed to create request to source")
		return
	}

	// Forward any TransferHeader* headers to the GET request.
	// Per the WLCG HTTP-TPC spec (and XRootD convention), a request
	// header of the form "TransferHeaderFoo: bar" is forwarded to the
	// source as "Foo: bar".  Certain hop-by-hop or unsafe headers are
	// excluded to prevent request smuggling or corruption.
	forwardTransferHeaders(c.Request.Header, getReq)
	getReq.Header.Set("User-Agent", "pelican-origin/"+version.GetVersion())

	// Propagate Pelican tracing headers to the source request
	getReq = server_utils.StashPelicanHeaders(getReq)

	client := &http.Client{
		Transport: config.GetSSRFHttpTransport(),
	}

	getResp, err := client.Do(getReq)
	if err != nil {
		log.WithFields(fields).Errorf("Failed to GET from source: %v", err)
		c.String(http.StatusBadGateway, "Failed to fetch object from source: %s", err.Error())
		return
	}
	defer getResp.Body.Close()

	if getResp.StatusCode != http.StatusOK && getResp.StatusCode != http.StatusPartialContent {
		body, _ := io.ReadAll(io.LimitReader(getResp.Body, 4096))
		log.WithFields(fields).Errorf("Source returned HTTP %d: %s", getResp.StatusCode, string(body))
		writeTPCSourceRefusal(c.Writer, getResp)
		return
	}

	totalSize := getResp.ContentLength // may be -1 if unknown

	// Capture the source's ETag now so the destination's close hook
	// can persist it on the commit. Stored on the OpenFile context;
	// RecordCommitCloseHook reads it via sourceEtagFromContext and
	// includes it in the batched commit row. Empty ETag from the
	// source is fine — withSourceEtag treats it as a no-op.
	// A third-party COPY is a Pelican-initiated write, just like a PUT.
	// Flag the destination's OpenFile context as an in-band write so the
	// observation layer does not misread POSC's post-rename Stat of the
	// destination as an out-of-band change (which would record a spurious
	// external_modify/observe and, on an overwrite, publish a duplicate
	// object.updated alongside the authoritative commit-hook event).
	openCtx := withInbandWrite(withSourceEtag(c.Request.Context(), getResp.Header.Get("ETag")))

	// Open the destination file for writing via the backend's WebDAV filesystem
	fs := backend.FileSystem()
	destFile, err := fs.OpenFile(openCtx, cleanDestPath,
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		log.WithFields(fields).Errorf("Failed to open destination file: %v", err)
		if os.IsNotExist(err) {
			c.String(http.StatusConflict, "Parent directory does not exist")
		} else if os.IsPermission(err) {
			c.String(http.StatusForbidden, "Permission denied writing to destination")
		} else {
			c.String(http.StatusInternalServerError, "Failed to open destination: %s", err.Error())
		}
		return
	}

	// Start streaming the response: the start status, then performance markers
	c.Writer.Header().Set("Content-Type", "text/plain")
	c.Writer.WriteHeader(tpcStartStatus(c.GetHeader("User-Agent")))
	c.Writer.Flush()

	// Copy data from source to destination, monitoring progress with
	// the same timeout mechanisms used by the client's downloadHTTP:
	//   - Stopped transfer timeout: cancel if no bytes flow for too long
	//   - Slow transfer ramp-up: grace period before enforcing minimum speed
	//   - Slow transfer window: cancel if speed stays below limit after ramp-up
	stoppedTransferTimeout := param.Client_StoppedTransferTimeout.GetDuration()
	slowTransferRampupTime := param.Client_SlowTransferRampupTime.GetDuration()
	slowTransferWindow := param.Client_SlowTransferWindow.GetDuration()
	downloadLimit := int64(param.Client_MinimumDownloadSpeed.GetInt())

	log.WithFields(fields).Debugf("TPC timeout config: stopped=%s, ramp-up=%s, slow window=%s, min speed=%d B/s",
		stoppedTransferTimeout, slowTransferRampupTime, slowTransferWindow, downloadLimit)

	pw := &tpcProgressWriter{writer: destFile}

	// Run the copy in a background goroutine so the main goroutine can
	// monitor progress and enforce timeouts.  Cancelling `ctx` (via
	// cancel()) will cause the response body read to return an error,
	// terminating the goroutine.
	done := make(chan error, 1)
	go func() {
		done <- copyWithContext(pw, getResp.Body)
		close(done)
	}()

	// Ticker for checking transfer speed and stopped-transfer (every 500ms)
	speedTicker := time.NewTicker(500 * time.Millisecond)
	defer speedTicker.Stop()

	// Ticker for emitting performance markers (every ~2 seconds)
	markerTicker := time.NewTicker(2 * time.Second)
	defer markerTicker.Stop()

	copyStart := time.Now()
	var lastBytesComplete int64
	var noProgressStartTime time.Time
	startBelowLimit := time.Time{}
	var lastMarkerBytes int64

	var copyErr error
Loop:
	for {
		select {
		case <-markerTicker.C:
			current := pw.BytesComplete()
			if current != lastMarkerBytes {
				writePerfMarker(c.Writer, current)
				lastMarkerBytes = current
			}

		case <-speedTicker.C:
			currentDownloaded := pw.BytesComplete()

			// --- Stopped transfer check ---
			if currentDownloaded == lastBytesComplete {
				if noProgressStartTime.IsZero() {
					noProgressStartTime = time.Now()
				} else if time.Since(noProgressStartTime) > stoppedTransferTimeout {
					copyErr = fmt.Errorf("transfer stalled: no bytes received for %s (transferred %d bytes)",
						time.Since(noProgressStartTime).Round(time.Second), currentDownloaded)
					log.WithFields(fields).Error(copyErr)
					cancel()
					_ = <-done
					break Loop
				}
			} else {
				noProgressStartTime = time.Time{}
			}
			lastBytesComplete = currentDownloaded

			// --- Slow transfer check ---
			transferRate := pw.BytesPerSecond()
			if downloadLimit > 0 && transferRate < downloadLimit {
				if time.Since(copyStart) < slowTransferRampupTime {
					continue
				} else if startBelowLimit.IsZero() {
					log.WithFields(fields).Warnf("TPC transfer speed %d B/s is below minimum %d B/s; will cancel if it persists for %s",
						transferRate, downloadLimit, slowTransferWindow)
					startBelowLimit = time.Now()
					continue
				} else if time.Since(startBelowLimit) < slowTransferWindow {
					continue
				}
				copyErr = fmt.Errorf("transfer too slow: %d B/s is below minimum %d B/s (persisted for %s, transferred %d bytes)",
					transferRate, downloadLimit, time.Since(startBelowLimit).Round(time.Second), currentDownloaded)
				log.WithFields(fields).Error(copyErr)
				cancel()
				_ = <-done
				break Loop
			} else {
				startBelowLimit = time.Time{}
			}

		case copyErr = <-done:
			break Loop

		case <-ctx.Done():
			copyErr = ctx.Err()
			break Loop
		}
	}

	totalCopied := pw.BytesComplete()

	// Decide success BEFORE committing. A transfer that errored, stalled, was
	// cancelled, or fell short of the advertised size must not commit — and in
	// particular must not fire the POSC / close-notify close hook, which
	// publishes the object.committed webhook and records a `commit` in the
	// tracking DB. Fold the size check into copyErr so the commit decision has
	// a single source of truth.
	if copyErr == nil && totalSize >= 0 && totalCopied != totalSize {
		copyErr = fmt.Errorf("size mismatch: expected %d bytes from source but wrote %d", totalSize, totalCopied)
	}

	if copyErr != nil {
		// Discard the staged upload WITHOUT renaming it into place or firing
		// the close hook, then best-effort remove any partial object. Abort is
		// implemented by the POSC / close-notify file wrappers; a plain backend
		// file has no hook to suppress, so falling back to Close is safe.
		if ab, ok := destFile.(interface{ Abort() error }); ok {
			if abErr := ab.Abort(); abErr != nil {
				log.WithFields(fields).Warningf("Failed to abort staged destination file after copy failure: %v", abErr)
			}
		} else if closeErr := destFile.Close(); closeErr != nil {
			log.WithFields(fields).Warningf("Failed to close destination file after copy failure: %v", closeErr)
		}
		log.WithFields(fields).Errorf("Third-party copy failed: %v", copyErr)
		fmt.Fprintf(c.Writer, "failure: %s\n", copyErr.Error())
		c.Writer.Flush()
		if removeErr := fs.RemoveAll(c.Request.Context(), destPath); removeErr != nil {
			log.WithFields(fields).Warningf("Failed to clean up partial destination file after copy failure: %v", removeErr)
		}
		return
	}

	// Success: commit the object and fire the close hook (publish + tracking).
	// Close surfaces any deferred write/sync errors from the underlying handle;
	// POSC's own Close rolls back (removes the object) if the commit or the
	// close hook fails, so we best-effort remove and report failure here too.
	if closeErr := destFile.Close(); closeErr != nil {
		log.WithFields(fields).Errorf("Third-party copy commit failed: %v", closeErr)
		fmt.Fprintf(c.Writer, "failure: %s\n", closeErr.Error())
		c.Writer.Flush()
		if removeErr := fs.RemoveAll(c.Request.Context(), destPath); removeErr != nil {
			log.WithFields(fields).Warningf("Failed to clean up destination file after commit failure: %v", removeErr)
		}
		return
	}

	// Emit a final performance marker (in case the file was smaller
	// than markerInterval, or to report the final total) and then
	// the success line.
	writePerfMarker(c.Writer, totalCopied)
	fmt.Fprint(c.Writer, "success: Created\n")
	c.Writer.Flush()

	log.WithFields(fields).Infof("Third-party copy completed: %d bytes", totalCopied)
}

// writePerfMarker writes a single WLCG HTTP-TPC performance marker to the
// response body and flushes it so the client can see progress immediately.
func writePerfMarker(w gin.ResponseWriter, bytesTransferred int64) {
	fmt.Fprint(w, "Perf Marker\n")
	fmt.Fprint(w, "Stripe Index: 0\n")
	fmt.Fprintf(w, "Stripe Bytes Transferred: %d\n", bytesTransferred)
	fmt.Fprint(w, "Total Stripe Count: 1\n")
	fmt.Fprint(w, "End\n")
	w.Flush()
}

// isTPCRequest returns true when a COPY request carries a Source
// header, indicating a third-party copy (as opposed to a WebDAV
// same-server COPY).
func isTPCRequest(r *http.Request) bool {
	return r.Method == "COPY" && strings.TrimSpace(r.Header.Get("Source")) != ""
}

// transferHeaderPrefix is the case-insensitive prefix that the WLCG
// HTTP-TPC spec uses to carry headers intended for the source GET.
const transferHeaderPrefix = "Transferheader"

// transferHeaderDenyList contains header names (canonical form) that
// must NOT be forwarded even when sent with the TransferHeader prefix.
// These are hop-by-hop, framing, or security-sensitive headers whose
// override could break the HTTP exchange or enable request smuggling.
var transferHeaderDenyList = map[string]bool{
	"Content-Length":    true,
	"Host":              true,
	"Transfer-Encoding": true,
	"Connection":        true,
	"Keep-Alive":        true,
	"Te":                true,
	"Trailer":           true,
	"Upgrade":           true,
}

// maxTransferHeaders is the maximum number of TransferHeader* headers
// that will be forwarded to the source GET request.  This prevents a
// malicious or misconfigured client from inflating the outgoing request.
const maxTransferHeaders = 50

// forwardTransferHeaders scans inbound for headers whose name starts
// with "TransferHeader" (case-insensitive) and copies them onto dst
// with the prefix stripped.  For example, "TransferHeaderAuthorization:
// Bearer X" becomes "Authorization: Bearer X" on dst.
//
// Headers in the deny-list are silently skipped.  At most
// maxTransferHeaders headers are forwarded; any beyond that limit are
// silently dropped.
func forwardTransferHeaders(inbound http.Header, dst *http.Request) {
	prefixLen := len(transferHeaderPrefix)
	forwarded := 0
	for name, values := range inbound {
		// http.Header keys are already in canonical form, but the
		// prefix comparison needs to be case-insensitive because
		// the canonical form of "Transferheaderacceptranges" has a
		// lowercase 'h' after "Transfer".
		if len(name) <= prefixLen {
			continue
		}
		if !strings.EqualFold(name[:prefixLen], transferHeaderPrefix) {
			continue
		}
		stripped := name[prefixLen:]
		if stripped == "" {
			continue
		}
		canonical := http.CanonicalHeaderKey(stripped)
		if transferHeaderDenyList[canonical] {
			log.Debugf("TPC: skipping denied TransferHeader override for %s", canonical)
			continue
		}
		if forwarded >= maxTransferHeaders {
			log.Warningf("TPC: reached maximum of %d forwarded TransferHeaders; dropping %s", maxTransferHeaders, canonical)
			continue
		}
		// Override any existing header values on dst, but preserve
		// all values provided on the inbound request.
		dst.Header.Del(canonical)
		for _, v := range values {
			dst.Header.Add(canonical, v)
		}
		forwarded++
	}
}
