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

package transfer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/client_agent"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/oauth2/issuer"
)

// handlePing handles GET /api/v1.0/transfer/ping
// This is an unauthenticated endpoint that returns a simple health check,
// allowing clients to discover whether the transfer service is enabled. It
// also advertises the OIDC discovery URL of the server's local issuer, so the
// CLI knows where to obtain a pelican.transfer-scoped token.
func handlePing() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"service": "transfer",
			"issuer":  issuer.LocalIssuerServiceURL(),
		})
	}
}

// handleCreateTransferJob handles POST /api/v1.0/transfer/jobs
func handleCreateTransferJob(db *gorm.DB, tm *client_agent.TransferManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner, err := getOwner(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to determine request owner",
			})
			return
		}

		var req TransferJobCreateRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{
				Code:  "INVALID_REQUEST",
				Error: "Invalid request body: " + err.Error(),
			})
			return
		}

		// When running on an origin, enforce that every transfer involves
		// at least one path under the origin's federation prefixes.
		if len(allowedPrefixes) > 0 {
			for _, t := range req.Transfers {
				if !transferMatchesPrefixes(t, allowedPrefixes) {
					c.JSON(http.StatusForbidden, ErrorResponse{
						Code:  "PATH_NOT_ALLOWED",
						Error: "Transfer source or destination must be under one of the origin's exported namespaces",
					})
					return
				}
			}
		}

		// A standalone transfer server accepts arbitrary raw http(s) endpoints, so
		// vet each one against the SSRF policy to keep the server from being used
		// as a pivot to internal services (e.g. cloud metadata at 169.254.169.254).
		// pelican:// endpoints are resolved through the federation and are not
		// checked here.
		if err := validateTransferEndpointsSSRF(c.Request.Context(), req.Transfers); err != nil {
			log.Warnf("Rejecting transfer job on SSRF policy: %v", err)
			c.JSON(http.StatusForbidden, ErrorResponse{
				Code:  "ENDPOINT_NOT_ALLOWED",
				Error: "Transfer endpoint is not permitted",
			})
			return
		}

		// Build transfer options, potentially including credential tokens
		options, err := buildTransferOptionsWithCredentials(db, owner, req)
		if err != nil {
			log.Errorf("Failed to build transfer options: %v", err)
			c.JSON(http.StatusBadRequest, ErrorResponse{
				Code:  "INVALID_REQUEST",
				Error: "Failed to resolve credentials: " + err.Error(),
			})
			return
		}

		// Convert to client_agent.TransferRequest format
		agentTransfers := make([]client_agent.TransferRequest, len(req.Transfers))
		for i, t := range req.Transfers {
			agentTransfers[i] = client_agent.TransferRequest{
				Operation:   t.Operation,
				Source:      t.Source,
				Destination: t.Destination,
				Recursive:   t.Recursive,
			}
		}

		// Durably record the job BEFORE starting execution, under an ID we
		// choose. The persisted row (with the full request body and credential
		// refs) is the precondition for the job running: if this write fails we
		// never submit, so there is no orphaned in-flight job, and the eager
		// completion callback and the crash-recovery reconciler can always find
		// the row for a job that has begun.
		reqBody, _ := json.Marshal(req)
		var srcCredID, dstCredID *string
		if req.SourceCredentialID != "" {
			srcCredID = &req.SourceCredentialID
		}
		if req.DestCredentialID != "" {
			dstCredID = &req.DestCredentialID
		}

		jobID := uuid.NewString()
		now := time.Now()
		dbJob := TransferJob{
			ID:                 jobID,
			UserID:             owner.UserID,
			AgentJobID:         &jobID,
			SourceCredentialID: srcCredID,
			DestCredentialID:   dstCredID,
			RequestBody:        string(reqBody),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if err := db.Create(&dbJob).Error; err != nil {
			log.Errorf("Failed to persist transfer job: %v", err)
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to record transfer job",
			})
			return
		}

		// Start execution under the same ID.
		job, err := tm.CreateJobWithID(jobID, agentTransfers, options)
		if err != nil {
			log.Errorf("Failed to create transfer job: %v", err)
			// The row exists but the job never started; mark it terminal so it
			// isn't left dangling (and isn't resurrected by the reconciler).
			db.Model(&TransferJob{}).Where("id = ?", jobID).Updates(map[string]any{
				"completed_at": time.Now(),
				"status":       client_agent.StatusFailed,
				"error":        "failed to start job: " + err.Error(),
				"updated_at":   time.Now(),
			})
			if errors.Is(err, client_agent.ErrTooManyJobs) {
				c.JSON(http.StatusTooManyRequests, ErrorResponse{
					Code:  "TOO_MANY_JOBS",
					Error: err.Error(),
				})
				return
			}
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to create transfer job: " + err.Error(),
			})
			return
		}

		// Read the job's mutable status under the manager's lock: the
		// asynchronous executeJob goroutine started by CreateJobWithID may
		// already be updating job.Status concurrently with this handler.
		snapshot := tm.SnapshotJobResponse(job)

		// Synchronous mode: when the client asks for an event stream, deliver the
		// whole transfer over this one connection. The first event carries the
		// job ID (so the client can persist it and, if the stream drops, resume
		// by reconnecting to GET /jobs/:id/events), then status until terminal.
		if wantsEventStream(c) {
			tm.StreamJobEvents(c, snapshot.JobID, snapshot.Status)
			return
		}

		c.JSON(http.StatusCreated, TransferJobResponse{
			JobID:     snapshot.JobID,
			Status:    snapshot.Status,
			CreatedAt: snapshot.CreatedAt,
			Transfers: req.Transfers,
		})
	}
}

// wantsEventStream reports whether the client asked for a Server-Sent Events
// response (Accept: text/event-stream).
func wantsEventStream(c *gin.Context) bool {
	return strings.Contains(c.GetHeader("Accept"), "text/event-stream")
}

// handleTransferJobEvents streams a job's status as Server-Sent Events until it
// reaches a terminal state, letting a client wait for completion without
// polling. GET /api/v1.0/transfer/jobs/:job_id/events.
func handleTransferJobEvents(db *gorm.DB, tm *client_agent.TransferManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner, err := getOwner(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, ErrorResponse{Code: "INTERNAL", Error: "Failed to determine request owner"})
			return
		}
		jobID := c.Param("job_id")
		// Authorize + confirm existence via the owner-scoped durable record. The
		// derived status is the fallback for a job no longer in the manager's
		// memory (e.g. after a restart, where the reconciler recorded its outcome).
		var dbJob TransferJob
		if err := db.Where("id = ? AND user_id = ?", jobID, owner.UserID).First(&dbJob).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusNotFound, ErrorResponse{Code: "NOT_FOUND", Error: "Transfer job not found"})
			} else {
				c.JSON(http.StatusInternalServerError, ErrorResponse{Code: "INTERNAL", Error: "Failed to load transfer job"})
			}
			return
		}
		tm.StreamJobEvents(c, jobID, deriveJobStatus(dbJob))
	}
}

// handleGetTransferJob handles GET /api/v1.0/transfer/jobs/:job_id
func handleGetTransferJob(db *gorm.DB, tm *client_agent.TransferManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner, err := getOwner(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to determine request owner",
			})
			return
		}

		jobID := c.Param("job_id")

		// Verify ownership via DB
		var dbJob TransferJob
		if err := db.Where("id = ? AND user_id = ?",
			jobID, owner.UserID).First(&dbJob).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusNotFound, ErrorResponse{
					Code:  "NOT_FOUND",
					Error: "Transfer job not found",
				})
			} else {
				c.JSON(http.StatusInternalServerError, ErrorResponse{
					Code:  "INTERNAL",
					Error: "Failed to retrieve transfer job",
				})
			}
			return
		}

		// Get live status from transfer manager
		job, err := tm.GetJob(jobID)
		if err != nil {
			// Job may have been evicted from memory; derive status from
			// saved metadata, or fall back to "unknown".
			c.JSON(http.StatusOK, TransferJobStatus{
				JobID:              dbJob.ID,
				Status:             deriveJobStatus(dbJob),
				CreatedAt:          dbJob.CreatedAt,
				CompletedAt:        dbJob.CompletedAt,
				SourceCredentialID: derefStringPtr(dbJob.SourceCredentialID),
				DestCredentialID:   derefStringPtr(dbJob.DestCredentialID),
				Error:              dbJob.Error,
			})
			return
		}

		// Sync completion metadata to the transfer_jobs row
		updates := map[string]any{
			"updated_at": time.Now(),
		}
		if job.CompletedAt != nil {
			updates["completed_at"] = job.CompletedAt
		}
		if job.Error != nil {
			updates["error"] = job.Error.Error()
		}
		if len(updates) > 1 {
			db.Model(&TransferJob{}).Where("id = ?", jobID).Updates(updates)
		}

		c.JSON(http.StatusOK, TransferJobStatus{
			JobID:              job.ID,
			Status:             job.Status,
			CreatedAt:          job.CreatedAt,
			CompletedAt:        job.CompletedAt,
			SourceCredentialID: derefStringPtr(dbJob.SourceCredentialID),
			DestCredentialID:   derefStringPtr(dbJob.DestCredentialID),
			// The job is still in memory, so its byte counts are real and
			// may legitimately be zero. The evicted branch above leaves
			// Progress nil instead, which is how a reader tells "no bytes
			// yet" from "no longer knowable".
			Progress: tm.GetJobProgress(job),
			Error:    errorToString(job.Error),
		})
	}
}

// handleListTransferJobs handles GET /api/v1.0/transfer/jobs
func handleListTransferJobs(db *gorm.DB, tm *client_agent.TransferManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner, err := getOwner(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to determine request owner",
			})
			return
		}

		status := c.Query("status")
		limitStr := c.DefaultQuery("limit", "10")
		offsetStr := c.DefaultQuery("offset", "0")

		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit < 1 {
			limit = 10
		}
		if limit > 100 {
			limit = 100
		}

		offset, err := strconv.Atoi(offsetStr)
		if err != nil || offset < 0 {
			offset = 0
		}

		query := db.Where("transfer_jobs.user_id = ?", owner.UserID)
		inFlightFilter := false
		switch status {
		case "":
		case client_agent.StatusCompleted, client_agent.StatusFailed, client_agent.StatusCancelled:
			// A finished job's status is on its row (see persistTerminalJob), so
			// the database can filter before it pages.
			query = query.Where(terminalStatusClause(status))
		case client_agent.StatusPending, client_agent.StatusRunning:
			// Only the transfer manager knows whether an unfinished job has
			// started, so these are filtered in memory below. Unfinished jobs
			// are bounded by the manager's admission limit, so loading all of a
			// user's is cheap.
			query = query.Where("transfer_jobs.completed_at IS NULL")
			inFlightFilter = true
		default:
			c.JSON(http.StatusBadRequest, ErrorResponse{
				Code:  "INVALID_REQUEST",
				Error: "Unknown status filter " + strconv.Quote(status),
			})
			return
		}

		var total int64
		var jobs []TransferJob
		if inFlightFilter {
			err = query.Order("transfer_jobs.created_at DESC").Find(&jobs).Error
		} else {
			err = query.Model(&TransferJob{}).Count(&total).Error
			if err == nil {
				err = query.Order("transfer_jobs.created_at DESC").Limit(limit).Offset(offset).Find(&jobs).Error
			}
		}
		if err != nil {
			log.Errorf("Failed to list transfer jobs: %v", err)
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to retrieve transfer jobs",
			})
			return
		}

		resp := make([]TransferJobStatus, 0, len(jobs))
		for _, job := range jobs {
			// Prefer live status from the transfer manager; fall back to
			// metadata-derived status for evicted jobs.
			jobStatus := deriveJobStatus(job)
			var progress *client_agent.JobProgress
			if liveJob, err := tm.GetJob(job.ID); err == nil {
				jobStatus = liveJob.Status
				progress = tm.GetJobProgress(liveJob)
			}

			if inFlightFilter && jobStatus != status {
				continue
			}

			resp = append(resp, TransferJobStatus{
				JobID:              job.ID,
				Status:             jobStatus,
				CreatedAt:          job.CreatedAt,
				CompletedAt:        job.CompletedAt,
				SourceCredentialID: derefStringPtr(job.SourceCredentialID),
				DestCredentialID:   derefStringPtr(job.DestCredentialID),
				Progress:           progress,
				Error:              job.Error,
			})
		}
		if inFlightFilter {
			total = int64(len(resp))
			resp = resp[min(offset, len(resp)):min(offset+limit, len(resp))]
		}

		c.JSON(http.StatusOK, TransferJobListResponse{
			Jobs:   resp,
			Total:  int(total),
			Limit:  limit,
			Offset: offset,
		})
	}
}

// handleCancelTransferJob handles DELETE /api/v1.0/transfer/jobs/:job_id
func handleCancelTransferJob(db *gorm.DB, tm *client_agent.TransferManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner, err := getOwner(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to determine request owner",
			})
			return
		}

		jobID := c.Param("job_id")

		// Verify ownership
		var dbJob TransferJob
		if err := db.Where("id = ? AND user_id = ?",
			jobID, owner.UserID).First(&dbJob).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusNotFound, ErrorResponse{
					Code:  "NOT_FOUND",
					Error: "Transfer job not found",
				})
			} else {
				c.JSON(http.StatusInternalServerError, ErrorResponse{
					Code:  "INTERNAL",
					Error: "Failed to retrieve transfer job",
				})
			}
			return
		}

		cancelled, completed, err := tm.CancelJob(jobID)
		if err != nil {
			if err.Error() == "job not found" {
				// Job already evicted from memory; record cancellation.
				now := time.Now()
				db.Model(&TransferJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
					"updated_at":   now,
					"completed_at": now,
					"status":       client_agent.StatusCancelled,
				})
				c.JSON(http.StatusOK, gin.H{
					"job_id":  jobID,
					"message": "Job cancelled",
				})
				return
			}
			c.JSON(http.StatusInternalServerError, ErrorResponse{
				Code:  "INTERNAL",
				Error: "Failed to cancel job: " + err.Error(),
			})
			return
		}

		// Record cancellation only when something was actually cancelled. This
		// write lands after CancelJob (and thus after the persistTerminalJob
		// callback fired by executeJob), so "cancelled" is the final durable
		// status. If the job had already finished on its own (cancelled == 0), the
		// callback's terminal status stands, so we don't overwrite it.
		now := time.Now()
		updates := map[string]interface{}{
			"updated_at":   now,
			"completed_at": now,
		}
		if cancelled > 0 {
			updates["status"] = client_agent.StatusCancelled
		}
		db.Model(&TransferJob{}).Where("id = ?", jobID).Updates(updates)

		c.JSON(http.StatusOK, gin.H{
			"job_id":              jobID,
			"transfers_cancelled": cancelled,
			"transfers_completed": completed,
		})
	}
}

// buildTransferOptionsWithCredentials builds client.TransferOption slice,
// using dynamic token providers so credentials are resolved at transfer
// execution time rather than at job submission time.
func buildTransferOptionsWithCredentials(db *gorm.DB, owner ownerIdentity, req TransferJobCreateRequest) ([]client.TransferOption, error) {
	var options []client.TransferOption

	// If a source credential is specified, verify it exists now but provide
	// a dynamic provider so the token is fetched fresh at execution time.
	// For TPC, the source token is sent to the source server (via HEAD) and
	// also forwarded as TransferHeaderAuthorization to the destination.
	if req.SourceCredentialID != "" {
		if _, err := getOwnedCredential(db, req.SourceCredentialID, owner); err != nil {
			return nil, errors.Wrap(err, "failed to resolve source credential")
		}
		provider := newCredentialTokenProvider(db, req.SourceCredentialID, owner)
		options = append(options, client.WithSourceTokenProvider(provider))
	}

	// If a destination credential is specified, provide its token as the
	// main Authorization header sent to the destination server.
	if req.DestCredentialID != "" {
		if _, err := getOwnedCredential(db, req.DestCredentialID, owner); err != nil {
			return nil, errors.Wrap(err, "failed to resolve destination credential")
		}
		provider := newCredentialTokenProvider(db, req.DestCredentialID, owner)
		options = append(options, client.WithTokenProvider(provider))
	}

	// Apply other options
	if len(req.Options.Caches) > 0 {
		cacheURLs := make([]*url.URL, 0, len(req.Options.Caches))
		for _, cacheStr := range req.Options.Caches {
			cacheURL, err := url.Parse(cacheStr)
			if err != nil {
				return nil, errors.Wrapf(err, "invalid cache URL: %s", cacheStr)
			}
			cacheURLs = append(cacheURLs, cacheURL)
		}
		options = append(options, client.WithCaches(cacheURLs...))
	}

	return options, nil
}

func derefStringPtr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func errorToString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// deriveJobStatus infers a transfer job's status from its persisted metadata
// when the in-memory agent job is no longer available (e.g. after eviction or
// server restart).  The persisted Status is authoritative when present (it
// distinguishes "cancelled" from "completed"); the (completed_at, error)
// heuristic is only a fallback for rows written before a terminal status was
// recorded:
//   - Status recorded                   → that status
//   - CompletedAt set + Error non-empty → "failed"
//   - CompletedAt set + no Error        → "completed"
//   - otherwise                         → "unknown"
func deriveJobStatus(job TransferJob) string {
	if job.Status != "" {
		return job.Status
	}
	if job.CompletedAt != nil {
		if job.Error != "" {
			return "failed"
		}
		return "completed"
	}
	return "unknown"
}

// terminalStatusClause returns a WHERE clause selecting the transfer_jobs rows
// for which deriveJobStatus returns status, one of the terminal statuses. It
// mirrors deriveJobStatus, including its fallback for rows written before the
// status column was filled in, so filtering in the database agrees with the
// status each row reports.
func terminalStatusClause(status string) clause.Expr {
	switch status {
	case client_agent.StatusFailed:
		return gorm.Expr("(transfer_jobs.status = ? OR (transfer_jobs.status = '' AND transfer_jobs.completed_at IS NOT NULL AND transfer_jobs.error != ''))", status)
	case client_agent.StatusCompleted:
		return gorm.Expr("(transfer_jobs.status = ? OR (transfer_jobs.status = '' AND transfer_jobs.completed_at IS NOT NULL AND transfer_jobs.error = ''))", status)
	default:
		return gorm.Expr("transfer_jobs.status = ?", status)
	}
}

// Ensure uuid is used (it's imported for potential future use in job IDs)
var _ = uuid.New

// transferMatchesPrefixes returns true if the transfer item's source or
// destination path falls under at least one of the given federation prefixes.
func transferMatchesPrefixes(t TransferItem, prefixes []string) bool {
	srcPath := extractPath(t.Source)
	dstPath := extractPath(t.Destination)
	for _, prefix := range prefixes {
		if pathUnderPrefix(srcPath, prefix) || pathUnderPrefix(dstPath, prefix) {
			return true
		}
	}
	return false
}

// extractPath returns the path component of a URL string.  For bare paths
// (no scheme) it returns the input cleaned.  For URLs it strips the
// scheme and authority portions.
// validateTransferEndpointsSSRF rejects transfers whose source or destination is
// a raw http(s) URL resolving to a non-publicly-routable address, so the transfer
// server cannot be used as an SSRF pivot to internal services. Non-http(s)
// endpoints (e.g. pelican://) are resolved through the federation/director and
// are out of scope here. This is a point-in-time resolution check (see
// config.CheckSSRFHost); an SSRF-safe dialer on the data path would additionally
// defeat DNS rebinding.
func validateTransferEndpointsSSRF(ctx context.Context, transfers []TransferItem) error {
	check := func(raw string) error {
		if raw == "" {
			return nil
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil // malformed endpoints are rejected later in the pipeline
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			return config.CheckSSRFHost(ctx, u.Hostname())
		}
		return nil
	}
	for _, t := range transfers {
		if err := check(t.Source); err != nil {
			return err
		}
		if err := check(t.Destination); err != nil {
			return err
		}
	}
	return nil
}

func extractPath(raw string) string {
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		return path.Clean(u.Path)
	}
	return path.Clean(raw)
}

// pathUnderPrefix reports whether p is equal to or nested under prefix.
// Both are expected to be cleaned absolute paths.
func pathUnderPrefix(p, prefix string) bool {
	if p == "" || prefix == "" {
		return false
	}
	// Ensure consistent trailing-slash handling
	cleanPrefix := strings.TrimRight(prefix, "/")
	cleanPath := strings.TrimRight(p, "/")
	if cleanPath == cleanPrefix {
		return true
	}
	return strings.HasPrefix(cleanPath, cleanPrefix+"/")
}
