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

// File metadata_admin.go exposes the operator-facing HTTP endpoints
// for inspecting and managing the metadata publish queue.
//
// The endpoints are registered under the existing origin_ui router
// group (mounted at /api/v1.0/origin_ui) and inherit its authentication
// stack: web_ui.AuthHandler + web_ui.AdminAuthHandler.

package origin_serve

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/httpapi"
)

// adminQueueRow is the JSON shape of one row as returned by the API.
// Mirrors MetadataPublishRow but uses external-friendly field names
// and excludes the internal autoincrement primary key.
type adminQueueRow struct {
	EventID       string    `json:"event_id"`
	Namespace     string    `json:"namespace"`
	ObjectPath    string    `json:"object_path"`
	ObjectSize    int64     `json:"object_size"`
	ETag          string    `json:"etag"`
	ObjectCreated time.Time `json:"object_created"`
	CreatedAt     time.Time `json:"created_at"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error"`
}

func adminQueueRowFromRow(r *MetadataPublishRow) adminQueueRow {
	return adminQueueRow{
		EventID:       r.EventID,
		Namespace:     r.Namespace,
		ObjectPath:    r.ObjectPath,
		ObjectSize:    r.ObjectSize,
		ETag:          r.ETag,
		ObjectCreated: r.ObjectCreated,
		CreatedAt:     r.CreatedAt,
		NextAttemptAt: r.NextAttemptAt,
		Attempts:      r.Attempts,
		LastError:     r.LastError,
	}
}

// OriginAdminError is the `{"error": "..."}` body the origin_serve admin
// endpoints send on failure.
type OriginAdminError struct {
	Error string `json:"error"`
}

// originAdminError returns an error a typed handler can return to send
// OriginAdminError with the given status; it writes exactly what
// c.AbortWithStatusJSON(status, gin.H{"error": msg}) wrote.
func originAdminError(status int, msg string) error {
	return httpapi.ErrorWithBody(status, OriginAdminError{Error: msg})
}

// QueueListRes is the body of GET /api/v1.0/origin_ui/metadata_queue.
// Fields are in alphabetical order of JSON key because the response used
// to be a map, which encoding/json writes with sorted keys.
type QueueListRes struct {
	Limit  int             `json:"limit" doc:"The limit query parameter as parsed (0 when absent or not an integer)"`
	Offset int             `json:"offset" doc:"The offset query parameter as parsed (0 when absent or not an integer)"`
	Rows   []adminQueueRow `json:"rows"`
}

// QueueRetryRes is the body of POST /api/v1.0/origin_ui/metadata_queue/{event_id}/retry.
// Fields are in alphabetical order of JSON key (formerly a map).
type QueueRetryRes struct {
	EventID       string    `json:"event_id"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
}

// QueueHealthRes is the body of GET /api/v1.0/origin_ui/metadata_queue/_health.
// Fields are in alphabetical order of JSON key (formerly a map).
type QueueHealthRes struct {
	OldestCreatedAt *time.Time       `json:"oldest_created_at,omitempty" doc:"Creation time of the oldest pending row; absent when the queue is empty"`
	PerNamespace    map[string]int64 `json:"per_namespace" doc:"Pending rows per namespace"`
	State           string           `json:"state" enum:"healthy,warning,error" doc:"Health derived from the age of the oldest pending row"`
	Total           int64            `json:"total" doc:"Total pending rows"`
}

type queueEventInput struct {
	EventID string `path:"event_id" doc:"The event ID of the queued row"`
}

type queueListInput struct {
	Namespace string `query:"namespace" doc:"Only list rows for this namespace"`
	Limit     string `query:"limit" doc:"Maximum number of rows (integer; ignored if not an integer)"`
	Offset    string `query:"offset" doc:"Number of rows to skip (integer; ignored if not an integer)"`
}

const metadataQueueBasePath = "/api/v1.0/origin_ui/metadata_queue"

var (
	errQueueNotFound = httpapi.ResponseBody[OriginAdminError](http.StatusNotFound, "No pending event with this ID")
	errQueueInternal = httpapi.ResponseBody[OriginAdminError](http.StatusInternalServerError, "Database error")
	errQueueDisabled = httpapi.ResponseBody[OriginAdminError](http.StatusServiceUnavailable, "Metadata publishing is not enabled on this origin")
)

const metadataQueueNote = "Inspects the V2 origin's metadata-publish queue. Returns 503 when metadata publishing is not enabled on this origin."

var (
	listQueueRoute = httpapi.Define[queueListInput, httpapi.Response[QueueListRes]](huma.Operation{
		OperationID: "originListMetadataQueue",
		Method:      http.MethodGet,
		Path:        metadataQueueBasePath,
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "List pending metadata-publish events",
		Description: metadataQueueNote + " Rows are sorted oldest first.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errQueueInternal, errQueueDisabled)

	queueHealthRoute = httpapi.Define[struct{}, httpapi.Response[QueueHealthRes]](huma.Operation{
		OperationID: "originGetMetadataQueueHealth",
		Method:      http.MethodGet,
		Path:        metadataQueueBasePath + "/_health",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Get the metadata-publish queue health",
		Description: metadataQueueNote,
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errQueueInternal, errQueueDisabled)

	getQueueRowRoute = httpapi.Define[queueEventInput, httpapi.Response[adminQueueRow]](huma.Operation{
		OperationID: "originGetMetadataQueueRow",
		Method:      http.MethodGet,
		Path:        metadataQueueBasePath + "/{event_id}",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Get a pending metadata-publish event",
		Description: metadataQueueNote,
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errQueueNotFound, errQueueInternal, errQueueDisabled)

	deleteQueueRowRoute = httpapi.Define[queueEventInput, struct{}](huma.Operation{
		OperationID:   "originDeleteMetadataQueueRow",
		Method:        http.MethodDelete,
		Path:          metadataQueueBasePath + "/{event_id}",
		Tags:          []string{httpapi.TagOriginUI},
		Summary:       "Drop a pending metadata-publish event",
		Description:   metadataQueueNote,
		DefaultStatus: http.StatusNoContent,
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errQueueNotFound, errQueueInternal, errQueueDisabled)

	retryQueueRowRoute = httpapi.Define[queueEventInput, httpapi.Response[QueueRetryRes]](huma.Operation{
		OperationID: "originRetryMetadataQueueRow",
		Method:      http.MethodPost,
		Path:        metadataQueueBasePath + "/{event_id}/retry",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Retry a pending metadata-publish event now",
		Description: metadataQueueNote + " Moves the event's next attempt to now without counting an extra attempt.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errQueueNotFound, errQueueInternal, errQueueDisabled)
)

// RegisterMetadataAdminAPI registers the metadata-queue admin endpoints
// on the supplied router group. Pass `gin.HandlerFunc`s for the auth
// middleware so the registrar doesn't need a hard dependency on
// web_ui.
func RegisterMetadataAdminAPI(rg *gin.RouterGroup, mw ...gin.HandlerFunc) {
	queue := rg.Group("/metadata_queue", mw...)
	listQueueRoute.Mount(queue, listQueueHandler)
	queueHealthRoute.Mount(queue, queueHealthHandler)
	getQueueRowRoute.Mount(queue, getQueueRowHandler)
	deleteQueueRowRoute.Mount(queue, deleteQueueRowHandler)
	retryQueueRowRoute.Mount(queue, retryQueueRowHandler)
}

// requireController is a guard for endpoints that need a live
// controller. Returns an error that sends a 503 when metadata is
// disabled at the origin.
func requireController() error {
	if metadataCtl == nil {
		return originAdminError(http.StatusServiceUnavailable, "metadata publishing is not enabled on this origin")
	}
	return nil
}

func listQueueHandler(reqCtx context.Context, _ *queueListInput) (*httpapi.Response[QueueListRes], error) {
	if err := requireController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	opts := listOptions{
		Namespace: c.Query("namespace"),
	}
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			opts.Limit = n
		}
	}
	if o := c.Query("offset"); o != "" {
		if n, err := strconv.Atoi(o); err == nil {
			opts.Offset = n
		}
	}
	rows, err := metadataCtl.queue.ListPending(opts)
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	out := make([]adminQueueRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, adminQueueRowFromRow(r))
	}
	return httpapi.OK(QueueListRes{
		Rows:   out,
		Limit:  opts.Limit,
		Offset: opts.Offset,
	}), nil
}

func getQueueRowHandler(reqCtx context.Context, _ *queueEventInput) (*httpapi.Response[adminQueueRow], error) {
	if err := requireController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	eventID := c.Param("event_id")
	row, err := metadataCtl.queue.FindByEventID(eventID)
	if errors.Is(err, ErrEventNotFound) {
		return nil, originAdminError(http.StatusNotFound, "event not found")
	}
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	return httpapi.OK(adminQueueRowFromRow(row)), nil
}

func deleteQueueRowHandler(reqCtx context.Context, _ *queueEventInput) (*struct{}, error) {
	if err := requireController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	eventID := c.Param("event_id")
	row, lookupErr := metadataCtl.queue.FindByEventID(eventID)
	if errors.Is(lookupErr, ErrEventNotFound) {
		return nil, originAdminError(http.StatusNotFound, "event not found")
	}
	if lookupErr != nil {
		return nil, originAdminError(http.StatusInternalServerError, lookupErr.Error())
	}
	if err := metadataCtl.queue.DeleteByEventID(eventID); err != nil {
		if errors.Is(err, ErrEventNotFound) {
			return nil, originAdminError(http.StatusNotFound, "event not found")
		}
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	metadataAdminDeletes.WithLabelValues(row.Namespace).Inc()
	return &struct{}{}, nil
}

func retryQueueRowHandler(reqCtx context.Context, _ *queueEventInput) (*httpapi.Response[QueueRetryRes], error) {
	if err := requireController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	eventID := c.Param("event_id")
	row, err := metadataCtl.queue.FindByEventID(eventID)
	if errors.Is(err, ErrEventNotFound) {
		return nil, originAdminError(http.StatusNotFound, "event not found")
	}
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	// Push next_attempt_at to now without bumping `attempts` (so the
	// retry curve isn't artificially compressed).
	if err := metadataCtl.queue.handle().Model(&MetadataPublishRow{}).
		Where("id = ?", row.ID).
		Update("next_attempt_at", time.Now().UTC()).Error; err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	return httpapi.OK(QueueRetryRes{EventID: eventID, NextAttemptAt: time.Now().UTC()}), nil
}

func queueHealthHandler(context.Context, *struct{}) (*httpapi.Response[QueueHealthRes], error) {
	if err := requireController(); err != nil {
		return nil, err
	}
	stats, err := metadataCtl.queue.QueueStats()
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	state := computeHealthState(stats.OldestCreatedAt, time.Now().UTC(), metadataCtl.warnAfter, metadataCtl.errorAfter)
	out := QueueHealthRes{
		State:        state,
		Total:        stats.Total,
		PerNamespace: stats.PerNamespace,
	}
	if stats.OldestCreatedAt != nil {
		oldest := stats.OldestCreatedAt.UTC()
		out.OldestCreatedAt = &oldest
	}
	return httpapi.OK(out), nil
}
