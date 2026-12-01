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

// File object_metadata_admin.go exposes the operator-facing HTTP
// endpoints for inspecting the local object-metadata tracking DB.
// Endpoints sit alongside the metadata-queue admin endpoints,
// inherit the same web_ui auth stack, and return JSON only.
//
// Routes (mounted under /api/v1.0/origin_ui by the caller):
//
//   GET  /object_metadata?namespace=N[&limit=L&offset=O]
//        List live (non-deleted) rows in a namespace, oldest first.
//
//   GET  /object_metadata/lookup?namespace=N&path=P[&history=H]
//        Single-object lookup: returns the live row (or 404) plus,
//        when `history` > 0, the most recent H history rows for the
//        same path.
//
//   GET  /object_metadata/history?namespace=N&path=P[&limit=L]
//        Full history listing for one object, oldest first.

package origin_serve

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/httpapi"
)

// adminObjectMetadataRow is the JSON shape of one live row.
type adminObjectMetadataRow struct {
	Namespace    string     `json:"namespace"`
	ObjectPath   string     `json:"object_path"`
	Size         int64      `json:"size"`
	ETag         string     `json:"etag"`
	EtagSource   string     `json:"etag_source"`
	BackendMtime time.Time  `json:"backend_mtime"`
	CreatedAt    time.Time  `json:"created_at"`
	LastModified time.Time  `json:"last_modified"`
	LastAccessed *time.Time `json:"last_accessed,omitempty"`
	Actor        string     `json:"actor"`
}

func adminRowFromLive(r *ObjectMetadataRow) adminObjectMetadataRow {
	return adminObjectMetadataRow{
		Namespace:    r.Namespace,
		ObjectPath:   r.ObjectPath,
		Size:         r.Size,
		ETag:         r.ETag,
		EtagSource:   r.EtagSource,
		BackendMtime: r.BackendMtime,
		CreatedAt:    r.CreatedAt,
		LastModified: r.LastModified,
		LastAccessed: r.LastAccessed,
		Actor:        r.Actor,
	}
}

// adminObjectMetadataHistoryRow is the JSON shape of one history row.
//
// Checksums and Extra are decoded server-side into typed objects so
// API consumers don't have to do a second JSON parse on a nested
// string. The raw column values in the DB stay as the canonical
// JSON-encoded form; the admin layer is what unwraps them.
type adminObjectMetadataHistoryRow struct {
	EventID      string         `json:"event_id"`
	Namespace    string         `json:"namespace"`
	ObjectPath   string         `json:"object_path"`
	EventType    string         `json:"event_type"`
	EventTS      time.Time      `json:"event_ts"`
	Size         *int64         `json:"size,omitempty"`
	ETag         *string        `json:"etag,omitempty"`
	EtagSource   *string        `json:"etag_source,omitempty"`
	BackendMtime *time.Time     `json:"backend_mtime,omitempty"`
	Checksums    map[string]any `json:"checksums"`
	Actor        string         `json:"actor"`
	Extra        map[string]any `json:"extra"`
}

func adminHistoryRowFromRow(r *ObjectMetadataHistoryRow) adminObjectMetadataHistoryRow {
	return adminObjectMetadataHistoryRow{
		EventID:      r.EventID,
		Namespace:    r.Namespace,
		ObjectPath:   r.ObjectPath,
		EventType:    r.EventType,
		EventTS:      r.EventTS,
		Size:         r.Size,
		ETag:         r.ETag,
		EtagSource:   r.EtagSource,
		BackendMtime: r.BackendMtime,
		Checksums:    decodeJSONColumnOrEmpty(r.ChecksumsJSON, r.EventID, "checksums_json"),
		Actor:        r.Actor,
		Extra:        decodeJSONColumnOrEmpty(r.Extra, r.EventID, "extra"),
	}
}

// decodeJSONColumnOrEmpty parses a stored-as-JSON column value into
// a generic map. On parse failure (which would indicate corruption
// or a future schema change) we log and return an empty map so the
// admin endpoint stays consumable. The hot path on a well-formed
// `{}` is a single json.Unmarshal call.
func decodeJSONColumnOrEmpty(raw, eventID, column string) map[string]any {
	if raw == "" || raw == "{}" {
		return map[string]any{}
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		log.Debugf("admin: failed to parse %s for event %s: %v", column, eventID, err)
		return map[string]any{}
	}
	return out
}

// ObjectMetadataListRes is the body of GET /api/v1.0/origin_ui/object_metadata.
// Fields are in alphabetical order of JSON key because the response used
// to be a map, which encoding/json writes with sorted keys.
type ObjectMetadataListRes struct {
	Count     int                      `json:"count" doc:"Number of rows returned"`
	Limit     int                      `json:"limit" doc:"Effective limit (default 100, at most 1000)"`
	Namespace string                   `json:"namespace"`
	Offset    int                      `json:"offset" doc:"Effective offset"`
	Rows      []adminObjectMetadataRow `json:"rows"`
}

// ObjectMetadataLookupRes is the body of GET /api/v1.0/origin_ui/object_metadata/lookup.
// Fields are in alphabetical order of JSON key (formerly a map).
type ObjectMetadataLookupRes struct {
	History   *[]adminObjectMetadataHistoryRow `json:"history,omitempty" doc:"The most recent history rows; present only when the history query parameter is a positive integer"`
	Live      *adminObjectMetadataRow          `json:"live,omitempty" doc:"The live row; absent when the object has no live row"`
	Namespace string                           `json:"namespace"`
	Path      string                           `json:"path"`
}

// ObjectMetadataHistoryRes is the body of GET /api/v1.0/origin_ui/object_metadata/history.
// Fields are in alphabetical order of JSON key (formerly a map).
type ObjectMetadataHistoryRes struct {
	Count     int                             `json:"count" doc:"Number of rows returned"`
	Limit     int                             `json:"limit" doc:"Effective limit (default 100, at most 1000)"`
	Namespace string                          `json:"namespace"`
	Path      string                          `json:"path"`
	Rows      []adminObjectMetadataHistoryRow `json:"rows"`
}

type objectMetadataListInput struct {
	Namespace string `query:"namespace" doc:"The namespace to list (required)"`
	Limit     string `query:"limit" doc:"Maximum rows (integer, default 100, at most 1000)"`
	Offset    string `query:"offset" doc:"Rows to skip (integer, default 0)"`
}

type objectMetadataLookupInput struct {
	Namespace string `query:"namespace" doc:"The object's namespace (required)"`
	Path      string `query:"path" doc:"The object's path (required)"`
	History   string `query:"history" doc:"Also return up to this many recent history rows (positive integer)"`
}

type objectMetadataHistoryInput struct {
	Namespace string `query:"namespace" doc:"The object's namespace (required)"`
	Path      string `query:"path" doc:"The object's path (required)"`
	Limit     string `query:"limit" doc:"Maximum rows (integer, default 100, at most 1000)"`
}

const objectMetadataBasePath = "/api/v1.0/origin_ui/object_metadata"

const objectMetadataNote = "Reads the V2 origin's local object-metadata tracking database. " +
	"Returns 503 when object-metadata tracking is not enabled on this origin."

var (
	errObjMetaBadRequest = httpapi.ResponseBody[OriginAdminError](http.StatusBadRequest, "A required query parameter is missing")
	errObjMetaInternal   = httpapi.ResponseBody[OriginAdminError](http.StatusInternalServerError, "Database error")
	errObjMetaDisabled   = httpapi.ResponseBody[OriginAdminError](http.StatusServiceUnavailable, "Object-metadata tracking is not enabled on this origin")

	listObjectMetadataRoute = httpapi.Define[objectMetadataListInput, httpapi.Response[ObjectMetadataListRes]](huma.Operation{
		OperationID: "originListObjectMetadata",
		Method:      http.MethodGet,
		Path:        objectMetadataBasePath,
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "List tracked objects in a namespace",
		Description: objectMetadataNote + " Lists live (non-deleted) rows, oldest first.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errObjMetaBadRequest, errObjMetaInternal, errObjMetaDisabled)

	lookupObjectMetadataRoute = httpapi.Define[objectMetadataLookupInput, httpapi.Response[ObjectMetadataLookupRes]](huma.Operation{
		OperationID: "originLookupObjectMetadata",
		Method:      http.MethodGet,
		Path:        objectMetadataBasePath + "/lookup",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Look up one tracked object",
		Description: objectMetadataNote + " Returns the object's live row and, when `history` is a positive integer, its most recent history rows. " +
			"Returns 404 when there is no live row and no history was requested.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errObjMetaBadRequest,
		httpapi.ResponseBody[OriginAdminError](http.StatusNotFound, "No live row for the namespace and path"),
		errObjMetaInternal, errObjMetaDisabled)

	historyObjectMetadataRoute = httpapi.Define[objectMetadataHistoryInput, httpapi.Response[ObjectMetadataHistoryRes]](huma.Operation{
		OperationID: "originListObjectMetadataHistory",
		Method:      http.MethodGet,
		Path:        objectMetadataBasePath + "/history",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "List the history of one tracked object",
		Description: objectMetadataNote + " Lists the object's history rows, oldest first.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden),
		errObjMetaBadRequest, errObjMetaInternal, errObjMetaDisabled)
)

// RegisterObjectMetadataAdminAPI registers the routes on the given
// router group. Pass any auth middlewares the caller wants applied.
func RegisterObjectMetadataAdminAPI(rg *gin.RouterGroup, mw ...gin.HandlerFunc) {
	om := rg.Group("/object_metadata", mw...)
	listObjectMetadataRoute.Mount(om, listObjectMetadataHandler)
	lookupObjectMetadataRoute.Mount(om, lookupObjectMetadataHandler)
	historyObjectMetadataRoute.Mount(om, historyObjectMetadataHandler)
}

// requireObjectMetadataDAO is the guard for endpoints that need the
// DAO. Returns an error that sends a 503 when tracking is disabled.
func requireObjectMetadataDAO() error {
	if objectMetaDAO == nil {
		return originAdminError(http.StatusServiceUnavailable, "object-metadata tracking is not enabled on this origin")
	}
	return nil
}

func listObjectMetadataHandler(reqCtx context.Context, _ *objectMetadataListInput) (*httpapi.Response[ObjectMetadataListRes], error) {
	if err := requireObjectMetadataDAO(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	ns := c.Query("namespace")
	if ns == "" {
		return nil, originAdminError(http.StatusBadRequest, "missing required query parameter: namespace")
	}
	limit := 100
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			limit = n
		}
	}
	offset := 0
	if o := c.Query("offset"); o != "" {
		if n, err := strconv.Atoi(o); err == nil {
			offset = n
		}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}

	var rows []ObjectMetadataRow
	err := objectMetaDAO.db.WithContext(c.Request.Context()).
		Where("namespace = ? AND deleted_at IS NULL", ns).
		Order("created_at ASC").
		Limit(limit).
		Offset(offset).
		Find(&rows).Error
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	out := make([]adminObjectMetadataRow, 0, len(rows))
	for i := range rows {
		out = append(out, adminRowFromLive(&rows[i]))
	}
	return httpapi.OK(ObjectMetadataListRes{
		Namespace: ns,
		Rows:      out,
		Limit:     limit,
		Offset:    offset,
		Count:     len(out),
	}), nil
}

func lookupObjectMetadataHandler(reqCtx context.Context, _ *objectMetadataLookupInput) (*httpapi.Response[ObjectMetadataLookupRes], error) {
	if err := requireObjectMetadataDAO(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	ns := c.Query("namespace")
	path := c.Query("path")
	if ns == "" || path == "" {
		return nil, originAdminError(http.StatusBadRequest, "missing required query parameters: namespace, path")
	}
	live, err := objectMetaDAO.LookupLive(c.Request.Context(), ns, path)
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	resp := ObjectMetadataLookupRes{
		Namespace: ns,
		Path:      path,
	}
	if live != nil {
		row := adminRowFromLive(live)
		resp.Live = &row
	}
	// Optional inline history: ?history=N
	if h := c.Query("history"); h != "" {
		if n, err := strconv.Atoi(h); err == nil && n > 0 {
			hrows, hErr := objectMetaDAO.ListHistory(c.Request.Context(), ns, path, n)
			if hErr != nil {
				return nil, originAdminError(http.StatusInternalServerError, hErr.Error())
			}
			out := make([]adminObjectMetadataHistoryRow, 0, len(hrows))
			for _, r := range hrows {
				out = append(out, adminHistoryRowFromRow(r))
			}
			resp.History = &out
		}
	}
	if live == nil {
		// 404 only when no live AND no history was requested —
		// caller intent ambiguous, default to "no live = 404".
		if resp.History == nil {
			return nil, originAdminError(http.StatusNotFound, "no live row for the supplied (namespace, path)")
		}
	}
	return httpapi.OK(resp), nil
}

func historyObjectMetadataHandler(reqCtx context.Context, _ *objectMetadataHistoryInput) (*httpapi.Response[ObjectMetadataHistoryRes], error) {
	if err := requireObjectMetadataDAO(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	ns := c.Query("namespace")
	path := c.Query("path")
	if ns == "" || path == "" {
		return nil, originAdminError(http.StatusBadRequest, "missing required query parameters: namespace, path")
	}
	limit := 100
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			limit = n
		}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := objectMetaDAO.ListHistory(c.Request.Context(), ns, path, limit)
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	out := make([]adminObjectMetadataHistoryRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, adminHistoryRowFromRow(r))
	}
	return httpapi.OK(ObjectMetadataHistoryRes{
		Namespace: ns,
		Path:      path,
		Rows:      out,
		Limit:     limit,
		Count:     len(out),
	}), nil
}
