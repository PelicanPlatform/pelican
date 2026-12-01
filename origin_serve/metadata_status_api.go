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

// File metadata_status_api.go exposes the *client-facing* capability endpoints
// for an eventual-mode metadata publish: a query endpoint (read the current
// status) and a manage endpoint (cancel/delete a publish that's going badly).
//
// Unlike the operator/admin queue API (metadata_admin.go, gated by the origin
// admin scope), these endpoints carry NO auth middleware. Each queued row is
// minted two long random tokens at enqueue time; the origin hands the client
// URLs embedding those tokens on the upload response. Possession of the
// unguessable URL IS the authorization — the query token can only read, the
// manage token can also cancel. This lets the uploader manage its own publish
// without being issued a separate bearer token.
//
// SECURITY: because the token is a capability, it rides in the request URL
// path (/metadata_publish/<token>). Anything that records full request URLs —
// HTTP access logs, proxy logs, browser history — captures the token, and a
// reader of those logs could cancel a client's publish. Operators fronting the
// origin should scrub these paths from access logs (or the tokens from them).
// A future revision could move the token to an Authorization header or request
// body to keep it out of URLs entirely.

package origin_serve

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
)

// metadataStatusRoutePrefix is the path (under the origin_ui router group)
// where the capability endpoints are mounted. The full URL handed to clients
// is <Server.ExternalWebUrl><prefix>/<token>.
const metadataStatusRoutePrefix = "/api/v1.0/origin_ui/metadata_publish"

// newCapabilityToken returns a URL-safe, unguessable random token (192 bits).
func newCapabilityToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// newManagementTokens mints the (query, manage) token pair for a queued row.
func newManagementTokens() (query string, manage string, err error) {
	if query, err = newCapabilityToken(); err != nil {
		return "", "", err
	}
	if manage, err = newCapabilityToken(); err != nil {
		return "", "", err
	}
	return query, manage, nil
}

// metadataStatusURL builds the absolute capability URL for a token. Returns ""
// for an empty token (transactional rows) or an unparsable external URL.
func metadataStatusURL(token string) string {
	if token == "" {
		return ""
	}
	u, err := url.JoinPath(param.Server_ExternalWebUrl.GetString(), metadataStatusRoutePrefix, token)
	if err != nil {
		return ""
	}
	return u
}

// MetadataPublishStatusRes is the JSON body returned by the query endpoint.
// Fields are in alphabetical order of JSON key because the response used
// to be a map, which encoding/json writes with sorted keys.
type MetadataPublishStatusRes struct {
	Attempts      int       `json:"attempts" doc:"Publish attempts so far"`
	CreatedAt     time.Time `json:"created_at"`
	EventID       string    `json:"event_id"`
	LastError     string    `json:"last_error"`
	Namespace     string    `json:"namespace"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	ObjectPath    string    `json:"object_path"`
	State         string    `json:"state" doc:"pending (still being retried) or rejected (terminal)"`
}

// MetadataPublishCancelRes is the JSON body returned by the manage endpoint.
// Fields are in alphabetical order of JSON key (formerly a map).
type MetadataPublishCancelRes struct {
	Cancelled bool   `json:"cancelled"`
	EventID   string `json:"event_id"`
}

type metadataPublishTokenInput struct {
	Token string `path:"token" doc:"The query or manage capability token from the upload response"`
}

const metadataPublishNote = "No authentication: the unguessable capability token in the URL, handed to the uploader on the upload response, is the authorization. " +
	"Returns 503 when metadata publishing is not enabled on this origin."

var (
	metadataStatusRoute = httpapi.Define[metadataPublishTokenInput, httpapi.Response[MetadataPublishStatusRes]](huma.Operation{
		OperationID: "originGetMetadataPublishStatus",
		Method:      http.MethodGet,
		Path:        metadataStatusRoutePrefix + "/{token}",
		Tags:        []string{httpapi.TagOrigin},
		Summary:     "Get the status of an eventual-mode metadata publish",
		Description: metadataPublishNote + " Either the query or the manage token works. " +
			"A 404 means the token is unknown or the publish already completed (completed publishes are deleted).",
	}, httpapi.ResponseBody[OriginAdminError](http.StatusNotFound, "No pending or rejected publish for this token"),
		httpapi.ResponseBody[OriginAdminError](http.StatusInternalServerError, "Database error"),
		httpapi.ResponseBody[OriginAdminError](http.StatusServiceUnavailable, "Metadata publishing is not enabled on this origin"))

	metadataCancelRoute = httpapi.Define[metadataPublishTokenInput, httpapi.Response[MetadataPublishCancelRes]](huma.Operation{
		OperationID: "originCancelMetadataPublish",
		Method:      http.MethodDelete,
		Path:        metadataStatusRoutePrefix + "/{token}",
		Tags:        []string{httpapi.TagOrigin},
		Summary:     "Cancel an eventual-mode metadata publish",
		Description: metadataPublishNote + " Requires the manage token; the query token gets 403.",
	}, httpapi.ResponseBody[OriginAdminError](http.StatusForbidden, "The token is the read-only query token"),
		httpapi.ResponseBody[OriginAdminError](http.StatusNotFound, "No publish found for this token"),
		httpapi.ResponseBody[OriginAdminError](http.StatusInternalServerError, "Database error"),
		httpapi.ResponseBody[OriginAdminError](http.StatusServiceUnavailable, "Metadata publishing is not enabled on this origin"))
)

// RegisterMetadataStatusAPI mounts the capability endpoints on rg. It is
// registered WITHOUT auth middleware on purpose: the random token in the path
// is the capability. Call it with the same router group the admin API uses;
// the resulting paths are <group>/metadata_publish/:token.
func RegisterMetadataStatusAPI(rg *gin.RouterGroup) {
	metadataStatusRoute.Mount(rg, handleMetadataStatus)
	metadataCancelRoute.Mount(rg, handleMetadataCancel)
}

// requireStatusController returns an error that sends a 503 when metadata
// publishing is not enabled on this origin.
func requireStatusController() error {
	if metadataCtl == nil {
		return originAdminError(http.StatusServiceUnavailable, "metadata publishing is not enabled on this origin")
	}
	return nil
}

// metadataStatusView is the JSON body returned by the query endpoint.
func metadataStatusView(row *MetadataPublishRow) MetadataPublishStatusRes {
	return MetadataPublishStatusRes{
		EventID:       row.EventID,
		Namespace:     row.Namespace,
		ObjectPath:    row.ObjectPath,
		State:         row.State, // "pending" | "rejected"
		Attempts:      row.Attempts,
		LastError:     row.LastError,
		CreatedAt:     row.CreatedAt.UTC(),
		NextAttemptAt: row.NextAttemptAt.UTC(),
	}
}

// handleMetadataStatus (GET) reports the current state of a queued publish.
// Either capability token works. A 404 means the token is unknown OR the
// publish already completed successfully (successful rows are deleted).
func handleMetadataStatus(reqCtx context.Context, _ *metadataPublishTokenInput) (*httpapi.Response[MetadataPublishStatusRes], error) {
	if err := requireStatusController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	row, _, err := metadataCtl.queue.FindByToken(c.Param("token"))
	if errors.Is(err, ErrEventNotFound) {
		return nil, originAdminError(http.StatusNotFound,
			"no pending or rejected publish for this token (it may have already completed, or the token is unknown)")
	}
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	return httpapi.OK(metadataStatusView(row)), nil
}

// handleMetadataCancel (DELETE) cancels/deletes a publish. It requires the
// MANAGE token; the (read-only) query token gets a 403.
func handleMetadataCancel(reqCtx context.Context, _ *metadataPublishTokenInput) (*httpapi.Response[MetadataPublishCancelRes], error) {
	if err := requireStatusController(); err != nil {
		return nil, err
	}
	c := httpapi.GinContext(reqCtx)
	row, isManage, err := metadataCtl.queue.FindByToken(c.Param("token"))
	if errors.Is(err, ErrEventNotFound) {
		return nil, originAdminError(http.StatusNotFound, "no publish found for this token")
	}
	if err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	if !isManage {
		return nil, originAdminError(http.StatusForbidden, "this URL can only query status; use the manage URL to cancel")
	}
	if err := metadataCtl.queue.deleteByID(row.ID); err != nil {
		return nil, originAdminError(http.StatusInternalServerError, err.Error())
	}
	metadataAdminDeletes.WithLabelValues(row.Namespace).Inc()
	return httpapi.OK(MetadataPublishCancelRes{EventID: row.EventID, Cancelled: true}), nil
}
