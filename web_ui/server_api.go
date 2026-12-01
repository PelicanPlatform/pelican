/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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
package web_ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
)

type (
	// DowntimeInput is the request body of the downtime create and update
	// routes. Every field is optional (required:"false" is documentation
	// only; the body is decoded by the handler).
	DowntimeInput struct {
		CreatedBy   string                  `json:"createdBy" required:"false" doc:"Ignored on create (the caller is recorded); on update, replaces the stored value when non-empty"` // Person who created this downtime
		UpdatedBy   string                  `json:"updatedBy" required:"false" doc:"Ignored; the caller is recorded"`                                                                 // Person who last updated this downtime
		ServerName  string                  `json:"serverName" required:"false" doc:"The server's name. On an Origin or Cache, defaults to this server; ignored on update"`           // Empty for Origin/Cache input; Not empty for Registry input
		ServerID    string                  `json:"serverId" required:"false" doc:"The server's ID. On an Origin or Cache, defaults to this server; ignored on update"`
		Source      string                  `json:"source" required:"false" doc:"The Pelican service that set the downtime (registry, origin or cache); set by the server when empty"` // Automatically set by the server; should only be set by input during testing
		Class       server_structs.Class    `json:"class" required:"false" doc:"SCHEDULED or UNSCHEDULED"`
		Description string                  `json:"description" required:"false" doc:"Free-text description"`
		Severity    server_structs.Severity `json:"severity" required:"false" doc:"One of: Outage (completely inaccessible), Severe (most services down), Intermittent Outage (may be up for some of the time), No Significant Outage Expected (you shouldn't notice)"`
		StartTime   int64                   `json:"startTime" required:"false" doc:"Start of the downtime, in milliseconds since the Unix epoch (UTC)"`                                          // Epoch UTC in seconds
		EndTime     int64                   `json:"endTime" required:"false" doc:"End of the downtime, in milliseconds since the Unix epoch (UTC); -1 for no end. Must not be before startTime"` // Epoch UTC in seconds
	}
)

// Get the Pelican service that set the downtime
func getDowntimeSource() (string, error) {
	enabledServers := config.GetEnabledServerString(true)
	if len(enabledServers) == 0 {
		log.Warningf("Downtime source is not set. No Pelican service is enabled.")
		return "", errors.New("No Pelican service is enabled")
	}
	// Multiple servers in a single process ("federation in a box") are not supported.
	// Because it only happens in testing, we don't need to handle it.
	if len(enabledServers) > 1 {
		log.Warningf("Downtime source is not set. Cannot determine which Pelican service set the downtime. Multiple servers are enabled: %s", enabledServers)
		return "", nil
	}
	// Only one server is enabled
	enabledServer := enabledServers[0]
	return enabledServer, nil
}

func isValidClass(class server_structs.Class) bool {
	validClasses := map[server_structs.Class]bool{
		server_structs.SCHEDULED:   true,
		server_structs.UNSCHEDULED: true,
	}
	return validClasses[class]
}

func isValidSeverity(severity server_structs.Severity) bool {
	validSeverities := map[server_structs.Severity]bool{
		server_structs.Outage:                      true,
		server_structs.Severe:                      true,
		server_structs.IntermittentOutage:          true,
		server_structs.NoSignificantOutageExpected: true,
	}
	return validSeverities[severity]
}

func isValidTimeRange(startTime, endTime int64) bool {
	// Check both startTime and endTime are in milliseconds
	// All reasonable millisecond timestamps today are >= 10^11, so
	// 0 < timestamp < 10^11 => not valid
	const msThreshold = int64(100_000_000_000)

	// startTime must be non‑negative, and if non‑zero, large enough to be ms
	if startTime < 0 {
		return false
	}
	if startTime != 0 && startTime < msThreshold {
		return false
	}

	// endTime must be either:
	//  • the special IndefiniteEndTime,
	//  • zero (meaning “not provided” in partial update), or
	//  • a non‑negative ms value ≥ msThreshold
	if endTime < 0 && endTime != server_structs.IndefiniteEndTime {
		return false
	}
	if endTime != 0 && endTime != server_structs.IndefiniteEndTime && endTime < msThreshold {
		return false
	}

	// When endTime is indefinite, the downtime is considered ongoing forever
	// Note: when you do a partial update and not provide startTime/endTime,
	// they are 0 by default and should be considered as valid input
	if endTime == server_structs.IndefiniteEndTime {
		return true
	}
	return startTime <= endTime
}

func validateDowntimeInput(downtimeInput DowntimeInput) error {
	if downtimeInput.Class != "" && !isValidClass(downtimeInput.Class) {
		return errors.New("Invalid input downtime class")
	}
	if downtimeInput.Severity != "" && !isValidSeverity(downtimeInput.Severity) {
		return errors.New("Invalid input downtime severity")
	}
	if !isValidTimeRange(downtimeInput.StartTime, downtimeInput.EndTime) {
		return errors.New("Invalid downtime time range")
	}
	return nil
}

// downtimeMutationNote describes who may call the downtime-mutating routes.
const downtimeMutationNote = "Allowed for a server administrator (login cookie), or for a registered Origin/Cache server " +
	"presenting a bearer token issued by itself with the `pelican.downtime_create`, `pelican.downtime_modify` or " +
	"`pelican.downtime_delete` scope (for POST, PUT and DELETE respectively); Origins and Caches use this to mirror " +
	"their downtimes to the Registry.\n\n" +
	"At the Registry, a downtime authored by an Origin or Cache may be changed only by that server, and a " +
	"Registry-authored downtime only by an administrator; other callers get 403. " +
	"On an Origin or Cache, a successful change is also mirrored to the Registry on a best-effort basis."

// DowntimeIDInput identifies a downtime by its UUID.
type DowntimeIDInput struct {
	UUID string `path:"uuid" doc:"The downtime's UUID"`
}

var createDowntimeRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.Downtime]](huma.Operation{
	OperationID: "createDowntime",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/downtime",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "Create a downtime",
	Description: "On an Origin or Cache, creates a downtime for this server; the server's name and ID are filled in when " +
		"not given. On the Registry, creates a downtime for any server in the federation. " +
		"The new downtime gets a fresh UUID.\n\n" +
		"`startTime` and `endTime` are milliseconds since the Unix epoch (UTC); `endTime` may be -1 for a downtime with no end. " +
		"`class` is `SCHEDULED` or `UNSCHEDULED`. " +
		"`source` is normally set by the server to the service that created the downtime.\n\n" + downtimeMutationNote,
}, httpapi.AdminRequired(), httpapi.RequestBody[DowntimeInput](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

var createDowntimeWithIDRoute = httpapi.Define[DowntimeIDInput, httpapi.Response[server_structs.Downtime]](huma.Operation{
	OperationID: "createDowntimeWithId",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/downtime/{uuid}",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "Create a downtime with a given UUID",
	Description: "Like `POST /api/v1.0/downtime`, but the downtime gets the UUID in the path. " +
		"Origins and Caches use this to mirror a downtime to the Registry under the same UUID. " +
		"If a downtime with that UUID already exists, it is overwritten (subject to the same ownership checks as an update).\n\n" +
		downtimeMutationNote,
}, httpapi.AdminRequired(), httpapi.RequestBody[DowntimeInput](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// HandleCreateDowntimeWithID serves createDowntimeWithIDRoute.
func HandleCreateDowntimeWithID(reqCtx context.Context, _ *DowntimeIDInput) (*httpapi.Response[server_structs.Downtime], error) {
	return HandleCreateDowntime(reqCtx, nil)
}

// HandleCreateDowntime serves createDowntimeRoute and, through
// HandleCreateDowntimeWithID, createDowntimeWithIDRoute, whose UUID it reads
// with ctx.Param.
func HandleCreateDowntime(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.Downtime], error) {
	ctx := httpapi.GinContext(reqCtx)
	var downtimeInput DowntimeInput
	if err := ctx.ShouldBindJSON(&downtimeInput); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid downtime request payload")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to create new UUID for new entry in downtimes table")
	}
	idStr := id.String()
	if ctx.Param("uuid") != "" {
		idStr = ctx.Param("uuid")
	}

	if err = validateDowntimeInput(downtimeInput); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, err.Error())
	}

	user, _, _, err := GetUserGroups(ctx)
	if user == "" || err != nil {
		user = ctx.GetString("User")
		if user == "" {
			log.Warning("Failed to get user from context")
		}
	}

	// Source stands for the Pelican service that creates this downtime
	// Mostly automatically set by the server via getDowntimeSource function; should only be set by input during testing
	if downtimeInput.Source == "" {
		downtimeInput.Source, err = getDowntimeSource()
		if err != nil {
			return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
		}
	}

	// If the downtime is created by the Origin or Cache, and the current server is not a Registry, serverName and serverID will be set automatically
	serverType := server_structs.NewServerType()
	serverType.SetString(downtimeInput.Source)
	if (serverType == server_structs.OriginType || serverType == server_structs.CacheType) && !config.ValidateServerType([]server_structs.ServerType{server_structs.RegistryType}) {
		metadata, err := server_utils.GetServerMetadata(ctx, serverType)
		if err != nil {
			log.Debugf("Unable to get server metadata for %s: %v", serverType.String(), err)
		}
		if downtimeInput.ServerName == "" {
			downtimeInput.ServerName = metadata.Name
		}
		if downtimeInput.ServerID == "" {
			downtimeInput.ServerID = metadata.ID
		}
	}

	// At the Registry, a create from a registered server is a mirror push from an
	// origin/cache. Bind the record to the authenticated caller so it can't be
	// attributed to — nor, via the ownership guard, later "owned" by — another
	// server, and so a server can't forge a federation-authored downtime. (The
	// mirror already sets the token subject to its own ServerID, so this does not
	// affect legitimate pushes.)
	if config.ValidateServerType([]server_structs.ServerType{server_structs.RegistryType}) &&
		ctx.GetString("AuthMethod") == "registered-server-token" {
		if strings.EqualFold(downtimeInput.Source, server_structs.RegistryType.String()) {
			return nil, httpapi.Error(http.StatusForbidden, "A registered Origin/Cache server may not create a Registry-authored downtime")
		}
		downtimeInput.ServerID = ctx.GetString("TokenSubject")
		// Resolve the display name from the registration DB by the authenticated
		// server ID; never trust a body-supplied name that could target another
		// server. (The Director resolves names itself in formatServerDowntimes,
		// but the Registry web UI displays what is stored here.)
		serverName, err := database.GetServerNameByID(downtimeInput.ServerID)
		if err != nil {
			log.Warningf("Failed to resolve server name for ID %s while creating downtime: %v", downtimeInput.ServerID, err)
		}
		downtimeInput.ServerName = serverName
	}

	downtime := server_structs.Downtime{
		UUID:        idStr,
		CreatedBy:   user,
		UpdatedBy:   user,
		ServerID:    downtimeInput.ServerID,
		ServerName:  downtimeInput.ServerName,
		Source:      downtimeInput.Source,
		Class:       downtimeInput.Class,
		Description: downtimeInput.Description,
		Severity:    downtimeInput.Severity,
		StartTime:   downtimeInput.StartTime,
		EndTime:     downtimeInput.EndTime,
	}

	// Mirror to Registry when running as Origin/Cache so downtime persists centrally (Director polls Registry for all sources)
	// If mirroring fails, we proceed with the local operation and rely on eventual consistency through server advertisements.
	if err := mirrorDowntimeToRegistry(ctx.Request.Context(), downtime, http.MethodPost, idStr); err != nil {
		log.Warningf("Failed to sync downtime creation to the Registry immediately; synchronization will occur during the next server advertisement: %v", err)
	}

	if err := database.CreateDowntime(&downtime); err != nil {
		// [For federation-in-a-box only] If the downtime already exists, update the metadata
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			log.Debugf("Downtime already exists: %v; syncing metadata", downtime)
			existing, getErr := database.GetDowntimeByUUID(idStr)
			if getErr != nil {
				return nil, httpapi.Error(http.StatusInternalServerError, "Failed to load existing downtime with UUID "+idStr+" during create: "+getErr.Error())
			}

			// This branch overwrites an existing record, so a POST to an existing
			// UUID is an update in disguise. Enforce the same per-record ownership
			// check as the update path against the STORED record before overwriting.
			if err := downtimeMutationError(ctx, existing, "update"); err != nil {
				return nil, err
			}

			existing.CreatedBy = downtime.CreatedBy
			existing.UpdatedBy = downtime.UpdatedBy
			if downtime.ServerName != "" {
				existing.ServerName = downtime.ServerName
			}
			if downtime.ServerID != "" {
				existing.ServerID = downtime.ServerID
			}
			existing.Description = downtime.Description
			existing.Class = downtime.Class
			existing.Severity = downtime.Severity
			existing.StartTime = downtime.StartTime
			existing.EndTime = downtime.EndTime

			if updateErr := database.UpdateDowntime(idStr, existing); updateErr != nil {
				return nil, httpapi.Error(http.StatusInternalServerError, "Failed to update existing downtime with UUID "+idStr+" during create: "+updateErr.Error())
			}
			downtime = *existing
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, "Failed to create downtime with UUID "+idStr+": "+err.Error())
		}
	}
	return httpapi.OK(downtime), nil
}

// ListDowntimesInput filters the downtime listing.
type ListDowntimesInput struct {
	Status string `query:"status" doc:"Which downtimes to return: all for every downtime; anything else (default) for active and future downtimes only"`
	Source string `query:"source" doc:"Only return downtimes set by this Pelican service (registry, origin or cache; case-insensitive). Empty for all sources."`
}

var listDowntimesRoute = httpapi.Define[ListDowntimesInput, httpapi.Response[[]server_structs.Downtime]](huma.Operation{
	OperationID: "listDowntimes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/downtime",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "List downtimes",
	Description: "Public. On an Origin or Cache, lists the downtimes this server has set; on the Registry, the downtimes " +
		"of the whole federation. The result is `null` when there are none.",
}, httpapi.Errors(http.StatusNotFound))

func HandleGetDowntime(_ context.Context, in *ListDowntimesInput) (*httpapi.Response[[]server_structs.Downtime], error) {
	status := in.Status
	source := strings.ToLower(in.Source) // Which Pelican service set the downtime
	var downtimes []server_structs.Downtime
	var err error

	switch status {
	case "all":
		downtimes, err = database.GetAllDowntimes(source)
	default:
		// "incomplete" includes active and future downtimes
		downtimes, err = database.GetIncompleteDowntimes(source)
	}

	if err != nil {
		return nil, httpapi.Error(http.StatusNotFound, "Failed to get active downtime: "+err.Error())
	}
	return httpapi.OK(downtimes), nil
}

var getDowntimeRoute = httpapi.Define[DowntimeIDInput, httpapi.Response[*server_structs.Downtime]](huma.Operation{
	OperationID: "getDowntime",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/downtime/{uuid}",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "Get a downtime by UUID",
	Description: "Public.",
}, httpapi.Errors(http.StatusNotFound))

func HandleGetDowntimeByUUID(_ context.Context, in *DowntimeIDInput) (*httpapi.Response[*server_structs.Downtime], error) {
	uuid := in.UUID
	downtime, err := database.GetDowntimeByUUID(uuid)
	if err != nil {
		return nil, httpapi.Error(http.StatusNotFound, "Failed to get downtime by UUID "+uuid+": "+err.Error())
	}
	return httpapi.OK(downtime), nil
}

var updateDowntimeRoute = httpapi.Define[DowntimeIDInput, httpapi.Response[server_structs.Downtime]](huma.Operation{
	OperationID: "updateDowntime",
	Method:      http.MethodPut,
	Path:        "/api/v1.0/downtime/{uuid}",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "Update a downtime",
	Description: "Partial update: only the fields given with a non-zero value replace the stored ones " +
		"(`createdBy`, `class`, `description`, `severity`, `startTime`, `endTime`). " +
		"The server name and ID cannot be changed. `updatedBy` is set to the caller.\n\n" + downtimeMutationNote,
}, httpapi.AdminRequired(), httpapi.RequestBody[DowntimeInput](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func HandleUpdateDowntime(reqCtx context.Context, in *DowntimeIDInput) (*httpapi.Response[server_structs.Downtime], error) {
	ctx := httpapi.GinContext(reqCtx)
	uuid := in.UUID
	var downtimeInput DowntimeInput
	if err := ctx.ShouldBindJSON(&downtimeInput); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request payload")
	}

	if err := validateDowntimeInput(downtimeInput); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, err.Error())
	}

	// Retrieve existing downtime record from the database
	existingDowntime, err := database.GetDowntimeByUUID(uuid)
	if err != nil {
		return nil, httpapi.Error(http.StatusNotFound, "Downtime record not found")
	}

	// DowntimeAuthHandler only authenticates the caller (a federation admin or
	// some registered server); it does not check who owns this downtime record.
	// Enforce ownership here — otherwise any registered server could modify
	// downtimes it does not own, including Registry-authored ones.
	if err := downtimeMutationError(ctx, existingDowntime, "update"); err != nil {
		return nil, err
	}

	user, _, _, err := GetUserGroups(ctx)
	if user == "" || err != nil {
		user = ctx.GetString("User")
		if user == "" {
			log.Warningf("Failed to get user from context")
		}
	}
	downtimeInput.UpdatedBy = user

	updatedDowntime := *existingDowntime
	// Only update fields provided in the request (different from default values)
	if downtimeInput.CreatedBy != "" {
		updatedDowntime.CreatedBy = downtimeInput.CreatedBy
	}
	if downtimeInput.Class != "" {
		updatedDowntime.Class = downtimeInput.Class
	}
	if downtimeInput.Description != "" {
		updatedDowntime.Description = downtimeInput.Description
	}
	if downtimeInput.Severity != "" {
		updatedDowntime.Severity = downtimeInput.Severity
	}
	if downtimeInput.StartTime != 0 {
		updatedDowntime.StartTime = downtimeInput.StartTime
	}
	if downtimeInput.EndTime != 0 {
		updatedDowntime.EndTime = downtimeInput.EndTime
	}
	updatedDowntime.UpdatedBy = downtimeInput.UpdatedBy
	// To avoid confusion, we don't allow to change the server name and id in an update

	// Mirror updates to the Registry to keep the central downtime records consistent with local changes.
	// If mirroring fails, we proceed with the local operation and rely on eventual consistency through server advertisements.
	if err := mirrorDowntimeToRegistry(ctx.Request.Context(), updatedDowntime, http.MethodPut, uuid); err != nil {
		log.Warningf("Failed to sync downtime update to the Registry immediately; synchronization will occur during the next server advertisement: %v", err)
	}

	if err := database.UpdateDowntime(uuid, &updatedDowntime); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to update downtime with UUID "+uuid+": "+err.Error())
	}
	return httpapi.OK(updatedDowntime), nil
}

// downtimeMutationAuthorized decides whether a caller may update or delete a
// downtime record. It is a pure function so the authorization logic can be
// unit-tested without standing up a federation; action ("update"/"delete") is
// only interpolated into the denial message.
//
// The check only applies at the Registry (atRegistry), which is the sole
// cross-tenant surface — on an Origin/Cache's own web UI the local admin manages
// that server's downtimes and the mutation is mirrored up to the Registry. At
// the Registry:
//   - A Registry-authored downtime may be mutated only via an admin cookie.
//   - A server-authored downtime may be mutated only by that same server, i.e. a
//     registered-server token whose subject matches the downtime's ServerID.
//     Federation admins are deliberately excluded: a remote server's downtime is
//     read-only at the Registry.
//   - Exception (adminOwnsLocally): in a co-located deployment ("federation in a
//     box") the Registry runs in the same process as the record's owning service
//     (or the record has no source), so the local admin is the owner and may
//     manage it via an admin cookie. Without this, a co-located admin would be
//     locked out of the very downtimes they created.
func downtimeMutationAuthorized(atRegistry bool, downtimeSource, authMethod, tokenSubject, downtimeServerID, action string, adminOwnsLocally bool) (bool, string) {
	if !atRegistry {
		return true, ""
	}
	src := server_structs.NewServerType()
	src.SetString(downtimeSource)
	if src == server_structs.RegistryType {
		if authMethod == "admin-cookie" {
			return true, ""
		}
		return false, "Only a federation administrator may " + action + " a Registry-authored downtime"
	}
	// Server-authored (origin/cache) or empty source.
	if authMethod == "registered-server-token" && tokenSubject == downtimeServerID {
		return true, ""
	}
	if adminOwnsLocally && authMethod == "admin-cookie" {
		return true, ""
	}
	if authMethod == "admin-cookie" {
		return false, "This downtime is owned by its authoring server and is read-only for federation administrators; only that server may " + action + " it at the Registry"
	}
	return false, "You do not have permission to " + action + " this server's downtime"
}

// downtimeSourceOwnedLocally reports whether this process runs the service that
// authored the downtime (or the source is unset), i.e. fed-in-a-box.
func downtimeSourceOwnedLocally(downtimeSource string) bool {
	if downtimeSource == "" {
		return true
	}
	src := server_structs.NewServerType()
	if !src.SetString(downtimeSource) {
		// Unknown downtime source: treat as local so a co-located admin isn't locked out.
		return true
	}
	// Registry-authored downtimes are never treated as locally owned: at a
	// Registry the ValidateServerType check below would trivially pass, wrongly
	// granting the fed-in-a-box exception. Who may mutate them is decided by the
	// Registry branch of downtimeMutationAuthorized instead.
	if src == server_structs.RegistryType {
		return false
	}
	return config.ValidateServerType([]server_structs.ServerType{src})
}

// downtimeMutationError enforces per-record ownership for a downtime
// mutation. If the caller is not allowed it logs the denial and returns a 403
// error for the handler to return; otherwise it returns nil and the caller
// proceeds.
func downtimeMutationError(ctx *gin.Context, dt *server_structs.Downtime, action string) error {
	atRegistry := config.ValidateServerType([]server_structs.ServerType{server_structs.RegistryType})
	authMethod := ctx.GetString("AuthMethod")
	tokenSubject := ctx.GetString("TokenSubject")
	allowed, msg := downtimeMutationAuthorized(
		atRegistry,
		dt.Source,
		authMethod,
		tokenSubject,
		dt.ServerID,
		action,
		downtimeSourceOwnedLocally(dt.Source),
	)
	if !allowed {
		// The Registry is the cross-tenant surface, so a denial here is exactly the
		// event an operator needs to see (a misconfigured/hostile server reaching for
		// another tenant's downtime, or a rejected mirror push).
		log.Warningf("Denied downtime %s at the Registry: uuid=%q source=%q serverID=%q authMethod=%q tokenSubject=%q clientIP=%q",
			action, dt.UUID, dt.Source, dt.ServerID, authMethod, tokenSubject, ctx.ClientIP())
		return httpapi.Error(http.StatusForbidden, msg)
	}
	return nil
}

var deleteDowntimeRoute = httpapi.Define[DowntimeIDInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "deleteDowntime",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/downtime/{uuid}",
	Tags:        []string{httpapi.TagDowntime},
	Summary:     "Delete a downtime",
	Description: downtimeMutationNote,
}, httpapi.AdminRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func HandleDeleteDowntime(reqCtx context.Context, in *DowntimeIDInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	uuid := in.UUID
	existingDowntime, err := database.GetDowntimeByUUID(uuid)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "Downtime record not found for delete: UUID "+uuid)
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to query downtime for delete by UUID "+uuid+": "+err.Error())
	}

	// DowntimeAuthHandler only authenticates the caller (a federation admin or
	// some registered server); it does not check who owns this downtime record.
	// Enforce ownership here — otherwise any registered server could delete
	// another server's downtime.
	if err := downtimeMutationError(ctx, existingDowntime, "delete"); err != nil {
		return nil, err
	}

	// Mirror deletion to the Registry so the central DB removes the downtime as well.
	// If mirroring fails, we proceed with the local operation and rely on eventual consistency through server advertisements.
	if err := mirrorDowntimeToRegistry(ctx.Request.Context(), *existingDowntime, http.MethodDelete, uuid); err != nil {
		log.Warningf("Failed to sync downtime deletion to the Registry immediately; synchronization will occur during the next server advertisement: %v", err)
	}

	if err := database.DeleteDowntime(uuid); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to delete downtime with UUID "+uuid+": "+err.Error())
	}
	return httpapi.OK(server_structs.SimpleApiResp{Status: server_structs.RespOK, Msg: "Downtime deleted successfully"}), nil
}

var federationInfoRoute = httpapi.Define[struct{}, httpapi.Response[pelican_url.FederationDiscovery]](huma.Operation{
	OperationID: "getFederationInfo",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/federation",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Get the federation's discovery information",
	Description: "Returns the resolved federation discovery information (director, registry, broker and JWKS URLs) " +
		"for any logged-in user. These values are public: directors publish them at " +
		"`/.well-known/pelican-configuration`.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// HandleGetFederationInfo returns the resolved federation discovery info
// (director, registry, JWK URLs, etc.) for any authenticated user. These
// values are otherwise only reachable via the admin-only /config endpoint,
// which prevents non-admin users from rendering basic federation links on
// the dashboard. The values are not sensitive: directors publish them at
// /.well-known/pelican-configuration for anonymous client discovery.
func HandleGetFederationInfo(reqCtx context.Context, _ *struct{}) (*httpapi.Response[pelican_url.FederationDiscovery], error) {
	ctx := httpapi.GinContext(reqCtx)
	fedInfo, err := config.GetFederation(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to resolve federation info: "+err.Error())
	}
	return httpapi.OK(fedInfo), nil
}

var serverLocalMetadataRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.ServerLocalMetadata]](huma.Operation{
	OperationID: "getServerLocalMetadata",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/server/localMetadata",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Retrieve the current local server metadata",
	Description: "Available only on Origin and Cache servers. " +
		"Returns the most recent server metadata entry (name, ID and type) cached locally after syncing with the Registry.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

// HandleGetServerLocalMetadata returns the most recent locally cached server metadata
// entry (just the current name/type) for Origins/Caches.
func HandleGetServerLocalMetadata(context.Context, *struct{}) (*httpapi.Response[server_structs.ServerLocalMetadata], error) {
	if !config.ValidateServerType([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType}) {
		return nil, httpapi.Error(http.StatusNotFound, "Server metadata is not available on this server type")
	}

	entry, err := database.GetServerLocalMetadata()
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "No server metadata recorded yet")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to fetch server metadata: "+err.Error())
	}

	return httpapi.OK(entry), nil
}

var serverLocalMetadataHistoryRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.ServerLocalMetadata]](huma.Operation{
	OperationID: "getServerLocalMetadataHistory",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/server/localMetadata/history",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Retrieve local server metadata history",
	Description: "Available only on Origin and Cache servers. " +
		"Returns the list of server metadata entries cached locally after syncing with the Registry.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

// HandleGetServerLocalMetadataHistory returns the locally cached server metadata history for Origins/Caches.
func HandleGetServerLocalMetadataHistory(context.Context, *struct{}) (*httpapi.Response[[]server_structs.ServerLocalMetadata], error) {
	// Ensure we only serve this endpoint for Origin/Cache instances.
	if !config.ValidateServerType([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType}) {
		return nil, httpapi.Error(http.StatusNotFound, "Server metadata history is not available on this server type")
	}

	entries, err := database.GetServerLocalMetadataHistory()
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to fetch server metadata history: "+err.Error())
	}

	return httpapi.OK(entries), nil
}

// mirrorDowntimeToRegistry forwards a downtime CRUD to the Registry, if the
// current server has an Origin or Cache service. It uses the server's issuer key to mint a short-lived
// service token and sets Authorization: Bearer <token>.
// The context must NOT be the *gin.Context. Gin pools its contexts and
// reuses them for later requests, while net/http's transport keeps a
// reference to whatever context an outbound request was built from until
// that connection's read loop finishes -- reaching back into a context that
// by then belongs to a different request. Pass ctx.Request.Context(), which
// has the lifetime of the request being served.
func mirrorDowntimeToRegistry(ctx context.Context, dt server_structs.Downtime, method string, id string) error {
	if id == "" {
		return errors.New("downtime ID is required")
	}

	// Only mirror downtime to Registry when this server is an Origin or Cache
	if !config.ValidateServerType([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType}) {
		return nil
	}

	// A standalone origin has no registry to mirror to; downtime it records is
	// purely local bookkeeping for its own operators.
	if config.IsStandaloneOrigin() {
		return nil
	}

	fed, err := config.GetFederation(ctx)
	if err != nil || fed.RegistryEndpoint == "" {
		return errors.Wrap(err, "failed to load federation configuration")
	}

	regURL, err := url.Parse(fed.RegistryEndpoint)
	if err != nil {
		return errors.Wrap(err, "failed to parse registry endpoint")
	}

	// In "federation in a box" scenario, all services run in the same process with the same URL.
	// Skip mirroring if the Registry endpoint is the same as the current server to avoid recursion.
	currentServerURL := param.Server_ExternalWebUrl.GetString()
	if currentServerURL != "" {
		currentURL, err := url.Parse(currentServerURL)
		if err == nil && currentURL.Host == regURL.Host {
			log.Debugf("Skipping mirror to registry because Registry endpoint (%s) is the same as current server (%s)", regURL.Host, currentURL.Host)
			return nil
		}
	}

	regURL.Path = path.Join(regURL.Path, "api", "v1.0", "downtime", id)

	tokCfg := token.NewWLCGToken()
	tokCfg.Lifetime = 2 * time.Minute
	tokCfg.Subject = dt.ServerID
	// Set audience to the Registry's host:port so the token is explicitly targeted.
	// Example: "registry.example.org:8446"
	tokCfg.AddAudiences(regURL.Host)
	switch method {
	case http.MethodPost:
		tokCfg.AddScopes(token_scopes.Pelican_DowntimeCreate)
	case http.MethodPut:
		tokCfg.AddScopes(token_scopes.Pelican_DowntimeModify)
	case http.MethodDelete:
		tokCfg.AddScopes(token_scopes.Pelican_DowntimeDelete)
	default:
		// For safety, do not mint a token with an unexpected scope for unknown methods
		return errors.Errorf("unsupported downtime mirror method: %s", method)
	}
	tok, err := tokCfg.CreateToken()
	if err != nil {
		return errors.Wrap(err, "failed to mint downtime token")
	}

	headers := map[string]string{"Authorization": "Bearer " + tok}
	var data map[string]interface{}
	if method == http.MethodPost || method == http.MethodPut {
		payload, err := json.Marshal(dt)
		if err != nil {
			return errors.Wrap(err, "failed to marshal downtime payload")
		}
		if err := json.Unmarshal(payload, &data); err != nil {
			return errors.Wrap(err, "failed to unmarshal downtime payload")
		}
	}
	tr := config.GetTransport()
	if _, err := utils.MakeRequest(ctx, tr, regURL.String(), method, data, headers); err != nil {
		return errors.Wrapf(err, "failed to mirror downtime to registry at %s", regURL.String())
	}

	return nil
}
