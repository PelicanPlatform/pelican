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

package web_ui

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/logging"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
)

type (
	// SetLogLevelRequest represents a request to temporarily change log level
	SetLogLevelRequest struct {
		Level         string `json:"level" binding:"required" doc:"The log level to set (trace, debug, info, warn, warning, error, fatal or panic)" example:"debug"`       // Log level (e.g., "debug", "info", "warn", "error")
		Duration      int    `json:"duration" binding:"required,min=1" doc:"How long the change lasts, in seconds; at least 1 and at most 86400 (24 hours)" example:"300"` // Duration in seconds
		ParameterName string `json:"parameterName" required:"false" doc:"The logging parameter to change; defaults to Logging.Level" example:"Logging.Origin.Xrootd"`      // Parameter name like "Logging.Level" or "Logging.Origin.Xrootd"
	}

	// LogLevelChangeResponse represents a log level change with its metadata
	LogLevelChangeResponse struct {
		ChangeID        string     `json:"changeId"`
		Level           string     `json:"level"`
		ParameterName   string     `json:"parameterName,omitempty"`
		EndTime         time.Time  `json:"endTime"`
		Remaining       int        `json:"remainingSeconds"`
		RequiresRestart bool       `json:"requiresRestart,omitempty"`
		EffectiveAt     *time.Time `json:"effectiveAt,omitempty"`
	}

	// LogLevelStatusResponse represents the current log level status
	LogLevelStatusResponse struct {
		CurrentLevel  string                   `json:"currentLevel"`
		BaseLevel     string                   `json:"baseLevel"`
		ActiveChanges []LogLevelChangeResponse `json:"activeChanges"`
		Parameters    []ParameterLevelStatus   `json:"parameters"`
	}

	// ParameterLevelStatus summarizes the current/base level for a parameter.
	ParameterLevelStatus struct {
		ParameterName string `json:"parameterName"`
		CurrentLevel  string `json:"currentLevel"`
		BaseLevel     string `json:"baseLevel"`
	}
)

var setLogLevelRoute = httpapi.Define[struct{}, httpapi.Response[LogLevelChangeResponse]](huma.Operation{
	OperationID: "setLogLevel",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/logging/level",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Temporarily change a log level",
	Description: "Temporarily changes the server's log level, or that of another logging parameter, for the given duration; " +
		"the level reverts automatically when it expires.\n\n" +
		"Changing an XRootD logging parameter restarts XRootD after its drain period (`Xrootd.ShutdownTimeout`); " +
		"the duration must then be longer than the drain period, and the response sets `requiresRestart` and `effectiveAt`.",
}, httpapi.AdminRequired(), httpapi.RequestBody[SetLogLevelRequest](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// HandleSetLogLevel handles POST requests to temporarily change log level
func HandleSetLogLevel(reqCtx context.Context, _ *struct{}) (*httpapi.Response[LogLevelChangeResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	var req SetLogLevelRequest
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request: "+err.Error())
	}

	// Parse and validate the log level
	level, err := log.ParseLevel(req.Level)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid log level: "+req.Level)
	}

	parameterName := req.ParameterName
	if parameterName == "" {
		parameterName = "Logging.Level"
	}

	// Limit duration to a reasonable maximum (e.g., 24 hours)
	maxDuration := 24 * 60 * 60 // 24 hours in seconds
	if req.Duration > maxDuration {
		return nil, httpapi.Error(http.StatusBadRequest, "Duration exceeds maximum allowed (24 hours)")
	}

	// Generate a unique ID for this change
	changeID := uuid.New().String()

	// Add the change to the log level manager
	duration := time.Duration(req.Duration) * time.Second
	manager := logging.GetLogLevelManager()
	if !manager.HasParameter(parameterName) {
		return nil, httpapi.Error(http.StatusBadRequest, "Unsupported parameter for log level change")
	}

	// XRootD logging parameters require a full daemon restart, which includes a graceful
	// drain period. If the requested duration is shorter than or equal to the drain period,
	// the param would revert before XRootD finishes restarting and the change would never
	// take effect.
	requiresRestart := false
	if currentConfig, err := param.GetUnmarshaledConfig(); err == nil {
		if proposed, isXrootd := logging.WithXrootdLoggingParam(currentConfig, parameterName, level.String()); isXrootd {
			originChanged, cacheChanged := logging.DetectXrootdLoggingChange(currentConfig, proposed)
			requiresRestart = originChanged || cacheChanged
		}
	}

	if requiresRestart {
		drainPeriod := param.Xrootd_ShutdownTimeout.GetDuration()
		if duration <= drainPeriod {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf(
				"XRootD logging parameters require a restart with a %s drain period. "+
					"The requested duration (%s) must be longer than %s.",
				drainPeriod, duration, drainPeriod))
		}
	}

	if err := manager.AddChange(changeID, parameterName, level, duration); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to apply log level change: "+err.Error())
	}

	endTime := time.Now().Add(duration)
	response := LogLevelChangeResponse{
		ChangeID:      changeID,
		Level:         level.String(),
		ParameterName: parameterName,
		EndTime:       endTime,
		Remaining:     req.Duration,
	}

	if requiresRestart {
		drainPeriod := param.Xrootd_ShutdownTimeout.GetDuration()
		effectiveAt := time.Now().Add(drainPeriod)
		response.RequiresRestart = true
		response.EffectiveAt = &effectiveAt
		response.EndTime = response.EndTime.Add(drainPeriod)
	}

	log.WithFields(log.Fields{
		"change_id": changeID,
		"level":     level.String(),
		"duration":  duration.String(),
		"user":      ctx.GetString("User"),
	}).Info("Temporary log level change requested")

	return httpapi.OK(response), nil
}

var getLogLevelRoute = httpapi.Define[struct{}, httpapi.Response[LogLevelStatusResponse]](huma.Operation{
	OperationID: "getLogLevel",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/logging/level",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Get current log level status",
	Description: "Returns the current and configured (base) global log level, every active temporary change, " +
		"and the current and base level of each logging parameter that can be changed.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

// HandleGetLogLevel handles GET requests to retrieve current log level status
func HandleGetLogLevel(context.Context, *struct{}) (*httpapi.Response[LogLevelStatusResponse], error) {
	manager := logging.GetLogLevelManager()
	activeChanges := manager.GetActiveChanges()
	parameterSnapshot := manager.GetParameterSnapshot()

	responseChanges := make([]LogLevelChangeResponse, 0, len(activeChanges))
	for _, change := range activeChanges {
		remaining := int(time.Until(change.EndTime).Seconds())
		if remaining < 0 {
			remaining = 0
		}
		responseChanges = append(responseChanges, LogLevelChangeResponse{
			ChangeID:      change.ChangeID,
			Level:         change.Level.String(),
			ParameterName: change.ParameterName,
			EndTime:       change.EndTime,
			Remaining:     remaining,
		})
	}

	parameters := make([]ParameterLevelStatus, 0, len(parameterSnapshot))
	globalCurrent := config.GetEffectiveLogLevel()
	globalBase := config.GetEffectiveLogLevel()
	if globalStatus, ok := parameterSnapshot[param.Logging_Level.GetName()]; ok {
		globalCurrent = globalStatus.Current
		globalBase = globalStatus.Base
	}

	for paramName, status := range parameterSnapshot {
		parameters = append(parameters, ParameterLevelStatus{
			ParameterName: paramName,
			CurrentLevel:  status.Current.String(),
			BaseLevel:     status.Base.String(),
		})
	}

	response := LogLevelStatusResponse{
		CurrentLevel:  globalCurrent.String(),
		BaseLevel:     globalBase.String(),
		ActiveChanges: responseChanges,
		Parameters:    parameters,
	}

	return httpapi.OK(response), nil
}

// LogLevelChangeInput identifies a temporary log level change.
type LogLevelChangeInput struct {
	ChangeID string `path:"changeId" doc:"The ID of the log level change, as returned when it was made"`
}

var deleteLogLevelRoute = httpapi.Define[LogLevelChangeInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "deleteLogLevelChange",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/logging/level/{changeId}",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Remove a temporary log level change",
	Description: "Removes a temporary log level change before it expires.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound))

// HandleDeleteLogLevel handles DELETE requests to remove a temporary log level change
func HandleDeleteLogLevel(reqCtx context.Context, in *LogLevelChangeInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	changeID := in.ChangeID
	if changeID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Change ID is required")
	}

	manager := logging.GetLogLevelManager()

	// Check if the change exists
	found := false
	for _, change := range manager.GetActiveChanges() {
		if change.ChangeID == changeID {
			found = true
			break
		}
	}

	if !found {
		return nil, httpapi.Error(http.StatusNotFound, "Change ID not found")
	}

	manager.RemoveChange(changeID)

	log.WithFields(log.Fields{
		"change_id": changeID,
		"user":      ctx.GetString("User"),
	}).Info("Temporary log level change removed")

	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "Log level change removed successfully",
	}), nil
}
