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

package server_utils

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (
	// Duration to wait before timeout
	directorTimeoutDuration = 30 * time.Second
)

// Notify the periodic ticker for director-based health test timeout that we have received a new response and it
// should reset
func notifyNewDirectorResponse(ctx context.Context, nChan chan bool) {
	select {
	case <-ctx.Done():
		return
	case nChan <- true:
		return
	}
}

func directorTestEnabled() bool {
	return (config.IsServerEnabled(server_structs.OriginType) && param.Origin_DirectorTest.GetBool()) ||
		(config.IsServerEnabled(server_structs.CacheType) && param.Cache_DirectorTest.GetBool())
}

// Launch a go routine in errorgroup to report timeout if director-based health test
// response was not sent within the defined time limit
func LaunchPeriodicDirectorTimeout(ctx context.Context, egrp *errgroup.Group, nChan chan bool) {
	if !directorTestEnabled() {
		metrics.SetComponentHealthStatus(metrics.OriginCache_Director, metrics.StatusOK, "Director tests are disabled. No director tests expected.")
		return
	}
	directorTimeoutTicker := time.NewTicker(directorTimeoutDuration)

	egrp.Go(func() error {
		defer directorTimeoutTicker.Stop()
		for {
			select {
			case <-directorTimeoutTicker.C:
				// If origin can't contact the director, record the error without warning
				status, err := metrics.GetComponentStatus(metrics.OriginCache_Federation)
				if err == nil && status == "critical" {
					metrics.SetComponentHealthStatus(metrics.OriginCache_Director, metrics.StatusCritical, "Failed to advertise the server to the director. Director tests are not expected")
				} else {
					// Timer fired because no message was received in time.
					log.Warningln("No director test report received within the time limit")
					metrics.SetComponentHealthStatus(metrics.OriginCache_Director, metrics.StatusCritical, fmt.Sprintf("No director test report received within the time limit of %d seconds", int(directorTimeoutDuration.Seconds())))
				}
			case <-nChan:
				log.Debugln("Received director report of health test result")
				directorTimeoutTicker.Reset(directorTimeoutDuration)
			case <-ctx.Done():
				log.Infoln("Director health test timeout loop has been terminated")
				return nil
			}
		}
	})
}

// DirectorTestResponse is the output of HandleDirectorTestResponse.
type DirectorTestResponse = httpapi.Response[server_structs.SimpleApiResp]

// DefineDirectorTestRoute declares an origin's or cache's directorTest
// endpoint. op supplies the OperationID, Path, Tags and (for an alias)
// Deprecated; the rest of the contract is shared, because every such route
// is served by HandleDirectorTestResponse.
func DefineDirectorTestRoute(op huma.Operation) *httpapi.Route[struct{}, DirectorTestResponse] {
	op.Method = http.MethodPost
	op.Summary = "Report the result of a director test"
	op.Description = "The director periodically uploads and downloads a test object to and from this server, " +
		"then posts the result here; the server updates its director-test health status from the report. " +
		"Requires a federation-issued bearer token with the `pelican.director_test_report` scope. " +
		"Both `ok` and `error` reports are accepted with 200. " +
		"Returns 501 when director tests are disabled on this server."
	return httpapi.Define[struct{}, DirectorTestResponse](op,
		httpapi.RequestBody[server_structs.DirectorTestResult](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError, http.StatusNotImplemented))
}

// The director periodically uploads/downloads files to/from all online
// origins for testing. It sends a request reporting the status of the test result to this endpoint,
// and we will update origin internal health status metric by what director returns.
//
// It is the handler for every route declared with DefineDirectorTestRoute;
// nChan is the channel the server's LaunchPeriodicDirectorTimeout listens on.
func HandleDirectorTestResponse(reqCtx context.Context, nChan chan bool) (*DirectorTestResponse, error) {
	ctx := httpapi.GinContext(reqCtx)

	if !directorTestEnabled() {
		return nil, httpapi.Error(http.StatusNotImplemented, "Director tests are disabled; test results will be ignored.")
	}

	status, ok, err := token.Verify(ctx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.FederationIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Pelican_DirectorTestReport},
	})
	if !ok || err != nil {
		log.Warningf("Failed to verify director test report token from %s: %v", ctx.ClientIP(), err)
		return nil, httpapi.Error(status, fmt.Sprint("Failed to verify the token: ", err))
	}

	dt := server_structs.DirectorTestResult{}
	if err := ctx.ShouldBind(&dt); err != nil {
		log.Errorf("Invalid director test response: %v", err)
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid director test response: "+err.Error())
	}
	updateTime := time.Unix(dt.Timestamp, 0)
	// We will let the timer go timeout if director didn't send a valid json request
	notifyNewDirectorResponse(ctx, nChan)
	if dt.Status == "ok" {
		metrics.SetComponentHealthStatus(metrics.OriginCache_Director, metrics.StatusOK, fmt.Sprintf("Director object transfer test succeeded at: %s", updateTime.Format("2006-01-02 15:04:05")))
		return httpapi.OK(server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "Success",
		}), nil
	}
	if dt.Status == "error" {
		metrics.SetComponentHealthStatus(metrics.OriginCache_Director, metrics.StatusCritical, fmt.Sprint("Director object transfer test failed: ", dt.Message))
		return httpapi.OK(server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "Success",
		}), nil
	}
	log.Errorf("Invalid director test response, status: %s", dt.Status)
	return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid director test response status: %s", dt.Status))
}
