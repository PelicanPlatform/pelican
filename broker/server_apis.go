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

package broker

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
)

type (

	// Structure for an origin's POST to the broker
	originRequest struct {
		Origin string `json:"origin"`
		Prefix string `json:"prefix"`
	}

	// Response for a successful retrieval
	brokerRetrievalResp struct {
		server_structs.SimpleApiResp
		Request reversalRequest `json:"req"`
	}

	// Structure for an origin calling back to the cache
	callbackRequest struct {
		RequestId string `json:"request_id"`
	}
)

// brokerTimeoutInput documents the long-poll timeout header the broker
// endpoints read.
type brokerTimeoutInput struct {
	Timeout string `header:"X-Pelican-Timeout" doc:"How long to wait, as a Go duration (default 5s)"`
}

var (
	brokerRetrieveRoute = httpapi.Define[brokerTimeoutInput, httpapi.Response[brokerRetrievalResp]](huma.Operation{
		OperationID: "brokerRetrieve",
		Method:      http.MethodPost,
		Path:        "/api/v1.0/broker/retrieve",
		Tags:        []string{httpapi.TagBroker},
		Summary:     "Long-poll for pending connection-reversal requests",
		Description: "Called by a service behind a firewall (e.g., an origin) to retrieve a reversal request from a public service (e.g., a cache). " +
			"Requires a bearer token with the `broker.retrieve` scope issued for the requested prefix. " +
			"When no request arrives before the timeout, returns 200 with status `timeout` and an empty `req`. " +
			"A malformed timeout header or request body gets a plain-text 400 instead of JSON.",
	}, httpapi.RequestBody[originRequest](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError))

	brokerReverseRoute = httpapi.Define[brokerTimeoutInput, struct{}](huma.Operation{
		OperationID:   "brokerReverse",
		Method:        http.MethodPost,
		Path:          "/api/v1.0/broker/reverse",
		Tags:          []string{httpapi.TagBroker},
		Summary:       "Request a connection reversal",
		DefaultStatus: http.StatusOK,
		Description: "Called by a public service (e.g., a cache) that wants to connect to a service behind a firewall (e.g., an origin). " +
			"Requires a bearer token with the `broker.reverse` scope, issued for the origin's namespace when `prefix` is an origin namespace, " +
			"otherwise for the calling cache's namespace. Returns 200 with an empty body once the origin has called back.",
	}, httpapi.RequestBody[reversalRequest](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError))

	brokerCallbackRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
		OperationID:   "brokerCallback",
		Method:        http.MethodPost,
		Path:          "/api/v1.0/broker/callback",
		Tags:          []string{httpapi.TagBroker},
		Summary:       "Accept an origin's callback for a connection reversal",
		DefaultStatus: http.StatusOK,
		Description: "Served by a public service (e.g., a cache) that asked the broker for a reversal. " +
			"Requires a bearer token with the `broker.callback` scope issued for the pending request's prefix. " +
			"On success the response carries the certificate the cache will present, and the TCP connection is then hijacked " +
			"and reused, reversed, as a connection from the cache to the origin.",
	}, httpapi.RequestBody[callbackRequest](true),
		httpapi.ResponseBody[reversalCallbackResponse](http.StatusOK, "Callback accepted; the connection is hijacked after this response"),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized),
		httpapi.ResponseBody[httpapi.NoBody](http.StatusBadGateway, "The pending reversal went away before the callback could be handed over"))
)

func newBrokerReqResp(req reversalRequest) (result brokerRetrievalResp) {
	result.Request = req
	result.SimpleApiResp.Status = server_structs.RespOK
	return
}

func newBrokerRespFail(msg string) server_structs.SimpleApiResp {
	return server_structs.SimpleApiResp{
		Status: server_structs.RespFailed,
		Msg:    msg,
	}
}

func newBrokerRespTimeout() (result brokerRetrievalResp) {
	result.SimpleApiResp.Status = server_structs.RespPollTimeout
	return
}

// Retrieve any pending reversal requests from the connection broker.
//
// This is long-polled by the service relying on the connection broker
// (e.g., an origin); it will return any reversal requests from a public
// service (e.g., a cache) for the origin to make a connection.
func retrieveRequest(ctx context.Context, ginCtx *gin.Context) (*httpapi.Response[brokerRetrievalResp], error) {
	timeoutStr := "5s"
	if val := ginCtx.Request.Header.Get("X-Pelican-Timeout"); val != "" {
		timeoutStr = val
	}

	timeoutVal, err := time.ParseDuration(timeoutStr)
	if err != nil {
		ginCtx.String(http.StatusBadRequest, "Failed to parse X-Pelican-Timeout header to a duration (example: 5s)")
		ginCtx.Abort()
		return nil, nil
	}

	originReq := originRequest{}
	if err := ginCtx.Bind(&originReq); err != nil {
		ginCtx.String(http.StatusBadRequest, "Failed to parse the origin's retrieve request")
		ginCtx.Abort()
		return nil, nil
	}

	token := ginCtx.Request.Header.Get("Authorization")
	token, hasPrefix := strings.CutPrefix(token, "Bearer ")
	if !hasPrefix {
		return nil, httpapi.Error(http.StatusUnauthorized, "Bearer authorization required for callback")
	}

	ok, err := verifyToken(ctx, token, originReq.Prefix, param.Server_ExternalWebUrl.GetString(), token_scopes.Broker_Retrieve)
	if err != nil {
		log.Errorln("Failed to verify token for reverse request:", err)
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to verify provided token")
	}
	if !ok {
		return nil, httpapi.Error(http.StatusUnauthorized, "Authorization denied")
	}

	req, err := handleRetrieve(ctx, ginCtx, originReq.Origin, timeoutVal)
	if errors.Is(err, errRetrieveTimeout) {
		return httpapi.OK(newBrokerRespTimeout()), nil
	} else if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failure when retrieving requests for this origin")
	}

	return httpapi.OK(newBrokerReqResp(req)), nil
}

// Service a request to the broker to initiate a connection.
//
// The connection reversal request will cause a listening service (e.g., an origin)
// to connect to the endpoint provided by the public service (e.g., a cache).
func reverseRequest(ctx context.Context, ginCtx *gin.Context) (*struct{}, error) {
	timeoutStr := "5s"
	if val := ginCtx.Request.Header.Get("X-Pelican-Timeout"); val != "" {
		timeoutStr = val
	}

	timeoutVal, err := time.ParseDuration(timeoutStr)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to parse X-Pelican-Timeout header to a duration (example: 5s)")
	}

	token := ginCtx.Request.Header.Get("Authorization")
	token, hasPrefix := strings.CutPrefix(token, "Bearer ")
	if !hasPrefix {
		return nil, httpapi.Error(http.StatusUnauthorized, "Bearer authorization required for callback")
	}

	reversalReq := reversalRequest{}
	if err := ginCtx.Bind(&reversalReq); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to parse the cache's reversal request")
	}
	if reversalReq.OriginName == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Missing 'origin' parameter in request")
	}
	if reversalReq.Prefix == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Missing 'prefix' parameter in request")
	}

	audience := param.Server_ExternalWebUrl.GetString()
	prefix := reversalReq.Prefix

	// If the requester provides an origin namespace, verify the token directly
	// against that namespace. This allows directors (or other services) to
	// retrieve broker connections on behalf of that origin without being
	// registered as caches.
	if strings.HasPrefix(prefix, server_structs.OriginPrefix.String()) {
		ok, err := verifyToken(ctx, token, prefix, audience, token_scopes.Broker_Reverse)
		if err != nil {
			log.Errorln("Failed to verify token for reverse request:", err)
			return nil, httpapi.Error(http.StatusBadRequest, "Failed to verify provided token")
		}
		if !ok {
			return nil, httpapi.Error(http.StatusUnauthorized, "Authorization denied")
		}
	} else {
		hostname, err := getCacheHostnameFromToken([]byte(token))
		if err != nil {
			return nil, httpapi.Error(http.StatusUnauthorized, "Failed to determine issuer: "+err.Error())
		}

		ok, err := verifyToken(ctx, token, server_structs.GetCacheNs(hostname), audience, token_scopes.Broker_Reverse)
		if err != nil {
			log.Errorln("Failed to verify token for cache reversal request:", err)
			return nil, httpapi.Error(http.StatusBadRequest, "Failed to verify provided token")
		}
		if !ok {
			return nil, httpapi.Error(http.StatusUnauthorized, "Authorization denied")
		}
	}

	if err = handleRequest(ctx, reversalReq.OriginName, reversalReq, timeoutVal); errors.Is(err, errRequestTimeout) {
		return nil, httpapi.Error(http.StatusInternalServerError, "Timeout when waiting for origin callback")
	} else if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failure when waiting for origin callback")
	}
	return &struct{}{}, nil
}

// Register the central broker functionality with the gin router.
//
// Typically, this is done by the director; two APIs are exposed:
//   - `retrieve`: Services needing connection brokering (e.g., origins behind a firewall)
//     will long-poll this endpoint to retrieve any connection brokering requests from
//     a public service (e.g., a cache).
//   - `reverse`: Invoked by a public service (e.g., a cache) that would like to connect
//     to a service behind a firewall (e.g., an origin).  Official request for the origin
//     to make a connection.
func RegisterBroker(ctx context.Context, router *gin.RouterGroup) {
	// Establish the routes used for cache/origin redirection
	brokerRetrieveRoute.Mount(router, func(reqCtx context.Context, _ *brokerTimeoutInput) (*httpapi.Response[brokerRetrievalResp], error) {
		return retrieveRequest(ctx, httpapi.GinContext(reqCtx))
	})
	brokerReverseRoute.Mount(router, func(reqCtx context.Context, _ *brokerTimeoutInput) (*struct{}, error) {
		return reverseRequest(ctx, httpapi.GinContext(reqCtx))
	})
}

// Server's HTTP handler function for callbacks from a remote service behind a broker.
//
// The server will authorize the request then hand the go routine waiting for the connection
// reversal.  It will return once the other routine has completed the connection reversal.
func handleCallback(ctx context.Context, ginCtx *gin.Context) {
	callbackReq := callbackRequest{}
	if err := ginCtx.Bind(&callbackReq); err != nil {
		ginCtx.JSON(http.StatusBadRequest, newBrokerRespFail("Failed to parse the origin's callback request"))
		ginCtx.Abort()
		return
	}

	logFields := log.Fields{"request_id": callbackReq.RequestId, "remote_addr": ginCtx.Request.RemoteAddr}

	token := ginCtx.Request.Header.Get("Authorization")
	token, hasPrefix := strings.CutPrefix(token, "Bearer ")
	if !hasPrefix {
		ginCtx.AbortWithStatusJSON(http.StatusUnauthorized, newBrokerRespFail("Bearer authorization required for callback"))
		return
	}

	pendingRev, err := func() (pendingRev pendingReversals, err error) {
		responseMapLock.Lock()
		defer responseMapLock.Unlock()
		pendingRev, ok := response[callbackReq.RequestId]
		if !ok {
			err = errors.Errorf("no such request ID: %q", callbackReq.RequestId)
		}
		return
	}()
	if err != nil {
		log.WithFields(logFields).WithError(err).Warn("Cache callback for unknown request ID")
		ginCtx.JSON(http.StatusBadRequest, newBrokerRespFail("No such request ID"))
		ginCtx.Abort()
		return
	}

	ok, err := verifyToken(ctx, token, pendingRev.prefix, param.Server_ExternalWebUrl.GetString(), token_scopes.Broker_Callback)
	if err != nil {
		log.WithFields(logFields).WithError(err).Error("Failed to verify token for cache callback")
		ginCtx.AbortWithStatusJSON(http.StatusBadRequest, newBrokerRespFail("Failed to verify provided token"))
		return
	}
	if !ok {
		log.WithFields(logFields).Warn("Cache callback authorization denied")
		ginCtx.AbortWithStatusJSON(http.StatusUnauthorized, newBrokerRespFail("Authorization denied"))
		return
	}

	// Pass the response writer to the handler (or wait for
	// a context cancel)
	select {
	case <-ctx.Done():
		log.WithFields(logFields).Debug("Cache callback context cancelled before passing to handler")
		ginCtx.AbortWithStatus(http.StatusBadGateway)
		return
	case <-ginCtx.Done():
		log.WithFields(logFields).Debug("Cache callback gin context cancelled before passing to handler")
		ginCtx.AbortWithStatus(http.StatusBadGateway)
		return
	case <-pendingRev.done:
		log.WithFields(logFields).Debug("Broker state reset before passing callback to handler")
		ginCtx.AbortWithStatus(http.StatusBadGateway)
		return
	case pendingRev.channel <- ginCtx.Writer:
		break
	}

	// Wait for the handler to close the channel, indicating
	// that the TCP connection has been hijacked or an error
	// written back.
	select {
	case <-pendingRev.channel:
		return
	case <-pendingRev.done:
		log.WithFields(logFields).Debug("Broker state reset while waiting for handler")
		return
	case <-ctx.Done():
		log.WithFields(logFields).Debug("Cache callback context cancelled while waiting for handler")
		return
	case <-ginCtx.Done():
		log.WithFields(logFields).Debug("Cache callback gin context cancelled while waiting for handler")
		return
	}
}

// Register the HTTP handlers for the callback to a cache
func RegisterBrokerCallback(ctx context.Context, router *gin.RouterGroup) {
	// The callback hands the raw connection to another goroutine, which
	// writes the response and hijacks the connection, so it stays a plain
	// Gin handler.
	brokerCallbackRoute.MountGin(router, func(ginCtx *gin.Context) { handleCallback(ctx, ginCtx) })
}
