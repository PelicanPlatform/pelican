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
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/pelicanplatform/pelican/httpapi"
)

// HTTP contract of the transfer API. Handlers live in handlers.go,
// credentials.go, oauth_clients.go and bootstrap.go; registration is in
// registerTransferRoutes.

// transferError returns an error that a typed handler can return to send
// ErrorResponse{Code: code, Error: msg} with the given HTTP status, exactly as
// c.JSON(status, ErrorResponse{...}) did.
func transferError(status int, code, msg string) error {
	return httpapi.ErrorWithBody(status, ErrorResponse{Code: code, Error: msg})
}

// transferOptions documents the access control of an authenticated transfer
// route (TransferAuthMiddleware) plus every error status in statuses, each
// with an ErrorResponse body. The middleware itself can answer 401/403 (bad
// or missing token, not in a permitted group) and 500.
func transferOptions(statuses ...int) []httpapi.Option {
	opts := []httpapi.Option{httpapi.AuthRequired()}
	seen := map[int]bool{}
	for _, status := range append([]int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError}, statuses...) {
		if seen[status] {
			continue
		}
		seen[status] = true
		opts = append(opts, httpapi.ResponseBody[ErrorResponse](status, http.StatusText(status)))
	}
	return opts
}

// withOptions appends extra options to a base option list.
func withOptions(base []httpapi.Option, extra ...httpapi.Option) []httpapi.Option {
	return append(base, extra...)
}

const transferAuthNote = "Requires a token with the `pelican.transfer` scope (bearer header or the web UI `login` cookie). " +
	"Web UI cookie sessions must additionally belong to one of `Transfer.EnabledGroups` when that is set. " +
	"Errors use the transfer API's `{\"code\": ..., \"error\": ...}` body."

// TransferPingResponse is the body of GET /api/v1.0/transfer/ping.
type TransferPingResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	Issuer  string `json:"issuer" doc:"OIDC discovery URL of the server's local issuer, where a pelican.transfer-scoped token can be obtained"`
	Service string `json:"service" doc:"Always \"transfer\"" example:"transfer"`
	Status  string `json:"status" doc:"Always \"ok\"" example:"ok"`
}

// TransferMessageResponse is the body of a successful credential or OAuth
// client deletion.
type TransferMessageResponse struct {
	Message string `json:"message" example:"Credential deleted"`
}

// TransferJobCancelResponse is the body of DELETE /api/v1.0/transfer/jobs/{job_id}.
// Fields are in JSON key order, matching the maps this replaced.
type TransferJobCancelResponse struct {
	JobID              string `json:"job_id" doc:"The cancelled job's ID"`
	Message            string `json:"message,omitempty" doc:"Present (\"Job cancelled\") only when the job was no longer held in memory; the cancellation is then just recorded"`
	TransfersCancelled *int   `json:"transfers_cancelled,omitempty" doc:"Number of transfers cancelled; absent when message is present"`
	TransfersCompleted *int   `json:"transfers_completed,omitempty" doc:"Number of transfers that had already completed; absent when message is present"`
}

type transferIDInput struct {
	ID string `path:"id" doc:"The credential or OAuth2 client registration ID"`
}

type transferJobIDInput struct {
	JobID string `path:"job_id" doc:"The transfer job ID"`
}

type transferAuthMethodsInput struct {
	Issuer string `query:"issuer" doc:"The issuer URL to query (required)"`
}

type transferBootstrapPollInput struct {
	SessionID string `path:"session_id" doc:"The bootstrap session ID"`
}

type transferListJobsInput struct {
	Status string `query:"status" doc:"Only return jobs in this status (pending, running, completed, failed, cancelled, unknown). The filter is applied to the page after limit/offset, so a page may hold fewer than limit jobs."`
	Limit  string `query:"limit" doc:"Maximum number of jobs to return: an integer from 1 to 100 (default 10; invalid values mean 10, larger values are capped at 100)"`
	Offset string `query:"offset" doc:"Number of jobs to skip (default 0; invalid or negative values mean 0)"`
}

type transferCallbackInput struct {
	State            string `query:"state" doc:"The CSRF state from the authorization request, prefixed by the module that started it (\"xfer:\" for transfer credential bootstrap)"`
	Code             string `query:"code" doc:"The authorization code returned by the issuer"`
	Error            string `query:"error" doc:"OAuth2 error code, when the issuer denied the request"`
	ErrorDescription string `query:"error_description" doc:"OAuth2 error description, when the issuer denied the request"`
}

type transferCallbackStartInput struct {
	Code string `path:"code" doc:"Opaque start code returned by the bootstrap/authcode endpoint"`
}

var transferPingRoute = httpapi.Define[struct{}, httpapi.Response[TransferPingResponse]](huma.Operation{
	OperationID: "transferPing",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/ping",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Check if the transfer service is enabled",
	Description: "An unauthenticated health-check endpoint. Clients use it to discover whether a server has the transfer API enabled " +
		"before attempting authenticated operations, and where to obtain a `pelican.transfer`-scoped token.",
})

var transferGetAuthMethodsRoute = httpapi.Define[transferAuthMethodsInput, httpapi.Response[AuthMethodsResponse]](huma.Operation{
	OperationID: "transferGetAuthMethods",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/auth-methods",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Query supported credential bootstrap methods",
	Description: "Returns the credential acquisition methods the server supports for a given issuer: " +
		"\"token_exchange\", \"authorization_code\", and \"device_code\". " +
		"Only issuers with an OAuth2 client the caller may use (their own or an admin-configured one) are contacted; " +
		"for any other issuer the method list is empty.\n\n" + transferAuthNote,
}, transferOptions(http.StatusBadRequest, http.StatusBadGateway)...)

var transferCreateCredentialRoute = httpapi.Define[struct{}, httpapi.Response[*CredentialResponse]](huma.Operation{
	OperationID:   "transferCreateCredential",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/transfer/credentials",
	Tags:          []string{httpapi.TagTransfer},
	Summary:       "Create a stored credential",
	Description:   "Stores an encrypted credential for use in transfer jobs. Credential names must be unique per user.\n\n" + transferAuthNote,
	DefaultStatus: http.StatusCreated,
}, withOptions(transferOptions(http.StatusBadRequest, http.StatusConflict), httpapi.RequestBody[CredentialCreateRequest](true))...)

var transferListCredentialsRoute = httpapi.Define[struct{}, httpapi.Response[[]CredentialResponse]](huma.Operation{
	OperationID: "transferListCredentials",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/credentials",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "List stored credentials",
	Description: "Returns all credentials owned by the authenticated user, newest first.\n\n" + transferAuthNote,
}, transferOptions()...)

var transferGetCredentialRoute = httpapi.Define[transferIDInput, httpapi.Response[*CredentialResponse]](huma.Operation{
	OperationID: "transferGetCredential",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/credentials/{id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Get a stored credential",
	Description: "Returns a single credential by ID, if owned by the authenticated user.\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

var transferDeleteCredentialRoute = httpapi.Define[transferIDInput, httpapi.Response[TransferMessageResponse]](huma.Operation{
	OperationID: "transferDeleteCredential",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/transfer/credentials/{id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Delete a stored credential",
	Description: "Deletes a credential by ID, if owned by the authenticated user.\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

var transferBootstrapTokenExchangeRoute = httpapi.Define[struct{}, httpapi.Response[*CredentialResponse]](huma.Operation{
	OperationID: "transferBootstrapTokenExchange",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/transfer/credentials/bootstrap/token-exchange",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Bootstrap a credential via token exchange",
	Description: "Exchanges a user-provided subject token for a new credential via RFC 8693 token exchange. " +
		"The transfer server uses a registered OAuth2 client to perform the exchange against the issuer's token endpoint, " +
		"and stores a credential from the resulting token.\n\n" + transferAuthNote,
	DefaultStatus: http.StatusCreated,
}, withOptions(transferOptions(http.StatusBadRequest, http.StatusBadGateway), httpapi.RequestBody[TokenExchangeBootstrapRequest](true))...)

var transferBootstrapAuthCodeStartRoute = httpapi.Define[struct{}, httpapi.Response[AuthCodeBootstrapResponse]](huma.Operation{
	OperationID: "transferBootstrapAuthCodeStart",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/transfer/credentials/bootstrap/authcode",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Start an authorization-code credential bootstrap",
	Description: "Initiates an OAuth2 authorization code flow for credential bootstrap. " +
		"Returns a session ID and a short URL (`/api/v1.0/callback/start/{code}`) for the user to open in a browser; " +
		"the server redirects it to the issuer, and the shared callback completes the flow. " +
		"Poll the session status endpoint to check for completion.\n\n" + transferAuthNote,
}, withOptions(transferOptions(http.StatusBadRequest, http.StatusBadGateway), httpapi.RequestBody[AuthCodeBootstrapRequest](true))...)

var transferBootstrapAuthCodePollRoute = httpapi.Define[transferBootstrapPollInput, httpapi.Response[AuthCodeBootstrapStatus]](huma.Operation{
	OperationID: "transferBootstrapAuthCodePoll",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/credentials/bootstrap/authcode/{session_id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Poll authorization-code bootstrap session status",
	Description: "Returns the current status of an authorization-code credential bootstrap session. " +
		"When the status is \"complete\" the response includes the credential ID and details, and the session is removed.\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

const oauthClientsNote = "Requires `Transfer.EnableOAuth2Clients` to be true (otherwise 403 with code `DISABLED`). "

var transferCreateOAuthClientRoute = httpapi.Define[struct{}, httpapi.Response[*OAuthClientResponse]](huma.Operation{
	OperationID: "transferCreateOAuthClient",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/transfer/oauth-clients",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Register an OAuth2 client",
	Description: "Stores an encrypted OAuth2 client registration for credential bootstrap workflows. " +
		"A client registered by a system administrator is shared with every caller holding the `pelican.transfer` scope; " +
		"one registered by any other user is private to that user. " + oauthClientsNote + "\n\n" + transferAuthNote,
	DefaultStatus: http.StatusCreated,
}, withOptions(transferOptions(http.StatusBadRequest, http.StatusConflict), httpapi.RequestBody[OAuthClientCreateRequest](true))...)

var transferListOAuthClientsRoute = httpapi.Define[struct{}, httpapi.Response[[]OAuthClientResponse]](huma.Operation{
	OperationID: "transferListOAuthClients",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/oauth-clients",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "List OAuth2 clients",
	Description: "Returns all OAuth2 client registrations owned by the authenticated user, newest first. " + oauthClientsNote + "\n\n" + transferAuthNote,
}, transferOptions()...)

var transferDeleteOAuthClientRoute = httpapi.Define[transferIDInput, httpapi.Response[TransferMessageResponse]](huma.Operation{
	OperationID: "transferDeleteOAuthClient",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/transfer/oauth-clients/{id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Delete an OAuth2 client",
	Description: "Deletes an OAuth2 client registration by ID, if owned by the authenticated user. " + oauthClientsNote + "\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

var transferCreateJobRoute = httpapi.Define[struct{}, httpapi.Response[TransferJobResponse]](huma.Operation{
	OperationID: "transferCreateJob",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/transfer/jobs",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Submit a transfer job",
	Description: "Submits a new transfer job containing one or more transfer operations, optionally using stored credentials " +
		"for the source and/or destination. On an origin, every transfer must have its source or destination under one of the " +
		"origin's exported namespaces; raw http(s) endpoints that resolve to non-public addresses are rejected.\n\n" +
		"If the request sends `Accept: text/event-stream`, the response is instead a 200 Server-Sent Events stream of " +
		"`status` events (the first carrying the job ID) that ends with the job's terminal status, as for " +
		"`GET /api/v1.0/transfer/jobs/{job_id}/events`.\n\n" + transferAuthNote,
	DefaultStatus: http.StatusCreated,
}, withOptions(transferOptions(http.StatusBadRequest, http.StatusTooManyRequests),
	httpapi.RequestBody[TransferJobCreateRequest](true))...)

var transferListJobsRoute = httpapi.Define[transferListJobsInput, httpapi.Response[TransferJobListResponse]](huma.Operation{
	OperationID: "transferListJobs",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/jobs",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "List transfer jobs",
	Description: "Returns a page of the transfer jobs owned by the authenticated user, newest first. " +
		"`total` counts all of the user's jobs, regardless of the status filter.\n\n" + transferAuthNote,
}, transferOptions()...)

var transferGetJobRoute = httpapi.Define[transferJobIDInput, httpapi.Response[TransferJobStatus]](huma.Operation{
	OperationID: "transferGetJob",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/jobs/{job_id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Get transfer job status",
	Description: "Returns the status of a transfer job by ID, if owned by the authenticated user. " +
		"Live status comes from the transfer manager while the job is in memory, otherwise from the stored record.\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

var transferJobEventsRoute = httpapi.Define[transferJobIDInput, struct{}](huma.Operation{
	OperationID: "transferJobEvents",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/transfer/jobs/{job_id}/events",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Stream transfer job status (Server-Sent Events)",
	Description: "Streams a transfer job's status changes as Server-Sent Events until the job reaches a terminal state, " +
		"if owned by the authenticated user. The first event carries the job's current status (so a client can reconnect " +
		"after a dropped stream) and the stream ends with the terminal event.\n\n" + transferAuthNote,
	DefaultStatus: http.StatusOK,
}, withOptions(transferOptions(http.StatusNotFound),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusOK, "A `text/event-stream` of `event: status` messages, each a JSON object with the job ID and current status, ending with the terminal status"))...)

var transferCancelJobRoute = httpapi.Define[transferJobIDInput, httpapi.Response[TransferJobCancelResponse]](huma.Operation{
	OperationID: "transferCancelJob",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/transfer/jobs/{job_id}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Cancel a transfer job",
	Description: "Cancels a transfer job by ID, if owned by the authenticated user.\n\n" + transferAuthNote,
}, transferOptions(http.StatusNotFound)...)

var transferOAuthCallbackRoute = httpapi.Define[transferCallbackInput, struct{}](huma.Operation{
	OperationID: "transferOAuthCallback",
	Method:      http.MethodGet,
	Path:        SharedCallbackPath,
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Shared OAuth2 callback",
	Description: "Unified OAuth2 redirect URI. The `state` parameter's prefix determines which module handles the callback; " +
		"for transfer credential bootstrap it is \"xfer:\". Unauthenticated; the bootstrap flow is bound to the browser that " +
		"opened the start URL by an HttpOnly cookie. Every outcome, success or failure, is a redirect to the web UI page " +
		"`/transfer/bootstrap/callback` with `status` and `message` query parameters.",
	DefaultStatus: http.StatusFound,
}, httpapi.ResponseBody[httpapi.NoBody](http.StatusFound, "Redirect to the web UI's bootstrap result page"))

var transferOAuthCallbackStartRoute = httpapi.Define[transferCallbackStartInput, struct{}](huma.Operation{
	OperationID: "transferOAuthCallbackStart",
	Method:      http.MethodGet,
	Path:        SharedCallbackPath + "/start/{code}",
	Tags:        []string{httpapi.TagTransfer},
	Summary:     "Begin an authorization-code bootstrap in the browser",
	Description: "Short URL the user opens in a browser to begin an authorization-code credential bootstrap. " +
		"The code is an opaque token (not the session ID). On success the server sets a browser-binding cookie and " +
		"redirects to the issuer's authorization URL; for an unknown, expired or already used code it redirects to the " +
		"web UI's bootstrap result page with an error.",
	DefaultStatus: http.StatusFound,
}, httpapi.ResponseBody[httpapi.NoBody](http.StatusFound, "Redirect to the issuer's authorization URL, or to the web UI's bootstrap result page on error"))
