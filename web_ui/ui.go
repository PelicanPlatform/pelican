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
	"crypto/rand"
	"crypto/tls"
	"embed"
	"fmt"
	builtin_log "log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	ginprometheus "github.com/zsais/go-gin-prometheus"
	"go.uber.org/atomic"
	"golang.org/x/sync/errgroup"
	"golang.org/x/term"

	"github.com/pelicanplatform/pelican/api_token"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (

	//go:embed frontend/out/*
	webAssets         embed.FS
	serverPages       = []string{"director", "registry", "origin", "cache", "transfer"}
	publicAccessPages = []string{"director", "registry"} // UI pages that allow unauthenticated users to access.
	// adminAccessPages lists UI roots that REQUIRE system-admin privilege
	// (the middleware redirects logged-in non-admins to /view/403/ and
	// unauthenticated users to /view/login/).
	//
	// "origin" was previously here but the page now ships a NonAdminHome
	// component that's specifically meant to be visible to non-admins —
	// the page picks AdminHome vs. NonAdminHome based on /whoami's role
	// claim. Gating /view/origin/ at the middleware level forced a 403
	// before that role-aware switch could even run, which broke
	// post-login flows whose returnURL pointed at the origin home for a
	// non-admin user (e.g. a freshly-AUP-reset user redirecting back).
	adminAccessPages = []string{"config", "cache", "transfer"}
)

const notFoundFilePath = "frontend/out/404/index.html"

// isSafeRedirectURL checks whether a redirect target is a relative
// path (no scheme or host), preventing open-redirect attacks.
//
// We reject anything that:
//   - is empty
//   - has any leading whitespace (some browsers strip control chars
//     before parsing the URL, so " //evil.com" can become "//evil.com"
//     and turn into a same-protocol cross-origin redirect)
//   - has a scheme (https://, javascript:, data:)
//   - has a host (parsed.Host != "")
//   - is a protocol-relative URL ("//evil.com")
//   - starts with a backslash, which some browsers treat as a path
//     separator and combine with a following slash to land on a host
func isSafeRedirectURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	// Strip nothing -- but reject if there is anything to strip. A leading
	// control character (space, tab, newline, etc.) is a strong signal
	// that something is trying to bypass the parser.
	if rawURL != strings.TrimLeft(rawURL, " \t\r\n\v\f") {
		return false
	}
	// "//host/path" is a protocol-relative URL; some parsers/browsers
	// resolve it against the current scheme, which lets an attacker
	// redirect to a same-protocol foreign host.
	if strings.HasPrefix(rawURL, "//") {
		return false
	}
	// Backslashes can be normalized to slashes by some browsers and turn
	// "/\evil.com" into "//evil.com".
	if strings.HasPrefix(rawURL, `\`) || strings.HasPrefix(rawURL, `/\`) {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// Reject absolute URLs (scheme or host set).
	return parsed.Scheme == "" && parsed.Host == ""
}

type CreateApiTokenReq struct {
	Name       string   `json:"name" doc:"A name for the token"`
	Expiration string   `json:"expiration" required:"false" doc:"When the token expires, in RFC 3339 format; omit, or pass an empty string or never, for a token that does not expire"` // RFC3339 format, if not provided or "never" or "", token will not expire
	Scopes     []string `json:"scopes" doc:"The scopes to grant the token; at least one"`
}

var restartRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "restartServer",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/restart",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Restart the server",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

// Initialize a hot restart of the server
func hotRestartServer(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	// The response must be written before the restart is signaled, so it
	// goes out through Gin rather than being returned.
	httpapi.GinContext(reqCtx).JSON(http.StatusOK, server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "Server hot restart initiated",
	})
	config.RestartFlag <- true
	return nil, nil
}

var getConfigRoute = httpapi.Define[struct{}, httpapi.Response[*param.Config]](huma.Operation{
	OperationID: "getConfig",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/config",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Return the configuration values of the server",
	Description: "Returns the server's effective configuration, as parsed into Pelican's typed configuration structure.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func getConfigValues(reqCtx context.Context, _ *struct{}) (*httpapi.Response[*param.Config], error) {
	ctx := httpapi.GinContext(reqCtx)
	user := ctx.GetString("User")
	if user == "" {
		return nil, httpapi.Error(http.StatusForbidden, "Authentication required to visit this API")
	}
	rawConfig, err := param.UnmarshalConfig()
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get the unmarshaled rawConfig")
	}

	return httpapi.OK(rawConfig), nil
}

var updateConfigRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "updateConfig",
	Method:      http.MethodPatch,
	Path:        "/api/v1.0/config",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Update the server configuration with user-provided changes",
	Description: "The request body is a JSON object whose keys and values match configuration parameter names and types " +
		"(for example `{\"Logging\": {\"Cache\": {\"Scitokens\": \"info\"}}}`); parameter names are case-insensitive. " +
		"The body must also decode into Pelican's typed configuration structure, or the request is rejected with 400.\n\n" +
		"The changes are merged into the file at `Server.WebConfigFile`. " +
		"Every parameter present in the body is written, whatever its value (including `0`, `null` or an empty string), " +
		"so leave out parameters you do not intend to change.\n\n" +
		"The server restarts promptly after a successful request; poll `/api/v1.0/health` to see when it is back.",
}, httpapi.AdminRequired(), httpapi.RequestBody[map[string]interface{}](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func updateConfigValues(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	updatedConfig := param.Config{}
	updatedConfigMap := map[string]interface{}{}

	// Check if the request data is a valid config
	if err := ctx.ShouldBindBodyWith(&updatedConfig, binding.JSON); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to bind the request. Invalid request data format: "+err.Error())
	}
	if err := ctx.ShouldBindBodyWith(&updatedConfigMap, binding.JSON); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to bind the request into a map: "+err.Error())
	}

	webConfigPath := param.Server_WebConfigFile.GetString()
	if webConfigPath == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Bad server configuration: Server.WebConfigFile value is empty")
	}

	// Create a new viper instance to handle config validation and merging
	webCfgViper := viper.New()
	webCfgViper.SetConfigFile(webConfigPath)

	if err := webCfgViper.ReadInConfig(); err != nil {
		log.Error("Failed to read existing web-based config into internal config struct: ", err.Error())
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to read existing web-based config into internal config struct")
	}

	if err := webCfgViper.MergeConfigMap(updatedConfigMap); err != nil {
		log.Error("Failed to update web-based config with requested changes: ", err.Error())
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to update web-based config with requested changes")
	}

	if err := webCfgViper.WriteConfig(); err != nil {
		log.Error("Failed to write back the updated config: ", err.Error())
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to write back the updated config")
	}

	// The response must be written before the restart is signaled, so it
	// goes out through Gin rather than being returned.
	ctx.JSON(http.StatusOK,
		server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "success",
		})
	config.RestartFlag <- true
	return nil, nil
}

// EnabledServersResponse lists the server modules this process runs.
type EnabledServersResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	Servers          []string `json:"servers" doc:"Enabled server types, lower-case and sorted alphabetically"`
	StandaloneOrigin bool     `json:"standaloneOrigin" doc:"True when this is an origin deliberately running without a federation, so the UI hides federation-only views"`
}

var enabledServersRoute = httpapi.Define[struct{}, httpapi.Response[EnabledServersResponse]](huma.Operation{
	OperationID: "listEnabledServers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/servers",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Returns a list of enabled servers",
	Description: "Server names are in lower-case, sorted in alphabetical order.",
}, httpapi.Errors(http.StatusInternalServerError))

func getEnabledServers(context.Context, *struct{}) (*httpapi.Response[EnabledServersResponse], error) {
	enabledServers := config.GetEnabledServerString(true)
	if len(enabledServers) == 0 {
		return nil, httpapi.Error(http.StatusInternalServerError, "No enabled servers found")
	}

	// standaloneOrigin tells the web UI that this server deliberately has no
	// federation behind it, so it can drop the registration status, downtime, and
	// federation-overview affordances instead of rendering them as broken.
	return httpapi.OK(EnabledServersResponse{
		Servers:          enabledServers,
		StandaloneOrigin: config.IsStandaloneOrigin(),
	}), nil
}

// VersionResponse describes the running build.
type VersionResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	BuildCommit string `json:"buildCommit" doc:"The commit hash used for the build"`
	BuildDate   string `json:"buildDate" doc:"The timestamp when the build was created"`
	BuiltBy     string `json:"builtBy" doc:"The tool responsible for the build"`
	Version     string `json:"version" doc:"The Pelican version"`
}

var versionRoute = httpapi.Define[struct{}, httpapi.Response[VersionResponse]](huma.Operation{
	OperationID: "getVersion",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/version",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Retrieve server version and build details",
})

func getVersionHandler(context.Context, *struct{}) (*httpapi.Response[VersionResponse], error) {
	return httpapi.OK(VersionResponse{
		Version:     config.GetVersion(),
		BuildDate:   config.GetBuiltDate(),
		BuildCommit: config.GetBuiltCommit(),
		BuiltBy:     config.GetBuiltBy(),
	}), nil
}

// HealthResponse reports that the web engine is serving requests.
type HealthResponse struct {
	Message string `json:"message" doc:"A status line including the server time" example:"Web Engine Running. Time: 2024-01-10 22:32:59.637471175 +0000 UTC m=+35.515010725"`
}

var healthRoute = httpapi.Define[struct{}, httpapi.Response[HealthResponse]](huma.Operation{
	OperationID: "getWebEngineHealth",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/health",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Health check endpoint for server Web engine",
})

func getHealthHandler(context.Context, *struct{}) (*httpapi.Response[HealthResponse], error) {
	return httpapi.OK(HealthResponse{Message: fmt.Sprintf("Web Engine Running. Time: %s", time.Now().String())}), nil
}

func handleGlobusPages(ctx *gin.Context) {
	// /foo/bar
	requestPath := ctx.Param("requestPath")
	if strings.HasPrefix(requestPath, "/origin/globus") {
		// Attempt to visit Globus backend pages
		st := param.Origin_StorageType.GetString()
		if st != "globus" {
			// render 404 page
			file, _ := webAssets.ReadFile(notFoundFilePath)
			ctx.Data(
				http.StatusNotFound,
				mime.TypeByExtension(notFoundFilePath),
				file,
			)
			ctx.Abort()
			return
		}
		ctx.Next()
		return
	}
}

func handleWebUIRedirect(ctx *gin.Context) {
	query := ctx.Request.URL.Query().Encode()
	if query != "" {
		query = "?" + query
	}

	requestPath := ctx.Param("requestPath")

	// If the requestPath is a directory indicate that we are looking for the index.html file
	if strings.HasSuffix(requestPath, "/") {
		requestPath += "index.html"
	}

	// Clean the request path
	requestPath = path.Clean(requestPath)

	// If requestPath doesn't have extension, is not a directory, and has a index file, redirect to index file
	if !strings.Contains(requestPath, ".") && !strings.HasSuffix(requestPath, "/") {
		if _, err := webAssets.ReadFile("frontend/out" + requestPath + "/index.html"); err == nil {
			ctx.Redirect(http.StatusMovedPermanently, "/view/"+requestPath+"/"+query)
			ctx.Abort()
			return
		}
	}

	// If only one server is enabled, and user is requesting "/", redirect to that server
	if len(config.GetEnabledServerString(true)) == 1 && requestPath == "/index.html" {
		ctx.Redirect(http.StatusFound, "/view/"+config.GetEnabledServerString(true)[0]+"/"+query)
		ctx.Abort()
		return
	}

	// Only attempt to serve UI for servers enabled
	serverName := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")[0]
	if slices.Contains(serverPages, serverName) {
		if (serverName == "director" && !config.IsServerEnabled(server_structs.DirectorType)) ||
			(serverName == "registry" && !config.IsServerEnabled(server_structs.RegistryType)) ||
			(serverName == "origin" && !config.IsServerEnabled(server_structs.OriginType)) ||
			(serverName == "cache" && !config.IsServerEnabled(server_structs.CacheType)) ||
			(serverName == "transfer" && !config.IsServerEnabled(server_structs.TransferType)) {
			file, _ := webAssets.ReadFile(notFoundFilePath)
			ctx.Data(
				http.StatusNotFound,
				mime.TypeByExtension(notFoundFilePath),
				file,
			)
			ctx.Abort()
			return
		}
	}
}

func handleWebUIAuth(ctx *gin.Context) {
	requestPath := ctx.Param("requestPath")
	user, userId, groups, err := GetUserGroups(ctx)

	// Skip auth check for static files other than html pages
	if path.Ext(requestPath) != "" && path.Ext(requestPath) != ".html" {
		ctx.Next()
		return
	}

	// Handle initialization.
	// If the web UI is not yet initialized and no admin identities
	// are pre-configured, redirect to the initialization page.
	if strings.HasPrefix(requestPath, "/initialization") {
		if shouldSkipActivationFlow() {
			ctx.Redirect(http.StatusFound, "/view/")
			ctx.Abort()
			return
		} else { // If not init, pass the auth handler and render the page
			ctx.Next()
			return
		}
	} else if !shouldSkipActivationFlow() {
		ctx.Redirect(http.StatusFound, "/view/initialization/code/")
		ctx.Abort()
		return
	}

	// Redirect authenticated users from login pages
	if strings.HasPrefix(requestPath, "/login") && err == nil && user != "" {
		returnUrl := ctx.Query("returnURL")
		if !isSafeRedirectURL(returnUrl) {
			returnUrl = "/view/"
		}
		ctx.Redirect(http.StatusFound, returnUrl)
		ctx.Abort()
		return
	}

	// For all routes other than /login and /initialization
	// / -> ""
	// /origin/ -> origin
	// /registry/origin/edit/ -> registry
	rootPage := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")[0]

	// If the root is public, pass the check
	if slices.Contains(publicAccessPages, rootPage) {
		ctx.Next()
		return
	}

	// If user is not logged in
	if err != nil || user == "" {
		// If director or registry server is up and user is at /view/
		// then we allow them to choose the server without logging in
		if (config.IsServerEnabled(server_structs.DirectorType) ||
			config.IsServerEnabled(server_structs.RegistryType)) &&
			rootPage == "" {
			ctx.Next()
			return
		}
	}

	// If rootPage requires admin privilege
	if slices.Contains(adminAccessPages, rootPage) {
		identity := UserIdentity{
			Username: user,
			ID:       userId,
			Groups:   groups,
			Sub:      ctx.GetString("OIDCSub"),
		}
		isAdmin, _ := CheckAdmin(identity)
		if isAdmin {

			// If user is admin, pass the check
			ctx.Next()
			return
		} else {

			// If user is not admin, rewrite the request to 403 page
			if err == nil && user != "" {

				ctx.Redirect(http.StatusFound, "/view/403/")
				ctx.Abort()
				return

				// If user is not logged in, redirect to login page
			} else {

				ctx.Redirect(http.StatusFound, "/view/login/?returnURL=/view"+url.QueryEscape(requestPath))
				ctx.Abort()
				return
			}
		}
	}

	// If it made it this far, it doesn't need special handling
	ctx.Next()
}

func handleWebUIResource(ctx *gin.Context) {
	requestPath := ctx.Param("requestPath")

	// If the requestPath is a directory indicate that we are looking for the index.html file
	if strings.HasSuffix(requestPath, "/") {
		requestPath += "index.html"
	}

	// Clean the request path
	requestPath = path.Clean(requestPath)

	filePath := "frontend/out" + requestPath
	file, _ := webAssets.ReadFile(filePath)

	// If the file is not found, return 404
	if file == nil {
		file, _ := webAssets.ReadFile(notFoundFilePath)
		ctx.Data(
			http.StatusNotFound,
			mime.TypeByExtension(path.Ext(notFoundFilePath)),
			file,
		)
	} else {
		// If the file is found, return the file
		ctx.Data(
			http.StatusOK,
			mime.TypeByExtension(path.Ext(filePath)),
			file,
		)
	}
}

// CreateApiTokenResponse carries a newly created API token.
type CreateApiTokenResponse struct {
	Token string `json:"token" doc:"The new API token, in the form <id>.<secret>. It is shown only once."`
}

// tokenRouteNote explains the extra credential check the token routes make
// on top of the admin middleware.
const tokenRouteNote = "The caller must also present the web UI `login` cookie; a bearer token alone is rejected."

var createApiTokenRoute = httpapi.Define[struct{}, httpapi.Response[CreateApiTokenResponse]](huma.Operation{
	OperationID: "createApiToken",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/tokens",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Create an API token",
	Description: tokenRouteNote + "\n\n" +
		"`expiration` is an RFC 3339 timestamp; omit it, or pass an empty string or `never`, for a token that does not expire. " +
		"The token's scopes are re-checked against the creator's effective scopes whenever it is used; " +
		"a request for a user-grantable scope the caller does not currently hold is rejected with 403.",
}, httpapi.AdminRequired(), httpapi.RequestBody[CreateApiTokenReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func createApiToken(reqCtx context.Context, _ *struct{}) (*httpapi.Response[CreateApiTokenResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie},
		Issuers: []token.TokenIssuer{token.LocalIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}

	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		log.Warningf("Cannot verify token: %v", err)
		return nil, httpapi.Error(status, err.Error())
	}
	// marshall body into struct
	var req CreateApiTokenReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}

	// check if all of the fields in the request are valid
	if req.Name == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Name is required")
	}
	if len(req.Scopes) == 0 {
		return nil, httpapi.Error(http.StatusBadRequest, "Scopes is required")
	}

	var expirationTime time.Time
	if req.Expiration == "" || req.Expiration == "never" { // if expiration is not provided, set token to never expire
		expirationTime = time.Time{}
	} else {
		expirationTime, err = time.Parse(time.RFC3339, req.Expiration)
		if err != nil {
			log.Warningf("Failed to parse expiration time: %v", err)
			return nil, httpapi.Error(http.StatusBadRequest, "Expiration time was not given in RFC3339 format")
		}
		expirationTime = expirationTime.UTC()
	}
	scopes := strings.Join(req.Scopes, ",")
	// api_keys.created_by records the creator's User.ID. The key's persisted
	// scopes are re-intersected against that user's current effective scopes,
	// so the column is an authorization input.
	_, userID, _, err := GetUserGroups(ctx)
	if err != nil || userID == "" {
		log.Warn("Failed to identify the calling user when creating an API key")
		return nil, httpapi.Error(http.StatusInternalServerError, "No user found when creating API key")
	}
	token, err := api_token.CreateApiKey(database.ServerDatabase, req.Name, userID, scopes, expirationTime)
	if err != nil {
		log.Warning("Failed to create API key: ", err)
		var notGrantable *api_token.ScopesNotGrantableError
		code := http.StatusInternalServerError
		if errors.As(err, &notGrantable) {
			code = http.StatusForbidden
		}
		return nil, httpapi.Error(code, err.Error())
	}

	return httpapi.OK(CreateApiTokenResponse{Token: token}), nil
}

// ApiTokenInput identifies an API token by its ID.
type ApiTokenInput struct {
	ID string `path:"id" doc:"The ID of the API token"`
}

var deleteApiTokenRoute = httpapi.Define[ApiTokenInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "deleteApiToken",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/tokens/{id}",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "Delete an API token",
	Description: tokenRouteNote,
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func deleteApiToken(reqCtx context.Context, in *ApiTokenInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie},
		Issuers: []token.TokenIssuer{token.LocalIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		log.Warningf("Cannot verify token: %v", err)
		return nil, httpapi.Error(status, err.Error())
	}
	id := in.ID
	err = api_token.DeleteApiKey(database.ServerDatabase, id)
	if err != nil {
		log.Warning("Failed to delete API key: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
	}

	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "API key deleted",
	}), nil
}

var listApiTokensRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.ApiKeyResponse]](huma.Operation{
	OperationID: "listApiTokens",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/tokens",
	Tags:        []string{httpapi.TagCommon},
	Summary:     "List all API tokens",
	Description: tokenRouteNote + "\n\n" +
		"Lists every API token on the server, not only the caller's. " +
		"`createdBy` is the creator's current username, empty when that account no longer exists.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func listApiTokens(reqCtx context.Context, _ *struct{}) (*httpapi.Response[[]server_structs.ApiKeyResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie},
		Issuers: []token.TokenIssuer{token.LocalIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		log.Warningf("Failed to verify WebUi Access Cookie: %v", err)
		return nil, httpapi.Error(status, err.Error())
	}

	apiKeys, err := api_token.ListApiKeys(database.ServerDatabase)
	if err != nil {
		log.Warning("Failed to list API keys: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
	}

	// created_by is a User.ID; resolve it so the listing can show
	// a username. A key whose creator has been deleted — or one minted
	// before the column existed — resolves to nothing: that key no
	// longer carries any user-derived authority.
	creatorIDs := make([]string, 0, len(apiKeys))
	for _, apiKey := range apiKeys {
		if apiKey.CreatedBy != "" {
			creatorIDs = append(creatorIDs, apiKey.CreatedBy)
		}
	}
	creatorCards, err := database.GetUserCards(database.ServerDatabase, creatorIDs)
	if err != nil {
		log.Warning("Failed to resolve API key creators: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
	}

	// Convert the API keys to the response format
	apiKeysResponse := make([]server_structs.ApiKeyResponse, len(apiKeys))
	for i, apiKey := range apiKeys {
		createdBy := ""
		if card, ok := creatorCards[apiKey.CreatedBy]; ok {
			createdBy = card.Username
		}
		apiKeysResponse[i] = server_structs.ApiKeyResponse{
			ID:          apiKey.ID,
			Name:        apiKey.Name,
			Scopes:      strings.Split(apiKey.Scopes, ","),
			ExpiresAt:   apiKey.ExpiresAt,
			CreatedAt:   apiKey.CreatedAt,
			CreatedBy:   createdBy,
			CreatedByID: apiKey.CreatedBy,
		}
	}

	return httpapi.OK(apiKeysResponse), nil
}

func configureWebResource(engine *gin.Engine) {

	// Register the MIME type for .txt files
	err := mime.AddExtensionType(".txt", "text/plain")
	if err != nil {
		log.Errorf("Failed to register MIME type: %v", err)
	}

	engine.GET("/view/*requestPath",
		handleGlobusPages,
		handleWebUIRedirect,
		handleWebUIAuth,
		handleWebUIResource,
	)

	engine.GET("/api/v1.0/docs", func(ctx *gin.Context) {
		filePath := "frontend/out/api/docs/index.html"
		file, _ := webAssets.ReadFile(filePath)
		ctx.Data(
			http.StatusOK,
			mime.TypeByExtension(filePath),
			file,
		)
	})
}

// Configure common endpoint available to all server web UI
func registerCommonEndpoints(routerGroup *gin.RouterGroup) error {

	// Singleton routes
	restartRoute.Mount(routerGroup, hotRestartServer, AuthHandler, AdminAuthHandler)
	enabledServersRoute.Mount(routerGroup, getEnabledServers)
	federationInfoRoute.Mount(routerGroup, HandleGetFederationInfo, AuthHandler)

	// TODO: Move this to the Origin or Cache specific API group
	if config.ValidateServerType([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType}) {
		serverLocalMetadataRoute.Mount(routerGroup, HandleGetServerLocalMetadata, AuthHandler)
		serverLocalMetadataHistoryRoute.Mount(routerGroup, HandleGetServerLocalMetadataHistory, AuthHandler, AdminAuthHandler)
	}

	// Health check endpoint for web routerGroup
	healthRoute.Mount(routerGroup, getHealthHandler)

	// Version endpoint
	versionRoute.Mount(routerGroup, getVersionHandler)

	// Config management endpoints
	configAPIGroup := routerGroup.Group("/config", AuthHandler, AdminAuthHandler)
	{
		getConfigRoute.Mount(configAPIGroup, getConfigValues)
		updateConfigRoute.Mount(configAPIGroup, updateConfigValues)
	}

	// Token management endpoints
	tokenAPIGroup := routerGroup.Group("/tokens", AuthHandler, AdminAuthHandler)
	{
		createApiTokenRoute.Mount(tokenAPIGroup, createApiToken)
		deleteApiTokenRoute.Mount(tokenAPIGroup, deleteApiToken)
		listApiTokensRoute.Mount(tokenAPIGroup, listApiTokens)
	}

	// Logging level management API
	loggingAPI := routerGroup.Group("/logging", AuthHandler, AdminAuthHandler)
	{
		setLogLevelRoute.Mount(loggingAPI, HandleSetLogLevel)
		getLogLevelRoute.Mount(loggingAPI, HandleGetLogLevel)
		deleteLogLevelRoute.Mount(loggingAPI, HandleDeleteLogLevel)
	}

	// In-memory log buffer viewer/download API. Gated by the dedicated
	// pelican.log_read scope so a triage user can be granted read-only access
	// without also picking up admin privileges (or vice versa -- an admin
	// keeps access via CheckAdmin inside LogReadAuthHandler).
	//
	// The public surface is intentionally two endpoints: tail (with an
	// opaque cursor) and download. Internal structure (batches, LZ4
	// compression, pending buffer) is not part of the API contract.
	logBufferAPI := routerGroup.Group("/logs", AuthHandler, LogReadAuthHandler)
	{
		logTailRoute.Mount(logBufferAPI, HandleLogTail)
		logDownloadRoute.MountGin(logBufferAPI, HandleLogTailDownload)
	}

	downtimeAPI := routerGroup.Group("/downtime")
	{
		createDowntimeRoute.Mount(downtimeAPI, HandleCreateDowntime, DowntimeAuthHandler)
		createDowntimeWithIDRoute.Mount(downtimeAPI, HandleCreateDowntimeWithID, DowntimeAuthHandler)
		listDowntimesRoute.Mount(downtimeAPI, HandleGetDowntime)
		getDowntimeRoute.Mount(downtimeAPI, HandleGetDowntimeByUUID)
		updateDowntimeRoute.Mount(downtimeAPI, HandleUpdateDowntime, DowntimeAuthHandler)
		deleteDowntimeRoute.Mount(downtimeAPI, HandleDeleteDowntime, DowntimeAuthHandler)
	}

	// /groups/* is authenticated; per-route authorization (system admin,
	// group owner, group admin, or group member) is enforced inside each
	// handler via database.CanSeeGroup / CanManageGroup. Listing is scoped
	// to the caller (admin sees all, others see only groups they belong to).
	//
	// RequireAUPCompliance gates the surface so callers who haven't yet
	// signed the configured AUP get a structured 403 instead of being
	// allowed to manage groups. The frontend consumes the 403 body's
	// `requires_aup` flag and routes the user to /aup-acceptance/.
	groupRouterGroup := routerGroup.Group("/groups", AuthHandler, RequireAUPCompliance)
	{
		listGroupsRoute.Mount(groupRouterGroup, handleListGroups)
		createGroupRoute.Mount(groupRouterGroup, handleCreateGroup)
		getGroupRoute.Mount(groupRouterGroup, handleGetGroup)
		updateGroupRoute.Mount(groupRouterGroup, handleUpdateGroup)
		deleteGroupRoute.Mount(groupRouterGroup, handleDeleteGroup)
		updateGroupOwnershipRoute.Mount(groupRouterGroup, handleUpdateGroupOwnership)
		listGroupMembersRoute.Mount(groupRouterGroup, handleListGroupMembers)
		addGroupMemberRoute.Mount(groupRouterGroup, handleAddGroupMember)
		removeGroupMemberRoute.Mount(groupRouterGroup, handleRemoveGroupMember)
		listGroupInviteLinksRoute.Mount(groupRouterGroup, handleListGroupInviteLinks)
		createGroupInviteLinkRoute.Mount(groupRouterGroup, handleCreateGroupInviteLink)
		revokeGroupInviteLinkRoute.Mount(groupRouterGroup, handleRevokeGroupInviteLink)
		// Group-level scope grants. Listing is open to anyone who can
		// see the group; granting/revoking is system-admin-only because
		// pinning Server_Admin to a group transitively elevates
		// every member of it.
		listGroupScopesRoute.Mount(groupRouterGroup, handleListGroupScopes)
		grantGroupScopeRoute.Mount(groupRouterGroup, handleGrantGroupScope, AdminAuthHandler)
		revokeGroupScopeRoute.Mount(groupRouterGroup, handleRevokeGroupScope, AdminAuthHandler)
	}

	// Group-invite redeem joins the caller's existing user to a group.
	// We DO require AUP compliance here: an unsigned user cannot
	// be conscripted into a group as a side effect of redeeming a
	// link — they have to sign first and try again.
	redeemGroupInviteLinkRoute.Mount(routerGroup, handleRedeemGroupInviteLink, AuthHandler, RequireAUPCompliance)
	// Password-set invite redemption is intentionally unauthenticated:
	// possession of the (single-use, time-bounded) token IS the
	// credential, so admins never have to know the user's password.
	redeemPasswordInviteRoute.Mount(routerGroup, handleRedeemPasswordInvite)
	// Ownership-transfer redemption — separate from /redeem so the
	// authenticated-but-no-AUP-required posture is unambiguous: the
	// redeemer is asserting "yes, transfer this collection to me",
	// which doesn't itself require AUP acceptance (collection ownership
	// doesn't grant management-policy authority — those gates run on
	// the API surface itself, not on the act of being an owner).
	redeemCollectionOwnershipInviteRoute.Mount(routerGroup, handleRedeemCollectionOwnershipInvite, AuthHandler)
	// Same posture for registry-registration ownership transfers.
	redeemRegistrationOwnershipInviteRoute.Mount(routerGroup, handleRedeemRegistrationOwnershipInvite, AuthHandler)
	// Public-info probe so the redemption UI can render the right form
	// without consuming the link.
	getInviteInfoRoute.Mount(routerGroup, handleGetInviteInfo)
	// User-onboarding invite link (no group; requires user admin privileges).
	// User-admin actions touch policy state, so the AUP must be signed.
	// Gated by UserAdminAuthHandler so a holder of server.user_admin (not
	// just server.admin) can mint onboarding links.
	createUserOnboardingInviteRoute.Mount(routerGroup, handleCreateUserOnboardingInvite, AuthHandler, RequireAUPCompliance, UserAdminAuthHandler)

	// AUP endpoint (public read, no auth required). The bare /aup path
	// always serves the *currently active* policy. /aup/:version is the
	// versioned variant: callers asserting a specific version (e.g. an
	// auditor recording exactly which text they accepted) can use it.
	// Pelican only retains the active version on the server itself, so a
	// versioned URL works only when the requested hash matches what's
	// configured right now; older versions return 404 with a hint to
	// look at Server.AUPCanonicalURL for an external archive.
	getAUPRoute.Mount(routerGroup, handleGetAUP)
	getAUPVersionRoute.Mount(routerGroup, handleGetAUPVersion)
	// PUT /aup is the admin-only edit surface, GET /aup/versions is
	// the history view. Both are admin-walled (system admins; not
	// user admins, since the AUP is server-policy and applies to
	// every user including admins). RequireAUPCompliance is NOT
	// applied here: an admin who hasn't yet signed the current
	// policy must still be able to edit it (otherwise a freshly
	// rotated AUP could lock its own author out).
	aupAdminGroup := routerGroup.Group("/aup", AuthHandler, AdminAuthHandler)
	{
		updateAUPRoute.Mount(aupAdminGroup, handleUpdateAUP)
		listAUPVersionsRoute.Mount(aupAdminGroup, handleListAUPVersions)
	}

	// /users/* is gated by UserAdminAuthHandler — accepts holders of either
	// server.admin OR server.user_admin. Per-target guards inside the
	// handlers (MustTreatAsSystemAdmin) prevent a user-admin from acting on a
	// system-admin account. Self-service for ordinary users lives under
	// /me/* (see below). Even admins must be AUP-compliant.
	//
	// Two sub-routes are walled tighter (AdminAuthHandler — system admin
	// only): granting/revoking a scope and adding/removing a linked OIDC
	// identity. Both are elevation paths: a user-admin who could grant a
	// scope to themselves would self-elevate, and one who could link an
	// arbitrary OIDC sub to a system admin's account would hand admin
	// access to whoever holds that sub.
	userRouterGroup := routerGroup.Group("/users", AuthHandler, RequireAUPCompliance, UserAdminAuthHandler)
	{
		listUsersRoute.Mount(userRouterGroup, handleListUsers)
		addUserRoute.Mount(userRouterGroup, handleAddUser)
		getUserRoute.Mount(userRouterGroup, handleGetUser)
		updateUserRoute.Mount(userRouterGroup, handleUpdateUser)
		deleteUserRoute.Mount(userRouterGroup, handleDeleteUser)
		// No PUT /:id/password here on purpose: admins must never know
		// a user's password. To onboard a local-password account, mint
		// a password-set invite and hand it to the user.
		createPasswordInviteRoute.Mount(userRouterGroup, handleCreatePasswordInvite)
		listPasswordInvitesRoute.Mount(userRouterGroup, handleListPasswordInvites)
		// DELETE /:id/password is the *clear* path — admins can disable
		// local-password login on a compromised account without ever
		// learning what the password was.
		clearUserPasswordRoute.Mount(userRouterGroup, handleClearUserPassword)
		updateUserStatusRoute.Mount(userRouterGroup, handleUpdateUserStatus)
		recordAUPAgreementRoute.Mount(userRouterGroup, handleRecordAUPAgreement)
		// Admin tooling for forcing a single user back through the AUP
		// workflow (without rotating the policy itself, which would
		// re-prompt every user on the server).
		clearAUPAgreementRoute.Mount(userRouterGroup, handleClearAUPAgreement)
		// First-class scope grants per docs/user-group-design.md.
		// Only direct user_scopes rows live here; the full effective set
		// (which folds in group memberships and config) is read via
		// GET /me/scopes for self or computed inline by Check* helpers.
		// Listing is open to user-admins, but mutating (grant/revoke)
		// is system-admin-only — granting yourself a scope is exactly
		// the elevation we're guarding against.
		listUserScopesRoute.Mount(userRouterGroup, handleListUserScopes)
		grantUserScopeRoute.Mount(userRouterGroup, handleGrantUserScope, AdminAuthHandler)
		revokeUserScopeRoute.Mount(userRouterGroup, handleRevokeUserScope, AdminAuthHandler)
		// Linked-identity management is system-admin-only: a user-admin
		// who could attach an arbitrary OIDC sub to another account
		// (especially a system admin's) would hand admin access to
		// whoever owns that sub at the IdP.
		listUserIdentitiesRoute.Mount(userRouterGroup, handleListUserIdentities)
		addUserIdentityRoute.Mount(userRouterGroup, handleAddUserIdentity, AdminAuthHandler)
		deleteUserIdentityRoute.Mount(userRouterGroup, handleDeleteUserIdentity, AdminAuthHandler)
	}

	// Self-service endpoints for any authenticated user. These never accept a
	// :id; the target is always the caller. See web_ui/me.go.
	//
	// /me itself splits into two route groups: a small AUP-exempt one (read
	// self, sign AUP) so a user who hasn't yet signed can complete the
	// signing flow, and the rest gated by RequireAUPCompliance like every
	// other action surface.
	meExemptGroup := routerGroup.Group("/me", AuthHandler)
	{
		getMeRoute.Mount(meExemptGroup, handleGetMe)
		// POST /me/aup is the signing endpoint itself — it MUST work for
		// callers who haven't yet signed, otherwise they'd be locked out
		// of the only way to comply.
		recordMyAUPAgreementRoute.Mount(meExemptGroup, handleRecordMyAUPAgreement)
	}
	meRouterGroup := routerGroup.Group("/me", AuthHandler, RequireAUPCompliance)
	{
		updateMeRoute.Mount(meRouterGroup, handleUpdateMe)
		// /me/password is "manage what's already set". The handlers
		// refuse to operate on an account with no password, so an
		// OIDC-only user can't quietly grow a local password that
		// would outlive the IdP relationship — the only way to
		// *create* one is admin-issued password-invite redemption
		// (see /invites/redeem/password). PUT is rotate (current +
		// new); DELETE is clear (turns off local-password login).
		updateMyPasswordRoute.Mount(meRouterGroup, handleUpdateMyPassword)
		clearMyPasswordRoute.Mount(meRouterGroup, handleClearMyPassword)
		listMyGroupsRoute.Mount(meRouterGroup, handleListMyGroups)
		leaveMyGroupRoute.Mount(meRouterGroup, handleLeaveMyGroup)
		// Self-service identity management. Read returns the caller's
		// secondary identities (the primary one is on the User row,
		// already exposed via GET /me). Delete unlinks a secondary
		// only — the primary identity is admin-managed.
		listMyIdentitiesRoute.Mount(meRouterGroup, handleListMyIdentities)
		unlinkMyIdentityRoute.Mount(meRouterGroup, handleUnlinkMyIdentity)
		// Self-service: read the caller's effective scopes. Useful so
		// the UI can hide management surfaces the caller can't use
		// without each component fetching ALL of /users/:id/scopes.
		getMyScopesRoute.Mount(meRouterGroup, handleGetMyScopes)
	}

	// Public catalog of user-grantable scopes — drives the management
	// UI's scope picker. Authentication isn't required (knowing the
	// scope catalog leaks nothing); placing it under AuthHandler keeps
	// it simple though.
	listScopeCatalogRoute.Mount(routerGroup, handleListScopeCatalog, AuthHandler)

	return nil
}

// Map gin routes for Prometheus metrics to reduce metric cardinality
func mapPrometheusPath(c *gin.Context) string {
	url := c.Request.URL.Path
	// Frontend static resources
	if strings.HasPrefix(url, "/view/_next/") {
		url = "/view/_next/:resource"
		return url
	}
	if strings.HasPrefix(url, "/api/v1.0/director/healthTest/") {
		url = "/api/v1.0/director/healthTest/:testfile"
		return url
	}
	// Only keeps two level depth for object access
	if strings.HasPrefix(url, "/api/v1.0/director/object/") {
		objectPath := strings.TrimPrefix(path.Clean(url), "/api/v1.0/director/object/")
		twoLevels := strings.Split(objectPath, "/")
		if len(twoLevels) <= 2 {
			return url
		} else {
			aggPrefix := fmt.Sprintf("/%s/%s", twoLevels[0], twoLevels[1])
			url := "/api/v1.0/director/object" + aggPrefix + "/:path"
			return url
		}
	}
	// Only keeps two level depth for object access
	if strings.HasPrefix(url, "/api/v1.0/director/origin/") {
		objectPath := strings.TrimPrefix(path.Clean(url), "/api/v1.0/director/origin/")
		twoLevels := strings.Split(objectPath, "/")
		if len(twoLevels) <= 2 {
			return url
		} else {
			aggPrefix := fmt.Sprintf("/%s/%s", twoLevels[0], twoLevels[1])
			url := "/api/v1.0/director/origin" + aggPrefix + "/:path"
			return url
		}
	}
	return url
}

var metricsHealthRoute = httpapi.Define[struct{}, httpapi.Response[metrics.HealthStatus]](huma.Operation{
	OperationID: "getMetricsHealth",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/metrics/health",
	Tags:        []string{httpapi.TagMetrics},
	Summary:     "Returns the health status of server components",
	Description: "`Authentication Required` `Admin privilege Required`, unless `Server.HealthMonitoringPublic` is true, " +
		"in which case the endpoint is public.\n\n" +
		"`status` is the overall status (the worst status of any component); `components` maps each component " +
		"(for example `xrootd`, `cmsd`, `federation`, `web-ui`) to its status. " +
		"`components` is `null` when no component has reported yet.",
}, httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

func getMetricsHealth(context.Context, *struct{}) (*httpapi.Response[metrics.HealthStatus], error) {
	return httpapi.OK(metrics.GetHealthStatus()), nil
}

// Configure metrics related endpoints, including Prometheus and /health API
func configureMetrics(engine *gin.Engine) error {
	// Add authorization to /metric endpoint
	engine.Use(promMetricAuthHandler)

	prometheusMonitor := ginprometheus.NewPrometheus("gin")
	prometheusMonitor.ReqCntURLLabelMappingFn = mapPrometheusPath
	prometheusMonitor.Use(engine)

	// Health check endpoint for metrics
	if param.Server_HealthMonitoringPublic.GetBool() {
		metricsHealthRoute.Mount(engine, getMetricsHealth)
	} else {
		metricsHealthRoute.Mount(engine, getMetricsHealth, AuthHandler, AdminAuthHandler)
	}
	return nil
}

// hasConfiguredAdmins reports whether at least one admin identity
// is configured via Server.UIAdminUsers or Server.AdminGroups.
// The result is computed once and cached: admin configuration is a
// startup-time decision, and caching prevents live Viper state from
// affecting the activation-flow gate mid-run.
var (
	configuredAdminsOnce sync.Once
	configuredAdminsVal  bool
)

func hasConfiguredAdmins() bool {
	configuredAdminsOnce.Do(func() {
		configuredAdminsVal = len(param.Server_UIAdminUsers.GetStringSlice()) > 0 ||
			len(param.Server_AdminGroups.GetStringSlice()) > 0
	})
	return configuredAdminsVal
}

// shouldSkipActivationFlow reports whether the one-time activation-code
// flow should be skipped. It returns true if the htpasswd file has been
// bootstrapped or if at least one admin identity has been configured
// (meaning an admin can log in without completing the activation flow).
func shouldSkipActivationFlow() bool {
	return authDB.Load() != nil || hasConfiguredAdmins()
}

// Send the one-time code for initial web UI login to stdout and periodically
// re-generate one-time code if user hasn't finished setup
func waitUntilLogin(ctx context.Context) error {
	activationFile := param.Server_UIActivationCodeFile.GetString()

	if shouldSkipActivationFlow() {
		// Remove any stale activation file left from a previous run.
		if activationFile != "" {
			_ = os.Remove(activationFile)
		}
		return nil
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	hostname := param.Server_Hostname.GetString()
	port := param.Server_WebPort.GetInt()
	isTTY := false
	if term.IsTerminal(int(os.Stdout.Fd())) {
		isTTY = true
		fmt.Printf("\n\n\n\n")
	}

	defer func() {
		if activationFile != "" {
			if err := os.Remove(activationFile); err != nil {
				log.Warningf("Failed to remove activation code file (%v): %v\n", activationFile, err)
			}
		}
	}()
	for {
		previousCode.Store(currentCode.Load())
		randVal, err := rand.Int(rand.Reader, big.NewInt(1000000))
		if err != nil {
			log.Errorf("Failed to generate secure activation code: %v", err)
			continue
		}
		newCode := fmt.Sprintf("%06v", randVal.Int64())
		currentCode.Store(&newCode)
		newCodeWithNewline := fmt.Sprintf("%v\n", newCode)
		if err := os.WriteFile(activationFile, []byte(newCodeWithNewline), 0600); err != nil {
			log.Errorf("Failed to write activation code to file (%v): %v\n", activationFile, err)
		}

		if isTTY {
			fmt.Printf("\033[A\033[A\033[A\033[A")
			fmt.Printf("\033[2K\n")
			fmt.Printf("\033[2K\rPelican admin interface is not initialized\n\033[2KTo initialize, "+
				"login at \033[1;34mhttps://%v:%v/view/initialization/code/\033[0m with the following code:\n",
				hostname, port)
			fmt.Printf("\033[2K\r\033[1;34m%v\033[0m\n", *currentCode.Load())
		} else {
			fmt.Printf("Pelican admin interface is not initialized\n To initialize, login at https://%v:%v/view/initialization/code/ with the following code:\n", hostname, port)
			fmt.Println(*currentCode.Load())
		}
		start := time.Now()
		for time.Since(start) < 30*time.Second {
			select {
			case <-sigs:
				return errors.New("Process terminated...")
			case <-ctx.Done():
				return nil
			default:
				time.Sleep(100 * time.Millisecond)
			}
			if shouldSkipActivationFlow() {
				return nil
			}
		}
	}
}

// Configure endpoints for server web APIs. This function does not configure any UI
// specific paths but just redirect root path to /view.
//
// You need to mount the static resources for UI in a separate function
func ConfigureServerWebAPI(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group) error {
	// Call out admin-list entries that can never match a username (e.g. CILogon
	// OIDC subjects in Server.UIAdminUsers carried over from pre-v7.27 configs).
	warnNonUsernameAdminEntries()

	// start the cache for verified API keys
	egrp.Go(func() error {
		api_token.VerifiedKeysCache.Start()
		return nil
	})

	// Wait on the context to stop the cache
	egrp.Go(func() error {
		<-ctx.Done()
		api_token.VerifiedKeysCache.Stop()
		return nil
	})

	commonAPIGroup := engine.Group("/api/v1.0", ReadOnlyMiddleware)
	if err := registerCommonEndpoints(commonAPIGroup); err != nil {
		return err
	}

	// Add pprof endpoints for debug purposes
	if param.Server_EnablePprof.GetBool() {
		configurePprof(engine)
	}

	if err := configureMetrics(engine); err != nil {
		return err
	}

	authGroup := engine.Group("/api/v1.0/auth")
	if err := RegisterAuthEndpoints(ctx, authGroup, egrp); err != nil {
		return err
	}

	if param.Server_EnableUI.GetBool() {
		configureWebResource(engine)
	}

	// Redirect root to /view for web UI
	engine.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusFound, "/view/")
	})
	return nil
}

// Setup the initial server web login by sending the one-time code to stdout
// and record health status of the WebUI based on the success of the initialization
func InitServerWebLogin(ctx context.Context) error {
	metrics.SetComponentHealthStatus(metrics.Server_WebUI, metrics.StatusWarning, "Authentication not initialized")

	if err := waitUntilLogin(ctx); err != nil {
		log.Errorln("Failure when waiting for web UI to be initialized:", err)
		return err
	}
	metrics.SetComponentHealthStatus(metrics.Server_WebUI, metrics.StatusOK, "")
	return nil
}

func GetEngine() (*gin.Engine, error) {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(gin.Recovery())
	engine.Use(rejectInvalidPathMiddleware)

	// Configure trusted proxies for accurate client IP detection.
	// By default, trust no proxies so ctx.ClientIP() returns the
	// network-level remote address and cannot be spoofed via
	// X-Forwarded-For headers.
	trustedProxies := param.Server_TrustedProxies.GetStringSlice()
	if len(trustedProxies) > 0 {
		// Expand wildcard "*" to trust all IPv4 and IPv6 addresses.
		expanded := make([]string, 0, len(trustedProxies))
		for _, entry := range trustedProxies {
			if entry == "*" {
				expanded = append(expanded, "0.0.0.0/0", "::/0")
			} else {
				expanded = append(expanded, entry)
			}
		}
		if err := engine.SetTrustedProxies(expanded); err != nil {
			return nil, errors.Wrap(err, "failed to set trusted proxies")
		}
	} else {
		if err := engine.SetTrustedProxies(nil); err != nil {
			return nil, errors.Wrap(err, "failed to disable trusted proxies")
		}
	}

	webLogger := log.WithFields(log.Fields{"daemon": "gin"})
	engine.Use(func(ctx *gin.Context) {
		startTime := time.Now()

		ctx.Next()

		latency := time.Since(startTime)
		webLogger.WithFields(log.Fields{"method": ctx.Request.Method,
			"status":   ctx.Writer.Status(),
			"time":     latency.String(),
			"client":   ctx.ClientIP(),
			"resource": ctx.Request.URL.Path},
		).Info("Served Request")
	})
	engine.HandleMethodNotAllowed = true

	return engine, nil
}

// Run the gin engine in the current goroutine.
//
// Will use a background golang routine to periodically reload the certificate
// utilized by the UI.
func RunEngine(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group) error {
	return RunEngineRoutine(ctx, engine, egrp, true)
}

// Run the gin engine; if curRoutine is false, it will run in a background goroutine.
func RunEngineRoutine(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, curRoutine bool) error {
	addr := fmt.Sprintf("%v:%v", param.Server_WebHost.GetString(), param.Server_WebPort.GetInt())
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	config.UpdateConfigFromListener(ln)
	return RunEngineRoutineWithListener(ctx, engine, egrp, curRoutine, ln)
}

// Run the web engine connected to a provided listener `ln`.
func RunEngineRoutineWithListener(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, curRoutine bool, ln net.Listener) error {

	if curRoutine {
		defer ln.Close()
		return runEngineWithListener(ctx, ln, engine, egrp)
	} else {
		egrp.Go(func() error {
			defer ln.Close()
			return runEngineWithListener(ctx, ln, engine, egrp)
		})
		return nil
	}
}

// Run the engine with a given listener.
// This was split out from RunEngine to allow unit tests to provide a Unix domain socket'
// as a listener.
func runEngineWithListener(ctx context.Context, ln net.Listener, engine *gin.Engine, egrp *errgroup.Group) error {
	certFile := param.Server_TLSCertificateChain.GetString()
	keyFile := param.Server_TLSKey.GetString()

	port := param.Server_WebPort.GetInt()
	addr := fmt.Sprintf("%v:%v", param.Server_WebHost.GetString(), port)

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		panic(err)
	}

	var certPtr atomic.Pointer[tls.Certificate]
	certPtr.Store(&cert)

	server_utils.LaunchWatcherMaintenance(
		ctx,
		[]string{filepath.Dir(param.Server_TLSCertificateChain.GetString())},
		"server TLS maintenance",
		2*time.Minute,
		func(notifyEvent bool) error {
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err == nil {
				log.Debugln("Loaded new X509 key pair")
				certPtr.Store(&cert)
			} else if notifyEvent {
				log.Debugln("Failed to load new X509 key pair after filesystem event (may succeed eventually):", err)
				return nil
			}
			return err
		},
	)

	getCert := func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return certPtr.Load(), nil
	}

	config := &tls.Config{
		GetCertificate: getCert,
	}
	// WriterLevel spins up a background scanner goroutine backed by an os.Pipe;
	// keep a handle so it can be closed on shutdown, otherwise every web-engine
	// launch leaks the goroutine and the pipe's file descriptors.
	warnWriter := log.StandardLogger().WriterLevel(log.WarnLevel)
	logWriter := builtin_log.New(
		warnWriter,
		"",
		0,
	)
	server := &http.Server{
		Addr:      addr,
		Handler:   engine.Handler(),
		TLSConfig: config,
		ErrorLog:  logWriter,
	}
	log.Debugln("Starting web engine at address", addr)

	// Once the context has been canceled, shutdown the HTTPS server.  Give it
	// 10 seconds to shutdown existing requests.
	egrp.Go(func() error {
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Stop the ErrorLog's WriterLevel scanner goroutine and release its pipe.
		defer warnWriter.Close()
		err = server.Shutdown(ctx)
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			log.Errorln("Failed to shutdown server:", err)
			return err
		}
		return nil
	})

	if err := server.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}
