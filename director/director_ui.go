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

package director

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

type (
	listServerRequest struct {
		ServerType string `form:"server_type"` // "cache" or "origin"
	}

	// A response struct for a server Ad that provides a minimal view into the servers data
	listServerResponse struct {
		Name                string                           `json:"name"`
		ServerID            string                           `json:"serverId"`
		StorageType         server_structs.OriginStorageType `json:"storageType"`
		DisableDirectorTest bool                             `json:"disableDirectorTest"`
		// AuthURL is Deprecated. For Pelican severs, URL is used as the base URL for object access.
		// This is to maintain compatibility with the topology servers, where it uses AuthURL for
		// accessing protected objects and URL for public objects.
		AuthURL      string                      `json:"authUrl"`
		BrokerURL    string                      `json:"brokerUrl"`
		URL          string                      `json:"url"`    // This is server's XRootD URL for file transfer
		WebURL       string                      `json:"webUrl"` // This is server's Web interface and API
		Type         string                      `json:"type"`
		Coordinate   server_structs.Coordinate   `json:"coordinate"`
		Latitude     float64                     `json:"latitude"`
		Longitude    float64                     `json:"longitude"`
		Caps         server_structs.Capabilities `json:"capabilities"`
		Filtered     bool                        `json:"filtered"`
		FilteredType string                      `json:"filteredType"`
		Downtimes    []server_structs.Downtime   `json:"downtimes"`
		FromTopology bool                        `json:"fromTopology"`
		// HealthStatus and ServerStatus should really have been the same concept
		// (some component of the server can indicate its health, affecting the
		// overall server's health), but it looks like they grew organically and
		// bringing them into a single concept would be a breaking change.
		// HealthStatus is for the director-->XRootDServer health test, while
		// ServerStatus is for the Origin/Cache to report other aspects of its health
		HealthStatus           HealthTestStatus `json:"healthStatus"`
		ServerStatus           string           `json:"serverStatus"`
		IOLoad                 float64          `json:"ioLoad"`
		StatusWeight           float64          `json:"statusWeight"`           // The current EWMA-derived weight for this server's status, populated by the Director
		StatusWeightLastUpdate int64            `json:"statusWeightLastUpdate"` // The last time the status weight was updated, in epoch seconds
		RegistryPrefix         string           `json:"registryPrefix"`
		NamespacePrefixes      []string         `json:"namespacePrefixes"`
		Version                string           `json:"version"`
	}

	// A response struct for a server Ad that provides a detailed view into the servers data
	// ** BE WARNED **
	// This struct and associated functions need to be kept in sync with BOTH the listServerResponse
	// and the server_structs.ServerAd.
	serverResponse struct {
		Name                string                           `json:"name"`
		ServerID            string                           `json:"serverId"`
		RegistryPrefix      string                           `json:"registryPrefix"`
		StorageType         server_structs.OriginStorageType `json:"storageType"`
		DisableDirectorTest bool                             `json:"disableDirectorTest"`
		// AuthURL is Deprecated. For Pelican severs, URL is used as the base URL for object access.
		// This is to maintain compatibility with the topology servers, where it uses AuthURL for
		// accessing protected objects and URL for public objects.
		AuthURL                string                               `json:"authUrl"`
		BrokerURL              string                               `json:"brokerUrl"`
		URL                    string                               `json:"url"`    // This is server's XRootD URL for file transfer
		WebURL                 string                               `json:"webUrl"` // This is server's Web interface and API
		Type                   string                               `json:"type"`
		Coordinate             server_structs.Coordinate            `json:"coordinate"`
		Latitude               float64                              `json:"latitude"`
		Longitude              float64                              `json:"longitude"`
		Caps                   server_structs.Capabilities          `json:"capabilities"`
		Filtered               bool                                 `json:"filtered"`
		FilteredType           string                               `json:"filteredType"`
		Downtimes              []server_structs.Downtime            `json:"downtimes"`
		FromTopology           bool                                 `json:"fromTopology"`
		HealthStatus           HealthTestStatus                     `json:"healthStatus"`
		ServerStatus           string                               `json:"serverStatus"` // see comment in listServerResponse
		IOLoad                 float64                              `json:"ioLoad"`
		StatusWeight           float64                              `json:"statusWeight"`           // The current EWMA-derived weight for this server's status, populated by the Director
		StatusWeightLastUpdate int64                                `json:"statusWeightLastUpdate"` // The last time the status weight was updated, in epoch seconds
		Namespaces             []server_structs.NamespaceAdResponse `json:"namespaces"`
		Version                string                               `json:"version"`
	}

	statRequest struct {
		MinResponses int `form:"min_responses"`
		MaxResponses int `form:"max_responses"`
	}

	supportContactRes struct {
		Email string `json:"email" doc:"The federation's support contact email (Director.SupportContactEmail); may be empty"`
		Url   string `json:"url" doc:"The federation's support contact URL (Director.SupportContactUrl); may be empty"`
	}

	// directorServerNameInput is the path of the /servers/{name} routes.
	directorServerNameInput struct {
		Name string `path:"name" doc:"The name of the server"`
	}
)

var directorListServersRoute = httpapi.Define[directorListServersInput, httpapi.Response[[]listServerResponse]](huma.Operation{
	OperationID: "directorListServers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/servers",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get a list of storage servers advertised to the director",
}, httpapi.Errors(http.StatusBadRequest))

// directorListServersInput documents the query of GET /servers; the
// handler binds it with ctx.ShouldBindQuery.
type directorListServersInput struct {
	ServerType string `query:"server_type" doc:"The server type to filter the list by: origin or cache (case-insensitive). Lists both when empty"`
}

func (req listServerRequest) ToInternalServerType() server_structs.ServerType {
	if req.ServerType == strings.ToLower(server_structs.CacheType.String()) {
		return server_structs.CacheType
	}
	if req.ServerType == strings.ToLower(server_structs.OriginType.String()) {
		return server_structs.OriginType
	}
	return server_structs.ServerType(0)
}

func listServers(reqCtx context.Context, _ *directorListServersInput) (*httpapi.Response[[]listServerResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	queryParams := listServerRequest{}
	if ctx.ShouldBindQuery(&queryParams) != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid query parameters")
	}
	var servers []*server_structs.Advertisement
	if queryParams.ServerType != "" {
		if !strings.EqualFold(queryParams.ServerType, server_structs.OriginType.String()) && !strings.EqualFold(queryParams.ServerType, server_structs.CacheType.String()) {
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid server type")
		}
		servers = listAdvertisement([]server_structs.ServerType{server_structs.ServerType(queryParams.ToInternalServerType())})
	} else {
		servers = listAdvertisement([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType})
	}
	healthTestUtilsMutex.RLock()
	defer healthTestUtilsMutex.RUnlock()
	resList := make([]listServerResponse, 0)
	for _, server := range servers {
		res := advertisementToServerResponse(server)
		listRes := serverResponseToListServerResponse(res)
		resList = append(resList, listRes)
	}
	return httpapi.OK(resList), nil
}

// Convert NamespaceAd to namespaceResponse
func namespaceAdToResponse(ns *server_structs.NamespaceAd) server_structs.NamespaceAdResponse {
	res := server_structs.NamespaceAdResponse{
		Path:         ns.Path,
		Caps:         ns.Caps,
		FromTopology: ns.FromTopology,
	}
	for _, gen := range ns.Generation {
		res.Generation = append(res.Generation, server_structs.TokenGenResponse{
			Strategy:         gen.Strategy,
			VaultServer:      gen.VaultServer,
			MaxScopeDepth:    gen.MaxScopeDepth,
			CredentialIssuer: gen.CredentialIssuer.String(),
		})
	}
	for _, issuer := range ns.Issuer {
		res.Issuer = append(res.Issuer, server_structs.TokenIssuerResponse{
			BasePaths:       issuer.BasePaths,
			RestrictedPaths: issuer.RestrictedPaths,
			IssuerUrl:       issuer.IssuerUrl.String(),
		})
	}
	return res
}

// namespaceAdToMappedResponse converts a NamespaceAd to a NamespaceAdMappedResponse
func namespaceAdToMappedResponse(ns *server_structs.NamespaceAd) server_structs.NamespaceAdMappedResponse {
	nsRes := namespaceAdToResponse(ns)
	return server_structs.NamespaceAdMappedResponse{
		Path:       nsRes.Path,
		Caps:       nsRes.Caps,
		Generation: nsRes.Generation,
		Issuer:     nsRes.Issuer,
		Origins:    []string{},
		Caches:     []string{},
	}
}

// Convert Advertisement to serverResponse
func advertisementToServerResponse(ad *server_structs.Advertisement) serverResponse {
	healthStatus := HealthStatusUnknown
	healthUtil, ok := healthTestUtils[ad.URL.String()]
	if ok {
		healthStatus = healthUtil.Status
	} else {
		if ad.DisableDirectorTest {
			healthStatus = HealthStatusDisabled
		} else {
			if !ad.FromTopology {
				log.Debugf("advertisementToServerResponse: healthTestUtils not found for server at %s", ad.URL.String())
			}
		}
	}
	filtered, ft := checkFilter(ad.Name)
	res := serverResponse{
		Name:                ad.Name,
		ServerID:            ad.ServerID,
		RegistryPrefix:      ad.RegistryPrefix,
		StorageType:         ad.StorageType,
		DisableDirectorTest: ad.DisableDirectorTest,
		BrokerURL:           ad.BrokerURL.String(),
		AuthURL:             ad.AuthURL.String(),
		URL:                 ad.URL.String(),
		WebURL:              ad.WebURL.String(),
		Type:                ad.Type,
		Latitude:            ad.Latitude,
		Longitude:           ad.Longitude,
		Caps:                ad.Caps,
		Filtered:            filtered,
		FilteredType:        ft.String(),
		Downtimes:           ad.Downtimes,
		FromTopology:        ad.FromTopology,
		HealthStatus:        healthStatus,
		ServerStatus:        ad.Status,
		IOLoad:              ad.GetIOLoad(),
		Version:             ad.Version,
	}
	for _, ns := range ad.NamespaceAds {
		nsRes := namespaceAdToResponse(&ns)
		res.Namespaces = append(res.Namespaces, nsRes)
	}
	return res
}

// Convert serverResponse to a listServerResponse
func serverResponseToListServerResponse(res serverResponse) listServerResponse {
	listRes := listServerResponse{
		Name:                res.Name,
		ServerID:            res.ServerID,
		RegistryPrefix:      res.RegistryPrefix,
		StorageType:         res.StorageType,
		DisableDirectorTest: res.DisableDirectorTest,
		BrokerURL:           res.BrokerURL,
		AuthURL:             res.AuthURL,
		URL:                 res.URL,
		WebURL:              res.WebURL,
		Type:                res.Type,
		Latitude:            res.Latitude,
		Longitude:           res.Longitude,
		Caps:                res.Caps,
		Filtered:            res.Filtered,
		FilteredType:        res.FilteredType,
		Downtimes:           res.Downtimes,
		FromTopology:        res.FromTopology,
		HealthStatus:        res.HealthStatus,
		ServerStatus:        res.ServerStatus,
		IOLoad:              res.IOLoad,
		Version:             res.Version,
	}
	for _, ns := range res.Namespaces {
		listRes.NamespacePrefixes = append(listRes.NamespacePrefixes, ns.Path)
	}
	return listRes
}

// Given a server name returns the server advertisement
func getServer(serverName string) *server_structs.Advertisement {
	servers := listAdvertisement([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType})
	for _, server := range servers {
		if server.Name == serverName {
			return server
		}
	}
	return nil
}

var directorGetServerRoute = httpapi.Define[directorServerNameInput, httpapi.Response[serverResponse]](huma.Operation{
	OperationID: "directorGetServer",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/servers/{name}",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get details of a specific server",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound))

// API wrapper around getServer to return a serverResponse
func getServerHandler(reqCtx context.Context, _ *directorServerNameInput) (*httpapi.Response[serverResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	serverName := ctx.Param("name")
	if serverName == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Server name is required")
	}
	server := getServer(serverName)
	if server == nil {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found")
	}
	serverResponse := advertisementToServerResponse(server)
	return httpapi.OK(serverResponse), nil
}

var directorListServerNamespacesRoute = httpapi.Define[directorServerNameInput, httpapi.Response[[]server_structs.NamespaceAdResponse]](huma.Operation{
	OperationID: "directorListServerNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/servers/{name}/namespaces",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get a list of namespaces for a specific server",
	Description: "The body is `null`, not an empty list, when the server advertises no namespaces.",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound))

// Get all namespaces for a server
func listServerNamespaces(reqCtx context.Context, _ *directorServerNameInput) (*httpapi.Response[[]server_structs.NamespaceAdResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	serverName := ctx.Param("name")
	if serverName == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Server name is required")
	}
	server := getServer(serverName)
	if server == nil {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found")
	}
	var nsRes []server_structs.NamespaceAdResponse
	for _, n := range server.NamespaceAds {
		nsRes = append(nsRes, namespaceAdToResponse(&n))
	}
	return httpapi.OK(nsRes), nil
}

// Get list of all namespaces as a response
func listNamespaceResponses() []server_structs.NamespaceAdMappedResponse {

	namespaceMap := make(map[string]server_structs.NamespaceAdMappedResponse)

	for _, a := range listAdvertisement([]server_structs.ServerType{server_structs.OriginType, server_structs.CacheType}) {
		s := a.ServerAd
		for _, ns := range a.NamespaceAds {

			// If the namespace is not in the map, add it
			if _, ok := namespaceMap[ns.Path]; !ok {
				namespaceMap[ns.Path] = namespaceAdToMappedResponse(&ns)
			}

			// Add the server name to its type
			nsRes := namespaceMap[ns.Path]
			if s.Type == server_structs.OriginType.String() {
				nsRes.Origins = append(nsRes.Origins, s.Name)
			} else if s.Type == server_structs.CacheType.String() {
				nsRes.Caches = append(nsRes.Caches, s.Name)
			}
			namespaceMap[ns.Path] = nsRes
		}
	}

	return utils.MapToSlice(namespaceMap)
}

var directorListNamespacesRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.NamespaceAdMappedResponse]](huma.Operation{
	OperationID: "directorListNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/namespaces",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get a list of namespaces advertised to the director",
	Description: "Each namespace lists the names of the origins and caches that advertise it.",
})

// Get list of all namespaces
func listNamespacesHandler(context.Context, *struct{}) (*httpapi.Response[[]server_structs.NamespaceAdMappedResponse], error) {
	return httpapi.OK(listNamespaceResponses()), nil
}

// directorStatInput documents the parameters of the origin stat query; the
// handler reads the path from the request URL and binds the query with
// ctx.ShouldBindQuery.
type directorStatInput struct {
	Path         string `path:"path" doc:"The path of the object to query for, e.g. /foo/bar/barz.txt"`
	MinResponses string `query:"min_responses" doc:"An integer: the minimum number of successful origin responses required"`
	MaxResponses string `query:"max_responses" doc:"An integer: the maximum number of successful origin responses to wait for"`
}

const directorStatDescription = "To stat protected origins, pass a valid bearer token in the `Authorization` header; " +
	"it is forwarded to the origins. You need to obtain the token from one of the origins willing to serve the object first.\n\n" +
	"The 200, and the 400 and 404 that the stat query itself reports, carry the query result; other errors carry the standard error body. " +
	"When the origins for the path cannot be determined, an error body (404, 405, 429 or 500) is written and the query still runs, " +
	"so its result follows in the same response."

var directorStatOriginsRoute = httpapi.Define[directorStatInput, httpapi.StatusResponse[queryResult]](huma.Operation{
	OperationID: "directorStatOrigins",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/servers/origins/stat/{path}",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get a list of origins willing to serve an object",
	Description: directorStatDescription,
}, httpapi.Wildcard("path"), httpapi.AuthRequired(),
	httpapi.ResponseBody[queryResult](http.StatusBadRequest, "The stat query reported a parameter error"),
	httpapi.ResponseBody[queryResult](http.StatusNotFound, "No origin has the object, or none matches its prefix"),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusTooManyRequests, http.StatusInternalServerError))

var directorStatOriginsHeadRoute = httpapi.Define[directorStatInput, httpapi.StatusResponse[queryResult]](huma.Operation{
	OperationID: "directorStatOriginsHead",
	Method:      http.MethodHead,
	Path:        "/api/v1.0/director_ui/servers/origins/stat/{path}",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get a list of origins willing to serve an object (headers only)",
	Description: "Same as the GET, without the response body.",
}, httpapi.Wildcard("path"), httpapi.AuthRequired(),
	httpapi.ResponseBody[queryResult](http.StatusBadRequest, "The stat query reported a parameter error"),
	httpapi.ResponseBody[queryResult](http.StatusNotFound, "No origin has the object, or none matches its prefix"),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusTooManyRequests, http.StatusInternalServerError))

// Issue a stat query to origins for an object and return which origins serve the object
func queryOrigins(reqCtx context.Context, _ *directorStatInput) (*httpapi.StatusResponse[queryResult], error) {
	ctx := httpapi.GinContext(reqCtx)
	requestId := getRequestID(ctx)
	path := getObjectPathFromRequest(ctx)
	if path == "" || strings.HasSuffix(path, "/") {
		return nil, httpapi.Error(http.StatusBadRequest, "Path should not be empty or ended with slash '/': Request ID: "+requestId.String())
	}
	queryParams := statRequest{}
	if ctx.ShouldBindQuery(&queryParams) != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid query parameters: Request ID: "+requestId.String())
	}
	token := ""
	authHeader := ctx.Request.Header.Get("Authorization")
	if authHeader != "" {
		token = strings.TrimPrefix(authHeader, "Bearer ")
	}

	oAds, _, err := getSortedAds(ctx, requestId)
	if err != nil {
		// These errors are written through Gin and the handler goes on, so
		// the query result below is written after them. Kept as is.
		switch err.(type) {
		case noOriginsForNsErr:
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("No origins found for the requested path: %v: Request ID: %s", err, requestId.String()),
			})
		case noOriginsForReqErr:
			ctx.JSON(http.StatusMethodNotAllowed, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg: fmt.Sprintf("Discovered origins for the namespace, but none support the request: %v: "+
					"See '%s' to troubleshoot available origins/caches and their capabilities: Request ID: %s", err, param.Server_ExternalWebUrl.GetString(), requestId.String()),
			})
		case objectNotFoundErr:
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("No origins reported possession of the object: %v: Are you sure it exists?: Request ID: %s", err, requestId.String()),
			})
		case directorStartupErr:
			ctx.JSON(http.StatusTooManyRequests, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("%v: Request ID: %s", err, requestId.String()),
			})
		default:
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Failed to get/sort origin ads for the requested path: %v: Request ID: %s", err, requestId.String()),
			})
		}
	}

	origins := make([]server_structs.ServerAd, 0, len(oAds))
	for _, oAd := range oAds {
		origins = append(origins, oAd.ServerAd)
	}

	qr := NewObjectStat().Query(
		ctx,
		path,
		server_structs.OriginType,
		queryParams.MinResponses,
		queryParams.MaxResponses,
		WithToken(token),
		withOriginAds(origins),
	)
	if qr.Status == querySuccessful {
		return &httpapi.StatusResponse[queryResult]{Status: http.StatusOK, Body: qr}, nil
	} else if qr.Status != queryFailed {
		log.Errorf("Unknown stat call status: %#v", qr)
		return nil, httpapi.Error(http.StatusInternalServerError, "Server error with stat call. Unknown stat call status: "+string(qr.Status))
	}
	// This is the case where qr.Status == queryFailed
	if qr.ErrorType == "" {
		log.Errorf("A failed stat call doesn't contain error: %#v", qr)
		// There is no return here, so the error for the unknown error type
		// below is written after this one. Kept as is.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Server error with stat call. A failed stat call doesn't contain error.",
		})
	}
	switch qr.ErrorType {
	case queryNoPrefixMatchErr:
		return &httpapi.StatusResponse[queryResult]{Status: http.StatusNotFound, Body: qr}, nil
	case queryParameterErr:
		return &httpapi.StatusResponse[queryResult]{Status: http.StatusBadRequest, Body: qr}, nil
	case queryInsufficientResErr:
		if len(qr.Objects) == 0 {
			return &httpapi.StatusResponse[queryResult]{Status: http.StatusNotFound, Body: qr}, nil
		}
		return &httpapi.StatusResponse[queryResult]{Status: http.StatusOK, Body: qr}, nil
	default:
		errMsg := fmt.Sprintf("Unknown error type %q from the stat call with path: %s, min responses: %d, max responses: %d.", qr.ErrorType, path, queryParams.MinResponses, queryParams.MaxResponses)
		log.Error(errMsg)
		return nil, httpapi.Error(http.StatusInternalServerError, errMsg)
	}
}

var directorGetContactRoute = httpapi.Define[struct{}, httpapi.Response[supportContactRes]](huma.Operation{
	OperationID: "directorGetContact",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/contact",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get the support contact information of the federation the director serves",
	Description: "Either or both of `email` and `url` may be empty strings.",
})

// Endpoint for director support contact information
func handleDirectorContact(context.Context, *struct{}) (*httpapi.Response[supportContactRes], error) {
	email := param.Director_SupportContactEmail.GetString()
	url := param.Director_SupportContactUrl.GetString()

	return httpapi.OK(supportContactRes{Email: email, Url: url}), nil
}

const directorDowntimesDescription = "Retrieves downtime information aggregated from the registry (set by federation administrators), " +
	"the servers themselves (self-declared), and the topology. " +
	"This data is retrieved from in-memory structures in the Director that periodically pull from other services."

var directorListDowntimesRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.Downtime]](huma.Operation{
	OperationID: "directorListDowntimes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/downtimes",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "List downtime entries for all servers",
	Description: directorDowntimesDescription,
}, httpapi.Errors(http.StatusNotFound))

// List in-memory downtimes for all servers.
// Aggregate downtimes from registry, topology and origin/cache servers.
func listDowntimeDetails(context.Context, *struct{}) (*httpapi.Response[[]server_structs.Downtime], error) {
	downtimes, err := getCachedDowntimes("")
	if err != nil {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found: "+err.Error())
	}
	return httpapi.OK(downtimes), nil
}

var directorGetServerDowntimesRoute = httpapi.Define[directorServerNameInput, httpapi.Response[[]server_structs.Downtime]](huma.Operation{
	OperationID: "directorGetServerDowntimes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/servers/{name}/downtimes",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "List downtime entries for a specific server",
	Description: directorDowntimesDescription,
}, httpapi.Errors(http.StatusNotFound))

// Get in-memory downtimes for a specific server.
// Aggregate downtimes from registry, topology and origin/cache servers.
func getDowntimeDetails(reqCtx context.Context, _ *directorServerNameInput) (*httpapi.Response[[]server_structs.Downtime], error) {
	ctx := httpapi.GinContext(reqCtx)
	serverName := ctx.Param("name")
	downtimes, err := getCachedDowntimes(serverName)
	if err != nil {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found: "+err.Error())
	}
	return httpapi.OK(downtimes), nil
}

var directorGetFederationDiscrepancyRoute = httpapi.Define[struct{}, httpapi.Response[MetadataDiscrepancy]](huma.Operation{
	OperationID: "directorGetFederationDiscrepancy",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director_ui/federation/discrepancy",
	Tags:        []string{httpapi.TagDirectorUI},
	Summary:     "Get the federation metadata discrepancy status",
	Description: "Compares the federation metadata the Director serves with what the federation's Discovery URL serves.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

// Get the current federation metadata discrepancy status.
// This compares what the Director serves vs what the Discovery URL serves.
func getFederationDiscrepancy(context.Context, *struct{}) (*httpapi.Response[MetadataDiscrepancy], error) {
	discrepancy := GetMetadataDiscrepancy()
	return httpapi.OK(discrepancy), nil
}

func RegisterDirectorWebAPI(router *gin.RouterGroup) {
	directorWebAPI := router.Group("/api/v1.0/director_ui")
	// Follow RESTful schema
	{
		directorListServersRoute.Mount(directorWebAPI, listServers)
		directorGetServerRoute.Mount(directorWebAPI, getServerHandler)
		directorListServerNamespacesRoute.Mount(directorWebAPI, listServerNamespaces)
		directorGetServerDowntimesRoute.Mount(directorWebAPI, getDowntimeDetails)
		directorStatOriginsRoute.Mount(directorWebAPI, queryOrigins, web_ui.AuthHandler)
		directorStatOriginsHeadRoute.Mount(directorWebAPI, queryOrigins, web_ui.AuthHandler)
		directorListNamespacesRoute.Mount(directorWebAPI, listNamespacesHandler)
		directorGetContactRoute.Mount(directorWebAPI, handleDirectorContact)
		directorListDowntimesRoute.Mount(directorWebAPI, listDowntimeDetails)
		directorGetFederationDiscrepancyRoute.Mount(directorWebAPI, getFederationDiscrepancy, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	}
}
