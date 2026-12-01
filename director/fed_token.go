/***************************************************************
*
* Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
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
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

type requestInfo struct {
	Host  string
	SType server_structs.ServerType
	Tok   string
}

func validateFedTokRequest(ginCtx *gin.Context) (rInfo requestInfo, err error) {
	// Parse the incoming request parameters, from which we will extract the token
	// and the hostname of the cache.
	// NOTE -- this function will also grab tokens from an Authorization header and pass
	// them back as a request parameter.
	reqParams := getRequestParameters(ginCtx.Request)
	hNames, exists := reqParams["host"]
	if !exists || len(hNames) == 0 {
		err = fmt.Errorf("no hostname found in the 'host' url parameter: %s", ginCtx.Request.URL.String())
		return
	} else if len(hNames) > 1 {
		err = fmt.Errorf("multiple hostnames found in the 'host' url parameter: %s", ginCtx.Request.URL.String())
		return
	}
	rInfo.Host = hNames[0]

	sTypes, exists := reqParams["sType"]
	var sType server_structs.ServerType
	if !exists || len(sTypes) == 0 {
		err = fmt.Errorf("host '%s' generated request with no server type found in the 'sType' url parameter: %s", rInfo.Host, ginCtx.Request.URL.String())
		return
	} else if len(sTypes) > 1 {
		err = fmt.Errorf("host '%s' generated request with multiple server types in the 'sType' url parameter: %s", rInfo.Host, ginCtx.Request.URL.String())
		return
	}
	valid := sType.SetString(sTypes[0])
	if !valid || (sType != server_structs.CacheType && sType != server_structs.OriginType) {
		err = fmt.Errorf("host '%s' generated request with invalid server type '%s' as value of 'sType' url parameter: %s", rInfo.Host, sTypes[0], ginCtx.Request.URL.String())
		return
	}
	rInfo.SType = sType

	// Note that our getRequestParameters function will also check the Authorization header, but multiple tokens are stripped
	// such that we only look at the first one.
	tok, exists := reqParams["authz"]
	if !exists || len(tok) == 0 {
		err = fmt.Errorf("host '%s' generated request with no authorization token in 'Authorization' header or 'authz' url parameter", rInfo.Host)
		return
	}
	rInfo.Tok = tok[0]

	return
}

func createFedTok(ginCtx *gin.Context, rInfo requestInfo) (tok string, err error) {
	// The federation token will be signed by the Director on behalf of the federation, so
	// we still use the Discovery endpoint as the issuer.
	fed, err := config.GetFederation(ginCtx)
	if err != nil {
		err = errors.Wrap(err, "federation issuer could not be determined")
		return
	}
	if fed.DiscoveryEndpoint == "" {
		err = errors.New("federation issuer is not set")
		return
	}
	fToken := token.NewWLCGToken()
	fToken.Lifetime = param.Director_FedTokenLifetime.GetDuration()
	fToken.Subject = rInfo.Host
	fToken.Issuer = fed.DiscoveryEndpoint
	// This token is meant to be consumed by any origin in the system. However, without
	// knowing every origin in the system ahead of time, we can't add them all so we
	// use the more permissive "ANY" audience.
	fToken.AddAudienceAny()

	// The token should be scoped such that the cache only has permission for the namespaces
	// indicated by the Director
	allowedPrefixesPtr := allowedPrefixesForCaches.Load()
	if allowedPrefixesPtr == nil {
		err = errors.New("the Director could not determine allowed prefixes for the provided host")
		return
	}
	allowedPrefixes := *allowedPrefixesPtr

	hostPrefixes, exists := allowedPrefixes[rInfo.Host]
	if !exists {
		// If the entry does not exist, we assume there are no prefix restrictions
		hostPrefixes = map[string]struct{}{"/": {}}
	}

	scopes := make([]token_scopes.TokenScope, 0, len(allowedPrefixes[rInfo.Host]))
	for prefix := range hostPrefixes {
		// Provide at least _some_ basic validation before we use this value to mint read tokens...
		if !strings.HasPrefix(prefix, "/") {
			log.Warningf("Invalid prefix from registry's 'AllowedPrefixes' custom field found while creating "+
				"federation token for host '%s': '%s'", rInfo.Host, prefix)
			continue
		}
		var readScope token_scopes.TokenScope
		readScope, err = token_scopes.Wlcg_Storage_Read.Path(prefix)
		if err != nil {
			err = errors.Wrap(err, "token scopes could not be created")
			return
		}
		scopes = append(scopes, readScope)
	}
	fToken.AddScopes(scopes...)

	tok, err = fToken.CreateToken()
	if err != nil {
		err = errors.Wrap(err, "could not create/sign token")
		return
	}

	return
}

// directorGetFedTokenInput documents the query of GET /getFedToken; the
// handler reads the request parameters itself.
type directorGetFedTokenInput struct {
	Host  string `query:"host" doc:"The hostname of the requesting server. Required, exactly once"`
	SType string `query:"sType" doc:"The type of the requesting server: Cache or Origin. Required, exactly once"`
	Authz string `query:"authz" doc:"The server's advertise token. May be passed in the Authorization header instead"`
}

var directorGetFedTokenRoute = httpapi.Define[directorGetFedTokenInput, httpapi.Response[server_structs.TokenResponse]](huma.Operation{
	OperationID: "directorGetFedToken",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director/getFedToken",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "Get a token signed by the federation's issuer",
	Description: "Issues a federation token to an origin or cache that proves, with an advertise token for its registry prefix, that it belongs to the federation. " +
		"The token grants read access to the prefixes the registry allows the server to serve (all prefixes if it has no restriction). " +
		"`error` is always empty.",
}, httpapi.Errors(http.StatusForbidden, http.StatusInternalServerError))

func getFedToken(reqCtx context.Context, _ *directorGetFedTokenInput) (*httpapi.Response[server_structs.TokenResponse], error) {
	ginCtx := httpapi.GinContext(reqCtx)
	rInfo, err := validateFedTokRequest(ginCtx)
	if err != nil {
		log.Debugf("Error validating incoming request: %s", err)
		return nil, httpapi.Error(http.StatusForbidden, err.Error())
	}

	// Validate the token by talking to the Registry. Note that server type has already been validated
	// and is either Cache or Origin.
	var registryPrefix string
	if rInfo.SType == server_structs.CacheType {
		registryPrefix = fmt.Sprintf("%s%s", server_structs.CachePrefix, rInfo.Host)
	} else if rInfo.SType == server_structs.OriginType {
		registryPrefix = fmt.Sprintf("%s%s", server_structs.OriginPrefix, rInfo.Host)
	}
	// Any token that grants authorization to advertise within a federation should be enough
	// to determine that the server is part of the federation.
	if ok, err := verifyAdvertiseToken(ginCtx, rInfo.Tok, registryPrefix); err != nil {
		if errors.Is(err, adminApprovalErr) {
			log.Debugf("Host '%s' has not been approved by an administrator", rInfo.Host)
			return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("Host '%s' has not been approved by an administrator", rInfo.Host))
		}

		// An otherwise unexpected error occurred
		log.Warningf("Failed to verify advertise token from host '%s': %v", rInfo.Host, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to verify advertise token")
	} else if !ok {
		// We read the token, but we don't like it
		log.Debugf("Advertise token from host '%s' was rejected", rInfo.Host)
		return nil, httpapi.Error(http.StatusForbidden, "The provided advertise token was rejected")
	}

	// We've validated the incoming token and decided to issue the federation token
	tok, err := createFedTok(ginCtx, rInfo)
	if err != nil {
		log.Warningf("Failed to create federation token for host '%s': %v", rInfo.Host, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Attempted to create federation token but failed unexpectedly")
	}

	// Respond with the token
	return httpapi.OK(server_structs.TokenResponse{
		AccessToken: tok,
	}), nil
}
