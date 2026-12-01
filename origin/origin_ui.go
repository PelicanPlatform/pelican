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

package origin

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/origin_serve"
	"github.com/pelicanplatform/pelican/web_ui"
)

var (
	originExportsRoute = httpapi.Define[struct{}, httpapi.Response[exportsRes]](huma.Operation{
		OperationID: "originGetExports",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/origin_ui/exports",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Returns the data exports of the origin server",
		Description: "Returns the origin's storage type, its registration status, and each export with its own registration status. " +
			"Edit URLs carry a short-lived token for the registry's edit page; a standalone origin has no edit URLs.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

	originExportPrefixesRoute = httpapi.Define[struct{}, httpapi.Response[ExportPrefixesRes]](huma.Operation{
		OperationID: "originGetExportPrefixes",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/origin_ui/exports/prefixes",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "List the namespaces the origin exports",
		Description: "Returns just the `FederationPrefix` of each configured export, with no storage paths, S3 credentials, " +
			"Globus IDs, or registry edit-URL tokens. Reachable by any authenticated caller: the prefixes are advertised " +
			"to the registry, so listing them leaks nothing the federation can't already see. " +
			"Drives the collection-onboarding form's prefix dropdown for collection admins who are not system admins.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))
)

func RegisterOriginWebAPI(routerGroup *gin.RouterGroup) error {

	originExportsRoute.Mount(routerGroup, handleExports, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	// Public-info slice of /exports: just the FederationPrefix list,
	// no storage/S3/Globus details, no editUrl tokens. Reachable by
	// any authenticated caller — the prefixes themselves are
	// advertised to the registry, so listing them leaks nothing the
	// federation can't already see. Drives the collection-onboarding
	// form's prefix dropdown so a collection-admin (who isn't a
	// system admin) can still pick an exported prefix.
	originExportPrefixesRoute.Mount(routerGroup, handleExportPrefixes, web_ui.AuthHandler)

	collectionAPIGroup := routerGroup.Group("/collections") // Path is /api/v1.0/origin_ui/collections
	RegisterCollectionsAPI(collectionAPIGroup)

	globusAPIGroup := routerGroup.Group("/globus") // Path is /api/v1.0/origin_ui/globus
	if err := RegisterGlobusAPI(globusAPIGroup); err != nil {
		return err
	}

	// V2-origin metadata-publish queue admin (no-op when disabled).
	origin_serve.RegisterMetadataAdminAPI(routerGroup, web_ui.AuthHandler, web_ui.AdminAuthHandler)

	// V2-origin client-facing metadata-publish status/cancel endpoints.
	// Deliberately no auth middleware: the random capability token in the
	// URL (handed to the uploader on the PUT response) is the authorization.
	origin_serve.RegisterMetadataStatusAPI(routerGroup)

	// V2-origin local object-metadata tracking admin (no-op when
	// TrackAccess is off for every namespace).
	origin_serve.RegisterObjectMetadataAdminAPI(routerGroup, web_ui.AuthHandler, web_ui.AdminAuthHandler)

	return nil
}
