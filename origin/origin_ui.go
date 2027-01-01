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
	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/origin_serve"
	"github.com/pelicanplatform/pelican/web_ui"
)

// WebUIRouterGroup is the origin web UI's API group, /origin_ui under api
// (the /api/v1.0 group), with the middleware every route in it needs:
// ServerHeaderMiddleware, and ReadOnlyMiddleware, which refuses changes while
// Server.WebReadOnly is set.  RegisterOriginWebAPI mounts the routes on it.
func WebUIRouterGroup(api *gin.RouterGroup) *gin.RouterGroup {
	return api.Group("/origin_ui", web_ui.ServerHeaderMiddleware, web_ui.ReadOnlyMiddleware)
}

// RegisterOriginWebAPI mounts the origin web UI's API on routerGroup, the
// group WebUIRouterGroup returns.  Administrative routes belong here, so that
// they share that group's middleware.  archiveSvc returns the archive service
// once there is one; it may be nil on an origin that will have none.
func RegisterOriginWebAPI(routerGroup *gin.RouterGroup, archiveSvc func() *origin_archive.Service) error {

	routerGroup.GET("/exports", web_ui.AuthHandler, web_ui.AdminAuthHandler, handleExports)
	// Public-info slice of /exports: prefixes, public-read
	// flag and data URL, no storage/S3/Globus details, no editUrl
	// tokens. All of it is already advertised to the federation, so
	// it carries no auth middleware: signed-in callers get every
	// export, anonymous callers only the public-read ones (see
	// handleExportPrefixes). Drives the collection-onboarding form's
	// prefix dropdown and the object browser.
	routerGroup.GET("/exports/prefixes", handleExportPrefixes)

	collectionAPIGroup := routerGroup.Group("/collections") // Path is /api/v1.0/origin_ui/collections
	RegisterCollectionsAPI(collectionAPIGroup)

	// The paths whose data the caller can read or write. Drives the list
	// beside the object browser.
	routerGroup.GET("/data-access", web_ui.AuthHandler, handleListDataAccess)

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

	// Administration of archival storage (answers 404 on an origin with no
	// export that has it).
	origin_serve.RegisterArchiveAdminAPI(routerGroup, archiveSvc, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	// Each signed-in user's own staging, with what a token from the origin's
	// issuer would let them do (also 404 without archival storage).
	origin_serve.RegisterArchiveUserAPI(routerGroup, archiveSvc, archiveSignin, web_ui.AuthHandler)

	return nil
}
