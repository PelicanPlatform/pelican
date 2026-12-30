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

	"github.com/pelicanplatform/pelican/origin_serve"
	"github.com/pelicanplatform/pelican/web_ui"
)

func RegisterOriginWebAPI(routerGroup *gin.RouterGroup) error {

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

	return nil
}
