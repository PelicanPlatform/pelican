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

package cache

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

var (
	notificationChan = make(chan bool)
)

// DirectorEvictReq is the body of POST /api/v1.0/cache/evictTestFile.
type DirectorEvictReq struct {
	Path string `json:"path" doc:"Path of the director test file to evict; must match the director test file naming pattern" example:"/pelican/monitoring/directorTest/2024-01-02/director-test-2024-01-02T15:04:05Z.txt"`
}

var (
	cacheDirectorTestRoute = server_utils.DefineDirectorTestRoute(huma.Operation{
		OperationID: "cacheDirectorTest",
		Path:        "/api/v1.0/cache/directorTest",
		Tags:        []string{httpapi.TagCache},
	})

	cacheEvictTestFileRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
		OperationID: "cacheEvictTestFile",
		Method:      http.MethodPost,
		Path:        "/api/v1.0/cache/evictTestFile",
		Tags:        []string{httpapi.TagCache},
		Summary:     "Evict a director test file from the cache",
		Description: "After a successful cache health test, the director asks the cache to evict the previous test file. " +
			"Requires a federation-issued bearer token with the `pelican.director_test_report` scope, " +
			"and the path must match the director test file naming pattern. " +
			"Success means the cache accepted the file as a purge candidate; physical removal is deferred to the cache's purge cycle.",
	}, httpapi.RequestBody[DirectorEvictReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError))
)

func RegisterCacheAPI(router *gin.Engine, ctx context.Context, egrp *errgroup.Group) {
	if param.Cache_EnableSiteLocalMode.GetBool() {
		log.Debug("Skipping Cache API registration because site-local mode is enabled and the server does not expect Director tests")
		return
	}

	// start the timer for the director test report timeout
	server_utils.LaunchPeriodicDirectorTimeout(ctx, egrp, notificationChan)

	group := router.Group("/api/v1.0/cache")
	{
		cacheDirectorTestRoute.Mount(group, func(reqCtx context.Context, _ *struct{}) (*server_utils.DirectorTestResponse, error) {
			return server_utils.HandleDirectorTestResponse(reqCtx, notificationChan)
		})
		cacheEvictTestFileRoute.Mount(group, HandleDirectorEvictRequest)
	}
}
