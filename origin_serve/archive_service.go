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

package origin_serve

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// archiveAuthorizer answers the archive service's questions with the origin's
// token validation.
type archiveAuthorizer struct{}

func (archiveAuthorizer) User(token string, create bool) (string, error) {
	ac := GetAuthConfig()
	if ac == nil {
		return "", origin_archive.ErrNoIdentity
	}
	id, identified, err := ac.tokenUser(database.ServerDatabase, token, create)
	if errors.Is(err, database.ErrAccountInactive) {
		// The service says so, as every service does.
		return "", database.ErrAccountInactive
	}
	if errors.Is(err, database.ErrTokenUserRejected) {
		return "", &origin_archive.RequestError{Status: http.StatusUnauthorized, Title: "Authentication required", Detail: errors.Cause(err).Error()}
	}
	if err != nil {
		return "", err
	}
	if !identified {
		return "", origin_archive.ErrNoIdentity
	}
	return id, nil
}

func (archiveAuthorizer) Allowed(token string, scope token_scopes.TokenScope, fedPath string) bool {
	ac := GetAuthConfig()
	if ac == nil {
		return false
	}
	// Public reads, as authMiddleware grants them.  Nothing else is ever
	// granted without a token: in particular, never storage.stage.
	if scope == token_scopes.Wlcg_Storage_Read {
		if exports := ac.exports.Load(); exports != nil {
			for _, export := range *exports {
				if export.Capabilities.PublicReads && hasPathPrefix(fedPath, export.FederationPrefix) {
					return true
				}
			}
		}
	}
	if token == "" {
		return false
	}
	return ac.authorize(scope, fedPath, token)
}

func (archiveAuthorizer) AllowedWithin(token string, scope token_scopes.TokenScope, fedPrefix string) bool {
	ac := GetAuthConfig()
	if ac == nil || token == "" {
		return false
	}
	tokenItem := ac.tokenAuthz.Get(token)
	if tokenItem == nil {
		return false
	}
	// A scope on the prefix or above it covers the prefix; one below it
	// covers part of it.
	inside := token_scopes.NewResourceScope(scope, fedPrefix)
	for _, acl := range tokenItem.Value().Scopes {
		if acl.Contains(inside) || inside.Contains(acl) {
			return true
		}
	}
	return false
}

// newArchiveExport builds the archive service's view of an s3v2 export with
// an Archive block.
func newArchiveExport(export server_utils.OriginExport, be *blobBackend) (*origin_archive.Export, error) {
	if be.s3Client == nil {
		return nil, fmt.Errorf("export %s has an Archive block, which needs an S3 bucket", export.FederationPrefix)
	}
	backend, err := origin_archive.NewS3Backend(be.s3Client, be.s3Bucket, be.keyPrefix, export.Archive.S3)
	if err != nil {
		return nil, fmt.Errorf("archive settings of export %s: %w", export.FederationPrefix, err)
	}
	return origin_archive.NewExport(export.FederationPrefix, backend, export.Archive)
}

// newBufferedArchiveExport returns the export for the archive service of an
// origin-buffered export whose online tier (see newTierLayer) is tier.  The
// backend's recalls stop when ctx ends.
func newBufferedArchiveExport(ctx context.Context, egrp *errgroup.Group, export server_utils.OriginExport, tier *cacheOnlineTier) (*origin_archive.Export, error) {
	// The copies' reads also take the cache's fetch pool, which the same
	// setting sizes; this bounds the copies in progress, each of which has
	// taken its room in the cache.
	be := origin_archive.NewBufferedBackend(tier, param.Origin_StorageCacheMaxConcurrentFetches.GetInt())
	ae, err := origin_archive.NewExport(export.FederationPrefix, be, export.Archive)
	if err != nil {
		be.Close()
		return nil, fmt.Errorf("archive settings of export %s: %w", export.FederationPrefix, err)
	}
	egrp.Go(func() error {
		<-ctx.Done()
		be.Close()
		return nil
	})
	return ae, nil
}

// newTapeRESTArchiveExport builds the archive of an httpsv2 export whose
// upstream stages through its own Tape REST API, and returns it with the
// export's backend, guarded so that no read of a nearline object reaches the
// upstream.  The archive stops following the upstream when ctx ends.
func newTapeRESTArchiveExport(ctx context.Context, egrp *errgroup.Group, export server_utils.OriginExport, hb *httpsBackend) (*origin_archive.Export, server_utils.OriginBackend, error) {
	be, guarded, err := newTapeRESTArchive(export, hb)
	if err != nil {
		return nil, nil, fmt.Errorf("archive settings of export %s: %w", export.FederationPrefix, err)
	}
	ae, err := origin_archive.NewExport(export.FederationPrefix, be, export.Archive)
	if err != nil {
		be.Close()
		return nil, nil, fmt.Errorf("archive settings of export %s: %w", export.FederationPrefix, err)
	}
	egrp.Go(func() error {
		<-ctx.Done()
		be.Close()
		return nil
	})
	return ae, guarded, nil
}

// newArchiveService returns the archive service over the given exports.
func newArchiveService(exports []*origin_archive.Export) (*origin_archive.Service, error) {
	if database.ServerDatabase == nil {
		return nil, fmt.Errorf("exports with an Archive block need the server database, which is not open")
	}
	return origin_archive.NewService(database.ServerDatabase, exports, origin_archive.ServiceOptions{
		Sitename:    param.Xrootd_Sitename.GetString(),
		EndpointURL: strings.TrimSuffix(param.Server_ExternalWebUrl.GetString(), "/") + origin_archive.APIPath,
		Authorizer:  archiveAuthorizer{},
		Config: origin_archive.Config{
			BatchWindow: param.Origin_ArchiveBatchWindow.GetDuration(),
			Retention:   param.Origin_ArchiveRequestRetention.GetDuration(),
		},
	}), nil
}

// RegisterArchiveAdminAPI mounts the archive service's administrative API on
// the origin web UI's API group, beside the other administrative APIs, so it
// shares that group's middleware (read-only mode among it).  It is mounted
// before InitializeHandlers makes the service, so current returns the service
// when a request arrives: until there is one, and always on an origin with no
// exports with archival storage, it returns nil and the routes answer 404.  A
// nil current never returns a service.
//
// auth must establish that the caller is an administrator: the pair
// web_ui.AuthHandler and web_ui.AdminAuthHandler, as for every other
// administrative route.
func RegisterArchiveAdminAPI(rg *gin.RouterGroup, current func() *origin_archive.Service, auth ...gin.HandlerFunc) {
	if current == nil {
		current = func() *origin_archive.Service { return nil }
	}
	origin_archive.RegisterAdminRoutes(rg, current, auth...)
}

// RegisterArchiveUserAPI mounts, on the origin web UI's API, the routes
// through which users signed in to it see and manage their own staging
// (origin_archive.RegisterUserRoutes), finding the service as
// RegisterArchiveAdminAPI does.  auth must establish that the caller is
// signed in, as web_ui.AuthHandler does, and signin then says who it is and
// where they may stage.
func RegisterArchiveUserAPI(rg *gin.RouterGroup, current func() *origin_archive.Service, signin func(*gin.Context) (origin_archive.Signin, error), auth ...gin.HandlerFunc) {
	if current == nil {
		current = func() *origin_archive.Service { return nil }
	}
	origin_archive.RegisterUserRoutes(rg, current, signin, auth...)
}
