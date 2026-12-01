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
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/web_ui"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

type globusExportStatus string

// GlobusExport is an entry of the internal globusExports map. It is
// exported only so that the OpenAPI schema generator, which skips
// unexported embedded structs, documents the fields globusExportUI
// inherits from it.
type GlobusExport struct {
	DisplayName       string             `json:"displayName"`
	FederationPrefix  string             `json:"federationPrefix"`
	Status            globusExportStatus `json:"status" doc:"Activated or Inactive"`
	Description       string             `json:"description,omitempty"` // status description
	HttpsServer       string             `json:"httpsServer"`           // server url to access files in the collection
	Token             *oauth2.Token      `json:"-"`
	TransferToken     *oauth2.Token      `json:"-"`
	TokenFile         string             `json:"-"`
	TransferTokenFile string             `json:"-"`
}

// For UI
type globusExportUI struct {
	GlobusExport
	UUID string `json:"uuid" doc:"The Globus collection UUID"`
}

// GlobusTokenType represents the type of Globus token
type GlobusTokenType string

const (
	TokenTypeCollection GlobusTokenType = "collection"
	TokenTypeTransfer   GlobusTokenType = "transfer"
)

const (
	GlobusInactive  = "Inactive"
	GlobusActivated = "Activated"
)

var (
	// An in-memory map-struct to keep Globus collections information with key being the collection UUID.
	globusExports      map[string]*GlobusExport
	globusExportsMutex = sync.RWMutex{}
)

type globusAuthLoginInput struct {
	ID      string `path:"id" doc:"The Globus collection UUID to authenticate for"`
	NextUrl string `query:"nextUrl" doc:"The URL to send the user to when authentication succeeds"`
}

type globusCallbackInput struct {
	State string `query:"state" doc:"The state passed along from the start of the authentication, in the form key1=val1&key2=val2: pkce (required, CSRF check), id (required, the Globus collection UUID) and nextUrl (optional)"`
	Code  string `query:"code" doc:"The authorization code returned by Globus"`
}

// The Globus routes exist only when Origin.StorageType is globus.
var (
	listGlobusExportsRoute = httpapi.Define[struct{}, httpapi.Response[[]globusExportUI]](huma.Operation{
		OperationID: "originListGlobusExports",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/origin_ui/globus/exports",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "Get a list of Globus exports",
		Description: "Lists the origin's Globus collection exports with their activation status. Available only when `Origin.StorageType` is `globus`.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

	globusAuthLoginRoute = httpapi.Define[globusAuthLoginInput, struct{}](huma.Operation{
		OperationID:   "originGlobusAuthLogin",
		Method:        http.MethodGet,
		Path:          "/api/v1.0/origin_ui/globus/auth/login/{id}",
		Tags:          []string{httpapi.TagOriginUI},
		Summary:       "Start the OAuth2 code flow for authenticating a Globus collection",
		DefaultStatus: http.StatusTemporaryRedirect,
		Description:   "Redirects to Globus to authorize access to the collection. Available only when `Origin.StorageType` is `globus`.",
	}, httpapi.AdminRequired(),
		httpapi.ResponseBody[httpapi.NoBody](http.StatusTemporaryRedirect, "Redirect to the Globus authorization endpoint"),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

	globusAuthCallbackRoute = httpapi.Define[globusCallbackInput, httpapi.Response[globusAuthCallbackRes]](huma.Operation{
		OperationID: "originGlobusAuthCallback",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/origin_ui/globus/auth/callback",
		Tags:        []string{httpapi.TagOriginUI},
		Summary:     "The callback endpoint for the Globus OAuth2 code flow",
		Description: "Exchanges the authorization code for tokens, activates the Globus collection, and then restarts the server. " +
			"Returns the URL the web UI should send the user to. Available only when `Origin.StorageType` is `globus`.",
	}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))
)

func RegisterGlobusAPI(routerGroup *gin.RouterGroup) error {
	if server_structs.OriginStorageType(param.Origin_StorageType.GetString()) !=
		server_structs.OriginStorageGlobus {
		return nil
	}

	_, err := GetGlobusOAuthCfg()
	if err != nil {
		return errors.Wrapf(err, "failed to initialize Globus OAuth client")
	}

	seHandler, err := web_ui.GetSessionHandler()
	if err != nil {
		return err
	}

	listGlobusExportsRoute.Mount(routerGroup, listGlobusExports, web_ui.AuthHandler, web_ui.AdminAuthHandler)

	globusAuthAPI := routerGroup.Group("/auth", seHandler)
	globusAuthLoginRoute.MountGin(globusAuthAPI, handleGlobusAuth, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	globusAuthCallbackRoute.Mount(globusAuthAPI, handleGlobusCallback, web_ui.AuthHandler, web_ui.AdminAuthHandler)

	return nil
}

// loadTokenFromDB loads and refreshes a token from the database for a specific token type
func loadTokenFromDB(cid string, refreshToken string, tokenType GlobusTokenType, globusAuthCfg *oauth2.Config) (*oauth2.Token, error) {
	refToken := &oauth2.Token{
		RefreshToken: refreshToken,
	}
	tokenSource := globusAuthCfg.TokenSource(context.Background(), refToken)
	token, err := tokenSource.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to refresh %s token for collection %s: %v", tokenType, cid, err)
	}
	return token, nil
}

// InitGlobusBackend initializes the Globus backend by loading existing collections from the database
func InitGlobusBackend(exps []server_utils.OriginExport) error {
	// Get pelican user for directory ownership (pelican process writes tokens)
	puser, err := config.GetPelicanUser()
	if err != nil {
		return errors.Wrap(err, "failed to initialize Globus backend: failed to get pelican user")
	}

	ost := server_structs.OriginStorageType(param.Origin_StorageType.GetString())
	if ost != server_structs.OriginStorageGlobus && ost != server_structs.OriginStorageGlobusv2 {
		return errors.Errorf("failed to initialize Globus backend: Origin.StorageType is not Globus or Globusv2: %s",
			param.Origin_StorageType.GetString())
	}

	// For the XRootD-backed Globus origin, the token files must be group-readable
	// by the xrootd daemon. The native Globusv2 backend is served directly by the
	// pelican process, so the xrootd group does not apply -- own the files with
	// the pelican user's own group instead.
	tokenGid := puser.Gid
	if ost == server_structs.OriginStorageGlobus {
		xrootdGid, err := config.GetDaemonGID()
		if err != nil {
			return errors.Wrap(err, "failed to initialize Globus backend: failed to get xrootd gid")
		}
		tokenGid = xrootdGid
	}
	// Init map
	globusExports = make(map[string]*GlobusExport)

	// Check and setup token location
	// Directories are owned by pelican:<tokenGid> with mode 0750:
	// - pelican (owner) can write token files even after dropPrivileges
	// - the group can read token files at runtime; for the XRootD-backed
	//   Globus origin that group is xrootd, while the native Globusv2 backend
	//   uses pelican's own group since no xrootd daemon is involved
	globusFdr := param.Origin_GlobusConfigLocation.GetString()
	tokFdr := filepath.Join(globusFdr, "tokens")
	if err := os.MkdirAll(tokFdr, 0750); err != nil {
		return errors.Wrapf(err, "failed to create directory for Globus tokens: %s", tokFdr)
	}
	if err = os.Chown(globusFdr, puser.Uid, tokenGid); err != nil {
		return errors.Wrapf(err, "unable to change the ownership of %s to pelican uid %d and gid %d for Globus config", globusFdr, puser.Uid, tokenGid)
	}
	if err = os.Chmod(globusFdr, 0750); err != nil {
		return errors.Wrapf(err, "unable to change the permissions of %s for Globus config", globusFdr)
	}
	if err = os.Chown(tokFdr, puser.Uid, tokenGid); err != nil {
		return errors.Wrapf(err, "unable to change the ownership of %s to pelican uid %d and gid %d for Globus tokens", tokFdr, puser.Uid, tokenGid)
	}

	globusAuthCfg, err := GetGlobusOAuthCfg()
	if err != nil {
		return errors.Wrap(err, "failed to get Globus OAuth config")
	}

	for _, esp := range exps {
		if esp.GlobusCollectionID == "" {
			continue
		}

		globusEsp := GlobusExport{
			DisplayName:      esp.GlobusCollectionName,
			FederationPrefix: esp.FederationPrefix,
			Status:           GlobusInactive,
			Description:      "Not activated",
		}

		// Check if the collection exists in the database
		ok, err := collectionExistsByUUID(esp.GlobusCollectionID)
		if err != nil {
			return errors.Wrapf(err, "failed to check if Globus collection %s with name %s exists in DB", esp.GlobusCollectionID, esp.GlobusCollectionName)
		}
		if !ok {
			// Collection doesn't exist in DB, mark as inactive
			globusExports[esp.GlobusCollectionID] = &globusEsp
			continue
		}
		// We found the collection in DB, try to get access token via the refresh token
		col, err := getCollectionByUUID(esp.GlobusCollectionID)
		if err != nil {
			return errors.Wrapf(err, "failed to get credentials for Globus collection %s with name %s", esp.GlobusCollectionID, esp.GlobusCollectionName)
		}

		// Load collection token
		collectionToken, err := loadTokenFromDB(col.UUID, col.RefreshToken, TokenTypeCollection, globusAuthCfg)
		if err != nil {
			if err := deleteCollectionByUUID(col.UUID); err != nil {
				return errors.Wrapf(err, "failed to delete expired credential record for Globus collection %s with name %s", esp.GlobusCollectionID, esp.GlobusCollectionName)
			}
			log.Infof("Access credentials for Globus collection %s with name %s is expired and removed.", esp.GlobusCollectionID, esp.GlobusCollectionName)
			globusExports[esp.GlobusCollectionID] = &globusEsp
			continue
		}

		// Load transfer token
		transferToken, err := loadTokenFromDB(col.UUID, col.TransferRefreshToken, TokenTypeTransfer, globusAuthCfg)
		if err != nil {
			if err := deleteCollectionByUUID(col.UUID); err != nil {
				return errors.Wrapf(err, "failed to delete expired credential record for Globus collection %s with name %s", esp.GlobusCollectionID, esp.GlobusCollectionName)
			}
			log.Infof("Transfer access credentials for Globus collection %s with name %s is expired and removed.", esp.GlobusCollectionID, esp.GlobusCollectionName)
			globusExports[esp.GlobusCollectionID] = &globusEsp
			continue
		}

		// Save the new access tokens
		var tokenFileName string
		var transferTokenFileName string
		if tokenFileName, err = persistToken(col.UUID, collectionToken, TokenTypeCollection); err != nil {
			return err
		}

		if transferTokenFileName, err = persistToken(col.UUID, transferToken, TokenTypeTransfer); err != nil {
			return err
		}

		// If no DisplayName set in exports, use the name from DB instead
		// which should be the display_name of the collection from Globus
		if globusEsp.DisplayName == "" {
			log.Infof("Globus collection doesn't have GlobusCollectionName set, default to the Globus value: %s", col.Name)
			globusEsp.DisplayName = col.Name
		}

		globusEsp.Status = GlobusActivated
		globusEsp.Token = collectionToken
		globusEsp.TransferToken = transferToken
		globusEsp.HttpsServer = col.ServerURL
		globusEsp.Description = "Activated with cached credentials"
		globusEsp.TokenFile = tokenFileName
		globusEsp.TransferTokenFile = transferTokenFileName
		globusExports[esp.GlobusCollectionID] = &globusEsp
	}
	return nil
}

// Return whether a Globus collection export is activated based on its federation prefix.
//
// This function can be accessed by multiple goroutines simultaneously.
func isExportActivated(fedPrefix string) (ok bool) {
	globusExportsMutex.RLock()
	defer globusExportsMutex.RUnlock()
	for _, exp := range globusExports {
		if exp.FederationPrefix == fedPrefix {
			return exp.Status == GlobusActivated
		}
	}
	return false
}

// refreshTokenWithRetry handles token refresh with retry logic for a specific token type
func refreshTokenWithRetry(cid string, token *oauth2.Token, tokenType GlobusTokenType, exp *GlobusExport) (*oauth2.Token, error) {
	newTok, err := refreshGlobusToken(cid, token, tokenType)
	if err != nil {
		log.Errorf("Failed to refresh Globus %s token for collection %s with name %s. Will retry once: %v", tokenType, cid, exp.DisplayName, err)
		newTok, err = refreshGlobusToken(cid, token, tokenType)
		if err != nil {
			log.Errorf("Failed to retry refreshing Globus %s token for collection %s with name %s: %v", tokenType, cid, exp.DisplayName, err)
			exp.Status = GlobusInactive
			exp.Description = fmt.Sprintf("Failed to refresh %s token: %v", tokenType, err)
			return nil, err
		}
	}
	if newTok == nil {
		log.Debugf("Globus %s token for collection %s with name %s is still valid. Refresh skipped", tokenType, cid, exp.DisplayName)
	} else {
		log.Debugf("Globus %s token for collection %s with name %s is refreshed", tokenType, cid, exp.DisplayName)
	}
	return newTok, nil
}

// Iterate over all Globus exports and refresh the tokens. Skip any inactive exports.
// Retry once if first attempt failed. If retry failed, mark the activated export to inactive
// and provide error detail in the export description.
//
// Return the first error if any.
func doGlobusTokenRefresh() error {
	var firstErr error
	for cid, exp := range globusExports {
		err := func(cidInt string, expInt *GlobusExport) error {
			globusExportsMutex.Lock()
			defer globusExportsMutex.Unlock()
			// We can't refresh exports that are never activated
			if exp.Status == GlobusInactive {
				return nil
			}

			// Refresh collection token
			newTok, err := refreshTokenWithRetry(cid, exp.Token, TokenTypeCollection, exp)
			if err != nil {
				return err
			}
			if newTok != nil {
				expInt.Token = newTok
			}

			// Refresh transfer token
			newTransferTok, err := refreshTokenWithRetry(cid, exp.TransferToken, TokenTypeTransfer, exp)
			if err != nil {
				return err
			}
			if newTransferTok != nil {
				expInt.TransferToken = newTransferTok
			}

			return nil
		}(cid, exp)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return errors.Wrap(firstErr, "failed to refresh Globus tokens")
}

// Launch an errgroup goroutine to periodically (5min) refresh access tokens for activated Globus exports
func LaunchGlobusTokenRefresh(ctx context.Context, egrp *errgroup.Group) {
	log.Debug("Launching periodic update of Globus access token.")
	egrp.Go(func() error {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				log.Info("Periodic update of Globus access token is stopped.")
				return nil
			case <-ticker.C:
				if err := doGlobusTokenRefresh(); err != nil {
					log.Errorf("Failed to update Globus tokens: %v", err)
				}
			}
		}
	})
}

// Get all values of Globus exports map. Returned values are read-only
func GetGlobusExportsValues(activeOnly bool) []GlobusExport {
	globusExportsMutex.RLock()
	defer globusExportsMutex.RUnlock()
	exps := []GlobusExport{}
	for _, val := range globusExports {
		if activeOnly {
			if val.Status == GlobusActivated {
				exps = append(exps, *val)
			} else {
				continue
			}
		} else {
			exps = append(exps, *val)
		}
	}

	sort.Slice(exps, func(i, j int) bool {
		if exps[i].Status == exps[j].Status {
			return exps[i].FederationPrefix < exps[j].FederationPrefix
		} else {
			return exps[i].Status < exps[j].Status
		}
	})

	return exps
}

// GlobusCollectionInfo holds exported Globus collection data for use by
// native (non-XRootD) backends.
type GlobusCollectionInfo struct {
	CollectionID    string
	HTTPSServer     string
	CollectionToken *oauth2.Token
	TransferToken   *oauth2.Token
	OAuth2Config    *oauth2.Config
}

// GetActivatedGlobusCollections returns info about all activated Globus collections,
// suitable for initializing native Globus v2 backends.
func GetActivatedGlobusCollections() ([]GlobusCollectionInfo, error) {
	globusExportsMutex.RLock()
	defer globusExportsMutex.RUnlock()

	authCfg, err := GetGlobusOAuthCfg()
	if err != nil {
		return nil, fmt.Errorf("failed to get Globus OAuth config: %w", err)
	}

	var result []GlobusCollectionInfo
	for cid, exp := range globusExports {
		if exp.Status != GlobusActivated {
			continue
		}
		result = append(result, GlobusCollectionInfo{
			CollectionID:    cid,
			HTTPSServer:     exp.HttpsServer,
			CollectionToken: exp.Token,
			TransferToken:   exp.TransferToken,
			OAuth2Config:    authCfg,
		})
	}
	return result, nil
}

// Parse the OriginExport to add Globus status for each export for frontend RESTful API
func originExportToGlobusExport(exps []server_utils.OriginExport) ([]globusExportUI, error) {
	globusExportsMutex.RLock()
	defer globusExportsMutex.RUnlock()
	exportList := []globusExportUI{}
	for _, exp := range exps {
		if gexp, ok := globusExports[exp.GlobusCollectionID]; !ok {
			return nil, errors.Errorf("Globus collection %s is not found in Pelican", exp.GlobusCollectionID)
		} else {
			exportList = append(exportList, globusExportUI{
				UUID:         exp.GlobusCollectionID,
				GlobusExport: *gexp,
			})
		}
	}

	// Sort the export by status then federation prefix
	sort.Slice(exportList, func(i, j int) bool {
		if exportList[i].Status == exportList[j].Status {
			return exportList[i].FederationPrefix < exportList[j].FederationPrefix
		} else {
			return exportList[i].Status < exportList[j].Status
		}
	})

	return exportList, nil
}

// Handle listing all Globus exports
func listGlobusExports(context.Context, *struct{}) (*httpapi.Response[[]globusExportUI], error) {
	exps, err := server_utils.GetOriginExports()
	if err != nil {
		log.Errorf("Failed to get origin exports: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get origin exports: %v", err))
	}
	exportList, err := originExportToGlobusExport(exps)
	if err != nil {
		log.Errorf("Failed to get Globus exports: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get Globus exports: %v", err))
	}

	return httpapi.OK(exportList), nil
}
