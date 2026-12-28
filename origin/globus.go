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
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/web_ui"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

type globusExportStatus string

// The state of one Globus collection. Activation, credentials and the HTTPS server belong
// to the collection, so every export of the collection shares them.
type globusCollection struct {
	Name              string // The collection's own display name, as reported by Globus
	Status            globusExportStatus
	Description       string // Status description
	HttpsServer       string // Server URL to access files in the collection
	Token             *oauth2.Token
	TransferToken     *oauth2.Token
	TokenFile         string
	TransferTokenFile string
	Exports           []server_utils.OriginExport // The exports served from this collection
}

// One export of a Globus collection, together with the state of its collection
type globusExport struct {
	CollectionID      string             `json:"uuid"`
	DisplayName       string             `json:"displayName"`
	FederationPrefix  string             `json:"federationPrefix"`
	StoragePrefix     string             `json:"storagePrefix"`
	Status            globusExportStatus `json:"status"`
	Description       string             `json:"description,omitempty"` // status description
	HttpsServer       string             `json:"httpsServer"`           // server url to access files in the collection
	TokenFile         string             `json:"-"`
	TransferTokenFile string             `json:"-"`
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
	// The Globus collections this origin exports, keyed by collection UUID.
	globusCollections      map[string]*globusCollection
	globusCollectionsMutex = sync.RWMutex{}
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

	routerGroup.GET("/exports", web_ui.AuthHandler, web_ui.AdminAuthHandler, listGlobusExports)

	globusAuthAPI := routerGroup.Group("/auth", seHandler)
	globusAuthAPI.GET("/login/:id", web_ui.AuthHandler, web_ui.AdminAuthHandler, handleGlobusAuth)
	globusAuthAPI.GET("/callback", web_ui.AuthHandler, web_ui.AdminAuthHandler, handleGlobusCallback)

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

	collections := make(map[string]*globusCollection)
	for _, esp := range exps {
		cid := esp.GlobusCollectionID
		if cid == "" {
			continue
		}
		if col, ok := collections[cid]; ok {
			col.Exports = append(col.Exports, esp)
			continue
		}
		col, err := loadGlobusCollection(cid, globusAuthCfg)
		if err != nil {
			return err
		}
		col.Exports = []server_utils.OriginExport{esp}
		collections[cid] = col
	}

	globusCollectionsMutex.Lock()
	defer globusCollectionsMutex.Unlock()
	globusCollections = collections
	return nil
}

// Restore a collection from the credentials saved in the database when it was activated.
// The collection is inactive if there are none, or if they no longer work.
func loadGlobusCollection(cid string, globusAuthCfg *oauth2.Config) (*globusCollection, error) {
	inactive := &globusCollection{Status: GlobusInactive, Description: "Not activated"}

	ok, err := collectionExistsByUUID(cid)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to check if Globus collection %s exists in DB", cid)
	}
	if !ok {
		return inactive, nil
	}
	// We found the collection in DB, try to get access token via the refresh token
	col, err := getCollectionByUUID(cid)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to get credentials for Globus collection %s", cid)
	}

	collectionToken, err := loadTokenFromDB(cid, col.RefreshToken, TokenTypeCollection, globusAuthCfg)
	if err != nil {
		if err := deleteCollectionByUUID(cid); err != nil {
			return nil, errors.Wrapf(err, "failed to delete expired credential record for Globus collection %s with name %s", cid, col.Name)
		}
		log.Infof("Access credentials for Globus collection %s with name %s is expired and removed.", cid, col.Name)
		return inactive, nil
	}

	transferToken, err := loadTokenFromDB(cid, col.TransferRefreshToken, TokenTypeTransfer, globusAuthCfg)
	if err != nil {
		if err := deleteCollectionByUUID(cid); err != nil {
			return nil, errors.Wrapf(err, "failed to delete expired credential record for Globus collection %s with name %s", cid, col.Name)
		}
		log.Infof("Transfer access credentials for Globus collection %s with name %s is expired and removed.", cid, col.Name)
		return inactive, nil
	}

	// Save the new access tokens
	tokenFile, err := persistToken(cid, collectionToken, TokenTypeCollection)
	if err != nil {
		return nil, err
	}
	transferTokenFile, err := persistToken(cid, transferToken, TokenTypeTransfer)
	if err != nil {
		return nil, err
	}

	return &globusCollection{
		Name:              col.Name,
		Status:            GlobusActivated,
		Description:       "Activated with cached credentials",
		HttpsServer:       col.ServerURL,
		Token:             collectionToken,
		TransferToken:     transferToken,
		TokenFile:         tokenFile,
		TransferTokenFile: transferTokenFile,
	}, nil
}

// Return whether a Globus collection export is activated based on its federation prefix.
//
// This function can be accessed by multiple goroutines simultaneously.
func isExportActivated(fedPrefix string) bool {
	globusCollectionsMutex.RLock()
	defer globusCollectionsMutex.RUnlock()
	for _, col := range globusCollections {
		for _, exp := range col.Exports {
			if exp.FederationPrefix == fedPrefix {
				return col.Status == GlobusActivated
			}
		}
	}
	return false
}

// refreshTokenWithRetry handles token refresh with retry logic for a specific token type
func refreshTokenWithRetry(cid string, token *oauth2.Token, tokenType GlobusTokenType, col *globusCollection) (*oauth2.Token, error) {
	newTok, err := refreshGlobusToken(cid, token, tokenType)
	if err != nil {
		log.Errorf("Failed to refresh Globus %s token for collection %s with name %s. Will retry once: %v", tokenType, cid, col.Name, err)
		newTok, err = refreshGlobusToken(cid, token, tokenType)
		if err != nil {
			log.Errorf("Failed to retry refreshing Globus %s token for collection %s with name %s: %v", tokenType, cid, col.Name, err)
			col.Status = GlobusInactive
			col.Description = fmt.Sprintf("Failed to refresh %s token: %v", tokenType, err)
			return nil, err
		}
	}
	if newTok == nil {
		log.Debugf("Globus %s token for collection %s with name %s is still valid. Refresh skipped", tokenType, cid, col.Name)
	} else {
		log.Debugf("Globus %s token for collection %s with name %s is refreshed", tokenType, cid, col.Name)
	}
	return newTok, nil
}

// Iterate over all Globus collections and refresh the tokens. Skip any inactive collections.
// Retry once if first attempt failed. If retry failed, mark the activated collection as inactive
// and provide error detail in its description.
//
// Return the first error if any.
func doGlobusTokenRefresh() error {
	// The set of collections is fixed at startup; only their contents change.
	globusCollectionsMutex.RLock()
	collections := maps.Clone(globusCollections)
	globusCollectionsMutex.RUnlock()

	var firstErr error
	for cid, col := range collections {
		if err := refreshGlobusCollection(cid, col); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return errors.Wrap(firstErr, "failed to refresh Globus tokens")
}

// Refresh both tokens of one collection, if it is activated
func refreshGlobusCollection(cid string, col *globusCollection) error {
	globusCollectionsMutex.Lock()
	defer globusCollectionsMutex.Unlock()

	// We can't refresh collections that are never activated
	if col.Status == GlobusInactive {
		return nil
	}

	newTok, err := refreshTokenWithRetry(cid, col.Token, TokenTypeCollection, col)
	if err != nil {
		return err
	}
	if newTok != nil {
		col.Token = newTok
	}

	newTransferTok, err := refreshTokenWithRetry(cid, col.TransferToken, TokenTypeTransfer, col)
	if err != nil {
		return err
	}
	if newTransferTok != nil {
		col.TransferToken = newTransferTok
	}

	return nil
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

// Get every Globus export along with the state of its collection, sorted by status then
// federation prefix. Returned values are read-only
func GetGlobusExportsValues(activeOnly bool) []globusExport {
	globusCollectionsMutex.RLock()
	defer globusCollectionsMutex.RUnlock()
	exps := []globusExport{}
	for cid, col := range globusCollections {
		if activeOnly && col.Status != GlobusActivated {
			continue
		}
		for _, exp := range col.Exports {
			// If no name is set for the export, fall back to the collection's name in Globus
			displayName := exp.GlobusCollectionName
			if col.Name != "" && (displayName == "" || displayName == cid) {
				displayName = col.Name
			}
			exps = append(exps, globusExport{
				CollectionID:      cid,
				DisplayName:       displayName,
				FederationPrefix:  exp.FederationPrefix,
				StoragePrefix:     exp.StoragePrefix,
				Status:            col.Status,
				Description:       col.Description,
				HttpsServer:       col.HttpsServer,
				TokenFile:         col.TokenFile,
				TransferTokenFile: col.TransferTokenFile,
			})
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
	globusCollectionsMutex.RLock()
	defer globusCollectionsMutex.RUnlock()

	authCfg, err := GetGlobusOAuthCfg()
	if err != nil {
		return nil, fmt.Errorf("failed to get Globus OAuth config: %w", err)
	}

	var result []GlobusCollectionInfo
	for cid, col := range globusCollections {
		if col.Status != GlobusActivated {
			continue
		}
		result = append(result, GlobusCollectionInfo{
			CollectionID:    cid,
			HTTPSServer:     col.HttpsServer,
			CollectionToken: col.Token,
			TransferToken:   col.TransferToken,
			OAuth2Config:    authCfg,
		})
	}
	return result, nil
}

// Handle listing all Globus exports
func listGlobusExports(ctx *gin.Context) {
	ctx.JSON(http.StatusOK, GetGlobusExportsValues(false))
}
