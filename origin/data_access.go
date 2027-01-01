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
package origin

import (
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/web_ui"
)

// DataAccessRes is a path whose data the caller has been granted access to.
type DataAccessRes struct {
	// The collection at the path, in the form the collection listing gives
	// it. Nil, and so absent from the JSON, when there is no collection there
	// that the caller can see.
	*ListCollectionRes
	// Name is the collection's name, or the last element of the path when
	// there is no collection.
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// CanRead and CanWrite report whether the caller can read, or create or
	// modify, the objects under the path. They follow the tokens the caller
	// can get, so they do not include the management access an administrator
	// has to every collection.
	CanRead  bool `json:"canRead"`
	CanWrite bool `json:"canWrite"`
}

// pathGrants holds the federation paths a caller may read, may create or
// modify objects under, and may stage from archival storage. A grant on a
// path covers everything below it.
type pathGrants struct {
	read  []string
	write []string
	stage []string
}

// add records the storage scopes among scopes, whose paths are relative to
// the federation prefix. Scopes for anything else are ignored.
func (g *pathGrants) add(prefix string, scopes []string) {
	for _, scope := range scopes {
		action, scopePath, found := strings.Cut(scope, ":")
		if !found {
			continue
		}
		federationPath := path.Join("/", prefix, scopePath)
		switch action {
		case token_scopes.Wlcg_Storage_Read.String():
			g.read = append(g.read, federationPath)
		case token_scopes.Wlcg_Storage_Create.String(), token_scopes.Wlcg_Storage_Modify.String():
			g.write = append(g.write, federationPath)
		case token_scopes.Wlcg_Storage_Stage.String():
			g.stage = append(g.stage, federationPath)
		}
	}
}

// isUnder reports whether target is parent or a path below it.
func isUnder(target, parent string) bool {
	return target == parent || strings.HasPrefix(target, strings.TrimSuffix(parent, "/")+"/")
}

// access returns every granted path that the export serves, with what its
// capabilities let the caller do there. Paths inside a more specific export
// are left out, as that export's own grants decide them.
func (g pathGrants) access(export server_utils.OriginExport, exports []server_utils.OriginExport) []DataAccessRes {
	paths := slices.Concat(g.read, g.write)
	slices.Sort(paths)

	var res []DataAccessRes
	for _, p := range slices.Compact(paths) {
		if slices.ContainsFunc(exports, func(other server_utils.OriginExport) bool {
			return len(other.FederationPrefix) > len(export.FederationPrefix) && isUnder(p, other.FederationPrefix)
		}) {
			continue
		}
		covers := func(granted string) bool { return isUnder(p, granted) }
		canRead := export.Capabilities.PublicReads ||
			(export.Capabilities.Reads && slices.ContainsFunc(g.read, covers))
		canWrite := export.Capabilities.Writes && slices.ContainsFunc(g.write, covers)
		if canRead || canWrite {
			res = append(res, DataAccessRes{Name: path.Base(p), Namespace: p, CanRead: canRead, CanWrite: canWrite})
		}
	}
	return res
}

// grantsFor returns what the issuer for the export grants the user: the paths
// from its authorization templates, or from the global
// Issuer.AuthorizationTemplates when it has none, and the collections shared
// with the user.
func grantsFor(export server_utils.OriginExport, user, userID string, groups []string) (pathGrants, error) {
	var templateScopes []string
	if len(export.AuthorizationTemplates) > 0 {
		rules, err := oa4mp.CompileAuthzTemplates(export.AuthorizationTemplates)
		if err != nil {
			return pathGrants{}, errors.Wrapf(err, "failed to compile the authorization templates of export %s", export.FederationPrefix)
		}
		templateScopes, _ = oa4mp.CalculateAllowedScopesWithRules(rules, user, userID, groups)
	} else {
		templateScopes, _ = oa4mp.CalculateAllowedScopes(user, userID, groups)
	}
	// User and group names are URL-escaped in the scopes from templates, while
	// a token's scopes are matched against object paths as they are. A scope
	// that escaping altered therefore opens no path.
	templateScopes = slices.DeleteFunc(templateScopes, func(scope string) bool {
		unescaped, err := url.PathUnescape(scope)
		return err != nil || unescaped != scope
	})
	collectionScopes, _, err := oa4mp.GetUserCollectionScopes(database.ServerDatabase, user, userID, groups, export.FederationPrefix)
	if err != nil {
		return pathGrants{}, err
	}

	var grants pathGrants
	grants.add(export.FederationPrefix, templateScopes)
	grants.add(export.FederationPrefix, collectionScopes)
	return grants, nil
}

// userDataAccess returns the paths the origin's built-in issuer grants the user
// access to, across the exports that accept its tokens.
func userDataAccess(user, userID string, groups []string) ([]DataAccessRes, error) {
	exports, err := server_utils.GetOriginExports()
	if err != nil {
		return nil, err
	}
	var res []DataAccessRes
	for _, export := range exports {
		if !export.TrustsEmbeddedIssuer() {
			continue
		}
		grants, err := grantsFor(export, user, userID, groups)
		if err != nil {
			return nil, err
		}
		res = append(res, grants.access(export, exports)...)
	}
	return res, nil
}

// withCollections fills in the collections found at the paths. A path with
// several collections gets a row for each.
func withCollections(access []DataAccessRes, collections []ListCollectionRes) []DataAccessRes {
	byNamespace := make(map[string][]ListCollectionRes, len(collections))
	for _, c := range collections {
		ns := path.Clean(c.Namespace)
		byNamespace[ns] = append(byNamespace[ns], c)
	}
	res := make([]DataAccessRes, 0, len(access))
	for _, row := range access {
		found := byNamespace[row.Namespace]
		if len(found) == 0 {
			res = append(res, row)
		}
		for _, collection := range found {
			withCollection := row
			withCollection.ListCollectionRes = &collection
			withCollection.Name = collection.Name
			res = append(res, withCollection)
		}
	}
	sort.SliceStable(res, func(i, j int) bool { return res[i].Namespace < res[j].Namespace })
	return res
}

// handleListDataAccess lists the paths whose data the caller can read or
// write, with the details of the collections at them.
func handleListDataAccess(ctx *gin.Context) {
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, "")
	if !ok {
		ctx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}
	fail := func(err error) {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
	}

	user, userID, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		fail(err)
		return
	}
	if user == "" {
		fail(errors.New("failed to get user from context"))
		return
	}
	access, err := userDataAccess(user, userID, groups)
	if err != nil {
		fail(errors.Wrap(err, "failed to resolve data access"))
		return
	}
	collections, err := listVisibleCollections(ctx, user, userID, groups)
	if err != nil {
		fail(err)
		return
	}
	ctx.JSON(http.StatusOK, withCollections(access, collections))
}
