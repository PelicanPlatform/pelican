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

package oa4mp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

var (
	// We have a custom transport object based on the common code in `config`;
	// this is because we need a custom dialer to talk to OA4MP over a socket.
	transport *http.Transport

	onceTransport sync.Once
)

func getTransport() *http.Transport {
	onceTransport.Do(func() {
		socketName := filepath.Join(param.Issuer_ScitokensServerLocation.GetString(),
			"var", "http.sock")
		transport = config.GetTransport().Clone()
		// When creating a new socket out to the remote server, ignore the actual
		// requested address and return a Unix socket instead.
		transport.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketName)
		}
	})
	return transport
}

// relativizeNamespace converts a federation-absolute namespace path
// (the form stored in Collection.Namespace, e.g. "/data/team") into
// the form expected by the issuer that's about to mint a token.
//
// When issuerNamespace is empty, the embedded issuer is global / not
// scoped to a federation prefix, so we return the canonicalized path
// unchanged.
//
// When issuerNamespace is non-empty, the issuer is per-namespace and
// xrootd will validate token scope paths *relative* to that namespace.
// We return ("", false) for collections outside the issuer's scope —
// the caller should suppress the data-plane scope in that case. For
// in-scope collections we strip the namespace prefix; the special
// case where the collection's namespace is the issuer's namespace
// itself returns "/" (root of the namespace).
func relativizeNamespace(collectionNs, issuerNamespace string) (string, bool) {
	cleaned := path.Clean(collectionNs)
	if collectionNs == "" || cleaned == "." {
		return "", false
	}
	if issuerNamespace == "" {
		return cleaned, true
	}
	issuer := path.Clean(issuerNamespace)
	if issuer == "" || issuer == "." || issuer == "/" {
		return cleaned, true
	}
	if cleaned == issuer {
		return "/", true
	}
	if !strings.HasPrefix(cleaned, issuer+"/") {
		return "", false
	}
	return cleaned[len(issuer):], true
}

// MergeGroups merges two slices of groups, removing duplicates.
func MergeGroups(groups1, groups2 []string) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, len(groups1)+len(groups2))

	for _, g := range groups1 {
		if _, ok := seen[g]; !ok {
			seen[g] = struct{}{}
			result = append(result, g)
		}
	}
	for _, g := range groups2 {
		if _, ok := seen[g]; !ok {
			seen[g] = struct{}{}
			result = append(result, g)
		}
	}
	return result
}

// calculateAllowedScopes determines which scopes the user is allowed based on
// the configured authorization templates.
//
// Parameters:
//   - user: The username (used for $USER substitution in prefixes and legacy user matching)
//   - userId: The internal user ID (used for matching against the 'users' list in templates)
//   - groupsList: The user's group memberships
//
// The 'users' list in authorization templates is matched against both the internal
// user ID (preferred, set by the web UI) and the username (for backwards compatibility
// with manually configured templates).
//
// Returns the allowed scopes and the groups that matched authorization rules.
func CalculateAllowedScopes(user string, userId string, groupsList []string) ([]string, []string) {
	return CalculateAllowedScopesWithRules(compiledAuthzRules, user, userId, groupsList)
}

// templatePathSegment escapes value for substitution into an authorization
// template's prefix in place of $USER or $GROUP, and reports whether it can be
// substituted at all.
//
// The value must stay one path segment beneath the template's fixed part.
// url.PathEscape turns "/" into "%2F", but it leaves "", "." and ".."
// unchanged, and every scope check cleans the path: a group named ".." in
// "/projects/$GROUP" would grant "/" rather than a directory under
// "/projects". A value containing "%" is refused too, because some verifiers
// percent-decode scope paths, and an encoded "%2E%2E" decoded more than once
// becomes "..".
func templatePathSegment(value string) (string, bool) {
	if value == "" || value == "." || value == ".." || strings.Contains(value, "%") {
		return "", false
	}
	return url.PathEscape(value), true
}

// CalculateAllowedScopesWithRules determines which scopes the user is allowed
// based on the given set of compiled authorization rules.  This is the
// per-namespace variant; CalculateAllowedScopes delegates here using the
// global compiledAuthzRules.
//
// Group-eligibility filter: any caller-supplied group whose Pelican
// `groups` row has `auth_template_eligible == false` is dropped before
// matching. Group creation is open to non-admin users (per the
// user-group design); without this filter a user could create a group
// named e.g. "alpha" and gain `storage.modify:/projects/alpha` via a
// `Prefix: /projects/$GROUP` template. Names with no Pelican row at
// all (purely OIDC-asserted from a federation IdP) pass through —
// eligibility is a flag on locally-managed groups, not a denylist
// against external IdPs.
func CalculateAllowedScopesWithRules(rules []*CompiledAuthz, user string, userId string, groupsList []string) ([]string, []string) {
	if len(rules) == 0 {
		log.Debugf("calculateAllowedScopes: compiledAuthzRules is empty")
		return []string{}, []string{}
	}

	groupsList = database.FilterAuthTemplateEligibleGroups(database.ServerDatabase, groupsList)

	log.Debugf("calculateAllowedScopes: user=%s, userId=%s, groupsList=%v, numRules=%d", user, userId, groupsList, len(rules))
	scopeSet := make(map[string]struct{})
	groupSet := make(map[string]struct{})
	userEscaped, userSubstitutable := templatePathSegment(user)
	if !userSubstitutable && user != "" {
		log.Warningf("Authorization templates: username %q cannot be substituted for $USER (it is not a single path segment); templates using $USER grant this user nothing", user)
	}
	for idx, rule := range rules {
		if strings.Contains(rule.Prefix, "$USER") && !userSubstitutable {
			log.Debugf("calculateAllowedScopes: Rule %d skipped - username %q cannot be substituted for $USER", idx, user)
			continue
		}
		log.Debugf("calculateAllowedScopes: Processing rule %d: prefix=%s, actions=%v, groupLiterals=%v, groupRegexes=%d, userSet=%v",
			idx, rule.Prefix, rule.Actions, rule.GroupLiterals, len(rule.GroupRegexes), rule.UserSet)
		// First, check if the user is allowed by this rule.
		// Check both userId (internal ID, preferred) and user (username, for backwards compatibility).
		if len(rule.UserSet) > 0 {
			_, matchById := rule.UserSet[userId]
			_, matchByUsername := rule.UserSet[user]
			if !matchById && !matchByUsername {
				log.Debugf("calculateAllowedScopes: Rule %d skipped - neither userId %s nor username %s in UserSet", idx, userId, user)
				continue
			}
		}

		// Next, check if the rule has group requirements.
		hasGroupRequirements := len(rule.GroupLiterals) > 0 || len(rule.GroupRegexes) > 0
		log.Debugf("calculateAllowedScopes: Rule %d hasGroupRequirements=%v", idx, hasGroupRequirements)
		currentMatchingGroups := make([]string, 0)
		if hasGroupRequirements {
			for _, group := range groupsList {
				_, literalMatch := rule.GroupLiterals[group]
				regexMatch := false
				if !literalMatch {
					for _, rgx := range rule.GroupRegexes {
						if rgx.MatchString(group) {
							regexMatch = true
							break
						}
					}
				}
				if literalMatch || regexMatch {
					currentMatchingGroups = append(currentMatchingGroups, group)
					log.Debugf("calculateAllowedScopes: Rule %d matched group: %s", idx, group)
				}
			}
			if len(currentMatchingGroups) == 0 {
				log.Debugf("calculateAllowedScopes: Rule %d skipped - no matching groups found", idx)
				continue
			}
		}

		// This rule applies; any groups that matched are now considered "active"
		for _, group := range currentMatchingGroups {
			groupSet[group] = struct{}{}
		}

		// Finally, generate the scopes
		if strings.Contains(rule.Prefix, "$GROUP") {
			groupsToIterate := groupsList
			if hasGroupRequirements {
				groupsToIterate = currentMatchingGroups
			}
			// When a $GROUP template rule has no explicit group restrictions,
			// all user groups are used for scope expansion.  Record them in
			// groupSet so they appear in the token's wlcg.groups claim.
			for _, group := range groupsToIterate {
				groupSet[group] = struct{}{}
			}
			for _, group := range groupsToIterate {
				groupEscaped, ok := templatePathSegment(group)
				if !ok {
					log.Warningf("Authorization templates: group %q cannot be substituted for $GROUP (it is not a single path segment); it grants nothing through prefix %s", group, rule.Prefix)
					continue
				}
				for _, action := range rule.Actions {
					scope := ""
					switch action {
					case "read":
						scope = "storage.read"
					case "write":
						scope = "storage.modify"
					case "create":
						scope = "storage.create"
					case "modify":
						scope = "storage.modify"
					case "collection_read":
						scope = "collection.read"
					case "collection_write":
						scope = "collection.modify"
					case "collection_create":
						scope = "collection.create"
					case "collection_modify":
						scope = "collection.modify"
					case "collection_delete":
						scope = "collection.delete"
					default:
						scope = action
					}
					prefix := strings.ReplaceAll(rule.Prefix, "$GROUP", groupEscaped)
					prefix = strings.ReplaceAll(prefix, "$USER", userEscaped)
					s := scope + ":" + prefix
					scopeSet[s] = struct{}{}
				}
			}
		} else {
			for _, action := range rule.Actions {
				scope := ""
				switch action {
				case "read":
					scope = "storage.read"
				case "write":
					scope = "storage.modify"
				case "create":
					scope = "storage.create"
				case "modify":
					scope = "storage.modify"
				case "collection_read":
					scope = "collection.read"
				case "collection_write":
					scope = "collection.modify"
				case "collection_create":
					scope = "collection.create"
				case "collection_modify":
					scope = "collection.modify"
				case "collection_delete":
					scope = "collection.delete"
				default:
					scope = action
				}
				prefix := strings.ReplaceAll(rule.Prefix, "$USER", userEscaped)
				s := scope + ":" + prefix
				scopeSet[s] = struct{}{}
			}
		}
	}

	allowedScopes := make([]string, 0, len(scopeSet))
	for scope := range scopeSet {
		allowedScopes = append(allowedScopes, scope)
	}

	matchedGroups := make([]string, 0, len(groupSet))
	for group := range groupSet {
		matchedGroups = append(matchedGroups, group)
	}

	log.Debugf("calculateAllowedScopes: Final - allowedScopes=%v, matchedGroups=%v, groupSet=%v", allowedScopes, matchedGroups, groupSet)
	return allowedScopes, matchedGroups
}

// GetUserCollectionScopes returns collection-derived scopes and matched
// groups for a user. Two flavors of scope are emitted:
//
//  1. Management-plane (collection.*): grants the user the right to
//     read/modify/delete collection metadata via /origin_ui/collections.
//     These are pinned to the collection's ID, since the management API
//     is identified that way.
//
//  2. Data-plane (storage.read / storage.modify / storage.create):
//     grants the user the right to read or write objects under the
//     collection's *namespace* via the regular storage data path. These
//     are pinned to Collection.Namespace because xrootd authorization
//     keys off the storage path, not the collection ID.
//
// The data-plane bridge is what makes collections actually useful for
// data sharing: a user with read access to /foo on the issuer's
// AuthorizationTemplates and a "read" ACL on a collection rooted at
// /bar both get a storage.read scope on the corresponding namespace,
// without /bar needing its own AuthorizationTemplate.
//
// `issuerNamespace` lets the caller scope the data-plane emission to a
// specific federation prefix (the per-namespace embedded issuer is
// scoped this way; xrootd validates token scope paths relative to the
// namespace). When non-empty:
//
//   - Collections whose namespace is NOT under issuerNamespace get no
//     storage.* scopes. Their collection.* management scopes are still
//     emitted, since those are namespace-agnostic.
//   - Collections under issuerNamespace get storage.* scopes whose path
//     is the collection's namespace with the issuer prefix stripped.
//
// Pass "" for the global / non-namespace-scoped issuer, in which case
// data-plane scopes are emitted with the collection's federation-
// absolute path.
//
// The matched groups are returned so they can be added to the token's
// wlcg.groups claim — collection-ACL checks downstream still consult
// the groups list.
//
// `userID` is the caller's stable User.ID slug (NOT the Username) and
// drives the DB-stored membership expansion: a user added to a group
// via the management UI but whose cookie's wlcg.groups doesn't carry
// the assertion (htpasswd login, or OIDC with GroupSource != internal)
// must STILL get storage scopes for ACL'd collections in their
// minted token. Pass empty when the caller has no User row — the
// function then falls back to the cookie-asserted list alone.
func GetUserCollectionScopes(db *gorm.DB, user, userID string, groupsList []string, issuerNamespace string) (scopes []string, matchedGroups []string, err error) {
	scopes = make([]string, 0)
	matchedGroupSet := make(map[string]struct{})

	// collection.create is a collection-admin capability; the create
	// endpoint re-checks the role, so this only reflects who holds it.
	identity := web_ui.UserIdentity{Username: user, ID: userID, Groups: groupsList}
	if isCollectionAdmin, _ := web_ui.CheckCollectionAdmin(identity); isCollectionAdmin {
		scopes = append(scopes, token_scopes.Collection_Create.String()+":/")
	}

	// Any authenticated user can list/read collections - the actual access control
	// is handled at the database level based on ACLs and visibility.
	scopes = append(scopes, token_scopes.Collection_Read.String()+":/")

	// Resolve the caller to their ID-keyed subject set: DB-recorded
	// memberships + externally-asserted names resolved through
	// groups.name + their own User.ID + the authenticated flag.
	// Identical contract to validateACL / ListCollections.
	subjects := database.ResolveCallerACLSubjects(db, user, userID, groupsList)
	aclWhere, aclArgs := subjects.ACLWhere()
	if aclWhere == "" {
		// Anonymous caller with no resolvable identity: no ACL row can
		// match, so skip the join entirely.
		return scopes, []string{}, nil
	}

	// Pull each ACL row alongside the parent collection's namespace,
	// share-parent link, and share-owner identity. We use a flat
	// projection (rather than Preload) so a single query returns
	// exactly the columns we need.
	type aclWithCollection struct {
		CollectionID       string
		SubjectType        database.ACLSubjectType
		SubjectID          string
		Role               database.AclRole
		ExpiresAt          *time.Time
		Namespace          string
		ParentCollectionID string
		// OwnerID identifies the COLLECTION's owner — used to compute
		// the share owner's current parent-collection role when the row
		// is itself a share.
		OwnerID string
	}
	var rows []aclWithCollection
	if result := db.Table("collection_acls").
		Select("collection_acls.collection_id, collection_acls.subject_type, collection_acls.subject_id, collection_acls.role, collection_acls.expires_at, collections.namespace, collections.parent_collection_id, collections.owner_id").
		Joins("JOIN collections ON collections.id = collection_acls.collection_id").
		Where(aclWhere, aclArgs...).
		Scan(&rows); result.Error != nil {
		return nil, nil, result.Error
	}

	type collectionPerm struct {
		role               database.AclRole
		namespace          string
		parentCollectionID string
		ownerID            string
	}
	collectionPerms := make(map[string]collectionPerm)
	for _, r := range rows {
		if r.ExpiresAt != nil && r.ExpiresAt.Before(time.Now()) {
			continue
		}

		// Track which groups matched an ACL row (for the wlcg.groups
		// claim). Only real groups count: a personal or
		// all-authenticated grant is not a group and must not be
		// advertised as one.
		if r.SubjectType == database.ACLSubjectGroup {
			matchedGroupSet[r.SubjectID] = struct{}{}
		}

		existing, ok := collectionPerms[r.CollectionID]
		if !ok {
			collectionPerms[r.CollectionID] = collectionPerm{
				role:               r.Role,
				namespace:          r.Namespace,
				parentCollectionID: r.ParentCollectionID,
				ownerID:            r.OwnerID,
			}
			continue
		}
		// Owner > Write > Read — keep the highest-privilege role we've
		// seen for this collection so far. Namespace + parent + owner
		// are invariants of the row, so we leave them alone.
		if r.Role == database.AclRoleOwner {
			existing.role = database.AclRoleOwner
		} else if r.Role == database.AclRoleWrite && existing.role != database.AclRoleOwner && existing.role != database.AclRoleWrite {
			existing.role = database.AclRoleWrite
		}
		collectionPerms[r.CollectionID] = existing
	}

	// Cache parents we've already fetched for the share-intersection
	// pass — a single user may hold ACL on multiple shares of the
	// same parent (and we want one DB hit per parent, not per share).
	parentCache := make(map[string]*database.Collection)
	loadParent := func(id string) *database.Collection {
		if id == "" {
			return nil
		}
		if cached, ok := parentCache[id]; ok {
			return cached
		}
		var p database.Collection
		if err := db.Preload("ACLs").Where("id = ?", id).First(&p).Error; err != nil {
			parentCache[id] = nil
			return nil
		}
		parentCache[id] = &p
		return &p
	}

	for collectionID, perm := range collectionPerms {
		// Management-plane: collection.* scopes are keyed by collection
		// ID. These are NOT clamped by share semantics — a share
		// recipient with read ACL on a share gets to read the share's
		// metadata, regardless of what the share owner can do on the
		// parent. (Modify / Delete are still rare since the share's
		// own ACL almost never grants those.)
		switch perm.role {
		case database.AclRoleOwner:
			scopes = append(scopes, token_scopes.Collection_Read.String()+":"+collectionID)
			scopes = append(scopes, token_scopes.Collection_Modify.String()+":"+collectionID)
			scopes = append(scopes, token_scopes.Collection_Delete.String()+":"+collectionID)
		case database.AclRoleWrite:
			scopes = append(scopes, token_scopes.Collection_Read.String()+":"+collectionID)
			scopes = append(scopes, token_scopes.Collection_Modify.String()+":"+collectionID)
		case database.AclRoleRead:
			scopes = append(scopes, token_scopes.Collection_Read.String()+":"+collectionID)
		}

		// Data-plane: storage.* scopes keyed by the collection's namespace.
		// relativizeNamespace canonicalizes the path AND strips the issuer
		// namespace prefix when one is configured (so the scope path is
		// namespace-relative, matching how xrootd validates against
		// per-namespace tokens). It returns ok=false when the collection
		// is outside this issuer's purview, in which case we emit no
		// data-plane scope but still keep the management-plane ones.
		ns, ok := relativizeNamespace(perm.namespace, issuerNamespace)
		if !ok {
			continue
		}

		// Share intersection: when this row IS a share (parent set),
		// the design (docs/collections-design.md) requires that the
		// effective storage access be the *intersection* of the
		// recipient's ACL on the share with the share owner's CURRENT
		// access to the parent. The share owner losing write — or all
		// access — must propagate to every token minted via the share.
		// We also emit `share.access:/<share-id>` so the data plane
		// knows to impersonate the share owner inside the share's
		// prefix, not the token bearer.
		effectiveRole := perm.role
		if perm.parentCollectionID != "" {
			parent := loadParent(perm.parentCollectionID)
			if parent == nil {
				// Parent gone; emit no storage scopes for this share.
				continue
			}
			ownerRole := database.EffectiveCollectionRole(db, parent, perm.ownerID, "")
			effectiveRole = database.MinRole(perm.role, ownerRole)
			if effectiveRole == "" {
				// The share owner has no current access to the parent
				// — revocation has cascaded. Still no data-plane scope,
				// AND no share.access either (it would be useless).
				continue
			}
			scopes = append(scopes,
				token_scopes.Share_Access.String()+":/"+collectionID,
			)
		}

		switch effectiveRole {
		case database.AclRoleOwner, database.AclRoleWrite:
			scopes = append(scopes,
				token_scopes.Wlcg_Storage_Read.String()+":"+ns,
				token_scopes.Wlcg_Storage_Modify.String()+":"+ns,
				token_scopes.Wlcg_Storage_Create.String()+":"+ns,
			)
		case database.AclRoleRead:
			scopes = append(scopes,
				token_scopes.Wlcg_Storage_Read.String()+":"+ns,
			)
		}
	}

	// Resolve the matched group IDs back to names for the token's
	// wlcg.groups claim — the claim is a list of names, and ACL rows
	// store IDs. Personal and all-authenticated grants never enter this
	// set (see the loop above): they are virtual ACL targets, not
	// groups, and emitting them would invite downstream consumers to
	// treat them as real ones.
	matchedGroupIDs := make([]string, 0, len(matchedGroupSet))
	for id := range matchedGroupSet {
		matchedGroupIDs = append(matchedGroupIDs, id)
	}
	cards, err := database.GetGroupCards(db, matchedGroupIDs)
	if err != nil {
		return nil, nil, err
	}
	matchedGroups = make([]string, 0, len(cards))
	for _, c := range cards {
		matchedGroups = append(matchedGroups, c.Name)
	}

	return scopes, matchedGroups, nil
}

// Proxy a HTTP request from the Pelican server to the OA4MP server
//
// Maps a request to /api/v1.0/issuer/foo to /scitokens-server/foo.  Most
// headers are forwarded as well.  The `X-Pelican-User` header is added
// to the request, using data from the Pelican login session, allowing
// the OA4MP server to base its logic on the Pelican authentication.
func oa4mpProxy(ctx *gin.Context) {
	var userEncoded string
	var user string
	var userId string
	var groupsList []string
	var allMatchedGroups []string
	if ctx.Request.URL.Path == "/api/v1.0/issuer/device" || ctx.Request.URL.Path == "/api/v1.0/issuer/authorize" {
		web_ui.RequireAuthMiddleware(ctx)
		if ctx.IsAborted() {
			return
		}
		user = ctx.GetString("User")
		if user == "" {
			// Should be impossible; proxy ought to be called via a middleware which always
			// sets this variable
			ctx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "User authentication not set",
			})
			return
		}
		userId = ctx.GetString("UserId")
		if userId == "" {
			ctx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "User ID not set in authentication context",
			})
			return
		}
		groupsList = ctx.GetStringSlice("Groups")
		if groupsList == nil {
			groupsList = make([]string, 0)
		}
		// WORKAROUND: OA4MP 5.4.x does not provide a mechanism to pass data through headers (the
		// existing mechanism only works with the authorization code grant, not the device authorization
		// grant).  Therefore, all the data we want passed we stuff into the username (which *is* copied
		// through); a small JSON struct is created and base64-encoded.  The policy files on the other
		// side will appropriately unwrap this information.
		userInfo := make(map[string]interface{})
		userInfo["u"] = user
		allowedScopes, authzMatchedGroups := CalculateAllowedScopes(user, userId, groupsList)
		// The legacy oa4mp proxy path is the global (non-namespaced)
		// issuer; pass "" so the bridge emits federation-absolute
		// data-plane scopes.
		userCollectionScopes, collectionMatchedGroups, err := GetUserCollectionScopes(database.ServerDatabase, user, userId, groupsList, "")
		if err != nil {
			ctx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Unable to get user collection scopes",
			})
			return
		}

		allowedScopes = append(allowedScopes, userCollectionScopes...)

		// Merge groups from authorization templates and collection ACLs.
		// Authorization templates may match different groups than collection ACLs,
		// so we need both sets in wlcg.groups for proper access control.
		allMatchedGroups = MergeGroups(authzMatchedGroups, collectionMatchedGroups)
		userInfo["g"] = allMatchedGroups
		userInfo["s"] = allowedScopes
		log.Debugf("Before proxying to OA4MP: allowedScopes=%v, userCollectionScopes=%v, authzMatchedGroups=%v, collectionMatchedGroups=%v for user=%s", allowedScopes, userCollectionScopes, authzMatchedGroups, collectionMatchedGroups, user)
		userBytes, err := json.Marshal(userInfo)
		if err != nil {
			ctx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Unable to serialize user authentication",
			})
			return
		}
		userEncoded = base64.StdEncoding.EncodeToString(userBytes)
	}

	origPath := ctx.Request.URL.Path
	origPath = strings.TrimPrefix(origPath, "/api/v1.0/issuer")
	ctx.Request.URL.Path = "/scitokens-server" + origPath
	ctx.Request.URL.Scheme = "http"
	ctx.Request.URL.Host = "localhost"
	if userEncoded == "" {
		ctx.Request.Header.Del("X-Pelican-User")
	} else {
		ctx.Request.Header.Set("X-Pelican-User", userEncoded)
	}

	if user != "" {
		log.Debugf("Will proxy request to URL %s with user '%s' and groups '%s'", ctx.Request.URL.String(), user, strings.Join(allMatchedGroups, ","))
	} else {
		log.Debugln("Will proxy request to URL", ctx.Request.URL.String())
	}
	transport = getTransport()
	resp, err := transport.RoundTrip(ctx.Request)
	if err != nil {
		log.Infoln("Failed to talk to OA4MP service:", err)
		ctx.JSON(http.StatusServiceUnavailable, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Unable to contact token issuer",
		})
		return
	}
	defer resp.Body.Close()

	utils.CopyHeader(ctx.Writer.Header(), resp.Header)
	ctx.Writer.WriteHeader(resp.StatusCode)
	if _, err = io.Copy(ctx.Writer, resp.Body); err != nil {
		log.Warningln("Failed to copy response body from OA4MP to client:", err)
	}
}

// CORs middleware to allow cross-origin requests to the OA4MP proxy
// Echos the origin header back as the Access-Control-Allow-Origin header if present in Issuer.RedirectUris
func addCORSHeadersMiddleware(ctx *gin.Context) {

	// Convert Issuer.RedirectUris into a map of hostnames
	allowedHostsMap := make(map[string]bool)
	for _, uri := range param.Issuer_RedirectUris.GetStringSlice() {
		parsedUrl, err := url.Parse(uri)
		if err != nil {
			log.Printf("Failed to parse URI %s: %v", uri, err)
			continue
		}
		allowedHostsMap[parsedUrl.Scheme+"://"+parsedUrl.Host] = true
	}

	// Check if the request's host exists in the map
	host := ctx.Request.Header.Get("Origin")
	if allowedHostsMap[host] {
		ctx.Header("Access-Control-Allow-Origin", host)
	} else {
		ctx.Header("Access-Control-Allow-Origin", "")
	}

	// Print out a debug log of all the relevant values to help me see what state is present here
	log.Debugf("CORS middleware: Issuer.RedirectUris: %v", param.Issuer_RedirectUris.GetStringSlice())
	log.Debugf("CORS middleware: Allowed hosts map: %v", allowedHostsMap)
	log.Debugf("CORS middleware: Request Origin: %s", host)

	ctx.Header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	ctx.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization")
}

// Middleware to reject requests with unregistered CORS origins
func rejectUnregisteredRedirects(ctx *gin.Context) {

	// If this request is not to register a dynamic client skip the check ( POST to /oidc-cm )
	if !(strings.HasSuffix(ctx.Request.URL.Path, "oidc-cm") && ctx.Request.Method == http.MethodPost) {
		ctx.Next()
		return
	}

	// Parse the JSON body
	bodyBytes, err := io.ReadAll(ctx.Request.Body)
	if err != nil {
		ctx.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "Failed to read request body"})
		return
	}

	// Restore the body for subsequent handlers
	ctx.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	var requestBody struct {
		RedirectUris []string `json:"redirect_uris"`
	}
	if err := json.Unmarshal(bodyBytes, &requestBody); err != nil {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Invalid JSON body",
		})
		return
	}

	// Convert Issuer.RedirectUris into a map for quick lookup
	allowedUris := make(map[string]bool)
	for _, uri := range param.Issuer_RedirectUris.GetStringSlice() {
		allowedUris[uri] = true
	}

	// Check if any redirect_uri is not in the allowed list
	for _, uri := range requestBody.RedirectUris {
		if !allowedUris[uri] {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "Unregistered redirect_uri, make sure you have registered this uri in your Origins configuration under Issuer.RedirectUris: " + uri,
			})
			return
		}
	}

	// If all redirect_uris are valid, proceed to the next handler
	ctx.Next()
}
func RegisterOA4MPProxy(routerGroup *gin.RouterGroup) error {
	if routerGroup == nil {
		return errors.New("Registration of the OA4MP Proxy endpoints was passed a nil pointer")
	}

	// Add a middleware to handle CORS headers
	routerGroup.Use(addCORSHeadersMiddleware)

	routerGroup.Any("", oa4mpProxy)
	routerGroup.Any("/*path", rejectUnregisteredRedirects, oa4mpProxy)

	return nil
}
