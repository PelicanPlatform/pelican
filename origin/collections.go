package origin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwt"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/web_ui"
)

func RegisterCollectionsAPI(group *gin.RouterGroup) {
	// Collections API
	listCollectionsRoute.Mount(group, handleListCollections, web_ui.AuthHandler)
	createCollectionRoute.Mount(group, handleCreateCollection, web_ui.AuthHandler)
	updateCollectionRoute.Mount(group, handleUpdateCollection, web_ui.AuthHandler)
	deleteCollectionRoute.Mount(group, handleDeleteCollection, web_ui.AuthHandler)
	getCollectionRoute.Mount(group, handleGetCollection, web_ui.AuthHandler)
	// TODO: More collections work in the future, the notion of members is up in the air
	// group.POST("/:id/members", web_ui.AuthHandler, handleAddCollectionMembers)
	// group.DELETE("/:id/members", web_ui.AuthHandler, handleRemoveCollectionMembers)
	// group.DELETE("/:id/members/:encoded_object_url", web_ui.AuthHandler, handleRemoveCollectionMember)
	// group.GET("/:id/members", web_ui.AuthHandler, handleListCollectionMembers)
	getCollectionMetadataRoute.Mount(group, handleGetCollectionMetadata, web_ui.AuthHandler)
	putCollectionMetadataRoute.Mount(group, handlePutCollectionMetadata, web_ui.AuthHandler)
	deleteCollectionMetadataRoute.Mount(group, handleDeleteCollectionMetadata, web_ui.AuthHandler)
	getCollectionAclsRoute.Mount(group, handleGetCollectionAcls, web_ui.AuthHandler)
	grantCollectionAclRoute.Mount(group, handleGrantCollectionAcl, web_ui.AuthHandler)
	revokeCollectionAclRoute.Mount(group, handleRevokeCollectionAcl, web_ui.AuthHandler)
	// Candidate-owners list — drives the owner-picker on the edit
	// page for callers who don't hold server.user_admin (and so
	// can't list every user). The set is the union of: current
	// owner, admin-group members, and members of every group
	// attached via an ACL row.
	listCollectionCandidateOwnersRoute.Mount(group, handleListCollectionCandidateOwners, web_ui.AuthHandler)

	// Ownership-transfer invites: mint a single-use link that, when
	// redeemed, transfers Collection.OwnerID to the redeemer. Useful
	// for the "I'm onboarding a faculty member who'll own this
	// collection" flow without having to pre-create their User row.
	// Authorization mirrors PATCH-ownerId — the underlying DB helper
	// re-gates on owner / admin-group / collection_admin.
	createCollectionOwnershipInviteRoute.Mount(group, handleCreateCollectionOwnershipInvite, web_ui.AuthHandler)

	// Shares: child collections that delegate a subset of the parent's
	// access. Listing the children of a given parent feeds the parent's
	// edit page ("who has shares?") and the share owner's home page.
	// Creation is the self-service POST below; only callers with at
	// least Collection_Read on the parent (and parent.EnableSharing
	// == true) can mint a share.
	listCollectionSharesRoute.Mount(group, handleListCollectionShares, web_ui.AuthHandler)

	// Self-service share creation. Any caller with Collection_Read on
	// the parent can mint a share, provided the parent's owner has
	// flipped EnableSharing on. The handler also refuses when the
	// configured storage backend is multi-user, since the design
	// excludes that backend from share semantics (impersonation is
	// not supported there).
	createCollectionShareRoute.Mount(group, handleCreateCollectionShare, web_ui.AuthHandler)
}

// collectionsBasePath is where RegisterCollectionsAPI's group is mounted
// (see RegisterOriginWebAPI).
const collectionsBasePath = "/api/v1.0/origin_ui/collections"

// collectionAuthNote explains how every collection endpoint authenticates
// the caller after web_ui.AuthHandler.
const collectionAuthNote = "The caller is authenticated by a login cookie or bearer token carrying `web_ui.access`, " +
	"or by a bearer token carrying the endpoint's `collection.*` scope (OA4MP may suffix the scope with the collection ID). "

type collectionIDInput struct {
	ID string `path:"id" doc:"The collection ID"`
}

type collectionMetadataKeyInput struct {
	ID  string `path:"id" doc:"The collection ID"`
	Key string `path:"key" doc:"The metadata key"`
}

var (
	listCollectionsRoute = httpapi.Define[struct{}, httpapi.Response[[]ListCollectionRes]](huma.Operation{
		OperationID: "originListCollections",
		Method:      http.MethodGet,
		Path:        collectionsBasePath,
		Tags:        []string{httpapi.TagCollections},
		Summary:     "List collections accessible to the caller",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`). " +
			"System and collection admins (`server.admin`, `server.collection_admin`) see every collection; " +
			"other callers see public collections, collections they own or administer, and collections shared with them through an ACL.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

	createCollectionRoute = httpapi.Define[struct{}, httpapi.Response[ListCollectionRes]](huma.Operation{
		OperationID:   "originCreateCollection",
		Method:        http.MethodPost,
		Path:          collectionsBasePath,
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Create a new collection",
		DefaultStatus: http.StatusCreated,
		Description: collectionAuthNote + "The caller must hold `server.collection_admin` (or `server.admin`), " +
			"or present a bearer token with an explicit `collection.create` scope. " +
			"The namespace must equal or be below a prefix exported by this origin. " +
			"The response has the same shape as a row of the collection listing.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[CreateCollectionReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

	updateCollectionRoute = httpapi.Define[collectionIDInput, struct{}](huma.Operation{
		OperationID:   "originUpdateCollection",
		Method:        http.MethodPatch,
		Path:          collectionsBasePath + "/{id}",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Update a collection",
		DefaultStatus: http.StatusNoContent,
		Description: collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`). " +
			"Only fields present in the body are changed. The collection's owner, members of its admin group, " +
			"and `server.collection_admin` holders may update it; write-ACL holders cannot change the ownership fields (`ownerId`, `adminId`). " +
			"A collection the caller may not update is reported as not found.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[UpdateCollectionReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	deleteCollectionRoute = httpapi.Define[collectionIDInput, struct{}](huma.Operation{
		OperationID:   "originDeleteCollection",
		Method:        http.MethodDelete,
		Path:          collectionsBasePath + "/{id}",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Delete a collection",
		DefaultStatus: http.StatusNoContent,
		Description: collectionAuthNote + "Requires `collection.delete` (or `web_ui.access`). " +
			"A collection the caller may not delete is reported as not found.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	getCollectionRoute = httpapi.Define[collectionIDInput, httpapi.Response[GetCollectionRes]](huma.Operation{
		OperationID: "originGetCollection",
		Method:      http.MethodGet,
		Path:        collectionsBasePath + "/{id}",
		Tags:        []string{httpapi.TagCollections},
		Summary:     "Get a collection by ID",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`); a local-issuer token without it can still read a public collection. " +
			"System and collection admins can read any collection; a collection the caller cannot read is reported as not found.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	getCollectionMetadataRoute = httpapi.Define[collectionIDInput, httpapi.Response[[]database.CollectionMetadata]](huma.Operation{
		OperationID: "originGetCollectionMetadata",
		Method:      http.MethodGet,
		Path:        collectionsBasePath + "/{id}/metadata",
		Tags:        []string{httpapi.TagCollections},
		Summary:     "Get a collection's metadata",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`). Returns the metadata as a list of key/value rows.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	putCollectionMetadataRoute = httpapi.Define[collectionMetadataKeyInput, struct{}](huma.Operation{
		OperationID:   "originPutCollectionMetadata",
		Method:        http.MethodPut,
		Path:          collectionsBasePath + "/{id}/metadata/{key}",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Set a collection metadata key",
		DefaultStatus: http.StatusNoContent,
		Description: collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`). " +
			"With `Content-Type: application/json` the body is a `MetadataValue` object; with any other content type the raw body is stored as the value.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[MetadataValue](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	deleteCollectionMetadataRoute = httpapi.Define[collectionMetadataKeyInput, struct{}](huma.Operation{
		OperationID:   "originDeleteCollectionMetadata",
		Method:        http.MethodDelete,
		Path:          collectionsBasePath + "/{id}/metadata/{key}",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Delete a collection metadata key",
		DefaultStatus: http.StatusNoContent,
		Description:   collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`).",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	getCollectionAclsRoute = httpapi.Define[collectionIDInput, httpapi.Response[[]database.CollectionACL]](huma.Operation{
		OperationID: "originGetCollectionAcls",
		Method:      http.MethodGet,
		Path:        collectionsBasePath + "/{id}/acl",
		Tags:        []string{httpapi.TagCollections},
		Summary:     "Get a collection's access control list",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`). " +
			"System and collection admins can read any collection's ACLs.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	grantCollectionAclRoute = httpapi.Define[collectionIDInput, struct{}](huma.Operation{
		OperationID:   "originGrantCollectionAcl",
		Method:        http.MethodPost,
		Path:          collectionsBasePath + "/{id}/acl",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Grant access to a collection",
		DefaultStatus: http.StatusNoContent,
		Description: collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`). " +
			"Name the target either by name (`groupId`/`group_id`: a group name, `user-<name>`, or `@authenticated`) " +
			"or by ID (`subjectType` + `subjectId`). The role must be `read` or `write`. A name that resolves to nothing is a 400.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[GrantAclReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	revokeCollectionAclRoute = httpapi.Define[collectionIDInput, struct{}](huma.Operation{
		OperationID:   "originRevokeCollectionAcl",
		Method:        http.MethodDelete,
		Path:          collectionsBasePath + "/{id}/acl",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Revoke access from a collection",
		DefaultStatus: http.StatusNoContent,
		Description: collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`). " +
			"The target is named as for a grant; `subjectType` + `subjectId` also clears a grant whose subject no longer exists. " +
			"The role must be `read`, `write`, or the legacy `owner`.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[RevokeAclReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	listCollectionCandidateOwnersRoute = httpapi.Define[collectionIDInput, httpapi.Response[[]database.UserCard]](huma.Operation{
		OperationID: "originListCollectionCandidateOwners",
		Method:      http.MethodGet,
		Path:        collectionsBasePath + "/{id}/candidate-owners",
		Tags:        []string{httpapi.TagCollections},
		Summary:     "Candidate users for an ownership transfer on this collection",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`). " +
			"Returns the union of the current owner, admin-group members, and members of groups attached through ACLs, as `UserCard` rows. " +
			"Drives the owner picker for callers who do not hold `server.user_admin` (who should prefer the users listing). " +
			"Callers who cannot read the collection get 404.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	createCollectionOwnershipInviteRoute = httpapi.Define[collectionIDInput, httpapi.Response[CreateCollectionOwnershipInviteRes]](huma.Operation{
		OperationID:   "originCreateCollectionOwnershipInvite",
		Method:        http.MethodPost,
		Path:          collectionsBasePath + "/{id}/ownership-invites",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Mint a single-use ownership-transfer invite",
		DefaultStatus: http.StatusCreated,
		Description: collectionAuthNote + "Requires `collection.modify` (or `web_ui.access`). " +
			"Mints a single-use invite link that, when redeemed by an authenticated user, transfers ownership of the collection to the redeemer. " +
			"The database layer decides who may mint one; callers who may not get 404. " +
			"The body is optional; `expiresIn` is a Go duration string and defaults to 7 days. The plaintext token is returned only here.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[CreateCollectionOwnershipInviteReq](false),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	listCollectionSharesRoute = httpapi.Define[collectionIDInput, httpapi.Response[[]ListCollectionRes]](huma.Operation{
		OperationID: "originListCollectionShares",
		Method:      http.MethodGet,
		Path:        collectionsBasePath + "/{id}/shares",
		Tags:        []string{httpapi.TagCollections},
		Summary:     "List a collection's shares",
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`) and read access to the parent collection (otherwise 404). " +
			"Returns the child collections (shares) of the parent, filtered by the same visibility rules as the collection listing.",
	}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	createCollectionShareRoute = httpapi.Define[collectionIDInput, httpapi.Response[ListCollectionRes]](huma.Operation{
		OperationID:   "originCreateCollectionShare",
		Method:        http.MethodPost,
		Path:          collectionsBasePath + "/{id}/shares",
		Tags:          []string{httpapi.TagCollections},
		Summary:       "Create a share of a collection",
		DefaultStatus: http.StatusCreated,
		Description: collectionAuthNote + "Requires `collection.read` (or `web_ui.access`) and read access to the parent collection. " +
			"Creates a child collection owned by the caller that delegates a subset of the parent's access. " +
			"Refused with 409 when the parent has not enabled sharing or the origin uses a multi-user backend. " +
			"Visibility defaults to `private`.",
	}, httpapi.AuthRequired(), httpapi.RequestBody[CreateShareReq](true),
		httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError))
)

// callerIsCollectionAdmin reports whether the cookie/bearer-bound
// caller's effective scope set contains server.admin or
// server.collection_admin. Used as the authorization step on
// management endpoints (create/modify/delete/list-all): the existing
// verifyTokenWithCollectionScope merely AUTHENTICATES (since it
// accepts the bearer-only web_ui.access scope from a login cookie),
// it does not authorize. Without this check, every logged-in user
// could create or list collections.
//
// Returns false (and sets identity = nil) when the caller has no
// resolvable identity in the context — handlers should already have
// short-circuited on that earlier, but the helper stays safe.
func callerIsCollectionAdmin(ctx *gin.Context) bool {
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil || user == "" {
		return false
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	if isAdmin, _ := web_ui.CheckAdmin(identity); isAdmin {
		return true
	}
	if isCollAdmin, _ := web_ui.CheckCollectionAdmin(identity); isCollAdmin {
		return true
	}
	return false
}

// hasExplicitBearerCollectionScope reports whether the caller presented
// a bearer (Authorization: Bearer …) token whose verified scope set
// contains the supplied collection.* scope EXPLICITLY — i.e. not via
// the web_ui.access fallback that verifyTokenWithCollectionScope also
// accepts. This is the path OA4MP / CLI clients use to drive a
// collection action without holding a management role; we keep it
// open in the management-endpoint authorization step.
func hasExplicitBearerCollectionScope(ctx *gin.Context, scope token_scopes.TokenScope) bool {
	auth := ctx.Request.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	_, ok, _ := token.Verify(ctx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{scope},
	})
	return ok
}

// verifyTokenWithCollectionScope verifies a token with standard verification first,
// and falls back to manual collection scope verification if standard verification fails.
// This handles cases where OA4MP adds collection IDs to scopes (e.g., "collection.read:test_collection").
// For read operations on public collections, it also provides a fallback that doesn't require explicit scopes.
//
// Note: This accepts tokens with EITHER web_ui.access OR the specific collection scope.
// This design allows both:
//   - Web UI users (who have web_ui.access from login cookies) to access collections
//   - CLI/API clients (who have collection-specific scopes from OAuth2 device flow) to access collections
//
// AUTHENTICATION ONLY. The web_ui.access fallback means every logged-in
// caller (including unprivileged ones) clears this gate. Management
// endpoints must additionally call callerIsCollectionAdmin (or
// equivalent) before mutating collection state.
func verifyTokenWithCollectionScope(ctx *gin.Context, expectedScope token_scopes.TokenScope, collectionID string) (status int, ok bool, err error) {
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access, expectedScope},
	}

	// Try standard verification first
	status, ok, err = token.Verify(ctx, authOption)
	if ok {
		return status, ok, nil
	}

	// If standard verification failed, try manual verification for collection scopes with IDs
	log.Debugf("verifyTokenWithCollectionScope: Standard verification failed, trying fallback collection scope verification. Error: %v", err)
	if verifyCollectionScope(ctx, expectedScope, collectionID) {
		log.Debugf("verifyTokenWithCollectionScope: Fallback collection scope verification succeeded")
		return http.StatusOK, true, nil
	}

	log.Debugf("verifyTokenWithCollectionScope: Both standard and fallback verification failed")
	return status, false, err
}

// verifyCollectionScope manually verifies a token has a collection scope, handling scopes with collection IDs.
// This is used as a fallback when standard token.Verify fails due to OA4MP adding collection IDs to scopes.
// For read operations, it also checks if the collection is public as a final fallback.
func verifyCollectionScope(ctx *gin.Context, expectedScope token_scopes.TokenScope, collectionID string) bool {
	// Extract token from Authorization header
	headerToken := ctx.Request.Header["Authorization"]
	if len(headerToken) == 0 {
		log.Debugf("verifyCollectionScope: No Authorization header found")
		return false
	}

	tokenStr, found := strings.CutPrefix(headerToken[0], "Bearer ")
	if !found {
		log.Debugf("verifyCollectionScope: No Bearer token found in Authorization header")
		return false
	}

	// Parse token without verification first to check issuer
	tok, err := token.UnsafeParseClaims(tokenStr)
	if err != nil {
		log.Debugf("verifyCollectionScope: Failed to parse token (no verify): %v", err)
		return false
	}

	// Verify issuer matches the server's local issuer. Use
	// config.GetLocalIssuerUrl() (not param.Server_ExternalWebUrl directly) so the
	// co-located origin+director case — where local tokens carry the namespaced
	// "<ExternalWebUrl>/api/v1.0/origin" issuer — is handled correctly, matching
	// what checkLocalIssuer / extractUserFromBearerToken pin against.
	localIssuer := config.GetLocalIssuerUrl()
	tokenIssuer := tok.Issuer()
	log.Debugf("verifyCollectionScope: Comparing issuer - local: %s, token: %s", localIssuer, tokenIssuer)
	if localIssuer == "" || localIssuer != tokenIssuer {
		log.Debugf("verifyCollectionScope: Issuer mismatch - expected %s, got %s", localIssuer, tokenIssuer)
		return false
	}

	// Verify signature
	jwks, err := config.GetIssuerPublicJWKS()
	if err != nil {
		log.Debugf("verifyCollectionScope: Failed to get issuer public JWKS: %v", err)
		return false
	}

	// Self-issued token: this server both signs and verifies it,
	// so no inter-server clock skew is possible.
	parsed, err := token.VerifyWithKeysetStrict(tokenStr, jwks)
	if err != nil {
		log.Debugf("verifyCollectionScope: Failed to verify token signature or claims: %v", err)
		return false
	}

	// Check scope claim
	scopeAny, ok := parsed.Get("scope")
	if !ok {
		log.Debugf("verifyCollectionScope: No scope claim found in token")
		// For read operations on public collections, check if collection is public as final fallback
		if expectedScope == token_scopes.Collection_Read && collectionID != "" {
			return checkPublicCollectionAccess(ctx, collectionID, parsed)
		}
		return false
	}

	scopeStr, ok := scopeAny.(string)
	if !ok {
		log.Debugf("verifyCollectionScope: Scope claim is not a string")
		return false
	}

	log.Debugf("verifyCollectionScope: Token scope string: %s, expected scope: %s", scopeStr, expectedScope.String())

	// Check each scope in the token
	scopes := strings.Split(scopeStr, " ")
	for _, scope := range scopes {
		if scope == "" {
			continue
		}
		log.Debugf("verifyCollectionScope: Checking scope '%s' against expected '%s'", scope, expectedScope.String())
		// Use CheckCollectionScope helper which handles collection IDs
		if token_scopes.CheckCollectionScope(scope, expectedScope) {
			log.Debugf("verifyCollectionScope: Scope match found! scope='%s', expected='%s'", scope, expectedScope.String())
			// Extract user identity from the token (subject claim)
			user := parsed.Subject()
			if user != "" {
				ctx.Set("User", user)
				log.Debugf("verifyCollectionScope: Set User context to: %s", user)
			}

			// Extract userId claim
			if userIdIface, ok := parsed.Get("user_id"); ok {
				if userId, ok := userIdIface.(string); ok && userId != "" {
					ctx.Set("UserId", userId)
				}
			}

			// Extract oidc_sub claim
			if oidcSubIface, ok := parsed.Get("oidc_sub"); ok {
				if oidcSub, ok := oidcSubIface.(string); ok && oidcSub != "" {
					ctx.Set("OIDCSub", oidcSub)
				}
			}

			// Extract groups if present
			groupsIface, ok := parsed.Get("wlcg.groups")
			if ok {
				if groupsTmp, ok := groupsIface.([]interface{}); ok {
					groups := make([]string, 0, len(groupsTmp))
					for _, groupObj := range groupsTmp {
						if groupStr, ok := groupObj.(string); ok {
							groups = append(groups, groupStr)
						}
					}
					ctx.Set("Groups", groups)
					log.Debugf("verifyCollectionScope: Set Groups context to: %v", groups)
				}
			}

			return true
		}
	}

	log.Debugf("verifyCollectionScope: No matching scope found. Token scopes: %v, expected: %s", scopes, expectedScope.String())

	// Final fallback: For read operations, check if collection is public
	if expectedScope == token_scopes.Collection_Read && collectionID != "" {
		return checkPublicCollectionAccess(ctx, collectionID, parsed)
	}

	return false
}

// checkPublicCollectionAccess checks if a collection is public and allows read access.
// This is used as a fallback when token doesn't have explicit collection scopes.
// It also sets user context from the token for logging purposes.
func checkPublicCollectionAccess(ctx *gin.Context, collectionID string, parsed jwt.Token) bool {
	log.Debugf("checkPublicCollectionAccess: Checking if collection %s is public", collectionID)

	// Check if collection exists and is public
	var collection database.Collection
	if err := database.ServerDatabase.Where("id = ?", collectionID).First(&collection).Error; err != nil {
		log.Debugf("checkPublicCollectionAccess: Collection %s not found: %v", collectionID, err)
		return false
	}

	if collection.Visibility != database.VisibilityPublic {
		log.Debugf("checkPublicCollectionAccess: Collection %s is not public (visibility: %s)", collectionID, collection.Visibility)
		return false
	}

	log.Infof("checkPublicCollectionAccess: Allowing read access to public collection %s", collectionID)

	// Extract and set user context from token for audit logging
	user := parsed.Subject()
	if user != "" {
		ctx.Set("User", user)
		log.Debugf("checkPublicCollectionAccess: Set User context to: %s", user)
	}

	// Extract and set groups if present
	groupsIface, ok := parsed.Get("wlcg.groups")
	if ok {
		if groupsTmp, ok := groupsIface.([]interface{}); ok {
			groups := make([]string, 0, len(groupsTmp))
			for _, groupObj := range groupsTmp {
				if groupStr, ok := groupObj.(string); ok {
					groups = append(groups, groupStr)
				}
			}
			ctx.Set("Groups", groups)
			log.Debugf("checkPublicCollectionAccess: Set Groups context to: %v", groups)
		}
	}

	return true
}

// namespaceWithinExport reports whether the supplied namespace path
// is contained within at least one of the origin's exported prefixes.
// "Within" means either an exact match OR a strict path-descendant —
// e.g. an export of `/org/foo` accepts a collection rooted at
// `/org/foo`, `/org/foo/projectA`, or `/org/foo/team/2026`, but
// rejects `/org/foobar` (the next character after the prefix MUST
// be a `/` separator). The empty namespace and any path that
// doesn't begin with `/` are rejected, matching the same path-shape
// invariant ACL enforcement uses elsewhere in this file.
//
// Pulled out of the handler so unit tests can exercise the
// boundary cases without spinning up a Gin engine.
func namespaceWithinExport(ns string, exports []server_utils.OriginExport) bool {
	if ns == "" || !strings.HasPrefix(ns, "/") {
		return false
	}
	for _, export := range exports {
		prefix := export.FederationPrefix
		if prefix == "" {
			continue
		}
		if ns == prefix {
			return true
		}
		if strings.HasPrefix(ns, prefix+"/") {
			return true
		}
	}
	return false
}

type CreateCollectionReq struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Visibility  string            `json:"visibility"`
	Metadata    map[string]string `json:"metadata"`
	Namespace   string            `json:"namespace"`
	// EnableSharing opts the collection in to user-driven shares.
	// Defaults false; can also be flipped via PATCH after creation.
	EnableSharing bool `json:"enableSharing"`
}

type UpdateCollectionReq struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Visibility  *string `json:"visibility"`
	// Ownership-model fields. OwnerID transfers the collection to a
	// different user (passed as a User.ID slug); AdminID assigns or
	// clears the admin group. Use the empty string to clear AdminID.
	// Only the existing owner / admin-group / collection_admin can
	// touch these — write-ACL holders cannot self-promote.
	OwnerID *string `json:"ownerId"`
	AdminID *string `json:"adminId"`
	// EnableSharing toggles the parent flag that gates user-driven
	// share creation. Pointer-typed so the patch can leave it alone:
	// nil = no change, &true / &false = explicit set.
	EnableSharing *bool `json:"enableSharing"`
}

type MetadataValue struct {
	Value string `json:"value"`
}

// GrantAclReq names the ACL target and the role to grant.
//
// The two ways to name a target correspond to the two identifier spaces,
// and the caller says which they mean by choosing fields.
//
// `groupId` is the NAME space: a group name, `user-<name>` for a
// personal grant, or the `@authenticated` sentinel. `group_id` is the
// equivalent snake_case spelling; the field name is historical, it has
// never been restricted to groups. A name that resolves to nothing is a
// 400, since ACL rows are keyed on IDs and there is nothing to store.
//
// `subjectType` + `subjectId` is the ID space, and is the only way to
// name a principal by ID.
type GrantAclReq struct {
	GroupID         string     `json:"groupId"`
	GroupIDSnakeAlt string     `json:"group_id"`
	Role            string     `json:"role"`
	ExpiresAt       *time.Time `json:"expiresAt"`
	ExpiresAtSnake  *time.Time `json:"expires_at"`
	SubjectType     string     `json:"subjectType"`
	SubjectID       string     `json:"subjectId"`
}

// resolvedACLTarget returns whichever of groupId / group_id the caller
// actually populated. The frontend uses camelCase; older tooling and
// existing tests use snake_case. Both are NAME-space values — see the
// type doc — so the result is only ever handed to the name-space entry
// point.
func (r *GrantAclReq) resolvedACLTarget() string {
	if r.GroupID != "" {
		return r.GroupID
	}
	return r.GroupIDSnakeAlt
}

// resolvedExpiresAt mirrors resolvedGroupID for the optional expiry.
func (r *GrantAclReq) resolvedExpiresAt() *time.Time {
	if r.ExpiresAt != nil {
		return r.ExpiresAt
	}
	return r.ExpiresAtSnake
}

// RevokeAclReq mirrors GrantAclReq. Supplying `subjectType` +
// `subjectId` bypasses name resolution entirely, which is the only way
// to clear a row whose subject row has since been deleted.
type RevokeAclReq struct {
	GroupID         string `json:"groupId"`
	GroupIDSnakeAlt string `json:"group_id"`
	Role            string `json:"role"`
	SubjectType     string `json:"subjectType"`
	SubjectID       string `json:"subjectId"`
}

func (r *RevokeAclReq) resolvedACLTarget() string {
	if r.GroupID != "" {
		return r.GroupID
	}
	return r.GroupIDSnakeAlt
}

type AddCollectionMembersReq struct {
	Members []string `json:"members"`
}

type RemoveCollectionMembersReq struct {
	Members []string `json:"members"`
}

type ListCollectionRes struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Owner is the legacy username field (kept for client back-compat
	// + audit). OwnerID is the User.ID slug — the authoritative
	// ownership handle going forward. AdminID is the optional admin
	// group slug; empty means no admin group is assigned.
	Owner              string    `json:"owner"`
	OwnerID            string    `json:"ownerId"`
	AdminID            string    `json:"adminId"`
	Description        string    `json:"description"`
	Visibility         string    `json:"visibility"`
	Namespace          string    `json:"namespace"`
	EnableSharing      bool      `json:"enableSharing"`
	ParentCollectionID string    `json:"parentCollectionId,omitempty"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
	// OwnerCard / AdminCard are the resolved {id, username,
	// displayName} / {id, name} summaries — populated server-side in
	// one batched query so the listing page can render
	// "Display Name (username)" and the admin-group label without an
	// N+1 round-trip from the client. Either may be omitted when the
	// referenced row is missing (deleted user, no admin group set).
	OwnerCard *database.UserCard  `json:"ownerCard,omitempty"`
	AdminCard *database.GroupCard `json:"adminCard,omitempty"`
	// CanEdit mirrors the PATCH gate: true iff the calling user is
	// the row's owner, a member of the row's admin group, or holds
	// server.collection_admin (admin implies it). Computed
	// server-side per row so the listing UI can hide edit affordances
	// for callers who would just 403 on save — no equivalent client-
	// side lookup is possible since membership requires a DB query.
	CanEdit bool `json:"canEdit"`
}

type GetCollectionRes struct {
	ID                 string                   `json:"id"`
	Name               string                   `json:"name"`
	Owner              string                   `json:"owner"`
	OwnerID            string                   `json:"ownerId"`
	AdminID            string                   `json:"adminId"`
	Description        string                   `json:"description"`
	Visibility         string                   `json:"visibility"`
	Namespace          string                   `json:"namespace"`
	EnableSharing      bool                     `json:"enableSharing"`
	ParentCollectionID string                   `json:"parentCollectionId,omitempty"`
	Members            []string                 `json:"members"`
	ACLs               []database.CollectionACL `json:"acls"`
	Metadata           map[string]string        `json:"metadata"`
	CreatedAt          time.Time                `json:"createdAt"`
	UpdatedAt          time.Time                `json:"updatedAt"`
	// CanEdit — same contract as ListCollectionRes.CanEdit. Lets the
	// edit page disable controls (or refuse to mount) when the caller
	// can read but not modify this row.
	CanEdit bool `json:"canEdit"`
}

// ownerUsernameFor resolves a collection's owner User.ID to the
// username the `owner` response field carries. The collections table
// no longer stores a username — it was an authorization fallback that
// survived ownership transfers and account deletions (issue #3753).
func ownerUsernameFor(cards map[string]database.UserCard, ownerID string) string {
	if c, ok := cards[ownerID]; ok {
		return c.Username
	}
	return ""
}

// collectionSummary renders a single freshly-written collection in the
// same shape the listing endpoint returns. The owner's username is
// looked up rather than read off the row and stays empty when there is
// no owner to resolve (e.g., a bearer-token caller with no user record).
// The caller is the owner on both create paths, so CanEdit is true by
// construction.
func collectionSummary(c database.Collection) ListCollectionRes {
	row := ListCollectionRes{
		ID:                 c.ID,
		Name:               c.Name,
		OwnerID:            c.OwnerID,
		AdminID:            c.AdminID,
		Description:        c.Description,
		Visibility:         string(c.Visibility),
		Namespace:          c.Namespace,
		EnableSharing:      c.EnableSharing,
		ParentCollectionID: c.ParentCollectionID,
		CreatedAt:          c.CreatedAt,
		UpdatedAt:          c.UpdatedAt,
		CanEdit:            true,
	}
	if c.OwnerID == "" {
		return row
	}
	if cards, err := database.GetUserCards(database.ServerDatabase, []string{c.OwnerID}); err == nil {
		if card, ok := cards[c.OwnerID]; ok {
			row.Owner = card.Username
			row.OwnerCard = &card
		}
	}
	return row
}

// ownerCardsFor batches the owner lookups for a set of collections.
func ownerCardsFor(colls []database.Collection) (map[string]database.UserCard, error) {
	ids := make([]string, 0, len(colls))
	for _, c := range colls {
		if c.OwnerID != "" {
			ids = append(ids, c.OwnerID)
		}
	}
	return database.GetUserCards(database.ServerDatabase, ids)
}

func handleListCollections(reqCtx context.Context, _ *struct{}) (*httpapi.Response[[]ListCollectionRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	// List collections doesn't target a specific collection, so pass empty string
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, "")
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get user from context: %v", err))
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	// Admin bypass: a system or collection admin gets global
	// visibility into every collection on the origin (matches the
	// management posture on update/delete). Non-admins keep the
	// existing public-or-ACL-granted scope.
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isAdmin = true
	}

	collections, err := database.ListCollections(database.ServerDatabase, user, userId, groups, isAdmin)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list collections: %v", err))
	}

	// Batch-resolve owner User.IDs → UserCard and admin Group.IDs →
	// GroupCard so the list page can render "Display Name (username)"
	// + admin-group labels without an N+1 round-trip per row.
	ownerIDs := make([]string, 0, len(collections))
	adminIDs := make([]string, 0, len(collections))
	for _, c := range collections {
		if c.OwnerID != "" {
			ownerIDs = append(ownerIDs, c.OwnerID)
		}
		if c.AdminID != "" {
			adminIDs = append(adminIDs, c.AdminID)
		}
	}
	ownerCards, err := database.GetUserCards(database.ServerDatabase, ownerIDs)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to resolve owner cards: %v", err))
	}
	adminCards, err := database.GetGroupCards(database.ServerDatabase, adminIDs)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to resolve admin-group cards: %v", err))
	}

	// One identity resolution for the whole listing — the per-row
	// canEdit check below is then in-memory.
	callerSubjects := database.ResolveCallerACLSubjects(database.ServerDatabase, user, userId, groups)

	res := make([]ListCollectionRes, 0)
	for _, collection := range collections {
		row := ListCollectionRes{
			ID:                 collection.ID,
			Name:               collection.Name,
			Owner:              ownerUsernameFor(ownerCards, collection.OwnerID),
			OwnerID:            collection.OwnerID,
			AdminID:            collection.AdminID,
			Description:        collection.Description,
			Visibility:         string(collection.Visibility),
			Namespace:          collection.Namespace,
			EnableSharing:      collection.EnableSharing,
			ParentCollectionID: collection.ParentCollectionID,
			CreatedAt:          collection.CreatedAt,
			UpdatedAt:          collection.UpdatedAt,
		}
		if uc, ok := ownerCards[collection.OwnerID]; ok {
			row.OwnerCard = &uc
		}
		if gc, ok := adminCards[collection.AdminID]; ok {
			row.AdminCard = &gc
		}
		// Mirror the PATCH gate (database.UpdateCollection): admin
		// scope holders pass unconditionally, otherwise the row's
		// owner / admin-group members can edit. The caller's identity
		// is resolved once above, so this is a pure in-memory check.
		row.CanEdit = isAdmin || callerSubjects.IsOwnerOrAdmin(&collection)
		res = append(res, row)
	}

	return httpapi.OK(res), nil
}

func handleCreateCollection(reqCtx context.Context, _ *struct{}) (*httpapi.Response[ListCollectionRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	// Collection create doesn't have a specific collection ID yet, so pass empty string
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Create, "")
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	// AUTHORIZATION: verifyTokenWithCollectionScope only AUTHENTICATES.
	// Web UI cookies all carry web_ui.access, so without this guard every
	// logged-in user could create a collection. Per the design contract,
	// creating a collection is server.collection_admin (or
	// server.admin, which transitively grants collection_admin); the
	// bearer-API-token path with an explicit collection.create scope
	// stays open for OA4MP / device-flow clients.
	if !hasExplicitBearerCollectionScope(ctx, token_scopes.Collection_Create) &&
		!callerIsCollectionAdmin(ctx) {
		return nil, httpapi.Error(http.StatusForbidden, "you must hold server.collection_admin (or server.admin) to create a collection")
	}

	var req CreateCollectionReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}

	if req.Name == "" || req.Namespace == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "A name and namespace for the collection are required")
	}

	// Canonicalize and reject scope-corrupting characters up front, then
	// use the cleaned value for BOTH the export-prefix check and
	// persistence. A collection namespace is later spliced verbatim into
	// storage.* token scopes; validating the raw form but storing a
	// different one would let a traversal ("/export/../../secret") pass
	// the prefix check and mint a scope outside the export.
	cleanedNamespace, err := database.CleanNamespacePath(req.Namespace)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid namespace: %v", err))
	}
	req.Namespace = cleanedNamespace

	// Validate that the namespace is *within* an exported prefix.
	// Collections aren't limited to top-level exports — operators
	// regularly want a collection rooted at a sub-path of a larger
	// namespace (e.g. an export of `/org/foo` with one collection at
	// `/org/foo/projectA` and another at `/org/foo/projectB/2026`).
	// We accept the request when the requested namespace equals OR is
	// a strict path-descendant of any exported prefix; the
	// "next character is /" guard prevents `/org/foo` from matching
	// `/org/foobar`.
	exports, err := server_utils.GetOriginExports()
	if err != nil {
		log.Errorf("Failed to get origin exports: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to validate namespace")
	}
	if !namespaceWithinExport(req.Namespace, exports) {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Namespace '%s' is not within a prefix exported by this origin", req.Namespace))
	}

	user, userId, _, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	visibility := database.Visibility(strings.ToLower(req.Visibility))
	if visibility != database.VisibilityPublic && visibility != database.VisibilityPrivate {
		return nil, httpapi.Error(http.StatusBadRequest, "A collection's visibility must be either 'private' or 'public'")
	}

	// `userId` (the User.ID slug) is the sole ownership handle. It may
	// be empty for bearer-token callers with no user record, in which
	// case the collection is manageable only through its admin group,
	// its ACLs, or an admin scope.
	coll, err := database.CreateCollectionWithMetadata(database.ServerDatabase, req.Name, req.Description, userId, req.Namespace, visibility, req.EnableSharing, req.Metadata)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create collection: %v", err))
	}

	// Echo the same shape the listing returns, so `owner` (the owner's
	// username, resolved from owner_id) is present on the created row
	// too — the collection itself stores only the ID.
	return httpapi.OK(collectionSummary(*coll)), nil
}

func handleUpdateCollection(reqCtx context.Context, _ *collectionIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	if collectionID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Collection ID is required")
	}

	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req UpdateCollectionReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	var visibility database.Visibility
	if req.Visibility != nil {
		v := database.Visibility(strings.ToLower(*req.Visibility))
		if v != database.VisibilityPublic && v != database.VisibilityPrivate {
			return nil, httpapi.Error(http.StatusBadRequest, "A collection's visibility must be either 'private' or 'public'")
		}
		visibility = v
	}

	var visPtr *database.Visibility
	if req.Visibility != nil {
		visPtr = &visibility
	}

	err = database.UpdateCollection(database.ServerDatabase, ctx.Param("id"), user, userId, groups, req.Name, req.Description, visPtr, req.OwnerID, req.AdminID, req.EnableSharing, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update collection: %v", err))
	}

	return &struct{}{}, nil
}

/*
func handleRemoveCollectionMembers(ctx *gin.Context) {
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access, token_scopes.Collection_Modify},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		ctx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}

	var req RemoveCollectionMembersReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid request body: %v", err),
		})
		return
	}

	user, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user from context",
		})
		return
	}

	isAdmin, _ := web_ui.CheckAdmin(user)

	err = database.RemoveCollectionMembers(database.ServerDatabase, ctx.Param("id"), req.Members, user, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "collection not found",
			})
		} else {
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Failed to remove collection members: %v", err),
			})
		}
		return
	}

	ctx.Status(http.StatusNoContent)
}

func handleRemoveCollectionMember(ctx *gin.Context) {
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access, token_scopes.Collection_Modify},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		ctx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}

	encodedObjectURL := ctx.Param("encoded_object_url")
	objectURL, err := url.PathUnescape(encodedObjectURL)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid encoded object URL: %v", err),
		})
		return
	}

	user, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user from context",
		})
		return
	}

	isAdmin, _ := web_ui.CheckAdmin(user)

	err = database.RemoveCollectionMembers(database.ServerDatabase, ctx.Param("id"), []string{objectURL}, user, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "collection not found",
			})
		} else {
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Failed to remove collection member: %v", err),
			})
		}
		return
	}

	ctx.Status(http.StatusNoContent)
}

func handleAddCollectionMembers(ctx *gin.Context) {
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access, token_scopes.Collection_Modify},
	}

	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		ctx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}

	var req AddCollectionMembersReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid request body: %v", err),
		})
		return
	}

	// validate the members are valid pelican URLs
	for _, member := range req.Members {
		if _, err := pelican_url.Parse(member, []pelican_url.ParseOption{}, []pelican_url.DiscoveryOption{}); err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Invalid member URL: %v", err),
			})
			return
		}
	}

	user, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user from context",
		})
		return
	}

	isAdmin, _ := web_ui.CheckAdmin(user)

	err = database.AddCollectionMembers(database.ServerDatabase, ctx.Param("id"), req.Members, user, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "collection not found",
			})
		} else {
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Failed to add collection members: %v", err),
			})
		}
		return
	}

	ctx.Status(http.StatusNoContent)
}

func handleListCollectionMembers(ctx *gin.Context) {
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access, token_scopes.Collection_Read},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		ctx.JSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    err.Error(),
		})
		return
	}

	user, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user from context",
		})
		return
	}

	sinceStr := ctx.Query("since")
	var since *time.Time
	if sinceStr != "" {
		t, err := time.Parse(time.RFC3339, sinceStr)
		if err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid 'since' timestamp format. Use ISO8601",
			})
			return
		}
		since = &t
	}

	limitStr := ctx.Query("limit")
	limit := 100 // default
	if limitStr != "" {
		l, err := strconv.Atoi(limitStr)
		if err != nil || l <= 0 {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid 'limit' parameter. Must be a positive integer",
			})
			return
		}
		if l > 1000 {
			limit = 1000 // max
		} else {
			limit = l
		}
	}

	members, err := database.GetCollectionMembers(database.ServerDatabase, ctx.Param("id"), user, groups, since, limit)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "collection not found",
			})
		} else {
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Failed to list collection members: %v", err),
			})
		}
		return
	}

	ctx.JSON(http.StatusOK, members)
}
*/

func handleGetCollectionMetadata(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[[]database.CollectionMetadata], error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	metadata, err := database.GetCollectionMetadata(database.ServerDatabase, ctx.Param("id"), user, userId, groups)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get collection metadata: %v", err))
	}

	return httpapi.OK(metadata), nil
}

func handlePutCollectionMetadata(reqCtx context.Context, _ *collectionMetadataKeyInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	key := ctx.Param("key")
	if key == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Metadata key is required")
	}

	var value string
	contentType := ctx.ContentType()
	if contentType == "application/json" {
		var mv MetadataValue
		if err := ctx.ShouldBindJSON(&mv); err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid JSON body: %v", err))
		}
		value = mv.Value
	} else {
		bodyBytes, err := io.ReadAll(ctx.Request.Body)
		if err != nil {
			return nil, httpapi.Error(http.StatusInternalServerError, "Failed to read request body")
		}
		value = string(bodyBytes)
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	err = database.UpsertCollectionMetadata(database.ServerDatabase, ctx.Param("id"), user, userId, groups, key, value, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to put collection metadata: %v", err))
	}

	return &struct{}{}, nil
}

func handleDeleteCollectionMetadata(reqCtx context.Context, _ *collectionMetadataKeyInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	key := ctx.Param("key")
	if key == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Metadata key is required")
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	err = database.DeleteCollectionMetadata(database.ServerDatabase, ctx.Param("id"), user, userId, groups, key, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to delete collection metadata: %v", err))
	}

	return &struct{}{}, nil
}

func handleGetCollection(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[GetCollectionRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	// Same admin bypass as list/update/delete: a collection admin can
	// open any collection's page; non-admins still pass through the
	// public/ACL filter inside GetCollection.
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isAdmin = true
	}

	coll, err := database.GetCollection(database.ServerDatabase, ctx.Param("id"), user, userId, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get collection: %v", err))
	}

	metadata := make(map[string]string)
	for _, meta := range coll.Metadata {
		metadata[meta.Key] = meta.Value
	}

	members := make([]string, 0)
	for _, member := range coll.Members {
		members = append(members, member.ObjectURL)
	}

	// ACL rows come back keyed on IDs; fill in the display fields
	// (subjectName / the legacy groupId spelling) so clients keep
	// rendering a human-readable target.
	if err := database.AnnotateACLSubjects(database.ServerDatabase, coll.ACLs); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to resolve ACL subjects: %v", err))
	}
	ownerCards, err := ownerCardsFor([]database.Collection{*coll})
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to resolve owner card: %v", err))
	}

	res := GetCollectionRes{
		ID:                 coll.ID,
		Name:               coll.Name,
		Owner:              ownerUsernameFor(ownerCards, coll.OwnerID),
		OwnerID:            coll.OwnerID,
		AdminID:            coll.AdminID,
		Description:        coll.Description,
		Visibility:         string(coll.Visibility),
		Namespace:          coll.Namespace,
		EnableSharing:      coll.EnableSharing,
		ParentCollectionID: coll.ParentCollectionID,
		Members:            members,
		ACLs:               coll.ACLs,
		Metadata:           metadata,
		CreatedAt:          coll.CreatedAt,
		UpdatedAt:          coll.UpdatedAt,
		// Same predicate as the listing: admin scope OR row-level
		// owner / admin-group membership. Surfaced so the edit page
		// can render read-only when the caller can see but not modify.
		CanEdit: isAdmin ||
			database.CallerIsCollectionOwnerOrAdmin(
				database.ServerDatabase,
				coll,
				user, userId, groups,
			),
	}
	return httpapi.OK(res), nil
}

func handleDeleteCollection(reqCtx context.Context, _ *collectionIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Delete, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get user from context: %v", err))
	}

	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	// we will use this check to determine if we can bypass the collection owner check
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	err = database.DeleteCollection(database.ServerDatabase, ctx.Param("id"), user, userId, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to delete collection: %v", err))
	}

	return &struct{}{}, nil
}

// handleListCollectionCandidateOwners drives the owner-picker on the
// edit page when the caller doesn't hold server.user_admin (and so
// can't list every user via /users). The set of candidates is the
// union of:
//
//   - The current owner.
//   - Members of the collection's admin group.
//   - Members of every group attached via a CollectionACL row.
//
// Output rows are UserCard ({id, username, displayName}) so callers
// never see more than the public-safe projection. Callers with
// server.user_admin should prefer the regular /users endpoint, which
// returns the full list — this endpoint is the fallback for
// not-quite-admin callers (collection owners, admin-group members,
// holders of server.collection_admin) who still need to pick a new
// owner from the people already adjacent to the collection.
//
// Authorization: same gate as PATCH on the collection — owner /
// admin-group / collection_admin pass; everyone else gets the
// generic 404 to match GetCollection's leak posture.
func handleListCollectionCandidateOwners(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[[]database.UserCard], error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	if collectionID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Collection ID is required")
	}

	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isCollectionAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	// Reuse GetCollection's authorization (owner / admin / ACL /
	// admin-bypass / public-visibility) so the candidate list is
	// only readable by callers who can already see the collection.
	coll, err := database.GetCollection(database.ServerDatabase, collectionID, user, userId, groups, isCollectionAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load collection: %v", err))
	}

	cards, err := database.CollectionCandidateOwners(database.ServerDatabase, coll)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to compute candidate owners: %v", err))
	}
	return httpapi.OK(cards), nil
}

// handleListCollectionShares returns the children of a collection —
// every row whose ParentCollectionID matches the supplied parent ID.
// Visibility filtering matches the main /collections listing: an
// admin-bypass returns every share, otherwise the result is the
// {public, owned, admin-group, ACL'd} union the caller could see in
// /collections directly. The caller must first pass the parent's
// read gate (we surface a "not found" the same way the rest of this
// surface does) so a stranger to the parent can't enumerate its
// shares.
func handleListCollectionShares(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[[]ListCollectionRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	parentID := ctx.Param("id")
	if parentID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Collection ID is required")
	}

	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, parentID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isAdmin = true
	}

	// Authorise on the parent first so a stranger can't enumerate.
	if _, err := database.GetCollection(database.ServerDatabase, parentID, user, userId, groups, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load parent: %v", err))
	}

	shares, err := database.ListCollectionShares(database.ServerDatabase, parentID, user, userId, groups, isAdmin)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list shares: %v", err))
	}

	shareSubjects := database.ResolveCallerACLSubjects(database.ServerDatabase, user, userId, groups)
	shareOwnerCards, err := ownerCardsFor(shares)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to resolve owner cards: %v", err))
	}

	out := make([]ListCollectionRes, 0, len(shares))
	for _, share := range shares {
		out = append(out, ListCollectionRes{
			ID:                 share.ID,
			Name:               share.Name,
			Owner:              ownerUsernameFor(shareOwnerCards, share.OwnerID),
			OwnerID:            share.OwnerID,
			AdminID:            share.AdminID,
			Description:        share.Description,
			Visibility:         string(share.Visibility),
			Namespace:          share.Namespace,
			EnableSharing:      share.EnableSharing,
			ParentCollectionID: share.ParentCollectionID,
			CreatedAt:          share.CreatedAt,
			UpdatedAt:          share.UpdatedAt,
			// CanEdit per row, same as the main listing.
			CanEdit: isAdmin || shareSubjects.IsOwnerOrAdmin(&share),
		})
	}
	return httpapi.OK(out), nil
}

// CreateShareReq is the body for POST /collections/:id/shares. The
// path parameter `:id` is the parent collection. Visibility defaults
// to private when omitted (we do not surface "public" shares — a
// share that bypasses its parent's ACLs entirely defeats the design's
// "delegate a subset" promise; if an operator wants a public dataset
// they can flip the parent's visibility).
type CreateShareReq struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Namespace   string `json:"namespace"`
	Visibility  string `json:"visibility"`
}

// handleCreateCollectionShare mints a share — a child Collection
// whose ParentCollectionID is the path's :id. Self-service: any
// caller with Collection_Read on the parent (per the parent's ACLs)
// can create one, provided:
//
//   - parent.EnableSharing == true (collection owner / admin opted in);
//   - the configured Origin storage backend is not multi-user
//     (Origin.Multiuser == false). The design explicitly excludes
//     multi-user backends because the data-plane impersonation hook
//     would have to switch the acting Unix UID, which the multiuser
//     filesystem mode cannot safely do.
//
// The new share's owner is the caller — NOT the parent's owner. At
// token-mint time (oa4mp/proxy.go) the share's effective scope set
// is intersected with the share owner's CURRENT access to the
// parent, so revocation propagates: removing the share owner from
// the parent's ACLs clamps any token they mint via the share.
func handleCreateCollectionShare(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[ListCollectionRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	parentID := ctx.Param("id")
	if parentID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Collection ID is required")
	}

	// Sharing is unsafe on multi-user backends — the design says the
	// data-plane impersonation must act as the share owner, and the
	// multiuser filesystem path can't safely re-target the acting
	// UID. Refuse up front; the rest of the share machinery (token
	// mint, ACL evaluation) doesn't need to be aware of this gate
	// because nothing reaches it without a row first.
	if param.Origin_Multiuser.GetBool() {
		return nil, httpapi.Error(http.StatusConflict, "Shares are not supported on multi-user origin backends")
	}

	// Authn (cookie or bearer with web_ui.access OR Collection_Read).
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, parentID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isAdmin = true
	}

	// Authz on the parent — must have at least Collection_Read.
	// GetCollection embeds the visibility/ACL check; a stranger
	// to the parent gets ErrRecordNotFound or ErrForbidden which we
	// flatten to a single 404 to match the rest of the surface.
	if _, err := database.GetCollection(database.ServerDatabase, parentID, user, userId, groups, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load parent: %v", err))
	}

	var req CreateShareReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}
	if req.Name == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "A name is required for the share")
	}
	visibility := database.Visibility(strings.ToLower(req.Visibility))
	if visibility == "" {
		visibility = database.VisibilityPrivate
	}
	if visibility != database.VisibilityPublic && visibility != database.VisibilityPrivate {
		return nil, httpapi.Error(http.StatusBadRequest, "A share's visibility must be 'public' or 'private'")
	}

	share, err := database.CreateShare(database.ServerDatabase, database.CreateShareReq{
		ParentCollectionID: parentID,
		Name:               req.Name,
		Description:        req.Description,
		Namespace:          req.Namespace,
		Visibility:         visibility,
		OwnerID:            userId,
	})
	if err != nil {
		switch {
		case errors.Is(err, database.ErrSharingDisabled):
			return nil, httpapi.Error(http.StatusConflict, "Sharing is not enabled on this collection")
		case errors.Is(err, gorm.ErrRecordNotFound):
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		default:
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Failed to create share: %v", err))
		}
	}
	return httpapi.OK(collectionSummary(*share)), nil
}

// CreateCollectionOwnershipInviteReq is the body for
// POST /collections/:id/ownership-invites. ExpiresIn is a Go
// duration string; an absent or empty value defaults to 7 days. The
// link is always single-use — there's no client-controllable
// IsSingleUse field, by design (ownership transfer is by definition
// one-shot).
type CreateCollectionOwnershipInviteReq struct {
	ExpiresIn string `json:"expiresIn,omitempty"`
}

// CreateCollectionOwnershipInviteRes is what we send back. Mirrors
// the existing group-invite shape so the frontend's existing
// "redeem-link displayer" components can consume it without a
// kind-specific adapter.
type CreateCollectionOwnershipInviteRes struct {
	ID          string    `json:"id"`
	InviteToken string    `json:"inviteToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
	IsSingleUse bool      `json:"isSingleUse"`
}

// handleCreateCollectionOwnershipInvite mints a single-use link that,
// when redeemed by an authenticated user, transfers ownership of the
// collection to that user. Authorization mirrors the PATCH-ownerId
// path: existing owner / admin-group member / server.collection_admin
// or admin holders pass; everyone else gets ErrForbidden (mapped
// to 404 to match the rest of the surface's leak posture).
func handleCreateCollectionOwnershipInvite(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[CreateCollectionOwnershipInviteRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	if collectionID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Collection ID is required")
	}
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}
	var req CreateCollectionOwnershipInviteReq
	if bindErr := ctx.ShouldBindJSON(&req); bindErr != nil && bindErr.Error() != "EOF" {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", bindErr))
	}
	expiry := 7 * 24 * time.Hour
	if req.ExpiresIn != "" {
		d, parseErr := time.ParseDuration(req.ExpiresIn)
		if parseErr != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid expiresIn (Go duration): %v", parseErr))
		}
		expiry = d
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isCollectionAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isCollectionAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isCollectionAdmin = true
	}
	authMethod, authMethodID := web_ui.CaptureAuthMethod(ctx)

	link, plaintext, err := database.CreateCollectionOwnershipInviteLink(
		database.ServerDatabase, collectionID, user, userId, groups,
		time.Now().Add(expiry), isCollectionAdmin, authMethod, authMethodID,
	)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to mint ownership invite: %v", err))
	}
	return httpapi.OK(CreateCollectionOwnershipInviteRes{
		ID:          link.ID,
		InviteToken: plaintext,
		ExpiresAt:   link.ExpiresAt,
		IsSingleUse: link.IsSingleUse,
	}), nil
}

func handleGetCollectionAcls(reqCtx context.Context, _ *collectionIDInput) (*httpapi.Response[[]database.CollectionACL], error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Read, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	// Same admin bypass as GetCollection: a system or collection
	// admin reading the ACL list of any collection they can see goes
	// through. Without this, opening the edit page (or expanding the
	// listing row) for a collection with no Modify-scope ACL would
	// return a misleading "collection not found" 404.
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin := false
	if a, _ := web_ui.CheckAdmin(identity); a {
		isAdmin = true
	} else if a, _ := web_ui.CheckCollectionAdmin(identity); a {
		isAdmin = true
	}

	acls, err := database.GetCollectionAcls(database.ServerDatabase, ctx.Param("id"), user, userId, groups, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get collection acls: %v", err))
	}

	return httpapi.OK(acls), nil
}

func handleGrantCollectionAcl(reqCtx context.Context, _ *collectionIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req GrantAclReq
	err = ctx.ShouldBindJSON(&req)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}
	aclTarget := req.resolvedACLTarget()
	expiresAt := req.resolvedExpiresAt()

	// An `authenticated` subject has an empty subject ID by design, so
	// the presence of subjectType is what makes that target complete.
	if (aclTarget == "" && req.SubjectType == "") || req.Role == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "groupId (or subjectType) and role are required")
	}

	role := database.AclRole(req.Role)
	// Per the user/group-design rewrite, ownership is now a property
	// of the Collection row itself (Owner = user, AdminID = group);
	// the AclRoleOwner row pattern is deprecated. New ACL grants are
	// limited to read/write — owner-equivalent authority comes from
	// the Owner / AdminID fields on the collection.
	if role != database.AclRoleRead && role != database.AclRoleWrite {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid role. Must be one of 'read' or 'write'. To make a user the owner, set the collection's owner field; to give a group full management rights, set the collection's admin group.")
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	// The two spaces have separate entry points, chosen by which fields
	// the caller populated — never by inspecting the string. `groupId`
	// is the name space; `subjectType` + `subjectId` is the ID space.
	if req.SubjectType != "" {
		err = database.GrantCollectionAclBySubject(database.ServerDatabase, ctx.Param("id"), user, userId, groups,
			database.ACLSubject{Type: database.ACLSubjectType(req.SubjectType), ID: req.SubjectID},
			role, expiresAt, isAdmin)
	} else {
		err = database.GrantCollectionAcl(database.ServerDatabase, ctx.Param("id"), user, userId, groups,
			database.ACLSubjectRef(aclTarget), role, expiresAt, isAdmin)
	}
	if err != nil {
		if errors.Is(err, database.ErrUnknownACLSubject) {
			// The target names no group and no user. ACL rows are keyed
			// on IDs, so there is nothing to store — tell the caller
			// rather than silently persisting a string that would match
			// whoever claims the name next.
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to grant collection acl: %v", err))
	}

	return &struct{}{}, nil
}

func handleRevokeCollectionAcl(reqCtx context.Context, _ *collectionIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	collectionID := ctx.Param("id")
	status, ok, err := verifyTokenWithCollectionScope(ctx, token_scopes.Collection_Modify, collectionID)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req RevokeAclReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid request body: %v", err))
	}

	aclTarget := req.resolvedACLTarget()
	// An `authenticated` subject has an empty subject ID by design, so
	// the presence of subjectType is what makes the target complete.
	if (aclTarget == "" && req.SubjectType == "") || req.Role == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "groupId (or subjectType) and role are required")
	}

	role := database.AclRole(req.Role)
	// Revoke tolerates AclRoleOwner because legacy rows minted before
	// the ownership-model rewrite still carry it; an admin needs to
	// be able to clear them. Grant is what gets locked down to
	// read/write.
	if role != database.AclRoleRead && role != database.AclRoleWrite && role != database.AclRoleOwner {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid role. Must be one of 'read', 'write', or 'owner' (legacy)")
	}

	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		// Written through Gin with no return, as before: execution continues.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Failed to get user from context: %v", err),
		})
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user from context")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckCollectionAdmin(identity)

	// As on the grant path, the space is chosen by which fields the
	// caller populated. The ID space is also the escape hatch for
	// clearing a grant whose group or user row is already gone.
	if req.SubjectType != "" {
		err = database.RevokeCollectionAclBySubject(database.ServerDatabase, ctx.Param("id"), user, userId, groups,
			database.ACLSubject{Type: database.ACLSubjectType(req.SubjectType), ID: req.SubjectID},
			role, isAdmin)
	} else {
		err = database.RevokeCollectionAcl(database.ServerDatabase, ctx.Param("id"), user, userId, groups,
			database.ACLSubjectRef(aclTarget), role, isAdmin)
	}
	if err != nil {
		if errors.Is(err, database.ErrUnknownACLSubject) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusNotFound, "collection not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to revoke collection acl: %v", err))
	}

	return &struct{}{}, nil
}
