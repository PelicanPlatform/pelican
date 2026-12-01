package web_ui

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

type CreateGroupReq struct {
	// Name is the machine-readable group identifier. Goes into policy
	// strings, admin-group lists, and ACL grants. Validated by
	// ValidateIdentifier.
	Name string `json:"name" doc:"Machine-readable group identifier used in policy strings. Required; validated by ValidateIdentifier and may not start with \"user-\""`
	// DisplayName is the human-friendly label rendered in the UI.
	// Optional; UIs typically fall back to Name when empty.
	DisplayName string `json:"displayName,omitempty" doc:"Optional human-readable label"`
	Description string `json:"description" doc:"Free-form description"`
	// CreatedForCollectionID ties the new group to a specific collection's
	// onboarding pass. Set by the collection-onboarding form so a later
	// ownership transfer of that collection cascades to its onboarded
	// groups; empty for standalone group creation.
	CreatedForCollectionID string `json:"createdForCollectionId,omitempty" doc:"ID of the collection whose onboarding created this group, so a later ownership transfer of that collection cascades to it"`
	// AuthTemplateEligible asks the server to mark this new group as
	// eligible to match Issuer.AuthorizationTemplates and the
	// Server.*AdminGroups config lists. Only an admin / user-admin
	// caller may set this to true — for everyone else the request
	// field is silently forced to false (the handler enforces this).
	AuthTemplateEligible bool `json:"authTemplateEligible,omitempty" doc:"Mark the group as eligible to match Issuer.AuthorizationTemplates and the Server.*AdminGroups lists. Honored only for system administrators and user administrators"`
}

// GroupView wraps a database.Group with resolved user/group summaries for
// owner, admin (when adminType=user), createdBy, and (when adminType=group)
// the admin group itself. The frontend renders these as
// "Display Name (username)" without needing follow-up lookups, and without
// requiring user-listing privileges.
type GroupView struct {
	database.Group
	OwnerUser     *database.UserCard  `json:"ownerUser,omitempty"`
	AdminUser     *database.UserCard  `json:"adminUser,omitempty"`
	AdminGroup    *database.GroupCard `json:"adminGroup,omitempty"`
	CreatedByUser *database.UserCard  `json:"createdByUser,omitempty"`
}

// enrichGroups resolves the user/group cards referenced by a slice of groups
// in two batched queries (one for users, one for admin groups), then folds
// the results back into a GroupView slice in the same order.
func enrichGroups(db *gorm.DB, groups []database.Group) ([]GroupView, error) {
	userIDSet := map[string]struct{}{}
	groupIDSet := map[string]struct{}{}
	for i := range groups {
		g := &groups[i]
		if g.OwnerID != "" {
			userIDSet[g.OwnerID] = struct{}{}
		}
		if g.CreatedBy != "" {
			userIDSet[g.CreatedBy] = struct{}{}
		}
		if g.AdminID != "" {
			switch g.AdminType {
			case database.AdminTypeUser:
				userIDSet[g.AdminID] = struct{}{}
			case database.AdminTypeGroup:
				groupIDSet[g.AdminID] = struct{}{}
			}
		}
	}
	userIDs := make([]string, 0, len(userIDSet))
	for id := range userIDSet {
		userIDs = append(userIDs, id)
	}
	groupIDs := make([]string, 0, len(groupIDSet))
	for id := range groupIDSet {
		groupIDs = append(groupIDs, id)
	}
	userCards, err := database.GetUserCards(db, userIDs)
	if err != nil {
		return nil, err
	}
	groupCards, err := database.GetGroupCards(db, groupIDs)
	if err != nil {
		return nil, err
	}
	views := make([]GroupView, len(groups))
	for i := range groups {
		g := groups[i]
		v := GroupView{Group: g}
		if c, ok := userCards[g.OwnerID]; ok {
			v.OwnerUser = &c
		}
		if c, ok := userCards[g.CreatedBy]; ok {
			v.CreatedByUser = &c
		}
		if g.AdminID != "" {
			switch g.AdminType {
			case database.AdminTypeUser:
				if c, ok := userCards[g.AdminID]; ok {
					v.AdminUser = &c
				}
			case database.AdminTypeGroup:
				if c, ok := groupCards[g.AdminID]; ok {
					v.AdminGroup = &c
				}
			}
		}
		views[i] = v
	}
	return views, nil
}

// enrichGroup is the single-group convenience wrapper around enrichGroups.
func enrichGroup(db *gorm.DB, g *database.Group) (*GroupView, error) {
	views, err := enrichGroups(db, []database.Group{*g})
	if err != nil {
		return nil, err
	}
	if len(views) == 0 {
		return nil, nil
	}
	// Members live on g, which is embedded; preserve them on the view.
	views[0].Members = g.Members
	return &views[0], nil
}

type AddGroupMemberReq struct {
	UserID string `json:"userId" doc:"ID of the user to add. Required"`
}

// UpdateGroupReq carries optional updates for PATCH /groups/:id.
//   - Name (machine identifier) may only be changed by a system admin.
//     Owners/group-admins attempting it get 403.
//   - DisplayName and Description are owner-editable.
type UpdateGroupReq struct {
	Name        *string `json:"name" doc:"New machine-readable name. Validated by ValidateIdentifier; system administrators only"`
	DisplayName *string `json:"displayName" doc:"New human-readable display name. Owner-editable"`
	Description *string `json:"description" doc:"New description. Owner-editable"`
	// AuthTemplateEligible may only be flipped by an admin or
	// user-admin (the database layer also enforces this). nil = no
	// change; &true / &false = explicit set.
	AuthTemplateEligible *bool `json:"authTemplateEligible" doc:"Change authorization-template eligibility. System administrators and user administrators only"`
}

type UpdateGroupOwnershipReq struct {
	OwnerID   *string             `json:"ownerId" doc:"New owner user ID"`
	AdminID   *string             `json:"adminId" doc:"Admin user or group ID"`
	AdminType *database.AdminType `json:"adminType" doc:"Whether adminId refers to a user or a group"`
}

type CreateInviteLinkReq struct {
	IsSingleUse bool   `json:"isSingleUse" doc:"Whether the invite link can only be used once"`
	ExpiresIn   string `json:"expiresIn" doc:"Optional Go duration string (e.g. \"168h\"). When empty, Server.GroupInviteLinkExpiration (168h fallback) applies"` // Duration string, e.g. "168h", "7d"
}

type RedeemInviteLinkReq struct {
	Token string `json:"token" doc:"The plaintext invite token. Required"`
}

// UpdateUserStatusReq is for the admin-only PUT /users/:id/status endpoint.
// Status flips an account between active and inactive — purely an
// authorization concern. Display name (a human label) used to ride along
// here; it now goes through PATCH /users/:id (admin) or PATCH /me (self),
// matching the user-record contract on database.User.
type UpdateUserStatusReq struct {
	Status *database.UserStatus `json:"status" doc:"New account status: \"active\" or \"inactive\". Required"`
}

type RecordAUPAgreementReq struct {
	Version string `json:"version" doc:"Version of the AUP being agreed to (the hash from GET /aup). Required"`
}

type AddUserIdentityReq struct {
	Sub    string `json:"sub" doc:"The sub claim from the identity provider. Required"`
	Issuer string `json:"issuer" doc:"The iss claim from the identity provider. Required"`
}

var listGroupsRoute = httpapi.Define[struct{}, httpapi.Response[[]GroupView]](huma.Operation{
	OperationID: "listGroups",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/groups",
	Tags:        []string{httpapi.TagGroups},
	Summary:     "List groups visible to the caller",
	Description: "System administrators and user administrators see every group. Everyone else sees the groups they own, administer or are a member of, plus existing groups their login asserts membership of (`wlcg.groups`).",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleListGroups(reqCtx context.Context, in *struct{}) (*httpapi.Response[[]GroupView], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, callerGroups, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := CheckAdmin(identity)
	isUserAdmin, _ := CheckUserAdmin(identity)

	// System admins AND user admins see every group; everyone else
	// sees the union of: groups they own/admin/are a member of in the
	// DB AND any groups the caller's login cookie asserts membership
	// of (wlcg.groups, sourced from the OIDC IdP or htpasswd bootstrap).
	// The latter are filtered to groups that actually exist in the DB
	// so non-existent names asserted by the IdP don't pollute the
	// listing. user_admin is included because the design contract
	// puts "manage non-admin users and unprivileged groups" under the
	// user_admin scope — they need to see what exists to manage it.
	var groups []database.Group
	if isAdmin || isUserAdmin {
		groups, err = database.ListGroups(database.ServerDatabase)
	} else {
		groups, err = database.ListGroupsVisibleToUser(database.ServerDatabase, userId, callerGroups)
	}
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list groups")
	}
	views, err := enrichGroups(database.ServerDatabase, groups)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to resolve group ownership details")
	}

	return httpapi.OK(views), nil
}

var getGroupRoute = httpapi.Define[groupIDInput, httpapi.Response[*GroupView]](huma.Operation{
	OperationID: "getGroup",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/groups/{id}",
	Tags:        []string{httpapi.TagGroups},
	Summary:     "Get a group by ID",
	Description: "Returns the group with its members and resolved owner/admin/creator summaries. Visible to system administrators and to the group's owner, admins and members; anyone else gets 404, so the existence of the group is not revealed.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleGetGroup(reqCtx context.Context, in *groupIDInput) (*httpapi.Response[*GroupView], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	group, err := database.GetGroupWithMembers(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get group: %v", err))
		}
	}

	// Restrict to callers who can see this group: system admin, owner, admin,
	// or member. Returning 404 (rather than 403) on visibility failure avoids
	// confirming the existence of groups the caller can't access.
	caller, callerID, callerGroups, err := GetUserGroups(ctx)
	if err != nil || callerID == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: caller,
		ID:       callerID,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	})
	if !database.CanSeeGroup(database.ServerDatabase, group, callerID, isAdmin, callerGroups) {
		return nil, httpapi.Error(http.StatusNotFound, "group not found")
	}

	view, err := enrichGroup(database.ServerDatabase, group)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to resolve group ownership details")
	}
	return httpapi.OK(view), nil
}

var createGroupRoute = httpapi.Define[struct{}, httpapi.Response[*database.Group]](huma.Operation{
	OperationID:   "createGroup",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/groups",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Create a new group",
	Description:   "Open to any authenticated user. `authTemplateEligible` is honored only for system administrators and user administrators; for everyone else it is silently forced to false.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[CreateGroupReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleCreateGroup(reqCtx context.Context, in *struct{}) (*httpapi.Response[*database.Group], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access}, // Or a new scope for group management
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req CreateGroupReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	if req.Name == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Group name is required")
	}

	caller, userId, callerGroups, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify group creator")
	}
	identity := UserIdentity{
		Username: caller,
		ID:       userId,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	// Group creation is open to any authenticated user — the design
	// (docs/user-group-design.md) calls this out so users can mint
	// groups for their own collection ACLs and shares without going
	// through an admin. The privileged twist is the
	// AuthTemplateEligible flag below: only an admin / user-admin can
	// flip a group into authz-template-eligible state, where its
	// name participates in Issuer.AuthorizationTemplates and the
	// Server.*AdminGroups matchers. Non-admin creators get
	// auth_template_eligible=false regardless of what the request
	// body says, so a self-named group can't gain authz authority.
	isAdmin, _ := CheckAdmin(identity)
	isUserAdmin, _ := CheckUserAdmin(identity)
	authTemplateEligible := req.AuthTemplateEligible
	if !isAdmin && !isUserAdmin {
		authTemplateEligible = false
	}

	authMethod, authMethodID := captureAuthMethod(ctx)
	group, err := database.CreateGroup(database.ServerDatabase, req.Name, req.DisplayName, req.Description, database.Creator{
		UserID:       userId,
		AuthMethod:   authMethod,
		AuthMethodID: authMethodID,
	}, req.CreatedForCollectionID, authTemplateEligible)
	if err != nil {
		if errors.Is(err, database.ErrReservedGroupPrefix) {
			return nil, httpapi.Error(http.StatusBadRequest, "Group name cannot start with 'user-'")
		}
		if errors.Is(err, database.ErrGroupNameConflict) {
			// The name belongs to a group this server's identity
			// provider asserts. Handing it to a local group would let
			// its members stand in for the provider's group in every
			// ACL keyed on it.
			return nil, httpapi.Error(http.StatusConflict, err.Error())
		}
		if errors.Is(err, database.ErrInvalidIdentifier) || errors.Is(err, database.ErrInvalidDisplayName) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create group: %v", err))
	}

	return httpapi.OK(group), nil
}

var updateGroupRoute = httpapi.Define[groupIDInput, struct{}](huma.Operation{
	OperationID:   "updateGroup",
	Method:        http.MethodPatch,
	Path:          "/api/v1.0/groups/{id}",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Update an existing group",
	Description:   "Authorization is split per the design contract: `name` (the machine-readable identifier used in policy strings) may be changed **only by a system administrator**; owners and group admins attempting it get 403. `displayName` and `description` are owner-editable. `authTemplateEligible` may only be changed by a system administrator or user administrator.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[UpdateGroupReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleUpdateGroup(reqCtx context.Context, in *groupIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	var req UpdateGroupReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify group updater")
	}
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := CheckAdmin(identity)
	isUserAdmin, _ := CheckUserAdmin(identity)

	if err := database.UpdateGroup(database.ServerDatabase, id, req.Name, req.DisplayName, req.Description, req.AuthTemplateEligible, userId, isAdmin, isUserAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to update this group")
		} else if errors.Is(err, database.ErrReservedGroupPrefix) {
			return nil, httpapi.Error(http.StatusBadRequest, "Group name cannot start with 'user-'")
		} else if errors.Is(err, database.ErrGroupNameConflict) {
			return nil, httpapi.Error(http.StatusConflict, err.Error())
		} else if errors.Is(err, database.ErrInvalidIdentifier) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update group: %v", err))
		}
	}

	return &struct{}{}, nil
}

var listGroupMembersRoute = httpapi.Define[groupIDInput, httpapi.Response[[]database.GroupMember]](huma.Operation{
	OperationID: "listGroupMembers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/groups/{id}/members",
	Tags:        []string{httpapi.TagGroups},
	Summary:     "List members of a group",
	Description: "Visible to the same callers as GET `/groups/{id}`; anyone else gets 404.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleListGroupMembers(reqCtx context.Context, in *groupIDInput) (*httpapi.Response[[]database.GroupMember], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	group, err := database.GetGroupWithMembers(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get group members: %v", err))
		}
	}

	caller, callerID, callerGroups, err := GetUserGroups(ctx)
	if err != nil || callerID == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: caller,
		ID:       callerID,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	})
	if !database.CanSeeGroup(database.ServerDatabase, group, callerID, isAdmin, callerGroups) {
		return nil, httpapi.Error(http.StatusNotFound, "group not found")
	}

	return httpapi.OK(group.Members), nil
}

var addGroupMemberRoute = httpapi.Define[groupIDInput, struct{}](huma.Operation{
	OperationID:   "addGroupMember",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/groups/{id}/members",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Add a member to a group",
	Description:   "Allowed for the group's owner or admins, and for system administrators.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[AddGroupMemberReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleAddGroupMember(reqCtx context.Context, in *groupIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access}, // Or a new scope for group management
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req AddGroupMemberReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	if req.UserID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user_id is required")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user adding member")
	}
	if userId == "" {
		return nil, httpapi.Error(http.StatusForbidden, "Unable to determine user identity for group management")
	}

	// Check if user is admin (allows bypassing ownership check)
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := CheckAdmin(identity)

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	err = database.AddGroupMember(database.ServerDatabase, id, req.UserID, userId, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to add members to this group")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to add group member: %v", err))
		}
	}

	return &struct{}{}, nil
}

// AddUserReq describes a user-create request. There are two flavors:
//
//   - Local user (username/password login): supply Username (and optionally
//     DisplayName). The user is created without a password; the admin then
//     mints a password-set invite (POST /users/:id/password-invite) and
//     hands the link to the user, who picks their own password. Admins
//     never see or set passwords directly — that's the whole point.
//   - External (OIDC) user: supply Username, Sub, and Issuer.
type AddUserReq struct {
	Username    string `json:"username" doc:"Machine-readable username. Required; validated by ValidateIdentifier"`
	Sub         string `json:"sub,omitempty" doc:"External (OIDC) flavor only: the sub claim from the user's identity provider. Must be supplied together with issuer"`
	Issuer      string `json:"issuer,omitempty" doc:"External (OIDC) flavor only: the iss claim from the user's identity provider"`
	DisplayName string `json:"displayName,omitempty" doc:"Optional human-readable label (local users only)"`
}

var addUserRoute = httpapi.Define[struct{}, httpapi.Response[*database.User]](huma.Operation{
	OperationID:   "addUser",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/users",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Create a new user",
	Description:   "Two flavors, decided by whether `sub`/`issuer` are supplied:\n\n* **Local user** (omit `sub`/`issuer`): created without a password. Administrators do not set passwords directly; to enable login, follow up with POST `/users/{id}/password-invite` and hand the invite link to the user. Requires `Server.ExternalWebUrl`.\n* **External (OIDC) user** (provide both `sub` and `issuer`): links the user record to an external identity provider for login.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[AddUserReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleAddUser(reqCtx context.Context, in *struct{}) (*httpapi.Response[*database.User], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access}, // Or a new scope for user management
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req AddUserReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	if req.Username == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Username is required")
	}

	// Capture the caller for the audit trail. Route is admin-walled so
	// callerID is always a real user; we derive auth method from the
	// request (cookie vs API token).
	_, callerID, _, idErr := GetUserGroups(ctx)
	if idErr != nil || callerID == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	authMethod, authMethodID := captureAuthMethod(ctx)
	creator := database.Creator{
		UserID:       callerID,
		AuthMethod:   authMethod,
		AuthMethodID: authMethodID,
	}

	// Local vs OIDC is decided purely by whether sub/issuer were supplied.
	// Local users are *always* created without a password — the admin then
	// mints a password-set invite separately so they never see the
	// password themselves.
	isLocal := req.Sub == "" && req.Issuer == ""

	var user *database.User
	if isLocal {
		localIssuer := param.Server_ExternalWebUrl.GetString()
		if localIssuer == "" {
			return nil, httpapi.Error(http.StatusInternalServerError, "Server.ExternalWebUrl is not configured; cannot create local users")
		}
		// Pass an empty password — the user will set their own via the
		// invite flow.
		user, err = database.CreateLocalUser(database.ServerDatabase, req.Username, req.DisplayName, localIssuer, creator)
	} else {
		if req.Sub == "" || req.Issuer == "" {
			return nil, httpapi.Error(http.StatusBadRequest, "Sub and issuer are required for external (OIDC) users")
		}
		user, err = database.CreateUser(database.ServerDatabase, req.Username, req.Sub, req.Issuer, creator)
	}
	if err != nil {
		if errors.Is(err, database.ErrInvalidIdentifier) || errors.Is(err, database.ErrInvalidDisplayName) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create user: %v", err))
	}

	// Returning the full user record (rather than just {id}) is convenient
	// for the admin UI: it can immediately follow up with a
	// POST /users/:id/password-invite call and show the resulting link.
	return httpapi.OK(user), nil
}

var removeGroupMemberRoute = httpapi.Define[groupMemberInput, struct{}](huma.Operation{
	OperationID:   "removeGroupMember",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/groups/{id}/members/{userId}",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Remove a member from a group",
	Description:   "Allowed for the group's owner or admins, and for system administrators. A membership asserted by the identity provider cannot be removed here and returns 409.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleRemoveGroupMember(reqCtx context.Context, in *groupMemberInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access}, // Or a new scope for group management
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	memberUserId := ctx.Param("userId")
	if memberUserId == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "userId path parameter is required")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user removing member")
	}
	if userId == "" {
		return nil, httpapi.Error(http.StatusForbidden, "Unable to determine user identity for group management")
	}

	// Check if user is admin (allows bypassing ownership check)
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := CheckAdmin(identity)

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	err = database.RemoveGroupMember(database.ServerDatabase, id, memberUserId, userId, isAdmin)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group or member not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to remove members from this group")
		} else if errors.Is(err, database.ErrMembershipNotLocal) {
			// Not a permission problem — no one, including an admin, can
			// remove a membership the identity provider keeps asserting.
			return nil, httpapi.Error(http.StatusConflict, err.Error()+"; remove them at the identity provider instead")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to remove group member: %v", err))
		}
	}

	return &struct{}{}, nil
}

var listUsersRoute = httpapi.Define[struct{}, httpapi.Response[[]database.User]](huma.Operation{
	OperationID: "listUsers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/users",
	Tags:        []string{httpapi.TagUsers},
	Summary:     "List all users",
	Description: "Returns every (non-deleted) user record.",
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleListUsers(reqCtx context.Context, in *struct{}) (*httpapi.Response[[]database.User], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	users, err := database.ListUsers(database.ServerDatabase)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list users")
	}

	return httpapi.OK(users), nil
}

var getUserRoute = httpapi.Define[userIDInput, httpapi.Response[*database.User]](huma.Operation{
	OperationID: "getUser",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/users/{id}",
	Tags:        []string{httpapi.TagUsers},
	Summary:     "Get a user by ID",
	Description: "For self-access use GET `/me` instead.",
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleGetUser(reqCtx context.Context, in *userIDInput) (*httpapi.Response[*database.User], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	user, err := database.GetUserByID(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get user: %v", err))
		}
	}

	return httpapi.OK(user), nil
}

type UpdateUserReq struct {
	// Per the user-record contract (see comment on database.User):
	//   - Username is the authorization handle; admin-only renames go here.
	//   - DisplayName is a human label; admins can override one as a courtesy
	//     even though users normally edit their own via PATCH /me.
	//   - Sub/Issuer are linked OIDC identities; managed via
	//     /users/:id/identities, never directly here.
	Username    *string `json:"username" doc:"New machine-readable username. Validated by ValidateIdentifier"`
	DisplayName *string `json:"displayName" doc:"New human-readable display name"`
	// GroupAdminRuledOut records that a full administrator has checked
	// and this account does not hold an administrative group. It exists
	// because that state is otherwise only reached by the account
	// signing in, so under an external group source an account that
	// never signs in again can never be acted on by a user-admin.
	//
	// Only `true` is accepted, and only from a full system admin. It
	// cannot clear the latch on an account already observed holding an
	// administrative group; see database.RuleOutGroupAdmin.
	GroupAdminRuledOut *bool `json:"groupAdminRuledOut" doc:"Record that a system administrator has checked this account does not hold an administrative group. Only true is accepted, and only from a system administrator"`
}

var updateUserRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "updateUser",
	Method:        http.MethodPatch,
	Path:          "/api/v1.0/users/{id}",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Update an existing user",
	Description:   "Only `username`, `displayName` and `groupAdminRuledOut` are mutable here; at least one must be set. The primary OIDC identity (`sub`, `issuer`) is managed via `/users/{id}/identities`; a username rename of a local-issuer account also rotates the primary `sub` so password login keeps working.\n\n`username` and `displayName` accept a user administrator, except on an account that must be treated as a system administrator (403). `groupAdminRuledOut` requires a system administrator and may only be set to true; it returns 409 for an account already observed holding an administrative group.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[UpdateUserReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleUpdateUser(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	var req UpdateUserReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}
	if req.Username == nil && req.DisplayName == nil && req.GroupAdminRuledOut == nil {
		return nil, httpapi.Error(http.StatusBadRequest, "request must specify at least one of: username, displayName, groupAdminRuledOut")
	}
	if req.GroupAdminRuledOut != nil && !*req.GroupAdminRuledOut {
		// Un-ruling-out would only ever restrict the caller, and
		// accepting it would imply the reverse is possible too.
		return nil, httpapi.Error(http.StatusBadRequest, "groupAdminRuledOut may only be set to true")
	}

	// Route-level UserAdminAuthHandler clears either admin or
	// user_admin. Per the design contract, a user-admin must NOT be
	// able to rename or relabel a system admin (otherwise they could
	// kick a system admin off their own account by renaming them out
	// of Server.UIAdminUsers). System admins keep full access.
	user, userId, groups, idErr := GetUserGroups(ctx)
	if idErr != nil || userId == "" || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isSystemAdmin, _ := CheckAdmin(identity)
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isSystemAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot modify this account: "+why)
	}

	// Ensure the user exists so we can return 404 for unknown IDs.
	if _, err := database.GetUserByID(database.ServerDatabase, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update user: %v", err))
		}
	}

	if req.Username != nil {
		// RenameUser keeps the local-issuer invariant intact (sub == username
		// for locally-authenticated accounts) so password login keeps
		// working after the rename. OIDC accounts have their sub left alone.
		localIssuer := param.Server_ExternalWebUrl.GetString()
		if err := database.RenameUser(database.ServerDatabase, id, *req.Username, localIssuer); err != nil {
			if errors.Is(err, database.ErrInvalidIdentifier) {
				return nil, httpapi.Error(http.StatusBadRequest, err.Error())
			}
			msg := err.Error()
			if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "user shares either username or (sub and iss) with another") {
				return nil, httpapi.Error(http.StatusBadRequest, msg)
			} else {
				return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update user: %v", err))
			}
		}
	}
	if req.GroupAdminRuledOut != nil {
		// System admin only. A user-admin recording "this account is
		// not an administrator" would be changing something about an
		// account that might outrank it.
		if !isSystemAdmin {
			return nil, httpapi.Error(http.StatusForbidden, "only a system administrator may record that an account is not an administrator")
		}
		if err := database.RuleOutGroupAdmin(database.ServerDatabase, id); err != nil {
			if errors.Is(err, database.ErrGroupAdminLatched) {
				return nil, httpapi.Error(http.StatusConflict, "this account has been observed holding an administrative group and cannot be "+
					"marked otherwise; remove it from that group at the identity provider first")
			}
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update administrator status: %v", err))
		}
	}
	if req.DisplayName != nil {
		if err := database.UpdateUserDisplayName(database.ServerDatabase, id, *req.DisplayName); err != nil {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update display name: %v", err))
		}
	}

	return &struct{}{}, nil
}

var deleteGroupRoute = httpapi.Define[groupIDInput, struct{}](huma.Operation{
	OperationID:   "deleteGroup",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/groups/{id}",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Delete a group",
	Description:   "Only the group's owner or a system administrator can delete the group. A group named in the server's authority configuration (for example `Server.AdminGroups`) cannot be deleted by anyone and returns 409.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleDeleteGroup(reqCtx context.Context, in *groupIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify group deleter")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	})

	if err := database.DeleteGroup(database.ServerDatabase, id, userId, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else if errors.Is(err, database.ErrConfiguredAuthorityGroup) {
			// Not a permissions problem — a full administrator is
			// refused too — so the remedy travels with the message
			// rather than being flattened into a generic 403.
			return nil, httpapi.Error(http.StatusConflict, err.Error())
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to delete this group")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to delete group: %v", err))
		}
	}

	return &struct{}{}, nil
}

var deleteUserRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "deleteUser",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/users/{id}",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Delete a user (soft delete)",
	Description:   "Soft-deletes the row (sets `deleted_at`) so historical references remain resolvable; the user's group memberships are dropped at the same time. User administrators cannot delete an account that must be treated as a system administrator.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleDeleteUser(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user deleter")
	}
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}

	// Allow system admins or user admins
	isAdmin, _ := CheckAdmin(identity)
	isUserAdmin, _ := CheckUserAdmin(identity)
	if !isAdmin && !isUserAdmin {
		return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to delete users")
	}

	// User admins cannot delete system admin users
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot delete this account: "+why)
	}

	if err := database.DeleteUser(database.ServerDatabase, id, userId, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to delete this user")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to delete user: %v", err))
		}
	}

	return &struct{}{}, nil
}

// --- Group Ownership Handlers ---

var updateGroupOwnershipRoute = httpapi.Define[groupIDInput, struct{}](huma.Operation{
	OperationID:   "updateGroupOwnership",
	Method:        http.MethodPut,
	Path:          "/api/v1.0/groups/{id}/ownership",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Update group ownership settings",
	Description:   "Only the group owner or a system administrator can change ownership settings.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[UpdateGroupOwnershipReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleUpdateGroupOwnership(reqCtx context.Context, in *groupIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	var req UpdateGroupOwnershipReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" || user == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	})

	if err := database.UpdateGroupOwnership(database.ServerDatabase, id, req.OwnerID, req.AdminID, req.AdminType, userId, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "only the group owner can change ownership settings")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update group ownership: %v", err))
		}
	}

	return &struct{}{}, nil
}

// --- Group Invite Link Handlers ---

var createGroupInviteLinkRoute = httpapi.Define[groupIDInput, httpapi.Response[InviteLinkCreatedResponse]](huma.Operation{
	OperationID:   "createGroupInviteLink",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/groups/{id}/invites",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Create an invite link for a group",
	Description:   "Only the group owner or admin can create invite links. The plaintext token is in `inviteToken` of the response and is shown only once. When `expiresIn` is empty, `Server.GroupInviteLinkExpiration` (168h fallback) applies.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[CreateInviteLinkReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleCreateGroupInviteLink(reqCtx context.Context, in *groupIDInput) (*httpapi.Response[InviteLinkCreatedResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	groupID := ctx.Param("id")
	if groupID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	var req CreateInviteLinkReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	// Default expiration from config (duration string)
	var expDuration time.Duration
	if req.ExpiresIn != "" {
		parsed, parseErr := time.ParseDuration(req.ExpiresIn)
		if parseErr != nil {
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid expiresIn duration format (e.g. '168h', '24h')")
		}
		expDuration = parsed
	} else {
		expDuration = param.Server_GroupInviteLinkExpiration.GetDuration()
		if expDuration <= 0 {
			expDuration = 168 * time.Hour // 7 days
		}
	}
	expiresAt := time.Now().Add(expDuration)

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	})

	authMethod, authMethodID := captureAuthMethod(ctx)
	link, plainToken, err := database.CreateGroupInviteLink(database.ServerDatabase, groupID, userId, expiresAt, req.IsSingleUse, isAdmin, authMethod, authMethodID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to create invite links for this group")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create invite link: %v", err))
		}
	}

	// Return the link metadata along with the plaintext token (shown only once)
	return httpapi.OK(InviteLinkCreatedResponse{
		GroupInviteLink: *link,
		InviteToken:     plainToken,
	}), nil
}

var listGroupInviteLinksRoute = httpapi.Define[groupIDInput, httpapi.Response[[]InviteLinkView]](huma.Operation{
	OperationID: "listGroupInviteLinks",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/groups/{id}/invites",
	Tags:        []string{httpapi.TagGroups},
	Summary:     "List invite links for a group",
	Description: "Only the group's owner or admins, or a system administrator, may list invite links. Plaintext tokens are never included.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleListGroupInviteLinks(reqCtx context.Context, in *groupIDInput) (*httpapi.Response[[]InviteLinkView], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	groupID := ctx.Param("id")
	if groupID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}

	// Invite links are sensitive (their existence is itself an invitation
	// signal); only owners/admins can list them, never plain members.
	caller, callerID, callerGroups, err := GetUserGroups(ctx)
	if err != nil || callerID == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: caller,
		ID:       callerID,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	})
	group, err := database.GetGroupWithMembers(database.ServerDatabase, groupID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "group not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load group: %v", err))
	}
	if !database.CanManageGroup(database.ServerDatabase, group, callerID, isAdmin) {
		return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to view this group's invite links")
	}

	links, err := database.ListGroupInviteLinks(database.ServerDatabase, groupID)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list invite links: %v", err))
	}

	// Resolve redeemed-by user IDs to lightweight cards in a single
	// batched query so the UI can render a user pill ("Display Name
	// (username)") instead of an opaque ID. Same pattern as
	// enrichGroups for owner/admin/createdBy.
	views := enrichInviteLinks(database.ServerDatabase, links)
	return httpapi.OK(views), nil
}

// InviteLinkView wraps a GroupInviteLink with a resolved RedeemedByUser
// summary. Embedding the card avoids a follow-up GET /users/:id call
// (which most callers don't have permission for) and lets the UI render
// the same UserPill component used elsewhere.
type InviteLinkView struct {
	database.GroupInviteLink
	RedeemedByUser *database.UserCard `json:"redeemedByUser,omitempty"`
}

// enrichInviteLinks attaches a UserCard for the RedeemedBy user of each
// link in a single round-trip. Links with no redemption (RedeemedBy
// empty) carry a nil card. Errors during card lookup are non-fatal:
// the caller still gets the link rows, just without the user pill.
func enrichInviteLinks(db *gorm.DB, links []database.GroupInviteLink) []InviteLinkView {
	idSet := map[string]struct{}{}
	for _, l := range links {
		if l.RedeemedBy != "" {
			idSet[l.RedeemedBy] = struct{}{}
		}
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	cards, _ := database.GetUserCards(db, ids)
	views := make([]InviteLinkView, len(links))
	for i, l := range links {
		v := InviteLinkView{GroupInviteLink: l}
		if l.RedeemedBy != "" {
			if c, ok := cards[l.RedeemedBy]; ok {
				v.RedeemedByUser = &c
			}
		}
		views[i] = v
	}
	return views
}

var revokeGroupInviteLinkRoute = httpapi.Define[groupInviteLinkInput, struct{}](huma.Operation{
	OperationID:   "revokeGroupInviteLink",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/groups/{id}/invites/{linkId}",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Revoke an invite link",
	Description:   "Only the group owner or admin can revoke invite links. The link is identified by `linkId` alone.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleRevokeGroupInviteLink(reqCtx context.Context, in *groupInviteLinkInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	linkID := ctx.Param("linkId")
	if linkID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "invite link id is required")
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	})

	if err := database.RevokeGroupInviteLink(database.ServerDatabase, linkID, userId, isAdmin); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "invite link not found")
		} else if errors.Is(err, database.ErrForbidden) {
			return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to revoke this invite link")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to revoke invite link: %v", err))
		}
	}

	return &struct{}{}, nil
}

var redeemGroupInviteLinkRoute = httpapi.Define[struct{}, httpapi.Response[GroupInviteRedeemResponse]](huma.Operation{
	OperationID: "redeemGroupInviteLink",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/invites/redeem",
	Tags:        []string{httpapi.TagGroups},
	Summary:     "Redeem an invite link to join a group",
	Description: "Uses an invite token to add the authenticated user to the group. A user-onboarding invite (one with no group) instead activates the caller's account; its response has no `groupId`. The caller must have accepted the current AUP.",
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[RedeemInviteLinkReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleRedeemGroupInviteLink(reqCtx context.Context, in *struct{}) (*httpapi.Response[GroupInviteRedeemResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	var req RedeemInviteLinkReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Token == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "invite token is required")
	}

	_, userId, _, err := GetUserGroups(ctx)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}

	// Extract OIDC identity from context for auto-creation
	var sub, issuer, username string
	if v, exists := ctx.Get("OIDCSub"); exists {
		sub, _ = v.(string)
	}
	if v, exists := ctx.Get("OIDCIss"); exists {
		issuer, _ = v.(string)
	}

	// Use the authenticated user's display name as the username for auto-creation
	if user, exists := ctx.Get("User"); exists {
		if userStr, ok := user.(string); ok && userStr != "" {
			username = userStr
		}
	}
	// If username is still empty, derive from sub
	if username == "" && sub != "" {
		username = sub
	}

	groupID, _, err := database.RedeemGroupInviteLink(database.ServerDatabase, req.Token, userId, sub, issuer, username)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "invite link not found")
		} else {
			log.Warningf("Failed to redeem invite link: %v", err)
			return nil, httpapi.Error(http.StatusBadRequest, "Failed to redeem invite link")
		}
	}

	// Resolve group name for the response so the UI can deep-link without a
	// follow-up call. groupID is empty for user-onboarding invites.
	resp := GroupInviteRedeemResponse{
		Status:  server_structs.RespOK,
		Message: "Successfully joined the group",
	}
	if groupID != "" {
		if grp, err := database.GetGroupWithMembers(database.ServerDatabase, groupID); err == nil {
			resp.GroupID = &grp.ID
			resp.GroupName = &grp.Name
		} else {
			resp.GroupID = &groupID
		}
	} else {
		resp.Message = "Invite redeemed; your account is now active."
	}
	return httpapi.OK(resp), nil
}

var redeemCollectionOwnershipInviteRoute = httpapi.Define[struct{}, httpapi.Response[CollectionOwnershipRedeemResponse]](huma.Operation{
	OperationID: "redeemCollectionOwnershipInvite",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/invites/redeem/collection-ownership",
	Tags:        []string{httpapi.TagInvites},
	Summary:     "Redeem a collection-ownership invite",
	Description: "Consumes a single-use ownership-transfer invite: the authenticated caller becomes the new owner of the referenced collection, and the previous owner loses ownership at the same moment. ACL grants and admin-group settings are unchanged. AUP acceptance is not required.",
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[RedeemInviteLinkReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

// handleRedeemCollectionOwnershipInvite consumes a single-use
// ownership-transfer invite link, swapping the collection's
// OwnerID / Owner fields to the authenticated caller. Single-use is
// enforced inside the DB helper; the redeem path here just maps the
// caller's identity to the redeemer and translates errors. The
// caller MUST be authenticated — anonymous redemption would let
// link-holders make ANYBODY the owner; we record the caller's
// User.ID specifically so the audit trail names a real account.
func handleRedeemCollectionOwnershipInvite(reqCtx context.Context, in *struct{}) (*httpapi.Response[CollectionOwnershipRedeemResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}
	var req RedeemInviteLinkReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Token == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "invite token is required")
	}
	_, userId, _, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	collectionID, prevOwner, err := database.RedeemCollectionOwnershipInviteLink(database.ServerDatabase, req.Token, userId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "invite link not found")
		} else {
			log.Warningf("Failed to redeem ownership invite link: %v", err)
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Failed to redeem invite link: %v", err))
		}
	}
	return httpapi.OK(CollectionOwnershipRedeemResponse{
		Status:          server_structs.RespOK,
		Message:         "Ownership transferred to you.",
		CollectionID:    collectionID,
		PreviousOwnerID: prevOwner,
	}), nil
}

var redeemRegistrationOwnershipInviteRoute = httpapi.Define[struct{}, httpapi.Response[RegistrationOwnershipRedeemResponse]](huma.Operation{
	OperationID: "redeemRegistrationOwnershipInvite",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/invites/redeem/registration-ownership",
	Tags:        []string{httpapi.TagInvites},
	Summary:     "Redeem a registration-ownership invite",
	Description: "Consumes a single-use ownership-transfer invite: the authenticated caller becomes the owner of the referenced registry registration. The previous owner, if any, loses ownership at the same moment. AUP acceptance is not required.",
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[RedeemInviteLinkReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

// handleRedeemRegistrationOwnershipInvite consumes a single-use
// ownership-transfer invite for a registry registration, recording the
// authenticated caller's Pelican User.ID as the registration's owner.
// Single-use is enforced inside the DB helper; the caller MUST be
// authenticated — anonymous redemption would let link-holders make
// ANYBODY the owner; we record the caller's User.ID specifically so
// the registration names a real account.
func handleRedeemRegistrationOwnershipInvite(reqCtx context.Context, in *struct{}) (*httpapi.Response[RegistrationOwnershipRedeemResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}
	var req RedeemInviteLinkReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Token == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "invite token is required")
	}
	_, userId, _, err := GetUserGroups(ctx)
	if err != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	registrationID, prefix, err := database.RedeemRegistrationOwnershipInviteLink(database.ServerDatabase, req.Token, userId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "invite link not found")
		} else {
			// The helper's errors name the actual obstacle (link already
			// redeemed, registration gone, account inactive); pass them on so
			// the caller can tell what to do next.
			log.Warningf("Failed to redeem registration ownership invite link: %v", err)
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Failed to redeem invite link: %v", err))
		}
	}
	return httpapi.OK(RegistrationOwnershipRedeemResponse{
		Status:             server_structs.RespOK,
		Message:            "Registration ownership transferred to you.",
		RegistrationID:     registrationID,
		RegistrationPrefix: prefix,
	}), nil
}

// --- User Status / AUP Handlers ---

var updateUserStatusRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "updateUserStatus",
	Method:        http.MethodPut,
	Path:          "/api/v1.0/users/{id}/status",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Update user status (active/inactive)",
	Description:   "Toggles a user's account status. Display names are changed through PATCH `/users/{id}` (admin) or PATCH `/me` (self). User administrators cannot change the status of an account that must be treated as a system administrator.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[UpdateUserStatusReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleUpdateUserStatus(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	// Require user admin or system admin privileges
	user, userId, groups, verifyErr := GetUserGroups(ctx)
	if verifyErr != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}
	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isUserAdmin, msg := CheckUserAdmin(identity)
	if !isUserAdmin {
		return nil, httpapi.Error(http.StatusForbidden, msg)
	}

	// User admins cannot modify system admin users (only system admins can)
	isSystemAdmin, _ := CheckAdmin(identity)
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isSystemAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot modify this account: "+why)
	}

	var req UpdateUserStatusReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	if req.Status == nil {
		return nil, httpapi.Error(http.StatusBadRequest, "status is required (use PATCH /users/:id or /me to change display name)")
	}
	if *req.Status != database.UserStatusActive && *req.Status != database.UserStatusInactive {
		return nil, httpapi.Error(http.StatusBadRequest, "status must be 'active' or 'inactive'")
	}
	if err := database.UpdateUserStatus(database.ServerDatabase, id, *req.Status); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update user status: %v", err))
	}

	return &struct{}{}, nil
}

var recordAUPAgreementRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "recordUserAUPAgreement",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/users/{id}/aup",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Record AUP agreement (admin)",
	Description:   "Records that a user agreed to a specific AUP version. Self-service equivalent: POST `/me/aup`.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[RecordAUPAgreementReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleRecordAUPAgreement(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	var req RecordAUPAgreementReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Version == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "AUP version is required")
	}

	if err := database.RecordAUPAgreement(database.ServerDatabase, id, req.Version); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to record AUP agreement: %v", err))
	}

	return &struct{}{}, nil
}

var clearAUPAgreementRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "clearUserAUPAgreement",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/users/{id}/aup",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Clear a user's recorded AUP acceptance (admin)",
	Description:   "Wipes a user's recorded AUP acceptance so their next page load routes them through the AUP-acceptance workflow. Use this to force one user back through the workflow without rotating the active AUP itself. User administrators cannot clear a system administrator's acceptance.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// handleClearAUPAgreement wipes a user's recorded AUP acceptance.
// Admin tooling for an operator who needs to force one user back
// through the AUP workflow (e.g. they signed under duress, or their
// account was suspected to be compromised between signing and now).
// Distinct from rotating the active AUP itself, which forces every
// user on the server to re-accept.
//
// Authorization mirrors the rest of /users/* (admin-walled at the
// route level); for parity with handleClearUserPassword we ALSO
// refuse the operation when the target is a system admin and the
// caller is only a user-admin, so a user-admin can't lock a system
// admin out of the system by repeatedly clearing their AUP.
func handleClearAUPAgreement(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	caller, callerID, callerGroups, err := GetUserGroups(ctx)
	if err != nil || callerID == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify caller")
	}
	identity := UserIdentity{
		Username: caller,
		ID:       callerID,
		Groups:   callerGroups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := CheckAdmin(identity)
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot clear this account's AUP acceptance: "+why)
	}

	if err := database.ClearAUPAgreement(database.ServerDatabase, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to clear AUP agreement: %v", err))
	}
	return &struct{}{}, nil
}

// --- User Identity Handlers ---

var listUserIdentitiesRoute = httpapi.Define[userIDInput, httpapi.Response[[]database.UserIdentity]](huma.Operation{
	OperationID: "listUserIdentities",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/users/{id}/identities",
	Tags:        []string{httpapi.TagUsers},
	Summary:     "List user secondary identities (admin)",
	Description: "Returns the user's secondary OIDC identities (rows in `user_identities`). The primary identity is on the user record itself; read it via GET `/users/{id}`. Self-service equivalent: GET `/me/identities`.",
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

func handleListUserIdentities(reqCtx context.Context, in *userIDInput) (*httpapi.Response[[]database.UserIdentity], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	identities, err := database.ListUserIdentities(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list identities: %v", err))
	}

	return httpapi.OK(identities), nil
}

var addUserIdentityRoute = httpapi.Define[userIDInput, httpapi.Response[*database.UserIdentity]](huma.Operation{
	OperationID:   "addUserIdentity",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/users/{id}/identities",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Add a secondary identity to a user (system admin only)",
	Description:   "System administrators only. Associates a new OIDC identity with a user; returns 409 if the identity is already associated with a user.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.AdminRequired(),
	httpapi.RequestBody[AddUserIdentityReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

func handleAddUserIdentity(reqCtx context.Context, in *userIDInput) (*httpapi.Response[*database.UserIdentity], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}

	var req AddUserIdentityReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	if req.Sub == "" || req.Issuer == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "sub and issuer are required")
	}

	identity, err := database.CreateUserIdentity(database.ServerDatabase, id, req.Sub, req.Issuer)
	if err != nil {
		if strings.Contains(err.Error(), "already associated") {
			return nil, httpapi.Error(http.StatusConflict, err.Error())
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to add identity: %v", err))
		}
	}

	return httpapi.OK(identity), nil
}

var deleteUserIdentityRoute = httpapi.Define[userIdentityInput, struct{}](huma.Operation{
	OperationID:   "deleteUserIdentity",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/users/{id}/identities/{identityId}",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Remove a secondary identity from a user (system admin only)",
	Description:   "System administrators only. Removes a row from `user_identities`. The user's primary identity is not removable through this endpoint.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

func handleDeleteUserIdentity(reqCtx context.Context, in *userIdentityInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	userID := ctx.Param("id")
	identityID := ctx.Param("identityId")
	if userID == "" || identityID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id and identity id are required")
	}

	if err := database.DeleteUserIdentity(database.ServerDatabase, identityID, userID); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "identity not found")
		} else {
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to delete identity: %v", err))
		}
	}

	return &struct{}{}, nil
}

var createUserOnboardingInviteRoute = httpapi.Define[struct{}, httpapi.Response[InviteLinkCreatedResponse]](huma.Operation{
	OperationID:   "createUserOnboardingInvite",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/invites/onboarding",
	Tags:          []string{httpapi.TagGroups},
	Summary:       "Create a user-onboarding invite link",
	Description:   "Creates an invite link that onboards users without adding them to a group. The plaintext token is in `inviteToken` and is shown only once.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[CreateInviteLinkReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleCreateUserOnboardingInvite creates an invite link for onboarding users
// without adding them to a specific group. Only user admins or system admins can use this.
func handleCreateUserOnboardingInvite(reqCtx context.Context, in *struct{}) (*httpapi.Response[InviteLinkCreatedResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	authOption := token.AuthOption{
		Sources: []token.TokenSource{token.Cookie, token.Header},
		Issuers: []token.TokenIssuer{token.LocalIssuer, token.APITokenIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.WebUi_Access},
	}
	status, ok, err := token.Verify(ctx, authOption)
	if !ok {
		return nil, httpapi.Error(status, err.Error())
	}

	user, userId, groups, verifyErr := GetUserGroups(ctx)
	if verifyErr != nil || userId == "" {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to identify user")
	}

	identity := UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isUserAdmin, msg := CheckUserAdmin(identity)
	if !isUserAdmin {
		return nil, httpapi.Error(http.StatusForbidden, msg)
	}

	var req CreateInviteLinkReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}

	var expDuration time.Duration
	if req.ExpiresIn != "" {
		parsed, parseErr := time.ParseDuration(req.ExpiresIn)
		if parseErr != nil {
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid expiresIn duration format (e.g. '168h', '24h')")
		}
		expDuration = parsed
	} else {
		expDuration = param.Server_GroupInviteLinkExpiration.GetDuration()
		if expDuration <= 0 {
			expDuration = 168 * time.Hour
		}
	}
	expiresAt := time.Now().Add(expDuration)

	authMethod, authMethodID := captureAuthMethod(ctx)
	link, plainToken, createErr := database.CreateUserOnboardingInviteLink(database.ServerDatabase, userId, expiresAt, req.IsSingleUse, authMethod, authMethodID)
	if createErr != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create invite link: %v", createErr))
	}

	return httpapi.OK(InviteLinkCreatedResponse{
		GroupInviteLink: *link,
		InviteToken:     plainToken,
	}), nil
}

// handleGetAUP has moved to web_ui/aup.go to consolidate AUP source
// resolution (operator file vs. embedded default) and footer rendering.
