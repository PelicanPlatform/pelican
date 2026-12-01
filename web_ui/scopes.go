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

package web_ui

// Effective-scopes evaluation. The Check* helpers (CheckAdmin,
// CheckUserAdmin, CheckCollectionAdmin) are now thin wrappers that
// consult EffectiveScopesForIdentity for a single named scope; this
// is the unified pipeline the user/group design doc has been asking
// for since the start.
//
// EffectiveScopesForIdentity unions two sources:
//
//  1. DB-stored grants — user_scopes for the user, plus group_scopes
//     for groups they're a member of (via group_members or via the
//     cookie's wlcg.groups assertion). Lives in
//     database.EffectiveScopes; this function is just the caller.
//
//  2. Config-derived grants — the historical Server.UIAdminUsers,
//     Server.AdminGroups, Server.UserAdminUsers, ... lists. Evaluated
//     live on every request, NOT mirrored into the DB. Mirroring
//     would silently preserve a privilege after the operator removed
//     the name from the config file; we want config edits to take
//     effect immediately and unambiguously, so the source of truth
//     for config-driven grants stays the file. DB-stored grants are
//     reserved for grants made deliberately through the management
//     API; revoking a DB grant is the way to take back DB-granted
//     privileges, and editing the config file is the way to take
//     back config-granted ones.
//
// Both sources flow through token_scopes.IsUserGrantable, so a
// data-plane scope (wlcg.*, scitokens.*, lot.*, ...) accidentally
// stored or named in config is never returned.

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	pkgerrors "github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/api_token"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// init wires the two hooks the api_token package needs. Both are
// resolved on every call rather than captured once, because
// database.ServerDatabase is assigned (and reassigned) by
// InitServerDatabase long after this init runs.
//
// api_token.DB hands over the live server database handle. api_token
// deliberately does not import database — that separation keeps gorm
// and SQLite out of the client binary — so it cannot read the global
// itself. This used to be a plain pointer copy made from
// ConfigureServerWebAPI, which runs before every InitServerDatabase
// call site and therefore only ever copied nil; API-token
// verification then panicked on the nil handle. See the DB hook's
// docstring in api_token for the full story.
//
// EffectiveScopesForUser lets API-token verification intersect a
// key's persisted scopes against the creator's *current* authority on
// every use. Without this, a user who lost server.user_admin would
// keep using the scope through any API token they had previously
// minted.
//
// We resolve through EffectiveScopesForIdentity rather than the
// pure DB-layer EffectiveScopes so config-derived grants
// (Server.UIAdminUsers, Server.AdminGroups, ...) flow through too —
// the same evaluation an interactive login would see.
//
// No cookie carries the creator's groups on this path, so they come
// from the memberships mirrored at login (database.GroupNamesForGranting);
// a membership the provider retracted, or one older than
// Issuer.AssertedGroupMembershipTTL, no longer counts.
func init() {
	api_token.DB = func() *gorm.DB { return database.ServerDatabase }

	api_token.EffectiveScopesForUser = func(userID string) []token_scopes.TokenScope {
		// Look up the user record so we can populate Username for
		// config-derived matching. A deleted user → no scopes,
		// which makes their tokens drop every user-grantable scope
		// (i.e. the user-grantable subset of their tokens stops
		// working) on the next call.
		//
		// api_keys.created_by holds a User.ID and nothing else.
		// Migration 20260917110000 converted the rows that held a
		// username; anything that resolved to no user became empty,
		// which the caller already treats as "cannot attribute this key"
		// and fails closed on every user-grantable scope.
		//
		// There is deliberately no username fallback as usernames are
		// released when an account is soft-deleted.
		if database.ServerDatabase == nil {
			return nil
		}
		user, err := database.GetUserByID(database.ServerDatabase, userID)
		if err != nil {
			return nil
		}
		if user.Status == database.UserStatusInactive {
			return nil
		}
		// Fill identity.Groups with group memberships that still grant.
		// EffectiveScopesForIdentity only consults the Server.*AdminGroups
		// lists when the identity carries groups.
		groups, err := database.GroupNamesForGranting(database.ServerDatabase, user.ID)
		if err != nil {
			log.Warnf("Failed to look up group memberships of API key creator %s: %v", user.ID, err)
			return nil
		}
		return EffectiveScopesForIdentity(UserIdentity{
			Username: user.Username,
			ID:       user.ID,
			Sub:      user.Sub,
			Groups:   groups,
		})
	}
}

// builtinAdminUsername is the literal username used by the
// htpasswd-bootstrap admin account. CheckAdmin used to short-circuit
// on this; we preserve the behavior here as a config-derived grant.
const builtinAdminUsername = "admin"

// EffectiveScopesForIdentity returns the union of every scope the
// user holds. Combines DB-stored grants with config-derived ones so
// the historical Server.UIAdminUsers / Server.AdminGroups / ... config
// keys keep working without each operator having to migrate them
// into user_scopes rows.
//
// The set is deduplicated and filtered to user-grantable scopes
// (token_scopes.IsUserGrantable). Returns an empty slice for an
// empty/anonymous identity.
func EffectiveScopesForIdentity(identity UserIdentity) []token_scopes.TokenScope {
	seen := map[token_scopes.TokenScope]struct{}{}
	out := []token_scopes.TokenScope{}

	add := func(scope token_scopes.TokenScope) {
		if !token_scopes.IsUserGrantable(scope) {
			return
		}
		if _, ok := seen[scope]; ok {
			return
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}

	// 1. DB-stored grants. Any DB error is silently ignored — we'd
	//    rather return the config-derived subset than fail the auth
	//    decision because of a transient database hiccup.
	if database.ServerDatabase != nil {
		dbScopes, err := database.EffectiveScopes(database.ServerDatabase, identity.ID, identity.Groups)
		if err == nil {
			for _, s := range dbScopes {
				add(s)
			}
		}
	}

	// 2. Config-derived grants.
	if identity.Username == builtinAdminUsername {
		add(token_scopes.Server_Admin)
	}

	addByUsernameMatch := func(list []string, scope token_scopes.TokenScope) {
		if identity.Username == "" {
			return
		}
		for _, name := range list {
			if name == identity.Username {
				add(scope)
				return
			}
		}
	}
	// Eligible-only group list, computed lazily at first need. Group
	// creation is open to non-admin users (per the user-group design),
	// so a self-named group must NOT match Server.AdminGroups even if
	// the operator never created the configured group as a real DB
	// row. Pelican-managed groups whose row carries
	// auth_template_eligible == false are filtered out; purely
	// OIDC-asserted names (no DB row) pass through unchanged. See
	// database.FilterAuthTemplateEligibleGroups.
	var eligibleGroups []string
	groupMatcher := func(list []string, scope token_scopes.TokenScope) {
		if len(identity.Groups) == 0 || len(list) == 0 {
			return
		}
		if eligibleGroups == nil {
			eligibleGroups = database.FilterAuthTemplateEligibleGroups(database.ServerDatabase, identity.Groups)
		}
		for _, configured := range list {
			for _, userGroup := range eligibleGroups {
				if configured == userGroup {
					add(scope)
					return
				}
			}
		}
	}
	addByGroupMatch := groupMatcher

	if param.Server_UIAdminUsers.IsSet() {
		addByUsernameMatch(param.Server_UIAdminUsers.GetStringSlice(), token_scopes.Server_Admin)
	}
	if param.Server_AdminGroups.IsSet() {
		addByGroupMatch(param.Server_AdminGroups.GetStringSlice(), token_scopes.Server_Admin)
	}
	addByUsernameMatch(param.Server_UserAdminUsers.GetStringSlice(), token_scopes.Server_UserAdmin)
	addByGroupMatch(param.Server_UserAdminGroups.GetStringSlice(), token_scopes.Server_UserAdmin)
	addByUsernameMatch(param.Server_CollectionAdminUsers.GetStringSlice(), token_scopes.Server_CollectionAdmin)
	addByGroupMatch(param.Server_CollectionAdminGroups.GetStringSlice(), token_scopes.Server_CollectionAdmin)

	// 3. Implications. server.admin is the master scope; per the
	//    description in docs/scopes.yaml it implies the other two.
	//    Apply this AFTER both sources so the implication holds
	//    regardless of where Server_Admin came from.
	if _, ok := seen[token_scopes.Server_Admin]; ok {
		add(token_scopes.Server_UserAdmin)
		add(token_scopes.Server_CollectionAdmin)
	}

	return out
}

// hasScope reports whether `scope` is in the identity's effective set.
// Used by the Check* wrappers below.
func hasScope(identity UserIdentity, scope token_scopes.TokenScope) bool {
	for _, s := range EffectiveScopesForIdentity(identity) {
		if s == scope {
			return true
		}
	}
	return false
}

// warnNonUsernameAdminEntries scans the username-matched admin lists
// (Server.UIAdminUsers, Server.UserAdminUsers,
// Server.CollectionAdminUsers) for entries that can never match a
// Pelican username and logs a startup error naming each one.
//
// As of v7.27 these lists are matched against the server-managed
// username only — never the OIDC subject and never the internal user
// ID (see addByUsernameMatch above and the design rationale on
// CheckAdmin). Before v7.27, Server.UIAdminUsers also matched the
// OIDC subject, so operators commonly listed CILogon User Identifiers
// like "http://cilogon.org/serverA/users/12345". Such entries now
// silently grant nothing — an admin lockout the operator should hear
// about at startup, not discover as a login denial.
//
// database.ValidateIdentifier is the same validator applied wherever
// usernames enter the system, so any entry it rejects (URL- or
// oidc_sub-shaped values, anything with '/' or ':') cannot equal a
// stored username. Opaque non-URL subjects are indistinguishable from
// usernames and pass through unflagged; this is a heuristic for the
// common CILogon case, not a completeness guarantee.
func warnNonUsernameAdminEntries() {
	for _, p := range []param.StringSliceParam{
		param.Server_UIAdminUsers,
		param.Server_UserAdminUsers,
		param.Server_CollectionAdminUsers,
	} {
		invalid := []string{}
		for _, entry := range p.GetStringSlice() {
			if database.ValidateIdentifier(entry) != nil {
				invalid = append(invalid, entry)
			}
		}
		if len(invalid) > 0 {
			log.Errorf("%s contains entries that are not valid Pelican usernames and will never grant admin permission: %q. "+
				"As of Pelican v7.27, entries are matched against the server-managed username only "+
				"(see user's profile page after they login) — OIDC subjects such as CILogon User "+
				"Identifiers no longer grant admin. Replace the listed entries, or grant admin access via %s instead.",
				p.GetName(), invalid, param.Server_AdminGroups.GetName())
		}
	}
}

// =============================================================================
// HTTP handlers
// =============================================================================

// scopeCatalogEntry is the shape returned by GET /scopes — every
// user-grantable scope along with the human-readable description
// pulled (at generate time) from docs/scopes.yaml. The description
// drives the management UI's "what does this scope imply?"
// affordance on the grant picker.
type scopeCatalogEntry struct {
	Name        token_scopes.TokenScope `json:"name" doc:"Machine-readable scope name"`
	Description string                  `json:"description,omitempty" doc:"Human-readable description of what the scope grants"`
}

var listScopeCatalogRoute = httpapi.Define[struct{}, httpapi.Response[[]scopeCatalogEntry]](huma.Operation{
	OperationID: "listScopeCatalog",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/scopes",
	Tags:        []string{httpapi.TagScopes},
	Summary:     "List the user-grantable scope catalog",
	Description: "Returns every scope that may be assigned to a user or group via the management API, with its human-readable description from docs/scopes.yaml. Data-plane and inter-server scopes are intentionally absent.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

// handleListScopeCatalog returns the user-grantable scope set. Public
// to any authenticated caller — knowing what scopes exist isn't
// sensitive — so the UI can populate its scope-picker without each
// caller needing admin privileges first.
func handleListScopeCatalog(context.Context, *struct{}) (*httpapi.Response[[]scopeCatalogEntry], error) {
	out := make([]scopeCatalogEntry, 0, len(token_scopes.UserGrantableScopes))
	for _, s := range token_scopes.UserGrantableScopes {
		out = append(out, scopeCatalogEntry{
			Name:        s,
			Description: s.Describe(),
		})
	}
	return httpapi.OK(out), nil
}

var getMyScopesRoute = httpapi.Define[struct{}, httpapi.Response[[]token_scopes.TokenScope]](huma.Operation{
	OperationID: "getMyScopes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/me/scopes",
	Tags:        []string{httpapi.TagScopes},
	Summary:     "Return the calling user's effective scopes",
	Description: "Returns the union of every user-grantable scope the caller holds: direct `user_scopes` grants, scopes inherited from group membership (database and OIDC-asserted), and scopes derived from configuration (`Server.UIAdminUsers`, `Server.AdminGroups`, ...). `server.admin` implies `server.user_admin` and `server.collection_admin`.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleGetMyScopes returns the calling user's effective scopes.
// Self-service surface — the user already knows who they are, so
// listing their own scopes leaks nothing.
func handleGetMyScopes(reqCtx context.Context, in *struct{}) (*httpapi.Response[[]token_scopes.TokenScope], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	var groups []string
	if v, ok := ctx.Get("Groups"); ok {
		if s, ok := v.([]string); ok {
			groups = s
		}
	}
	identity := UserIdentity{
		Username: ctx.GetString("User"),
		ID:       id,
		Sub:      ctx.GetString("OIDCSub"),
		Groups:   groups,
	}
	return httpapi.OK(EffectiveScopesForIdentity(identity)), nil
}

var listUserScopesRoute = httpapi.Define[userIDInput, httpapi.Response[[]database.UserScope]](huma.Operation{
	OperationID: "listUserScopes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/users/{id}/scopes",
	Tags:        []string{httpapi.TagScopes},
	Summary:     "List a user's direct scope grants (admin)",
	Description: "Returns the rows in `user_scopes` for the target user, i.e. only scopes granted directly through the management API. Group-derived and config-derived scopes are not included; for the full effective set use GET `/me/scopes` for self.",
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleListUserScopes returns the DB-stored direct grants for a
// user. Does NOT include group-derived or config-derived scopes; for
// the full effective set use EffectiveScopesForIdentity. The split
// is deliberate: this surface is for editing direct grants, where
// "what's stored vs. what's evaluated" matters.
func handleListUserScopes(reqCtx context.Context, in *userIDInput) (*httpapi.Response[[]database.UserScope], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}
	rows, err := database.ListUserScopes(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list user scopes")
	}
	return httpapi.OK(rows), nil
}

// scopeMutationReq is the body for POST /users/:id/scopes and
// POST /groups/:id/scopes.
type scopeMutationReq struct {
	Scope string `json:"scope" doc:"Machine-readable scope name from GET /scopes. Required"`
}

var grantUserScopeRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "grantUserScope",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/users/{id}/scopes",
	Tags:          []string{httpapi.TagScopes},
	Summary:       "Grant a scope to a user (system admin only)",
	Description:   "System administrators only (not user administrators). Adds a row to `user_scopes`. The `scope` value must be in the user-grantable catalog returned by GET `/scopes`; data-plane and inter-server scopes are rejected. Idempotent.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AdminRequired(),
	httpapi.RequestBody[scopeMutationReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleGrantUserScope assigns a scope to a user. Admin-walled at the
// route level. The scope value must be in token_scopes.UserGrantableScopes —
// the database layer rejects anything else, so a client can't sneak in
// a data-plane scope.
func handleGrantUserScope(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}
	var req scopeMutationReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Scope == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "scope is required")
	}
	authMethod, authMethodID := captureAuthMethod(ctx)
	creator := database.Creator{
		UserID:       ctx.GetString("UserId"),
		AuthMethod:   authMethod,
		AuthMethodID: authMethodID,
	}
	err := database.GrantUserScope(database.ServerDatabase, id, token_scopes.TokenScope(req.Scope), creator)
	if err != nil {
		if errors.Is(err, database.ErrUngrantableScope) || pkgerrors.Is(err, database.ErrUngrantableScope) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to grant scope: "+err.Error())
	}
	return &struct{}{}, nil
}

var revokeUserScopeRoute = httpapi.Define[userScopeInput, struct{}](huma.Operation{
	OperationID:   "revokeUserScope",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/users/{id}/scopes/{scope}",
	Tags:          []string{httpapi.TagScopes},
	Summary:       "Revoke a direct scope grant from a user (system admin only)",
	Description:   "System administrators only. Removes the named row from `user_scopes`. Has no effect on scopes the user inherits via group membership or config.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// handleRevokeUserScope removes a direct user-level scope grant.
// Has no effect on scopes the user inherits via group membership or
// config — those are revoked elsewhere (group_scopes endpoint or
// editing the corresponding param).
func handleRevokeUserScope(reqCtx context.Context, in *userScopeInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	scope := ctx.Param("scope")
	if id == "" || scope == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id and scope are required")
	}
	err := database.RevokeUserScope(database.ServerDatabase, id, token_scopes.TokenScope(scope))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "scope was not directly granted to this user")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to revoke scope")
	}
	return &struct{}{}, nil
}

var listGroupScopesRoute = httpapi.Define[groupIDInput, httpapi.Response[[]database.GroupScope]](huma.Operation{
	OperationID: "listGroupScopes",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/groups/{id}/scopes",
	Tags:        []string{httpapi.TagScopes},
	Summary:     "List a group's direct scope grants",
	Description: "Returns the rows in `group_scopes` for the target group. Any authenticated caller may read the list; group visibility is not checked. Granting and revoking is system-admin-only (see POST/DELETE).",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleListGroupScopes mirrors handleListUserScopes for groups.
func handleListGroupScopes(reqCtx context.Context, in *groupIDInput) (*httpapi.Response[[]database.GroupScope], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	rows, err := database.ListGroupScopes(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list group scopes")
	}
	return httpapi.OK(rows), nil
}

var grantGroupScopeRoute = httpapi.Define[groupIDInput, struct{}](huma.Operation{
	OperationID:   "grantGroupScope",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/groups/{id}/scopes",
	Tags:          []string{httpapi.TagScopes},
	Summary:       "Grant a scope to a group (system admin only)",
	Description:   "System administrators only (not user administrators). Granting a management scope to a group transitively grants it to every member of the group, so only system administrators may make this change. The `scope` value must be in the user-grantable catalog returned by GET `/scopes`. Idempotent.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AdminRequired(),
	httpapi.RequestBody[scopeMutationReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleGrantGroupScope assigns a scope to a group. System-admin-only
// at the route level: granting Server_Admin (or any management
// scope) to a group lets every member of that group act as an admin,
// so the privilege boundary has to be tight.
func handleGrantGroupScope(reqCtx context.Context, in *groupIDInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	var req scopeMutationReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Scope == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "scope is required")
	}
	authMethod, authMethodID := captureAuthMethod(ctx)
	creator := database.Creator{
		UserID:       ctx.GetString("UserId"),
		AuthMethod:   authMethod,
		AuthMethodID: authMethodID,
	}
	err := database.GrantGroupScope(database.ServerDatabase, id, token_scopes.TokenScope(req.Scope), creator)
	if err != nil {
		if errors.Is(err, database.ErrUngrantableScope) || pkgerrors.Is(err, database.ErrUngrantableScope) {
			return nil, httpapi.Error(http.StatusBadRequest, err.Error())
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to grant scope: "+err.Error())
	}
	return &struct{}{}, nil
}

var revokeGroupScopeRoute = httpapi.Define[groupScopeInput, struct{}](huma.Operation{
	OperationID:   "revokeGroupScope",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/groups/{id}/scopes/{scope}",
	Tags:          []string{httpapi.TagScopes},
	Summary:       "Revoke a scope grant from a group (system admin only)",
	Description:   "System administrators only. Removes the named row from `group_scopes`; the scope is no longer inherited by group members.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// handleRevokeGroupScope removes a group-level scope grant.
func handleRevokeGroupScope(reqCtx context.Context, in *groupScopeInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	scope := ctx.Param("scope")
	if id == "" || scope == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id and scope are required")
	}
	err := database.RevokeGroupScope(database.ServerDatabase, id, token_scopes.TokenScope(scope))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "scope was not granted to this group")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to revoke scope")
	}
	return &struct{}{}, nil
}
