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

import (
	"context"
	"fmt"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/server_structs"
)

// Handlers under /me/* are scoped to the *calling user* — they never accept a
// :id path parameter for a different user. The corresponding /users/:id and
// /groups/:id endpoints are admin-only; /me/* is the self-service surface so
// non-admins can manage their own account and group memberships.

// callerID resolves the requesting user's ID from the auth context, or aborts
// the request with a 401-style error and returns "" if no identity is set.
func callerID(ctx *gin.Context) string {
	id := ctx.GetString("UserId")
	if id == "" {
		// AuthHandler should have set this; if it isn't, something upstream
		// is misconfigured. 500 is more accurate than 401 here.
		ctx.AbortWithStatusJSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Unable to determine caller identity",
		})
		return ""
	}
	return id
}

var getMeRoute = httpapi.Define[struct{}, httpapi.Response[*database.User]](huma.Operation{
	OperationID: "getMe",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/me",
	Tags:        []string{httpapi.TagMe},
	Summary:     "Get the calling user's own record",
	Description: "Does not require AUP acceptance, so a user who has not yet signed can complete the signing flow.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

// GET /me — return the calling user's own record.
func handleGetMe(reqCtx context.Context, in *struct{}) (*httpapi.Response[*database.User], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	user, err := database.GetUserByID(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get user: %v", err))
	}
	return httpapi.OK(user), nil
}

// UpdateMeReq is the body for PATCH /me. Only displayName is mutable
// self-service; username/sub/issuer changes go through admin endpoints.
type UpdateMeReq struct {
	DisplayName *string `json:"displayName" doc:"New display name. Omit to change nothing"`
}

var updateMeRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID:   "updateMe",
	Method:        http.MethodPatch,
	Path:          "/api/v1.0/me",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Update the calling user's own record",
	Description:   "Only `displayName` is self-editable; a body without it succeeds without changes. Username changes go through PATCH `/users/{id}`; identity changes go through `/users/{id}/identities`.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[UpdateMeReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// PATCH /me — currently allows updating the calling user's display name.
func handleUpdateMe(reqCtx context.Context, in *struct{}) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	var req UpdateMeReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}
	if req.DisplayName == nil {
		// Nothing to change — succeed quietly.
		return &struct{}{}, nil
	}
	if err := database.UpdateUserDisplayName(database.ServerDatabase, id, *req.DisplayName); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update display name: %v", err))
	}
	return &struct{}{}, nil
}

var recordMyAUPAgreementRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID:   "recordMyAUPAgreement",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/me/aup",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Record the calling user's AUP agreement",
	Description:   "Marks the caller as having agreed to the supplied AUP version. Does not require prior AUP acceptance (it is how a user complies).",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[RecordAUPAgreementReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// POST /me/aup — record the calling user's agreement to the current AUP.
func handleRecordMyAUPAgreement(reqCtx context.Context, in *struct{}) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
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

var listMyGroupsRoute = httpapi.Define[struct{}, httpapi.Response[[]database.Group]](huma.Operation{
	OperationID: "listMyGroups",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/me/groups",
	Tags:        []string{httpapi.TagMe},
	Summary:     "List groups the calling user is a member of",
	Description: "Returns the groups in which the caller has a membership row. Unlike GET `/groups`, groups the caller only owns or administers are not included.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// GET /me/groups — list groups the calling user is a member of.
func handleListMyGroups(reqCtx context.Context, in *struct{}) (*httpapi.Response[[]database.Group], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	groups, err := database.GetMemberGroups(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list groups: %v", err))
	}
	return httpapi.OK(groups), nil
}

var leaveMyGroupRoute = httpapi.Define[myGroupInput, struct{}](huma.Operation{
	OperationID:   "leaveMyGroup",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/me/groups/{id}",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Leave a group",
	Description:   "Removes the calling user's membership. The group's owner cannot leave (transfer ownership first) and gets 403; a membership asserted by the identity provider cannot be removed here and returns 409.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError),
	aupForbidden())

// DELETE /me/groups/:id — leave a group. The caller cannot leave a group
// they own; ownership must be transferred first.
func handleLeaveMyGroup(reqCtx context.Context, in *myGroupInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	groupID := ctx.Param("id")
	if groupID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "group id is required")
	}
	if err := database.LeaveGroup(database.ServerDatabase, groupID, id); err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			return nil, httpapi.Error(http.StatusNotFound, "you are not a member of that group (or it does not exist)")
		case errors.Is(err, database.ErrForbidden):
			return nil, httpapi.Error(http.StatusForbidden, "the group's owner cannot leave the group; transfer ownership first")
		case errors.Is(err, database.ErrMembershipNotLocal):
			// Deleting the row would appear to work and be undone at the
			// next login, because the identity provider still asserts it.
			return nil, httpapi.Error(http.StatusConflict, err.Error()+"; ask an administrator to remove you at the identity provider")
		default:
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to leave group: %v", err))
		}
	}
	return &struct{}{}, nil
}

var listMyIdentitiesRoute = httpapi.Define[struct{}, httpapi.Response[[]database.UserIdentity]](huma.Operation{
	OperationID: "listMyIdentities",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/me/identities",
	Tags:        []string{httpapi.TagMe},
	Summary:     "List the calling user's secondary OIDC identities",
	Description: "Returns the caller's secondary identities (rows in `user_identities`). The primary identity is on the user record itself and is exposed via GET `/me`.",
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// GET /me/identities — list the calling user's *secondary* OIDC
// identities (rows in user_identities). The user's *primary* identity
// (the sub/issuer carried on the User row itself) is intentionally
// not in this list: callers can read it from GET /me. The split
// matches the contract that a user may unlink secondaries but not
// the primary.
func handleListMyIdentities(reqCtx context.Context, in *struct{}) (*httpapi.Response[[]database.UserIdentity], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	identities, err := database.ListUserIdentities(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list identities: %v", err))
	}
	return httpapi.OK(identities), nil
}

// UpdateMyPasswordReq is the body for PUT /me/password — a password
// rotation. Both fields are required: the caller proves they hold
// the current credential before being allowed to set a new one (a
// stolen cookie alone shouldn't be enough to lock the rightful
// owner out).
type UpdateMyPasswordReq struct {
	CurrentPassword string `json:"currentPassword" doc:"The caller's current password. Required"`
	NewPassword     string `json:"newPassword" doc:"The new password. Required"`
}

var updateMyPasswordRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID:   "updateMyPassword",
	Method:        http.MethodPut,
	Path:          "/api/v1.0/me/password",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Rotate the calling user's local password",
	Description:   "Rotates the caller's existing local password. The caller must supply `currentPassword` to prove possession of the credential before setting a new one.\n\nThis endpoint does not create a password where none was set: callers without an existing password get 403 with a hint to redeem an administrator-issued password-set invite.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.RequestBody[UpdateMyPasswordReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// PUT /me/password — rotate the caller's local password.
//
// Per the user/group design contract, this endpoint MUST NOT create a
// password where none was set: an OIDC-only user who could quietly
// add a local password would keep accessing the system after the IdP
// relationship was severed. So we require the row already have a
// non-empty password_hash AND we verify the supplied currentPassword
// against it before writing the new hash. Callers without an
// existing password get 403 with a hint to redeem an admin-issued
// password-set invite (which is the only way to *create* one).
//
// Self-clear lives at DELETE /me/password.
func handleUpdateMyPassword(reqCtx context.Context, in *struct{}) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	var req UpdateMyPasswordReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "currentPassword and newPassword are required")
	}

	// Reload from the DB so the HasPassword check reflects the latest
	// state — not a stale value carried on the cookie.
	user, err := database.GetUserByID(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load user: %v", err))
	}
	if !user.HasPassword {
		return nil, httpapi.Error(http.StatusForbidden, "no local password is set; ask an administrator for a password-set invite to enable password login")
	}

	// Verify the current password against the stored bcrypt hash.
	// VerifyUserPassword returns ErrInvalidPassword for any failure
	// mode (no row, empty hash, mismatch, inactive) without
	// distinguishing — same posture as the login flow.
	if _, err := database.VerifyUserPassword(database.ServerDatabase, user.Username, req.CurrentPassword, user.Issuer); err != nil {
		return nil, httpapi.Error(http.StatusForbidden, "current password is incorrect")
	}

	if err := database.SetUserPassword(database.ServerDatabase, id, req.NewPassword); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to update password: %v", err))
	}
	return &struct{}{}, nil
}

var clearMyPasswordRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID:   "clearMyPassword",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/me/password",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Clear the calling user's local password",
	Description:   "Clears the caller's local password, disabling username/password login on their own account. Returns 403 when no local password is set.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// DELETE /me/password — clear the caller's local password (disable
// password login for their own account). Same "must already be set"
// guard as the rotate endpoint, so this is only ever a removal
// operation, never a no-op-with-side-effects on a credential-less
// account. After clearing, only OIDC login (or an admin-minted
// password-set invite) can reauthenticate the user.
func handleClearMyPassword(reqCtx context.Context, in *struct{}) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	id := callerID(ctx)
	if id == "" {
		return nil, nil
	}
	user, err := database.GetUserByID(database.ServerDatabase, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to load user: %v", err))
	}
	if !user.HasPassword {
		return nil, httpapi.Error(http.StatusForbidden, "no local password is set")
	}
	if err := database.SetUserPassword(database.ServerDatabase, id, ""); err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to clear password: %v", err))
	}
	return &struct{}{}, nil
}

var unlinkMyIdentityRoute = httpapi.Define[myIdentityInput, struct{}](huma.Operation{
	OperationID:   "unlinkMyIdentity",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/me/identities/{id}",
	Tags:          []string{httpapi.TagMe},
	Summary:       "Self-unlink a secondary OIDC identity",
	Description:   "Removes one of the caller's secondary identities. The primary identity cannot be unlinked here. 404 covers both \"no such identity\" and \"identity belongs to a different user\" without distinguishing them.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.AuthRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// DELETE /me/identities/:id — self-unlink a *secondary* identity. The
// caller's primary identity (on the User row) cannot be unlinked here;
// removing it would either lock the user out (local accounts) or break
// the OIDC linkage that the cookie was issued against. Admins handle
// primary changes.
//
// Authorization: the row must belong to the caller. We pass callerID
// to DeleteUserIdentity so it returns NotFound (rather than success)
// for an identity that exists but belongs to someone else — same
// observable behavior, no information leak.
func handleUnlinkMyIdentity(reqCtx context.Context, in *myIdentityInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	caller := callerID(ctx)
	if caller == "" {
		return nil, nil
	}
	identityID := ctx.Param("id")
	if identityID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "identity id is required")
	}
	if err := database.DeleteUserIdentity(database.ServerDatabase, identityID, caller); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "identity not found (or it isn't yours)")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to unlink identity: %v", err))
	}
	return &struct{}{}, nil
}
