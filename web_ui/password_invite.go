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
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
)

// passwordInviteCreateReq is the body for POST /users/:id/password-invite.
// Optional ExpiresIn lets the admin shorten the default lifetime; the
// default tracks Server.GroupInviteLinkExpiration so the operator only
// needs to configure one timeout.
type passwordInviteCreateReq struct {
	ExpiresIn string `json:"expiresIn" doc:"Optional Go duration string (e.g. \"24h\"). Defaults to Server.GroupInviteLinkExpiration (168h fallback)"`
}

var createPasswordInviteRoute = httpapi.Define[userIDInput, httpapi.Response[InviteLinkCreatedResponse]](huma.Operation{
	OperationID:   "createPasswordInvite",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/users/{id}/password-invite",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Mint a single-use password-set invite for a user",
	Description:   "Generates a single-use, time-bounded link the holder can follow to set the user's password. The plaintext token is in the response's `inviteToken` field and is shown only once; the server stores only a hash.\n\nAdministrators do not set passwords directly: the user picks their own when they redeem the link. User administrators may mint these for non-system-admin users; only system administrators may mint them for system administrators. The request body is optional.",
	DefaultStatus: http.StatusCreated,
},
	httpapi.UserAdminRequired(),
	httpapi.RequestBody[passwordInviteCreateReq](false),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// handleCreatePasswordInvite mints a single-use password-set link for a
// user and returns its plaintext token (shown exactly once). The admin
// passes the resulting link to the user out-of-band; the user clicks it
// and sets their own password, which the admin never sees.
//
// Authorization: route is admin-walled (see /users/* in ui.go), so the
// handler doesn't repeat the check. We also accept user-administrators
// here so a user-admin can onboard non-privileged accounts without going
// through a system admin.
func handleCreatePasswordInvite(reqCtx context.Context, in *userIDInput) (*httpapi.Response[InviteLinkCreatedResponse], error) {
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
	isUserAdmin, _ := CheckUserAdmin(identity)
	if !isAdmin && !isUserAdmin {
		return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to create password invites")
	}
	// User admins must not be able to mint setup links for system admins —
	// otherwise a user admin could effectively claim a system admin
	// account. Only system admins may do that.
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot mint a password invite for this account: "+why)
	}

	var req passwordInviteCreateReq
	// Empty body is fine — defaults apply.
	_ = ctx.ShouldBindJSON(&req)

	expDuration := param.Server_GroupInviteLinkExpiration.GetDuration()
	if expDuration <= 0 {
		expDuration = 168 * time.Hour
	}
	if req.ExpiresIn != "" {
		parsed, perr := time.ParseDuration(req.ExpiresIn)
		if perr != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("invalid expiresIn duration: %v", perr))
		}
		expDuration = parsed
	}
	expiresAt := time.Now().Add(expDuration)

	authMethod, authMethodID := captureAuthMethod(ctx)
	link, plainToken, err := database.CreatePasswordInviteLink(
		database.ServerDatabase, id, callerID, expiresAt, authMethod, authMethodID,
	)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to create password invite: %v", err))
	}
	return httpapi.OK(InviteLinkCreatedResponse{
		GroupInviteLink: *link,
		InviteToken:     plainToken,
	}), nil
}

var listPasswordInvitesRoute = httpapi.Define[userIDInput, httpapi.Response[[]database.GroupInviteLink]](huma.Operation{
	OperationID: "listPasswordInvites",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/users/{id}/password-invites",
	Tags:        []string{httpapi.TagUsers},
	Summary:     "List password-set invites targeting a user",
	Description: "Returns every password invite, live and historical, that targets this user. Plaintext tokens are not included (they are only available at creation time).",
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError),
	aupForbidden())

// handleListPasswordInvites returns every password invite (live or
// historical, including redeemed/revoked) targeting a given user. Used by
// the admin UI to surface "this user already has 2 outstanding setup
// links" so admins don't keep minting new ones uncontrolled.
func handleListPasswordInvites(reqCtx context.Context, in *userIDInput) (*httpapi.Response[[]database.GroupInviteLink], error) {
	ctx := httpapi.GinContext(reqCtx)
	id := ctx.Param("id")
	if id == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "user id is required")
	}
	links, err := database.ListPasswordInvitesForUser(database.ServerDatabase, id)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to list password invites: %v", err))
	}
	return httpapi.OK(links), nil
}

// inviteInfoResp is the safe-for-public projection of an invite link:
// just enough for the redemption UI to render the right form.
//
// For group invites we surface the group's *name* and *display name* in
// addition to its opaque ID so the confirm-join page can tell the user
// which group they are about to join. Without this, the UI can only say
// "the group attached to this invite" — which is dangerously vague when
// the same user might hold links to several groups in flight at once.
// The token-bearer already proved possession of the token, so the group
// identity is no more sensitive than its existence.
type inviteInfoResp struct {
	Kind             database.InviteKind `json:"kind"`
	ExpiresAt        time.Time           `json:"expiresAt"`
	IsSingleUse      bool                `json:"isSingleUse"`
	GroupID          string              `json:"groupId,omitempty"`
	GroupName        string              `json:"groupName,omitempty"`
	GroupDisplayName string              `json:"groupDisplayName,omitempty"`
	// CollectionID + CollectionName + CollectionNamespace are
	// populated when Kind == InviteKindCollectionOwnership. The
	// namespace (path prefix) is the load-bearing detail —
	// "accept ownership of gamma" doesn't tell the redeemer
	// whether they're claiming /research/dataset-A or /test/foo;
	// always render the namespace alongside the friendly name on
	// the confirm page.
	CollectionID        string `json:"collectionId,omitempty"`
	CollectionName      string `json:"collectionName,omitempty"`
	CollectionNamespace string `json:"collectionNamespace,omitempty"`
	// RegistrationID + RegistrationPrefix + RegistrationSiteName are
	// populated when Kind == InviteKindRegistrationOwnership. The prefix
	// is the load-bearing detail: it is what the redeemer is actually
	// accepting ownership of, so always render it on the confirm page.
	RegistrationID       int    `json:"registrationId,omitempty"`
	RegistrationPrefix   string `json:"registrationPrefix,omitempty"`
	RegistrationSiteName string `json:"registrationSiteName,omitempty"`
}

var getInviteInfoRoute = httpapi.Define[inviteInfoInput, httpapi.Response[inviteInfoResp]](huma.Operation{
	OperationID: "getInviteInfo",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/invites/info",
	Tags:        []string{httpapi.TagInvites},
	Summary:     "Probe an invite token without consuming it",
	Description: "Returns metadata about an invite link so the redemption UI can render the right form (password entry vs. confirm-join). No authentication; the token in the query string is the credential. Group invites also carry the group's name and display name, collection-ownership invites the collection's ID, name and namespace, and registration-ownership invites the registration's ID, prefix and site name. The creator and target user are never included.\n\n404 covers every \"not redeemable\" case (unknown token, expired, revoked, already used) without distinguishing them, so tokens cannot be enumerated.",
},
	httpapi.Errors(http.StatusBadRequest, http.StatusNotFound))

// handleGetInviteInfo lets the redemption UI peek at a token *without*
// consuming it: it returns the kind and expiration so the page can
// render a password form (for password invites) or a join-this-group
// confirmation (for group invites). Token in query string.
//
// Authentication is intentionally absent — possession of the token is
// the only credential, the same as the redeem endpoints. We deliberately
// do NOT leak the creator or target user here. The group's name and
// display name ARE included for group-kind invites — without them the
// confirm-join UI can only say "some group" and the user has no way to
// tell which group the invite refers to before clicking Accept.
func handleGetInviteInfo(reqCtx context.Context, in *inviteInfoInput) (*httpapi.Response[inviteInfoResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	tok := ctx.Query("token")
	if tok == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "token query parameter is required")
	}
	link, err := database.LookupInviteLinkByToken(database.ServerDatabase, tok)
	if err != nil {
		// Always 404 — don't distinguish "expired" from "wrong token";
		// the difference would let an attacker probe for valid tokens.
		return nil, httpapi.Error(http.StatusNotFound, "invite not found")
	}
	resp := inviteInfoResp{
		Kind:        link.Kind,
		ExpiresAt:   link.ExpiresAt,
		IsSingleUse: link.IsSingleUse,
		GroupID:     link.GroupID,
	}
	if link.Kind == database.InviteKindGroup && link.GroupID != "" {
		// Resolve the group's labels. Errors are non-fatal: the redeem
		// page can still render with the bare ID, just less helpfully.
		if cards, lookupErr := database.GetGroupCards(database.ServerDatabase, []string{link.GroupID}); lookupErr == nil {
			if c, ok := cards[link.GroupID]; ok {
				resp.GroupName = c.Name
			}
		}
		if grp, lookupErr := database.GetGroupWithMembers(database.ServerDatabase, link.GroupID); lookupErr == nil {
			resp.GroupDisplayName = grp.DisplayName
		}
	}
	if link.Kind == database.InviteKindCollectionOwnership && link.CollectionID != "" {
		// Resolve the collection's name + namespace so the confirm
		// page can say "Accept ownership of <name> (<namespace>)?".
		// Errors are non-fatal — the page still renders with the
		// bare ID.
		var coll database.Collection
		if err := database.ServerDatabase.Select("id", "name", "namespace").Where("id = ?", link.CollectionID).First(&coll).Error; err == nil {
			resp.CollectionID = coll.ID
			resp.CollectionName = coll.Name
			resp.CollectionNamespace = coll.Namespace
		}
	}
	if link.Kind == database.InviteKindRegistrationOwnership && link.RegistrationID != 0 {
		// Resolve the registration's prefix + site name so the confirm
		// page can say what the redeemer is about to own. Errors are
		// non-fatal — the page still renders, just less helpfully.
		var reg server_structs.Registration
		if err := database.ServerDatabase.Select("id", "prefix", "admin_metadata").Where("id = ?", link.RegistrationID).First(&reg).Error; err == nil {
			resp.RegistrationID = reg.ID
			resp.RegistrationPrefix = reg.Prefix
			resp.RegistrationSiteName = reg.AdminMetadata.SiteName
		}
	}
	return httpapi.OK(resp), nil
}

// passwordRedeemReq is the body for POST /invites/redeem/password.
type passwordRedeemReq struct {
	Token    string `json:"token" doc:"Plaintext invite token from the link. Required"`
	Password string `json:"password" doc:"New password, at least 8 characters"`
}

var redeemPasswordInviteRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "redeemPasswordInvite",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/invites/redeem/password",
	Tags:        []string{httpapi.TagInvites},
	Summary:     "Redeem a password-set invite (no authentication)",
	Description: "Sets the password for the user the invite link was minted for. No authentication on this endpoint by design: possession of the (single-use, time-bounded) token is the credential. This lets administrators onboard local accounts without ever knowing the chosen password.\n\nThe server enforces a minimum password length of 8. A successful redemption marks the link consumed.",
},
	httpapi.RequestBody[passwordRedeemReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusNotFound))

// handleRedeemPasswordInvite consumes a password-set token and applies the
// supplied password to the link's target user. There is no auth on this
// endpoint by design — the token is the credential. We *do* require some
// minimum password length so the user doesn't end up with a one-character
// password through this flow.
func handleRedeemPasswordInvite(reqCtx context.Context, in *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	var req passwordRedeemReq
	if err := ctx.ShouldBindJSON(&req); err != nil || req.Token == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "token and password are required")
	}
	if len(req.Password) < 8 {
		return nil, httpapi.Error(http.StatusBadRequest, "password must be at least 8 characters")
	}
	if _, err := database.RedeemPasswordInviteLink(database.ServerDatabase, req.Token, req.Password); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "invite not found, expired, or already used")
		}
		log.Warningf("Password invite redemption failed: %v", err)
		return nil, httpapi.Error(http.StatusBadRequest, err.Error())
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "Password set; you may now log in with your new password",
	}), nil
}

var clearUserPasswordRoute = httpapi.Define[userIDInput, struct{}](huma.Operation{
	OperationID:   "clearUserPassword",
	Method:        http.MethodDelete,
	Path:          "/api/v1.0/users/{id}/password",
	Tags:          []string{httpapi.TagUsers},
	Summary:       "Clear a user's local password (admin)",
	Description:   "Wipes the password hash for the target user, disabling username/password login for that account. To re-enable password login, mint a fresh password-set invite via POST `/users/{id}/password-invite`. User administrators cannot clear a system administrator's password.",
	DefaultStatus: http.StatusNoContent,
},
	httpapi.UserAdminRequired(),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError),
	aupForbidden())

// handleClearUserPassword wipes a user's local password hash, disabling
// password login for that account without ever revealing the password.
// Useful for admins responding to compromise: lock the account out of
// password-based login while leaving any linked OIDC identities intact.
//
// This endpoint does NOT *set* a password — that intentionally has no
// admin-side equivalent. To re-enable password login, mint a
// password-set invite (POST /users/{id}/password-invite) and let the
// user pick a new one.
//
// Authorization mirrors handleCreatePasswordInvite: system admins or
// user admins; user admins cannot clear a system admin's password.
func handleClearUserPassword(reqCtx context.Context, in *userIDInput) (*struct{}, error) {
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
	isUserAdmin, _ := CheckUserAdmin(identity)
	if !isAdmin && !isUserAdmin {
		return nil, httpapi.Error(http.StatusForbidden, "you do not have permission to clear passwords")
	}
	if mustRefuse, why := MustTreatAsSystemAdmin(database.ServerDatabase, id); !isAdmin && mustRefuse {
		return nil, httpapi.Error(http.StatusForbidden, "cannot clear this account's password: "+why)
	}

	if err := database.SetUserPassword(database.ServerDatabase, id, ""); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "user not found")
		}
		log.Warningf("Failed to clear password for user %s: %v", id, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to clear password: %v", err))
	}
	return &struct{}{}, nil
}
