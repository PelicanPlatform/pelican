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

// Shared parameter and response types for the user, group, invite, scope
// and /me endpoints. Each endpoint's httpapi.Define sits next to its
// handler (groups.go, me.go, password_invite.go, scopes.go).

import (
	"net/http"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/server_structs"
)

type groupIDInput struct {
	ID string `path:"id" doc:"ID of the group"`
}

type groupMemberInput struct {
	ID     string `path:"id" doc:"ID of the group"`
	UserID string `path:"userId" doc:"The unique user ID of the member to remove"`
}

type groupInviteLinkInput struct {
	ID     string `path:"id" doc:"ID of the group. Not consulted: the link is looked up by linkId alone"`
	LinkID string `path:"linkId" doc:"ID of the invite link to revoke"`
}

type groupScopeInput struct {
	ID    string `path:"id" doc:"ID of the group"`
	Scope string `path:"scope" doc:"Scope name to revoke (URL-encoded)"`
}

type userIDInput struct {
	ID string `path:"id" doc:"ID of the user"`
}

type userScopeInput struct {
	ID    string `path:"id" doc:"ID of the user"`
	Scope string `path:"scope" doc:"Scope name to revoke (URL-encoded)"`
}

type userIdentityInput struct {
	ID         string `path:"id" doc:"ID of the user"`
	IdentityID string `path:"identityId" doc:"ID of the identity to remove"`
}

type myGroupInput struct {
	ID string `path:"id" doc:"ID of the group to leave"`
}

type myIdentityInput struct {
	ID string `path:"id" doc:"ID of the secondary identity (user_identities row) to unlink"`
}

type inviteInfoInput struct {
	Token string `query:"token" doc:"The plaintext invite token. Required; a missing token returns 400"`
}

// InviteLinkCreatedResponse is a freshly minted invite link together with
// its plaintext token, which is returned only at creation time.
type InviteLinkCreatedResponse struct {
	database.GroupInviteLink
	InviteToken string `json:"inviteToken" doc:"The plaintext invite token. Shown only once; the server stores only its hash"`
}

// GroupInviteRedeemResponse is the result of redeeming a group (or
// user-onboarding) invite link.
type GroupInviteRedeemResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	GroupID   *string                         `json:"groupId,omitempty" doc:"ID of the group joined. Absent for user-onboarding invites"`
	GroupName *string                         `json:"groupName,omitempty" doc:"Name of the group joined. Absent for user-onboarding invites, and when the group could not be loaded"`
	Message   string                          `json:"message" doc:"Human-readable outcome" example:"Successfully joined the group"`
	Status    server_structs.SimpleRespStatus `json:"status" doc:"Always \"success\""`
}

// CollectionOwnershipRedeemResponse is the result of redeeming a
// collection-ownership invite.
type CollectionOwnershipRedeemResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	CollectionID    string                          `json:"collectionId" doc:"ID of the collection now owned by the caller"`
	Message         string                          `json:"message" example:"Ownership transferred to you."`
	PreviousOwnerID string                          `json:"previousOwnerId" doc:"User ID of the collection's previous owner"`
	Status          server_structs.SimpleRespStatus `json:"status" doc:"Always \"success\""`
}

// RegistrationOwnershipRedeemResponse is the result of redeeming a
// registration-ownership invite.
type RegistrationOwnershipRedeemResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	Message            string                          `json:"message" example:"Registration ownership transferred to you."`
	RegistrationID     int                             `json:"registrationId" doc:"ID of the registry registration now owned by the caller"`
	RegistrationPrefix string                          `json:"registrationPrefix" doc:"Namespace prefix of that registration"`
	Status             server_structs.SimpleRespStatus `json:"status" doc:"Always \"success\""`
}

// AUPRequiredResponse documents the 403 body RequireAUPCompliance sends
// when the caller has not accepted the current Acceptable Use Policy. A
// 403 from the handler itself has only status and msg.
type AUPRequiredResponse struct {
	AUPVersion  string                          `json:"aup_version,omitempty" doc:"The AUP version the caller must accept (present only when the AUP has not been accepted)"`
	Msg         string                          `json:"msg,omitempty"`
	RequiresAUP bool                            `json:"requires_aup,omitempty" doc:"True when the request was refused because the caller has not accepted the current AUP"`
	Status      server_structs.SimpleRespStatus `json:"status"`
}

// aupForbidden documents the 403 of a route behind RequireAUPCompliance.
// List it after httpapi.Errors so it replaces the generic 403 entry.
func aupForbidden() httpapi.Option {
	return httpapi.ResponseBody[AUPRequiredResponse](http.StatusForbidden,
		"Forbidden. When the caller has not accepted the current Acceptable Use Policy, the body carries `requires_aup: true` and the `aup_version` to accept.")
}
