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

package registry

import (
	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/server_structs"
)

// RegistrationUsers names the users a registration's admin metadata refers
// to by User.ID, its owner and its approver, as user cards, so the web UI can
// show "Display Name (username)" without the viewer needing permission to
// list users. It is filled in only for a registry admin or the
// registration's owner; for everyone else it is omitted.
type RegistrationUsers struct {
	OwnerUser    *database.UserCard `json:"owner_user,omitempty"`
	ApproverUser *database.UserCard `json:"approver_user,omitempty"`
}

// registrationGetResponse is the body of GET /registry_ui/namespaces/:id
type registrationGetResponse struct {
	server_structs.Registration
	RegistrationUsers
}

// canSeeRegistrationUsers reports whether the viewer may be told who owns
// and who approved a registration
func canSeeRegistrationUsers(meta server_structs.AdminMetadata, viewerID string, isAdmin bool) bool {
	return isAdmin || (viewerID != "" && meta.UserID == viewerID)
}

// lookupRegistrationUsers resolves the owner and approver of each
// registration the viewer may see, in one query. The result is indexed like
// nsAdminMetadata; entries the viewer may not see, and IDs with no matching
// user, are left empty.
func lookupRegistrationUsers(nsAdminMetadata []server_structs.AdminMetadata, viewerID string, isAdmin bool) ([]RegistrationUsers, error) {
	out := make([]RegistrationUsers, len(nsAdminMetadata))
	ids := []string{}
	for _, meta := range nsAdminMetadata {
		if !canSeeRegistrationUsers(meta, viewerID, isAdmin) {
			continue
		}
		for _, id := range []string{meta.UserID, meta.ApproverID} {
			if id != "" {
				ids = append(ids, id)
			}
		}
	}
	cards, err := database.GetUserCards(database.ServerDatabase, ids)
	if err != nil {
		return nil, errors.Wrap(err, "failed to look up the users named by registrations")
	}
	cardFor := func(id string) *database.UserCard {
		if card, ok := cards[id]; ok {
			return &card
		}
		return nil
	}
	for idx, meta := range nsAdminMetadata {
		if !canSeeRegistrationUsers(meta, viewerID, isAdmin) {
			continue
		}
		out[idx] = RegistrationUsers{
			OwnerUser:    cardFor(meta.UserID),
			ApproverUser: cardFor(meta.ApproverID),
		}
	}
	return out, nil
}
