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

package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/param"
)

// This file serves as a db migration and could be removed once every
// registry has run it.

// migrateLegacyRegistrationApprovers rewrites each admin_metadata.approver_id
// that is an OIDC subject or a username onto the approver's Pelican user ID.
// A value is resolved, in order:
//
//  1. as a user ID already, so a legacy name that happens to be shaped like
//     an ID is never reinterpreted, and the migration is idempotent;
//  2. as the OIDC subject of exactly one live account, checking both the
//     account's own subject and its linked identities. An identity
//     provider never reassigns a subject, so this match is safe at any
//     time. Local accounts are excluded: their subject is their username;
//  3. as the username of a live account that already existed when the
//     registration was approved. An account created afterwards cannot have
//     approved it, so a username released and reclaimed since is never
//     credited with the approval. The built-in admin is exempt: its row can
//     postdate the approvals it made through the htpasswd login.
//
// A value that resolves to no single account is left as it is, and is
// retried on the next startup, after the approver's first login has
// created their account. Each one is logged as a warning naming the
// registration, the stored value and why it was left, including the
// accounts involved when a subject is ambiguous, so an operator can fix it.
func migrateLegacyRegistrationApprovers(db *gorm.DB) error {
	type candidate struct {
		id         int
		prefix     string
		approver   string
		approvedAt time.Time
	}

	// Read the raw JSON: legacy rows may carry an empty or malformed
	// admin_metadata column that the GORM JSON serializer would reject.
	var candidates []candidate
	values := make(map[string]struct{})
	if err := func() error {
		rows, err := db.Raw("SELECT id, prefix, admin_metadata FROM registrations").Rows()
		if err != nil {
			return errors.Wrap(err, "failed to list registrations")
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id     int
				prefix string
				meta   sql.NullString
			)
			if err := rows.Scan(&id, &prefix, &meta); err != nil {
				return errors.Wrap(err, "failed to scan registration row")
			}
			if !meta.Valid || meta.String == "" {
				continue
			}
			var parsed struct {
				ApproverID string    `json:"approver_id"`
				ApprovedAt time.Time `json:"approved_at"`
			}
			if err := json.Unmarshal([]byte(meta.String), &parsed); err != nil {
				log.Debugf("Skipping registration %d (%s): admin_metadata is not valid JSON: %v", id, prefix, err)
				continue
			}
			if parsed.ApproverID == "" {
				continue
			}
			candidates = append(candidates, candidate{id: id, prefix: prefix, approver: parsed.ApproverID, approvedAt: parsed.ApprovedAt})
			values[parsed.ApproverID] = struct{}{}
		}
		return rows.Err()
	}(); err != nil {
		return err
	}
	if len(candidates) == 0 {
		log.Debug("No approved registrations; no approvers to migrate")
		return nil
	}
	valueList := make([]string, 0, len(values))
	for v := range values {
		valueList = append(valueList, v)
	}

	// 1. Already a user ID. Unscoped: a soft-deleted account's ID still
	// names the person who approved.
	var idRows []User
	if err := db.Unscoped().Select("id").Where("id IN ?", valueList).Find(&idRows).Error; err != nil {
		return errors.Wrap(err, "failed to look up users by ID")
	}
	isID := make(map[string]bool, len(idRows))
	for _, u := range idRows {
		isID[u.ID] = true
	}

	// 2. OIDC subjects, from accounts and their linked identities. A
	// subject held by different accounts under different issuers can't be
	// attributed to one of them. Local accounts are left to the username
	// match: their subject is just their username, so it can be reused.
	localIssuer := param.Server_ExternalWebUrl.GetString()
	subjectOwners := make(map[string]map[string]struct{})
	addSubject := func(sub, userID string) {
		if subjectOwners[sub] == nil {
			subjectOwners[sub] = make(map[string]struct{})
		}
		subjectOwners[sub][userID] = struct{}{}
	}
	var subUsers []User
	if err := db.Select("id", "sub").Where("sub IN ? AND issuer <> ?", valueList, localIssuer).Find(&subUsers).Error; err != nil {
		return errors.Wrap(err, "failed to look up users by subject")
	}
	for _, u := range subUsers {
		addSubject(u.Sub, u.ID)
	}
	var identities []UserIdentity
	if err := db.Select("user_identities.user_id", "user_identities.sub").
		Joins("JOIN users ON users.id = user_identities.user_id AND users.deleted_at IS NULL").
		Where("user_identities.sub IN ? AND user_identities.issuer <> ?", valueList, localIssuer).
		Find(&identities).Error; err != nil {
		return errors.Wrap(err, "failed to look up identities by subject")
	}
	for _, ident := range identities {
		addSubject(ident.Sub, ident.UserID)
	}

	// 3. Usernames of live accounts; usernames are unique among them
	var nameUsers []User
	if err := db.Select("id", "username", "created_at").Where("username IN ?", valueList).Find(&nameUsers).Error; err != nil {
		return errors.Wrap(err, "failed to look up users by username")
	}
	byUsername := make(map[string]User, len(nameUsers))
	for _, u := range nameUsers {
		byUsername[u.Username] = u
	}
	builtinAdmin, err := BuiltinAdminUser(db)
	if err != nil {
		return errors.Wrap(err, "failed to look up the built-in admin")
	}

	// The accounts sharing an ambiguous subject, so the log can name them
	// for an operator to sort out
	ambiguousIDs := []string{}
	for _, owners := range subjectOwners {
		if len(owners) > 1 {
			for id := range owners {
				ambiguousIDs = append(ambiguousIDs, id)
			}
		}
	}
	accounts := make(map[string]User)
	if len(ambiguousIDs) > 0 {
		var rows []User
		if err := db.Select("id", "username", "sub", "issuer").Where("id IN ?", ambiguousIDs).Find(&rows).Error; err != nil {
			return errors.Wrap(err, "failed to look up the accounts sharing a subject")
		}
		for _, u := range rows {
			accounts[u.ID] = u
		}
	}
	describe := func(u User) string {
		return fmt.Sprintf("user %s (username %q, sub %q, issuer %q)", u.ID, u.Username, u.Sub, u.Issuer)
	}

	// resolve returns the approver's user ID, or why there isn't one
	resolve := func(c candidate) (userID string, ambiguous bool, reason string) {
		if owners := subjectOwners[c.approver]; len(owners) > 1 {
			descs := make([]string, 0, len(owners))
			for id := range owners {
				if u, ok := accounts[id]; ok {
					descs = append(descs, describe(u))
				} else {
					descs = append(descs, "user "+id)
				}
			}
			sort.Strings(descs)
			return "", true, "it is the OIDC subject of more than one account: " + strings.Join(descs, "; ")
		} else if len(owners) == 1 {
			for id := range owners {
				return id, false, ""
			}
		}
		if u, ok := byUsername[c.approver]; ok {
			if builtinAdmin != nil && u.ID == builtinAdmin.ID {
				return u.ID, false, ""
			}
			if !c.approvedAt.IsZero() && !u.CreatedAt.After(c.approvedAt) {
				return u.ID, false, ""
			}
			return "", false, fmt.Sprintf("it is the username of user %s, but that account was created at %s, after the approval at %s, so it may have reclaimed the name",
				u.ID, u.CreatedAt.UTC().Format(time.RFC3339), c.approvedAt.UTC().Format(time.RFC3339))
		}
		return "", false, "no account has it as an OIDC subject or a username; it is retried on each startup, so it resolves once that person signs in"
	}

	rewritten, unresolved, skippedAmbiguous := 0, 0, 0
	if err := db.Transaction(func(tx *gorm.DB) error {
		for _, c := range candidates {
			if isID[c.approver] {
				continue
			}
			userID, ambiguous, reason := resolve(c)
			if userID == "" {
				if ambiguous {
					skippedAmbiguous++
				} else {
					unresolved++
				}
				log.Warnf("Not migrating the approver of registration %d (%s), %q: %s", c.id, c.prefix, c.approver, reason)
				continue
			}
			// json_set rewrites only the approver_id key and leaves the rest
			// of the stored metadata byte-for-byte as it was.
			if err := tx.Exec(
				"UPDATE registrations SET admin_metadata = json_set(admin_metadata, '$.approver_id', ?) WHERE id = ?",
				userID, c.id,
			).Error; err != nil {
				return errors.Wrapf(err, "failed to migrate the approver of registration %d (%s)", c.id, c.prefix)
			}
			rewritten++
			log.Infof("Migrated the approver of registration %d (%s) from %s to Pelican user %s", c.id, c.prefix, c.approver, userID)
		}
		return nil
	}); err != nil {
		return err
	}

	log.Infof("Legacy registration approver migration: %d migrated, %d with no matching account, %d ambiguous; see the warnings above for each one left as is",
		rewritten, unresolved, skippedAmbiguous)
	return nil
}
