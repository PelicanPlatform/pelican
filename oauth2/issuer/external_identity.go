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

package issuer

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/param"
)

const (
	// maxExternalGroups bounds how many group names one foreign token can
	// contribute. A token asserting thousands of groups is either broken or
	// hostile; either way it should not be able to make scope computation
	// quadratic or produce an unusable token.
	maxExternalGroups = 256
	// maxExternalGroupLen bounds the length of a single group name.
	maxExternalGroupLen = 128
)

// ErrNoLinkedAccount is returned when a verified external identity has no
// Pelican account and the issuer is not configured to enroll one.
var ErrNoLinkedAccount = errors.New("no Pelican account is linked to this identity")

// ErrAccountNotActive is returned when the mapped account exists but has been
// deactivated (or soft-deleted) since it was linked.
var ErrAccountNotActive = errors.New("the Pelican account linked to this identity is not active")

// claimAsString reads a claim that should be a string, tolerating the numeric
// subjects some providers emit (GitHub-style integer IDs).
//
// This mirrors the coercion the web-login path already performs; a subject that
// changes representation between providers should not change the identity it
// maps to.
func claimAsString(parsed jwt.Token, name string) (string, bool) {
	if name == "sub" {
		if s := parsed.Subject(); s != "" {
			return s, true
		}
	}
	raw, ok := parsed.Get(name)
	if !ok {
		return "", false
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return "", false
		}
		return v, true
	case float64:
		// Reject anything that is not an exact integer: silently rounding a
		// subject would map two different users onto one account.
		if v != float64(int64(v)) {
			return "", false
		}
		return fmt.Sprintf("%d", int64(v)), true
	case int64:
		return fmt.Sprintf("%d", v), true
	case json.Number:
		return v.String(), true
	default:
		return "", false
	}
}

// ExternalSubject extracts the identity key from a verified token, per the
// issuer's configured subject claim.
func ExternalSubject(parsed jwt.Token, detail *ExternalIssuerDetail) (string, error) {
	sub, ok := claimAsString(parsed, detail.SubjectClaim)
	if !ok {
		return "", errors.Errorf("subject token has no usable %q claim", detail.SubjectClaim)
	}
	return sub, nil
}

// resolveOrPreviewExternalUser maps a verified identity to a local user,
// reporting whether enrollment would happen.
//
// Enrollment deliberately never tries to *match* an existing account by email
// or any other claim: whoever controls that claim at the foreign IdP would then
// choose which local account they land on. An identity is either already
// linked, or it is new.
//
// This does not go through database.ResolveTokenUser, the rule the transfer
// API and web UI use: an exchange needs username candidates from the issuer's
// configured claims, a creator stamp naming the issuer, and a refusal of
// inactive accounts. With the default SubjectClaim ("sub") both key a foreign
// identity the same way, on the verified (sub, iss) pair, so they land on the
// same account; any other SubjectClaim makes identities of its own.
//
// When enroll is false NOTHING is written: a not-yet-linked identity yields an
// in-memory, unsaved *database.User carrying only the username enrollment would
// choose, and wouldEnroll is true. This is what lets the admin "dry-run"
// endpoint answer "who would this become?" using the real decision path without
// the side effect of actually creating the account — a dry run that enrolled a
// user would be a surprising, and one-shot, mutation.
//
// A username that configuration grants authority to by name (an admin list, an
// authorization template's users list, or "root") is never enrolled as-is: a
// foreign IdP would otherwise choose to land on it before its rightful owner
// first signs in. Such a candidate becomes "<issuer name>-<candidate>".
func resolveOrPreviewExternalUser(db *gorm.DB, detail *ExternalIssuerDetail, parsed jwt.Token, enroll bool, reserved map[string]struct{}) (*database.User, bool, error) {
	sub, err := ExternalSubject(parsed, detail)
	if err != nil {
		return nil, false, err
	}
	// The identity is recorded under the token's verified `iss` exactly as
	// written, which is what web login and database.ResolveTokenUser key on
	// too. The configured IssuerURL is normalized (no trailing slash), so
	// keying on it would give a person who also signs in through this IdP a
	// second account whenever the IdP's issuer ends in "/".
	identityIssuer := parsed.Issuer()

	user, err := database.GetUserByIdentity(db, sub, identityIssuer)
	if err == nil {
		if user.Status != database.UserStatusActive {
			return nil, false, ErrAccountNotActive
		}
		return user, false, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, err
	}

	if !detail.AutoEnroll {
		return nil, false, ErrNoLinkedAccount
	}

	candidates := make([]string, 0, len(detail.UsernameClaims))
	for _, claim := range detail.UsernameClaims {
		if v, ok := claimAsString(parsed, claim); ok {
			candidates = append(candidates, v)
		}
	}
	if len(candidates) == 0 {
		// Fall back to the subject so enrollment still produces an account;
		// LookupOrBootstrapUser sanitizes and disambiguates it.
		candidates = append(candidates, sub)
	}
	if detail.UsernamePrefix != "" {
		// Every account this issuer creates carries its prefix, so its users
		// are told apart from local accounts by name. A name that is already
		// taken still gets a suffix from LookupOrBootstrapUser.
		for i, c := range candidates {
			candidates[i] = detail.UsernamePrefix + c
		}
	}
	candidates = unreservedCandidates(candidates, detail.Name, reserved)

	displayName := ""
	for _, claim := range []string{"name", "display_name", "preferred_username", "email"} {
		if v, ok := claimAsString(parsed, claim); ok {
			displayName = v
			break
		}
	}

	if !enroll {
		// Preview only: report the username enrollment would pick, without
		// creating anything. The name is never one an existing account holds,
		// so nothing computed from it afterwards can pick up that account's
		// grants.
		previewName, err := database.PreviewBootstrapUsername(db, candidates)
		if err != nil {
			return nil, false, err
		}
		return &database.User{Username: previewName}, true, nil
	}

	creator := database.Creator{
		UserID:       database.CreatorExternalExchange,
		AuthMethod:   database.AuthMethodBearerJWT,
		AuthMethodID: detail.Name,
	}
	user, err = database.LookupOrBootstrapUserWithCreator(db, sub, identityIssuer, displayName, candidates, creator)
	if err != nil {
		return nil, false, errors.Wrap(err, "failed to enroll a Pelican account for this identity")
	}
	log.Infof("Embedded issuer: enrolled user %s (%s) from external issuer %s via token exchange",
		user.Username, user.ID, detail.Name)
	return user, true, nil
}

// externalGroupsFromClaim reads the group names a foreign token asserts and
// turns them into names Pelican is willing to reason about.
//
// mapping is non-nil only in GroupModeMapped, where it is the complete
// allow-list: a name with no entry is dropped, and a name with one is replaced
// by the local group the operator chose. In GroupModeClaim the names survive
// filtering and are namespaced behind the issuer's prefix instead.
func externalGroupsFromClaim(detail *ExternalIssuerDetail, parsed jwt.Token, mapping map[string]string) []string {
	if detail.GroupClaim == "" {
		return nil
	}
	if detail.GroupMode != GroupModeClaim && detail.GroupMode != GroupModeMapped {
		return nil
	}
	raw, ok := parsed.Get(detail.GroupClaim)
	if !ok {
		return nil
	}

	var names []string
	switch v := raw.(type) {
	case string:
		// Some providers emit a comma-separated string rather than an array;
		// the web-login path already accepts both, so this one does too.
		names = strings.Split(v, ",")
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				names = append(names, s)
			}
		}
	case []string:
		names = v
	default:
		log.Debugf("Embedded issuer: group claim %q on external issuer %s is neither a string nor a list",
			detail.GroupClaim, detail.Name)
		return nil
	}

	patterns := make([]*regexp.Regexp, 0, len(detail.GroupAllowPatterns))
	for _, p := range detail.GroupAllowPatterns {
		re, err := compileGroupAllowPattern(p)
		if err != nil {
			// validateDetail compiles these at configuration time, so this
			// cannot happen for a parsed issuer. Should it ever, drop the
			// pattern rather than the safety property it was meant to provide.
			log.Warnf("Embedded issuer: external issuer %s has an uncompilable group pattern %q; ignoring it",
				detail.Name, p)
			continue
		}
		patterns = append(patterns, re)
	}

	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > maxExternalGroupLen {
			continue
		}
		if strings.IndexFunc(name, unicode.IsControl) >= 0 {
			continue
		}
		if len(patterns) > 0 {
			matched := false
			for _, re := range patterns {
				if re.MatchString(name) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}

		var produced string
		if detail.GroupMode == GroupModeMapped {
			// The mapping is the allow-list: an unmapped assertion contributes
			// nothing. The result is a plain local group name, deliberately
			// unprefixed — the operator already said what it should be.
			local, ok := mapping[name]
			if !ok {
				continue
			}
			produced = local
		} else {
			// The prefix is the trust boundary. Group names are bearer
			// authority — $GROUP in Issuer.AuthorizationTemplates, and the
			// name-keyed lookups behind group scopes — so a foreign name lands
			// in its own namespace unless the operator asked for flat names.
			produced = detail.GroupPrefix + name
		}

		// A group name becomes part of a path ($GROUP in a template), so it
		// must stay inside the place it is put. Names may contain "/"
		// (Keycloak sends full group paths such as "/cms/prod"), but no "."
		// or ".." segment, and no "\" or "%" that could stand for one.
		if !isSafeGroupPath(produced) {
			log.Debugf("Embedded issuer: dropping group %q from external issuer %s: it contains a dot segment, a backslash or a percent sign",
				name, detail.Name)
			continue
		}

		// Final safety net, applied AFTER prefixing/mapping: a foreign token
		// must never contribute a reserved ACL name (the all-authenticated
		// sentinel, or a "user-<username>" personal group). Filtering the
		// produced name — not the raw one — is what makes this hold in flat
		// mode and even when an operator sets a prefix like "user-": either way
		// the result is rejected here rather than impersonating a user's
		// personal grants. A normal prefix ("keycloak:user-victim") is not
		// reserved and passes, correctly namespaced.
		if database.IsReservedACLGroupName(produced) {
			log.Warnf("Embedded issuer: external issuer %s asserted group %q which maps to reserved ACL name %q; dropping it",
				detail.Name, name, produced)
			continue
		}
		out = append(out, produced)
		if len(out) >= maxExternalGroups {
			log.Warnf("Embedded issuer: external issuer %s asserted more than %d groups; truncating",
				detail.Name, maxExternalGroups)
			break
		}
	}
	return out
}

// ResolveExternalGroups produces the group list used to compute the exchanged
// token's authorizations: the foreign token's groups (namespaced) unioned with
// the user's local memberships, per the issuer's configuration. It also returns
// the local memberships alone, which are the only groups allowed to confer a
// role (see authorizeExchangedUser).
func ResolveExternalGroups(db *gorm.DB, detail *ExternalIssuerDetail, parsed jwt.Token, user *database.User, mapping map[string]string) (groups, localGroups []string, err error) {
	groups = externalGroupsFromClaim(detail, parsed, mapping)

	// Only memberships that may grant: a mirrored membership the user's
	// login IdP has stopped asserting no longer counts, here as on every other
	// path that hands out authority.
	if detail.IncludeLocalGroups && db != nil && user != nil && user.ID != "" {
		localGroups, err = database.GroupNamesForGranting(db, user.ID)
		if err != nil {
			return nil, nil, errors.Wrap(err, "failed to load local group memberships")
		}
		groups = append(groups, localGroups...)
	}

	// De-duplicate while preserving order so the token's wlcg.groups claim is
	// stable across exchanges.
	seen := make(map[string]bool, len(groups))
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	return out, localGroups, nil
}

// isSafeGroupPath reports whether a group name, used as a path segment, stays
// where it is put: no "." or ".." segment, no backslash, no percent-encoding.
func isSafeGroupPath(name string) bool {
	if strings.ContainsAny(name, "\\%") {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// compileGroupAllowPattern compiles a GroupAllowPatterns entry so that it must
// match the whole group name: an unanchored "cms" would otherwise also admit
// "x/../cms" or "notcms".
func compileGroupAllowPattern(p string) (*regexp.Regexp, error) {
	return regexp.Compile("^(?:" + p + ")$")
}

// enrollmentReservedNames lists the usernames configuration grants authority
// to by name, which enrollment must not hand to a foreign identity. rules are
// the namespace's authorization templates (nil for the global ones).
func enrollmentReservedNames(rules []*oa4mp.CompiledAuthz) map[string]struct{} {
	reserved := map[string]struct{}{"root": {}}
	for _, list := range [][]string{
		param.Server_UIAdminUsers.GetStringSlice(),
		param.Server_UserAdminUsers.GetStringSlice(),
		param.Server_CollectionAdminUsers.GetStringSlice(),
		oa4mp.TemplateUsernames(rules),
	} {
		for _, name := range list {
			reserved[strings.ToLower(name)] = struct{}{}
		}
	}
	return reserved
}

// unreservedCandidates moves any reserved username candidate under the
// issuer's name, and drops one that is reserved even then. Candidates are
// compared as LookupOrBootstrapUser will store them, after sanitizing, and
// without regard to case.
func unreservedCandidates(candidates []string, issuerName string, reserved map[string]struct{}) []string {
	isReserved := func(name string) bool {
		_, ok := reserved[strings.ToLower(name)]
		return ok
	}
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		s := database.SanitizeIdentifier(c)
		if s == "" || !isReserved(s) {
			out = append(out, c)
			continue
		}
		if moved := database.SanitizeIdentifier(issuerName + "-" + s); moved != "" && !isReserved(moved) {
			out = append(out, moved)
		}
	}
	if len(out) == 0 {
		// LookupOrBootstrapUser needs a candidate; it adds a random suffix
		// when this one is taken.
		out = append(out, database.SanitizeIdentifier(issuerName+"-user"))
	}
	return out
}
