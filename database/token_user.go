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
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
)

// userIDClaim names the account a token was issued to by its users-table ID.
// Only this server's own issuer writes it (oauth2/issuer).
const userIDClaim = "user_id"

// ErrTokenUserRejected is the cause of every refusal ResolveTokenUser makes:
// the token is valid, but the account it names cannot be trusted to be the
// one it was issued to.
var ErrTokenUserRejected = errors.New("the token does not name a current account")

// ResolveTokenUser returns the account a verified token was issued to. Every
// service that turns a token into an account (the transfer API, the web UI's
// bearer tokens, the origin's archive service) resolves through here, so that
// one token is one account wherever it is presented.
//
// A token from this server's own issuer (config.GetLocalIssuerUrl) names its
// account in one of two ways:
//
//   - By ID, in the user_id claim. The ID never changes, so the token is that
//     account for as long as it lives, and is refused once the account is
//     deleted.
//   - By username, as its subject, when it carries no user_id: a token an
//     operator minted ("pelican-server origin token create --subject alice"),
//     or one from before the issuer stamped the claim. The subject is not an
//     identity: a local account's identity is (username, InternalIssuer) and a
//     federated account's is its IdP's, so (subject, issuer) would match no
//     account at all. A username can pass from one account to another,
//     though, by a rename or by deleting the account and enrolling a new one,
//     so the token is refused unless it was issued after the account took the
//     name. Without that, a token minted for one person would silently become
//     whoever holds the name next.
//
// The user_id claim is honored only from this server's issuer. The token has
// been verified against the keys of the issuer it names, so that issuer signed
// it; no other issuer, including an IdP that lets its users assert claims of
// their own, may say which account a token belongs to.
//
// A token from any other issuer names its account by identity: its (subject,
// issuer), whether the account's own or one linked to it.
//
// With create, a token that names no account is given one: under its username
// for this server's tokens, or through LookupOrBootstrapUser for an identity.
// Without, (nil, nil) is returned for it.
//
// tok must already be verified; this reads its claims and checks nothing else.
func ResolveTokenUser(db *gorm.DB, tok jwt.Token, create bool) (*User, error) {
	subject, issuer := tok.Subject(), tok.Issuer()
	if subject == "" || issuer == "" {
		return nil, fmt.Errorf("%w: it has no subject or no issuer", ErrTokenUserRejected)
	}
	if local := config.GetLocalIssuerUrl(); local == "" || issuer != local {
		return UserForIdentity(db, subject, issuer, create)
	}

	if claim, ok := tok.Get(userIDClaim); ok {
		if id, _ := claim.(string); id != "" {
			user, err := GetUserByID(db, id)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, fmt.Errorf("%w: the account it was issued to no longer exists", ErrTokenUserRejected)
			}
			return user, err
		}
	}

	user, err := GetUserByUsername(db, subject)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if !create {
			return nil, nil
		}
		// Made for this token, so the token cannot predate it.
		return enrollLocalUsername(db, subject)
	}
	if err != nil {
		return nil, err
	}
	if !issuedSince(tok.IssuedAt(), user.UsernameAssignedAt) {
		return nil, fmt.Errorf("%w: it names the account %q by username and was issued before that account took the name; issue a new token",
			ErrTokenUserRejected, subject)
	}
	return user, nil
}

// issuedSince reports whether a token issued at iat may name an account that
// took its username at assigned. A token's iat has whole-second precision, so
// the comparison is to the second; a token with no iat proves nothing and is
// refused.
func issuedSince(iat, assigned time.Time) bool {
	if iat.IsZero() {
		return false
	}
	return !iat.Before(assigned.Truncate(time.Second))
}

// enrollLocalUsername makes a local account under username, for a token of
// this server's that names one nobody holds.
//
// The account's internal identity, (username, InternalIssuer), may already
// belong to an account that has since been renamed away from the name.
// Creation then fails rather than handing the token that account: nothing in
// the token says it was meant for the person who used to be called this.
func enrollLocalUsername(db *gorm.DB, username string) (*User, error) {
	user, createErr := CreateUser(db, username, username, InternalIssuer, CreatorSelf())
	if createErr == nil {
		return user, nil
	}
	// A concurrent first request may have enrolled the name between the
	// lookup and the insert. That account is as new as this one would
	// have been.
	if user, err := GetUserByUsername(db, username); err == nil {
		return user, nil
	}
	if errors.Is(createErr, ErrUserExists) {
		return nil, fmt.Errorf("%w: the account that held the username %q has been renamed; issue a new token",
			ErrTokenUserRejected, username)
	}
	return nil, createErr
}
