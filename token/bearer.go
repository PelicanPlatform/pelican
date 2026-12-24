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

package token

import (
	"net/http"
	"strings"

	log "github.com/sirupsen/logrus"
)

// CutBearerPrefix removes a leading "Bearer" scheme from a credential and
// reports whether one was there.
//
// The scheme name is matched without regard to case. The separator may be a
// space or a literal "%20": an XRootD server forwards a client's Authorization
// header as the query parameter "?authz=Bearer%20<jwt>", and XrdSciTokens
// accepts the same spelling. On a match the remaining token is returned with
// surrounding whitespace removed. Without a match the input comes back
// unchanged; callers trim it themselves if they need to.
func CutBearerPrefix(s string) (token string, found bool) {
	for _, prefix := range []string{"bearer ", "bearer%20"} {
		if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
			return strings.TrimSpace(s[len(prefix):]), true
		}
	}
	return s, false
}

// StripBearerPrefix is CutBearerPrefix without the report: the token after a
// "Bearer" scheme, or the unchanged input when there is none. Use it where a
// bare token is acceptable, such as a query parameter.
func StripBearerPrefix(s string) string {
	token, _ := CutBearerPrefix(s)
	return token
}

// Up to this many tokens are looked at per request. XRootD's SciTokens plugin
// uses the same limit.
const MaxTokensPerRequest = 10

// FromRequest returns the bearer tokens a request carries, in the order a
// service should try them.  Every service that takes tokens on a request reads
// them this way, so that a client may present them however it can.  Tokens
// can come from:
//  1. Authorization header (may have multiple comma-separated tokens)
//  2. Query parameter "access_token" (standard)
//  3. Query parameter "authz" (non-standard)
//
// Each source may hold several tokens separated by commas. In the header every
// token must carry the "Bearer" scheme. In the query parameters the scheme is
// optional: an XRootD cache forwards the client's Authorization header as
// "?authz=Bearer%20<jwt>", commas included, so a comma-joined header arrives
// as one query value (see CutBearerPrefix).
func FromRequest(r *http.Request) []string {
	tokens := make([]string, 0)

	// Check Authorization header; entries with any other scheme are ignored
	if authHeader := r.Header.Get("Authorization"); authHeader != "" {
		// Split by comma to handle multiple tokens
		for _, part := range strings.Split(authHeader, ",") {
			// Only leading space is trimmed here: the scheme check needs the space after "Bearer"
			if tok, found := CutBearerPrefix(strings.TrimLeft(part, " \t")); found && tok != "" {
				tokens = append(tokens, tok)
			}
		}
	}

	// Check query parameters; each may repeat, and each value may be comma-joined
	query := r.URL.Query()
	for _, key := range []string{"access_token", "authz"} {
		for _, val := range query[key] {
			for _, part := range strings.Split(val, ",") {
				tok := strings.TrimSpace(StripBearerPrefix(strings.TrimLeft(part, " \t")))
				if tok != "" {
					tokens = append(tokens, tok)
				}
			}
		}
	}

	if len(tokens) > MaxTokensPerRequest {
		log.Warningf("Request for %s carried %d tokens, more than the %d allowed; treating it as having none", r.URL.Path, len(tokens), MaxTokensPerRequest)
		return []string{}
	}

	return tokens
}
