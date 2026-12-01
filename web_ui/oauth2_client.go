/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	pelican_oauth2 "github.com/pelicanplatform/pelican/oauth2"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
)

const (
	oauthLoginPath    = "/api/v1.0/auth/oauth/login"
	oauthCallbackPath = "/api/v1.0/auth/oauth/callback"
)

var (
	oauthConfig      *oauth2.Config
	oauthUserInfoUrl = "" // Value will be set at ConfigOAuthClientAPIs
)

// Parse the OAuth2 callback state into a key-val map. Error if keys are duplicated
// state is the url-decoded value of the query parameter "state" in the the OAuth2 callback request
func ParseOAuthState(state string) (metadata map[string]string, err error) {
	metadata = map[string]string{}
	if state == "" {
		return metadata, nil
	}

	stateBytes, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to base64 decode the OAuth state: %v", state)
	}
	state = string(stateBytes)

	keyvals := strings.Split(state, "&")
	metadata = map[string]string{}
	for _, kvStr := range keyvals {
		kvpair := strings.SplitN(kvStr, "=", 2)
		if len(kvpair) < 2 {
			continue
		}
		key := kvpair[0]
		val, err := url.QueryUnescape(kvpair[1])
		if err != nil {
			return nil, errors.Wrapf(err, "failed to unescape the value for the key %s:%s", key, val)
		}
		if _, ok := metadata[key]; ok {
			return nil, fmt.Errorf("duplicated keys %s:%s", key, state)
		}
		metadata[key] = val
	}
	return
}

// Generate the state for the authentication request in OAuth2 code flow.
// The metadata are formatted similar to url query parameters:
//
// key1=val1&key2=val2
//
// where values are url-encoded. We then base64 encode the resulting string
// in order to ensure that over-zealous providers do not treat the final URL
// as a double-encoding attack or somesuch.
func GenerateOAuthState(metadata map[string]string) string {
	metaStr := ""
	for key, val := range metadata {
		metaStr += key + "=" + url.QueryEscape(val) + "&"
	}
	metaStr = strings.TrimSuffix(metaStr, "&")
	return base64.RawURLEncoding.EncodeToString([]byte(metaStr))
}

// Generate a 16B random string and set as the value of ctx session key "oauthstate"
// return a string for OAuth2 "state" query parameter including the random string and other
// metadata
func GenerateCSRFCookie(ctx *gin.Context, metadata map[string]string) (string, error) {
	session := sessions.Default(ctx)

	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}

	pkceStr := base64.URLEncoding.EncodeToString(b)
	session.Set("oauthstate", pkceStr)
	err = session.Save()
	if err != nil {
		return "", err
	}
	if _, ok := metadata["pkce"]; ok {
		return "", errors.New("key \"pkce\" is not allowed")
	}
	metadata["pkce"] = pkceStr
	metaStr := GenerateOAuthState(metadata)
	return metaStr, nil
}

// OAuthLoginInput documents the query parameters of GET /auth/oauth/login,
// which the handler binds into server_structs.OAuthLoginRequest.
type OAuthLoginInput struct {
	NextURL string `query:"nextUrl" doc:"Where to send the user after a successful login; only a relative URL is honored, anything else sends the user to /"`
}

var oauthLoginRoute = httpapi.Define[OAuthLoginInput, struct{}](huma.Operation{
	OperationID: "oauthLogin",
	Method:      http.MethodGet,
	Path:        oauthLoginPath,
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Start an OAuth2/OIDC login",
	Description: "Redirects the user to the configured OAuth2 provider's authorization page (CILogon by default), " +
		"after storing a CSRF token in the session cookie. Registered only when the server has an OIDC client configured.",
	DefaultStatus: http.StatusTemporaryRedirect,
}, httpapi.ResponseBody[httpapi.NoBody](http.StatusTemporaryRedirect, "Redirect to the OAuth2 provider's authorization page"),
	httpapi.Errors(http.StatusInternalServerError))

// OAuthCallbackInput documents the query parameters of GET
// /auth/oauth/callback, which the handler binds into
// server_structs.OAuthCallbackRequest.
type OAuthCallbackInput struct {
	State string `query:"state" doc:"The state passed along from the start of the login, in the form key1=val1&key2=val2: pkce (required) is the CSRF token, nextUrl (optional) the redirect target"`
	Code  string `query:"code" doc:"The authorization code issued by the OAuth2 provider"`
}

var oauthCallbackRoute = httpapi.Define[OAuthCallbackInput, struct{}](huma.Operation{
	OperationID: "oauthCallback",
	Method:      http.MethodGet,
	Path:        oauthCallbackPath,
	Tags:        []string{httpapi.TagAuth},
	Summary:     "OAuth2/OIDC login callback",
	Description: "The OAuth2 provider redirects the user here after authentication. " +
		"The server checks the CSRF token, exchanges the code for a token, looks up the user's identity and groups, " +
		"sets the `login` cookie and redirects the user to the `nextUrl` given when the login started, or to `/`. " +
		"Registered only when the server has an OIDC client configured.",
	DefaultStatus: http.StatusTemporaryRedirect,
}, httpapi.ResponseBody[httpapi.NoBody](http.StatusTemporaryRedirect, "Logged in; redirect to nextUrl or /"),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

// Handler to redirect user to the login page of OAuth2 provider
// You can pass an optional next_url as query param if you want the user
// to be redirected back to where they were before hitting the login when
// the user is successfully authenticated against the OAuth2 provider
func handleOAuthLogin(ctx *gin.Context) {
	req := server_structs.OAuthLoginRequest{}
	if ctx.ShouldBindQuery(&req) != nil {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Failed to bind next url",
			})
	}

	// CSRF token is required, embed next URL to the state
	csrfState, err := GenerateCSRFCookie(ctx, map[string]string{"nextUrl": req.NextUrl})

	if err != nil {
		log.Errorf("Failed to generate CSRF token: %v", err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Failed to generate CSRF token",
			})
		return
	}

	redirectUrl := oauthConfig.AuthCodeURL(csrfState)
	ctx.Redirect(http.StatusTemporaryRedirect, redirectUrl)
}

// Fetch GitHub organization memberships for the authenticated user
// Uses the OAuth access token to call GitHub's /user/orgs endpoint
func fetchGitHubOrganizations(accessToken string) ([]string, error) {
	client := config.GetClient()

	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user/orgs", nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GitHub orgs request")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "failed to fetch GitHub organizations")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, errors.Wrap(err, "failed to read GitHub orgs response")
	}

	if resp.StatusCode != http.StatusOK {
		log.Errorf("GitHub orgs API returned status %d with body: %s", resp.StatusCode, string(body))
		return nil, errors.Errorf("GitHub orgs API returned status %d", resp.StatusCode)
	}

	var orgs []struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(body, &orgs); err != nil {
		return nil, errors.Wrap(err, "failed to parse GitHub orgs response")
	}

	groups := make([]string, 0, len(orgs))
	for _, org := range orgs {
		groups = append(groups, org.Login)
	}

	log.Debugf("Fetched %d GitHub organizations for user", len(groups))
	return groups, nil
}

// pickDisplayName returns a friendly label for the user from the IdP claims.
// Display name is purely a UI concern (never used for authorization), so the
// fallback list is biased toward the most human-readable claims first; if
// nothing fires, returns the supplied fallback (typically the chosen username).
func pickDisplayName(claims map[string]interface{}, fallback string) string {
	for _, c := range []string{"name", "preferred_username", "given_name", "email"} {
		if v, ok := claims[c]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return fallback
}

// GroupsForLogin returns the groups the CONFIGURED source asserts for a
// user, on a login path that has no token to read them from — the
// password and init-code handlers.
//
// The second return says whether the configured source was actually
// consulted. It is not the same as "groups is empty": a file with no
// entry for a user is an authoritative statement that they are in no
// groups, whereas an `oidc` server reached through a password login has
// simply not been asked. Only the first may be recorded, which is what
// keeps a non-authoritative path from ruling an account out.
func GroupsForLogin(user *database.User) (groups []string, consulted bool, err error) {
	switch database.ConfiguredGroupSource() {
	case database.GroupSourceFile:
		groups, err = generateGroupInfo(user.Username)
		// A read or parse failure is not an assertion of anything.
		return groups, err == nil, err
	case database.GroupSourcePelican:
		// Membership already lives in group_members; nothing to mirror,
		// but the cookie still needs the names.
		var memberGroups []database.Group
		memberGroups, err = database.GetMemberGroups(database.ServerDatabase, user.ID)
		if err != nil {
			return nil, false, err
		}
		groups = make([]string, 0, len(memberGroups))
		for _, g := range memberGroups {
			groups = append(groups, g.Name)
		}
		return groups, false, nil
	}
	// oidc / github decide membership from a token this path does not
	// have, and "" means nothing decides it. Either way we have learned
	// nothing about this account.
	return nil, false, nil
}

// RecordAssertedGroups reconciles what a provider just asserted about
// one user: the group names get `groups` records stamped with that
// provider, and the user's memberships in them are mirrored into
// `group_members`. Every path that learns a caller's groups from a
// provider — the OIDC claim, the group file, GitHub organizations —
// funnels through here.
//
// Two different things depend on each half. The group record gives the
// name a stable ID for ACLs and scopes to key on, and holds the name
// against an unprivileged user creating a group that shadows it. The
// mirrored membership is what lets Pelican answer a question about this
// user when they are NOT the one making the request — whether a share's
// owner still has access to its parent, whether an account a
// user-administrator is about to act on is itself an admin — and it is
// what fills an asserted group's member list in the UI. See
// database.EnsureAssertedGroups and MirrorAssertedGroupMemberships.
//
// `userID` may be empty only when the caller genuinely has no user
// record; the group records are still written, the memberships are not.
// An empty `groups` is meaningful rather than a no-op: it means the
// provider asserts nothing for this user now, and retracts whatever it
// asserted before.
//
// Failures are logged and swallowed: this is bookkeeping, and a login
// must not fail over it. The next login retries.
//
// `source` must be the provider that actually asserted these names. Do
// NOT feed this group names out of arbitrary federation bearer tokens;
// a foreign issuer could then reserve names on this server, and mirror
// memberships in them.
func RecordAssertedGroups(source database.GroupSource, userID, who string, groups []string) {
	if database.ServerDatabase == nil {
		return
	}
	accepted, err := database.EnsureAssertedGroups(database.ServerDatabase, source, groups)
	if err != nil {
		log.Warnf("Failed to record groups asserted by the %s source for %s: %v", source, who, err)
		return
	}
	if userID == "" {
		return
	}
	// Mirror only the names that got a record. A name EnsureAssertedGroups
	// declined — one a Pelican-created group already holds — must not
	// receive a mirrored membership, because nothing could then remove
	// it: RemoveGroupMember and LeaveGroup both refuse a mirrored row.
	if err := database.MirrorAssertedGroupMemberships(database.ServerDatabase, source, userID, accepted); err != nil {
		log.Warnf("Failed to mirror %s group memberships for %s: %v", source, who, err)
		// Do not record an observation we did not complete: leaving the
		// account GroupAdminUnknown keeps the restricting guard
		// conservative, which is the right way to fail here.
		return
	}
	// This is the moment Pelican actually knows what groups the provider
	// puts this account in, so it is the moment to latch what that
	// implies about administrator privileges.
	//
	// This is drawn from the ASSERTED groups, not from `accepted`: a
	// name declined because a Pelican group holds it still tells us the
	// provider puts this account in a group of that name, and if that
	// name is in Server.AdminGroups the account may hold admin through
	// it. Ruling the account out on a narrower list than the one that
	// grants would be the wrong direction for a restricting check.
	if err := database.RecordGroupAdminObservation(database.ServerDatabase, userID, assertsAdminGroup(groups)); err != nil {
		log.Warnf("Failed to record the group-admin observation for %s: %v", who, err)
	}
}

// assertsAdminGroup reports whether any of the asserted names is a group
// that would confer server.admin — i.e. whether observing this set has
// to latch the account as a possible administrator.
//
// It applies the same auth-template-eligibility filter the scope
// evaluator does, so a group a user created for themselves cannot latch
// their own account.
func assertsAdminGroup(groups []string) bool {
	if len(groups) == 0 {
		return false
	}
	// Ask the real scope evaluator rather than re-implementing the
	// Server.AdminGroups match. Duplicating it meant missing the other
	// way a group confers administrator privilege: a scope granted to
	// the group directly through group_scopes. That gap was invisible
	// while the provider still asserted the membership, because the
	// restricting guard's first test evaluates the account's current
	// privileges and would see it — and it opened exactly when the latch
	// is supposed to matter, once the provider retracted the membership
	// and that evidence was gone.
	//
	// The identity deliberately carries ONLY the groups: no ID and no
	// username, so nothing the ACCOUNT holds in its own right can
	// contribute. database.EffectiveScopes skips user_scopes entirely
	// for an empty ID, and the username matchers return early, which is
	// what keeps this a question about groups — as group_admin_status
	// claims to be.
	return slices.Contains(
		EffectiveScopesForIdentity(UserIdentity{Groups: groups}),
		token_scopes.Server_Admin)
}

// Given a user name, return the list of groups they belong to according
// to Issuer.GroupFile.
//
// It reads the file and nothing else. Recording what it found is
// the caller's job via RecordAssertedGroups, because mirroring a
// membership needs the user's ID and this function only has a name.
// Every caller must do so — the file provider is reached from the
// password-login and init-code paths as well as from
// generateUserGroupInfo.
func generateGroupInfo(user string) (groups []string, err error) {
	table, err := readGroupFile()
	if err != nil {
		return nil, err
	}
	return table[user], nil
}

// readGroupFile parses Issuer.GroupFile into its username -> groups
// table. An unset file yields an empty table and no error; the file is
// then simply not a source of anything.
//
// Callers that reconcile MANY users should read the table once through
// this and index it themselves, rather than calling generateGroupInfo
// per user: a pass that re-reads the file for every account can observe
// it half-edited, and a read error partway through would otherwise leave
// earlier accounts reconciled against a file the later ones never saw.
func readGroupFile() (map[string][]string, error) {
	groupFile := param.Issuer_GroupFile.GetString()
	if groupFile == "" {
		return map[string][]string{}, nil
	}
	groupBytes, err := os.ReadFile(groupFile)
	if err != nil {
		return nil, errors.Wrap(err, "failed to read Issuer.GroupFile for group information")
	}
	var groupTable map[string][]string
	if err = json.Unmarshal(groupBytes, &groupTable); err != nil {
		return nil, errors.Wrapf(err, "failed to parse Issuer.GroupFile (%s) as JSON", groupFile)
	}
	return groupTable, nil
}

// Given the maps for the UserInfo and ID token JSON objects, generate
// user/group information according to the current policy.
// The accessToken parameter is optional and only used when GroupSource is "github"
func generateUserGroupInfo(userInfo map[string]interface{}, idToken map[string]interface{}, accessToken string) (userRecord *database.User, groups []string, err error) {
	claimsSource := maps.Clone(userInfo)
	if param.Issuer_OIDCPreferClaimsFromIDToken.GetBool() {
		maps.Copy(claimsSource, idToken)
	}
	// User-record concept reference (see comment on database.User):
	//   - Username     : authorization identifier; admin-controlled after first
	//                    login; bootstrapped here from the IdP claims.
	//   - DisplayName  : human label; self-editable; chosen here for a friendly
	//                    initial value but never used for authorization.
	//   - Sub / Issuer : linked OIDC identity; never authoritative for authz.
	//   - ID           : opaque internal primary key.
	//
	// The two values come from different claim lists because they answer
	// different questions: "what stable handle do we authorize against" vs
	// "what does this person want shown back to them in the UI?"

	// --- Username derivation -------------------------------------------------
	//
	// Source order (first non-empty candidate wins; on collision with another
	// account, walk to the next candidate):
	//   1. Server.AutoEnrollUsernameClaims (operator-configured list), or the
	//      historical heuristic when unset and the legacy single-claim setting
	//      defaults to "sub".
	//   2. Issuer.OIDCAuthenticationUserClaim (legacy single-claim setting)
	//      appended last as the ultimate fallback.
	userClaim := param.Issuer_OIDCAuthenticationUserClaim.GetString()
	if userClaim == "" {
		userClaim = "sub"
	}
	var usernameClaims []string
	if cfg := param.Server_AutoEnrollUsernameClaims.GetStringSlice(); len(cfg) > 0 {
		usernameClaims = append(usernameClaims, cfg...)
	} else if userClaim == "sub" {
		// Sub from e.g. CILogon often looks like an opaque URL (#3044), so the
		// historical fallback walks the standard OIDC string claims first.
		usernameClaims = []string{"preferred_username", "email", "nickname"}
	}
	if !slices.Contains(usernameClaims, userClaim) {
		usernameClaims = append(usernameClaims, userClaim)
	}

	type usernameCandidate struct{ claim, value string }
	var resolved []usernameCandidate
	for _, c := range usernameClaims {
		val, ok := claimsSource[c]
		if !ok {
			continue
		}
		strVal, ok := val.(string)
		if !ok || strVal == "" {
			continue
		}
		if param.Issuer_UserStripDomain.GetBool() {
			if at := strings.LastIndex(strVal, "@"); at >= 0 {
				strVal = strVal[:at]
			}
		}
		if strVal == "" {
			continue
		}
		resolved = append(resolved, usernameCandidate{c, strVal})
	}
	if len(resolved) == 0 {
		log.Errorln("User info endpoint did not return any usable identity claim from", usernameClaims)
		err = errors.New("identity provider did not return an identity for logged-in user")
		return
	}
	username := resolved[0].value
	if resolved[0].claim != userClaim {
		log.Debugf("Bootstrapping username from claim '%s': %s", resolved[0].claim, username)
	}

	// --- Display name derivation --------------------------------------------
	//
	// Display name is purely a human label and is updated to whatever the IdP
	// reports on each login (so a user who renames themselves at the IdP gets
	// a refreshed label here without an admin touch). Falls back to the
	// chosen username when the IdP gives nothing friendly.
	displayName := pickDisplayName(claimsSource, username)

	// Get the subject (sub) claim - this uniquely identifies the user at the identity provider
	// For OIDC, this is the standard "sub" claim. For OAuth2 providers like GitHub, we may need
	// to use a different claim (e.g., "id" for GitHub)
	subClaim := param.Issuer_OIDCSubjectClaim.GetString()
	if subClaim == "" {
		subClaim = "sub"
	}

	subIface, ok := claimsSource[subClaim]
	var sub string
	if !ok {
		// If the sub claim is not found, log a warning and fall back to the username
		// This allows OAuth2 providers that don't provide a sub claim to still work
		log.Warnf("User info endpoint did not return a value for the subject claim '%s', falling back to username '%s'", subClaim, username)
		sub = username
	} else {
		// Try to convert the sub claim to a string
		if subStr, ok := subIface.(string); ok {
			sub = subStr
		} else if subNum, ok := subIface.(float64); ok {
			// Some providers (like GitHub) return a numeric ID
			// Convert to int64 first to avoid floating-point precision issues
			if subNum >= 0 && subNum <= float64(^uint64(0)>>1) && subNum == float64(int64(subNum)) {
				sub = fmt.Sprintf("%d", int64(subNum))
			} else {
				log.Errorf("User info endpoint returned an out-of-range numeric value for the subject claim '%s': %v", subClaim, subNum)
				err = errors.New("identity provider returned an invalid numeric subject for logged-in user")
				return
			}
		} else {
			log.Errorf("User info endpoint returned a non-string/non-numeric value for the subject claim '%s'", subClaim)
			err = errors.New("identity provider did not return a valid subject for logged-in user")
			return
		}
	}

	// Get the issuer claim - this identifies the authentication provider
	// For OIDC, this is the standard "iss" claim. For OAuth2 providers like GitHub,
	// we may need to fall back to a configured value or the OIDC.Issuer setting
	issuerClaimName := param.Issuer_OIDCIssuerClaim.GetString()
	if issuerClaimName == "" {
		issuerClaimName = "iss"
	}

	issuerClaimValueIface, ok := claimsSource[issuerClaimName]
	var issuerClaimValue string
	if !ok {
		// If the issuer claim is not found in the user info, fall back to OIDC.Issuer or authorization endpoint
		log.Warnf("User info endpoint did not return a value for the issuer claim '%s'", issuerClaimName)

		// Try to get from OIDC.Issuer configuration
		if param.OIDC_Issuer.IsSet() {
			issuerClaimValue = param.OIDC_Issuer.GetString()
			log.Debugf("Using OIDC.Issuer as issuer: %s", issuerClaimValue)
		} else if param.OIDC_AuthorizationEndpoint.IsSet() {
			// Fall back to using the authorization endpoint hostname as the issuer
			authEndpoint := param.OIDC_AuthorizationEndpoint.GetString()
			parsedURL, parseErr := url.Parse(authEndpoint)
			if parseErr == nil {
				// Construct the issuer URL from scheme and host
				issuerURL := &url.URL{
					Scheme: parsedURL.Scheme,
					Host:   parsedURL.Host,
				}
				issuerClaimValue = issuerURL.String()
				log.Debugf("Using authorization endpoint host as issuer: %s", issuerClaimValue)
			} else {
				log.Errorf("Failed to parse authorization endpoint to determine issuer")
				err = errors.New("identity provider did not return an issuer and unable to determine one from configuration")
				return
			}
		} else {
			log.Errorf("Unable to determine issuer: no '%s' claim in user info and OIDC.Issuer is not set", issuerClaimName)
			err = errors.New("identity provider did not return an issuer claim value")
			return
		}
	} else {
		var ok bool
		issuerClaimValue, ok = issuerClaimValueIface.(string)
		if !ok {
			log.Errorf("'%s' field of user info response from auth provider is not a string", issuerClaimName)
			err = errors.New("identity provider returned an invalid issuer claim value")
			return
		}
	}

	// Bootstrap or link the user record. Two cases:
	//   1. Identity (sub, issuer) already known → reuse the existing user; just
	//      refresh the display name if the IdP now reports a friendlier label.
	//      Username is *not* changed here — once an account exists, only an
	//      admin may rename it.
	//   2. New identity → create a fresh user. The chosen username comes from
	//      the resolved candidate list; on a unique-constraint collision (some
	//      other account already owns that username) we walk to the next
	//      candidate. If every candidate collides we fall back to a
	//      disambiguated form of the first candidate.
	usernameCandidateValues := make([]string, len(resolved))
	for i, c := range resolved {
		usernameCandidateValues[i] = c.value
	}
	userRecord, err = database.LookupOrBootstrapUser(
		database.ServerDatabase, sub, issuerClaimValue, displayName,
		usernameCandidateValues,
	)
	if err != nil {
		return nil, nil, err
	}

	groupSource := strings.ToLower(param.Issuer_GroupSource.GetString())
	switch groupSource {
	case database.GroupSourceTypeOIDC:
		// A token with no group claim at all counts as "this account is
		// in no groups", not as "we could not ask" — so the mirrored
		// memberships are retracted, same as for a claim that is present
		// and empty. This is a deliberate choice: the alternative,
		// treating an absent claim as unanswered, leaves a retracted
		// membership alive until its TTL on every IdP that simply omits
		// the claim rather than sending an empty one.
		//
		// The cost is that mistyping Issuer.OIDCGroupClaim silently
		// strips mirrored memberships at each login instead of failing
		// loudly. It fails toward less access, and those memberships
		// only existed because that same claim put them there.
		//
		// The login paths that hold no token are different, and must
		// stay different: they report `consulted` false rather than an
		// empty answer. See GroupsForLogin.
		groupClaim := param.Issuer_OIDCGroupClaim.GetString()
		groupList, ok := claimsSource[groupClaim]
		if ok {
			if groupsStr, ok := groupList.(string); ok {
				groupsInfo := strings.Split(groupsStr, ",")
				groups = make([]string, 0, len(groupsInfo))
				for _, groupRaw := range groupsInfo {
					group := strings.TrimSpace(groupRaw)
					if group != "" {
						groups = append(groups, group)
					}
				}
			} else if groupsTmp, ok := groupList.([]interface{}); ok {
				groups = make([]string, 0, len(groupsTmp))
				for _, groupObj := range groupsTmp {
					if groupStr, ok := groupObj.(string); ok {
						groups = append(groups, groupStr)
					}
				}
			}
		}
	case database.GroupSourceTypeFile:
		groups, err = generateGroupInfo(username)
		if err != nil {
			return nil, nil, err
		}
	case database.GroupSourceTypeInternal:
		log.Debugf("Getting groups for user %s (ID: %s)", username, userRecord.ID)
		groupList, err := database.GetMemberGroups(database.ServerDatabase, userRecord.ID)
		if err != nil {
			return nil, nil, err
		}
		groups = make([]string, 0, len(groupList))
		for _, group := range groupList {
			groups = append(groups, group.Name)
		}
	case database.GroupSourceTypeGitHub:
		if accessToken == "" {
			log.Errorf("GitHub group source requires an access token")
			err = errors.New("GitHub group source requires an access token")
			return nil, nil, err
		}
		groups, err = fetchGitHubOrganizations(accessToken)
		if err != nil {
			log.Errorf("Failed to fetch GitHub organizations: %v", err)
			return nil, nil, errors.Wrap(err, "failed to fetch GitHub organizations")
		}
	case "", "none":
		log.Debugf("No group source specified; no groups will be used")
		return
	default:
		err = errors.Errorf("invalid group source: %s", groupSource)
		return nil, nil, err
	}

	// Record what this provider asserted — the group records and this
	// user's memberships in them — under whichever source the operator
	// configured. `internal` is reading those rows in the first place,
	// so IsAsserted() skips it. The switch above already refused any
	// value ConfiguredGroupSource does not know, so a provider added
	// there without a case here records nothing rather than recording
	// under the wrong name.
	if source := database.ConfiguredGroupSource(); source.IsAsserted() {
		RecordAssertedGroups(source, userRecord.ID, username, groups)
	}

	log.Debugf("Groups for user %s (source=%s): %v", username, groupSource, groups)
	return userRecord, groups, nil
}

// Handle the callback request when the user is successfully authenticated.
// Get the user's info and issue our token for accessing the web UI.
func handleOAuthCallback(ctx *gin.Context) {
	session := sessions.Default(ctx)
	c := context.Background()
	csrfFromSession := session.Get("oauthstate")
	if csrfFromSession == nil {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid OAuth callback: CSRF token from cookie is missing",
			})
		return
	}

	req := server_structs.OAuthCallbackRequest{}
	if ctx.ShouldBindQuery(&req) != nil {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Invalid OAuth callback: fail to bind CSRF token from state query: ", ctx.Request.URL),
			})
		return
	}

	stateMap, err := ParseOAuthState(req.State)
	if err != nil {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Invalid OAuth callback: failed to parse state metadata", ctx.Request.URL),
			})
		return
	}
	pkce, ok := stateMap["pkce"]
	if !ok {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Invalid OAuth callback: pkce is missing from the callback state", ctx.Request.URL),
			})
		return
	}

	nextURL := stateMap["nextUrl"]

	if pkce != csrfFromSession {
		ctx.JSON(http.StatusBadRequest,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Invalid OAuth callback: CSRF token doesn't match: ", ctx.Request.URL),
			})
		return
	}

	// We need this token only to get the user's info.
	// We will later issue our own token for user access.
	token, err := oauthConfig.Exchange(c, req.Code)
	if err != nil {
		log.Errorf("Error in exchanging code for token:  %v", err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Error in exchanging code for token: ", ctx.Request.URL),
			})
		return
	}

	var idToken = make(map[string]interface{})
	if idTokenRaw := token.Extra("id_token"); idTokenRaw != nil {
		// Check if the id_token is a non-empty string before parsing
		// Some OAuth2 providers (e.g., GitHub) don't provide an ID token
		idTokenStr, ok := idTokenRaw.(string)
		if !ok || idTokenStr == "" {
			log.Debugf("ID token is not a valid string or is empty")
		} else {
			log.Debugln("ID token from auth provider:", idTokenStr)

			// We were given this ID token by the authentication provider, not
			// some third party. If we don't trust the provider, we have greater
			// issues.
			skew, _ := time.ParseDuration("6s")
			idTokenJWT, err := jwt.ParseString(idTokenStr, jwt.WithVerify(false), jwt.WithAcceptableSkew(skew))
			if err != nil {
				log.Errorf("Error parsing OIDC ID token: %v", err)
				ctx.JSON(http.StatusInternalServerError,
					server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    fmt.Sprint("Error parsing OIDC ID token: ", ctx.Request.URL),
					})
				return
			}

			idToken, err = idTokenJWT.AsMap(ctx)
			if err != nil {
				log.Errorf("Error converting OIDC ID token to a map: %v", err)
				ctx.JSON(http.StatusInternalServerError,
					server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    fmt.Sprint("Error converting OIDC ID token to a map: ", ctx.Request.URL),
					})
				return
			}
		}
	} else {
		log.Debugf("Did not find an OIDC ID token")
	}

	client := oauthConfig.Client(c, token)
	client.Transport = config.GetTransport()

	userInfoReq, err := http.NewRequest(http.MethodGet, oauthUserInfoUrl, nil)
	if err != nil {
		log.Errorf("Error creating a new request for user info from auth provider at %s. %v", oauthUserInfoUrl, err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Error requesting user info from auth provider: ", err),
			})
		return
	}
	userInfoReq.Header.Add("Authorization", token.TokenType+" "+token.AccessToken)

	resp, err := client.Do(userInfoReq)
	if err != nil {
		log.Errorf("Error requesting user info from auth provider at %s. %v", oauthUserInfoUrl, err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Error requesting user info from auth provider: ", err),
			})
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Errorf("Error getting user info response from auth provider at %s. %v", oauthUserInfoUrl, err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Failed to get OAuth2 user info response: ", err),
			})
		return
	}

	if resp.StatusCode != 200 {
		log.Errorf("Error requesting user info from auth provider at %s with status code %d and body %s", oauthUserInfoUrl, resp.StatusCode, string(body))
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Error requesting user info from auth provider with status code ", resp.StatusCode),
			})
		return
	}
	log.Debugf("User info from auth provider: %v", string(body))

	var userInfo map[string]interface{}
	if err := json.Unmarshal(body, &userInfo); err != nil {
		log.Errorf("Error parsing user info from auth provider at %s. %v", oauthUserInfoUrl, err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Error parsing user info from auth provider: ", err),
			})
		return
	}

	userRecord, groups, err := generateUserGroupInfo(userInfo, idToken, token.AccessToken)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    err.Error(),
			})
		return
	}

	redirectLocation := "/"
	if nextURL != "" && isSafeRedirectURL(nextURL) {
		redirectLocation = nextURL
	}

	// Issue our own JWT for web UI access
	setLoginCookie(ctx, userRecord, groups)

	// Redirect user to where they were or root path
	ctx.Redirect(http.StatusTemporaryRedirect, redirectLocation)
}

// Configure OAuth2 client and register related authentication endpoints for Web UI
func ConfigOAuthClientAPIs(engine *gin.Engine) error {
	oauthCommonConfig, provider, err := pelican_oauth2.ServerOIDCClient()
	if err != nil {
		return errors.Wrap(err, "failed to load server OIDC client config")
	}
	// Pelican registry relies on OAuth2 device flow for CLI-based registration
	// and Globus does not support such flow. So users should not use Globus for the registry
	if config.IsServerEnabled(server_structs.RegistryType) && provider == config.Globus {
		return errors.New("you are using Globus as the OIDC auth server. However, Pelican registry server does not support Globus. Please use CILogon as the auth server instead.")
	}

	oauthUserInfoUrl = oauthCommonConfig.Endpoint.UserInfoURL

	ocfg, err := pelican_oauth2.ParsePelicanOAuth(oauthCommonConfig, oauthCallbackPath)
	if err != nil {
		return err
	}
	oauthConfig = &ocfg

	seHandler, err := GetSessionHandler()
	if err != nil {
		return err
	}

	oauthGroup := engine.Group("/api/v1.0/auth/oauth", seHandler, ServerHeaderMiddleware)
	{
		oauthLoginRoute.MountGin(oauthGroup, handleOAuthLogin)
		oauthCallbackRoute.MountGin(oauthGroup, handleOAuthCallback)
	}
	return nil
}
