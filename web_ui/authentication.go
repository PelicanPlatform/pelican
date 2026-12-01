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
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/csrf"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/tg123/go-htpasswd"
	"go.uber.org/atomic"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

type (
	UserRole string
	Login    struct {
		User     string `form:"user" json:"user" doc:"The username"`
		Password string `form:"password" json:"password" doc:"The password"`
	}

	InitLogin struct {
		Code string `form:"code" json:"code" doc:"The 6-digit one-time activation code printed by the server" example:"123456"`
	}

	PasswordReset struct {
		Password string `form:"password" json:"password" doc:"The new password"`
	}

	WhoAmIRes struct {
		Authenticated bool     `json:"authenticated" doc:"Whether the caller is logged in; when false, every other field is empty"`
		Role          UserRole `json:"role" doc:"admin for a server administrator, user otherwise; empty when not authenticated"`
		User          string   `json:"user" doc:"The caller's username"`
		// UserId is the stable Pelican user ID from the user database.
		// Surfaced so the frontend can match records (e.g. registry
		// registration ownership) that reference users by ID rather
		// than by login username.
		UserId string `json:"user_id,omitempty"`
		// DisplayName is the human label from the User row (if any).
		// Surfaced here so the navbar's user menu can render it
		// without a second /me round-trip on every page mount.
		// Empty when the row has no display name set.
		DisplayName string `json:"displayName,omitempty"`
		// Scopes is the caller's effective user-grantable scope set
		// (DB user_scopes ∪ DB group_scopes via membership ∪
		// config-derived grants ∪ admin implications). Used by
		// the frontend to gate UI surfaces below the granularity of
		// Role: e.g. /settings/users/ is reachable by anyone with
		// server.user_admin (which is a subset of server.admin),
		// and the navbar toggles its visibility off scopes rather
		// than role membership. Empty for unauthenticated callers.
		Scopes      []string `json:"scopes,omitempty"`
		RequiresAUP bool     `json:"requires_aup,omitempty"`
		AUPVersion  string   `json:"aup_version,omitempty"`
	}

	OIDCEnabledServerRes struct {
		ODICEnabledServers []string `json:"oidc_enabled_servers" doc:"The server types (registry, origin, cache, director) whose OIDC login is enabled"`
	}
)

var (
	authDB       atomic.Pointer[htpasswd.File]
	currentCode  atomic.Pointer[string]
	previousCode atomic.Pointer[string]
)

const (
	AdminRole    UserRole = "admin"
	NonAdminRole UserRole = "user"
)

// Periodically re-read the htpasswd file used for password-based authentication
func periodicAuthDBReload(ctx context.Context) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			log.Debug("Reloading the auth database")
			_ = doReload()
		case <-ctx.Done():
			return nil
		}
	}
}

func configureAuthDB() error {
	fileName := param.Server_UIPasswordFile.GetString()
	if fileName == "" {
		return errors.New("Location of password file not set")
	}
	fp, err := os.Open(fileName)
	if err != nil {
		return err
	}
	defer fp.Close()
	scanner := bufio.NewScanner(fp)
	scanner.Split(bufio.ScanLines)
	hasAdmin := false
	for scanner.Scan() {
		user := strings.Split(scanner.Text(), ":")[0]
		if user == "admin" {
			hasAdmin = true
			break
		}
	}
	if !hasAdmin {
		return errors.New("AuthDB does not have 'admin' user")
	}

	auth, err := htpasswd.New(fileName, []htpasswd.PasswdParser{htpasswd.AcceptBcrypt}, nil)
	if err != nil {
		return err
	}
	authDB.Store(auth)

	return nil
}

// extractUserFromBearerToken parses and verifies a Bearer token, extracting user info.
// Uses early-exit pattern for cleaner flow control.
//
// Security contract: ONLY tokens issued by *this* server (issuer claim
// equal to Server.ExternalWebUrl AND signed by our key) are trusted to
// carry user_id / oidc_sub / wlcg.groups. Tokens from federation,
// registered-server, or any third-party OIDC issuer must NOT reach this
// code path — those go through the dedicated checkers in token/token_verify.go,
// which deliberately do not extract user-identity claims. The reasoning:
// some IdPs let users self-assert arbitrary non-standard claims, so
// trusting `user_id` from "any verified token" would let the user
// declare themselves into a different account.
func extractUserFromBearerToken(ctx *gin.Context, tokenStr string) (user string, userId string, groups []string, err error) {
	// Parse token without verification first to check issuer
	tok, err := token.UnsafeParseClaims(tokenStr)
	if err != nil {
		return "", "", nil, err
	}

	// Verify issuer matches the locally-minted issuer URL. Use
	// config.GetLocalIssuerUrl() (not param.Server_ExternalWebUrl
	// directly) so the co-located origin+director case — where local
	// tokens carry the namespaced "<ExternalWebUrl>/api/v1.0/origin"
	// issuer — is handled correctly. Empty-check stays so a server
	// with Server.ExternalWebUrl unset refuses bearer tokens outright
	// rather than degrading into a comparison against "".
	localIssuer := config.GetLocalIssuerUrl()
	if localIssuer == "" {
		return "", "", nil, errors.New("Server.ExternalWebUrl is not configured; cannot validate bearer tokens")
	}
	if tok.Issuer() != localIssuer {
		return "", "", nil, errors.New("token issuer does not match server URL")
	}

	// Verify signature
	jwks, err := config.GetIssuerPublicJWKS()
	if err != nil {
		return "", "", nil, err
	}

	// Self-issued token: this server both signs and verifies it,
	// so no inter-server clock skew is possible.
	verified, err := token.VerifyWithKeysetStrict(tokenStr, jwks)
	if err != nil {
		return "", "", nil, err
	}

	// Validate standard claims AND re-pin the issuer in the validator
	// (defense-in-depth: jwt.WithKeySet only proves the signature is
	// from our key, not that the claims are still consistent).
	if err = jwt.Validate(verified, jwt.WithIssuer(localIssuer)); err != nil {
		return "", "", nil, err
	}

	// Extract user from subject
	user = verified.Subject()
	if user == "" {
		return "", "", nil, errors.New("token has empty subject")
	}

	// Extract userId claim
	if userIdIface, ok := verified.Get("user_id"); ok {
		if userIdStr, ok := userIdIface.(string); ok && userIdStr != "" {
			userId = userIdStr
		}
	}

	// Fallback: locally-minted tokens that carry only a subject and no
	// user_id claim (notably the CLI admin token minted by
	// fetchOrGenerateWebAPIAdminToken, which signs with the issuer key
	// but has no user row handy to stamp an ID from). Because we have
	// already proven the token was issued by *this* server — signature
	// verified against our JWKS and issuer pinned to GetLocalIssuerUrl()
	// above — the subject is trustworthy: only the issuer-key holder can
	// mint such a token, and the user-management API is exactly the
	// operator surface that key represents. Resolve the subject to a
	// user row so RequireAUPCompliance and the /users,/groups handlers
	// (which key off UserId) accept the request. User rows for local
	// accounts carry issuer == Server.ExternalWebUrl (see
	// BootstrapAdminAndBackfillOwners), so we pin the lookup to that
	// issuer rather than matching a username across every OIDC realm.
	if userId == "" && database.ServerDatabase != nil {
		externalURL := param.Server_ExternalWebUrl.GetString()
		if externalURL != "" {
			var resolved database.User
			if lookupErr := database.ServerDatabase.
				Where("username = ? AND issuer = ?", user, externalURL).
				First(&resolved).Error; lookupErr == nil {
				userId = resolved.ID
			}
		}
	}

	// Extract oidc_sub claim for admin checks against UIAdminUsers
	if oidcSubIface, ok := verified.Get("oidc_sub"); ok {
		if oidcSub, ok := oidcSubIface.(string); ok && oidcSub != "" {
			ctx.Set("OIDCSub", oidcSub)
		}
	}

	// Extract groups
	groupsIface, ok := verified.Get("wlcg.groups")
	if ok {
		if groupsTmp, ok := groupsIface.([]interface{}); ok {
			groups = make([]string, 0, len(groupsTmp))
			for _, groupObj := range groupsTmp {
				if groupStr, ok := groupObj.(string); ok {
					groups = append(groups, groupStr)
				}
			}
		}
	}

	// Set in context for later use
	ctx.Set("User", user)
	if userId != "" {
		ctx.Set("UserId", userId)
	}
	if len(groups) > 0 {
		ctx.Set("Groups", groups)
	}

	return user, userId, groups, nil
}

// Get user information including userId from the login cookie or Bearer token.
// Returns username, userId, sub, issuer, groups, and error.
func GetUserGroups(ctx *gin.Context) (user string, userId string, groups []string, err error) {
	// First check if user info was already set in context (e.g., from Bearer token verification)
	if userIface, exists := ctx.Get("User"); exists {
		if userStr, ok := userIface.(string); ok && userStr != "" {
			user = userStr
			// Extract userId from context if available
			if userIdIface, exists := ctx.Get("UserId"); exists {
				if userIdStr, ok := userIdIface.(string); ok {
					userId = userIdStr
				}
			}
			// Extract groups from context if available
			if groupsIface, exists := ctx.Get("Groups"); exists {
				if groupsSlice, ok := groupsIface.([]string); ok {
					groups = groupsSlice
				}
			}
			return
		}
	}

	// Check for Bearer token in Authorization header
	headerToken := ctx.Request.Header["Authorization"]
	if len(headerToken) > 0 {
		tokenStr, found := strings.CutPrefix(headerToken[0], "Bearer ")
		if found && tokenStr != "" {
			user, userId, groups, err = extractUserFromBearerToken(ctx, tokenStr)
			if err == nil && user != "" {
				return
			}
			// Bearer token failed, fall through to cookie check
		}
	}

	var loginToken string
	loginToken, err = ctx.Cookie("login")
	if err != nil {
		if err == http.ErrNoCookie {
			err = nil
			return
		} else {
			return
		}
	}
	if loginToken == "" {
		err = errors.New("Login cookie is empty")
		return
	}
	jwks, err := config.GetIssuerPublicJWKS()
	if err != nil {
		return
	}
	// Self-issued token: this server both signs and verifies it,
	// so no inter-server clock skew is possible.
	parsed, err := token.VerifyWithKeysetStrict(loginToken, jwks)
	if err != nil {
		return
	}
	// Verify standard claims AND that the cookie was issued by *this*
	// server. Signature verification alone isn't enough: the local
	// issuer key signs many other token kinds (advertise tokens,
	// federation registration tokens, file-transfer test tokens, ...)
	// and a cookie reader that only checks the signature would happily
	// accept any of them as a session token. Adding the issuer +
	// audience match pins the cookie to the login flow specifically.
	//
	// Pin to config.GetLocalIssuerUrl() — the SAME value setLoginCookie
	// stamps into the cookie's iss and aud. This MUST match GetLocalIssuerUrl
	// (not the bare Server.ExternalWebUrl) because the collection/scope
	// routes independently re-verify the very same cookie via token.Verify
	// -> checkLocalIssuer, which requires issuer == GetLocalIssuerUrl().
	// The two forms diverge only in the co-located origin+director topology
	// ("<ExternalWebUrl>/api/v1.0/origin"); pinning both mint and verify to
	// GetLocalIssuerUrl() keeps the cookie acceptable on BOTH paths there
	// (an ExternalWebUrl mismatch was the co-located auth failure).
	localIssuer := config.GetLocalIssuerUrl()
	if localIssuer == "" {
		err = errors.New("Server.ExternalWebUrl is not configured; cannot validate login cookie")
		return
	}
	if err = jwt.Validate(parsed,
		jwt.WithIssuer(localIssuer),
		jwt.WithAudience(localIssuer),
	); err != nil {
		return
	}
	user = parsed.Subject()

	// Extract userId claim. user_id, oidc_sub, oidc_iss, and wlcg.groups
	// are EXTRACTED FROM THE COOKIE, not from the upstream OIDC token
	// directly: they were captured at login time by setLoginCookie and
	// re-asserted by us. Because we just verified the cookie's issuer
	// and audience match the local server, these claims are trustworthy.
	// Do NOT extend this code to read the same claims out of bearer
	// tokens minted by other issuers — see extractUserFromBearerToken
	// for the (more restrictive) rule there.
	userIdIface, ok := parsed.Get("user_id")
	if !ok {
		err = errors.New("Missing user_id claim")
		return
	}
	userId, ok = userIdIface.(string)
	if !ok {
		err = errors.New("Invalid user_id claim")
		return
	}

	// Extract oidc_sub claim (the OIDC subject identifier)
	// This is set in context so admin checks can match against UIAdminUsers
	if oidcSubIface, ok := parsed.Get("oidc_sub"); ok {
		if oidcSub, ok := oidcSubIface.(string); ok && oidcSub != "" {
			ctx.Set("OIDCSub", oidcSub)
		}
	}

	// Extract oidc_iss claim (the OIDC issuer that authenticated this user)
	if oidcIssIface, ok := parsed.Get("oidc_iss"); ok {
		if oidcIss, ok := oidcIssIface.(string); ok && oidcIss != "" {
			ctx.Set("OIDCIss", oidcIss)
		}
	}

	groupsIface, ok := parsed.Get("wlcg.groups")
	if ok {
		if groupsTmp, ok := groupsIface.([]interface{}); ok {
			groups = make([]string, 0, len(groupsTmp))
			for _, groupObj := range groupsTmp {
				if groupStr, ok := groupObj.(string); ok {
					groups = append(groups, groupStr)
				}
			}
		}
	}
	return
}

// Create a JWT and set the "login" cookie to store that JWT
func setLoginCookie(ctx *gin.Context, userRecord *database.User, groups []string) {

	// Lifetime of the login token and the cookie that stores it
	loginLifetime := 16 * time.Hour

	loginCookieTokenCfg := token.NewWLCGToken()
	loginCookieTokenCfg.Lifetime = loginLifetime
	// Issue the login cookie with config.GetLocalIssuerUrl() as both issuer
	// and audience. This value must match on BOTH cookie-verification
	// paths, and one of them pins it:
	//   - GetUserGroups (below) reads the cookie directly and we verify
	//     iss/aud against the SAME GetLocalIssuerUrl().
	//   - collection/scope routes re-check the cookie via token.Verify ->
	//     checkLocalIssuer, which REQUIRES the issuer to equal
	//     config.GetLocalIssuerUrl() (token/token_verify.go).
	// The bare Server.ExternalWebUrl differs from GetLocalIssuerUrl() in
	// the co-located origin+director topology (the latter is
	// "<ExternalWebUrl>/api/v1.0/origin"), so using ExternalWebUrl here
	// would authenticate on the GetUserGroups path but be rejected by
	// checkLocalIssuer on the collection routes. GetLocalIssuerUrl()
	// satisfies both and is topology-correct.
	localIssuer := config.GetLocalIssuerUrl()
	loginCookieTokenCfg.Issuer = localIssuer
	loginCookieTokenCfg.AddAudiences(localIssuer)
	loginCookieTokenCfg.Subject = userRecord.Username
	loginCookieTokenCfg.AddScopes(token_scopes.WebUi_Access)
	loginCookieTokenCfg.AddGroups(groups...)

	// For backwards compatibility (see #398), add additional scopes
	// for expert admins who extract the login cookie from their browser
	// and use it to query monitoring endpoints directly.
	identity := UserIdentity{
		Username: loginCookieTokenCfg.Subject,
		ID:       userRecord.ID,
		Sub:      userRecord.Sub,
		Groups:   groups,
	}
	if isAdmin, _ := CheckAdmin(identity); isAdmin {
		loginCookieTokenCfg.AddScopes(token_scopes.Monitoring_Query, token_scopes.Monitoring_Scrape)
	}

	// Add claims for unique user resolution using userId
	loginCookieTokenCfg.Claims = map[string]string{
		"user_id":  userRecord.ID,
		"oidc_sub": userRecord.Sub,
		"oidc_iss": userRecord.Issuer,
	}

	// CreateToken also handles validation for us
	tok, err := loginCookieTokenCfg.CreateToken()
	if err != nil {
		log.Errorln("Failed to create login cookie token:", err)
		ctx.JSON(http.StatusInternalServerError,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Unable to create login cookies",
			})
		return
	}

	// One cookie should be used for all path.
	//
	// SetSameSite must be called BEFORE SetCookie: gin reads the mode at
	// SetCookie time, so setting it afterwards emits no SameSite
	// attribute at all and the browser default applies.
	//
	// Lax, NOT Strict — load-bearing for OIDC. This cookie is issued by
	// the OAuth callback, reached via a redirect chain starting at the
	// identity provider. Browsers compute SameSite context across the
	// whole chain, so a cross-site hop withholds Strict cookies on every
	// later hop (a server-side redirect can't launder it): the cookie is
	// set but not sent on the navigation into the post-login page, which
	// then bounces to /view/login/ in a loop. Lax is sent on top-level
	// navigations, which is what the OIDC return needs.
	//
	// Lax's main CSRF cost over Strict is that the cookie may ride a
	// cross-site top-level GET, exploitable only via a
	// cookie-authenticated GET that mutates state — there are none, and
	// cross-origin responses aren't readable by the initiator. Non-safe
	// methods are equally protected either way, with isSameOriginRequest
	// below as an independent Origin/Referer check. If you add a mutating
	// GET, guard it explicitly rather than reaching for Strict here.
	ctx.SetSameSite(http.SameSiteLaxMode)
	ctx.SetCookie("login", tok, int(loginLifetime.Seconds()), "/", ctx.Request.URL.Host, true, true)

	// Track last login time
	if userRecord.ID != "" {
		if err := database.UpdateUserLastLogin(database.ServerDatabase, userRecord.ID); err != nil {
			log.Warnf("Failed to update last login time for user %s: %v", userRecord.ID, err)
		}
	}
}

// isSameOriginRequest is the CSRF guard for cookie-authenticated,
// state-changing requests. Cross-site request forgery works by getting
// a victim's browser to send an authenticated request the victim didn't
// intend — it relies on the browser ATTACHING the session cookie
// automatically. Two facts let us block that cheaply here:
//
//   - A Bearer-token request (CLI, API token, inter-server) is never
//     CSRF-vulnerable: the browser doesn't attach an Authorization
//     header on its own, so a forged cross-site request can't carry one.
//     We exempt those (they still authenticate normally).
//   - A genuine same-origin browser request carries an Origin (or, on
//     older browsers, Referer) header whose origin equals this server's.
//     A cross-site forgery carries the ATTACKER's origin. So requiring
//     the Origin/Referer to match this server rejects the forgery while
//     letting the real UI through — with no token plumbing on the
//     client.
//
// This is defense-in-depth on top of the login cookie's SameSite=Lax,
// which already stops modern browsers from attaching the cookie to
// cross-site non-safe-method requests and to cross-site subresource/XHR
// requests of any method. It also covers the SameSite gaps (very old
// browsers, some same-site sub-origin cases, Chrome's brief "Lax+POST"
// allowance for a freshly-set cookie).
//
// Returns true (allow) for safe methods, Bearer-authenticated requests,
// same-origin requests, and requests with no Origin/Referer at all —
// that last case keeps non-browser cookie clients and tests working, and
// isn't a browser-driven cross-site mutation, since browsers always send
// Origin on those and Lax withholds the cookie anyway. Returns false
// ONLY when a cookie-authenticated, state-changing request carries an
// Origin/Referer that does not match this server.
func isSameOriginRequest(ctx *gin.Context) bool {
	switch ctx.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	if strings.HasPrefix(ctx.GetHeader("Authorization"), "Bearer ") {
		return true
	}

	origin := ctx.GetHeader("Origin")
	if origin == "" {
		if ref := ctx.GetHeader("Referer"); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.Host != "" {
				origin = u.Scheme + "://" + u.Host
			}
		}
	}
	if origin == "" {
		return true
	}
	originURL, err := url.Parse(origin)
	if err != nil || originURL.Host == "" {
		return false
	}
	// Same-origin if the Origin host matches the host the browser
	// addressed (the request's own Host) ...
	if strings.EqualFold(originURL.Host, ctx.Request.Host) {
		return true
	}
	// ... or the operator-configured external web URL (covers reverse-proxy
	// deployments where the inbound Host differs from the public URL).
	if ext := param.Server_ExternalWebUrl.GetString(); ext != "" {
		if extURL, perr := url.Parse(ext); perr == nil && extURL.Host != "" &&
			strings.EqualFold(originURL.Host, extURL.Host) {
			return true
		}
	}
	return false
}

// Check if user is authenticated by checking if the "login" cookie is present and set the user identity to ctx
func AuthHandler(ctx *gin.Context) {
	// CSRF: reject cross-origin cookie-authenticated mutations before
	// doing anything else. Bearer-token and safe-method requests are
	// exempt (see isSameOriginRequest).
	if !isSameOriginRequest(ctx) {
		ctx.AbortWithStatusJSON(http.StatusForbidden,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Cross-origin request rejected (CSRF protection)",
			})
		return
	}

	user, userId, groups, err := GetUserGroups(ctx)
	if user == "" || err != nil {
		if err != nil {
			log.Errorln("Invalid user cookie or unable to parse user cookie:", err)
		}
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Authentication required to perform this operation",
			})
		return
	}

	// Soft-delete / inactive revocation. The cookie is good — but
	// the user record may have been removed (DeletedAt set, which
	// GORM's default scope filters out) or marked inactive since
	// the cookie was issued. Without this check, those state
	// changes don't take effect until the cookie expires (up to
	// 16h). Skip the check when userId is empty (legacy cookie
	// without a user_id claim, or a path that intentionally doesn't
	// carry one); those callers are already minimal-trust.
	if userId != "" && !userRecordIsActive(userId) {
		// Clear the now-revoked cookie so the next request goes
		// through the login flow rather than tripping the same
		// 401 again.
		ctx.SetCookie("login", "", -1, "/", ctx.Request.URL.Host, true, true)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Your account has been deactivated. Please log in again.",
			})
		return
	}

	ctx.Set("User", user)
	ctx.Set("UserId", userId)
	ctx.Set("Groups", groups)
	ctx.Next()
}

// userRecordIsActive reports whether the supplied user ID resolves to
// a live (non-soft-deleted) row whose Status is active. Used by
// AuthHandler to revoke live sessions when an admin deletes or
// inactivates a user — without this, those changes wouldn't take
// effect until the user's 16h cookie expired.
//
// Returns true when the DB isn't reachable, when the lookup fails for
// reasons other than not-found, or when ServerDatabase is nil. We
// fail-OPEN on those error paths because failing-CLOSED would lock
// every authenticated user out of every protected page during a
// transient DB hiccup. The cost is a small "deletion takes effect
// only once the DB recovers" window, which is acceptable.
//
// Special case: the built-in "admin" username comes from the htpasswd
// bootstrap path; if BootstrapAdminAndBackfillOwners hasn't run yet
// (Server.ExternalWebUrl unconfigured), there's no row to look up.
// The caller's userId would be empty in that case, so AuthHandler
// short-circuits before reaching this function.
func userRecordIsActive(userId string) bool {
	if database.ServerDatabase == nil {
		return true
	}
	user, err := database.GetUserByID(database.ServerDatabase, userId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// Soft-deleted (GORM filters out via DeletedAt) or never
			// existed. Either way, the cookie is no longer valid.
			return false
		}
		// Unexpected error — log and fail-open per the contract above.
		log.Warnf("Failed to validate user record %s on cookie read: %v", userId, err)
		return true
	}
	return user.Status != database.UserStatusInactive
}

// CurrentAUPVersion lives in web_ui/aup.go alongside the embedded
// default and source-resolution logic.

// userHasAcceptedAUP returns true when the user's AUPVersion matches
// the configured AUP's current version, or when no AUP is configured
// (in which case there is nothing to accept).
func userHasAcceptedAUP(userID string) (bool, error) {
	_, version, err := CurrentAUPVersion()
	if err != nil {
		return false, err
	}
	if version == "" {
		return true, nil
	}
	user, err := database.GetUserByID(database.ServerDatabase, userID)
	if err != nil {
		return false, err
	}
	return user.AUPVersion == version, nil
}

// RequireAUPCompliance is a gate that runs after AuthHandler and blocks
// the request when the caller has not yet agreed to the current AUP.
//
// AUP signing is a hard precondition for using the system per the
// Pelican design contract: a user who refuses must not be able to
// proceed with anything other than (a) reading the AUP, (b) signing it,
// or (c) logging out. Those endpoints are intentionally NOT wrapped in
// this middleware; everything else that touches user-affecting state is.
//
// The 403 body carries `requires_aup: true` so the frontend can route
// the user to the AUP page; the version field matches the one returned
// by /whoami, so the UI can compute "this is the version I need to
// sign" without a separate fetch.
func RequireAUPCompliance(ctx *gin.Context) {
	userID := ctx.GetString("UserId")
	if userID == "" {
		// AuthHandler should have populated this; if it didn't,
		// short-circuit with 401 rather than fail open.
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Authentication required",
			})
		return
	}
	ok, err := userHasAcceptedAUP(userID)
	if err != nil {
		// Don't fail closed on a transient DB / file error: log and
		// allow through. Returning 500 here would lock everyone out
		// any time the AUP file is briefly unreadable, which is worse
		// than the (small) window where an unsigned user gets through.
		log.Warnf("Failed to evaluate AUP compliance for user %s: %v", userID, err)
		ctx.Next()
		return
	}
	if ok {
		ctx.Next()
		return
	}
	_, version, _ := CurrentAUPVersion()
	ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"status":       server_structs.RespFailed,
		"msg":          "You must accept the Acceptable Use Policy before using this server.",
		"requires_aup": true,
		"aup_version":  version,
	})
}

// Require auth; if missing, redirect to the login endpoint.
//
// The current implementation forces the OAuth2 endpoint; future work may instead use a generic
// login page.
func RequireAuthMiddleware(ctx *gin.Context) {
	user, userId, groups, err := GetUserGroups(ctx)
	if user == "" || err != nil {
		origPath := ctx.Request.URL.RequestURI()
		redirUrl := url.URL{
			Path:     oauthLoginPath,
			RawQuery: "nextUrl=" + url.QueryEscape(origPath),
		}
		ctx.Redirect(http.StatusTemporaryRedirect, redirUrl.String())
		ctx.Abort()
	} else {
		ctx.Set("User", user)
		ctx.Set("UserId", userId)
		ctx.Set("Groups", groups)
		ctx.Next()
	}
}

// UserIdentity encapsulates all available information about a user's identity
type UserIdentity struct {
	Username string
	ID       string
	Sub      string // OIDC Subject
	Groups   []string
}

// CheckAdmin reports whether the identity holds the server.admin
// scope. The decision is delegated to EffectiveScopesForIdentity,
// which unions DB-stored user_scopes/group_scopes grants with the
// historical config-derived sources (Server.UIAdminUsers,
// Server.AdminGroups, the built-in "admin" username).
//
// All matches are username-based — never ID, never OIDC Sub — so a
// malicious IdP cannot mint a token with sub == an admin's name and
// inherit privileges. See the user/group design doc for the reason
// usernames are the only authorization handle.
func CheckAdmin(identity UserIdentity) (isAdmin bool, message string) {
	if hasScope(identity, token_scopes.Server_Admin) {
		return true, ""
	}
	// Preserve the historical "neither configured" message so existing
	// monitoring / docs that key off it still work.
	if !param.Server_AdminGroups.IsSet() && !param.Server_UIAdminUsers.IsSet() && identity.Username != "admin" {
		return false, "Server.UIAdminUsers and Server.UIAdminGroups are not set, and user is not root user. Admin check returns false"
	}
	return false, "You don't have permission to perform this action"
}

// CheckUserAdmin reports whether the identity holds the
// server.user_admin scope. server.admin implies it (the
// implication is applied inside EffectiveScopesForIdentity).
func CheckUserAdmin(identity UserIdentity) (bool, string) {
	if hasScope(identity, token_scopes.Server_UserAdmin) {
		return true, ""
	}
	return false, "You don't have user administrator permission"
}

// CheckCollectionAdmin reports whether the identity holds the
// server.collection_admin scope. server.admin implies it.
func CheckCollectionAdmin(identity UserIdentity) (bool, string) {
	if hasScope(identity, token_scopes.Server_CollectionAdmin) {
		return true, ""
	}
	return false, "You don't have collection administrator permission"
}

// MustTreatAsSystemAdmin reports whether a caller holding only
// server.user_admin must be refused on this target account, and a
// human-readable reason to return with the refusal.
//
// It replaces a predicate that asked "is this user an admin?" and
// answered false whenever it could not tell. That default was the bug:
// a system administrator whose authority comes from Server.AdminGroups
// plus a group an outside provider asserts may appear to not be an admin
// because membership lives at the provider.
//
// The question is now the safe one: not "have we proved this account IS
// an administrator", but "have we proved it is NOT one". Three things
// can establish that it might be, and the first two are positive
// evidence while the third is the absence of any:
//
//  1. The account's currently-evaluable privileges include server.admin
//     — a config username match, a directly granted scope, or a group
//     Pelican has a record of, including a mirrored membership that has
//     gone stale. (Stale counts here for the same reason: this is a
//     restricting question, so an old observation still answers it.)
//  2. The account is latched GroupAdminPossible: it has been observed
//     holding an administrative group at some point, even if the
//     provider has since retracted it. See GroupAdminStatus.
//  3. Nothing has ever been established about it (GroupAdminUnknown)
//     AND a group could confer admin on this server AND its groups come
//     from somewhere Pelican cannot enumerate on demand.
//
// Case 3 is the conservative default, and it is deliberately broad: on
// upgrade to the user/group code, every account is GroupAdminUnknown,
// so a user-administrator can act on none of them until each has signed
// in once. In a deployment where no group confers admin (Server.AdminGroups
// unset) nothing changes at all, and elsewhere it self-heals one login at a
// time.
//
// Recourse is a full server.admin, who bypasses every one of these
// guards.
func MustTreatAsSystemAdmin(db *gorm.DB, userID string) (bool, string) {
	user, err := database.GetUserByID(db, userID)
	if err != nil {
		// Cannot load the account, so cannot rule anything out.
		return true, "could not load the target account to check its privileges"
	}

	// (1) Positive evidence from whatever is evaluable right now.
	// Deliberately NOT IsConfirmedSystemAdmin: that one asks the
	// granting-direction question and so ignores a mirrored membership
	// the provider has stopped asserting. Here a stale observation is
	// still an answer — "we last saw this account in an admin group a
	// month ago" must mean refuse.
	if adminFromGroupView(db, user, database.GroupNamesForRestrictionCheck) {
		return true, "the target account holds administrator privileges"
	}

	// (2) The latch.
	if user.GroupAdminStatus == database.GroupAdminPossible {
		return true, "the target account has previously held administrator privileges through a group"
	}

	// (3) No evidence either way. If no group can confer admin here,
	// there is nothing a group could be hiding and the account is ruled
	// out by (1) alone.
	if !aGroupCouldConferAdmin(db) {
		return false, ""
	}
	// If group membership is Pelican's own, `group_members` is complete
	// and (1) has already seen everything there is to see.
	if !assertedGroupSourceConfigured() {
		return false, ""
	}
	if user.GroupAdminStatus == database.GroupAdminUnknown {
		return true, "cannot determine whether the target account holds administrator privileges: " +
			"its group memberships come from an external group source and have not been observed yet. " +
			"Ask the account to sign in, or perform this action as a full administrator"
	}
	return false, ""
}

// aGroupCouldConferAdmin reports whether membership of SOME group could
// make an account a system administrator here. It is the precondition
// for MustTreatAsSystemAdmin's conservative default: where no group can
// confer admin, an unobserved account is ruled out on the evidence
// alone and ordinary user administration is unaffected.
//
// It must stay in step with assertsAdminGroup, which decides what gets
// latched. That one asks the full scope evaluator, so it recognizes
// BOTH ways a group confers the scope: a name listed in
// Server.AdminGroups, and a scope granted to the group itself through
// group_scopes. Checking only the configuration here would leave the
// second kind unguarded — an account holding admin through a scoped
// group, not yet observed, would look like an ordinary user and a
// user-administrator could act on it before its first login.
//
// A database error answers true. This gates whether the caller may stop
// being careful, so "could not tell" has to mean "keep being careful".
func aGroupCouldConferAdmin(db *gorm.DB) bool {
	if param.Server_AdminGroups.IsSet() && len(param.Server_AdminGroups.GetStringSlice()) > 0 {
		return true
	}
	scoped, err := database.AnyGroupCanConferAdminScope(db, []string{token_scopes.Server_Admin.String()})
	if err != nil {
		log.Warningf("Could not determine whether any group grants %s; treating the account as a possible administrator: %v",
			token_scopes.Server_Admin, err)
		return true
	}
	return scoped
}

// IsConfirmedSystemAdmin reports whether an account can be shown, from
// what this server currently knows, to hold server.admin.
//
// This is the GRANTING-direction counterpart of MustTreatAsSystemAdmin.
// Use this one where a true answer hands out something. Use
// MustTreatAsSystemAdmin where a true answer refuses something, so an
// uncertain answer must mean "refuse".
//
// Uncertainty resolves to FALSE here. Unlike the restricting guard this
// consults no latch and makes no inference from silence: it reports
// only what is demonstrable.
func IsConfirmedSystemAdmin(db *gorm.DB, userID string) bool {
	user, err := database.GetUserByID(db, userID)
	if err != nil {
		return false
	}
	// GroupNamesForGranting, not GroupNamesForRestrictionCheck: a true
	// answer here hands something out, so a mirrored membership the
	// provider has stopped asserting must not count.
	return adminFromGroupView(db, user, database.GroupNamesForGranting)
}

// adminFromGroupView runs the config-and-scope admin check over one of
// the two group-membership views. Which view is the whole question —
// see IsConfirmedSystemAdmin and MustTreatAsSystemAdmin.
//
// A failure to load memberships is logged rather than folded into the
// verdict: the config-derived username paths still answer, which is the
// pre-mirroring behavior.
func adminFromGroupView(db *gorm.DB, user *database.User, view func(*gorm.DB, string) ([]string, error)) bool {
	groups, err := view(db, user.ID)
	if err != nil {
		log.Warningf("Failed to load group memberships while checking whether user %s is a system admin: %v", user.ID, err)
	}
	isAdmin, _ := CheckAdmin(UserIdentity{
		Username: user.Username,
		ID:       user.ID,
		Sub:      user.Sub,
		Groups:   groups,
	})
	return isAdmin
}

// assertedGroupSourceConfigured reports whether some provider outside
// Pelican decides group membership on this server — in which case
// `group_members` is a mirror that may be incomplete, rather than the
// whole truth.
//
// The group file counts whatever Issuer.GroupSource says, because the
// password-login path reads it unconditionally.
func assertedGroupSourceConfigured() bool {
	// Deliberately the single configured source. Issuer.GroupFile
	// used to be an always-on second provider; it is not any more.
	return database.ConfiguredGroupSource().IsAsserted()
}

// UserAdminAuthHandler accepts callers whose effective scope set
// contains EITHER server.admin OR server.user_admin. It is the
// route-level gate for the /api/v1.0/users/* surface and the
// onboarding-invite endpoint: surfaces a system administrator must be
// able to use, and which a "user administrator" (per the design
// contract: manage non-admin users and unprivileged groups) is also
// expected to use. Per-target guards inside the handlers (notably
// MustTreatAsSystemAdmin) prevent a user-admin from acting on a
// system-admin account; this gate just decides who clears the door.
//
// Cascade behind AuthHandler (cookie/bearer parsing must have run
// first so the identity is in context).
func UserAdminAuthHandler(ctx *gin.Context) {
	user := ctx.GetString("User")
	if user == "" {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Login required to view this page",
			})
		return
	}
	var groups []string
	if v, exists := ctx.Get("Groups"); exists {
		if s, ok := v.([]string); ok {
			groups = s
		}
	}
	identity := UserIdentity{
		Username: user,
		Groups:   groups,
		ID:       ctx.GetString("UserId"),
		Sub:      ctx.GetString("OIDCSub"),
	}
	if isAdmin, _ := CheckAdmin(identity); isAdmin {
		ctx.Next()
		return
	}
	if isUserAdmin, _ := CheckUserAdmin(identity); isUserAdmin {
		ctx.Next()
		return
	}
	ctx.AbortWithStatusJSON(http.StatusForbidden,
		server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You do not have user administrator permission",
		})
}

// AdminAuthHandler checks the admin status of a logged-in user. This middleware
// should be cascaded behind the [web_ui.AuthHandler]
func AdminAuthHandler(ctx *gin.Context) {
	user := ctx.GetString("User")
	// This should be done by a regular auth handler from the upstream, but we check here just in case
	if user == "" {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Login required to view this page",
			})
		return
	}
	// Get groups from context if available
	var groups []string
	if groupsIface, exists := ctx.Get("Groups"); exists {
		if groupsSlice, ok := groupsIface.([]string); ok {
			groups = groupsSlice
		}
	}

	identity := UserIdentity{
		Username: user,
		Groups:   groups,
		ID:       ctx.GetString("UserId"),
		Sub:      ctx.GetString("OIDCSub"),
	}

	isAdmin, msg := CheckAdmin(identity)
	if isAdmin {
		ctx.Next()
		return
	} else {
		ctx.AbortWithStatusJSON(http.StatusForbidden,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    msg,
			})
	}
}

// DowntimeAuthHandler allows EITHER:
// 1. Admin cookie authentication (req from this server itself), OR
// 2. Server bearer token authentication (req from another server, i.e. origin/cache)
func DowntimeAuthHandler(ctx *gin.Context) {
	// First, try cookie-based admin auth (this block consolidates AuthHandler and AdminAuthHandler)
	user, userId, groups, err := GetUserGroups(ctx)
	if user != "" && err == nil {
		identity := UserIdentity{
			Username: user,
			ID:       userId,
			Groups:   groups,
			Sub:      ctx.GetString("OIDCSub"),
		}

		// User has valid cookie, check if admin
		isAdmin, _ := CheckAdmin(identity)
		if isAdmin {
			ctx.Set("User", user)
			ctx.Set("UserId", userId)
			ctx.Set("Groups", groups)
			ctx.Set("AuthMethod", "admin-cookie")
			ctx.Next()
			return
		}
	}

	// If not admin cookie, try bearer token from header
	var requiredScope token_scopes.TokenScope
	switch ctx.Request.Method {
	case http.MethodPost:
		requiredScope = token_scopes.Pelican_DowntimeCreate
	case http.MethodPut:
		requiredScope = token_scopes.Pelican_DowntimeModify
	case http.MethodDelete:
		requiredScope = token_scopes.Pelican_DowntimeDelete
	default:
		// Fallback: require create/modify/delete not for GETs (which don't hit this handler).
		requiredScope = token_scopes.Pelican_DowntimeModify
	}
	status, ok, err := token.Verify(ctx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.RegisteredServer},
		Scopes:  []token_scopes.TokenScope{requiredScope},
	})
	if !ok || err != nil {
		log.Warningf("Failed to verify %s token for downtime %s from %s: %v", requiredScope, ctx.Request.Method, ctx.ClientIP(), err)
		ctx.AbortWithStatusJSON(status, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprint("Failed to verify the token: ", err),
		})
		return
	}

}

// loginBodyNote says which encodings the login request bodies accept.
const loginBodyNote = "The body may be JSON or form-encoded (`application/x-www-form-urlencoded` or `multipart/form-data`)."

// LoginInput holds the query parameters of POST /auth/login.
type LoginInput struct {
	NextURL string `query:"nextUrl" doc:"A URL the client should go to after logging in; echoed back as nextUrl in the response"`
}

// LoginResponse is the success body of POST /auth/login.
type LoginResponse struct {
	// Fields are in JSON key order, matching the map this replaced.
	Msg     string                          `json:"msg" example:"success"`
	NextURL string                          `json:"nextUrl,omitempty" doc:"The nextUrl query parameter, when one was given"`
	Status  server_structs.SimpleRespStatus `json:"status" example:"success"`
}

var loginRoute = httpapi.Define[LoginInput, httpapi.Response[LoginResponse]](huma.Operation{
	OperationID: "login",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/auth/login",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Log in to the web UI with a username and password",
	Description: "Verifies the password against the local user database, falling back to the htpasswd file at " +
		"`Server.UIPasswordFile`, and on success sets the `login` cookie. " + loginBodyNote + "\n\n" +
		"When the password file has not been set up yet and the server is waiting for its one-time activation code, " +
		"the request is redirected (307) to `POST /api/v1.0/auth/initLogin`. " +
		"Requests are rate-limited per client (`Server.UILoginRateLimit`).",
}, httpapi.RequestBody[Login](true),
	httpapi.ResponseBody[httpapi.NoBody](http.StatusTemporaryRedirect, "Activation is pending; redirect to /api/v1.0/auth/initLogin"),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError))

// Handle regular username/password based login.
//
// Login order:
//  1. If a user with (username, externalURL) exists in the database AND has a
//     non-empty password_hash, verify against that hash. This is the primary
//     path for admin-created local accounts.
//  2. Otherwise fall back to the htpasswd file. The htpasswd path is used to
//     bootstrap the built-in "admin" account before any DB password is set
//     and to remain compatible with installations that already have one.
func loginHandler(reqCtx context.Context, in *LoginInput) (*httpapi.Response[LoginResponse], error) {
	ctx := httpapi.GinContext(reqCtx)
	htDB := authDB.Load()
	externalUrl := param.Server_ExternalWebUrl.GetString()

	login := Login{}
	if ctx.ShouldBind(&login) != nil {
		return nil, httpapi.Error(400, "Missing user/password in form data")
	}
	if strings.TrimSpace(login.User) == "" {
		return nil, httpapi.Error(400, "User is required")
	}
	if strings.TrimSpace(login.Password) == "" {
		return nil, httpapi.Error(400, "Password is required")
	}

	var userRecord *database.User

	// Step 1: try the local-user database.
	if externalUrl != "" {
		dbUser, dbErr := database.VerifyUserPassword(database.ServerDatabase, login.User, login.Password, externalUrl)
		if dbErr == nil {
			userRecord = dbUser
		} else if !errors.Is(dbErr, database.ErrInvalidPassword) {
			log.Errorf("Local password verification failed for user %s: %s", login.User, dbErr)
			return nil, httpapi.Error(http.StatusInternalServerError, "Failed to verify credentials")
		}
	}

	// Step 2: fall back to htpasswd for users not yet in the DB (e.g. the
	// initial "admin" account before any DB password is set).
	if userRecord == nil {
		if htDB == nil {
			// No DB match and no htpasswd configured. If we're not yet
			// initialized, point the client at the bootstrap endpoint;
			// otherwise treat as an auth failure.
			if currentCode.Load() != nil {
				newPath := path.Join(ctx.Request.URL.Path, "..", "initLogin")
				initUrl := ctx.Request.URL
				initUrl.Path = newPath
				ctx.Redirect(307, initUrl.String())
				return nil, nil
			}
			return nil, httpapi.Error(401, "Password and user didn't match")
		}
		if !htDB.Match(login.User, login.Password) {
			return nil, httpapi.Error(401, "Password and user didn't match")
		}
		// htpasswd verified — load or create the corresponding User row.
		// First htpasswd login for a new account counts as self-enrollment
		// (the user came in with their own credential, no other user
		// brought the account into existence).
		var err error
		userRecord, err = database.GetOrCreateUser(database.ServerDatabase, login.User, login.User, externalUrl, database.CreatorSelf())
		if err != nil {
			log.Errorf("Failed to get or create user %s: %s", login.User, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "Failed to create user session")
		}
	}

	groups, consulted, err := GroupsForLogin(userRecord)
	if err != nil {
		log.Errorf("Failed to determine group membership for user %s: %s", userRecord.Username, err)
		groups = nil
	}
	// Record only what the configured source actually told us. `consulted`
	// is false when this path could not ask it — an `oidc` server reached
	// through a password login — and recording an empty list there would
	// assert, falsely, that the account is in no groups.
	if consulted {
		RecordAssertedGroups(database.ConfiguredGroupSource(), userRecord.ID, userRecord.Username, groups)
	}

	setLoginCookie(ctx, userRecord, groups)

	// Return nextUrl in the response so clients can redirect after login.
	// The frontend login page sends nextUrl when it wants the user redirected
	// back to a specific page (e.g. the device code verification page).
	resp := LoginResponse{
		Status:  server_structs.RespOK,
		Msg:     "success",
		NextURL: in.NextURL,
	}
	if ctx.Writer.Written() {
		// setLoginCookie failed and already wrote a 500; this body is
		// appended after it, as it always has been.
		ctx.JSON(http.StatusOK, resp)
		return nil, nil
	}
	return httpapi.OK(resp), nil
}

var initLoginRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID: "initLogin",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/auth/initLogin",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Log in with the one-time activation code to initialize the web UI",
	Description: "Logs in as the built-in `admin` user with the activation code the server prints at start-up " +
		"(the current or the previous code), setting the `login` cookie; the client then sets the admin password " +
		"with `POST /api/v1.0/auth/resetLogin`. " + loginBodyNote + "\n\n" +
		"Not available once the password file exists or when `Server.UIAdminUsers` or `Server.AdminGroups` is configured. " +
		"A successful response has no body.",
	DefaultStatus: http.StatusOK,
}, httpapi.RequestBody[InitLogin](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError))

// Handle initial code-based login for admin
func initLoginHandler(reqCtx context.Context, _ *struct{}) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	if hasConfiguredAdmins() {
		return nil, httpapi.Error(http.StatusBadRequest, "Code-based login is not available")
	}
	db := authDB.Load()
	if db != nil {
		return nil, httpapi.Error(400, "Authentication is already initialized")
	}
	curCode := currentCode.Load()
	if curCode == nil {
		return nil, httpapi.Error(400, "Code-based login is not available")
	}
	prevCode := previousCode.Load()

	code := InitLogin{}
	if ctx.ShouldBind(&code) != nil {
		return nil, httpapi.Error(400, "Login code not provided")
	}

	if code.Code != *curCode && (prevCode == nil || code.Code != *prevCode) {
		return nil, httpapi.Error(401, "Invalid login code")
	}

	// Resolved after the admin's user record exists, below: the
	// configured source may need the account's ID, and recording a
	// membership certainly does.
	var groups []string

	// Get or create the admin user in the database. The init-code path
	// is the bootstrap admin authenticating themselves — self-enrolled.
	externalUrl := param.Server_ExternalWebUrl.GetString()
	userRecord, err := database.GetOrCreateUser(database.ServerDatabase, "admin", "admin", externalUrl, database.CreatorSelf())
	if err != nil {
		log.Errorf("Failed to get or create admin user: %s", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to create admin session")
	}
	groups, consulted, err := GroupsForLogin(userRecord)
	if err != nil {
		log.Errorln("Failed to determine group membership for admin:", err)
		groups = nil
	}
	if consulted {
		RecordAssertedGroups(database.ConfiguredGroupSource(), userRecord.ID, userRecord.Username, groups)
	}

	// On success the response is an empty 200, which Gin writes when
	// the handler returns; on failure setLoginCookie has written a 500.
	setLoginCookie(ctx, userRecord, groups)
	return nil, nil
}

var resetLoginRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "resetLogin",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/auth/resetLogin",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Set the caller's password in the web UI password file",
	Description: "Writes the caller's new password to the htpasswd file at `Server.UIPasswordFile`, creating the file " +
		"if needed; this is how the admin password is set after `POST /api/v1.0/auth/initLogin`. " + loginBodyNote,
}, httpapi.AdminRequired(), httpapi.RequestBody[PasswordReset](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// Handle reset password
func resetLoginHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	passwordReset := PasswordReset{}
	if ctx.ShouldBind(&passwordReset) != nil {
		return nil, httpapi.Error(400, "Invalid password reset request")
	}

	user := ctx.GetString("User")

	var resErr error
	resp := httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	})
	if err := WritePasswordEntry(user, passwordReset.Password); err != nil {
		log.Errorf("Password reset for user %s failed: %s", user, err)
		resp, resErr = nil, httpapi.Error(500, "Failed to reset password")
	} else {
		log.Infof("Password reset for user %s was successful", user)
	}
	if err := configureAuthDB(); err != nil {
		log.Errorln("Error in reloading authDB:", err)
	}
	return resp, resErr
}

var logoutRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "logout",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/auth/logout",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Log out of the web UI",
	Description: "Clears the `login` cookie.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

func logoutHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	ctx.SetCookie("login", "", -1, "/", ctx.Request.URL.Host, true, true)
	ctx.Set("User", "")
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

var whoamiRoute = httpapi.Define[struct{}, httpapi.Response[WhoAmIRes]](huma.Operation{
	OperationID: "whoami",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/auth/whoami",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Return the caller's authentication status",
	Description: "Public. Always returns 200; `authenticated` is false when the caller is not logged in. " +
		"For a logged-in caller, also returns the role, effective user-grantable scopes, and whether the caller " +
		"must accept a new AUP version, and sets the `X-CSRF-Token` response header.",
	Responses: map[string]*huma.Response{
		"200": {
			Description: "OK",
			Headers: map[string]*huma.Header{
				"X-CSRF-Token": {
					Description: "Set only for a logged-in caller. The CSRF token to send back as the `X-CSRF-Token` " +
						"request header on state-changing requests to routes that check it.",
					Schema: &huma.Schema{Type: huma.TypeString},
				},
			},
		},
	},
})

// Returns the authentication status of the current user, including user id and role
func whoamiHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[WhoAmIRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	res := WhoAmIRes{}
	if user, userId, groups, err := GetUserGroups(ctx); err != nil || user == "" {
		res.Authenticated = false
		return httpapi.OK(res), nil
	} else {
		res.Authenticated = true
		res.User = user
		res.UserId = userId

		// Set header to carry CSRF token
		ctx.Header("X-CSRF-Token", csrf.Token(ctx.Request))
		identity := UserIdentity{
			Username: user,
			ID:       userId,
			Groups:   groups,
			Sub:      ctx.GetString("OIDCSub"),
		}
		isAdmin, _ := CheckAdmin(identity)
		if isAdmin {
			res.Role = AdminRole
		} else {
			res.Role = NonAdminRole
		}

		// Effective user-grantable scopes (DB grants + config-derived +
		// implications) — used by the frontend to gate /settings/users
		// for user-admins, render scope chips on the profile page, etc.
		effective := EffectiveScopesForIdentity(identity)
		if len(effective) > 0 {
			res.Scopes = make([]string, 0, len(effective))
			for _, s := range effective {
				res.Scopes = append(res.Scopes, s.String())
			}
		}

		// Pull the User row once per call. We use it for two things:
		// the optional DisplayName (surfaced for the navbar's user
		// menu) and the AUP-version comparison below. The cookie's
		// audience+issuer were verified upstream so the row's
		// authority is not a security check — just a label lookup.
		var userRecord *database.User
		if database.ServerDatabase != nil {
			if rec, dbErr := database.GetUserByID(database.ServerDatabase, userId); dbErr == nil {
				userRecord = rec
				res.DisplayName = rec.DisplayName
			}
		}

		// Check AUP compliance. resolveAUP centralizes the operator-file
		// vs. embedded-default vs. "none" logic — see web_ui/aup.go.
		if doc, _ := resolveAUP(); doc != nil && userRecord != nil {
			if userRecord.AUPVersion != doc.Version {
				res.RequiresAUP = true
				res.AUPVersion = doc.Version
			}
		}

		return httpapi.OK(res), nil
	}
}

// LoginInitializedResponse reports whether the web UI password file exists.
type LoginInitializedResponse struct {
	Initialized bool `json:"initialized" doc:"True once the password file at Server.UIPasswordFile has been loaded"`
}

var loginInitializedRoute = httpapi.Define[struct{}, httpapi.Response[LoginInitializedResponse]](huma.Operation{
	OperationID: "getLoginInitialized",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/auth/loginInitialized",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "Return the status of web UI initialization",
	Description: "Public. The web UI is initialized once the admin has used the one-time activation code to set a " +
		"password, creating the password file. " +
		"`initialized` reports only on the password file: it is false on a server whose admins log in " +
		"exclusively through OIDC or local user accounts.",
})

func loginInitializedHandler(context.Context, *struct{}) (*httpapi.Response[LoginInitializedResponse], error) {
	db := authDB.Load()
	return httpapi.OK(LoginInitializedResponse{Initialized: db != nil}), nil
}

var listOIDCEnabledServersRoute = httpapi.Define[struct{}, httpapi.Response[OIDCEnabledServerRes]](huma.Operation{
	OperationID: "listOIDCEnabledServers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/auth/oauth",
	Tags:        []string{httpapi.TagAuth},
	Summary:     "List servers with OAuth2/OIDC login enabled",
	Description: "Public. Each server type is included when its `<Type>.EnableOIDC` parameter is true " +
		"(`Registry.EnableOIDC`, `Origin.EnableOIDC`, `Cache.EnableOIDC`, `Director.EnableOIDC`), in that order. " +
		"The list may be empty.",
})

func listOIDCEnabledServersHandler(context.Context, *struct{}) (*httpapi.Response[OIDCEnabledServerRes], error) {
	// All four module types are gated by their own EnableOIDC flag,
	// including the registry. Registry historically forced OIDC on
	// regardless of config; per the user/group design contract that's
	// now opt-in (Registry.EnableOIDC) so the registry can run with
	// only local username/password accounts.
	res := OIDCEnabledServerRes{ODICEnabledServers: []string{}}
	if param.Registry_EnableOIDC.GetBool() {
		res.ODICEnabledServers = append(res.ODICEnabledServers, strings.ToLower(server_structs.RegistryType.String()))
	}
	if param.Origin_EnableOIDC.GetBool() {
		res.ODICEnabledServers = append(res.ODICEnabledServers, strings.ToLower(server_structs.OriginType.String()))
	}
	if param.Cache_EnableOIDC.GetBool() {
		res.ODICEnabledServers = append(res.ODICEnabledServers, strings.ToLower(server_structs.CacheType.String()))
	}
	if param.Director_EnableOIDC.GetBool() {
		res.ODICEnabledServers = append(res.ODICEnabledServers, strings.ToLower(server_structs.DirectorType.String()))
	}
	return httpapi.OK(res), nil
}

// Configure the authentication endpoints for the server web UI
func RegisterAuthEndpoints(ctx context.Context, routerGroup *gin.RouterGroup, egrp *errgroup.Group) error {
	if routerGroup == nil {
		return errors.New("Web engine configuration passed a nil pointer")
	}

	if err := configureAuthDB(); err != nil {
		log.Infoln("Authorization not configured (non-fatal):", err)
	}

	csrfHandler, err := config.GetCSRFHandler()
	if err != nil {
		return err
	}

	// Configure login rate limit middleware with the specified limit
	limit := param.Server_UILoginRateLimit.GetInt()
	loginRateMiddleware := loginRateLimitMiddleware(limit)

	loginRoute.Mount(routerGroup, loginHandler, loginRateMiddleware)
	logoutRoute.Mount(routerGroup, logoutHandler, AuthHandler)
	initLoginRoute.Mount(routerGroup, initLoginHandler, ReadOnlyMiddleware)
	resetLoginRoute.Mount(routerGroup, resetLoginHandler, ReadOnlyMiddleware, AuthHandler, AdminAuthHandler)
	// Pass csrfhanlder only to the whoami route to generate CSRF token
	// while leaving other routes free of CSRF check (we might want to do it some time in the future)
	whoamiRoute.Mount(routerGroup, whoamiHandler, csrfHandler)
	loginInitializedRoute.Mount(routerGroup, loginInitializedHandler)
	listOIDCEnabledServersRoute.Mount(routerGroup, listOIDCEnabledServersHandler)

	egrp.Go(func() error { return periodicAuthDBReload(ctx) })

	return nil
}
