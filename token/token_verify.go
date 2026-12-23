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
	"context"
	errors_default "errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/token_scopes"
)

type (
	TokenSource string
	TokenIssuer string
	AuthOption  struct {
		Sources   []TokenSource
		Issuers   []TokenIssuer
		Scopes    []token_scopes.TokenScope
		AllScopes bool
	}
	AuthChecker interface {
		checkFederationIssuer(ctx *gin.Context, token string, expectedScopes []token_scopes.TokenScope, allScopes bool) error
		checkLocalIssuer(ctx *gin.Context, token string, expectedScopes []token_scopes.TokenScope, allScopes bool) error
		checkRegisteredServer(ctx *gin.Context, strToken string, expectedScopes []token_scopes.TokenScope, allScopes bool) error
	}
	AuthCheckImpl struct{}

	RegisteredServerJWKSResolver func(ctx *gin.Context, serverID string) (jwk.Set, error)
)

const (
	Header TokenSource = "AuthorizationHeader" // "Authorization" header
	Cookie TokenSource = "Cookie"              // "login" cookie
	Authz  TokenSource = "AuthzQueryParameter" // "authz" query parameter
)

// ClockSkewLeeway is the tolerance applied to JWT temporal claim validation
// (iat, nbf, exp).
// A value of 60s matches the WLCG Common JWT Profile recommendation.
const ClockSkewLeeway = 60 * time.Second

const (
	FederationIssuer TokenIssuer = "FederationIssuer"
	LocalIssuer      TokenIssuer = "LocalIssuer"
	// The APITokenIssuer issuer is ONLY available in server binaries.
	// Attempting to use it in the client will create a runtime error!
	APITokenIssuer   TokenIssuer = "APITokenIssuer"
	RegisteredServer TokenIssuer = "RegisteredServer"
)

var (
	// federationJWKMu guards federationJWK.  Verify runs concurrently on
	// every server (a director resolving a token while an origin reports a
	// test result, say), so the lazy initialization below is a genuine data
	// race without it.
	federationJWKMu sync.Mutex
	federationJWK   *jwk.Cache
	authChecker     AuthChecker

	registeredServerJWKSResolver atomic.Pointer[RegisteredServerJWKSResolver]
)

// Verification fails for two quite different reasons, and callers sometimes
// need to tell them apart: a signature that does not check out may mean the
// signing key is one we have not seen, and is worth re-reading the issuer's
// keys over, while a rejected claim (expired, wrong audience, insufficient
// scope) says nothing about the keys.  Wrap both so errors.Is can distinguish
// them without matching on message text.
var (
	ErrTokenSignature = errors_default.New("failed to verify token signature")
	ErrTokenClaims    = errors_default.New("failed to validate token claims")
)

func init() {
	authChecker = &AuthCheckImpl{}
}

// federationJWKS returns the federation's public JWKS for jwksURI, fetching it
// through a process-wide cache that refreshes in the background.
//
// Each distinct URI is registered on demand rather than only the first one
// seen.  The cache was previously created once, for whichever URI happened to
// arrive first, while the subsequent Get used the caller's URI -- so once the
// federation's JwksUri changed (a config reload, or a test switching
// federations) every verification failed with "url is not registered".
func federationJWKS(ctx context.Context, jwksURI string) (jwk.Set, error) {
	federationJWKMu.Lock()
	if federationJWK == nil {
		// The cache's own context bounds its background refresh goroutine, so
		// it must outlive any single request.
		federationJWK = jwk.NewCache(context.Background())
	}
	if !federationJWK.IsRegistered(jwksURI) {
		client := &http.Client{Transport: config.GetTransport()}
		if err := federationJWK.Register(jwksURI,
			jwk.WithRefreshInterval(15*time.Minute),
			jwk.WithHTTPClient(client)); err != nil {
			federationJWKMu.Unlock()
			return nil, errors.Wrap(err, "Failed to register cache for federation's public JWKS")
		}
	}
	cache := federationJWK
	federationJWKMu.Unlock()

	// Get performs the HTTP fetch on a miss, so it runs outside the lock.
	jwks, err := cache.Get(ctx, jwksURI)
	if err != nil {
		return nil, errors.Wrap(err, "Failed to get federation's public JWKS")
	}
	return jwks, nil
}

// RegisterServerJWKSResolver allows other packages (e.g. the Registry) to provide a
// direct lookup mechanism for registered server keys, avoiding HTTP round-trips and
// import cycles.
func RegisterServerJWKSResolver(resolver RegisteredServerJWKSResolver) {
	if resolver == nil {
		registeredServerJWKSResolver.Store(nil)
		return
	}
	registeredServerJWKSResolver.Store(&resolver)
}

func resolveRegisteredServerJWKS(ctx *gin.Context, serverID string) (jwk.Set, bool, error) {
	resolverPtr := registeredServerJWKSResolver.Load()
	if resolverPtr == nil {
		return nil, false, nil
	}
	resolver := *resolverPtr
	jwks, err := resolver(ctx, serverID)
	return jwks, true, err
}

// Checks that the given token was signed by the federation jwk and also checks that the token has the expected scope
func (a AuthCheckImpl) checkFederationIssuer(c *gin.Context, strToken string, expectedScopes []token_scopes.TokenScope, allScopes bool) error {
	dirFallback := false

	fedInfo, err := config.GetFederation(c)
	if err != nil {
		return err
	}

	fedURL := fedInfo.DiscoveryEndpoint
	if fedURL == "" {
		dirURL := fedInfo.DirectorEndpoint
		if dirURL == "" {
			return errors.New("checkFederationIssuer: Federation.DiscoveryUrl is empty. Failed to fall back to empty Federation.DirectorUrl")
		}
		dirFallback = true
		log.Debugf("checkFederationIssuer: Federation.DiscoveryUrl is empty. Fall back to Federation.DirectorUrl at %s", dirURL)
		fedURL = dirURL
	}

	token, err := UnsafeParseClaims(strToken)
	if err != nil {
		return err
	}

	if fedURL != token.Issuer() {
		if dirFallback {
			return errors.New(fmt.Sprintf("Token issuer %s does not match the issuer from the federation. Expecting the issuer to be %s (Federation issuer falls back to Federation.DirectorUrl due to the empty Federation.DiscoveryUrl)", token.Issuer(), fedURL))
		} else {
			return errors.New(fmt.Sprintf("Token issuer %s does not match the issuer from the federation. Expecting the issuer to be %s", token.Issuer(), fedURL))
		}
	}

	jwks, err := federationJWKS(context.Background(), fedInfo.JwksUri)
	if err != nil {
		return err
	}

	scopeValidator := token_scopes.CreateScopeValidator(expectedScopes, allScopes)
	parsed, err := VerifyWithKeyset(strToken, jwks, jwt.WithValidator(scopeValidator))
	if err != nil {
		return errors.Wrap(err, "Failed to verify federation JWT signature or claims")
	}

	// Federation-issued tokens authenticate the *federation*, not a
	// local user. The Subject claim is exposed for callers that need
	// it (e.g. ownership of a registered namespace), but we deliberately
	// do NOT propagate user_id, oidc_sub, or wlcg.groups into the gin
	// context here — those are user-identity claims and their meaning
	// belongs to the local server's issuer. A federation IdP could let
	// a user self-assert any of those values; trusting them as if they
	// came from a login cookie would let the federation impersonate
	// arbitrary local users. See the contract on extractUserFromBearerToken.
	c.Set("User", parsed.Subject())
	c.Set("VerifiedToken", parsed)

	return nil
}

// Checks that the given token was signed by the local issuer on the server.
// The expected issuer comes from config.GetLocalIssuerUrl() which accounts
// for the co-located origin+director case.
func (a AuthCheckImpl) checkLocalIssuer(c *gin.Context, strToken string, expectedScopes []token_scopes.TokenScope, allScopes bool) error {
	token, err := UnsafeParseClaims(strToken)
	if err != nil {
		return errors.Wrap(err, "Invalid JWT")
	}

	localIssuer := config.GetLocalIssuerUrl()
	if localIssuer != token.Issuer() {
		if param.Origin_Url.GetString() == token.Issuer() {
			return errors.New(fmt.Sprintf("Wrong issuer %s; expect the issuer to be the server's web address but got Origin.URL", token.Issuer()))
		} else {
			return errors.New(fmt.Sprintf("Token issuer %s does not match the local issuer on the current server. Expecting %s", token.Issuer(), localIssuer))
		}
	}

	// Since whenever this function is called, the localIssuerCheck is checking token signature
	// against the server's public key, we can directly get the public key
	jwks, err := config.GetIssuerPublicJWKS()
	if err != nil {
		return errors.Wrap(err, "Failed to load issuer server's public key")
	}

	scopeValidator := token_scopes.CreateScopeValidator(expectedScopes, allScopes)
	parsed, err := VerifyWithKeysetStrict(strToken, jwks, jwt.WithValidator(scopeValidator))
	if err != nil {
		return errors.Wrap(err, "Failed to verify local issuer JWT signature or claims")
	}

	c.Set("User", parsed.Subject())
	c.Set("VerifiedToken", parsed)

	// user_id and oidc_sub are user-identity claims. They are safe to
	// extract HERE because checkLocalIssuer has already verified that
	// the token was signed by the local server's key AND its issuer
	// claim equals Server.ExternalWebUrl — i.e. *we* minted this token
	// and we control what we put in those claims. The same extraction
	// is forbidden in checkFederationIssuer / checkRegisteredServer
	// because external issuers can be coerced into setting arbitrary
	// non-standard claims. See web_ui/authentication.go:extractUserFromBearerToken
	// for the analogous contract on the cookie/bearer path.
	if userIdIface, ok := parsed.Get("user_id"); ok {
		if userId, ok := userIdIface.(string); ok && userId != "" {
			c.Set("UserId", userId)
		}
	}
	if oidcSubIface, ok := parsed.Get("oidc_sub"); ok {
		if oidcSub, ok := oidcSubIface.(string); ok && oidcSub != "" {
			c.Set("OIDCSub", oidcSub)
		}
	}

	return nil
}

// Verify a token against a registered server's public key
// The token's subject should identify the server (i.e. server id)
func (a AuthCheckImpl) checkRegisteredServer(ctx *gin.Context, strToken string, expectedScopes []token_scopes.TokenScope, allScopes bool) error {
	// Parse without verification to extract claims for keyset lookup.
	token, err := UnsafeParseClaims(strToken)
	if err != nil {
		return errors.Wrap(err, "invalid JWT")
	}

	// Extract server id from token subject (e.g. "g2dsvf3")
	subject := token.Subject()
	if subject == "" {
		return errors.New("Token missing subject claim")
	}
	// Expose subject for downstream handlers (e.g., ownership checks)
	ctx.Set("TokenSubject", subject)

	// Look up the server's public key set based on the server id in the token subject.
	jwks, resolved, err := resolveRegisteredServerJWKS(ctx, subject)
	if err != nil {
		return errors.Wrap(err, "failed to resolve registered server JWKS")
	}
	if !resolved {
		return errors.New("no JWKS resolver is configured; unable to lookup registered server's key set")
	}

	// Resolve the registry URL to derive the expected audience before verification.
	federationInfo, err := config.GetFederation(context.Background())
	if err != nil {
		return errors.Wrap(err, "failed to get federation information")
	}
	registryURL := federationInfo.RegistryEndpoint
	if registryURL == "" {
		return errors.New("registry URL is not set")
	}
	parsedRegistryURL, parseErr := url.Parse(registryURL)
	if parseErr != nil {
		return errors.Wrapf(parseErr, "failed to parse registry URL %s", registryURL)
	}

	// Trace-log the pre-verification audience and scope claims for debugging.
	// These come from the unsafe parse and are not yet trusted.
	log.Tracef("Token audience: %v; Registry's 'host:port': %s", token.Audience(), parsedRegistryURL.Host)

	validateOpts := []jwt.ValidateOption{jwt.WithAudience(parsedRegistryURL.Host)}
	if len(expectedScopes) > 0 {
		// Log the token scope for debugging.
		if scopeAny, present := token.Get("scope"); present {
			if scopeStr, ok := scopeAny.(string); ok {
				log.Tracef("Token scope: %s; expected scopes: %v", scopeStr, expectedScopes)
			} else {
				log.Tracef("Token scope is non-string (type %T); expected scopes: %v", scopeAny, expectedScopes)
			}
		} else {
			log.Tracef("Token has no 'scope' claim; expected scopes: %v", expectedScopes)
		}
		scopeValidator := token_scopes.CreateScopeValidator(expectedScopes, allScopes)
		validateOpts = append(validateOpts, jwt.WithValidator(scopeValidator))
	}

	// Verify the token (signature, timestamps, audience, scopes).
	if _, err = VerifyWithKeyset(strToken, jwks, validateOpts...); err != nil {
		return errors.Wrap(err, "failed to verify registered-server JWT signature or claims")
	}

	// Set context variables for downstream handlers.
	ctx.Set("AuthMethod", "registered-server-token")

	return nil
}

// UnsafeParseClaims parses a JWT string without verifying the signature
// or validating any claims (iat, nbf, exp, etc.).
// The returned token carries no security guarantees and must never be used
// for authorization decisions.
func UnsafeParseClaims(tokenStr string) (jwt.Token, error) {
	return jwt.Parse([]byte(tokenStr), jwt.WithVerify(false), jwt.WithValidate(false))
}

// WithKeySet is the parse option every signature check against a key set
// uses; call it rather than jwt.WithKeySet.
//
// A JWK need not say which algorithm it is for: "alg" is optional (RFC 7517
// section 4.4), and some issuers leave it out -- IceCube's, for one.  Given
// such a key, jwt.WithKeySet offers it for no algorithm at all, so every
// token the issuer signs fails verification however valid.  Inferring the
// algorithm from the key fixes that without loosening anything: a key that
// does name its algorithm is still held to it, an inferred one is offered only
// for the algorithms its key type can perform (an RSA key for RS* and PS*,
// say), and a token whose header names some other algorithm is refused.
func WithKeySet(jwks jwk.Set) jwt.ParseOption {
	return jwt.WithKeySet(jwks, jws.WithInferAlgorithmFromKey(true)) //nolint:forbidigo // the one sanctioned use
}

// VerifyWithKeysetStrict verifies tokenStr's signature against jwks
// and then validates its claims with no clock-skew leeway.
//
// The following options are appended after any caller-supplied opts
// so that callers cannot weaken the strict temporal validation:
//   - WithResetValidators(false): callers cannot disable the default validators
//   - WithClock(jwt.ClockFunc(time.Now)): callers cannot shift the clock
//   - WithAcceptableSkew(0): callers cannot add skew tolerance
func VerifyWithKeysetStrict(tokenStr string, jwks jwk.Set, opts ...jwt.ValidateOption) (jwt.Token, error) {
	tok, err := jwt.Parse([]byte(tokenStr), WithKeySet(jwks), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenSignature, err)
	}
	validateOpts := make([]jwt.ValidateOption, 0, len(opts)+3)
	validateOpts = append(validateOpts, opts...)
	validateOpts = append(validateOpts,
		jwt.WithResetValidators(false),
		jwt.WithClock(jwt.ClockFunc(time.Now)),
		jwt.WithAcceptableSkew(0),
	)
	if err := jwt.Validate(tok, validateOpts...); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenClaims, err)
	}
	return tok, nil
}

// VerifyWithKeyset verifies tokenStr's signature against jwks
// and then validates its claims with ClockSkewLeeway applied.
//
// The following options are appended after any caller-supplied opts
// so that callers cannot weaken the intended leeway contract:
//   - WithResetValidators(false): callers cannot disable the default validators
//   - WithClock(jwt.ClockFunc(time.Now)): callers cannot shift the clock
//   - WithAcceptableSkew(ClockSkewLeeway): callers cannot shrink or expand the window
func VerifyWithKeyset(tokenStr string, jwks jwk.Set, opts ...jwt.ValidateOption) (jwt.Token, error) {
	tok, err := jwt.Parse([]byte(tokenStr), WithKeySet(jwks), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenSignature, err)
	}
	// Build the final option slice with a defensive copy
	// to avoid mutating the caller's backing array.
	validateOpts := make([]jwt.ValidateOption, 0, len(opts)+3)
	validateOpts = append(validateOpts, opts...)
	validateOpts = append(validateOpts,
		jwt.WithResetValidators(false),
		jwt.WithClock(jwt.ClockFunc(time.Now)),
		jwt.WithAcceptableSkew(ClockSkewLeeway),
	)
	if err := jwt.Validate(tok, validateOpts...); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenClaims, err)
	}
	return tok, nil
}

// Check token authentication with token obtained from authOption.Sources, found the first
// token available and proceed to check against a list of authOption.Issuers with
// authOption.Scopes, return true and set "User" context to the issuer if any of the issuer check succeed
//
// Scope check will pass if your token has ANY of the scopes in authOption.Scopes
func Verify(ctx *gin.Context, authOption AuthOption) (status int, verified bool, err error) {
	token := ""
	// Find token from the provided sources list, stop when found the first token
	tokenFound := false
	var foundSource TokenSource
	for _, opt := range authOption.Sources {
		if tokenFound {
			break
		}
		switch opt {
		case Cookie:
			cookieToken, err := ctx.Cookie("login")
			if err != nil || cookieToken == "" {
				continue
			} else {
				token = cookieToken
				tokenFound = true
				foundSource = Cookie
			}
		case Header:
			headerToken := ctx.Request.Header["Authorization"]
			if len(headerToken) <= 0 {
				continue
			} else {
				var found bool
				token, found = CutBearerPrefix(headerToken[0])
				if found {
					tokenFound = true
					foundSource = Header
				}
			}
		case Authz:
			authzToken := ctx.Request.URL.Query()["authz"]
			if len(authzToken) <= 0 {
				continue
			} else {
				// An XRootD server forwards the client's Authorization header as
				// "?authz=Bearer%20<jwt>", so the scheme has to come off before the
				// value is treated as a token; see CutBearerPrefix.
				token = StripBearerPrefix(authzToken[0])
				tokenFound = true
				foundSource = Authz
			}
		default:
			log.Error("Invalid/unsupported token source")
			return http.StatusInternalServerError, false, errors.New("Cannot verify token due to bad server configuration. Invalid/unsupported token source")
		}
	}

	if token == "" {
		log.Debugf("Unauthorized. No token is present from the list of potential token positions: %v", authOption.Sources)
		return http.StatusForbidden, false, errors.New("Authentication is required but no token is present.")
	}

	// Store the token source for VerifyAndExtract consumers
	if tokenFound {
		ctx.Set("TokenSource", string(foundSource))
	}

	compoundErr := make([]error, 0, 1)
	for _, iss := range authOption.Issuers {
		switch iss {
		case FederationIssuer:
			if err := authChecker.checkFederationIssuer(ctx, token, authOption.Scopes, authOption.AllScopes); err != nil {
				compoundErr = append(compoundErr, errors.Wrap(err, "cannot verify token with federation issuer"))
			} else {
				return http.StatusOK, true, nil
			}
		case LocalIssuer:
			if err := authChecker.checkLocalIssuer(ctx, token, authOption.Scopes, authOption.AllScopes); err != nil {
				compoundErr = append(compoundErr, errors.Wrap(err, "cannot verify token with server issuer"))
			} else {
				return http.StatusOK, true, nil
			}
		case APITokenIssuer:
			// This token issuer is ONLY available to server binaries, since it relies on the CheckApiTokenIssuerFunc
			// which is set by the api_token package's init() function.
			// This workaround was needed at the time to disentangle dependencies so that the client binary
			// could be built without pulling in the database dependencies associated with API token verification.
			if err := CheckApiTokenIssuerFunc(token, authOption.Scopes, authOption.AllScopes); err != nil {
				compoundErr = append(compoundErr, errors.Wrap(err, "cannot verify token with API token issuer"))
			} else {
				return http.StatusOK, true, nil
			}
		case RegisteredServer:
			if err := authChecker.checkRegisteredServer(ctx, token, authOption.Scopes, authOption.AllScopes); err != nil {
				compoundErr = append(compoundErr, errors.Wrap(err, "cannot verify token with server's registered public key"))
			} else {
				return http.StatusOK, true, nil
			}
		default:
			log.Error("Invalid/unsupported token issuer")
			return http.StatusInternalServerError, false, errors.New("cannot verify token due to bad server configuration; invalid/unsupported token issuer")
		}
	}

	err = errors_default.Join(compoundErr...)
	// If the function reaches here, it means no token check passed
	log.Debugln("Cannot verify token:", err.Error())
	return http.StatusForbidden, false, err
}

// Given a request, try to get a token from its "authz" query parameter or "Authorization" header
func GetAuthzEscaped(ctx *gin.Context) (authzEscaped string) {
	if authzQuery := ctx.Request.URL.Query()["authz"]; len(authzQuery) > 0 {
		// An XRootD server forwards the client's Authorization header as
		// "?authz=Bearer%20<jwt>"; see CutBearerPrefix.
		authzEscaped = StripBearerPrefix(authzQuery[0])
	} else if authzHeader := ctx.Request.Header["Authorization"]; len(authzHeader) > 0 {
		authzEscaped = url.QueryEscape(StripBearerPrefix(authzHeader[0]))
	} else if authzCookie, err := ctx.Cookie("login"); err == nil && len(authzCookie) > 0 {
		authzEscaped = url.QueryEscape(authzCookie)
	}
	return
}

// VerifyResult holds the results of token verification including the parsed
// JWT and the source from which the token was obtained.
type VerifyResult struct {
	Token  jwt.Token
	Source TokenSource
}

// VerifyAndExtract works like Verify but additionally returns the parsed JWT
// and the token source. This avoids the need to re-parse the token after
// verification in order to extract claims such as issuer, subject, or groups.
func VerifyAndExtract(ctx *gin.Context, authOption AuthOption) (*VerifyResult, int, bool, error) {
	status, ok, err := Verify(ctx, authOption)
	if !ok {
		return nil, status, false, err
	}

	result := &VerifyResult{}

	if t, exists := ctx.Get("VerifiedToken"); exists {
		result.Token = t.(jwt.Token)
	}
	if s, exists := ctx.Get("TokenSource"); exists {
		result.Source = TokenSource(s.(string))
	}

	return result, status, true, nil
}

// CheckOriginIssuer verifies a token whose issuer claim matches Origin.Url.
// This is used when Origin.Url differs from Server.ExternalWebUrl but the
// origin uses the same signing key. It is a standalone function (not part of
// the AuthChecker interface) intended for use by the transfer module.
func CheckOriginIssuer(ctx *gin.Context, strToken string, expectedScopes []token_scopes.TokenScope, allScopes bool) error {
	originURL := param.Origin_Url.GetString()
	if originURL == "" {
		return errors.New("Origin.Url is not configured")
	}

	tok, err := jwt.Parse([]byte(strToken), jwt.WithVerify(false))
	if err != nil {
		return errors.Wrap(err, "invalid JWT")
	}

	if originURL != tok.Issuer() {
		return errors.New(fmt.Sprintf("token issuer %s does not match Origin.Url %s", tok.Issuer(), originURL))
	}

	// The origin uses the same signing key as the server
	jwks, err := config.GetIssuerPublicJWKS()
	if err != nil {
		return errors.Wrap(err, "failed to load server's public key for origin issuer check")
	}

	parsed, err := jwt.Parse([]byte(strToken), WithKeySet(jwks))
	if err != nil {
		return errors.Wrap(err, "failed to verify JWT with origin's key")
	}

	scopeValidator := token_scopes.CreateScopeValidator(expectedScopes, allScopes)
	if err = jwt.Validate(parsed, jwt.WithValidator(scopeValidator)); err != nil {
		return errors.Wrap(err, fmt.Sprintf("failed to verify the scope of the token. Require %v", expectedScopes))
	}

	ctx.Set("User", parsed.Subject())
	ctx.Set("VerifiedToken", parsed)

	// Note: we intentionally do NOT extract user_id or oidc_sub here.
	// Those claims are only trusted from the local issuer (checkLocalIssuer)
	// where they originate from cookie-based auth.  An origin-issued token
	// should not be allowed to assert arbitrary user_id or oidc_sub values.

	return nil
}

// CheckApiTokenIssuerFunc is a hook for verifying API tokens against the database.
// It is set automatically by the api_token package's init() for server binaries.
// If you see the warning below in logs, it means APITokenIssuer was requested but
// the api_token package was never imported — add a blank import in a server-only file.
var CheckApiTokenIssuerFunc = func(tok string, expectedScopes []token_scopes.TokenScope, allScopes bool) error {
	log.Warn("API token verification requested but api_token package is not linked; import api_token in a server-tagged file")
	return errors.New("API token verification is not available in this binary")
}
