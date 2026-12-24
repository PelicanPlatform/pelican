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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/mohae/deepcopy"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/token/jwt"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/param"
)

// hkdfPurposeIDPHMAC is the HKDF info string used to derive the HMAC
// signing key for fosite's opaque token strategy from the master key.
const hkdfPurposeIDPHMAC = "pelican-idp-hmac-v1"

// OIDCProvider manages the embedded OAuth2/OIDC issuer for a single namespace.
type OIDCProvider struct {
	oauth2     fosite.OAuth2Provider
	storage    *OIDCStorage
	config     *fosite.Config
	strategy   *compose.CommonStrategy
	privateKey crypto.Signer

	// Namespace is the federation prefix (e.g. "/data/analysis") that this
	// provider is scoped to.
	Namespace string

	// IssuerURL is the canonical issuer identifier (the "iss" claim) for tokens
	// minted by this provider, and the base for its OIDC discovery document.
	// For per-namespace data issuers this is IssuerURLForNamespace(Namespace);
	// for the server's local issuer it is config.GetLocalIssuerUrl().
	IssuerURL string

	// AuthzRules holds per-namespace compiled authorization templates.
	// When set, these are used instead of the global rules from
	// oa4mp.InitAuthzRules().
	AuthzRules []*oa4mp.CompiledAuthz

	// ExtraJwksPath is an optional filesystem path to a JWKS file whose
	// public keys are merged into the per-namespace JWKS endpoint alongside
	// the server's exported public key set (see config.GetIssuerPublicJWKS).
	ExtraJwksPath string
	// externalIssuers is the namespace's trusted external issuers, parsed and
	// validated from configuration at startup (never from the database). The
	// exchange path resolves a subject token's iss against this list.
	externalIssuers []ExternalIssuerDetail
	// externalKeys caches the external issuers' signing keys; nil until
	// SetExternalIssuers is first called.
	externalKeys *externalKeyCache

	// DeviceCodeHandler handles RFC 8628 device authorization grant.
	DeviceCodeHandler *DeviceCodeHandler

	// RegistrationLimiter enforces per-IP rate limiting on the dynamic
	// client registration endpoint.
	RegistrationLimiter *registrationRateLimiter
}

// NewOIDCProvider creates a new embedded OIDC provider for the given namespace.
// It reuses the Pelican server's signing key from config.GetIssuerPrivateJWK().
func NewOIDCProvider(db *gorm.DB, issuerURL string, refreshGracePeriod time.Duration, namespace string) (*OIDCProvider, error) {
	storage := NewOIDCStorage(db, namespace)
	storage.RefreshTokenGracePeriod = refreshGracePeriod

	// Use Pelican's existing private signing key
	privateKey, kid, err := getOrCreateSigningKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get signing key: %w", err)
	}

	tokenURL := issuerURL + "/token"

	// Read token lifespans from config. The zero-checks guard against unit
	// tests that call NewOIDCProvider directly without initializing viper
	// via InitConfigInternal (which is the only place the parameter defaults
	// are applied); in those environments GetDuration returns 0.
	accessTokenLifespan := param.Issuer_AccessTokenLifetime.GetDuration()
	if accessTokenLifespan == 0 {
		accessTokenLifespan = 1 * time.Hour
	}
	refreshTokenLifespan := param.Issuer_RefreshTokenLifetime.GetDuration()
	if refreshTokenLifespan == 0 {
		refreshTokenLifespan = 7 * 24 * time.Hour
	}
	authorizeCodeLifespan := param.Issuer_AuthorizationCodeLifetime.GetDuration()
	if authorizeCodeLifespan == 0 {
		authorizeCodeLifespan = 10 * time.Minute
	}
	idTokenLifespan := param.Issuer_IDTokenLifetime.GetDuration()
	if idTokenLifespan == 0 {
		idTokenLifespan = time.Hour
	}

	fositeConfig := &fosite.Config{
		AccessTokenLifespan:         accessTokenLifespan,
		RefreshTokenLifespan:        refreshTokenLifespan,
		AuthorizeCodeLifespan:       authorizeCodeLifespan,
		IDTokenLifespan:             idTokenLifespan,
		TokenURL:                    tokenURL,
		AccessTokenIssuer:           issuerURL,
		ScopeStrategy:               sciTokensScopeStrategy,
		AudienceMatchingStrategy:    fosite.DefaultAudienceMatchingStrategy,
		JWTScopeClaimKey:            jwt.JWTScopeFieldString,
		EnforcePKCEForPublicClients: true,
	}

	// Load (or generate) the encrypted master key and derive the HMAC
	// sub-key via HKDF so the raw secret is never stored in the DB.
	masterKey, err := database.LoadOrCreateMasterKey(db)
	if err != nil {
		return nil, fmt.Errorf("failed to load or create master key: %w", err)
	}
	hmacSubKey, err := database.DeriveSubKey(masterKey, hkdfPurposeIDPHMAC, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to derive HMAC sub-key: %w", err)
	}
	fositeConfig.GlobalSecret = hmacSubKey

	// Wrap the raw private key in a jose.JSONWebKey so that fosite includes
	// the key ID (kid) in the JWT header. Without this, the origin's auth
	// handler cannot match the JWT to a key in the JWKS (lestrrat-go/jwx
	// requires kid match by default).
	sigAlg := signingAlgorithmForKey(privateKey)
	signingJWK := &jose.JSONWebKey{
		Key:       privateKey,
		KeyID:     kid,
		Algorithm: sigAlg,
		Use:       "sig",
	}

	keyGetter := func(_ context.Context) (interface{}, error) {
		return signingJWK, nil
	}

	hmacStrategy := compose.NewOAuth2HMACStrategy(fositeConfig)
	jwtStrategy := compose.NewOAuth2JWTStrategy(keyGetter, hmacStrategy, fositeConfig)

	strategy := &compose.CommonStrategy{
		CoreStrategy:               jwtStrategy,
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, fositeConfig),
	}

	oauth2Provider := compose.Compose(
		fositeConfig,
		storage,
		strategy,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2PKCEFactory,
	)

	deviceHandler := NewDeviceCodeHandler(storage, fositeConfig)

	// Rate limit: 5 registrations burst, refill at 1/minute (~= 0.0167/s).
	regLimiter := newRegistrationRateLimiter(1.0/60.0, 5)

	return &OIDCProvider{
		oauth2:              oauth2Provider,
		storage:             storage,
		config:              fositeConfig,
		strategy:            strategy,
		privateKey:          privateKey,
		Namespace:           namespace,
		IssuerURL:           issuerURL,
		DeviceCodeHandler:   deviceHandler,
		RegistrationLimiter: regLimiter,
	}, nil
}

// Provider returns the underlying fosite OAuth2Provider.
func (p *OIDCProvider) Provider() fosite.OAuth2Provider {
	return p.oauth2
}

// Storage returns the OIDC storage.
func (p *OIDCProvider) Storage() *OIDCStorage {
	return p.storage
}

// Config returns the fosite config.
func (p *OIDCProvider) Config() *fosite.Config {
	return p.config
}

// PrivateKey returns the private key used for signing (RSA or ECDSA).
func (p *OIDCProvider) PrivateKey() crypto.Signer {
	return p.privateKey
}

// StartCleanup launches a background goroutine via the provided errgroup
// that periodically:
//   - Remove dynamically registered clients that were never used
//     (controlled by unusedClientMaxAge).
//   - Remove dynamically registered clients that were previously used but
//     have been idle for too long (controlled by staleClientMaxAge).
//   - Delete expired token sessions (access tokens, refresh tokens, auth
//     codes, PKCE requests, OpenID sessions).
//   - Delete expired or consumed device codes.
//   - Delete expired JWT assertion replay-prevention entries.
//   - Evict stale entries from the in-memory registration rate limiter.
//
// The goroutine exits when ctx is cancelled and is tracked by egrp so
// callers (including tests) can wait for a clean shutdown.
func (p *OIDCProvider) StartCleanup(ctx context.Context, egrp *errgroup.Group, unusedClientMaxAge, staleClientMaxAge time.Duration) {
	egrp.Go(func() error {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				n, err := p.storage.DeleteUnusedDynamicClients(ctx, unusedClientMaxAge)
				if err != nil {
					log.WithError(err).Warn("Embedded issuer: failed to clean up unused dynamic clients")
				} else if n > 0 {
					log.Infof("Embedded issuer: deleted %d unused dynamically registered client(s)", n)
				}
				n, err = p.storage.DeleteStaleDynamicClients(ctx, staleClientMaxAge)
				if err != nil {
					log.WithError(err).Warn("Embedded issuer: failed to clean up stale dynamic clients")
				} else if n > 0 {
					log.Infof("Embedded issuer: deleted %d stale dynamically registered client(s)", n)
				}
				n, err = p.storage.DeleteExpiredTokenSessions(ctx)
				if err != nil {
					log.WithError(err).Warn("Embedded issuer: failed to clean up expired token sessions")
				} else if n > 0 {
					log.Infof("Embedded issuer: deleted %d expired token session(s)", n)
				}
				n, err = p.storage.DeleteExpiredDeviceCodes(ctx)
				if err != nil {
					log.WithError(err).Warn("Embedded issuer: failed to clean up expired device codes")
				} else if n > 0 {
					log.Infof("Embedded issuer: deleted %d expired/used device code(s)", n)
				}
				n, err = p.storage.DeleteExpiredJWTAssertions(ctx)
				if err != nil {
					log.WithError(err).Warn("Embedded issuer: failed to clean up expired JWT assertions")
				} else if n > 0 {
					log.Infof("Embedded issuer: deleted %d expired JWT assertion(s)", n)
				}
				p.RegistrationLimiter.Cleanup(1 * time.Hour)
			case <-ctx.Done():
				log.Info("Embedded issuer: cleanup goroutine stopped")
				return nil
			}
		}
	})
}

// WLCGSession is a combined session that satisfies both fosite's JWTSessionContainer
// (required for JWT access tokens) and the OpenID Connect session interface
// (required for ID tokens). It carries WLCG-specific claims like groups and scopes.
type WLCGSession struct {
	// JWTClaims are used for access token JWT claims
	JWTClaims *jwt.JWTClaims `json:"jwt_claims"`
	// IDTokenClaimsField are used for ID token claims
	IDTokenClaimsField *jwt.IDTokenClaims `json:"id_token_claims"`
	// Headers for both JWT types
	JWTHeaders *jwt.Headers                   `json:"jwt_headers"`
	ExpiresAt  map[fosite.TokenType]time.Time `json:"expires_at"`
	Username   string                         `json:"username"`
	Subject    string                         `json:"subject"`

	// AccountID is the users-table ID of the account the grant was made to.
	// It is stored with the session, never put in a token, so that a refresh
	// can check the account is still active, whichever issuer signed it.
	AccountID string `json:"account_id,omitempty"`
	// ExternalIssuer names the trusted external issuer whose token this grant
	// was exchanged for, if any, so that a refresh stops once the issuer is
	// no longer trusted.
	ExternalIssuer string `json:"external_issuer,omitempty"`
}

// GetJWTClaims implements oauth2.JWTSessionContainer for access tokens.
func (s *WLCGSession) GetJWTClaims() jwt.JWTClaimsContainer {
	if s.JWTClaims == nil {
		s.JWTClaims = &jwt.JWTClaims{}
	}
	return s.JWTClaims
}

// GetJWTHeader implements oauth2.JWTSessionContainer.
func (s *WLCGSession) GetJWTHeader() *jwt.Headers {
	if s.JWTHeaders == nil {
		s.JWTHeaders = &jwt.Headers{}
	}
	return s.JWTHeaders
}

// IDTokenClaims returns the ID token claims for OpenID Connect.
func (s *WLCGSession) IDTokenClaims() *jwt.IDTokenClaims {
	if s.IDTokenClaimsField == nil {
		s.IDTokenClaimsField = &jwt.IDTokenClaims{}
	}
	return s.IDTokenClaimsField
}

// IDTokenHeaders returns the ID token headers.
func (s *WLCGSession) IDTokenHeaders() *jwt.Headers {
	return s.GetJWTHeader()
}

func (s *WLCGSession) SetExpiresAt(key fosite.TokenType, exp time.Time) {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[fosite.TokenType]time.Time)
	}
	s.ExpiresAt[key] = exp
}

func (s *WLCGSession) GetExpiresAt(key fosite.TokenType) time.Time {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[fosite.TokenType]time.Time)
	}
	if _, ok := s.ExpiresAt[key]; !ok {
		return time.Time{}
	}
	return s.ExpiresAt[key]
}

func (s *WLCGSession) GetUsername() string {
	if s == nil {
		return ""
	}
	return s.Username
}

func (s *WLCGSession) SetSubject(subject string) {
	s.Subject = subject
}

func (s *WLCGSession) GetSubject() string {
	if s == nil {
		return ""
	}
	return s.Subject
}

func (s *WLCGSession) Clone() fosite.Session {
	if s == nil {
		return nil
	}
	return deepcopy.Copy(s).(fosite.Session)
}

// GetExtraClaims implements fosite.ExtraClaimsSession.
func (s *WLCGSession) GetExtraClaims() map[string]interface{} {
	if s == nil {
		return nil
	}
	return s.Clone().(*WLCGSession).GetJWTClaims().WithScopeField(jwt.JWTScopeFieldString).ToMapClaims()
}

// DefaultOIDCSession creates a new WLCG-compliant OIDC session with both
// JWT access token claims and ID token claims.
//
// The 1-hour ExpiresAt values here are initial placeholders that are always
// overridden with the configured lifespan before a token is issued.
func DefaultOIDCSession(subject string, issuer string, groups []string, scopes []string) *WLCGSession {
	now := time.Now()
	extra := map[string]interface{}{}

	if len(groups) > 0 {
		extra["wlcg.groups"] = groups
	}
	// Add the WLCG profile version claim
	extra["wlcg.ver"] = "1.0"

	return &WLCGSession{
		JWTClaims: &jwt.JWTClaims{
			Subject:   subject,
			Issuer:    issuer,
			IssuedAt:  now,
			ExpiresAt: now.Add(1 * time.Hour),
			Scope:     scopes,
			Extra:     extra,
		},
		IDTokenClaimsField: &jwt.IDTokenClaims{
			Subject:   subject,
			Issuer:    issuer,
			IssuedAt:  now,
			ExpiresAt: now.Add(1 * time.Hour),
			Extra:     extra,
		},
		JWTHeaders: &jwt.Headers{},
		Subject:    subject,
	}
}

// userIDClaim names the account a token was issued to by its users-table ID.
// token.checkLocalIssuer reads it under the same name.
const userIDClaim = "user_id"

// setUserID records the account a token is issued to, for a token whose issuer
// is this server's local issuer.
//
// Such a token's subject is a username, and a username is not an identity: a
// local account is stored under (username, database.InternalIssuer) and keeps
// that subject across a rename, while a federated account's identity is
// whatever its IdP assigned. A consumer that resolved the subject through the
// identity table would miss every federated account and could reach a renamed
// local one through the name it used to hold. The ID cannot drift either way.
//
// token.checkLocalIssuer trusts the claim only after verifying that this server
// signed the token under its local issuer URL, so it is written for exactly
// those tokens. A namespace issuer's tokens go to caches and origins, which
// have no use for an internal ID.
func (s *WLCGSession) setUserID(userID string) {
	if userID == "" {
		return
	}
	s.AccountID = userID
	if s.JWTClaims == nil || s.JWTClaims.Issuer != config.GetLocalIssuerUrl() {
		return
	}
	if s.JWTClaims.Extra == nil {
		s.JWTClaims.Extra = map[string]interface{}{}
	}
	s.JWTClaims.Extra[userIDClaim] = userID
}

// userIDFromSession returns the account ID a session was issued with, or ""
// when it has none. Sessions stored before AccountID existed carry the ID only
// in the user_id claim, and only for the local issuer.
func userIDFromSession(session fosite.Session) string {
	ws, ok := session.(*WLCGSession)
	if !ok {
		return ""
	}
	if ws.AccountID != "" {
		return ws.AccountID
	}
	if ws.JWTClaims == nil {
		return ""
	}
	id, _ := ws.JWTClaims.Extra[userIDClaim].(string)
	return id
}

// externalIssuerFromSession returns the external issuer a session's grant was
// exchanged from, or "".
func externalIssuerFromSession(session fosite.Session) string {
	if ws, ok := session.(*WLCGSession); ok {
		return ws.ExternalIssuer
	}
	return ""
}

// errRefreshNoLongerAllowed is why a refresh token stops working before it
// expires.
var errRefreshNoLongerAllowed = errors.New("refresh no longer allowed")

// checkRefreshStillAllowed re-checks, at refresh time, what the original grant
// relied on and could since have been withdrawn: the account must still exist
// and be active, and a grant exchanged from an external issuer's token needs
// that issuer still trusted and external exchange still enabled. A session
// stored without an account (one issued before accounts were recorded) is
// not checked.
func (p *OIDCProvider) checkRefreshStillAllowed(session fosite.Session) error {
	if name := externalIssuerFromSession(session); name != "" {
		if param.Issuer_DisableExternalTokenExchange.GetBool() {
			return fmt.Errorf("%w: external token exchange is disabled", errRefreshNoLongerAllowed)
		}
		detail := ExternalIssuerByName(p.ExternalIssuers(), name)
		if detail == nil || !detail.Enabled {
			return fmt.Errorf("%w: external issuer %q is no longer trusted", errRefreshNoLongerAllowed, name)
		}
	}
	id := userIDFromSession(session)
	if id == "" {
		return nil
	}
	db := database.ServerDatabase
	if db == nil {
		db = p.storage.db
	}
	user, err := database.GetUserByID(db, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("%w: the account no longer exists", errRefreshNoLongerAllowed)
	}
	if err != nil {
		return err
	}
	if user.Status != database.UserStatusActive {
		return fmt.Errorf("%w: the account is not active", errRefreshNoLongerAllowed)
	}
	return nil
}

// EnsureClient registers a default client if absent.
// secret should be the plaintext secret; it will be bcrypt-hashed before storage.
func (p *OIDCProvider) EnsureClient(ctx context.Context, clientID, secret string, redirectURIs []string) error {
	_, err := p.storage.GetClient(ctx, clientID)
	if err == nil {
		return nil // already exists
	}
	if !errors.Is(err, fosite.ErrNotFound) {
		return err
	}

	// Hash the secret
	hashedSecret, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash client secret: %w", err)
	}

	client := &fosite.DefaultClient{
		ID:            clientID,
		Secret:        hashedSecret,
		RedirectURIs:  redirectURIs,
		GrantTypes:    fosite.Arguments{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
		ResponseTypes: fosite.Arguments{"code", "token", "id_token"},
		Scopes:        fosite.Arguments{"openid", "offline_access", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"},
		Audience:      fosite.Arguments{WLCGAudienceAny},
		Public:        false,
	}

	log.Infof("Registering default OIDC client: %s", clientID)
	return p.storage.CreateClient(ctx, client)
}

// SetAuthzRules stores compiled per-namespace authorization rules on the
// provider.  When set, these rules are used instead of the global rules
// compiled by oa4mp.InitAuthzRules().
func (p *OIDCProvider) SetAuthzRules(rules []*oa4mp.CompiledAuthz) {
	p.AuthzRules = rules
}

// SetExternalIssuers stores the namespace's configured trusted external
// issuers. The first call also creates the cache of their signing keys, whose
// background refresh stops when ctx (the server's context) is cancelled.
func (p *OIDCProvider) SetExternalIssuers(ctx context.Context, issuers []ExternalIssuerDetail) {
	if p.externalKeys == nil {
		p.externalKeys = newExternalKeyCache(ctx)
	}
	p.externalIssuers = issuers
}

// ExternalIssuers returns the namespace's configured trusted external issuers.
func (p *OIDCProvider) ExternalIssuers() []ExternalIssuerDetail {
	return p.externalIssuers
}

// Issuer returns the canonical issuer URL ("iss" claim / discovery base) for
// this provider.  It prefers the explicitly-configured IssuerURL and falls
// back to the per-namespace URL for providers constructed without one.
func (p *OIDCProvider) Issuer() string {
	if p.IssuerURL != "" {
		return p.IssuerURL
	}
	return IssuerURLForNamespace(p.Namespace)
}

// RegisterLocalProvider creates the server's "local" OIDC issuer and registers
// it in the given registry under the reserved LocalIssuerNamespace key, starting
// its dynamic-client cleanup loop.  Its tokens carry iss = config.GetLocalIssuerUrl()
// and the (group-gated) pelican.transfer scope, so the transfer middleware's
// LocalIssuer check accepts them without any data-export namespace.  This is
// shared by the origin (which adds it to the data-namespace registry) and the
// standalone transfer server (which registers it in a dedicated registry).
func RegisterLocalProvider(ctx context.Context, egrp *errgroup.Group, registry *ProviderRegistry, db *gorm.DB, gracePeriod time.Duration) error {
	localIssuerURL := config.GetLocalIssuerUrl()
	provider, err := NewOIDCProvider(db, localIssuerURL, gracePeriod, LocalIssuerNamespace)
	if err != nil {
		return fmt.Errorf("failed to create local issuer provider: %w", err)
	}
	registry.Register(LocalIssuerNamespace, provider)

	unusedTimeout := param.Issuer_DynamicClientUnusedTimeout.GetDuration()
	if unusedTimeout == 0 {
		unusedTimeout = 1 * time.Hour
	}
	staleTimeout := param.Issuer_DynamicClientStaleTimeout.GetDuration()
	if staleTimeout == 0 {
		staleTimeout = 336 * time.Hour // 2 weeks
	}
	provider.StartCleanup(ctx, egrp, unusedTimeout, staleTimeout)
	log.Infof("Embedded OIDC issuer: registered local issuer (iss=%s)", localIssuerURL)
	return nil
}

// EnsurePublicClient registers a public OAuth2 client (no secret) if absent.
// Public clients rely on PKCE for security and use token_endpoint_auth_method "none".
//
// If the client already exists, its redirect URIs are reconciled so that every
// entry in redirectURIs is allowed, adding any that are missing while preserving
// the rest. This keeps the pre-allocated public client in sync with the current
// configuration — for example after the origin's web UI is enabled or its
// external web URL changes — instead of silently breaking browser (PKCE) logins
// against a stale redirect list persisted by an earlier run.
func (p *OIDCProvider) EnsurePublicClient(ctx context.Context, clientID string, redirectURIs []string) error {
	existing, err := p.storage.GetClient(ctx, clientID)
	if err == nil {
		merged := existing.GetRedirectURIs()
		added := false
		for _, uri := range redirectURIs {
			if !slices.Contains(merged, uri) {
				merged = append(merged, uri)
				added = true
			}
		}
		if added {
			log.Infof("Reconciling redirect URIs for public OIDC client %q: %v", clientID, merged)
			if _, err := p.storage.UpdateClient(ctx, clientID, ClientUpdate{RedirectURIs: &merged}); err != nil {
				return err
			}
		}
		return nil
	}
	if !errors.Is(err, fosite.ErrNotFound) {
		return err
	}

	client := &fosite.DefaultClient{
		ID:            clientID,
		RedirectURIs:  redirectURIs,
		GrantTypes:    fosite.Arguments{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code"},
		ResponseTypes: fosite.Arguments{"code"},
		Scopes:        fosite.Arguments{"openid", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"},
		Audience:      fosite.Arguments{WLCGAudienceAny},
		Public:        true,
	}

	log.Infof("Registering public OIDC client: %s", clientID)
	return p.storage.CreateClient(ctx, client)
}

// getOrCreateSigningKey retrieves the Pelican server's private signing key.
// It supports both RSA and ECDSA keys.
func getOrCreateSigningKey() (crypto.Signer, string, error) {
	privateJWK, err := config.GetIssuerPrivateJWK()
	if err != nil {
		return nil, "", fmt.Errorf("failed to get issuer private JWK: %w", err)
	}

	kid := privateJWK.KeyID()

	var rawKey interface{}
	if err := privateJWK.Raw(&rawKey); err != nil {
		return nil, "", fmt.Errorf("failed to extract raw key from JWK: %w", err)
	}

	switch k := rawKey.(type) {
	case *rsa.PrivateKey:
		return k, kid, nil
	case *ecdsa.PrivateKey:
		return k, kid, nil
	default:
		return nil, "", fmt.Errorf("unsupported issuer private key type: %T", rawKey)
	}
}

// signingAlgorithmForKey returns the JWA algorithm name for the given key type.
func signingAlgorithmForKey(key crypto.Signer) string {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P384():
			return "ES384"
		case elliptic.P521():
			return "ES512"
		default:
			return "ES256"
		}
	default:
		return "RS256"
	}
}

// signingAlgorithm returns the JWA algorithm name for the provider's key type.
func (p *OIDCProvider) signingAlgorithm() string {
	return signingAlgorithmForKey(p.privateKey)
}

// PublicJWKS returns the JWKS representation of the signing public key.
// The kid in the JWKS matches the kid used when signing JWTs so that
// token verification libraries (e.g. lestrrat-go/jwx) can locate the
// correct key.
func (p *OIDCProvider) PublicJWKS() ([]byte, error) {
	pubKey := p.privateKey.Public()
	key, err := jwk.FromRaw(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWK from public key: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, p.signingAlgorithm()); err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, err
	}

	// Use the same kid that was set on the signing JWK in NewOIDCProvider.
	privateJWK, err := config.GetIssuerPrivateJWK()
	if err != nil {
		return nil, fmt.Errorf("failed to get issuer private JWK for kid: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, privateJWK.KeyID()); err != nil {
		return nil, err
	}

	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		return nil, err
	}

	return json.MarshalIndent(set, "", "  ")
}
