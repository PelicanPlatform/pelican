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
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/ory/fosite"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/param"
)

type extIssuerCfg struct {
	Issuer         string   `json:"issuer"`
	TrustedClients []string `json:"trusted_clients"`
	UseTokenGroups bool     `json:"use_token_groups"`
	GroupsClaim    string   `json:"groups_claim"`
	AutoCreateUser bool     `json:"auto_create_user"`
	UsernameClaim  string   `json:"username_claim"`
}

// External exchange configuration is read from Pelican parameters.
type extExchangeCfg struct {
	TrustSource          string         `json:"trust_source"`
	RefreshInterval      time.Duration  `json:"refresh_interval"`
	RequireActor         bool           `json:"require_actor"`
	AutoCreateUser       bool           `json:"auto_create_user"`
	UsernameClaim        string         `json:"username_claim"`
	LocalBlockedClients  []string       `json:"local_blocked_clients"`
	FederationListURL    string         `json:"federation_list_url"`
	RequirePelicanClient bool           `json:"require_pelican_client"`
	Issuers              []extIssuerCfg `json:"issuers"`
}

var extState = struct {
	sync.Mutex
	jwks       map[string]jwk.Set
	jwksAt     map[string]time.Time
	refreshing map[string]chan struct{}
	httpClnt   *http.Client
}{jwks: map[string]jwk.Set{}, jwksAt: map[string]time.Time{}, refreshing: map[string]chan struct{}{}, httpClnt: &http.Client{Timeout: 15 * time.Second}}

func loadExtExchangeCfg() (*extExchangeCfg, error) {
	if !param.Issuer_ExternalExchange_Enabled.GetBool() {
		return nil, nil
	}
	c := &extExchangeCfg{
		TrustSource:          param.Issuer_ExternalExchange_TrustSource.GetString(),
		RefreshInterval:      param.Issuer_ExternalExchange_RefreshInterval.GetDuration(),
		RequireActor:         param.Issuer_ExternalExchange_RequireActor.GetBool(),
		AutoCreateUser:       param.Issuer_ExternalExchange_AutoCreateUser.GetBool(),
		UsernameClaim:        param.Issuer_ExternalExchange_UsernameClaim.GetString(),
		LocalBlockedClients:  param.Issuer_ExternalExchange_LocalBlockedClients.GetStringSlice(),
		FederationListURL:    param.Issuer_ExternalExchange_FederationListUrl.GetString(),
		RequirePelicanClient: param.Issuer_ExternalExchange_RequirePelicanClient.GetBool(),
	}
	if c.TrustSource != "local" && c.TrustSource != "federation" {
		return nil, fmt.Errorf("Issuer.ExternalExchange.TrustSource must be local or federation")
	}
	if c.RefreshInterval <= 0 {
		return nil, fmt.Errorf("Issuer.ExternalExchange.RefreshInterval must be positive")
	}
	if c.TrustSource == "local" {
		if err := param.Issuer_ExternalExchange_LocalIssuers.Decode(&c.Issuers); err != nil {
			return nil, fmt.Errorf("invalid Issuer.ExternalExchange.LocalIssuers")
		}
		for _, issuer := range c.Issuers {
			if issuer.Issuer == "" || len(issuer.TrustedClients) == 0 {
				return nil, fmt.Errorf("local issuers require Issuer and TrustedClients")
			}
		}
	}
	return c, nil
}

func claimStrings(tok jwt.Token, name string) []string {
	v, ok := tok.Get(name)
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case string:
		return strings.Split(t, ",")
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}

func extErr(ctx *gin.Context, code int, e, desc string) bool {
	ctx.JSON(code, gin.H{"error": e, "error_description": desc})
	return true
}

// handleExternalTokenExchange returns true if it handled (answered) the request.
func handleExternalTokenExchange(ctx *gin.Context, provider *OIDCProvider) bool {
	cfg, configErr := loadExtExchangeCfg()
	if configErr != nil {
		return extErr(ctx, http.StatusServiceUnavailable, "temporarily_unavailable", "external exchange configuration unavailable")
	}
	if cfg == nil {
		return false
	}
	r := ctx.Request
	rCtx := r.Context()
	subjectToken := r.FormValue("subject_token")
	unverified, err := jwt.Parse([]byte(subjectToken), jwt.WithVerify(false), jwt.WithValidate(false))
	// Preserve the built-in exchange path for this origin's own tokens.
	if err == nil && unverified.Issuer() == provider.Issuer() {
		return false
	}
	var ic *extIssuerCfg
	var tok jwt.Token
	var trustedClient string
	var actorClaim map[string]string
	if cfg.TrustSource == "federation" {
		result, failure := authorizeFederationExchange(rCtx, cfg, r, provider.Namespace)
		if failure != nil {
			return extErr(ctx, failure.status, failure.code, failure.description)
		}
		ic, tok, trustedClient, actorClaim = result.issuer, result.subject, result.client, result.actor
	} else if cfg.TrustSource == "local" {
		if err != nil {
			return false
		}
		for i := range cfg.Issuers {
			if cfg.Issuers[i].Issuer == unverified.Issuer() {
				ic = &cfg.Issuers[i]
				break
			}
		}
		if ic == nil {
			return false
		}
		tok, err = verifyExternalJWT(rCtx, subjectToken, ic.Issuer, false)
		if err != nil {
			return extErr(ctx, http.StatusBadRequest, "invalid_grant", "external subject_token rejected")
		}
		trustedClient = trustedSubjectClient(tok, ic.TrustedClients, cfg.LocalBlockedClients)
		if trustedClient == "" {
			return extErr(ctx, http.StatusForbidden, "unauthorized_client",
				fmt.Sprintf("subject token was issued to %v, not a client the federation trusts", subjectClients(tok)))
		}
		if cfg.RequireActor || r.FormValue("actor_token") != "" {
			return extErr(ctx, http.StatusBadRequest, "invalid_request", "actor tokens require federation trust configuration")
		}
	} else {
		return extErr(ctx, http.StatusServiceUnavailable, "temporarily_unavailable", "external exchange configuration unavailable")
	}

	// Authenticate an optional Pelican client.
	var client fosite.Client = &fosite.DefaultClient{ID: "external:" + trustedClient}
	var clientScopes []string
	if cid, csec, ok := r.BasicAuth(); ok || r.FormValue("client_id") != "" {
		if !ok {
			cid, csec = r.FormValue("client_id"), r.FormValue("client_secret")
		}
		c, err := provider.Storage().GetClient(rCtx, cid)
		if err != nil {
			return extErr(ctx, http.StatusUnauthorized, "invalid_client", "Unknown client")
		}
		dc, ok := c.(*fosite.DefaultClient)
		if !ok {
			return extErr(ctx, http.StatusUnauthorized, "invalid_client", "Unsupported client")
		}
		if !dc.Public && bcrypt.CompareHashAndPassword(dc.Secret, []byte(csec)) != nil {
			return extErr(ctx, http.StatusUnauthorized, "invalid_client", "Invalid client credentials")
		}
		client, clientScopes = dc, dc.Scopes
	} else if cfg.RequirePelicanClient {
		return extErr(ctx, http.StatusUnauthorized, "invalid_client", "Client authentication required")
	}

	// Map (iss, sub) to this origin's Pelican user.
	db := database.ServerDatabase
	if db == nil {
		db = provider.storage.db
	}
	user, err := database.GetUserByIdentity(db, tok.Subject(), ic.Issuer)
	if err != nil {
		if !ic.AutoCreateUser {
			return extErr(ctx, http.StatusForbidden, "access_denied",
				fmt.Sprintf("identity %s @ %s is not known to this origin", tok.Subject(), ic.Issuer))
		}
		uname := tok.Subject()
		if ic.UsernameClaim != "" {
			if v := claimStrings(tok, ic.UsernameClaim); len(v) > 0 && v[0] != "" {
				uname = v[0]
			}
		}
		if user, err = database.GetOrCreateUser(db, uname, tok.Subject(), ic.Issuer, database.CreatorSelf()); err != nil {
			return extErr(ctx, http.StatusInternalServerError, "server_error", "cannot create user: "+err.Error())
		}
	}
	if user.Status != database.UserStatusActive {
		return extErr(ctx, http.StatusForbidden, "access_denied", "user "+user.Username+" is not active on this origin")
	}
	var groups []string
	if ic.UseTokenGroups {
		gc := ic.GroupsClaim
		if gc == "" {
			gc = "groups"
		}
		groups = claimStrings(tok, gc)
	}

	// Apply the same authorization templates and collection grants as /authorize.
	var allowed, matched []string
	if len(provider.AuthzRules) > 0 {
		allowed, matched = oa4mp.CalculateAllowedScopesWithRules(provider.AuthzRules, user.Username, user.ID, groups)
	} else {
		allowed, matched = oa4mp.CalculateAllowedScopes(user.Username, user.ID, groups)
	}
	if cs, cg, err := oa4mp.GetUserCollectionScopes(db, user.Username, user.ID, groups, provider.Namespace); err == nil {
		allowed = append(allowed, cs...)
		matched = oa4mp.MergeGroups(matched, cg)
	}
	requested := strings.Fields(r.FormValue("scope"))
	var granted, deniedStorage []string
	for _, sc := range requested {
		sc = cleanScopePath(sc)
		if sc == "offline_access" {
			continue // no refresh tokens from external exchange: always re-check with the IdP
		}
		var cands []string
		switch {
		case isStandardScope(sc) || scopeAllowed(sc, allowed):
			cands = []string{sc}
		default:
			cands = collectNarrowerScopes(sc, allowed)
		}
		if len(cands) == 0 && strings.HasPrefix(sc, "storage.") {
			deniedStorage = append(deniedStorage, sc)
		}
		for _, c := range cands {
			if clientScopes == nil || scopeAllowed(c, clientScopes) {
				granted = append(granted, c)
			}
		}
	}
	hasStorage := false
	for _, g := range granted {
		if strings.HasPrefix(g, "storage.") {
			hasStorage = true
		}
	}
	if !hasStorage {
		return extErr(ctx, http.StatusForbidden, "access_denied",
			fmt.Sprintf("user %s has no permission for %v on namespace %s", user.Username, deniedStorage, provider.Namespace))
	}

	// Mint the Pelican access token.
	issuerURL := IssuerURLForNamespace(provider.Namespace)
	session := DefaultOIDCSession(user.Username, issuerURL, matched, granted)
	if actorClaim != nil {
		session.JWTClaims.Extra["act"] = actorClaim
	}
	session.SetExpiresAt(fosite.AccessToken, time.Now().Add(provider.config.AccessTokenLifespan))
	ar := fosite.NewAccessRequest(session)
	ar.Client = client
	ar.GrantedScope = granted
	ar.RequestedScope = requested
	ar.Session = session
	ar.GrantAudience(WLCGAudienceAny)
	at, sig, err := provider.strategy.CoreStrategy.GenerateAccessToken(rCtx, ar)
	if err != nil {
		return extErr(ctx, http.StatusInternalServerError, "server_error", "Failed to generate access token")
	}
	if err := provider.storage.CreateAccessTokenSession(rCtx, sig, ar); err != nil {
		return extErr(ctx, http.StatusInternalServerError, "server_error", "Failed to store access token")
	}
	log.Infof("external exchange: %s (%s @ %s) via client %s granted %v denied %v",
		user.Username, tok.Subject(), ic.Issuer, trustedClient, granted, deniedStorage)
	ctx.Header("Cache-Control", "no-store")
	ctx.JSON(http.StatusOK, gin.H{
		"access_token":      at,
		"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
		"token_type":        "Bearer",
		"expires_in":        int(provider.config.AccessTokenLifespan.Seconds()),
		"scope":             strings.Join(granted, " "),
		"denied":            deniedStorage,
	})
	return true
}
