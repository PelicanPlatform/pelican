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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
)

const externalTrustType = "pelican-trust+jwt"
const externalTokenTypePrefix = "urn:ietf:params:oauth:token-type:"

type externalDelegation struct {
	ID           string `json:"id"`
	Organization string `json:"organization"`
	Agreement    struct {
		Ref     string `json:"ref"`
		Expires string `json:"expires"`
	} `json:"agreement"`
	Subject struct {
		Issuer  string   `json:"issuer"`
		Clients []string `json:"clients"`
	} `json:"subject"`
	Actor struct {
		Issuer       string   `json:"issuer"`
		Clients      []string `json:"clients"`
		Audience     string   `json:"audience"`
		SubjectClaim string   `json:"subject_claim"`
	} `json:"actor"`
	AllowedScopes []string `json:"allowed_scopes"`
	Namespaces    []string `json:"namespaces,omitempty"`
}

type externalTrustList struct {
	Issuer      string               `json:"iss"`
	IssuedAt    int64                `json:"iat"`
	Expires     int64                `json:"exp"`
	Version     int64                `json:"version"`
	Delegations []externalDelegation `json:"delegations"`
}

// The last verified document is immutable. A failed refresh may use it only
// until its signed expiry. Concurrent misses wait on refreshing without holding
// the mutex; callers with an unexpired document can use it during a refresh.
type externalTrustCache struct {
	sync.Mutex
	source      string
	list        *externalTrustList
	fetchedAt   time.Time
	nextAttempt time.Time
	lastError   string
	refreshing  chan struct{}
}

var federationTrust externalTrustCache

func externalHTTPGet(ctx context.Context, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid metadata URL")
	}
	resp, err := extState.httpClnt.Do(req)
	if err != nil {
		return nil, fmt.Errorf("metadata request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata HTTP status %d", resp.StatusCode)
	}
	const limit = 2 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("metadata response unreadable or too large")
	}
	return data, nil
}

// Only configured or signed-list issuers reach this function. Never discover
// keys from an unverified token's arbitrary issuer or jku header.
func extJWKS(ctx context.Context, issuer string) (jwk.Set, error) {
	for {
		extState.Lock()
		if set := extState.jwks[issuer]; set != nil && time.Since(extState.jwksAt[issuer]) < 10*time.Minute {
			extState.Unlock()
			return set, nil
		}
		if pending := extState.refreshing[issuer]; pending != nil {
			extState.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		pending := make(chan struct{})
		extState.refreshing[issuer] = pending
		extState.Unlock()

		set, err := fetchExternalJWKS(ctx, issuer)

		extState.Lock()
		if err == nil {
			extState.jwks[issuer], extState.jwksAt[issuer] = set, time.Now()
		}
		delete(extState.refreshing, issuer)
		close(pending)
		extState.Unlock()
		return set, err
	}
}

func fetchExternalJWKS(ctx context.Context, issuer string) (jwk.Set, error) {
	raw, err := externalHTTPGet(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var meta struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if json.Unmarshal(raw, &meta) != nil || meta.Issuer != issuer || meta.JWKSURI == "" {
		return nil, fmt.Errorf("invalid issuer discovery")
	}
	raw, err = externalHTTPGet(ctx, meta.JWKSURI)
	if err != nil {
		return nil, err
	}
	set, err := jwk.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer JWKS")
	}
	return set, nil
}

func verifyExternalJWT(ctx context.Context, raw, issuer string, requireIssuedAt bool) (jwt.Token, error) {
	set, err := extJWKS(ctx, issuer)
	if err != nil {
		return nil, err
	}
	opts := []jwt.ParseOption{jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true), jwt.WithIssuer(issuer), jwt.WithRequiredClaim(jwt.ExpirationKey), jwt.WithRequiredClaim(jwt.SubjectKey)}
	if requireIssuedAt {
		opts = append(opts, jwt.WithRequiredClaim(jwt.IssuedAtKey))
	}
	tok, err := jwt.Parse([]byte(raw), opts...)
	if err != nil || tok.Subject() == "" {
		return nil, fmt.Errorf("invalid external token")
	}
	return tok, nil
}

func verifyExternalTrust(raw []byte, keys jwk.Set, issuer string, now time.Time) (*externalTrustList, error) {
	// Require compact JWS with a protected ES256 header, type and key identifier.
	if len(strings.Split(string(raw), ".")) != 3 {
		return nil, fmt.Errorf("trust list is not compact JWS")
	}
	msg, err := jws.Parse(raw)
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, fmt.Errorf("invalid trust list JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if hdr.Algorithm() != jwa.ES256 || hdr.Type() != externalTrustType || hdr.KeyID() == "" {
		return nil, fmt.Errorf("invalid trust list protected header")
	}
	key, ok := keys.LookupKeyID(hdr.KeyID())
	if !ok {
		return nil, fmt.Errorf("unknown federation signing key")
	}
	payload, err := jws.Verify(raw, jws.WithKey(jwa.ES256, key))
	if err != nil {
		return nil, fmt.Errorf("invalid trust list signature")
	}
	var list externalTrustList
	if json.Unmarshal(payload, &list) != nil {
		return nil, fmt.Errorf("invalid trust list payload")
	}
	if list.Issuer != issuer || list.IssuedAt <= 0 || list.IssuedAt > now.Unix() || list.Expires <= now.Unix() || list.Expires <= list.IssuedAt || list.Version < 1 || list.Delegations == nil {
		return nil, fmt.Errorf("invalid trust list issuer, lifetime, version or delegations")
	}
	ids := make(map[string]bool)
	for _, d := range list.Delegations {
		if d.ID == "" || ids[d.ID] || d.Subject.Issuer == "" || len(d.Subject.Clients) == 0 || d.Actor.Issuer == "" || len(d.Actor.Clients) == 0 || d.Actor.Audience == "" || d.Actor.SubjectClaim == "" {
			return nil, fmt.Errorf("invalid delegation")
		}
		ids[d.ID] = true
	}
	return &list, nil
}

func fetchExternalTrust(ctx context.Context, cfg *extExchangeCfg, discovery string) (*externalTrustList, error) {
	var metadata pelican_url.FederationDiscovery
	var err error
	if discovery == "" {
		metadata, err = config.GetFederation(ctx)
		if err != nil {
			return nil, fmt.Errorf("federation discovery unavailable")
		}
		discovery, err = normalizeExternalDiscovery(metadata.DiscoveryEndpoint)
		if err != nil {
			return nil, err
		}
	} else {
		u, parseErr := url.Parse(discovery)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid federation discovery URL")
		}
		metadata, err = pelican_url.DiscoverFederation(ctx, extState.httpClnt, "pelican-external-exchange", u)
	}
	if err != nil || discovery == "" || metadata.JwksUri == "" {
		return nil, fmt.Errorf("federation discovery unavailable")
	}
	address := cfg.FederationListURL
	if address == "" {
		address = discovery + "/.well-known/pelican-trusted-delegations"
	}
	raw, err := externalHTTPGet(ctx, address)
	if err != nil {
		return nil, err
	}
	keyBytes, err := externalHTTPGet(ctx, metadata.JwksUri)
	if err != nil {
		return nil, err
	}
	keys, err := jwk.Parse(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid federation JWKS")
	}
	return verifyExternalTrust([]byte(strings.TrimSpace(string(raw))), keys, discovery, time.Now())
}

// Match config's federation URL normalization: infer HTTPS and strip port 443.
// Discovery endpoints are roots; reject credentials, queries and non-root paths.
func normalizeExternalDiscovery(discovery string) (string, error) {
	if discovery == "" {
		return "", nil
	}
	if !strings.HasPrefix(discovery, "http://") && !strings.HasPrefix(discovery, "https://") {
		discovery = "https://" + discovery
	}
	u, err := url.Parse(discovery)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("invalid federation discovery URL")
	}
	if u.Port() == "443" {
		u.Host = u.Hostname()
		if strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
	}
	u.Path, u.RawPath = "", ""
	return u.String(), nil
}

func (cache *externalTrustCache) get(ctx context.Context, cfg *extExchangeCfg) (*externalTrustList, error) {
	discovery, err := normalizeExternalDiscovery(param.Federation_DiscoveryUrl.GetString())
	if err != nil {
		return nil, err
	}
	source := discovery + "\n" + cfg.FederationListURL
	for {
		cache.Lock()
		now := time.Now()
		if pending := cache.refreshing; pending != nil {
			if source == cache.source && cache.list != nil && cache.list.Expires > now.Unix() {
				list := cache.list
				cache.Unlock()
				return list, nil
			}
			cache.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if source != cache.source {
			cache.source, cache.list, cache.fetchedAt, cache.nextAttempt, cache.lastError = source, nil, time.Time{}, time.Time{}, ""
		}
		if now.Before(cache.nextAttempt) {
			list, err := cache.current(now)
			cache.Unlock()
			return list, err
		}
		pending := make(chan struct{})
		cache.refreshing = pending
		cache.Unlock()

		list, err := fetchExternalTrust(ctx, cfg, discovery)

		cache.Lock()
		now = time.Now()
		interval := cfg.RefreshInterval
		if interval <= 0 {
			interval = 5 * time.Minute
		}
		cache.nextAttempt = now.Add(interval)
		if err == nil && cache.list != nil {
			if list.Version < cache.list.Version || list.IssuedAt < cache.list.IssuedAt {
				err = fmt.Errorf("trust list rollback rejected")
			} else if list.Version == cache.list.Version {
				oldRules, _ := json.Marshal(cache.list.Delegations)
				newRules, _ := json.Marshal(list.Delegations)
				if string(oldRules) != string(newRules) {
					err = fmt.Errorf("changed delegations require a new version")
				}
			}
		}
		if err != nil {
			cache.lastError = err.Error()
		} else {
			cache.list, cache.fetchedAt, cache.lastError = list, now, ""
			if expiry := time.Unix(list.Expires, 0); expiry.Before(cache.nextAttempt) {
				cache.nextAttempt = expiry
			}
		}
		cache.refreshing = nil
		close(pending)
		list, err = cache.current(now)
		cache.Unlock()
		return list, err
	}
}

// current requires the cache mutex. Expired rules remain available for diagnosis,
// but cannot authorize exchanges, including while a refresh is in flight.
func (cache *externalTrustCache) current(now time.Time) (*externalTrustList, error) {
	if cache.list == nil || cache.list.Expires <= now.Unix() {
		if cache.lastError == "" {
			cache.lastError = "federation trust list expired"
		}
		return nil, fmt.Errorf("federation trust list unavailable")
	}
	return cache.list, nil
}

func hasExternalString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
func subjectClients(tok jwt.Token) []string {
	clients := append([]string{}, tok.Audience()...)
	if azp, ok := tok.Get("azp"); ok {
		if s, ok := azp.(string); ok {
			clients = append(clients, s)
		}
	}
	return clients
}
func trustedSubjectClient(tok jwt.Token, clients, blocked []string) string {
	issuedTo := subjectClients(tok)
	// A block is a veto, even when another audience is trusted.
	for _, client := range issuedTo {
		if hasExternalString(blocked, client) {
			return ""
		}
	}
	for _, client := range issuedTo {
		if hasExternalString(clients, client) {
			return client
		}
	}
	return ""
}

type externalExchangeFailure struct {
	status            int
	code, description string
}
type externalAuthorization struct {
	issuer  *extIssuerCfg
	subject jwt.Token
	client  string
	actor   map[string]string
}

func externalFailure(code, description string) *externalExchangeFailure {
	return &externalExchangeFailure{http.StatusForbidden, code, description}
}

func authorizeFederationExchange(ctx context.Context, cfg *extExchangeCfg, r *http.Request, namespace string) (*externalAuthorization, *externalExchangeFailure) {
	list, err := federationTrust.get(ctx, cfg)
	if err != nil {
		return nil, &externalExchangeFailure{http.StatusServiceUnavailable, "temporarily_unavailable", "federation trust list unavailable"}
	}
	tokenType := r.FormValue("subject_token_type")
	if !hasExternalString([]string{externalTokenTypePrefix + "id_token", externalTokenTypePrefix + "access_token", externalTokenTypePrefix + "jwt"}, tokenType) {
		return nil, &externalExchangeFailure{http.StatusBadRequest, "invalid_request", "unsupported subject_token_type"}
	}
	raw := r.FormValue("subject_token")
	unverified, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, externalFailure("invalid_grant", "external subject_token rejected")
	}
	var subject jwt.Token
	var failure *externalExchangeFailure
	for _, d := range list.Delegations {
		if d.Subject.Issuer != unverified.Issuer() {
			continue
		}
		if subject == nil {
			subject, err = verifyExternalJWT(ctx, raw, d.Subject.Issuer, true)
			if err != nil {
				return nil, externalFailure("invalid_grant", "external subject_token rejected")
			}
		}
		client := trustedSubjectClient(subject, d.Subject.Clients, cfg.LocalBlockedClients)
		if client == "" {
			continue
		}
		actor, rejected := authorizeExternalDelegation(ctx, cfg, r, namespace, subject, d)
		if rejected != nil {
			if failure == nil {
				failure = rejected
			}
			continue
		}
		return &externalAuthorization{
			issuer:  &extIssuerCfg{Issuer: d.Subject.Issuer, AutoCreateUser: cfg.AutoCreateUser, UsernameClaim: cfg.UsernameClaim},
			subject: subject, client: client, actor: actor,
		}, nil
	}
	if failure != nil {
		return nil, failure
	}
	// Do not echo claims from an unverified, unknown issuer.
	issuedTo := []string{"unknown"}
	if subject != nil {
		issuedTo = subjectClients(subject)
	}
	return nil, externalFailure("unauthorized_client", fmt.Sprintf("subject token was issued to %v, not a client the federation trusts", issuedTo))
}

func authorizeExternalDelegation(ctx context.Context, cfg *extExchangeCfg, r *http.Request, namespace string, subject jwt.Token, d externalDelegation) (map[string]string, *externalExchangeFailure) {
	var act map[string]string
	raw := r.FormValue("actor_token")
	if cfg.RequireActor || raw != "" {
		if raw == "" {
			return nil, externalFailure("invalid_grant", "actor_token is required")
		}
		if r.FormValue("actor_token_type") != externalTokenTypePrefix+"access_token" {
			return nil, &externalExchangeFailure{http.StatusBadRequest, "invalid_request", "actor_token_type must be urn:ietf:params:oauth:token-type:access_token"}
		}
		actor, err := verifyExternalJWT(ctx, raw, d.Actor.Issuer, false)
		if err != nil {
			return nil, externalFailure("invalid_grant", "external actor_token rejected")
		}
		azp, _ := actor.Get("azp")
		app, _ := azp.(string)
		if app == "" || !hasExternalString(d.Actor.Clients, app) || hasExternalString(cfg.LocalBlockedClients, app) {
			return nil, externalFailure("unauthorized_client", fmt.Sprintf("actor app %s is not trusted by the federation", app))
		}
		if !hasExternalString(actor.Audience(), d.Actor.Audience) {
			return nil, externalFailure("unauthorized_client", "actor token audience must include "+d.Actor.Audience)
		}
		value, _ := actor.Get(d.Actor.SubjectClaim)
		binding, _ := value.(string)
		if binding == "" || binding != subject.Subject() {
			return nil, externalFailure("invalid_grant", "actor token belongs to a different user")
		}
		act = map[string]string{"sub": app, "iss": d.Actor.Issuer, "delegation": d.ID}
	}
	if len(d.Namespaces) > 0 && !hasExternalString(d.Namespaces, namespace) {
		return nil, externalFailure("access_denied", "origin namespace is not covered by delegation "+d.ID)
	}
	for _, scope := range strings.Fields(r.FormValue("scope")) {
		verb := strings.SplitN(scope, ":", 2)[0]
		if !isStandardScope(scope) && !hasExternalString(d.AllowedScopes, verb) {
			return nil, externalFailure("invalid_scope", verb+" is not allowed for delegation "+d.ID)
		}
	}
	return act, nil
}

func effectiveExternalDelegations(list *externalTrustList, blocked []string) []externalDelegation {
	out := make([]externalDelegation, 0)
	if list == nil {
		return out
	}
	for _, d := range list.Delegations {
		filter := func(clients []string) []string {
			filtered := make([]string, 0, len(clients))
			for _, c := range clients {
				if !hasExternalString(blocked, c) {
					filtered = append(filtered, c)
				}
			}
			return filtered
		}
		d.Subject.Clients, d.Actor.Clients = filter(d.Subject.Clients), filter(d.Actor.Clients)
		if len(d.Subject.Clients) > 0 && len(d.Actor.Clients) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func handleExternalTrust(ctx *gin.Context) {
	ctx.Header("Cache-Control", "no-store")
	ctx.Header("Access-Control-Allow-Origin", "*")
	cfg, configErr := loadExtExchangeCfg()
	response := gin.H{"source": "disabled", "version": 0, "fetched_at": nil, "expires_at": nil, "delegations": []externalDelegation{}, "last_error": ""}
	if cfg == nil {
		if configErr != nil {
			response["source"], response["last_error"] = "unavailable", "external exchange configuration unavailable"
		}
		ctx.JSON(http.StatusOK, response)
		return
	}
	if cfg.TrustSource == "federation" {
		_, loadErr := federationTrust.get(ctx.Request.Context(), cfg)
		federationTrust.Lock()
		response["source"], response["last_error"] = "federation", federationTrust.lastError
		if loadErr != nil && federationTrust.lastError == "" {
			response["last_error"] = "federation trust list unavailable"
		}
		if list := federationTrust.list; list != nil {
			response["version"], response["fetched_at"], response["expires_at"] = list.Version, federationTrust.fetchedAt.UTC(), time.Unix(list.Expires, 0).UTC()
			// Expired rules remain visible for diagnosis; exchanges reject them.
			response["delegations"] = effectiveExternalDelegations(list, cfg.LocalBlockedClients)
		}
		federationTrust.Unlock()
	} else if cfg.TrustSource == "local" {
		response["source"] = "local"
		issuers := append([]extIssuerCfg{}, cfg.Issuers...)
		for i := range issuers {
			issuers[i].TrustedClients = nil
			for _, c := range cfg.Issuers[i].TrustedClients {
				if !hasExternalString(cfg.LocalBlockedClients, c) {
					issuers[i].TrustedClients = append(issuers[i].TrustedClients, c)
				}
			}
		}
		response["issuers"] = issuers
	} else {
		response["source"], response["last_error"] = "unavailable", "external exchange configuration unavailable"
	}
	ctx.JSON(http.StatusOK, response)
}
