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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/token"
)

const (
	// externalJWKSTTL is how long a successfully resolved key set stays in the
	// cache before the issuer is re-discovered.
	externalJWKSTTL = 15 * time.Minute
	// externalJWKSFailureTTL bounds how often a broken issuer is retried. It is
	// short enough to recover quickly and long enough that an IdP outage cannot
	// turn every exchange request into an outbound fetch.
	externalJWKSFailureTTL = 5 * time.Minute
)

// externalJWKSFetchTimeout bounds one discovery-plus-fetch of an issuer's
// keys. The fetch runs on the provider's context, not the request's, so that a
// client hanging up cannot leave a cached failure behind for everyone else.
const externalJWKSFetchTimeout = 30 * time.Second

// externalKeySet is a cache entry: either a live, self-refreshing key set or
// the error that prevented resolving one.
type externalKeySet struct {
	set jwk.Set
	err error
}

// externalKeyCache resolves an external issuer to its JWKS. Each OIDCProvider
// owns one, created with the server's context by SetExternalIssuers and torn
// down with it.
//
// Two layers of caching are at work, mirroring origin_serve/authz.go: the
// ttlcache maps an issuer to a jwk.Set, and each entry is a jwk.CachedSet
// backed by a jwk.Cache that refreshes the key material on its own schedule.
// The result is that key rotation at the IdP is picked up without a restart
// and without a fetch on the request path.
type externalKeyCache struct {
	cache *ttlcache.Cache[string, externalKeySet]
	// jwkCache is the long-lived registry of JWKS URLs; it outlives individual
	// ttlcache entries so that re-resolving an issuer does not discard key
	// material that is still perfectly good.
	jwkCache *jwk.Cache
	// fetches collapses concurrent first lookups of one issuer into a single
	// fetch, without making lookups of other issuers wait behind it.
	fetches singleflight.Group
	ctx     context.Context

	// lastGood remembers each issuer's most recent successfully fetched key
	// set. When a later re-resolution fails (the IdP is briefly down), the
	// keys it served a moment ago are still the best answer, so exchange keeps
	// working; the failure is retried after externalJWKSFailureTTL.
	lastGoodMu sync.Mutex
	lastGood   map[string]jwk.Set
}

// newExternalKeyCache creates a key cache whose background work stops when
// ctx is cancelled.
func newExternalKeyCache(ctx context.Context) *externalKeyCache {
	c := &externalKeyCache{
		jwkCache: jwk.NewCache(ctx),
		ctx:      ctx,
		lastGood: map[string]jwk.Set{},
	}
	c.cache = ttlcache.New[string, externalKeySet](
		ttlcache.WithTTL[string, externalKeySet](externalJWKSTTL),
		// Do NOT renew an entry's TTL on read. A negative entry (a failed
		// discovery/fetch, cached for externalJWKSFailureTTL) must actually
		// expire so a recovered IdP is retried; with touch-on-hit a busy
		// issuer's failure would be renewed on every request and never age
		// out. Positive entries self-refresh via the jwk.Cache regardless.
		ttlcache.WithDisableTouchOnHit[string, externalKeySet](),
	)
	go c.cache.Start()
	go func() {
		<-ctx.Done()
		c.cache.Stop()
		c.cache.DeleteAll()
	}()
	return c
}

// keySetCacheKey identifies an issuer's keys. A pinned JWKS URL is part of the
// key, so two namespaces that trust the same issuer through different JWKS
// URLs never share an entry.
func keySetCacheKey(detail *ExternalIssuerDetail) string {
	return detail.IssuerURL + "\x00" + detail.JWKSURL
}

// resolveKeySet returns the key set for an external issuer, discovering the
// JWKS URI if the configuration does not pin one.
func (c *externalKeyCache) resolveKeySet(ctx context.Context, detail *ExternalIssuerDetail) (jwk.Set, error) {
	key := keySetCacheKey(detail)
	if item := c.cache.Get(key); item != nil {
		v := item.Value()
		return v.set, v.err
	}

	ch := c.fetches.DoChan(key, func() (interface{}, error) {
		// Re-check: a fetch that finished just before this one started has
		// already filled the entry.
		if item := c.cache.Get(key); item != nil {
			v := item.Value()
			return v.set, v.err
		}
		set, err := c.fetchAndRemember(detail)
		if err != nil {
			// Shutting down is not the issuer's fault; do not remember it.
			if c.ctx.Err() != nil {
				return nil, err
			}
			if prev := c.previousKeySet(key); prev != nil {
				log.Warningf("Embedded issuer: could not refresh the keys of external issuer %s; still using the keys fetched before: %v",
					detail.IssuerURL, err)
				c.cache.Set(key, externalKeySet{set: prev}, externalJWKSFailureTTL)
				return prev, nil
			}
			c.cache.Set(key, externalKeySet{err: err}, externalJWKSFailureTTL)
			return nil, err
		}
		return set, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(jwk.Set), nil
	case <-ctx.Done():
		return nil, errors.Wrapf(ctx.Err(), "gave up waiting for the JWKS of issuer %s", detail.IssuerURL)
	}
}

// fetchAndRemember fetches an issuer's keys now and, on success, caches them.
// A failure is returned without being cached; callers decide what to keep.
func (c *externalKeyCache) fetchAndRemember(detail *ExternalIssuerDetail) (jwk.Set, error) {
	fetchCtx, cancel := context.WithTimeout(c.ctx, externalJWKSFetchTimeout)
	defer cancel()
	set, err := c.fetchKeySet(fetchCtx, detail)
	if err != nil {
		return nil, err
	}
	key := keySetCacheKey(detail)
	c.cache.Set(key, externalKeySet{set: set}, externalJWKSTTL)
	c.lastGoodMu.Lock()
	c.lastGood[key] = set
	c.lastGoodMu.Unlock()
	return set, nil
}

func (c *externalKeyCache) previousKeySet(key string) jwk.Set {
	c.lastGoodMu.Lock()
	defer c.lastGoodMu.Unlock()
	return c.lastGood[key]
}

// fetchKeySet discovers (unless pinned) and fetches an issuer's JWKS once.
func (c *externalKeyCache) fetchKeySet(ctx context.Context, detail *ExternalIssuerDetail) (jwk.Set, error) {
	client := externalMetadataClient()
	resolved := detail.JWKSURL
	if resolved == "" {
		u, err := discoverExternalJWKSURL(ctx, client, detail.IssuerURL)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to discover the JWKS URL for issuer %s", detail.IssuerURL)
		}
		resolved = u
	}

	if !c.jwkCache.IsRegistered(resolved) {
		if err := c.jwkCache.Register(resolved,
			jwk.WithMinRefreshInterval(externalJWKSTTL),
			jwk.WithHTTPClient(client)); err != nil {
			return nil, errors.Wrapf(err, "failed to register the JWKS URL %s", resolved)
		}
	}

	// Force one fetch now so a misconfigured URL fails here — with a useful
	// error — rather than at signature-verification time as "no matching key".
	if _, err := c.jwkCache.Refresh(ctx, resolved); err != nil {
		return nil, errors.Wrapf(err, "failed to fetch the JWKS for issuer %s from %s", detail.IssuerURL, resolved)
	}

	log.Debugf("Embedded issuer: cached JWKS for external issuer %s (%s)", detail.IssuerURL, resolved)
	return jwk.NewCachedSet(c.jwkCache, resolved), nil
}

// maxExternalMetadataBytes bounds a discovery document or JWKS read from an
// external issuer; real ones are a few kilobytes.
const maxExternalMetadataBytes = 1 << 20

// externalMetadataClient is the HTTP client for an external issuer's discovery
// document and JWKS. It does not follow redirects, so the URLs that were
// checked are the URLs that are fetched, and it caps every response body.
func externalMetadataClient() *http.Client {
	return &http.Client{
		Transport: cappedBodyTransport{base: config.GetBasicTransport(), limit: maxExternalMetadataBytes},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// cappedBodyTransport makes reading more than limit bytes of any response
// body an error.
type cappedBodyTransport struct {
	base  http.RoundTripper
	limit int64
}

func (t cappedBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, t.limit)
	return resp, nil
}

// discoverExternalJWKSURL reads an issuer's OpenID discovery document and
// returns its jwks_uri. The document must name the issuer it was fetched for
// (OpenID Connect Discovery section 4.3), and the jwks_uri must pass the same
// https check as a configured issuer URL, so a discovery document cannot point
// key fetches at plain http.
func discoverExternalJWKSURL(ctx context.Context, client *http.Client, issuerURL string) (string, error) {
	u, err := url.Parse(issuerURL)
	if err != nil {
		return "", errors.Wrap(err, "the issuer is not a valid URL")
	}
	u.Path = path.Join(u.Path, ".well-known/openid-configuration")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.Wrap(err, "failed to build the discovery request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.Wrapf(err, "failed to fetch %s", u.String())
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", errors.Errorf("%s redirected (HTTP %d); configure the final issuer URL, or pin JWKSURL", u.String(), resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", errors.Errorf("%s returned HTTP %d", u.String(), resp.StatusCode)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", errors.Wrapf(err, "failed to parse the discovery document at %s", u.String())
	}
	if strings.TrimSuffix(doc.Issuer, "/") != strings.TrimSuffix(issuerURL, "/") {
		return "", errors.Errorf("the discovery document at %s names issuer %q, not %q", u.String(), doc.Issuer, issuerURL)
	}
	if err := validateIssuerURL(doc.JWKSURI, "the discovered jwks_uri"); err != nil {
		return "", err
	}
	return doc.JWKSURI, nil
}

// probe fetches an issuer's keys now, whatever is cached, and reports the
// outcome as it is. A success replaces the cached keys, so an operator who
// fixed the IdP sees exchange recover at once; a failure is reported but not
// cached, so probing during an outage does not stop exchange from using the
// keys it already has.
func (c *externalKeyCache) probe(ctx context.Context, detail *ExternalIssuerDetail) (jwk.Set, error) {
	ch := c.fetches.DoChan("probe\x00"+keySetCacheKey(detail), func() (interface{}, error) {
		return c.fetchAndRemember(detail)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(jwk.Set), nil
	case <-ctx.Done():
		return nil, errors.Wrapf(ctx.Err(), "gave up waiting for the JWKS of issuer %s", detail.IssuerURL)
	}
}

// ExternalIssuerKeySet resolves and caches the key set for one of this
// provider's trusted external issuers.
func (p *OIDCProvider) ExternalIssuerKeySet(ctx context.Context, detail *ExternalIssuerDetail) (jwk.Set, error) {
	if p.externalKeys == nil {
		return nil, errors.New("this namespace has no trusted external issuers")
	}
	return p.externalKeys.resolveKeySet(ctx, detail)
}

// ProbeExternalIssuerKeys fetches an issuer's keys now, for the admin "probe"
// endpoint; see externalKeyCache.probe.
func (p *OIDCProvider) ProbeExternalIssuerKeys(ctx context.Context, detail *ExternalIssuerDetail) (jwk.Set, error) {
	if p.externalKeys == nil {
		return nil, errors.New("this namespace has no trusted external issuers")
	}
	return p.externalKeys.probe(ctx, detail)
}

// PeekTokenIssuer reads the `iss` claim from a JWT *without verifying it*.
//
// This is used only to decide which trust anchor to evaluate the token
// against; the value is never itself trusted. Any decision made from it is
// re-derived from the verified claims afterwards (see VerifyExternalToken,
// which re-checks `iss` post-verification).
func PeekTokenIssuer(tokenStr string) (string, bool) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", false
	}
	if claims.Iss == "" {
		return "", false
	}
	return claims.Iss, true
}

// checkNotIDToken refuses an ID token passed off as an access token. An ID
// token is addressed to an OIDC client, not to a resource server, and its
// audience is often the very client ID an operator lists in RequiredAudiences,
// so the client's subject_token_type is not enough to keep one out. at_hash
// and c_hash appear only in ID tokens (OpenID Connect Core 3.1.3.6 and
// 3.3.2.11), and Keycloak marks its ID tokens with typ "ID". nonce is not used
// as a sign: some IdPs copy it into access tokens too.
func checkNotIDToken(parsed jwt.Token) error {
	for _, claim := range []string{"at_hash", "c_hash"} {
		if _, ok := parsed.Get(claim); ok {
			return errors.Errorf("subject token carries %s, so it is an ID token; exchange an access token instead", claim)
		}
	}
	if v, ok := parsed.Get("typ"); ok {
		if typ, ok := v.(string); ok && strings.EqualFold(typ, "ID") {
			return errors.New("subject token is marked as an ID token; exchange an access token instead")
		}
	}
	return nil
}

// checkSignatureAlgorithm enforces the issuer's algorithm allow-list against
// the token's protected header, before any key material is consulted.
//
// Doing this first is what closes the key-confusion hole: if an HMAC algorithm
// were permitted here, a verifier holding the issuer's public JWKS could be
// asked to validate an attacker-signed token using a public key as the shared
// secret. Rejecting the family up front means no verification path can ever be
// reached with one.
func checkSignatureAlgorithm(tokenStr string, allowed []string) error {
	msg, err := jws.Parse([]byte(tokenStr))
	if err != nil {
		return errors.Wrap(err, "subject token is not a well-formed JWS")
	}
	sigs := msg.Signatures()
	if len(sigs) != 1 {
		return errors.Errorf("subject token must carry exactly one signature (found %d)", len(sigs))
	}
	alg := sigs[0].ProtectedHeaders().Algorithm()
	if alg == jwa.NoSignature || alg.String() == "" {
		return errors.New("subject token is unsigned")
	}
	for _, a := range allowed {
		if a == alg.String() {
			return nil
		}
	}
	return errors.Errorf("subject token is signed with %s, which this issuer's allowed_algorithms does not permit", alg.String())
}

// VerifyExternalToken checks a subject token against a trusted external
// issuer's configuration and returns its verified claims.
//
// The order matters. Cheap, local checks that cannot be influenced by the
// token's contents run first; the network is touched only once the token is
// structurally plausible and its algorithm is permitted.
func (p *OIDCProvider) VerifyExternalToken(ctx context.Context, detail *ExternalIssuerDetail, tokenStr string) (jwt.Token, error) {
	if err := checkSignatureAlgorithm(tokenStr, detail.AllowedAlgorithms); err != nil {
		return nil, err
	}

	keySet, err := p.ExternalIssuerKeySet(ctx, detail)
	if err != nil {
		return nil, err
	}

	// Signature plus the temporal claims (exp/nbf/iat), with the codebase's
	// standard clock-skew allowance — these tokens come from another host, so
	// some skew is expected.
	parsed, err := token.VerifyWithKeyset(tokenStr, keySet)
	if err != nil {
		return nil, errors.Wrap(err, "subject token failed verification")
	}

	// Re-check the issuer against the *verified* claims. PeekTokenIssuer chose
	// the trust anchor from unverified bytes; this is what makes that safe.
	if NormalizeIssuerURL(parsed.Issuer()) != NormalizeIssuerURL(detail.IssuerURL) {
		return nil, errors.Errorf("subject token issuer %q does not match the trusted issuer %q",
			parsed.Issuer(), detail.IssuerURL)
	}
	if parsed.Subject() == "" && detail.SubjectClaim == "sub" {
		return nil, errors.New("subject token has no subject claim")
	}

	// Require an expiry. jwt.Validate does not mandate exp, but a token without
	// one cannot be lifetime-capped against "never outlive the assertion" — the
	// cap in resolveExternalExchange is skipped when exp is absent — so a
	// missing exp would silently yield a full-lifespan Pelican token from an
	// assertion that never expires. Reject it instead.
	if parsed.Expiration().IsZero() {
		return nil, errors.New("subject token has no expiration; refusing to exchange a token that never expires")
	}

	if err := checkNotIDToken(parsed); err != nil {
		return nil, err
	}
	if err := checkAudience(parsed, detail); err != nil {
		return nil, err
	}
	if err := checkRequiredScopes(parsed, detail); err != nil {
		return nil, err
	}
	if err := checkRequiredClaims(parsed, detail); err != nil {
		return nil, err
	}
	return parsed, nil
}

// checkAudience enforces that the token was minted for us.
//
// Without this the feature degrades into "any token this IdP issues to anyone
// is accepted here", which is why an empty list requires allow_any_audience at
// configuration time rather than being a silent default.
func checkAudience(parsed jwt.Token, detail *ExternalIssuerDetail) error {
	if detail.AllowAnyAudience {
		return nil
	}
	if len(detail.RequiredAudiences) == 0 {
		// Defense in depth: validateDetail refuses this combination, so a
		// parsed issuer never reaches here. Fail closed should one ever do.
		return errors.New("this external issuer has no required_audiences configured; refusing the exchange")
	}
	tokenAud := parsed.Audience()
	for _, want := range detail.RequiredAudiences {
		for _, got := range tokenAud {
			if got == want {
				return nil
			}
		}
	}
	return errors.Errorf("subject token audience %v does not include any of the required audiences %v",
		tokenAud, detail.RequiredAudiences)
}

// tokenScopeSet extracts the space-delimited `scope` claim (RFC 8693 / RFC 9068).
func tokenScopeSet(parsed jwt.Token) map[string]bool {
	out := map[string]bool{}
	raw, ok := parsed.Get("scope")
	if !ok {
		return out
	}
	switch v := raw.(type) {
	case string:
		for _, s := range strings.Fields(v) {
			out[s] = true
		}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out[s] = true
			}
		}
	case []string:
		for _, s := range v {
			out[s] = true
		}
	}
	return out
}

// checkRequiredScopes enforces the operator's precondition that the presented
// token carry particular scopes.
//
// These scopes say nothing about what Pelican will authorize — that is
// computed from the mapped local user's own rules. They are purely a gate on
// which of the IdP's tokens are eligible to be exchanged at all.
func checkRequiredScopes(parsed jwt.Token, detail *ExternalIssuerDetail) error {
	if len(detail.RequiredScopes) == 0 {
		return nil
	}
	have := tokenScopeSet(parsed)
	for _, want := range detail.RequiredScopes {
		if !have[want] {
			return errors.Errorf("subject token is missing the required scope %q", want)
		}
	}
	return nil
}

// checkRequiredClaims enforces exact-match claim requirements, e.g. pinning
// `azp` to the one client an operator expects tokens to originate from.
func checkRequiredClaims(parsed jwt.Token, detail *ExternalIssuerDetail) error {
	for claim, want := range detail.RequiredClaims {
		raw, ok := parsed.Get(claim)
		if !ok {
			return errors.Errorf("subject token is missing the required claim %q", claim)
		}
		got, ok := raw.(string)
		if !ok {
			return errors.Errorf("subject token claim %q is not a string", claim)
		}
		if got != want {
			return errors.Errorf("subject token claim %q does not have the required value", claim)
		}
	}
	return nil
}
