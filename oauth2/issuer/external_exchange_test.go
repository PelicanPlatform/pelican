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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/oa4mp"
	"github.com/pelicanplatform/pelican/param"
)

func externalTestKey(t *testing.T) jwk.Key {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	require.NoError(t, jwk.AssignKeyID(key))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.ES256))
	return key
}

func signExternalTestList(t *testing.T, list externalTrustList, key jwk.Key) []byte {
	t.Helper()
	payload, err := json.Marshal(list)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.TypeKey, externalTrustType))
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return signed
}

func resetExternalTestState() {
	extState.Lock()
	extState.jwks, extState.jwksAt = map[string]jwk.Set{}, map[string]time.Time{}
	extState.Unlock()
	federationTrust.Lock()
	federationTrust.source, federationTrust.list = "", nil
	federationTrust.fetchedAt, federationTrust.nextAttempt, federationTrust.lastError = time.Time{}, time.Time{}, ""
	federationTrust.Unlock()
}

type externalFixture struct {
	server   *httptest.Server
	keys     map[string]jwk.Key
	list     externalTrustList
	cfg      extExchangeCfg
	mu       sync.Mutex
	signed   []byte
	offline  bool
	requests map[string]int
}

func newExternalFixture(t *testing.T) *externalFixture {
	t.Helper()
	resetExternalTestState()
	t.Cleanup(resetExternalTestState)
	f := &externalFixture{keys: map[string]jwk.Key{}, requests: map[string]int{}}
	for _, name := range []string{"federation", "subject", "actor"} {
		f.keys[name] = externalTestKey(t)
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests[r.URL.Path]++
		if f.offline {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/.well-known/pelican-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": f.server.URL + "/federation/keys"})
		} else if r.URL.Path == "/.well-known/pelican-trusted-delegations" || r.URL.Path == "/override" {
			w.Header().Set("Content-Type", "application/jose")
			_, _ = w.Write(f.signed)
		} else {
			for name, key := range f.keys {
				if r.URL.Path == "/"+name+"/.well-known/openid-configuration" {
					_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.server.URL + "/" + name, "jwks_uri": f.server.URL + "/" + name + "/keys"})
					return
				}
				if r.URL.Path == "/"+name+"/keys" {
					public, err := key.PublicKey()
					if err != nil {
						w.WriteHeader(500)
						return
					}
					set := jwk.NewSet()
					_ = set.AddKey(public)
					_ = json.NewEncoder(w).Encode(set)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.server.Close)
	require.NoError(t, param.Federation_DiscoveryUrl.Set(f.server.URL))
	t.Cleanup(func() { _ = param.Federation_DiscoveryUrl.Set("") })
	var d externalDelegation
	d.ID, d.Organization = "example", "Example organization"
	d.Subject.Issuer, d.Subject.Clients = f.server.URL+"/subject", []string{"example-client"}
	d.Actor.Issuer, d.Actor.Clients = f.server.URL+"/actor", []string{"example-frontend", "example-notebook"}
	d.Actor.Audience, d.Actor.SubjectClaim = "pelican", "identity_sub"
	d.AllowedScopes, d.Namespaces = []string{"storage.read", "storage.create"}, []string{testNamespace}
	f.list = externalTrustList{f.server.URL, time.Now().Add(-time.Minute).Unix(), time.Now().Add(time.Hour).Unix(), 1, []externalDelegation{d}}
	f.cfg = extExchangeCfg{TrustSource: "federation", RefreshInterval: 5 * time.Minute, RequireActor: true, AutoCreateUser: true, UsernameClaim: "email"}
	f.publish(t)
	return f
}
func (f *externalFixture) publish(t *testing.T) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed = signExternalTestList(t, f.list, f.keys["federation"])
}
func (f *externalFixture) token(t *testing.T, kind string, mutate func(jwt.Token)) string {
	t.Helper()
	tok := jwt.New()
	require.NoError(t, tok.Set(jwt.IssuerKey, f.server.URL+"/"+kind))
	require.NoError(t, tok.Set(jwt.SubjectKey, "example-user"))
	require.NoError(t, tok.Set(jwt.IssuedAtKey, time.Now().Add(-time.Minute)))
	require.NoError(t, tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
	if kind == "subject" {
		require.NoError(t, tok.Set(jwt.AudienceKey, []string{"example-client"}))
		require.NoError(t, tok.Set("email", "alice"))
	} else {
		require.NoError(t, tok.Set(jwt.SubjectKey, "actor-user"))
		require.NoError(t, tok.Set(jwt.AudienceKey, []string{"account", "pelican"}))
		require.NoError(t, tok.Set("azp", "example-frontend"))
		require.NoError(t, tok.Set("identity_sub", "example-user"))
	}
	if mutate != nil {
		mutate(tok)
	}
	raw, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, f.keys[kind]))
	require.NoError(t, err)
	return string(raw)
}
func (f *externalFixture) form(t *testing.T) url.Values {
	return url.Values{
		"grant_type": {tokenExchangeGrantType}, "subject_token": {f.token(t, "subject", nil)},
		"subject_token_type": {externalTokenTypePrefix + "id_token"}, "actor_token": {f.token(t, "actor", nil)},
		"actor_token_type": {externalTokenTypePrefix + "access_token"}, "scope": {"storage.read:/pelican-demo storage.create:/pelican-demo"},
	}
}
func (f *externalFixture) installConfig(t *testing.T) {
	t.Helper()
	interval := f.cfg.RefreshInterval
	if interval == 0 {
		interval = 5 * time.Minute
	}
	require.NoError(t, param.MultiSet(map[string]any{
		param.Issuer_ExternalExchange_Enabled.GetName():              true,
		param.Issuer_ExternalExchange_TrustSource.GetName():          f.cfg.TrustSource,
		param.Issuer_ExternalExchange_RefreshInterval.GetName():      interval,
		param.Issuer_ExternalExchange_RequireActor.GetName():         f.cfg.RequireActor,
		param.Issuer_ExternalExchange_AutoCreateUser.GetName():       f.cfg.AutoCreateUser,
		param.Issuer_ExternalExchange_UsernameClaim.GetName():        f.cfg.UsernameClaim,
		param.Issuer_ExternalExchange_LocalBlockedClients.GetName():  f.cfg.LocalBlockedClients,
		param.Issuer_ExternalExchange_FederationListUrl.GetName():    f.cfg.FederationListURL,
		param.Issuer_ExternalExchange_RequirePelicanClient.GetName(): f.cfg.RequirePelicanClient,
		param.Issuer_ExternalExchange_LocalIssuers.GetName():         f.cfg.Issuers,
	}))
	t.Cleanup(func() { require.NoError(t, param.Issuer_ExternalExchange_Enabled.Set(false)) })
}
func externalTestRequest(form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestExternalTrustSignature(t *testing.T) {
	f := newExternalFixture(t)
	public, err := f.keys["federation"].PublicKey()
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(public))
	for _, tc := range []struct {
		name   string
		mutate func(*externalTrustList)
		badKey bool
	}{
		{name: "ok"},
		{name: "bad-signature", badKey: true},
		{name: "expired", mutate: func(l *externalTrustList) { l.Expires = time.Now().Add(-time.Second).Unix() }},
		{name: "future-iat", mutate: func(l *externalTrustList) { l.IssuedAt = time.Now().Add(time.Hour).Unix() }},
		{name: "wrong-issuer", mutate: func(l *externalTrustList) { l.Issuer = "https://attacker.example.org" }},
		{name: "missing-version", mutate: func(l *externalTrustList) { l.Version = 0 }},
		{name: "missing-exp", mutate: func(l *externalTrustList) { l.Expires = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := f.list
			if tc.mutate != nil {
				tc.mutate(&list)
			}
			key := f.keys["federation"]
			if tc.badKey {
				key = externalTestKey(t)
				require.NoError(t, key.Set(jwk.KeyIDKey, f.keys["federation"].KeyID()))
			}
			_, err := verifyExternalTrust(signExternalTestList(t, list, key), set, f.server.URL, time.Now())
			if tc.name == "ok" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	payload, err := json.Marshal(f.list)
	require.NoError(t, err)
	for _, typ := range []string{"", "JWT"} {
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.TypeKey, typ))
		raw, err := jws.Sign(payload, jws.WithKey(jwa.ES256, f.keys["federation"], jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		_, err = verifyExternalTrust(raw, set, f.server.URL, time.Now())
		require.Error(t, err)
	}
}

func TestExternalExchangeRejections(t *testing.T) {
	for _, tc := range []struct {
		name, code, description string
		status                  int
		change                  func(*testing.T, *externalFixture, url.Values)
	}{
		{"untrusted-subject", "unauthorized_client", "not a client the federation trusts", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("subject_token", f.token(t, "subject", func(tok jwt.Token) { _ = tok.Set("aud", []string{"other"}) }))
		}},
		{"untrusted-actor", "unauthorized_client", "actor app example-catalog is not trusted by the federation", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("azp", "example-catalog") }))
		}},
		{"missing-pelican-aud", "unauthorized_client", "actor token audience must include pelican", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("aud", []string{"account"}) }))
		}},
		{"binding-mismatch", "invalid_grant", "actor token belongs to a different user", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("identity_sub", "other-user") }))
		}},
		{"scope-cap", "invalid_scope", "storage.modify is not allowed for delegation example", 403, func(t *testing.T, f *externalFixture, v url.Values) { v.Set("scope", "storage.modify:/pelican-demo") }},
		{"stage-cap", "invalid_scope", "storage.stage is not allowed for delegation example", 403, func(t *testing.T, f *externalFixture, v url.Values) { v.Set("scope", "storage.stage:/pelican-demo") }},
		{"namespace", "access_denied", "origin namespace is not covered", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			f.list.Delegations[0].Namespaces = []string{"/elsewhere"}
			f.publish(t)
		}},
		{"actor-required", "invalid_grant", "actor_token is required", 403, func(t *testing.T, f *externalFixture, v url.Values) { v.Del("actor_token") }},
		{"actor-type", "invalid_request", "actor_token_type must be", 400, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token_type", externalTokenTypePrefix+"id_token")
		}},
		{"subject-type", "invalid_request", "unsupported subject_token_type", 400, func(t *testing.T, f *externalFixture, v url.Values) { v.Set("subject_token_type", "bogus") }},
		{"subject-expired", "invalid_grant", "external subject_token rejected", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("subject_token", f.token(t, "subject", func(tok jwt.Token) { _ = tok.Set("exp", time.Now().Add(-time.Second)) }))
		}},
		{"subject-missing-iat", "invalid_grant", "external subject_token rejected", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("subject_token", f.token(t, "subject", func(tok jwt.Token) { _ = tok.Remove("iat") }))
		}},
		{"subject-future-iat", "invalid_grant", "external subject_token rejected", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("subject_token", f.token(t, "subject", func(tok jwt.Token) { _ = tok.Set("iat", time.Now().Add(time.Hour)) }))
		}},
		{"actor-expired", "invalid_grant", "external actor_token rejected", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("exp", time.Now().Add(-time.Second)) }))
		}},
		{"actor-wrong-issuer", "invalid_grant", "external actor_token rejected", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("iss", "https://attacker.example.org") }))
		}},
		{"blocked-subject", "unauthorized_client", "not a client the federation trusts", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			f.cfg.LocalBlockedClients = []string{"example-client"}
		}},
		{"blocked-actor", "unauthorized_client", "actor app example-frontend is not trusted", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			f.cfg.LocalBlockedClients = []string{"example-frontend"}
		}},
		{"list-expired", "temporarily_unavailable", "federation trust list unavailable", 503, func(t *testing.T, f *externalFixture, v url.Values) {
			f.list.Expires = time.Now().Add(-time.Second).Unix()
			f.publish(t)
		}},
		{"bad-list-signature", "temporarily_unavailable", "federation trust list unavailable", 503, func(t *testing.T, f *externalFixture, v url.Values) {
			key := externalTestKey(t)
			_ = key.Set(jwk.KeyIDKey, f.keys["federation"].KeyID())
			f.mu.Lock()
			f.signed = signExternalTestList(t, f.list, key)
			f.mu.Unlock()
		}},
		{"unknown-subject-issuer", "unauthorized_client", "not a client the federation trusts", 403, func(t *testing.T, f *externalFixture, v url.Values) {
			v.Set("subject_token", f.token(t, "subject", func(tok jwt.Token) { _ = tok.Set("iss", "https://attacker.example.org") }))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExternalFixture(t)
			form := f.form(t)
			tc.change(t, f, form)
			f.installConfig(t)
			w := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(w)
			ctx.Request = externalTestRequest(form)
			require.True(t, handleExternalTokenExchange(ctx, &OIDCProvider{Namespace: testNamespace, IssuerURL: "https://origin.example.org"}))
			require.Equal(t, tc.status, w.Code)
			var response map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			require.Equal(t, tc.code, response["error"])
			require.Contains(t, response["error_description"], tc.description)
		})
	}
}

func TestExternalExchangeHappyPath(t *testing.T) {
	provider, server := setupIntegration(t)
	f := newExternalFixture(t)
	f.installConfig(t)
	provider.AuthzRules = []*oa4mp.CompiledAuthz{{Prefix: "/pelican-demo", Actions: []string{"storage.read"}}}
	form := f.form(t)
	form.Set("scope", form.Get("scope")+" offline_access")
	for _, typ := range []string{"id_token", "access_token", "jwt"} {
		form.Set("subject_token_type", externalTokenTypePrefix+typ)
		resp, err := server.Client().PostForm(server.URL+"/api/v1.0/issuer/ns"+testNamespace+"/token", form)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		resp.Body.Close()
		require.Equal(t, 200, resp.StatusCode, "%v", body)
		require.Equal(t, "storage.read:/pelican-demo", body["scope"])
		require.NotContains(t, body, "refresh_token")
		key, err := config.GetIssuerPrivateJWK()
		require.NoError(t, err)
		public, err := key.PublicKey()
		require.NoError(t, err)
		token, err := jwt.Parse([]byte(body["access_token"].(string)), jwt.WithKey(jwa.ES256, public))
		require.NoError(t, err)
		act, ok := token.Get("act")
		require.True(t, ok)
		require.Equal(t, map[string]any{"sub": "example-frontend", "iss": f.server.URL + "/actor", "delegation": "example"}, act)
		require.Equal(t, "alice", token.Subject())
	}
	user, err := database.GetUserByIdentity(provider.storage.db, "example-user", f.server.URL+"/subject")
	require.NoError(t, err)
	require.Equal(t, "alice", user.Username)
	f.mu.Lock()
	for _, path := range []string{"/subject/keys", "/actor/keys", "/.well-known/pelican-trusted-delegations"} {
		require.Equal(t, 1, f.requests[path])
	}
	f.mu.Unlock()
	// Read-only public route exposes filtered rules without requiring a login.
	resp, err := server.Client().Get(server.URL + "/api/v1.0/issuer/ns" + testNamespace + "/external-trust")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode)
	var status map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&status))
	require.Equal(t, "federation", status["source"])
	require.EqualValues(t, 1, status["version"])
	require.Equal(t, "", status["last_error"])
}

func TestExternalTrustCache(t *testing.T) {
	f := newExternalFixture(t)
	ctx := context.Background()
	list, err := federationTrust.get(ctx, &f.cfg)
	require.NoError(t, err)
	f.mu.Lock()
	f.offline = true
	f.mu.Unlock()
	// Cached JWT verification remains usable even while the IdPs are offline.
	f.mu.Lock()
	f.offline = false
	f.mu.Unlock()
	form := f.form(t)
	_, failure := authorizeFederationExchange(ctx, &f.cfg, externalTestRequest(form), testNamespace)
	require.Nil(t, failure)
	f.mu.Lock()
	f.offline = true
	f.mu.Unlock()
	_, failure = authorizeFederationExchange(ctx, &f.cfg, externalTestRequest(form), testNamespace)
	require.Nil(t, failure)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	cached, err := federationTrust.get(ctx, &f.cfg)
	require.NoError(t, err)
	require.Same(t, list, cached)
	federationTrust.Lock()
	require.NotEmpty(t, federationTrust.lastError)
	expired := *federationTrust.list
	expired.Expires = time.Now().Add(-time.Second).Unix()
	federationTrust.list = &expired
	federationTrust.Unlock()
	_, err = federationTrust.get(ctx, &f.cfg)
	require.EqualError(t, err, "federation trust list unavailable")
}

func TestExternalTrustRollbackAndOverride(t *testing.T) {
	f := newExternalFixture(t)
	f.cfg.FederationListURL = f.server.URL + "/override"
	_, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	f.mu.Lock()
	require.Equal(t, 1, f.requests["/override"])
	f.mu.Unlock()
	f.list.Version = 2
	f.publish(t)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	list, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	require.EqualValues(t, 2, list.Version)
	f.list.Version = 1
	f.publish(t)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	list, err = federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	require.EqualValues(t, 2, list.Version)
	federationTrust.Lock()
	require.Equal(t, "trust list rollback rejected", federationTrust.lastError)
	federationTrust.Unlock()
	effective := effectiveExternalDelegations(list, []string{"example-frontend"})
	require.Equal(t, []string{"example-notebook"}, effective[0].Actor.Clients)
	require.Equal(t, []string{"example-frontend", "example-notebook"}, list.Delegations[0].Actor.Clients)
	require.Empty(t, effectiveExternalDelegations(list, []string{"example-client"}))
}

func TestExternalExchangeLocalCompatibility(t *testing.T) {
	provider, _ := setupIntegration(t)
	f := newExternalFixture(t)
	f.cfg = extExchangeCfg{TrustSource: "local", Issuers: []extIssuerCfg{{Issuer: f.server.URL + "/subject", TrustedClients: []string{"example-client"}, AutoCreateUser: true, UsernameClaim: "email"}}}
	f.installConfig(t)
	provider.AuthzRules = []*oa4mp.CompiledAuthz{{Prefix: "/pelican-demo", Actions: []string{"storage.read"}}}
	form := f.form(t)
	form.Del("actor_token")
	form.Del("subject_token_type")
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = externalTestRequest(form)
	require.True(t, handleExternalTokenExchange(ctx, provider))
	require.Equal(t, 200, w.Code, w.Body.String())
	f.mu.Lock()
	require.Zero(t, f.requests["/.well-known/pelican-configuration"])
	f.mu.Unlock()
}

func TestExternalExchangeTokenSignatures(t *testing.T) {
	for _, kind := range []string{"subject", "actor"} {
		t.Run(kind, func(t *testing.T) {
			f := newExternalFixture(t)
			form := f.form(t)
			tok, err := jwt.Parse([]byte(form.Get(kind+"_token")), jwt.WithVerify(false), jwt.WithValidate(false))
			require.NoError(t, err)
			key := externalTestKey(t)
			require.NoError(t, key.Set(jwk.KeyIDKey, f.keys[kind].KeyID()))
			signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key))
			require.NoError(t, err)
			form.Set(kind+"_token", string(signed))
			_, failure := authorizeFederationExchange(context.Background(), &f.cfg, externalTestRequest(form), testNamespace)
			require.NotNil(t, failure)
			require.Equal(t, "invalid_grant", failure.code)
			require.Equal(t, "external "+kind+"_token rejected", failure.description)
		})
	}
}

func TestExternalExchangeOptionalActorAndMultipleDelegations(t *testing.T) {
	f := newExternalFixture(t)
	form := f.form(t)
	f.cfg.RequireActor = false
	form.Del("actor_token")
	result, failure := authorizeFederationExchange(context.Background(), &f.cfg, externalTestRequest(form), testNamespace)
	require.Nil(t, failure)
	require.Nil(t, result.actor)
	// Supplying an actor always activates actor verification.
	form.Set("actor_token", f.token(t, "actor", func(tok jwt.Token) { _ = tok.Set("azp", "example-catalog") }))
	_, failure = authorizeFederationExchange(context.Background(), &f.cfg, externalTestRequest(form), testNamespace)
	require.NotNil(t, failure)
	require.Equal(t, "unauthorized_client", failure.code)
	// A delegation with the same subject client may authorize a different app.
	d := f.list.Delegations[0]
	d.ID = "second"
	d.Actor.Clients = []string{"example-catalog"}
	f.list.Delegations = append(f.list.Delegations, d)
	f.list.Version++
	f.publish(t)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	result, failure = authorizeFederationExchange(context.Background(), &f.cfg, externalTestRequest(form), testNamespace)
	require.Nil(t, failure)
	require.Equal(t, "second", result.actor["delegation"])
}

func TestExternalTrustConcurrentCache(t *testing.T) {
	f := newExternalFixture(t)
	form := f.form(t)
	const workers = 12
	failures := make(chan *externalExchangeFailure, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, failure := authorizeFederationExchange(context.Background(), &f.cfg, externalTestRequest(form), testNamespace)
			failures <- failure
		}()
	}
	wg.Wait()
	close(failures)
	for failure := range failures {
		require.Nil(t, failure)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, path := range []string{"/.well-known/pelican-configuration", "/.well-known/pelican-trusted-delegations", "/federation/keys", "/subject/.well-known/openid-configuration", "/subject/keys", "/actor/.well-known/openid-configuration", "/actor/keys"} {
		require.Equal(t, 1, f.requests[path], path)
	}
}

func TestExternalTrustSameVersionRules(t *testing.T) {
	f := newExternalFixture(t)
	_, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	f.list.Expires += 60
	f.publish(t)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	list, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	require.Equal(t, f.list.Expires, list.Expires)
	f.list.Delegations[0].AllowedScopes = []string{"storage.modify"}
	f.publish(t)
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	list, err = federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"storage.read", "storage.create"}, list.Delegations[0].AllowedScopes)
	federationTrust.Lock()
	require.Equal(t, "changed delegations require a new version", federationTrust.lastError)
	federationTrust.Unlock()
}

func TestExternalExchangeLocalGrantsStillRequired(t *testing.T) {
	provider, _ := setupIntegration(t)
	f := newExternalFixture(t)
	f.installConfig(t)
	form := f.form(t)
	// No matching templates or collection grants: federation trust alone grants nothing.
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = externalTestRequest(form)
	require.True(t, handleExternalTokenExchange(ctx, provider))
	require.Equal(t, 403, w.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "access_denied", body["error"])
	user, err := database.GetUserByIdentity(provider.storage.db, "example-user", f.server.URL+"/subject")
	require.NoError(t, err)
	require.NoError(t, database.UpdateUserStatus(provider.storage.db, user.ID, database.UserStatusInactive))
	provider.AuthzRules = []*oa4mp.CompiledAuthz{{Prefix: "/pelican-demo", Actions: []string{"storage.read"}}}
	w = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(w)
	ctx.Request = externalTestRequest(form)
	require.True(t, handleExternalTokenExchange(ctx, provider))
	require.Equal(t, 403, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Contains(t, body["error_description"], "is not active")
}

func TestExternalExchangeParameters(t *testing.T) {
	config.ResetConfig()
	t.Cleanup(config.ResetConfig)
	config.SetParameterDefaults(viper.GetViper(), false, false)
	_, err := param.Refresh()
	require.NoError(t, err)
	cfg, err := loadExtExchangeCfg()
	require.NoError(t, err)
	require.Nil(t, cfg)
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = externalTestRequest(url.Values{})
	require.False(t, handleExternalTokenExchange(ctx, &OIDCProvider{}))
	handleExternalTrust(ctx)
	require.Contains(t, w.Body.String(), `"source":"disabled"`)

	require.NoError(t, param.Issuer_ExternalExchange_Enabled.Set(true))
	cfg, err = loadExtExchangeCfg()
	require.NoError(t, err)
	require.Equal(t, "local", cfg.TrustSource)
	require.Equal(t, 5*time.Minute, cfg.RefreshInterval)
	require.False(t, cfg.RequireActor)
	require.False(t, cfg.AutoCreateUser)
	require.Equal(t, "sub", cfg.UsernameClaim)

	require.NoError(t, param.Issuer_ExternalExchange_LocalIssuers.Set([]map[string]any{{
		"Issuer": "https://identity.example.org", "TrustedClients": []string{"example-client"},
		"AutoCreateUser": true, "UsernameClaim": "email", "UseTokenGroups": true, "GroupsClaim": "roles",
	}}))
	cfg, err = loadExtExchangeCfg()
	require.NoError(t, err)
	require.Equal(t, []extIssuerCfg{{Issuer: "https://identity.example.org", TrustedClients: []string{"example-client"},
		AutoCreateUser: true, UsernameClaim: "email", UseTokenGroups: true, GroupsClaim: "roles"}}, cfg.Issuers)

	for _, value := range []any{"not a list", []map[string]any{{"Issuer": "https://identity.example.org"}},
		[]map[string]any{{"Issuer": "https://identity.example.org", "TrustedClients": []string{"example-client"}, "UseTokenGroup": true}}} {
		require.NoError(t, param.Issuer_ExternalExchange_LocalIssuers.Set(value))
		_, err = loadExtExchangeCfg()
		require.Error(t, err)
	}
	require.NoError(t, param.Issuer_ExternalExchange_TrustSource.Set("unknown"))
	w = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(w)
	ctx.Request = externalTestRequest(url.Values{})
	require.True(t, handleExternalTokenExchange(ctx, &OIDCProvider{}))
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), "external exchange configuration unavailable")
	require.NoError(t, param.Issuer_ExternalExchange_TrustSource.Set("federation"))
	require.NoError(t, param.Issuer_ExternalExchange_RefreshInterval.Set(-time.Second))
	_, err = loadExtExchangeCfg()
	require.Error(t, err)
}

type externalTestTransport func(*http.Request) (*http.Response, error)

func (f externalTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExternalDiscoveryNormalization(t *testing.T) {
	for _, raw := range []string{"federation.example.org", "federation.example.org:443", "https://federation.example.org:443/"} {
		normalized, err := normalizeExternalDiscovery(raw)
		require.NoError(t, err)
		require.Equal(t, "https://federation.example.org", normalized)
	}
	for _, raw := range []string{"https://federation.example.org/path", "https://user:password@federation.example.org", "https://federation.example.org?query=1"} {
		_, err := normalizeExternalDiscovery(raw)
		require.Error(t, err)
	}
	f := newExternalFixture(t)
	f.list.Issuer = "https://federation.example.org"
	f.publish(t)
	require.NoError(t, param.Federation_DiscoveryUrl.Set("federation.example.org:443/"))
	base, err := url.Parse(f.server.URL)
	require.NoError(t, err)
	old := extState.httpClnt
	extState.httpClnt = &http.Client{Transport: externalTestTransport(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		if clone.URL.Host == "federation.example.org" {
			clone.URL.Scheme, clone.URL.Host = base.Scheme, base.Host
		}
		return http.DefaultTransport.RoundTrip(clone)
	})}
	t.Cleanup(func() { extState.httpClnt = old })
	list, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	require.Equal(t, f.list.Issuer, list.Issuer)
}

func TestExternalTrustRefreshDoesNotHoldMutex(t *testing.T) {
	f := newExternalFixture(t)
	list, err := federationTrust.get(context.Background(), &f.cfg)
	require.NoError(t, err)
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	old := extState.httpClnt
	extState.httpClnt = &http.Client{Transport: externalTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/.well-known/pelican-trusted-delegations" {
			close(started)
			<-release
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	t.Cleanup(func() { extState.httpClnt = old })
	federationTrust.Lock()
	federationTrust.nextAttempt = time.Time{}
	federationTrust.Unlock()
	go func() { _, err := federationTrust.get(context.Background(), &f.cfg); finished <- err }()
	defer func() { close(release); require.NoError(t, <-finished) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh did not start")
	}
	require.True(t, federationTrust.TryLock(), "network fetch holds cache mutex")
	federationTrust.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cached, err := federationTrust.get(ctx, &f.cfg)
	require.NoError(t, err)
	require.Same(t, list, cached, "unexpired rules must remain usable during refresh")

	// Once the cached document expires, a waiting request must honor cancellation.
	federationTrust.Lock()
	expired := *list
	expired.Expires = time.Now().Add(-time.Second).Unix()
	federationTrust.list = &expired
	federationTrust.Unlock()
	_, err = federationTrust.get(ctx, &f.cfg)
	require.ErrorIs(t, err, context.Canceled)
}

func TestExternalJWKSRefreshDoesNotBlockOtherIssuers(t *testing.T) {
	f := newExternalFixture(t)
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	old := extState.httpClnt
	extState.httpClnt = &http.Client{Transport: externalTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/subject/.well-known/openid-configuration" {
			close(started)
			<-release
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	t.Cleanup(func() { extState.httpClnt = old })
	go func() { _, err := extJWKS(context.Background(), f.server.URL+"/subject"); finished <- err }()
	defer func() { close(release); require.NoError(t, <-finished) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("JWKS discovery did not start")
	}
	require.True(t, extState.TryLock(), "JWKS fetch holds cache mutex")
	extState.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := extJWKS(ctx, f.server.URL+"/actor")
	require.NoError(t, err)
	cancel()
	_, err = extJWKS(ctx, f.server.URL+"/subject")
	require.ErrorIs(t, err, context.Canceled)
}
