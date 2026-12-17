//go:build !windows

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

package origin_serve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// startMockFederation stands up a federation whose discovery endpoint and
// director both sign with key. It returns the discovery endpoint URL; the
// director is served under its /director sub-path.
func startMockFederation(t *testing.T, key jwk.Key) string {
	t.Helper()
	pubKey, err := key.PublicKey()
	require.NoError(t, err)
	jwks := jwk.NewSet()
	require.NoError(t, jwks.AddKey(pubKey))

	var baseURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/pelican-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(pelican_url.FederationDiscovery{
			DiscoveryEndpoint: baseURL,
			DirectorEndpoint:  baseURL + "/director",
			RegistryEndpoint:  baseURL + "/registry",
			JwksUri:           baseURL + "/jwks",
		}))
	})
	oidc := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(map[string]string{
			"issuer":   baseURL,
			"jwks_uri": baseURL + "/jwks",
		}))
	}
	mux.HandleFunc("/.well-known/openid-configuration", oidc)
	mux.HandleFunc("/director/.well-known/openid-configuration", oidc)
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(jwks))
	})
	svr := httptest.NewTLSServer(mux)
	t.Cleanup(svr.Close)
	baseURL = svr.URL
	return baseURL
}

// The director checks an origin's health by writing an object under
// /pelican/monitoring with a federation-issued token and reading it back.
// An XRootD origin exports that namespace from its generated config; a native
// origin has to serve it from the web server, or the probe lands on a 404
// and the director reports a healthy origin as failing (issue #3826).
func TestNativeOriginServesMonitoringNamespace(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	key := generateTestKey(t)
	fedURL := startMockFederation(t, key)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	egrp := &errgroup.Group{}

	// The mock federation's certificate is self-signed.
	require.NoError(t, param.TLSSkipVerify.Set(true))
	require.NoError(t, param.Federation_DiscoveryUrl.Set(fedURL))
	require.NoError(t, param.Origin_StorageType.Set("posixv2"))
	require.NoError(t, param.Origin_RunLocation.Set(t.TempDir()))
	require.NoError(t, config.InitServer(ctx, server_structs.OriginType))
	require.True(t, param.Origin_DirectorTest.GetBool(), "director tests must stay enabled for a posixv2 origin")

	// The director addresses its probe token to the URL the origin advertised,
	// which for a native origin is its web URL.
	webURL := param.Server_ExternalWebUrl.GetString()
	require.NotEmpty(t, webURL)

	// A private export under its own issuer, which the federation is not.
	exportIssuer := startMockFederation(t, key)
	exports := []server_utils.OriginExport{{
		FederationPrefix: "/data",
		StoragePrefix:    t.TempDir(),
		IssuerUrls:       []string{exportIssuer},
		Capabilities:     server_structs.Capabilities{Reads: true, Writes: true},
	}}
	require.NoError(t, InitAuthConfig(ctx, egrp, exports))

	// mount builds the engine a native origin serves, mounted as a
	// standalone-process origin or next to a co-located director.
	mount := func(t *testing.T, directorEnabled bool) *gin.Engine {
		t.Helper()
		ResetHandlers()
		t.Cleanup(ResetHandlers)
		require.NoError(t, InitializeHandlers(ctx, exports))
		engine := gin.New()
		require.NoError(t, RegisterHandlers(engine, directorEnabled))
		return engine
	}

	do := func(engine *gin.Engine, method, target, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// The scopes and audience are exactly what the director's probe carries.
	probeScopes := "storage.read:/ storage.modify:/"
	probeObject := "/directorTest/director-test-2026-10-12T00:00:00Z.txt"
	onDisk := filepath.Join(server_utils.OriginMonitoringDir(), probeObject)

	t.Run("probe-round-trips", func(t *testing.T) {
		engine := mount(t, false)
		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, webURL)
		target := server_utils.MonitoringBaseNs + probeObject

		rec := do(engine, http.MethodPut, target, tok, server_utils.DirectorTestBody)
		require.Equal(t, http.StatusCreated, rec.Code, "PUT should land in the monitoring namespace: %s", rec.Body.String())
		written, err := os.ReadFile(onDisk)
		require.NoError(t, err, "the probe object must be written under the origin's run location")
		assert.Equal(t, server_utils.DirectorTestBody, string(written))

		rec = do(engine, http.MethodGet, target, tok, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, server_utils.DirectorTestBody, rec.Body.String())

		rec = do(engine, http.MethodDelete, target, tok, "")
		require.Equal(t, http.StatusNoContent, rec.Code)
		_, err = os.Stat(onDisk)
		assert.True(t, os.IsNotExist(err), "DELETE must remove the probe object")
	})

	t.Run("director-issued-token-is-accepted", func(t *testing.T) {
		// Before the discovery URL settles the director signs as itself,
		// and the probe retries with such a token.
		engine := mount(t, false)
		tok := createTestToken(t, key, fedURL+"/director", "https://director.example.com", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})

	t.Run("federation-token-is-confined-to-monitoring", func(t *testing.T) {
		// The probe's storage.modify:/ is relative to the monitoring
		// namespace; it must not reach into a real export.
		engine := mount(t, false)
		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, "/data/probe.txt", tok, "x")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		rec = do(engine, http.MethodGet, "/data/probe.txt", tok, "")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("monitoring-still-requires-a-token-for-this-origin", func(t *testing.T) {
		engine := mount(t, false)
		target := server_utils.MonitoringBaseNs + probeObject
		assert.Equal(t, http.StatusUnauthorized, do(engine, http.MethodPut, target, "", "x").Code,
			"no token")
		elsewhere := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, "https://other-origin.example.com")
		assert.Equal(t, http.StatusUnauthorized, do(engine, http.MethodPut, target, elsewhere, "x").Code,
			"a token addressed to another origin")
		untrusted := createTestToken(t, key, "https://unrelated-issuer.example.com", "someone", nil, probeScopes, webURL)
		assert.Equal(t, http.StatusUnauthorized, do(engine, http.MethodPut, target, untrusted, "x").Code,
			"a token from an issuer that is not the federation")
	})

	t.Run("web-url-audience-is-confined-to-the-probe", func(t *testing.T) {
		// The web URL names this origin to the federation's probe only; an
		// export's own tokens must still be addressed to Origin.TokenAudience.
		engine := mount(t, false)
		tok := createTestToken(t, key, exportIssuer, "someone", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, "/data/object.txt", tok, "x")
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "an export token addressed to the web URL")
		tok = createTestToken(t, key, exportIssuer, "someone", nil, probeScopes, param.Origin_TokenAudience.GetString())
		rec = do(engine, http.MethodPut, "/data/object.txt", tok, "x")
		assert.Equal(t, http.StatusCreated, rec.Code, "an export token addressed to the origin: %s", rec.Body.String())
	})

	t.Run("probe-needs-no-mapfile-entry", func(t *testing.T) {
		// With a mapfile and no default user, a token whose subject matches
		// no rule is refused. The probe's subject is the director's URL,
		// which no operator maps; the monitoring namespace needs no user.
		mapfile := filepath.Join(t.TempDir(), "mapfile.json")
		require.NoError(t, os.WriteFile(mapfile, []byte(`[{"sub":"mapped","result":"localuser"}]`), 0644))
		require.NoError(t, param.Origin_ScitokensNameMapFile.Set(mapfile))
		require.NoError(t, InitAuthConfig(ctx, egrp, exports))
		t.Cleanup(func() {
			require.NoError(t, param.Origin_ScitokensNameMapFile.Set(""))
			require.NoError(t, InitAuthConfig(ctx, egrp, exports))
		})
		engine := mount(t, false)

		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		// An export token with an unmapped subject is still refused.
		tok = createTestToken(t, key, exportIssuer, "unmapped", nil, probeScopes, param.Origin_TokenAudience.GetString())
		rec = do(engine, http.MethodPut, "/data/object.txt", tok, "x")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("co-located-director-moves-the-namespace-under-the-data-route", func(t *testing.T) {
		// With a director in the same process the origin's exports live
		// under the data route, and the advertised URL -- hence the probe
		// token's audience -- carries that prefix too.
		engine := mount(t, true)
		dataURL := webURL + server_structs.OriginDataRoutePrefix
		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, dataURL)

		rec := do(engine, http.MethodPut, dataURL[len(webURL):]+server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		rec = do(engine, http.MethodPut, server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusNotFound, rec.Code, "the root path space belongs to the director")
	})

	t.Run("probe-satisfies-disable-direct-clients-on-its-own", func(t *testing.T) {
		// DisableDirectClients demands a federation token alongside the
		// user's. The probe is the federation acting alone, so its token
		// must count as both.
		require.NoError(t, param.Origin_DisableDirectClients.Set(true))
		t.Cleanup(func() { require.NoError(t, param.Origin_DisableDirectClients.Set(false)) })
		engine := mount(t, false)
		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})

	t.Run("namespace-is-absent-when-director-tests-are-off", func(t *testing.T) {
		require.NoError(t, param.Origin_DirectorTest.Set(false))
		t.Cleanup(func() { require.NoError(t, param.Origin_DirectorTest.Set(true)) })
		engine := mount(t, false)
		tok := createTestToken(t, key, fedURL, "https://director.example.com", nil, probeScopes, webURL)
		rec := do(engine, http.MethodPut, server_utils.MonitoringBaseNs+probeObject, tok, server_utils.DirectorTestBody)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}
