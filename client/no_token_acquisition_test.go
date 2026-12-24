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

package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

// acquisitionIssuer stands in for a namespace's issuer that supports dynamic
// client registration, and counts every request made of it.  Registration is
// refused, as a rate-limited issuer would; what the tests below care about is
// whether the issuer was asked at all.
func acquisitionIssuer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                        srv.URL,
				"token_endpoint":                srv.URL + "/token",
				"device_authorization_endpoint": srv.URL + "/device",
				"registration_endpoint":         srv.URL + "/register",
			})
		default:
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// protectedNamespaceGenerator returns a generator for an object in a namespace
// that requires a token and tells clients to get one from issuer by OAuth2,
// with acquisition turned on the way a per-operation option would turn it on.
// No credential is discoverable, so acquisition is the only way forward.
func protectedNamespaceGenerator(t *testing.T, issuer string) *tokenGenerator {
	t.Helper()
	issuerURL, err := url.Parse(issuer)
	require.NoError(t, err)
	dirResp := &server_structs.DirectorResponse{
		XPelNsHdr: server_structs.XPelNs{Namespace: "/protected", RequireToken: true},
		XPelTokGenHdr: server_structs.XPelTokGen{
			Strategy:  server_structs.OAuthStrategy,
			Issuers:   []*url.URL{issuerURL},
			BasePaths: []string{"/protected"},
		},
	}
	dest := &pelican_url.PelicanURL{Scheme: "pelican://", Host: "fed.example.com", Path: "/protected/object"}
	tg := newTokenGenerator(dest, dirResp, config.TokenRead, false)
	applyTokenOptions(tg, nil, false, []TransferOption{WithAcquireToken(true), WithNonInteractive(true)})
	return tg
}

// isolateCredentials keeps discovery and the credential store away from the
// invoking user's real ones.
func isolateCredentials(t *testing.T) {
	t.Helper()
	for _, env := range []string{"BEARER_TOKEN", "BEARER_TOKEN_FILE", "TOKEN", "_CONDOR_CREDS"} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	credFile := filepath.Join(t.TempDir(), "client-credentials.pem")
	require.NoError(t, os.WriteFile(credFile, nil, 0o600))
	test_utils.InitClient(t, map[param.Param]any{
		param.Client_CredentialFile: credFile,
	})
}

// TestWithoutTokenAcquisitionNeverContactsIssuer pins the behavior a server
// embedding the client relies on: with the engine built WithoutTokenAcquisition,
// a request lacking a token for a protected namespace fails without the issuer
// ever being asked -- in particular, without registering an OAuth2 client
// with it, which is what each such request to the cache used to do.
//
// The control half shows the fixture really would acquire, so the restricted
// half cannot pass merely because acquisition broke for some other reason.
func TestWithoutTokenAcquisitionNeverContactsIssuer(t *testing.T) {
	isolateCredentials(t)

	t.Run("unrestricted generator goes to the issuer", func(t *testing.T) {
		issuer, hits := acquisitionIssuer(t)
		tg := protectedNamespaceGenerator(t, issuer.URL)
		_, err := tg.Get()
		require.Error(t, err)
		assert.Positive(t, hits.Load(), "fixture is wrong if an unrestricted generator never asks the issuer")
	})

	t.Run("engine without acquisition never does", func(t *testing.T) {
		issuer, hits := acquisitionIssuer(t)
		te := &TransferEngine{noTokenAcquisition: true}
		tg := te.restrictTokenGenerator(protectedNamespaceGenerator(t, issuer.URL))
		// A later per-operation option must not be able to turn it back on.
		applyTokenOptions(tg, nil, false, []TransferOption{WithAcquireToken(true)})
		_, err := tg.Get()
		require.Error(t, err, "with no token to use, the request must fail")
		assert.Zero(t, hits.Load(), "the issuer must not be contacted")
	})
}

// TestWithoutTokenAcquisitionOverridesClientOption checks the engine policy
// reaches the clients it creates even when the caller asks otherwise.
func TestWithoutTokenAcquisitionOverridesClientOption(t *testing.T) {
	isolateCredentials(t)

	te, err := NewTransferEngine(context.Background(), WithoutTokenAcquisition())
	require.NoError(t, err)
	t.Cleanup(func() { _ = te.Shutdown() })

	tc, err := te.NewClient(WithAcquireToken(true))
	require.NoError(t, err)
	assert.True(t, tc.skipAcquire, "the engine's policy must win over the client option")
}

// TestArchiveClientWithoutTokenAcquisitionNeverContactsIssuer checks that the
// engine's policy reaches the tokens an ArchiveClient gets for staging, as it
// does those of transfers.
func TestArchiveClientWithoutTokenAcquisitionNeverContactsIssuer(t *testing.T) {
	isolateCredentials(t)

	group := func(t *testing.T, issuer string) *archiveGroup {
		tg := protectedNamespaceGenerator(t, issuer)
		return &archiveGroup{dirResp: *tg.DirResp, objects: []archiveObject{{name: "object", url: tg.Destination}}}
	}
	options := []TransferOption{WithAcquireToken(true), WithNonInteractive(true)}

	t.Run("unrestricted client goes to the issuer", func(t *testing.T) {
		issuer, hits := acquisitionIssuer(t)
		ac := (&TransferEngine{}).NewArchiveClient(options...)
		t.Cleanup(ac.Close)
		_, err := ac.token(group(t, issuer.URL), config.TokenRead)
		require.Error(t, err)
		assert.Positive(t, hits.Load(), "fixture is wrong if an unrestricted client never asks the issuer")
	})

	t.Run("engine without acquisition never does", func(t *testing.T) {
		issuer, hits := acquisitionIssuer(t)
		ac := (&TransferEngine{noTokenAcquisition: true}).NewArchiveClient(options...)
		t.Cleanup(ac.Close)
		_, err := ac.token(group(t, issuer.URL), config.TokenRead)
		require.Error(t, err, "with no token to use, staging must fail")
		assert.Zero(t, hits.Load(), "the issuer must not be contacted")
	})
}
