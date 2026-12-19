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

package xrootd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/cache"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/origin"
	"github.com/pelicanplatform/pelican/p11proxy"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func setupXrootd(t *testing.T, ctx context.Context, server server_structs.ServerType, egrp *errgroup.Group) {
	tmpDir := t.TempDir()
	server_utils.ResetTestState()

	require.NoError(t, param.ConfigBase.Set(tmpDir))
	require.NoError(t, param.Xrootd_RunLocation.Set(tmpDir))
	require.NoError(t, param.Cache_RunLocation.Set(tmpDir))
	require.NoError(t, param.Origin_RunLocation.Set(tmpDir))
	require.NoError(t, param.Origin_StoragePrefix.Set(test_utils.GetTmpStoragePrefixDir(t)))
	require.NoError(t, param.Origin_FederationPrefix.Set("/"))
	require.NoError(t, param.Server_IssuerUrl.Set("https://my-xrootd.com:8444"))

	test_utils.MockFederationRoot(t, nil, nil)

	err := config.InitServer(ctx, server)
	require.NoError(t, err)

	if param.Xrootd_LocalMonitoringPort.GetInt() <= 0 {
		require.NoError(t, SetUpMonitoring(ctx, egrp))
	}

}

func TestXrootDOriginConfig(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	tests := []struct {
		name            string
		configKey       param.StringParam
		configValue     string
		shouldError     bool
		expectedContent string
	}{
		{"TestOriginCmsCorrectConfig", param.Logging_Origin_Cms, "debug", false, "cms.trace debug"},
		{"TestOriginCmsIncorrectConfig", param.Logging_Origin_Cms, "degub", true, ""},
		{"TestOriginScitokensCorrectConfig", param.Logging_Origin_Scitokens, "debug", false, "scitokens.trace debug"},
		{"TestOriginScitokensIncorrectConfig", param.Logging_Origin_Scitokens, "degub", true, ""},
		{"TestOriginXrdCorrectConfig", param.Logging_Origin_Xrd, "debug", false, "xrd.trace debug"},
		{"TestOriginXrdIncorrectConfig", param.Logging_Origin_Xrd, "degub", true, ""},
		{"TestOriginXrootdCorrectConfig", param.Logging_Origin_Xrootd, "debug", false, "xrootd.trace debug"},
		{"TestOriginXrootdIncorrectConfig", param.Logging_Origin_Xrootd, "degub", true, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer server_utils.ResetTestState()
			setupXrootd(t, ctx, server_structs.OriginType, egrp)

			require.NoError(t, tt.configKey.Set(tt.configValue))

			configPath, err := ConfigXrootd(ctx, true)
			if tt.shouldError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.NotNil(t, configPath)

			file, err := os.Open(configPath)
			assert.NoError(t, err)
			defer file.Close()

			content, err := io.ReadAll(file)
			assert.NoError(t, err)
			if tt.expectedContent != "" {
				assert.Contains(t, string(content), tt.expectedContent)
			}

		})
	}

	t.Run("TestOriginTPCEnabledByDefault", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		require.NoError(t, param.Origin_DisableCopies.Set(false))

		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)

		content, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.Contains(t, string(content), "http.exthandler xrdtpc libXrdHttpTPC.so")
	})

	t.Run("TestOriginTPCDisabledByConfig", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		require.NoError(t, param.Origin_DisableCopies.Set(true))

		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)

		content, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.NotContains(t, string(content), "http.exthandler xrdtpc libXrdHttpTPC.so")
	})

	// Additional configuration tests
	t.Run("TestOsdfWithXRDHOSTAndPort", func(t *testing.T) {
		defer os.Unsetenv("XRDHOST")
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err, "Failed to set preferred prefix to OSDF")
		require.NoError(t, param.Server_ExternalWebUrl.Set("https://my-xrootd.com:8443"))

		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)
		assert.NotNil(t, configPath)
		assert.Equal(t, "my-xrootd.com", os.Getenv("XRDHOST"))

		server_utils.ResetTestState()
	})

	t.Run("TestOsdfWithXRDHOSTAndNoPort", func(t *testing.T) {
		defer os.Unsetenv("XRDHOST")
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err, "Failed to set preferred prefix to OSDF")
		require.NoError(t, param.Server_ExternalWebUrl.Set("https://my-xrootd.com"))

		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)
		assert.NotNil(t, configPath)
		assert.Equal(t, "my-xrootd.com", os.Getenv("XRDHOST"))

		server_utils.ResetTestState()
	})

	t.Run("TestPelicanWithXRDHOST", func(t *testing.T) {
		// We don't expect XRDHOST to be set for Pelican proper. However, if it is set,
		// we must unset it on test failure.
		defer os.Unsetenv("XRDHOST")
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		_, err := config.SetPreferredPrefix(config.PelicanPrefix)
		require.NoError(t, err, "Failed to set preferred prefix to Pelican")
		require.NoError(t, param.Server_ExternalWebUrl.Set("https://my-xrootd.com:8443"))

		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)
		assert.NotNil(t, configPath)
		_, xrdhostIsSet := os.LookupEnv("XRDHOST")
		assert.False(t, xrdhostIsSet, "XRDHOST should only be set in OSDF mode")

		server_utils.ResetTestState()
	})

	// VOMS requires TLS client auth to request a client certificate; enabling VOMS
	// without it is a non-functional setup and must be rejected.
	t.Run("TestOriginVomsWithoutTLSClientAuthErrors", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		require.NoError(t, param.Origin_EnableVoms.Set(true))
		require.NoError(t, param.Origin_EnableTLSClientAuth.Set(false))

		_, err := ConfigXrootd(ctx, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), param.Origin_EnableTLSClientAuth.GetName())
	})

	t.Run("TestOriginTLSClientAuthRendering", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.OriginType, egrp)

		// Off by default
		configPath, err := ConfigXrootd(ctx, true)
		require.NoError(t, err)
		content, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.Regexp(t, `http\.tlsclientauth\s+off`, string(content))

		// On when enabled
		require.NoError(t, param.Origin_EnableTLSClientAuth.Set(true))
		configPath, err = ConfigXrootd(ctx, true)
		require.NoError(t, err)
		content, err = os.ReadFile(configPath)
		require.NoError(t, err)
		assert.Regexp(t, `http\.tlsclientauth\s+on`, string(content))
	})
}

// Render the config of a Globus origin, returning only the lines for its storage plugins.
func renderGlobusConfig(t *testing.T, exports []map[string]any, activated bool) string {
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})
	setupXrootd(t, ctx, server_structs.OriginType, egrp)

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer": %q, "authorization_endpoint": %q, "token_endpoint": %q, "device_authorization_endpoint": %q}`,
			srv.URL, srv.URL+"/authorize", srv.URL+"/token", srv.URL+"/device")
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token": "token", "refresh_token": "refresh", "expires_in": 3600, "token_type": "Bearer"}`)
	})

	dir := t.TempDir()
	credFile := filepath.Join(dir, "cred")
	require.NoError(t, os.WriteFile(credFile, []byte("cred"), 0600))
	require.NoError(t, param.Origin_GlobusIssuerURL.Set(srv.URL+"/"))
	require.NoError(t, param.Origin_GlobusClientIDFile.Set(credFile))
	require.NoError(t, param.Origin_GlobusClientSecretFile.Set(credFile))
	require.NoError(t, param.Origin_GlobusConfigLocation.Set(filepath.Join(dir, "globus")))
	require.NoError(t, param.Origin_StorageType.Set(string(server_structs.OriginStorageGlobus)))
	require.NoError(t, param.Server_DbLocation.Set(filepath.Join(dir, "origin.sqlite")))
	require.NoError(t, param.Origin_Exports.Set(exports))
	origin.ResetGlobusOAuthCfg()
	t.Cleanup(origin.ResetGlobusOAuthCfg)

	require.NoError(t, database.InitServerDatabase(server_structs.OriginType))
	t.Cleanup(func() {
		require.NoError(t, database.ShutdownDB())
		database.ServerDatabase = nil
	})
	if activated {
		refresh, err := config.EncryptString("refresh")
		require.NoError(t, err)
		require.NoError(t, database.ServerDatabase.Create(&origin.GlobusCollection{
			UUID: "abc123", Name: "Collection", ServerURL: "https://g-1.data.globus.org",
			RefreshToken: refresh, TransferRefreshToken: refresh,
		}).Error)
	}

	// The config is never loaded, so stand-ins for the plugins are enough
	pluginDir := t.TempDir()
	for _, plugin := range []string{"libXrdHTTPServer.so", "libXrdOssGlobus.so"} {
		require.NoError(t, os.WriteFile(filepath.Join(pluginDir, plugin), nil, 0600))
	}
	t.Setenv("LD_LIBRARY_PATH", strings.Trim(os.Getenv("LD_LIBRARY_PATH")+string(os.PathListSeparator)+pluginDir, string(os.PathListSeparator)))
	resetPluginSearchPathsForTesting()
	t.Cleanup(resetPluginSearchPathsForTesting)

	server_utils.ResetOriginExports()
	parsed, err := server_utils.GetOriginExports()
	require.NoError(t, err)
	require.NoError(t, origin.InitGlobusBackend(parsed))

	configPath, err := ConfigXrootd(ctx, true)
	require.NoError(t, err)
	content, err := os.ReadFile(configPath)
	require.NoError(t, err)

	var lines []string
	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, "ofs.osslib libXrd") || line == "ofs.osslib ++ libXrdOssGlobus.so" ||
			((strings.HasPrefix(line, "httpserver.") || strings.HasPrefix(line, "globus.")) && !strings.Contains(line, ".trace ")) {
			lines = append(lines, strings.ReplaceAll(line, dir, "DIR"))
		}
	}
	return strings.Join(lines, "\n")
}

func TestGlobusOriginConfig(t *testing.T) {
	first := map[string]any{
		"FederationPrefix": "/first", "StoragePrefix": "/a", "Capabilities": []any{"PublicReads"},
		"GlobusCollectionID": "abc123", "GlobusCollectionName": "Collection",
	}
	second := map[string]any{
		"FederationPrefix": "/second", "StoragePrefix": "/b", "Capabilities": []any{"PublicReads"},
		"GlobusCollectionID": "abc123", "GlobusCollectionName": "Collection",
	}

	// Without begin/end, so that plugins which predate them can still serve it
	t.Run("SingleExport", func(t *testing.T) {
		assert.Equal(t, `ofs.osslib libXrdHTTPServer.so
ofs.osslib ++ libXrdOssGlobus.so
httpserver.url_base https://g-1.data.globus.org/a
httpserver.storage_prefix /first
httpserver.token_file DIR/globus/tokens/abc123.tok
globus.endpoint_path /a
globus.storage_prefix /first
globus.transfer_url_base https://transfer.api.globusonline.org/v0.10/operation/endpoint/abc123
globus.transfer_token_file DIR/globus/tokens/abc123.transfer.tok`,
			renderGlobusConfig(t, []map[string]any{first}, true))
	})

	t.Run("MultipleExports", func(t *testing.T) {
		assert.Equal(t, `ofs.osslib libXrdHTTPServer.so
ofs.osslib ++ libXrdOssGlobus.so
httpserver.begin
httpserver.url_base https://g-1.data.globus.org/a
httpserver.storage_prefix /first
httpserver.token_file DIR/globus/tokens/abc123.tok
httpserver.end
globus.begin
globus.endpoint_path /a
globus.storage_prefix /first
globus.transfer_url_base https://transfer.api.globusonline.org/v0.10/operation/endpoint/abc123
globus.transfer_token_file DIR/globus/tokens/abc123.transfer.tok
globus.end
httpserver.begin
httpserver.url_base https://g-1.data.globus.org/b
httpserver.storage_prefix /second
httpserver.token_file DIR/globus/tokens/abc123.tok
httpserver.end
globus.begin
globus.endpoint_path /b
globus.storage_prefix /second
globus.transfer_url_base https://transfer.api.globusonline.org/v0.10/operation/endpoint/abc123
globus.transfer_token_file DIR/globus/tokens/abc123.transfer.tok
globus.end`,
			renderGlobusConfig(t, []map[string]any{first, second}, true))
	})

	t.Run("NotActivated", func(t *testing.T) {
		assert.Equal(t, `ofs.osslib libXrdHTTPServer.so
ofs.osslib ++ libXrdOssGlobus.so
httpserver.url_base https://pelicanplatform.org/a
httpserver.storage_prefix /first
globus.endpoint_path /a
globus.storage_prefix /first
globus.transfer_url_base https://transfer.api.globusonline.org/v0.10/operation/endpoint/abc123`,
			renderGlobusConfig(t, []map[string]any{first}, false))
	})
}

func TestShouldEnableTPC(t *testing.T) {
	t.Run("DisabledGlobally", func(t *testing.T) {
		exports := []server_utils.OriginExport{{
			FederationPrefix: "/a",
			Capabilities: server_structs.Capabilities{
				Copies: true,
			},
		}}
		assert.False(t, shouldEnableTPC(true, exports))
	})

	t.Run("NoCopiesEnabledInAnyExport", func(t *testing.T) {
		exports := []server_utils.OriginExport{
			{
				FederationPrefix: "/a",
				Capabilities: server_structs.Capabilities{
					Copies: false,
				},
			},
			{
				FederationPrefix: "/b",
				Capabilities: server_structs.Capabilities{
					Copies: false,
				},
			},
		}
		assert.False(t, shouldEnableTPC(false, exports))
	})

	t.Run("AtLeastOneExportEnablesCopies", func(t *testing.T) {
		exports := []server_utils.OriginExport{
			{
				FederationPrefix: "/a",
				Capabilities: server_structs.Capabilities{
					Copies: false,
				},
			},
			{
				FederationPrefix: "/b",
				Capabilities: server_structs.Capabilities{
					Copies: true,
				},
			},
		}
		assert.True(t, shouldEnableTPC(false, exports))
	})
}

func TestXrootDCacheConfig(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
	})

	dirname, err := os.MkdirTemp("", "tmpDir")
	require.NoError(t, err)
	t.Cleanup(func() {
		os.RemoveAll(dirname)
	})
	server_utils.ResetTestState()

	require.NoError(t, param.Cache_RunLocation.Set(dirname))
	require.NoError(t, param.ConfigBase.Set(dirname))
	test_utils.MockFederationRoot(t, nil, nil)

	err = config.InitServer(ctx, server_structs.CacheType)
	require.NoError(t, err)
	require.NoError(t, SetUpMonitoring(ctx, egrp))

	configPath, err := ConfigXrootd(ctx, false)
	require.NoError(t, err)
	assert.NotNil(t, configPath)

	tests := []struct {
		name            string
		configKey       string
		configValue     string
		shouldError     bool
		expectedContent string
	}{
		{"TestCacheThrottlePluginEnabled", "Cache.Concurrency", "10", false, "xrootd.fslib ++ throttle"},
		{"TestCacheThrottlePluginDisabled", "", "", false, ""},
		{"TestCacheOfsCorrectConfig", "Logging.Cache.Ofs", "debug", false, "ofs.trace debug"},
		{"TestCacheOfsIncorrectConfig", "Logging.Cache.Ofs", "degub", true, ""},
		{"TestCachePfcCorrectConfig", "Logging.Cache.Pfc", "debug", false, "pfc.trace debug"},
		{"TestCachePfcIncorrectConfig", "Logging.Cache.Pfc", "degub", true, ""},
		{"TestCachePssCorrectConfig", "Logging.Cache.Pss", "debug", false, "pss.trace on"},
		{"TestCachePssIncorrectConfig", "Logging.Cache.Pss", "degub", true, ""},
		{"TestCachePssSetOptCorrectConfig", "Logging.Cache.PssSetOpt", "debug", false, "pss.setopt DebugLevel 4"},
		{"TestCacheScitokensCorrectConfig", "Logging.Cache.Scitokens", "debug", false, "scitokens.trace debug"},
		{"TestCacheScitokensIncorrectConfig", "Logging.Cache.Scitokens", "degub", true, ""},
		{"TestCacheXrdCorrectConfig", "Logging.Cache.Xrd", "debug", false, "xrd.trace debug"},
		{"TestCacheXrdIncorrectConfig", "Logging.Cache.Xrd", "degub", true, ""},
		{"TestCacheXrootdCorrectConfig", "Logging.Cache.Xrootd", "debug", false, "xrootd.trace debug"},
		{"TestCacheXrootdIncorrectConfig", "Logging.Cache.Xrootd", "degub", true, ""},
		// XRootD refuses a purgeinterval under 60s or over 1h, and anything
		// under a second would render as "0s" -- configs it will not start on.
		// An out-of-range value is clamped rather than failing the cache's
		// startup.
		{"TestCachePurgeIntervalHonoured", "Cache.PurgeInterval", "10m", false, "purgeinterval 600s"},
		{"TestCachePurgeIntervalClamped", "Cache.PurgeInterval", "5s", false, "purgeinterval 60s"},
		{"TestCachePurgeIntervalSubSecondClamped", "Cache.PurgeInterval", "100ms", false, "purgeinterval 60s"},
		{"TestCachePurgeIntervalClampedHigh", "Cache.PurgeInterval", "2h", false, "purgeinterval 3600s"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer server_utils.ResetTestState()
			setupXrootd(t, ctx, server_structs.CacheType, egrp)

			if tt.configKey != "" {
				require.NoError(t, param.SetRaw(tt.configKey, tt.configValue))
			}

			configPath, err := ConfigXrootd(ctx, false)
			if tt.shouldError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, configPath)

				file, err := os.Open(configPath)
				assert.NoError(t, err)
				defer file.Close()

				content, err := io.ReadAll(file)
				assert.NoError(t, err)
				if tt.expectedContent != "" {
					assert.Contains(t, string(content), tt.expectedContent)
				}
			}
		})
	}

	t.Run("TestNestedDataMetaNamespace", func(t *testing.T) {
		testDir := t.TempDir()
		require.NoError(t, param.Cache_StorageLocation.Set(testDir))
		namespaceLocation := filepath.Join(testDir, "namespace")
		require.NoError(t, param.Cache_NamespaceLocation.Set(namespaceLocation))

		cache := &cache.CacheServer{}
		uid := os.Getuid()
		gid := os.Getgid()

		// Data location test
		nestedDataLocation := filepath.Join(namespaceLocation, "data")
		require.NoError(t, param.Cache_DataLocations.Set([]string{nestedDataLocation}))
		err := CheckCacheXrootdEnv(cache, uid, gid)
		require.Error(t, err)
		require.Contains(t, err.Error(), "Please ensure these directories are not nested.")
		// Now set to a valid location so we can hit the meta error in the next part of the test
		require.NoError(t, param.Cache_DataLocations.Set([]string{filepath.Join(testDir, "data")}))

		// Meta location test
		nestedMetaLocation := filepath.Join(namespaceLocation, "meta")
		require.NoError(t, param.Cache_MetaLocations.Set([]string{nestedMetaLocation}))
		err = CheckCacheXrootdEnv(cache, uid, gid)
		require.Error(t, err)
		require.Contains(t, err.Error(), "Please ensure these directories are not nested.")
	})

	// VOMS requires TLS client auth to request a client certificate; enabling VOMS
	// without it is a non-functional setup and must be rejected.
	t.Run("TestCacheVomsWithoutTLSClientAuthErrors", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.CacheType, egrp)

		require.NoError(t, param.Cache_EnableVoms.Set(true))
		require.NoError(t, param.Cache_EnableTLSClientAuth.Set(false))

		_, err := ConfigXrootd(ctx, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), param.Cache_EnableTLSClientAuth.GetName())
	})

	t.Run("TestCacheTLSClientAuthRendering", func(t *testing.T) {
		defer server_utils.ResetTestState()
		setupXrootd(t, ctx, server_structs.CacheType, egrp)

		// Off by default
		configPath, err := ConfigXrootd(ctx, false)
		require.NoError(t, err)
		content, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.Regexp(t, `http\.tlsclientauth\s+off`, string(content))

		// On when enabled
		require.NoError(t, param.Cache_EnableTLSClientAuth.Set(true))
		configPath, err = ConfigXrootd(ctx, false)
		require.NoError(t, err)
		content, err = os.ReadFile(configPath)
		require.NoError(t, err)
		assert.Regexp(t, `http\.tlsclientauth\s+on`, string(content))
	})
}

func TestDurationStrToSecondsHookFuncGenerator(t *testing.T) {
	hook := durationStrToSecondsHookFuncGenerator("XrootdOptions", "authrefreshinterval", param.Xrootd_AuthRefreshInterval.GetName(), nil)

	t.Run("stringWithUnit", func(t *testing.T) {
		data := map[string]any{"authrefreshinterval": "90s"}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, 90, res.(map[string]any)["authrefreshinterval"])
	})

	t.Run("stringWithoutUnitGetsSeconds", func(t *testing.T) {
		data := map[string]any{"authrefreshinterval": "42"}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, 42, res.(map[string]any)["authrefreshinterval"])
	})

	t.Run("intValue", func(t *testing.T) {
		data := map[string]any{"authrefreshinterval": 15}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, 15, res.(map[string]any)["authrefreshinterval"])
	})

	t.Run("floatValueRoundsDownSeconds", func(t *testing.T) {
		data := map[string]any{"authrefreshinterval": float32(2.5)}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, 2, res.(map[string]any)["authrefreshinterval"])
	})

	t.Run("missingKeyReturnsUnchanged", func(t *testing.T) {
		data := map[string]any{"other": "1m"}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, data, res)
	})

	t.Run("nonTargetStructSkipsHook", func(t *testing.T) {
		data := map[string]any{"authrefreshinterval": "30s"}
		res, err := hook(reflect.TypeOf(data), reflect.TypeOf(CacheConfig{}), data)
		require.NoError(t, err)
		assert.Equal(t, data, res)
	})

	t.Run("badMapTypeErrors", func(t *testing.T) {
		data := map[string]string{"authrefreshinterval": "30s"}
		_, err := hook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.Error(t, err)
	})

	t.Run("validationApplied", func(t *testing.T) {
		validation := func(d time.Duration, _ string) time.Duration {
			return d + time.Second
		}
		validationHook := durationStrToSecondsHookFuncGenerator("XrootdOptions", "authrefreshinterval", param.Xrootd_AuthRefreshInterval.GetName(), validation)
		data := map[string]any{"authrefreshinterval": "10s"}
		res, err := validationHook(reflect.TypeOf(data), reflect.TypeOf(XrootdOptions{}), data)
		require.NoError(t, err)
		assert.Equal(t, 11, res.(map[string]any)["authrefreshinterval"])
	})
}

func TestUpdateAuth(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	// t.TempDir() registers its own cleanup; placing these before the
	// cancel/egrp cleanup ensures LIFO ordering removes the dirs AFTER
	// the context is cancelled and the maintenance goroutine has stopped.
	runDirname := t.TempDir()
	configDirname := t.TempDir()

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	server_utils.ResetTestState()

	require.NoError(t, param.Logging_Level.Set("Debug"))
	require.NoError(t, param.Origin_RunLocation.Set(runDirname))
	require.NoError(t, param.ConfigBase.Set(configDirname))
	authfileName := filepath.Join(configDirname, "authfile")
	require.NoError(t, param.Xrootd_Authfile.Set(authfileName))
	scitokensName := filepath.Join(configDirname, "scitokens.cfg")
	require.NoError(t, param.Xrootd_ScitokensConfig.Set(scitokensName))
	require.NoError(t, param.Origin_FederationPrefix.Set("/test"))
	require.NoError(t, param.Origin_StoragePrefix.Set(test_utils.GetTmpStoragePrefixDir(t)))

	test_utils.MockFederationRoot(t, nil, nil)

	err := config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)

	scitokensCfgDemo := `
[Issuer DEMO]
issuer = https://demo.scitokens.org
base_path = /test1
default_user = user1
`
	scitokensCfgDemo2 := `
[Issuer DEMO2]
issuer = https://demo2.scitokens.org
base_path = /test2
default_user = user2
`

	authfileFooter := "u * /.well-known lr /test -lr\n"
	authfileDemo := "u testing /test3 lr /test -lr\n"
	authfileDemo2 := `u testing /test4 lr`

	err = os.WriteFile(scitokensName, []byte(scitokensCfgDemo), fs.FileMode(0600))
	require.NoError(t, err)
	err = os.WriteFile(authfileName, []byte(authfileDemo), fs.FileMode(0600))
	require.NoError(t, err)

	server := &origin.OriginServer{}
	err = EmitScitokensConfig(server)
	require.NoError(t, err)

	err = EmitAuthfile(server, false)
	require.NoError(t, err)

	destScitokensName := filepath.Join(param.Origin_RunLocation.GetString(), "scitokens-origin-generated.cfg")
	assert.FileExists(t, destScitokensName)
	destAuthfileName := filepath.Join(param.Origin_RunLocation.GetString(), "authfile-origin-generated")
	assert.FileExists(t, destAuthfileName)

	scitokensContents, err := os.ReadFile(destScitokensName)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(scitokensContents), scitokensCfgDemo))

	authfileContents, err := os.ReadFile(destAuthfileName)
	require.NoError(t, err)
	assert.Equal(t, authfileDemo+authfileFooter, string(authfileContents))

	LaunchXrootdMaintenance(ctx, server, 2*time.Hour)

	err = os.WriteFile(scitokensName+".tmp", []byte(scitokensCfgDemo2), fs.FileMode(0600))
	require.NoError(t, err)
	err = os.Rename(scitokensName+".tmp", scitokensName)
	require.NoError(t, err)

	waitForCopy := func(name, sampleContents string) bool {
		for idx := 0; idx < 10; idx++ {
			time.Sleep(50 * time.Millisecond)
			log.Debug("Re-reading destination file")
			destContents, err := os.ReadFile(name)
			require.NoError(t, err)
			if strings.Contains(string(destContents), sampleContents) {
				return true
			}
			log.Debugln("Destination contents:", string(destContents))
		}
		return false
	}

	assert.True(t, waitForCopy(destScitokensName, scitokensCfgDemo2))

	err = os.WriteFile(authfileName+".tmp", []byte(authfileDemo2), fs.FileMode(0600))
	require.NoError(t, err)
	err = os.Rename(authfileName+".tmp", authfileName)
	require.NoError(t, err)
	assert.True(t, waitForCopy(destAuthfileName, authfileDemo2))
}

func TestCopyCertificates(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	// t.TempDir() registers its own cleanup; placing these before the
	// cancel/egrp cleanup ensures LIFO ordering removes the dirs AFTER
	// the context is cancelled and the maintenance goroutine has stopped.
	runDirname := t.TempDir()
	configDirname := t.TempDir()

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
	})

	server_utils.ResetTestState()
	require.NoError(t, param.Logging_Level.Set("Debug"))
	require.NoError(t, param.Origin_RunLocation.Set(runDirname))
	require.NoError(t, param.ConfigBase.Set(configDirname))

	test_utils.MockFederationRoot(t, nil, nil)

	// First, invoke CopyXrootdCertificates directly, ensure it works.
	err := copyXrootdCertificates(&origin.OriginServer{})
	assert.ErrorIs(t, err, errBadKeyPair)

	err = config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)
	err = config.MkdirAll(path.Dir(param.Xrootd_Authfile.GetString()), 0755, -1, -1)
	require.NoError(t, err)
	err = copyXrootdCertificates(&origin.OriginServer{})
	require.NoError(t, err)
	destKeyPairName := runtimeTLSCertPath(false)
	assert.FileExists(t, destKeyPairName)

	keyPairContents, err := os.ReadFile(destKeyPairName)
	require.NoError(t, err)
	certName := param.Server_TLSCertificateChain.GetString()
	firstCertContents, err := os.ReadFile(certName)
	require.NoError(t, err)
	keyName := param.Server_TLSKey.GetString()
	firstKeyContents, err := os.ReadFile(keyName)
	require.NoError(t, err)
	firstKeyPairContents := append(firstCertContents, '\n', '\n')
	firstKeyPairContents = append(firstKeyPairContents, firstKeyContents...)
	assert.True(t, bytes.Equal(firstKeyPairContents, keyPairContents))

	err = os.Rename(certName, certName+".orig")
	require.NoError(t, err)

	err = copyXrootdCertificates(&origin.OriginServer{})
	assert.ErrorIs(t, err, errBadKeyPair)

	err = os.Rename(keyName, keyName+".orig")
	require.NoError(t, err)

	err = config.InitServer(ctx, server_structs.OriginType)
	require.NoError(t, err)

	err = copyXrootdCertificates(&origin.OriginServer{})
	require.NoError(t, err)

	secondKeyPairContents, err := os.ReadFile(destKeyPairName)
	require.NoError(t, err)
	assert.False(t, bytes.Equal(firstKeyPairContents, secondKeyPairContents))

	originServer := &origin.OriginServer{}
	LaunchXrootdMaintenance(ctx, originServer, 2*time.Hour)

	// Helper function to wait for a copy of the first cert to show up
	// in the destination
	waitForCopy := func() bool {
		for idx := 0; idx < 10; idx++ {
			time.Sleep(50 * time.Millisecond)
			log.Debug("Re-reading destination cert")
			destContents, err := os.ReadFile(destKeyPairName)
			require.NoError(t, err)
			if bytes.Equal(destContents, firstKeyPairContents) {
				return true
			}
		}
		return false
	}

	// The maintenance thread should only copy if there's a valid keypair
	// Thus, if we only copy one, we shouldn't see any changes
	err = os.Rename(certName+".orig", certName)
	require.NoError(t, err)
	log.Debug("Will wait to see if the new certs are not copied")
	assert.False(t, waitForCopy())

	// Now, if we overwrite the key, the maintenance thread should notice
	// and overwrite the destination
	err = os.Rename(keyName+".orig", keyName)
	require.NoError(t, err)
	log.Debug("Will wait to see if the new certs are copied")
	assert.True(t, waitForCopy())
}

func TestCopyCertificatesWithPKCS11(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
	})

	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	runDir := t.TempDir()
	configDir := t.TempDir()
	require.NoError(t, param.Origin_RunLocation.Set(runDir))
	require.NoError(t, param.ConfigBase.Set(configDir))

	test_utils.MockFederationRoot(t, nil, nil)

	require.NoError(t, param.Server_EnablePKCS11.Set(true))
	require.NoError(t, config.InitServer(ctx, server_structs.OriginType))

	p11proxy.SetCurrentInfoForTest(p11proxy.Info{Enabled: true, PKCS11URL: "pkcs11:test"})
	t.Cleanup(func() {
		p11proxy.SetCurrentInfoForTest(p11proxy.Info{})
		require.NoError(t, param.Server_EnablePKCS11.Set(false))
	})

	require.NoError(t, copyXrootdCertificates(&origin.OriginServer{}))

	destPath := runtimeTLSCertPath(false)
	got, err := os.ReadFile(destPath)
	require.NoError(t, err)

	origCert, err := os.ReadFile(param.Server_TLSCertificateChain.GetString())
	require.NoError(t, err)

	assert.Equal(t, origCert, got)
}

func TestAuthIntervalUnmarshal(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	defer server_utils.ResetTestState()
	t.Run("test-minutes-to-seconds", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("5m"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		assert.Equal(t, 300, xrdConfig.Xrootd.AuthRefreshInterval)
	})

	t.Run("test-hours-to-seconds", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("24h"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		assert.Equal(t, 86400, xrdConfig.Xrootd.AuthRefreshInterval)
	})

	t.Run("test-seconds-to-seconds", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("100s"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		assert.Equal(t, 100, xrdConfig.Xrootd.AuthRefreshInterval)
	})

	t.Run("test-less-than-60s", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("10s"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		// Should fall back to 5m, or 300s
		assert.Equal(t, 300, xrdConfig.Xrootd.AuthRefreshInterval)
	})

	t.Run("test-no-suffix-to-seconds", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("99s"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		assert.Equal(t, 99, xrdConfig.Xrootd.AuthRefreshInterval)
	})

	t.Run("test-less-than-second", func(t *testing.T) {
		server_utils.ResetTestState()
		var xrdConfig XrootdConfig
		require.NoError(t, param.Xrootd_AuthRefreshInterval.SetString("0.5s"))
		err := viper.Unmarshal(&xrdConfig, viper.DecodeHook(xrootdDecodeHook()))
		assert.NoError(t, err)
		assert.Equal(t, 300, xrdConfig.Xrootd.AuthRefreshInterval)
	})

}

func TestGenLoggingConfig(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	testCases := []struct {
		name        string
		pelLogLevel string
		logMap      loggingMap
		input       string
		want        string
		wantErr     bool
	}{
		{
			name:        "EmptyLogMap",
			pelLogLevel: "error",
			logMap:      loggingMap{},
			input:       "Trace",
			want:        "",
			wantErr:     true, // Programmer forgot to set up the log map
		},
		{
			name:        "BadInput",
			pelLogLevel: "error",
			logMap: loggingMap{
				Info:  "bar",
				Error: "foo",
			},
			input:   "badinput", // Bad input configured by user
			wantErr: true,
		},
		{
			name:        "EmptyInput",
			pelLogLevel: "warn",
			logMap: loggingMap{
				Info:  "bar",
				Warn:  "baz",
				Error: "foo",
			},
			want: "baz", // Should pick up "warn" from pel
		},
		{
			name:        "DirectMatch",
			pelLogLevel: "error",
			logMap: loggingMap{
				Info:  "bar",
				Error: "foo",
			},
			input: "info",
			want:  "bar", // No direct match, should drop to next lowest level
		},
		{
			name:        "HandleUppercase",
			pelLogLevel: "error",
			logMap: loggingMap{
				Info:  "bar",
				Error: "foo",
			},
			input: "Info", // Both uppercase and lowercase input should work
			want:  "bar",
		},
		{
			name:        "MapDown",
			pelLogLevel: "error",
			logMap: loggingMap{
				Info:  "bar",
				Error: "foo",
			},
			input: "warn",
			want:  "foo", // No direct match, should drop to next lowest level
		},
		{
			name:        "MapUpIfNoDown",
			pelLogLevel: "error",
			logMap: loggingMap{
				Info:  "bar",
				Error: "foo",
			},
			input: "panic",
			want:  "foo", // There is no next lowest level, get next highest
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server_utils.ResetTestState()
			require.NoError(t, param.Logging_Level.Set(tc.pelLogLevel))

			output, err := genLoggingConfig(tc.input, tc.logMap)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.want, output)
			}
		})
	}
}

func TestAutoShutdownOnStaleAuthfile(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	// t.TempDir() registers its own cleanup; placing it before the
	// cancel/egrp cleanup ensures LIFO ordering removes the dir AFTER
	// the context is cancelled and the maintenance goroutine has stopped.
	dir := t.TempDir()

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	require.NoError(t, param.Logging_Level.Set("Debug"))
	require.NoError(t, param.ConfigBase.Set(dir))
	require.NoError(t, param.Cache_RunLocation.Set(dir))

	// Start with a valid authfile and scitokens so the first cycles succeed
	validAuthfilePath := filepath.Join(dir, "authfile")
	require.NoError(t, os.WriteFile(validAuthfilePath, []byte("u * /.well-known lr\n"), 0600))
	require.NoError(t, param.Xrootd_Authfile.Set(validAuthfilePath))

	scitokensPath := filepath.Join(dir, "scitokens.cfg")
	require.NoError(t, os.WriteFile(scitokensPath, []byte(""), 0600))
	require.NoError(t, param.Xrootd_ScitokensConfig.Set(scitokensPath))

	test_utils.MockFederationRoot(t, nil, nil)

	// Init cache server
	require.NoError(t, config.InitServer(ctx, server_structs.CacheType))

	// Set timeout AFTER InitServer as a string to ensure correct parsing
	require.NoError(t, param.Xrootd_ConfigUpdateFailureTimeout.SetString("50ms"))
	require.NoError(t, param.Xrootd_AutoShutdownEnabled.Set(true))

	cacheServer := &cache.CacheServer{}

	// Replace global ShutdownFlag with a test-local buffered channel to avoid interference
	origShutdown := config.ShutdownFlag
	defer func() { config.ShutdownFlag = origShutdown }()
	testShutdown := make(chan any, 1)
	config.ShutdownFlag = testShutdown

	// Launch maintenance with a short ticker
	LaunchXrootdMaintenance(ctx, cacheServer, 100*time.Millisecond)

	// Ensure at least one successful cycle happened (generated file exists)
	emittedAuthfilePath := filepath.Join(dir, "authfile-cache-generated")
	require.Eventually(t, func() bool {
		_, err := os.Stat(emittedAuthfilePath)
		return err == nil
	}, 500*time.Millisecond, 20*time.Millisecond, "expected generated authfile to exist after initial maintenance")

	// Now flip to INVALID authfile path to force failures and staleness
	missingAuthfilePath := filepath.Join(dir, "missing-authfile")
	require.NoError(t, param.Xrootd_Authfile.Set(missingAuthfilePath))

	// Wait to exceed timeout and then trigger maintenance immediately by touching scitokens
	time.Sleep(100 * time.Millisecond)
	require.NoError(t, os.WriteFile(scitokensPath, []byte("# poke\n"), 0600))

	select {
	case <-testShutdown:
		cancel()
		return
	case <-time.After(3 * time.Second):
		t.Fatal("expected shutdown due to stale Authfile, but none observed within timeout")
	}
}

func TestConfigUpdatesHealthOKWhenFresh(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	dir := t.TempDir() // This also automatically registers its own cleanup (RemoveAll), which should be called after cancel/Wait runs
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, egrp.Wait())
		// ResetTestState must happen after Wait returns so the maintenance
		// goroutine has fully exited; otherwise Cache_RunLocation gets wiped
		// while the goroutine is still emitting files, causing writes to CWD.
		server_utils.ResetTestState()
	})

	require.NoError(t, param.Logging_Level.Set("Debug"))
	require.NoError(t, param.ConfigBase.Set(dir))
	require.NoError(t, param.Cache_RunLocation.Set(dir))
	require.NoError(t, param.Xrootd_AutoShutdownEnabled.Set(true))
	require.NoError(t, param.Xrootd_ConfigUpdateFailureTimeout.Set(1*time.Second))

	// Valid authfile and scitokens inputs so both emissions succeed
	authfilePath := filepath.Join(dir, "authfile")
	require.NoError(t, os.WriteFile(authfilePath, []byte("u * /.well-known lr\n"), 0600))
	require.NoError(t, param.Xrootd_Authfile.Set(authfilePath))
	scitokensPath := filepath.Join(dir, "scitokens.cfg")
	require.NoError(t, os.WriteFile(scitokensPath, []byte(""), 0600))
	require.NoError(t, param.Xrootd_ScitokensConfig.Set(scitokensPath))

	test_utils.MockFederationRoot(t, nil, nil)
	require.NoError(t, config.InitServer(ctx, server_structs.CacheType))
	cacheServer := &cache.CacheServer{}

	LaunchXrootdMaintenance(ctx, cacheServer, 20*time.Millisecond)

	// Wait for the maintenance loop to converge to a steady state. Use
	// require.Eventually instead of a fixed Sleep so slow CI runners
	// don't observe the status before the first cycle has completed.
	require.Eventually(t, func() bool {
		status, err := metrics.GetComponentStatus(metrics.OriginCache_ConfigUpdates)
		if err != nil {
			return false
		}
		return status == metrics.StatusOK.String()
	}, 2*time.Second, 20*time.Millisecond,
		"config-updates health should converge to OK with valid authfile and scitokens inputs")
}

// TestLaunchXrootdMaintenanceSeedsHealthStatus is a regression test for
// the bug where TestConfigUpdatesHealthOKWhenFresh would observe the
// "critical" status left behind by a previous test (the metrics package's
// in-memory map is process-global and not reset by server_utils.ResetTestState).
//
// LaunchXrootdMaintenance must seed OriginCache_ConfigUpdates to OK
// immediately on entry so observers reading the metric before the first
// maintenance cycle completes don't see stale state from a prior run.
func TestLaunchXrootdMaintenanceSeedsHealthStatus(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	dir := t.TempDir()
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	// Simulate a prior test having left the health metric in Critical.
	metrics.SetComponentHealthStatus(metrics.OriginCache_ConfigUpdates,
		metrics.StatusCritical, "leftover from a previous test run")
	status, err := metrics.GetComponentStatus(metrics.OriginCache_ConfigUpdates)
	require.NoError(t, err)
	require.Equal(t, metrics.StatusCritical.String(), status,
		"precondition: stale Critical status must be visible before launch")

	require.NoError(t, param.ConfigBase.Set(dir))
	require.NoError(t, param.Cache_RunLocation.Set(dir))
	authfilePath := filepath.Join(dir, "authfile")
	require.NoError(t, os.WriteFile(authfilePath, []byte("u * /.well-known lr\n"), 0600))
	require.NoError(t, param.Xrootd_Authfile.Set(authfilePath))
	scitokensPath := filepath.Join(dir, "scitokens.cfg")
	require.NoError(t, os.WriteFile(scitokensPath, []byte(""), 0600))
	require.NoError(t, param.Xrootd_ScitokensConfig.Set(scitokensPath))
	test_utils.MockFederationRoot(t, nil, nil)
	require.NoError(t, config.InitServer(ctx, server_structs.CacheType))

	// Launch the maintenance routine with a very long tick so the first
	// maintenance cycle has not run by the time we read the status. The
	// status must already be OK from the seed write.
	LaunchXrootdMaintenance(ctx, &cache.CacheServer{}, 10*time.Minute)

	status, err = metrics.GetComponentStatus(metrics.OriginCache_ConfigUpdates)
	require.NoError(t, err)
	assert.Equal(t, metrics.StatusOK.String(), status,
		"LaunchXrootdMaintenance must seed the health metric to OK so observers do not see stale Critical state from a prior test")
}

// purgeColdFilesAgeFromMaxLotLifetime is the small validator used by
// ConfigXrootd to translate Lotman.MaxLotLifetime into the
// pfc.diskusage purgecoldfiles age. xrootd accepts ages in [1h, 360d]
// (see XrdPfcConfiguration.cc::a2tm); below or above that range the
// directive silently rejects, so Pelican must reject at config time
// rather than emit an unparsable directive.
func TestPurgeColdFilesAgeFromMaxLotLifetime(t *testing.T) {
	// Domain validation has moved to config/config.go; this test
	// pins only the formatter behaviour. See TestValidateLotmanConfig
	// (or equivalent) in pelican/config for [1h, 360d] rejection.
	cases := []struct {
		name string
		in   time.Duration
		want string
	}{
		{"one hour minimum accepted", time.Hour, "3600s"},
		{"one day accepted", 24 * time.Hour, "86400s"},
		{"week accepted", 7 * 24 * time.Hour, "604800s"},
		{"360 days maximum accepted", 360 * 24 * time.Hour, "31104000s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := purgeColdFilesAgeFromMaxLotLifetime(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// pfc.diskusage interprets a bare number as a fraction of disk and a suffixed
// number as an absolute size. Pelican exposes watermarks and file-usage sizes
// as integer percentages or suffixed sizes, so cacheSizeToXrootd must rewrite a
// percentage to its decimal fraction and leave everything else alone.
func TestCacheSizeToXrootd(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"integer percent becomes fraction", "85", "0.85"},
		{"low integer percent", "5", "0.05"},
		{"100 percent becomes 1.00", "100", "1.00"},
		{"absolute gigabytes pass through", "100g", "100g"},
		{"absolute terabytes pass through", "1t", "1t"},
		{"already-decimal fraction passes through", "0.90", "0.90"},
		{"zero passes through (not a percentage)", "0", "0"},
		{"empty passes through", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, cacheSizeToXrootd(tc.in))
		})
	}
}

// TestXrootdPurgeInterval pins the rendering of Cache.PurgeInterval into the
// pfc purgeinterval directive, including the clamping to the 60s..1h range
// XRootD accepts (outside it, XRootD refuses the config and the cache does
// not start).
func TestXrootdPurgeInterval(t *testing.T) {
	for _, tc := range []struct {
		in   time.Duration
		want string
	}{
		{5 * time.Minute, "300s"},
		{90500 * time.Millisecond, "90s"},
		{time.Minute, "60s"},
		{time.Hour, "3600s"},
		{5 * time.Second, "60s"},
		{100 * time.Millisecond, "60s"},
		{0, "60s"},
		{time.Hour + time.Second, "3600s"},
		{48 * time.Hour, "3600s"},
	} {
		assert.Equal(t, tc.want, xrootdPurgeInterval(tc.in), "input %v", tc.in)
	}
}
