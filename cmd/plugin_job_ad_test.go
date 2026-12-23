//go:build client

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

package main

import (
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// writeJobAd writes a job ad holding lines and points _CONDOR_JOB_AD at it
func writeJobAd(t *testing.T, lines ...string) {
	path := filepath.Join(t.TempDir(), ".job.ad")
	content := "ClusterId = 1\n"
	for _, line := range lines {
		content += line + "\n"
	}
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	t.Setenv("_CONDOR_JOB_AD", path)
}

func TestMergePreferredCaches(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured []string
		fromJob    []string
		want       []string
	}{
		{"nothing-from-the-job", []string{"https://local:8443"}, nil, []string{"https://local:8443"}},
		{"nothing-configured", nil, []string{"https://a:8443", "+"}, []string{"https://a:8443", "+"}},
		{"configured-first", []string{"https://local:8443"}, []string{"https://a:8443", "https://b:8443"},
			[]string{"https://local:8443", "https://a:8443", "https://b:8443"}},
		{"plus-from-the-job", []string{"https://local:8443"}, []string{"https://a:8443", "+"},
			[]string{"https://local:8443", "https://a:8443", "+"}},
		{"plus-from-the-configuration", []string{"https://local:8443", "+"}, []string{"https://a:8443"},
			[]string{"https://local:8443", "https://a:8443", "+"}},
		{"a-configured-cache-is-not-repeated", []string{"https://local:8443"}, []string{"https://LOCAL:8443/", "https://a:8443", "+"},
			[]string{"https://local:8443", "https://a:8443", "+"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, mergePreferredCaches(tc.configured, tc.fromJob))
		})
	}
}

func TestPluginPreferredCaches(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	asStrings := func(urls []*url.URL) []string {
		out := make([]string, 0, len(urls))
		for _, u := range urls {
			out = append(out, u.String())
		}
		return out
	}

	for _, tc := range []struct {
		name       string
		configured []string
		jobAd      []string
		want       []string
	}{
		{"no-job-ad-attribute", []string{"https://local:8443", "+"}, nil, []string{"https://local:8443", "+"}},
		{"a-string", []string{"https://local:8443"}, []string{`PelicanPreferredCaches = "https://a:8443, https://b:8443 +"`},
			[]string{"https://local:8443", "https://a:8443", "https://b:8443", "+"}},
		{"a-list", nil, []string{`PelicanPreferredCaches = { "https://a:8443", "+" }`},
			[]string{"https://a:8443", "+"}},
		{"a-misplaced-plus-is-skipped", []string{"https://local:8443"}, []string{`PelicanPreferredCaches = "+, https://a:8443"`},
			[]string{"https://local:8443", "https://a:8443"}},
		{"a-bad-url-is-skipped", []string{"https://local:8443"}, []string{`PelicanPreferredCaches = "https://[bad, https://a:8443"`},
			[]string{"https://local:8443", "https://a:8443"}},
		{"a-non-string-element-is-skipped", nil, []string{`PelicanPreferredCaches = { 42, "https://a:8443" }`},
			[]string{"https://a:8443"}},
		{"a-non-string-is-ignored", []string{"https://local:8443"}, []string{`PelicanPreferredCaches = 42`},
			[]string{"https://local:8443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, param.Client_PreferredCaches.Set(tc.configured))
			writeJobAd(t, tc.jobAd...)
			caches, err := pluginPreferredCaches(readPluginJobAd())
			require.NoError(t, err)
			if len(tc.want) == 0 {
				assert.Empty(t, caches)
			} else {
				assert.Equal(t, tc.want, asStrings(caches))
			}
		})
	}

	t.Run("no-job-ad", func(t *testing.T) {
		require.NoError(t, param.Client_PreferredCaches.Set([]string{"https://local:8443"}))
		t.Setenv("_CONDOR_JOB_AD", filepath.Join(t.TempDir(), "missing"))
		caches, err := pluginPreferredCaches(readPluginJobAd())
		require.NoError(t, err)
		assert.Equal(t, []string{"https://local:8443"}, asStrings(caches))
	})
}

func TestInstallJobAdCachePins(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	// httptest's certificate is self-signed, so only a pin makes it trusted
	cache := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	cache.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	cache.StartTLS()
	t.Cleanup(cache.Close)
	cacheURL, err := url.Parse(cache.URL)
	require.NoError(t, err)
	pin := config.TLSKeyPinOf(cache.Certificate())

	fetch := func() error {
		config.GetTransport().CloseIdleConnections()
		resp, err := config.GetClient().Get(cache.URL)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}

	for _, tc := range []struct {
		name    string
		jobAd   string
		trusted bool
	}{
		{"a-string", fmt.Sprintf(`PelicanCachePins = "other.example.org:8443=%s; %s=%s"`, config.TLSKeyPin{7}, cacheURL.Host, pin), true},
		{"a-list", fmt.Sprintf(`PelicanCachePins = { "%s=%s, %s" }`, cacheURL.Host, config.TLSKeyPin{7}, pin), true},
		{"the-wrong-pin", fmt.Sprintf(`PelicanCachePins = "%s=%s"`, cacheURL.Host, config.TLSKeyPin{7}), false},
		{"another-port", fmt.Sprintf(`PelicanCachePins = "%s:1=%s"`, cacheURL.Hostname(), pin), false},
		{"a-malformed-entry-is-skipped", fmt.Sprintf(`PelicanCachePins = "%s=%s; bogus"`, cacheURL.Host, pin), true},
		{"a-bad-port-entry-is-skipped", fmt.Sprintf(`PelicanCachePins = "local.invalid:99999=%s; %s=%s"`, pin, cacheURL.Host, pin), true},
		{"a-non-string-element-is-skipped", fmt.Sprintf(`PelicanCachePins = { 42, "%s=%s" }`, cacheURL.Host, pin), true},
		{"only-malformed-entries", `PelicanCachePins = "bogus; local.invalid:99999=sha256/AAAA"`, false},
		{"no-attribute", `ProjectName = "x"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.SetTLSKeyPins(nil)
			t.Cleanup(func() { config.SetTLSKeyPins(nil) })
			writeJobAd(t, tc.jobAd)
			installJobAdCachePins(readPluginJobAd())
			if tc.trusted {
				assert.NoError(t, fetch())
			} else {
				assert.Error(t, fetch())
			}
		})
	}
}
