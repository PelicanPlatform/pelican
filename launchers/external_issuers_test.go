//go:build server && !windows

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

package launchers

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/server_utils"
)

// TestExportExternalIssuerConfig: an export that sets ExternalIssuers, even to
// an empty list, uses only its own list; one that leaves it unset uses the
// global list. The configuration is read from YAML the way the origin reads it,
// so the test covers whether an empty list survives decoding.
func TestExportExternalIssuerConfig(t *testing.T) {
	config.ResetConfig()
	t.Cleanup(config.ResetConfig)

	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader(`
Issuer:
  ExternalIssuers:
    - Name: global
      IssuerURL: https://global.example.com
      RequiredAudiences: [pelican-origin]
Origin:
  Exports:
    - FederationPrefix: /inherits
      StoragePrefix: /tmp/inherits
    - FederationPrefix: /optsout
      StoragePrefix: /tmp/optsout
      ExternalIssuers: []
    - FederationPrefix: /own
      StoragePrefix: /tmp/own
      ExternalIssuers:
        - Name: own
          IssuerURL: https://own.example.com
          RequiredAudiences: [pelican-origin]
`)))

	var exports []server_utils.OriginExport
	require.NoError(t, viper.UnmarshalKey("Origin.Exports", &exports, viper.DecodeHook(server_utils.OriginExportsDecoderHook())))
	require.Len(t, exports, 3)

	names := func(cfg []interface{}) []string {
		out := []string{}
		for _, entry := range cfg {
			m, ok := entry.(map[string]interface{})
			require.True(t, ok, "entry %v", entry)
			out = append(out, m["name"].(string))
		}
		return out
	}

	inherits, err := exportExternalIssuerConfig(exports[0].ExternalIssuers)
	require.NoError(t, err)
	assert.Equal(t, []string{"global"}, names(inherits))

	optsOut, err := exportExternalIssuerConfig(exports[1].ExternalIssuers)
	require.NoError(t, err)
	assert.Empty(t, optsOut, "an empty list opts the export out of the global issuers")

	own, err := exportExternalIssuerConfig(exports[2].ExternalIssuers)
	require.NoError(t, err)
	assert.Equal(t, []string{"own"}, names(own))
}
