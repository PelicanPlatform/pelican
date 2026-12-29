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

package origin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

func TestBuildExportPrefixesResEmbeddedIssuer(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	for _, tc := range []struct {
		name    string
		enabled bool
		mode    string
		want    bool
	}{
		{"embedded", true, "embedded", true},
		{"mode-unset", true, "", true},
		{"oa4mp", true, "oa4mp", false},
		{"disabled", false, "embedded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, param.Origin_EnableIssuer.Set(tc.enabled))
			require.NoError(t, param.Origin_IssuerMode.Set(tc.mode))
			assert.Equal(t, tc.want, buildExportPrefixesRes(nil, false).EmbeddedIssuer)
		})
	}
}

func TestBuildExportPrefixesRes(t *testing.T) {
	exports := []server_utils.OriginExport{
		{FederationPrefix: "/private", Capabilities: server_structs.Capabilities{Reads: true}},
		{FederationPrefix: "/public", Capabilities: server_structs.Capabilities{Reads: true, PublicReads: true}},
	}

	t.Run("signed-in-caller-gets-every-export", func(t *testing.T) {
		res := buildExportPrefixesRes(exports, false)
		assert.Equal(t, []string{"/private", "/public"}, res.Prefixes)
		assert.Equal(t, []publicExportInfo{
			{FederationPrefix: "/private", PublicRead: false},
			{FederationPrefix: "/public", PublicRead: true},
		}, res.Exports)
	})

	t.Run("anonymous-caller-gets-only-public-exports", func(t *testing.T) {
		res := buildExportPrefixesRes(exports, true)
		assert.Equal(t, []string{"/public"}, res.Prefixes)
		assert.Equal(t, []publicExportInfo{{FederationPrefix: "/public", PublicRead: true}}, res.Exports)
	})
}
