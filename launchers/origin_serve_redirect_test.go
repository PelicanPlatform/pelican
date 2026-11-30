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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// Every page that hosts the object browser must be a registered redirect URI,
// since the browser's login comes back to the page it started on.
func TestWebUIClientRedirectURIs(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	require.NoError(t, param.Server_EnableUI.Set(true))
	require.NoError(t, param.Server_ExternalWebUrl.Set("https://origin.example.org:8444/"))
	assert.Equal(t, []string{
		"https://origin.example.org:8444/view/origin/client/",
		"https://origin.example.org:8444/view/origin/",
	}, webUIClientRedirectURIs())

	require.NoError(t, param.Server_EnableUI.Set(false))
	assert.Nil(t, webUIClientRedirectURIs())
}
