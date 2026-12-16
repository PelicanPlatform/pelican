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

package fed_tests

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/director"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// The director's health test against a native (posixv2) origin: the probe
// must land on the origin's monitoring namespace rather than a 404, and the
// director must end up reporting the origin as healthy (issue #3826).
func TestPosixv2OriginDirectorTest(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	tmpDir := t.TempDir()
	originConfig := fmt.Sprintf(posixv2OriginConfig, tmpDir)
	ft := fed_test_utils.NewFedTest(t, originConfig)

	fedInfo, err := config.GetFederation(ft.Ctx)
	require.NoError(t, err)
	serversURL, err := url.Parse(fedInfo.DirectorEndpoint)
	require.NoError(t, err)
	serversURL.Path = "/api/v1.0/director_ui/servers"

	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	type serverListing struct {
		Type         string `json:"type"`
		URL          string `json:"url"`
		HealthStatus string `json:"healthStatus"`
	}
	// originAsSeenByDirector reads the director's view of the origin.
	originAsSeenByDirector := func(t require.TestingT) (serverListing, bool) {
		resp, err := client.Get(serversURL.String())
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var servers []serverListing
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&servers))
		for _, s := range servers {
			if s.Type == server_structs.OriginType.String() {
				return s, true
			}
		}
		return serverListing{}, false
	}

	origin, found := originAsSeenByDirector(t)
	require.True(t, found, "the origin must have advertised to the director")
	require.True(t, strings.HasSuffix(origin.URL, server_structs.OriginDataRoutePrefix),
		"a native origin co-located with a director advertises its data route: %s", origin.URL)

	// Run the director's probe ourselves, exactly as the director does.
	ctx, cancel := context.WithTimeout(ft.Ctx, 30*time.Second)
	defer cancel()
	ok, err := server_utils.TestFileTransferImpl{}.RunTests(ctx, origin.URL, origin.URL, "", server_utils.DirectorTest)
	require.NoError(t, err, "the director's probe must round-trip through the native origin")
	assert.True(t, ok)

	// The director runs its own first probe as soon as the origin registers.
	require.Eventually(t, func() bool {
		o, found := originAsSeenByDirector(t)
		return found && o.HealthStatus == string(director.HealthStatusOK)
	}, 45*time.Second, 500*time.Millisecond, "the director must report the native origin's health test as passing")
}
