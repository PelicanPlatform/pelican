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

package oa4mp

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestTemplateValuesStayBeneathPrefix checks that a username or group name
// substituted for $USER or $GROUP can only name a directory beneath the
// template's fixed part. "", "." and ".." survive url.PathEscape unchanged,
// and every scope check cleans the path, so without the guard they would
// grant the template's parent directory or above.
func TestTemplateValuesStayBeneathPrefix(t *testing.T) {
	groupRule := &CompiledAuthz{Actions: []string{"read"}, Prefix: "/projects/$GROUP"}
	userRule := &CompiledAuthz{Actions: []string{"read"}, Prefix: "/users/$USER"}
	bothRule := &CompiledAuthz{Actions: []string{"read"}, Prefix: "/projects/$GROUP/$USER"}
	rules := []*CompiledAuthz{groupRule, userRule, bothRule}

	t.Run("ordinary values are substituted", func(t *testing.T) {
		scopes, _ := CalculateAllowedScopesWithRules(rules, "alice", "", []string{"cms", "a/b"})
		assert.ElementsMatch(t, []string{
			"storage.read:/projects/cms",
			"storage.read:/projects/a%2Fb",
			"storage.read:/users/alice",
			"storage.read:/projects/cms/alice",
			"storage.read:/projects/a%2Fb/alice",
		}, scopes)
	})

	for _, bad := range []string{"", ".", "..", "%2E%2E", "%2e.", "a%2Fb"} {
		t.Run("group "+bad, func(t *testing.T) {
			scopes, _ := CalculateAllowedScopesWithRules(rules, "alice", "", []string{bad, "cms"})
			assert.ElementsMatch(t, []string{
				"storage.read:/projects/cms",
				"storage.read:/users/alice",
				"storage.read:/projects/cms/alice",
			}, scopes)
		})
		t.Run("user "+bad, func(t *testing.T) {
			scopes, _ := CalculateAllowedScopesWithRules(rules, bad, "", []string{"cms"})
			assert.ElementsMatch(t, []string{"storage.read:/projects/cms"}, scopes)
		})
	}

	t.Run("rules without placeholders still apply", func(t *testing.T) {
		fixed := &CompiledAuthz{Actions: []string{"read"}, Prefix: "/public"}
		scopes, _ := CalculateAllowedScopesWithRules([]*CompiledAuthz{fixed, userRule}, "..", "", nil)
		assert.Equal(t, []string{"storage.read:/public"}, scopes)
	})
}
