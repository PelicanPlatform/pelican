/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

// stagePaths are the federation paths a user may stage from archival
// storage; a grant on a path covers everything below it.
type stagePaths []string

func (g stagePaths) Stages(p string) bool {
	return slices.ContainsFunc(g, func(granted string) bool { return isUnder(p, granted) })
}

func (g stagePaths) StagesWithin(prefix string) bool {
	return slices.ContainsFunc(g, func(granted string) bool { return isUnder(granted, prefix) || isUnder(prefix, granted) })
}

// archiveSignin says who the user signed in to the web UI is, for the
// archive's user API, and where they may stage: wherever a token from the
// origin's issuer would grant them storage.stage, as /data-access reports
// reads and writes.
func archiveSignin(ctx *gin.Context) (origin_archive.Signin, error) {
	user, userID, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		return origin_archive.Signin{}, err
	}
	if user == "" {
		return origin_archive.Signin{}, errors.New("failed to get user from context")
	}
	exports, err := server_utils.GetOriginExports()
	if err != nil {
		return origin_archive.Signin{}, err
	}
	var grants stagePaths
	for _, export := range exports {
		if !export.TrustsEmbeddedIssuer() {
			continue
		}
		g, err := grantsFor(export, user, userID, groups)
		if err != nil {
			return origin_archive.Signin{}, err
		}
		for _, p := range g.stage {
			if isUnder(p, export.FederationPrefix) {
				grants = append(grants, p)
			}
		}
	}
	return origin_archive.Signin{UserID: userID, Grants: grants}, nil
}
