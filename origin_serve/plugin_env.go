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
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/server_utils"
)

// pluginEnvPassthrough lists the variables a plugin gets from the origin's
// environment without being configured to: what any program needs to find
// its tools, tell the time, write temporary files and trust the same
// certificate authorities as the origin.  None of them is a secret.  The
// locale's LC_* variables pass too.
var pluginEnvPassthrough = []string{"PATH", "TZ", "TMPDIR", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// pluginEnvIdentity describes the user a process runs as.  A plugin that
// runs as the origin's user inherits them; one that runs as another user
// gets that user's.
var pluginEnvIdentity = []string{"HOME", "USER", "LOGNAME"}

// pluginEnvironment builds a plugin's environment from the origin's.  The
// origin's environment can hold its configuration, PELICAN_* variables
// included, and on an origin started as root it is root's, so a plugin gets
// only the variables above and those configured in Origin.StoragePluginEnv.
// The configured entries come last and win.
func pluginEnvironment(environ []string, configured []server_utils.StoragePluginEnvVar, runAs *pluginUser) []string {
	origin := make(map[string]string, len(environ))
	var locale []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		// The first value wins, as it does for os.Getenv.
		if _, seen := origin[k]; seen {
			continue
		}
		origin[k] = v
		if strings.HasPrefix(k, "LC_") {
			locale = append(locale, k)
		}
	}

	var names []string
	values := make(map[string]string)
	put := func(k, v string) {
		if _, ok := values[k]; !ok {
			names = append(names, k)
		}
		values[k] = v
	}
	pass := func(k string) bool {
		v, ok := origin[k]
		if ok {
			put(k, v)
		}
		return ok
	}

	for _, k := range pluginEnvPassthrough {
		pass(k)
	}
	for _, k := range locale {
		pass(k)
	}
	if runAs == nil {
		for _, k := range pluginEnvIdentity {
			pass(k)
		}
	} else {
		if runAs.home != "" {
			put("HOME", runAs.home)
		}
		if runAs.username != "" {
			put("USER", runAs.username)
			put("LOGNAME", runAs.username)
		}
	}
	for _, c := range configured {
		if c.Set {
			put(c.Name, c.Value)
		} else if !pass(c.Name) {
			log.Warningf("Origin.StoragePluginEnv passes %s to the storage plugin, but the origin's environment does not set it", c.Name)
		}
	}

	env := make([]string, 0, len(names))
	for _, k := range names {
		env = append(env, k+"="+values[k])
	}
	return env
}
