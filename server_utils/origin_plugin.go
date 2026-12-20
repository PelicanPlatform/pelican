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

package server_utils

import (
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// PluginOrigin serves its exports from an out-of-process storage plugin.  See
// docs/storage-plugin-design.md.
//
// Every export goes to the same plugin; an export's StoragePrefix names a
// directory inside the plugin's namespace, so one plugin can back several
// exports.
type PluginOrigin struct {
	BaseOrigin
}

func (o *PluginOrigin) Type(_ Origin) server_structs.OriginStorageType {
	return server_structs.OriginStoragePlugin
}

// validateStoragePrefix checks the prefix as a path in the plugin's
// namespace.  It is not a host path and must not be resolved against the
// local filesystem.
func (o *PluginOrigin) validateStoragePrefix(prefix string) error {
	return validatePathLikePrefix(prefix)
}

// handleVolumeMountsExtra undoes the host-path cleaning that export volumes
// get.  server_structs.ParseExportVolume cleans a volume's storage half as a
// local path, which on Windows turns "/data" into "\data"; a plugin's
// prefix is a slash-separated path in the plugin's namespace.
func (o *PluginOrigin) handleVolumeMountsExtra() error {
	for i := range o.Exports {
		o.Exports[i].StoragePrefix = filepath.ToSlash(o.Exports[i].StoragePrefix)
	}
	return nil
}

// validateExtra requires exactly one way of reaching the plugin.
func (o *PluginOrigin) validateExtra(_ *OriginExport, _ int) error {
	command := param.Origin_StoragePluginCommand.GetStringSlice()
	socket := param.Origin_StoragePluginSocket.GetString()
	switch {
	case len(command) == 0 && socket == "":
		return errors.Errorf("either %s or %s must be set when the origin storage type is %q",
			param.Origin_StoragePluginCommand.GetName(), param.Origin_StoragePluginSocket.GetName(),
			server_structs.OriginStoragePlugin)
	case len(command) > 0 && socket != "":
		return errors.Errorf("%s and %s are mutually exclusive: the first has the origin run the plugin, "+
			"the second connects to a plugin run by something else",
			param.Origin_StoragePluginCommand.GetName(), param.Origin_StoragePluginSocket.GetName())
	case len(command) > 0 && command[0] == "":
		return errors.Errorf("%s names no program", param.Origin_StoragePluginCommand.GetName())
	case socket != "" && !filepath.IsAbs(socket):
		return errors.Errorf("%s must be an absolute path, got %q", param.Origin_StoragePluginSocket.GetName(), socket)
	}
	env := param.Origin_StoragePluginEnv.GetStringSlice()
	if len(env) > 0 && len(command) == 0 {
		return errors.Errorf("%s applies only when %s is set; a plugin run by something else gets its environment from that",
			param.Origin_StoragePluginEnv.GetName(), param.Origin_StoragePluginCommand.GetName())
	}
	_, err := ParseStoragePluginEnv(env)
	return err
}

// StoragePluginEnvVar is one entry of Origin.StoragePluginEnv.
type StoragePluginEnvVar struct {
	Name  string
	Value string
	// Set is true for a NAME=VALUE entry.  A bare NAME passes the origin's
	// own value through, if it has one.
	Set bool
}

// ParseStoragePluginEnv checks the entries of Origin.StoragePluginEnv.  It
// refuses the variables that carry the origin's own configuration, which
// can hold secrets the plugin has no business seeing, and the one the
// origin sets itself.
func ParseStoragePluginEnv(entries []string) ([]StoragePluginEnvVar, error) {
	name := param.Origin_StoragePluginEnv.GetName()
	vars := make([]StoragePluginEnvVar, 0, len(entries))
	for _, entry := range entries {
		key, value, set := strings.Cut(entry, "=")
		switch {
		case key == "":
			return nil, errors.Errorf("%s entry %q names no variable", name, entry)
		case strings.ContainsRune(entry, 0):
			return nil, errors.Errorf("%s entry for %s contains a NUL byte", name, key)
		case strings.HasPrefix(strings.ToUpper(key), "PELICAN_"):
			return nil, errors.Errorf("%s cannot pass %s: variables starting with PELICAN_ hold the origin's configuration",
				name, key)
		case key == storage_plugin.ListenFDEnv:
			return nil, errors.Errorf("%s cannot set %s, which the origin sets itself", name, key)
		}
		vars = append(vars, StoragePluginEnvVar{Name: key, Value: value, Set: set})
	}
	return vars, nil
}
