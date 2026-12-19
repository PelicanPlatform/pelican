//go:build unix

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

import "syscall"

// pluginSysProcAttr returns how to start a plugin process: as runAs, when
// set, and, where the kernel offers it, signalled when the origin dies.
func pluginSysProcAttr(runAs *pluginUser) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{}
	if runAs != nil {
		// NoSetGroups keeps the origin's supplementary groups out of the
		// plugin, which is fine: an unprivileged origin has none it needs
		// to pass on, and setgroups would need a list we do not keep.
		attr.Credential = &syscall.Credential{Uid: uint32(runAs.uid), Gid: uint32(runAs.gid), NoSetGroups: true}
	}
	setParentDeathSignal(attr)
	return attr
}
