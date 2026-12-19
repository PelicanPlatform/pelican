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

// setParentDeathSignal has the kernel send the plugin SIGTERM if the origin
// dies without stopping it, for plugins that do not watch their parent.
//
// Linux sends it when the thread that started the plugin exits, not the
// process.  The Go runtime keeps its threads, so in practice that is when
// the origin exits; if a thread did exit early, the plugin would stop and
// the supervisor would restart it.
func setParentDeathSignal(attr *syscall.SysProcAttr) {
	attr.Pdeathsig = syscall.SIGTERM
}
