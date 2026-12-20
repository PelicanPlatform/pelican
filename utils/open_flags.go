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

package utils

import "os"

// OpenReplacesObject reports whether an OpenFile with these flags is a write
// that replaces the object, for a store whose objects cannot be updated in
// place.  Such a store streams what is written into a new version as it
// arrives, and that version replaces the object only when the file is
// closed.
//
// O_RDWR alone is not such a write.  golang.org/x/net/webdav opens a file that
// way to change its properties (PROPPATCH) and writes nothing to it; a store
// that took the open as a write would install an empty object over the
// existing one when the handle closed.  Every open that does write data asks
// for O_WRONLY, O_CREATE or O_TRUNC.
func OpenReplacesObject(flag int) bool {
	return flag&(os.O_WRONLY|os.O_CREATE|os.O_TRUNC) != 0
}
