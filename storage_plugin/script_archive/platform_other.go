//go:build !(linux || darwin)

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

package script_archive

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

const statfsSupported = false

func fileSystemUsage(string) (total, used uint64, err error) {
	return 0, 0, errors.New("file system usage is not available on this platform")
}

// inOwnProcessGroup leaves cmd as it is: cancelling it kills the script
// alone.
func inOwnProcessGroup(*exec.Cmd) {}

// checkScript makes sure a script exists.  Whether it can be run is up to
// how Windows runs it.
func checkScript(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}
