//go:build !unix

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
	"errors"
	"io"
	"net/http"
)

// Receiving descriptors needs SCM_RIGHTS, which only Unix has.  The origin
// never offers to take one here, so a plugin streams or delegates instead.
const pluginFDSupported = false

var errPluginFDUnsupported = errors.New("file descriptor passing from a storage plugin is not supported on this platform")

type fdCollector struct{}

func roundTripWithFDs(_ string, _ *http.Request) (*http.Response, *fdCollector, error) {
	return nil, nil, errPluginFDUnsupported
}

func acceptPluginFD(_ *httpsReadFile, _ *http.Response, _ *fdCollector) (io.ReadCloser, error) {
	return nil, errPluginFDUnsupported
}
