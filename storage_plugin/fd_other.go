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

package storage_plugin

import (
	"context"
	"errors"
	"net"
	"net/http"
)

// Descriptor passing needs SCM_RIGHTS, which only Unix has; elsewhere a
// plugin always streams or delegates.

func wrapFDListener(l net.Listener) net.Listener { return l }

func connContext(ctx context.Context, _ net.Conn) context.Context { return ctx }

func canSendFD(_ *http.Request) bool { return false }

func sendFD(_ http.ResponseWriter, _ *http.Request, res *FDRead) error {
	res.File.Close()
	return errors.New("file descriptor passing is not supported on this platform")
}
