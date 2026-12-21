//go:build !windows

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

package local_cache

import (
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServedObjectsAreSandboxed checks that an object the cache serves cannot
// run as the web UI, which shares the cache's host and port. The first GET
// fills the cache from the origin and the second is served from storage, where
// the object is typed text/html by its extension, so both response paths are covered.
func TestServedObjectsAreSandboxed(t *testing.T) {
	page := []byte("<html><script>alert(document.cookie)</script></html>")
	fed := newStubFedCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("ETag", `"page-v1"`)
		_, _ = w.Write(page)
	}))

	for _, name := range []string{"fill", "stored"} {
		resp, err := http.Get(fed.cacheURL + "/test/page.html")
		require.NoError(t, err, name)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err, name)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", name, body)
		require.Equal(t, page, body, name)
		assert.Equal(t, "sandbox", resp.Header.Get("Content-Security-Policy"), name)
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"), name)
	}
}
