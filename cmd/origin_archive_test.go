//go:build server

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

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
)

// archiveAdminCall is one request the CLI sent.
type archiveAdminCall struct {
	method, path, query, auth string
	body                      archive.PathsRequest
}

func withoutAuth(c archiveAdminCall) archiveAdminCall {
	c.auth = ""
	return c
}

// TestOriginArchiveCLI locks down what `pelican-server origin archive` sends.
func TestOriginArchiveCLI(t *testing.T) {
	defer resetSharedDowntimeFlags()
	var mu sync.Mutex
	var calls []archiveAdminCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := archiveAdminCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization")}
		if body, _ := io.ReadAll(r.Body); len(body) > 0 {
			assert.NoError(t, json.Unmarshal(body, &c.body))
		}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1.0/origin_ui/archive/requests/abc" {
			_ = json.NewEncoder(w).Encode(archive.StageStatus{ID: "abc", Files: []archive.StageFileStatus{
				{Path: "/lab/a", State: archive.StateStarted}, {Path: "/lab/b", State: archive.StateSubmitted}}})
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("{}"))
		}
	}))
	t.Cleanup(srv.Close)
	tok := writeFakeAdminTokenFile(t)

	base := "/api/v1.0/origin_ui/archive"
	for _, args := range [][]string{
		{"usage"},
		{"requests", "--user", "u1", "--active", "--limit", "5", "--before", "r9"},
		{"cancel", "abc"},
		{"release", "abc", "/lab/a"},
		{"delete", "abc"},
	} {
		runCLI(t, append([]string{"origin", "archive", "--server", srv.URL, "--token", tok}, args...))
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, calls, 6)
	for _, c := range calls {
		assert.Equal(t, "Bearer fake-admin-token-for-test", c.auth)
	}
	assert.Equal(t, archiveAdminCall{method: http.MethodGet, path: base + "/usage"}, withoutAuth(calls[0]))
	assert.Equal(t, archiveAdminCall{method: http.MethodGet, path: base + "/requests", query: "active=true&before=r9&limit=5&user=u1"}, withoutAuth(calls[1]))
	assert.Equal(t, archiveAdminCall{method: http.MethodGet, path: base + "/requests/abc"}, withoutAuth(calls[2]), "cancel with no paths reads the request first")
	assert.Equal(t, archiveAdminCall{method: http.MethodPost, path: base + "/requests/abc/cancel",
		body: archive.PathsRequest{Paths: []string{"/lab/a", "/lab/b"}}}, withoutAuth(calls[3]))
	assert.Equal(t, archiveAdminCall{method: http.MethodPost, path: base + "/requests/abc/release",
		body: archive.PathsRequest{Paths: []string{"/lab/a"}}}, withoutAuth(calls[4]))
	assert.Equal(t, archiveAdminCall{method: http.MethodDelete, path: base + "/requests/abc"}, withoutAuth(calls[5]))
}
