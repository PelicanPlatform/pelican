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
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

// TestScriptArchiveCommandOnSocket runs the script archive plugin on its
// own socket and checks that it declares an archive.
func TestScriptArchiveCommandOnSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("storage plugins serve Unix sockets")
	}
	// Unix socket paths are length-limited, so not t.TempDir.
	sockDir, err := os.MkdirTemp("", "sa")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	socket := filepath.Join(sockDir, "p.sock")

	dir := t.TempDir()
	script := filepath.Join(dir, "fail.sh")
	require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\nexit 1\n"), 0o755))
	cfgFile := filepath.Join(dir, "script-archive.yaml")
	require.NoError(t, os.WriteFile(cfgFile, []byte(`OnlineDirectory: `+filepath.Join(dir, "online")+`
OnlineHighWater: 1GB
Scripts:
  Archive: `+script+`
  Recall: `+script+`
`), 0o600))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runScriptArchive(ctx, cfgFile, socket) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	var resp *http.Response
	require.Eventually(t, func() bool {
		req, err := http.NewRequest(http.MethodOptions, "http://storage-plugin/", nil)
		require.NoError(t, err)
		resp, err = client.Do(req)
		return err == nil
	}, 10*time.Second, 10*time.Millisecond)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	caps, err := storage_plugin.ParseArchiveDeclaration(resp.Header.Values(storage_plugin.HeaderArchive))
	require.NoError(t, err)
	assert.Equal(t, storage_plugin.ArchiveBackendBuffered, caps.Shape)
	assert.True(t, caps.ReleaseFreesSpace)
}
