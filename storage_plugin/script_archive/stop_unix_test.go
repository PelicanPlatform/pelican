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

package script_archive

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

// alive is whether pid is still running. A zombie is not: it has exited and
// only waits for whatever adopted it to reap it, which a container's PID 1
// (such as CI's `tail -f /dev/null`) may never do.
func alive(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return false
	}
	// Linux reports the state after the command name, which is in
	// parentheses and may itself hold spaces or parentheses.
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	end := bytes.LastIndexByte(stat, ')')
	return end < 0 || end+2 >= len(stat) || stat[end+2] != 'Z'
}

// Once Stop returns, no script the plugin started is left running, nor
// anything a script started.
func TestScriptArchiveStopKillsScripts(t *testing.T) {
	dir := t.TempDir()
	pids := filepath.Join(dir, "pids")
	p := newScriptPlugin(t, RecallPerFile, `#!/bin/sh
sleep 1000 &
echo "$$ $!" > '`+pids+`.tmp' && mv '`+pids+`.tmp' '`+pids+`'
wait
`, "#!/bin/sh\n")
	p.Start(context.Background())
	srv := httptest.NewServer(storage_plugin.NewHandler(p))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodPut, srv.URL+"/obj", strings.NewReader("data"))
	require.NoError(t, err)
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// The Archive script runs, and starts a child of its own.
	var script, child int
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(pids)
		if err != nil {
			return false
		}
		f := strings.Fields(string(raw))
		script, _ = strconv.Atoi(f[0])
		child, _ = strconv.Atoi(f[1])
		return true
	}, 20*time.Second, 10*time.Millisecond)
	require.True(t, alive(script))

	p.Stop()
	assert.False(t, alive(script), "the script outlived Stop")
	// The child is killed with the script's process group, so it exits
	// soon after.
	assert.Eventually(t, func() bool { return !alive(child) }, 20*time.Second, 10*time.Millisecond,
		"the script's child outlived Stop")
}
