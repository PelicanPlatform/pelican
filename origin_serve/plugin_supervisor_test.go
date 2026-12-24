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

package origin_serve

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/server_utils"
)

// These must match testStoragePluginDirEnv and testStoragePluginEnvFileEnv
// in main_test.go.
const (
	testPluginDirEnv     = "ORIGIN_SERVE_TEST_STORAGE_PLUGIN_DIR"
	testPluginEnvFileEnv = "ORIGIN_SERVE_TEST_STORAGE_PLUGIN_ENV_FILE"
)

// testPluginEnv builds the environment of a test plugin, which passes the
// variables that make this test binary a plugin through from the test's own
// environment, as an origin configured with them in Origin.StoragePluginEnv
// would.
func testPluginEnv(runAs *pluginUser) []string {
	return pluginEnvironment(os.Environ(), []server_utils.StoragePluginEnvVar{
		{Name: testPluginDirEnv},
		{Name: testPluginEnvFileEnv},
	}, runAs)
}

// startTestPluginBinary has the supervisor run this test binary as a plugin
// serving dir; see TestMain in main_test.go.
func startTestPluginBinary(t *testing.T, dir string) *pluginSupervisor {
	t.Helper()
	t.Setenv(testPluginDirEnv, dir)
	sup, err := startPluginSupervisor(context.Background(), []string{os.Args[0], "-test.run=^$"}, testPluginEnv(nil), nil)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	return sup
}

func TestPluginSupervisorRunsAndRestartsPlugin(t *testing.T) {
	dir := t.TempDir()
	sup := startTestPluginBinary(t, dir)

	b := newPluginBackend(pluginBackendOptions{SocketPath: sup.SocketPath(), StoragePrefix: "/", Supervisor: sup})
	require.Eventually(t, func() bool { return b.CheckAvailability() == nil }, 30*time.Second, 50*time.Millisecond)

	writeMemFile(t, b.FileSystem(), "/kept.txt", "survives a restart")
	got, err := os.ReadFile(filepath.Join(dir, "kept.txt"))
	require.NoError(t, err)
	assert.Equal(t, "survives a restart", string(got))

	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.OriginStoragePluginUp))
	restarts := testutil.ToFloat64(metrics.OriginStoragePluginRestarts)

	// Kill the plugin outright, as a crash would.
	firstPID := sup.currentPID()
	require.NotZero(t, firstPID)
	proc, err := os.FindProcess(firstPID)
	require.NoError(t, err)
	require.NoError(t, proc.Kill())

	require.Eventually(t, func() bool {
		pid := sup.currentPID()
		return pid != 0 && pid != firstPID
	}, 30*time.Second, 50*time.Millisecond, "the supervisor restarts a plugin that exits")
	assert.Equal(t, restarts+1, testutil.ToFloat64(metrics.OriginStoragePluginRestarts))
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.OriginStoragePluginUp))

	// The socket survived the restart, so the backend reconnects to the new
	// process without being told about it.
	assert.Equal(t, "survives a restart", readAt(t, b.FileSystem(), "/kept.txt", 0))
}

// TestPluginSupervisorRunsAsUser starts the plugin as an explicit user.  A
// test cannot switch users without root, so it names its own: that still
// runs the code that hands the socket to the user and sets the plugin's
// credentials, which a root origin that drops privileges relies on.
func TestPluginSupervisorRunsAsUser(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(testPluginDirEnv, dir)
	me := &pluginUser{uid: os.Getuid(), gid: os.Getgid()}
	sup, err := startPluginSupervisor(context.Background(), []string{os.Args[0], "-test.run=^$"}, testPluginEnv(me), me)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)

	for _, p := range []string{filepath.Dir(sup.SocketPath()), sup.SocketPath()} {
		info, err := os.Lstat(p)
		require.NoError(t, err)
		st := info.Sys().(*syscall.Stat_t)
		assert.EqualValues(t, me.uid, st.Uid, p)
		assert.EqualValues(t, me.gid, st.Gid, p)
	}
	b := newPluginBackend(pluginBackendOptions{SocketPath: sup.SocketPath(), StoragePrefix: "/", Supervisor: sup})
	require.Eventually(t, func() bool { return b.CheckAvailability() == nil }, 30*time.Second, 50*time.Millisecond)
	writeMemFile(t, b.FileSystem(), "/x", "served")
	assert.Equal(t, "served", readAt(t, b.FileSystem(), "/x", 0))
}

func TestPluginRunAsOnlyWhenDroppingPrivileges(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("checks the unprivileged case")
	}
	u, err := pluginRunAs()
	require.NoError(t, err)
	assert.Nil(t, u, "an origin that is not root keeps its user, and so does its plugin")
}

func TestPluginSupervisorStopCleansUp(t *testing.T) {
	sup := startTestPluginBinary(t, t.TempDir())
	require.Eventually(t, func() bool { return sup.ready() == nil }, 30*time.Second, 50*time.Millisecond)
	pid := sup.currentPID()
	socketDir := filepath.Dir(sup.SocketPath())

	sup.Stop()

	assert.Zero(t, sup.currentPID())
	assert.ErrorContains(t, sup.ready(), "shutting down")
	assert.NoDirExists(t, socketDir)
	assert.False(t, processAlive(pid), "the plugin process is gone once Stop returns")
}

func TestPluginSupervisorReportsFailedStart(t *testing.T) {
	sup, err := startPluginSupervisor(context.Background(), []string{filepath.Join(t.TempDir(), "no-such-plugin")}, nil, nil)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)

	require.Eventually(t, func() bool {
		err := sup.ready()
		return err != nil && strings.Contains(err.Error(), "restarting in")
	}, 30*time.Second, 50*time.Millisecond)
	assert.Zero(t, sup.currentPID())
}

// processAlive reports whether a process with this ID exists.
func processAlive(pid int) bool {
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func TestPluginLogWriterSplitsLines(t *testing.T) {
	var out bytes.Buffer
	orig := log.StandardLogger().Out
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(orig) })

	w := &pluginLogWriter{stream: "stderr"}
	_, _ = w.Write([]byte("first li"))
	_, _ = w.Write([]byte("ne\r\nsecond line\n\npartial"))

	logged := out.String()
	assert.Contains(t, logged, "first line")
	assert.Contains(t, logged, "second line")
	assert.NotContains(t, logged, "partial", "an unterminated line waits for its newline")
	assert.Contains(t, logged, "storage_plugin=stderr")
}
