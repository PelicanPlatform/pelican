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
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

const (
	// pluginRestartMinBackoff and pluginRestartMaxBackoff bound the wait
	// before restarting a plugin that exited.  The wait doubles with each
	// quick exit and resets once a run lasts pluginStableRun.
	pluginRestartMinBackoff = time.Second
	pluginRestartMaxBackoff = 30 * time.Second
	pluginStableRun         = time.Minute

	// pluginStopGrace is how long a plugin has to exit after SIGTERM before
	// it is killed.
	pluginStopGrace = 10 * time.Second
)

// pluginSupervisor runs an origin's storage plugin.
//
// The supervisor owns the plugin's listening socket, not the plugin: it
// creates the socket in a private directory and hands each plugin process a
// copy of it as file descriptor 3.  Because the origin's copy stays open, a
// connection made while the plugin is restarting waits in the socket's
// backlog for the next process instead of failing, and no restart ever
// races a stale socket file.
type pluginSupervisor struct {
	argv       []string
	env        []string // the plugin's environment, less the listening socket
	runAs      *pluginUser
	dir        string
	socketPath string
	listener   *net.UnixListener

	mu      sync.Mutex
	pid     int   // the running plugin's process ID, or 0
	lastErr error // why no plugin is running, when none is

	cancel context.CancelFunc
	done   chan struct{}
}

// pluginUser is the account a plugin runs as when the origin starts as root
// and will drop its privileges.
type pluginUser struct {
	uid, gid int
	username string // for USER and LOGNAME; empty when unknown
	home     string // for HOME; empty when unknown
}

// startPluginSupervisor creates the plugin's socket and starts the plugin
// with the environment env, which pluginEnvironment builds.  The plugin runs
// until ctx ends or Stop is called.
//
// When runAs is set, every plugin process runs as that user, and the socket
// and its directory belong to it.  The origin starts plugins while it is
// still root, before it drops privileges; without this the first plugin
// would run as root, and the origin, once unprivileged, could no longer
// reach a socket in a directory only root may enter.
func startPluginSupervisor(ctx context.Context, argv []string, env []string, runAs *pluginUser) (*pluginSupervisor, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("no storage plugin command given")
	}
	if runtime.GOOS == "windows" {
		// A child process cannot inherit a listening socket there.
		return nil, errors.New("the origin cannot start a storage plugin on Windows; run it separately and set Origin.StoragePluginSocket")
	}
	// A short private directory: Unix socket paths are limited to about
	// 100 bytes, and only the origin's user may connect.
	dir, err := os.MkdirTemp("", "pelican-plugin-")
	if err != nil {
		return nil, fmt.Errorf("failed to create the storage plugin's socket directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	socketPath := filepath.Join(dir, "plugin.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("failed to create the storage plugin's socket: %w", err)
	}
	if runAs != nil {
		for _, p := range []string{dir, socketPath} {
			if err := os.Lchown(p, runAs.uid, runAs.gid); err != nil {
				_ = listener.Close()
				_ = os.RemoveAll(dir)
				return nil, fmt.Errorf("failed to give the storage plugin's socket to its user: %w", err)
			}
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	s := &pluginSupervisor{
		argv:       append([]string(nil), argv...),
		env:        append([]string(nil), env...),
		runAs:      runAs,
		dir:        dir,
		socketPath: socketPath,
		listener:   listener,
		lastErr:    errors.New("the storage plugin has not started yet"),
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	go s.run(ctx)
	return s, nil
}

// pluginRunAs returns the user plugins must run as: the one the origin will
// drop its privileges to, or nil when it keeps the user it started as.
func pluginRunAs() (*pluginUser, error) {
	if !config.IsRootExecution() || !param.Server_DropPrivileges.GetBool() {
		return nil, nil
	}
	u, err := config.GetPelicanUser()
	if err != nil {
		return nil, fmt.Errorf("cannot find the user to run the storage plugin as: %w", err)
	}
	if u.Uid <= 0 || u.Gid <= 0 {
		return nil, fmt.Errorf("refusing to run the storage plugin as user %q (uid %d, gid %d)", u.Username, u.Uid, u.Gid)
	}
	runAs := &pluginUser{uid: u.Uid, gid: u.Gid, username: u.Username}
	if acct, err := user.LookupId(strconv.Itoa(u.Uid)); err == nil {
		runAs.home = acct.HomeDir
		if runAs.username == "" {
			runAs.username = acct.Username
		}
	}
	return runAs, nil
}

// StoragePluginStopper returns a function that stops the storage plugin the
// origin started, and waits for it to exit and its socket to be removed; or
// nil when the origin runs no plugin.  The launcher calls it on shutdown, so
// the server does not exit while the plugin is still stopping.
func StoragePluginStopper() func() {
	if storagePluginSupervisor == nil {
		return nil
	}
	return storagePluginSupervisor.Stop
}

// SocketPath is where the origin connects to the plugin.
func (s *pluginSupervisor) SocketPath() string { return s.socketPath }

// ready returns nil while a plugin process is running, and otherwise why
// none is.
func (s *pluginSupervisor) ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pid != 0 {
		return nil
	}
	return s.lastErr
}

// Stop ends the plugin and waits for it to exit.
func (s *pluginSupervisor) Stop() {
	s.cancel()
	<-s.done
}

// currentPID returns the running plugin's process ID, or 0 when none runs.
func (s *pluginSupervisor) currentPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}

func (s *pluginSupervisor) setState(pid int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pid = pid
	if err != nil {
		s.lastErr = err
	}
	if pid != 0 {
		metrics.OriginStoragePluginUp.Set(1)
	} else {
		metrics.OriginStoragePluginUp.Set(0)
	}
}

func (s *pluginSupervisor) run(ctx context.Context) {
	defer close(s.done)
	defer func() {
		_ = s.listener.Close()
		_ = os.RemoveAll(s.dir)
	}()

	backoff := pluginRestartMinBackoff
	for {
		started := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			s.setState(0, errors.New("the origin is shutting down"))
			return
		}
		if time.Since(started) >= pluginStableRun {
			backoff = pluginRestartMinBackoff
		}
		exitErr := fmt.Errorf("the storage plugin exited (%v); restarting in %s", err, backoff)
		s.setState(0, exitErr)
		metrics.OriginStoragePluginRestarts.Inc()
		log.Warning(exitErr)

		select {
		case <-ctx.Done():
			s.setState(0, errors.New("the origin is shutting down"))
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, pluginRestartMaxBackoff)
	}
}

// runOnce runs one plugin process to completion.
func (s *pluginSupervisor) runOnce(ctx context.Context) error {
	// File returns a duplicate, so closing it here leaves the origin's own
	// listener open for the next process.
	sock, err := s.listener.File()
	if err != nil {
		return fmt.Errorf("cannot pass the socket to the plugin: %w", err)
	}
	defer sock.Close()

	cmd := exec.CommandContext(ctx, s.argv[0], s.argv[1:]...)
	cmd.ExtraFiles = []*os.File{sock} // becomes file descriptor 3
	cmd.Env = append(append([]string(nil), s.env...), storage_plugin.ListenFDEnv+"=3")
	cmd.Stdout = &pluginLogWriter{stream: "stdout"}
	cmd.Stderr = &pluginLogWriter{stream: "stderr"}
	cmd.SysProcAttr = pluginSysProcAttr(s.runAs)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = pluginStopGrace

	if err := cmd.Start(); err != nil {
		return err
	}
	log.Infof("Started storage plugin %q (pid %d)", s.argv[0], cmd.Process.Pid)
	s.setState(cmd.Process.Pid, nil)
	return cmd.Wait()
}

// pluginLogWriter copies a plugin's output into the origin's log, a line at
// a time.
type pluginLogWriter struct {
	stream string
	mu     sync.Mutex
	buf    []byte
}

// maxPluginLogLine bounds a buffered line, so a plugin writing without
// newlines cannot grow the origin's memory.
const maxPluginLogLine = 64 * 1024

func (w *pluginLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.emit(w.buf[:i])
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > maxPluginLogLine {
		w.emit(w.buf)
		w.buf = nil
	}
	return len(p), nil
}

func (w *pluginLogWriter) emit(line []byte) {
	line = bytes.TrimRight(line, "\r")
	if len(line) == 0 {
		return
	}
	log.WithField("storage_plugin", w.stream).Info(string(line))
}
