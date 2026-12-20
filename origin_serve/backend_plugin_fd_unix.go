//go:build unix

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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

// pluginFDSupported reports whether this platform can receive descriptors
// from a plugin.
const pluginFDSupported = true

// maxPluginFDs bounds the descriptors one read may bring with it.  A plugin
// passes one; any others that arrive are closed.
const maxPluginFDs = 4

// fdCollector reads a plugin connection with recvmsg, keeping the
// descriptors that arrive alongside the bytes.
//
// Received descriptors are close-on-exec, so a plugin the origin restarts
// never inherits one.  On Linux the kernel sets that atomically
// (MSG_CMSG_CLOEXEC); elsewhere Go sets it just after the read, leaving a
// brief window in which a concurrent exec could inherit the descriptor.
type fdCollector struct {
	conn *net.UnixConn
	oob  []byte

	mu        sync.Mutex
	fds       []int
	truncated bool
}

func (c *fdCollector) Read(p []byte) (int, error) {
	n, oobn, flags, _, err := c.conn.ReadMsgUnix(p, c.oob)
	if oobn > 0 || flags&syscall.MSG_CTRUNC != 0 {
		c.collect(c.oob[:oobn], flags&syscall.MSG_CTRUNC != 0)
	}
	if n < 0 {
		// recvmsg's -1 comes through on error; io.Reader requires n >= 0.
		n = 0
	}
	return n, err
}

func (c *fdCollector) collect(oob []byte, truncated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.truncated = c.truncated || truncated
	scms, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range scms {
		if scms[i].Header.Level != syscall.SOL_SOCKET || scms[i].Header.Type != syscall.SCM_RIGHTS {
			continue
		}
		fds, err := syscall.ParseUnixRights(&scms[i])
		if err != nil {
			continue
		}
		c.fds = append(c.fds, fds...)
	}
}

// take returns the one descriptor the plugin passed, closing any extras.
func (c *fdCollector) take() (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.fds) == 0 {
		if c.truncated {
			return -1, fmt.Errorf("storage plugin passed more than %d file descriptors", maxPluginFDs)
		}
		return -1, errors.New("storage plugin said it passed a file descriptor, but none arrived")
	}
	fd := c.fds[0]
	for _, extra := range c.fds[1:] {
		_ = syscall.Close(extra)
	}
	c.fds = nil
	return fd, nil
}

// closeRemaining closes descriptors that arrived but were never taken.
func (c *fdCollector) closeRemaining() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, fd := range c.fds {
		_ = syscall.Close(fd)
	}
	c.fds = nil
}

// roundTripWithFDs sends req to the plugin on a connection of its own and
// reads the response, collecting any descriptor passed with it.  The
// response body owns the connection; closing it closes the connection and
// any descriptor nobody took.
func roundTripWithFDs(socketPath string, req *http.Request) (*http.Response, *fdCollector, error) {
	ctx := req.Context()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, nil, err
	}
	uc := conn.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { _ = uc.Close() })
	col := &fdCollector{conn: uc, oob: make([]byte, syscall.CmsgSpace(4*maxPluginFDs))}
	fail := func(err error) (*http.Response, *fdCollector, error) {
		stop()
		_ = uc.Close()
		col.closeRemaining()
		if ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
		return nil, nil, err
	}

	req.Close = true // one request per connection
	if err := req.Write(uc); err != nil {
		return fail(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(col), req)
	if err != nil {
		return fail(err)
	}
	resp.Body = &fdConnBody{ReadCloser: resp.Body, conn: uc, fds: col, stop: stop}
	return resp, col, nil
}

type fdConnBody struct {
	io.ReadCloser
	conn *net.UnixConn
	fds  *fdCollector
	stop func() bool
}

func (b *fdConnBody) Close() error {
	err := b.ReadCloser.Close()
	b.stop()
	_ = b.conn.Close()
	b.fds.closeRemaining()
	return err
}

// acceptPluginFD takes the descriptor the plugin passed for f.
//
// A regular file becomes f.local, and the returned body is nil.  A pipe or
// socket becomes the body, limited to and checked against the length the
// plugin declared.  Anything else is refused.
func acceptPluginFD(f *httpsReadFile, resp *http.Response, fds *fdCollector) (io.ReadCloser, error) {
	fd, err := fds.take()
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("cannot inspect the storage plugin's file descriptor: %w", err)
	}

	name := "storage-plugin:" + f.name
	switch uint32(st.Mode) & syscall.S_IFMT {
	case syscall.S_IFREG:
		if st.Size != f.contentLength {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("storage plugin passed a %d-byte file for an object it lists as %d bytes", st.Size, f.contentLength)
		}
		f.local = os.NewFile(uintptr(fd), name)
		return nil, nil

	case syscall.S_IFIFO, syscall.S_IFSOCK:
		want := f.contentLength - f.offset
		length, err := strconv.ParseInt(resp.Header.Get(storage_plugin.HeaderFDLength), 10, 64)
		if err != nil || length != want {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("storage plugin passed a stream of %q bytes for a read needing %d",
				resp.Header.Get(storage_plugin.HeaderFDLength), want)
		}
		// Non-blocking before wrapping, so the file joins Go's poller and a
		// cancelled request can interrupt a read the plugin never feeds.
		if err := syscall.SetNonblock(fd, true); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
		return newPluginStream(f.ctx, os.NewFile(uintptr(fd), name), length), nil

	default:
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("storage plugin passed a file descriptor that is neither a regular file nor a pipe or socket (mode %#o)", st.Mode)
	}
}

// pluginStream reads exactly length bytes from a pipe or socket a plugin
// passed.  An early end of stream is an error, so a plugin that dies
// mid-write cannot hand out a truncated object; the stream ends at length
// even if the plugin never closes its end.
type pluginStream struct {
	file      *os.File
	remaining int64
	stop      func() bool
}

func newPluginStream(ctx context.Context, file *os.File, length int64) *pluginStream {
	return &pluginStream{
		file:      file,
		remaining: length,
		stop:      context.AfterFunc(ctx, func() { _ = file.SetReadDeadline(time.Now()) }),
	}
}

func (s *pluginStream) Read(p []byte) (int, error) {
	if s.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > s.remaining {
		p = p[:s.remaining]
	}
	n, err := s.file.Read(p)
	s.remaining -= int64(n)
	if errors.Is(err, io.EOF) && s.remaining > 0 {
		return n, fmt.Errorf("storage plugin's stream ended %d bytes early: %w", s.remaining, io.ErrUnexpectedEOF)
	}
	return n, err
}

func (s *pluginStream) Close() error {
	s.stop()
	return s.file.Close()
}
