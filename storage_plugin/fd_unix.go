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

package storage_plugin

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// fdListener wraps a Unix listener so every connection can carry a file
// descriptor with its next write.
type fdListener struct {
	*net.UnixListener
}

func wrapFDListener(l net.Listener) net.Listener {
	if ul, ok := l.(*net.UnixListener); ok {
		return &fdListener{ul}
	}
	return l
}

func (l *fdListener) Accept() (net.Conn, error) {
	c, err := l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	return &fdConn{UnixConn: c}, nil
}

// fdReceiptTimeout bounds how long a connection that passed a descriptor
// waits, when closing, for the origin to hang up.
const fdReceiptTimeout = time.Minute

// fdConn attaches a pending descriptor to the next bytes written, which,
// for a descriptor queued by sendFD, are the response's status line and
// headers.
//
// It also keeps the plugin's copy of every descriptor it passed open until
// the origin closes the connection, which the origin does once it has taken
// the descriptor.  Closing it sooner can leave the descriptor's only
// reference in flight, and macOS's collector for in-flight Unix sockets has
// been seen to discard a passed socket's buffered data in that window.
type fdConn struct {
	*net.UnixConn

	mu      sync.Mutex
	pending []int
	held    []*os.File
}

// Close waits for the origin to hang up before releasing the descriptors
// this connection passed, then closes the connection.
func (c *fdConn) Close() error {
	c.mu.Lock()
	held := c.held
	c.held = nil
	c.mu.Unlock()
	if len(held) > 0 {
		_ = c.UnixConn.SetReadDeadline(time.Now().Add(fdReceiptTimeout))
		_, _ = io.Copy(io.Discard, c.UnixConn) // ends at the origin's close
		for _, f := range held {
			_ = f.Close()
		}
	}
	return c.UnixConn.Close()
}

func (c *fdConn) hold(f *os.File) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held = append(c.held, f)
}

func (c *fdConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	fds := c.pending
	c.pending = nil
	c.mu.Unlock()
	if len(fds) == 0 || len(b) == 0 {
		return c.UnixConn.Write(b)
	}
	n, _, err := c.UnixConn.WriteMsgUnix(b, syscall.UnixRights(fds...), nil)
	if err == nil && n < len(b) {
		// The descriptor went with the first byte; the rest is plain data.
		var m int
		m, err = c.UnixConn.Write(b[n:])
		n += m
	}
	return n, err
}

func (c *fdConn) queue(fd int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = append(c.pending, fd)
}

func (c *fdConn) hasPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending) > 0
}

type fdConnKey struct{}

// connContext records the connection in each request's context, so the
// handler can attach a descriptor to it.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if fc, ok := c.(*fdConn); ok {
		return context.WithValue(ctx, fdConnKey{}, fc)
	}
	return ctx
}

func canSendFD(r *http.Request) bool {
	_, ok := r.Context().Value(fdConnKey{}).(*fdConn)
	return ok
}

// sendFD answers r by passing res.File, which it owns from then on: the
// connection closes it once the origin has taken it, or sendFD closes it on
// failure.
func sendFD(w http.ResponseWriter, r *http.Request, res *FDRead) error {
	conn, ok := r.Context().Value(fdConnKey{}).(*fdConn)
	if !ok {
		res.File.Close()
		return errors.New("this connection cannot carry a file descriptor")
	}
	// From here the descriptor may already be in flight, so the
	// connection, not this function, decides when the plugin's copy goes.
	conn.hold(res.File)
	info, err := res.File.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		if res.Length < 0 {
			return errors.New("a pipe or socket passed to the origin needs a Length")
		}
		w.Header().Set(HeaderFDLength, strconv.FormatInt(res.Length, 10))
	}

	raw, err := res.File.SyscallConn()
	if err != nil {
		return err
	}
	// Control yields the descriptor without changing its blocking mode, as
	// File.Fd would.  It stays open while the connection holds the file.
	var fd int
	if err := raw.Control(func(f uintptr) { fd = int(f) }); err != nil {
		return err
	}

	w.Header().Set(HeaderFD, FDVersion)
	w.Header().Set("Content-Length", "0")
	w.Header().Set("Connection", "close")
	conn.queue(fd)
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return err
	}
	if conn.hasPending() {
		return errors.New("the response was flushed without carrying the file descriptor")
	}
	return nil
}
