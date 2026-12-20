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
	"fmt"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/webdav"
)

// Digester is implemented by a plugin filesystem that can supply checksums.
//
// The origin asks for them on HEAD requests that carry Want-Digest.
// algorithms holds the requested names, lowercased (for example "crc32c",
// "md5"); return RFC 3230 values ("md5=<base64>") for whichever of them the
// storage can supply cheaply, and nothing for the rest.
type Digester interface {
	Digests(ctx context.Context, name string, algorithms []string) ([]string, error)
}

// ReadDelegator is implemented by a plugin filesystem that can point the
// origin straight at an object's bytes.
//
// Return nil, nil to have the bytes streamed through the plugin instead, for
// example for objects the storage cannot serve by plain range GET.  A
// returned error that is a StatusError gets its status, one that wraps
// os.ErrPermission a 403, one that wraps os.ErrNotExist a 404, and any
// other a 500.
type ReadDelegator interface {
	DelegateRead(ctx context.Context, name string) (*DelegatedRead, error)
}

// NewHandler returns the HTTP handler a plugin serves: a WebDAV server over
// fs, plus the Pelican extensions fs opts into by implementing Digester,
// FDReader, ReadDelegator or Archiver.
//
// An error from fs that is a StatusError, or wraps os.ErrPermission, is
// answered with the status it asks for (see StatusError) instead of the one
// the WebDAV server would pick.
//
// For a read the origin can take either way, a descriptor is tried first,
// then a delegation, then the bytes are streamed.  Descriptors are passed
// only when the handler is served with ServeListener or Serve on a Unix
// socket.
//
// The recalls of an Archiver run until the process exits; ServeListener
// stops them when it returns.
func NewHandler(fs webdav.FileSystem) http.Handler {
	return newHandler(context.Background(), fs)
}

// newHandler returns NewHandler's handler, whose background work, such as
// an Archiver's recalls, stops when ctx ends.
func newHandler(ctx context.Context, fs webdav.FileSystem) *handler {
	h := &handler{fs: fs, davFS: fs, locks: webdav.NewMemLS()}
	if a, ok := fs.(Archiver); ok {
		h.archiver = a
		h.archiveCaps = a.ArchiveCapabilities()
		h.tape = newTapeServer(ctx, fs, a)
		if pw, ok := fs.(PinWatcher); ok {
			pw.SetPinned(h.tape.pinned)
		}
		h.davFS = &localityFS{FileSystem: fs, archiver: a}
	}
	return h
}

type handler struct {
	fs webdav.FileSystem
	// davFS is what the WebDAV server serves: fs, or for an Archiver, fs
	// reporting its objects' localities.
	davFS webdav.FileSystem
	locks webdav.LockSystem

	// archiver, archiveCaps and tape are set when fs is an Archiver.
	archiver    Archiver
	archiveCaps ArchiveCapabilities
	tape        *tapeServer
}

// cleanName turns a request path into a name in the plugin's namespace.
func cleanName(p string) string {
	return path.Clean("/" + p)
}

// serveDAV serves r with the WebDAV server, replacing the status of a
// failure with the one the filesystem's error asks for.
//
// The WebDAV server picks a failure's status itself (404 for any failed
// open, 405 for any failed stat), but it reports the error behind it to its
// Logger once it has written the status.  statusWriter holds an error
// status back until then.
func (h *handler) serveDAV(w http.ResponseWriter, r *http.Request) {
	var failure error
	dav := &webdav.Handler{
		FileSystem: h.davFS,
		LockSystem: h.locks,
		Logger:     func(_ *http.Request, err error) { failure = err },
	}
	sw := &statusWriter{ResponseWriter: w}
	dav.ServeHTTP(sw, r)
	sw.finish(failure)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		r = watchUpload(r)
	}
	if h.archiver != nil {
		var answered bool
		if r, answered = h.serveArchive(w, r); answered {
			return
		}
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		name := cleanName(r.URL.Path)
		if d, ok := h.fs.(Digester); ok {
			if algs := parseWantDigest(r.Header.Get("Want-Digest")); len(algs) > 0 {
				if digests, err := d.Digests(r.Context(), name, algs); err == nil && len(digests) > 0 {
					w.Header().Set("Digest", strings.Join(digests, ","))
				}
			}
		}
		if AcceptsFD(r) && canSendFD(r) {
			if fr, ok := h.fs.(FDReader); ok {
				if h.tryFD(w, r, fr, name) {
					return
				}
			}
		}
		if AcceptsDelegation(r) {
			if d, ok := h.fs.(ReadDelegator); ok {
				target, err := d.DelegateRead(r.Context(), name)
				switch {
				case err != nil:
					writeError(w, err)
					return
				case target != nil:
					if err := WriteDelegatedRead(w, target); err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
					}
					return
				}
			}
		}
		// Without a type, http.ServeContent reads the start of the file to
		// guess one and then seeks back, which for most plugins means
		// opening the object twice.  The origin does not use the plugin's
		// type: it makes its own guess for clients.
		if w.Header().Get("Content-Type") == "" && mime.TypeByExtension(path.Ext(name)) == "" {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
	}
	if rc := readCheckFrom(r.Context()); rc != nil {
		w = &refusingWriter{ResponseWriter: w, check: rc}
	}
	h.serveDAV(w, r)
}

// tryFD answers r with a descriptor from fr, reporting whether it answered
// at all.  It returns false when fr declines, so the read falls through.
func (h *handler) tryFD(w http.ResponseWriter, r *http.Request, fr FDReader, name string) bool {
	offset, err := ParseRangeStart(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestedRangeNotSatisfiable)
		return true
	}
	res, err := fr.ReadFD(r.Context(), name, offset)
	switch {
	case err != nil:
		writeError(w, err)
		return true
	case res == nil || res.File == nil:
		return false
	}
	if err := sendFD(w, r, res); err != nil && w.Header().Get(HeaderFD) == "" {
		// Nothing was sent yet, so the origin can still be told why.
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
	return true
}

// parseWantDigest returns the algorithm names in a Want-Digest header,
// lowercased and without their q-values.
func parseWantDigest(v string) []string {
	var algs []string
	for _, part := range strings.Split(v, ",") {
		alg, _, _ := strings.Cut(part, ";")
		alg = strings.ToLower(strings.TrimSpace(alg))
		if alg != "" {
			algs = append(algs, alg)
		}
	}
	return algs
}

// Listener returns the socket an origin handed to the plugin it started.
// It fails when the plugin was not started by an origin; a plugin run under
// its own supervisor should listen on its configured socket path instead.
func Listener() (net.Listener, error) {
	v := os.Getenv(ListenFDEnv)
	if v == "" {
		return nil, fmt.Errorf("%s is not set; was this plugin started by a Pelican origin?", ListenFDEnv)
	}
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("%s=%q is not a usable file descriptor", ListenFDEnv, v)
	}
	f := os.NewFile(uintptr(fd), "storage-plugin-listener")
	if f == nil {
		return nil, fmt.Errorf("%s=%q is not an open file descriptor", ListenFDEnv, v)
	}
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("file descriptor %d from %s is not a listening socket: %w", fd, ListenFDEnv, err)
	}
	return l, nil
}

// parentCheckInterval is how often Serve checks that the origin that started
// the plugin is still alive.
const parentCheckInterval = 2 * time.Second

// Serve serves fs on the socket the origin handed over, until ctx ends or
// the origin exits.
//
// An origin stops its plugin on shutdown, but an origin that crashes cannot,
// so Serve also returns once the plugin's parent process changes.
func Serve(ctx context.Context, fs webdav.FileSystem) error {
	l, err := Listener()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go watchParent(ctx, cancel, os.Getppid())
	return ServeListener(ctx, l, fs)
}

// watchParent calls cancel once the process's parent is no longer ppid.
func watchParent(ctx context.Context, cancel context.CancelFunc, ppid int) {
	ticker := time.NewTicker(parentCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if os.Getppid() != ppid {
				cancel()
				return
			}
		}
	}
}

// ServeListener serves fs on l until ctx ends, then stops accepting
// requests and waits briefly for those in flight.
func ServeListener(ctx context.Context, l net.Listener, fs webdav.FileSystem) error {
	// Ending the derived context on return also releases the goroutine
	// below when Serve fails on its own, and stops the handler's
	// background work.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := &http.Server{
		Handler:           newHandler(ctx, fs),
		ReadHeaderTimeout: time.Minute,
		ConnContext:       connContext,
	}
	l = wrapFDListener(l)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}
