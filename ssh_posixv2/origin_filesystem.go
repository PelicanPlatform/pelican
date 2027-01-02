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

package ssh_posixv2

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// SSHFileSystem implements webdav.FileSystem by proxying requests to the remote
// helper via reverse connections. This is used by the origin to serve requests
// for SSH-backed storage.
type SSHFileSystem struct {
	// federationPrefix is the federation namespace prefix (e.g., "/test")
	federationPrefix string

	// storagePrefix is the storage path on the remote system
	storagePrefix string

	// httpClient uses the helper transport for reverse connections
	httpClient *http.Client

	// stallTimeout is how long one read from, or one write to, the helper
	// may block before the transfer is abandoned.  Zero disables the check.
	stallTimeout time.Duration
}

var (
	// globalHelperTransport is the http.RoundTripper used by SSHFileSystem
	// to reach the helper.  In broker mode it wraps HelperTransport; in
	// tunnel mode it wraps SSHTunnelTransport.
	globalHelperTransport http.RoundTripper
	helperTransportMu     sync.Mutex
)

// SetHelperTransport sets the global helper transport.
func SetHelperTransport(t http.RoundTripper) {
	helperTransportMu.Lock()
	defer helperTransportMu.Unlock()
	globalHelperTransport = t
}

// GetHelperTransport returns the global helper transport.
func GetHelperTransport() http.RoundTripper {
	helperTransportMu.Lock()
	defer helperTransportMu.Unlock()
	return globalHelperTransport
}

// IsTransportReady returns true when the global helper transport is able
// to serve requests without blocking.  For SSHTunnelTransport this checks
// whether the SSH session and helper socket are wired up; for broker-based
// transports it always returns true (staleness is checked separately via
// the helper broker's polling timestamps).
func IsTransportReady() bool {
	transport := GetHelperTransport()
	if transport == nil {
		return false
	}
	if tt, ok := transport.(*SSHTunnelTransport); ok {
		return tt.IsReady()
	}
	// Broker transport — readiness is determined by broker polling,
	// not by this function.
	return true
}

// setPelicanHeaders copies the stashed Pelican headers from ctx onto
// an outgoing HTTP request destined for the helper.  The headers are
// placed in the context by the generic handler via
// server_utils.StashPelicanHeaders.
func setPelicanHeaders(ctx context.Context, req *http.Request) {
	if h := server_utils.PelicanHeadersFromContext(ctx); h != nil {
		if h.JobId != "" {
			req.Header.Set("X-Pelican-JobId", h.JobId)
		}
		if h.Timeout != "" {
			req.Header.Set("X-Pelican-Timeout", h.Timeout)
		}
	}
}

// NewSSHFileSystem creates a new SSH filesystem that proxies to the helper
// using the provided transport (either broker-based or SSH-tunnel-based).
func NewSSHFileSystem(transport http.RoundTripper, federationPrefix, storagePrefix string) *SSHFileSystem {
	return &SSHFileSystem{
		federationPrefix: federationPrefix,
		storagePrefix:    storagePrefix,
		httpClient: &http.Client{
			Transport: transport,
			// No explicit Timeout — each request carries a context with the
			// client's deadline so the per-request context governs lifetime.
			// A hardcoded timeout here would prematurely kill large transfers.
		},
		// A transfer is limited by progress, not by duration: see stallGuard.
		stallTimeout: param.Client_StoppedTransferTimeout.GetDuration(),
	}
}

// helperStalledError reports that a transfer was abandoned because the
// helper stopped moving data.
type helperStalledError struct {
	limit time.Duration
}

func (e *helperStalledError) Error() string {
	return fmt.Sprintf("SSH helper moved no data for %s (Client.StoppedTransferTimeout); abandoned the transfer", e.limit)
}

// stallGuard abandons a file's transfer when a single read from, or write
// to, the helper blocks for longer than limit.
//
// The rule comes from the Pelican client, whose downloads and uploads give
// up once no bytes have moved for Client.StoppedTransferTimeout (see
// downloadHTTP in client/handle_http.go); the origin's third-party-copy
// handler applies the same rule and the same parameter to the server it
// pulls from.  Those two poll a byte counter.  The guard times each blocked
// call instead, so its clock only runs while the origin is waiting on the
// helper.  When the client is slow or paused the origin is waiting on the
// client, and the guard cannot fire.  The minimum-speed rules that sit next
// to the stopped-transfer check in the client are left out for the same
// reason: on this leg the client sets the pace.
type stallGuard struct {
	// ctx is the context of the request that carries the object's bytes.
	// When the guard fires, ctx is cancelled with a *helperStalledError.
	ctx    context.Context
	cancel context.CancelCauseFunc
	limit  time.Duration
	timer  *time.Timer
}

func newStallGuard(ctx context.Context, limit time.Duration) *stallGuard {
	g := &stallGuard{limit: limit}
	g.ctx, g.cancel = context.WithCancelCause(ctx)
	return g
}

// arm starts the clock; call it right before a read or write that waits on
// the helper.
func (g *stallGuard) arm() {
	if g == nil || g.limit <= 0 {
		return
	}
	if g.timer == nil {
		g.timer = time.AfterFunc(g.limit, func() {
			g.cancel(&helperStalledError{limit: g.limit})
		})
		return
	}
	g.timer.Reset(g.limit)
}

// disarm stops the clock; call it as soon as the read or write returns.
func (g *stallGuard) disarm() {
	if g == nil || g.timer == nil {
		return
	}
	g.timer.Stop()
}

// cause returns the stall error if the guard has abandoned the transfer,
// and err otherwise.  An abandoned transfer surfaces as whatever error the
// cancelled request happened to produce, which says nothing about the reason.
func (g *stallGuard) cause(err error) error {
	if g == nil {
		return err
	}
	var stalled *helperStalledError
	if errors.As(context.Cause(g.ctx), &stalled) {
		return stalled
	}
	return err
}

// release stops the clock and frees the guard's context.
func (g *stallGuard) release() {
	if g == nil {
		return
	}
	g.disarm()
	g.cancel(nil)
}

// makeHelperURL constructs the URL for a request to the helper
// The helper serves WebDAV at /<federationPrefix>/<path>
//
// name arrives from the WebDAV layer and is not trusted.  path.Join
// normalizes dot-segments away, so a name containing "../" would resolve
// *out* of the federation prefix and address a different export's route on
// the helper -- the same join-then-clean mistake that aferoFileSystem's
// confineToPrefix exists to prevent.  The request path is cleaned before it
// reaches here, but a MOVE or COPY Destination header is not cleaned by
// golang.org/x/net/webdav, so the guard belongs here as well: SSHFileSystem
// is a webdav.FileSystem in its own right and must not depend on a caller
// two layers up having sanitised its input.
func (fs *SSHFileSystem) makeHelperURL(name string) (string, error) {
	// The helper uses the federation prefix as its route.
	// Preserve trailing slashes so that directory requests match the
	// http.ServeMux pattern registered with a trailing slash.
	trailingSlash := strings.HasSuffix(name, "/")
	prefix := path.Clean("/" + strings.TrimPrefix(fs.federationPrefix, "/"))
	cleanPath := path.Clean(path.Join(prefix, name))
	if !withinPrefix(cleanPath, prefix) {
		return "", errors.Errorf("path %q resolves outside the export's federation prefix %q", name, fs.federationPrefix)
	}
	if trailingSlash && !strings.HasSuffix(cleanPath, "/") {
		cleanPath += "/"
	}
	return "http://helper" + cleanPath, nil
}

// withinPrefix reports whether an already-cleaned absolute path is the
// prefix itself or sits beneath it.  The trailing separator matters: without
// it "/exports/one-secret" would count as being under "/exports/one".
func withinPrefix(cleaned, prefix string) bool {
	if prefix == "/" || cleaned == prefix {
		return true
	}
	return strings.HasPrefix(cleaned, strings.TrimSuffix(prefix, "/")+"/")
}

// Mkdir creates a directory on the remote filesystem via WebDAV MKCOL
func (fs *SSHFileSystem) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	url, err := fs.makeHelperURL(name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "MKCOL", url, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create MKCOL request")
	}
	setPelicanHeaders(ctx, req)

	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "MKCOL request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		return nil
	}

	if resp.StatusCode == http.StatusMethodNotAllowed {
		// Directory might already exist
		return os.ErrExist
	}

	return fmt.Errorf("MKCOL failed with status %d", resp.StatusCode)
}

// OpenFile opens a file for reading or writing
func (fs *SSHFileSystem) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	f := &sshFile{
		fs:    fs,
		name:  name,
		flag:  flag,
		ctx:   ctx,
		stall: newStallGuard(ctx, fs.stallTimeout),
	}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0 {
		f.createTime = time.Now()
	}
	return f, nil
}

// RemoveAll removes a file or directory
func (fs *SSHFileSystem) RemoveAll(ctx context.Context, name string) error {
	url, err := fs.makeHelperURL(name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", url, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create DELETE request")
	}
	setPelicanHeaders(ctx, req)

	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "DELETE request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}

	return fmt.Errorf("DELETE failed with status %d", resp.StatusCode)
}

// Rename renames a file or directory via WebDAV MOVE
func (fs *SSHFileSystem) Rename(ctx context.Context, oldName, newName string) error {
	url, err := fs.makeHelperURL(oldName)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "MOVE", url, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create MOVE request")
	}

	// Set the Destination header for the new location
	destURL, err := fs.makeHelperURL(newName)
	if err != nil {
		return err
	}
	req.Header.Set("Destination", destURL)
	req.Header.Set("Overwrite", "T")
	setPelicanHeaders(ctx, req)

	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "MOVE request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}

	return fmt.Errorf("MOVE failed with status %d", resp.StatusCode)
}

// Stat returns file info via WebDAV PROPFIND
func (fs *SSHFileSystem) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	url, err := fs.makeHelperURL(name)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", url, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create PROPFIND request")
	}
	req.Header.Set("Depth", "0")
	setPelicanHeaders(ctx, req)

	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "PROPFIND request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}

	if resp.StatusCode != http.StatusMultiStatus && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PROPFIND failed with status %d", resp.StatusCode)
	}

	// Parse the multistatus response
	return fs.parseStatResponse(resp.Body, name)
}

// parseStatResponse parses a PROPFIND response to extract file info
func (fs *SSHFileSystem) parseStatResponse(body io.Reader, name string) (os.FileInfo, error) {
	// Read the response body
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, errors.Wrap(err, "failed to read PROPFIND response")
	}

	// Parse the XML response
	var multistatus webdavMultistatus
	if err := xml.Unmarshal(data, &multistatus); err != nil {
		// If XML parsing fails, try to infer from the name
		sshLog.Debugf("Failed to parse PROPFIND response for %s: %v", name, err)
		// Return a basic file info assuming it exists
		return &sshFileInfo{
			name:    path.Base(name),
			size:    0,
			mode:    0644,
			modTime: time.Now(),
			isDir:   false,
		}, nil
	}

	if len(multistatus.Responses) == 0 {
		return nil, os.ErrNotExist
	}

	resp := multistatus.Responses[0]
	if len(resp.PropStats) == 0 {
		return nil, fmt.Errorf("no propstat in response")
	}

	prop := resp.PropStats[0].Prop

	// Determine if it's a directory
	isDir := prop.ResourceType.Collection != nil

	// Parse size
	var size int64
	if prop.ContentLength != "" {
		size, _ = strconv.ParseInt(prop.ContentLength, 10, 64)
	}

	// Parse modification time
	modTime := time.Now()
	if prop.LastModified != "" {
		if t, err := http.ParseTime(prop.LastModified); err == nil {
			modTime = t
		}
	}

	// Determine mode
	mode := os.FileMode(0644)
	if isDir {
		mode = os.FileMode(0755) | os.ModeDir
	}

	return &sshFileInfo{
		name:    path.Base(name),
		size:    size,
		mode:    mode,
		modTime: modTime,
		isDir:   isDir,
		etag:    prop.ETag,
	}, nil
}

// WebDAV XML structures for PROPFIND parsing
type webdavMultistatus struct {
	XMLName   xml.Name         `xml:"DAV: multistatus"`
	Responses []webdavResponse `xml:"response"`
}

type webdavResponse struct {
	Href      string           `xml:"href"`
	PropStats []webdavPropstat `xml:"propstat"`
}

type webdavPropstat struct {
	Prop   webdavProp `xml:"prop"`
	Status string     `xml:"status"`
}

type webdavProp struct {
	ResourceType  webdavResourceType `xml:"resourcetype"`
	ContentLength string             `xml:"getcontentlength"`
	LastModified  string             `xml:"getlastmodified"`
	ContentType   string             `xml:"getcontenttype"`
	ETag          string             `xml:"getetag"`
}

type webdavResourceType struct {
	Collection *struct{} `xml:"collection"`
}

// sshFileInfo implements os.FileInfo for remote files
type sshFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	// etag is the entity tag the helper reported for the file, quoted as
	// on the wire; empty when it reported none.
	etag string
}

// ETag implements webdav.ETager, so that the origin shows clients the
// helper's entity tag for a file rather than one it derives from the
// modification time the PROPFIND reports, which has only a second's
// resolution, and so that the origin storage cache can name a version of
// the file by it.
func (fi *sshFileInfo) ETag(context.Context) (string, error) {
	if fi.etag == "" {
		return "", webdav.ErrNotImplemented
	}
	return fi.etag, nil
}

func (fi *sshFileInfo) Name() string       { return fi.name }
func (fi *sshFileInfo) Size() int64        { return fi.size }
func (fi *sshFileInfo) Mode() os.FileMode  { return fi.mode }
func (fi *sshFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *sshFileInfo) IsDir() bool        { return fi.isDir }
func (fi *sshFileInfo) Sys() interface{}   { return nil }

// sshFile implements webdav.File for remote files
type sshFile struct {
	fs   *SSHFileSystem
	name string
	flag int
	ctx  context.Context

	// stall abandons the GET or PUT that carries the object's bytes when
	// the helper stops moving data.  Nil for a file not made by OpenFile.
	stall *stallGuard

	// For reading
	reader     io.ReadCloser
	readOffset int64

	// For writing - uses a pipe to stream data through a single PUT request
	writeOnce  sync.Once // ensures the background PUT starts exactly once
	writer     *io.PipeWriter
	writeErr   error         // error from the background PUT goroutine
	writeDone  chan struct{} // closed when the background PUT completes
	writeSize  atomic.Int64  // total bytes written (accumulated across Write calls)
	createTime time.Time     // when the file was opened for writing
	writeTime  time.Time     // last time a Write call completed

	// Cached stat info
	info os.FileInfo
}

// Close closes the file
func (f *sshFile) Close() error {
	var err error
	if f.reader != nil {
		err = f.reader.Close()
		f.reader = nil
	}
	if f.writer != nil {
		f.writer.Close()
		f.writer = nil
	}
	// Wait for the background PUT to complete.  This is a no-op if
	// Stat() already drained the write (writeDone will be closed).
	if f.writeDone != nil {
		<-f.writeDone
	}
	if f.writeErr != nil {
		err = f.writeErr
	}
	f.stall.release()
	return err
}

// dataContext returns the context for the GET or PUT that carries the
// object's bytes.  It ends when the file's own context does, and also when
// the stall guard abandons the transfer.
func (f *sshFile) dataContext() context.Context {
	if f.stall != nil {
		return f.stall.ctx
	}
	return f.ctx
}

// Read reads data from the file via HTTP GET with Range header
func (f *sshFile) Read(p []byte) (n int, err error) {
	// If we don't have a reader yet, create one
	if f.reader == nil {
		url, err := f.fs.makeHelperURL(f.name)
		if err != nil {
			return 0, err
		}
		req, err := http.NewRequestWithContext(f.dataContext(), "GET", url, nil)
		if err != nil {
			return 0, errors.Wrap(err, "failed to create GET request")
		}

		// Set Range header if we've read some data already
		if f.readOffset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", f.readOffset))
		}
		setPelicanHeaders(f.ctx, req)

		resp, err := f.fs.httpClient.Do(req)
		if err != nil {
			return 0, errors.Wrap(err, "GET request failed")
		}

		if resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			return 0, os.ErrNotExist
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			resp.Body.Close()
			return 0, fmt.Errorf("GET failed with status %d", resp.StatusCode)
		}

		f.reader = resp.Body
	}

	f.stall.arm()
	n, err = f.reader.Read(p)
	f.stall.disarm()
	f.readOffset += int64(n)
	if err != nil && err != io.EOF {
		err = f.stall.cause(err)
		f.logBrokenRead(err)
	}
	return n, err
}

// logBrokenRead records that the helper's response ended before the object
// did.  The status of a download is sent to the client before the first byte
// of the object, so both the origin and the helper log such a request as a
// success; this message is the origin's only trace of the failure.
func (f *sshFile) logBrokenRead(err error) {
	if f.ctx.Err() != nil {
		// The request was cancelled, usually because the client hung up.
		sshLog.Debugf("Read of %s from the SSH helper stopped at offset %d after the request was cancelled: %v", f.name, f.readOffset, err)
		return
	}
	sshLog.Warnf("Read of %s from the SSH helper failed at offset %d: %v", f.name, f.readOffset, err)
}

// Seek seeks to a position in the file
func (f *sshFile) Seek(offset int64, whence int) (int64, error) {
	var newOffset int64
	switch whence {
	case io.SeekStart:
		newOffset = offset
	case io.SeekCurrent:
		newOffset = f.readOffset + offset
	case io.SeekEnd:
		// Need to know file size for SeekEnd
		info, err := f.Stat()
		if err != nil {
			return 0, err
		}
		newOffset = info.Size() + offset
	default:
		return 0, fmt.Errorf("invalid whence: %d", whence)
	}

	if newOffset < 0 {
		return 0, fmt.Errorf("negative position")
	}

	// Close existing reader if any
	if f.reader != nil {
		f.reader.Close()
		f.reader = nil
	}

	f.readOffset = newOffset
	return newOffset, nil
}

// Write writes data to the file via HTTP PUT using a streaming pipe.
// On the first call, a background goroutine starts a single PUT request
// with a PipeReader as the body. Subsequent writes go to the PipeWriter.
// The PUT completes when Close() is called, which closes the pipe.
func (f *sshFile) Write(p []byte) (n int, err error) {
	f.writeOnce.Do(func() {
		// Start the background PUT with a pipe; subsequent writes go to the PipeWriter.
		pr, pw := io.Pipe()
		f.writer = pw
		f.writeDone = make(chan struct{})

		go func() {
			defer close(f.writeDone)

			helperURL, err := f.fs.makeHelperURL(f.name)
			if err != nil {
				f.writeErr = err
				_ = pr.CloseWithError(err)
				return
			}
			req, err := http.NewRequestWithContext(f.dataContext(), "PUT", helperURL, pr)
			if err != nil {
				f.writeErr = errors.Wrap(err, "failed to create PUT request")
				pr.CloseWithError(f.writeErr)
				return
			}
			req.Header.Set("Content-Type", "application/octet-stream")
			setPelicanHeaders(f.ctx, req)

			resp, err := f.fs.httpClient.Do(req)
			if err != nil {
				f.writeErr = errors.Wrap(f.stall.cause(err), "PUT request failed")
				// Fail any Write that is still blocked on the pipe.
				_ = pr.CloseWithError(f.writeErr)
				return
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
				f.writeErr = fmt.Errorf("PUT failed with status %d", resp.StatusCode)
			}
		}()
	})

	f.stall.arm()
	n, err = f.writer.Write(p)
	f.stall.disarm()
	f.writeSize.Add(int64(n))
	f.writeTime = time.Now()
	if err != nil {
		err = f.stall.cause(err)
	}
	return n, err
}

// Readdir reads directory entries via PROPFIND with Depth: 1
func (f *sshFile) Readdir(count int) ([]os.FileInfo, error) {
	// Ensure a trailing slash so the request matches the mux pattern
	// registered as prefix+"/".  Without it the helper's ServeMux would
	// issue a redirect, which cannot be followed over a one-shot
	// reverse connection.
	dirName := f.name
	if !strings.HasSuffix(dirName, "/") {
		dirName += "/"
	}
	url, err := f.fs.makeHelperURL(dirName)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(f.ctx, "PROPFIND", url, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create PROPFIND request")
	}
	req.Header.Set("Depth", "1")
	setPelicanHeaders(f.ctx, req)

	resp, err := f.fs.httpClient.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "PROPFIND request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}

	if resp.StatusCode != http.StatusMultiStatus && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PROPFIND failed with status %d", resp.StatusCode)
	}

	// Parse the response
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, errors.Wrap(err, "failed to read PROPFIND response")
	}

	var multistatus webdavMultistatus
	if err := xml.Unmarshal(data, &multistatus); err != nil {
		return nil, errors.Wrap(err, "failed to parse PROPFIND response")
	}

	// Convert responses to FileInfo, skipping the first one (the directory itself)
	var infos []os.FileInfo
	for i, resp := range multistatus.Responses {
		if i == 0 {
			continue // Skip the directory itself
		}

		if len(resp.PropStats) == 0 {
			continue
		}

		prop := resp.PropStats[0].Prop
		isDir := prop.ResourceType.Collection != nil

		var size int64
		if prop.ContentLength != "" {
			size, _ = strconv.ParseInt(prop.ContentLength, 10, 64)
		}

		modTime := time.Now()
		if prop.LastModified != "" {
			if t, err := http.ParseTime(prop.LastModified); err == nil {
				modTime = t
			}
		}

		mode := os.FileMode(0644)
		if isDir {
			mode = os.FileMode(0755) | os.ModeDir
		}

		// Extract name from href
		name := path.Base(resp.Href)
		if name == "" || name == "." {
			continue
		}

		infos = append(infos, &sshFileInfo{
			name:    name,
			size:    size,
			mode:    mode,
			modTime: modTime,
			isDir:   isDir,
			etag:    prop.ETag,
		})

		if count > 0 && len(infos) >= count {
			break
		}
	}

	return infos, nil
}

// Stat returns file info.
//
// The Go webdav.Handler calls Stat() between io.Copy() and Close()
// during PUT handling.  For the SSH filesystem the data is streamed
// through a background PUT goroutine; a PROPFIND issued here would
// race with the still-in-flight PUT and might find the file absent.
//
// When the file was opened for writing we already know the name and
// size, so we synthesise the response from local state — no network
// round-trip required.
func (f *sshFile) Stat() (os.FileInfo, error) {
	if f.info != nil {
		return f.info, nil
	}

	// If we've been writing we can answer from local knowledge.
	if f.writeDone != nil {
		modTime := f.writeTime
		if modTime.IsZero() {
			modTime = f.createTime
		}
		f.info = &sshFileInfo{
			name:    path.Base(f.name),
			size:    f.writeSize.Load(),
			mode:    0644,
			modTime: modTime,
			isDir:   false,
		}
		return f.info, nil
	}

	info, err := f.fs.Stat(f.ctx, f.name)
	if err != nil {
		return nil, err
	}

	f.info = info
	return info, nil
}

// backendUnavailableError indicates the SSH backend cannot serve requests.
// It implements the HTTPStatusCoder interface expected by the origin handler
// (discovered via structural typing — no import of origin_serve needed).
type backendUnavailableError struct {
	statusCode int
	message    string
}

func (e *backendUnavailableError) Error() string { return e.message }

func (e *backendUnavailableError) HTTPStatusCode() int { return e.statusCode }

// FileSystem returns the webdav.FileSystem for this SSH backend.
func (fs *SSHFileSystem) FileSystem() webdav.FileSystem { return fs }

// Checksummer returns nil — the SSH backend does not support local
// checksums (the storage is on a remote host).
func (fs *SSHFileSystem) Checksummer() server_utils.OriginChecksummer { return nil }

// CheckAvailability returns nil when the SSH helper is reachable, or
// an error with an appropriate HTTP status code otherwise.
func (fs *SSHFileSystem) CheckAvailability() error {
	// Fast-fail: works for both tunnel mode (checks readyCh)
	// and catches the "transport not set" case.
	if !IsTransportReady() {
		return &backendUnavailableError{
			statusCode: http.StatusServiceUnavailable,
			message:    "SSH helper is not yet available; the helper may still be starting",
		}
	}

	// Additional staleness check for broker mode: has the
	// helper polled recently?
	broker := GetHelperBroker()
	if broker != nil {
		lastRetrieve := broker.GetLastRetrieveTime()
		if !lastRetrieve.IsZero() && time.Since(lastRetrieve) > DefaultBrokerPollTimeout {
			return &backendUnavailableError{
				statusCode: http.StatusGatewayTimeout,
				message:    fmt.Sprintf("SSH helper has not checked in for %v", time.Since(lastRetrieve).Round(time.Second)),
			}
		}
	}

	return nil
}

// ShowsEntityTag tells the origin storage cache that the files this file
// system opens carry the helper's entity tag (see sshFileInfo.ETag).
func (fs *SSHFileSystem) ShowsEntityTag() bool { return true }

// ReadVersionRange writes bytes start through end of version etag of name to
// w, for the origin storage cache, with a ranged GET conditional on the
// entity tag.  The helper checks the tag against the file it opened and
// sends that file, so a file replaced while it is read is either refused or
// sent whole as the version asked for.  A version the helper no longer has
// fails with an error wrapping local_cache.ErrSourceVersionChanged.
func (fs *SSHFileSystem) ReadVersionRange(ctx context.Context, name string, w io.Writer, start, end int64, etag string) error {
	url, err := fs.makeHelperURL(name)
	if err != nil {
		return err
	}
	stall := newStallGuard(ctx, fs.stallTimeout)
	defer stall.release()
	req, err := http.NewRequestWithContext(stall.ctx, http.MethodGet, url, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create GET request")
	}
	quoted := etag
	if !strings.HasPrefix(quoted, `"`) {
		quoted = `"` + quoted + `"`
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	req.Header.Set("If-Match", quoted)
	setPelicanHeaders(ctx, req)

	stall.arm()
	resp, err := fs.httpClient.Do(req)
	stall.disarm()
	if err != nil {
		return errors.Wrap(stall.cause(err), "GET request failed")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		var gotStart int64
		if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-", &gotStart); err != nil || gotStart != start {
			return fmt.Errorf("range read of %s from the SSH helper returned Content-Range %q for bytes %d-%d",
				name, resp.Header.Get("Content-Range"), start, end)
		}
	case http.StatusOK:
		if start != 0 {
			return fmt.Errorf("range read of %s from the SSH helper: the helper ignored the range", name)
		}
	case http.StatusPreconditionFailed, http.StatusNotFound:
		return fmt.Errorf("range read of %s from the SSH helper: %w", name, local_cache.ErrSourceVersionChanged)
	default:
		return fmt.Errorf("range read of %s from the SSH helper failed with status %d", name, resp.StatusCode)
	}
	if got := strings.Trim(resp.Header.Get("ETag"), `"`); got != "" && got != strings.Trim(etag, `"`) {
		return fmt.Errorf("range read of %s from the SSH helper: %w", name, local_cache.ErrSourceVersionChanged)
	}
	body := &stalledReader{r: resp.Body, stall: stall}
	if _, err := io.CopyN(w, body, end-start+1); err != nil {
		return stall.cause(err)
	}
	return nil
}

// stalledReader times each read with a stall guard.
type stalledReader struct {
	r     io.Reader
	stall *stallGuard
}

func (s *stalledReader) Read(p []byte) (int, error) {
	s.stall.arm()
	defer s.stall.disarm()
	return s.r.Read(p)
}

// GetSSHBackend returns an OriginBackend for the SSH storage type.
// This should be called after the helper transport is initialized.
func GetSSHBackend(federationPrefix, storagePrefix string) (server_utils.OriginBackend, error) {
	transport := GetHelperTransport()
	if transport == nil {
		return nil, errors.New("helper transport not initialized")
	}

	return NewSSHFileSystem(transport, federationPrefix, storagePrefix), nil
}
