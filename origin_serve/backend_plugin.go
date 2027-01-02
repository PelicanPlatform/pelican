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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// pluginServiceURL is the base URL for requests to a plugin.  The host is a
// placeholder: every connection is dialed to the plugin's Unix socket.
const pluginServiceURL = "http://storage-plugin"

// pluginDigestTimeout bounds a checksum request to the plugin.  The
// OriginChecksummer interface carries no request context.
const pluginDigestTimeout = time.Minute

// delegationExpirySkew is how long before a delegation's stated expiry the
// origin stops using it, so a range request is not sent with credentials
// that lapse in flight.
const delegationExpirySkew = 5 * time.Second

// pluginBackend serves an export from an out-of-process storage plugin.
//
// The plugin is an HTTP/1.1 WebDAV server on a Unix socket, so the backend is
// the HTTPS backend's filesystem pointed at that socket, plus extensions:
// checksums pass through on Want-Digest, and a plugin may answer a read with
// a file descriptor or a delegation instead of the bytes (see pluginReader).
// docs/storage-plugin-design.md has the protocol.
type pluginBackend struct {
	fs *httpsFileSystem
	// supervisor is the process manager for an origin-started plugin, nil
	// when something else runs the plugin.
	supervisor *pluginSupervisor

	probeMu sync.Mutex
	probed  bool
}

// pluginBackendOptions configures newPluginBackend.
type pluginBackendOptions struct {
	// SocketPath is the plugin's Unix socket.
	SocketPath string
	// StoragePrefix is the export's directory in the plugin's namespace.
	StoragePrefix string
	// Supervisor, when set, is the process manager running the plugin.
	Supervisor *pluginSupervisor
	// DelegateClient, when set, replaces the client used to follow
	// delegations.  Tests use it to trust a test server's certificate.
	DelegateClient *http.Client
}

func newPluginBackend(opts pluginBackendOptions) *pluginBackend {
	socketPath := opts.SocketPath
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		// A plugin is local, so idle connections are cheap to keep and the
		// limit is about concurrency, not politeness to a remote server.
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
	delegateClient := opts.DelegateClient
	if delegateClient == nil {
		delegateClient = &http.Client{Transport: config.GetTransport()}
	}
	// Whatever the client, never follow a delegation off https.
	checked := *delegateClient
	checked.CheckRedirect = refuseInsecureRedirect
	fs := &httpsFileSystem{
		serviceURL:      pluginServiceURL,
		storagePrefix:   opts.StoragePrefix,
		tokenMode:       HTTPSTokenNone,
		httpClient:      &http.Client{Transport: transport},
		enableAutoMkdir: true,
		pluginReads:     &pluginReader{delegateClient: &checked, socketPath: socketPath},
		// A plugin that does not answer is down, and is restarted.
		unreachableStatus: http.StatusServiceUnavailable,
	}
	return &pluginBackend{fs: fs, supervisor: opts.Supervisor}
}

// refuseInsecureRedirect is the CheckRedirect for delegated reads.  It
// refuses redirects off https, and on a redirect to another host it drops
// every header except the origin's own Range: the headers a plugin puts in
// a delegation are credentials for the host it named, and Go would
// otherwise copy all but Authorization and Cookie to wherever the storage
// redirects, such as a CDN or a presigned-URL host.
func refuseInsecureRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing to follow a delegated read's redirect to %s URL", req.URL.Scheme)
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) > 0 && req.URL.Host != via[0].URL.Host {
		kept := http.Header{}
		if r := via[0].Header.Values("Range"); len(r) > 0 {
			kept["Range"] = r
		}
		req.Header = kept
	}
	return nil
}

// errPluginUnavailable is returned while the plugin cannot take requests.
type errPluginUnavailable struct{ cause error }

func (e *errPluginUnavailable) Error() string {
	return "storage plugin is unavailable: " + e.cause.Error()
}
func (e *errPluginUnavailable) Unwrap() error       { return e.cause }
func (e *errPluginUnavailable) HTTPStatusCode() int { return http.StatusServiceUnavailable }

// CheckAvailability reports whether the plugin can take requests.
//
// Unlike the HTTPS backend, which treats a failed OPTIONS probe as a plain
// HTTP server, a plugin that does not answer is simply not ready: it may
// still be starting, or restarting after a crash.  The probe repeats on each
// request until it succeeds once, and the mode it finds is kept for the life
// of the backend.
func (b *pluginBackend) CheckAvailability() error {
	if b.supervisor != nil {
		if err := b.supervisor.ready(); err != nil {
			return &errPluginUnavailable{cause: err}
		}
	}
	b.probeMu.Lock()
	defer b.probeMu.Unlock()
	if b.probed {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := b.fs.doRequest(ctx, http.MethodOptions, b.fs.serviceURL+"/", nil, nil)
	if err != nil {
		return &errPluginUnavailable{cause: err}
	}
	resp.Body.Close()
	b.fs.backendMode = backendModeFromOptions(resp)
	b.probed = true
	return nil
}

func (b *pluginBackend) FileSystem() webdav.FileSystem { return b.fs }

func (b *pluginBackend) Checksummer() server_utils.OriginChecksummer {
	return &pluginChecksummer{fs: b.fs}
}

// pluginChecksummer forwards Want-Digest to the plugin on a HEAD request and
// returns whatever Digest values it answers with.
type pluginChecksummer struct {
	fs *httpsFileSystem
}

func (c *pluginChecksummer) GetDigests(relativePath string, wantDigest string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pluginDigestTimeout)
	defer cancel()
	resp, err := c.fs.doRequest(ctx, http.MethodHead, c.fs.upstreamURL(relativePath), nil,
		map[string]string{"Want-Digest": wantDigest})
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("storage plugin answered a checksum request with status %d", resp.StatusCode)
	}
	var digests []string
	for _, v := range resp.Header.Values("Digest") {
		for _, d := range strings.Split(v, ",") {
			d = strings.TrimSpace(d)
			if alg, value, ok := strings.Cut(d, "="); ok && alg != "" && value != "" {
				digests = append(digests, d)
			}
		}
	}
	return digests, nil
}

// pluginReader opens reads from a plugin, which may answer a read GET in
// three ways.  The plugin chooses per request.
//
//   - Streamed: the bytes in the response body, as any WebDAV server sends.
//   - File descriptor (Unix only): an open descriptor passed over the
//     socket.  A regular file stays on the open file and serves every later
//     range by positional reads; a pipe or socket is read once, for exactly
//     the length the plugin declared.  Either way the bytes never cross the
//     socket.  See backend_plugin_fd_unix.go.
//   - Delegated: a DelegatedRead naming an https URL, which the origin
//     range-GETs itself.  For a storage service reached over HTTPS, that
//     removes the plugin's decrypt-and-copy and both copies through the
//     socket, leaving the same data path as the httpsv2 backend.  A
//     delegation is kept on the open file and reused for each later range
//     until it expires or the storage refuses it; then the origin asks the
//     plugin for a fresh one, once.  A delegation may instead list the
//     chunks a stored object is split into; then each read is a range GET
//     inside one chunk, and crossing into the next chunk reopens the read
//     through this same path, so reuse and refresh apply per chunk.
//
// A read that can carry a descriptor goes over a connection of its own,
// closed after the response: Go's HTTP client may return a pooled connection
// for reuse before its caller sees the response, so a descriptor arriving on
// a shared connection could not be tied to the right request.
type pluginReader struct {
	delegateClient *http.Client
	socketPath     string
}

// open returns the body to read f from, starting at f.offset, or sets
// f.local and returns a nil body when the plugin passed a regular file.
func (d *pluginReader) open(f *httpsReadFile) (io.ReadCloser, error) {
	if f.delegated != nil {
		if delegationUsable(f.delegated, time.Now()) {
			body, retry, err := d.fetchDelegated(f.ctx, f.delegated, f.offset, f.contentLength)
			if err == nil || !retry {
				return body, err
			}
		}
		f.delegated = nil
	}

	headers := map[string]string{
		"Range":                             fmt.Sprintf("bytes=%d-", f.offset),
		storage_plugin.HeaderDelegateAccept: storage_plugin.DelegateVersion,
	}
	if pluginFDSupported {
		headers[storage_plugin.HeaderFDAccept] = storage_plugin.FDVersion
	}
	req, err := f.fs.newRequest(f.ctx, http.MethodGet, f.fs.upstreamURL(f.name), nil, headers)
	if err != nil {
		return nil, err
	}
	var resp *http.Response
	var fds *fdCollector
	if pluginFDSupported {
		resp, fds, err = roundTripWithFDs(d.socketPath, req)
	} else {
		resp, err = f.fs.httpClient.Do(req)
	}
	if err != nil {
		return nil, upstreamTransportError(http.StatusServiceUnavailable, err)
	}
	if storage_plugin.IsFD(resp) {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("storage plugin passed a file descriptor with status %d", resp.StatusCode)
		}
		return acceptPluginFD(f, resp, fds)
	}
	if resp.StatusCode == http.StatusConflict && resp.Header.Get(archive.LocalityHeader) != "" {
		// An archive plugin refused to read an object that went
		// nearline after the origin opened it.
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %w", f.name, archive.ErrNearline)
	}
	if !storage_plugin.IsDelegation(resp) {
		if err := checkRangeResponse(resp, f.offset); err != nil {
			resp.Body.Close()
			return nil, err
		}
		return resp.Body, nil
	}

	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("storage plugin sent a delegation with status %d", resp.StatusCode)
	}
	var target storage_plugin.DelegatedRead
	dec := json.NewDecoder(io.LimitReader(resp.Body, storage_plugin.MaxDelegationSize))
	if err := dec.Decode(&target); err != nil {
		return nil, fmt.Errorf("storage plugin sent an unreadable delegation: %w", err)
	}
	if err := target.Validate(); err != nil {
		return nil, fmt.Errorf("storage plugin sent an unusable delegation: %w", err)
	}
	if size := target.Size(); size >= 0 && size != f.contentLength {
		return nil, fmt.Errorf("storage plugin's delegation covers %d bytes of an object that lists as %d", size, f.contentLength)
	}
	body, _, err := d.fetchDelegated(f.ctx, &target, f.offset, f.contentLength)
	if err != nil {
		return nil, err
	}
	f.delegated = &target
	return body, nil
}

// delegationUsable reports whether target may still be reused at now.
func delegationUsable(target *storage_plugin.DelegatedRead, now time.Time) bool {
	return target.Expires.IsZero() || now.Before(target.Expires.Add(-delegationExpirySkew))
}

// fetchDelegated GETs target from offset.  retry reports whether a fresh delegation
// might succeed where this one failed: the storage refused the credentials,
// or no longer has the object at that URL.
//
// Nothing from the client's request is forwarded: the storage service sees
// only what the plugin put in the delegation.
//
// size is the object's size as the plugin lists it, or -1 if unknown.  The
// answer is checked against it, because a storage service may answer an
// error with a 200 and a short text body that would otherwise be served as
// the object's first bytes.
func (d *pluginReader) fetchDelegated(ctx context.Context, target *storage_plugin.DelegatedRead, offset, size int64) (body io.ReadCloser, retry bool, err error) {
	targetURL, targetOffset := target.URL, offset
	var chunk *storage_plugin.DelegatedChunk
	var lastChunk bool
	if len(target.Chunks) > 0 {
		i, ok := findChunk(target.Chunks, offset)
		if !ok {
			if offset == target.Size() {
				return http.NoBody, false, nil
			}
			return nil, false, fmt.Errorf("delegated read at offset %d is past the end of a %d-byte object", offset, target.Size())
		}
		chunk = &target.Chunks[i]
		lastChunk = i == len(target.Chunks)-1
		targetURL, targetOffset = chunk.URL, chunk.Start+(offset-chunk.Offset)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false, err
	}
	for k, v := range target.Header {
		req.Header.Set(k, v)
	}
	if chunk != nil {
		for k, v := range chunk.Header {
			req.Header.Set(k, v)
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", targetOffset, chunk.Start+chunk.Length-1))
	} else {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", targetOffset))
	}
	resp, err := d.delegateClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("delegated read failed: %w", err)
	}
	if err := checkRangeResponse(resp, targetOffset); err != nil {
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
			retry = true
		}
		return nil, retry, fmt.Errorf("delegated read: %w", err)
	}
	// A chunk's target may be larger than the chunk, so only the object as
	// a whole has a size to check against.
	wantTotal := size
	if chunk != nil {
		wantTotal = -1
	}
	if err := checkDelegatedRange(resp, targetOffset, wantTotal); err != nil {
		resp.Body.Close()
		return nil, false, err
	}
	if chunk == nil {
		return resp.Body, false, nil
	}
	return &chunkBody{
		body:      resp.Body,
		remaining: chunk.Length - (offset - chunk.Offset),
		last:      lastChunk,
	}, false, nil
}

// checkDelegatedRange checks that a delegated read's answer holds the bytes
// asked for: a 206 must start at offset and, when wantTotal is known, report
// it as the target's size; a 200 must be wantTotal bytes long.
func checkDelegatedRange(resp *http.Response, offset, wantTotal int64) error {
	if resp.StatusCode == http.StatusOK {
		if wantTotal >= 0 && resp.ContentLength >= 0 && resp.ContentLength != wantTotal {
			return fmt.Errorf("delegated read returned %d bytes for a %d-byte object", resp.ContentLength, wantTotal)
		}
		return nil
	}
	cr := resp.Header.Get("Content-Range")
	var start, end int64
	var total string
	if _, err := fmt.Sscanf(cr, "bytes %d-%d/%s", &start, &end, &total); err != nil {
		return fmt.Errorf("delegated read answered 206 with an unusable Content-Range %q", cr)
	}
	if start != offset {
		return fmt.Errorf("delegated read returned bytes from %d for a read from %d", start, offset)
	}
	if wantTotal >= 0 && total != "*" && total != strconv.FormatInt(wantTotal, 10) {
		return fmt.Errorf("delegated read's target holds %s bytes, but the object lists as %d", total, wantTotal)
	}
	return nil
}

// findChunk returns the index of the chunk holding object byte offset.
func findChunk(chunks []storage_plugin.DelegatedChunk, offset int64) (int, bool) {
	i := sort.Search(len(chunks), func(i int) bool { return chunks[i].Offset+chunks[i].Length > offset })
	return i, i < len(chunks) && chunks[i].Offset <= offset
}

// errChunkEnd is returned with the last bytes of a chunk that is not the
// object's last.  httpsReadFile.Read then closes the chunk's body and opens
// the next read at the new offset, through pluginReader.open, so the next
// chunk gets the same reuse and refresh rules as the first.
var errChunkEnd = errors.New("end of delegated chunk")

// chunkBody reads exactly one chunk's remaining bytes from a target's
// response, ignoring anything the target sends past the chunk's end.
type chunkBody struct {
	body      io.ReadCloser
	remaining int64
	last      bool
}

func (c *chunkBody) Read(p []byte) (int, error) {
	if c.remaining == 0 {
		return 0, c.endErr()
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.body.Read(p)
	c.remaining -= int64(n)
	if errors.Is(err, io.EOF) {
		if c.remaining > 0 {
			return n, fmt.Errorf("delegated chunk ended %d bytes early: %w", c.remaining, io.ErrUnexpectedEOF)
		}
		err = nil
	}
	if err == nil && c.remaining == 0 {
		err = c.endErr()
	}
	return n, err
}

func (c *chunkBody) endErr() error {
	if c.last {
		return io.EOF
	}
	return errChunkEnd
}

func (c *chunkBody) Close() error { return c.body.Close() }
