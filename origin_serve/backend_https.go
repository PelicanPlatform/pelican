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
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	gowebdav "github.com/studio-b12/gowebdav"
	"golang.org/x/net/webdav"
	"golang.org/x/oauth2"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/utils"
)

// ---------------------------------------------------------------------------
// HTTPSTokenMode controls how the backend authenticates to the upstream server.
// ---------------------------------------------------------------------------

type HTTPSTokenMode int

const (
	// HTTPSTokenNone — no token is sent to the backend.
	HTTPSTokenNone HTTPSTokenMode = iota
	// HTTPSTokenStatic — a static bearer token read from a file is sent.
	HTTPSTokenStatic
	// HTTPSTokenPassthrough — the client-supplied token is forwarded.
	HTTPSTokenPassthrough
	// HTTPSTokenOAuth2 — an access token is taken from an OAuth2 token source.
	HTTPSTokenOAuth2
)

// ---------------------------------------------------------------------------
// BackendMode — whether the upstream speaks WebDAV or plain HTTP.
// Determined by an OPTIONS probe at startup.
// ---------------------------------------------------------------------------

type BackendMode int

const (
	BackendModeUnknown BackendMode = iota
	BackendModeWebDAV
	BackendModeHTTP
)

// ---------------------------------------------------------------------------
// httpsBackend — OriginBackend for HTTPS/WebDAV upstream storage
// ---------------------------------------------------------------------------

type httpsBackend struct {
	fs *httpsFileSystem
}

// HTTPSBackendOptions groups the parameters needed to construct an HTTPS backend.
type HTTPSBackendOptions struct {
	ServiceURL    string
	StoragePrefix string
	TokenMode     HTTPSTokenMode
	// For static tokens:
	StaticTokenFile string
	// For OAuth2 tokens: where each request's access token comes from.  The
	// source is responsible for refreshing the token; it may be nil when the
	// token is supplied later with SetOAuth2Token.
	OAuth2TokenSource oauth2.TokenSource
	// EnableAutoMkdir, when true, causes PUT operations to automatically
	// create missing parent directories via WebDAV MKCOL before retrying.
	EnableAutoMkdir bool
}

// ErrNotSupported is returned when an operation is not supported by the
// backend (e.g. Mkdir on a plain HTTP server).  Callers can test for this
// with errors.Is(err, ErrNotSupported).
var ErrNotSupported = errors.New("operation not supported by backend")

func newHTTPSBackend(opts HTTPSBackendOptions) *httpsBackend {
	fs := &httpsFileSystem{
		serviceURL:      strings.TrimSuffix(opts.ServiceURL, "/"),
		storagePrefix:   opts.StoragePrefix,
		tokenMode:       opts.TokenMode,
		staticTokenFile: opts.StaticTokenFile,
		httpClient:      &http.Client{Transport: config.GetTransport()},
		enableAutoMkdir: opts.EnableAutoMkdir,
		oauth2Source:    opts.OAuth2TokenSource,
	}
	return &httpsBackend{fs: fs}
}

// CheckAvailability probes the upstream to determine whether it speaks WebDAV or
// plain HTTP by issuing an OPTIONS request and inspecting the Allow / DAV headers.
func (b *httpsBackend) CheckAvailability() error {
	return b.fs.probeBackendMode()
}

func (b *httpsBackend) FileSystem() webdav.FileSystem { return b.fs }
func (b *httpsBackend) Checksummer() server_utils.OriginChecksummer {
	return nil // Remote HTTPS backends don't support local checksums
}

// SetOAuth2Token makes tok the access token sent upstream, for a caller that
// refreshes the token itself (the Globus backend).  A nil tok leaves the
// backend with no token, so its requests fail.
func (b *httpsBackend) SetOAuth2Token(tok *oauth2.Token) {
	if b.fs != nil {
		b.fs.oauthMu.Lock()
		defer b.fs.oauthMu.Unlock()
		if tok == nil {
			b.fs.oauth2Source = nil
		} else {
			b.fs.oauth2Source = oauth2.StaticTokenSource(tok)
		}
	}
}

// SetServiceURL updates the upstream service URL at runtime.
// This is used by the Globus backend which discovers the collection
// HTTPS endpoint after initial construction.
func (b *httpsBackend) SetServiceURL(u string) {
	if b.fs != nil {
		b.fs.serviceURL = strings.TrimSuffix(u, "/")
		// Reset detected mode so it will be re-probed on next request
		b.fs.backendMode = BackendModeUnknown
	}
}

// BackendMode returns the detected mode (WebDAV or HTTP).
func (b *httpsBackend) BackendMode() BackendMode {
	return b.fs.backendMode
}

// ---------------------------------------------------------------------------
// httpsFileSystem — implements webdav.FileSystem backed by an upstream HTTPS server.
// When the backend supports WebDAV, directory operations use the gowebdav library.
// When it is plain HTTP, we fall back to simple verbs (GET, PUT, DELETE, HEAD).
// ---------------------------------------------------------------------------

type httpsFileSystem struct {
	serviceURL      string
	storagePrefix   string
	tokenMode       HTTPSTokenMode
	staticTokenFile string
	backendMode     BackendMode

	// OAuth2 token management
	oauth2Source oauth2.TokenSource
	oauthMu      sync.Mutex // protects oauth2Source

	httpClient *http.Client

	// enableAutoMkdir, when true, causes PUT operations to automatically
	// create missing parent directories on the upstream server.
	enableAutoMkdir bool

	// pluginReads, when set, opens reads the way a storage plugin allows:
	// the plugin may answer with a file descriptor or a pointer to the
	// bytes instead of the bytes themselves.  See backend_plugin.go.
	pluginReads *pluginReader

	// unreachableStatus is what a client is told when a request gets no
	// answer from the upstream server at all; 0 means 502 Bad Gateway.
	unreachableStatus int
}

// probeBackendMode issues an OPTIONS request against the upstream root and
// inspects the Allow and DAV headers to decide between WebDAV and plain HTTP.
func (fs *httpsFileSystem) probeBackendMode() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resp, err := fs.doRequest(ctx, "OPTIONS", fs.serviceURL+"/", nil, nil)
	if err != nil {
		// If OPTIONS fails outright, assume plain HTTP.
		fs.backendMode = BackendModeHTTP
		log.Infof("HTTPS backend at %s: OPTIONS probe failed (%v); assuming plain HTTP", fs.serviceURL, err)
		return nil
	}
	defer resp.Body.Close()

	fs.backendMode = backendModeFromOptions(resp)
	if fs.backendMode == BackendModeWebDAV {
		log.Infof("HTTPS backend at %s detected as WebDAV (Allow=%q, DAV=%q)", fs.serviceURL, resp.Header.Get("Allow"), resp.Header.Get("DAV"))
	} else {
		log.Infof("HTTPS backend at %s detected as plain HTTP (Allow=%q)", fs.serviceURL, resp.Header.Get("Allow"))
	}
	return nil
}

// backendModeFromOptions reads an OPTIONS response's Allow and DAV headers.
func backendModeFromOptions(resp *http.Response) BackendMode {
	if strings.Contains(resp.Header.Get("Allow"), "PROPFIND") || resp.Header.Get("DAV") != "" {
		return BackendModeWebDAV
	}
	return BackendModeHTTP
}

// davPath constructs the path that the gowebdav client expects (relative to the
// service URL root). It prepends the configured storagePrefix.
func (fs *httpsFileSystem) davPath(name string) string {
	// Clean the path as defense-in-depth against traversal attacks.
	name = path.Clean("/" + name)
	name = strings.TrimPrefix(name, "/")
	prefix := strings.TrimPrefix(fs.storagePrefix, "/")
	if prefix != "" {
		return "/" + prefix + "/" + name
	}
	return "/" + name
}

// getDavClient returns a gowebdav.Client configured with the appropriate bearer
// token for the current request context.  The simpleBearerAuth captures a
// reference to the httpsFileSystem so that every HTTP request made through
// this client calls getToken() afresh — this ensures tokens that expire
// mid-transfer are transparently renewed for long-lived clients.
func (fs *httpsFileSystem) getDavClient(ctx context.Context) *gowebdav.Client {
	auth := &simpleBearerAuth{tokenFunc: func() (string, error) { return fs.getToken(ctx) }}
	client := gowebdav.NewAuthClient(fs.serviceURL, auth)
	if fs.httpClient.Transport != nil {
		client.SetTransport(fs.httpClient.Transport)
	}
	return client
}

// upstreamURL returns the full URL for the given path on the upstream server.
func (fs *httpsFileSystem) upstreamURL(name string) string {
	// Clean the path as defense-in-depth against traversal attacks.
	name = path.Clean("/" + name)
	name = strings.TrimPrefix(name, "/")
	prefix := strings.TrimPrefix(fs.storagePrefix, "/")
	if prefix != "" {
		return fs.serviceURL + "/" + prefix + "/" + name
	}
	return fs.serviceURL + "/" + name
}

// errNoUpstreamToken reports that the backend is configured to send a token
// upstream but has none to send.  The request is not made: sending it without
// a token would turn a credential problem into an access-denied or
// not-found answer from the upstream server.
type errNoUpstreamToken struct {
	reason string
}

func (e *errNoUpstreamToken) Error() string {
	return "no token for the upstream storage: " + e.reason
}

func (e *errNoUpstreamToken) HTTPStatusCode() int { return http.StatusServiceUnavailable }

// getToken returns the bearer token to use for the upstream request.  An
// empty token with a nil error means the request goes without one, which
// only happens when the backend sends no token, or forwards the client's and
// the client sent none.  A backend configured with credentials of its own
// returns an error when it cannot produce a token.
func (fs *httpsFileSystem) getToken(ctx context.Context) (string, error) {
	switch fs.tokenMode {
	case HTTPSTokenStatic:
		return fs.readStaticToken()
	case HTTPSTokenPassthrough:
		return tokenFromContext(ctx), nil
	case HTTPSTokenOAuth2:
		return fs.getOAuth2Token()
	default:
		return "", nil
	}
}

func (fs *httpsFileSystem) readStaticToken() (string, error) {
	data, err := os.ReadFile(fs.staticTokenFile)
	if err != nil {
		return "", &errNoUpstreamToken{reason: fmt.Sprintf("failed to read the token file: %v", err)}
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", &errNoUpstreamToken{reason: fmt.Sprintf("the token file %s is empty", fs.staticTokenFile)}
	}
	return tok, nil
}

func (fs *httpsFileSystem) getOAuth2Token() (string, error) {
	fs.oauthMu.Lock()
	ts := fs.oauth2Source
	fs.oauthMu.Unlock()

	if ts == nil {
		return "", &errNoUpstreamToken{reason: "no OAuth2 token has been provided"}
	}
	tok, err := ts.Token()
	if err != nil {
		return "", &errNoUpstreamToken{reason: fmt.Sprintf("failed to obtain an OAuth2 token: %v", err)}
	}
	if tok.AccessToken == "" {
		return "", &errNoUpstreamToken{reason: "the OAuth2 token is empty"}
	}
	return tok.AccessToken, nil
}

// doRequest creates and executes an HTTP request to the upstream server.
// A request that gets no answer fails with an upstreamStatusError, so a
// client is not told the object does not exist.
func (fs *httpsFileSystem) doRequest(ctx context.Context, method, urlStr string, body io.Reader, extraHeaders map[string]string) (*http.Response, error) {
	req, err := fs.newRequest(ctx, method, urlStr, body, extraHeaders)
	if err != nil {
		return nil, err
	}
	resp, err := fs.httpClient.Do(req)
	if err != nil {
		status := fs.unreachableStatus
		if status == 0 {
			status = http.StatusBadGateway
		}
		return nil, upstreamTransportError(status, err)
	}
	return resp, nil
}

// newRequest builds a request to the upstream server with the backend's
// credentials and the client's forwarded Pelican headers.
func (fs *httpsFileSystem) newRequest(ctx context.Context, method, urlStr string, body io.Reader, extraHeaders map[string]string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, urlStr, body)
	if err != nil {
		return nil, err
	}
	token, err := fs.getToken(ctx)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if ph := server_utils.PelicanHeadersFromContext(ctx); ph != nil {
		if ph.JobId != "" {
			req.Header.Set("X-Pelican-JobId", ph.JobId)
		}
		if ph.Timeout != "" {
			req.Header.Set("X-Pelican-Timeout", ph.Timeout)
		}
	}
	return req, nil
}

// ---------------------------------------------------------------------------
// webdav.FileSystem method implementations
// ---------------------------------------------------------------------------

// Mkdir implements webdav.FileSystem.
func (fs *httpsFileSystem) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	if fs.backendMode == BackendModeWebDAV {
		client := fs.getDavClient(ctx)
		return client.Mkdir(fs.davPath(name), perm)
	}
	return fmt.Errorf("mkdir: %w", ErrNotSupported)
}

// ensureParentDirs recursively creates parent directories for the given file
// path.  It walks up from the deepest parent toward the root until it finds an
// existing directory, then creates the missing directories back down the path.
//
// This mirrors the approach used by the xrootd-s3-http Globus plugin: probe
// from deepest parent upward (via Stat) until we find one that exists, then
// mkdir each missing component going back down.  EEXIST is tolerated to
// handle concurrent writers that may create the same directory between our
// Stat and Mkdir calls.
func (fs *httpsFileSystem) ensureParentDirs(ctx context.Context, name string) error {
	if fs.backendMode != BackendModeWebDAV {
		return fmt.Errorf("auto-mkdir requires WebDAV backend")
	}

	// Build all parent prefixes.  For "/a/b/c/file.txt" we get ["/a", "/a/b", "/a/b/c"].
	dir := path.Dir(name)
	if dir == "." || dir == "/" || dir == "" {
		return nil // no parent directories to create
	}

	var prefixes []string
	for cur := dir; cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
		prefixes = append(prefixes, cur)
	}
	if len(prefixes) == 0 {
		return nil
	}

	// prefixes is deepest-first: ["/a/b/c", "/a/b", "/a"].
	// Walk from deepest toward root to find the first existing directory.
	firstMissingIdx := 0
	for i := 0; i < len(prefixes); i++ {
		_, err := fs.Stat(ctx, prefixes[i])
		if err == nil {
			// This prefix exists; everything deeper needs to be created.
			firstMissingIdx = i
			break
		}
		if i == len(prefixes)-1 {
			// Even the shallowest prefix doesn't exist; create everything.
			firstMissingIdx = len(prefixes)
		}
	}

	// Create from shallowest missing toward deepest.
	for i := firstMissingIdx - 1; i >= 0; i-- {
		var lastErr error
		for attempt := 0; attempt < 5; attempt++ {
			lastErr = fs.Mkdir(ctx, prefixes[i], 0755)
			if lastErr == nil {
				break
			}
			// Tolerate "already exists" (405 Method Not Allowed in WebDAV) in
			// case a concurrent writer created the directory between our Stat
			// and Mkdir calls.
			if gowebdav.IsErrCode(lastErr, http.StatusMethodNotAllowed) {
				lastErr = nil
				break
			}
			// A 423 Locked response means a concurrent MKCOL is in progress
			// on the same resource.  Retry after a short backoff; the lock
			// will be released once the other writer finishes.
			if gowebdav.IsErrCode(lastErr, http.StatusLocked) {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(100 * time.Millisecond * time.Duration(attempt+1)):
				}
				continue
			}
			// Any other error is fatal.
			return fmt.Errorf("failed to create directory %q: %w", prefixes[i], lastErr)
		}
		if lastErr != nil {
			return fmt.Errorf("failed to create directory %q after retries: %w", prefixes[i], lastErr)
		}
	}

	return nil
}

// OpenFile implements webdav.FileSystem.
func (fs *httpsFileSystem) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	// A write streams its data to the upstream in a PUT that the first
	// Write (or Close, for an empty object) starts and Close finishes; see
	// httpsWriteFile.  O_RDWR alone
	// is not a write: see utils.OpenReplacesObject.
	if utils.OpenReplacesObject(flag) {
		f := newHTTPSWriteFile(ctx, fs, name)
		// webdav's handlePut closes the file even when the request body
		// broke off, and a clean Close would end the upstream upload early
		// but well-formed, so the upstream would install the partial object.
		// Let the handler's guard abort the upload instead.
		if guard := writeGuardFromCtx(ctx); guard != nil {
			guard.register(f)
		}
		return f, nil
	}

	// In WebDAV mode, check whether the path is a directory first.
	if fs.backendMode == BackendModeWebDAV {
		client := fs.getDavClient(ctx)
		davP := fs.davPath(name)
		info, err := client.Stat(davP)
		if err == nil && info.IsDir() {
			children, dirErr := client.ReadDir(davP)
			if dirErr != nil {
				return nil, davError(dirErr)
			}
			return &httpsReadDirFile{name: name, entries: children}, nil
		}
		if err != nil && gowebdav.IsErrNotFound(err) {
			return nil, os.ErrNotExist
		}
		// Regular file — we already have size & mod-time from the Stat above,
		// so skip the HEAD request and return a lazy-read file directly.
		if err == nil {
			etag := davETag(info)
			return &httpsReadFile{
				name:          name,
				fs:            fs,
				ctx:           ctx,
				contentLength: info.Size(),
				lastModified:  info.ModTime(),
				etag:          etag,
			}, nil
		}
		// Stat failed for a non-404 reason — fall through to HEAD, whose
		// answer says why with headers gowebdav does not keep, such as
		// Retry-After.
	}

	urlStr := fs.upstreamURL(name)

	// Use HEAD to discover the file's size and last-modified time without
	// downloading the body.  The actual bytes are fetched lazily (possibly
	// with a Range header) on the first Read call.
	resp, err := fs.doRequest(ctx, http.MethodHead, urlStr, nil, nil)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return nil, upstreamResponseError(resp, "https head")
	}

	return &httpsReadFile{
		name:          name,
		fs:            fs,
		ctx:           ctx,
		contentLength: resp.ContentLength,
		lastModified:  parseHTTPDate(resp.Header.Get("Last-Modified")),
		etag:          resp.Header.Get("ETag"),
	}, nil
}

// RemoveAll implements webdav.FileSystem.
func (fs *httpsFileSystem) RemoveAll(ctx context.Context, name string) error {
	if fs.backendMode == BackendModeWebDAV {
		client := fs.getDavClient(ctx)
		return client.RemoveAll(fs.davPath(name))
	}
	// HTTP-only: plain DELETE.
	urlStr := fs.upstreamURL(name)
	resp, err := fs.doRequest(ctx, http.MethodDelete, urlStr, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("https delete failed with status %d", resp.StatusCode)
}

// Rename implements webdav.FileSystem.
func (fs *httpsFileSystem) Rename(ctx context.Context, oldName, newName string) error {
	if fs.backendMode == BackendModeWebDAV {
		client := fs.getDavClient(ctx)
		return client.Rename(fs.davPath(oldName), fs.davPath(newName), true)
	}
	return fmt.Errorf("rename: %w", ErrNotSupported)
}

// Stat implements webdav.FileSystem.
func (fs *httpsFileSystem) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if fs.backendMode == BackendModeWebDAV {
		client := fs.getDavClient(ctx)
		info, err := client.Stat(fs.davPath(name))
		if err == nil {
			if info.IsDir() {
				return info, nil
			}
			// Carry the server's entity tag as the files OpenFile opens do,
			// so that a stat says what a client is given (see
			// clientEntityTag).
			return davFileInfo{FileInfo: info, etag: davETag(info)}, nil
		}
		if gowebdav.IsErrNotFound(err) {
			return nil, os.ErrNotExist
		}
		// Failed for another reason: fall through to HEAD, as OpenFile
		// does, whose answer says why with headers gowebdav does not keep,
		// such as Retry-After.
	}

	// HTTP-only: use HEAD.
	urlStr := fs.upstreamURL(name)
	resp, err := fs.doRequest(ctx, http.MethodHead, urlStr, nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return nil, upstreamResponseError(resp, "https head")
	}

	return &httpsFileInfo{
		name:         path.Base(name),
		size:         resp.ContentLength,
		modTime:      parseHTTPDate(resp.Header.Get("Last-Modified")),
		isDir:        false,
		etag:         resp.Header.Get("ETag"),
		cacheControl: resp.Header.Get("Cache-Control"),
	}, nil
}

// ShowsEntityTag implements versionRangeReader.  In either mode the files
// it opens carry the server's entity tag as a webdav.ETager (see
// httpsFileInfo.ETag): in plain-HTTP mode from the HEAD response, in WebDAV
// mode from the PROPFIND.
func (fs *httpsFileSystem) ShowsEntityTag() bool { return true }

// ReadVersionRange implements versionRangeReader: it writes bytes start
// through end of version etag of name to w, with a ranged GET conditional on
// the entity tag.  Unlike httpsReadFile it insists on getting what it asked
// for: a server that ignores the Range header answers 200 with the object
// from its first byte, which is only the requested bytes when the range
// starts there.
func (fs *httpsFileSystem) ReadVersionRange(ctx context.Context, name string, w io.Writer, start, end int64, etag string) error {
	quoted := etag
	if !strings.HasPrefix(quoted, `"`) {
		// gowebdav reports a PROPFIND getetag without its quotes.
		quoted = `"` + quoted + `"`
	}
	resp, err := fs.doRequest(ctx, http.MethodGet, fs.upstreamURL(name), nil, map[string]string{
		"Range":    fmt.Sprintf("bytes=%d-%d", start, end),
		"If-Match": quoted,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		var gotStart int64
		if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-", &gotStart); err != nil || gotStart != start {
			return fmt.Errorf("https range get of %s returned Content-Range %q for bytes %d-%d",
				name, resp.Header.Get("Content-Range"), start, end)
		}
	case http.StatusOK:
		if start != 0 {
			return fmt.Errorf("https range get of %s: the server ignored the range", name)
		}
	case http.StatusPreconditionFailed, http.StatusNotFound:
		return fmt.Errorf("https range get of %s: %w", name, local_cache.ErrSourceVersionChanged)
	default:
		return upstreamResponseError(resp, "https range get of "+name)
	}
	// A server that does not evaluate If-Match still says which version
	// it sent.
	if got := strings.Trim(resp.Header.Get("ETag"), `"`); got != "" && got != strings.Trim(etag, `"`) {
		return fmt.Errorf("https range get of %s: %w", name, local_cache.ErrSourceVersionChanged)
	}
	_, err = io.CopyN(w, resp.Body, end-start+1)
	return err
}

// ---------------------------------------------------------------------------
// Token passthrough context key
// ---------------------------------------------------------------------------

type clientTokenKey struct{}

// WithClientToken stores the client's bearer token in the context
// so that the HTTPS backend can forward it to the upstream server.
func WithClientToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, clientTokenKey{}, token)
}

func tokenFromContext(ctx context.Context) string {
	if tok, ok := ctx.Value(clientTokenKey{}).(string); ok {
		return tok
	}
	return ""
}

// ---------------------------------------------------------------------------
// simpleBearerAuth — implements gowebdav.Authorizer using a token-getter
// function.  The function is called for every HTTP request so that expired
// tokens are transparently refreshed without recreating the gowebdav.Client.
// ---------------------------------------------------------------------------

type simpleBearerAuth struct {
	tokenFunc func() (string, error)
}

type simpleBearerAuthenticator struct {
	tokenFunc func() (string, error)
}

func (a *simpleBearerAuth) NewAuthenticator(body io.Reader) (gowebdav.Authenticator, io.Reader) {
	return &simpleBearerAuthenticator{tokenFunc: a.tokenFunc}, body
}

func (a *simpleBearerAuth) AddAuthenticator(_ string, _ gowebdav.AuthFactory) {}

func (auth *simpleBearerAuthenticator) Authorize(_ *http.Client, rq *http.Request, _ string) error {
	tok, err := auth.tokenFunc()
	if err != nil {
		return err
	}
	if tok != "" {
		rq.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

func (auth *simpleBearerAuthenticator) Verify(_ *http.Client, _ *http.Response, _ string) (bool, error) {
	return false, nil
}

func (auth *simpleBearerAuthenticator) Close() error { return nil }

func (auth *simpleBearerAuthenticator) Clone() gowebdav.Authenticator {
	return &simpleBearerAuthenticator{tokenFunc: auth.tokenFunc}
}

// ---------------------------------------------------------------------------
// httpsFileInfo — implements os.FileInfo (used only in HTTP-only mode).
// In WebDAV mode the gowebdav library returns its own FileInfo.
// ---------------------------------------------------------------------------

// HTTPSFileSysInfo carries optional metadata (e.g. ETag) from an upstream
// HTTPS/WebDAV server.  Returned by httpsFileInfo.Sys() when populated.
type HTTPSFileSysInfo struct {
	ETag string
	// CacheControl is the upstream response's Cache-Control header, if any
	// (only available in HTTP-only mode; WebDAV PROPFIND does not carry it).
	CacheControl string
}

type httpsFileInfo struct {
	name         string
	size         int64
	modTime      time.Time
	isDir        bool
	etag         string
	cacheControl string
}

func (fi *httpsFileInfo) Name() string      { return fi.name }
func (fi *httpsFileInfo) Size() int64       { return fi.size }
func (fi *httpsFileInfo) Mode() os.FileMode { return 0644 }
func (fi *httpsFileInfo) ModTime() time.Time {
	if fi.modTime.IsZero() {
		return time.Now()
	}
	return fi.modTime
}
func (fi *httpsFileInfo) IsDir() bool { return fi.isDir }
func (fi *httpsFileInfo) Sys() interface{} {
	if fi.etag != "" || fi.cacheControl != "" {
		return &HTTPSFileSysInfo{ETag: fi.etag, CacheControl: fi.cacheControl}
	}
	return nil
}

// ETag implements the webdav.ETager interface so that the webdav handler
// can set the ETag response header from the upstream server's value.
func (fi *httpsFileInfo) ETag(_ context.Context) (string, error) {
	if fi.etag != "" {
		return fi.etag, nil
	}
	// Return ErrNotImplemented so the webdav handler falls back to its
	// default ETag computation (modtime + size).
	return "", webdav.ErrNotImplemented
}

// davETag returns the entity tag a WebDAV server reported for a file, if
// any; gowebdav's FileInfo carries it.
func davETag(info os.FileInfo) string {
	if gf, ok := info.(interface{ ETag() string }); ok {
		return gf.ETag()
	}
	return ""
}

// davFileInfo is a file's information, as a WebDAV server reported it, with
// its entity tag shown to clients as httpsFileInfo shows it.
type davFileInfo struct {
	os.FileInfo
	etag string
}

// ETag implements webdav.ETager; see httpsFileInfo.ETag.
func (fi davFileInfo) ETag(_ context.Context) (string, error) {
	if fi.etag != "" {
		return fi.etag, nil
	}
	return "", webdav.ErrNotImplemented
}

// ---------------------------------------------------------------------------
// httpsReadFile — read-only file backed by an HTTPS upstream.
// Seek is real: it records the desired offset and lazily opens a Range GET
// on the next Read call.  This means only the requested byte range is fetched
// from the upstream server, which is critical for multi-gigabyte files.
// ---------------------------------------------------------------------------

type httpsReadFile struct {
	name          string
	fs            *httpsFileSystem
	ctx           context.Context
	contentLength int64
	lastModified  time.Time
	etag          string

	offset int64         // logical cursor position
	body   io.ReadCloser // current upstream body (nil until first Read after Seek)

	// bodyPos is the object offset of body's next byte.  Seek moves only
	// offset; Read reconciles the two, so a seek that is undone before the
	// next Read (http.ServeContent seeks to the end to learn the size, then
	// back) costs nothing.
	bodyPos int64
	// head holds the first bytes of a body opened at offset 0, up to
	// rewindLimit.  http.ServeContent reads the first 512 bytes to guess a
	// content type and then seeks back to 0; serving that re-read from
	// head keeps it from costing a second upstream request, or, for a
	// stream a plugin passed, a second run of whatever produces it.
	head []byte

	// delegated is the plugin's answer to the last read of this file that
	// it delegated, reused for later ranges; see pluginReader.
	delegated *storage_plugin.DelegatedRead

	// local is a regular file a storage plugin passed for this object.
	// Once set, every read is served from it at the file's own offsets,
	// and seeks never go back to the plugin.
	local *os.File
}

// rewindLimit is how much of the start of an object a read keeps for a
// rewind: the 512 bytes http.ServeContent sniffs.
const rewindLimit = 512

func (f *httpsReadFile) Read(p []byte) (int, error) {
	if f.body != nil && f.offset != f.bodyPos {
		if f.offset < f.bodyPos && f.bodyPos == int64(len(f.head)) {
			// A seek back into the kept start of the body.
			n := copy(p, f.head[f.offset:f.bodyPos])
			f.offset += int64(n)
			return n, nil
		}
		// Anywhere else needs a fresh Range GET at the new offset.
		f.body.Close()
		f.body = nil
	}
	for {
		if f.local == nil && f.body == nil {
			var body io.ReadCloser
			var err error
			if f.fs.pluginReads != nil {
				// May set f.local instead of returning a body.
				body, err = f.fs.pluginReads.open(f)
			} else {
				body, err = f.openUpstream()
			}
			if err != nil {
				return 0, err
			}
			f.body = body
			f.bodyPos = f.offset
			f.head = f.head[:0]
		}
		if f.local != nil {
			n, err := f.local.ReadAt(p, f.offset)
			f.offset += int64(n)
			return n, err
		}
		n, err := f.body.Read(p)
		if f.bodyPos == int64(len(f.head)) && len(f.head) < rewindLimit {
			// Still within the start of a body opened at offset 0.
			f.head = append(f.head, p[:min(n, rewindLimit-len(f.head))]...)
		}
		f.offset += int64(n)
		f.bodyPos = f.offset
		if !errors.Is(err, errChunkEnd) {
			return n, err
		}
		// A delegated chunk is done; the next read opens the one after it.
		f.body.Close()
		f.body = nil
		if n > 0 {
			return n, nil
		}
	}
}

// openUpstream opens a GET with a Range header starting at the current
// offset.
func (f *httpsReadFile) openUpstream() (io.ReadCloser, error) {
	resp, err := f.fs.doRequest(f.ctx, http.MethodGet, f.fs.upstreamURL(f.name), nil, map[string]string{
		"Range": fmt.Sprintf("bytes=%d-", f.offset),
	})
	if err != nil {
		return nil, err
	}
	if err := checkRangeResponse(resp, f.offset); err != nil {
		resp.Body.Close()
		return nil, err
	}
	return resp.Body, nil
}

// checkRangeResponse accepts a 206 for a "bytes=offset-" request, or a 200
// when the request started at zero, where a server that ignores Range still
// returns the right bytes.  A 200 for a later offset would hand back the
// object from its start, so it is an error.
func checkRangeResponse(resp *http.Response, offset int64) error {
	switch {
	case resp.StatusCode == http.StatusPartialContent:
		return nil
	case resp.StatusCode == http.StatusOK && offset == 0:
		return nil
	case resp.StatusCode == http.StatusOK:
		return fmt.Errorf("upstream ignored the Range header for a read at offset %d", offset)
	}
	return upstreamResponseError(resp, "https range get")
}

func (f *httpsReadFile) Seek(offset int64, whence int) (int64, error) {
	var newOff int64
	switch whence {
	case io.SeekStart:
		newOff = offset
	case io.SeekCurrent:
		newOff = f.offset + offset
	case io.SeekEnd:
		newOff = f.contentLength + offset
	default:
		return 0, fmt.Errorf("httpsReadFile.Seek: invalid whence %d", whence)
	}
	if newOff < 0 {
		return 0, fmt.Errorf("httpsReadFile.Seek: negative position %d", newOff)
	}
	// The next Read decides whether the open body can still serve newOff.
	f.offset = newOff
	return newOff, nil
}

func (f *httpsReadFile) Close() error {
	var err error
	if f.body != nil {
		err = f.body.Close()
		f.body = nil
	}
	if f.local != nil {
		err = errors.Join(err, f.local.Close())
		f.local = nil
	}
	return err
}

func (f *httpsReadFile) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("write not supported on read file")
}

func (f *httpsReadFile) Readdir(_ int) ([]os.FileInfo, error) {
	return nil, fmt.Errorf("readdir not supported on file")
}

func (f *httpsReadFile) Stat() (os.FileInfo, error) {
	return &httpsFileInfo{
		name:    path.Base(f.name),
		size:    f.contentLength,
		modTime: f.lastModified,
		isDir:   false,
		etag:    f.etag,
	}, nil
}

// ---------------------------------------------------------------------------
// httpsWriteFile — write file that streams PUTs to the upstream server.
//
// Bytes flow Write -> io.Pipe -> http.Request.Body -> upstream. We do NOT
// buffer the whole upload in memory anymore; multi-GB writes therefore
// no longer balloon RSS in proportion to the body size.
//
// Lifecycle:
//   - newHTTPSWriteFile only records intent; nothing happens on the wire.
//   - The first Write (or Close, for an empty PUT) triggers ensureStarted,
//     which optionally pre-flights MKCOL for missing parents and then kicks
//     off a goroutine that runs the upstream PUT with the pipe reader as
//     its body. Subsequent Writes feed the pipe.
//   - Close shuts the pipe writer (signaling EOF to the body) and waits
//     for the PUT goroutine to return its status.
//   - AbortWrite, called when the client's body broke off, fails the pipe
//     and cancels the request instead, so the upstream sees a broken upload
//     rather than a short, well-formed one; Close then reports the failure
//     and, if nothing was sent yet, never contacts the upstream.
//
// Auto-mkdir trade-off: the old code retried on 409/404, but with a
// streamed body the request body is already consumed by the time we'd
// know we need to retry. So when auto-mkdir is on for a WebDAV upstream
// we Stat/MKCOL the parents up front and skip the retry path. For
// plain-HTTP upstreams (or auto-mkdir disabled) we just PUT and surface
// whatever status the server returns.
// ---------------------------------------------------------------------------

type httpsWriteFile struct {
	ctx  context.Context
	fs   *httpsFileSystem
	name string

	// startOnce gates the lazy spawn of the PUT goroutine. Subsequent
	// Writes / a single Close all funnel through it.
	startOnce sync.Once
	startErr  error // non-nil if pre-flight (e.g. ensureParentDirs) failed

	// pipeW is the local end the WebDAV handler's bytes are written into;
	// the goroutine consumes the matching reader as the request body.
	// Set under abortMu, which AbortWrite also takes.
	pipeW *io.PipeWriter
	// cancel ends the upstream request; set with pipeW.
	cancel context.CancelFunc
	// putErrCh receives exactly one value: the PUT goroutine's terminal
	// error (or nil on success). Buffered so the goroutine never blocks.
	putErrCh chan error

	// mu guards offset; serializes Stat/Seek against Write.
	mu     sync.Mutex
	offset int64
	closed bool

	// abortMu guards abortErr, pipeW and cancel against AbortWrite.
	abortMu  sync.Mutex
	abortErr error
}

func newHTTPSWriteFile(ctx context.Context, fs *httpsFileSystem, name string) *httpsWriteFile {
	return &httpsWriteFile{ctx: ctx, fs: fs, name: name}
}

// ensureStarted lazily kicks off the upstream PUT. It is safe to call
// repeatedly; only the first call does work. If the pre-flight mkdir
// fails, the cached startErr is returned to every caller.
func (f *httpsWriteFile) ensureStarted() error {
	f.startOnce.Do(func() {
		// When auto-mkdir is on with a WebDAV upstream we cannot rely on
		// the old retry-on-409/404 path -- the streamed body is already
		// consumed by the time we know we need a retry. Pay the Stat
		// cost up front instead. For the common case the parent already
		// exists and Stat short-circuits cheaply.
		if f.fs.enableAutoMkdir && f.fs.backendMode == BackendModeWebDAV {
			if err := f.fs.ensureParentDirs(f.ctx, f.name); err != nil {
				f.startErr = fmt.Errorf("auto-mkdir before HTTPS PUT failed: %w", err)
				return
			}
		}

		f.abortMu.Lock()
		if f.abortErr != nil {
			f.startErr = f.abortErr
			f.abortMu.Unlock()
			return
		}
		pipeR, pipeW := io.Pipe()
		reqCtx, cancel := context.WithCancel(f.ctx)
		f.pipeW = pipeW
		f.cancel = cancel
		f.abortMu.Unlock()
		f.putErrCh = make(chan error, 1)

		urlStr := f.fs.upstreamURL(f.name)
		// reqCtx derives from f.ctx, so it carries the client's token and
		// Pelican headers.
		req, err := f.fs.newRequest(reqCtx, http.MethodPut, urlStr, pipeR, nil)
		if err != nil {
			cancel()
			_ = pipeR.CloseWithError(err)
			f.startErr = err
			return
		}
		// Honor a Content-Length hint from the request context so the wire
		// stays non-chunked when the size is known up front. With no hint
		// we leave ContentLength == -1 and the transport will use chunked
		// transfer-encoding.
		if hint := contentLengthFromCtx(f.ctx); hint >= 0 {
			req.ContentLength = hint
		}

		go func() {
			defer cancel()
			resp, err := f.fs.httpClient.Do(req)
			if err != nil {
				// Wake any blocked Write with the same error so the caller
				// learns about the failure synchronously.
				_ = pipeR.CloseWithError(err)
				f.putErrCh <- err
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			switch resp.StatusCode {
			case http.StatusOK, http.StatusCreated, http.StatusNoContent:
				f.putErrCh <- nil
				return
			}
			log.Debugf("HTTPS PUT to %s response (%d): %s", urlStr, resp.StatusCode, string(body))
			putErr := fmt.Errorf("https put failed with status %d", resp.StatusCode)
			_ = pipeR.CloseWithError(putErr)
			f.putErrCh <- putErr
		}()
	})
	return f.startErr
}

func (f *httpsWriteFile) Write(p []byte) (int, error) {
	if err := f.ensureStarted(); err != nil {
		return 0, err
	}
	n, err := f.pipeW.Write(p)
	if n > 0 {
		f.mu.Lock()
		f.offset += int64(n)
		f.mu.Unlock()
	}
	return n, err
}

func (f *httpsWriteFile) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	f.mu.Unlock()

	// Even an empty PUT (no Write calls) must hit the wire so the upstream
	// observes a zero-byte file -- unless the client's body broke off, in
	// which case ensureStarted refuses to begin. ensureStarted is
	// idempotent.
	if err := f.ensureStarted(); err != nil {
		return err
	}
	if err := f.abortError(); err != nil {
		// AbortWrite has failed the pipe and cancelled the request; wait
		// for the PUT goroutine so it does not outlive the handler. Its
		// error only reports that cancellation; the abort is the cause.
		_ = <-f.putErrCh
		return err
	}
	// Signal EOF to the request body and wait for the PUT goroutine to
	// surface the upstream's status.
	if err := f.pipeW.Close(); err != nil {
		return err
	}
	return <-f.putErrCh
}

// AbortWrite implements writeAborter: the client's body broke off, so the
// upload must not end cleanly. It fails the request body and cancels the
// request, so the upstream sees the upload break rather than a short,
// well-formed body that it would install.
func (f *httpsWriteFile) AbortWrite(err error) {
	f.abortMu.Lock()
	if f.abortErr == nil {
		f.abortErr = err
	}
	pipeW, cancel := f.pipeW, f.cancel
	f.abortMu.Unlock()
	if pipeW != nil {
		_ = pipeW.CloseWithError(err)
	}
	if cancel != nil {
		cancel()
	}
}

func (f *httpsWriteFile) abortError() error {
	f.abortMu.Lock()
	defer f.abortMu.Unlock()
	return f.abortErr
}

func (f *httpsWriteFile) Read(_ []byte) (int, error) {
	return 0, fmt.Errorf("read not supported on write file")
}

// Seek supports only no-op seeks (seeking to the current offset).
// This satisfies callers like the WebDAV handler that seek to the
// current position to determine the write offset.
func (f *httpsWriteFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = f.offset + offset
	case io.SeekEnd:
		// For a write file, "end" is the current write position.
		target = f.offset + offset
	default:
		return 0, fmt.Errorf("httpsWriteFile.Seek: invalid whence %d", whence)
	}
	if target != f.offset {
		return 0, fmt.Errorf("httpsWriteFile.Seek: non-sequential seek not supported")
	}
	return f.offset, nil
}

func (f *httpsWriteFile) Readdir(_ int) ([]os.FileInfo, error) {
	return nil, fmt.Errorf("readdir not supported on write file")
}

func (f *httpsWriteFile) Stat() (os.FileInfo, error) {
	f.mu.Lock()
	n := f.offset
	f.mu.Unlock()
	return &httpsFileInfo{
		name:  path.Base(f.name),
		size:  n,
		isDir: false,
	}, nil
}

// ---------------------------------------------------------------------------
// httpsReadDirFile — directory listing returned from OpenFile for collections.
// ---------------------------------------------------------------------------

type httpsReadDirFile struct {
	name    string
	entries []os.FileInfo
}

func (f *httpsReadDirFile) Read(_ []byte) (int, error) {
	return 0, fmt.Errorf("read not supported on directory")
}

func (f *httpsReadDirFile) Seek(_ int64, _ int) (int64, error) {
	return 0, fmt.Errorf("seek not supported on directory")
}

func (f *httpsReadDirFile) Close() error { return nil }

func (f *httpsReadDirFile) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("write not supported on directory")
}

func (f *httpsReadDirFile) Readdir(count int) ([]os.FileInfo, error) {
	if count <= 0 || count > len(f.entries) {
		result := f.entries
		f.entries = nil
		return result, nil
	}
	result := f.entries[:count]
	f.entries = f.entries[count:]
	return result, nil
}

func (f *httpsReadDirFile) Stat() (os.FileInfo, error) {
	return &httpsFileInfo{
		name:  path.Base(f.name),
		isDir: true,
	}, nil
}
