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
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// spyFileSystem records the paths passed to webdav.FileSystem methods so tests
// can verify which path actually reaches the storage backend.
type spyFileSystem struct {
	mu       sync.Mutex
	lastPath string
}

func (s *spyFileSystem) OpenFile(_ context.Context, name string, _ int, _ os.FileMode) (webdav.File, error) {
	s.mu.Lock()
	s.lastPath = name
	s.mu.Unlock()
	return nil, os.ErrNotExist
}

func (s *spyFileSystem) Stat(_ context.Context, name string) (os.FileInfo, error) {
	s.mu.Lock()
	s.lastPath = name
	s.mu.Unlock()
	return nil, os.ErrNotExist
}

func (s *spyFileSystem) Mkdir(context.Context, string, os.FileMode) error { return os.ErrPermission }
func (s *spyFileSystem) RemoveAll(context.Context, string) error          { return os.ErrPermission }
func (s *spyFileSystem) Rename(context.Context, string, string) error     { return os.ErrPermission }

// spyBackend implements server_utils.OriginBackend backed by a spyFileSystem.
type spyBackend struct {
	fs *spyFileSystem
}

func (b *spyBackend) CheckAvailability() error                    { return nil }
func (b *spyBackend) FileSystem() webdav.FileSystem               { return b.fs }
func (b *spyBackend) Checksummer() server_utils.OriginChecksummer { return nil }

// TestPathTraversal_HasPathPrefix verifies that hasPathPrefix is robust
// against attempts to escape an authorized prefix using ".." sequences.
func TestPathTraversal_HasPathPrefix(t *testing.T) {
	tests := []struct {
		name             string
		requestPath      string
		authorizedPrefix string
		expected         bool
	}{
		// Baseline: normal access within the prefix
		{
			name:             "NormalSubpath",
			requestPath:      "/data/project/file.txt",
			authorizedPrefix: "/data/project",
			expected:         true,
		},
		// Dot-dot that escapes the prefix entirely
		{
			name:             "DotDotEscapesPrefix",
			requestPath:      "/data/project/../../etc/passwd",
			authorizedPrefix: "/data/project",
			expected:         false,
		},
		// Dot-dot that escapes one level above prefix
		{
			name:             "DotDotToSibling",
			requestPath:      "/data/project/../other/secret",
			authorizedPrefix: "/data/project",
			expected:         false,
		},
		// Dot-dot that stays within (normalizes back into) the prefix
		{
			name:             "DotDotStaysWithin",
			requestPath:      "/data/project/sub/../file.txt",
			authorizedPrefix: "/data/project",
			expected:         true,
		},
		// Many dot-dots that would traverse past the root
		{
			name:             "ManyDotDotsPastRoot",
			requestPath:      "/data/project/../../../../../etc/shadow",
			authorizedPrefix: "/data/project",
			expected:         false,
		},
		// Single dot (current dir) should normalize cleanly
		{
			name:             "DotCurrent",
			requestPath:      "/data/project/./file.txt",
			authorizedPrefix: "/data/project",
			expected:         true,
		},
		// Double slashes should normalize
		{
			name:             "DoubleSlash",
			requestPath:      "/data/project//file.txt",
			authorizedPrefix: "/data/project",
			expected:         true,
		},
		// Trailing slash normalization
		{
			name:             "TrailingSlash",
			requestPath:      "/data/project/sub/",
			authorizedPrefix: "/data/project",
			expected:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasPathPrefix(tt.requestPath, tt.authorizedPrefix)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestPathTraversal_DavPath verifies that the HTTPS backend's davPath
// function normalizes path traversal sequences.
func TestPathTraversal_DavPath(t *testing.T) {
	tests := []struct {
		name          string
		storagePrefix string
		inputPath     string
		expected      string
	}{
		{
			name:          "Normal",
			storagePrefix: "/store",
			inputPath:     "/file.txt",
			expected:      "/store/file.txt",
		},
		{
			name:          "DotDotEscapesStorage",
			storagePrefix: "/store",
			inputPath:     "/../../etc/passwd",
			expected:      "/store/etc/passwd",
		},
		{
			name:          "DotDotPartial",
			storagePrefix: "/store",
			inputPath:     "/sub/../other",
			expected:      "/store/other",
		},
		{
			name:          "DotDotWithoutPrefix",
			storagePrefix: "",
			inputPath:     "/foo/../bar",
			expected:      "/bar",
		},
		{
			name:          "DotDotMultiple",
			storagePrefix: "/store",
			inputPath:     "/a/b/../../c",
			expected:      "/store/c",
		},
		{
			name:          "DotOnly",
			storagePrefix: "/store",
			inputPath:     "/./file.txt",
			expected:      "/store/file.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &httpsFileSystem{
				serviceURL:    "https://example.com",
				storagePrefix: tt.storagePrefix,
			}
			result := fs.davPath(tt.inputPath)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestPathTraversal_UpstreamURL verifies that the HTTPS backend's
// upstreamURL function normalizes path traversal.
func TestPathTraversal_UpstreamURL(t *testing.T) {
	tests := []struct {
		name          string
		storagePrefix string
		inputPath     string
		expected      string
	}{
		{
			name:          "Normal",
			storagePrefix: "/store",
			inputPath:     "/file.txt",
			expected:      "https://example.com/store/file.txt",
		},
		{
			name:          "DotDotEscape",
			storagePrefix: "/store",
			inputPath:     "/../../etc/passwd",
			expected:      "https://example.com/store/etc/passwd",
		},
		{
			name:          "NoPrefix_DotDot",
			storagePrefix: "",
			inputPath:     "/foo/../bar",
			expected:      "https://example.com/bar",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &httpsFileSystem{
				serviceURL:    "https://example.com",
				storagePrefix: tt.storagePrefix,
			}
			result := fs.upstreamURL(tt.inputPath)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestPathTraversal_BlobKey verifies that the blob backend's blobKey
// function normalizes path traversal sequences.
func TestPathTraversal_BlobKey(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Normal",
			input:    "/foo/bar",
			expected: "foo/bar",
		},
		{
			name:     "DotDotEscape",
			input:    "/foo/../../etc/passwd",
			expected: "etc/passwd",
		},
		{
			name:     "DotDotPartial",
			input:    "/foo/bar/../baz",
			expected: "foo/baz",
		},
		{
			name:     "Root",
			input:    "/",
			expected: "",
		},
		{
			name:     "DotOnly",
			input:    "/./foo",
			expected: "foo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := blobKey(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestPathTraversal_HandleRequest exercises the real RegisterHandlers /
// handleRequest code path to verify that path.Clean is applied before the
// request reaches the storage backend.  If the path.Clean call in
// handleRequest were removed, the spy filesystem would receive uncleaned
// ".." sequences and the assertions would fail.
func TestPathTraversal_HandleRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// --- set up spy backend ------------------------------------------------
	spy := &spyFileSystem{}
	be := &spyBackend{fs: spy}

	// --- wire package-level state ------------------------------------------
	ResetHandlers()
	t.Cleanup(func() {
		ResetHandlers()
		globalAuthConfig = nil
	})

	backends = map[string]server_utils.OriginBackend{
		"/test": be,
	}
	webdavHandlers = map[string]*webdav.Handler{
		"/test": {
			FileSystem: spy,
			LockSystem: webdav.NewMemLS(),
		},
	}
	exportPrefixMap = map[string]string{
		"/test": "/storage",
	}

	// --- minimal auth config with PublicReads so no token is required ------
	exports := []server_utils.OriginExport{{
		FederationPrefix: "/test",
		StoragePrefix:    "/storage",
		Capabilities:     server_structs.Capabilities{PublicReads: true},
	}}
	ac := &authConfig{}
	ac.exports.Store(&exports)
	globalAuthConfig = ac

	// --- register the real handlers ----------------------------------------
	engine := gin.New()
	require.NoError(t, RegisterHandlers(engine, false, nil))

	// --- test cases --------------------------------------------------------
	tests := []struct {
		name           string
		requestPath    string // sent to the router
		expectedFSPath string // what the spy filesystem should see ("" = not called)
		expectRejected bool   // true if the request should be refused with a 400
	}{
		{
			name:           "NormalPath",
			requestPath:    "/test/sub/file.txt",
			expectedFSPath: "/sub/file.txt",
		},
		{
			name:           "DotDotPartial",
			requestPath:    "/test/sub/../other",
			expectedFSPath: "/other",
		},
		{
			name:           "DotDotDeep",
			requestPath:    "/test/a/b/../../c",
			expectedFSPath: "/c",
		},
		{
			// When .. escapes the export prefix entirely, the request
			// names an object outside the export its route selected.
			name:           "DotDotEscapesExport_blocked",
			requestPath:    "/test/sub/../../etc/passwd",
			expectRejected: true,
		},
		{
			name:           "DotOnly",
			requestPath:    "/test/./sub/file.txt",
			expectedFSPath: "/sub/file.txt",
		},
		{
			name:           "DoubleSlash",
			requestPath:    "/test/sub//file.txt",
			expectedFSPath: "/sub/file.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spy.mu.Lock()
			spy.lastPath = ""
			spy.mu.Unlock()

			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.requestPath, nil)
			engine.ServeHTTP(w, req)

			spy.mu.Lock()
			got := spy.lastPath
			spy.mu.Unlock()

			if tt.expectRejected {
				assert.Equal(t, http.StatusBadRequest, w.Code,
					"paths that escape the export should be refused")
				assert.Empty(t, got, "filesystem should NOT be called for blocked requests")
			} else {
				assert.NotEmpty(t, got, "filesystem should have been called")
				assert.Equal(t, tt.expectedFSPath, got,
					"filesystem should receive the path.Clean'd path")
			}
		})
	}
}

// TestPathTraversal_HandlerWithoutAuthMiddleware covers exportRequestHandler
// mounted on a bare engine, which several backend tests do to exercise its
// dispatch without standing up a federation. With no middleware to resolve
// the path for it, the handler must resolve it by the same rule rather than
// fail.
func TestPathTraversal_HandlerWithoutAuthMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	spy := &spyFileSystem{}
	handler := &webdav.Handler{
		FileSystem: spy,
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/test",
	}
	engine := gin.New()
	engine.Any("/test/*path", exportRequestHandler(&spyBackend{fs: spy}, handler, "/test", "/test"))

	for _, tt := range []struct {
		name    string
		target  string
		wantFS  string
		rejects bool
	}{
		{name: "Plain", target: "/test/sub/x", wantFS: "/sub/x"},
		{name: "DotDotInside", target: "/test/sub/../x", wantFS: "/x"},
		{name: "EncodedDotDot", target: "/test/sub/%2e%2e/x", wantFS: "/x"},
		{name: "LeavesAndReturns", target: "/test/../test/sub/x", wantFS: "/sub/x"},
		{name: "LeavesExport", target: "/test/../other/x", rejects: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tt.target, nil))
			if tt.rejects {
				assert.Equal(t, http.StatusBadRequest, w.Code)
				assert.Empty(t, spy.take())
				return
			}
			assert.Equal(t, tt.wantFS, spy.take())
		})
	}
}

// TestResolveExportPath checks the single resolution that authorization and
// serving share.
func TestResolveExportPath(t *testing.T) {
	const apiPrefix = server_structs.OriginDataRoutePrefix
	tests := []struct {
		name         string
		urlPath      string
		routePrefix  string
		fedPrefix    string
		wantOK       bool
		wantRel      string
		wantResource string
	}{
		{"Plain", "/a/x", "/a", "/a", true, "/x", "/a/x"},
		{"ExportRoot", "/a", "/a", "/a", true, "/", "/a"},
		{"ExportRootSlash", "/a/", "/a", "/a", true, "/", "/a"},
		{"TrailingSlashDropped", "/a/dir/", "/a", "/a", true, "/dir", "/a/dir"},
		{"DotDotInside", "/a/s/../x", "/a", "/a", true, "/x", "/a/x"},
		{"DoubleSlash", "/a//s///x", "/a", "/a", true, "/s/x", "/a/s/x"},
		{"LeavesAndReturns", "/a/../a/s/x", "/a", "/a", true, "/s/x", "/a/s/x"},
		{"Colocated", apiPrefix + "/a/s/../x", apiPrefix + "/a", "/a", true, "/x", "/a/x"},
		{"NestedPrefix", "/a/b/c/../x", "/a/b", "/a/b", true, "/x", "/a/b/x"},
		{"IntoSibling", "/a/../b/x", "/a", "/a", false, "", ""},
		{"IntoSiblingDeep", "/a/s/../../b/x", "/a", "/a", false, "", ""},
		{"SiblingSharingStem", "/a/../ab/x", "/a", "/a", false, "", ""},
		{"AboveRoot", "/a/../../../etc/passwd", "/a", "/a", false, "", ""},
		{"ColocatedIntoSibling", apiPrefix + "/a/../b/x", apiPrefix + "/a", "/a", false, "", ""},
		{"NestedIntoParent", "/a/b/../x", "/a/b", "/a/b", false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep, ok := resolveExportPath(tt.urlPath, tt.routePrefix, tt.fedPrefix)
			require.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantRel, ep.rel)
			assert.Equal(t, tt.wantResource, ep.resource)
		})
	}
}

// twoExportEngine registers the real handlers for a token-protected export at
// /protected and a publicly readable one at /public, each on its own spy
// filesystem. The returned token grants every storage scope on /public only.
func twoExportEngine(t *testing.T) (engine *gin.Engine, protected, public *spyFileSystem, publicToken string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	server_utils.ResetTestState()
	ResetHandlers()
	t.Cleanup(func() {
		ResetHandlers()
		globalAuthConfig = nil
		server_utils.ResetTestState()
	})

	protectedKey, publicKey := generateTestKey(t), generateTestKey(t)
	publicIssuer := startTestIssuer(t, publicKey)

	exports := []server_utils.OriginExport{
		{
			FederationPrefix: "/protected",
			StoragePrefix:    "/s1",
			IssuerUrls:       []string{startTestIssuer(t, protectedKey)},
			Capabilities:     server_structs.Capabilities{Reads: true, Writes: true},
		},
		{
			FederationPrefix: "/public",
			StoragePrefix:    "/s2",
			IssuerUrls:       []string{publicIssuer},
			Capabilities:     server_structs.Capabilities{PublicReads: true, Reads: true, Writes: true},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, exports))

	protected, public = &spyFileSystem{}, &spyFileSystem{}
	backends = map[string]server_utils.OriginBackend{
		"/protected": &spyBackend{fs: protected},
		"/public":    &spyBackend{fs: public},
	}
	webdavHandlers = map[string]*webdav.Handler{
		"/protected": {FileSystem: protected, LockSystem: webdav.NewMemLS()},
		"/public":    {FileSystem: public, LockSystem: webdav.NewMemLS()},
	}
	exportPrefixMap = map[string]string{"/protected": "/s1", "/public": "/s2"}

	engine = gin.New()
	require.NoError(t, RegisterHandlers(engine, false))

	publicToken = createTestToken(t, publicKey, publicIssuer, "alice", nil,
		"storage.read:/ storage.create:/ storage.modify:/", "https://wlcg.cern.ch/jwt/v1/any")
	return engine, protected, public, publicToken
}

func (s *spyFileSystem) take() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.lastPath
	s.lastPath = ""
	return got
}

// TestPathTraversal_CrossExport sends requests that are routed to one export
// but whose dot-segments resolve into another. Whatever the caller may do on
// the export the path resolves to, the routed export's storage must not be
// consulted.
func TestPathTraversal_CrossExport(t *testing.T) {
	engine, protected, public, publicToken := twoExportEngine(t)

	do := func(method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, nil)
		// Valid for everything on /public, so each of these requests is
		// one the origin would allow at the path it resolves to.
		req.Header.Set("Authorization", "Bearer "+publicToken)
		engine.ServeHTTP(w, req)
		return w
	}

	// The token really does open /public for reads and writes; without
	// that, a refusal below would prove nothing.
	do(http.MethodGet, "/public/x")
	require.Equal(t, "/x", public.take())
	do(http.MethodPut, "/public/x")
	require.Equal(t, "/x", public.take())
	require.Equal(t, http.StatusUnauthorized, do(http.MethodGet, "/protected/x").Code)
	require.Empty(t, protected.take())

	targets := []string{
		"/protected/../public/x",
		"/protected/%2e%2e/public/x",
		"/protected/..%2fpublic/x",
		"/protected/a/../../public/x",
		"/protected/./../public/x",
		"/protected//../public/x",
	}
	methods := []string{
		http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete,
		"PROPFIND", "MKCOL",
	}
	for _, target := range targets {
		for _, method := range methods {
			t.Run(method+" "+target, func(t *testing.T) {
				w := do(method, target)
				assert.Equal(t, http.StatusBadRequest, w.Code)
				assert.Empty(t, protected.take(), "protected storage must not be consulted")
				assert.Empty(t, public.take(), "public storage must not be consulted")
			})
		}
	}
}

// TestPathTraversal_ServedPathIsAuthorizedPath pins the invariant behind the
// cross-export refusals: the path handed to storage is the authorized resource
// with the federation prefix removed. Each shape is sent to the public export
// to observe what is served, and to the protected one, whose 401 names the
// resource it tried to authorize.
func TestPathTraversal_ServedPathIsAuthorizedPath(t *testing.T) {
	engine, protected, public, _ := twoExportEngine(t)

	// EXPORT stands for the export the request is routed to.
	shapes := []string{
		"/EXPORT/x",
		"/EXPORT/a/b/x",
		"/EXPORT/a/../x",
		"/EXPORT/a/./b//x",
		"/EXPORT/a/%2e%2e/x",
		"/EXPORT/../EXPORT/a/x",
		"/EXPORT/a/../../EXPORT/x",
		"/EXPORT/..%2fEXPORT/a/b/../x",
	}
	for _, shape := range shapes {
		t.Run(shape, func(t *testing.T) {
			target := func(export string) string {
				return strings.ReplaceAll(shape, "EXPORT", export)
			}

			w := httptest.NewRecorder()
			engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target("public"), nil))
			served := public.take()
			require.NotEmpty(t, served, "public export should have been asked for the object")

			w = httptest.NewRecorder()
			engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target("protected"), nil))
			require.Equal(t, http.StatusUnauthorized, w.Code)
			require.Empty(t, protected.take())
			var body struct {
				Detail string `json:"detail"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Contains(t, body.Detail, " /protected"+served+";",
				"the authorized resource must be the served path under the federation prefix")
		})
	}
}

// TestPathTraversal_TPCDestination checks that a third-party COPY writes to
// the path the request was authorized for, when the dot-segments in its URL
// leave the export and come back.
func TestPathTraversal_TPCDestination(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server_utils.ResetTestState()
	ResetHandlers()
	t.Cleanup(func() {
		ResetHandlers()
		globalAuthConfig = nil
		config.ResetSSRFTransportForTest()
		server_utils.ResetTestState()
	})
	// The source below listens on localhost.
	require.NoError(t, param.Server_SSRFProtection_Disabled.Set(true))
	config.ResetSSRFTransportForTest()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("payload"))
	}))
	t.Cleanup(source.Close)

	key := generateTestKey(t)
	issuer := startTestIssuer(t, key)
	exports := []server_utils.OriginExport{{
		FederationPrefix: "/data",
		StoragePrefix:    "/s",
		IssuerUrls:       []string{issuer},
		Capabilities:     server_structs.Capabilities{Reads: true, Writes: true, Copies: true},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, exports))

	spy := &spyFileSystem{}
	backends = map[string]server_utils.OriginBackend{"/data": &spyBackend{fs: spy}}
	webdavHandlers = map[string]*webdav.Handler{
		"/data": {FileSystem: spy, LockSystem: webdav.NewMemLS()},
	}
	exportPrefixMap = map[string]string{"/data": "/s"}
	copyEnabledPrefixes = map[string]bool{"/data": true}

	engine := gin.New()
	require.NoError(t, RegisterHandlers(engine, false))

	// Authorized for /data/a only.
	tok := createTestToken(t, key, issuer, "alice", nil,
		"storage.create:/a", "https://wlcg.cern.ch/jwt/v1/any")

	copyTo := func(target string) (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("COPY", target, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Source", toLocalhostURL(source.URL)+"/obj")
		engine.ServeHTTP(w, req)
		return w.Code, spy.take()
	}

	_, opened := copyTo("/data/a/x")
	require.Equal(t, "/a/x", opened, "a plain TPC must reach the backend")

	for _, target := range []string{
		"/data/../data/a/x",
		"/data/%2e%2e/data/a/x",
		"/data/a/../../data/a/x",
	} {
		t.Run(target, func(t *testing.T) {
			_, opened := copyTo(target)
			assert.Equal(t, "/a/x", opened)
		})
	}

	code, opened := copyTo("/data/../data/b/x")
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Empty(t, opened)
}

// TestPathTraversal_TransferEventPath checks that monitoring reports the
// resolved federation path of a transfer rather than the URL as it was sent.
func TestPathTraversal_TransferEventPath(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server_utils.ResetTestState()
	t.Cleanup(func() {
		globalAuthConfig = nil
		server_utils.ResetTestState()
	})

	exports := []server_utils.OriginExport{{
		FederationPrefix: "/data",
		StoragePrefix:    "/s",
		Capabilities:     server_structs.Capabilities{PublicReads: true},
	}}
	ac := &authConfig{}
	ac.exports.Store(&exports)
	globalAuthConfig = ac

	const apiPrefix = server_structs.OriginDataRoutePrefix
	var reported string
	record := func(c *gin.Context) {
		reported = buildTransferEvent(c, c.Request.Method, time.Now()).Path
	}
	engine := gin.New()
	engine.GET("/data/*path", authMiddleware("/data", "/data"), record)
	engine.GET(apiPrefix+"/data/*path", authMiddleware("/data", apiPrefix+"/data"), record)

	for target, want := range map[string]string{
		"/data/x":                      "/data/x",
		"/data/a/../x":                 "/data/x",
		"/data/a/%2e%2e/x":             "/data/x",
		"/data//a/./x":                 "/data/a/x",
		"/data/../data/a/x":            "/data/a/x",
		apiPrefix + "/data/a/x":        "/data/a/x",
		apiPrefix + "/data/a/b/../x":   "/data/a/x",
		apiPrefix + "/data/../data/x":  "/data/x",
		apiPrefix + "/data/a//b/../x/": "/data/a/x",
	} {
		t.Run(target, func(t *testing.T) {
			reported = ""
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, want, reported)
		})
	}
}
