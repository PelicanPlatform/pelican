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

package origin_archive

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// fakeAuthorizer knows a few tokens, each with an identity and the path
// prefixes it may stage and read.  The empty token may read /tape/public.
// Identities are resolved to accounts in db, as the origin does.
type fakeAuthorizer struct {
	db     *gorm.DB
	tokens map[string]fakeToken
}

const fakeIssuer = "https://issuer.example"

type fakeToken struct {
	subject string
	stage   []string
	read    []string
}

func (a *fakeAuthorizer) User(token string, create bool) (string, error) {
	t, ok := a.tokens[token]
	if !ok {
		return "", ErrNoIdentity
	}
	// Resolved as every service resolves a token, account status included.
	tok, err := jwt.NewBuilder().Issuer(fakeIssuer).Subject(t.subject).Build()
	if err != nil {
		return "", err
	}
	u, err := database.ResolveTokenUser(a.db, tok, create)
	if err != nil || u == nil {
		return "", err
	}
	return u.ID, nil
}

func (a *fakeAuthorizer) Allowed(token string, scope token_scopes.TokenScope, fedPath string) bool {
	if scope == token_scopes.Wlcg_Storage_Read && strings.HasPrefix(fedPath, "/tape/public/") {
		return true
	}
	t, ok := a.tokens[token]
	if !ok {
		return false
	}
	prefixes := t.read
	if scope == token_scopes.Wlcg_Storage_Stage {
		prefixes = t.stage
	}
	for _, p := range prefixes {
		if fedPath == p || strings.HasPrefix(fedPath, p+"/") {
			return true
		}
	}
	return false
}

func (a *fakeAuthorizer) AllowedWithin(token string, scope token_scopes.TokenScope, fedPrefix string) bool {
	t, ok := a.tokens[token]
	if !ok {
		return false
	}
	prefixes := t.read
	if scope == token_scopes.Wlcg_Storage_Stage {
		prefixes = t.stage
	}
	for _, p := range prefixes {
		if p == fedPrefix || strings.HasPrefix(p, fedPrefix+"/") || strings.HasPrefix(fedPrefix, p+"/") {
			return true
		}
	}
	return false
}

type apiFixture struct {
	*engineFixture
	router  *gin.Engine
	service *Service
}

func newAPIFixture(t *testing.T) *apiFixture {
	gin.SetMode(gin.TestMode)
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/other", 10, archive.LocalityNearline)
	f.backend.put("/public/cold", 10, archive.LocalityNearline)
	authz := &fakeAuthorizer{db: f.db, tokens: map[string]fakeToken{
		"alice-jwt":   {subject: "alice", stage: []string{"/tape"}, read: []string{"/tape"}},
		"bob-jwt":     {subject: "bob", stage: []string{"/tape"}, read: []string{"/tape"}},
		"reader-jwt":  {subject: "reader", read: []string{"/tape"}},
		"partial-jwt": {subject: "partial", stage: []string{"/tape/cold"}},
		"wide-jwt":    {subject: "newcomer", stage: []string{"/plain", "/other", "/tape"}},
		// Alice's tokens for less than alice-jwt grants.
		"alice-read-jwt": {subject: "alice", read: []string{"/tape"}},
		"alice-cold-jwt": {subject: "alice", stage: []string{"/tape/cold"}},
	}}
	svc := NewService(f.db, []*Export{f.export}, ServiceOptions{
		Sitename:    "TEST_ORIGIN",
		EndpointURL: "https://origin.example:8443" + APIPath,
		Authorizer:  authz,
		Config:      f.cfg,
	})
	t.Cleanup(svc.Stop) // for tests that start it, and for work in the background
	// The service's engine replaces the fixture's, so that steps drive it.
	f.engine = svc.engine
	router := gin.New()
	svc.RegisterRoutes(router)
	return &apiFixture{engineFixture: f, router: router, service: svc}
}

func (f *apiFixture) do(t *testing.T, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		r = httptest.NewRequest(method, target, strings.NewReader(string(encoded)))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec
}

// stage submits paths as alice and returns the response.
func (f *apiFixture) stage(t *testing.T, paths ...string) archive.StageResponse {
	t.Helper()
	req := archive.StageRequest{}
	for _, p := range paths {
		req.Files = append(req.Files, archive.StageRequestFile{Path: p})
	}
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "alice-jwt", req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp archive.StageResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func assertProblem(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	assert.Equal(t, status, rec.Code, rec.Body.String())
	assert.Equal(t, archive.ProblemContentType, rec.Header().Get("Content-Type"))
	var p archive.Problem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
	assert.Equal(t, status, p.Status)
	assert.NotEmpty(t, p.Title)
}

func TestAPIDiscovery(t *testing.T) {
	f := newAPIFixture(t)
	rec := f.do(t, http.MethodGet, archive.TapeRESTDiscoveryPath, "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var d archive.TapeRESTDiscovery
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &d))
	assert.Equal(t, "TEST_ORIGIN", d.Sitename)
	require.Len(t, d.Endpoints, 1)
	assert.Equal(t, "https://origin.example:8443/api/v1.0/archive", d.Endpoints[0].URI)
	assert.Equal(t, "v1", d.Endpoints[0].Version)
}

func TestAPIStageNeedsStageScopeOnEveryPath(t *testing.T) {
	f := newAPIFixture(t)
	body := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold"}, {Path: "/tape/other"}}}

	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "", body), http.StatusUnauthorized)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "forged-jwt", body), http.StatusUnauthorized)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", archive.ManageCapabilityPrefix+"abc", body), http.StatusUnauthorized)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "reader-jwt", body), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "partial-jwt", body), http.StatusForbidden)
	public := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/public/cold"}}}
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "", public), http.StatusUnauthorized)

	var n int64
	require.NoError(t, f.db.Model(&stageRequest{}).Count(&n).Error)
	assert.Zero(t, n, "a refused request leaves nothing behind")
}

func TestAPIStageRefusesMalformedRequests(t *testing.T) {
	f := newAPIFixture(t)
	for name, body := range map[string]any{
		"not json":       "nonsense",
		"bad lifetime":   archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold", DiskLifetime: "P1M"}}},
		"zero lifetime":  archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold", DiskLifetime: "PT0S"}}},
		"dotted path":    archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/x/../cold"}}},
		"no files":       archive.StageRequest{},
		"metadata shape": map[string]any{"files": []any{map[string]any{"path": "/tape/cold", "targetedMetadata": map[string]any{"TEST_ORIGIN": "flat"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "alice-jwt", body), http.StatusBadRequest)
		})
	}
}

func TestAPIStage(t *testing.T) {
	f := newAPIFixture(t)
	body := map[string]any{"files": []any{map[string]any{
		"path":         "/tape/cold",
		"diskLifetime": "PT2H",
		"targetedMetadata": map[string]any{
			"TEST_ORIGIN": map[string]any{"family": "raw", "copies": 2},
			"ELSEWHERE":   map[string]any{"ignored": true},
		},
	}}}
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "alice-jwt", body)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp archive.StageResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.RequestID)
	assert.Equal(t, archive.CapabilityManage, archive.ClassifyCapability(resp.Capability))
	assert.Equal(t, "https://origin.example:8443/api/v1.0/archive/stage/"+resp.RequestID, rec.Header().Get("Location"))

	f.settle(t)
	batches := f.backend.submitted()
	require.Len(t, batches, 1)
	assert.Equal(t, RecallSpec{
		Path:               "/cold",
		PinLifetimeSeconds: int64((2 * time.Hour).Seconds()),
		Hints:              map[string]string{"family": "raw", "copies": "2"},
		AdmittedSize:       10,
	}, batches[0][0])
}

func TestAPIStatusAccess(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	status, err := archive.StatusCapability(resp.Capability)
	require.NoError(t, err)
	target := APIPath + "/stage/" + resp.RequestID

	for name, token := range map[string]string{
		"owner":               "alice-jwt",
		"manage capability":   resp.Capability,
		"derived status view": status,
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, http.MethodGet, target, token, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var st archive.StageStatus
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
			assert.Equal(t, resp.RequestID, st.ID)
			require.Len(t, st.Files, 1)
			assert.Equal(t, archive.StateSubmitted, st.Files[0].State)
		})
	}

	other := f.stage(t, "/tape/other")
	otherStatus, err := archive.StatusCapability(other.Capability)
	require.NoError(t, err)
	assertProblem(t, f.do(t, http.MethodGet, target, "", nil), http.StatusUnauthorized)
	// A request the caller may not see is answered as one that does not
	// exist, and a token that is not valid here is refused before the
	// request is looked up, so neither tells whether the ID is in use.
	assertProblem(t, f.do(t, http.MethodGet, target, "bob-jwt", nil), http.StatusNotFound)
	assertProblem(t, f.do(t, http.MethodGet, target, other.Capability, nil), http.StatusNotFound)
	assertProblem(t, f.do(t, http.MethodGet, target, otherStatus, nil), http.StatusNotFound)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/no-such-request", "alice-jwt", nil), http.StatusNotFound)
	assertProblem(t, f.do(t, http.MethodGet, target, "garbage", nil), http.StatusUnauthorized)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/no-such-request", "garbage", nil), http.StatusUnauthorized)
}

// The owner's token manages a request only if it could have staged every
// file in it, so that a token handed out only to read cannot follow or end the
// owner's staging; capabilities are unchanged.
func TestAPIOwnerTokenNeedsStageScope(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold", "/tape/other")
	target := APIPath + "/stage/" + resp.RequestID
	paths := archive.PathsRequest{Paths: []string{"/tape/cold"}}

	for _, token := range []string{"alice-read-jwt", "alice-cold-jwt"} {
		t.Run(token, func(t *testing.T) {
			// The token proves whose request it is, so it is told why.
			rec := f.do(t, http.MethodGet, target, token, nil)
			assertProblem(t, rec, http.StatusForbidden)
			assert.Contains(t, rec.Body.String(), "does not grant storage.stage on every file")
			assertProblem(t, f.do(t, http.MethodGet, target+"/events", token, nil), http.StatusForbidden)
			assertProblem(t, f.do(t, http.MethodPost, target+"/cancel", token, paths), http.StatusForbidden)
			assertProblem(t, f.do(t, http.MethodPost, APIPath+"/release/"+resp.RequestID, token, paths), http.StatusForbidden)
			assertProblem(t, f.do(t, http.MethodDelete, target, token, nil), http.StatusForbidden)
		})
	}
	// Someone else's token still cannot tell that the request exists.
	assertProblem(t, f.do(t, http.MethodGet, target, "reader-jwt", nil), http.StatusNotFound)

	st, err := f.engine.Status(resp.RequestID)
	require.NoError(t, err)
	for _, file := range st.Files {
		assert.Equal(t, archive.StateSubmitted, file.State, "nothing refused changed the request")
	}
	// The capability works however little the bearer may otherwise do.
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, target, resp.Capability, nil).Code)
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, target, "alice-jwt", nil).Code)
}

// The API takes credentials as every service that takes tokens does: the
// Authorization header may list several, and the access_token and authz query
// parameters may carry more; the first that works is used.
func TestAPITakesTokensAsReadsDo(t *testing.T) {
	f := newAPIFixture(t)
	body := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold"}}}
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	send := func(method, target string, header string, body []byte) *httptest.ResponseRecorder {
		var r *http.Request
		if body != nil {
			r = httptest.NewRequest(method, target, strings.NewReader(string(body)))
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		return rec
	}

	// A token that names no one, one that may only read, then one that may
	// stage: the last stages.
	rec := send(http.MethodPost, APIPath+"/stage", "Bearer garbage, Bearer reader-jwt, Bearer alice-jwt", encoded)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp archive.StageResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assertProblem(t, send(http.MethodPost, APIPath+"/stage", "Bearer garbage, Bearer reader-jwt", encoded), http.StatusForbidden)
	assertProblem(t, send(http.MethodPost, APIPath+"/stage", "Bearer garbage", encoded), http.StatusUnauthorized)

	target := APIPath + "/stage/" + resp.RequestID
	assert.Equal(t, http.StatusOK, send(http.MethodGet, target, "Bearer bob-jwt, Bearer alice-jwt", nil).Code)
	assert.Equal(t, http.StatusOK, send(http.MethodGet, target+"?access_token="+url.QueryEscape(resp.Capability), "", nil).Code)
	status, err := archive.StatusCapability(resp.Capability)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, send(http.MethodGet, target+"?authz=Bearer%20"+url.QueryEscape(status), "", nil).Code)
	assertProblem(t, send(http.MethodDelete, target+"?access_token="+url.QueryEscape(status), "", nil), http.StatusForbidden)

	info := `{"paths": ["/tape/cold"]}`
	rec = send(http.MethodPost, APIPath+"/archiveinfo", "Bearer garbage, Bearer reader-jwt", []byte(info))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "permission denied", "the second token may read the path")
}

func TestAPICancelReleaseDelete(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold", "/tape/other")
	status, err := archive.StatusCapability(resp.Capability)
	require.NoError(t, err)
	paths := archive.PathsRequest{Paths: []string{"/tape/cold"}}

	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage/"+resp.RequestID+"/cancel", status, paths), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage/"+resp.RequestID+"/cancel", "bob-jwt", paths), http.StatusNotFound)
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage/"+resp.RequestID+"/cancel", resp.Capability,
		archive.PathsRequest{Paths: []string{"/tape/elsewhere"}}), http.StatusBadRequest)

	rec := f.do(t, http.MethodPost, APIPath+"/stage/"+resp.RequestID+"/cancel", resp.Capability, paths)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, archive.StateCancelled, f.states(t, resp.RequestID)["/tape/cold"])

	rec = f.do(t, http.MethodPost, APIPath+"/release/"+resp.RequestID, "alice-jwt", archive.PathsRequest{Paths: []string{"/tape/other"}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, archive.StateCancelled, f.states(t, resp.RequestID)["/tape/other"], "releasing a file still waiting cancels it")

	assertProblem(t, f.do(t, http.MethodDelete, APIPath+"/stage/"+resp.RequestID, status, nil), http.StatusForbidden)
	rec = f.do(t, http.MethodDelete, APIPath+"/stage/"+resp.RequestID, resp.Capability, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, resp.Capability, nil), http.StatusNotFound)
}

func TestAPIArchiveInfo(t *testing.T) {
	f := newAPIFixture(t)
	body := archive.PathsRequest{Paths: []string{"/tape/cold", "/tape/public/cold", "/tape/missing", "/tape/../etc"}}

	var got []archive.ArchiveInfoEntry
	rec := f.do(t, http.MethodPost, APIPath+"/archiveinfo", "", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 4)
	assert.Equal(t, archive.ArchiveInfoEntry{Path: "/tape/cold", Error: "permission denied"}, got[0])
	assert.Equal(t, archive.ArchiveInfoEntry{Path: "/tape/public/cold", Locality: "TAPE"}, got[1])
	assert.NotEmpty(t, got[3].Error)

	rec = f.do(t, http.MethodPost, APIPath+"/archiveinfo", "reader-jwt", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got = nil
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, archive.ArchiveInfoEntry{Path: "/tape/cold", Locality: "TAPE"}, got[0])
	assert.Equal(t, "/tape/missing", got[2].Path)
	assert.Equal(t, "no such object", got[2].Error)
}

func TestAPIArchiveInfoIsBounded(t *testing.T) {
	f := newAPIFixture(t) // MaxFilesPerRequest is 100
	paths := make([]string, 150)
	for i := range paths {
		paths[i] = fmt.Sprintf("/tape/missing%d", i)
	}
	rec := f.do(t, http.MethodPost, APIPath+"/archiveinfo", "reader-jwt", archive.PathsRequest{Paths: paths})
	require.Equal(t, http.StatusOK, rec.Code, "asking too much is not an error")
	var got []archive.ArchiveInfoEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 100)
	assert.Equal(t, "/tape/missing99", got[99].Path)

	// Nothing past the limit is read, beyond the one byte that some
	// versions of encoding/json look at to see that a string has ended.
	body := io.MultiReader(strings.NewReader(`{"ignored":[1],"paths":["/a"`), strings.NewReader(strings.Repeat(`,"/a"`, 99)), strings.NewReader(`,`), failingReader{t})
	got2, err := readPaths(bufio.NewReaderSize(body, 16), 100)
	require.NoError(t, err)
	assert.Len(t, got2, 100)

	for _, bad := range []string{``, `[]`, `{}`, `{"paths":"/a"}`, `{"paths":[1]}`, `{"paths":["/a"`, `{"paths":null}`} {
		_, err := readPaths(strings.NewReader(bad), 100)
		assert.Error(t, err, bad)
	}
}

type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("read past the limit")
	return 0, io.ErrUnexpectedEOF
}

func TestAPIBearerSchemeIgnoresCase(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	r := httptest.NewRequest(http.MethodGet, APIPath+"/stage/"+resp.RequestID, nil)
	r.Header.Set("Authorization", "bearer alice-jwt")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestAPIAuthorizesTheCleanedPath(t *testing.T) {
	f := newAPIFixture(t)
	body := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape//cold"}}}
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "partial-jwt", body)
	assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	body.Files[0].Path = "/tape//other"
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "partial-jwt", body), http.StatusForbidden)
}

// An inactive account's tokens are refused, and so are the capabilities of
// its requests, which act for it; both work again once it is reactivated.
func TestAPIInactiveAccountIsRefused(t *testing.T) {
	f := newAPIFixture(t)
	resp := f.stage(t, "/tape/cold")
	status, err := archive.StatusCapability(resp.Capability)
	require.NoError(t, err)
	setStatus := func(st database.UserStatus) {
		require.NoError(t, f.db.Model(&database.User{}).Where("username = ?", "alice").Update("status", st).Error)
	}
	setStatus(database.UserStatusInactive)
	body := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold"}}}
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "alice-jwt", body), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, "alice-jwt", nil), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, resp.Capability, nil), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, status, nil), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodDelete, APIPath+"/stage/"+resp.RequestID, resp.Capability, nil), http.StatusForbidden)

	setStatus(database.UserStatusActive)
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, "alice-jwt", nil).Code)
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, APIPath+"/stage/"+resp.RequestID, status, nil).Code)
}

// A token's identity is given an account only by a request that stages
// something: one with no path in an export with archival storage is refused,
// and leaves no account behind.
func TestAPIStageMakesAnAccountOnlyForAnArchiveRequest(t *testing.T) {
	f := newAPIFixture(t)
	hasAccount := func() bool {
		u, err := database.UserForIdentity(f.db, "newcomer", fakeIssuer, false)
		require.NoError(t, err)
		return u != nil
	}
	plain := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/plain/x"}, {Path: "/other/y"}}}
	assertProblem(t, f.do(t, http.MethodPost, APIPath+"/stage", "wide-jwt", plain), http.StatusBadRequest)
	assert.False(t, hasAccount(), "a request that stages nothing makes no account")

	mixed := archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/plain/x"}, {Path: "/tape/cold"}}}
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "wide-jwt", mixed)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.True(t, hasAccount())
}
