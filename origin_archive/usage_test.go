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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/metrics"
)

// quotaFixture is an engine whose per-user quota fits one 10-byte object
// of the fixture's.
func quotaFixture(t *testing.T) *engineFixture {
	f := newEngineFixture(t, func(s *Settings, _ *Config) {
		s.MaxPinnedBytesPerUser = 15
		s.MaxPinnedBytes = 100
	})
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/other", 10, archive.LocalityNearline)
	return f
}

func TestUsageCountsWhatQuotasCount(t *testing.T) {
	f := quotaFixture(t)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	f.submit(t, alice, "/tape/cold")
	f.submit(t, alice, "/tape/other")
	f.submit(t, bob, "/tape/cold")
	f.step(t)

	u, err := f.engine.Usage(alice)
	require.NoError(t, err)
	require.Len(t, u.Exports, 1)
	e := u.Exports[0]
	assert.Equal(t, "/tape", e.Path)
	assert.Equal(t, archive.ExportLimits{MaxPinnedBytesPerUser: 15, MaxPinnedBytes: 100}, e.Limits)
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1, HeldBytes: 10, HeldObjects: 1}, e.Usage,
		"one object fits the quota; the other waits for room")
	assert.Equal(t, uint64(10), e.ExportPinnedBytes, "/tape/cold counts once, though alice and bob both pin it")
	assert.Equal(t, int64(2), u.FilesWaiting)
	assert.Equal(t, int64(maxWaitingRequests*100), u.MaxFilesWaiting)

	// Someone with no account here has used nothing.
	u, err = f.engine.Usage("")
	require.NoError(t, err)
	assert.Equal(t, archive.Usage{}, u.Exports[0].Usage)
	assert.Equal(t, uint64(10), u.Exports[0].ExportPinnedBytes)
	assert.Zero(t, u.FilesWaiting)

	admin, err := f.engine.AdminUsage()
	require.NoError(t, err)
	require.Len(t, admin.Exports, 1)
	ae := admin.Exports[0]
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1, HeldBytes: 10, HeldObjects: 1}, ae.Usage,
		"the export's total counts /tape/cold once, as MaxPinnedBytes does")
	require.Len(t, ae.Users, 2)
	assert.Equal(t, alice, ae.Users[0].ID, "heaviest first: alice pins as much as bob, and has more waiting")
	assert.Equal(t, "alice", ae.Users[0].Username)
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1}, ae.Users[1].Usage)
	assert.Equal(t, "bob", ae.Users[1].Username)

	// The gauges beside MaxPinnedBytes count as it does.
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))
	t.Cleanup(f.engine.withdrawMetrics)
	assert.Equal(t, 10.0, testutil.ToFloat64(metrics.OriginArchivePinnedBytes.WithLabelValues("/tape")))
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.OriginArchivePinnedObjects.WithLabelValues("/tape")))
}

// A user's usage is read from that user's files alone, since anyone with an
// account may ask for it.
func TestUsageReadsOnlyTheCallersFiles(t *testing.T) {
	f := quotaFixture(t)
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	f.submit(t, alice, "/tape/cold")
	f.submit(t, alice, "/tape/other")
	f.submit(t, bob, "/tape/cold")
	f.step(t)

	mine, err := f.engine.usage(f.clock.Now(), alice)
	require.NoError(t, err)
	require.Contains(t, mine, "/tape")
	assert.Equal(t, []string{alice}, slices.Collect(maps.Keys(mine["/tape"])))
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1, HeldBytes: 10, HeldObjects: 1}, *mine["/tape"][alice])

	all, err := f.engine.usage(f.clock.Now(), "")
	require.NoError(t, err)
	assert.Len(t, all["/tape"], 2)

	totals, err := f.engine.exportPinned(f.clock.Now())
	require.NoError(t, err)
	assert.Equal(t, map[string]pinCharge{"/tape": {Bytes: 10, Objects: 1}}, totals)
}

// An object held for room is counted once however many of a user's requests
// ask for it, as a pinned one is.
func TestUsageCountsAHeldObjectOnce(t *testing.T) {
	f := quotaFixture(t)
	alice := f.user(t, "alice")
	f.submit(t, alice, "/tape/cold")
	f.submit(t, alice, "/tape/other")
	f.submit(t, alice, "/tape/other")
	f.step(t)

	u, err := f.engine.Usage(alice)
	require.NoError(t, err)
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1, HeldBytes: 10, HeldObjects: 1}, u.Exports[0].Usage)
	assert.Equal(t, int64(3), u.FilesWaiting, "the files waiting are still counted as files")
}

// An object the user has pinned already costs nothing more to ask for again,
// so it is not held, even while it waits behind one that is.
func TestUsageLeavesOutOfHeldWhatIsPinnedAlready(t *testing.T) {
	f := quotaFixture(t)
	alice := f.user(t, "alice")
	f.submit(t, alice, "/tape/cold")
	f.step(t)
	f.submit(t, alice, "/tape/other")
	again := f.submit(t, alice, "/tape/cold")
	f.step(t)
	require.Equal(t, archive.StateSubmitted, f.states(t, again.ID)["/tape/cold"], "it waits behind /tape/other")

	u, err := f.engine.Usage(alice)
	require.NoError(t, err)
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1, HeldBytes: 10, HeldObjects: 1}, u.Exports[0].Usage)
}

func TestUsageEndsWithTheCharge(t *testing.T) {
	f := quotaFixture(t)
	alice := f.user(t, "alice")
	a := f.submit(t, alice, "/tape/cold")
	b := f.submit(t, alice, "/tape/other")
	f.step(t)
	require.NoError(t, f.engine.Cancel(context.Background(), a.ID, []string{"/tape/cold"}))
	require.NoError(t, f.engine.Cancel(context.Background(), b.ID, []string{"/tape/other"}))

	u, err := f.engine.Usage(alice)
	require.NoError(t, err)
	assert.Equal(t, archive.Usage{}, u.Exports[0].Usage, "nothing is charged for a recall the archive can stop")
	assert.Zero(t, u.FilesWaiting)
}

// adminFixture adds the administrative API to an API fixture, behind
// middleware that lets in requests carrying X-Test-Admin.
func adminFixture(t *testing.T) *apiFixture {
	f := newAPIFixture(t)
	f.service.RegisterAdminRoutes(f.router.Group("/api/v1.0/origin_ui"), func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "" {
			c.AbortWithStatus(http.StatusForbidden)
		}
	})
	return f
}

const adminAPI = "/api/v1.0/origin_ui" + AdminPath

// request builds a request as do would send it.
func (f *apiFixture) request(t *testing.T, method, target, token string, body any) *http.Request {
	t.Helper()
	var r *http.Request
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		r = httptest.NewRequest(method, target, bytes.NewReader(encoded))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func (f *apiFixture) asAdmin(t *testing.T, method, target string, body any) *http.Request {
	t.Helper()
	r := f.request(t, method, target, "", body)
	r.Header.Set("X-Test-Admin", "yes")
	return r
}

func decode[T any](t *testing.T, code int, body []byte) T {
	t.Helper()
	require.Equal(t, http.StatusOK, code, string(body))
	var v T
	require.NoError(t, json.Unmarshal(body, &v))
	return v
}

func TestUsageAPI(t *testing.T) {
	f := newAPIFixture(t)
	f.stage(t, "/tape/cold")
	f.settle(t)

	rec := f.do(t, http.MethodGet, APIPath+"/usage", "alice-jwt", nil)
	u := decode[archive.UsageResponse](t, rec.Code, rec.Body.Bytes())
	require.Len(t, u.Exports, 1)
	assert.Equal(t, archive.Usage{PinnedBytes: 10, PinnedObjects: 1}, u.Exports[0].Usage)
	assert.Equal(t, int64(1), u.FilesWaiting)

	rec = f.do(t, http.MethodGet, APIPath+"/usage", "wide-jwt", nil)
	u = decode[archive.UsageResponse](t, rec.Code, rec.Body.Bytes())
	assert.Equal(t, archive.Usage{}, u.Exports[0].Usage, "a user that never staged has used nothing")
	rec = f.do(t, http.MethodGet, APIPath+"/usage", "alice-cold-jwt", nil)
	assert.Equal(t, http.StatusOK, rec.Code, "storage.stage on part of an export is enough")

	// A token that may only read, even alice's, is no token to stage with.
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/usage", "alice-read-jwt", nil), http.StatusForbidden)
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/usage", "reader-jwt", nil), http.StatusForbidden)

	assert.Equal(t, http.StatusUnauthorized, f.do(t, http.MethodGet, APIPath+"/usage", "", nil).Code)
	assert.Equal(t, http.StatusUnauthorized, f.do(t, http.MethodGet, APIPath+"/usage", "unknown-jwt", nil).Code)
	resp := f.stage(t, "/tape/other")
	assert.Equal(t, http.StatusUnauthorized, f.do(t, http.MethodGet, APIPath+"/usage", resp.Capability, nil).Code,
		"a capability names a request, not a person")
}

func TestListRequests(t *testing.T) {
	f := newAPIFixture(t)
	first := f.stage(t, "/tape/cold")
	f.clock.advance(time.Second)
	second := f.stage(t, "/tape/cold", "/tape/other")
	f.clock.advance(time.Second)
	third := f.stage(t, "/tape/other")
	f.clock.advance(time.Second)
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "bob-jwt",
		archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold"}}})
	require.Equal(t, http.StatusCreated, rec.Code)
	var bobs archive.StageResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &bobs))
	f.settle(t)

	list := func(token, query string) archive.RequestList {
		t.Helper()
		rec := f.do(t, http.MethodGet, APIPath+"/requests"+query, token, nil)
		return decode[archive.RequestList](t, rec.Code, rec.Body.Bytes())
	}
	ids := func(l archive.RequestList) []string {
		var out []string
		for _, r := range l.Requests {
			out = append(out, r.ID)
		}
		return out
	}

	all := list("alice-jwt", "")
	assert.Equal(t, []string{third.RequestID, second.RequestID, first.RequestID}, ids(all), "alice's, newest first")
	assert.Empty(t, all.Next)
	assert.Equal(t, int64(2), all.Requests[1].Files[archive.StateStarted])
	assert.Nil(t, all.Requests[0].Owner, "owners are named only to administrators")

	page := list("alice-jwt", "?limit=2")
	assert.Equal(t, []string{third.RequestID, second.RequestID}, ids(page))
	require.Equal(t, second.RequestID, page.Next)
	page = list("alice-jwt", "?limit=2&before="+page.Next)
	assert.Equal(t, []string{first.RequestID}, ids(page))
	assert.Empty(t, page.Next)

	require.Equal(t, http.StatusOK, f.do(t, http.MethodDelete, APIPath+"/stage/"+third.RequestID, third.Capability, nil).Code)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodPost, APIPath+"/stage/"+first.RequestID+"/cancel", first.Capability,
		archive.PathsRequest{Paths: []string{"/tape/cold"}}).Code)
	assert.Equal(t, []string{second.RequestID, first.RequestID}, ids(list("alice-jwt", "")), "deleted requests are not listed")
	assert.Equal(t, []string{second.RequestID}, ids(list("alice-jwt", "?active=true")))
	assert.Equal(t, []string{first.RequestID}, ids(list("alice-jwt", "?active=false")))

	assert.Empty(t, list("wide-jwt", "").Requests, "an identity with no account has no requests, and sees no one else's")

	// Request IDs go only to a token that could have made the requests.
	assertProblem(t, f.do(t, http.MethodGet, APIPath+"/requests", "alice-read-jwt", nil), http.StatusForbidden)

	for _, q := range []string{"?limit=0", "?limit=x", "?active=maybe", "?before=nonesuch", "?before=" + bobs.RequestID} {
		assert.Equal(t, http.StatusBadRequest, f.do(t, http.MethodGet, APIPath+"/requests"+q, "alice-jwt", nil).Code, q)
	}
	assert.Equal(t, http.StatusUnauthorized, f.do(t, http.MethodGet, APIPath+"/requests", second.Capability, nil).Code)
}

func TestAdministratorsManageEveryRequest(t *testing.T) {
	f := adminFixture(t)
	alice := f.stage(t, "/tape/cold", "/tape/other")
	f.clock.advance(time.Second)
	rec := f.do(t, http.MethodPost, APIPath+"/stage", "bob-jwt",
		archive.StageRequest{Files: []archive.StageRequestFile{{Path: "/tape/cold"}}})
	require.Equal(t, http.StatusCreated, rec.Code)
	f.settle(t)

	serve := func(r *http.Request) (int, []byte) {
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	code, body := serve(f.asAdmin(t, http.MethodGet, adminAPI+"/requests", nil))
	list := decode[archive.RequestList](t, code, body)
	require.Len(t, list.Requests, 2)
	require.NotNil(t, list.Requests[0].Owner)
	assert.Equal(t, "bob", list.Requests[0].Owner.Username)
	assert.Equal(t, "alice", list.Requests[1].Owner.Username)

	code, body = serve(f.asAdmin(t, http.MethodGet, adminAPI+"/requests?user="+list.Requests[1].Owner.ID, nil))
	assert.Len(t, decode[archive.RequestList](t, code, body).Requests, 1)

	code, body = serve(f.asAdmin(t, http.MethodGet, adminAPI+"/usage", nil))
	usage := decode[archive.AdminUsageResponse](t, code, body)
	require.Len(t, usage.Exports, 1)
	assert.Len(t, usage.Exports[0].Users, 2)

	code, body = serve(f.asAdmin(t, http.MethodGet, adminAPI+"/requests/"+alice.RequestID, nil))
	st := decode[archive.StageStatus](t, code, body)
	assert.Len(t, st.Files, 2)

	code, _ = serve(f.asAdmin(t, http.MethodPost, adminAPI+"/requests/"+alice.RequestID+"/cancel",
		archive.PathsRequest{Paths: []string{"/tape/other"}}))
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, archive.StateCancelled, f.states(t, alice.RequestID)["/tape/other"])
	code, _ = serve(f.asAdmin(t, http.MethodPost, adminAPI+"/requests/"+alice.RequestID+"/release",
		archive.PathsRequest{Paths: []string{"/tape/cold"}}))
	assert.Equal(t, http.StatusOK, code)
	code, _ = serve(f.asAdmin(t, http.MethodDelete, adminAPI+"/requests/"+alice.RequestID, nil))
	assert.Equal(t, http.StatusOK, code)
	code, _ = serve(f.asAdmin(t, http.MethodGet, adminAPI+"/requests/"+alice.RequestID, nil))
	assert.Equal(t, http.StatusNotFound, code)

	// Without the middleware's say-so, nothing; and the mark it leaves is
	// honoured only on the administrative routes.
	for _, target := range []string{adminAPI + "/usage", adminAPI + "/requests", adminAPI + "/requests/" + list.Requests[0].ID} {
		code, _ = serve(f.request(t, http.MethodGet, target, "alice-jwt", nil))
		assert.Equal(t, http.StatusForbidden, code, target)
	}
	r := f.asAdmin(t, http.MethodGet, APIPath+"/stage/"+list.Requests[0].ID, nil)
	r.Header.Set("Authorization", "Bearer alice-jwt")
	code, _ = serve(r)
	assert.Equal(t, http.StatusNotFound, code, "the Tape REST API does not take administrators' word: alice may not see the request")
}

// prefixGrants grants storage.stage on its paths and everything below them.
type prefixGrants []string

func (g prefixGrants) Stages(p string) bool {
	return slices.ContainsFunc(g, func(grant string) bool { return isUnderPath(p, grant) })
}

func (g prefixGrants) StagesWithin(prefix string) bool {
	return slices.ContainsFunc(g, func(grant string) bool { return isUnderPath(grant, prefix) || isUnderPath(prefix, grant) })
}

func isUnderPath(p, parent string) bool {
	return p == parent || strings.HasPrefix(p, strings.TrimSuffix(parent, "/")+"/")
}

// userFixture adds the user API to an API fixture, behind middleware that
// lets in requests carrying X-Test-Signed-In, as the account X-Test-User
// names, with storage.stage on the comma-separated paths of X-Test-Stage.
func userFixture(t *testing.T) *apiFixture {
	f := newAPIFixture(t)
	RegisterUserRoutes(f.router.Group("/api/v1.0/origin_ui"), func() *Service { return f.service },
		func(c *gin.Context) (Signin, error) {
			if c.GetHeader("X-Test-Fail") != "" {
				return Signin{}, errors.New("no such session")
			}
			var grants prefixGrants
			if v := c.GetHeader("X-Test-Stage"); v != "" {
				grants = strings.Split(v, ",")
			}
			return Signin{UserID: c.GetHeader("X-Test-User"), Grants: grants}, nil
		},
		func(c *gin.Context) {
			if c.GetHeader("X-Test-Signed-In") == "" {
				c.AbortWithStatus(http.StatusUnauthorized)
			}
		})
	return f
}

const userAPI = "/api/v1.0/origin_ui" + UserPath

func (f *apiFixture) asUser(t *testing.T, userID, stage, method, target string, body any) (int, []byte) {
	t.Helper()
	r := f.request(t, method, target, "", body)
	r.Header.Set("X-Test-Signed-In", "yes")
	r.Header.Set("X-Test-User", userID)
	r.Header.Set("X-Test-Stage", stage)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

func TestSignedInUsersManageTheirOwnRequests(t *testing.T) {
	f := userFixture(t)
	mine := f.stage(t, "/tape/cold", "/tape/other")
	bobs := f.stageAs(t, "bob-jwt", "/tape/cold")
	f.settle(t)
	req, err := f.engine.Lookup(mine.RequestID)
	require.NoError(t, err)
	alice := req.UserID

	code, body := f.asUser(t, alice, "/tape", http.MethodGet, userAPI+"/usage", nil)
	u := decode[archive.UsageResponse](t, code, body)
	require.Len(t, u.Exports, 1)
	assert.Equal(t, archive.Usage{PinnedBytes: 20, PinnedObjects: 2}, u.Exports[0].Usage)

	code, body = f.asUser(t, alice, "/tape", http.MethodGet, userAPI+"/requests", nil)
	list := decode[archive.RequestList](t, code, body)
	require.Len(t, list.Requests, 1, "only the account's own requests")
	assert.Equal(t, mine.RequestID, list.Requests[0].ID)

	code, body = f.asUser(t, alice, "/tape", http.MethodGet, userAPI+"/requests/"+mine.RequestID, nil)
	assert.Len(t, decode[archive.StageStatus](t, code, body).Files, 2)
	code, _ = f.asUser(t, alice, "/tape", http.MethodGet, userAPI+"/requests/"+bobs, nil)
	assert.Equal(t, http.StatusNotFound, code, "someone else's request is as good as absent")
	code, _ = f.asUser(t, "", "/tape", http.MethodGet, userAPI+"/requests/"+bobs, nil)
	assert.Equal(t, http.StatusNotFound, code, "an account the origin does not know owns nothing")

	// Grants decide, as a token's scopes would.
	code, _ = f.asUser(t, alice, "/tape/cold", http.MethodGet, userAPI+"/usage", nil)
	assert.Equal(t, http.StatusOK, code, "storage.stage on part of an export is enough to see usage")
	code, _ = f.asUser(t, alice, "/tape/cold", http.MethodGet, userAPI+"/requests/"+mine.RequestID, nil)
	assert.Equal(t, http.StatusForbidden, code, "a request needs storage.stage on every file")
	for _, target := range []string{userAPI + "/usage", userAPI + "/requests"} {
		code, _ = f.asUser(t, alice, "/plain", http.MethodGet, target, nil)
		assert.Equal(t, http.StatusForbidden, code, target)
	}

	code, _ = f.asUser(t, alice, "/tape", http.MethodPost, userAPI+"/requests/"+mine.RequestID+"/cancel",
		archive.PathsRequest{Paths: []string{"/tape/other"}})
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, archive.StateCancelled, f.states(t, mine.RequestID)["/tape/other"])
	code, _ = f.asUser(t, alice, "/tape", http.MethodPost, userAPI+"/requests/"+mine.RequestID+"/release",
		archive.PathsRequest{Paths: []string{"/tape/cold"}})
	assert.Equal(t, http.StatusOK, code)
	code, _ = f.asUser(t, alice, "/tape", http.MethodPost, userAPI+"/requests/"+bobs+"/release",
		archive.PathsRequest{Paths: []string{"/tape/cold"}})
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = f.asUser(t, alice, "/tape", http.MethodDelete, userAPI+"/requests/"+mine.RequestID, nil)
	assert.Equal(t, http.StatusOK, code)
	code, _ = f.asUser(t, alice, "/tape", http.MethodGet, userAPI+"/requests/"+mine.RequestID, nil)
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, archive.StateStarted, f.states(t, bobs)["/tape/cold"], "bob's request is untouched")
}

func TestUserRoutesTakeOnlyTheSignin(t *testing.T) {
	f := userFixture(t)
	bobs := f.stage(t, "/tape/cold")
	f.settle(t)
	serve := func(r *http.Request) int {
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		return rec.Code
	}

	assert.Equal(t, http.StatusUnauthorized, serve(f.request(t, http.MethodGet, userAPI+"/usage", "alice-jwt", nil)),
		"a token is no sign-in")

	// No credential of the caller's own is taken, even beside a sign-in, and
	// the sign-in is then not looked at.
	signedIn := func(r *http.Request) *http.Request {
		r.Header.Set("X-Test-Signed-In", "yes")
		r.Header.Set("X-Test-User", "alice")
		r.Header.Set("X-Test-Stage", "/tape")
		return r
	}
	assert.Equal(t, http.StatusUnauthorized, serve(signedIn(f.request(t, http.MethodGet, userAPI+"/usage", "alice-jwt", nil))),
		"a token beside a sign-in")
	assert.Equal(t, http.StatusUnauthorized,
		serve(signedIn(f.request(t, http.MethodGet, userAPI+"/requests/"+bobs.RequestID, bobs.Capability, nil))),
		"a capability beside a sign-in")
	r := signedIn(f.request(t, http.MethodPost, userAPI+"/requests/"+bobs.RequestID+"/cancel", "", nil))
	r.Header.Set("Authorization", "Basic YWxpY2U6eA==")
	assert.Equal(t, http.StatusUnauthorized, serve(r), "an Authorization header of any scheme")
	r = signedIn(f.request(t, http.MethodGet, userAPI+"/usage?access_token=alice-jwt", "", nil))
	assert.Equal(t, http.StatusUnauthorized, serve(r), "a token in the query")
	r = signedIn(f.request(t, http.MethodGet, userAPI+"/usage", "", nil))
	assert.Equal(t, http.StatusOK, serve(r), "the sign-in alone")

	r = f.request(t, http.MethodGet, userAPI+"/usage", "", nil)
	r.Header.Set("X-Test-Signed-In", "yes")
	r.Header.Set("X-Test-Fail", "yes")
	assert.Equal(t, http.StatusInternalServerError, serve(r))

	g := newAPIFixture(t)
	RegisterUserRoutes(g.router.Group("/api/v1.0/origin_ui"), func() *Service { return g.service },
		func(*gin.Context) (Signin, error) { return Signin{}, nil })
	rec := httptest.NewRecorder()
	g.router.ServeHTTP(rec, g.request(t, http.MethodGet, userAPI+"/usage", "", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code, "with nothing to check who is signed in, there is no API")

	var current *Service
	h := newAPIFixture(t)
	RegisterUserRoutes(h.router.Group("/api/v1.0/origin_ui"), func() *Service { return current },
		func(*gin.Context) (Signin, error) { return Signin{}, nil },
		func(c *gin.Context) { c.AbortWithStatus(http.StatusUnauthorized) })
	rec = httptest.NewRecorder()
	h.router.ServeHTTP(rec, h.request(t, http.MethodGet, userAPI+"/usage", "", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code, "with no service, not even authorization runs")
}

func TestAdminRoutesNeedAuthorization(t *testing.T) {
	f := newAPIFixture(t)
	f.service.RegisterAdminRoutes(f.router.Group("/api/v1.0/origin_ui"))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, f.request(t, http.MethodGet, adminAPI+"/usage", "", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code, "with nothing to check who is an administrator, there is no API")
}

// The administrative API can be mounted before its service exists, and finds
// the service when a request arrives.
func TestAdminRoutesFindTheServiceLate(t *testing.T) {
	f := newAPIFixture(t)
	var current *Service
	RegisterAdminRoutes(f.router.Group("/api/v1.0/origin_ui"), func() *Service { return current }, func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "" {
			c.AbortWithStatus(http.StatusForbidden)
		}
	})
	serve := func(r *http.Request) int {
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		return rec.Code
	}
	assert.Equal(t, http.StatusNotFound, serve(f.request(t, http.MethodGet, adminAPI+"/usage", "", nil)),
		"with no service, not even authorization runs")
	assert.Equal(t, http.StatusNotFound, serve(f.asAdmin(t, http.MethodGet, adminAPI+"/usage", nil)))

	current = f.service
	assert.Equal(t, http.StatusForbidden, serve(f.request(t, http.MethodGet, adminAPI+"/usage", "", nil)))
	assert.Equal(t, http.StatusOK, serve(f.asAdmin(t, http.MethodGet, adminAPI+"/usage", nil)))
}

func counter(c prometheus.Collector) float64 { return testutil.ToFloat64(c) }

func TestMetricsCountRecalls(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/cold", 10, archive.LocalityNearline)
	f.backend.put("/failing", 10, archive.LocalityNearline)
	f.backend.put("/bad", 10, archive.LocalityNearline)
	f.backend.put("/online", 10, archive.LocalityOnline)
	f.backend.refuse["/bad"] = "no"
	alice := f.user(t, "alice")

	completed := metrics.OriginArchiveRecallsCompleted.WithLabelValues("/tape")
	failed := metrics.OriginArchiveRecallFailures.WithLabelValues("/tape", metrics.ArchiveFailureFailed)
	refused := metrics.OriginArchiveRecallFailures.WithLabelValues("/tape", metrics.ArchiveFailureRefused)
	notStageable := metrics.OriginArchiveRecallFailures.WithLabelValues("/tape", metrics.ArchiveFailureNotStageable)
	submitted := metrics.OriginArchiveFilesSubmitted.WithLabelValues("/tape", metrics.ArchiveSourceAPI)
	recalledBytes := metrics.OriginArchiveRecalledBytes.WithLabelValues("/tape")
	stats := metrics.OriginArchiveBackendRequests.WithLabelValues("/tape", metrics.ArchiveOpStat, metrics.ArchiveResultOK)
	submits := metrics.OriginArchiveBackendRequests.WithLabelValues("/tape", metrics.ArchiveOpSubmit, metrics.ArchiveResultOK)
	before := map[prometheus.Collector]float64{}
	for _, c := range []prometheus.Collector{completed, failed, refused, notStageable, submitted, recalledBytes, stats, submits} {
		before[c] = counter(c)
	}
	samples := func(h *prometheus.HistogramVec) (uint64, float64) {
		var m dto.Metric
		require.NoError(t, h.WithLabelValues("/tape").(prometheus.Metric).Write(&m))
		return m.GetHistogram().GetSampleCount(), m.GetHistogram().GetSampleSum()
	}
	histogram := func() uint64 {
		n, _ := samples(metrics.OriginArchiveRecallSeconds)
		return n
	}
	observed := histogram()
	waitsBefore, waitedBefore := samples(metrics.OriginArchiveStageWaitSeconds)

	f.submit(t, alice, "/tape/cold", "/tape/failing", "/tape/bad", "/tape/online")
	f.settle(t)
	assert.Equal(t, 4.0, counter(submitted)-before[submitted])
	assert.Equal(t, 1.0, counter(refused)-before[refused])

	f.backend.setProgress("/cold", RecallOnline)
	f.backend.setProgress("/failing", RecallFailed)
	f.clock.advance(time.Hour)
	f.settle(t)
	assert.Equal(t, 1.0, counter(completed)-before[completed], "the object found online was not recalled")
	assert.Equal(t, observed+1, histogram())
	assert.Equal(t, 10.0, counter(recalledBytes)-before[recalledBytes], "only /tape/cold was brought online")
	assert.Equal(t, 1.0, counter(failed)-before[failed])
	waits, waited := samples(metrics.OriginArchiveStageWaitSeconds)
	assert.Equal(t, waitsBefore+2, waits, "/tape/online and /tape/cold came online")
	assert.GreaterOrEqual(t, waited-waitedBefore, time.Hour.Seconds(), "/tape/cold waited the hour")
	assert.Less(t, waited-waitedBefore, (time.Hour + 10*time.Minute).Seconds(), "and little more, and /tape/online hardly at all")
	assert.GreaterOrEqual(t, counter(stats)-before[stats], 4.0, "each object was looked up when it was submitted")
	assert.Positive(t, counter(submits)-before[submits])
	var timed dto.Metric
	require.NoError(t, metrics.OriginArchiveBackendRequestSeconds.WithLabelValues("/tape", metrics.ArchiveOpSubmit).(prometheus.Metric).Write(&timed))
	assert.Positive(t, timed.GetHistogram().GetSampleCount())

	// An object that vanishes before it is checked cannot be staged.
	f.backend.put("/online2", 10, archive.LocalityOnline)
	s := f.submit(t, alice, "/tape/online2")
	f.backend.set(func() { delete(f.backend.objects, "/online2") })
	f.settle(t)
	assert.Equal(t, archive.StateFailed, f.states(t, s.ID)["/tape/online2"])
	assert.Equal(t, 1.0, counter(notStageable)-before[notStageable])
}

// Objects that fail at once, when they are submitted, are counted as well as
// those that fail later, each by why.
func TestMetricsCountFailuresAtSubmission(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.backend.put("/lost", 10, archive.Locality{Condition: archive.ConditionLost})
	f.backend.put("/empty", 0, archive.LocalityEmpty)
	f.backend.put("/broken", 10, archive.LocalityNearline)
	f.backend.put("/later", 10, archive.LocalityOnline)
	f.backend.set(func() {
		f.backend.objects["/dir"] = ObjectInfo{IsDir: true}
		f.backend.statErr["/broken"] = errors.New("checksum database corrupt")
	})
	alice := f.user(t, "alice")

	// An object the archive says is temporarily unavailable is not failed at
	// submission: it waits, and is counted only if it gives up.
	reasons := []string{metrics.ArchiveFailureLost, metrics.ArchiveFailureNotStageable, metrics.ArchiveFailureError}
	before := map[string]float64{}
	for _, r := range reasons {
		before[r] = counter(metrics.OriginArchiveRecallFailures.WithLabelValues("/tape", r))
	}
	delta := func(reason string) float64 {
		return counter(metrics.OriginArchiveRecallFailures.WithLabelValues("/tape", reason)) - before[reason]
	}

	f.submit(t, alice, "/tape/lost", "/tape/empty", "/tape/dir", "/tape/missing",
		"/tape/broken", "/elsewhere/x")
	assert.Equal(t, 1.0, delta(metrics.ArchiveFailureLost))
	assert.Equal(t, 3.0, delta(metrics.ArchiveFailureNotStageable), "empty, a directory and missing")
	assert.Equal(t, 1.0, delta(metrics.ArchiveFailureError), "an error that is not about the object")

	// An object that is checked again before it is staged, and whose lookup
	// then fails so, is counted as an error too, not as one that cannot be
	// staged.
	s := f.submit(t, alice, "/tape/later")
	f.backend.set(func() { f.backend.statErr["/later"] = errors.New("checksum database corrupt") })
	f.settle(t)
	assert.Equal(t, archive.StateFailed, f.states(t, s.ID)["/tape/later"])
	assert.Equal(t, 2.0, delta(metrics.ArchiveFailureError))
	assert.Equal(t, 3.0, delta(metrics.ArchiveFailureNotStageable))
}

func TestMetricsCountOnlyWhatIsCommitted(t *testing.T) {
	f := newEngineFixture(t, nil)
	ran := false
	err := f.engine.update(f.clock.Now(), func(*gorm.DB, map[string]bool) error {
		f.engine.onCommit(func() { ran = true })
		return errors.New("rolled back")
	})
	require.Error(t, err)
	assert.False(t, ran)

	require.NoError(t, f.engine.update(f.clock.Now(), func(*gorm.DB, map[string]bool) error {
		f.engine.onCommit(func() { ran = true })
		return nil
	}))
	assert.True(t, ran)
}

func TestMetricsCountRejections(t *testing.T) {
	f := quotaFixture(t)
	f.backend.put("/huge", 20, archive.LocalityNearline)
	alice := f.user(t, "alice")
	quota := metrics.OriginArchiveRejections.WithLabelValues("/tape", metrics.ArchiveRejectQuota)
	watchers := metrics.OriginArchiveRejections.WithLabelValues("", metrics.ArchiveRejectWatchers)
	quotaBefore, watchersBefore := counter(quota), counter(watchers)

	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/huge"}})
	var re *RequestError
	require.True(t, errors.As(err, &re))
	assert.Equal(t, http.StatusInsufficientStorage, re.Status)
	assert.Equal(t, 1.0, counter(quota)-quotaBefore)

	s := f.submit(t, alice, "/tape/cold")
	gauge := metrics.OriginArchiveWatchers
	open := counter(gauge)
	var stops []func()
	for range maxWatchersPerRequest {
		_, stop, err := f.engine.Watch(s.ID, alice)
		require.NoError(t, err)
		stops = append(stops, stop)
	}
	assert.Equal(t, open+maxWatchersPerRequest, counter(gauge))
	_, _, err = f.engine.Watch(s.ID, alice)
	assert.Error(t, err)
	assert.Equal(t, 1.0, counter(watchers)-watchersBefore)
	for _, stop := range stops {
		stop()
		stop() // a second stop changes nothing
	}
	assert.Equal(t, open, counter(gauge))
}

// A refusal for too many waiting files counts once, after the change it
// refuses is abandoned.
func TestMetricsCountWaitingRefusals(t *testing.T) {
	f := newEngineFixture(t, func(s *Settings, _ *Config) { s.MaxFilesPerRequest = 2 })
	waiting := metrics.OriginArchiveRejections.WithLabelValues("", metrics.ArchiveRejectWaiting)
	before := counter(waiting)
	alice := f.user(t, "alice")
	n := 0
	for range maxWaitingRequests {
		var files []SubmitFile
		for range 2 {
			n++
			p := fmt.Sprintf("/w%d", n)
			f.backend.put(p, 1, archive.LocalityNearline)
			files = append(files, SubmitFile{Path: "/tape" + p})
		}
		_, err := f.engine.Submit(context.Background(), alice, files)
		require.NoError(t, err)
	}
	f.backend.put("/one-more", 1, archive.LocalityNearline)
	_, err := f.engine.Submit(context.Background(), alice, []SubmitFile{{Path: "/tape/one-more"}})
	assert.Equal(t, http.StatusTooManyRequests, requestStatus(t, err))
	assert.Equal(t, 1.0, counter(waiting)-before)
}

// The gauges are refreshed while a step waits on an archive that does not
// answer, which is when operators most need them.
func TestMetricsRefreshWhileTheArchiveHangs(t *testing.T) {
	f := newEngineFixture(t, func(_ *Settings, c *Config) { c.metricsInterval = 10 * time.Millisecond })
	f.backend.put("/cold", 10, archive.LocalityNearline)
	alice := f.user(t, "alice")
	s := f.submit(t, alice, "/tape/cold")
	// The step's first look at the object now waits until Run ends.
	f.backend.set(func() { f.backend.hangStat = true })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.engine.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	gauge := func(state archive.FileState) float64 {
		return testutil.ToFloat64(metrics.OriginArchiveFiles.WithLabelValues("/tape", string(state)))
	}
	require.Eventually(t, func() bool { return gauge(archive.StateSubmitted) == 1 }, 5*time.Second, 5*time.Millisecond)

	// And again, for a change made while the step is still waiting.
	require.NoError(t, f.db.Model(&stageFile{}).Where("request_id = ?", s.ID).
		Update("state", archive.StateCancelled).Error)
	require.Eventually(t, func() bool {
		return gauge(archive.StateSubmitted) == 0 && gauge(archive.StateCancelled) == 1
	}, 5*time.Second, 5*time.Millisecond)
}

func TestMetricsGauges(t *testing.T) {
	f := quotaFixture(t)
	alice := f.user(t, "alice")
	f.submit(t, alice, "/tape/cold")
	other := f.submit(t, alice, "/tape/other")
	f.step(t)
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))

	gauge := func(v *prometheus.GaugeVec, labels ...string) float64 {
		return testutil.ToFloat64(v.WithLabelValues(labels...))
	}
	assert.Equal(t, 2.0, gauge(metrics.OriginArchiveFiles, "/tape", string(archive.StateSubmitted)),
		"one waiting for its batch, one held by the quota")
	assert.Equal(t, 0.0, gauge(metrics.OriginArchiveFiles, "/tape", string(archive.StateStarted)))
	assert.Equal(t, 0.0, gauge(metrics.OriginArchiveFiles, "/tape", string(archive.StateFailed)))
	assert.Equal(t, 1.0, gauge(metrics.OriginArchiveRecalls, "/tape", "queued"))
	assert.Equal(t, 10.0, gauge(metrics.OriginArchivePinnedBytes, "/tape"))
	assert.Equal(t, 1.0, gauge(metrics.OriginArchivePinnedObjects, "/tape"))
	assert.Equal(t, 100.0, gauge(metrics.OriginArchivePinnedBytesLimit, "/tape"))

	f.clock.advance(time.Hour)
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))
	assert.GreaterOrEqual(t, gauge(metrics.OriginArchiveOldestWaitingSeconds, "/tape"), time.Hour.Seconds(),
		"both files have waited the hour")

	// A deleted request's files are no longer counted, in any state.
	require.NoError(t, f.engine.Delete(context.Background(), other.ID))
	require.NoError(t, f.engine.publishMetrics(f.clock.Now()))
	assert.Equal(t, 1.0, gauge(metrics.OriginArchiveFiles, "/tape", string(archive.StateSubmitted)))
	assert.Equal(t, 0.0, gauge(metrics.OriginArchiveFiles, "/tape", string(archive.StateCancelled)))

	f.engine.withdrawMetrics()
	for _, v := range []*prometheus.GaugeVec{metrics.OriginArchiveFiles, metrics.OriginArchiveRecalls,
		metrics.OriginArchivePinnedBytes, metrics.OriginArchivePinnedObjects, metrics.OriginArchivePinnedBytesLimit,
		metrics.OriginArchiveOldestWaitingSeconds} {
		assert.Zero(t, testutil.CollectAndCount(v), "an engine that stops withdraws its export's gauges")
	}
}

// A call abandoned by its caller says nothing about the archive, so it is not
// counted; one that fails on its own is.
func TestMetricsLeaveOutAbandonedCalls(t *testing.T) {
	f := newEngineFixture(t, nil)
	results := map[string]prometheus.Counter{}
	for _, r := range []string{metrics.ArchiveResultOK, metrics.ArchiveResultError, metrics.ArchiveResultUnavailable} {
		results[r] = metrics.OriginArchiveBackendRequests.WithLabelValues("/tape", metrics.ArchiveOpStat, r)
	}
	total := func() float64 {
		var sum float64
		for _, c := range results {
			sum += counter(c)
		}
		return sum
	}
	before, failed := total(), counter(results[metrics.ArchiveResultError])

	ctx, cancel := context.WithCancel(context.Background())
	callCtx, end := f.engine.backendCall(ctx, f.export, metrics.ArchiveOpStat, 1)
	cancel()
	assert.ErrorIs(t, end(callCtx.Err()), context.Canceled)
	assert.Equal(t, before, total(), "the abandoned call is not counted")

	_, end = f.engine.backendCall(context.Background(), f.export, metrics.ArchiveOpStat, 1)
	_ = end(errors.New("the archive broke"))
	assert.Equal(t, failed+1, counter(results[metrics.ArchiveResultError]))
}

// How long requests waited is observed for every request that a recall
// completes, however many there are.
func TestMetricsObserveEveryWait(t *testing.T) {
	f := newEngineFixture(t, nil)
	alice := f.user(t, "alice")
	now := f.clock.Now()
	ids := make([]string, 2*sqlChunk+1)
	reqs := make([]stageRequest, len(ids))
	for i := range ids {
		ids[i] = fmt.Sprintf("req-%04d", i)
		reqs[i] = stageRequest{ID: ids[i], UserID: alice, CreatedAt: now.Add(-time.Minute), ManageCapHash: ids[i], StatusCapHash: ids[i]}
	}
	require.NoError(t, f.db.CreateInBatches(reqs, sqlChunk).Error)
	count := func() uint64 {
		var m dto.Metric
		require.NoError(t, metrics.OriginArchiveStageWaitSeconds.WithLabelValues("/tape").(prometheus.Metric).Write(&m))
		return m.GetHistogram().GetSampleCount()
	}
	before := count()
	require.NoError(t, f.engine.update(now, func(tx *gorm.DB, _ map[string]bool) error {
		return f.engine.observeStageWaits(tx, "/tape", ids, now)
	}))
	assert.Equal(t, before+uint64(len(ids)), count())
}
