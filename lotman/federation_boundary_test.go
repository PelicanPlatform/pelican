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

package lotman

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// withFederationPrefix installs a federation prefix for the duration of a test,
// standing in for what the V2 launcher sets at startup.
func withFederationPrefix(t *testing.T, prefix string) {
	t.Helper()
	fedPrefixMu.Lock()
	prev := fedPrefix
	fedPrefix = prefix
	fedPrefixMu.Unlock()
	t.Cleanup(func() {
		fedPrefixMu.Lock()
		fedPrefix = prev
		fedPrefixMu.Unlock()
	})
}

// TestLotPathBoundaryRoundTrip pins the operator-facing path boundary. Lots are
// stored federation-qualified so two federations' copies of a namespace resolve
// to different lots, but operators, the REST API, the CLI and the Director all
// speak the bare path. Anything entering the store is qualified and anything
// leaving is stripped, so a create-then-read round trip is the identity.
func TestLotPathBoundaryRoundTrip(t *testing.T) {
	withFederationPrefix(t, "/osg-htc.org:8443")

	cases := []struct {
		bare, stored string
	}{
		{"/atlas", "/osg-htc.org:8443/atlas"},
		{"/atlas/prod/raw", "/osg-htc.org:8443/atlas/prod/raw"},
		{"/", "/osg-htc.org:8443"},
	}
	for _, c := range cases {
		t.Run(c.bare, func(t *testing.T) {
			got := qualifyLotPath(c.bare)
			assert.Equal(t, c.stored, got, "qualify")
			assert.Equal(t, c.bare, unqualifyLotPath(got), "round trip must be the identity")
		})
	}
}

// TestQualifyLotPathIsIdempotent guards the failure mode where a caller has
// already qualified a path: the prefix must never be applied twice. InitLotman
// and LaunchRenewalRoutine both qualify the ads they are handed, so a third
// caller doing the same is a live possibility.
func TestQualifyLotPathIsIdempotent(t *testing.T) {
	withFederationPrefix(t, "/osg-htc.org:8443")

	once := qualifyLotPath("/atlas")
	twice := qualifyLotPath(once)
	require.Equal(t, once, twice, "qualifying an already-qualified path must not double-prefix")
}

// TestUnqualifyLotPathRequiresSegmentBoundary makes sure the prefix check does
// not match a namespace that merely starts with the same characters.
func TestUnqualifyLotPathRequiresSegmentBoundary(t *testing.T) {
	withFederationPrefix(t, "/osg-htc.org")

	// "/osg-htc.orgy" is a different federation, not "/y" under this one.
	require.Equal(t, "/osg-htc.orgy/atlas", unqualifyLotPath("/osg-htc.orgy/atlas"))
	require.Equal(t, "/atlas", unqualifyLotPath("/osg-htc.org/atlas"))
}

// TestLotPathBoundaryIsNoOpWithoutPrefix covers the V1 (XRootD) deployment,
// where no prefix is configured and paths are stored bare.
func TestLotPathBoundaryIsNoOpWithoutPrefix(t *testing.T) {
	withFederationPrefix(t, "")

	require.Equal(t, "/atlas", qualifyLotPath("/atlas"))
	require.Equal(t, "/atlas", unqualifyLotPath("/atlas"))
}

// TestNormaliseLotPathCleans covers the planner's path normalisation agreeing
// with what the core stores. Without cleaning, "/x", "/./x" and "/x/y/.." are
// three paths to the planner's dedup and fair-share arithmetic but one path once
// stored -- which would let an origin claim several quota shares for one prefix.
func TestNormaliseLotPathCleans(t *testing.T) {
	cases := map[string]string{
		"/atlas":        "/atlas",
		"/atlas/":       "/atlas",
		"/./atlas":      "/atlas",
		"/atlas/cms/..": "/atlas",
		"//atlas//x//":  "/atlas/x",
		"/":             "/",
	}
	for in, want := range cases {
		if got := normaliseLotPath(in); got != want {
			t.Errorf("normaliseLotPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// newPrefixedTestManager installs a strict-hierarchy manager holding root,
// default and a namespace lot "ns-lot" on the qualified /atlas, under the
// federation prefix /fed.example:8443.
func newPrefixedTestManager(t *testing.T) {
	t.Helper()
	withFederationPrefix(t, "/fed.example:8443")
	m, err := core.New(newAdapterTestDB(t), core.Options{StrictHierarchy: true, Logger: coreLogger{}})
	require.NoError(t, err)
	require.NoError(t, m.Migrate())
	setManager(m)
	t.Cleanup(func() { setManager(nil) })

	big := int64(1e12)
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "root", Owner: "https://fed", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: "/"}}, MPA: core.MPA{DedicatedBytes: big, OpportunisticBytes: -1, MaxNumObjects: -1}}, ""))
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "default", Owner: "https://fed", Parents: []string{"default"},
		MPA: core.MPA{MaxNumObjects: -1}}, ""))
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "ns-lot", Owner: "https://ns-issuer", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: qualifyLotPath("/atlas"), Recursive: true}},
		MPA:   core.MPA{DedicatedBytes: big / 2, MaxNumObjects: -1}}, ""))
}

// The REST API hands resolveParentsForPath the bare request path; it must
// resolve it against the qualified store, or every new lot on a V2 cache is
// parented (and authorized) as if no namespace lot existed.
func TestResolveParentsForBarePathUnderPrefix(t *testing.T) {
	newPrefixedTestManager(t)

	parents, err := resolveParentsForPath("/atlas/sub", core.TierLocal)
	require.NoError(t, err)
	assert.Equal(t, []string{"ns-lot"}, parents)
}

// Lots from Lotman.PolicyDefinitions are written with bare paths; on V2 they
// must land in the qualified space so they own their namespace's objects.
func TestPolicyLotsQualifiedUnderPrefix(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	disc := getMockDiscoveryHost()
	defer disc.Close()
	require.NoError(t, param.Federation_DiscoveryUrl.Set(disc.URL))
	withFederationPrefix(t, "/fed.example:8443")

	success, cleanup := setupLotmanFromConf(t, true, "PolicyLotsQualified", disc.URL, nil)
	defer cleanup()
	require.True(t, success)

	owners, err := GetLotsFromDir(qualifyLotPath("/test-1"), false, 5000)
	require.NoError(t, err)
	assert.Equal(t, []string{"test-1"}, owners, "the configured lot must own its namespace")
	owners, err = GetLotsFromDir(qualifyLotPath("/test-1/test-2/obj"), false, 5000)
	require.NoError(t, err)
	assert.Equal(t, []string{"test-2"}, owners)

	lot, err := GetLot("test-1", false)
	require.NoError(t, err)
	require.Len(t, lot.Paths, 1)
	assert.Equal(t, "/fed.example:8443/test-1", lot.Paths[0].Path)
}

// The lots REST API speaks bare paths while a V2 cache stores qualified ones:
// path lookups through the API must still find the namespace's lot.
func TestLotsAPIUnderFederationPrefix(t *testing.T) {
	withFederationPrefix(t, "/fed.example:8443")
	eng, cookie, teardown := setupLotsAPI(t)
	defer teardown()

	// One window for every lot, so a child never outlives its parent.
	creation := time.Now().UnixMilli()
	expiration := creation + time.Hour.Milliseconds()
	deletion := expiration + time.Hour.Milliseconds()
	create := func(name, path string, dedGB float64) Reservation {
		rec := doRequest(t, eng, http.MethodPost, "/api/v1.0/lots", cookie, CreateLotRequest{
			LotName: name,
			Paths:   []LotPathInput{{Path: path, Recursive: true}},
			ManagementPolicyAttrs: &MPAInput{
				DedicatedGB:      &dedGB,
				CreationTimeMs:   &creation,
				ExpirationTimeMs: &expiration,
				DeletionTimeMs:   &deletion,
			},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var resv Reservation
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resv))
		return resv
	}
	ns := create("ns-lot", "/atlas", 10)
	require.Len(t, ns.Paths, 1)
	assert.Equal(t, "/atlas", ns.Paths[0].Path, "the API must return the path as submitted")
	owners, err := GetLotsFromDir(qualifyLotPath("/atlas/obj"), false, 0)
	require.NoError(t, err)
	require.Equal(t, []string{"ns-lot"}, owners)

	t.Run("capacity", func(t *testing.T) {
		now := time.Now().UnixMilli()
		c, err := GetAvailableCapacity("ns-lot", now, now+1)
		require.NoError(t, err)
		want := projectAvailableCapacity(c)
		require.NotZero(t, want.AvailableDedicatedGB)

		rec := doRequest(t, eng, http.MethodGet, "/api/v1.0/lots/by-path/capacity?path=/atlas/f", nil, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got AvailableCapacityResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&got))
		assert.Equal(t, want.AvailableDedicatedGB, got.AvailableDedicatedGB, "capacity must answer for the namespace lot")
	})

	t.Run("create-parented-under-namespace-lot", func(t *testing.T) {
		sub := create("ns-sub", "/atlas/sub", 1)
		assert.Equal(t, []string{"ns-lot"}, sub.Parents)
	})

	// With the lifetime left to the defaults, the new lot is cut to fit the
	// namespace lot it lands under, which was created earlier and which
	// nothing renews yet.
	t.Run("default-lifetime-fits-parent", func(t *testing.T) {
		ded := 1.0
		rec := doRequest(t, eng, http.MethodPost, "/api/v1.0/lots", cookie, CreateLotRequest{
			LotName:               "ns-defaults",
			Paths:                 []LotPathInput{{Path: "/atlas/defaults", Recursive: true}},
			ManagementPolicyAttrs: &MPAInput{DedicatedGB: &ded},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var resv Reservation
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resv))
		assert.Equal(t, []string{"ns-lot"}, resv.Parents)
		assert.Equal(t, expiration, resv.ExpirationTimeMs)
		assert.Equal(t, deletion, resv.DeletionTimeMs)
	})

	// A namespace's lot is a generation the renewal scheduler made and
	// renews. Under one, the defaults are not cut to the generation the lot
	// lands under, and the new lot moves onto the next generation before
	// that one expires.
	t.Run("default-lifetime-reaches-renewals", func(t *testing.T) {
		require.NoError(t, param.Lotman_DefaultLotExpirationLifetime.Set(24*time.Hour))
		require.NoError(t, param.Lotman_DefaultLotDeletionLifetime.Set(48*time.Hour))
		m := getManager()
		nsLot, err := m.GetLot("ns-lot")
		require.NoError(t, err)
		hour := time.Hour.Milliseconds()
		gen1Exp := time.Now().UnixMilli() + hour/2
		for _, g := range []struct {
			name    string
			c, e, d int64
		}{
			{"cms-gen1", gen1Exp - 24*hour, gen1Exp, gen1Exp + 24*hour},
			{"cms-gen2", gen1Exp, gen1Exp + 48*hour, gen1Exp + 72*hour},
		} {
			require.NoError(t, m.AddLot(core.LotSpec{
				LotName: g.name, Owner: nsLot.Owner, Parents: nsLot.Parents, Renewable: true,
				Paths: []core.PathSpec{{Path: qualifyLotPath("/cms"), Recursive: true}},
				MPA: core.MPA{DedicatedBytes: 2e9, OpportunisticBytes: -1, MaxNumObjects: -1,
					CreationTime: g.c, ExpirationTime: g.e, DeletionTime: g.d},
			}, ""))
		}

		ded := 1.0
		rec := doRequest(t, eng, http.MethodPost, "/api/v1.0/lots", cookie, CreateLotRequest{
			LotName:               "cms-defaults",
			Paths:                 []LotPathInput{{Path: "/cms/renewed", Recursive: true}},
			ManagementPolicyAttrs: &MPAInput{DedicatedGB: &ded},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var resv Reservation
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resv))
		assert.Equal(t, resv.CreationTimeMs+param.Lotman_DefaultLotExpirationLifetime.GetDuration().Milliseconds(), resv.ExpirationTimeMs)
		assert.Equal(t, resv.CreationTimeMs+param.Lotman_DefaultLotDeletionLifetime.GetDuration().Milliseconds(), resv.DeletionTimeMs)
		// cms-gen1 expires within the hour, before the next renewal tick, so
		// creating the lot already moved it.
		assert.Equal(t, []string{"cms-gen2"}, resv.Parents)
	})

	// A lot that is not one the renewal scheduler made does not renew the
	// namespace lot, however much it looks like the next one.
	t.Run("lookalike-is-not-a-renewal", func(t *testing.T) {
		m := getManager()
		nsLot, err := m.GetLot("ns-lot")
		require.NoError(t, err)
		require.NoError(t, m.AddLot(core.LotSpec{
			LotName: "-lookalike", Owner: nsLot.Owner, Parents: nsLot.Parents,
			Paths: []core.PathSpec{{Path: qualifyLotPath("/atlas"), Recursive: true}},
			MPA: core.MPA{DedicatedBytes: nsLot.DedicatedBytes, OpportunisticBytes: -1, MaxNumObjects: -1, CreationTime: expiration,
				ExpirationTime: expiration + 48*time.Hour.Milliseconds(), DeletionTime: expiration + 72*time.Hour.Milliseconds()},
		}, ""))
		ded := 1.0
		rec := doRequest(t, eng, http.MethodPost, "/api/v1.0/lots", cookie, CreateLotRequest{
			LotName:               "atlas-defaults",
			Paths:                 []LotPathInput{{Path: "/atlas/lookalike", Recursive: true}},
			ManagementPolicyAttrs: &MPAInput{DedicatedGB: &ded},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var resv Reservation
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resv))
		assert.Equal(t, expiration, resv.ExpirationTimeMs, "the default must be cut to ns-lot")
		assert.Equal(t, []string{"ns-lot"}, resv.Parents)
	})
}

// A namespace's issuer may create lots in its namespace and read them by path:
// the lot engine lets the owner of a new lot's parent create it, so the REST
// API must accept the namespace lot's own owner, not only the owners above it.
func TestNamespaceOwnerMayCreateAndReadUnderItsLot(t *testing.T) {
	newPrefixedTestManager(t)

	creators, err := creatorsOfChildren([]string{"ns-lot"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"https://ns-issuer", "https://fed"}, creators)

	readers, err := authorizedCallersForPath("/atlas/sub")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"https://ns-issuer", "https://fed"}, readers)

	// Modifying the namespace lot itself still takes an owner of its parent.
	modifiers, err := GetAuthorizedCallers("ns-lot")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"https://fed"}, *modifiers)
}

// A namespace's issuer may create lots under its namespace lot, but a lot it
// creates is never taken for the namespace lot's next generation: one with
// the namespace's own path, starting when the current generation ends and
// lasting for years, is refused, and the namespace still passes to the
// generation the renewal scheduler made.
func TestNamespaceIssuerLotDoesNotRenewTheNamespace(t *testing.T) {
	withFederationPrefix(t, "/fed.example:8443")
	m, err := core.New(newAdapterTestDB(t), core.Options{StrictHierarchy: true, Logger: coreLogger{}})
	require.NoError(t, err)
	require.NoError(t, m.Migrate())
	setManager(m)
	t.Cleanup(func() { setManager(nil) })

	require.NoError(t, m.AddLot(core.LotSpec{LotName: "root", Owner: "https://fed", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: "/"}}, MPA: core.MPA{DedicatedBytes: int64(1e12), OpportunisticBytes: -1, MaxNumObjects: -1}}, ""))
	hour := time.Hour.Milliseconds()
	g1Exp := time.Now().UnixMilli() + hour/2
	nsPath := qualifyLotPath("/atlas")
	for _, g := range []struct {
		name    string
		c, e, d int64
	}{
		{"a1b2c3d4-ns-g1", g1Exp - hour, g1Exp, g1Exp + 24*hour},
		{"b1b2c3d4-ns-g2", g1Exp, g1Exp + 24*hour, g1Exp + 48*hour},
	} {
		require.NoError(t, m.AddLot(core.LotSpec{LotName: g.name, Owner: "https://ns-issuer", Parents: []string{"root"},
			Renewable: true, Paths: []core.PathSpec{{Path: nsPath, Recursive: true}},
			MPA: core.MPA{DedicatedBytes: 1000, OpportunisticBytes: -1, MaxNumObjects: -1,
				CreationTime: g.c, ExpirationTime: g.e, DeletionTime: g.d}}, ""))
	}

	parents, err := resolveParentsForPath("/atlas", core.TierLocal)
	require.NoError(t, err)
	creators, err := creatorsOfChildren(parents)
	require.NoError(t, err)
	require.Contains(t, creators, "https://ns-issuer", "the namespace's issuer may create lots under its namespace lot")

	tenYears := 10 * 365 * 24 * hour
	tiny, unbounded := 0.0000001, -1.0
	for _, name := range []string{"-forged", "zz-forged"} {
		lot := Lot{LotName: name, Owner: "https://ns-issuer", Parents: parents,
			Paths: []LotPath{{Path: nsPath, Recursive: true}},
			MPA: &MPA{DedicatedGB: &tiny, OpportunisticGB: &unbounded, MaxNumObjects: &Int64FromFloat{Value: -1},
				CreationTime: &Int64FromFloat{Value: g1Exp}, ExpirationTime: &Int64FromFloat{Value: g1Exp + tenYears},
				DeletionTime: &Int64FromFloat{Value: g1Exp + tenYears}}}
		assert.Error(t, CreateLot(&lot, "https://ns-issuer"), "%s must not be accepted as the namespace's renewal", name)
	}

	carryOverChildLots(time.Now().Add(2 * time.Hour))
	lots, err := GetLotsFromDir(qualifyLotPath("/atlas/obj"), false, g1Exp+hour)
	require.NoError(t, err)
	assert.Equal(t, []string{"b1b2c3d4-ns-g2"}, lots, "the namespace must pass to the generation renewal made")
}
