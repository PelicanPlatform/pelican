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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func TestTieredRootDedicatedGB(t *testing.T) {
	require.InDelta(t, 5.0, tieredRootDedicatedGB([]uint64{2_000_000_000, 3_000_000_000}), 1e-9)
	require.Equal(t, float64(-1), tieredRootDedicatedGB([]uint64{2_000_000_000, 0}),
		"a target without a size leaves the tier unbounded")
}

// A V2 cache with tiering targets gets the tiered tier's root and default lots,
// sized from the targets; everything Pelican creates on its own stays local.
func TestLotmanInitTieredSentinels(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	server := getMockDiscoveryHost()
	require.NoError(t, param.Federation_DiscoveryUrl.Set(server.URL))
	require.NoError(t, param.Lotman_DefaultLotOpportunisticGB.Set(7))
	SetTieringTargets([]uint64{2_000_000_000, 3_000_000_000})
	t.Cleanup(func() { SetTieringTargets(nil) })

	success, cleanup := setupLotmanFromConf(t, false, "LotmanTiers", server.URL, nil, withoutCacheDataLocations())
	defer cleanup()
	require.True(t, success)

	tieredRoot, err := GetLot(core.TieredRootLotName, false)
	require.NoError(t, err)
	require.Equal(t, string(core.TierTiered), tieredRoot.Tier)
	require.Equal(t, []string{core.TieredRootLotName}, tieredRoot.Parents)
	require.InDelta(t, 5.0, *tieredRoot.MPA.DedicatedGB, 1e-9)

	tieredDefault, err := GetLot(core.TieredDefaultLotName, false)
	require.NoError(t, err)
	require.Equal(t, string(core.TierTiered), tieredDefault.Tier)
	require.Equal(t, float64(0), *tieredDefault.MPA.DedicatedGB)
	require.Equal(t, float64(7), *tieredDefault.MPA.OpportunisticGB)

	for _, name := range []string{core.RootLotName, core.DefaultLotName, "monitoring"} {
		l, err := GetLot(name, false)
		require.NoError(t, err)
		require.True(t, isLocalLot(*l), "%s should be local, is %q", name, l.Tier)
	}

	now := time.Now().UnixMilli()
	mpa := func() *MPA {
		ded, opp := 1.0, 1.0
		return &MPA{
			DedicatedGB: &ded, OpportunisticGB: &opp, MaxNumObjects: &Int64FromFloat{Value: -1},
			CreationTime: &Int64FromFloat{Value: now}, ExpirationTime: &Int64FromFloat{Value: now + 3600_000},
			DeletionTime: &Int64FromFloat{Value: now + 7200_000},
		}
	}
	cold := Lot{LotName: "cold", Owner: server.URL, Parents: []string{core.TieredRootLotName},
		Tier: string(core.TierTiered), Paths: []LotPath{{Path: "/cold", Recursive: true}}, MPA: mpa()}
	require.NoError(t, CreateLot(&cold, server.URL))
	mixed := Lot{LotName: "mixed", Owner: server.URL, Parents: []string{core.RootLotName},
		Tier: string(core.TierTiered), Paths: []LotPath{{Path: "/mixed", Recursive: true}}, MPA: mpa()}
	require.Error(t, CreateLot(&mixed, server.URL), "a tiered lot may not hang off the local root")

	// A lot's tier is fixed: configuration naming another tier for an existing
	// lot is refused rather than silently ignored.
	existing, err := GetLot("cold", false)
	require.NoError(t, err)
	moved := *existing
	moved.Tier = ""
	require.ErrorContains(t, updateLotIfNeeded(existing, &moved, server.URL, true), "tier")
}

// The tiered lots' dedicated quotas are checked against the tiering targets'
// size, not the local high watermark.
func TestValidateLotsConfigPerTier(t *testing.T) {
	server_utils.ResetTestState()
	require.NoError(t, param.Cache_HighWaterMark.Set("100g"))
	t.Cleanup(server_utils.ResetTestState)

	ts := func() *Int64FromFloat { return &Int64FromFloat{Value: 0} }
	lot := func(name, parent string, tier core.Tier, dedGB float64) Lot {
		opp := float64(0)
		return Lot{LotName: name, Owner: "o", Parents: []string{parent}, Tier: string(tier),
			Paths: []LotPath{{Path: "/" + name}},
			MPA: &MPA{DedicatedGB: &dedGB, OpportunisticGB: &opp, MaxNumObjects: &Int64FromFloat{Value: -1},
				CreationTime: ts(), ExpirationTime: ts(), DeletionTime: ts()}}
	}
	tiered := tieredSentinelLots("o", []uint64{200_000_000_000})

	// 150 GB of tiered reservations fit a 200 GB tier even though they exceed
	// the 100 GB local high watermark.
	ok := append([]Lot{lot("a", core.TieredRootLotName, core.TierTiered, 150)}, tiered...)
	require.NoError(t, validateLotsConfig(ok, 0))

	tooBig := append([]Lot{lot("a", core.TieredRootLotName, core.TierTiered, 250)}, tiered...)
	require.ErrorContains(t, validateLotsConfig(tooBig, 0), "tiering targets")

	// And the local check is not loosened by the tiered tier's size.
	localTooBig := append([]Lot{lot("b", core.RootLotName, core.TierLocal, 150)}, tiered...)
	require.ErrorContains(t, validateLotsConfig(localTooBig, 0), "high watermark")
}

// A path can have a lot in each tier. Dropping it from the tiered lot's
// configuration must leave the local lot on the same path alone, whichever
// name sorts first.
func TestRemovingATieredPathKeepsTheLocalLot(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	server := getMockDiscoveryHost()
	require.NoError(t, param.Federation_DiscoveryUrl.Set(server.URL))
	SetTieringTargets([]uint64{2_000_000_000})
	t.Cleanup(func() { SetTieringTargets(nil) })

	success, cleanup := setupLotmanFromConf(t, false, "LotmanTiers", server.URL, nil, withoutCacheDataLocations())
	defer cleanup()
	require.True(t, success)

	now := time.Now().UnixMilli()
	lot := func(name, parent string, tier core.Tier, paths ...string) Lot {
		ded, opp := 0.5, 0.0
		l := Lot{LotName: name, Owner: server.URL, Parents: []string{parent}, Tier: string(tier),
			MPA: &MPA{DedicatedGB: &ded, OpportunisticGB: &opp, MaxNumObjects: &Int64FromFloat{Value: -1},
				CreationTime: &Int64FromFloat{Value: now}, ExpirationTime: &Int64FromFloat{Value: now + 3600_000},
				DeletionTime: &Int64FromFloat{Value: now + 7200_000}}}
		for _, p := range paths {
			l.Paths = append(l.Paths, LotPath{Path: p, Recursive: true})
		}
		return l
	}
	warm := lot("a-warm", core.RootLotName, core.TierLocal, "/shared")
	cold := lot("z-cold", core.TieredRootLotName, core.TierTiered, "/shared", "/cold-only")
	require.NoError(t, CreateLot(&warm, server.URL))
	require.NoError(t, CreateLot(&cold, server.URL))

	existing, err := GetLot("z-cold", false)
	require.NoError(t, err)
	trimmed := lot("z-cold", core.TieredRootLotName, core.TierTiered, "/cold-only")
	require.NoError(t, updateLotIfNeeded(existing, &trimmed, server.URL, true))

	pathsOf := func(name string) []string {
		l, err := GetLot(name, false)
		require.NoError(t, err)
		var out []string
		for _, p := range l.Paths {
			out = append(out, p.Path)
		}
		return out
	}
	require.Equal(t, []string{"/cold-only"}, pathsOf("z-cold"))
	require.Equal(t, []string{"/shared"}, pathsOf("a-warm"), "the local lot lost its path")
}

// namespaceLotsByTier maps each lot claiming path to its tier.
func namespaceLotsByTier(t *testing.T, path string) map[core.Tier][]Lot {
	t.Helper()
	names, err := ListAllLots()
	require.NoError(t, err)
	out := map[core.Tier][]Lot{}
	for _, name := range names {
		l, err := GetLot(name, false)
		require.NoError(t, err)
		for _, lp := range l.Paths {
			if normaliseLotPath(lp.Path) == path {
				out[lotTier(*l)] = append(out[lotTier(*l)], *l)
			}
		}
	}
	return out
}

// Each namespace the Director advertises gets a lot on the tiering targets as
// well as on local storage, so the targets are shared out per namespace; a
// restart does not mint them again, and renewal keeps them going.
func TestNamespacesGetTieredLots(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	server := getMockDiscoveryHost()
	defer server.Close()
	require.NoError(t, param.Federation_DiscoveryUrl.Set(server.URL))
	SetTieringTargets([]uint64{2_000_000_000})
	t.Cleanup(func() { SetTieringTargets(nil) })

	ads := []server_structs.NamespaceAd{{Path: "/busy"}, {Path: "/quiet"}}
	success, cleanup := setupLotmanFromConf(t, false, "LotmanTieredAuto", server.URL, ads)
	defer cleanup()
	require.True(t, success)

	check := func(when string) {
		for _, path := range []string{"/busy", "/quiet"} {
			lots := namespaceLotsByTier(t, path)
			require.Len(t, lots[core.TierLocal], 1, "%s: %s should have one local lot", when, path)
			require.Len(t, lots[core.TierTiered], 1, "%s: %s should have one tiered lot", when, path)
			tiered := lots[core.TierTiered][0]
			assert.Equal(t, []string{core.TieredRootLotName}, tiered.Parents, "%s: %s", when, path)
			assert.InDelta(t, 1.0, *tiered.MPA.DedicatedGB, 1e-9, "%s: the targets are split between the namespaces", when)
			assert.Equal(t, []string{core.RootLotName}, lots[core.TierLocal][0].Parents, "%s: %s", when, path)
		}
	}
	check("first start")

	require.True(t, InitLotman(ads), "restart")
	check("after a restart")

	// A namespace advertised later gets its tiered lot from renewal, and the
	// two tiers are renewed independently.
	ads = append(ads, server_structs.NamespaceAd{Path: "/late"})
	runRenewalTick(func() []server_structs.NamespaceAd { return ads }, time.Hour)
	late := namespaceLotsByTier(t, "/late")
	require.NotEmpty(t, late[core.TierLocal], "renewal should create the new namespace's local lot")
	require.NotEmpty(t, late[core.TierTiered], "renewal should create the new namespace's tiered lot")
	for _, l := range late[core.TierTiered] {
		assert.Equal(t, []string{core.TieredRootLotName}, l.Parents)
	}
}

// Turning auto-creation off turns it off in both tiers.
func TestNamespaceTieredLotsFollowAutoCreate(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	server := getMockDiscoveryHost()
	defer server.Close()
	require.NoError(t, param.Federation_DiscoveryUrl.Set(server.URL))
	SetTieringTargets([]uint64{2_000_000_000})
	t.Cleanup(func() { SetTieringTargets(nil) })

	ads := []server_structs.NamespaceAd{{Path: "/busy"}}
	success, cleanup := setupLotmanFromConf(t, false, "LotmanTieredAutoOff", server.URL, nil)
	defer cleanup()
	require.True(t, success)
	require.NoError(t, param.Lotman_DisableAutoCreateOnDiscover.Set(true))

	require.True(t, InitLotman(ads))
	runRenewalTick(func() []server_structs.NamespaceAd { return ads }, time.Hour)
	assert.Empty(t, namespaceLotsByTier(t, "/busy"))
}
