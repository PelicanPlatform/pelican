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
	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/param"
)

// isSentinelLot reports whether name is one of the lots Pelican synthesizes as
// the anchors of a tier: each tier's root and its catch-all default. They are
// never expiring, never garbage-collected, never reclaimed to make room, and
// never stand for a namespace having been scheduled.
func isSentinelLot(name string) bool {
	switch name {
	case core.RootLotName, core.DefaultLotName, core.TieredRootLotName, core.TieredDefaultLotName:
		return true
	}
	return false
}

// lotTier returns the tier a lot accounts for. A lot that names no tier, or one
// lotman does not know, is reported as local; the core refuses the latter when
// it is created.
func lotTier(l Lot) core.Tier {
	t, err := core.ParseTier(l.Tier)
	if err != nil {
		return core.TierLocal
	}
	return t
}

// isLocalLot reports whether the lot accounts for the cache's local storage,
// where uploads land.
func isLocalLot(l Lot) bool {
	return lotTier(l) == core.TierLocal
}

// tieredRootDedicatedGB is the size of the tiered tier's root lot: the sum of
// the tiering targets' capacities when every target has one, and unbounded
// (-1) otherwise, since an unsized target puts no limit on the tier. Every
// target must set MaxSize today (TierTargetConfig.validate), so the unbounded
// case is for targets that may one day be allowed to leave it out.
func tieredRootDedicatedGB(maxSizes []uint64) float64 {
	var total uint64
	for _, size := range maxSizes {
		if size == 0 {
			return -1
		}
		total += size
	}
	return bytesToGigabytes(total)
}

// defaultLotOpportunisticGB is the opportunistic quota of each tier's default
// lot: 0 reclaims unlotted data first, a positive value keeps that much of it
// opportunistically, and -1 is unbounded.
func defaultLotOpportunisticGB() float64 {
	return float64(param.Lotman_DefaultLotOpportunisticGB.GetInt())
}

// tieredSentinelLots returns the tiered tier's root and default lots, sized for
// the given tiering-target capacities.
func tieredSentinelLots(owner string, maxSizes []uint64) []Lot {
	rootDed := tieredRootDedicatedGB(maxSizes)
	unbounded := float64(-1)
	zero := float64(0)
	// Unlotted data on the targets is kept on the same terms as unlotted data
	// on local storage.
	defOpp := defaultLotOpportunisticGB()
	nonExpiring := func() (*Int64FromFloat, *Int64FromFloat, *Int64FromFloat) {
		return &Int64FromFloat{Value: 0}, &Int64FromFloat{Value: 0}, &Int64FromFloat{Value: 0}
	}
	rc, re, rd := nonExpiring()
	dc, de, dd := nonExpiring()
	return []Lot{
		{
			LotName: core.TieredRootLotName,
			Owner:   owner,
			Parents: []string{core.TieredRootLotName},
			Tier:    string(core.TierTiered),
			Paths:   []LotPath{{Path: "/", Recursive: false}},
			MPA: &MPA{
				DedicatedGB:     &rootDed,
				OpportunisticGB: &unbounded,
				MaxNumObjects:   &Int64FromFloat{Value: -1},
				CreationTime:    rc,
				ExpirationTime:  re,
				DeletionTime:    rd,
			},
		},
		{
			LotName: core.TieredDefaultLotName,
			Owner:   owner,
			Parents: []string{core.TieredDefaultLotName},
			Tier:    string(core.TierTiered),
			MPA: &MPA{
				DedicatedGB:     &zero,
				OpportunisticGB: &defOpp,
				MaxNumObjects:   &Int64FromFloat{Value: -1},
				CreationTime:    dc,
				ExpirationTime:  de,
				DeletionTime:    dd,
			},
		},
	}
}

// tieredTierSizes returns the tiering targets' capacities when the cache
// has a tiered tier of lots: a V2 cache with tiering targets.
func tieredTierSizes() ([]uint64, bool) {
	sizes, ok := getTieringTargets()
	if !ok || !param.Cache_EnableV2.GetBool() {
		return nil, false
	}
	return sizes, true
}

// namespaceLotTiers lists the tiers in which each namespace the Director
// advertises gets a lot of its own: the local tier always, and the tiered tier
// on a cache that has one, so that the tiering targets, like local storage,
// are shared out per namespace rather than pooled in tiered-default.
func namespaceLotTiers() []core.Tier {
	if _, ok := tieredTierSizes(); ok {
		return []core.Tier{core.TierLocal, core.TierTiered}
	}
	return []core.Tier{core.TierLocal}
}

// tierField is a tier as a Lot records it: empty for the local tier, which
// keeps a local lot's JSON what it was before lots had tiers.
func tierField(t core.Tier) string {
	if t == core.TierTiered {
		return string(core.TierTiered)
	}
	return ""
}

// autoCreateOnDiscover reports whether lots are created for the Director's
// prefixes that have none: the enabled policy's DiscoverPrefixes, unless
// Lotman.DisableAutoCreateOnDiscover turns it off site-wide.
func autoCreateOnDiscover() (bool, error) {
	if param.Lotman_DisableAutoCreateOnDiscover.GetBool() {
		return false, nil
	}
	policy, err := enabledPolicy()
	if err != nil {
		return false, err
	}
	return policy.DiscoverPrefixes, nil
}
