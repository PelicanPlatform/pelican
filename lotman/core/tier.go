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

package core

import "strings"

// Tier says which storage a lot accounts for. A lot's byte and object counts
// cover exactly one tier: the storage objects are written to first (local), or
// the targets objects are later moved to (tiered). The same path can have a
// lot in each tier, and the two are independent: neither shadows the other in
// resolution, and a lot's parents are always in its own tier.
//
// A lot's tier is fixed when it is created.
type Tier string

const (
	// TierLocal is the storage objects are written to first. It is the tier
	// of every lot created without one.
	TierLocal Tier = "local"
	// TierTiered is the storage objects are moved to after they are
	// complete. All of a cache's tiering targets form this one tier.
	TierTiered Tier = "tiered"
)

// Names of the lots that catch objects matching no other lot, and of the root
// a tier's lots hang from when no other lot covers their path. The local
// tier's root is RootLotName.
const (
	RootLotName          = "root"
	DefaultLotName       = "default"
	TieredRootLotName    = "tiered-root"
	TieredDefaultLotName = "tiered-default"
)

// Tiers lists every tier, in a fixed order.
var Tiers = []Tier{TierLocal, TierTiered}

// ParseTier maps a user-supplied tier name onto a Tier. The empty string is the
// local tier, so callers that predate tiers keep their meaning. Matching is
// case-insensitive.
func ParseTier(s string) (Tier, error) {
	switch Tier(strings.ToLower(strings.TrimSpace(s))) {
	case "", TierLocal:
		return TierLocal, nil
	case TierTiered:
		return TierTiered, nil
	}
	return "", wrapf(ErrInvalidLot, "unknown tier %q: use %q or %q", s, TierLocal, TierTiered)
}

// orLocal returns the tier, treating the zero value as the local tier.
func (t Tier) orLocal() Tier {
	if t == "" {
		return TierLocal
	}
	return t
}

// DefaultLotFor returns the name of the lot that catches the tier's objects
// whose path no other lot of that tier covers.
func DefaultLotFor(t Tier) string {
	if t.orLocal() == TierTiered {
		return TieredDefaultLotName
	}
	return DefaultLotName
}

// RootLotFor returns the name of the tier's root lot.
func RootLotFor(t Tier) string {
	if t.orLocal() == TierTiered {
		return TieredRootLotName
	}
	return RootLotName
}

// IsDefaultLot reports whether name is one of the tiers' catch-all lots.
func IsDefaultLot(name string) bool {
	return name == DefaultLotName || name == TieredDefaultLotName
}
