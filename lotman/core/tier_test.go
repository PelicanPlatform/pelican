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

import (
	"errors"
	"testing"
)

// seedTieredTree builds a local tree and a tiered tree side by side:
//
//	root (local, /)            tiered-root (tiered, /)
//	 └── ns (local, /atlas)     └── cold (tiered, /atlas/data)
//
// The tiered lot claims a longer path than the local one, so any resolution
// that let one tier shadow the other would send /atlas/data objects to it.
func seedTieredTree(t *testing.T) *Manager {
	t.Helper()
	m := newTestManager(t)
	mustAdd := func(spec LotSpec) {
		if err := m.AddLot(spec, ""); err != nil {
			t.Fatalf("add %s: %v", spec.LotName, err)
		}
	}
	mustAdd(LotSpec{LotName: RootLotName, Owner: "fed", Parents: []string{RootLotName},
		Paths: []PathSpec{{Path: "/"}}, MPA: nonExpiringMPA(100, -1, -1)})
	mustAdd(LotSpec{LotName: TieredRootLotName, Owner: "fed", Parents: []string{TieredRootLotName},
		Paths: []PathSpec{{Path: "/"}}, MPA: nonExpiringMPA(1000, -1, -1), Tier: TierTiered})
	mustAdd(LotSpec{LotName: TieredDefaultLotName, Owner: "fed", Parents: []string{TieredDefaultLotName},
		MPA: nonExpiringMPA(0, -1, -1), Tier: TierTiered})
	mustAdd(LotSpec{LotName: "ns", Owner: "fed", Parents: []string{RootLotName},
		Paths: []PathSpec{{Path: "/atlas", Recursive: true}}, MPA: nonExpiringMPA(50, -1, -1)})
	mustAdd(LotSpec{LotName: "cold", Owner: "fed", Parents: []string{TieredRootLotName},
		Paths: []PathSpec{{Path: "/atlas/data", Recursive: true}}, MPA: nonExpiringMPA(500, -1, -1), Tier: TierTiered})
	return m
}

func TestParseTier(t *testing.T) {
	for in, want := range map[string]Tier{"": TierLocal, "local": TierLocal, "Tiered": TierTiered, " tiered ": TierTiered} {
		got, err := ParseTier(in)
		if err != nil || got != want {
			t.Errorf("ParseTier(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseTier("cold"); !errors.Is(err, ErrInvalidLot) {
		t.Errorf("ParseTier(cold) error = %v, want ErrInvalidLot", err)
	}
}

func TestTierStoredAndDefaultsToLocal(t *testing.T) {
	m := seedTieredTree(t)
	for name, want := range map[string]Tier{"ns": TierLocal, RootLotName: TierLocal, "cold": TierTiered, TieredRootLotName: TierTiered} {
		v, err := m.GetLot(name)
		if err != nil {
			t.Fatalf("GetLot(%s): %v", name, err)
		}
		if v.Tier != want {
			t.Errorf("lot %s tier = %q, want %q", name, v.Tier, want)
		}
	}
}

func TestParentsMustShareTier(t *testing.T) {
	m := seedTieredTree(t)
	err := m.AddLot(LotSpec{LotName: "mixed", Owner: "fed", Parents: []string{RootLotName},
		Paths: []PathSpec{{Path: "/cms"}}, MPA: nonExpiringMPA(1, -1, -1), Tier: TierTiered}, "")
	if !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("tiered lot under the local root: error = %v, want ErrInvalidLot", err)
	}
	err = m.AddLot(LotSpec{LotName: "mixed", Owner: "fed", Parents: []string{TieredRootLotName},
		Paths: []PathSpec{{Path: "/cms"}}, MPA: nonExpiringMPA(1, -1, -1)}, "")
	if !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("local lot under the tiered root: error = %v, want ErrInvalidLot", err)
	}
	err = m.AddToLot(LotAddition{LotName: "ns", Parents: []string{TieredRootLotName}}, "")
	if !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("adding a tiered parent to a local lot: error = %v, want ErrInvalidLot", err)
	}
	if err := m.AddLot(LotSpec{LotName: "bad", Owner: "fed", Parents: []string{"bad"},
		MPA: nonExpiringMPA(1, -1, -1), Tier: "archive"}, ""); !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("unknown tier: error = %v, want ErrInvalidLot", err)
	}
}

// A tiered lot must never take a local path from the local lot that owns it,
// however much longer its claim; and the reverse.
func TestResolutionStaysWithinTier(t *testing.T) {
	m := seedTieredTree(t)
	if got, _ := m.LotsFromDir("/atlas/data/f", false, 0); len(got) != 1 || got[0] != "ns" {
		t.Errorf("LotsFromDir local = %v, want [ns]", got)
	}
	if got, _ := m.LotsFromDirInTier("/atlas/data/f", TierTiered, false, 0); len(got) != 1 || got[0] != "cold" {
		t.Errorf("LotsFromDirInTier tiered = %v, want [cold]", got)
	}
	if got, _ := m.LotsFromDirInTier("/atlas/other", TierTiered, false, 0); len(got) != 1 || got[0] != TieredDefaultLotName {
		t.Errorf("LotsFromDirInTier tiered, uncovered = %v, want [%s]", got, TieredDefaultLotName)
	}
	if got, _ := m.LotsFromDirInTier("/atlas/data/f", TierTiered, true, 0); len(got) != 2 || got[1] != TieredRootLotName {
		t.Errorf("LotsFromDirInTier tiered, recursive = %v, want [cold %s]", got, TieredRootLotName)
	}

	// Both tiers' winners, local first: callers that want the lot an upload
	// lands in take the first. The order must not depend on map iteration, so
	// ask repeatedly.
	for i := 0; i < 20; i++ {
		got, err := m.LotsForPath("/atlas/data/f", false, 0, 1000, false)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"ns", "cold"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("LotsForPath = %v, want %v", got, want)
		}
		got, err = m.LotsForPath("/cms/x", false, 0, 1000, false)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{DefaultLotName, TieredDefaultLotName}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("LotsForPath uncovered = %v, want %v", got, want)
		}
	}
}

// A tier spelled in another case is accepted and stored canonically, so the
// parent check and resolution, which compare stored values, still match it.
func TestTierStoredCanonically(t *testing.T) {
	m := seedTieredTree(t)
	if err := m.AddLot(LotSpec{LotName: "warm", Owner: "fed", Parents: []string{TieredRootLotName},
		Paths: []PathSpec{{Path: "/cms", Recursive: true}}, MPA: nonExpiringMPA(1, -1, -1), Tier: "Tiered"}, ""); err != nil {
		t.Fatalf("adding a lot with tier \"Tiered\": %v", err)
	}
	v, err := m.GetLot("warm")
	if err != nil {
		t.Fatal(err)
	}
	if v.Tier != TierTiered {
		t.Errorf("stored tier = %q, want %q", v.Tier, TierTiered)
	}
	if got, _ := m.LotsFromDirInTier("/cms/f", TierTiered, false, 0); len(got) != 1 || got[0] != "warm" {
		t.Errorf("LotsFromDirInTier = %v, want [warm]", got)
	}
}

func TestTieredDefaultCannotBeReclaimed(t *testing.T) {
	m := seedTieredTree(t)
	if _, err := m.ReclaimLot(TieredDefaultLotName, 1, "", ""); !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("reclaiming %s: error = %v, want ErrInvalidLot", TieredDefaultLotName, err)
	}
}
