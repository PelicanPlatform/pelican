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
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// newTestManagerAt is newTestManager with the clock stopped at nowMs.
func newTestManagerAt(t *testing.T, nowMs int64) *Manager {
	t.Helper()
	m, err := New(newTestDB(t), Options{StrictHierarchy: true, Now: func() time.Time { return time.UnixMilli(nowMs) }})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if err := m.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return m
}

// addGeneration adds a finite lot under root owning path, as a renewal would.
func addGeneration(t *testing.T, m *Manager, name, path string, c, e, d int64) {
	t.Helper()
	if err := m.AddLot(LotSpec{LotName: name, Owner: "ns", Parents: []string{"root"}, Renewable: true,
		Paths: []PathSpec{{Path: path, Recursive: true}},
		MPA:   expiring(50, -1, -1, c, e, d)}, ""); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
}

func addChild(m *Manager, name, parent string, c, e, d int64) error {
	return m.AddLot(LotSpec{LotName: name, Owner: "user", Parents: []string{parent},
		Paths: []PathSpec{{Path: "/ns/" + name, Recursive: true}},
		MPA:   expiring(10, -1, -1, c, e, d)}, "")
}

// A child may outlast the generation of its parent it is created under, for as
// long as the generations renewing that parent cover it.
func TestChildWindowFitsParentLineage(t *testing.T) {
	m := newTestManager(t)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	// Not a generation of g1: different paths.
	addGeneration(t, m, "other", "/elsewhere", 300, 400, 500)

	if err := addChild(m, "c", "g1", 150, 250, 350); err != nil {
		t.Fatalf("a child within g1 and g2 was refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		c, e, d int64
	}{
		{"past-the-last-generation", 150, 350, 450},
		{"deleted-after-its-generation", 150, 250, 450},
		{"before-the-first-generation", 50, 150, 250},
	} {
		err := addChild(m, tc.name, "g1", tc.c, tc.e, tc.d)
		if !errors.Is(err, ErrInvalidLot) {
			t.Errorf("%s: got %v, want ErrInvalidLot", tc.name, err)
		}
	}
	// A child of g2 that would be over before g2 begins.
	if err := addChild(m, "over-before-its-parent", "g2", 150, 180, 280); !errors.Is(err, ErrInvalidLot) {
		t.Errorf("a child ending before its parent starts: got %v, want ErrInvalidLot", err)
	}
	err := addChild(m, "too-long", "g1", 150, 350, 450)
	if err == nil || !strings.Contains(err.Error(), "cover only 100 to 300") {
		t.Errorf("refusal does not say what the renewals cover: %v", err)
	}
}

// Before a generation expires, the children that outlive it move onto the one
// that continues it, so they no longer expire with it.
func TestCarryOverChildren(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addChild(m, "long", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	if err := addChild(m, "short", "g1", 150, 200, 300); err != nil {
		t.Fatal(err)
	}
	past, err := m.LotsPastExp(210, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(past, "long") {
		t.Fatalf("before the carry-over, %v past expiration at 210 should include long under g1", past)
	}

	// Nothing expires before 150.
	moved, err := m.CarryOverChildren(150)
	if err != nil || len(moved) != 0 {
		t.Fatalf("carry-over before anything expires: %+v, %v", moved, err)
	}
	moved, err = m.CarryOverChildren(200)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || moved[0] != (CarriedOver{Child: "long", From: "g1", To: "g2"}) {
		t.Fatalf("carried over %+v, want long from g1 to g2", moved)
	}
	if got := parentsOf(t, m, "long"); !slices.Equal(got, []string{"g2"}) {
		t.Errorf("parents of long after the carry-over = %v, want [g2]", got)
	}
	if got := parentsOf(t, m, "short"); !slices.Equal(got, []string{"g1"}) {
		t.Errorf("parents of short = %v, want it left under g1", got)
	}
	past, err = m.LotsPastExp(210, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(past, "long") {
		t.Errorf("after the carry-over, long is still past expiration at 210: %v", past)
	}
	// Run again: nothing left to move.
	if moved, err := m.CarryOverChildren(200); err != nil || len(moved) != 0 {
		t.Errorf("second carry-over: %+v, %v", moved, err)
	}
}

// A child that has itself expired is left alone, so one that could not be
// moved is not reported again for the rest of its parent's record.
func TestCarryOverSkipsExpiredChildren(t *testing.T) {
	m := newTestManagerAt(t, 260)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addChild(m, "long", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	if moved, err := m.CarryOverChildren(260); err != nil || len(moved) != 0 {
		t.Errorf("carried over an expired child: %+v, %v", moved, err)
	}
}

// With no generation to continue it, a child stays where it is and the
// reason is reported.
func TestCarryOverChildrenWithoutContinuation(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addChild(m, "long", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveLot("g2", RemoveOptions{}, ""); err != nil {
		t.Fatal(err)
	}
	moved, err := m.CarryOverChildren(200)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || moved[0].Child != "long" || moved[0].Err == nil {
		t.Fatalf("carried over %+v, want long reported unmoved", moved)
	}
	if got := parentsOf(t, m, "long"); !slices.Equal(got, []string{"g1"}) {
		t.Errorf("parents of long = %v, want it left under g1", got)
	}
}

// A child keeps the share of it the old generation was attributed.
func TestCarryOverKeepsAttribution(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addRoot(t, m, "other", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	seven := int64(7)
	if err := m.AddLot(LotSpec{LotName: "c", Owner: "user", Parents: []string{"g1", "other"},
		Paths:              []PathSpec{{Path: "/ns/c", Recursive: true}},
		MPA:                expiring(10, -1, -1, 150, 250, 350),
		ParentAttributions: map[string]ParentAttribution{"g1": {DedicatedBytes: &seven}}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CarryOverChildren(200); err != nil {
		t.Fatal(err)
	}
	attrs, err := storedAttributions(m.db, "c")
	if err != nil {
		t.Fatal(err)
	}
	if got := attrs["g2"].DedicatedBytes; got == nil || *got != 7 {
		t.Errorf("g2's dedicated share of c = %v, want 7 (g1's): %+v", got, attrs)
	}
	if _, ok := attrs["g1"]; ok {
		t.Errorf("c is still attributed to g1: %+v", attrs)
	}
}

func TestCoverageLimits(t *testing.T) {
	m := newTestManager(t)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)

	for _, tc := range []struct {
		lot              string
		expiration       int64
		wantExp, wantDel int64
	}{
		{"g1", 180, 300, 300}, // expires in g1
		{"g1", 250, 300, 400}, // expires in g2
		{"g1", 999, 300, 400}, // capped at the end of g2
		{"g2", 250, 300, 400},
	} {
		exp, del, bounded, err := m.CoverageLimits(tc.lot, tc.expiration)
		if err != nil || !bounded || exp != tc.wantExp || del != tc.wantDel {
			t.Errorf("CoverageLimits(%s, %d) = %d, %d, %t, %v; want %d, %d, true",
				tc.lot, tc.expiration, exp, del, bounded, err, tc.wantExp, tc.wantDel)
		}
	}
	if _, _, bounded, err := m.CoverageLimits("root", 999); err != nil || bounded {
		t.Errorf("a non-expiring lot is bounded (%t, %v)", bounded, err)
	}
}

// Only lots the renewal scheduler made continue a generation. A lot a
// namespace's issuer creates under its namespace lot, with the namespace's
// paths and a window starting where the generation ends, is refused rather
// than taken for the next generation and carried onto itself.
func TestCallerLotIsNotAGeneration(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)

	err := m.AddLot(LotSpec{LotName: "0forged", Owner: "ns", Parents: []string{"g1"},
		Paths: []PathSpec{{Path: "/ns", Recursive: true}},
		MPA:   expiring(10, -1, -1, 200, 100000, 100000)}, "ns")
	if !errors.Is(err, ErrInvalidLot) {
		t.Fatalf("a lot outliving every generation was accepted under g1: %v", err)
	}

	// The same lot, made by a trusted writer beside the generations, is no
	// generation either: it neither extends the lineage nor receives g1's
	// children, though its name sorts before g2's.
	if err := m.AddLot(LotSpec{LotName: "0lookalike", Owner: "ns", Parents: []string{"root"},
		Paths: []PathSpec{{Path: "/ns", Recursive: true}},
		MPA:   expiring(10, -1, -1, 200, 1000, 1000)}, ""); err != nil {
		t.Fatal(err)
	}
	gens, err := lineage(m.db, *mustLoadLot(t, m, "g1"), math.MinInt64, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	if got := lotNames(gens); !slices.Equal(got, []string{"g1", "g2"}) {
		t.Errorf("lineage of g1 = %v, want [g1 g2]", got)
	}
	if err := addChild(m, "kid", "g1", 150, 900, 900); !errors.Is(err, ErrInvalidLot) {
		t.Errorf("a child reaching past g2 into the lookalike was accepted: %v", err)
	}
	if err := addChild(m, "kid", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	moved, err := m.CarryOverChildren(200)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || moved[0] != (CarriedOver{Child: "kid", From: "g1", To: "g2"}) {
		t.Errorf("carried over %+v, want kid from g1 to g2", moved)
	}
}

// A generation below another is not its neighbour in the lineage, even when
// marked as one.
func TestGenerationBelowAGenerationIsNotItsSuccessor(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	gens, err := lineage(m.db, *mustLoadLot(t, m, "g1"), math.MinInt64, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	if got := lotNames(gens); !slices.Equal(got, []string{"g1", "g2"}) {
		t.Fatalf("lineage of g1 = %v, want [g1 g2]", got)
	}
	// Put a marked lot under g1 straight into the database, as no API can.
	below := Lot{LotName: "0below", Owner: "ns", CreationTime: 200, ExpirationTime: 250, DeletionTime: 300, Tier: TierLocal, Renewable: true}
	if err := m.db.Create(&below).Error; err != nil {
		t.Fatal(err)
	}
	if err := m.db.Create(&LotParent{LotName: "0below", Parent: "g1"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := m.db.Create(&LotPath{LotName: "0below", Path: "/ns", Recursive: true}).Error; err != nil {
		t.Fatal(err)
	}
	next, err := continuation(m.db, *mustLoadLot(t, m, "g1"))
	if err != nil || next == nil || next.LotName != "g2" {
		t.Errorf("continuation of g1 = %v, %v; want g2", next, err)
	}
}

// A lot never becomes its own parent, and never covers itself.
func TestLotIsNeitherItsOwnParentNorCover(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addChild(m, "kid", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	err := m.db.Transaction(func(tx *gorm.DB) error { return m.replaceParent(tx, "kid", "g1", "kid") })
	if !errors.Is(err, ErrInvalidLot) {
		t.Errorf("moving kid under itself: %v, want ErrInvalidLot", err)
	}
	if got := parentsOf(t, m, "kid"); !slices.Equal(got, []string{"g1"}) {
		t.Errorf("parents of kid = %v, want [g1]", got)
	}
	g1, g2 := *mustLoadLot(t, m, "g1"), *mustLoadLot(t, m, "g2")
	if fitsLineage(g2, g1, []Lot{g1, g2}) {
		t.Error("g2 fits a lineage that holds it")
	}
}

func mustLoadLot(t *testing.T, m *Manager, name string) *Lot {
	t.Helper()
	l, err := m.loadLot(m.db, name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func lotNames(lots []Lot) []string {
	out := make([]string, len(lots))
	for i, l := range lots {
		out[i] = l.LotName
	}
	return out
}

// A child another carry-over moved first is not reported as a failure.
func TestCarryOverOfAChildAlreadyMoved(t *testing.T) {
	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addChild(m, "kid", "g1", 150, 250, 350); err != nil {
		t.Fatal(err)
	}
	m.beforeCarryOver = func(string, string) {
		m.beforeCarryOver = nil
		if moved, err := m.CarryOverChildren(200); err != nil || len(moved) != 1 || moved[0].Err != nil {
			t.Errorf("the other carry-over: %+v, %v", moved, err)
		}
	}
	moved, err := m.CarryOverChildren(200)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 0 {
		t.Errorf("reported %+v for a child already moved", moved)
	}
	if got := parentsOf(t, m, "kid"); !slices.Equal(got, []string{"g2"}) {
		t.Errorf("parents of kid = %v, want [g2]", got)
	}
}

// A child that outlasts its generation reserves its room on each later
// generation its window reaches, where carry-over will move it, so that room
// cannot be given away in the meantime and the move cannot fail for want of
// it.
func TestOutlastingChildReservesRoomOnLaterGenerations(t *testing.T) {
	for _, earlyFirst := range []bool{true, false} {
		m := newTestManagerAt(t, 150)
		addRoot(t, m, "root", 100)
		addGeneration(t, m, "g1", "/ns", 100, 200, 300) // 50 each
		addGeneration(t, m, "g2", "/ns", 200, 300, 400)
		early := func() error { return addSized(m, "early", "g1", 40, 150, 290, 300) }
		late := func() error { return addSized(m, "late", "g2", 40, 200, 290, 300) }
		first, second := early, late
		if !earlyFirst {
			first, second = late, early
		}
		if err := first(); err != nil {
			t.Fatal(err)
		}
		if err := second(); !errors.Is(err, ErrInvalidLot) {
			t.Fatalf("earlyFirst=%t: g2 was booked twice over: %v", earlyFirst, err)
		}
	}

	m := newTestManagerAt(t, 150)
	addRoot(t, m, "root", 100)
	addGeneration(t, m, "g1", "/ns", 100, 200, 300)
	addGeneration(t, m, "g2", "/ns", 200, 300, 400)
	if err := addSized(m, "early", "g1", 40, 150, 290, 300); err != nil {
		t.Fatal(err)
	}
	if err := addSized(m, "late", "g2", 10, 200, 290, 300); err != nil {
		t.Fatalf("what is left of g2 was refused: %v", err)
	}
	avail, err := m.AvailableCapacity("g2", 200, 300)
	if err != nil {
		t.Fatal(err)
	}
	if avail.AvailableDedicatedBytes == nil || *avail.AvailableDedicatedBytes != 0 {
		t.Errorf("g2's available dedicated bytes = %v, want 0", avail.AvailableDedicatedBytes)
	}
	// g2 may not shrink below what will be carried onto it.
	small := expiring(20, -1, -1, 200, 300, 400)
	if err := m.UpdateLot(LotUpdate{LotName: "g2", MPA: &small}, ""); !errors.Is(err, ErrChildrenDoNotFit) {
		t.Errorf("shrinking g2 below its carried children: %v, want ErrChildrenDoNotFit", err)
	}
	moved, err := m.CarryOverChildren(200)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || moved[0] != (CarriedOver{Child: "early", From: "g1", To: "g2"}) {
		t.Errorf("carried over %+v, want early from g1 to g2", moved)
	}
}

func addSized(m *Manager, name, parent string, dedicated, c, e, d int64) error {
	return m.AddLot(LotSpec{LotName: name, Owner: "user", Parents: []string{parent},
		Paths: []PathSpec{{Path: "/ns/" + name, Recursive: true}},
		MPA:   expiring(dedicated, -1, -1, c, e, d)}, "")
}
