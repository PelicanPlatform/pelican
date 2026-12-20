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
	"slices"
	"testing"
)

// seedForInsertion builds root (100) -> a (10, holding 7 bytes).
func seedForInsertion(t *testing.T) *Manager {
	t.Helper()
	m := newTestManager(t)
	addRoot(t, m, "root", 100)
	if err := m.AddLot(LotSpec{LotName: "a", Owner: "fed", Parents: []string{"root"},
		Paths: []PathSpec{{Path: "/a", Recursive: true}}, MPA: nonExpiringMPA(10, -1, -1)}, ""); err != nil {
		t.Fatalf("add a: %v", err)
	}
	seven := int64(7)
	if err := m.UpdateLotUsage(UsageUpdate{LotName: "a", SelfBytes: &seven}, false, ""); err != nil {
		t.Fatalf("usage a: %v", err)
	}
	return m
}

func parentsOf(t *testing.T, m *Manager, name string) []string {
	t.Helper()
	ps, err := m.GetParents(name, false, false)
	if err != nil {
		t.Fatalf("parents of %s: %v", name, err)
	}
	slices.Sort(ps)
	return ps
}

// A lot created with children is inserted between its parent and them, and
// takes over their usage.
func TestAddLotWithChildrenInsertsBetween(t *testing.T) {
	m := seedForInsertion(t)
	if err := m.AddLot(LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"root"},
		MPA: nonExpiringMPA(50, -1, -1), Children: []string{"a"}}, "fed"); err != nil {
		t.Fatalf("add mid with child a: %v", err)
	}
	if got := parentsOf(t, m, "a"); !slices.Equal(got, []string{"mid"}) {
		t.Fatalf("parents of a = %v, want [mid]", got)
	}
	for _, name := range []string{"mid", "root"} {
		v, err := m.GetLot(name)
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		if v.Usage.ChildrenBytes != 7 {
			t.Errorf("%s children_bytes = %d, want 7", name, v.Usage.ChildrenBytes)
		}
	}
}

// Every refusal leaves the database as it was: the new lot is not created and
// the child keeps its parent.
func TestAddLotWithChildrenRefusals(t *testing.T) {
	cases := []struct {
		name string
		spec LotSpec
	}{
		{"missing child", LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"root"},
			MPA: nonExpiringMPA(50, -1, -1), Children: []string{"nope"}}},
		// The reference returns success and leaves such a child alone.
		{"child of another parent", LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"other"},
			MPA: nonExpiringMPA(50, -1, -1), Children: []string{"a"}}},
		{"cycle", LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"a"},
			MPA: nonExpiringMPA(5, -1, -1), Children: []string{"root"}}},
		{"itself", LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"root"},
			MPA: nonExpiringMPA(50, -1, -1), Children: []string{"mid"}}},
		// a's 10 does not fit in mid's 5 (axiom 1).
		{"child larger than the new lot", LotSpec{LotName: "mid", Owner: "fed", Parents: []string{"root"},
			MPA: nonExpiringMPA(5, -1, -1), Children: []string{"a"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := seedForInsertion(t)
			addRoot(t, m, "other", 100)
			err := m.AddLot(tc.spec, "")
			if !errors.Is(err, ErrInvalidLot) {
				t.Fatalf("expected ErrInvalidLot, got %v", err)
			}
			if ok, _ := m.LotExists("mid"); ok {
				t.Error("refused lot was created")
			}
			if got := parentsOf(t, m, "a"); !slices.Equal(got, []string{"root"}) {
				t.Errorf("parents of a = %v, want [root]", got)
			}
		})
	}
}

// The caller must be allowed to modify the child as well as create the lot.
func TestAddLotWithChildrenRequiresChildOwnership(t *testing.T) {
	m := seedForInsertion(t)
	// "stranger" owns a lot under root, so it may create below it, but it owns
	// neither a nor an ancestor of a.
	if err := m.AddLot(LotSpec{LotName: "s", Owner: "stranger", Parents: []string{"root"},
		MPA: nonExpiringMPA(20, -1, -1)}, ""); err != nil {
		t.Fatalf("add s: %v", err)
	}
	// Parenting mid on s is what lets stranger create it; parenting it on root
	// as well is what makes a an insertable child.
	err := m.AddLot(LotSpec{LotName: "mid", Owner: "stranger", Parents: []string{"root", "s"},
		MPA: nonExpiringMPA(10, -1, -1), Children: []string{"a"}}, "stranger")
	if !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized, got %v", err)
	}
	if got := parentsOf(t, m, "a"); !slices.Equal(got, []string{"root"}) {
		t.Errorf("parents of a = %v, want [root]", got)
	}
}
