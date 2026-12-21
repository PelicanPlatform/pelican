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

	"gorm.io/gorm"
)

// adoptChildren inserts a newly created lot between its parents and the
// existing lots named in spec.Children, inside AddLot's transaction.
//
// This is the reference library's insertion: for every (parent, child) pair
// where the child currently has that parent, the child's edge to the parent
// is replaced by an edge to the new lot. A listed child that has none of the
// new lot's parents is refused rather than left untouched -- the reference
// silently ignores it, so a caller asking for a child got a success return
// and no child.
func (m *Manager) adoptChildren(tx *gorm.DB, spec LotSpec, caller string) error {
	parents := make(map[string]bool, len(spec.Parents))
	for _, p := range spec.Parents {
		if p != spec.LotName {
			parents[p] = true
		}
	}

	// A child that is already an ancestor of one of the new lot's parents
	// would close a cycle once it hangs below the new lot.
	ancestors := map[string]bool{}
	for p := range parents {
		chain, err := ancestorsAndSelf(tx, p)
		if err != nil {
			return err
		}
		for _, a := range chain {
			ancestors[a] = true
		}
	}

	seen := make(map[string]bool, len(spec.Children))
	for _, c := range spec.Children {
		if c == "" {
			return wrapf(ErrInvalidLot, "lot %q has an empty child name", spec.LotName)
		}
		if c == spec.LotName {
			return wrapf(ErrInvalidLot, "lot %q cannot list itself as a child", spec.LotName)
		}
		if seen[c] {
			return wrapf(ErrInvalidLot, "lot %q lists child %q more than once", spec.LotName, c)
		}
		seen[c] = true
		child, err := m.loadLot(tx, c)
		if errors.Is(err, ErrLotNotFound) {
			return wrapf(ErrInvalidLot, "child %q of lot %q does not exist", c, spec.LotName)
		} else if err != nil {
			return err
		}
		if ancestors[c] {
			return wrapf(ErrInvalidLot, "cannot make %q a child of %q: it is an ancestor of one of its parents, which would create a cycle", c, spec.LotName)
		}
		if err := requireSameTier(tx, spec.LotName, c, child.Tier.orLocal()); err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *child, caller); err != nil {
			return err
		}

		current, err := allParentNames(tx, c)
		if err != nil {
			return err
		}
		var replaced []string
		for _, p := range current {
			if parents[p] {
				replaced = append(replaced, p)
			}
		}
		if len(replaced) == 0 {
			return wrapf(ErrInvalidLot, "cannot make %q a child of %q: it has none of %q's parents, and a lot can only be inserted between a parent and that parent's existing children", c, spec.LotName, spec.LotName)
		}
		if err := tx.Where("lot_name = ? AND parent IN ?", c, replaced).Delete(&LotParent{}).Error; err != nil {
			return wrap(err, "removing replaced parent edges")
		}
		if err := tx.Create(&LotParent{LotName: c, Parent: spec.LotName}).Error; err != nil {
			return wrap(err, "adding parent edge to the inserted lot")
		}
		newParents, err := allParentNames(tx, c)
		if err != nil {
			return err
		}
		if err := reapplyAttributions(tx, c, mpaOf(*child), newParents, nil); err != nil {
			return err
		}
		if err := m.validateAxioms(tx, c, false); err != nil {
			return err
		}
	}

	// The new lot now holds the children's subtrees; check it against them
	// and roll their usage up into it (its ancestors' totals are unchanged,
	// but refreshing them costs little and keeps the rule simple).
	if err := m.validateAxioms(tx, spec.LotName, true); err != nil {
		return err
	}
	affected, err := ancestorsAndSelf(tx, spec.LotName)
	if err != nil {
		return err
	}
	return refreshChildrenRollup(tx, affected)
}
