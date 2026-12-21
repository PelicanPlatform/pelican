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
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AddLot creates a new lot, its parent edges, its paths, and a zeroed usage row,
// all in one transaction. The caller must own at least one parent, unless the
// lot is self-parented (a new root) or the call is a trusted/system call
// (empty caller) or AdminOverride is set. Owner authentication is the adapter's
// responsibility; this method enforces only the ownership relationships the
// model requires.
func (m *Manager) AddLot(spec LotSpec, caller string) error {
	spec.Paths = normalizedPaths(spec.Paths)
	if err := validateLotSpec(spec); err != nil {
		return err
	}
	// Store the tier's canonical spelling: ParseTier accepts any case, and
	// the parent check and resolution compare the stored value.
	tier, err := ParseTier(string(spec.Tier))
	if err != nil {
		return err
	}
	spec.Tier = tier
	now := m.nowMs()
	return m.db.Transaction(func(tx *gorm.DB) error {
		var exists int64
		if err := tx.Model(&Lot{}).Where("lot_name = ?", spec.LotName).Count(&exists).Error; err != nil {
			return wrap(err, "checking for existing lot")
		}
		if exists > 0 {
			return ErrLotExists
		}
		for _, p := range spec.Parents {
			if p == spec.LotName {
				continue // self-parent: the lot is its own root
			}
			var pc int64
			if err := tx.Model(&Lot{}).Where("lot_name = ?", p).Count(&pc).Error; err != nil {
				return wrap(err, "checking parent existence")
			}
			if pc == 0 {
				return wrapf(ErrInvalidLot, "parent %q of lot %q does not exist", p, spec.LotName)
			}
			if err := requireSameTier(tx, p, spec.LotName, spec.Tier); err != nil {
				return err
			}
		}
		if err := m.authorizeCreate(tx, spec, caller); err != nil {
			return err
		}

		lot := Lot{
			LotName:            spec.LotName,
			Owner:              spec.Owner,
			DedicatedBytes:     spec.MPA.DedicatedBytes,
			OpportunisticBytes: spec.MPA.OpportunisticBytes,
			MaxNumObjects:      spec.MPA.MaxNumObjects,
			CreationTime:       spec.MPA.CreationTime,
			ExpirationTime:     spec.MPA.ExpirationTime,
			DeletionTime:       spec.MPA.DeletionTime,
			CreatedAt:          now,
			UpdatedAt:          now,
			Tier:               spec.Tier,
			Renewable:          spec.Renewable,
		}
		if err := tx.Create(&lot).Error; err != nil {
			return wrap(err, "creating lot row")
		}
		for _, p := range spec.Parents {
			if err := tx.Create(&LotParent{LotName: spec.LotName, Parent: p}).Error; err != nil {
				return wrap(err, "creating parent edge")
			}
		}
		for _, ps := range spec.Paths {
			if err := tx.Create(&LotPath{LotName: spec.LotName, Path: ps.Path, Recursive: ps.Recursive, Exclude: ps.Exclude}).Error; err != nil {
				return wrap(err, "creating path")
			}
		}
		if err := tx.Create(&LotUsage{LotName: spec.LotName}).Error; err != nil {
			return wrap(err, "creating usage row")
		}
		if err := computeAndStoreAttributions(tx, spec.LotName, spec.MPA, spec.Parents, spec.ParentAttributions); err != nil {
			return err
		}
		if err := m.validateAxioms(tx, spec.LotName, false); err != nil {
			return err
		}
		if len(spec.Children) > 0 {
			return m.adoptChildren(tx, spec, caller)
		}
		return nil
	})
}

// requireSameTier refuses to make parent a parent of a lot in tier: a lot's
// usage counts toward its ancestors' quotas, and bytes in one tier say nothing
// about the space left in the other.
func requireSameTier(tx *gorm.DB, parent, lotName string, tier Tier) error {
	var tiers []Tier
	if err := tx.Model(&Lot{}).Where("lot_name = ?", parent).Pluck("tier", &tiers).Error; err != nil {
		return wrap(err, "checking parent tier")
	}
	if len(tiers) == 0 {
		return wrapf(ErrInvalidLot, "parent %q of lot %q does not exist", parent, lotName)
	}
	if got := tiers[0].orLocal(); got != tier.orLocal() {
		return wrapf(ErrInvalidLot, "parent %q of lot %q is in the %s tier, not the %s tier", parent, lotName, got, tier.orLocal())
	}
	return nil
}

// allParentNames returns every parent name of a lot (including a self-parent),
// scoped to the transaction.
func allParentNames(tx *gorm.DB, lotName string) ([]string, error) {
	var edges []LotParent
	if err := tx.Where("lot_name = ?", lotName).Find(&edges).Error; err != nil {
		return nil, wrap(err, "loading parents")
	}
	out := make([]string, 0, len(edges))
	for _, e := range edges {
		out = append(out, e.Parent)
	}
	return out, nil
}

// GetLot returns a lot with its immediate parents, paths, and usage.
func (m *Manager) GetLot(name string) (*LotView, error) {
	lot, err := m.loadLot(m.db, name)
	if err != nil {
		return nil, err
	}
	parents, err := m.GetParents(name, false, true)
	if err != nil {
		return nil, err
	}
	var paths []LotPath
	if err := m.db.Where("lot_name = ?", name).Order("path").Find(&paths).Error; err != nil {
		return nil, wrap(err, "loading paths")
	}
	usage := LotUsage{LotName: name}
	if err := m.db.Where("lot_name = ?", name).First(&usage).Error; err != nil && err != gorm.ErrRecordNotFound {
		return nil, wrap(err, "loading usage")
	}
	return &LotView{Lot: *lot, Parents: parents, Paths: toPathSpecs(paths), Usage: usage}, nil
}

// UpdateLot updates a lot's owner and/or management-policy attributes. The
// caller must own the lot or one of its parents (or AdminOverride / system).
func (m *Manager) UpdateLot(update LotUpdate, caller string) error {
	if update.MPA != nil {
		if err := validateMPA(*update.MPA); err != nil {
			return err
		}
	}
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, update.LotName)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}
		fields := map[string]any{"updated_at": m.nowMs()}
		if update.Owner != nil {
			if *update.Owner == "" {
				return wrapf(ErrInvalidLot, "owner cannot be set to empty")
			}
			fields["owner"] = *update.Owner
		}
		if update.MPA != nil {
			fields["dedicated_bytes"] = update.MPA.DedicatedBytes
			fields["opportunistic_bytes"] = update.MPA.OpportunisticBytes
			fields["max_num_objects"] = update.MPA.MaxNumObjects
			fields["creation_time"] = update.MPA.CreationTime
			fields["expiration_time"] = update.MPA.ExpirationTime
			fields["deletion_time"] = update.MPA.DeletionTime
		}
		if err := tx.Model(&Lot{}).Where("lot_name = ?", update.LotName).Updates(fields).Error; err != nil {
			return wrap(err, "updating lot")
		}
		// An MPA or attribution change can alter attributions and break axioms
		// for this lot or its children; recompute and revalidate. An owner-only
		// update leaves attributions untouched.
		if update.MPA != nil || update.ParentAttributions != nil {
			updated, err := m.loadLot(tx, update.LotName)
			if err != nil {
				return err
			}
			parentNames, err := allParentNames(tx, update.LotName)
			if err != nil {
				return err
			}
			if err := reapplyAttributions(tx, update.LotName, mpaOf(*updated), parentNames, update.ParentAttributions); err != nil {
				return err
			}
			if err := m.validateAxioms(tx, update.LotName, true); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddToLot adds parents and/or paths to an existing lot. Duplicate edges/paths
// are ignored. The caller must own the lot or one of its parents.
func (m *Manager) AddToLot(add LotAddition, caller string) error {
	add.Paths = normalizedPaths(add.Paths)
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, add.LotName)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}
		// A parent that is already a descendant would close a cycle in
		// lot_parents. Nothing downstream tolerates one: the hierarchy walkers
		// would silently return a subtree that contains its own ancestor, and the
		// recursive depth query behind eviction ordering would not terminate.
		// Resolve the descendant set once, only when there is a real parent to
		// check (a self-edge is the root marker and is always fine).
		var descendants map[string]bool
		for _, p := range add.Parents {
			if p == "" {
				return wrapf(ErrInvalidLot, "cannot add empty parent")
			}
			if p != add.LotName {
				var pc int64
				if err := tx.Model(&Lot{}).Where("lot_name = ?", p).Count(&pc).Error; err != nil {
					return wrap(err, "checking parent existence")
				}
				if pc == 0 {
					return wrapf(ErrInvalidLot, "parent %q does not exist", p)
				}
				if err := requireSameTier(tx, p, add.LotName, lot.Tier); err != nil {
					return err
				}
				if descendants == nil {
					names, err := descendantsVia(tx, add.LotName)
					if err != nil {
						return err
					}
					descendants = make(map[string]bool, len(names))
					for _, n := range names {
						descendants[n] = true
					}
				}
				if descendants[p] {
					return wrapf(ErrInvalidLot, "cannot make %q a parent of %q: it is already a descendant, which would create a cycle", p, add.LotName)
				}
			}
			edge := LotParent{LotName: add.LotName, Parent: p}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&edge).Error; err != nil {
				return wrap(err, "adding parent edge")
			}
		}
		for _, ps := range add.Paths {
			if ps.Path == "" {
				return wrapf(ErrInvalidLot, "cannot add empty path")
			}
			row := LotPath{LotName: add.LotName, Path: ps.Path, Recursive: ps.Recursive, Exclude: ps.Exclude}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
				return wrap(err, "adding path")
			}
		}
		// Adding parents (or supplying attributions) changes the attribution
		// distribution and requires revalidation.
		if len(add.Parents) > 0 || add.ParentAttributions != nil {
			parentNames, err := allParentNames(tx, add.LotName)
			if err != nil {
				return err
			}
			if err := computeAndStoreAttributions(tx, add.LotName, mpaOf(*lot), parentNames, add.ParentAttributions); err != nil {
				return err
			}
			if err := m.validateAxioms(tx, add.LotName, false); err != nil {
				return err
			}
		}
		// New parents (and everything above them) gained this lot's subtree.
		// Computed after the edges exist, so the new chain is included.
		if len(add.Parents) > 0 {
			affected, err := ancestorsVia(tx, add.LotName)
			if err != nil {
				return err
			}
			if err := refreshChildrenRollup(tx, affected); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemoveParents removes parent edges from a lot. The lot must retain at least
// one parent.
func (m *Manager) RemoveParents(rm LotParentRemoval, caller string) error {
	if len(rm.Parents) == 0 {
		return nil
	}
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, rm.LotName)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}
		// The parents being detached, and everything above them, lose this
		// lot's subtree. Their chains are captured before the delete; removing
		// a lot->parent edge does not change the parent's own ancestors, but
		// the parents themselves are only reachable from here beforehand.
		var affected []string
		for _, p := range rm.Parents {
			chain, err := ancestorsAndSelf(tx, p)
			if err != nil {
				return err
			}
			affected = append(affected, chain...)
		}
		if err := tx.Where("lot_name = ? AND parent IN ?", rm.LotName, rm.Parents).Delete(&LotParent{}).Error; err != nil {
			return wrap(err, "removing parent edges")
		}
		var remaining int64
		if err := tx.Model(&LotParent{}).Where("lot_name = ?", rm.LotName).Count(&remaining).Error; err != nil {
			return wrap(err, "counting remaining parents")
		}
		if remaining == 0 {
			return wrapf(ErrInvalidLot, "lot %q must retain at least one parent", rm.LotName)
		}
		// Parents changed: recompute attributions over the remaining parents,
		// preserving the explicit shares of the ones that survive. Only the
		// departing parents' shares are released into the equal-split remainder.
		parentNames, err := allParentNames(tx, rm.LotName)
		if err != nil {
			return err
		}
		if err := reapplyAttributions(tx, rm.LotName, mpaOf(*lot), parentNames, nil); err != nil {
			return err
		}
		if err := m.validateAxioms(tx, rm.LotName, false); err != nil {
			return err
		}
		return refreshChildrenRollup(tx, affected)
	})
}

// RemovePaths removes paths from a lot.
func (m *Manager) RemovePaths(rm LotPathRemoval, caller string) error {
	if len(rm.Paths) == 0 {
		return nil
	}
	normPaths := make([]string, len(rm.Paths))
	for i, p := range rm.Paths {
		normPaths[i] = normalizePath(p)
	}
	rm.Paths = normPaths
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, rm.LotName)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}
		if err := tx.Where("lot_name = ? AND path IN ?", rm.LotName, rm.Paths).Delete(&LotPath{}).Error; err != nil {
			return wrap(err, "removing paths")
		}
		return nil
	})
}

// ReplacePaths replaces paths of a lot -- renaming them, changing their
// flags, or both -- in one transaction, so a refused or interrupted update
// never leaves the lot without a path it had. Each replacement drops Current
// (if the lot has it) and any row the lot already has for New, then stores
// New with the given flags.
func (m *Manager) ReplacePaths(lotName string, replacements []PathReplacement, caller string) error {
	if len(replacements) == 0 {
		return nil
	}
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, lotName)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}
		for _, r := range replacements {
			current, next := normalizePath(r.Current), normalizePath(r.New)
			var existing []LotPath
			if err := tx.Where("lot_name = ? AND path = ?", lotName, current).Limit(1).Find(&existing).Error; err != nil {
				return wrap(err, "loading path")
			}
			exclude := len(existing) > 0 && existing[0].Exclude
			if r.Exclude != nil {
				exclude = *r.Exclude
			}
			if err := tx.Where("lot_name = ? AND path IN ?", lotName, []string{current, next}).Delete(&LotPath{}).Error; err != nil {
				return wrap(err, "removing path")
			}
			row := LotPath{LotName: lotName, Path: next, Recursive: r.Recursive, Exclude: exclude}
			if err := tx.Create(&row).Error; err != nil {
				return wrap(err, "adding path")
			}
		}
		return nil
	})
}

// RemoveLot deletes a lot. With opts.Recursive, the lot and all descendants are
// removed. Otherwise the lot's direct children are reparented to the lot's
// parents before deletion; removing a childless lot always succeeds, but
// non-recursively removing a root that still has children is rejected (the
// children would be orphaned).
func (m *Manager) RemoveLot(name string, opts RemoveOptions, caller string) error {
	return m.db.Transaction(func(tx *gorm.DB) error {
		lot, err := m.loadLot(tx, name)
		if err != nil {
			return err
		}
		if err := m.authorizeModify(tx, *lot, caller); err != nil {
			return err
		}

		if opts.Recursive {
			victims, err := m.descendantsAndSelf(tx, name)
			if err != nil {
				return err
			}
			// The surviving ancestors lose this whole subtree from their
			// rollups. Their identity has to be captured before the delete
			// cascades the edges that name them.
			affected, err := ancestorsVia(tx, name)
			if err != nil {
				return err
			}
			// Deleting each lot row cascades its paths, usage, reclamation, and
			// own parent edges via ON DELETE CASCADE.
			if err := tx.Where("lot_name IN ?", victims).Delete(&Lot{}).Error; err != nil {
				return wrap(err, "deleting lot subtree")
			}
			return refreshChildrenRollup(tx, affected)
		}

		// As above: capture the ancestors that will need a rollup refresh while
		// the edges naming them still exist. The reparented children stay in the
		// tree, but this lot's own self usage leaves it.
		affected, err := ancestorsVia(tx, name)
		if err != nil {
			return err
		}

		// Non-recursive: reparent direct children to this lot's parents.
		var parentEdges []LotParent
		if err := tx.Where("lot_name = ?", name).Find(&parentEdges).Error; err != nil {
			return wrap(err, "loading lot parents")
		}
		newParents := make([]string, 0, len(parentEdges))
		for _, e := range parentEdges {
			if e.Parent != name { // skip self-parent
				newParents = append(newParents, e.Parent)
			}
		}

		var childEdges []LotParent
		if err := tx.Where("parent = ? AND lot_name != ?", name, name).Find(&childEdges).Error; err != nil {
			return wrap(err, "loading child edges")
		}
		if len(childEdges) > 0 && len(newParents) == 0 {
			return wrapf(ErrInvalidLot, "cannot remove root lot %q non-recursively while it has children", name)
		}
		for _, ce := range childEdges {
			// Drop the edge to the removed lot, attach to each surviving parent.
			if err := tx.Where("lot_name = ? AND parent = ?", ce.LotName, name).Delete(&LotParent{}).Error; err != nil {
				return wrap(err, "detaching child edge")
			}
			for _, np := range newParents {
				edge := LotParent{LotName: ce.LotName, Parent: np}
				if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&edge).Error; err != nil {
					return wrap(err, "reparenting child")
				}
			}
		}

		if err := tx.Where("lot_name = ?", name).Delete(&Lot{}).Error; err != nil {
			return wrap(err, "deleting lot")
		}
		// Reparented children gained/lost a parent; recompute their attributions
		// (clearing rows that referenced the removed lot) and revalidate.
		for _, ce := range childEdges {
			childLot, err := m.loadLot(tx, ce.LotName)
			if err != nil {
				return err
			}
			parentNames, err := allParentNames(tx, ce.LotName)
			if err != nil {
				return err
			}
			if err := computeAndStoreAttributions(tx, ce.LotName, mpaOf(*childLot), parentNames, nil); err != nil {
				return err
			}
			if err := m.validateAxioms(tx, ce.LotName, false); err != nil {
				return err
			}
		}
		return refreshChildrenRollup(tx, affected)
	})
}

// RemoveLotRecursive deletes a lot and all of its descendants.
func (m *Manager) RemoveLotRecursive(name, caller string) error {
	return m.RemoveLot(name, RemoveOptions{Recursive: true}, caller)
}

// descendantsAndSelf returns name plus all of its descendants, cycle-safe.
func (m *Manager) descendantsAndSelf(tx *gorm.DB, name string) ([]string, error) {
	seen := map[string]bool{name: true}
	out := []string{name}
	queue := []string{name}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		var edges []LotParent
		if err := tx.Where("parent = ? AND lot_name != ?", cur, cur).Find(&edges).Error; err != nil {
			return nil, wrap(err, "walking descendants")
		}
		for _, e := range edges {
			if !seen[e.LotName] {
				seen[e.LotName] = true
				out = append(out, e.LotName)
				queue = append(queue, e.LotName)
			}
		}
	}
	return out, nil
}

// ownerOfAncestors returns the set of owners of the named lots and all of their
// recursive ancestors. A caller in this set owns a lot or one of its ancestors
// and is therefore authorized to operate on the subtree.
func (m *Manager) ownerOfAncestors(tx *gorm.DB, names ...string) (map[string]bool, error) {
	owners := map[string]bool{}
	seen := map[string]bool{}
	var walk func(name string) error
	walk = func(name string) error {
		if seen[name] {
			return nil
		}
		seen[name] = true
		lot, err := m.loadLot(tx, name)
		if err != nil {
			return err
		}
		owners[lot.Owner] = true
		ancestors, err := ancestorsVia(tx, name)
		if err != nil {
			return err
		}
		for _, a := range ancestors {
			al, err := m.loadLot(tx, a)
			if err != nil {
				return err
			}
			owners[al.Owner] = true
		}
		return nil
	}
	for _, n := range names {
		if err := walk(n); err != nil {
			return nil, err
		}
	}
	return owners, nil
}

// authorizeCreate enforces the create-time ownership rule: the caller must own
// one of the new lot's parents or a recursive ancestor thereof (so the owner of
// "root" can create anywhere beneath it). Empty caller is a trusted/system call
// (e.g. bootstrap of root/default lots); AdminOverride bypasses the check.
func (m *Manager) authorizeCreate(tx *gorm.DB, spec LotSpec, caller string) error {
	if caller == "" || m.opts.AdminOverride {
		return nil
	}
	// A lot that is *only* its own parent is a new root: there is no existing lot
	// to check ownership against. Naming yourself among several parents does not
	// earn that exemption -- the other parents are still someone else's lots, and
	// skipping the check for them lets any caller graft a lot (with its path
	// claim, and with itself as owner) anywhere in the hierarchy.
	if len(spec.Parents) == 1 && spec.Parents[0] == spec.LotName {
		return nil
	}
	nonSelf := make([]string, 0, len(spec.Parents))
	for _, p := range spec.Parents {
		if p == spec.LotName {
			continue
		}
		nonSelf = append(nonSelf, p)
	}
	owners, err := m.ownerOfAncestors(tx, nonSelf...)
	if err != nil {
		return err
	}
	if owners[caller] {
		return nil
	}
	return wrapf(ErrNotAuthorized, "caller %q owns no parent or ancestor of lot %q", caller, spec.LotName)
}

// authorizeModify enforces the modify-time ownership rule: the caller must own
// one of the lot's (recursive) ancestors, or be a trusted/system/admin caller.
// A lot's own owner owns the data in it, not the lot: otherwise it could grow
// its own reservation or extend its own lifetime. The exception is a lot that
// is its own parent (a root), whose owner owns the lot too. This matches the
// C++ library's check_context_for_parents.
func (m *Manager) authorizeModify(tx *gorm.DB, lot Lot, caller string) error {
	if caller == "" || m.opts.AdminOverride {
		return nil
	}
	var parents []string
	if err := tx.Model(&LotParent{}).Where("lot_name = ?", lot.LotName).Pluck("parent", &parents).Error; err != nil {
		return wrap(err, "loading parents")
	}
	owners, err := m.ownerOfAncestors(tx, parents...)
	if err != nil {
		return err
	}
	if owners[caller] {
		return nil
	}
	return wrapf(ErrNotAuthorized, "caller %q owns no ancestor of lot %q", caller, lot.LotName)
}
