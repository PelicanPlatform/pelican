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
	"fmt"
	"math"
	"sort"
	"strings"

	"gorm.io/gorm"
)

// A lot is immutable in its window, so a reservation that has to outlast one
// window is renewed by minting a successor: a new lot with the same owner,
// tier and paths whose creation_time is the predecessor's expiration_time.
// Pelican renews every namespace's lot this way. Such a run of contiguous
// generations is a lineage, and for the third axiom it stands in for any one
// of its generations: a child whose window fits the lineage's is never active
// while no generation is, and CarryOverChildren moves it from each expiring
// generation onto the next one before the old one expires.
//
// Only lots the renewal scheduler made (LotSpec.Renewable) are generations.
// Any other lot -- one created through the API, the C ABI or configuration --
// is a lineage of its own, whatever its owner, paths and window: a lot that
// merely looks like a namespace's next generation does not continue it.

// lineage returns the run of contiguous generations lot belongs to, oldest
// first, lot included, as far as it reaches over [fromMs, toMs): generations
// that end at or before fromMs, or start at or after toMs, are left out (a
// namespace keeps two months of them). A lot that is not a generation the
// renewal scheduler made, has a non-expiring or partly-set window, or has
// been reclaimed, is a lineage of its own.
func lineage(tx *gorm.DB, lot Lot, fromMs, toMs int64) ([]Lot, error) {
	if !lot.Renewable || !hasFiniteWindow(lot) {
		return []Lot{lot}, nil
	}
	key, err := pathSetKey(tx, lot.LotName)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{lot.LotName: true}
	var before []Lot
	for cur := lot; cur.CreationTime > fromMs; {
		prev, err := adjacentGeneration(tx, cur, key, "expiration_time = ?", cur.CreationTime, seen)
		if err != nil {
			return nil, err
		}
		if prev == nil {
			break
		}
		before = append(before, *prev)
		cur = *prev
	}
	out := make([]Lot, 0, len(before)+1)
	for i := len(before) - 1; i >= 0; i-- {
		out = append(out, before[i])
	}
	out = append(out, lot)
	for cur := lot; cur.ExpirationTime < toMs; {
		next, err := adjacentGeneration(tx, cur, key, "creation_time = ?", cur.ExpirationTime, seen)
		if err != nil {
			return nil, err
		}
		if next == nil {
			break
		}
		out = append(out, *next)
		cur = *next
	}
	return out, nil
}

// continuation returns the generation that continues lot, or nil.
func continuation(tx *gorm.DB, lot Lot) (*Lot, error) {
	if !lot.Renewable || !hasFiniteWindow(lot) {
		return nil, nil
	}
	key, err := pathSetKey(tx, lot.LotName)
	if err != nil {
		return nil, err
	}
	return adjacentGeneration(tx, lot, key, "creation_time = ?", lot.ExpirationTime, map[string]bool{lot.LotName: true})
}

// adjacentGeneration finds the unreclaimed generation that directly precedes
// or follows lot (as the condition on the window says), with lot's owner,
// tier and paths. A generation never sits below another in the hierarchy, so
// one that does is not taken for its neighbour. When several qualify, the one
// first by name is taken, so the answer is stable.
func adjacentGeneration(tx *gorm.DB, lot Lot, key, cond string, at int64, seen map[string]bool) (*Lot, error) {
	var candidates []Lot
	if err := tx.Where("renewable AND owner = ? AND tier = ? AND "+cond, lot.Owner, lot.Tier, at).
		Where("lot_name NOT IN (?)", tx.Model(&LotReclamation{}).Select("lot_name")).
		Order("lot_name").Find(&candidates).Error; err != nil {
		return nil, wrap(err, "loading the generations of a lot")
	}
	for i := range candidates {
		c := candidates[i]
		if seen[c.LotName] || !hasFiniteWindow(c) {
			continue
		}
		k, err := pathSetKey(tx, c.LotName)
		if err != nil {
			return nil, err
		}
		if k != key {
			continue
		}
		related, err := hierarchicallyRelated(tx, lot.LotName, c.LotName)
		if err != nil {
			return nil, err
		}
		if !related {
			seen[c.LotName] = true
			return &c, nil
		}
	}
	return nil, nil
}

// hierarchicallyRelated reports whether either lot is a descendant of the
// other.
func hierarchicallyRelated(tx *gorm.DB, a, b string) (bool, error) {
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		above, err := ancestorsVia(tx, pair[0])
		if err != nil {
			return false, err
		}
		for _, d := range above {
			if d == pair[1] {
				return true, nil
			}
		}
	}
	return false, nil
}

func hasFiniteWindow(l Lot) bool {
	return l.CreationTime != 0 && l.ExpirationTime != 0 && l.DeletionTime != 0
}

// pathSetKey is a lot's paths, with their flags, in a comparable form.
func pathSetKey(tx *gorm.DB, lotName string) (string, error) {
	var rows []LotPath
	if err := tx.Where("lot_name = ?", lotName).Find(&rows).Error; err != nil {
		return "", wrap(err, "loading paths")
	}
	parts := make([]string, len(rows))
	for i, r := range rows {
		parts[i] = fmt.Sprintf("%s\x00%t\x00%t", r.Path, r.Recursive, r.Exclude)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\x01"), nil
}

// fitsLineage reports whether child's window fits parent's lineage gens
// (oldest first): it starts no earlier than the first generation, ends after
// parent starts and no later than the last generation ends, and it is
// deleted no later than the generation it expires in.
func fitsLineage(child, parent Lot, gens []Lot) bool {
	if len(gens) == 0 || child.CreationTime < gens[0].CreationTime || child.ExpirationTime <= parent.CreationTime {
		return false
	}
	// A lot cannot cover itself.
	for _, g := range gens {
		if g.LotName == child.LotName {
			return false
		}
	}
	latest, ok := deletionLimit(gens, child.ExpirationTime)
	return ok && child.DeletionTime <= latest
}

// deletionLimit returns the deletion_time of the generation a child expiring
// at expiration expires in, and false if it expires after all of them.
func deletionLimit(gens []Lot, expiration int64) (int64, bool) {
	for _, g := range gens {
		if expiration <= g.ExpirationTime {
			return g.DeletionTime, true
		}
	}
	return 0, false
}

// CoverageLimits returns the latest expiration_time a child of lotName may
// have -- the end of the lot's window, or of the last lot renewing it -- and
// the latest deletion_time for a child expiring at expiration, or at that
// latest time if expiration is later. bounded is false when lotName never
// expires, or its window is not fully set.
func (m *Manager) CoverageLimits(lotName string, expiration int64) (latestExpiration, latestDeletion int64, bounded bool, err error) {
	lot, err := m.loadLot(m.db, lotName)
	if err != nil {
		return 0, 0, false, err
	}
	if !hasFiniteWindow(*lot) {
		return 0, 0, false, nil
	}
	gens, err := lineage(m.db, *lot, lot.CreationTime, math.MaxInt64)
	if err != nil {
		return 0, 0, false, err
	}
	latestExpiration = gens[len(gens)-1].ExpirationTime
	latestDeletion, _ = deletionLimit(gens, min(expiration, latestExpiration))
	return latestExpiration, latestDeletion, true, nil
}

// errAlreadyMoved is a carry-over that found its edge gone: someone else
// moved the child first.
var errAlreadyMoved = errors.New("already moved")

// CarriedOver is one child CarryOverChildren moved, or tried to.
type CarriedOver struct {
	Child, From, To string
	// Err is why the child could not be moved; it then expires with From.
	Err error
}

// CarryOverChildren moves the unexpired children that outlive a generation
// expiring at or before beforeMs onto the generation that continues it, so
// that they do not expire with it. A child that cannot be moved -- there is no
// continuation, or it does not fit the continuation's capacity -- is reported
// with the reason and left where it is.
func (m *Manager) CarryOverChildren(beforeMs int64) ([]CarriedOver, error) {
	type edge struct {
		Child, Parent string
	}
	var edges []edge
	reclaimed := m.db.Model(&LotReclamation{}).Select("lot_name")
	if err := m.db.Table("lot_parents AS lp").
		Select("lp.lot_name AS child, lp.parent AS parent").
		Joins("JOIN lots AS p ON p.lot_name = lp.parent").
		Joins("JOIN lots AS c ON c.lot_name = lp.lot_name").
		Where("lp.lot_name != lp.parent").
		Where("p.renewable AND p.creation_time != 0 AND p.expiration_time != 0 AND p.deletion_time != 0 AND p.expiration_time <= ?", beforeMs).
		Where("c.expiration_time > p.expiration_time AND c.expiration_time > ?", m.nowMs()).
		Where("lp.lot_name NOT IN (?)", reclaimed).
		Where("lp.parent NOT IN (?)", reclaimed).
		Order("lp.parent, lp.lot_name").
		Scan(&edges).Error; err != nil {
		return nil, wrap(err, "finding children that outlive their parent")
	}
	out := make([]CarriedOver, 0, len(edges))
	for _, e := range edges {
		result := CarriedOver{Child: e.Child, From: e.Parent}
		if m.beforeCarryOver != nil {
			m.beforeCarryOver(e.Child, e.Parent)
		}
		result.Err = m.db.Transaction(func(tx *gorm.DB) error {
			// Another carry-over -- in this process or another sharing the
			// database -- may have moved the child since the query above.
			var still int64
			if err := tx.Model(&LotParent{}).Where("lot_name = ? AND parent = ?", e.Child, e.Parent).Count(&still).Error; err != nil {
				return wrap(err, "checking parent edge")
			}
			if still == 0 {
				return errAlreadyMoved
			}
			from, err := m.loadLot(tx, e.Parent)
			if err != nil {
				return err
			}
			next, err := continuation(tx, *from)
			if err != nil {
				return err
			}
			if next == nil {
				return wrapf(ErrInvalidLot, "nothing continues lot %q", e.Parent)
			}
			result.To = next.LotName
			return m.replaceParent(tx, e.Child, e.Parent, next.LotName)
		})
		if errors.Is(result.Err, errAlreadyMoved) {
			continue
		}
		out = append(out, result)
	}
	return out, nil
}

// replaceParent moves child from one parent to another, keeping the share of
// child the old parent was attributed.
func (m *Manager) replaceParent(tx *gorm.DB, childName, from, to string) error {
	child, err := m.loadLot(tx, childName)
	if err != nil {
		return err
	}
	if to == childName || to == from {
		return wrapf(ErrInvalidLot, "cannot move lot %q from %q to %q", childName, from, to)
	}
	if err := requireSameTier(tx, to, childName, child.Tier); err != nil {
		return err
	}
	descendants, err := descendantsVia(tx, childName)
	if err != nil {
		return err
	}
	for _, d := range descendants {
		if d == to {
			return wrapf(ErrInvalidLot, "cannot make %q a parent of %q: it is already a descendant, which would create a cycle", to, childName)
		}
	}
	stored, err := storedAttributions(tx, childName)
	if err != nil {
		return err
	}
	if share, ok := stored[from]; ok {
		delete(stored, from)
		stored[to] = share
	}
	affected, err := ancestorsAndSelf(tx, from)
	if err != nil {
		return err
	}
	if err := tx.Where("lot_name = ? AND parent = ?", childName, from).Delete(&LotParent{}).Error; err != nil {
		return wrap(err, "removing parent edge")
	}
	if err := tx.Create(&LotParent{LotName: childName, Parent: to}).Error; err != nil {
		return wrap(err, "adding parent edge")
	}
	parents, err := allParentNames(tx, childName)
	if err != nil {
		return err
	}
	if err := computeAndStoreAttributions(tx, childName, mpaOf(*child), parents, stored); err != nil {
		if err := computeAndStoreAttributions(tx, childName, mpaOf(*child), parents, nil); err != nil {
			return err
		}
	}
	if err := m.validateAxioms(tx, childName, false); err != nil {
		return err
	}
	toChain, err := ancestorsAndSelf(tx, to)
	if err != nil {
		return err
	}
	return refreshChildrenRollup(tx, append(affected, toChain...))
}
