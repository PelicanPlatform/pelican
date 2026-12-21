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
)

// UsageUpdate reports a lot's own ("self") usage in bytes/object counts. Nil
// fields are left unchanged. In delta mode each value is added to the current
// value (and may be negative, as long as the result is non-negative); in
// absolute mode each value replaces the current value (and must be non-negative).
type UsageUpdate struct {
	LotName                 string
	SelfBytes               *int64
	SelfObjects             *int64
	SelfBytesBeingWritten   *int64
	SelfObjectsBeingWritten *int64
}

// DirUsage reports usage for a path. UpdateLotUsageByDir resolves the path to
// its owning lot (attribution semantics) before applying.
type DirUsage struct {
	Path       string
	SizeBytes  int64
	NumObjects int64
}

// UsageReport is the result of GetLotUsage: per-axis self/children/total usage.
type UsageReport struct {
	LotName string

	SelfBytes     int64
	ChildrenBytes int64
	TotalBytes    int64

	SelfObjects     int64
	ChildrenObjects int64
	TotalObjects    int64

	SelfBytesBeingWritten     int64
	ChildrenBytesBeingWritten int64
	TotalBytesBeingWritten    int64

	SelfObjectsBeingWritten     int64
	ChildrenObjectsBeingWritten int64
	TotalObjectsBeingWritten    int64
}

// UpdateLotUsage applies a self-usage update to a lot and recomputes the
// children rollup for the lot's ancestors so the result is consistent. The
// caller must own the lot or a parent (empty caller = trusted/system, used by
// the cache usage reconciler).
func (m *Manager) UpdateLotUsage(u UsageUpdate, delta bool, caller string) error {
	return m.UpdateLotUsageBatch([]UsageUpdate{u}, delta, caller)
}

// UpdateLotUsageBatch applies several usage updates as one unit: a single
// transaction, and one rollup recomputation per affected ancestor no matter how
// many of its descendants changed.
//
// Callers that hold usage for many lots -- the cache's periodic reconcile, and
// the by-directory entry point -- should use this rather than looping over
// UpdateLotUsage. Each individual call is its own transaction, which under the
// project DSN means its own BEGIN IMMEDIATE on the *shared* Pelican server
// database, plus an ancestor walk whose cost is proportional to the size of the
// whole hierarchy. Looping therefore costs O(lots x hierarchy) queries while
// holding the server-wide write lock, and a failure part-way through leaves the
// earlier lots committed, so a retry double-counts them in delta mode.
func (m *Manager) UpdateLotUsageBatch(updates []UsageUpdate, delta bool, caller string) error {
	if len(updates) == 0 {
		return nil
	}
	return m.db.Transaction(func(tx *gorm.DB) error {
		affected := make([]string, 0, len(updates))
		seen := map[string]bool{}
		for _, u := range updates {
			lot, err := m.loadLot(tx, u.LotName)
			if err != nil {
				return err
			}
			if err := m.authorizeModify(tx, *lot, caller); err != nil {
				return err
			}
			if err := applySelfUsage(tx, u, delta); err != nil {
				return err
			}
			// Only a lot's ancestors can have a changed children rollup.
			ancestors, err := ancestorsVia(tx, u.LotName)
			if err != nil {
				return err
			}
			for _, a := range ancestors {
				if !seen[a] {
					seen[a] = true
					affected = append(affected, a)
				}
			}
		}
		// recalcChildren re-sums a lot's whole descendant set, so one pass per
		// affected ancestor covers every update that touched it.
		for _, a := range affected {
			if err := recalcChildren(tx, a); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpdateLotUsageByDir resolves each path entry to its owning lot (attribution
// semantics at atMs), aggregates usage per lot, applies it, and recomputes
// rollups. In absolute mode each resolved lot's self usage is set to the
// aggregated total for that lot; lots not referenced are left untouched.
func (m *Manager) UpdateLotUsageByDir(entries []DirUsage, delta bool, atMs int64, caller string) error {
	type agg struct {
		bytes int64
		obj   int64
	}
	perLot := map[string]*agg{}
	for _, e := range entries {
		lots, err := m.lotsFromDir(e.Path, TierLocal, false, atMs, true)
		if err != nil {
			return err
		}
		lot := lots[0]
		a := perLot[lot]
		if a == nil {
			a = &agg{}
			perLot[lot] = a
		}
		a.bytes += e.SizeBytes
		a.obj += e.NumObjects
	}
	updates := make([]UsageUpdate, 0, len(perLot))
	for lot, a := range perLot {
		if lot == DefaultLotName {
			// The default lot has no usage row unless it was created; skip if
			// absent rather than failing the whole batch.
			if ok, err := m.LotExists(lot); err != nil {
				return err
			} else if !ok {
				continue
			}
		}
		bytes, obj := a.bytes, a.obj
		updates = append(updates, UsageUpdate{LotName: lot, SelfBytes: &bytes, SelfObjects: &obj})
	}
	// One transaction: a failure part-way through this set would otherwise leave
	// the earlier lots committed, and a caller retrying the same batch in delta
	// mode would count them twice.
	return m.UpdateLotUsageBatch(updates, delta, caller)
}

// GetLotUsage returns the self/children/total usage for a lot. The children
// values reflect the last rollup recomputation.
func (m *Manager) GetLotUsage(lotName string) (*UsageReport, error) {
	if ok, err := m.LotExists(lotName); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrLotNotFound
	}
	var usages []LotUsage
	if err := m.db.Where("lot_name = ?", lotName).Limit(1).Find(&usages).Error; err != nil {
		return nil, wrap(err, "loading usage")
	}
	u := LotUsage{LotName: lotName}
	if len(usages) > 0 {
		u = usages[0]
	}
	return &UsageReport{
		LotName:                     lotName,
		SelfBytes:                   u.SelfBytes,
		ChildrenBytes:               u.ChildrenBytes,
		TotalBytes:                  u.SelfBytes + u.ChildrenBytes,
		SelfObjects:                 u.SelfObjects,
		ChildrenObjects:             u.ChildrenObjects,
		TotalObjects:                u.SelfObjects + u.ChildrenObjects,
		SelfBytesBeingWritten:       u.SelfBytesBeingWritten,
		ChildrenBytesBeingWritten:   u.ChildrenBytesBeingWritten,
		TotalBytesBeingWritten:      u.SelfBytesBeingWritten + u.ChildrenBytesBeingWritten,
		SelfObjectsBeingWritten:     u.SelfObjectsBeingWritten,
		ChildrenObjectsBeingWritten: u.ChildrenObjectsBeingWritten,
		TotalObjectsBeingWritten:    u.SelfObjectsBeingWritten + u.ChildrenObjectsBeingWritten,
	}, nil
}

// RecalculateChildrenUsage recomputes the children rollup for every lot. Use
// after a batch of self-usage updates or to repair drift.
func (m *Manager) RecalculateChildrenUsage() error {
	return m.db.Transaction(func(tx *gorm.DB) error {
		var names []string
		if err := tx.Model(&Lot{}).Pluck("lot_name", &names).Error; err != nil {
			return wrap(err, "listing lots")
		}
		for _, name := range names {
			if err := recalcChildren(tx, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// applySelfUsage writes the self-usage columns named in u, validating that no
// value goes negative.
func applySelfUsage(tx *gorm.DB, u UsageUpdate, delta bool) error {
	var usages []LotUsage
	if err := tx.Where("lot_name = ?", u.LotName).Limit(1).Find(&usages).Error; err != nil {
		return wrap(err, "loading current usage")
	}
	cur := LotUsage{LotName: u.LotName}
	if len(usages) > 0 {
		cur = usages[0]
	}

	fields := map[string]any{}
	if u.SelfBytes != nil {
		nv, err := newInt(cur.SelfBytes, *u.SelfBytes, delta)
		if err != nil {
			return wrapf(err, "self_bytes")
		}
		fields["self_bytes"] = nv
	}
	if u.SelfObjects != nil {
		nv, err := newInt(cur.SelfObjects, *u.SelfObjects, delta)
		if err != nil {
			return wrapf(err, "self_objects")
		}
		fields["self_objects"] = nv
	}
	if u.SelfBytesBeingWritten != nil {
		nv, err := newInt(cur.SelfBytesBeingWritten, *u.SelfBytesBeingWritten, delta)
		if err != nil {
			return wrapf(err, "self_bytes_being_written")
		}
		fields["self_bytes_being_written"] = nv
	}
	if u.SelfObjectsBeingWritten != nil {
		nv, err := newInt(cur.SelfObjectsBeingWritten, *u.SelfObjectsBeingWritten, delta)
		if err != nil {
			return wrapf(err, "self_objects_being_written")
		}
		fields["self_objects_being_written"] = nv
	}
	if len(fields) == 0 {
		return nil
	}
	// Ensure the row exists (lots created via AddLot always have one, but be
	// defensive for usage updates against externally-inserted lots).
	if len(usages) == 0 {
		if err := tx.Create(&LotUsage{LotName: u.LotName}).Error; err != nil {
			return wrap(err, "creating usage row")
		}
	}
	if err := tx.Model(&LotUsage{}).Where("lot_name = ?", u.LotName).Updates(fields).Error; err != nil {
		return wrap(err, "updating self usage")
	}
	return nil
}

func newInt(current, val int64, delta bool) (int64, error) {
	if delta {
		nv := current + val
		if nv < 0 {
			return 0, wrapf(ErrInvalidLot, "delta update would store a negative value (%d)", nv)
		}
		return nv, nil
	}
	if val < 0 {
		return 0, wrapf(ErrInvalidLot, "absolute usage value must be non-negative (%d)", val)
	}
	return val, nil
}

// refreshChildrenRollup recomputes the children_* aggregates for each named lot
// that still exists. Callers pass the lots whose descendant set a hierarchy
// mutation changed -- typically an affected lot's ancestors, captured before a
// deletion, since the edges identifying them are gone afterwards.
//
// Every hierarchy mutation needs this. children_bytes/children_objects are what
// the recursive-quota and hierarchical past-quota queries read, so a stale value
// has the purge plugin acting on bytes that are not there. Self-usage updates
// recompute the chain opportunistically, which hides the drift for any lot that
// still has a live descendant -- but a parent left childless has nothing to
// trigger it and stays wrong indefinitely.
func refreshChildrenRollup(tx *gorm.DB, names []string) error {
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		var count int64
		if err := tx.Model(&Lot{}).Where("lot_name = ?", name).Count(&count).Error; err != nil {
			return wrap(err, "checking lot existence for rollup refresh")
		}
		if count == 0 { // removed by this same mutation
			continue
		}
		if err := recalcChildren(tx, name); err != nil {
			return err
		}
	}
	return nil
}

// ancestorsAndSelf returns name together with all of its recursive ancestors --
// the set whose descendant totals change when name gains or loses a descendant.
func ancestorsAndSelf(tx *gorm.DB, name string) ([]string, error) {
	ancestors, err := ancestorsVia(tx, name)
	if err != nil {
		return nil, err
	}
	return append([]string{name}, ancestors...), nil
}

// recalcChildren sets a lot's children_* columns to the sum of its recursive
// descendants' self_* values, excluding any descendant with a reclamation row
// (matching the reference's "as of now" rollup semantics).
func recalcChildren(tx *gorm.DB, name string) error {
	descendants, err := descendantsVia(tx, name)
	if err != nil {
		return err
	}
	var sums struct {
		Bytes  int64 `gorm:"column:bytes"`
		BytesW int64 `gorm:"column:bytesw"`
		Obj    int64 `gorm:"column:obj"`
		ObjW   int64 `gorm:"column:objw"`
	}
	if len(descendants) > 0 {
		err := tx.Table("lot_usage AS lu").
			Select("COALESCE(SUM(lu.self_bytes),0) AS bytes, COALESCE(SUM(lu.self_bytes_being_written),0) AS bytesw, "+
				"COALESCE(SUM(lu.self_objects),0) AS obj, COALESCE(SUM(lu.self_objects_being_written),0) AS objw").
			Joins("LEFT JOIN lot_reclamations r ON r.lot_name = lu.lot_name").
			Where("r.lot_name IS NULL AND lu.lot_name IN ?", descendants).
			Scan(&sums).Error
		if err != nil {
			return wrap(err, "summing child usage")
		}
	}
	fields := map[string]any{
		"children_bytes":                 sums.Bytes,
		"children_bytes_being_written":   sums.BytesW,
		"children_objects":               sums.Obj,
		"children_objects_being_written": sums.ObjW,
	}
	if err := tx.Model(&LotUsage{}).Where("lot_name = ?", name).Updates(fields).Error; err != nil {
		return wrap(err, "updating children usage")
	}
	return nil
}

// ancestorsVia returns all recursive ancestors of name (excluding self),
// cycle-safe, using the supplied transaction/handle.
func ancestorsVia(tx *gorm.DB, name string) ([]string, error) {
	seen := map[string]bool{name: true}
	var out []string
	queue := []string{name}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		var edges []LotParent
		if err := tx.Where("lot_name = ? AND parent != ?", cur, cur).Find(&edges).Error; err != nil {
			return nil, wrap(err, "walking ancestors")
		}
		for _, e := range edges {
			if !seen[e.Parent] {
				seen[e.Parent] = true
				out = append(out, e.Parent)
				queue = append(queue, e.Parent)
			}
		}
	}
	return out, nil
}

// descendantsVia returns all recursive descendants of name (excluding self),
// cycle-safe, using the supplied transaction/handle.
func descendantsVia(tx *gorm.DB, name string) ([]string, error) {
	seen := map[string]bool{name: true}
	var out []string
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
