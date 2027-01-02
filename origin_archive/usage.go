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

package origin_archive

import (
	"context"
	"errors"
	"sort"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/server_structs"
)

// exportUsage is the usage of one export, by user.
type exportUsage map[string]*archive.Usage

func (u exportUsage) of(user string) *archive.Usage {
	if u[user] == nil {
		u[user] = &archive.Usage{}
	}
	return u[user]
}

// total sums the usage of every user.  An object pinned for several users is
// in each one's pinned usage, so the sum counts it as many times.
func (u exportUsage) total() archive.Usage {
	var sum archive.Usage
	for _, v := range u {
		sum.PinnedBytes += v.PinnedBytes
		sum.PinnedObjects += v.PinnedObjects
		sum.HeldBytes += v.HeldBytes
		sum.HeldObjects += v.HeldObjects
	}
	return sum
}

// chargedObjects selects, by export and user, each object charged against the
// quotas once, however many of the user's requests ask for it: columns export,
// user_id, path and size.  With userID, it selects only that user's.
func (e *Engine) chargedObjects(now time.Time, userID string) *gorm.DB {
	q := chargedFiles(e.db, now).
		Select("archive_stage_files.export AS export, archive_stage_requests.user_id AS user_id, archive_stage_files.path AS path, MAX(archive_stage_files.size) AS size").
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id")
	if userID != "" {
		q = q.Where("archive_stage_requests.user_id = ?", userID)
	}
	return q.Group("archive_stage_files.export, archive_stage_requests.user_id, archive_stage_files.path")
}

// exportPinned sums, by export, what counts against MaxPinnedBytes: each
// object once, however many users are charged for it, since it is recalled
// and kept online once.  Admission counts it so (userCharges.total).
func (e *Engine) exportPinned(now time.Time) (map[string]pinCharge, error) {
	var rows []struct {
		Export  string
		Objects int64
		Bytes   int64
	}
	// Whose they are does not matter here, so the requests are not read.
	// Grouping by expressions rather than bare columns keeps SQLite from
	// reading the whole index by object, in the grouping's order, to save a
	// sort: the charged files are found faster by the indexes on state and
	// on charged_until.
	objects := chargedFiles(e.db, now).
		Select("archive_stage_files.export AS export, archive_stage_files.path AS path, MAX(archive_stage_files.size) AS size").
		Group("+archive_stage_files.export, +archive_stage_files.path")
	if err := e.db.Table("(?) AS o", objects).
		Select("export, COUNT(*) AS objects, COALESCE(SUM(size), 0) AS bytes").
		Group("export").Scan(&rows).Error; err != nil {
		return nil, err
	}
	totals := map[string]pinCharge{}
	for _, r := range rows {
		totals[r.Export] = pinCharge{Bytes: uint64(r.Bytes), Objects: r.Objects}
	}
	return totals, nil
}

// usage reports usage of every export, as admission counts it: with userID,
// only that user's, and with "", every user's.
func (e *Engine) usage(now time.Time, userID string) (map[string]exportUsage, error) {
	charged := e.chargedObjects(now, userID)
	var pinned []struct {
		Export  string
		UserID  string
		Objects int64
		Bytes   int64
	}
	if err := e.db.Table("(?) AS c", charged).
		Select("export, user_id, COUNT(*) AS objects, COALESCE(SUM(size), 0) AS bytes").
		Group("export, user_id").Scan(&pinned).Error; err != nil {
		return nil, err
	}
	var held []struct {
		Export  string
		UserID  string
		Objects int64
		Bytes   int64
	}
	// Held objects are counted once however many of a user's requests ask
	// for them, as pinned ones are, and not at all if the user is charged
	// for them already: admission charges nothing more for those.
	chargedCond, chargedArgs := chargedWhere("c", now)
	heldQ := e.db.Model(&stageFile{}).
		Select("archive_stage_files.export AS export, archive_stage_requests.user_id AS user_id, archive_stage_files.path AS path, MAX(archive_stage_files.size) AS size").
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
		Where("archive_stage_files.state = ? AND archive_stage_files.admitted = ?", archive.StateSubmitted, false).
		Where("NOT EXISTS (SELECT 1 FROM archive_stage_files AS c JOIN archive_stage_requests AS cr ON cr.id = c.request_id"+
			" WHERE c.export = archive_stage_files.export AND c.path = archive_stage_files.path"+
			" AND cr.user_id = archive_stage_requests.user_id AND "+chargedCond+")", chargedArgs...)
	if userID != "" {
		heldQ = heldQ.Where("archive_stage_requests.user_id = ?", userID)
	}
	heldQ = heldQ.Group("archive_stage_files.export, archive_stage_requests.user_id, archive_stage_files.path")
	if err := e.db.Table("(?) AS h", heldQ).
		Select("export, user_id, COUNT(*) AS objects, COALESCE(SUM(size), 0) AS bytes").
		Group("export, user_id").Scan(&held).Error; err != nil {
		return nil, err
	}

	byExport := map[string]exportUsage{}
	for _, ex := range e.exports {
		byExport[ex.FederationPrefix] = exportUsage{}
	}
	for _, r := range pinned {
		if u := byExport[r.Export]; u != nil {
			v := u.of(r.UserID)
			v.PinnedBytes, v.PinnedObjects = uint64(r.Bytes), r.Objects
		}
	}
	for _, r := range held {
		if u := byExport[r.Export]; u != nil {
			v := u.of(r.UserID)
			v.HeldBytes, v.HeldObjects = uint64(r.Bytes), r.Objects
		}
	}
	return byExport, nil
}

// sortedExports returns the exports in order of their prefixes.
func (e *Engine) sortedExports() []*Export {
	exports := append([]*Export(nil), e.exports...)
	sort.Slice(exports, func(i, j int) bool { return exports[i].FederationPrefix < exports[j].FederationPrefix })
	return exports
}

func (s Settings) limits() archive.ExportLimits {
	return archive.ExportLimits{
		MaxPinnedBytesPerUser:   s.MaxPinnedBytesPerUser,
		MaxPinnedObjectsPerUser: s.MaxPinnedObjectsPerUser,
		MaxPinnedBytes:          s.MaxPinnedBytes,
	}
}

// Usage reports one user's usage of every export.  Anyone with an account
// may ask, so it reads only that user's files, and the exports' totals.
func (e *Engine) Usage(userID string) (*archive.UsageResponse, error) {
	now := e.now()
	// Someone with no account here has used nothing, and "" would ask
	// usage for everyone's.
	mine := map[string]exportUsage{}
	if userID != "" {
		var err error
		if mine, err = e.usage(now, userID); err != nil {
			return nil, err
		}
	}
	totals, err := e.exportPinned(now)
	if err != nil {
		return nil, err
	}
	waiting, err := e.filesWaiting(e.db, userID)
	if err != nil {
		return nil, err
	}
	resp := &archive.UsageResponse{
		Exports:         []archive.ExportUsage{},
		FilesWaiting:    waiting,
		MaxFilesWaiting: int64(maxWaitingRequests * e.maxFiles()),
	}
	for _, ex := range e.sortedExports() {
		eu := archive.ExportUsage{
			Path:              ex.FederationPrefix,
			Limits:            ex.Settings.limits(),
			ExportPinnedBytes: totals[ex.FederationPrefix].Bytes,
		}
		if u := mine[ex.FederationPrefix][userID]; u != nil {
			eu.Usage = *u
		}
		resp.Exports = append(resp.Exports, eu)
	}
	return resp, nil
}

// AdminUsage reports every user's usage of every export.
func (e *Engine) AdminUsage() (*archive.AdminUsageResponse, error) {
	now := e.now()
	all, err := e.usage(now, "")
	if err != nil {
		return nil, err
	}
	pinned, err := e.exportPinned(now)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, u := range all {
		for id := range u {
			ids = append(ids, id)
		}
	}
	who, err := lookupUsers(e.db, ids)
	if err != nil {
		return nil, err
	}
	resp := &archive.AdminUsageResponse{Exports: []archive.AdminExportUsage{}}
	for _, ex := range e.sortedExports() {
		u := all[ex.FederationPrefix]
		total := u.total()
		total.PinnedBytes, total.PinnedObjects = pinned[ex.FederationPrefix].Bytes, pinned[ex.FederationPrefix].Objects
		eu := archive.AdminExportUsage{
			Path:   ex.FederationPrefix,
			Limits: ex.Settings.limits(),
			Usage:  total,
			Users:  []archive.UserUsage{},
		}
		for id, v := range u {
			eu.Users = append(eu.Users, archive.UserUsage{UserCard: who.of(id), Usage: *v})
		}
		// The heaviest users first, since they are what an administrator
		// looks for.
		sort.Slice(eu.Users, func(i, j int) bool {
			a, b := eu.Users[i], eu.Users[j]
			if a.PinnedBytes != b.PinnedBytes {
				return a.PinnedBytes > b.PinnedBytes
			}
			if a.HeldBytes != b.HeldBytes {
				return a.HeldBytes > b.HeldBytes
			}
			return a.ID < b.ID
		})
		resp.Exports = append(resp.Exports, eu)
	}
	return resp, nil
}

// filesWaiting counts a user's files that are neither online nor finished, as
// the limit on them does.
func (e *Engine) filesWaiting(tx *gorm.DB, userID string) (int64, error) {
	var waiting int64
	err := tx.Model(&stageFile{}).
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
		Where("archive_stage_requests.user_id = ? AND archive_stage_files.state IN ?", userID,
			[]archive.FileState{archive.StateSubmitted, archive.StateStarted}).
		Count(&waiting).Error
	return waiting, err
}

// userMap names users.
type userMap map[string]server_structs.UserCard

func (m userMap) of(id string) server_structs.UserCard {
	if who, ok := m[id]; ok {
		return who
	}
	return server_structs.UserCard{ID: id}
}

// lookupUsers looks up the named users.  One that is gone is left out, and
// named by its ID alone.
func lookupUsers(tx *gorm.DB, ids []string) (userMap, error) {
	m := userMap{}
	for start := 0; start < len(ids); start += sqlChunk {
		var users []database.User
		if err := tx.Unscoped().Where("id IN ?", ids[start:min(start+sqlChunk, len(ids))]).Find(&users).Error; err != nil {
			return nil, err
		}
		for _, u := range users {
			m[u.ID] = server_structs.UserCard{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName}
		}
	}
	return m, nil
}

// ListOptions selects stage requests to list.
type ListOptions struct {
	// UserID limits the list to one user's requests; "" lists everyone's.
	UserID string
	// Active, if set, limits the list to requests that have not (true) or
	// have (false) finished.
	Active *bool
	// Before continues a list from a previous page's Next.
	Before string
	// Limit is the most requests to return; zero or less takes
	// DefaultListLimit, and it is capped at MaxListLimit.
	Limit int
	// WithOwners names each request's owner.
	WithOwners bool
}

const (
	DefaultListLimit = 100
	MaxListLimit     = 1000
)

// ListRequests lists stage requests, newest first.  Deleted requests are not
// listed.
func (e *Engine) ListRequests(opts ListOptions) (*archive.RequestList, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultListLimit
	}
	limit = min(limit, MaxListLimit)

	q := e.db.Model(&stageRequest{}).Where("deleted_at IS NULL")
	if opts.UserID != "" {
		q = q.Where("user_id = ?", opts.UserID)
	} else if opts.Active != nil && *opts.Active {
		// Without statistics SQLite would rather find the unfinished
		// requests by the index on completed_at and sort them all.
		q = e.db.Table("archive_stage_requests INDEXED BY idx_archive_requests_active").Where("deleted_at IS NULL")
	}
	if opts.Active != nil {
		if *opts.Active {
			q = q.Where("completed_at IS NULL")
		} else {
			q = q.Where("completed_at IS NOT NULL")
		}
	}
	if opts.Before != "" {
		// Only among the requests being listed, so that a user cannot
		// learn whether someone else's request exists.
		var last stageRequest
		lookup := e.db.Where("id = ?", opts.Before)
		if opts.UserID != "" {
			lookup = lookup.Where("user_id = ?", opts.UserID)
		}
		err := lookup.Take(&last).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, badRequest("before names no request")
		} else if err != nil {
			return nil, err
		}
		// A row value, so that the index on (created_at, id) starts each
		// page where the last ended, rather than sorting every older row.
		q = q.Where("(created_at, id) < (?, ?)", last.CreatedAt, last.ID)
	}
	var reqs []stageRequest
	if err := q.Order("created_at DESC, id DESC").Limit(limit + 1).Find(&reqs).Error; err != nil {
		return nil, err
	}
	list := &archive.RequestList{Requests: []archive.RequestSummary{}}
	if len(reqs) > limit {
		reqs = reqs[:limit]
		list.Next = reqs[limit-1].ID
	}
	if len(reqs) == 0 {
		return list, nil
	}

	ids := make([]string, len(reqs))
	owners := make([]string, len(reqs))
	for i, r := range reqs {
		ids[i], owners[i] = r.ID, r.UserID
	}
	var counts []struct {
		RequestID string
		State     archive.FileState
		N         int64
	}
	for start := 0; start < len(ids); start += sqlChunk {
		var chunk []struct {
			RequestID string
			State     archive.FileState
			N         int64
		}
		if err := e.db.Model(&stageFile{}).Select("request_id, state, COUNT(*) AS n").
			Where("request_id IN ?", ids[start:min(start+sqlChunk, len(ids))]).
			Group("request_id, state").Scan(&chunk).Error; err != nil {
			return nil, err
		}
		counts = append(counts, chunk...)
	}
	byReq := map[string]map[archive.FileState]int64{}
	for _, c := range counts {
		if byReq[c.RequestID] == nil {
			byReq[c.RequestID] = map[archive.FileState]int64{}
		}
		byReq[c.RequestID][c.State] = c.N
	}
	var who userMap
	if opts.WithOwners {
		var err error
		if who, err = lookupUsers(e.db, owners); err != nil {
			return nil, err
		}
	}
	for _, r := range reqs {
		s := archive.RequestSummary{
			ID:          r.ID,
			CreatedAt:   r.CreatedAt.Unix(),
			StartedAt:   unixPtr(r.StartedAt),
			CompletedAt: unixPtr(r.CompletedAt),
			OnRead:      r.OnRead,
			Files:       byReq[r.ID],
		}
		if s.Files == nil {
			s.Files = map[archive.FileState]int64{}
		}
		if who != nil {
			owner := who.of(r.UserID)
			s.Owner = &owner
		}
		list.Requests = append(list.Requests, s)
	}
	return list, nil
}

// metricsInterval is how often the engine republishes the gauges it reads
// from the database.
const metricsInterval = 30 * time.Second

// publishMetricsUntil republishes the gauges now and every metricsInterval
// until ctx ends.
func (e *Engine) publishMetricsUntil(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.metricsInterval)
	defer ticker.Stop()
	for {
		if err := e.publishMetrics(e.now()); err != nil && ctx.Err() == nil {
			log.Warnf("Archive service: updating metrics: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

var (
	fileStates = []archive.FileState{archive.StateSubmitted, archive.StateStarted,
		archive.StateCompleted, archive.StateCancelled, archive.StateFailed}
	recallStates = []recallState{recallUnchecked, recallQueued, recallSubmitting, recallSubmitted}
)

// metricLabel is the name a recall state goes by in metrics.
func (s recallState) metricLabel() string {
	if s == recallUnchecked {
		return "checking"
	}
	return string(s)
}

// publishMetrics republishes the gauges that describe what the database holds.
func (e *Engine) publishMetrics(now time.Time) error {
	type stateCount struct {
		Export string
		State  archive.FileState
		N      int64
	}
	// Every file, from the index alone, less those of deleted requests,
	// which are few: joining every file to its request would read the
	// whole table.
	var files, deleted []stateCount
	if err := e.db.Model(&stageFile{}).
		Select("export, state, COUNT(*) AS n").
		Group("state, export").
		Scan(&files).Error; err != nil {
		return err
	}
	// CROSS JOIN keeps SQLite reading from the few deleted requests to
	// their files, rather than from every file to its request.
	if err := e.db.Model(&stageRequest{}).
		Select("archive_stage_files.export AS export, archive_stage_files.state AS state, COUNT(*) AS n").
		Joins("CROSS JOIN archive_stage_files ON archive_stage_files.request_id = archive_stage_requests.id").
		Where("archive_stage_requests.deleted_at IS NOT NULL").
		Group("archive_stage_files.export, archive_stage_files.state").
		Scan(&deleted).Error; err != nil {
		return err
	}
	var recalls []struct {
		Export string
		State  recallState
		N      int64
	}
	if err := e.db.Model(&recallRow{}).Select("export, state, COUNT(*) AS n").
		Group("export, state").Scan(&recalls).Error; err != nil {
		return err
	}
	pinned, err := e.exportPinned(now)
	if err != nil {
		return err
	}
	oldest := map[string]time.Time{}
	for _, ex := range e.exports {
		// The oldest request with a file of the export still waiting.  A
		// request with a file waiting has not finished, so the unfinished
		// requests are read oldest first, and the first with such a file
		// ends the search.
		var req stageRequest
		// The index is named, and the file's export and state kept from
		// choosing one, because SQLite otherwise guesses worse without
		// statistics: it would sort every unfinished request, and search
		// every waiting file of the export for each.
		err := e.db.Table("archive_stage_requests INDEXED BY idx_archive_requests_active").
			Select("id, created_at").
			Where("deleted_at IS NULL AND completed_at IS NULL").
			Where("EXISTS (SELECT 1 FROM archive_stage_files f WHERE f.request_id = archive_stage_requests.id"+
				" AND +f.export = ? AND +f.state IN ?)",
				ex.FederationPrefix, []archive.FileState{archive.StateSubmitted, archive.StateStarted}).
			Order("created_at, id").Limit(1).Find(&req).Error
		if err != nil {
			return err
		}
		if req.ID != "" {
			oldest[ex.FederationPrefix] = req.CreatedAt
		}
	}

	fileCounts := map[string]map[archive.FileState]int64{}
	for _, f := range files {
		if fileCounts[f.Export] == nil {
			fileCounts[f.Export] = map[archive.FileState]int64{}
		}
		fileCounts[f.Export][f.State] = f.N
	}
	for _, d := range deleted {
		if fileCounts[d.Export] != nil {
			fileCounts[d.Export][d.State] -= d.N
		}
	}
	recallCounts := map[string]map[recallState]int64{}
	for _, r := range recalls {
		if recallCounts[r.Export] == nil {
			recallCounts[r.Export] = map[recallState]int64{}
		}
		recallCounts[r.Export][r.State] = r.N
	}
	for _, ex := range e.exports {
		p := ex.FederationPrefix
		for _, st := range fileStates {
			metrics.OriginArchiveFiles.WithLabelValues(p, string(st)).Set(float64(fileCounts[p][st]))
		}
		for _, st := range recallStates {
			metrics.OriginArchiveRecalls.WithLabelValues(p, st.metricLabel()).Set(float64(recallCounts[p][st]))
		}
		metrics.OriginArchivePinnedBytes.WithLabelValues(p).Set(float64(pinned[p].Bytes))
		metrics.OriginArchivePinnedObjects.WithLabelValues(p).Set(float64(pinned[p].Objects))
		waited := 0.0
		if t, ok := oldest[p]; ok {
			waited = max(0, now.Sub(t).Seconds())
		}
		metrics.OriginArchiveOldestWaitingSeconds.WithLabelValues(p).Set(waited)
		if h, ok := ex.Backend.(heldCopies); ok {
			metrics.OriginArchiveTierHeldCopies.WithLabelValues(p).Set(float64(h.HeldCopies()))
		}
		if limit := ex.Settings.MaxPinnedBytes; limit > 0 {
			metrics.OriginArchivePinnedBytesLimit.WithLabelValues(p).Set(float64(limit))
		} else {
			metrics.OriginArchivePinnedBytesLimit.DeleteLabelValues(p)
		}
	}
	return nil
}

// withdrawMetrics removes the gauges for the engine's exports, which another
// engine, after a change of configuration, may not have.
func (e *Engine) withdrawMetrics() {
	for _, ex := range e.exports {
		p := ex.FederationPrefix
		metrics.OriginArchiveFiles.DeletePartialMatch(map[string]string{"export": p})
		metrics.OriginArchiveRecalls.DeletePartialMatch(map[string]string{"export": p})
		metrics.OriginArchivePinnedBytes.DeleteLabelValues(p)
		metrics.OriginArchivePinnedObjects.DeleteLabelValues(p)
		metrics.OriginArchivePinnedBytesLimit.DeleteLabelValues(p)
		metrics.OriginArchiveOldestWaitingSeconds.DeleteLabelValues(p)
		metrics.OriginArchiveTierHeldCopies.DeleteLabelValues(p)
	}
}

// heldCopies is a backend that holds copies in an online tier.
type heldCopies interface {
	HeldCopies() int
}
