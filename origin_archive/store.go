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
	"encoding/json"
	"time"

	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
)

// The tables are created by
// database/origin_migrations/20261219120000_create_archive_tables.sql, which
// documents them.

type stageRequest struct {
	ID            string `gorm:"primaryKey"`
	UserID        string
	CreatedAt     time.Time
	StartedAt     *time.Time
	CompletedAt   *time.Time
	ManageCapHash string
	StatusCapHash string
	Seq           int64
	DeletedAt     *time.Time
	OnRead        bool
}

func (stageRequest) TableName() string { return "archive_stage_requests" }

type stageFile struct {
	RequestID          string `gorm:"primaryKey"`
	Path               string `gorm:"primaryKey"`
	Ordinal            int
	Export             string
	Size               int64
	PinLifetimeSeconds int64
	Hints              string
	State              archive.FileState
	Error              string
	Admitted           bool
	NeedsRecall        bool
	Seq                int64
	StartedAt          *time.Time
	FinishedAt         *time.Time
	PinExpiresAt       *time.Time
	ReleasedAt         *time.Time
	ChargedUntil       *time.Time
}

func (stageFile) TableName() string { return "archive_stage_files" }

// hintMap decodes the file's hints.
func (f *stageFile) hintMap() map[string]string {
	hints := map[string]string{}
	_ = json.Unmarshal([]byte(f.Hints), &hints)
	return hints
}

// pinLifetime is how long the file's pin lasts once its object is online.
func (f *stageFile) pinLifetime() time.Duration {
	return time.Duration(f.PinLifetimeSeconds) * time.Second
}

type recallState string

const (
	// recallUnchecked is for an object that was online when the file was
	// submitted, which may have been long ago; whether that is still so has
	// to be checked first.
	recallUnchecked recallState = "unchecked"
	// recallQueued is waiting for the batch window to close.
	recallQueued recallState = "queued"
	// recallSubmitting is being handed to the backend, which may or may not
	// have it yet.
	recallSubmitting recallState = "submitting"
	// recallSubmitted has been handed to the backend.
	recallSubmitted recallState = "submitted"
)

type recallRow struct {
	ID          string
	Export      string `gorm:"primaryKey"`
	Path        string `gorm:"primaryKey"`
	State       recallState
	BatchRef    string
	Attempts    int
	QueuedAt    time.Time
	SubmittedAt *time.Time
}

func (recallRow) TableName() string { return "archive_recalls" }

// begun reports whether the backend may already be working on the recall.
func (rc *recallRow) begun() bool {
	return rc.State == recallSubmitting || rc.State == recallSubmitted
}

// pinCharge is what a set of pins costs: the quantities the quotas limit.
type pinCharge struct {
	Bytes   uint64
	Objects int64
}

// chargedFiles selects the files that count against quotas: those admitted and
// waiting, and those whose charge has yet to run out; see completeFile and
// endFile.  A file awaiting its recall counts as much as one whose pin holds,
// so that a quota bounds what recalls cost as well as what pins keep online.
func chargedFiles(tx *gorm.DB, now time.Time) *gorm.DB {
	cond, args := chargedWhere("archive_stage_files", now)
	return tx.Model(&stageFile{}).Where(cond, args...)
}

// chargedWhere is the condition chargedFiles selects by, on the stage files
// table under the name table.
func chargedWhere(table string, now time.Time) (string, []any) {
	return table + ".admitted = ? AND (" + table + ".state IN ? OR " + table + ".charged_until > ?)",
		[]any{true, []archive.FileState{archive.StateSubmitted, archive.StateStarted}, now}
}

// userCharges is what each user is charged for on an export, object by object.
// A user is charged once for an object, however many requests for it they
// make, so that one who cancels a request and repeats it does not pay twice
// for one recall.
type userCharges map[string]map[string]int64

func loadCharges(tx *gorm.DB, export string, now time.Time) (userCharges, error) {
	var rows []struct {
		UserID string
		Path   string
		Size   int64
	}
	err := chargedFiles(tx, now).
		Select("archive_stage_requests.user_id AS user_id, archive_stage_files.path AS path, MAX(archive_stage_files.size) AS size").
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
		// The unary plus keeps SQLite from reading every file of the export
		// by the index that begins with it: the charged files are found
		// faster by the indexes on state and on charged_until.
		Where("+archive_stage_files.export = ?", export).
		Group("archive_stage_requests.user_id, archive_stage_files.path").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	charges := userCharges{}
	for _, r := range rows {
		charges.add(r.UserID, r.Path, r.Size)
	}
	return charges, nil
}

func (c userCharges) add(user, path string, size int64) {
	if c[user] == nil {
		c[user] = map[string]int64{}
	}
	c[user][path] = size
}

func (c userCharges) has(user, path string) bool {
	_, ok := c[user][path]
	return ok
}

// anyHas reports whether any user is charged for an object.
func (c userCharges) anyHas(path string) bool {
	for _, paths := range c {
		if _, ok := paths[path]; ok {
			return true
		}
	}
	return false
}

// total sums the charges over distinct objects, counting an object that
// several users are charged for once.
func (c userCharges) total() pinCharge {
	sizes := map[string]int64{}
	for _, paths := range c {
		for p, size := range paths {
			sizes[p] = max(sizes[p], size)
		}
	}
	var sum pinCharge
	for _, size := range sizes {
		sum.Bytes += uint64(size)
		sum.Objects++
	}
	return sum
}

// of sums a user's charges.
func (c userCharges) of(user string) pinCharge {
	var sum pinCharge
	for _, size := range c[user] {
		sum.Bytes += uint64(size)
		sum.Objects++
	}
	return sum
}

func unixPtr(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := t.Unix()
	return &v
}
