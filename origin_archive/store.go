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
}

func (stageFile) TableName() string { return "archive_stage_files" }

// hintMap decodes the file's hints.
func (f *stageFile) hintMap() map[string]string {
	hints := map[string]string{}
	_ = json.Unmarshal([]byte(f.Hints), &hints)
	return hints
}

type recallState string

const (
	// recallQueued is waiting for the batch window to close.
	recallQueued recallState = "queued"
	// recallSubmitted has been handed to the backend.
	recallSubmitted recallState = "submitted"
)

type recallRow struct {
	Export      string `gorm:"primaryKey"`
	Path        string `gorm:"primaryKey"`
	State       recallState
	BatchRef    string
	Attempts    int
	QueuedAt    time.Time
	SubmittedAt *time.Time
}

func (recallRow) TableName() string { return "archive_recalls" }

// pinCharge is what a set of pins costs: the quantities the quotas limit.
type pinCharge struct {
	Bytes   uint64
	Objects int64
}

// chargedFiles selects the files that count against quotas: admitted, still
// wanted, and not past their pin's expiry.  A file awaiting its recall counts
// as much as one whose pin holds, so that a quota bounds what recalls cost as
// well as what pins keep online.
func chargedFiles(tx *gorm.DB, now time.Time) *gorm.DB {
	return tx.Model(&stageFile{}).
		Where("archive_stage_files.admitted = ? AND archive_stage_files.released_at IS NULL", true).
		Where("archive_stage_files.state IN ?", []archive.FileState{archive.StateSubmitted, archive.StateStarted, archive.StateCompleted}).
		Where("archive_stage_files.pin_expires_at IS NULL OR archive_stage_files.pin_expires_at > ?", now)
}

// usageByUser returns each user's charge on an export.
func usageByUser(tx *gorm.DB, export string, now time.Time) (map[string]pinCharge, error) {
	var rows []struct {
		UserID  string
		Bytes   int64
		Objects int64
	}
	err := chargedFiles(tx, now).
		Select("archive_stage_requests.user_id AS user_id, COALESCE(SUM(archive_stage_files.size), 0) AS bytes, COUNT(*) AS objects").
		Joins("JOIN archive_stage_requests ON archive_stage_requests.id = archive_stage_files.request_id").
		Where("archive_stage_files.export = ?", export).
		Group("archive_stage_requests.user_id").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	usage := make(map[string]pinCharge, len(rows))
	for _, r := range rows {
		usage[r.UserID] = pinCharge{Bytes: uint64(r.Bytes), Objects: r.Objects}
	}
	return usage, nil
}

func unixPtr(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := t.Unix()
	return &v
}
