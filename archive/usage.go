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

package archive

import (
	"github.com/pelicanplatform/pelican/server_structs"
)

// The Pelican extensions to the Tape REST API that report usage and list
// requests.  Neither is part of the WLCG specification.

// Usage is what one user's pins cost on one export, and what is not yet
// admitted against its quotas.
type Usage struct {
	// PinnedBytes and PinnedObjects are what counts against the quotas:
	// objects pinned or being recalled.  An object is counted once however
	// many of the user's requests ask for it.
	PinnedBytes   uint64 `json:"pinnedBytes"`
	PinnedObjects int64  `json:"pinnedObjects"`
	// HeldBytes and HeldObjects are objects not yet admitted against the
	// quotas: waiting for room under one or, for a moment after they are
	// submitted, for the origin to admit them.  An object is counted once
	// however many of the user's requests ask for it, and not at all if it
	// is already in the user's pinned usage.
	HeldBytes   uint64 `json:"heldBytes"`
	HeldObjects int64  `json:"heldObjects"`
}

// ExportLimits are an export's pin quotas; zero means no limit.
type ExportLimits struct {
	MaxPinnedBytesPerUser   uint64 `json:"maxPinnedBytesPerUser,omitempty"`
	MaxPinnedObjectsPerUser int64  `json:"maxPinnedObjectsPerUser,omitempty"`
	MaxPinnedBytes          uint64 `json:"maxPinnedBytes,omitempty"`
}

// ExportUsage is the caller's usage of one export with archival storage.
type ExportUsage struct {
	// Path is the export's federation prefix.
	Path   string       `json:"path"`
	Limits ExportLimits `json:"limits"`
	Usage
	// ExportPinnedBytes is what all users together count against
	// MaxPinnedBytes; when it is near that limit, files are held however
	// little the caller uses.
	ExportPinnedBytes uint64 `json:"exportPinnedBytes"`
}

// UsageResponse answers GET <endpoint>/usage.
type UsageResponse struct {
	Exports []ExportUsage `json:"exports"`
	// FilesWaiting is how many of the caller's files, on every export, are
	// not yet online, failed or cancelled; a stage request that would take
	// it past MaxFilesWaiting is refused with 429.
	FilesWaiting    int64 `json:"filesWaiting"`
	MaxFilesWaiting int64 `json:"maxFilesWaiting"`
}

// UserUsage is one user's usage of an export.
type UserUsage struct {
	server_structs.UserCard
	Usage
}

// AdminExportUsage is the usage of one export by every user using it.
type AdminExportUsage struct {
	Path   string       `json:"path"`
	Limits ExportLimits `json:"limits"`
	// Usage is the export's: its pinned bytes and objects count an object
	// pinned for several users once, as MaxPinnedBytes does, while its
	// held bytes and objects are summed over users.
	Usage
	Users []UserUsage `json:"users"`
}

// AdminUsageResponse answers the administrator's usage query.
type AdminUsageResponse struct {
	Exports []AdminExportUsage `json:"exports"`
}

// RequestSummary describes a stage request without listing its files.
type RequestSummary struct {
	ID          string `json:"id"`
	CreatedAt   int64  `json:"createdAt"`
	StartedAt   *int64 `json:"startedAt,omitempty"`
	CompletedAt *int64 `json:"completedAt,omitempty"`
	// OnRead marks a request that a read with X-Pelican-Recall made.
	OnRead bool `json:"onRead,omitempty"`
	// Files counts the request's files by state.
	Files map[FileState]int64 `json:"files"`
	// Owner is reported only to administrators.
	Owner *server_structs.UserCard `json:"owner,omitempty"`
}

// RequestList is a page of requests, newest first.  Next, when present, is the
// value of the before parameter that fetches the following page.
type RequestList struct {
	Requests []RequestSummary `json:"requests"`
	Next     string           `json:"next,omitempty"`
}
