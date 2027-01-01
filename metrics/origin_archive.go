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

// Metrics for an origin's archival storage; see docs/archival-storage-design.md
// §9.4.
//
// The gauges that describe stored state (files, recalls, pins) are republished
// from the database by the archive engine's own loop, so they are right soon
// after a restart and a scrape never runs a query.  Counters are added to once
// the change they count is committed.
//
// No metric is labelled by user or path: an origin may serve many of either,
// and per-user usage is in the administrative API instead.

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Label values for the `reason` label of OriginArchiveRecallFailures.
const (
	// The archive refused the recall.
	ArchiveFailureRefused = "refused"
	// The archive tried and reported failure.
	ArchiveFailureFailed = "failed"
	// The archive stopped recalling the object too often.
	ArchiveFailureStopped = "stopped"
	// The archive did not answer, or said the object was temporarily
	// unavailable, for too long.
	ArchiveFailureUnavailable = "unavailable"
	// No recoverable copy of the object exists.
	ArchiveFailureLost = "lost"
	// The object cannot be staged: it is missing, empty or a directory.
	ArchiveFailureNotStageable = "not_stageable"
	// Looking the object up failed, with an error the archive did not
	// call temporary.
	ArchiveFailureError = "error"
)

// Label values for the `reason` label of OriginArchiveRejections.
const (
	// A request can never fit a pin quota (507), or a file of one no longer
	// fits a lowered quota.
	ArchiveRejectQuota = "quota"
	// A user has too many files waiting (429).
	ArchiveRejectWaiting = "waiting"
	// A request, its owner or the origin has as many event streams as it may.
	ArchiveRejectWatchers = "watchers"
)

// Label values for the `source` label of OriginArchiveFilesSubmitted.
const (
	ArchiveSourceAPI  = "api"
	ArchiveSourceRead = "read"
)

// Label values for the `op` label of OriginArchiveBackendRequests and
// OriginArchiveBackendRequestSeconds: what the origin asked of an export's
// archive.
const (
	// Describe an object, which tells whether it is online.
	ArchiveOpStat = "stat"
	// Submit a batch of recalls.
	ArchiveOpSubmit = "submit"
	// Ask how submitted recalls are going.
	ArchiveOpStatus = "status"
	// Cancel recalls no request waits for.
	ArchiveOpCancel = "cancel"
	// Say that no pin holds objects online any more.
	ArchiveOpRelease = "release"
)

// Label values for the `result` label of OriginArchiveBackendRequests.
const (
	ArchiveResultOK = "ok"
	// The object does not exist; for stat, an answer like any other.
	ArchiveResultNotFound = "not_found"
	// The archive did not answer in time, or said to ask again later.
	ArchiveResultUnavailable = "unavailable"
	ArchiveResultError       = "error"
)

var (
	OriginArchiveNearlineRefusals = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_nearline_refusals_total",
		Help: "GETs the origin answered 409 because the object's data is nearline, by export, including those that asked for a recall and were told to come back.",
	}, []string{"export"})

	OriginArchiveFiles = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_files",
		Help: "Files of stage requests, by export and state (SUBMITTED, STARTED, COMPLETED, CANCELLED, FAILED). Deleted requests are not counted.",
	}, []string{"export", "state"})

	OriginArchiveRecalls = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_recalls",
		Help: "Objects the origin is bringing online, by export and state: checking (looking up whether it is already online), queued (waiting for its batch), submitting, or submitted (the archive has it).",
	}, []string{"export", "state"})

	OriginArchivePinnedBytes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_pinned_bytes",
		Help: "Bytes counted against the export's MaxPinnedBytes: objects pinned or being recalled, each counted once however many users asked for it.",
	}, []string{"export"})

	OriginArchivePinnedObjects = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_pinned_objects",
		Help: "Objects pinned or being recalled on the export, each counted once however many users asked for it.",
	}, []string{"export"})

	OriginArchivePinnedBytesLimit = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_pinned_bytes_limit",
		Help: "The export's MaxPinnedBytes; absent when the export has no such limit.",
	}, []string{"export"})

	OriginArchiveFilesSubmitted = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_files_submitted_total",
		Help: "Files submitted for staging, by export and source: api (a Tape REST stage request) or read (a read with X-Pelican-Recall).",
	}, []string{"export", "source"})

	OriginArchiveRecallsCompleted = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_recalls_completed_total",
		Help: "Recalls the archive finished, bringing an object online.",
	}, []string{"export"})

	OriginArchiveRecallSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "pelican_origin_archive_recall_duration_seconds",
		Help: "Time from the archive accepting a recall to the object being online.",
		// One second to four days: the span of disk caches, copies from
		// another server, tape and the slowest cloud archive tiers.
		Buckets: []float64{1, 5, 15, 30, 60, 300, 900, 1800, 3600, 2 * 3600, 4 * 3600, 8 * 3600, 12 * 3600, 24 * 3600, 48 * 3600, 96 * 3600},
	}, []string{"export"})

	OriginArchiveStageWaitSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pelican_origin_archive_stage_wait_seconds",
		Help:    "Time from a file being submitted for staging to it being online, as its user waits: through any wait for room under a quota, the batch window and the recall. A file whose object proves to be online already counts too, with the short wait its check took.",
		Buckets: []float64{1, 5, 15, 30, 60, 300, 900, 1800, 3600, 2 * 3600, 4 * 3600, 8 * 3600, 12 * 3600, 24 * 3600, 48 * 3600, 96 * 3600},
	}, []string{"export"})

	OriginArchiveRecalledBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_recalled_bytes_total",
		Help: "Bytes of the objects the archive brought online, each counted once however many files asked for it.",
	}, []string{"export"})

	OriginArchiveOldestWaitingSeconds = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_oldest_waiting_seconds",
		Help: "How long the file that has waited longest to come online, of those submitted and not yet online, failed or cancelled, has waited; 0 when none waits.",
	}, []string{"export"})

	OriginArchiveTierHeldCopies = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_tier_held_copies",
		Help: "Copies in an origin-buffered export's online tier held against eviction until the pins that will keep them are recorded.",
	}, []string{"export"})

	OriginArchiveBackendRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_backend_requests_total",
		Help: "Calls the origin made of an export's archive, by export, op (stat, submit, status, cancel or release) and result (ok, not_found, unavailable or error). Calls the origin abandoned itself are not counted.",
	}, []string{"export", "op", "result"})

	OriginArchiveBackendRequestSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pelican_origin_archive_backend_request_seconds",
		Help:    "How long the calls the origin made of an export's archive took, by export and op.",
		Buckets: []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300},
	}, []string{"export", "op"})

	OriginArchiveRecallFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_recall_failures_total",
		Help: "Objects that could not be brought online, by export and reason: refused, failed, stopped, unavailable, lost, not_stageable or error. One found unstageable when it is submitted counts once for each request that asks for it.",
	}, []string{"export", "reason"})

	OriginArchiveRejections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_rejections_total",
		Help: "Requests and files refused by a limit, by export and reason: quota (a pin quota), waiting (too many files waiting for one user), or watchers (too many event streams on one request, for one user, or on the origin). The export is empty for waiting and watchers, which are not limits of an export.",
	}, []string{"export", "reason"})

	OriginArchiveWatchers = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_origin_archive_watchers",
		Help: "Open event streams on stage requests.",
	})
)
