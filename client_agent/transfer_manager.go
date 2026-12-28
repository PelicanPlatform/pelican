/***************************************************************
 *
 * Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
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

package client_agent

import (
	"context"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/client"
	pelican_config "github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
)

// Transfer represents an individual file transfer
type Transfer struct {
	ID               string
	JobID            string
	Operation        string
	Source           string
	Destination      string
	Recursive        bool
	Status           string
	CreatedAt        time.Time
	StartedAt        *time.Time
	CompletedAt      *time.Time
	BytesTransferred atomic.Int64
	TotalBytes       atomic.Int64
	Error            error
	CancelFunc       context.CancelFunc
	ctx              context.Context
}

// TransferJob represents a collection of transfers
type TransferJob struct {
	ID          string
	Status      string
	CreatedAt   time.Time
	StartedAt   *time.Time
	CompletedAt *time.Time
	Transfers   []*Transfer
	Options     []client.TransferOption
	Error       error
	CancelFunc  context.CancelFunc
	ctx         context.Context
	wg          sync.WaitGroup
	// lastProgressEmit is the Unix-nanos of the last broadcast progress event,
	// used to throttle per-job progress notifications.
	lastProgressEmit atomic.Int64
	// subscriberCount is the number of active event-stream watchers. It gates the
	// progress hot path: with no watchers, a per-chunk progress callback does no
	// work beyond a single atomic load (no shared lock, no publish).
	subscriberCount atomic.Int32
}

// TransferManager manages all transfer jobs and their execution
type TransferManager struct {
	jobs      map[string]*TransferJob
	transfers map[string]*Transfer
	store     StoreInterface
	mu        sync.RWMutex
	maxJobs   int
	semaphore chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	eg        *errgroup.Group
	// ownsEg is true when this manager created its own errgroup (no caller
	// provided one via EgrpKey). In that case Shutdown() is responsible for
	// waiting on the background goroutines; when a caller owns the errgroup,
	// the caller waits and Shutdown() only signals cancellation.
	ownsEg bool
	// Job-event pub/sub for push (SSE) status delivery. Guarded by its own
	// mutex so publishing a status change never contends with job execution.
	subMu                  sync.Mutex
	subscribers            map[string]map[int]chan JobEvent
	nextSubID              int
	backgroundTasksStarted bool
	onJobTerminal          func(*TransferJob)

	// The transfer engine every transfer runs on, built once and kept for
	// the life of the manager.  Guarded by its own lock rather than mu,
	// which transfer bookkeeping holds far too often to also serialize
	// engine construction behind.
	engineMu sync.Mutex
	engine   *client.TransferEngine
}

// transferEngine returns the manager's shared transfer engine, building it on
// first use.
//
// It cannot be built in NewTransferManager: an engine refuses to start before
// the client is initialized, and a manager is routinely constructed first.
//
// The pool is sized so that no transfer is worse off for sharing. The manager
// runs at most maxJobs transfers at once, each of which used to own an engine
// with Client.WorkerCount workers to itself, and a recursive transfer can use
// the whole pool; a single pool of the default size would have capped every
// transfer in the agent at what one of them used to get.
func (tm *TransferManager) transferEngine() (*client.TransferEngine, error) {
	tm.engineMu.Lock()
	defer tm.engineMu.Unlock()
	if tm.engine != nil {
		return tm.engine, nil
	}
	workers := param.Client_WorkerCount.GetInt()
	if workers <= 0 {
		workers = 1
	}
	// A failure is not kept: the next transfer tries again, so a manager whose
	// first transfer ran before the client was ready does not fail every
	// transfer until the process restarts.
	te, err := client.NewTransferEngine(tm.ctx, client.WithWorkerCount(workers*tm.maxJobs))
	if err != nil {
		log.Errorf("Failed to create the transfer engine: %v", err)
		return nil, err
	}
	tm.engine = te
	return te, nil
}

// shutdownEngine stops the shared engine if one was ever built.
func (tm *TransferManager) shutdownEngine() {
	tm.engineMu.Lock()
	te := tm.engine
	tm.engine = nil
	tm.engineMu.Unlock()
	if te == nil {
		return
	}
	if err := te.Shutdown(); err != nil && !errors.Is(err, context.Canceled) {
		log.Warnf("Transfer engine returned an error during shutdown: %v", err)
	}
}

// runTransfer performs one transfer on the manager's shared engine.
//
// Each transfer gets its own TransferClient -- they are cheap, and the results
// of one transfer must not arrive on another's channel -- but the engine, and
// with it the director responses it has already been given, is shared across
// every transfer the agent ever runs.
func (tm *TransferManager) runTransfer(ctx context.Context, transfer *Transfer, options []client.TransferOption) (results []client.TransferResults, err error) {
	te, err := tm.transferEngine()
	if err != nil {
		return nil, err
	}

	tc, err := te.NewClient(options...)
	if err != nil {
		return nil, err
	}

	tj, err := tm.newJobForTransfer(ctx, te, tc, transfer, options)
	if err != nil {
		// Shutting the client down rather than cancelling it is what retires
		// it from the engine; a cancelled client is never reaped.
		_, _ = tc.Shutdown()
		return nil, err
	}
	if err = tc.Submit(tj); err != nil {
		_, _ = tc.Shutdown()
		return nil, err
	}

	results, err = tc.Shutdown()
	if err == nil {
		if _, lookupErr := tj.GetLookupStatus(); lookupErr != nil {
			err = lookupErr
		}
	}
	for _, result := range results {
		if err == nil && result.Error != nil {
			err = result.Error
		}
	}
	return results, unwrapSingleTransferError(err)
}

// newJobForTransfer turns one requested transfer into a job on tc.
func (tm *TransferManager) newJobForTransfer(ctx context.Context, te *client.TransferEngine, tc *client.TransferClient, transfer *Transfer, options []client.TransferOption) (*client.TransferJob, error) {
	switch transfer.Operation {
	case "get":
		plan, err := te.PlanDownload(ctx, transfer.Source, transfer.Destination, transfer.Recursive, options...)
		if err != nil {
			return nil, err
		}
		return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, false, plan.Recursive)
	case "put":
		plan, err := te.PlanUpload(ctx, transfer.Source, transfer.Destination, transfer.Recursive, options...)
		if err != nil {
			return nil, err
		}
		return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, true, plan.Recursive, options...)
	case "copy":
		// Which way a copy runs is read off the schemes, exactly as the
		// command line reads it.
		parsedSrc, err := url.Parse(transfer.Source)
		if err != nil {
			return nil, errors.Wrap(err, "failed to parse source URL")
		}
		parsedDest, err := url.Parse(transfer.Destination)
		if err != nil {
			return nil, errors.Wrap(err, "failed to parse destination URL")
		}
		isPut := pelican_url.IsPelicanScheme(parsedDest.Scheme)
		isGet := pelican_url.IsPelicanScheme(parsedSrc.Scheme)
		switch {
		case isPut && isGet:
			return tc.NewCopyJob(ctx, parsedSrc, parsedDest, transfer.Recursive, options...)
		case isPut:
			plan, planErr := te.PlanUpload(ctx, parsedSrc.Path, transfer.Destination, transfer.Recursive, options...)
			if planErr != nil {
				return nil, planErr
			}
			return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, true, plan.Recursive, options...)
		case isGet:
			plan, planErr := te.PlanDownload(ctx, transfer.Source, parsedDest.Path, transfer.Recursive, options...)
			if planErr != nil {
				return nil, planErr
			}
			return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, false, plan.Recursive)
		default:
			return nil, errors.New("unable to determine direction of transfer.  Either source or destination must be a pelican/osdf URL")
		}
	case "prestage":
		pUrl, err := pelican_url.Parse(transfer.Source,
			[]pelican_url.ParseOption{pelican_url.ValidateQueryParams(true), pelican_url.AllowUnknownQueryParams(true)}, nil)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to parse source URL: %s", transfer.Source)
		}
		return tc.NewPrestageJob(ctx, pUrl.GetRawUrl(), options...)
	default:
		return nil, errors.Errorf("unknown operation: %s", transfer.Operation)
	}
}

// unwrapSingleTransferError keeps the error text the single-object helpers
// produce: one failed attempt reads better on its own than wrapped twice.
func unwrapSingleTransferError(err error) error {
	var xferErrs *client.TransferErrors
	if errors.As(err, &xferErrs) && len(xferErrs.Unwrap()) == 1 {
		var attemptErr *client.TransferAttemptError
		if errors.As(xferErrs.Unwrap()[0], &attemptErr) {
			return attemptErr
		}
	}
	return err
}

// SetJobCompletionCallback registers a function invoked exactly once per job
// when it reaches a terminal state (completed, failed, or cancelled). The
// callback runs on the job's own execution goroutine, after the terminal status
// is recorded and before the job's WaitGroup is released, and it is not holding
// the manager lock. The transfer server uses it to eagerly persist the terminal
// outcome to its database rather than waiting for a client status poll.
func (tm *TransferManager) SetJobCompletionCallback(cb func(*TransferJob)) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.onJobTerminal = cb
}

// fireJobTerminal runs the registered completion callback (if any) and then
// publishes the terminal event to job subscribers. Safe to call unconditionally
// at job teardown; a no-op unless the job is in a terminal state.
func (tm *TransferManager) fireJobTerminal(job *TransferJob) {
	tm.mu.RLock()
	cb := tm.onJobTerminal
	ev := jobEvent(job)
	tm.mu.RUnlock()
	if !IsTerminalStatus(ev.Status) {
		return
	}
	if cb != nil {
		cb(job)
	}
	tm.publishJobEvent(ev)
}

// NewTransferManager creates a new transfer manager
func NewTransferManager(ctx context.Context, maxConcurrentJobs int, store StoreInterface) *TransferManager {
	// Extract errgroup from context
	eg, ok := ctx.Value(pelican_config.EgrpKey).(*errgroup.Group)
	ownsEg := false
	if !ok || eg == nil {
		// No errgroup provided, create one — and take responsibility for
		// waiting on it at Shutdown.
		eg, ctx = errgroup.WithContext(ctx)
		ctx = context.WithValue(ctx, pelican_config.EgrpKey, eg)
		ownsEg = true
	}

	// Create TransferManager's own cancellable context for internal control
	managerCtx, cancel := context.WithCancel(ctx)

	// Use parameter value if maxConcurrentJobs is not positive
	if maxConcurrentJobs <= 0 {
		providedValue := maxConcurrentJobs
		maxConcurrentJobs = param.ClientAgent_MaxConcurrentJobs.GetInt()
		if maxConcurrentJobs <= 0 {
			log.Warnf("Invalid max concurrent jobs configuration (provided=%d, param=%d), using default value of 5", providedValue, maxConcurrentJobs)
			maxConcurrentJobs = 5 // Final fallback
		}
	}

	tm := &TransferManager{
		jobs:        make(map[string]*TransferJob),
		transfers:   make(map[string]*Transfer),
		store:       store,
		maxJobs:     maxConcurrentJobs,
		semaphore:   make(chan struct{}, maxConcurrentJobs),
		ctx:         managerCtx,
		cancel:      cancel,
		eg:          eg,
		ownsEg:      ownsEg,
		subscribers: make(map[string]map[int]chan JobEvent),
	}

	// Attempt to recover incomplete jobs from database
	if store != nil {
		tm.recoverJobs()
		tm.startBackgroundTasks()
	} else {
		// With no persistent store there is no archival task to evict terminal
		// jobs, so run a lightweight in-memory reaper to bound memory (the
		// transfer server runs the manager this way).
		tm.startMemoryEviction()
	}

	return tm
}

// recoverJobs attempts to recover incomplete jobs from the database
func (tm *TransferManager) recoverJobs() {
	log.Info("Starting job recovery from database...")

	var recoveredCount int
	for _, status := range []string{StatusPending, StatusRunning} {
		jobs, statusTotal, err := tm.store.ListJobs(status, 1000, 0)
		if err != nil {
			log.Warnf("Failed to get %s jobs: %v", status, err)
			continue
		}

		if statusTotal == 0 {
			continue
		}

		log.Infof("Found %d incomplete jobs with status %s", statusTotal, status)

		// Now we have concrete typed []*StoredJob (from same package)
		for _, storedJob := range jobs {
			tm.recoverSingleJob(storedJob.ID)
			recoveredCount++
		}
	}

	if recoveredCount == 0 {
		log.Info("No jobs to recover")
	} else {
		log.Infof("Job recovery complete: restarted %d incomplete jobs", recoveredCount)
	}
}

// recoverSingleJob restarts a single interrupted job
func (tm *TransferManager) recoverSingleJob(jobID string) {
	log.Infof("Recovering and restarting incomplete job %s", jobID)

	// Get the job from the database
	storedJob, err := tm.store.GetJob(jobID)
	if err != nil {
		log.Warnf("Failed to get job %s for recovery: %v", jobID, err)
		return
	}

	// Get transfers for this job
	storedTransfers, err := tm.store.GetTransfersByJob(jobID)
	if err != nil {
		log.Warnf("Failed to get transfers for recovered job %s: %v", jobID, err)
		return
	}

	// Convert transfers to TransferRequest format
	var requests []TransferRequest
	for _, st := range storedTransfers {
		requests = append(requests, TransferRequest{
			Operation:   st.Operation,
			Source:      st.Source,
			Destination: st.Destination,
			Recursive:   st.Recursive,
		})
	}

	if len(requests) == 0 {
		log.Warnf("No valid transfers found for recovered job %s", jobID)
		return
	}

	// Create in-memory job structure
	newRetryCount := storedJob.RetryCount + 1
	jobCtx, jobCancel := context.WithCancel(tm.ctx)
	createdAt := time.Now()

	job := &TransferJob{
		ID:         jobID, // PRESERVE the original job ID
		Status:     StatusPending,
		CreatedAt:  createdAt,
		Transfers:  make([]*Transfer, 0, len(requests)),
		Options:    nil, // Options are not persisted, so we can't recover them
		CancelFunc: jobCancel,
		ctx:        jobCtx,
	}

	// Prepare transfer data for atomic recovery
	transferData := make([]map[string]interface{}, 0, len(requests))
	tm.mu.Lock()
	for _, req := range requests {
		transferID := uuid.New().String()
		transferCtx, transferCancel := context.WithCancel(jobCtx)

		transfer := &Transfer{
			ID:          transferID,
			JobID:       jobID,
			Operation:   req.Operation,
			Source:      req.Source,
			Destination: req.Destination,
			Recursive:   req.Recursive,
			Status:      StatusPending,
			CreatedAt:   createdAt,
			CancelFunc:  transferCancel,
			ctx:         transferCtx,
		}

		job.Transfers = append(job.Transfers, transfer)
		tm.transfers[transferID] = transfer

		transferData = append(transferData, map[string]interface{}{
			"ID":          transferID,
			"JobID":       jobID,
			"Operation":   req.Operation,
			"Source":      req.Source,
			"Destination": req.Destination,
			"Recursive":   req.Recursive,
			"Status":      StatusPending,
			"CreatedAt":   createdAt.Unix(),
		})
	}

	tm.jobs[jobID] = job
	tm.mu.Unlock()

	// Use atomic RecoverJob transaction - deletes old job and creates new one with transfers
	// All operations succeed or all fail (atomic)
	optionsJSON := "{}"
	if err := tm.store.RecoverJob(jobID, newRetryCount, createdAt, optionsJSON, transferData); err != nil {
		log.Errorf("Failed to atomically recover job %s in database: %v", jobID, err)
		// Clean up in-memory structures on failure
		tm.mu.Lock()
		delete(tm.jobs, jobID)
		for _, t := range job.Transfers {
			delete(tm.transfers, t.ID)
		}
		tm.mu.Unlock()
		return
	}

	log.Infof("Job %s recovered and restarted with %d transfers (retry attempt %d)", jobID, len(requests), newRetryCount)

	// Start the job asynchronously
	job.wg.Add(1)
	tm.eg.Go(func() error {
		tm.executeJob(job)
		return nil
	})
}

// CreateJob creates a new transfer job
func (tm *TransferManager) CreateJob(requests []TransferRequest, options []client.TransferOption) (*TransferJob, error) {
	return tm.CreateJobWithID(uuid.New().String(), requests, options)
}

// CreateJobWithID submits a job under a caller-supplied ID instead of a
// manager-generated one. This lets a caller durably record the job (e.g. in its
// own database) under that ID BEFORE execution begins, so a completion callback
// or a crash-recovery scan can rely on the record already existing. Behaves
// identically to CreateJob otherwise.
func (tm *TransferManager) CreateJobWithID(jobID string, requests []TransferRequest, options []client.TransferOption) (*TransferJob, error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	// Admission control: every job parks a goroutine on the concurrency
	// semaphore, so cap the number of non-terminal jobs to keep a client from
	// exhausting memory/goroutines by flooding submissions. Callers surface this
	// as HTTP 429.
	if bound := tm.maxJobs * maxQueuedJobFactor; bound > 0 {
		active := 0
		for _, j := range tm.jobs {
			if !IsTerminalStatus(j.Status) {
				active++
			}
		}
		if active >= bound {
			return nil, ErrTooManyJobs
		}
	}

	jobCtx, jobCancel := context.WithCancel(tm.ctx)

	job := &TransferJob{
		ID:         jobID,
		Status:     StatusPending,
		CreatedAt:  time.Now(),
		Transfers:  make([]*Transfer, 0, len(requests)),
		Options:    options,
		CancelFunc: jobCancel,
		ctx:        jobCtx,
	}

	tm.jobs[jobID] = job

	// Create transfers for the job
	transferData := make([]map[string]interface{}, 0, len(requests))
	for _, req := range requests {
		transferID := uuid.New().String()
		transferCtx, transferCancel := context.WithCancel(jobCtx)

		transfer := &Transfer{
			ID:          transferID,
			JobID:       jobID,
			Operation:   req.Operation,
			Source:      req.Source,
			Destination: req.Destination,
			Recursive:   req.Recursive,
			Status:      StatusPending,
			CreatedAt:   time.Now(),
			CancelFunc:  transferCancel,
			ctx:         transferCtx,
		}

		job.Transfers = append(job.Transfers, transfer)
		tm.transfers[transferID] = transfer

		// Prepare transfer data for atomic database insertion
		transferData = append(transferData, map[string]interface{}{
			"ID":          transferID,
			"JobID":       jobID,
			"Operation":   req.Operation,
			"Source":      req.Source,
			"Destination": req.Destination,
			"Recursive":   req.Recursive,
			"Status":      StatusPending,
			"CreatedAt":   transfer.CreatedAt.Unix(),
		})
	}

	// Atomically persist job and all transfers to database in a single transaction
	if tm.store != nil {
		optionsJSON := "{}"
		if err := tm.store.CreateJobWithTransfers(jobID, StatusPending, job.CreatedAt, optionsJSON, 0, transferData); err != nil {
			log.Errorf("Failed to persist job %s to database: %v", jobID, err)
			// Clean up in-memory structures on database failure
			delete(tm.jobs, jobID)
			for _, transfer := range job.Transfers {
				delete(tm.transfers, transfer.ID)
			}
			jobCancel()
			return nil, errors.Wrap(err, "failed to persist job to database")
		}
	}

	// Start the job asynchronously
	job.wg.Add(1)
	tm.eg.Go(func() error {
		tm.executeJob(job)
		return nil
	})

	return job, nil
}

// SnapshotJobResponse builds the API response for a job, reading the mutable
// status fields under the read lock. Callers (e.g. CreateJobHandler) may invoke
// this immediately after CreateJob, while the asynchronous executeJob goroutine
// is concurrently updating job/transfer status, so the read must be
// synchronized with those writes.
func (tm *TransferManager) SnapshotJobResponse(job *TransferJob) JobResponse {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	transfers := make([]TransferResponse, len(job.Transfers))
	for i, transfer := range job.Transfers {
		transfers[i] = TransferResponse{
			TransferID:  transfer.ID,
			Operation:   transfer.Operation,
			Source:      transfer.Source,
			Destination: transfer.Destination,
			Status:      transfer.Status,
		}
	}

	return JobResponse{
		JobID:     job.ID,
		Status:    job.Status,
		CreatedAt: job.CreatedAt,
		Transfers: transfers,
	}
}

// executeJob runs all transfers in a job
func (tm *TransferManager) executeJob(job *TransferJob) {
	defer job.wg.Done() // Signal job completion
	// Fire the terminal callback (if any) on every exit path — normal
	// completion/failure and both cancellation paths all leave the job in a
	// terminal state. Registered after wg.Done so (LIFO) it runs first, i.e. the
	// terminal outcome is persisted before waiters observe completion.
	defer tm.fireJobTerminal(job)

	// Acquire semaphore slot
	select {
	case tm.semaphore <- struct{}{}:
		defer func() { <-tm.semaphore }()
	case <-job.ctx.Done():
		tm.updateJobStatus(job.ID, StatusCancelled, errors.New("job cancelled before execution"))
		return
	}

	// Update job status
	now := time.Now()
	tm.mu.Lock()
	job.Status = StatusRunning
	job.StartedAt = &now
	tm.mu.Unlock()
	tm.publishJobEvent(JobEvent{JobID: job.ID, Status: StatusRunning})

	// Persist status update to database
	if tm.store != nil {
		if err := tm.store.UpdateJobStatus(job.ID, StatusRunning); err != nil {
			log.Warnf("Failed to update job %s status in database: %v", job.ID, err)
		}
		if err := tm.store.UpdateJobTimes(job.ID, &now, nil); err != nil {
			log.Warnf("Failed to update job %s start time in database: %v", job.ID, err)
		}
	}

	log.Infof("Starting job %s with %d transfers", job.ID, len(job.Transfers))

	// Execute transfers sequentially (could be parallelized in future)
	var failed []*Transfer

	for _, transfer := range job.Transfers {
		select {
		case <-job.ctx.Done():
			// Job was cancelled
			tm.cancelRemainingTransfers(job)
			tm.updateJobStatus(job.ID, StatusCancelled, nil)
			return
		default:
			if err := tm.executeTransfer(job, transfer, job.Options); err != nil {
				log.Errorf("Transfer %s failed: %v", transfer.ID, err)
				failed = append(failed, transfer)
			}
		}
	}

	// Update final job status
	completedAt := time.Now()
	tm.mu.Lock()
	job.CompletedAt = &completedAt
	if len(failed) > 0 {
		job.Status = StatusFailed
		job.Error = jobFailureError(failed, len(job.Transfers))
	} else {
		job.Status = StatusCompleted
	}
	tm.mu.Unlock()

	// Persist final status to database
	if tm.store != nil {
		if err := tm.store.UpdateJobStatus(job.ID, job.Status); err != nil {
			log.Warnf("Failed to update job %s final status in database: %v", job.ID, err)
		}
		if err := tm.store.UpdateJobTimes(job.ID, nil, &completedAt); err != nil {
			log.Warnf("Failed to update job %s completion time in database: %v", job.ID, err)
		}
		if job.Error != nil {
			if err := tm.store.UpdateJobError(job.ID, job.Error.Error()); err != nil {
				log.Warnf("Failed to update job %s error in database: %v", job.ID, err)
			}
		}
	}

	log.Infof("Job %s completed with status %s", job.ID, job.Status)
}

// jobFailureError summarizes a job's failed transfers as the job's error. The
// job error is the one thing every reader of a job sees -- the job APIs, the
// event stream and the durable record that outlives the in-memory job -- so it
// names the first failed transfer and why it failed, rather than only saying
// that something did. The caller holds tm.mu.
func jobFailureError(failed []*Transfer, total int) error {
	first := failed[0]
	where := first.Source
	if first.Destination != "" {
		where += " -> " + first.Destination
	}
	if len(failed) == 1 {
		return errors.Errorf("%d of %d transfers failed: %s: %v", 1, total, where, first.Error)
	}
	return errors.Errorf("%d of %d transfers failed; first failure: %s: %v", len(failed), total, where, first.Error)
}

// executeTransfer executes a single transfer
func (tm *TransferManager) executeTransfer(job *TransferJob, transfer *Transfer, options []client.TransferOption) error {
	now := time.Now()
	tm.mu.Lock()
	transfer.Status = StatusRunning
	transfer.StartedAt = &now
	tm.mu.Unlock()

	// Persist transfer status update to database
	if tm.store != nil {
		if err := tm.store.UpdateTransferStatus(transfer.ID, StatusRunning); err != nil {
			log.Warnf("Failed to update transfer %s status in database: %v", transfer.ID, err)
		}
		if err := tm.store.UpdateTransferTimes(transfer.ID, &now, nil); err != nil {
			log.Warnf("Failed to update transfer %s start time in database: %v", transfer.ID, err)
		}
	}

	log.Debugf("Executing transfer %s: %s %s -> %s", transfer.ID, transfer.Operation, transfer.Source, transfer.Destination)

	// Add progress callback to update transfer state during execution
	progressCallback := func(path string, downloaded int64, totalSize int64, completed bool) {
		transfer.BytesTransferred.Store(downloaded)
		transfer.TotalBytes.Store(totalSize)

		log.Debugf("Transfer %s progress: %d/%d bytes (%.1f%%)",
			transfer.ID, downloaded, totalSize,
			float64(downloaded)/float64(totalSize)*100)

		// Broadcast the job's aggregate progress to any SSE subscribers. This is
		// lock-free and returns immediately when nobody is watching the job.
		tm.publishJobProgress(job)
	}

	// Prepend callback to options so it's applied first. Downloads run on a
	// caller's behalf here just as they do from the command line, so they
	// refuse collections on the same terms; the option is inert for uploads
	// and prestage.
	options = append([]client.TransferOption{
		client.WithCallback(progressCallback),
		client.WithRejectCollections(!transfer.Recursive),
	}, options...)

	// Every transfer runs on the manager's shared engine, so the agent asks
	// the director about a namespace once rather than once per transfer for
	// as long as the answer is good.
	results, err := tm.runTransfer(transfer.ctx, transfer, options)

	completedAt := time.Now()
	tm.mu.Lock()
	defer tm.mu.Unlock()

	transfer.CompletedAt = &completedAt

	if err != nil {
		transfer.Status = StatusFailed
		transfer.Error = err

		// Persist failure to database
		if tm.store != nil {
			if storeErr := tm.store.UpdateTransferStatus(transfer.ID, StatusFailed); storeErr != nil {
				log.Warnf("Failed to update transfer %s status in database: %v", transfer.ID, storeErr)
			}
			if storeErr := tm.store.UpdateTransferTimes(transfer.ID, nil, &completedAt); storeErr != nil {
				log.Warnf("Failed to update transfer %s completion time in database: %v", transfer.ID, storeErr)
			}
			if storeErr := tm.store.UpdateTransferError(transfer.ID, err.Error()); storeErr != nil {
				log.Warnf("Failed to update transfer %s error in database: %v", transfer.ID, storeErr)
			}
		}

		log.Errorf("Transfer %s failed: %v", transfer.ID, err)
		return err
	}

	// Aggregate results
	var totalBytes int64
	for _, result := range results {
		totalBytes += result.TransferredBytes
	}

	transfer.BytesTransferred.Store(totalBytes)
	transfer.TotalBytes.Store(totalBytes)
	transfer.Status = StatusCompleted

	// Persist success to database
	if tm.store != nil {
		if err := tm.store.UpdateTransferProgress(transfer.ID, totalBytes, totalBytes); err != nil {
			log.Warnf("Failed to update transfer %s progress in database: %v", transfer.ID, err)
		}
		if err := tm.store.UpdateTransferStatus(transfer.ID, StatusCompleted); err != nil {
			log.Warnf("Failed to update transfer %s status in database: %v", transfer.ID, err)
		}
		if err := tm.store.UpdateTransferTimes(transfer.ID, nil, &completedAt); err != nil {
			log.Warnf("Failed to update transfer %s completion time in database: %v", transfer.ID, err)
		}
	}

	log.Debugf("Transfer %s completed successfully: %d bytes", transfer.ID, totalBytes)
	return nil
}

// cancelRemainingTransfers cancels all pending/running transfers in a job
func (tm *TransferManager) cancelRemainingTransfers(job *TransferJob) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	for _, transfer := range job.Transfers {
		if transfer.Status == StatusPending || transfer.Status == StatusRunning {
			transfer.Status = StatusCancelled
			if transfer.CompletedAt == nil {
				now := time.Now()
				transfer.CompletedAt = &now
			}
		}
	}
}

// updateJobStatus updates a job's status
func (tm *TransferManager) updateJobStatus(jobID, status string, err error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if job, exists := tm.jobs[jobID]; exists {
		job.Status = status
		if err != nil {
			job.Error = err
		}
		if job.CompletedAt == nil && (status == StatusCompleted || status == StatusFailed || status == StatusCancelled) {
			now := time.Now()
			job.CompletedAt = &now
		}
	}
}

// GetJob retrieves a job by ID
func (tm *TransferManager) GetJob(jobID string) (*TransferJob, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	job, exists := tm.jobs[jobID]
	if !exists {
		return nil, errors.New("job not found")
	}

	return job, nil
}

// GetTransfer retrieves a transfer by ID
func (tm *TransferManager) GetTransfer(transferID string) (*Transfer, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	transfer, exists := tm.transfers[transferID]
	if !exists {
		return nil, errors.New("transfer not found")
	}

	return transfer, nil
}

// CancelJob cancels a job and all its incomplete transfers
func (tm *TransferManager) CancelJob(jobID string) (int, int, error) {
	tm.mu.Lock()
	job, exists := tm.jobs[jobID]
	if !exists {
		tm.mu.Unlock()
		return 0, 0, errors.New("job not found")
	}

	if job.Status == StatusCompleted {
		tm.mu.Unlock()
		return 0, 0, errors.New("job already completed")
	}

	tm.mu.Unlock()

	// Cancel the job context
	job.CancelFunc()

	// Wait for job to complete with timeout
	done := make(chan struct{})
	go func() {
		job.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// Job completed successfully
	case <-time.After(30 * time.Second):
		// Timeout waiting for job to cancel
		return 0, 0, errors.Errorf("timeout waiting for job %s to cancel after 30 seconds", jobID)
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()

	cancelled := 0
	completed := 0

	for _, transfer := range job.Transfers {
		if transfer.Status == StatusCompleted {
			completed++
		} else {
			cancelled++
			if transfer.Status != StatusCancelled {
				transfer.Status = StatusCancelled
				if transfer.CompletedAt == nil {
					now := time.Now()
					transfer.CompletedAt = &now
				}

				// Persist cancellation to database
				if tm.store != nil {
					if err := tm.store.UpdateTransferStatus(transfer.ID, StatusCancelled); err != nil {
						log.Warnf("Failed to update cancelled transfer %s in database: %v", transfer.ID, err)
					}
					if err := tm.store.UpdateTransferTimes(transfer.ID, nil, transfer.CompletedAt); err != nil {
						log.Warnf("Failed to update cancelled transfer %s time in database: %v", transfer.ID, err)
					}
				}
			}
		}
	}

	// Only relabel the job as cancelled if we actually cancelled something. If
	// every transfer had already finished by the time we acquired the lock
	// (cancelled == 0), the job genuinely reached its own terminal state and its
	// completion callback already persisted it — relabeling to "cancelled" here
	// would misreport a job that completed just before the cancel landed.
	if cancelled > 0 {
		job.Status = StatusCancelled
		if job.CompletedAt == nil {
			now := time.Now()
			job.CompletedAt = &now
		}

		// Persist job cancellation to database
		if tm.store != nil {
			if err := tm.store.UpdateJobStatus(job.ID, StatusCancelled); err != nil {
				log.Warnf("Failed to update cancelled job %s in database: %v", job.ID, err)
			}
			if err := tm.store.UpdateJobTimes(job.ID, nil, job.CompletedAt); err != nil {
				log.Warnf("Failed to update cancelled job %s time in database: %v", job.ID, err)
			}
		}
	}

	return cancelled, completed, nil
}

// ListJobs returns a filtered list of jobs
func (tm *TransferManager) ListJobs(status string, limit, offset int) ([]JobListItem, int) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var filtered []JobListItem

	for _, job := range tm.jobs {
		if status != "" && job.Status != status {
			continue
		}

		item := tm.buildJobListItem(job)
		filtered = append(filtered, item)
	}

	// Apply pagination
	total := len(filtered)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}

	return filtered[start:end], total
}

// buildJobListItem creates a JobListItem from a TransferJob
func (tm *TransferManager) buildJobListItem(job *TransferJob) JobListItem {
	completed := 0
	total := len(job.Transfers)
	var bytesTransferred, totalBytes int64

	for _, transfer := range job.Transfers {
		if transfer.Status == StatusCompleted {
			completed++
		}
		bytesTransferred += transfer.BytesTransferred.Load()
		totalBytes += transfer.TotalBytes.Load()
	}

	return JobListItem{
		JobID:              job.ID,
		Status:             job.Status,
		CreatedAt:          job.CreatedAt,
		TransfersCompleted: completed,
		TransfersTotal:     total,
		BytesTransferred:   bytesTransferred,
		TotalBytes:         totalBytes,
	}
}

// SnapshotJobStatus builds the detailed status of a job, reading the mutable
// job and transfer fields under the manager's read lock. Those fields are
// written by the job and transfer goroutines under the write lock, so a reader
// that only holds the *TransferJob pointer from GetJob must use this.
func (tm *TransferManager) SnapshotJobStatus(job *TransferJob) JobStatus {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	transfers := make([]TransferStatus, len(job.Transfers))
	for i, transfer := range job.Transfers {
		status := TransferStatus{
			TransferID:       transfer.ID,
			JobID:            transfer.JobID,
			Operation:        transfer.Operation,
			Source:           transfer.Source,
			Destination:      transfer.Destination,
			Status:           transfer.Status,
			CreatedAt:        transfer.CreatedAt,
			StartedAt:        transfer.StartedAt,
			CompletedAt:      transfer.CompletedAt,
			BytesTransferred: transfer.BytesTransferred.Load(),
			TotalBytes:       transfer.TotalBytes.Load(),
		}
		if transfer.Error != nil {
			status.Error = transfer.Error.Error()
		}
		transfers[i] = status
	}

	jobStatus := JobStatus{
		JobID:       job.ID,
		Status:      job.Status,
		CreatedAt:   job.CreatedAt,
		StartedAt:   job.StartedAt,
		CompletedAt: job.CompletedAt,
		Progress:    jobProgressLocked(job),
		Transfers:   transfers,
	}
	if job.Error != nil {
		jobStatus.Error = job.Error.Error()
	}
	return jobStatus
}

// GetJobProgress calculates current progress for a job
func (tm *TransferManager) GetJobProgress(job *TransferJob) *JobProgress {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	return jobProgressLocked(job)
}

// jobProgressLocked computes job progress. The caller must hold tm.mu.
func jobProgressLocked(job *TransferJob) *JobProgress {
	var bytesTransferred, totalBytes int64
	completed := 0
	failed := 0
	total := len(job.Transfers)

	for _, transfer := range job.Transfers {
		bytesTransferred += transfer.BytesTransferred.Load()
		if tb := transfer.TotalBytes.Load(); tb > 0 {
			totalBytes += tb
		}
		if transfer.Status == StatusCompleted {
			completed++
		} else if transfer.Status == StatusFailed {
			failed++
		}
	}

	// Calculate percentage
	percentage := 0.0
	if totalBytes > 0 {
		percentage = float64(bytesTransferred) / float64(totalBytes) * 100
	} else if completed > 0 {
		percentage = float64(completed) / float64(total) * 100
	}

	// Calculate transfer rate in Megabits per second (Mbps)
	// Conversion: bytes/sec → MB/sec → Mbps
	// 1 MB = 1024 * 1024 bytes, 1 byte = 8 bits
	const (
		bytesPerKB  = 1024.0
		bytesPerMB  = bytesPerKB * 1024.0
		bitsPerByte = 8.0
	)

	rate := 0.0
	if job.StartedAt != nil {
		elapsed := time.Since(*job.StartedAt).Seconds()
		if elapsed > 0 {
			bytesPerSecond := float64(bytesTransferred) / elapsed
			megabytesPerSecond := bytesPerSecond / bytesPerMB
			rate = megabytesPerSecond * bitsPerByte // Convert MB/s to Mbps
		}
	}

	return &JobProgress{
		BytesTransferred:   bytesTransferred,
		TotalBytes:         totalBytes,
		Percentage:         percentage,
		TransferRateMbps:   rate,
		TransfersCompleted: completed,
		TransfersTotal:     total,
		TransfersFailed:    failed,
	}
}

// startBackgroundTasks starts periodic background maintenance tasks
func (tm *TransferManager) startBackgroundTasks() {
	if tm.store == nil {
		log.Debug("Store not configured, background tasks disabled")
		return
	}

	log.Info("Starting background maintenance tasks")
	tm.backgroundTasksStarted = true

	// Archive completed jobs periodically (every hour)
	tm.eg.Go(func() error {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()

		for {
			select {
			case <-tm.ctx.Done():
				log.Debug("Stopping job archival task")
				return nil
			case <-ticker.C:
				tm.archiveCompletedJobs()
			}
		}
	})

	// Prune old history periodically (daily)
	tm.eg.Go(func() error {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()

		// Run once on startup after a short delay (use shorter delay for tests)
		startupDelay := 5 * time.Minute

		// Use a timer instead of sleep to respect context cancellation
		timer := time.NewTimer(startupDelay)
		select {
		case <-tm.ctx.Done():
			timer.Stop()
			log.Debug("Stopping history pruning task (before initial run)")
			return nil
		case <-timer.C:
			tm.pruneOldHistory()
		}

		for {
			select {
			case <-tm.ctx.Done():
				log.Debug("Stopping history pruning task")
				return nil
			case <-ticker.C:
				tm.pruneOldHistory()
			}
		}
	})

	// Update active transfer progress periodically
	updateInterval := param.ClientAgent_ProgressUpdateInterval.GetDuration()
	if updateInterval <= 0 {
		updateInterval = 5 * time.Second // Default if not configured
	}

	tm.eg.Go(func() error {
		ticker := time.NewTicker(updateInterval)
		defer ticker.Stop()

		for {
			select {
			case <-tm.ctx.Done():
				log.Debug("Stopping progress update task")
				return nil
			case <-ticker.C:
				tm.updateActiveTransferProgress()
			}
		}
	})
}

// archiveCompletedJobs archives all completed/failed/cancelled jobs to history
func (tm *TransferManager) archiveCompletedJobs() {
	log.Debug("Running job archival task")

	tm.mu.RLock()
	var jobsToArchive []string
	for jobID, job := range tm.jobs {
		if job.Status == StatusCompleted || job.Status == StatusFailed || job.Status == StatusCancelled {
			// Only archive if completed more than 5 minutes ago
			if job.CompletedAt != nil && time.Since(*job.CompletedAt) > 5*time.Minute {
				jobsToArchive = append(jobsToArchive, jobID)
			}
		}
	}
	tm.mu.RUnlock()

	archived := 0
	for _, jobID := range jobsToArchive {
		if err := tm.store.ArchiveJob(jobID); err != nil {
			log.Warnf("Failed to archive job %s: %v", jobID, err)
			continue
		}

		// Remove from in-memory maps
		tm.mu.Lock()
		if job, exists := tm.jobs[jobID]; exists {
			for _, transfer := range job.Transfers {
				delete(tm.transfers, transfer.ID)
			}
			delete(tm.jobs, jobID)
		}
		tm.mu.Unlock()

		archived++
	}

	if archived > 0 {
		log.Infof("Archived %d completed jobs to history", archived)
	}
}

// ErrTooManyJobs is returned by CreateJob(WithID) when the number of non-terminal
// jobs is at the admission bound; callers map it to HTTP 429.
var ErrTooManyJobs = errors.New("too many queued transfer jobs; retry later")

// maxQueuedJobFactor bounds the number of non-terminal jobs a manager admits, as
// a multiple of the concurrency limit (maxJobs). It is a var so tests can lower
// it.
var maxQueuedJobFactor = 100

// memoryEvictionInterval and memoryEvictionGrace control the in-memory reaper
// used when the manager has no persistent store. The grace matches
// archiveCompletedJobs so a just-finished job stays observable to a status poll
// or SSE stream. They are vars so tests can shorten them.
var (
	memoryEvictionInterval = 1 * time.Minute
	memoryEvictionGrace    = 5 * time.Minute
)

// startMemoryEviction runs a periodic in-memory reaper. It is used only when the
// manager has no store (otherwise archiveCompletedJobs handles eviction).
func (tm *TransferManager) startMemoryEviction() {
	log.Debug("Starting in-memory job eviction task")
	tm.eg.Go(func() error {
		ticker := time.NewTicker(memoryEvictionInterval)
		defer ticker.Stop()
		for {
			select {
			case <-tm.ctx.Done():
				log.Debug("Stopping in-memory job eviction task")
				return nil
			case <-ticker.C:
				tm.evictTerminalJobsFromMemory(memoryEvictionGrace)
			}
		}
	})
}

// evictTerminalJobsFromMemory drops terminal jobs (and their transfers) that
// finished more than grace ago from the in-memory maps. Unlike
// archiveCompletedJobs it makes no store calls, so it bounds memory on a manager
// with no persistent store. A job with active event-stream subscribers is kept
// so a live SSE stream still resolves its terminal status.
func (tm *TransferManager) evictTerminalJobsFromMemory(grace time.Duration) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	evicted := 0
	for jobID, job := range tm.jobs {
		if !IsTerminalStatus(job.Status) {
			continue
		}
		if job.subscriberCount.Load() > 0 {
			continue
		}
		if job.CompletedAt == nil || time.Since(*job.CompletedAt) <= grace {
			continue
		}
		for _, transfer := range job.Transfers {
			delete(tm.transfers, transfer.ID)
		}
		delete(tm.jobs, jobID)
		evicted++
	}
	if evicted > 0 {
		log.Debugf("Evicted %d terminal transfer job(s) from memory", evicted)
	}
}

// updateActiveTransferProgress persists current progress for all active transfers
func (tm *TransferManager) updateActiveTransferProgress() {
	if tm.store == nil {
		log.Debug("Skipping progress update: store is nil")
		return
	}

	tm.mu.RLock()
	var activeTransfers []*Transfer
	for _, transfer := range tm.transfers {
		if transfer.Status == StatusRunning {
			activeTransfers = append(activeTransfers, transfer)
		}
	}
	tm.mu.RUnlock()

	if len(activeTransfers) == 0 {
		log.Debug("Skipping progress update: no active transfers")
		return
	}

	log.Debugf("Updating progress for %d active transfers to database", len(activeTransfers))

	for _, transfer := range activeTransfers {
		bytesTransferred := transfer.BytesTransferred.Load()
		totalBytes := transfer.TotalBytes.Load()

		if err := tm.store.UpdateTransferProgress(transfer.ID, bytesTransferred, totalBytes); err != nil {
			log.Warnf("Failed to update progress for transfer %s: %v", transfer.ID, err)
		} else {
			log.Debugf("Updated progress for transfer %s: %d/%d bytes", transfer.ID, bytesTransferred, totalBytes)
		}
	}
}

// pruneOldHistory removes historical jobs older than the retention period
func (tm *TransferManager) pruneOldHistory() {
	log.Debug("Running history pruning task")

	// Default retention: 30 days
	retentionDays := 30
	cutoffTime := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour)

	pruned, err := tm.store.PruneHistory(cutoffTime)
	if err != nil {
		log.Errorf("Failed to prune history: %v", err)
		return
	}

	if pruned > 0 {
		log.Infof("Pruned %d old jobs from history (older than %d days)", pruned, retentionDays)
	}
}

// Shutdown gracefully shuts down the transfer manager
func (tm *TransferManager) Shutdown() error {
	log.Info("Shutting down transfer manager...")

	// Cancel context to signal all background goroutines to stop
	tm.cancel()

	tm.shutdownEngine()

	// If this manager owns its errgroup, no caller is waiting on the
	// background goroutines, so Shutdown must block until they have all
	// exited. Otherwise they can keep writing to the store after Shutdown
	// returns — e.g. a recovery-restarted job racing the caller's
	// store.Close()/temp-dir cleanup (observed as flaky
	// "unlinkat ...: directory not empty" in TestJobRecovery). When a caller
	// provided the errgroup, the caller is responsible for waiting.
	if tm.ownsEg {
		log.Info("Waiting for transfer manager background goroutines to exit")
		if err := tm.eg.Wait(); err != nil && !errors.Is(err, context.Canceled) {
			log.Warnf("Transfer manager background goroutine returned error during shutdown: %v", err)
			return err
		}
		return nil
	}

	log.Info("Transfer manager shutdown initiated (waiting handled by caller's errgroup)")
	return nil
}

// HasActiveJobs returns true if there are any jobs in pending or running status
func (tm *TransferManager) HasActiveJobs() bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	for _, job := range tm.jobs {
		if job.Status == StatusPending || job.Status == StatusRunning {
			return true
		}
	}
	return false
}
