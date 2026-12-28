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

package client

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/option"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

// This file is a download's side of archival storage: staging what it will
// read before it reads it, and releasing it after.

// StageSourcesOptions says how to stage download sources.
type StageSourcesOptions struct {
	// Recursive stages everything beneath each source.
	Recursive bool
	// Lifetime is how long to keep the objects online; zero takes the
	// origin's default.
	Lifetime time.Duration
	// Report, if not nil, is called as the combined progress of the stage
	// requests changes, never twice at once.
	Report func(StageProgress)
}

// StagedSources holds online what StageSources staged, until Release or Keep
// says what is to become of it.  Its methods are safe on a nil StagedSources,
// which holds nothing.
type StagedSources struct {
	ac       *ArchiveClient
	reqs     []ArchiveRequest
	lifetime time.Duration
	once     sync.Once
}

// StageSources brings online whichever of some download sources are nearline
// and not online, with everything beneath them if opts.Recursive is set, and
// waits until they can be read.  It makes one stage request for all the
// objects each origin holds, split only where the origin limits a request's
// size, so that the archive can order the recalls of them all.
//
// Staging only spares the download a wait, so whatever stops an object being
// staged, from failing to find its origin to the origin refusing to stage it,
// is logged and otherwise left for the download.  The only error is the
// cancellation of ctx, and then the requests it had made are deleted.
//
// Once the download is done, call Release, so that the objects are no longer
// held online, or after a download that failed, Keep, so that a second try
// need not wait for them again.  Calling neither is the same as Keep without
// its word to the user: the objects stay online for their lifetime and are
// then released, so nothing is held for ever.
func (ac *ArchiveClient) StageSources(ctx context.Context, sources []string, opts StageSourcesOptions) (*StagedSources, error) {
	reqs, err := ac.stageForDownload(ctx, sources, opts.Recursive, StageOptions{Lifetime: opts.Lifetime}, opts.Report)
	if err != nil {
		return nil, err
	}
	return &StagedSources{ac: ac, reqs: reqs, lifetime: opts.Lifetime}, nil
}

// Release deletes the stage requests, so that the objects are no longer held
// online.  Since it is what follows a download that has been called off, it
// does so even if ctx is done, taking at most half a minute; it returns the
// requests it could not delete, whose objects stay online for their lifetime.
// Only the first call of Release or Keep does anything.
func (s *StagedSources) Release(ctx context.Context) error {
	var err error
	if s != nil {
		s.once.Do(func() { err = s.ac.deleteAbandoned(ctx, s.reqs) })
	}
	return err
}

// Keep leaves the objects online for their lifetime, so that a second try at
// a download that failed need not wait for them again, and says so.  Only the
// first call of Release or Keep does anything.
func (s *StagedSources) Keep() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		if len(s.reqs) == 0 {
			return
		}
		lifetime := "the origin's default lifetime"
		if s.lifetime > 0 {
			lifetime = s.lifetime.String()
		}
		log.Warningf("The objects that were staged stay online for %s, so that another try need not wait for them", lifetime)
	})
}

// errStageNotApplicable reports WithStage given to a job that reads nothing
// from the federation for the client to stage.
var errStageNotApplicable = errors.New("WithStage applies only to download jobs")

// WithStage makes a download job first bring online, from archival storage,
// whichever of its sources are nearline and not online -- everything beneath
// them, for a recursive job -- and wait until they are, before downloading
// them, as StageSources does.  Once the job is done, the stage requests it
// made are deleted, so that the objects are no longer held online for it --
// unless one of its transfers failed, when they are kept online for their
// lifetime so that another try need not wait for them, or it was cancelled,
// which deletes them as soon as it can.  lifetime is how long to ask the
// origin to keep them online; zero takes the origin's default.
//
// The job waits for its own sources only: other jobs are not held up
// meanwhile.  Each job makes its own stage requests, so to stage many
// sources together, in one request to each origin, use StageSources before
// making their jobs instead.
//
// Staging needs a token that grants storage.stage, which the job acquires as
// it does its token for reading.  A dry run stages nothing.  WithStage is an
// error on an upload, a third-party copy or a prestage job.
func WithStage(lifetime time.Duration) TransferOption {
	return option.New(identTransferOptionStage{}, lifetime)
}

// WithStageProgress has a job given WithStage call report as the progress of
// its staging changes, never twice at once.  Without it, the progress is
// logged.  Alone, it does nothing.
func WithStageProgress(report func(StageProgress)) TransferOption {
	return option.New(identTransferOptionStageProgress{}, report)
}

// refuseStage returns an error if the options ask for staging, which a job of
// the given kind cannot do.
func refuseStage(options []TransferOption, kind string) error {
	for _, opt := range options {
		if opt.Ident() == (identTransferOptionStage{}) {
			return errors.Wrapf(errStageNotApplicable, "cannot create %s", kind)
		}
	}
	return nil
}

// jobStaging is what WithStage asks of a download job.
type jobStaging struct {
	lifetime time.Duration
	report   func(StageProgress)
	// source names what the job downloads, as the caller named it.
	source string
	// options authorize the archive client as the job is authorized.
	options []TransferOption

	// failed is set when a transfer of the job fails other than by being
	// cancelled.  finished is closed once the job is done.
	failed     atomic.Bool
	finished   chan struct{}
	finishOnce sync.Once
}

// newJobStaging returns what the options ask a download job to stage, or nil
// if they do not ask.
func newJobStaging(source string, options []TransferOption) (*jobStaging, error) {
	var st *jobStaging
	for _, opt := range options {
		switch opt.Ident() {
		case identTransferOptionStage{}:
			lifetime := opt.Value().(time.Duration)
			if lifetime < 0 {
				return nil, errors.Errorf("the staging lifetime must not be negative, not %s", lifetime)
			}
			if st == nil {
				st = &jobStaging{source: source, options: options, finished: make(chan struct{})}
			}
			st.lifetime = lifetime
		}
	}
	if st != nil {
		for _, opt := range options {
			if opt.Ident() == (identTransferOptionStageProgress{}) {
				st.report = opt.Value().(func(StageProgress))
			}
		}
	}
	return st, nil
}

// fail says that the job failed, unless err is only its cancellation.
func (st *jobStaging) fail(err error) {
	if err != nil && !errors.Is(err, context.Canceled) {
		st.failed.Store(true)
	}
}

// finish says that the job is done, and why it ended if it failed to find
// what to transfer.
func (st *jobStaging) finish(lookupErr error) {
	st.fail(lookupErr)
	st.finishOnce.Do(func() { close(st.finished) })
}

// runStaging stages what a job will download, hands the job back to the job
// handler to be turned into transfers, and once the job is done, releases or
// keeps what it staged as WithStage says.
//
// It runs in a goroutine of its own, one for each job with WithStage, because
// staging takes hours and the job handler turns every job of the engine into
// transfers, one at a time.  It is in the engine's errgroup, so Shutdown waits
// for it; the engine's cancellation, through the job's context, cuts staging
// short, and then the requests are deleted at once.
func (te *TransferEngine) runStaging(job *clientTransferJob) {
	tj := job.job
	st := tj.stage
	ac := te.NewArchiveClient(st.options...)
	defer ac.Close()
	report := st.report
	if report == nil {
		report = func(p StageProgress) {
			log.Infof("Staging for job %s: %d of %d objects online, %d failed, %d cancelled", tj.ID(), p.Online, p.Total, p.Failed, p.Cancelled)
		}
	}
	staged, err := ac.StageSources(tj.ctx, []string{st.source}, StageSourcesOptions{Recursive: tj.recursive, Lifetime: st.lifetime, Report: report})
	if err != nil {
		// Only the job's cancellation, which deleted what it had made;
		// the job handler finds the job cancelled.
		log.Debugf("Stopped staging for job %s: %v", tj.ID(), err)
	}
	select {
	case te.staged <- job:
	case <-te.ctx.Done():
		_ = staged.Release(tj.ctx)
		return
	}
	if staged == nil || len(staged.reqs) == 0 {
		return
	}
	select {
	case <-st.finished:
		// A job called off is released even if a transfer failed first:
		// whoever called it off is not going to try again.
		if st.failed.Load() && tj.ctx.Err() == nil {
			staged.Keep()
			return
		}
	case <-te.ctx.Done():
	}
	_ = staged.Release(tj.ctx)
}
