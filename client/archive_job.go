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
	"sync"
	"time"

	"github.com/lestrrat-go/option"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

// This file is a download job's side of archival storage: staging what the
// job will read before it reads it, and releasing it after.

// errStageNotApplicable reports WithStage given to a job that reads nothing
// from the federation for the client to stage.
var errStageNotApplicable = errors.New("WithStage applies only to download jobs")

// WithStage makes a download job first bring online, from archival storage,
// whichever of its sources are nearline and not online -- everything beneath
// them, for a recursive job -- and wait until they are, before downloading
// them.  Once the job is done, however it ends, the stage requests it made are
// deleted, so that the objects are no longer held online for it.  lifetime is
// how long to ask the origin to keep them online; zero takes the origin's
// default.
//
// Staging only spares the download a wait, so whatever stops an object being
// staged, from failing to find its origin to the origin refusing to stage it,
// is logged and otherwise left for the download.  The job waits for its own
// sources only: other jobs are not held up meanwhile.  Cancelling the job
// while it waits deletes the requests it has made.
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

	// finished is closed once the job is done.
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

// finish says that the job is done.
func (st *jobStaging) finish() {
	st.finishOnce.Do(func() { close(st.finished) })
}

// runStaging stages what a job will download, hands the job back to the job
// handler to be turned into transfers, and once the job is done, deletes the
// requests it made.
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
	reqs, err := ac.stageForDownload(tj.ctx, []string{st.source}, tj.recursive, StageOptions{Lifetime: st.lifetime}, report)
	if err != nil {
		// Only the job's cancellation, which deleted what it had made;
		// the job handler finds the job cancelled.
		log.Debugf("Stopped staging for job %s: %v", tj.ID(), err)
	}
	select {
	case te.staged <- job:
	case <-te.ctx.Done():
		ac.deleteAbandoned(tj.ctx, reqs)
		return
	}
	if len(reqs) == 0 {
		return
	}
	select {
	case <-st.finished:
	case <-te.ctx.Done():
	}
	ac.deleteAbandoned(tj.ctx, reqs)
}
