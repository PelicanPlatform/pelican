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

package script_archive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

const (
	// maxScriptError bounds how much of a script's standard error becomes
	// an object's error message.
	maxScriptError = 4096
	// scriptWaitDelay is how long a script's output is waited for after it
	// exits or is killed, in case something it started holds it open.
	scriptWaitDelay = 5 * time.Second
	// maxBatchLine bounds a line of a batch Recall script's output.
	maxBatchLine = 1 << 20
	// maxArchiveOutput bounds how much of the Archive script's standard
	// output is kept: its first line is the archive ID.
	maxArchiveOutput = 4096
)

// HintEnvPrefix starts the names of the environment variables that carry
// archive hints to the scripts.  It avoids the PELICAN_ prefix, which
// Pelican reads as configuration, in case a script runs a Pelican command.
const HintEnvPrefix = "ARCHIVE_HINT_"

// hintEnv turns hints into environment variables: the key in capitals, with
// everything but letters and digits replaced by underscores.  It refuses
// hints whose keys become the same variable, rather than let one of them
// silently win.
func hintEnv(hints map[string]string) ([]string, error) {
	env := make([]string, 0, len(hints))
	byVar := make(map[string]string, len(hints))
	for k, v := range hints {
		key := HintEnvPrefix + strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return r - 'a' + 'A'
			case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
				return r
			}
			return '_'
		}, k)
		if other, ok := byVar[key]; ok {
			a, b := min(k, other), max(k, other)
			return nil, fmt.Errorf("the archive hints %q and %q would both be passed to scripts as %s", a, b, key)
		}
		byVar[key] = k
		env = append(env, key+"="+v)
	}
	sort.Strings(env)
	return env, nil
}

// scriptEnviron is the plugin's environment without what is the plugin's
// alone: the variables of the storage plugin protocol, such as the socket
// the origin passed, and any hint variables, which only hints may set.
func scriptEnviron() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "STORAGE_PLUGIN_") || strings.HasPrefix(kv, HintEnvPrefix) {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// tailBuffer keeps the last maxScriptError bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - maxScriptError; over > 0 {
		t.buf = t.buf[over:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// headBuffer keeps the first maxArchiveOutput bytes written to it.
type headBuffer struct {
	buf []byte
}

func (h *headBuffer) Write(p []byte) (int, error) {
	if room := maxArchiveOutput - len(h.buf); room > 0 {
		h.buf = append(h.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// command prepares a run of script.  Its standard error is kept for the
// error message; cancelling ctx kills it and anything it started.  Run it
// with p.tracked, so that Stop waits for it.
func command(ctx context.Context, script string, args []string, hints map[string]string) (*exec.Cmd, *tailBuffer, error) {
	hintVars, err := hintEnv(hints)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, script, args...)
	cmd.Env = append(scriptEnviron(), hintVars...)
	stderr := &tailBuffer{}
	cmd.Stderr = stderr
	cmd.WaitDelay = scriptWaitDelay
	inOwnProcessGroup(cmd)
	return cmd, stderr, nil
}

// scriptError describes a script that failed: its standard error, if it
// wrote any, or how it ended.
func scriptError(script string, err error, stderr *tailBuffer) error {
	if errors.Is(err, errStopping) {
		return err
	}
	if msg := stderr.String(); msg != "" {
		return errors.New(msg)
	}
	return fmt.Errorf("%s failed: %w", filepath.Base(script), err)
}

func acquire(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// ---------------------------------------------------------------------------
// Archive and Remove
// ---------------------------------------------------------------------------

// queueArchive asks for name to be archived, unless it already is queued.
// An object that does not fit in the queue is found by the next scan.
func (p *Plugin) queueArchive(name string) {
	p.mu.Lock()
	if p.queued[name] {
		p.mu.Unlock()
		return
	}
	p.queued[name] = true
	p.mu.Unlock()
	select {
	case p.archiveQueue <- name:
	default:
		p.mu.Lock()
		delete(p.queued, name)
		p.mu.Unlock()
	}
}

func (p *Plugin) archiveWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case name := <-p.archiveQueue:
			p.archiveOne(ctx, name)
		}
	}
}

// archiveOne runs the Archive script for name and records the archive ID it
// prints, unless the object has changed in the meantime.
func (p *Plugin) archiveOne(ctx context.Context, name string) {
	p.mu.Lock()
	delete(p.queued, name)
	e := p.entries[name]
	if e == nil || !e.online || e.rec.ArchiveID != "" || e.rec.Size == 0 || e.archiving {
		p.mu.Unlock()
		return
	}
	e.archiving = true
	etag, hints := e.rec.ETag, e.rec.Hints
	p.mu.Unlock()

	id, err := p.runArchive(ctx, name, etag, hints)

	p.mu.Lock()
	defer p.mu.Unlock()
	e.archiving = false
	if err != nil {
		if ctx.Err() == nil {
			log.Warnf("Script archive: archiving %s failed, and will be tried again: %v", name, err)
		}
		return
	}
	if p.entries[name] != e || e.rec.ETag != etag {
		// Replaced or removed while it was archived; the archive copy
		// is of nothing that exists now.
		p.removeArchived(name, id)
		return
	}
	rec := e.rec
	rec.ArchiveID = id
	if err := p.writeRecordLocked(name, rec); err != nil {
		log.Warnf("Script archive: recording the archive copy of %s failed, and archiving will be tried again: %v", name, err)
		return
	}
	e.rec = rec
	log.Debugf("Script archive: archived %s as %s", name, id)
	p.kickEvictor()
}

func (p *Plugin) runArchive(ctx context.Context, name, etag string, hints map[string]string) (string, error) {
	if !acquire(ctx, p.archiveSem) {
		return "", ctx.Err()
	}
	defer func() { <-p.archiveSem }()
	script := p.s.scripts.Archive
	cmd, stderr, err := command(ctx, script, []string{name, p.dataPath(name, etag)}, hints)
	if err != nil {
		return "", err
	}
	var stdout headBuffer
	cmd.Stdout = &stdout
	if err := p.tracked(cmd.Run); err != nil {
		return "", scriptError(script, err, stderr)
	}
	for _, line := range strings.Split(string(stdout.buf), "\n") {
		if id := strings.TrimSpace(line); id != "" {
			return id, nil
		}
	}
	return "", fmt.Errorf("%s printed no archive ID", filepath.Base(script))
}

// removeArchived runs the Remove script, if there is one, for an archive copy
// that no object needs any more.  A failure is only logged: the copy is
// orphaned, not lost.
func (p *Plugin) removeArchived(name, id string) {
	script := p.s.scripts.Remove
	if script == "" {
		return
	}
	ctx := p.ctx
	go func() {
		if !acquire(ctx, p.removeSem) {
			return
		}
		defer func() { <-p.removeSem }()
		cmd, stderr, err := command(ctx, script, []string{name, id}, nil)
		if err == nil {
			err = p.tracked(cmd.Run)
		}
		if err != nil {
			log.Warnf("Script archive: removing the archive copy %s of %s failed: %v", id, name, scriptError(script, err, stderr))
		}
	}()
}

// ---------------------------------------------------------------------------
// Recall
// ---------------------------------------------------------------------------

// recallJob is one object to recall.
type recallJob struct {
	name      string
	archiveID string
	etag      string
	size      int64
	hints     map[string]string
	// onlineFile is where the script writes the object.
	onlineFile string
	// ended is closed when the recall ends.
	ended chan struct{}
}

// Recall implements storage_plugin.Archiver.
func (p *Plugin) Recall(ctx context.Context, batch []storage_plugin.RecallItem, done func(string, error)) {
	// Stop ends every recall, whatever the handler does.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.mu.Lock()
	stop := context.AfterFunc(p.ctx, cancel)
	p.mu.Unlock()
	defer stop()

	var jobs []*recallJob
	var waits sync.WaitGroup
	for _, it := range batch {
		name, err := cleanName(it.Name)
		var job *recallJob
		var busy chan struct{}
		if err == nil {
			job, busy, err = p.startRecall(name, it.Hints)
		}
		switch {
		case err != nil:
			done(it.Name, err)
		case busy != nil:
			// A recall of the object, perhaps one that was cancelled,
			// is still running.  Rather than run a second, wait for it,
			// then recall the object again if it is still not online.
			waits.Add(1)
			go func() {
				defer waits.Done()
				p.recallAfter(ctx, busy, it, done)
			}()
		case job == nil:
			done(it.Name, nil) // online already
		default:
			jobs = append(jobs, job)
		}
	}
	defer waits.Wait()
	if len(jobs) == 0 {
		return
	}
	finish := func(job *recallJob, err error) {
		done(job.name, p.finishRecall(job, err))
	}
	if p.s.mode == RecallBatch {
		p.recallBatch(ctx, jobs, finish)
	} else {
		p.recallEach(ctx, jobs, finish)
	}
}

// recallAfter recalls an object once the recall of it that is running ends.
// A cancellation of the object while it waits applies to it.
func (p *Plugin) recallAfter(ctx context.Context, busy chan struct{}, it storage_plugin.RecallItem, done func(string, error)) {
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	name, _ := cleanName(it.Name)
	rc := p.addCancel(name, cancel)
	defer p.dropCancel(name, rc)
	select {
	case <-busy:
	case <-waitCtx.Done():
		done(it.Name, waitCtx.Err())
		return
	}
	p.Recall(waitCtx, []storage_plugin.RecallItem{it}, done)
}

// addCancel registers cancel as a way to stop a recall of name, for
// CancelRecall; dropCancel removes it.
func (p *Plugin) addCancel(name string, cancel context.CancelFunc) *recallCancel {
	rc := &recallCancel{cancel: cancel}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancels[name] == nil {
		p.cancels[name] = map[*recallCancel]bool{}
	}
	p.cancels[name][rc] = true
	return rc
}

func (p *Plugin) dropCancel(name string, rc *recallCancel) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.cancels[name], rc)
	if len(p.cancels[name]) == 0 {
		delete(p.cancels, name)
	}
}

// startRecall marks name as being recalled.  It returns no job if the
// object is online already, and instead the channel that closes when it ends
// if a recall of it is running.
func (p *Plugin) startRecall(name string, hints map[string]string) (*recallJob, chan struct{}, error) {
	if p.s.mode == RecallPerFile {
		// Batch mode passes hints in its JSON, not the environment.
		if _, err := hintEnv(hints); err != nil {
			return nil, nil, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[name]
	switch {
	case e == nil:
		return nil, nil, errors.New("no such object")
	case e.online:
		return nil, nil, nil
	case e.recalling != nil:
		return nil, e.recalling, nil
	case e.rec.ArchiveID == "":
		return nil, nil, errors.New("the object has no archive copy")
	}
	tmp, err := os.CreateTemp(p.tmpDir, "recall-")
	if err != nil {
		return nil, nil, err
	}
	_ = tmp.Close()
	e.recalling = make(chan struct{})
	return &recallJob{name: name, archiveID: e.rec.ArchiveID, etag: e.rec.ETag, size: e.rec.Size,
		hints: hints, onlineFile: tmp.Name(), ended: e.recalling}, nil, nil
}

// finishRecall moves a recalled object into the online tier, if the script
// succeeded and wrote the whole object, and returns why not otherwise.
func (p *Plugin) finishRecall(job *recallJob, err error) error {
	defer func() { _ = os.Remove(job.onlineFile) }()
	if err == nil {
		var info os.FileInfo
		if info, err = os.Stat(job.onlineFile); err == nil && info.Size() != job.size {
			err = fmt.Errorf("the recall wrote %d bytes of a %d-byte object", info.Size(), job.size)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Whatever became of the object, this recall of it has ended.
	close(job.ended)
	e := p.entries[job.name]
	if e != nil && e.recalling == job.ended {
		e.recalling = nil
	}
	if err != nil {
		return err
	}
	if e == nil || e.rec.ETag != job.etag {
		return errors.New("the object was replaced or removed while it was recalled")
	}
	data := p.dataPath(job.name, job.etag)
	if err := os.MkdirAll(filepath.Dir(data), 0o750); err != nil {
		return err
	}
	if err := os.Rename(job.onlineFile, data); err != nil {
		return err
	}
	e.online = true
	e.lastUsed = p.now()
	p.kickEvictor()
	return nil
}

// recallEach runs the Recall script once per object, up to MaxConcurrent at
// once.
func (p *Plugin) recallEach(ctx context.Context, jobs []*recallJob, finish func(*recallJob, error)) {
	var wg sync.WaitGroup
	for _, job := range jobs {
		jobCtx, cancel := context.WithCancel(ctx)
		rc := p.addCancel(job.name, cancel)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				p.dropCancel(job.name, rc)
				cancel()
			}()
			if !acquire(jobCtx, p.recallSem) {
				finish(job, jobCtx.Err())
				return
			}
			defer func() { <-p.recallSem }()
			script := p.s.scripts.Recall
			cmd, stderr, err := command(jobCtx, script, []string{job.name, job.archiveID, job.onlineFile}, job.hints)
			if err != nil {
				finish(job, err)
				return
			}
			if err := p.tracked(cmd.Run); err != nil {
				finish(job, scriptError(script, err, stderr))
				return
			}
			finish(job, nil)
		}()
	}
	wg.Wait()
}

// batchRequest is a line of a batch Recall script's standard input.
type batchRequest struct {
	Path       string            `json:"path"`
	ArchiveID  string            `json:"archiveId"`
	OnlineFile string            `json:"onlineFile"`
	Hints      map[string]string `json:"hints,omitempty"`
}

// batchResult is a line of its standard output: an object it has finished,
// with an error if it failed.
type batchResult struct {
	Path  string `json:"path"`
	Error string `json:"error,omitempty"`
}

// recallBatch runs the Recall script once for the whole batch.
func (p *Plugin) recallBatch(ctx context.Context, jobs []*recallJob, finish func(*recallJob, error)) {
	pending := make(map[string]*recallJob, len(jobs))
	for _, job := range jobs {
		pending[job.name] = job
	}
	failRest := func(err error) {
		for _, job := range pending {
			finish(job, err)
		}
	}
	if !acquire(ctx, p.recallSem) {
		failRest(ctx.Err())
		return
	}
	defer func() { <-p.recallSem }()

	var input bytes.Buffer
	enc := json.NewEncoder(&input)
	for _, job := range jobs {
		_ = enc.Encode(batchRequest{Path: job.name, ArchiveID: job.archiveID, OnlineFile: job.onlineFile, Hints: job.hints})
	}
	script := p.s.scripts.Recall
	cmd, stderr, err := command(ctx, script, nil, nil)
	if err != nil {
		failRest(err)
		return
	}
	cmd.Stdin = &input
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		failRest(err)
		return
	}
	waitErr := p.tracked(func() error {
		if err := cmd.Start(); err != nil {
			return err
		}
		// Every line is read, however long, so that the script never
		// blocks writing one; a line too long to keep fails the object
		// it names, if it names one.
		r := bufio.NewReaderSize(stdout, 64<<10)
		for {
			line, truncated, err := readLine(r, maxBatchLine)
			if len(line) > 0 {
				p.batchLine(line, truncated, pending, finish)
			}
			if err != nil {
				break
			}
		}
		return cmd.Wait()
	})
	switch {
	case len(pending) == 0:
	case waitErr != nil:
		failRest(scriptError(script, waitErr, stderr))
	default:
		failRest(fmt.Errorf("%s did not report the object", filepath.Base(script)))
	}
}

// batchLine handles a line of a batch Recall script's output.  A line that
// was cut at maxBatchLine fails the object it names, if its start says which.
func (p *Plugin) batchLine(line []byte, truncated bool, pending map[string]*recallJob, finish func(*recallJob, error)) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	var res batchResult
	if truncated {
		res.Path = leadingPath(line)
		res.Error = fmt.Sprintf("the recall script's report of the object was longer than %d bytes", maxBatchLine)
	} else if err := json.Unmarshal(line, &res); err != nil {
		log.Warnf("Script archive: ignoring a line the recall script wrote that is not a JSON result: %.200q", line)
		return
	}
	if res.Path == "" {
		log.Warnf("Script archive: ignoring a line the recall script wrote that names no object: %.200q", line)
		return
	}
	name, err := cleanName(res.Path)
	job := pending[name]
	if err != nil || job == nil {
		return
	}
	delete(pending, job.name)
	if res.Error != "" {
		finish(job, errors.New(res.Error))
	} else {
		finish(job, nil)
	}
}

// readLine reads a line from r, keeping at most limit bytes of it; the rest
// is read and dropped.  It reports whether the line was cut.  At the end of
// the input it returns the last line, if any, with the error.
func readLine(r *bufio.Reader, limit int) (line []byte, truncated bool, err error) {
	for {
		chunk, err := r.ReadSlice('\n')
		if room := limit - len(line); len(chunk) > room {
			truncated = true
			chunk = chunk[:max(room, 0)]
		}
		line = append(line, chunk...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, truncated, err
		}
	}
}

// leadingPath finds the "path" member of a JSON object whose text was cut
// short, if it comes before the cut.
func leadingPath(text []byte) string {
	dec := json.NewDecoder(bytes.NewReader(text))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ""
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return ""
		}
		val, err := dec.Token()
		if err != nil {
			return ""
		}
		if key == "path" {
			s, _ := val.(string)
			return s
		}
		if _, ok := val.(json.Delim); ok {
			return "" // a nested value; results have none before "path"
		}
	}
	return ""
}
