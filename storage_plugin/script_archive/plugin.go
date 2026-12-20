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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// The layout of OnlineDirectory.  The namespace is the records tree: one JSON
// record per object, in directories that mirror the namespace's, so that a
// nearline object, whose data has been evicted, still lists with its size and
// time.  The data tree holds the online copies, each named after its object
// and the version (ETag) it is a copy of, so that the record alone says
// which data file is current and the two can never be mismatched.
const (
	dataSubdir   = "data"
	recordSubdir = "records"
	tmpSubdir    = "tmp"
)

const (
	// defaultScanInterval is how often the plugin looks for objects whose
	// archiving failed, to try again, and checks the online tier's fill.
	defaultScanInterval = time.Minute
	// archiveQueueLength bounds the objects waiting to be archived; the
	// periodic scan picks up any that do not fit.
	archiveQueueLength = 4096
)

// record is what the plugin keeps about an object, in its record file.
type record struct {
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
	// ETag names this version of the object; a write makes a new one.
	ETag string `json:"etag"`
	// ArchiveID is what the Archive script printed, once it has run.
	ArchiveID string `json:"archiveId,omitempty"`
	// Hints are the archive hints the object was written with.
	Hints map[string]string `json:"hints,omitempty"`
}

// entry is an object in the plugin's index.
type entry struct {
	rec       record
	online    bool
	archiving bool
	// recalling is closed when the object's running recall ends; it is
	// nil while none runs.
	recalling chan struct{}
	readers   int
	lastUsed  time.Time
}

// recallCancel stops one recall of an object.
type recallCancel struct{ cancel context.CancelFunc }

// Plugin is the script archive: a webdav.FileSystem over its online tier and
// records, and a storage_plugin.Archiver over its scripts.  Call Start before
// serving it.
type Plugin struct {
	s                                *settings
	dataDir, recordDir, tmpDir       string
	now                              func() time.Time
	scanInterval                     time.Duration
	archiveSem, recallSem, removeSem chan struct{}
	archiveQueue                     chan string
	kick                             chan struct{}
	// starved says the last eviction left the online tier above its
	// mark because every online object was held; the next reader to
	// let go kicks the evictor again.
	starved bool

	ctx    context.Context
	cancel context.CancelFunc

	// runMu guards stopping, which Stop sets so that no script starts
	// after it has begun waiting for running ones.
	runMu    sync.Mutex
	stopping bool
	running  sync.WaitGroup

	mu      sync.Mutex
	entries map[string]*entry
	queued  map[string]bool
	cancels map[string]map[*recallCancel]bool
	pinned  func(name string) bool
}

var (
	_ webdav.FileSystem             = (*Plugin)(nil)
	_ storage_plugin.Archiver       = (*Plugin)(nil)
	_ storage_plugin.RecallCanceler = (*Plugin)(nil)
	_ storage_plugin.PinWatcher     = (*Plugin)(nil)
	_ storage_plugin.FDReader       = (*Plugin)(nil)
)

// New opens the online tier the configuration names, creating it if needed,
// and indexes what it holds.
func New(cfg *Config) (*Plugin, error) {
	s, err := cfg.check()
	if err != nil {
		return nil, err
	}
	p := &Plugin{
		s:            s,
		dataDir:      filepath.Join(s.dir, dataSubdir),
		recordDir:    filepath.Join(s.dir, recordSubdir),
		tmpDir:       filepath.Join(s.dir, tmpSubdir),
		now:          time.Now,
		scanInterval: defaultScanInterval,
		archiveSem:   make(chan struct{}, s.max),
		recallSem:    make(chan struct{}, s.max),
		removeSem:    make(chan struct{}, s.max),
		archiveQueue: make(chan string, archiveQueueLength),
		kick:         make(chan struct{}, 1),
		ctx:          context.Background(),
		entries:      map[string]*entry{},
		queued:       map[string]bool{},
		cancels:      map[string]map[*recallCancel]bool{},
		pinned:       func(string) bool { return false },
	}
	for _, d := range []string{s.dir, p.dataDir, p.recordDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("creating the online directory: %w", err)
		}
	}
	// Whatever was being written or recalled when the plugin stopped is
	// incomplete.
	if err := os.RemoveAll(p.tmpDir); err != nil {
		return nil, fmt.Errorf("clearing %s: %w", p.tmpDir, err)
	}
	if err := os.MkdirAll(p.tmpDir, 0o750); err != nil {
		return nil, err
	}
	if err := p.loadIndex(); err != nil {
		return nil, err
	}
	return p, nil
}

// loadIndex reads every record, and finds which objects are online.  Data
// that does not match its record, or has none, was left by an interrupted
// write, recall or eviction, and is removed.
func (p *Plugin) loadIndex() error {
	err := filepath.WalkDir(p.recordDir, func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var rec record
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("record %s is unreadable: %w", file, err)
		}
		rel, _ := filepath.Rel(p.recordDir, file)
		name := "/" + filepath.ToSlash(rel)
		e := &entry{rec: rec}
		if info, err := os.Stat(p.dataPath(name, rec.ETag)); err == nil && info.Mode().IsRegular() && info.Size() == rec.Size {
			e.online = true
			e.lastUsed = info.ModTime()
		}
		p.entries[name] = e
		return nil
	})
	if err != nil {
		return fmt.Errorf("indexing %s: %w", p.recordDir, err)
	}
	current := map[string]bool{}
	for name, e := range p.entries {
		if e.online {
			current[p.dataPath(name, e.rec.ETag)] = true
		}
	}
	return filepath.WalkDir(p.dataDir, func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || current[file] {
			return err
		}
		return os.Remove(file)
	})
}

// Start runs the plugin's background work until ctx ends or Stop is called:
// archiving, the retry of failed archiving, and eviction.
func (p *Plugin) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	p.ctx, p.cancel = ctx, cancel
	p.mu.Unlock()
	for i := 0; i < p.s.max; i++ {
		go p.archiveWorker(ctx)
	}
	go p.background(ctx)
	p.scan()
}

func (p *Plugin) background(ctx context.Context) {
	ticker := time.NewTicker(p.scanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.scan()
		case <-p.kick:
		}
		p.evict()
	}
}

// scan queues every online object that has not been archived yet.
func (p *Plugin) scan() {
	p.mu.Lock()
	var names []string
	for name, e := range p.entries {
		if e.online && e.rec.ArchiveID == "" && e.rec.Size > 0 && !e.archiving {
			names = append(names, name)
		}
	}
	p.mu.Unlock()
	for _, name := range names {
		p.queueArchive(name)
	}
}

// kickEvictor asks the background loop to check the online tier's fill.
func (p *Plugin) kickEvictor() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// Stop ends the plugin's background work and kills every script it is
// running, with anything each started, and returns once they have exited.
// Call it before the process exits: a script left running would go on
// recalling or archiving for a plugin that no longer exists.
func (p *Plugin) Stop() {
	p.mu.Lock()
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	p.runMu.Lock()
	p.stopping = true
	p.runMu.Unlock()
	p.running.Wait()
}

// errStopping refuses to start a script once Stop has been called.
var errStopping = errors.New("the plugin is stopping")

// tracked runs fn, which runs a script, unless the plugin is stopping; Stop
// waits for it.
func (p *Plugin) tracked(fn func() error) error {
	p.runMu.Lock()
	if p.stopping {
		p.runMu.Unlock()
		return errStopping
	}
	p.running.Add(1)
	p.runMu.Unlock()
	defer p.running.Done()
	return fn()
}

// dataPath locates the online copy of the version etag of an object;
// dataDirPath locates the directory of online copies of a directory; and
// recordPath locates the record of an object or the records of a directory.
// name is what cleanName returns.
//
// An online copy is named for its object, a "#" and its ETag.  Every "#" in a
// name is escaped first, so no directory, which a client names, can take the
// name of an object's online copy, whose ETag a client is told.
func (p *Plugin) dataPath(name, etag string) string {
	return p.dataDirPath(name) + "#" + etag
}

func (p *Plugin) dataDirPath(name string) string {
	return filepath.Join(p.dataDir, filepath.FromSlash(dataNameEscaper.Replace(name)))
}

// dataNameEscaper escapes "#", and "%" so that the escaping is one to one.
var dataNameEscaper = strings.NewReplacer("%", "%25", "#", "%23")

func (p *Plugin) recordPath(name string) string {
	return filepath.Join(p.recordDir, filepath.FromSlash(name))
}

// windowsPaths is whether the operating system reads a backslash or a colon
// in a name as a separator or a drive.
const windowsPaths = filepath.Separator == '\\'

// cleanName turns a request's name into one in the plugin's namespace.
func cleanName(name string) (string, error) {
	return resolveName(name, windowsPaths)
}

// resolveName turns a name into a cleaned, slash-separated path starting
// with "/", which cannot reach outside the online directory: ".." stops at
// the root, and every name is relative to it.  Like webdav.Dir, it refuses a
// name with a NUL or, where the operating system would read them as
// separators, a backslash; there it also refuses a colon, which names a
// drive or an alternate data stream.
func resolveName(name string, windows bool) (string, error) {
	if strings.ContainsRune(name, 0) || (windows && strings.ContainsAny(name, `\:`)) {
		return "", fmt.Errorf("%q is not a valid name: %w", name, os.ErrNotExist)
	}
	return path.Clean("/" + name), nil
}

func newETag() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// writeRecordLocked saves an object's record, replacing it atomically.
func (p *Plugin) writeRecordLocked(name string, rec record) error {
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(p.tmpDir, "record-")
	if err != nil {
		return err
	}
	_, err = tmp.Write(encoded)
	if err == nil {
		err = tmp.Sync()
	}
	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), p.recordPath(name))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// ---------------------------------------------------------------------------
// webdav.FileSystem
// ---------------------------------------------------------------------------

// Mkdir implements webdav.FileSystem.
func (p *Plugin) Mkdir(_ context.Context, name string, perm os.FileMode) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries[name] != nil {
		return os.ErrExist
	}
	return os.Mkdir(p.recordPath(name), 0o750)
}

// Stat implements webdav.FileSystem.
func (p *Plugin) Stat(_ context.Context, name string) (os.FileInfo, error) {
	name, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statLocked(name)
}

func (p *Plugin) statLocked(name string) (os.FileInfo, error) {
	if e := p.entries[name]; e != nil {
		return objectInfo(name, e.rec), nil
	}
	info, err := os.Stat(p.recordPath(name))
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		// A record the index does not know, such as one being written.
		return nil, os.ErrNotExist
	}
	return info, nil
}

// OpenFile implements webdav.FileSystem.
func (p *Plugin) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	name, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	if flag&(os.O_WRONLY|os.O_CREATE|os.O_TRUNC) != 0 {
		return p.create(ctx, name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[name]
	if e == nil {
		info, err := p.statLocked(name)
		if err != nil {
			return nil, err
		}
		return &dirFile{p: p, name: name, info: info}, nil
	}
	if !e.online {
		return &nearlineFile{name: name, info: objectInfo(name, e.rec)}, nil
	}
	f, err := os.Open(p.dataPath(name, e.rec.ETag))
	if err != nil {
		return nil, err
	}
	e.readers++
	e.lastUsed = p.now()
	return &readFile{File: f, p: p, name: name, entry: e, info: objectInfo(name, e.rec)}, nil
}

// ReadFD implements storage_plugin.FDReader, handing the origin the online
// copy itself.
func (p *Plugin) ReadFD(_ context.Context, name string, _ int64) (*storage_plugin.FDRead, error) {
	name, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[name]
	if e == nil || !e.online {
		return nil, nil
	}
	f, err := os.Open(p.dataPath(name, e.rec.ETag))
	if err != nil {
		return nil, nil
	}
	e.lastUsed = p.now()
	return &storage_plugin.FDRead{File: f}, nil
}

// create starts a write of name, which replaces it when the file is closed.
func (p *Plugin) create(ctx context.Context, name string) (webdav.File, error) {
	if name == "/" {
		return nil, os.ErrInvalid
	}
	p.mu.Lock()
	parent, err := os.Stat(p.recordPath(path.Dir(name)))
	if err == nil && !parent.IsDir() {
		err = os.ErrNotExist
	}
	if err == nil {
		if info, statErr := os.Stat(p.recordPath(name)); statErr == nil && info.IsDir() {
			err = fmt.Errorf("%s is a directory: %w", name, os.ErrExist)
		}
	}
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	hints := storage_plugin.ArchiveHints(ctx)
	if _, err := hintEnv(hints); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", name, os.ErrInvalid, err)
	}
	tmp, err := os.CreateTemp(p.tmpDir, "write-")
	if err != nil {
		return nil, err
	}
	return &writeFile{File: tmp, p: p, ctx: ctx, name: name, hints: hints}, nil
}

// commit makes a finished write of size bytes the object's current version,
// and queues it for archiving.  The new version's data is in place before
// its record replaces the old one, which is what makes it current; until
// then, and if writing the record fails, the old version stands whole.
func (p *Plugin) commit(name, tmp string, size int64, hints map[string]string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec := record{Size: size, ModTime: p.now().UTC(), ETag: newETag(), Hints: hints}
	data := p.dataPath(name, rec.ETag)
	if err := os.MkdirAll(filepath.Dir(data), 0o750); err != nil {
		return err
	}
	if err := os.Rename(tmp, data); err != nil {
		return err
	}
	if err := p.writeRecordLocked(name, rec); err != nil {
		_ = os.Remove(data)
		return err
	}
	old := p.entries[name]
	p.entries[name] = &entry{rec: rec, online: true, lastUsed: p.now()}
	if old != nil {
		if old.online {
			// A reader of the old version keeps its open copy.
			_ = removeIfExists(p.dataPath(name, old.rec.ETag))
		}
		if old.rec.ArchiveID != "" {
			p.removeArchived(name, old.rec.ArchiveID)
		}
	}
	if rec.Size > 0 {
		go p.queueArchive(name)
	}
	p.kickEvictor()
	return nil
}

// RemoveAll implements webdav.FileSystem.
func (p *Plugin) RemoveAll(_ context.Context, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	if name == "/" {
		return os.ErrPermission
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[name]; e != nil {
		delete(p.entries, name)
		if e.rec.ArchiveID != "" {
			p.removeArchived(name, e.rec.ArchiveID)
		}
		return errors.Join(removeIfExists(p.recordPath(name)), removeIfExists(p.dataPath(name, e.rec.ETag)))
	}
	prefix := name + "/"
	for n, e := range p.entries {
		if strings.HasPrefix(n, prefix) {
			delete(p.entries, n)
			if e.rec.ArchiveID != "" {
				p.removeArchived(n, e.rec.ArchiveID)
			}
		}
	}
	return errors.Join(os.RemoveAll(p.recordPath(name)), os.RemoveAll(p.dataDirPath(name)))
}

func removeIfExists(file string) error {
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Rename implements webdav.FileSystem.  The archive copy keeps its archive
// ID, so a later recall finds it under the new name.
func (p *Plugin) Rename(_ context.Context, oldName, newName string) error {
	oldName, err := cleanName(oldName)
	if err != nil {
		return err
	}
	newName, err = cleanName(newName)
	if err != nil {
		return err
	}
	if oldName == "/" || newName == "/" {
		return os.ErrPermission
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if parent, err := os.Stat(p.recordPath(path.Dir(newName))); err != nil || !parent.IsDir() {
		return os.ErrNotExist
	}
	if e := p.entries[oldName]; e != nil {
		// The online copy is linked under its new name before the record
		// moves, and unlinked from the old one after, so that a crash
		// at any point leaves the record with its data.
		oldData, newData := p.dataPath(oldName, e.rec.ETag), p.dataPath(newName, e.rec.ETag)
		if e.online {
			if err := os.MkdirAll(filepath.Dir(newData), 0o750); err != nil {
				return err
			}
			if err := os.Link(oldData, newData); err != nil {
				return err
			}
		}
		if err := os.Rename(p.recordPath(oldName), p.recordPath(newName)); err != nil {
			if e.online {
				_ = os.Remove(newData)
			}
			return err
		}
		if e.online {
			_ = removeIfExists(oldData)
		}
		delete(p.entries, oldName)
		p.entries[newName] = e
		return nil
	}
	if err := os.Rename(p.recordPath(oldName), p.recordPath(newName)); err != nil {
		return err
	}
	if _, err := os.Stat(p.dataDirPath(oldName)); err == nil {
		if err := os.MkdirAll(filepath.Dir(p.dataDirPath(newName)), 0o750); err != nil {
			return err
		}
		if err := os.Rename(p.dataDirPath(oldName), p.dataDirPath(newName)); err != nil {
			return err
		}
	}
	prefix := oldName + "/"
	for n, e := range p.entries {
		if strings.HasPrefix(n, prefix) {
			delete(p.entries, n)
			p.entries[newName+"/"+strings.TrimPrefix(n, prefix)] = e
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

// objectInfo describes an object from its record.
func objectInfo(name string, rec record) *fileInfo {
	return &fileInfo{name: path.Base(name), size: rec.Size, mod: rec.ModTime, etag: rec.ETag}
}

type fileInfo struct {
	name string
	size int64
	mod  time.Time
	etag string
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.size }
func (fi *fileInfo) Mode() os.FileMode  { return 0o644 }
func (fi *fileInfo) ModTime() time.Time { return fi.mod }
func (fi *fileInfo) IsDir() bool        { return false }
func (fi *fileInfo) Sys() any           { return nil }

// ETag implements webdav.ETager: an object's version, which changes with each
// write but not with eviction or recall.
func (fi *fileInfo) ETag(context.Context) (string, error) {
	return `"` + fi.etag + `"`, nil
}

// ContentType implements webdav.ContentTyper, so that a listing never reads
// an object, which may be nearline, to guess its type.
func (fi *fileInfo) ContentType(context.Context) (string, error) {
	if t := mime.TypeByExtension(path.Ext(fi.name)); t != "" {
		return t, nil
	}
	return "application/octet-stream", nil
}

// readFile is an open online object.
type readFile struct {
	*os.File
	p     *Plugin
	name  string
	entry *entry
	info  *fileInfo
	once  sync.Once
}

func (f *readFile) Stat() (os.FileInfo, error) { return f.info, nil }

func (f *readFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }

func (f *readFile) Close() error {
	f.once.Do(func() {
		f.p.mu.Lock()
		f.entry.readers--
		kick := f.entry.readers == 0 && f.p.starved
		f.p.mu.Unlock()
		if kick {
			f.p.kickEvictor()
		}
	})
	return f.File.Close()
}

// nearlineFile is an open nearline object: it can be stat'd, but not read.
// Seek works, since webdav seeks while answering a HEAD.
type nearlineFile struct {
	name   string
	info   *fileInfo
	offset int64
}

func (f *nearlineFile) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%s: %w", f.name, archive.ErrNearline)
}

func (f *nearlineFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		offset += f.info.size
	default:
		return 0, os.ErrInvalid
	}
	if offset < 0 {
		return 0, os.ErrInvalid
	}
	f.offset = offset
	return offset, nil
}

func (f *nearlineFile) Write([]byte) (int, error)          { return 0, os.ErrPermission }
func (f *nearlineFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (f *nearlineFile) Stat() (os.FileInfo, error)         { return f.info, nil }
func (f *nearlineFile) Close() error                       { return nil }

// dirFile is an open directory, listed from the records.
type dirFile struct {
	p    *Plugin
	name string
	info os.FileInfo
	left []os.FileInfo
	read bool
}

func (f *dirFile) Read([]byte) (int, error)       { return 0, os.ErrInvalid }
func (f *dirFile) Seek(int64, int) (int64, error) { return 0, os.ErrInvalid }
func (f *dirFile) Write([]byte) (int, error)      { return 0, os.ErrPermission }
func (f *dirFile) Stat() (os.FileInfo, error)     { return f.info, nil }
func (f *dirFile) Close() error                   { return nil }
func (f *dirFile) Readdir(count int) ([]os.FileInfo, error) {
	if !f.read {
		f.read = true
		dirents, err := os.ReadDir(f.p.recordPath(f.name))
		if err != nil {
			return nil, err
		}
		f.p.mu.Lock()
		for _, d := range dirents {
			child := path.Join(f.name, d.Name())
			if e := f.p.entries[child]; e != nil {
				f.left = append(f.left, objectInfo(child, e.rec))
			} else if d.IsDir() {
				if info, err := d.Info(); err == nil {
					f.left = append(f.left, info)
				}
			}
		}
		f.p.mu.Unlock()
	}
	if count <= 0 {
		out := f.left
		f.left = nil
		return out, nil
	}
	if len(f.left) == 0 {
		return nil, io.EOF
	}
	n := min(count, len(f.left))
	out := f.left[:n]
	f.left = f.left[n:]
	return out, nil
}

// writeFile is a write in progress, to a temporary file that replaces the
// object when it is closed.
type writeFile struct {
	*os.File
	p      *Plugin
	ctx    context.Context
	name   string
	hints  map[string]string
	closed bool
}

func (f *writeFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }

func (f *writeFile) Stat() (os.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return &fileInfo{name: path.Base(f.name), size: info.Size(), mod: info.ModTime()}, nil
}

func (f *writeFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	var size int64
	info, err := f.File.Stat()
	if err == nil {
		size = info.Size()
		err = f.File.Sync()
	}
	err = errors.Join(err, f.File.Close())
	if err == nil {
		// The WebDAV handler closes the file whether or not the
		// upload arrived; only a whole one replaces the object.
		if n, ok := storage_plugin.UploadComplete(f.ctx); !ok || n != size {
			err = fmt.Errorf("%s: the upload did not arrive whole, so the object is unchanged", f.name)
		}
	}
	if err == nil {
		err = f.p.commit(f.name, f.File.Name(), size, f.hints)
	}
	if err != nil {
		_ = os.Remove(f.File.Name())
	}
	return err
}

// ---------------------------------------------------------------------------
// storage_plugin.Archiver
// ---------------------------------------------------------------------------

// ArchiveCapabilities implements storage_plugin.Archiver.
func (p *Plugin) ArchiveCapabilities() storage_plugin.ArchiveCapabilities {
	return storage_plugin.ArchiveCapabilities{
		Shape:               storage_plugin.ArchiveBackendBuffered,
		LocalityOnStat:      true,
		LocalityInListings:  true,
		ArchiveConfirmation: true,
		Cancel:              true,
		ReleaseFreesSpace:   p.s.high.set(),
	}
}

// Locality implements storage_plugin.Archiver.
func (p *Plugin) Locality(_ context.Context, name string) (archive.Locality, error) {
	name, err := cleanName(name)
	if err != nil {
		return archive.Locality{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[name]
	if e == nil {
		if _, err := p.statLocked(name); err != nil {
			return archive.Locality{}, err
		}
		return archive.Locality{}, nil // a directory
	}
	archived := e.rec.ArchiveID != ""
	switch {
	case e.rec.Size == 0:
		return archive.LocalityEmpty, nil
	case e.online && archived:
		return archive.LocalityOnlineNearline, nil
	case e.online:
		return archive.LocalityOnline, nil
	case archived:
		return archive.LocalityNearline, nil
	}
	return archive.LocalityLost, nil
}

// SetPinned implements storage_plugin.PinWatcher.
func (p *Plugin) SetPinned(pinned func(name string) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pinned = pinned
}

// Release implements storage_plugin.Archiver: objects nothing holds online
// any more may be evicted, if the online tier is above its high water mark.
func (p *Plugin) Release(context.Context, []string) error {
	p.kickEvictor()
	return nil
}

// CancelRecall implements storage_plugin.RecallCanceler.  In per-file mode
// it stops each object's Recall process; in batch mode a batch stops only
// when nothing in it is wanted.
func (p *Plugin) CancelRecall(names []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range names {
		for rc := range p.cancels[name] {
			rc.cancel()
		}
	}
}

// evict drops the online copies of archived objects that nothing holds or
// reads, least recently used first, while the online tier is above its high
// water mark, until it is below its low water mark.
func (p *Plugin) evict() {
	if !p.s.high.set() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	wasStarved := p.starved
	p.starved = false
	var need int64
	if p.s.high.fraction > 0 {
		total, used, err := fileSystemUsage(p.s.dir)
		if err != nil {
			log.Warnf("Script archive: cannot tell how full %s is: %v", p.s.dir, err)
			return
		}
		if float64(used) <= p.s.high.fraction*float64(total) {
			return
		}
		need = int64(float64(used) - p.s.low.fraction*float64(total))
	} else {
		var used uint64
		for _, e := range p.entries {
			if e.online {
				used += uint64(e.rec.Size)
			}
		}
		if used <= p.s.high.bytes {
			return
		}
		need = int64(used - p.s.low.bytes)
	}
	var candidates []string
	for name, e := range p.entries {
		if e.online && e.rec.ArchiveID != "" && !e.archiving && e.recalling == nil && e.readers == 0 && !p.pinned(name) {
			candidates = append(candidates, name)
		}
	}
	slices.SortFunc(candidates, func(a, b string) int {
		return p.entries[a].lastUsed.Compare(p.entries[b].lastUsed)
	})
	for _, name := range candidates {
		if need <= 0 {
			break
		}
		e := p.entries[name]
		if err := os.Remove(p.dataPath(name, e.rec.ETag)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warnf("Script archive: evicting %s: %v", name, err)
			continue
		}
		e.online = false
		need -= e.rec.Size
		log.Debugf("Script archive: evicted %s", name)
	}
	if need > 0 {
		p.starved = true
		if wasStarved {
			return
		}
		log.Warnf("Script archive: %s is above its high water mark, and nothing more can be evicted: "+
			"every online object is pinned, in use, or not archived yet", p.s.dir)
	}
}
