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

package local_cache

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
)

// tierIdentityKey is the object key holding the target's identity UUID,
// mirroring the .pelican-cache-id file dropped in POSIX storage directories.
// The UUID lets a target be re-associated with its storage ID when its URL or
// credentials change.
const tierIdentityKey = ".pelican-cache-id"

// tierTarget is one remote storage target: a TierBackend plus the cache-side
// concerns that are the same no matter what the backend is -- the key layout,
// the identity object, and whether the backend can serve redirects.
//
// Keeping these here rather than in TierBackend is deliberate.  The key
// layout is a property of the cache, not of the storage, and every backend
// must use the same one or the consistency sweep's merge join breaks.
type tierTarget struct {
	id      StorageID
	cfg     TierTargetConfig
	backend TierBackend

	// canRedirect records the result of probing the backend for redirect
	// support at startup; see TierRedirector.
	canRedirect bool

	// redirectScheme and redirectHost are where this target's redirect URLs
	// point, learned from the startup probe.  They are what a client would be
	// sent to, so they -- not the configured endpoint -- are what the
	// Authorization-forwarding rule is checked against.  That matters for
	// virtual-host addressing (the bucket name becomes a host label) and for
	// targets named by ProviderURL, which have no endpoint field at all.
	//
	// Knowing them up front lets the per-request check run before a URL is
	// minted.  For S3 minting is a local HMAC, but for a backend that has to
	// fetch a credential to build the URL it is a network round trip, and a
	// request that is going to be proxied anyway should not pay for one.
	redirectScheme string
	redirectHost   string

	// identity is the UUID in the target's identity object, which the
	// redirect self-test fetches.  Set at registration.
	identity string

	// redirectWorks is the latest redirect self-test's verdict (see
	// checkRedirect); redirectChecked records that one has run, and
	// lastRedirectError holds the latest failure's message.
	redirectWorks     atomic.Bool
	redirectChecked   atomic.Bool
	lastRedirectError atomic.Value

	// healthy is the latest liveness probe's verdict (true until a probe
	// fails); probeFailures counts consecutive failed probes, and
	// lastProbeError holds the latest failure's message.  See probe.
	healthy        atomic.Bool
	probeFailures  atomic.Int32
	lastProbeError atomic.Value
	// probeRunning is set while a liveness probe is outstanding, including
	// one abandoned at its deadline that has not yet returned.
	probeRunning atomic.Bool
	// probeTimeout overrides tierProbeTimeout (tests).
	probeTimeout time.Duration

	// names is the browsable tree of logical names on a shared-filesystem
	// target; nil for every other kind.
	names *tierNameView
	// shared is the backend of a shared-filesystem target, unwrapped; nil
	// for every other kind.
	shared *posixTierBackend
	// publicReadable answers whether an object path is readable without a
	// token, and whether that is known yet; see SetTierExposurePolicy.
	publicReadable func(objectPath string) (allowed, known bool)
}

// wrapTierBackendForTest, when set, wraps every tier backend as it is opened.
// Tests use it to inject faults before the cache's background goroutines
// start using the backend; nothing sets it in production.
var wrapTierBackendForTest func(TierBackend) TierBackend

// newTierTarget opens the backend for cfg and probes its capabilities.  No
// object I/O happens beyond the capability probe; identity resolution is a
// separate, explicit step.
func newTierTarget(ctx context.Context, cfg TierTargetConfig) (*tierTarget, error) {
	backend, err := newTierBackend(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var names *tierNameView
	posix, _ := backend.(*posixTierBackend)
	if posix != nil {
		if names, err = newTierNameView(posix, cfg.namesViewEnabled(), cfg.exactNames()); err != nil {
			_ = backend.Close()
			return nil, err
		}
	}
	if wrap := wrapTierBackendForTest; wrap != nil {
		backend = wrap(backend)
	}
	t := &tierTarget{cfg: cfg, backend: backend, names: names, shared: posix}
	t.healthy.Store(true)
	if cfg.Cold {
		// Reads of a cold target's objects always go through the cache,
		// which brings them back to local storage, so it is neither probed
		// for the capability nor self-tested.
		log.Infof("Cache tier target %s is cold; reads of its objects go through the cache", cfg.DisplayURL())
		return t, nil
	}
	// With redirects disabled, no target redirects, so none is probed for
	// the capability or, later, self-tested.
	if param.Cache_TieringDisableRedirect.GetBool() {
		log.Infof("Cache tier target %s will not redirect clients (Cache.TieringDisableRedirect); its objects "+
			"will be proxied through the cache", cfg.DisplayURL())
		return t, nil
	}
	if probe, ok := probeTierRedirect(ctx, backend); ok {
		if u, perr := url.Parse(probe); perr == nil {
			t.canRedirect = true
			t.redirectScheme = strings.ToLower(u.Scheme)
			t.redirectHost = u.Host
		}
	}
	if !t.canRedirect {
		log.Infof("Cache tier target %s cannot issue redirect URLs; its objects will be proxied through the cache",
			cfg.DisplayURL())
	}
	return t, nil
}

// newTierBackend opens the kind of backend cfg names.
func newTierBackend(ctx context.Context, cfg TierTargetConfig) (TierBackend, error) {
	if cfg.IsSharedFilesystem() {
		posix, err := newPosixTierBackend(cfg)
		if err != nil {
			return nil, err
		}
		return posix, nil
	}
	if cfg.WebDavUrl != "" {
		return newWebDAVTierBackend(cfg, fileTokenSource{path: cfg.TokenFile})
	}
	return newBlobTierBackend(ctx, cfg)
}

// servesByPath reports whether readers other than the cache reach this
// target's objects by path -- a shared filesystem -- rather than through a
// URL the backend vouches for.  Such a target must not be handed to them
// while it is failing its liveness probe: the probe is what notices that
// the path no longer leads to the cache's files.
func (t *tierTarget) servesByPath() bool { return t.cfg.IsSharedFilesystem() }

// mayHold reports whether an object may be placed on this target, and
// whether the answer is known yet.
//
// Anything goes on an object store, which only the cache can read.  A
// shared-filesystem target is different: every object on it is readable by
// every user of that filesystem, so by default it takes only objects anyone
// could read through Pelican anyway, plus those under the operator's
// ExposedNamespaces.  Until the federation's namespace list has loaded the
// answer is unknown, and callers must neither place an object nor withdraw
// one on its strength.
func (t *tierTarget) mayHold(sourceURL string) (allowed, known bool) {
	if !t.cfg.IsSharedFilesystem() {
		return true, true
	}
	objectPath := tierObjectPath(sourceURL)
	if objectPath == "" {
		return false, true
	}
	if t.cfg.exposesNamespace(objectPath) {
		return true, true
	}
	if t.publicReadable == nil {
		return false, false
	}
	return t.publicReadable(objectPath)
}

// tierObjectPath extracts the federation path from an object's source URL
// (pelican://federation/ns/path -> /ns/path).
func tierObjectPath(sourceURL string) string {
	if sourceURL == "" {
		return ""
	}
	u, err := url.Parse(sourceURL)
	if err != nil || u.Path == "" {
		return ""
	}
	return path.Clean("/" + u.Path)
}

// SetTierExposurePolicy tells the shared-filesystem targets how to decide
// whether an object is publicly readable (see tierTarget.mayHold).  It must
// be called during initialization, before the uploader starts.
func (sm *StorageManager) SetTierExposurePolicy(publicReadable func(objectPath string) (allowed, known bool)) {
	for _, target := range sm.tierTargets {
		target.publicReadable = publicReadable
	}
}

// probeTierRedirect asks a backend for a sample redirect URL, reporting
// whether it can produce one at all.
func probeTierRedirect(ctx context.Context, backend TierBackend) (string, bool) {
	if prober, ok := backend.(interface {
		probeRedirect(context.Context) (string, bool)
	}); ok {
		return prober.probeRedirect(ctx)
	}
	return "", false
}

// redirectSendsCredentials reports whether a client that reached this cache
// as reqHost, if redirected to this target, would carry its Authorization
// header along -- in which case the cache must proxy rather than redirect.
//
// A destination that is not http(s) cannot forward anything: the client
// opens it directly rather than making a request to a host, so there is no
// header on the wire.  That is what lets a target hand out file:// URLs to
// clients that share its storage.
func (t *tierTarget) redirectSendsCredentials(reqHost string) bool {
	switch t.redirectScheme {
	case "http", "https":
		return redirectRetainsAuthorization(t.redirectHost, reqHost)
	case "":
		// Nothing was learned; assume the worst so the caller proxies.
		return true
	default:
		return false
	}
}

// fileTarget identifies a shared-filesystem target's directory to a client
// redirected into it, which checks the directory it reaches against it
// before reading anything.  It reports false for any other target, and for
// one whose directory has no inode to check.
func (t *tierTarget) fileTarget() (server_structs.FileTarget, bool) {
	if t.shared == nil || t.shared.rootIno == 0 || t.identity == "" {
		return server_structs.FileTarget{}, false
	}
	return server_structs.FileTarget{Root: t.shared.dir, Inode: t.shared.rootIno, ID: t.identity}, true
}

// DisplayURL is the credential-free identity string for logs and the
// DiskMapping.Directory column.
func (t *tierTarget) DisplayURL() string { return t.cfg.DisplayURL() }

// Close releases the backend's client resources.
func (t *tierTarget) Close() error { return t.backend.Close() }

// objectKey returns the backend key for an instance hash.
//
// The layout is the same aa/bb/rest fan-out POSIX directories use, which
// matters for more than familiarity: because the first characters of the key
// are the first characters of the hash, a key-ordered listing is also a
// hash-ordered listing, and the consistency sweep can merge-join it against
// hash-ordered metadata instead of buffering the whole bucket.
//
// Keys are relative to the configured prefix; the backend applies it.
func (t *tierTarget) objectKey(instanceHash InstanceHash) string {
	return GetInstanceStoragePath(instanceHash)
}

// hashFromKey converts a backend key back to an instance hash, undoing the
// aa/bb/rest fan-out.  Returns "" when the key is not a cache object (the
// identity object, say).
func (t *tierTarget) hashFromKey(key string) InstanceHash {
	parts := strings.SplitN(key, "/", 3)
	if len(parts) != 3 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return InstanceHash{}
	}
	hash, err := ParseInstanceHash(parts[0] + parts[1] + parts[2])
	if err != nil {
		return InstanceHash{}
	}
	return hash
}

// resolveIdentity reads the identity UUID from the target.  fresh reports
// that the target had none, so this call created one: an empty target is the
// only kind the cache may claim without being told to.
//
// A target that already has an identity is someone's -- another cache's, or
// this cache's from before its database was lost -- and the caller decides
// whether this cache may have it.  An identity object that is present but
// not a valid UUID is treated the same way when adopt is false, rather than
// being quietly rewritten: rewriting it is a takeover by another name.
func (t *tierTarget) resolveIdentity(ctx context.Context, adopt bool) (uid string, fresh bool, err error) {
	body, err := t.backend.OpenRange(ctx, tierIdentityKey, 0, nil)
	if err == nil {
		defer body.Close()
		data, readErr := io.ReadAll(io.LimitReader(body, 128))
		if readErr == nil {
			id := strings.TrimSpace(string(data))
			if _, parseErr := uuid.Parse(id); parseErr == nil {
				return id, false, nil
			}
		}
		if !adopt {
			return "", false, errors.Errorf("cache tier target %s has an identity object that is not a valid "+
				"cache identity; set AdoptExisting on the target to take it over", t.DisplayURL())
		}
		log.Warnf("Cache tier target %s has an invalid identity object; adopting the target and rewriting it", t.DisplayURL())
	} else if _, exists, statErr := t.backend.Stat(ctx, tierIdentityKey); statErr == nil && exists {
		// The object is there but unreadable -- that is a real failure, not
		// a first-use case, so do not take ownership of the target.
		return "", false, errors.Wrapf(err, "failed to read the identity object from cache tier target %s", t.DisplayURL())
	} else {
		fresh = true
	}

	newID := uuid.New().String()
	if _, err := t.backend.Put(ctx, tierIdentityKey, "text/plain", int64(len(newID)), strings.NewReader(newID)); err != nil {
		return "", false, errors.Wrapf(err, "failed to write the identity object to cache tier target %s", t.DisplayURL())
	}
	return newID, fresh, nil
}

// uploadObject streams plaintext object bytes to the target and reports the
// object as the target stored it.
func (t *tierTarget) uploadObject(ctx context.Context, instanceHash InstanceHash, contentType string, size int64, body io.Reader) (TierObjectInfo, error) {
	return t.backend.Put(ctx, t.objectKey(instanceHash), contentType, size, body)
}

// deleteObject removes an object.  Missing objects are not an error.
func (t *tierTarget) deleteObject(ctx context.Context, instanceHash InstanceHash) error {
	return t.backend.Delete(ctx, t.objectKey(instanceHash))
}

// objectExists probes the target for an object.
func (t *tierTarget) objectExists(ctx context.Context, instanceHash InstanceHash) (bool, error) {
	_, exists, err := t.objectInfo(ctx, instanceHash)
	return exists, err
}

// objectInfo probes the target for an object as it currently holds it.
func (t *tierTarget) objectInfo(ctx context.Context, instanceHash InstanceHash) (TierObjectInfo, bool, error) {
	return t.backend.Stat(ctx, t.objectKey(instanceHash))
}

// openStream starts a read at the given byte offset, pinned to expect when
// it is non-nil (see TierBackend.OpenRange).
func (t *tierTarget) openStream(ctx context.Context, instanceHash InstanceHash, offset int64, expect *TierObjectInfo) (io.ReadCloser, error) {
	return t.backend.OpenRange(ctx, t.objectKey(instanceHash), offset, expect)
}

// redirectURL returns a URL the client can fetch directly, or an error when
// the backend cannot issue one.  Callers should check canRedirect first.
func (t *tierTarget) redirectURL(ctx context.Context, instanceHash InstanceHash, expiry time.Duration, expect *TierObjectInfo) (string, error) {
	redirector, ok := t.backend.(TierRedirector)
	if !ok {
		return "", errors.Errorf("cache tier target %s cannot issue redirect URLs", t.DisplayURL())
	}
	return redirector.RedirectURL(ctx, t.objectKey(instanceHash), expiry, expect)
}

// listObjects walks the target in instance-hash order, skipping keys that are
// not cache objects.
func (t *tierTarget) listObjects(ctx context.Context, fn func(hash InstanceHash, size int64, modified time.Time) error) error {
	return t.backend.List(ctx, func(key string, size int64, modified time.Time) error {
		hash := t.hashFromKey(key)
		if hash.IsZero() {
			return nil
		}
		return fn(hash, size, modified)
	})
}

// reapStaleUploads asks the backend to clean up incomplete uploads older than
// maxAge.  Backends with no such concept report zero.
func (t *tierTarget) reapStaleUploads(ctx context.Context, maxAge time.Duration) (int, error) {
	reaper, ok := t.backend.(TierStaleUploadReaper)
	if !ok {
		return 0, nil
	}
	return reaper.ReapStaleUploads(ctx, maxAge)
}

// tierStreamBlankRetries is how many bodies in a row a tier stream reopens
// after they fail before producing a byte.  A body that makes progress before
// failing is always reopened, as a mid-transfer network blip should cost one
// re-issued request, not the whole proxied transfer.
const tierStreamBlankRetries = 2

// tierReadError is how a tier stream reports that the target did not deliver
// the object: it could not be reached, failed every read, or no longer holds
// the copy that was uploaded (changed).  Its message is generic, since it can
// reach a client; the detail, which names the backing store, is logged.
//
// It says nothing against the bytes the stream did deliver: every request is
// pinned to the recorded copy, so a copy found changed is found so before
// any of its bytes are read.  A body that ends before the object's recorded
// size is another matter, and is reported as a plain error.
type tierReadError struct {
	msg     string
	changed bool
}

func (e *tierReadError) Error() string { return e.msg }

// tierObjectStream adapts a lazily-opened backend read into an
// io.ReadSeekCloser suitable for http.ServeContent.  ServeContent's access
// pattern is a couple of Seeks (to learn the size / position) followed by a
// sequential read of one range, so this opens at most one request per served
// range: Seek is a pure position update and the read starts on the first Read
// after a position change.
type tierObjectStream struct {
	ctx      context.Context
	target   *tierTarget
	hash     InstanceHash
	size     int64
	position int64

	body       io.ReadCloser
	bodyOffset int64 // position the current body corresponds to
	// bodyProgressed records whether the current body has produced any
	// bytes.  blankFailures counts the bodies in a row that failed before
	// producing anything; see tierStreamBlankRetries.
	bodyProgressed bool
	blankFailures  int

	// onClose releases resources held for the lifetime of the stream -- for a
	// stream serving a client, the reader pin that keeps eviction from
	// deleting the remote object mid-transfer.  Called once, by Close.
	onClose func()

	// expect is the copy of the object the cache uploaded, as recorded at
	// tiering time; every request the stream makes is pinned to it.  Nil
	// for objects tiered before that was recorded.
	expect *TierObjectInfo
	// onChanged is called, at most once, when the target reports that it
	// no longer holds that copy -- the object was overwritten in the bucket.
	onChanged func()
	// confirm makes the stream ask the target about the copy when a request
	// for it fails for any other reason, and report one that is missing, or
	// that the target says is another, as changed.  It is set where onChanged
	// lets the copy go and the object does without: otherwise every later
	// read would try a copy that will never be there again.
	confirm bool

	// stopReadCtx undoes setReadContext; called by Close.
	stopReadCtx func()

	// served counts the bytes the stream reads and readErrors its failed
	// reads; set (see countProxied) only for a stream serving a client.
	served, readErrors prometheus.Counter
}

// countProxied makes the stream count what it reads, and its failures, as
// proxied to a client.
func (s *tierObjectStream) countProxied() {
	label := s.target.metricLabel()
	s.served = tierProxiedBytesTotal.WithLabelValues(label)
	s.readErrors = tierProxyReadErrorsTotal.WithLabelValues(label)
}

// readFailed counts a failed read from the target, unless the stream's reader
// has gone: that is not the target's failure.
func (s *tierObjectStream) readFailed() {
	if s.readErrors != nil && s.ctx.Err() == nil {
		s.readErrors.Inc()
	}
}

// setReadContext makes the stream's requests end when ctx ends, as well as
// when the stream's own context does.  A stream serving an HTTP client is
// made under a context that outlives the request (see
// PersistentCache.GetSeekableReader), and http.ServeContent can only call
// Read; without this, a read stalled on a slow or stuck target would not
// notice its client leaving, and would keep the object pinned and the
// request open until the target answered.  Call it before reading.
func (s *tierObjectStream) setReadContext(ctx context.Context) {
	merged, cancel := context.WithCancelCause(s.ctx)
	stop := context.AfterFunc(ctx, func() { cancel(context.Cause(ctx)) })
	prev := s.stopReadCtx
	s.ctx = merged
	s.stopReadCtx = func() {
		stop()
		cancel(nil)
		if prev != nil {
			prev()
		}
	}
}

func newTierObjectStream(ctx context.Context, target *tierTarget, hash InstanceHash, size int64) *tierObjectStream {
	return &tierObjectStream{ctx: ctx, target: target, hash: hash, size: size}
}

// open starts a request at the current position, pinned to the recorded copy.
// Errors that reach a client -- through the response body or the
// X-Transfer-Status trailer -- are generic, so proxy mode does not disclose
// the backing store; the detail, which names it, is logged.
func (s *tierObjectStream) open() (io.ReadCloser, error) {
	body, err := s.target.openStream(s.ctx, s.hash, s.position, s.expect)
	if err == nil {
		return body, nil
	}
	s.readFailed()
	if errors.Is(err, ErrTierObjectChanged) || s.copyGone() {
		log.Warnf("Tiered object %s no longer matches the copy that was uploaded: %v", s.hash, err)
		if s.onChanged != nil {
			s.onChanged()
			s.onChanged = nil
		}
		return nil, &tierReadError{msg: fmt.Sprintf("object %s changed on backing storage", s.hash), changed: true}
	}
	log.Warnf("Failed to open a tier stream for %s: %v", s.hash, err)
	return nil, &tierReadError{msg: fmt.Sprintf("failed to read object %s from backing storage", s.hash)}
}

// copyGone asks the target, if the stream is to confirm failures (see
// confirm), whether it no longer holds the recorded copy.  A target that does
// not answer says nothing about the copy.
func (s *tierObjectStream) copyGone() bool {
	if !s.confirm || s.expect == nil || s.ctx.Err() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, tierSweepOpTimeout)
	defer cancel()
	current, exists, err := s.target.objectInfo(ctx, s.hash)
	if err != nil {
		return false
	}
	return !exists || current.Size != s.expect.Size || (s.expect.ETag != "" && current.ETag != s.expect.ETag)
}

func (s *tierObjectStream) Read(p []byte) (int, error) {
	if s.position >= s.size {
		return 0, io.EOF
	}
	if s.body == nil || s.bodyOffset != s.position {
		if s.body != nil {
			s.body.Close()
			s.body = nil
		}
		body, err := s.open()
		if err != nil {
			return 0, err
		}
		s.body = body
		s.bodyOffset = s.position
		s.bodyProgressed = false
	}
	n, err := s.body.Read(p)
	s.position += int64(n)
	s.bodyOffset = s.position
	if n > 0 {
		s.bodyProgressed = true
		if s.served != nil {
			s.served.Add(float64(n))
		}
	}
	if err != nil && err != io.EOF && s.ctx.Err() != nil {
		// The stream's reader has gone (or the cache is closing): nothing
		// to reopen for.
		s.body.Close()
		s.body = nil
		return n, context.Cause(s.ctx)
	}
	if err != nil && err != io.EOF {
		// The body is no longer usable.  Drop it and leave bodyOffset where it
		// is so the next Read reopens at the current position rather than
		// reading on through a broken stream: a mid-transfer network blip
		// should cost one re-issued request, not the whole proxied transfer.
		//
		// Bodies that fail without producing anything are retried only a
		// few times in a row: one can be a blip, but reopening without
		// bound is how a target that accepts requests and fails every one
		// would be retried forever.  Progress resets the count.
		s.readFailed()
		if s.bodyProgressed {
			s.blankFailures = 0
		} else {
			s.blankFailures++
		}
		s.body.Close()
		s.body = nil
		if s.blankFailures > tierStreamBlankRetries {
			// Generic, like open's: the detail names the backing store.
			log.Warnf("Tier stream for %s failed at offset %d %d times in a row without reading anything; giving up: %v",
				s.hash, s.position, s.blankFailures, err)
			return n, &tierReadError{msg: fmt.Sprintf("failed to read object %s from backing storage", s.hash)}
		}
		log.Warnf("Tier stream for %s failed at offset %d; will reopen: %v", s.hash, s.position, err)
		if n > 0 {
			return n, nil
		}
		body, reopenErr := s.open()
		if reopenErr != nil {
			return 0, reopenErr
		}
		s.body = body
		s.bodyOffset = s.position
		s.bodyProgressed = false
		return 0, nil
	}
	if err == io.EOF && s.position < s.size {
		// Short object relative to metadata -- surface as an error rather
		// than silently truncating the response.
		s.readFailed()
		return n, errors.Errorf("tiered object %s ended at %d bytes; expected %d", s.hash, s.position, s.size)
	}
	return n, err
}

func (s *tierObjectStream) Seek(offset int64, whence int) (int64, error) {
	var newPos int64
	switch whence {
	case io.SeekStart:
		newPos = offset
	case io.SeekCurrent:
		newPos = s.position + offset
	case io.SeekEnd:
		newPos = s.size + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if newPos < 0 {
		return 0, errors.New("negative seek position")
	}
	s.position = newPos
	return newPos, nil
}

func (s *tierObjectStream) Close() error {
	if s.onClose != nil {
		s.onClose()
		s.onClose = nil
	}
	var err error
	if s.body != nil {
		err = s.body.Close()
		s.body = nil
	}
	if s.stopReadCtx != nil {
		s.stopReadCtx()
		s.stopReadCtx = nil
	}
	return err
}
