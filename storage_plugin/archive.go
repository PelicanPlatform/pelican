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

package storage_plugin

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
)

// Archive support in the plugin protocol.  A plugin in front of archival
// storage -- tape, a cloud archive tier, anything whose objects may have to be
// recalled before they can be read -- declares it in its OPTIONS answer,
// reports each object's locality on HEAD, GET and PROPFIND, refuses to read a
// nearline object, and serves the WLCG Tape REST API, version 1, on its socket
// under TapeRESTPath, with storage paths.  The origin keeps all client-facing
// state (requests, pins, quotas) and uses the plugin's Tape REST API only to
// recall objects and drop pins.  docs/storage-plugin-design.md, section 10,
// describes the protocol.
//
// A Go plugin gets all of this by having its filesystem implement Archiver.

const (
	// HeaderArchive declares, on the plugin's answer to OPTIONS, that it
	// fronts archival storage.  Its value is a comma-separated list: the
	// shape first, then capability tokens.  For example:
	//
	//	X-Pelican-Archive: backend-buffered, locality-listing, cancel, release
	//
	// Tokens the origin does not know are ignored, so more can be defined.
	HeaderArchive = "X-Pelican-Archive"

	// TapeRESTPath is where a plugin serves the Tape REST API.  Paths below
	// it are not part of the plugin's namespace.
	TapeRESTPath = "/api/v1"

	// TapeRESTSitename is the site name in an archive plugin's Tape REST
	// discovery document.  Hints for a stage request reach the plugin in
	// the targetedMetadata entry under this name.
	TapeRESTSitename = "storage-plugin"
)

// ArchiveShape says who holds an archive's online copies.  See
// docs/archival-storage-design.md, section 5.3.
type ArchiveShape string

const (
	// ArchiveBackendBuffered is an archive with an online tier of its own:
	// a recall makes the object readable through the plugin.
	ArchiveBackendBuffered ArchiveShape = "backend-buffered"
	// ArchiveOriginBuffered is an archive that can only produce or accept an
	// object's bytes eventually; the origin holds the online copies.
	ArchiveOriginBuffered ArchiveShape = "origin-buffered"
)

// Capability tokens of HeaderArchive.
const (
	capLocalityStat        = "locality-stat"
	capLocalityListing     = "locality-listing"
	capLocalityBulk        = "locality-bulk"
	capArchiveConfirmation = "archive-confirmation"
	capCancel              = "cancel"
	capRelease             = "release"
	capRecallLasts         = "recall-lasts"
)

// ArchiveCapabilities is what an archive plugin declares about itself.
type ArchiveCapabilities struct {
	// Shape is who holds the online copies.
	Shape ArchiveShape
	// LocalityOnStat is true when a single object's locality is known from
	// a stat (PROPFIND at depth 0, or HEAD).
	LocalityOnStat bool
	// LocalityInListings is true when every entry of a listing carries its
	// locality at no extra cost.
	LocalityInListings bool
	// BulkLocality is true when Tape REST archive info for many objects
	// costs less than a stat of each.
	BulkLocality bool
	// ArchiveConfirmation is true when an online object with an archive
	// copy can be told from one without: locality says "online, nearline"
	// once a write has been archived.
	ArchiveConfirmation bool
	// Cancel is true when a recall in progress can be stopped.
	Cancel bool
	// ReleaseFreesSpace is true when releasing lets the archive drop the
	// online copy early; otherwise a release only drops a pin.
	ReleaseFreesSpace bool
	// RecallLasts is true when a recall's online copy lasts for the whole
	// pin lifetime it was asked for, however soon it is released, as an S3
	// restore's does.
	RecallLasts bool
}

// String formats the capabilities as the value of HeaderArchive.
func (c ArchiveCapabilities) String() string {
	tokens := []string{string(c.Shape)}
	for _, f := range []struct {
		set   bool
		token string
	}{
		{c.LocalityOnStat, capLocalityStat},
		{c.LocalityInListings, capLocalityListing},
		{c.BulkLocality, capLocalityBulk},
		{c.ArchiveConfirmation, capArchiveConfirmation},
		{c.Cancel, capCancel},
		{c.ReleaseFreesSpace, capRelease},
		{c.RecallLasts, capRecallLasts},
	} {
		if f.set {
			tokens = append(tokens, f.token)
		}
	}
	return strings.Join(tokens, ", ")
}

// ErrNoArchive is returned by ParseArchiveDeclaration for a plugin that does
// not declare archive support.
var ErrNoArchive = errors.New("the storage plugin does not declare archive support")

// ParseArchiveDeclaration reads the values of HeaderArchive from a plugin's
// answer to OPTIONS.  It returns ErrNoArchive when there are none.
func ParseArchiveDeclaration(values []string) (ArchiveCapabilities, error) {
	var c ArchiveCapabilities
	var tokens []string
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				tokens = append(tokens, t)
			}
		}
	}
	if len(tokens) == 0 {
		return c, ErrNoArchive
	}
	switch shape := ArchiveShape(tokens[0]); shape {
	case ArchiveBackendBuffered, ArchiveOriginBuffered:
		c.Shape = shape
	default:
		return c, fmt.Errorf("the storage plugin declares archive support of an unknown shape %q; expected %q or %q",
			tokens[0], ArchiveBackendBuffered, ArchiveOriginBuffered)
	}
	for _, t := range tokens[1:] {
		switch t {
		case capLocalityStat:
			c.LocalityOnStat = true
		case capLocalityListing:
			c.LocalityInListings = true
		case capLocalityBulk:
			c.BulkLocality = true
		case capArchiveConfirmation:
			c.ArchiveConfirmation = true
		case capCancel:
			c.Cancel = true
		case capRelease:
			c.ReleaseFreesSpace = true
		case capRecallLasts:
			c.RecallLasts = true
		}
	}
	return c, nil
}

// RecallItem is one object an Archiver is asked to bring online.
type RecallItem struct {
	// Name is the object's path in the plugin's namespace.
	Name string
	// PinLifetime is how long the online copy is needed.
	PinLifetime time.Duration
	// Hints are the archive hints the origin passed for the object, opaque
	// to Pelican.
	Hints map[string]string
}

// Archiver is implemented by a plugin filesystem in front of archival
// storage.  The handler then declares archive support, reports locality,
// refuses to read nearline objects, and serves the Tape REST API, keeping
// stage requests and pins in memory.  A plugin that restarts forgets them;
// the origin submits again whatever it is still waiting for.
type Archiver interface {
	// ArchiveCapabilities is what the plugin declares.  It is called once.
	ArchiveCapabilities() ArchiveCapabilities

	// Locality reports where an object's data is.  Return the zero
	// Locality for a directory or when it cannot be told, and an error
	// wrapping os.ErrNotExist when there is no such object.
	Locality(ctx context.Context, name string) (archive.Locality, error)

	// Recall brings a batch of nearline objects online, ordering them as
	// it likes.  It runs on a goroutine of its own and returns when it has
	// finished with every object, or ctx has ended.  It calls done once for
	// each object as it finishes: with nil once the object is online, or
	// with the reason the recall failed, which the origin shows to its
	// client.  An object Recall returns without reporting has failed.
	// done may be called from any goroutine.
	Recall(ctx context.Context, batch []RecallItem, done func(name string, err error))

	// Release says that no stage request holds these objects online any
	// more, so the plugin may drop their online copies if it likes.  It is
	// not called when a pin merely expires; see PinWatcher.
	Release(ctx context.Context, names []string) error
}

// RecallCanceler is implemented by an Archiver that can stop recalling some
// objects of a batch.  When every object of a batch is no longer wanted, the
// handler ends the batch's context instead.
type RecallCanceler interface {
	CancelRecall(names []string)
}

// PinWatcher is implemented by an Archiver that keeps an online tier of its
// own and must not drop what a stage request holds online.  The handler
// calls SetPinned once, before it serves anything, with a function that
// reports whether any stage request holds an object online now.  A pin ends
// when it is released or when its lifetime runs out.
type PinWatcher interface {
	SetPinned(pinned func(name string) bool)
}

type archiveCtxKey struct{}

// ArchiveHints returns the archive hints the origin passed with a PUT, which
// the handler puts on the context of the filesystem calls it makes for it.
// It returns nil when there are none.
func ArchiveHints(ctx context.Context) map[string]string {
	h, _ := ctx.Value(archiveCtxKey{}).(map[string]string)
	return h
}

// serveArchive handles what archive support adds to a WebDAV request, and
// reports whether it has answered.  A PUT gains its hints on the returned
// request's context.
func (h *handler) serveArchive(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if h.tape.handles(r) {
		h.tape.ServeHTTP(w, r)
		return r, true
	}
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set(HeaderArchive, h.archiveCaps.String())
	case http.MethodPut:
		values := r.Header.Values(archive.HintsHeader)
		if len(values) == 0 {
			break
		}
		hints, err := archive.ParseHints(values)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return r, true
		}
		r = r.WithContext(context.WithValue(r.Context(), archiveCtxKey{}, hints))
	case http.MethodGet, http.MethodHead:
		name := cleanName(r.URL.Path)
		loc, err := h.archiver.Locality(r.Context(), name)
		if err != nil || !loc.Known() {
			// The WebDAV handler reports a missing object, and a
			// directory has no locality.
			break
		}
		w.Header().Set(archive.LocalityHeader, loc.String())
		if r.Method == http.MethodGet && !loc.Readable() {
			writeUnreadable(w, loc)
			return r, true
		}
		if r.Method == http.MethodGet {
			// The object may leave the online tier before the WebDAV
			// handler opens it; localityFS then refuses the open, and
			// refusingWriter turns that into the same answer.
			r = r.WithContext(context.WithValue(r.Context(), readCheckKey{}, &readCheck{}))
		}
	}
	return r, false
}

type readCheckKey struct{}

// readCheck carries, for a GET of an object that was online when the request
// arrived, whether it was found not to be when the WebDAV handler opened it.
type readCheck struct {
	mu      sync.Mutex
	refused bool
	loc     archive.Locality
}

func readCheckFrom(ctx context.Context) *readCheck {
	rc, _ := ctx.Value(readCheckKey{}).(*readCheck)
	return rc
}

// refusingWriter answers a GET whose open readCheck refused as
// writeUnreadable does, in place of the WebDAV handler's error.  Nothing has
// been sent by then.
type refusingWriter struct {
	http.ResponseWriter
	check   *readCheck
	refused bool
}

func (w *refusingWriter) WriteHeader(code int) {
	w.check.mu.Lock()
	refused, loc := w.check.refused, w.check.loc
	w.check.mu.Unlock()
	if !refused {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.refused = true
	h := w.ResponseWriter.Header()
	h.Del("Content-Type")
	h.Del("Content-Length")
	h.Set(archive.LocalityHeader, loc.String())
	writeUnreadable(w.ResponseWriter, loc)
}

func (w *refusingWriter) Write(p []byte) (int, error) {
	if w.refused {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection.
func (w *refusingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// writeUnreadable refuses to read an object whose data is not online.
func writeUnreadable(w http.ResponseWriter, loc archive.Locality) {
	p := archive.Problem{
		Type:   archive.ProblemNearline,
		Title:  "Object is nearline",
		Status: http.StatusConflict,
		Detail: "The object's data is in archival storage and must be staged before it can be read.",
	}
	switch loc.Condition {
	case archive.ConditionLost:
		p = archive.Problem{Type: archive.ProblemObjectLost, Title: "Object is lost", Status: http.StatusGone,
			Detail: "No recoverable copy of the object exists."}
	case archive.ConditionUnavailable:
		p = archive.Problem{Title: "Object is unavailable", Status: http.StatusServiceUnavailable,
			Detail: "The object's data is temporarily unreachable."}
	}
	archive.WriteProblem(w, p)
}

// localityFS reports each object's locality as a WebDAV property, so that a
// PROPFIND, at depth 0 or 1, says which objects are online.
type localityFS struct {
	webdav.FileSystem
	archiver Archiver
}

func (fs *localityFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	f, err := fs.FileSystem.OpenFile(ctx, name, flag, perm)
	// O_RDWR alone is how webdav opens a file for PROPPATCH, which must
	// not set the locality either.
	if err != nil || flag&(os.O_WRONLY|os.O_CREATE|os.O_TRUNC) != 0 {
		return f, err
	}
	if rc := readCheckFrom(ctx); rc != nil && flag&os.O_RDWR == 0 {
		// A GET: refuse an object that went nearline since the request
		// arrived, rather than start a response it cannot finish.
		if loc, lerr := fs.archiver.Locality(ctx, name); lerr == nil && loc.Known() && !loc.Readable() {
			_ = f.Close()
			rc.mu.Lock()
			rc.refused, rc.loc = true, loc
			rc.mu.Unlock()
			return nil, fmt.Errorf("%s: %w", name, archive.ErrNearline)
		}
	}
	return &localityFile{File: f, ctx: ctx, name: name, archiver: fs.archiver}, nil
}

// localityFile is an open object that reports its locality as a dead
// property.  The webdav package has no live properties a filesystem can add;
// the value is computed whenever it is asked for.
type localityFile struct {
	webdav.File
	ctx      context.Context
	name     string
	archiver Archiver
}

func (f *localityFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	props := map[xml.Name]webdav.Property{}
	if holder, ok := f.File.(webdav.DeadPropsHolder); ok {
		inner, err := holder.DeadProps()
		if err != nil {
			return nil, err
		}
		for k, v := range inner {
			props[k] = v
		}
	}
	loc, err := f.archiver.Locality(f.ctx, f.name)
	if err == nil && loc.Known() {
		var buf bytes.Buffer
		_ = xml.EscapeText(&buf, []byte(loc.String()))
		props[archive.LocalityProperty] = webdav.Property{XMLName: archive.LocalityProperty, InnerXML: buf.Bytes()}
	} else {
		delete(props, archive.LocalityProperty)
	}
	return props, nil
}

// Patch refuses to set the locality, which is computed, and passes any other
// change to the filesystem's own file if it holds properties.
func (f *localityFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	holder, ok := f.File.(webdav.DeadPropsHolder)
	forbidden := webdav.Propstat{Status: http.StatusForbidden}
	var rest []webdav.Proppatch
	for _, p := range patches {
		kept := webdav.Proppatch{Remove: p.Remove}
		for _, prop := range p.Props {
			if !ok || prop.XMLName == archive.LocalityProperty {
				forbidden.Props = append(forbidden.Props, webdav.Property{XMLName: prop.XMLName})
				continue
			}
			kept.Props = append(kept.Props, prop)
		}
		if len(kept.Props) > 0 {
			rest = append(rest, kept)
		}
	}
	var out []webdav.Propstat
	if len(rest) > 0 {
		inner, err := holder.Patch(rest)
		if err != nil {
			return nil, err
		}
		out = inner
	}
	if len(forbidden.Props) > 0 {
		out = append(out, forbidden)
	}
	return out, nil
}

var _ webdav.DeadPropsHolder = (*localityFile)(nil)
