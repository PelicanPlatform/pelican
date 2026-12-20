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

package origin_serve

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sync"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/blobstore"
	"github.com/pelicanplatform/pelican/server_utils"
)

// Objects in an archive storage class -- S3 GLACIER and DEEP_ARCHIVE, or a
// Versity gateway in front of tape -- exist, and can be listed and stat'd, but
// their data cannot be read until it is recalled.  This file teaches the blob
// filesystem to tell the two apart.  Opening such an object fails with
// archive.ErrNearline, which the handlers turn into a 409, unless the request
// has said it wants only metadata (HEAD, PROPFIND, PROPPATCH); then it gets a
// handle that can be stat'd but not read.  See docs/archival-storage-design.md.
//
// The default is to refuse because a handle that cannot be read is dangerous
// to anything that does not expect it: webdav's COPY, for one, opens the
// source, replaces the destination, and only then reads.

type archiveCtxKey int

const (
	// objectMetadataOnlyKey marks a request that needs only an object's
	// metadata, so that it may open a nearline object.
	objectMetadataOnlyKey archiveCtxKey = iota
	// objectHeadersKey carries the response header map of a GET or HEAD, on
	// which the filesystem records what it learned about the object.
	objectHeadersKey
)

// contextWithMetadataOnly marks the request as one that reads no object
// data, so that a nearline object can be opened for its metadata.
func contextWithMetadataOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, objectMetadataOnlyKey, true)
}

// wantsMetadataOnly reports whether the request reads no object data.
func wantsMetadataOnly(ctx context.Context) bool {
	v, _ := ctx.Value(objectMetadataOnlyKey).(bool)
	return v
}

// contextWithObjectHeaders hands the filesystem the response header map of a
// GET or HEAD.  Only those methods carry it: a PROPFIND opens every member of
// a collection, and recording each one on the response would leave it
// describing whichever was opened last.
func contextWithObjectHeaders(ctx context.Context, h http.Header) context.Context {
	if h == nil {
		return ctx
	}
	return context.WithValue(ctx, objectHeadersKey, h)
}

func objectHeaders(ctx context.Context) http.Header {
	h, _ := ctx.Value(objectHeadersKey).(http.Header)
	return h
}

// recordObjectLocality puts a locality on the response, if the request is a
// GET or HEAD and the locality is known.
func recordObjectLocality(ctx context.Context, loc archive.Locality) {
	if h := objectHeaders(ctx); h != nil && loc.Known() {
		h.Set(archive.LocalityHeader, loc.String())
	}
}

// openNearline opens an object whose read was refused because its data is in
// an archive tier: for its metadata, if that is all the request wants, and
// otherwise not at all.
func (fs *blobFileSystem) openNearline(ctx context.Context, name, key string) (webdav.File, error) {
	if !wantsMetadataOnly(ctx) {
		return nil, fmt.Errorf("%s: %w", name, archive.ErrNearline)
	}
	attrs, err := fs.bucket.Attributes(ctx, key)
	if err != nil {
		if blobstore.IsNotFound(err) {
			// Deleted between the read and the lookup.
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("blob attributes %q: %w", key, err)
	}
	loc := archive.Locality{}
	if fs.reportLocality {
		// The refused read is the authority here: whatever the object's
		// metadata says, its data is not online.
		loc = archive.LocalityNearline
	}
	return newNearlineFile(ctx, name, blobFileInfo{
		name: path.Base(name),
		size: attrs.Size,
		mod:  attrs.ModTime,
		etag: attrs.ETag,
	}, attrs.ContentType, loc), nil
}

// newNearlineFile returns an open nearline object, which can be stat'd but
// not read, and records its locality, if known, and content type on the
// response.
func newNearlineFile(ctx context.Context, name string, info blobFileInfo, contentType string, loc archive.Locality) *nearlineFile {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	f := &nearlineFile{
		name:     name,
		info:     &nearlineFileInfo{blobFileInfo: info, contentType: contentType},
		locality: loc,
	}
	recordObjectLocality(ctx, loc)
	// http.ServeContent would otherwise sniff the type from the first bytes
	// of the object, which cannot be read.
	if h := objectHeaders(ctx); h != nil && h.Get("Content-Type") == "" {
		h.Set("Content-Type", contentType)
	}
	return f
}

// nearlineFileInfo describes a nearline object.  It supplies the content type
// from the object's metadata because webdav would otherwise read the object to
// guess it.
type nearlineFileInfo struct {
	blobFileInfo
	contentType string
}

func (fi *nearlineFileInfo) ContentType(context.Context) (string, error) {
	return fi.contentType, nil
}

var _ webdav.ContentTyper = (*nearlineFileInfo)(nil)

// nearlineFile is an open nearline object, or any object opened only for its
// metadata: it can be stat'd and its properties read, but every read fails
// with archive.ErrNearline.  Its
// information should supply a content type (webdav.ContentTyper), since
// webdav would otherwise read the object to guess one.
//
// Seek works, tracking an offset, because http.ServeContent seeks while
// answering a HEAD.
type nearlineFile struct {
	name     string
	info     os.FileInfo
	locality archive.Locality

	mu     sync.Mutex
	offset int64
}

func (f *nearlineFile) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%s: %w", f.name, archive.ErrNearline)
}

func (f *nearlineFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = f.offset + offset
	case io.SeekEnd:
		abs = f.info.Size() + offset
	default:
		return 0, fmt.Errorf("seek %s: invalid whence %d", f.name, whence)
	}
	if abs < 0 {
		return 0, fmt.Errorf("seek %s: negative position", f.name)
	}
	f.offset = abs
	return abs, nil
}

func (f *nearlineFile) Close() error { return nil }

func (f *nearlineFile) Write([]byte) (int, error) {
	return 0, fmt.Errorf("write not supported on read file")
}

func (f *nearlineFile) Readdir(int) ([]os.FileInfo, error) {
	return nil, fmt.Errorf("readdir not supported on file")
}

func (f *nearlineFile) Stat() (os.FileInfo, error) { return f.info, nil }

// DeadProps reports the locality property, when the export reports locality.
func (f *nearlineFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	return localityDeadProps(f.locality), nil
}

// Patch refuses every change: the locality property is computed, and blob
// objects hold no other properties.
func (f *nearlineFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	return forbidPatches(patches), nil
}

// DeadProps reports the locality property, when the export reports locality.
func (f *blobReadFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	return localityDeadProps(f.locality), nil
}

// Patch refuses every change, as webdav does for a file without properties.
func (f *blobReadFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	return forbidPatches(patches), nil
}

var (
	_ webdav.DeadPropsHolder = (*blobReadFile)(nil)
	_ webdav.DeadPropsHolder = (*nearlineFile)(nil)
)

// localityDeadProps returns the WebDAV properties that report a locality: one,
// or none when the locality is not reported.
//
// The locality is a dead property only in webdav's terms -- the package has no
// way to add live ones -- and is computed on every request.
func localityDeadProps(loc archive.Locality) map[xml.Name]webdav.Property {
	if !loc.Known() {
		return nil
	}
	var buf bytes.Buffer
	// The terms are plain ASCII words, but escape regardless: InnerXML is
	// emitted verbatim.
	_ = xml.EscapeText(&buf, []byte(loc.String()))
	return map[xml.Name]webdav.Property{
		archive.LocalityProperty: {XMLName: archive.LocalityProperty, InnerXML: buf.Bytes()},
	}
}

// forbidPatches answers a PROPPATCH the way webdav does for a file that holds
// no dead properties: every property is forbidden.
func forbidPatches(patches []webdav.Proppatch) []webdav.Propstat {
	pstat := webdav.Propstat{Status: http.StatusForbidden}
	for _, patch := range patches {
		for _, p := range patch.Props {
			pstat.Props = append(pstat.Props, webdav.Property{XMLName: p.XMLName})
		}
	}
	return []webdav.Propstat{pstat}
}

// refuseNearlineMove fails with archive.ErrNearline if name is an object
// whose data is nearline.
//
// webdav's MOVE deletes an existing destination before it renames, and a blob
// rename is a copy, which an archived source fails: the destination would be
// lost for nothing.  Only the object at name is looked at; a directory whose
// descendants are nearline can still be left moved in part.  A source that
// cannot be looked up is left for the MOVE itself to report.
func (fs *blobFileSystem) refuseNearlineMove(ctx context.Context, name string) error {
	attrs, err := fs.bucket.Attributes(ctx, blobKey(name))
	if err != nil {
		return nil
	}
	if loc := blobstore.AttributesLocality(attrs); loc.Known() && !loc.Readable() {
		return fmt.Errorf("%s: %w", name, archive.ErrNearline)
	}
	return nil
}

// blobFileSystemOf returns the blob filesystem under backend, through the
// storage cache if it is layered over one, or nil.
func blobFileSystemOf(backend server_utils.OriginBackend) *blobFileSystem {
	switch b := backend.(type) {
	case *blobBackend:
		return b.fs
	case *cachedBackend:
		return blobFileSystemOf(b.inner)
	}
	return nil
}
