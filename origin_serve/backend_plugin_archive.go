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
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/webdav"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// Exports with an Archive block served by a storage plugin that fronts
// archival storage.  The plugin declares that it does in its answer to
// OPTIONS, and reports each object's locality as a PROPFIND property; the
// origin passes that through on HEAD, GET and PROPFIND, and refuses to read a
// nearline object without asking the plugin.  docs/storage-plugin-design.md
// describes the protocol.

// pluginArchiveExport is what the filesystem of an archive export served by
// a plugin needs to know.
type pluginArchiveExport struct {
	// hints are the export's archive hints, which a write's own hints add
	// to but cannot change.
	hints map[string]string
}

// pluginArchiveProbeTimeout bounds how long the origin waits at startup for
// a plugin behind an archive export to say what it supports.
const pluginArchiveProbeTimeout = time.Minute

// ArchiveCapabilities waits until the plugin answers OPTIONS and returns
// what it declares about archival storage: storage_plugin.ErrNoArchive if it
// declares nothing.  The origin calls it at startup for exports with an
// Archive block.
func (b *pluginBackend) ArchiveCapabilities(ctx context.Context) (storage_plugin.ArchiveCapabilities, error) {
	ctx, cancel := context.WithTimeout(ctx, pluginArchiveProbeTimeout)
	defer cancel()
	for {
		caps, err := b.probeArchive(ctx)
		if err == nil || errors.Is(err, storage_plugin.ErrNoArchive) || !isPluginUnavailable(err) {
			return caps, err
		}
		select {
		case <-ctx.Done():
			return caps, fmt.Errorf("the storage plugin did not say whether it fronts archival storage: %w", err)
		case <-time.After(time.Second):
		}
	}
}

func isPluginUnavailable(err error) bool {
	var unavailable *errPluginUnavailable
	return errors.As(err, &unavailable)
}

// probeArchive asks the plugin once.
func (b *pluginBackend) probeArchive(ctx context.Context) (storage_plugin.ArchiveCapabilities, error) {
	if b.supervisor != nil {
		if err := b.supervisor.ready(); err != nil {
			return storage_plugin.ArchiveCapabilities{}, &errPluginUnavailable{cause: err}
		}
	}
	attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := b.fs.doRequest(attempt, http.MethodOptions, b.fs.serviceURL+"/", nil, nil)
	if err != nil {
		return storage_plugin.ArchiveCapabilities{}, &errPluginUnavailable{cause: err}
	}
	resp.Body.Close()
	mode := backendModeFromOptions(resp)
	b.probeMu.Lock()
	if !b.probed {
		b.fs.backendMode = mode
		b.probed = true
	}
	b.probeMu.Unlock()
	caps, err := storage_plugin.ParseArchiveDeclaration(resp.Header.Values(storage_plugin.HeaderArchive))
	if err == nil && mode != BackendModeWebDAV {
		// Locality travels as a PROPFIND property.
		err = errors.New("the storage plugin declares archive support but does not speak WebDAV (no DAV header, and no PROPFIND in Allow)")
	}
	return caps, err
}

// enableArchive makes b serve an export with an Archive block, once the
// plugin has said that it fronts archival storage.  It refuses a plugin that
// does not, or that needs the origin to hold its online copies, which only
// the storage cache can do.
func (b *pluginBackend) enableArchive(ctx context.Context, federationPrefix string, settings *server_utils.OriginExportArchive) (storage_plugin.ArchiveCapabilities, error) {
	// Configuration keys arrive in lower case; Pelican's own hints have
	// capitals.
	hints, err := origin_archive.CanonicalHints(settings.Hints)
	if err == nil {
		_, err = archive.FormatHints(hints)
	}
	if err != nil {
		return storage_plugin.ArchiveCapabilities{}, fmt.Errorf("the Archive.Hints of export %s: %w", federationPrefix, err)
	}
	caps, err := b.ArchiveCapabilities(ctx)
	switch {
	case errors.Is(err, storage_plugin.ErrNoArchive):
		return caps, fmt.Errorf("export %s has an Archive block, but its storage plugin does not declare archive support "+
			"(no %s header in its answer to OPTIONS); remove the block or use a plugin that fronts archival storage",
			federationPrefix, storage_plugin.HeaderArchive)
	case err != nil:
		return caps, fmt.Errorf("export %s has an Archive block: %w", federationPrefix, err)
	case caps.Shape == storage_plugin.ArchiveOriginBuffered:
		return caps, fmt.Errorf("export %s has an Archive block, but its storage plugin declares itself %s, "+
			"which needs the origin to hold the online copies; this origin supports only %s archive plugins",
			federationPrefix, storage_plugin.ArchiveOriginBuffered, storage_plugin.ArchiveBackendBuffered)
	}
	b.fs.archiveExport = &pluginArchiveExport{hints: hints}
	return caps, nil
}

// newPluginArchiveExport builds the archive of an export whose storage plugin
// fronts archival storage, once enableArchive has accepted the plugin.  The
// origin's archive service stages objects through the Tape REST API the
// plugin serves on its own socket, with no credential: the socket is the
// origin's alone.  The archive stops following the plugin when ctx ends.
func newPluginArchiveExport(ctx context.Context, egrp *errgroup.Group, export server_utils.OriginExport, pb *pluginBackend, caps storage_plugin.ArchiveCapabilities) (*origin_archive.Export, error) {
	transport := pb.fs.httpClient.Transport
	if t, ok := transport.(*http.Transport); ok {
		// Its own connections, so that event streams do not take the
		// ones the export's reads and writes use.
		t = t.Clone()
		t.ResponseHeaderTimeout = tapeRESTReplyTimeout
		transport = t
	}
	hc := &http.Client{Transport: transport}
	fsys := pb.fs
	be := origin_archive.NewTapeRESTBackend(origin_archive.TapeRESTBackendOptions{
		Connect: origin_archive.DiscoverTapeRESTEndpoint(hc, pluginServiceURL+archive.TapeRESTDiscoveryPath, nil,
			archive.TapeRESTOptions{UserAgent: "pelican-origin/" + config.GetVersion()}),
		PathPrefix: export.StoragePrefix,
		Stat: func(ctx context.Context, p string) (os.FileInfo, error) {
			return fsys.Stat(ctx, p)
		},
		Capabilities: origin_archive.Capabilities{Cancel: caps.Cancel, ReleaseFreesSpace: caps.ReleaseFreesSpace},
		Sitename:     storage_plugin.TapeRESTSitename,
	})
	ae, err := origin_archive.NewExport(export.FederationPrefix, be, export.Archive)
	if err != nil {
		be.Close()
		return nil, fmt.Errorf("archive settings of export %s: %w", export.FederationPrefix, err)
	}
	egrp.Go(func() error {
		<-ctx.Done()
		be.Close()
		return nil
	})
	return ae, nil
}

// archiveHints merges a PUT's archive hints with the export's, which win, and
// formats them for the plugin.  It returns "" for an export without an
// Archive block, which ignores them, as every other backend does.
func (b *pluginBackend) archiveHints(values []string) (string, error) {
	if b.fs.archiveExport == nil {
		return "", nil
	}
	requested, err := archive.ParseHints(values)
	if err != nil {
		return "", err
	}
	hints, err := origin_archive.CanonicalHints(requested)
	if err != nil {
		return "", err
	}
	for k, v := range b.fs.archiveExport.hints {
		for ck := range hints {
			if strings.EqualFold(ck, k) {
				delete(hints, ck)
			}
		}
		hints[k] = v
	}
	if len(hints) == 0 {
		return "", nil
	}
	return archive.FormatHints(hints)
}

// archiveHintsWriter is a backend that passes archive hints on with writes.
type archiveHintsWriter interface {
	// archiveHints turns the values of a PUT's HintsHeader into the value
	// to send on, or "" for none, failing for hints the export refuses.
	archiveHints(values []string) (string, error)
}

type archiveHintsKey struct{}

// checkArchiveHints puts the hints a PUT is to pass on in its context,
// answering 400 for hints that cannot be used.
func checkArchiveHints(w http.ResponseWriter, req *http.Request, hw archiveHintsWriter) (*http.Request, bool) {
	value, err := hw.archiveHints(req.Header.Values(archive.HintsHeader))
	if err != nil {
		archive.WriteProblem(w, archive.Problem{Title: "Bad request", Status: http.StatusBadRequest, Detail: err.Error()})
		return nil, false
	}
	if value == "" {
		return req, true
	}
	return req.WithContext(context.WithValue(req.Context(), archiveHintsKey{}, value)), true
}

// archiveHintsFromContext returns what checkArchiveHints left, or "".
func archiveHintsFromContext(ctx context.Context) string {
	v, _ := ctx.Value(archiveHintsKey{}).(string)
	return v
}

// pluginProps is a plugin's PROPFIND answer for one resource.
type pluginProps struct {
	isDir       bool
	size        int64
	modTime     time.Time
	etag        string
	contentType string
	locality    archive.Locality
}

// davMultistatus is the part of a PROPFIND answer the origin reads.  The
// namespace of the locality property is archive.WebDAVNamespace, which a
// struct tag cannot name.
type davMultistatus struct {
	Responses []struct {
		Propstats []struct {
			Prop struct {
				ResourceType struct {
					Collection *struct{} `xml:"DAV: collection"`
				} `xml:"DAV: resourcetype"`
				Length      string  `xml:"DAV: getcontentlength"`
				Modified    string  `xml:"DAV: getlastmodified"`
				ETag        string  `xml:"DAV: getetag"`
				ContentType string  `xml:"DAV: getcontenttype"`
				Locality    *string `xml:"https://pelicanplatform.org/webdav locality"`
			} `xml:"DAV: prop"`
			Status string `xml:"DAV: status"`
		} `xml:"DAV: propstat"`
	} `xml:"DAV: response"`
}

// localityPropfind asks for the properties every open needs, and the
// locality.
var localityPropfind = `<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:p="` + archive.WebDAVNamespace + `"><d:prop>
<d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/><d:getcontenttype/><p:locality/>
</d:prop></d:propfind>`

// maxPropfindAnswer bounds a depth-0 PROPFIND answer.
const maxPropfindAnswer = 1 << 20

// statWithLocality is a depth-0 PROPFIND that also asks for the locality.
func (fs *httpsFileSystem) statWithLocality(ctx context.Context, name string) (*pluginProps, error) {
	resp, err := fs.doRequest(ctx, "PROPFIND", fs.upstreamURL(name), strings.NewReader(localityPropfind), map[string]string{
		"Depth":        "0",
		"Content-Type": "application/xml; charset=utf-8",
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusMultiStatus:
	case http.StatusNotFound:
		return nil, os.ErrNotExist
	default:
		return nil, fmt.Errorf("storage plugin answered PROPFIND with status %d", resp.StatusCode)
	}
	var ms davMultistatus
	if err := xml.NewDecoder(io.LimitReader(resp.Body, maxPropfindAnswer)).Decode(&ms); err != nil {
		return nil, fmt.Errorf("storage plugin sent an unreadable PROPFIND answer: %w", err)
	}
	if len(ms.Responses) == 0 {
		return nil, errors.New("storage plugin's PROPFIND answer describes nothing")
	}
	var props pluginProps
	found := false
	for _, ps := range ms.Responses[0].Propstats {
		if !strings.Contains(ps.Status, " 200 ") {
			continue
		}
		found = true
		p := ps.Prop
		if p.ResourceType.Collection != nil {
			props.isDir = true
		}
		if p.Length != "" {
			if props.size, err = strconv.ParseInt(strings.TrimSpace(p.Length), 10, 64); err != nil {
				return nil, fmt.Errorf("storage plugin reported an unreadable size %q", p.Length)
			}
		}
		if p.Modified != "" {
			props.modTime = parseHTTPDate(p.Modified)
		}
		if p.ETag != "" {
			props.etag = p.ETag
		}
		if p.ContentType != "" {
			props.contentType = p.ContentType
		}
		if p.Locality != nil {
			loc, err := archive.ParseLocality(*p.Locality)
			if err != nil {
				return nil, fmt.Errorf("storage plugin reported a locality for %s that does not parse: %w", name, err)
			}
			props.locality = loc
		}
	}
	if !found {
		return nil, fmt.Errorf("storage plugin's PROPFIND answer for %s has no properties", name)
	}
	return &props, nil
}

// openArchived opens name for reading in an archive export.  A nearline
// object is refused, or opened for its metadata alone if that is all the
// request wants, without asking the plugin for its bytes.  A directory
// returns handled false, for OpenFile to list it as usual.
func (fs *httpsFileSystem) openArchived(ctx context.Context, name string) (f webdav.File, handled bool, err error) {
	props, err := fs.statWithLocality(ctx, name)
	if err != nil {
		return nil, true, err
	}
	if props.isDir {
		return nil, false, nil
	}
	loc := props.locality
	if loc.Known() && !loc.Readable() {
		if !wantsMetadataOnly(ctx) {
			// The 409 always says nearline; a lost or unavailable
			// object is refused the same way, since its bytes cannot
			// be read either.
			return nil, true, fmt.Errorf("%s (%s): %w", name, loc, archive.ErrNearline)
		}
		return newNearlineFile(ctx, name, blobFileInfo{
			name: path.Base(name),
			size: props.size,
			mod:  props.modTime,
			etag: props.etag,
		}, props.contentType, loc), true, nil
	}
	recordObjectLocality(ctx, loc)
	return &httpsReadFile{
		name:          name,
		fs:            fs,
		ctx:           ctx,
		contentLength: props.size,
		lastModified:  props.modTime,
		etag:          props.etag,
		locality:      loc,
	}, true, nil
}

// DeadProps reports the locality property, when the plugin reports one.
func (f *httpsReadFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	return localityDeadProps(f.locality), nil
}

// Patch refuses every change, as webdav does for a file without properties.
func (f *httpsReadFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	return forbidPatches(patches), nil
}

var _ webdav.DeadPropsHolder = (*httpsReadFile)(nil)
