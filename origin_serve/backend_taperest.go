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
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwt"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/utils"
)

// An httpsv2 export in front of a tape system, whose archive is reached
// through the upstream's own WLCG Tape REST API (§7.2 of
// docs/archival-storage-design.md).
//
// Reading a nearline object from such an upstream can start a stage, or
// block until one finishes, so the origin must never forward a read of one.
// tapeRESTFileSystem sits between the WebDAV handler and the HTTPS backend
// and asks the upstream where an object's data is before anything reads it:
//
//   - A read of an object that is not online fails with archive.ErrNearline,
//     which the handlers answer with 409, without the upstream seeing it.
//   - HEAD and PROPFIND report the object's locality, and never read it: a
//     metadata request gets a handle that cannot read, never the upstream
//     object's reader, so not even a guess at its content type reaches it.
//   - A listing learns the localities of all its entries in one call.
//
// The HTTPS backend opens an object for reading lazily -- opening it asks the
// upstream only for its metadata -- so the check comes before any GET.

// tapeRESTUpstream is what tapeRESTFileSystem needs of the archive backend.
type tapeRESTUpstream interface {
	Locality(ctx context.Context, p string) (archive.Locality, error)
	LocalityForRead(ctx context.Context, p string) (archive.Locality, error)
	PrefetchLocality(ctx context.Context, paths []string)
}

// tapeRESTFileSystem guards an upstream's filesystem; see above.
type tapeRESTFileSystem struct {
	webdav.FileSystem
	archive tapeRESTUpstream
}

func (fs *tapeRESTFileSystem) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if utils.OpenReplacesObject(flag) {
		return fs.FileSystem.OpenFile(ctx, name, flag, perm)
	}
	f, err := fs.FileSystem.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		return &tapeRESTDir{File: f, fs: fs, ctx: ctx, name: name}, nil
	}
	if wantsMetadataOnly(ctx) {
		// Never hand a metadata request a reader of the upstream object,
		// whatever the locality: nothing it does can then read the data.
		_ = f.Close()
		loc, err := fs.archive.Locality(ctx, name)
		if err != nil {
			// Report what is known: that the object is there.
			loc = archive.Locality{}
		}
		fi := tierFileInfo{contentTypedInfo{info}}
		recordObjectLocality(ctx, loc)
		if h := objectHeaders(ctx); h != nil && h.Get("Content-Type") == "" {
			// http.ServeContent would otherwise read the object to guess
			// one, which the handle below refuses in any case.
			ct, _ := fi.ContentType(ctx)
			h.Set("Content-Type", ct)
		}
		return &nearlineFile{name: name, info: fi, locality: loc}, nil
	}
	loc, err := fs.archive.LocalityForRead(ctx, name)
	switch {
	case err != nil:
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	case !loc.Readable():
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", name, archive.ErrNearline)
	}
	recordObjectLocality(ctx, loc)
	return &tapeRESTFile{File: f, locality: loc}, nil
}

// tapeRESTFile is an online object of a tape system.
type tapeRESTFile struct {
	webdav.File
	locality archive.Locality
}

// Stat gives the object a content type, so that a PROPFIND does not read
// it to guess one.
func (f *tapeRESTFile) Stat() (os.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return tierFileInfo{contentTypedInfo{info}}, nil
}

func (f *tapeRESTFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	return localityDeadProps(f.locality), nil
}

func (f *tapeRESTFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	return forbidPatches(patches), nil
}

// tapeRESTDir is a directory of a tape system.  Listing it for a PROPFIND
// learns its objects' localities at once, which the PROPFIND then opens
// each to report.
type tapeRESTDir struct {
	webdav.File
	fs   *tapeRESTFileSystem
	ctx  context.Context
	name string
}

func (d *tapeRESTDir) Readdir(count int) ([]os.FileInfo, error) {
	infos, err := d.File.Readdir(count)
	var objects []string
	for i, fi := range infos {
		if fi != nil && !fi.IsDir() {
			infos[i] = tierFileInfo{contentTypedInfo{fi}}
			if fi.Size() > 0 {
				objects = append(objects, path.Join(d.name, fi.Name()))
			}
		}
	}
	if len(objects) > 0 && wantsMetadataOnly(d.ctx) {
		d.fs.archive.PrefetchLocality(d.ctx, objects)
	}
	return infos, err
}

var (
	_ webdav.DeadPropsHolder = (*tapeRESTFile)(nil)
)

// tapeRESTBackend is an httpsv2 backend whose filesystem is guarded.
type tapeRESTBackend struct {
	inner server_utils.OriginBackend
	fs    *tapeRESTFileSystem
}

func (b *tapeRESTBackend) CheckAvailability() error                    { return b.inner.CheckAvailability() }
func (b *tapeRESTBackend) FileSystem() webdav.FileSystem               { return b.fs }
func (b *tapeRESTBackend) Checksummer() server_utils.OriginChecksummer { return b.inner.Checksummer() }

// tapeRESTReplyTimeout bounds how long the upstream may take to start
// answering a Tape REST call.  It does not bound an event stream, whose
// headers come at once.
const tapeRESTReplyTimeout = 2 * time.Minute

// newTapeRESTArchive builds the archive of an httpsv2 export with an
// Archive.TapeREST block, over the upstream that hb reaches, and guards the
// export's filesystem.  It stages with the block's own credential if it has
// one, and with hb's otherwise.  Close the backend when the origin stops.
func newTapeRESTArchive(export server_utils.OriginExport, hb *httpsBackend) (*origin_archive.TapeRESTBackend, server_utils.OriginBackend, error) {
	tape := export.Archive.TapeREST
	discovery, err := server_utils.TapeRESTDiscoveryURL(tape)
	if err != nil {
		return nil, nil, err
	}
	httpsFS := hb.fs
	// The upstream is trusted as the HTTPS backend trusts it.
	transport := httpsFS.httpClient.Transport
	if t, ok := transport.(*http.Transport); ok {
		t = t.Clone()
		t.ResponseHeaderTimeout = tapeRESTReplyTimeout
		transport = t
	}
	hc := &http.Client{Transport: transport}
	var cred archive.TapeRESTCredential
	if tape.HasStagingCredential() {
		if cred, err = tapeRESTStagingCredential(tape, hc); err != nil {
			return nil, nil, fmt.Errorf("the staging credential of export %s: %w", export.FederationPrefix, err)
		}
		if httpsFS.tokenMode == HTTPSTokenStatic && tokenCanStage(httpsFS.readStaticToken()) {
			log.Warnf("Export %s has a staging credential of its own, but its read credential, %s, carries the storage.stage scope: "+
				"a read of an object that left the tape system's disk could still stage it.  Give reads a token without storage.stage.",
				export.FederationPrefix, httpsFS.staticTokenFile)
		}
	} else {
		cred = func(ctx context.Context) (string, error) {
			// Never a client's token: the export's validation refuses
			// passthrough, and this context carries none.
			if httpsFS.tokenMode == HTTPSTokenPassthrough {
				return "", errors.New("the origin has no credential of its own for the upstream")
			}
			token := httpsFS.getToken(context.WithoutCancel(ctx))
			if token == "" {
				return "", errors.New("the origin's credential for the upstream is unavailable")
			}
			return token, nil
		}
	}
	be := origin_archive.NewTapeRESTBackend(origin_archive.TapeRESTBackendOptions{
		Connect:    origin_archive.DiscoverTapeRESTEndpoint(hc, discovery, cred, archive.TapeRESTOptions{UserAgent: "pelican-origin/" + config.GetVersion()}),
		PathPrefix: server_utils.TapeRESTPathPrefix(&export),
		Stat: func(ctx context.Context, p string) (fs.FileInfo, error) {
			return httpsFS.Stat(ctx, p)
		},
		Capabilities: origin_archive.Capabilities{Cancel: true, ReleaseFreesSpace: true},
	})
	guarded := &tapeRESTBackend{inner: hb, fs: &tapeRESTFileSystem{FileSystem: hb.FileSystem(), archive: be}}
	return be, guarded, nil
}

// tapeRESTStagingCredential returns the staging credential of an
// Archive.TapeREST block that has one: a token read afresh from its file at
// each call, so that it can be renewed in place, or one from its OAuth2
// issuer with the client credentials grant, renewed as it expires.  hc
// reaches the issuer.
func tapeRESTStagingCredential(tape *server_utils.OriginExportArchiveTapeREST, hc *http.Client) (archive.TapeRESTCredential, error) {
	if tape.TokenFile != "" {
		file := tape.TokenFile
		return func(context.Context) (string, error) {
			data, err := os.ReadFile(file)
			if err != nil {
				return "", err
			}
			token := strings.TrimSpace(string(data))
			if token == "" {
				return "", fmt.Errorf("%s is empty", file)
			}
			return token, nil
		}, nil
	}
	secret, err := os.ReadFile(tape.OAuth2ClientSecretFile)
	if err != nil {
		return nil, err
	}
	meta, err := config.GetIssuerMetadata(tape.OAuth2Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovering the OAuth2 issuer %s: %w", tape.OAuth2Issuer, err)
	}
	if meta.TokenURL == "" {
		return nil, fmt.Errorf("the OAuth2 issuer %s advertises no token endpoint", tape.OAuth2Issuer)
	}
	cc := clientcredentials.Config{
		ClientID:     tape.OAuth2ClientID,
		ClientSecret: strings.TrimSpace(string(secret)),
		TokenURL:     meta.TokenURL,
	}
	source := cc.TokenSource(context.WithValue(context.Background(), oauth2.HTTPClient, hc))
	return func(context.Context) (string, error) {
		tok, err := source.Token()
		if err != nil {
			return "", err
		}
		return tok.AccessToken, nil
	}, nil
}

// tokenCanStage reports whether a token is a JWT whose scopes include
// storage.stage, on any path.  It decodes the token without verifying it,
// and reports false of anything it cannot decode.
func tokenCanStage(token string) bool {
	if token == "" {
		return false
	}
	tok, err := jwt.ParseInsecure([]byte(token))
	if err != nil {
		return false
	}
	raw, ok := tok.Get("scope")
	if !ok {
		return false
	}
	scopes, _ := raw.(string)
	for _, scope := range strings.Fields(scopes) {
		if scope == "storage.stage" || strings.HasPrefix(scope, "storage.stage:") {
			return true
		}
	}
	return false
}
