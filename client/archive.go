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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
)

// This file is the client side of archival storage: asking an origin, through
// its Tape REST API, to bring objects online and keep them there.  See
// docs/archival-storage-design.md.

// ErrNoArchive reports an object whose origin has no archival storage.
var ErrNoArchive = errors.New("the object's origin does not offer archival storage")

const (
	// archiveReplyTimeout is how long an origin may take to start answering.
	// It looks up every object of a stage request first, and the client must
	// not give up on a request that is then created regardless.
	archiveReplyTimeout = 5 * time.Minute
	// defaultArchiveBatch is the most objects to name in one call to an
	// origin that does not say what its limit is.
	defaultArchiveBatch = 1000
	// defaultCallGiveUp is how long a single call (a stage, a lookup, reading,
	// cancelling, releasing or deleting a request) keeps trying an origin
	// that does not answer.  Following a request rides out restarts for
	// followGiveUp, since staging takes hours, but a call's caller is
	// waiting for its answer, and should hear of an origin that is down.
	defaultCallGiveUp = 2 * time.Minute
)

// ArchiveClient makes requests of origins that have archival storage.
type ArchiveClient struct {
	te      *TransferEngine
	options []TransferOption
	http    *http.Client
	// mu guards what follows, which following requests at once may share.
	mu sync.Mutex
	// endpoints holds what each origin has published, by scheme and host.
	// A nil entry is an origin without archival storage.
	endpoints map[string]*archiveEndpoint
	// requestTokens holds, by endpoint, where to get tokens for requests
	// named without a capability.
	requestTokens map[string]*tokenGenerator
	// reconnectDelay is the first wait before reconnecting an event stream,
	// and idleTimeout is how long a stream may be silent before it is taken
	// to be dead.  pollInterval is how often to ask an origin that does not
	// offer events.  Tests shorten them.
	reconnectDelay, idleTimeout, pollInterval time.Duration
	// callGiveUp is how long a single call keeps trying an origin that
	// does not answer; see defaultCallGiveUp.
	callGiveUp time.Duration
}

// archiveEndpoint is an origin's Tape REST endpoint.
type archiveEndpoint struct {
	uri      string
	sitename string
	maxFiles int
}

// ArchiveRequest names a stage request at an origin.
type ArchiveRequest struct {
	URL string `json:"url"`
	// Capability is a secret that by itself allows managing the request.
	Capability string `json:"capability,omitempty"`
}

// StageOptions says how to stage objects.
type StageOptions struct {
	// Lifetime is how long to keep the objects online; zero takes the
	// origin's default.
	Lifetime time.Duration
	// Hints are passed to the archive.
	Hints map[string]string
}

// ArchiveInfo says where one object's data is.
type ArchiveInfo struct {
	Object   string
	Locality archive.Locality
	// Err is set if that could not be learned: ErrNoArchive for an object
	// whose origin has no archival storage, or what the origin said.
	Err error
}

// NewArchiveClient returns a client that authorizes itself as the options say.
// It is safe for concurrent use: what its calls share, the origins' endpoints
// and the token generators for requests named by URL, is guarded by a mutex,
// and the rest is not changed once it is made.  Close it when done.
func (te *TransferEngine) NewArchiveClient(options ...TransferOption) *ArchiveClient {
	transport := config.GetTransport().Clone()
	transport.ResponseHeaderTimeout = archiveReplyTimeout
	return &ArchiveClient{
		te:             te,
		options:        options,
		http:           &http.Client{Transport: transport},
		endpoints:      map[string]*archiveEndpoint{},
		requestTokens:  map[string]*tokenGenerator{},
		reconnectDelay: time.Second,
		idleTimeout:    time.Minute,
		pollInterval:   30 * time.Second,
		callGiveUp:     defaultCallGiveUp,
	}
}

// Close releases the client's connections.
func (ac *ArchiveClient) Close() {
	ac.http.CloseIdleConnections()
}

// archiveObject is an object the caller named.
type archiveObject struct {
	name string // as the caller gave it
	url  *pelican_url.PelicanURL
}

// archiveGroup is a set of objects in one namespace of one origin, so that one
// call and one token can serve them all.
type archiveGroup struct {
	endpoint *archiveEndpoint
	dirResp  server_structs.DirectorResponse
	objects  []archiveObject
}

// group sorts objects by the origin and namespace that hold them.  A group
// whose origin has no archival storage has no endpoint.
//
// If skip is not nil, an object that cannot be placed is passed to it, and
// left out, rather than ending the search.
func (ac *ArchiveClient) group(ctx context.Context, names []string, skip func(name string, err error)) ([]*archiveGroup, error) {
	var groups []*archiveGroup
	byKey := map[string]*archiveGroup{}
	for _, name := range names {
		if err := ac.place(ctx, name, byKey, &groups); err != nil {
			if skip == nil || ctx.Err() != nil {
				return nil, err
			}
			skip(name, err)
		}
	}
	return groups, nil
}

// place adds an object to the group that its origin and namespace make it
// part of.
func (ac *ArchiveClient) place(ctx context.Context, name string, byKey map[string]*archiveGroup, groups *[]*archiveGroup) error {
	pUrl, err := ParseRemoteAsPUrl(ctx, name)
	if err != nil {
		return err
	}
	// Queries such as ?directread say how to transfer an object.  This is
	// not a transfer, and some would make the director refuse.
	pUrl.RawQuery = ""
	// The director sends a PROPFIND to an origin, whatever the namespace
	// allows, where it would send a GET to a cache.
	dirResp, err := ac.te.directorInfo(ctx, pUrl, "PROPFIND", "", true)
	if err != nil {
		return errors.Wrapf(err, "failed to find the origin of %s", name)
	}
	if len(dirResp.ObjectServers) == 0 {
		return errors.Errorf("the director named no origin for %s", name)
	}
	origin := url.URL{Scheme: dirResp.ObjectServers[0].Scheme, Host: dirResp.ObjectServers[0].Host}
	key := origin.String() + dirResp.XPelNsHdr.Namespace
	g := byKey[key]
	if g == nil {
		endpoint, err := ac.discover(ctx, origin)
		if err != nil {
			return errors.Wrapf(err, "failed to ask the origin of %s about its archival storage", name)
		}
		g = &archiveGroup{endpoint: endpoint, dirResp: dirResp}
		byKey[key] = g
		*groups = append(*groups, g)
	}
	g.objects = append(g.objects, archiveObject{name: name, url: pUrl})
	return nil
}

// discover returns an origin's Tape REST endpoint, or nil if it has none.
func (ac *ArchiveClient) discover(ctx context.Context, origin url.URL) (*archiveEndpoint, error) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return ac.discoverLocked(ctx, origin)
}

// discoverLocked is discover, for a caller holding ac.mu.
func (ac *ArchiveClient) discoverLocked(ctx context.Context, origin url.URL) (*archiveEndpoint, error) {
	if ep, ok := ac.endpoints[origin.String()]; ok {
		return ep, nil
	}
	where := origin
	where.Path = archive.TapeRESTDiscoveryPath
	var doc archive.TapeRESTDiscovery
	status, err := ac.call(ctx, http.MethodGet, where.String(), "", nil, &doc)
	if status == http.StatusNotFound {
		ac.endpoints[origin.String()] = nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range doc.Endpoints {
		if e.Version != "v1" {
			continue
		}
		uri, err := url.Parse(e.URI)
		if err != nil || uri.Host == "" || (uri.Scheme != "https" && uri.Scheme != origin.Scheme) {
			return nil, errors.Errorf("the origin at %s published an unusable staging endpoint", origin.Host)
		}
		ep := &archiveEndpoint{uri: strings.TrimSuffix(e.URI, "/"), sitename: doc.Sitename, maxFiles: defaultArchiveBatch}
		if md, ok := e.Metadata["pelican"].(map[string]any); ok {
			if n, ok := md["maxFilesPerRequest"].(float64); ok && n >= 1 {
				ep.maxFiles = int(n)
			}
		}
		ac.endpoints[origin.String()] = ep
		return ep, nil
	}
	return nil, errors.Errorf("the origin at %s offers no version of the staging API that this client knows", origin.Host)
}

// token gets a token for an operation on all of a group's objects.
func (ac *ArchiveClient) token(g *archiveGroup, operation config.TokenOperation) (string, error) {
	// One token is to cover them all, so ask for what encloses them.
	dest := *g.objects[0].url
	for _, o := range g.objects[1:] {
		for dest.Path != "/" && o.url.Path != dest.Path && !strings.HasPrefix(o.url.Path, strings.TrimSuffix(dest.Path, "/")+"/") {
			dest.Path = path.Dir(dest.Path)
		}
	}
	tg := ac.te.restrictTokenGenerator(NewTokenGenerator(&dest, &g.dirResp, operation, true))
	applyTokenOptions(tg, nil, false, ac.options)
	return tg.Get()
}

// Stage asks for objects, named by pelican URLs, to be brought online.  It
// returns the requests it made, one or more for each origin and namespace.  On
// an error, it also returns those it had made by then.
func (ac *ArchiveClient) Stage(ctx context.Context, objects []string, opts StageOptions) ([]ArchiveRequest, error) {
	groups, err := ac.group(ctx, objects, nil)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g.endpoint == nil {
			return nil, errors.Wrap(ErrNoArchive, g.objects[0].name)
		}
	}
	return ac.stageGroups(ctx, groups, opts)
}

func (ac *ArchiveClient) stageGroups(ctx context.Context, groups []*archiveGroup, opts StageOptions) (made []ArchiveRequest, err error) {
	for _, g := range groups {
		var metadata map[string]json.RawMessage
		if len(opts.Hints) > 0 {
			if g.endpoint.sitename == "" {
				return made, errors.Errorf("hints cannot be sent to the origin of %s, because it has not published its site name", g.objects[0].name)
			}
			encoded, err := json.Marshal(opts.Hints)
			if err != nil {
				return made, err
			}
			metadata = map[string]json.RawMessage{g.endpoint.sitename: encoded}
		}
		token, err := ac.token(g, config.TokenStage)
		if err != nil {
			return made, err
		}
		// A request may name an object only once.
		objects := make([]archiveObject, 0, len(g.objects))
		seen := make(map[string]bool, len(g.objects))
		for _, o := range g.objects {
			if !seen[o.url.Path] {
				seen[o.url.Path] = true
				objects = append(objects, o)
			}
		}
		for start := 0; start < len(objects); start += g.endpoint.maxFiles {
			batch := objects[start:min(start+g.endpoint.maxFiles, len(objects))]
			req := archive.StageRequest{Files: make([]archive.StageRequestFile, len(batch))}
			for i, o := range batch {
				req.Files[i] = archive.StageRequestFile{Path: o.url.Path, TargetedMetadata: metadata}
				if opts.Lifetime > 0 {
					req.Files[i].DiskLifetime = archive.FormatISO8601Duration(opts.Lifetime)
				}
			}
			var resp archive.StageResponse
			// Each POST makes a request, so one is made again only if the
			// origin cannot have seen it.
			err := ac.retry(ctx, "stage "+describeObjects(batch), unsent, func() error {
				_, err := ac.call(ctx, http.MethodPost, g.endpoint.uri+"/stage", token, req, &resp)
				return err
			})
			if err != nil {
				return made, errors.Wrapf(err, "failed to stage %s", describeObjects(batch))
			}
			if resp.RequestID == "" {
				return made, errors.Errorf("the origin of %s did not identify the stage request it made", batch[0].name)
			}
			made = append(made, ArchiveRequest{
				URL:        g.endpoint.uri + "/stage/" + url.PathEscape(resp.RequestID),
				Capability: resp.Capability,
			})
		}
	}
	return made, nil
}

func describeObjects(objects []archiveObject) string {
	if len(objects) == 1 {
		return objects[0].name
	}
	return objects[0].name + " and others"
}

// Info reports where objects' data is, in the order the objects were given.
func (ac *ArchiveClient) Info(ctx context.Context, objects []string) ([]ArchiveInfo, error) {
	groups, err := ac.group(ctx, objects, nil)
	if err != nil {
		return nil, err
	}
	byName, err := ac.infoOf(ctx, groups)
	if err != nil {
		return nil, err
	}
	out := make([]ArchiveInfo, len(objects))
	for i, name := range objects {
		out[i] = byName[name]
	}
	return out, nil
}

func (ac *ArchiveClient) infoOf(ctx context.Context, groups []*archiveGroup) (map[string]ArchiveInfo, error) {
	out := map[string]ArchiveInfo{}
	for _, g := range groups {
		if g.endpoint == nil {
			for _, o := range g.objects {
				out[o.name] = ArchiveInfo{Object: o.name, Err: ErrNoArchive}
			}
			continue
		}
		token := ""
		if g.dirResp.XPelNsHdr.RequireToken {
			var err error
			if token, err = ac.token(g, config.TokenRead); err != nil {
				return nil, err
			}
		}
		for rest := g.objects; len(rest) > 0; {
			batch := rest[:min(g.endpoint.maxFiles, len(rest))]
			req := archive.PathsRequest{Paths: make([]string, len(batch))}
			for i, o := range batch {
				req.Paths[i] = o.url.Path
			}
			var entries []archive.ArchiveInfoEntry
			// A POST, but one that only reads.
			err := ac.retry(ctx, "look up "+describeObjects(batch), IsRetryable, func() error {
				entries = nil
				_, err := ac.call(ctx, http.MethodPost, g.endpoint.uri+"/archiveinfo", token, req, &entries)
				return err
			})
			if err != nil {
				return nil, errors.Wrapf(err, "failed to look up %s", describeObjects(batch))
			}
			// An origin may answer for fewer than it was asked about.
			if len(entries) == 0 || len(entries) > len(batch) {
				return nil, errors.Errorf("the origin of %s gave %d answers about %d objects", batch[0].name, len(entries), len(batch))
			}
			for i, e := range entries {
				// Answers come in the order of the questions, naming
				// each path as it was asked about.
				if e.Path != "" && e.Path != batch[i].url.Path {
					return nil, errors.Errorf("the origin of %s answered about %s when asked about %s", batch[i].name, e.Path, batch[i].url.Path)
				}
				info := ArchiveInfo{Object: batch[i].name}
				if e.Error != "" {
					info.Err = errors.New(e.Error)
				} else {
					info.Locality, info.Err = archive.LocalityFromTapeREST(e.Locality)
				}
				out[info.Object] = info
			}
			rest = rest[len(entries):]
		}
	}
	return out, nil
}

// archiveEndpointOf returns the endpoint of the origin that holds a location,
// with a token naming the user to it.  Staging tokens are asked for, since
// whoever has staged anything has one.
func (ac *ArchiveClient) archiveEndpointOf(ctx context.Context, location string) (*archiveEndpoint, string, error) {
	groups, err := ac.group(ctx, []string{location}, nil)
	if err != nil {
		return nil, "", err
	}
	g := groups[0]
	if g.endpoint == nil {
		return nil, "", errors.Wrap(ErrNoArchive, location)
	}
	token, err := ac.token(g, config.TokenStage)
	if err != nil {
		return nil, "", errors.Wrapf(err, "failed to get a token for %s", location)
	}
	return g.endpoint, token, nil
}

// Usage reports what the user's pins cost at the origin that holds location,
// a pelican URL, on each of its exports with archival storage.
func (ac *ArchiveClient) Usage(ctx context.Context, location string) (*archive.UsageResponse, error) {
	ep, token, err := ac.archiveEndpointOf(ctx, location)
	if err != nil {
		return nil, err
	}
	var u archive.UsageResponse
	if _, err := ac.call(ctx, http.MethodGet, ep.uri+"/usage", token, nil, &u); err != nil {
		return nil, errors.Wrap(err, "failed to read usage")
	}
	return &u, nil
}

// ListOptions selects requests for ListRequests.
type ListOptions struct {
	// Active, if set, lists only requests that have not (true) or have
	// (false) finished.
	Active *bool
	// Limit is the most requests to list; zero lists all.
	Limit int
}

// ArchiveRequestSummary describes one of the user's stage requests.
type ArchiveRequestSummary struct {
	archive.RequestSummary
	// URL names the request to the other commands.
	URL string `json:"url"`
}

// ListRequests lists the user's stage requests at the origin that holds
// location, newest first.
func (ac *ArchiveClient) ListRequests(ctx context.Context, location string, opts ListOptions) ([]ArchiveRequestSummary, error) {
	ep, token, err := ac.archiveEndpointOf(ctx, location)
	if err != nil {
		return nil, err
	}
	var out []ArchiveRequestSummary
	before := ""
	for {
		q := url.Values{}
		if opts.Active != nil {
			q.Set("active", strconv.FormatBool(*opts.Active))
		}
		if opts.Limit > 0 {
			q.Set("limit", strconv.Itoa(opts.Limit-len(out)))
		}
		if before != "" {
			q.Set("before", before)
		}
		var page archive.RequestList
		if _, err := ac.call(ctx, http.MethodGet, ep.uri+"/requests?"+q.Encode(), token, nil, &page); err != nil {
			return nil, errors.Wrap(err, "failed to list stage requests")
		}
		for _, r := range page.Requests {
			out = append(out, ArchiveRequestSummary{RequestSummary: r, URL: ep.uri + "/stage/" + url.PathEscape(r.ID)})
		}
		if page.Next == "" || len(page.Requests) == 0 || (opts.Limit > 0 && len(out) >= opts.Limit) {
			return out, nil
		}
		before = page.Next
	}
}

// credential is what authorizes managing a request: its own capability or,
// failing that, a token of the user who made it.  That is the token the
// options name if they name one, then one from the user's OAuth credentials
// for a namespace that the request's origin serves, then one the environment
// holds.
func (ac *ArchiveClient) credential(ctx context.Context, req ArchiveRequest) (string, error) {
	if req.Capability != "" {
		return req.Capability, nil
	}
	if !strings.HasPrefix(req.URL, "https://") {
		return "", errors.Errorf("%s is not an https URL, so no token will be sent to it", req.URL)
	}

	// The options are read as for a download, as in ac.token.
	named := ac.te.restrictTokenGenerator(newTokenGenerator(nil, nil, config.TokenRead, true))
	applyTokenOptions(named, nil, false, ac.options)
	if info := named.Token.Load(); info != nil && info.Contents != "" {
		return info.Contents, nil
	}
	if named.TokenLocation == "" && named.mayAcquire() {
		if tg := ac.requestTokenGenerator(ctx, req.URL); tg != nil {
			token, err := tg.Get()
			if err == nil && token != "" {
				return token, nil
			}
			log.Debugf("Archival storage: no token from the user's credentials for %s: %v", req.URL, err)
		}
	}
	for it := newTokenContentIterator(named.TokenLocation, ""); ; {
		token, ok := it.next()
		if !ok {
			return "", errors.New("managing a stage request needs its capability or the token of the user who made it")
		}
		if valid, _ := tokenIsValid(token); valid {
			return token, nil
		}
	}
}

// requestTokenGenerator returns a generator of staging tokens for a namespace
// that the origin of a request serves, chosen from those the user has OAuth
// credentials for, or nil if there is none.  Managing a request with a token
// needs storage.stage on its files, as staging them did.
func (ac *ArchiveClient) requestTokenGenerator(ctx context.Context, reqURL string) *tokenGenerator {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	for uri, tg := range ac.requestTokens {
		if strings.HasPrefix(reqURL, uri+"/") {
			return tg
		}
	}
	for _, ns := range walletNamespaces() {
		pUrl, err := ParseRemoteAsPUrl(ctx, ns)
		if err != nil {
			log.Debugf("Archival storage: cannot look up %s: %v", ns, err)
			continue
		}
		dirResp, err := ac.te.directorInfo(ctx, pUrl, "PROPFIND", "", true)
		if err != nil {
			log.Debugf("Archival storage: cannot look up %s: %v", ns, err)
			continue
		}
		if dirResp.XPelNsHdr.Namespace != pUrl.Path {
			// The credentials are for a namespace no longer in the
			// federation.
			continue
		}
		for _, server := range dirResp.ObjectServers {
			endpoint, err := ac.discoverLocked(ctx, url.URL{Scheme: server.Scheme, Host: server.Host})
			if err != nil || endpoint == nil || !strings.HasPrefix(reqURL, endpoint.uri+"/") {
				continue
			}
			tg := ac.te.restrictTokenGenerator(newTokenGenerator(pUrl, &dirResp, config.TokenStage, true))
			applyTokenOptions(tg, nil, false, ac.options)
			ac.requestTokens[endpoint.uri] = tg
			return tg
		}
	}
	return nil
}

// walletNamespaces returns a pelican URL for each namespace for which the
// user's credential file holds an OAuth client.
func walletNamespaces() []string {
	wallet, err := config.GetCredentialConfigContents()
	if err != nil {
		// Reading the file may have asked for its password, so the
		// error is not logged.
		log.Debugln("Archival storage: cannot read the credential file")
		return nil
	}
	var out []string
	add := func(discovery string, fc *config.FederationCredentials) {
		fed, err := url.Parse(discovery)
		if err != nil || fed.Host == "" || fc == nil {
			return
		}
		for _, entry := range fc.OauthClient {
			// Some entries are for issuers, named by URL.
			if strings.HasPrefix(entry.Prefix, "/") {
				out = append(out, (&url.URL{Scheme: pelican_url.PelicanScheme, Host: fed.Host, Path: entry.Prefix}).String())
			}
		}
	}
	add(param.Federation_DiscoveryUrl.GetString(), &wallet.OSDF)
	for discovery, fc := range wallet.Federation {
		add(discovery, fc)
	}
	return out
}

// Status reads a stage request.  Like the other calls that change nothing, or
// that change nothing more when made again, it tries again through lost
// connections and restarts of the origin, as Follow does.
func (ac *ArchiveClient) Status(ctx context.Context, req ArchiveRequest) (st *archive.StageStatus, err error) {
	err = ac.retry(ctx, "read the stage request", IsRetryable, func() error {
		st, err = ac.status(ctx, req)
		return err
	})
	return st, err
}

// status is Status, trying once.
func (ac *ArchiveClient) status(ctx context.Context, req ArchiveRequest) (*archive.StageStatus, error) {
	cred, err := ac.credential(ctx, req)
	if err != nil {
		return nil, err
	}
	st := &archive.StageStatus{}
	if _, err := ac.call(ctx, http.MethodGet, req.URL, cred, nil, st); err != nil {
		return nil, errors.Wrap(err, "failed to read the stage request")
	}
	return st, nil
}

// retry calls try until it succeeds or fails in a way that mayRetry says
// trying again would not mend, waiting between tries as Follow waits between
// connections, and giving up once it has failed for ac.callGiveUp.  It says so, once, when it first tries again: an origin that
// is down would otherwise leave the caller waiting with no word why.
func (ac *ArchiveClient) retry(ctx context.Context, what string, mayRetry func(error) bool, try func() error) error {
	delay := ac.reconnectDelay
	start := time.Now()
	for tries := 1; ; tries++ {
		err := try()
		switch {
		case err == nil, ctx.Err() != nil, !mayRetry(err):
			return err
		case time.Since(start) > ac.callGiveUp:
			return errors.Wrapf(err, "gave up trying to %s", what)
		case tries == 1:
			log.Warningf("Archival storage: failed to %s; trying again for up to %s: %v", what, ac.callGiveUp, err)
		default:
			log.Debugf("Archival storage: trying again in %s to %s: %v", delay, what, err)
		}
		if serr := sleep(ctx, delay); serr != nil {
			return fmt.Errorf("%w; the last try to %s failed: %w", serr, what, err)
		}
		delay = min(2*delay, maxReconnectDelay)
	}
}

// unsent reports whether a call that failed cannot have reached the origin,
// so that even a call that must not be made twice may be made again: it
// failed to find or connect to the origin.  Anything later, even a dropped
// connection, may have come after the origin acted on it.
func unsent(err error) bool {
	return IsRetryable(err) && (isDialError(err) || isDNSError(err))
}

// Cancel stops staging the files of a request with the given federation paths,
// or with none, all of them.  Files already staged are left online.
func (ac *ArchiveClient) Cancel(ctx context.Context, req ArchiveRequest, paths []string) error {
	return ac.endFiles(ctx, req, req.URL+"/cancel", paths, "cancel")
}

// Release says that files of a request, named as for Cancel, are no longer
// needed online.  It cancels those not yet staged.
func (ac *ArchiveClient) Release(ctx context.Context, req ArchiveRequest, paths []string) error {
	i := strings.LastIndex(req.URL, "/stage/")
	if i < 0 {
		return errors.Errorf("%s is not the URL of a stage request", req.URL)
	}
	return ac.endFiles(ctx, req, req.URL[:i]+"/release/"+req.URL[i+len("/stage/"):], paths, "release")
}

func (ac *ArchiveClient) endFiles(ctx context.Context, req ArchiveRequest, where string, paths []string, verb string) error {
	cred, err := ac.credential(ctx, req)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		st, err := ac.Status(ctx, req)
		if err != nil {
			return err
		}
		for _, f := range st.Files {
			paths = append(paths, f.Path)
		}
	}
	// Ending files that have ended already changes nothing.
	err = ac.retry(ctx, verb+" files of the stage request", IsRetryable, func() error {
		_, err := ac.call(ctx, http.MethodPost, where, cred, archive.PathsRequest{Paths: paths}, nil)
		return err
	})
	return errors.Wrapf(err, "failed to %s files of the stage request", verb)
}

// Delete ends a request: what it has not staged is cancelled, what it has is
// released, and the origin forgets it.
func (ac *ArchiveClient) Delete(ctx context.Context, req ArchiveRequest) error {
	cred, err := ac.credential(ctx, req)
	if err != nil {
		return err
	}
	tried := false
	err = ac.retry(ctx, "delete the stage request", IsRetryable, func() error {
		status, err := ac.call(ctx, http.MethodDelete, req.URL, cred, nil, nil)
		if status == http.StatusNotFound && tried {
			// An earlier try deleted it, but its answer was lost.
			return nil
		}
		tried = true
		return err
	})
	return errors.Wrap(err, "failed to delete the stage request")
}

// call makes one request of the Tape REST API.  It returns the status of the
// answer, if there was one, and an error unless the answer was a success.
func (ac *ArchiveClient) call(ctx context.Context, method, where, credential string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(encoded)
	}
	resp, err := ac.send(ctx, method, where, credential, body, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, archiveError(resp)
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return resp.StatusCode, errors.Wrapf(err, "the answer from %s is not what the staging API promises", resp.Request.URL.Host)
	}
	return resp.StatusCode, nil
}

func (ac *ArchiveClient) send(ctx context.Context, method, where, credential string, body io.Reader, header map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, where, body)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		// Not worth trying, then or ever.
		return nil, errors.Errorf("%s is not an http or https URL", where)
	}
	if credential != "" && req.URL.Scheme != "https" {
		return nil, errors.Errorf("%s is not an https URL, so no credential will be sent to it", where)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	project, _ := searchJobAd(attrProjectName)
	req.Header.Set("User-Agent", getUserAgent(project))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	log.Debugf("Archival storage: %s %s", method, where)
	resp, err := ac.http.Do(req)
	if err != nil {
		return nil, archiveTransportError(err, where)
	}
	return resp, nil
}

// archiveTransportError classifies a call that got no answer as the download
// path classifies a GET that got none, so that IsRetryable, and the exit
// codes of the commands, treat it the same way.  A call the caller called off
// is left as it is: trying it again would be wrong.
func archiveTransportError(err error, where string) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	if isTLSCertificateValidationError(err) {
		// The origin's certificate will not be any better next time.
		return error_codes.NewSpecificationError(err)
	}
	if isContextDeadlineError(err) || isDNSError(err) || isTLSError(err) || isDialError(err) {
		err = &ConnectionSetupError{URL: where, Err: err}
	}
	wrapped, _, _ := wrapDownloadError(err, where, "", "")
	return wrapped
}

// archiveError describes an unsuccessful answer, classified by its status as
// the download path classifies one, so that IsRetryable says whether to try
// again.  Every error it returns carries a PelicanError.
func archiveError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodySize))
	text := http.StatusText(resp.StatusCode)
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == archive.ProblemContentType {
		var p archive.Problem
		if json.Unmarshal(body, &p) == nil && p.Title != "" {
			text = p.Title
			if p.Detail != "" {
				text += ": " + p.Detail
			}
		}
	}
	err := errors.Errorf("%s answered %d: %s", resp.Request.URL.Host, resp.StatusCode, text)
	switch resp.StatusCode {
	case http.StatusNotFound:
		// A missing stage request or, from an origin without the
		// endpoint, a missing endpoint; not a missing object.
		return error_codes.NewSpecificationError(err)
	case http.StatusTooManyRequests:
		// The user's own requests, not an overloaded cache.
		return error_codes.NewTransferError(err)
	case http.StatusRequestTimeout:
		// The origin gave up waiting for the request, as it may while
		// busy; the download path never sees one.
		return error_codes.NewTransfer_TimedOutError(err)
	}
	return wrapErrorByStatusCode(resp.StatusCode, err)
}
