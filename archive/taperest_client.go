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

package archive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// A client of the WLCG Tape REST API, version 1, with Pelican's additions
// where the server offers them.  It is transport-agnostic: it takes an
// *http.Client, so it works over HTTPS to a tape site and over a storage
// plugin's Unix socket alike.

// TapeRESTCredential returns the bearer token to send with a call, or the
// empty string to send none.  It is called for every request, so a
// credential that is refreshed now and then is picked up as it changes.
type TapeRESTCredential func(ctx context.Context) (string, error)

// StaticCredential is a credential that never changes.
func StaticCredential(token string) TapeRESTCredential {
	return func(context.Context) (string, error) { return token, nil }
}

// TapeRESTOptions tunes a TapeRESTClient.  Zero values take the defaults
// noted.
type TapeRESTOptions struct {
	// UserAgent, if set, is sent with every request.
	UserAgent string
	// WrapError, if set, replaces every error that reports an unsuccessful
	// answer, so that a caller can classify it in its own terms.
	WrapError func(*TapeRESTError) error
	// WrapCallError, if set, replaces every error of a request that got
	// no answer, given the URL it was sent to, as WrapError does for
	// answers.
	WrapCallError func(err error, where string) error
	// Retryable reports whether a call that failed is worth repeating
	// while Follow waits.  The default retries answers of 408, 429 and
	// 5xx, and calls the server never answered; not a request that could
	// not be made, a credential that could not be had, or an answer that
	// makes no sense.
	Retryable func(error) bool
	// ReconnectDelay is the first wait before reconnecting an event
	// stream (1s), doubling to MaxReconnectDelay (1m).
	ReconnectDelay, MaxReconnectDelay time.Duration
	// IdleTimeout is how long an event stream may be silent before it is
	// taken to be dead (1m).  Pelican sends a keepalive every 15 seconds.
	IdleTimeout time.Duration
	// PollInterval is how often Follow asks a server that offers no
	// events (30s).
	PollInterval time.Duration
	// GiveUp is how long Follow keeps trying a server that does not
	// answer (30m).  Staging takes hours, so a restart of the server
	// should not end the wait.
	GiveUp time.Duration
	// MaxEventSize bounds one event (64 MiB).  The largest is the
	// snapshot of a request that names every object it may.
	MaxEventSize int
	// MaxAnswerSize bounds the body of a successful answer (64 MiB), the
	// largest being the status of, or archive information for, as many
	// files as a request may name.
	MaxAnswerSize int
}

func (o TapeRESTOptions) withDefaults() TapeRESTOptions {
	if o.ReconnectDelay <= 0 {
		o.ReconnectDelay = time.Second
	}
	if o.MaxReconnectDelay <= 0 {
		o.MaxReconnectDelay = time.Minute
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = time.Minute
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 30 * time.Second
	}
	if o.GiveUp <= 0 {
		o.GiveUp = 30 * time.Minute
	}
	if o.MaxEventSize <= 0 {
		o.MaxEventSize = 64 << 20
	}
	if o.MaxAnswerSize <= 0 {
		o.MaxAnswerSize = 64 << 20
	}
	if o.Retryable == nil {
		o.Retryable = defaultRetryable
	}
	return o
}

// maxProblemSize bounds how much of an error's body is read.
const maxProblemSize = 64 << 10

// TapeRESTError is an unsuccessful answer from a Tape REST server.
type TapeRESTError struct {
	// Host is the server that answered.
	Host string
	// Status is the answer's HTTP status.
	Status int
	// Problem is the RFC 7807 problem document the server sent, if any.
	// Without one, Title is the status's name.
	Problem Problem
}

func (e *TapeRESTError) Error() string {
	text := e.Problem.Title
	if text == "" {
		text = http.StatusText(e.Status)
	}
	if e.Problem.Detail != "" {
		text += ": " + e.Problem.Detail
	}
	return fmt.Sprintf("%s answered %d: %s", e.Host, e.Status, text)
}

var (
	// ErrBadEvents reports an event stream that makes no sense.
	// Reconnecting would only bring the same, so Follow gives up.
	ErrBadEvents = errors.New("the server sent events this client cannot use")
	// ErrNoCredential reports that the credential could not be had, so no
	// request was sent.  Follow gives up on it too.
	ErrNoCredential = errors.New("no credential")
)

// defaultRetryable reports whether a call that failed might succeed later:
// the server could not be reached, broke off, or said to try again, as it
// does while restarting.
func defaultRetryable(err error) bool {
	var te *TapeRESTError
	if errors.As(err, &te) {
		return te.Status == http.StatusRequestTimeout || te.Status == http.StatusTooManyRequests || te.Status >= 500
	}
	// Not answered.  A request that could not even be made never will be.
	var urlErr *url.Error
	return errors.As(err, &urlErr) && urlErr.Op != "parse"
}

// TapeRESTClient makes requests of one Tape REST endpoint.  It is safe for
// concurrent use.
type TapeRESTClient struct {
	http *http.Client
	uri  string
	cred TapeRESTCredential
	opts TapeRESTOptions
}

// NewTapeRESTClient returns a client of the endpoint at uri, such as
// "https://tape.example.org:3880/api/v1/tape", sending requests through hc
// with the credential cred, which may be nil.  The transport is hc's own:
// give it one that dials a Unix socket to reach a storage plugin.
func NewTapeRESTClient(hc *http.Client, uri string, cred TapeRESTCredential, opts TapeRESTOptions) *TapeRESTClient {
	if hc == nil {
		hc = http.DefaultClient
	}
	if cred == nil {
		cred = StaticCredential("")
	}
	return &TapeRESTClient{http: hc, uri: strings.TrimSuffix(uri, "/"), cred: cred, opts: opts.withDefaults()}
}

// Endpoint returns the URI of the endpoint, without a trailing slash.
func (c *TapeRESTClient) Endpoint() string { return c.uri }

// WithCredential returns a client of the same endpoint that presents
// another credential, such as a stage request's capability.
func (c *TapeRESTClient) WithCredential(cred TapeRESTCredential) *TapeRESTClient {
	return NewTapeRESTClient(c.http, c.uri, cred, c.opts)
}

// RequestURL is the URL of a stage request, which names it to clients.
func (c *TapeRESTClient) RequestURL(id string) string {
	return c.uri + "/stage/" + url.PathEscape(id)
}

// SplitRequestURL splits the URL of a stage request into its endpoint and
// its ID; see RequestURL.
func SplitRequestURL(requestURL string) (endpoint, id string, err error) {
	i := strings.LastIndex(requestURL, "/stage/")
	if i < 0 {
		return "", "", fmt.Errorf("%s is not the URL of a stage request", requestURL)
	}
	id, err = url.PathUnescape(requestURL[i+len("/stage/"):])
	if err != nil || id == "" || strings.Contains(id, "/") {
		return "", "", fmt.Errorf("%s is not the URL of a stage request", requestURL)
	}
	return requestURL[:i], id, nil
}

// Stage submits a stage request.  The answer's RequestID is never empty.
func (c *TapeRESTClient) Stage(ctx context.Context, req StageRequest) (*StageResponse, error) {
	var resp StageResponse
	if _, err := c.call(ctx, http.MethodPost, c.uri+"/stage", req, &resp); err != nil {
		return nil, err
	}
	if resp.RequestID == "" {
		return nil, fmt.Errorf("%s did not identify the stage request it made", hostOf(c.uri))
	}
	return &resp, nil
}

// Status reads a stage request.  A server that reports a file's progress
// with the specification's onDisk flag in place of its state has it
// translated: a file on disk is COMPLETED, one that is not is FAILED if it
// has an error and STARTED otherwise.
func (c *TapeRESTClient) Status(ctx context.Context, id string) (*StageStatus, error) {
	var st StageStatus
	if _, err := c.call(ctx, http.MethodGet, c.RequestURL(id), nil, &st); err != nil {
		return nil, err
	}
	for i := range st.Files {
		normalizeFileState(&st.Files[i])
	}
	return &st, nil
}

func normalizeFileState(f *StageFileStatus) {
	if f.State != "" || f.OnDisk == nil {
		return
	}
	switch {
	case *f.OnDisk:
		f.State = StateCompleted
	case f.Error != "":
		f.State = StateFailed
	default:
		f.State = StateStarted
	}
}

// Cancel stops staging some files of a request.  Every path must belong to
// the request, or the server refuses the whole call.
func (c *TapeRESTClient) Cancel(ctx context.Context, id string, paths []string) error {
	_, err := c.call(ctx, http.MethodPost, c.RequestURL(id)+"/cancel", PathsRequest{Paths: paths}, nil)
	return err
}

// Release says that staged files of a request are no longer needed online.
// Every path must belong to the request, as for Cancel.
func (c *TapeRESTClient) Release(ctx context.Context, id string, paths []string) error {
	_, err := c.call(ctx, http.MethodPost, c.uri+"/release/"+url.PathEscape(id), PathsRequest{Paths: paths}, nil)
	return err
}

// Delete ends a request: the server cancels what it has not staged and
// forgets it.
func (c *TapeRESTClient) Delete(ctx context.Context, id string) error {
	_, err := c.call(ctx, http.MethodDelete, c.RequestURL(id), nil, nil)
	return err
}

// ArchiveInfo asks where objects' data is.  The server may answer for only
// the first few paths, so the answer may be shorter than paths, but never
// longer and never empty when paths is not.
func (c *TapeRESTClient) ArchiveInfo(ctx context.Context, paths []string) ([]ArchiveInfoEntry, error) {
	var entries []ArchiveInfoEntry
	if _, err := c.call(ctx, http.MethodPost, c.uri+"/archiveinfo", PathsRequest{Paths: paths}, &entries); err != nil {
		return nil, err
	}
	if len(paths) > 0 && (len(entries) == 0 || len(entries) > len(paths)) {
		return nil, fmt.Errorf("%s gave %d answers about %d objects", hostOf(c.uri), len(entries), len(paths))
	}
	return entries, nil
}

// ArchiveInfoByPath is ArchiveInfo with each answer keyed by the path it
// answers for, as MatchPaths pairs them.  A path the server did not answer
// for is missing.
func (c *TapeRESTClient) ArchiveInfoByPath(ctx context.Context, paths []string) (map[string]ArchiveInfoEntry, error) {
	entries, err := c.ArchiveInfo(ctx, paths)
	if err != nil {
		return nil, err
	}
	answered := make([]string, len(entries))
	for i, e := range entries {
		answered[i] = e.Path
	}
	out := make(map[string]ArchiveInfoEntry, len(entries))
	for i, at := range MatchPaths(paths, answered) {
		if at >= 0 {
			out[paths[at]] = entries[i]
		}
	}
	return out, nil
}

// MatchPaths pairs the paths in a server's answers with the paths it was
// asked about.  For each answered path, it returns the index in asked of
// the path it answers for, or -1 if it answers for none.
//
// Servers answer in an order of their own (dCache's comes from a hash map),
// so answers are paired by their paths, compared once cleaned.  Some servers
// echo paths in a form of their own, such as below a root of theirs: the
// answers that name no path asked about are paired, in order, with the
// paths that no answer names.
func MatchPaths(asked, answered []string) []int {
	out := make([]int, len(answered))
	taken := make([]bool, len(asked))
	byPath := make(map[string][]int, len(asked))
	for i, p := range asked {
		k := path.Clean("/" + p)
		byPath[k] = append(byPath[k], i)
	}
	var strays []int
	for j, p := range answered {
		k := path.Clean("/" + p)
		if at := byPath[k]; len(at) > 0 {
			out[j], taken[at[0]] = at[0], true
			byPath[k] = at[1:]
		} else {
			out[j] = -1
			strays = append(strays, j)
		}
	}
	next := 0
	for _, j := range strays {
		for next < len(asked) && taken[next] {
			next++
		}
		if next == len(asked) {
			break
		}
		out[j], taken[next] = next, true
	}
	return out
}

// Usage reports what the caller's pins cost, from a Pelican server.
func (c *TapeRESTClient) Usage(ctx context.Context) (*UsageResponse, error) {
	var u UsageResponse
	if _, err := c.call(ctx, http.MethodGet, c.uri+"/usage", nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// Requests lists a page of the caller's stage requests, newest first, from a
// Pelican server.  query may hold active, limit and before.
func (c *TapeRESTClient) Requests(ctx context.Context, query url.Values) (*RequestList, error) {
	where := c.uri + "/requests"
	if len(query) > 0 {
		where += "?" + query.Encode()
	}
	var page RequestList
	if _, err := c.call(ctx, http.MethodGet, where, nil, &page); err != nil {
		return nil, err
	}
	return &page, nil
}

// TapeRESTEndpoint is what a server's discovery document says of its
// version 1 endpoint.
type TapeRESTEndpoint struct {
	// URI is the endpoint, without a trailing slash.
	URI string
	// Sitename keys the server's entry in targetedMetadata.
	Sitename string
	// MaxFilesPerRequest is the most files one request may name, when the
	// server says (Pelican's metadata does); otherwise zero.
	MaxFilesPerRequest int
	// Events is true when the server offers Pelican's event streams.
	Events bool
	// Capabilities is true when the server answers a stage request with a
	// Pelican capability.
	Capabilities bool
}

var (
	// ErrNoTapeREST reports a server that publishes no discovery document.
	ErrNoTapeREST = errors.New("the server offers no Tape REST API")
	// ErrNoTapeRESTVersion reports a server that offers only versions of
	// the API that this client does not know.
	ErrNoTapeRESTVersion = errors.New("the server offers no version of the Tape REST API that this client knows")
	// ErrBadTapeRESTEndpoint reports a server that published an endpoint
	// that cannot be used.
	ErrBadTapeRESTEndpoint = errors.New("the server published an unusable Tape REST endpoint")
)

// TapeRESTDiscoveryURL is where the server at base publishes its discovery
// document: at the root of its host, whatever base's path.
func TapeRESTDiscoveryURL(base *url.URL) string {
	u := url.URL{Scheme: base.Scheme, Host: base.Host, Path: TapeRESTDiscoveryPath}
	return u.String()
}

// DiscoverTapeREST reads the discovery document at discoveryURL (see
// TapeRESTDiscoveryURL) and returns its version 1 endpoint.  Its errors are
// ErrNoTapeREST when there is no document, ErrNoTapeRESTVersion or
// ErrBadTapeRESTEndpoint when the document offers nothing usable, and
// otherwise as for any call.
//
// A relative endpoint URI is taken relative to the document.  An absolute
// one must use https or the document's own scheme, so that a server reached
// over TLS cannot send the client's credential elsewhere in the clear.
func DiscoverTapeREST(ctx context.Context, hc *http.Client, discoveryURL string, cred TapeRESTCredential, opts TapeRESTOptions) (*TapeRESTEndpoint, error) {
	where, err := url.Parse(discoveryURL)
	if err != nil {
		return nil, err
	}
	c := NewTapeRESTClient(hc, "", cred, opts)
	var doc TapeRESTDiscovery
	status, err := c.call(ctx, http.MethodGet, discoveryURL, nil, &doc)
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("%w at %s", ErrNoTapeREST, where.Host)
	}
	if err != nil {
		return nil, err
	}
	return doc.V1Endpoint(where)
}

// V1Endpoint returns the document's version 1 endpoint, resolved against
// the URL the document came from; see DiscoverTapeREST.
func (d *TapeRESTDiscovery) V1Endpoint(from *url.URL) (*TapeRESTEndpoint, error) {
	for _, e := range d.Endpoints {
		if e.Version != "v1" {
			continue
		}
		ref, err := url.Parse(e.URI)
		if err != nil {
			return nil, fmt.Errorf("%w at %s: %v", ErrBadTapeRESTEndpoint, from.Host, err)
		}
		uri := from.ResolveReference(ref)
		if uri.Host == "" || (uri.Scheme != "https" && uri.Scheme != from.Scheme) {
			return nil, fmt.Errorf("%w at %s: %q", ErrBadTapeRESTEndpoint, from.Host, e.URI)
		}
		ep := &TapeRESTEndpoint{URI: strings.TrimSuffix(uri.String(), "/"), Sitename: d.Sitename}
		if md, ok := e.Metadata["pelican"].(map[string]any); ok {
			if n, ok := md["maxFilesPerRequest"].(float64); ok && n >= 1 {
				ep.MaxFilesPerRequest = int(n)
			}
			ep.Events, _ = md["events"].(bool)
			ep.Capabilities, _ = md["capabilities"].(bool)
		}
		return ep, nil
	}
	return nil, fmt.Errorf("%w at %s", ErrNoTapeRESTVersion, from.Host)
}

// call makes one request of the API.  It returns the status of the answer,
// if there was one, and an error unless the answer was a success.
func (c *TapeRESTClient) call(ctx context.Context, method, where string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(encoded)
	}
	resp, err := c.send(ctx, method, where, body, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, c.responseError(resp)
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	limited := &io.LimitedReader{R: resp.Body, N: int64(c.opts.MaxAnswerSize) + 1}
	err = json.NewDecoder(limited).Decode(out)
	if limited.N <= 0 {
		return resp.StatusCode, fmt.Errorf("the answer from %s is larger than %d bytes", resp.Request.URL.Host, c.opts.MaxAnswerSize)
	}
	if err != nil {
		return resp.StatusCode, fmt.Errorf("the answer from %s is not what the Tape REST API promises: %w", resp.Request.URL.Host, err)
	}
	return resp.StatusCode, nil
}

func (c *TapeRESTClient) send(ctx context.Context, method, where string, body io.Reader, header map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, where, body)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		// Not worth trying, then or ever.
		return nil, fmt.Errorf("%s is not an http or https URL", where)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	credential, err := c.cred(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w for %s: %w", ErrNoCredential, req.URL.Host, err)
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	if c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	log.Debugf("Tape REST: %s %s", method, where)
	resp, err := c.http.Do(req)
	if err != nil && c.opts.WrapCallError != nil {
		return nil, c.opts.WrapCallError(err, where)
	}
	return resp, err
}

// responseError describes an unsuccessful answer.
func (c *TapeRESTClient) responseError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProblemSize))
	e := &TapeRESTError{Host: resp.Request.URL.Host, Status: resp.StatusCode}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == ProblemContentType || mt == "application/json" {
		var p Problem
		if json.Unmarshal(body, &p) == nil && p.Title != "" {
			e.Problem = p
		}
	}
	if e.Problem.Title == "" && resp.Header.Get("Title") != "" {
		// dCache puts some problems in headers rather than the body.
		e.Problem = Problem{Title: resp.Header.Get("Title"), Detail: resp.Header.Get("Detail"), Status: resp.StatusCode}
	}
	if c.opts.WrapError != nil {
		return c.opts.WrapError(e)
	}
	return e
}

func hostOf(uri string) string {
	if u, err := url.Parse(uri); err == nil && u.Host != "" {
		return u.Host
	}
	return uri
}

// Follow waits until no file of a stage request will change further, and
// returns its final status.  It calls changed, if that is not nil, when it
// first learns the request's state and at each change; the status it passes
// is valid only during the call.
//
// It follows the request's event stream where the server offers one, and
// otherwise polls.  It rides out lost connections and restarts of the
// server for up to the GiveUp option.
func (c *TapeRESTClient) Follow(ctx context.Context, id string, changed func(*StageStatus)) (*StageStatus, error) {
	if changed == nil {
		changed = func(*StageStatus) {}
	}
	s := &eventStream{c: c, url: c.RequestURL(id) + "/events", changed: changed}
	delay := c.opts.ReconnectDelay
	lastHeard := time.Now()
	for {
		heard, status, err := s.read(ctx)
		if s.complete {
			return s.status, nil
		}
		if ctx.Err() != nil {
			return s.status, ctx.Err()
		}
		switch {
		case errors.Is(err, ErrBadEvents), errors.Is(err, ErrNoCredential):
			// Connecting again would only bring the same.
			return s.status, err
		case heard:
			delay = c.opts.ReconnectDelay
			lastHeard = time.Now()
		case s.status == nil && (status == http.StatusNotFound || status == http.StatusMethodNotAllowed):
			// Either there is no such request, or the server does not
			// offer events.  Asking for the request's status tells which.
			return c.poll(ctx, id, changed)
		case status == http.StatusTooManyRequests || status == http.StatusNoContent:
			// The request has as many watchers as it may, or has no
			// more events to send; either way, its status says the rest.
			return c.poll(ctx, id, changed)
		case status != http.StatusOK && !c.opts.Retryable(err):
			// A stream that was answered with http.StatusOK broke off.
			return s.status, fmt.Errorf("failed to follow the stage request: %w", err)
		case time.Since(lastHeard) > c.opts.GiveUp:
			return s.status, fmt.Errorf("gave up following the stage request: %w", err)
		}
		log.Debugf("Tape REST: reconnecting to the events of %s in %s: %v", s.url, delay, err)
		if err := sleep(ctx, delay); err != nil {
			return s.status, err
		}
		delay = min(2*delay, c.opts.MaxReconnectDelay)
	}
}

// poll is Follow for a server that does not offer events.  Like Follow, it
// rides out lost connections and restarts of the server, trying again sooner
// than it would poll, until it has heard nothing for the GiveUp option.
func (c *TapeRESTClient) poll(ctx context.Context, id string, changed func(*StageStatus)) (*StageStatus, error) {
	var last []FileState
	lastHeard := time.Now()
	delay := c.opts.ReconnectDelay
	for first := true; ; {
		st, err := c.Status(ctx, id)
		wait := c.opts.PollInterval
		switch {
		case err == nil:
			lastHeard = time.Now()
			delay = c.opts.ReconnectDelay
			states := make([]FileState, len(st.Files))
			waiting := 0
			for i, f := range st.Files {
				states[i] = f.State
				if !f.State.Terminal() {
					waiting++
				}
			}
			if first || !equalStates(states, last) {
				changed(st)
				last = states
				first = false
			}
			if waiting == 0 {
				return st, nil
			}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !c.opts.Retryable(err):
			return nil, err
		case time.Since(lastHeard) > c.opts.GiveUp:
			return nil, fmt.Errorf("gave up following the stage request: %w", err)
		default:
			log.Debugf("Tape REST: asking again about %s in %s: %v", c.RequestURL(id), delay, err)
			wait = min(delay, wait)
			delay = min(2*delay, c.opts.MaxReconnectDelay)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func equalStates(a, b []FileState) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// eventStream reads a stage request's events, over as many connections as it
// takes, and keeps the request's state up to date with them.
type eventStream struct {
	c       *TapeRESTClient
	url     string
	changed func(*StageStatus)

	status   *StageStatus
	index    map[string]int // of each path in status.Files
	lastID   string
	complete bool
}

// read connects and reads events until the stream ends.  heard is true if any
// of the stream arrived, and otherwise status is the server's answer, if any.
func (s *eventStream) read(ctx context.Context) (heard bool, status int, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	header := map[string]string{"Accept": "text/event-stream"}
	if s.lastID != "" {
		header["Last-Event-ID"] = s.lastID
	}
	resp, err := s.c.send(ctx, http.MethodGet, s.url, nil, header)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, resp.StatusCode, s.c.responseError(resp)
	}

	// The server sends a comment now and then when it has nothing else to
	// say, so silence means the connection is dead.
	idle := time.AfterFunc(s.c.opts.IdleTimeout, cancel)
	defer idle.Stop()

	r := bufio.NewReader(resp.Body)
	var event, id string
	var data strings.Builder
	for {
		line, err := readLine(r, s.c.opts.MaxEventSize-data.Len())
		if err != nil {
			return heard, resp.StatusCode, err
		}
		heard = true
		idle.Reset(s.c.opts.IdleTimeout)
		if line == "" {
			if data.Len() > 0 {
				if err := s.apply(event, data.String()); err != nil {
					return true, resp.StatusCode, err
				}
				if id != "" {
					s.lastID = id
				}
				if s.complete {
					return true, resp.StatusCode, nil
				}
			}
			event, id = "", ""
			data.Reset()
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event = value
		case "id":
			id = value
		case "data":
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(value)
		}
	}
}

// readLine reads a line of at most limit bytes, without its ending.
func readLine(r *bufio.Reader, limit int) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > limit {
			return "", fmt.Errorf("%w: an event is too large", ErrBadEvents)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		return strings.TrimRight(string(line), "\r\n"), nil
	}
}

// apply brings the request's state up to date with an event.
func (s *eventStream) apply(event, data string) error {
	switch event {
	case EventSnapshot:
		var st StageStatus
		if err := json.Unmarshal([]byte(data), &st); err != nil {
			return fmt.Errorf("%w: %v", ErrBadEvents, err)
		}
		for i := range st.Files {
			normalizeFileState(&st.Files[i])
		}
		s.status = &st
		s.index = make(map[string]int, len(st.Files))
		for i, f := range st.Files {
			s.index[f.Path] = i
		}
		s.changed(s.status)
	case EventFile:
		var f StageFileStatus
		if err := json.Unmarshal([]byte(data), &f); err != nil {
			return fmt.Errorf("%w: %v", ErrBadEvents, err)
		}
		normalizeFileState(&f)
		if i, ok := s.index[f.Path]; ok {
			s.status.Files[i] = f
			s.changed(s.status)
		}
	case EventComplete:
		var c StageComplete
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return fmt.Errorf("%w: %v", ErrBadEvents, err)
		}
		if s.status == nil {
			return fmt.Errorf("%w: it ended a request it had not described", ErrBadEvents)
		}
		s.status.CompletedAt = &c.CompletedAt
		s.complete = true
	}
	return nil
}
