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

package origin_archive

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// APIPath is where the Tape REST endpoint is served.
const APIPath = "/api/v1.0/archive"

const (
	// maxRequestBody bounds the JSON a client may send: enough for the
	// largest stage request an export allows with long paths and some
	// metadata.
	maxRequestBody = 64 << 20
	// maxInfoBody is the same for archive info, which takes only paths, and
	// takes them from anyone.
	maxInfoBody = 16 << 20
)

// Authorizer answers the service's questions about bearer tokens, using the
// origin's own token validation.
type Authorizer interface {
	// Identity returns the issuer and subject of a token this origin
	// accepts.
	Identity(token string) (issuer, subject string, ok bool)
	// Allowed reports whether a token, which may be empty, grants scope on
	// a federation path.  Public reads count, for storage.read.
	Allowed(token string, scope token_scopes.TokenScope, fedPath string) bool
}

// ServiceOptions configures a Service.
type ServiceOptions struct {
	// Sitename names the endpoint in discovery, and selects the entry of a
	// file's targetedMetadata meant for it.
	Sitename string
	// EndpointURL is the absolute URL of APIPath, as clients reach it.
	EndpointURL string
	Authorizer  Authorizer
	Config      Config
	// KeepAlive is how often a response that is waiting for something to
	// report sends a sign of life; zero takes the default.
	KeepAlive time.Duration
}

// defaultKeepAlive is short enough that proxies, which commonly drop a
// connection idle for 30 to 60 seconds, leave a waiting one alone.
const defaultKeepAlive = 15 * time.Second

// Service is the origin's archive service: the engine and the API in front of
// it.
type Service struct {
	engine *Engine
	db     *gorm.DB
	opts   ServiceOptions

	cancel context.CancelFunc
	// done is closed when the service stops, which ends event streams and
	// waiting reads.
	done <-chan struct{}
	wg   sync.WaitGroup

	readers readers
}

// NewService returns a service over the given exports, which it does not yet
// run.
func NewService(db *gorm.DB, exports []*Export, opts ServiceOptions) *Service {
	if opts.KeepAlive <= 0 {
		opts.KeepAlive = defaultKeepAlive
	}
	return &Service{
		engine: NewEngine(db, exports, opts.Config),
		db:     db,
		opts:   opts,
	}
}

// Start runs the engine until Stop.
func (s *Service) Start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.done = ctx.Done()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.engine.Run(ctx)
	}()
}

// Stop ends the engine and waits for it.
func (s *Service) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

// RegisterRoutes adds discovery and the Tape REST API to an engine.
func (s *Service) RegisterRoutes(r gin.IRouter) {
	r.GET(archive.TapeRESTDiscoveryPath, s.discovery)
	g := r.Group(APIPath)
	g.POST("/stage", s.stage)
	g.GET("/stage/:id", s.stageStatus)
	g.GET("/stage/:id/events", s.stageEvents)
	g.POST("/stage/:id/cancel", s.stageCancel)
	g.DELETE("/stage/:id", s.stageDelete)
	g.POST("/release/:id", s.release)
	g.POST("/archiveinfo", s.archiveInfo)
}

// requestURL is the URL of a stage request.
func (s *Service) requestURL(id string) string {
	return strings.TrimSuffix(s.opts.EndpointURL, "/") + "/stage/" + id
}

func (s *Service) discovery(c *gin.Context) {
	maxFiles := s.engine.maxFiles()
	c.JSON(http.StatusOK, archive.TapeRESTDiscovery{
		Sitename:    s.opts.Sitename,
		Description: "Pelican origin archive endpoint",
		Endpoints: []archive.TapeRESTDiscoveryEndpoint{{
			URI:     s.opts.EndpointURL,
			Version: "v1",
			Metadata: map[string]any{"pelican": map[string]any{
				"maxFilesPerRequest": maxFiles,
				"capabilities":       true,
				"events":             true,
			}},
		}},
	})
}

func problem(c *gin.Context, status int, title, detail string) {
	archive.WriteProblem(c.Writer, archive.Problem{Title: title, Status: status, Detail: detail})
}

// fail answers with the problem an error describes.
func fail(c *gin.Context, err error) {
	var re *RequestError
	if errors.As(err, &re) {
		archive.WriteProblem(c.Writer, re.Problem())
		return
	}
	log.Errorf("Archive API: %s %s: %v", c.Request.Method, c.Request.URL.Path, err)
	problem(c, http.StatusInternalServerError, "Internal error", "")
}

func bearer(c *gin.Context) string {
	t, _ := token.CutBearerPrefix(strings.TrimSpace(c.GetHeader("Authorization")))
	return strings.TrimSpace(t)
}

func readJSON(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	dec := json.NewDecoder(c.Request.Body)
	if err := dec.Decode(v); err != nil {
		problem(c, http.StatusBadRequest, "Bad request", "the body is not valid JSON of the expected shape: "+err.Error())
		return false
	}
	return true
}

// lookupUser finds the user a token's identity is linked to, creating it if
// create is true.  It returns "" when there is none.
func (s *Service) lookupUser(issuer, subject string, create bool) (string, error) {
	u := &database.User{}
	var err error
	if create {
		u, err = database.LookupOrBootstrapUser(s.db, subject, issuer, "", []string{subject})
	} else {
		err = s.db.Where("sub = ? AND issuer = ?", subject, issuer).Take(u).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
	}
	if err != nil {
		return "", err
	}
	if u.Status == database.UserStatusInactive {
		return "", &RequestError{Status: http.StatusForbidden, Title: "Forbidden", Detail: "the account is inactive at this origin"}
	}
	return u.ID, nil
}

func (s *Service) stage(c *gin.Context) {
	token := bearer(c)
	if token == "" || archive.ClassifyCapability(token) != archive.CapabilityNone {
		problem(c, http.StatusUnauthorized, "Authentication required", "staging needs a token with the storage.stage scope")
		return
	}
	issuer, subject, ok := s.opts.Authorizer.Identity(token)
	if !ok {
		problem(c, http.StatusUnauthorized, "Authentication required", "the token is not valid at this origin")
		return
	}

	var req archive.StageRequest
	if !readJSON(c, &req) {
		return
	}
	files := make([]SubmitFile, len(req.Files))
	for i, f := range req.Files {
		clean, err := CleanFederationPath(f.Path)
		if err != nil {
			fail(c, err)
			return
		}
		files[i].Path = clean
		if f.DiskLifetime != "" {
			d, err := archive.ParseISO8601Duration(f.DiskLifetime)
			if err != nil {
				fail(c, badRequest("%v", err))
				return
			}
			files[i].PinLifetime = d
		}
		hints, err := s.targetedHints(f.TargetedMetadata)
		if err != nil {
			fail(c, badRequest("targetedMetadata of %q: %v", f.Path, err))
			return
		}
		files[i].Hints = hints
	}
	// Every path or nothing, and without saying which, so that a request
	// cannot probe what exists.
	for _, f := range files {
		if !s.opts.Authorizer.Allowed(token, token_scopes.Wlcg_Storage_Stage, f.Path) {
			problem(c, http.StatusForbidden, "Forbidden", "the token does not grant storage.stage on every path in the request")
			return
		}
	}

	userID, err := s.lookupUser(issuer, subject, true)
	if err != nil {
		fail(c, err)
		return
	}
	sub, err := s.engine.Submit(c.Request.Context(), userID, files)
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Location", s.requestURL(sub.ID))
	c.JSON(http.StatusCreated, archive.StageResponse{RequestID: sub.ID, Capability: sub.ManageCapability})
}

// targetedHints extracts this endpoint's entry from a file's
// targetedMetadata: an object whose values become hints.  Strings are taken
// as they are; other values as their JSON text.
func (s *Service) targetedHints(md map[string]json.RawMessage) (map[string]string, error) {
	raw, ok := md[s.opts.Sitename]
	if !ok || s.opts.Sitename == "" {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("the entry for %q is not an object", s.opts.Sitename)
	}
	hints := make(map[string]string, len(fields))
	for k, v := range fields {
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			hints[k] = str
			continue
		}
		hints[k] = string(v)
	}
	return hints, nil
}

// access is what a caller may do to a request.
type access int

const (
	accessNone access = iota
	accessStatus
	accessManage
)

// authorizeRequest decides what the caller may do to the request named in the
// URL, answering for it when the answer is less than need.
func (s *Service) authorizeRequest(c *gin.Context, need access) (*Request, bool) {
	token := bearer(c)
	if token == "" {
		problem(c, http.StatusUnauthorized, "Authentication required", "")
		return nil, false
	}
	req, err := s.engine.Lookup(c.Param("id"))
	if err != nil {
		fail(c, err)
		return nil, false
	}

	granted := accessNone
	switch archive.ClassifyCapability(token) {
	case archive.CapabilityManage:
		if hashEqual(archive.HashCapability(token), req.ManageCapHash) {
			granted = accessManage
		}
	case archive.CapabilityStatus:
		if hashEqual(archive.HashCapability(token), req.StatusCapHash) {
			granted = accessStatus
		}
	default:
		issuer, subject, ok := s.opts.Authorizer.Identity(token)
		if !ok {
			problem(c, http.StatusUnauthorized, "Authentication required", "the token is not valid at this origin")
			return nil, false
		}
		userID, err := s.lookupUser(issuer, subject, false)
		if err != nil {
			fail(c, err)
			return nil, false
		}
		if userID != "" && userID == req.UserID {
			granted = accessManage
		}
	}
	if granted < need {
		problem(c, http.StatusForbidden, "Forbidden", "the credential does not allow this on the request")
		return nil, false
	}
	return req, true
}

func hashEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Service) stageStatus(c *gin.Context) {
	req, ok := s.authorizeRequest(c, accessStatus)
	if !ok {
		return
	}
	st, err := s.engine.Status(req.ID)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Service) endFiles(c *gin.Context, op func(ctx context.Context, id string, paths []string) error) {
	req, ok := s.authorizeRequest(c, accessManage)
	if !ok {
		return
	}
	var body archive.PathsRequest
	if !readJSON(c, &body) {
		return
	}
	if err := op(c.Request.Context(), req.ID, body.Paths); err != nil {
		fail(c, err)
		return
	}
	c.Status(http.StatusOK)
}

func (s *Service) stageCancel(c *gin.Context) { s.endFiles(c, s.engine.Cancel) }

func (s *Service) release(c *gin.Context) { s.endFiles(c, s.engine.Release) }

func (s *Service) stageDelete(c *gin.Context) {
	req, ok := s.authorizeRequest(c, accessManage)
	if !ok {
		return
	}
	if err := s.engine.Delete(c.Request.Context(), req.ID); err != nil {
		fail(c, err)
		return
	}
	c.Status(http.StatusOK)
}

func (s *Service) archiveInfo(c *gin.Context) {
	paths, err := readPaths(http.MaxBytesReader(c.Writer, c.Request.Body, maxInfoBody), s.engine.maxFiles())
	if err != nil {
		fail(c, badRequest("%v", err))
		return
	}
	token := bearer(c)
	if archive.ClassifyCapability(token) != archive.CapabilityNone {
		token = ""
	}
	var allowed []string
	denied := map[int]bool{}
	for i, p := range paths {
		if clean, err := CleanFederationPath(p); err == nil && !s.opts.Authorizer.Allowed(token, token_scopes.Wlcg_Storage_Read, clean) {
			denied[i] = true
			continue
		}
		allowed = append(allowed, p)
	}
	info := s.engine.ArchiveInfo(c.Request.Context(), allowed)
	out := make([]archive.ArchiveInfoEntry, len(paths))
	for i, p := range paths {
		if denied[i] {
			out[i] = archive.ArchiveInfoEntry{Path: p, Error: "permission denied"}
			continue
		}
		out[i], info = info[0], info[1:]
	}
	c.JSON(http.StatusOK, out)
}

// readPaths reads a PathsRequest, stopping after limit paths.  The Tape REST
// specification forbids an error for asking about too many files, and has the
// server answer for those it can.  Reading no further also means that an
// oversized request, which needs no authorization, costs little.
func readPaths(r io.Reader, limit int) ([]string, error) {
	notPaths := errors.New(`the body is not a JSON object with an array "paths"`)
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, notPaths
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, notPaths
		}
		if key != "paths" {
			var ignored json.RawMessage
			if err := dec.Decode(&ignored); err != nil {
				return nil, notPaths
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return nil, notPaths
		}
		paths := []string{}
		for len(paths) < limit && dec.More() {
			var p string
			if err := dec.Decode(&p); err != nil {
				return nil, notPaths
			}
			paths = append(paths, p)
		}
		return paths, nil
	}
	return nil, notPaths
}
