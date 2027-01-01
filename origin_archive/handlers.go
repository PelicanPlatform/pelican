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
	"strconv"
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

// ErrNoIdentity is what Authorizer.User returns for a token this origin does
// not accept, or that names no one.
var ErrNoIdentity = errors.New("the token names no identity this origin accepts")

// Authorizer answers the service's questions about bearer tokens, using the
// origin's own token validation.
type Authorizer interface {
	// User returns the ID of the Pelican account that a token's identity
	// belongs to.  With create, an identity that has no account is given
	// one; without, the ID is "".  A token this origin does not accept, or
	// that names no one, gives ErrNoIdentity.
	User(token string, create bool) (string, error)
	// Allowed reports whether a token, which may be empty, grants scope on
	// a federation path.  Public reads count, for storage.read.
	Allowed(token string, scope token_scopes.TokenScope, fedPath string) bool
	// AllowedWithin reports whether a token grants scope on some path at
	// or below a federation prefix.  Public reads do not count.
	AllowedWithin(token string, scope token_scopes.TokenScope, fedPrefix string) bool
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
	// life ends when the service stops; done is its Done channel, which ends
	// event streams and reads waiting for a recall to start.
	life context.Context
	done <-chan struct{}
	wg   sync.WaitGroup
	// bg is the work that background runs.  stopMu orders it against
	// Stop, which waits for it.
	bg      sync.WaitGroup
	stopMu  sync.Mutex
	stopped bool

	readers readers
}

// NewService returns a service over the given exports, which it does not yet
// run.
func NewService(db *gorm.DB, exports []*Export, opts ServiceOptions) *Service {
	if opts.KeepAlive <= 0 {
		opts.KeepAlive = defaultKeepAlive
	}
	return &Service{
		engine:  NewEngine(db, exports, opts.Config),
		db:      db,
		opts:    opts,
		life:    context.Background(),
		readers: readers{limits: startLimits{timeout: recallStartTimeout, wait: startWait}},
	}
}

// Start runs the engine until Stop.
func (s *Service) Start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.life, s.done = ctx, ctx.Done()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.engine.Run(ctx)
	}()
}

// Stop ends the engine and waits for it.
func (s *Service) Stop() {
	s.stopMu.Lock()
	s.stopped = true
	s.stopMu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	s.bg.Wait()
}

// background runs fn without making the caller wait, and Stop waits for it.
// Once the service has stopped, fn runs at once instead.
func (s *Service) background(fn func()) {
	end, ok := s.track()
	if !ok {
		fn()
		return
	}
	go func() {
		defer end()
		fn()
	}()
}

// track counts work that Stop must wait for, and returns the function to call
// when it ends.  Once the service has stopped, it returns false instead.
func (s *Service) track() (end func(), ok bool) {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.stopped {
		return nil, false
	}
	s.bg.Add(1)
	return s.bg.Done, true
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
	g.GET("/usage", s.usage)
	g.GET("/requests", s.listRequests)
}

// AdminPath is where RegisterAdminRoutes puts the administrative API, under
// the group it is given: the origin web UI's API, /api/v1.0/origin_ui.
const AdminPath = "/archive"

// adminKey marks, in a request's context, a caller that the administrative
// routes' middleware has found to be an administrator.
const adminKey = "origin_archive.admin"

// RegisterAdminRoutes adds the administrative API for s: every user's
// usage, everyone's requests, and the management of any request.  auth must
// establish that the caller is an administrator, aborting otherwise; with no
// auth, nothing is registered.
func (s *Service) RegisterAdminRoutes(r gin.IRouter, auth ...gin.HandlerFunc) {
	RegisterAdminRoutes(r, func() *Service { return s }, auth...)
}

// RegisterAdminRoutes adds the administrative API for whatever service
// current returns when a request arrives, so it can be mounted on the origin
// web UI's API before the service exists.  While current returns nil, every
// route answers 404, before auth runs.  auth is as for
// Service.RegisterAdminRoutes.
func RegisterAdminRoutes(r gin.IRouter, current func() *Service, auth ...gin.HandlerFunc) {
	if len(auth) == 0 {
		log.Error("Archive service: not registering the administrative API, which was given no authorization")
		return
	}
	g, with := mount(r, AdminPath, current, append(auth, func(c *gin.Context) {
		c.Set(adminKey, true)
		c.Next()
	})...)
	g.GET("/usage", with((*Service).adminUsage))
	g.GET("/requests", with((*Service).adminListRequests))
	g.GET("/requests/:id", with((*Service).stageStatus))
	g.GET("/requests/:id/events", with((*Service).stageEvents))
	g.POST("/requests/:id/cancel", with((*Service).stageCancel))
	g.POST("/requests/:id/release", with((*Service).release))
	g.DELETE("/requests/:id", with((*Service).stageDelete))
}

// UserPath is where RegisterUserRoutes puts the API for users signed in to
// the origin's web UI, under the same group as AdminPath.
const UserPath = AdminPath + "/me"

// signinKey holds, in a request's context, the *Signin of a caller that the
// user routes' middleware has found to be signed in.
const signinKey = "origin_archive.signin"

// StageGrants says where the origin's issuer would grant an account
// storage.stage, so that a user signed in to the web UI may do there what a
// token from it would let them do.
type StageGrants interface {
	// Stages reports whether it grants storage.stage on path.
	Stages(path string) bool
	// StagesWithin reports whether it grants storage.stage on some path at
	// or below prefix.
	StagesWithin(prefix string) bool
}

// Signin is a user signed in to the origin's web UI.
type Signin struct {
	// UserID is the account's ID; empty for one the origin has no account
	// for, which has staged nothing.
	UserID string
	Grants StageGrants
}

// RegisterUserRoutes adds, for whatever service current returns when a
// request arrives, the API through which users signed in to the origin's web
// UI see and manage their own staging: their usage, their requests, and
// the management of each.  It answers as the Tape REST API's usage,
// requests and request routes do for a staging token of the account, with
// the account's grants from signin in place of the token's scopes.
//
// The API is for the web UI, which signs in with its cookie: a request that
// carries any credential of its own, a token or a capability, is refused with
// a 401 before auth sees it.  Tokens belong on the Tape REST API, where their
// scopes decide what they may do.
//
// auth must establish that the caller is signed in, aborting otherwise, and
// signin then says who it is; with no auth, nothing is registered.  While
// current returns nil, every route answers 404, before auth runs.
func RegisterUserRoutes(r gin.IRouter, current func() *Service, signin func(*gin.Context) (Signin, error), auth ...gin.HandlerFunc) {
	if len(auth) == 0 || signin == nil {
		log.Error("Archive service: not registering the user API, which was given no authorization")
		return
	}
	handlers := append([]gin.HandlerFunc{signinOnly}, auth...)
	g, with := mount(r, UserPath, current, append(handlers, func(c *gin.Context) {
		si, err := signin(c)
		if err != nil {
			fail(c, err)
			c.Abort()
			return
		}
		c.Set(signinKey, &si)
		c.Next()
	})...)
	g.GET("/usage", with((*Service).usage))
	g.GET("/requests", with((*Service).listRequests))
	g.GET("/requests/:id", with((*Service).stageStatus))
	g.POST("/requests/:id/cancel", with((*Service).stageCancel))
	g.POST("/requests/:id/release", with((*Service).release))
	g.DELETE("/requests/:id", with((*Service).stageDelete))
}

// signinOnly refuses a request that carries a credential of its own: an
// Authorization header, whatever its scheme, or a token in the query.
func signinOnly(c *gin.Context) {
	if c.GetHeader("Authorization") != "" || len(tokens(c)) > 0 {
		problem(c, http.StatusUnauthorized, "Sign-in required",
			"this API takes only the web UI's sign-in; send tokens to the Tape REST API")
		c.Abort()
		return
	}
	c.Next()
}

// signedIn returns the caller that RegisterUserRoutes' middleware found to
// be signed in, or nil on any other route.
func signedIn(c *gin.Context) *Signin {
	si, _ := c.Get(signinKey)
	v, _ := si.(*Signin)
	return v
}

// mount makes a group at path on r for routes of whatever service current
// returns, behind handlers.  Every route answers 404 while current returns
// nil, checked before handlers run and again by the returned wrapper, which
// runs a route on the service of the moment: one that has gone since the
// first check answers as if it had never been.
func mount(r gin.IRouter, path string, current func() *Service, handlers ...gin.HandlerFunc) (gin.IRouter, func(func(*Service, *gin.Context)) gin.HandlerFunc) {
	absent := func(c *gin.Context) {
		problem(c, http.StatusNotFound, "Not found", "This origin has no exports with archival storage")
		c.Abort()
	}
	first := func(c *gin.Context) {
		if current() == nil {
			absent(c)
			return
		}
		c.Next()
	}
	with := func(h func(*Service, *gin.Context)) gin.HandlerFunc {
		return func(c *gin.Context) {
			s := current()
			if s == nil {
				absent(c)
				return
			}
			h(s, c)
		}
	}
	return r.Group(path, append([]gin.HandlerFunc{first}, handlers...)...), with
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

// tokens returns the credentials a request carries, as every service that
// takes tokens reads them (token.FromRequest): the Authorization header, which
// may list several, then the access_token and authz query parameters.  A
// capability is presented the same way.
func tokens(c *gin.Context) []string {
	return token.FromRequest(c.Request)
}

// isCapability reports whether a credential is a request capability rather
// than a token.
func isCapability(cred string) bool {
	return archive.ClassifyCapability(cred) != archive.CapabilityNone
}

// identified is a token that names an account at this origin.
type identified struct {
	token  string
	userID string
}

// identify returns the tokens among creds that name an account, in order, and
// the account IDs they name, leaving out capabilities and tokens that name no
// one.  With none, it returns the error to answer with: the refusal of an
// inactive account if a token named one, otherwise a 401.
func (s *Service) identify(creds []string) ([]identified, error) {
	var found []identified
	var refusal error
	for _, cred := range creds {
		if isCapability(cred) {
			continue
		}
		id, err := s.user(cred, false)
		var re *RequestError
		switch {
		case err == nil:
			found = append(found, identified{token: cred, userID: id})
		case errors.As(err, &re) && re.Status == http.StatusUnauthorized:
			// Names no one here; another token may.
		case errors.As(err, &re):
			refusal = err
		default:
			return nil, err
		}
	}
	if len(found) > 0 {
		return found, nil
	}
	if refusal != nil {
		return nil, refusal
	}
	return nil, &RequestError{Status: http.StatusUnauthorized, Title: "Authentication required", Detail: "no token in the request is valid at this origin"}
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

// user returns the account a token belongs to, as Authorizer.User does, and
// refuses a token that names no one, or whose account is inactive.
func (s *Service) user(token string, create bool) (string, error) {
	id, err := s.opts.Authorizer.User(token, create)
	switch {
	case errors.Is(err, ErrNoIdentity):
		return "", &RequestError{Status: http.StatusUnauthorized, Title: "Authentication required", Detail: "the token is not valid at this origin"}
	case errors.Is(err, database.ErrAccountInactive):
		return "", &RequestError{Status: http.StatusForbidden, Title: "Forbidden", Detail: "the account is inactive at this origin"}
	}
	return id, err
}

func (s *Service) stage(c *gin.Context) {
	creds := tokens(c)
	if len(creds) == 0 {
		problem(c, http.StatusUnauthorized, "Authentication required", "staging needs a token with the storage.stage scope")
		return
	}
	// The tokens are checked before the request is read, so that a
	// request with none valid here is told so at once.  An identity with
	// no account yet is valid; it is given one only for a valid request,
	// below.
	var candidates []string
	var refusal error
	for _, cred := range creds {
		if isCapability(cred) {
			continue
		}
		_, err := s.user(cred, false)
		var re *RequestError
		switch {
		case err == nil:
			candidates = append(candidates, cred)
		case errors.As(err, &re) && re.Status == http.StatusUnauthorized:
		case errors.As(err, &re):
			refusal = err
		default:
			fail(c, err)
			return
		}
	}
	if len(candidates) == 0 {
		if refusal == nil {
			refusal = &RequestError{Status: http.StatusUnauthorized, Title: "Authentication required", Detail: "staging needs a token with the storage.stage scope that is valid at this origin"}
		}
		fail(c, refusal)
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
			if d <= 0 {
				// A pin of no time would complete a file whose object
				// may be gone before anyone reads it.  Rather than guess
				// what the client meant, refuse it.
				fail(c, badRequest("the diskLifetime of %q is zero; leave it out to take the export's default", f.Path))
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
	// The first token that grants storage.stage on every path stages them.
	// Every path or nothing, and without saying which, so that a request
	// cannot probe what exists.
	token := ""
	for _, cred := range candidates {
		if s.allowedAll(cred, files) {
			token = cred
			break
		}
	}
	if token == "" {
		problem(c, http.StatusForbidden, "Forbidden", "no token in the request grants storage.stage on every path in the request")
		return
	}

	// The account, if the token's identity has none yet, is made only for
	// a request the engine accepts.
	sub, err := s.engine.SubmitAs(c.Request.Context(), func() (string, error) { return s.user(token, true) }, files)
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Location", s.requestURL(sub.ID))
	c.JSON(http.StatusCreated, archive.StageResponse{RequestID: sub.ID, Capability: sub.ManageCapability})
}

// allowedAll reports whether a token grants storage.stage on every file.
func (s *Service) allowedAll(token string, files []SubmitFile) bool {
	for _, f := range files {
		if !s.opts.Authorizer.Allowed(token, token_scopes.Wlcg_Storage_Stage, f.Path) {
			return false
		}
	}
	return true
}

// stagesAll reports whether a token grants storage.stage on every path.
func (s *Service) stagesAll(token string, paths []string) bool {
	for _, p := range paths {
		if !s.opts.Authorizer.Allowed(token, token_scopes.Wlcg_Storage_Stage, p) {
			return false
		}
	}
	return true
}

// stagesHere reports whether a token grants storage.stage anywhere in an
// export with archival storage.
func (s *Service) stagesHere(token string) bool {
	for _, ex := range s.engine.exports {
		if s.opts.Authorizer.AllowedWithin(token, token_scopes.Wlcg_Storage_Stage, ex.FederationPrefix) {
			return true
		}
	}
	return false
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
// URL, answering for it when the answer is less than need.  byOwner says that
// the caller presented a token of the account that made the request, or is
// signed in to the web UI as it, as opposed to holding a capability or an
// administrator's credentials.
//
// A token of the account counts only if it grants storage.stage on every
// file in the request, as submitting the request needed, so that a token
// handed out only to read data cannot follow or end the account's staging.
//
// The credentials are checked before the request is looked up, and a request
// the caller may not see is answered as one that does not exist, so that no
// credential tells whether a request ID is in use.
func (s *Service) authorizeRequest(c *gin.Context, need access) (req *Request, byOwner bool, ok bool) {
	if c.GetBool(adminKey) {
		req, err := s.engine.Lookup(c.Param("id"))
		if err != nil {
			fail(c, err)
			return nil, false, false
		}
		return req, false, true
	}
	if si := signedIn(c); si != nil {
		return s.authorizeSignin(c, si)
	}
	creds := tokens(c)
	if len(creds) == 0 {
		problem(c, http.StatusUnauthorized, "Authentication required", "")
		return nil, false, false
	}
	var capabilities []string
	for _, cred := range creds {
		if isCapability(cred) {
			capabilities = append(capabilities, cred)
		}
	}
	owners, err := s.identify(creds)
	if err != nil && len(capabilities) == 0 {
		fail(c, err)
		return nil, false, false
	}
	req, err = s.engine.Lookup(c.Param("id"))
	if err != nil {
		fail(c, err)
		return nil, false, false
	}

	granted := accessNone
	ownerWithoutScope := false
	var paths []string
	for _, o := range owners {
		if o.userID != req.UserID {
			continue
		}
		if paths == nil {
			if paths, err = s.engine.requestPaths(req.ID); err != nil {
				fail(c, err)
				return nil, false, false
			}
		}
		if s.stagesAll(o.token, paths) {
			granted, byOwner = accessManage, true
			break
		}
		ownerWithoutScope = true
	}
	if !byOwner {
		for _, cred := range capabilities {
			switch archive.ClassifyCapability(cred) {
			case archive.CapabilityManage:
				if hashEqual(archive.HashCapability(cred), req.ManageCapHash) {
					granted = accessManage
				}
			case archive.CapabilityStatus:
				if hashEqual(archive.HashCapability(cred), req.StatusCapHash) && granted < accessStatus {
					granted = accessStatus
				}
			}
		}
		if granted != accessNone {
			// A capability acts for the account that made the request,
			// so it stops with that account, as the account's own
			// tokens do.
			active, err := database.UserIsActive(s.db, req.UserID)
			if err != nil {
				fail(c, err)
				return nil, false, false
			}
			if !active {
				problem(c, http.StatusForbidden, "Forbidden", "the account that made the request is inactive or no longer exists")
				return nil, false, false
			}
		}
	}
	switch {
	case granted == accessNone && ownerWithoutScope:
		// The token proves whose request it is, so saying that it exists
		// tells the caller nothing new.
		problem(c, http.StatusForbidden, "Forbidden", "the token belongs to the request's owner but does not grant storage.stage on every file in the request")
		return nil, false, false
	case granted == accessNone:
		fail(c, ErrRequestNotFound)
		return nil, false, false
	case granted < need:
		problem(c, http.StatusForbidden, "Forbidden", "the request's status capability allows only reading it")
		return nil, false, false
	}
	return req, byOwner, true
}

// authorizeSignin is authorizeRequest for a user signed in to the web UI,
// who may manage their own requests as a staging token of theirs could:
// where their grants include storage.stage on every file.  Anyone else's
// request is answered as one that does not exist.
func (s *Service) authorizeSignin(c *gin.Context, si *Signin) (*Request, bool, bool) {
	req, err := s.engine.Lookup(c.Param("id"))
	if err == nil && (si.UserID == "" || req.UserID != si.UserID) {
		err = ErrRequestNotFound
	}
	if err != nil {
		fail(c, err)
		return nil, false, false
	}
	paths, err := s.engine.requestPaths(req.ID)
	if err != nil {
		fail(c, err)
		return nil, false, false
	}
	for _, p := range paths {
		if !si.Grants.Stages(p) {
			problem(c, http.StatusForbidden, "Forbidden", "your account may not stage every file in the request")
			return nil, false, false
		}
	}
	return req, true, true
}

func hashEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Service) stageStatus(c *gin.Context) {
	req, _, ok := s.authorizeRequest(c, accessStatus)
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
	req, _, ok := s.authorizeRequest(c, accessManage)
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
	req, _, ok := s.authorizeRequest(c, accessManage)
	if !ok {
		return
	}
	if err := s.engine.Delete(c.Request.Context(), req.ID); err != nil {
		fail(c, err)
		return
	}
	c.Status(http.StatusOK)
}

// stager returns the account of the first of a request's tokens that names
// someone and grants storage.stage in an export with archival storage, or ""
// if that identity has no account here, having answered for it if no token
// qualifies.  A user signed in to the web UI qualifies by their grants.  Listing requests and reading usage need the scope, as staging
// does, so that a token handed out only to read data cannot find the
// account's requests.  Capabilities name no one.
func (s *Service) stager(c *gin.Context) (string, bool) {
	if si := signedIn(c); si != nil {
		for _, ex := range s.engine.exports {
			if si.Grants.StagesWithin(ex.FederationPrefix) {
				return si.UserID, true
			}
		}
		problem(c, http.StatusForbidden, "Forbidden", "your account may not stage files in any export with archival storage")
		return "", false
	}
	var named []string
	for _, cred := range tokens(c) {
		if !isCapability(cred) {
			named = append(named, cred)
		}
	}
	if len(named) == 0 {
		problem(c, http.StatusUnauthorized, "Authentication required", "this needs a token that names who you are")
		return "", false
	}
	found, err := s.identify(named)
	if err != nil {
		fail(c, err)
		return "", false
	}
	userID, staging := "", false
	for _, f := range found {
		if !s.stagesHere(f.token) {
			continue
		}
		// One with an account here before one without, which has
		// nothing to show.
		if !staging || (userID == "" && f.userID != "") {
			userID, staging = f.userID, true
		}
	}
	if !staging {
		problem(c, http.StatusForbidden, "Forbidden", "this needs a token with the storage.stage scope in an export with archival storage")
		return "", false
	}
	return userID, true
}

// usage reports the caller's usage of every export.
func (s *Service) usage(c *gin.Context) {
	userID, ok := s.stager(c)
	if !ok {
		return
	}
	// A user with no account here has used nothing; the engine reports
	// that for an ID no one has.
	u, err := s.engine.Usage(userID)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

func (s *Service) adminUsage(c *gin.Context) {
	u, err := s.engine.AdminUsage()
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

// listOptions reads the query parameters that select requests to list.
func listOptions(c *gin.Context) (ListOptions, error) {
	opts := ListOptions{Before: c.Query("before")}
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return opts, badRequest("limit must be a positive integer")
		}
		opts.Limit = n
	}
	if v := c.Query("active"); v != "" {
		active, err := strconv.ParseBool(v)
		if err != nil {
			return opts, badRequest("active must be true or false")
		}
		opts.Active = &active
	}
	return opts, nil
}

// listRequests lists the caller's requests.
func (s *Service) listRequests(c *gin.Context) {
	userID, ok := s.stager(c)
	if !ok {
		return
	}
	opts, err := listOptions(c)
	if err != nil {
		fail(c, err)
		return
	}
	if userID == "" {
		// No account, so no requests; an empty UserID would list
		// everyone's.
		c.JSON(http.StatusOK, archive.RequestList{Requests: []archive.RequestSummary{}})
		return
	}
	opts.UserID = userID
	list, err := s.engine.ListRequests(opts)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

// adminListRequests lists everyone's requests, or one user's.
func (s *Service) adminListRequests(c *gin.Context) {
	opts, err := listOptions(c)
	if err != nil {
		fail(c, err)
		return
	}
	opts.UserID = c.Query("user")
	opts.WithOwners = true
	list, err := s.engine.ListRequests(opts)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Service) archiveInfo(c *gin.Context) {
	paths, err := readPaths(http.MaxBytesReader(c.Writer, c.Request.Body, maxInfoBody), s.engine.maxFiles())
	if err != nil {
		fail(c, badRequest("%v", err))
		return
	}
	// Any token may grant reading a path; a capability is no token here.
	// Without one, only public reads are allowed.
	readers := []string{""}
	for _, cred := range tokens(c) {
		if !isCapability(cred) {
			readers = append(readers, cred)
		}
	}
	mayRead := func(fedPath string) bool {
		for _, t := range readers {
			if s.opts.Authorizer.Allowed(t, token_scopes.Wlcg_Storage_Read, fedPath) {
				return true
			}
		}
		return false
	}
	var allowed []string
	denied := map[int]bool{}
	for i, p := range paths {
		if clean, err := CleanFederationPath(p); err == nil && !mayRead(clean) {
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
		// Short of the limit, the array has to be closed: some versions of
		// encoding/json report no More at the end of a truncated body.
		if len(paths) < limit {
			if t, err := dec.Token(); err != nil || t != json.Delim(']') {
				return nil, notPaths
			}
		}
		return paths, nil
	}
	return nil, notPaths
}
