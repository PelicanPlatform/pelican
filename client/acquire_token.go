/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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
	"context"
	"crypto/ecdsa"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	jwt "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	oauth2_upstream "golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/error_codes"
	oauth2 "github.com/pelicanplatform/pelican/oauth2"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
)

type (

	// A token contents and its expiration time
	//
	// Meant to be used atomically as part of the token generator.
	tokenInfo struct {
		Contents string
		Expiry   time.Time
	}

	// TokenProvider returns a token value, refreshing as needed.
	// Implementations must be safe for concurrent use.
	// See tokenGenerator for the standard implementation.
	TokenProvider interface {
		Get() (string, error)
	}

	// staticTokenProvider is a TokenProvider that always returns
	// the same fixed token.  It is used for backward-compatibility
	// when a caller has a plain string.
	staticTokenProvider struct {
		token string
	}

	// An object that can fetch an appropriate token for a given transfer.
	//
	// Thread-safe and will auto-renew the token throughout the lifetime
	// of the process.  Satisfies the TokenProvider interface.
	tokenGenerator struct {
		DirResp *server_structs.DirectorResponse
		// tokenIsExplicit reports whether the caller named the credential to use
		// (WithToken, or a token option on the transfer).  A caller who picked a
		// credential does not want it silently replaced by one acquired from an
		// issuer some object server named.
		tokenIsExplicit bool
		// namedObjServers are the object servers the user picked for this
		// transfer (Client.PreferredCaches, -c, or WithCaches).  They are hosts
		// the user named, so they may advise on credentials; see
		// canApplyTokenHint.  Written once while the job is being built, read by
		// the workers that run it.
		namedObjServers         []*url.URL
		Destination             *pelican_url.PelicanURL
		TokenLocation           string
		TokenName               string
		Operation               config.TokenOperation
		EnableAcquire           bool
		acquireForbidden        bool // set for an engine built WithoutTokenAcquisition; unlike EnableAcquire, no option clears it
		nonInteractive          bool // if true, never fall back to interactive (device-code) acquisition
		Token                   atomic.Pointer[tokenInfo]
		Iterator                *tokenContentIterator
		Sync                    *singleflight.Group
		authFailureMu           sync.Mutex
		consecutiveAuthFailures int
		externalProvider        TokenProvider // optional external provider; if set, Get() delegates to it
		// usingUnacceptableToken records that getToken deliberately settled on
		// a credential it could not vouch for -- the "the user knows better"
		// fallback below.  Two things read it.  The warning is emitted only on
		// the transition, so a job does not repeat the same sentence about the
		// same credential once per file.  And Get() stops clearing the cache
		// over that credential: the clear exists to force a fresh acquisition,
		// but getToken returns the fallback *before* it ever reaches the
		// acquire branch, so re-running it just re-walks every token location
		// on disk to arrive at the same answer.  SetDirectorResponse resets
		// the flag, since a new authorization picture can make the credential
		// acceptable (or newly worth complaining about).
		usingUnacceptableToken atomic.Bool
	}

	// An object that iterates through the various possible tokens
	tokenContentIterator struct {
		Location         string
		Name             string
		CredLocations    []string
		Method           int
		CurrentTokenPath string // Tracks the path of the current token being returned
	}
)

// StaticTokenProvider returns a TokenProvider that always yields the
// given token string.  Useful when the caller has a fixed token and
// does not need refresh logic.
func StaticTokenProvider(token string) TokenProvider {
	if token == "" {
		return nil
	}
	return &staticTokenProvider{token: token}
}

func (s *staticTokenProvider) Get() (string, error) {
	return s.token, nil
}

func newTokenGenerator(dest *pelican_url.PelicanURL, dirResp *server_structs.DirectorResponse, operation config.TokenOperation, enableAcquire bool) *tokenGenerator {
	return &tokenGenerator{
		DirResp:       dirResp,
		Destination:   dest,
		Operation:     operation,
		EnableAcquire: enableAcquire,
		Sync:          new(singleflight.Group),
	}
}

// mayAcquire reports whether the generator may go to an issuer for a token
// when it finds none it can use.
func (tg *tokenGenerator) mayAcquire() bool {
	return tg.EnableAcquire && !tg.acquireForbidden
}

// restrictTokenGenerator applies the engine's acquisition policy to tg and
// returns it.  Every generator built for work the engine runs passes through
// here; te may be nil (DoStat and friends run without an engine).
func (te *TransferEngine) restrictTokenGenerator(tg *tokenGenerator) *tokenGenerator {
	if te != nil && te.noTokenAcquisition && tg != nil {
		tg.acquireForbidden = true
	}
	return tg
}

// NewTokenGenerator creates a token generator for the given destination and
// operation.  This is the exported entry point used by cmd/token.go; most
// internal callers should use the unexported newTokenGenerator.
func NewTokenGenerator(dest *pelican_url.PelicanURL, dirResp *server_structs.DirectorResponse, operation config.TokenOperation, enableAcquire bool) *tokenGenerator {
	return newTokenGenerator(dest, dirResp, operation, enableAcquire)
}

func newTokenContentIterator(loc string, name string) *tokenContentIterator {
	return &tokenContentIterator{
		Location: loc,
		Name:     name,
	}
}

// Force the token generator to read the token from a fixed location.
//
// Overrides any environment-based discovery logic.
func (tg *tokenGenerator) SetTokenLocation(tokenLocation string) {
	tg.TokenLocation = tokenLocation
}

// Force the token generator to use a specific named token instead of
// evaluating all possible tokens
func (tg *tokenGenerator) SetTokenName(name string) {
	tg.TokenName = name
}

// SetExternalProvider configures an external TokenProvider that
// the generator delegates to on every Get() call.  This bypasses
// the built-in token acquisition logic entirely.
func (tg *tokenGenerator) SetExternalProvider(provider TokenProvider) {
	tg.externalProvider = provider
}

// Force the use of a specific token for the lifetime of the generator
func (tg *tokenGenerator) SetToken(contents string) {
	info := tokenInfo{
		Contents: contents,
		Expiry:   time.Now().Add(100 * 365 * 24 * time.Hour), // 100 years should be enough for "forever"
	}
	tg.Token.Store(&info)
	// An empty value names no credential, so it does not count as the caller
	// having chosen one; WithToken("") must not quietly disable token hints.
	if contents != "" {
		tg.tokenIsExplicit = true
	}
}

// cacheToken records a credential that an endpoint has just accepted, so the
// rest of the job -- the sibling files sharing this generator, and the checksum
// request that follows a completed download -- reuses it instead of acquiring
// one of its own.  The credential is stored under its own expiry, not pinned
// like SetToken's.
func (tg *tokenGenerator) cacheToken(contents string) {
	if tg == nil || contents == "" {
		return
	}
	_, expiry := tokenIsValid(contents)
	tg.Token.Store(&tokenInfo{Contents: contents, Expiry: expiry})
}

// SetDirectorResponse records the authorization metadata gathered for this
// transfer, whether a director supplied it or the object server answered for
// itself.  Which one it was does not decide whether a later token hint may be
// acted on; see canApplyTokenHint.
func (tg *tokenGenerator) SetDirectorResponse(dirResp *server_structs.DirectorResponse) {
	tg.DirResp = dirResp
	// A different authorization picture deserves a fresh verdict on whatever
	// credential is cached: what looked unacceptable against the old issuers
	// and base paths may be fine against these.
	tg.usingUnacceptableToken.Store(false)
}

// canApplyTokenHint reports whether this generator may act on the token hints
// that objectServer returned alongside a rejection.
//
// A hint feeds credential acquisition: honoring the wrong one lets a server
// choose the issuer a client authenticates against, which can mean posting a
// stored refresh token to that issuer, registering an OAuth client with it, or
// showing the user an interactive login prompt it controls.
//
// A client may take credential advice only from a host its user named.  The
// host in the pelican:// URL is such a host: it serves the discovery document,
// which names the director, the JWKS, and the issuers, so everything the client
// goes on to believe about the federation already rests on it, and Pelican
// assumes throughout that the host a user typed is not compromised.  A claim it
// makes about its own namespaces therefore asks the client to believe nothing
// it has not already staked the federation on.
//
// A host the client was merely *sent* to is not named in that sense.  A cache a
// director selected, or an HTTP redirect target, holds only trust delegated by
// someone else, and its hints are refused however plausible they look.
//
// The distinction is who chose the host, not whether a director exists.  A cache
// the user selected themselves -- Client.PreferredCaches, -c, or the caches a
// caller handed this transfer -- is named as squarely as the URL's host: the
// user sent their request there on purpose, and having done so, they are asking
// what that cache says about what it will accept.  A cache a director picked out
// of the same list is not, and stays refused.
func (tg *tokenGenerator) canApplyTokenHint(objectServer *url.URL) bool {
	if tg == nil || objectServer == nil || tg.Destination == nil {
		return false
	}
	// A caller who named a credential, or who supplies its own, is not asking
	// to be advised.
	if tg.tokenIsExplicit || tg.externalProvider != nil {
		return false
	}
	// The discovery endpoint is the host from the user's pelican:// URL: see
	// pelican_url, which overwrites whatever a discovery document claims with
	// the host actually contacted, so a document cannot nominate a third party
	// as the trust anchor.
	//
	// Scheme is compared along with host: the assumption is about a host
	// reached the way the user asked to reach it, and a plaintext endpoint is
	// not that for an https discovery host.
	if discovery, err := url.Parse(tg.Destination.FedInfo.DiscoveryEndpoint); err == nil &&
		discovery.Host != "" &&
		strings.EqualFold(discovery.Host, objectServer.Host) &&
		strings.EqualFold(discovery.Scheme, objectServer.Scheme) {
		return true
	}
	for _, named := range tg.namedObjServers {
		if namesEndpoint(named, objectServer) {
			return true
		}
	}
	return false
}

// namesEndpoint reports whether named -- an object server the user picked --
// refers to the endpoint that just answered.
//
// Host must match exactly (port included): a cache on another port is another
// service.  A user who wrote a scheme gets that scheme, so advice arriving in
// the clear from a host they named as https is not from the host they named.  A
// bare hostname commits to nothing and takes whatever scheme the transfer
// settled on -- https whenever the namespace wants a token, which is the only
// case a hint is acted on.
func namesEndpoint(named, endpoint *url.URL) bool {
	if named == nil || endpoint == nil || endpoint.Host == "" {
		return false
	}
	host, scheme := named.Host, named.Scheme
	if host == "" {
		// A preferred cache may be written as a bare hostname, with or without
		// a port, which url.Parse leaves anywhere but Host.  That is the form
		// generateTransferDetails resolves into a host, so read it the same way
		// rather than refusing the entry the transfer went on to use.
		host, scheme = named.String(), ""
	}
	if !strings.EqualFold(host, endpoint.Host) {
		return false
	}
	return scheme == "" || strings.EqualFold(scheme, endpoint.Scheme)
}

// setNamedObjServers records the object servers the user picked for this
// transfer, whose token hints it may then act on.  Called while the job is
// being built, before any worker reads them.
func (tg *tokenGenerator) setNamedObjServers(servers []*url.URL) {
	if tg == nil {
		return
	}
	tg.namedObjServers = servers
}

// withTokenHint returns a generator that acquires a credential according to the
// token hints an object server returned, leaving the receiver untouched.
//
// The receiver is shared by every file in a transfer job and read concurrently
// by the job's workers, so neither the hint -- which is specific to one attempt
// against one endpoint -- nor the fields the receiver mutates while serving
// those workers may be copied out of it.  In particular TokenName is assigned
// inside getToken under the receiver's singleflight, so the derived generator
// leaves it empty and recomputes it from Destination.
func (tg *tokenGenerator) withTokenHint(dirResp *server_structs.DirectorResponse) *tokenGenerator {
	return &tokenGenerator{
		DirResp:          dirResp,
		Destination:      tg.Destination,
		TokenLocation:    tg.TokenLocation,
		Operation:        tg.Operation,
		EnableAcquire:    tg.EnableAcquire,
		acquireForbidden: tg.acquireForbidden,
		nonInteractive:   tg.nonInteractive,
		Sync:             new(singleflight.Group),
	}
}

// tokenHintKey identifies a hint by what it asks the client to go and get, so
// that two workers handed the same hint are recognized as wanting the same
// credential.
//
// The issuers are sorted because nothing promises a server lists them in a
// stable order, and the same set arriving two ways has to produce one key --
// otherwise the coalescing in tokenForHint quietly stops working in exactly the
// case it exists for, and a job acquires once per worker.
func tokenHintKey(dirResp *server_structs.DirectorResponse) string {
	issuers := make([]string, 0, len(dirResp.XPelTokGenHdr.Issuers))
	for _, u := range dirResp.XPelTokGenHdr.Issuers {
		if u != nil {
			issuers = append(issuers, u.String())
		}
	}
	sort.Strings(issuers)

	var b strings.Builder
	b.WriteString("hint:")
	b.WriteString(dirResp.XPelNsHdr.Namespace)
	for _, issuer := range issuers {
		b.WriteString("|")
		b.WriteString(issuer)
	}
	return b.String()
}

// tokenForHint obtains a credential matching a token hint.
//
// Every file in a transfer job shares the receiver, and a recursive transfer can
// have many of them rejected at once.  Running the acquisition through the
// job's singleflight -- under a key naming the hint rather than the empty key
// getToken uses -- collapses that burst into one attempt, so a job does not
// register an OAuth client, or raise an interactive login prompt, once per file.
func (tg *tokenGenerator) tokenForHint(dirResp *server_structs.DirectorResponse) (string, error) {
	contents, err, _ := tg.Sync.Do(tokenHintKey(dirResp), func() (interface{}, error) {
		return tg.withTokenHint(dirResp).Get()
	})
	if err != nil {
		return "", err
	}
	token, _ := contents.(string)
	return token, nil
}

func (tg *tokenGenerator) recordAuthFailure(statusCode int) (bool, error) {
	tg.authFailureMu.Lock()
	defer tg.authFailureMu.Unlock()

	// Ensure any subsequent request fetches a fresh credential.
	tg.Token.Store(nil)
	tg.consecutiveAuthFailures++

	// Retry up to 3 times before giving up
	maxRetries := 3
	if tg.consecutiveAuthFailures <= maxRetries {
		return true, &credentialRefusedError{fmt.Sprintf("HTTP %d: the server refused the credential; the cached credential has been discarded",
			statusCode)}
	}

	return false, &credentialRefusedError{fmt.Sprintf("HTTP %d: authentication failed %d consecutive times, including with freshly acquired credentials",
		statusCode, tg.consecutiveAuthFailures)}
}

// credentialRefusedError reports that a server rejected the credential it was sent.
type credentialRefusedError struct {
	msg string
}

func (e *credentialRefusedError) Error() string {
	return e.msg
}

func (tg *tokenGenerator) recordAuthSuccess() {
	tg.authFailureMu.Lock()
	tg.consecutiveAuthFailures = 0
	tg.authFailureMu.Unlock()
}

func (tci *tokenContentIterator) discoverHTCondorTokenLocations(tokenName string) (tokenLocations []string) {
	tokenLocations = make([]string, 0)

	// Tokens with dots in their name may need to have dots converted to underscores.
	if strings.Contains(tokenName, ".") {
		underscoreTokenName := strings.ReplaceAll(tokenName, ".", "_")
		// If we find a token after replacing dots, then we're already done.
		tokenLocations = tci.discoverHTCondorTokenLocations(underscoreTokenName)
		if len(tokenLocations) > 0 {
			return
		}
	}

	credsDir, isCondorCredsSet := os.LookupEnv("_CONDOR_CREDS")
	if !isCondorCredsSet {
		credsDir = ".condor_creds"
	}

	if len(tokenName) > 0 {
		tokenLocation := filepath.Join(credsDir, tokenName+".use")
		// Token was explicitly requested; warn if it doesn't exist.
		if _, err := os.Stat(filepath.Join(credsDir, tokenName)); err != nil {
			log.Warningln("Environment variable _CONDOR_CREDS is set, but the credential file is not readable:", err)
		} else {
			tokenLocations = append(tokenLocations, tokenLocation)
			return
		}
	} else {
		tokenLocation := filepath.Join(credsDir, "scitokens.use")
		// Just prefer the scitokens.use first by convention; do not warn if it is missing
		if _, err := os.Stat(tokenLocation); err == nil {
			tokenLocations = append(tokenLocations, tokenLocation)
		}
	}

	// Walk through all available credentials in the directory; scitokens.use was already
	// put first, if available, above.
	err := filepath.Walk(credsDir, func(path string, info fs.FileInfo, err error) error {
		if path == credsDir {
			return nil
		} else if info.IsDir() {
			return filepath.SkipDir
		}
		baseName := filepath.Base(path)
		if baseName == "scitokens.use" {
			return nil
		}
		if len(baseName) > 0 && baseName[0] == '.' {
			return nil
		}
		tokenLocations = append(tokenLocations, path)
		return nil
	})
	if err != nil {
		log.Warningln("Failure when iterating through directory to look through tokens:", err)
	}
	return
}

func (tci *tokenContentIterator) next() (string, bool) {
	/*
		Search for the location of the authentication token.  It can be set explicitly on the command line,
		with the environment variable "BEARER_TOKEN", or it can be searched in the standard HTCondor directory pointed
		to by the environment variable "_CONDOR_CREDS".
	*/
	switch tci.Method {
	case 0:
		tci.Method += 1
		if tci.Location != "" {
			log.Debugln("Using API-specified token location", tci.Location)
			if _, err := os.Stat(tci.Location); err != nil {
				log.Warningln("Client was asked to read token from location", tci.Location, "but it is not readable:", err)
			} else if jwtSerialized, err := utils.GetTokenFromFile(tci.Location); err == nil {
				tci.CurrentTokenPath = tci.Location
				return jwtSerialized, true
			}
		}
		fallthrough
	// WLCG Token Discovery
	case 1:
		tci.Method += 1
		if bearerToken, isBearerTokenSet := os.LookupEnv("BEARER_TOKEN"); isBearerTokenSet {
			log.Debugln("Using token from BEARER_TOKEN environment variable")
			tci.CurrentTokenPath = "BEARER_TOKEN"
			return bearerToken, true
		}
		fallthrough
	case 2:
		tci.Method += 1
		if bearerTokenFile, isBearerTokenFileSet := os.LookupEnv("BEARER_TOKEN_FILE"); isBearerTokenFileSet {
			log.Debugln("Using token from BEARER_TOKEN_FILE environment variable")
			if _, err := os.Stat(bearerTokenFile); err != nil {
				log.Warningln("Environment variable BEARER_TOKEN_FILE is set, but file being point to does not exist:", err)
			} else if jwtSerialized, err := utils.GetTokenFromFile(bearerTokenFile); err == nil {
				tci.CurrentTokenPath = bearerTokenFile
				return jwtSerialized, true
			}
		}
		fallthrough
	case 3:
		tci.Method += 1
		if xdgRuntimeDir, xdgRuntimeDirSet := os.LookupEnv("XDG_RUNTIME_DIR"); xdgRuntimeDirSet {
			// Get the uid
			uid := os.Getuid()
			tmpTokenPath := filepath.Join(xdgRuntimeDir, "bt_u"+strconv.Itoa(uid))
			if _, err := os.Stat(tmpTokenPath); err == nil {
				log.Debugln("Using token from XDG_RUNTIME_DIR")
				if jwtSerialized, err := utils.GetTokenFromFile(tmpTokenPath); err == nil {
					tci.CurrentTokenPath = tmpTokenPath
					return jwtSerialized, true
				}
			}
		}
		fallthrough
	case 4:
		tci.Method += 1
		// Check for /tmp/bt_u<uid>
		uid := os.Getuid()
		tmpTokenPath := "/tmp/bt_u" + strconv.Itoa(uid)
		if _, err := os.Stat(tmpTokenPath); err == nil {
			log.Debugln("Using token from", tmpTokenPath)
			if jwtSerialized, err := utils.GetTokenFromFile(tmpTokenPath); err == nil {
				tci.CurrentTokenPath = tmpTokenPath
				return jwtSerialized, true
			}
		}
		fallthrough
	case 5:
		tci.Method += 1
		// Backwards compatibility for getting token; TOKEN env var is not standardized
		// but some of the oldest use cases may utilize them.
		if tokenFile, isTokenSet := os.LookupEnv("TOKEN"); isTokenSet {
			if _, err := os.Stat(tokenFile); err != nil {
				log.Warningln("Environment variable TOKEN is set, but file being point to does not exist:", err)
			} else if jwtSerialized, err := utils.GetTokenFromFile(tokenFile); err == nil {
				log.Debugln("Using token from TOKEN environment variable")
				tci.CurrentTokenPath = tokenFile
				return jwtSerialized, true
			}
		}
		fallthrough
	case 6:
		tci.Method += 1
		// Finally, look in the HTCondor runtime
		tci.CredLocations = tci.discoverHTCondorTokenLocations(tci.Name)
		fallthrough
	default:
		for {
			idx := tci.Method - 7
			tci.Method += 1
			if idx < 0 || idx >= len(tci.CredLocations) {
				log.Debugln("Out of token locations to search")
				return "", false
			}
			if jwtSerialized, err := utils.GetTokenFromFile(tci.CredLocations[idx]); err == nil {
				tci.CurrentTokenPath = tci.CredLocations[idx]
				return jwtSerialized, true
			}
		}
	}
}

// getToken returns the token to use for the given destination after searching through
// the environment.
//
// Do not use directly -- invoke `get` instead.  Intended to be invoked from a singleflight
// context.
func (tg *tokenGenerator) getToken() (token interface{}, err error) {

	{ // Check to see if the cached token was refreshed prior to the function call
		info := tg.Token.Load()
		if info != nil && time.Until(info.Expiry) > 0 && info.Contents != "" {
			token = info.Contents
			return
		}
	}

	potentialTokens := make([]tokenInfo, 0)
	var lastTokenLocation string

	if tg.TokenName == "" {
		tg.TokenName = tg.Destination.GetTokenName()
	}

	opts := config.TokenGenerationOpts{
		Operation: tg.Operation,
	}

	if tg.Iterator == nil {
		tg.Iterator = newTokenContentIterator(tg.TokenLocation, tg.TokenName)
	}
	for {
		contents, cont := tg.Iterator.next()
		if !cont {
			tg.Iterator = nil
			break
		}
		valid, expiry := tokenIsValid(contents)
		info := tokenInfo{contents, expiry}
		if valid && (tg.DirResp == nil || tokenIsAcceptable(contents, tg.Destination.Path, *tg.DirResp, opts)) {
			tg.Token.Store(&info)
			log.Debugln("Using token:", info.Contents)
			return contents, nil
		} else if contents != "" {
			potentialTokens = append(potentialTokens, info)
			// Track the location of the last token we found
			if tg.Iterator.CurrentTokenPath != "" {
				lastTokenLocation = tg.Iterator.CurrentTokenPath
			}
		}
	}

	// If _any_ potential token is found, even though it's not thought to be acceptable,
	// return that instead of failing outright under the theory the user knows better.
	if len(potentialTokens) > 0 {
		// Use the tracked location, or fall back to TokenLocation if available
		tokenLoc := lastTokenLocation
		if tokenLoc == "" {
			tokenLoc = tg.TokenLocation
		}
		if !tg.usingUnacceptableToken.Swap(true) {
			if tokenLoc != "" {
				log.Warningf("Using provided token %q even though it does not appear to be acceptable to perform transfer", tokenLoc)
			} else {
				dest := "the requested object"
				if tg.Destination != nil {
					dest = tg.Destination.String()
				}
				log.Warningf("Using a discovered token even though it does not appear to be acceptable to perform transfer to %s", dest)
			}
		}
		tg.Token.Store(&potentialTokens[0])
		token = potentialTokens[0].Contents
		err = nil
		return
	}

	if tg.mayAcquire() && tg.Destination != nil && tg.DirResp != nil {
		opts := config.TokenGenerationOpts{
			Operation:      tg.Operation,
			DiscoveryURL:   tg.Destination.FedInfo.DiscoveryEndpoint,
			NonInteractive: tg.nonInteractive,
		}
		var contents string
		contents, err = AcquireToken(tg.Destination.GetRawUrl(), *tg.DirResp, opts)
		if err == nil && contents != "" {
			valid, expiry := tokenIsValid(contents)
			info := tokenInfo{contents, expiry}
			if !tokenIsAcceptable(contents, tg.Destination.Path, *tg.DirResp, opts) {
				log.Warningln("Token was acquired from issuer but it does not appear valid for transfer; trying anyway")
			} else if !valid {
				log.Warningln("Token was acquired from issuer but it appears to be expired; trying anyway")
			}
			tg.Token.Store(&info)
			token = contents
			return
		}
		log.Errorln("Failed to generate a new authorization token for this transfer: ", err)
		log.Errorln("This transfer requires authorization to complete and no token is available")
		err = error_codes.NewAuthorization_TokenNotFoundError(
			errors.Wrap(err, "failed to find or generate a token as required for "+tg.Destination.String()),
		)
		return
	}

	log.Errorln("Credential is required, but currently missing")
	return "", error_codes.NewAuthorization_TokenNotFoundError(
		errors.New("credential is required for " + tg.Destination.String() + " but was not discovered"),
	)
}

// Return the token contents associated with the generator
//
// Thread-safe
func (tg *tokenGenerator) Get() (token string, err error) {
	// If an external provider is configured, delegate entirely to it.
	if tg.externalProvider != nil {
		return tg.externalProvider.Get()
	}

	// First, see if the existing token is valid
	info := tg.Token.Load()
	if info != nil && time.Until(info.Expiry) > 0 && info.Contents != "" {
		// if AcquireToken is enabled and the token is unacceptable, clear the cache and force a new token to be generated
		if tg.mayAcquire() && tg.DirResp != nil && !tg.usingUnacceptableToken.Load() &&
			!tokenIsAcceptable(info.Contents, tg.Destination.Path, *tg.DirResp, config.TokenGenerationOpts{Operation: tg.Operation}) {
			tg.Token.Store(nil) // clear the cache and force a new token to be generated
			log.Debugln("Token is not acceptable; clearing cache")
		} else {
			return info.Contents, nil
		}
	}

	// If not, always invoke the synchronized "Do".  It will
	// re-check the cache and, if still invalid, regenerate the token
	tokenGeneric, err, _ := tg.Sync.Do("", tg.getToken)
	if err != nil {
		return
	}
	if tokenStr, ok := tokenGeneric.(string); ok {
		token = tokenStr
		return
	}
	// Should be impossible -- getToken should always return a string
	err = errors.Errorf("token generator failed by returning object of type %T", tokenGeneric)
	return
}

// Given jwtSerialized, a serialized JWT, return whether or not the scopes
// would authorize the given objectName based on the information in dirResp.
func tokenIsAcceptable(jwtSerialized string, objectName string, dirResp server_structs.DirectorResponse, opts config.TokenGenerationOpts) bool {
	tok, err := token.UnsafeParseClaims(jwtSerialized)
	if err != nil {
		// token.UnsafeParseClaims disables claim validation (jwt.WithValidate(false)),
		// so in practice err here is never jwt.ErrTokenExpired -- only a structurally
		// malformed token lands in this branch. The expired-token check is kept anyway
		// as a defensive guard in case UnsafeParseClaims's validation behavior ever
		// changes; today it's unreachable, so this always logs at Warning.
		if errors.Is(err, jwt.ErrTokenExpired()) {
			log.Debugln("Failed to parse token:", err)
		} else {
			log.Warningln("Failed to parse token:", err)
		}
		return false
	}

	// Accept either a WLCG token (wlcg.ver) or a SciToken (ver starting “scitokens:”)
	var isWLCG, isSci bool

	if wlcgVer, ok := tok.Get("wlcg.ver"); ok && wlcgVer != nil {
		isWLCG = true
	}
	if ver, ok := tok.Get("ver"); ok {
		// Based on the scitoken official docs(https://scitokens.org/technical_docs/Verification),
		// the correct behavior for the `ver` claim is `scitoken:2.0` (singular). However, to maintain
		// backward compatibility and typo tolerance, Pelican should keep accepting `scitokens:2.0` too.
		// This implementation is inspired by the scitoken check in scitokens-cpp library.
		if s, ok2 := ver.(string); ok2 && (strings.HasPrefix(s, "scitoken:2.0") || strings.HasPrefix(s, "scitokens:2.0")) {
			isSci = true
		}
	}
	if !isWLCG && !isSci {
		return false
	}

	// Ensure the token issuer matches one of the issuers in the director response, if provided
	if len(dirResp.XPelTokGenHdr.Issuers) > 0 {
		issVal, ok := tok.Get("iss")
		if !ok {
			return false
		}
		issStr, ok := issVal.(string)
		if !ok {
			return false
		}
		foundIssuer := false
		for _, u := range dirResp.XPelTokGenHdr.Issuers {
			if u != nil && issStr == u.String() {
				foundIssuer = true
				break
			}
		}
		if !foundIssuer {
			return false
		}
	}

	osdfPathCleaned := path.Clean(objectName)
	if !strings.HasPrefix(osdfPathCleaned, dirResp.XPelNsHdr.Namespace) {
		return false
	}

	// For some issuers, the token base path is distinct from the OSDF base path.
	// Example:
	// - Issuer base path: `/chtc`
	// - Namespace path: `/chtc/PROTECTED`
	// In this case, we want to strip out the issuer base path, not the
	// namespace one, in order to see if the token has the right privs.

	// TODO: Come back and figure out how to resolve this in the case that there are multiple issuers or multiple base paths.
	targetResource := path.Clean("/" + osdfPathCleaned[len(dirResp.XPelNsHdr.Namespace):])
	if len(dirResp.XPelTokGenHdr.Issuers) >= 0 && len(dirResp.XPelTokGenHdr.BasePaths) > 0 && dirResp.XPelTokGenHdr.BasePaths[0] != "" {
		targetResource = path.Clean("/" + osdfPathCleaned[len(dirResp.XPelTokGenHdr.BasePaths[0]):])
	}

	scopesIface, ok := tok.Get("scope")
	if !ok {
		return false
	}
	scopes, ok := scopesIface.(string)
	if !ok {
		return false
	}

	return hasAcceptableScope(scopes, isWLCG, isSci, targetResource, opts)
}

// parseScope splits a scope string into authorization and resource parts.
// If no colon is present, returns the entire scope as authz with empty resource.
func parseScope(scope string) (authz, resource string, hasResource bool) {
	parts := strings.SplitN(scope, ":", 2)
	if len(parts) == 1 {
		return parts[0], "", false
	}
	return parts[0], parts[1], true
}

// hasAcceptableScope checks whether the space-separated scope string satisfies
// ALL operation requirements. For multi-operation requests (e.g. Read+Write),
// each operation must be independently satisfied by at least one scope.
func hasAcceptableScope(scopes string, isWLCG, isSci bool, targetResource string, opts config.TokenGenerationOpts) bool {
	// Build a requirement for each distinct operation type requested.
	type requirement struct {
		check     func(authz string) bool
		satisfied bool
	}
	var requirements []*requirement

	if opts.Operation.IsEnabled(config.TokenRead) || opts.Operation.IsEnabled(config.TokenSharedRead) || opts.Operation.IsEnabled(config.TokenList) {
		requirements = append(requirements, &requirement{
			check: func(authz string) bool {
				return (isWLCG && authz == token_scopes.Wlcg_Storage_Read.String()) ||
					(isSci && authz == token_scopes.Scitokens_Read.String())
			},
		})
	}
	if opts.Operation.IsEnabled(config.TokenWrite) || opts.Operation.IsEnabled(config.TokenSharedWrite) {
		requirements = append(requirements, &requirement{
			check: func(authz string) bool {
				return (isWLCG && (authz == token_scopes.Wlcg_Storage_Modify.String() || authz == token_scopes.Wlcg_Storage_Create.String())) ||
					(isSci && authz == token_scopes.Scitokens_Write.String())
			},
		})
	}
	if opts.Operation.IsEnabled(config.TokenDelete) {
		requirements = append(requirements, &requirement{
			check: func(authz string) bool {
				return (isWLCG && authz == token_scopes.Wlcg_Storage_Modify.String()) ||
					(isSci && authz == token_scopes.Scitokens_Write.String())
			},
		})
	}

	if opts.Operation.IsEnabled(config.TokenStage) {
		requirements = append(requirements, &requirement{
			check: func(authz string) bool {
				return isWLCG && authz == token_scopes.Wlcg_Storage_Stage.String()
			},
		})
	}

	// If no operations are requested, there is nothing to validate against.
	if len(requirements) == 0 {
		return false
	}

	for _, scope := range strings.Fields(scopes) {
		authz, resource, hasResource := parseScope(scope)
		if authz == "" {
			continue
		}

		// Check resource path: if the scope has a resource, it must match.
		if hasResource && !matchesResource(targetResource, resource, opts.Operation) {
			continue
		}

		// Mark any requirement whose authz predicate matches.
		for _, req := range requirements {
			if !req.satisfied && req.check(authz) {
				req.satisfied = true
			}
		}
	}

	// All requirements must be satisfied.
	for _, req := range requirements {
		if !req.satisfied {
			return false
		}
	}
	return true
}

// matchesResource checks if the target resource matches the scope resource.
// For shared URLs, exact matches are preferred, but prefix matching is also acceptable.
func matchesResource(targetResource, scopeResource string, operation config.TokenOperation) bool {
	isSharedOperation := operation.IsEnabled(config.TokenSharedWrite) || operation.IsEnabled(config.TokenSharedRead)

	// Normalize paths for comparison: remove trailing slashes (except for root "/")
	// A scope like "/gluex/" should match both "/gluex/something" and "/gluex"
	targetNorm := targetResource
	if len(targetNorm) > 1 && strings.HasSuffix(targetNorm, "/") {
		targetNorm = strings.TrimSuffix(targetNorm, "/")
	}
	scopeNorm := scopeResource
	if len(scopeNorm) > 1 && strings.HasSuffix(scopeNorm, "/") {
		scopeNorm = strings.TrimSuffix(scopeNorm, "/")
	}

	// For shared operations, exact match on normalized paths is required.
	// For non-shared operations, prefix matching is acceptable.
	if isSharedOperation {
		return targetNorm == scopeNorm
	}
	return strings.HasPrefix(targetResource, scopeResource) ||
		strings.HasPrefix(targetNorm, scopeNorm)
}

func isValidWLCGScope(authz string, operation config.TokenOperation) bool {
	switch {
	case operation.IsEnabled(config.TokenWrite) || operation.IsEnabled(config.TokenSharedWrite):
		return authz == token_scopes.Wlcg_Storage_Modify.String() || authz == token_scopes.Wlcg_Storage_Create.String()
	case operation.IsEnabled(config.TokenDelete):
		return authz == token_scopes.Wlcg_Storage_Modify.String()
	case operation.IsEnabled(config.TokenRead) || operation.IsEnabled(config.TokenSharedRead):
		return authz == token_scopes.Wlcg_Storage_Read.String()
	default:
		return false
	}
}

func isValidSciScope(authz string, operation config.TokenOperation) bool {
	switch {
	case operation.IsEnabled(config.TokenWrite) || operation.IsEnabled(config.TokenSharedWrite):
		return authz == token_scopes.Scitokens_Write.String()
	case operation.IsEnabled(config.TokenDelete):
		return authz == token_scopes.Scitokens_Write.String()
	case operation.IsEnabled(config.TokenRead) || operation.IsEnabled(config.TokenSharedRead):
		return authz == token_scopes.Scitokens_Read.String()
	default:
		return false
	}
}

// Return whether the JWT represented by jwtSerialized is valid.
//
// Valid means that the current time is after the `nbf` ("not before")
// claim and before the `exp` ("expiration") claim.
//
// If valid, then the function also returns the expiration time.
func tokenIsValid(jwtSerialized string) (valid bool, expiry time.Time) {
	tok, err := token.UnsafeParseClaims(jwtSerialized)
	if err != nil {
		// token.UnsafeParseClaims disables claim validation (jwt.WithValidate(false)),
		// so err here is never jwt.ErrTokenExpired in practice -- only a structurally
		// malformed token reaches this branch (the real exp check happens below, via
		// jwt.Validate). Kept as a defensive guard in case UnsafeParseClaims's
		// validation behavior ever changes; today it's unreachable, so this always
		// logs at Warning.
		if errors.Is(err, jwt.ErrTokenExpired()) {
			log.Debugln("Failed to parse token:", err) // Only convert to debug message if it's indeed an expired token
		} else {
			log.Warningln("Failed to parse token:", err)
		}
		return
	}

	// Zero-skew validation is intentional here.
	// Applying a leeway could allow the client to reuse a token
	// that is just about to expire
	// and might already be rejected by the server.
	if err := jwt.Validate(tok); err != nil {
		// Only report expired token in debug mode. It's very common.
		// Report it every time as a warning message may scare users.
		if errors.Is(err, jwt.ErrTokenExpired()) {
			log.Debugln("Token is invalid:", err)
		} else {
			log.Warningln("Token is invalid:", err)
		}
		return false, tok.Expiration()
	}

	valid = true
	expiry = tok.Expiration()
	return
}

func tokenIsExpired(jwtSerialized string) (expired bool, expiry time.Time, err error) {
	tok, err := token.UnsafeParseClaims(jwtSerialized)
	if err != nil {
		return
	}
	return tok.Expiration().Before(time.Now()), tok.Expiration(), nil
}

// stageClientScope is the scope a client registration needs before its tokens
// can carry storage.stage.
const stageClientScope = "storage.stage:/"

// registrationSuffices reports whether a client registration can obtain tokens
// for an operation.  Only staging is in doubt: registrations are made without
// its scope, which an issuer without archival storage may not know, until a
// user first stages something.
func registrationSuffices(entry *config.PrefixEntry, operation config.TokenOperation) bool {
	if entry.ClientID == "" || entry.ClientSecret == "" {
		return false
	}
	return !operation.IsEnabled(config.TokenStage) || slices.Contains(entry.ClientScopes, stageClientScope)
}

func registerClient(dirResp server_structs.DirectorResponse, operation config.TokenOperation) (*config.PrefixEntry, error) {
	issuers := dirResp.XPelTokGenHdr.Issuers
	if len(issuers) == 0 {
		return nil, fmt.Errorf("no issuer information for prefix '%s' is provided", dirResp.XPelNsHdr.Namespace)
	}
	issuerUrl := issuers[0].String()
	issuer, err := config.GetIssuerMetadata(issuerUrl)
	if err != nil {
		return nil, err
	}
	if issuer.RegistrationURL == "" {
		return nil, errors.Errorf("issuer %s does not support dynamic client registration", issuerUrl)
	}

	scopes := []string{"offline_access", "wlcg", "storage.read:/", "storage.modify:/", "storage.create:/"}
	if operation.IsEnabled(config.TokenStage) {
		scopes = append(scopes, stageClientScope)
	}
	drcp := oauth2.DCRPConfig{ClientRegistrationEndpointURL: issuer.RegistrationURL, Transport: config.GetTransport(), Metadata: oauth2.Metadata{
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
		ResponseTypes:           []string{"code"},
		ClientName:              "OSDF Command Line Client",
		Scopes:                  scopes,
	}}

	resp, err := drcp.Register()
	if err != nil {
		return nil, err
	}
	newEntry := config.PrefixEntry{
		Prefix: dirResp.XPelNsHdr.Namespace,
		ClientRegistration: config.ClientRegistration{
			ClientID:                resp.ClientID,
			ClientSecret:            resp.ClientSecret,
			ClientScopes:            scopes,
			RegistrationAccessToken: resp.RegistrationAccessToken,
			RegistrationClientURI:   resp.RegistrationClientURI,
		},
	}
	return &newEntry, nil
}

// usableToken returns an unexpired token from a prefix's stored ones that is
// acceptable for the operation, or "".
func usableToken(entry *config.PrefixEntry, objectPath string, dirResp server_structs.DirectorResponse, opts config.TokenGenerationOpts) string {
	for _, token := range entry.Tokens {
		if tokenIsAcceptable(token.AccessToken, objectPath, dirResp, opts) {
			if valid, _ := tokenIsValid(token.AccessToken); valid {
				log.Debugln("Returning an unexpired token from cache")
				return token.AccessToken
			}
		}
	}
	return ""
}

// carryOverTokens returns what a new client registration keeps of the tokens
// the registration it replaces obtained: those not yet expired, without their
// refresh tokens.  An issuer refuses a refresh token from any client but the
// one it was issued to, so kept with the new registration's credentials they
// would fail to refresh, and, ahead of the tokens the new registration
// obtains, stop those being refreshed.
func carryOverTokens(tokens []config.TokenEntry) []config.TokenEntry {
	kept := make([]config.TokenEntry, 0, len(tokens))
	for _, token := range tokens {
		if tokenEntryExpired(token) {
			continue
		}
		token.RefreshToken = ""
		kept = append(kept, token)
	}
	return kept
}

// pruneDeadTokens drops the tokens that have expired and cannot be refreshed.
func pruneDeadTokens(tokens []config.TokenEntry) []config.TokenEntry {
	return slices.DeleteFunc(tokens, func(token config.TokenEntry) bool {
		return token.RefreshToken == "" && tokenEntryExpired(token)
	})
}

// tokenEntryExpired reports whether a stored token has expired, going by the
// token itself where it can be read and by the expiry stored beside it
// otherwise.
func tokenEntryExpired(token config.TokenEntry) bool {
	if expired, _, err := tokenIsExpired(token.AccessToken); err == nil {
		return expired
	}
	return token.Expiration <= time.Now().Unix()
}

// Given a URL and a director Response, attempt to acquire a valid
// token for that URL.
// RefreshTokenEntry refreshes a single stored token in place using the OAuth2
// client registration that obtained it and the given issuer's token endpoint.
// On success it updates the entry's access token, expiration, and (when the
// issuer rotates it) refresh token. It does NOT persist the change to disk. The
// OAuth2 refresh-token grant is non-interactive.
func RefreshTokenEntry(reg config.ClientRegistration, tok *config.TokenEntry, issuer string) error {
	if tok.RefreshToken == "" {
		return errors.New("token has no refresh token")
	}
	issuerInfo, err := config.GetIssuerMetadata(issuer)
	if err != nil {
		return err
	}
	upstreamConfig := oauth2_upstream.Config{
		ClientID:     reg.ClientID,
		ClientSecret: reg.ClientSecret,
		Endpoint: oauth2_upstream.Endpoint{
			AuthURL:  issuerInfo.AuthURL,
			TokenURL: issuerInfo.TokenURL,
		},
	}
	upstreamToken := oauth2_upstream.Token{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Expiry:       time.Unix(0, 0),
	}
	httpClient := &http.Client{Transport: config.GetTransport()}
	ctx := context.WithValue(context.Background(), oauth2_upstream.HTTPClient, httpClient)
	newToken, err := upstreamConfig.TokenSource(ctx, &upstreamToken).Token()
	if err != nil {
		return err
	}
	tok.AccessToken = newToken.AccessToken
	// Some issuers omit expires_in on a refresh grant; golang.org/x/oauth2 then
	// leaves Expiry as the zero time.Time, whose Unix() is a large negative
	// number. The refresh loop reads that as "already expired" and would
	// re-refresh this credential every cycle, hammering the issuer. Fall back to
	// a conservative default lifetime so we refresh on a sane cadence instead.
	if newToken.Expiry.IsZero() {
		tok.Expiration = time.Now().Add(time.Hour).Unix()
	} else {
		tok.Expiration = newToken.Expiry.Unix()
	}
	if len(newToken.RefreshToken) != 0 {
		tok.RefreshToken = newToken.RefreshToken
	}
	return nil
}

func AcquireToken(destination *url.URL, dirResp server_structs.DirectorResponse, opts config.TokenGenerationOpts) (string, error) {

	log.Debugln("Acquiring a token from configuration and OAuth2")

	nsPrefix := dirResp.XPelNsHdr.Namespace

	switch tokStrategy := dirResp.XPelTokGenHdr.Strategy; tokStrategy {
	case server_structs.OAuthStrategy:
	case server_structs.VaultStrategy:
		return "", fmt.Errorf("vault credential generation strategy is not supported")
	default:
		return "", fmt.Errorf("unknown credential generation strategy (%s) for prefix %s",
			tokStrategy, nsPrefix)
	}

	issuers := dirResp.XPelTokGenHdr.Issuers
	if len(issuers) == 0 {
		return "", fmt.Errorf("no issuer information for prefix '%s' is provided", nsPrefix)
	}

	issuer := issuers[0].String()
	if len(issuer) == 0 {
		return "", fmt.Errorf("issuer URL for prefix %s is unknown", nsPrefix)
	}

	osdfConfig, err := config.GetCredentialConfigContents()
	if err != nil {
		return "", err
	}

	fc, prefixIdx := osdfConfig.FindOauthClient(opts.DiscoveryURL, nsPrefix)
	var prefixEntry *config.PrefixEntry
	newEntry := false
	tryTokenGen := false
	if prefixIdx < 0 {
		// We prefer to generate a token over registering a new client.
		if token, err := generateToken(destination, dirResp, opts); err == nil && token != "" {
			log.Debugln("Successfully generated a new token from a local key")
			return token, nil
		}
		tryTokenGen = true

		log.Infof("Prefix configuration for %s not in configuration file; will request new client", nsPrefix)
		prefixEntry, err = registerClient(dirResp, opts.Operation)
		if err != nil {
			return "", err
		}
		fc.OauthClient = append(fc.OauthClient, *prefixEntry)
		prefixEntry = &fc.OauthClient[len(fc.OauthClient)-1]
		newEntry = true
	} else {
		prefixEntry = &fc.OauthClient[prefixIdx]
		if !registrationSuffices(prefixEntry, opts.Operation) {
			// A usable token may be on hand all the same, from before.
			if token := usableToken(prefixEntry, destination.Path, dirResp, opts); token != "" {
				return token, nil
			}

			// Similarly, here, generate a token before registering a new client.
			if token, err := generateToken(destination, dirResp, opts); err == nil && token != "" {
				log.Debugln("Successfully generated a new token from a local key")
				return token, nil
			}
			tryTokenGen = true

			if prefixEntry.ClientID == "" || prefixEntry.ClientSecret == "" {
				log.Infof("Prefix configuration for %s missing OAuth2 client information", nsPrefix)
			} else {
				log.Infof("OAuth2 client for %s cannot obtain tokens to stage; registering a new one", nsPrefix)
			}
			tokens := prefixEntry.Tokens
			prefixEntry, err = registerClient(dirResp, opts.Operation)
			if err != nil {
				return "", err
			}
			prefixEntry.Tokens = carryOverTokens(tokens)
			fc.OauthClient[prefixIdx] = *prefixEntry
			newEntry = true
		}
	}
	if newEntry {
		if err = config.UpsertPrefixEntry(opts.DiscoveryURL, prefixEntry); err != nil {
			log.Warningln("Failed to save new token to configuration file:", err)
		}
	}

	// First search for an acceptable and unexpired token.
	if token := usableToken(prefixEntry, destination.Path, dirResp, opts); token != "" {
		return token, nil
	}

	// If no acceptable and unexpired token is found, search for an acceptable token to refresh.
	var tokenToRefresh *config.TokenEntry = nil
	for idx, token := range prefixEntry.Tokens {
		if token.RefreshToken == "" {
			continue
		}
		if tokenIsAcceptable(token.AccessToken, destination.Path, dirResp, opts) {
			tokenToRefresh = &prefixEntry.Tokens[idx]
			break
		}
	}

	if tokenToRefresh != nil {
		// We have a reasonable token; let's try refreshing it.
		if err := RefreshTokenEntry(prefixEntry.ClientRegistration, tokenToRefresh, issuer); err != nil {
			// Only report expired token in debug mode. It's very common.
			// Report it every time as a warning message may scare users.
			log.Debugln("Failed to renew an expired token:", err)
		} else {
			if err = config.UpsertPrefixEntry(opts.DiscoveryURL, prefixEntry); err != nil {
				log.Warningln("Failed to save new token to configuration file:", err)
			}
			return tokenToRefresh.AccessToken, nil
		}
	}

	// If here, we've got a valid OAuth2 client credential but didn't have any luck refreshing -
	// try generating the token before requiring a potentially user-interactive flow.
	if !tryTokenGen {
		if token, err := generateToken(destination, dirResp, opts); err == nil && token != "" {
			log.Debugln("Successfully generated a new token from a local key")
			return token, nil
		}
	}

	// The only remaining option requires the interactive OAuth2 device-code
	// flow. Callers without a controlling terminal (e.g. the client agent)
	// set NonInteractive so we fail with an actionable error instead of
	// blocking on a prompt the user will never see.
	if opts.NonInteractive {
		return "", error_codes.NewAuthorizationError(fmt.Errorf("no usable token in the wallet for %s and interactive acquisition is disabled; acquire credentials first (e.g. via the CLI)", destination.Path))
	}

	token, err := oauth2.AcquireToken(issuer, prefixEntry, dirResp, destination.Path, opts)
	if errors.Is(err, oauth2.ErrUnknownClient) {
		// We use anonymously-registered clients; OA4MP can periodically garbage collect these to prevent DoS
		// In this case, we register a new client and try to acquire again.
		log.Infof("Identity provider does not know the client for %s; registering a new one", nsPrefix)
		prefixEntry, err = registerClient(dirResp, opts.Operation)
		if err != nil {
			return "", errors.Wrap(err, "re-registration error (identity provider does not recognize our client)")
		}
		// prefixIdx is -1 when this prefix was freshly registered earlier in
		// this call (it was appended, not found at an index); only update the
		// in-memory slice in place when we have a real index. UpsertPrefixEntry
		// persists by Prefix match in either case.
		if prefixIdx >= 0 {
			fc.OauthClient[prefixIdx] = *prefixEntry
		}
		if err = config.UpsertPrefixEntry(opts.DiscoveryURL, prefixEntry); err != nil {
			log.Warningln("Failed to save new token to configuration file:", err)
		}

		if token, err = oauth2.AcquireToken(issuer, prefixEntry, dirResp, destination.Path, opts); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}

	if token == nil {
		return "", fmt.Errorf("issuer %s returned an empty token response", issuer)
	}

	// At this point, we have a freshly acquired credential. tokenIsAcceptable can still fail only if:
	//  - the token lacks the storage scope required for the requested operation; or
	//  - the token is not valid for the director-provided namespace/base-path.
	// Issuer mismatches are handled earlier by oauth2.AcquireToken and will not reach this check.
	if !tokenIsAcceptable(token.AccessToken, destination.Path, dirResp, opts) {
		return "", error_codes.NewAuthorizationError(fmt.Errorf("acquired token not valid for %s (missing scope or namespace/base-path mismatch)", destination.Path))
	}

	prefixEntry.Tokens = append(pruneDeadTokens(prefixEntry.Tokens), *token)

	if err = config.UpsertPrefixEntry(opts.DiscoveryURL, prefixEntry); err != nil {
		log.Warningln("Failed to save new token to configuration file:", err)
	}

	return token.AccessToken, nil
}

// Given a URL and a known public key, determine whether the public key
// is valid for the issuer URL.
//
// If valid, returns the corresponding keyId and sets found to true.
func findKeyId(url string, ecPubKey *ecdsa.PublicKey) (keyid string, found bool) {
	// Next, download the public keys for the issuer
	ctx := context.Background()
	issuerInfo, err := config.GetIssuerMetadata(url)
	if err != nil {
		log.Debugln("Failed to get metadata for", url, ":", err)
		return
	}
	client := &http.Client{Transport: config.GetTransport()}
	fetchOption := jwk.WithHTTPClient(client)
	jwks, err := jwk.Fetch(ctx, issuerInfo.JwksUri, fetchOption)
	if err != nil {
		log.Debugln("Failed to fetch the JWKS:", err)
		return
	}
	keyIter := jwks.Keys(ctx)
	for keyIter.Next(ctx) {
		pair := keyIter.Pair()
		key, ok := pair.Value.(jwk.Key)
		if !ok {
			log.Debugln("Decode of JWK in return JWKS failed")
			continue
		}
		var ecPubKey2 ecdsa.PublicKey
		if err = key.Raw(&ecPubKey2); err != nil {
			log.Debugln("Failed to convert public key:", err)
			continue
		}
		if ecPubKey2.Equal(ecPubKey) {
			return key.KeyID(), true
		}
	}
	return
}

// Check to see if there's a copy of the issuer's pubkey locally; if so, generate an appropriate token directly.
func generateToken(destination *url.URL, dirResp server_structs.DirectorResponse, opts config.TokenGenerationOpts) (tkn string, err error) {
	// Check to see if a private key is installed locally
	key, err := config.GetIssuerPrivateJWK()
	if err != nil {
		log.Debugln("Cannot generate a token locally as private key is not present:", err)
		return
	}
	log.Debugln("Trying to generate a token locally from issuer private key")
	pubKey, err := key.PublicKey()
	if err != nil {
		log.Debugln("Cannot generate a token locally as the public key cannot be generated:", err)
		return
	}
	var ecPubKey ecdsa.PublicKey
	if err = pubKey.Raw(&ecPubKey); err != nil {
		log.Debugln("Failed to convert JWT pub key to ECDSA:", err)
		return
	}

	log.Debugln("Searching issuer public keys for matching key")
	// Next, download the public keys for the issuer
	var found bool
	var keyId, issuer string
	for _, issuerUrl := range dirResp.XPelAuthHdr.Issuers {
		if issuerUrl == nil {
			continue
		}
		issuer = issuerUrl.String()
		keyId, found = findKeyId(issuer, &ecPubKey)
		if found {
			break
		}
	}
	if !found {
		log.Debugln("Failed to find public key at issuer corresponding to local public key")
		return
	}

	tc, err := token.NewTokenConfig(token.WlcgProfile{})
	if err != nil {
		return
	}
	tc.AddAudienceAny()
	tc.Issuer = issuer
	tc.Lifetime = time.Hour
	tc.Subject = "client_token"
	scopes := []token_scopes.ResourceScope{}
	base := path.Clean(dirResp.XPelNsHdr.Namespace)
	dest := path.Clean(destination.Path)

	after, found := strings.CutPrefix(dest, base)
	if !found {
		err = errors.New("Destination resource not inside director-provided namespace")
		return
	}

	ops := []struct {
		enabled bool
		scope   token_scopes.TokenScope
	}{
		{opts.Operation.IsEnabled(config.TokenRead) || opts.Operation.IsEnabled(config.TokenSharedRead), token_scopes.Wlcg_Storage_Read},
		{opts.Operation.IsEnabled(config.TokenWrite) || opts.Operation.IsEnabled(config.TokenSharedWrite), token_scopes.Wlcg_Storage_Create},
		{opts.Operation.IsEnabled(config.TokenDelete), token_scopes.Wlcg_Storage_Modify},
		{opts.Operation.IsEnabled(config.TokenList), token_scopes.Wlcg_Storage_Read},
		{opts.Operation.IsEnabled(config.TokenStage), token_scopes.Wlcg_Storage_Stage},
	}

	for _, op := range ops {
		if op.enabled {
			scopes = append(scopes, token_scopes.NewResourceScope(op.scope, after))
		}
	}
	tc.AddResourceScopes(scopes...)

	err = key.Set("kid", keyId)
	if err != nil {
		return
	}
	tkn, err = tc.CreateTokenWithKey(key)
	return
}
