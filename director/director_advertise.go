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

package director

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/jellydator/ttlcache/v3"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/version"
)

// Server routines for managing the known directors

type (
	// Helper structure for recording both the advertising token and its expiration
	advertiseToken struct {
		token  string
		expiry time.Time
	}

	// Helper type to ensure the context key is unique
	ContextKey string

	// Structure representing a remote director and the
	// channel to interact with the corresponding goroutine
	directorInfo struct {
		// ad is the most recent DirectorAd for this remote director.  It is
		// replaced as newer ads arrive (under directorAdMutex) but is also read
		// by the long-lived forwarding goroutines, which do NOT hold the lock;
		// it is therefore an atomic.Pointer so those reads are race-free (and
		// still observe ad updates).
		ad             atomic.Pointer[server_structs.DirectorAd]
		forwardAdChan  chan *forwardAdInfo // Channel for ads for forwarding from the director handler to the internal buffer
		internalAdChan chan *forwardAdInfo // Channel for ads from the internal buffer to the HTTP client forwarder goroutine.
		cancel         context.CancelFunc
		token          advertiseToken
	}

	// Information needed to forward an ad to a remote director
	forwardAdInfo struct {
		key        string
		adType     server_structs.ServerType
		contents   *bytes.Buffer
		serverBase server_structs.ServerBaseAd
	}

	// Wire representation of a forwarded ad
	//
	// We provided both the director that produced the ad and the
	// ad itself.  Having the director ad helps detect forwarding
	// loops -- we can break early if we detect we're talking to ourself!
	forwardAd struct {
		DirectorAd *server_structs.DirectorAd      `json:"director-ad" doc:"The director's own advertisement, when ad-type is Director"`
		AdType     string                          `json:"ad-type" doc:"The kind of advertisement: Director, Origin or Cache"`
		Now        time.Time                       `json:"now" doc:"When the sender sent the ad; used to correct clock skew"`
		ServiceAd  *server_structs.OriginAdvertise `json:"service-ad,omitempty" doc:"The forwarded origin or cache advertisement, when ad-type is Origin or Cache"`
		SeenBy     []string                        `json:"seen-by,omitempty" doc:"The directors that have already processed this ad"`
	}
)

var (
	directorAds = ttlcache.New(
		ttlcache.WithTTL[string, *directorInfo](15*time.Minute),
		ttlcache.WithDisableTouchOnHit[string, *directorInfo](),
	)
	directorAdMutex = sync.RWMutex{}

	// Determine the name of the director; only done once
	directorNameOnce  sync.Once
	directorName      string
	directorNameError error
)

const (
	// Context value key; used to store a second context that will
	// indicate the advertising should stop.
	//
	// Meant mostly for unit tests; advertising ads is essential
	// functionality.
	AdvertiseShutdownKey ContextKey = "advertise_shutdown"

	// SkewThreshold is the minimum clock skew that triggers expiration time correction.
	// Skews at or below this threshold are considered negligible and do not require adjustment.
	SkewThreshold = 100 * time.Millisecond
)

// CorrectTimeSkew adjusts an expiration time to account for clock skew between sender and receiver.
//
// When clock skew exceeds SkewThreshold, the expiration is recalculated based on the original
// ad lifetime (sentExpiry - sentAt) applied to receivedAt. This ensures the ad remains valid
// for its intended lifetime from the receiver's perspective.
//
// Returns the original expiration unchanged if skew is within threshold or lifetime is non-positive.
func CorrectTimeSkew(sentAt, sentExpiry, receivedAt time.Time) time.Time {
	skew := receivedAt.Sub(sentAt)
	if skew > SkewThreshold || skew < -SkewThreshold {
		lifetime := sentExpiry.Sub(sentAt)
		if lifetime > 0 {
			return receivedAt.Add(lifetime)
		}
	}
	return sentExpiry
}

var directorListDirectorsRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.DirectorAd]](huma.Operation{
	OperationID: "directorListDirectors",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/director/directors",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "List the directors known to this director",
})

// List all the directors known to this instance
func listDirectors(context.Context, *struct{}) (*httpapi.Response[[]server_structs.DirectorAd], error) {
	ads := make([]server_structs.DirectorAd, 0, directorAds.Len())
	func() {
		directorAdMutex.RLock()
		defer directorAdMutex.RUnlock()
		// If we are bootstrapping, we might not have gotten any director ads yet -- not even
		// our own!  In that case, pull some from the server_utils routine other modules use.
		if directorAds.Len() == 0 {
			ads = server_utils.GetDirectorAds()
		} else {
			// Use Items() instead of Range() to avoid race conditions with the cache's internal eviction goroutine
			items := directorAds.Items()
			for _, item := range items {
				if item.Value() != nil {
					if ad := item.Value().ad.Load(); ad != nil {
						ads = append(ads, *ad)
					}
				}
			}
		}
	}()
	return httpapi.OK(ads), nil
}

var directorRegisterDirectorRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "directorRegisterDirector",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/director/registerDirector",
	Tags:        []string{httpapi.TagDirector},
	Summary:     "Receive an advertisement forwarded by another director",
	Description: "Directors of a federation forward their own advertisements, and the origin and cache advertisements they receive, to each other. " +
		"Requires an `Authorization: Bearer` token issued by the federation with the `pelican.director_advertise` scope; " +
		"a failed check is answered with the status the verification produced.\n\n" +
		"For a forwarded origin or cache advertisement, the response of registering it (as for `registerOrigin`/`registerCache`) is written first " +
		"and the `Ad OK` body follows it in the same response. If the body cannot be parsed, the response is a 400 with no body.",
}, httpapi.RequestBody[forwardAd](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// registerDirectorAdHandler returns the typed handler of the registerDirector
// route.
func registerDirectorAdHandler(appCtx context.Context, egrp *errgroup.Group) httpapi.Handler[struct{}, httpapi.Response[server_structs.SimpleApiResp]] {
	return func(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
		return registerDirectorAd(appCtx, egrp, httpapi.GinContext(reqCtx))
	}
}

// Handle API call that registers the director ad from a remote client
func registerDirectorAd(appCtx context.Context, egrp *errgroup.Group, ctx *gin.Context) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	status, ok, err := token.Verify(ctx, token.AuthOption{
		Sources: []token.TokenSource{token.Header},
		Issuers: []token.TokenIssuer{token.FederationIssuer},
		Scopes:  []token_scopes.TokenScope{token_scopes.Pelican_DirectorAdvertise},
	})
	if !ok || err != nil {
		log.Warningf("Failed to verify director advertise token from %s: %v", ctx.ClientIP(), err)
		return nil, httpapi.Error(status, fmt.Sprint("Failed to verify the token: ", err))
	}

	fAd := forwardAd{}
	if err = ctx.MustBindWith(&fAd, binding.JSON); err != nil {
		// MustBindWith has already sent a bodyless 400.
		log.Errorln("Failed to bind JSON:", err)
		return nil, nil
	}
	directorAd := fAd.DirectorAd

	// Apply time-skew correction to expiration times if sender and receiver clocks differ significantly.
	now := time.Now()
	if fAd.DirectorAd != nil {
		fAd.DirectorAd.Expiration = CorrectTimeSkew(fAd.Now, fAd.DirectorAd.Expiration, now)
	}
	if fAd.ServiceAd != nil {
		fAd.ServiceAd.Expiration = CorrectTimeSkew(fAd.Now, fAd.ServiceAd.Expiration, now)
	}

	if fAd.AdType == server_structs.DirectorType.String() {
		if directorAd.Name != "" {
			func() {
				directorAdMutex.Lock()
				defer directorAdMutex.Unlock()
				updateInternalDirectorCache(ctx, egrp, directorAd)
			}()
		}
	} else if fAd.AdType == server_structs.CacheType.String() || fAd.AdType == server_structs.OriginType.String() {
		if fAd.ServiceAd == nil {
			log.Debugln("Received registration of type", fAd.AdType, "with missing service ad")
			return nil, httpapi.Error(http.StatusBadRequest, "Bad request. Service ad is missing in forward request")
		}
		sType := server_structs.CacheType
		if fAd.AdType == server_structs.OriginType.String() {
			sType = server_structs.OriginType
		}
		// finishRegisterServeAd writes its response through ctx, and the
		// "Ad OK" body below is written after it. Kept as is.
		finishRegisterServeAd(appCtx, ctx, fAd.ServiceAd, sType)
		if ctx.IsAborted() {
			return nil, nil
		}

		forwardServiceAd(appCtx, fAd.ServiceAd, sType, fAd.SeenBy)

	} else {
		log.Debugln("Received registration of unrecognized type", fAd.AdType)
		return nil, httpapi.Error(http.StatusBadRequest, "Bad request. Invalid ad type for forwarding")
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "Ad OK",
	}), nil
}

// Given an ad received from a remote service (e.g., a cache or origin),
// forward it to all known directors in the federation.
//
// The seenBy list contains the names of directors that have already processed
// this ad. The current director is added to seenBy before forwarding, and any
// director already in seenBy is skipped. This prevents infinite forwarding
// loops when 3 or more directors are present.
func forwardServiceAd(engineCtx context.Context, serviceAd *server_structs.OriginAdvertise, sType server_structs.ServerType, seenBy []string) {
	name, err := getMyName(engineCtx)
	if err != nil {
		log.Errorln("This Director does not know its own name (cannot forward service ad):", err)
		return
	}
	seenBy = append(slices.Clone(seenBy), name)

	directorAdMutex.RLock()
	defer directorAdMutex.RUnlock()
	// Use Items() instead of Range() to avoid race conditions with the cache's internal eviction goroutine
	items := directorAds.Items()
	for _, item := range items {
		dinfo := item.Value()
		ad := dinfo.ad.Load()
		if ad == nil {
			continue
		}
		if slices.Contains(seenBy, ad.Name) {
			continue
		}
		if self, err := server_utils.IsDirectorAdFromSelf(engineCtx, ad); err == nil && !self {
			dinfo.forwardService(engineCtx, serviceAd, sType, seenBy)
		}
	}
}

// Forward a director ad to the single director represented by the `dir` object.
//
// Note: the implementation is similar to `forwardService` but there are two
// functions to avoid refactoring the DirectorAd and OriginAdvertise to have
// a common interface.
// advertiseURL returns the remote director's advertise URL from the current
// ad, reading the atomic pointer so it is safe to call from the forwarding
// goroutines without holding directorAdMutex.
func (dir *directorInfo) advertiseURL() string {
	if ad := dir.ad.Load(); ad != nil {
		return ad.AdvertiseUrl
	}
	return ""
}

func (dir *directorInfo) forwardDirector(ad *server_structs.DirectorAd) {
	forwardAd := &forwardAd{
		DirectorAd: ad,
		AdType:     server_structs.DirectorType.String(),
		Now:        time.Now(),
	}

	var buf *bytes.Buffer
	if adBytes, err := json.Marshal(forwardAd); err != nil {
		log.Errorln("Failed to marshal director ad to JSON when sending to", dir.advertiseURL(), ":", err)
		return
	} else {
		buf = bytes.NewBuffer(adBytes)
	}
	info := &forwardAdInfo{
		key:      ad.Name,
		adType:   server_structs.DirectorType,
		contents: buf,
	}
	info.serverBase.CopyFrom(ad)

	dir.forwardAdChan <- info
}

// Forward a given service ad (cache, origin) to the single director represented
// by the `dir` object.
//
// Internally, writes the forwarding information to a channel and the separate
// goroutine will do the sending.  This allows the goroutine to drop duplicate
// updates if they are received before one update to the upstream director is
// completed.
//
// The seenBy list tracks which directors have already processed this ad to
// prevent forwarding loops.
func (dir *directorInfo) forwardService(ctx context.Context, ad *server_structs.OriginAdvertise, sType server_structs.ServerType, seenBy []string) {
	name, err := getMyName(ctx)
	if err != nil {
		log.Errorln("This Director does not know its own name (cannot forward service ad):", err)
		return
	}
	adUrl := param.Director_AdvertiseUrl.GetString()
	if adUrl == "" {
		adUrl = param.Server_ExternalWebUrl.GetString()
	}
	directorAd := &server_structs.DirectorAd{
		AdvertiseUrl: adUrl,
	}
	directorAd.Initialize(name)
	forwardAd := &forwardAd{
		DirectorAd: directorAd,
		ServiceAd:  ad,
		AdType:     sType.String(),
		Now:        time.Now(),
		SeenBy:     seenBy,
	}

	var buf *bytes.Buffer
	if adBytes, err := json.Marshal(forwardAd); err != nil {
		log.Errorln("Failed to marshal service ad to JSON when sending to", dir.advertiseURL(), ":", err)
		return
	} else {
		buf = bytes.NewBuffer(adBytes)
	}
	info := &forwardAdInfo{
		key:      ad.Name,
		adType:   sType,
		contents: buf,
	}
	info.serverBase.CopyFrom(ad)

	dir.forwardAdChan <- info
}

// Launch two goroutines to handle the forwarding of director ads
//
// The first goroutine will buffer pending ads; it'll save the single, most-recent
// ad per known director endpoint.  The second goroutine will read on ad off the
// queue at a time and send it to the remote director
func (dir *directorInfo) launchForwardAds(ctx context.Context, egrp *errgroup.Group) {
	advertiseUrl := dir.advertiseURL()
	dir.internalAdChan = make(chan *forwardAdInfo) // Note no buffering: we only send an ad to the director forwarding goroutine when it is ready

	// This goroutine coalesces pending ads into only the latest update
	egrp.Go(func() error {
		pendingAds := make(map[string]*forwardAdInfo, 5)
		for {
			nextName := ""
			var nextAd *forwardAdInfo = nil
			// If there's nothing in the buffer, `nextChan` will be nil which
			// will prevent the write case in the `select` from firing.
			var nextChan chan *forwardAdInfo = nil
			for name, ad := range pendingAds {
				nextName = name
				nextAd = ad
				nextChan = dir.internalAdChan
				break
			}
			select {
			case <-ctx.Done():
				return nil
			case ad := <-dir.forwardAdChan:
				if existingAd := pendingAds[ad.key]; existingAd == nil {
					pendingAds[ad.key] = ad
				} else {
					if ad.serverBase.After(existingAd.serverBase) == server_structs.AdAfterTrue {
						pendingAds[ad.key] = ad
					}
				}
			case nextChan <- nextAd:
				delete(pendingAds, nextName)
			}
		}
	})

	egrp.Go(func() error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case ad := <-dir.internalAdChan:
				dir.sendAd(ctx, advertiseUrl, ad)
			}
		}
	})
}

// Generate a token appropriate for sending ads to another director in the same federation
func (dir *directorInfo) getDirectorToken(ctx context.Context) (string, error) {
	if time.Now().Add(time.Minute).Before(dir.token.expiry) {
		return dir.token.token, nil
	}

	tokenCfg := token.NewWLCGToken()
	tokenCfg.Lifetime = time.Minute * 20
	fedInfo, err := config.GetFederation(ctx)
	if err != nil {
		return "", err
	}
	tokenCfg.Issuer = fedInfo.DiscoveryEndpoint
	aud, err := token.GetWLCGAudience(dir.advertiseURL())
	if err != nil {
		return "", err
	}
	tokenCfg.AddAudiences(aud)
	tokenCfg.Subject, err = getMyName(ctx)
	if err != nil {
		return "", err
	}
	tokenCfg.AddScopes(token_scopes.Pelican_DirectorAdvertise)

	if token, err := tokenCfg.CreateToken(); err == nil {
		dir.token.token = token
		dir.token.expiry = time.Now().Add(tokenCfg.Lifetime)
	} else if time.Now().After(dir.token.expiry) {
		return "", err
	}
	return dir.token.token, nil
}

// Send a single ad to a remote director
func (dir *directorInfo) sendAd(ctx context.Context, directorUrlStr string, ad *forwardAdInfo) {
	token, err := dir.getDirectorToken(ctx)
	if err != nil {
		log.Errorln("Failed to create a token for forwarding ad to director", directorUrlStr, ":", err)
		return
	}

	directorUrl, err := url.Parse(directorUrlStr)
	if err != nil {
		log.Errorln("Failed to parse URL for forwarding ad to director:", directorUrlStr)
		return
	}
	directorUrl.Path, err = url.JoinPath(directorUrl.Path, "api", "v1.0", "director", "registerDirector")
	if err != nil {
		log.Errorln("Failed to determine location of director advertisement endpoint")
		return
	}

	client := config.GetClient()
	req, err := http.NewRequestWithContext(ctx, "POST", directorUrl.String(), ad.contents)
	if err != nil {
		log.Errorln("Failed to generate a new HTTP request:", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	userAgent := "pelican-director/" + version.GetVersion()
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		log.Errorln("Failed to send advertisement to", directorUrl.String(), ":", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Errorln("Remote director at", directorUrl.String(), "rejected our forwarded ad")
		body := make([]byte, 4096) // Read at most 4KB
		n, _ := io.ReadFull(resp.Body, body)
		if n > 0 {
			log.Debugln("Response body:", string(body[:n]))
		}
		return
	}
	_, err = io.Copy(io.Discard, resp.Body)
	if err != nil {
		log.Errorln("Remote director failed to send the response body", err)
		return
	}
}

// Return the name used by the service
//
// Utilizes server_utils.GetServerMetadata but caches the result in
// this module for faster lookups
func getMyName(ctx context.Context) (string, error) {
	directorNameOnce.Do(func() {
		var metadata server_structs.ServerRegistration
		metadata, directorNameError = server_utils.GetServerMetadata(ctx, server_structs.DirectorType)
		directorName = metadata.Name
	})
	if directorNameError != nil {
		return "", directorNameError
	}
	return directorName, nil
}

// Create an ad representing the current director service and forward it to all known
// directors (except myself).
func sendMyAd(ctx context.Context) {
	// Check if context is cancelled before accessing the cache
	select {
	case <-ctx.Done():
		return
	default:
	}

	name, err := getMyName(ctx)
	if err != nil {
		log.Errorln("This Director does not know its own name (cannot forward ad to remote directors):", err)
		return
	}
	adUrl := param.Director_AdvertiseUrl.GetString()
	if adUrl == "" {
		adUrl = param.Server_ExternalWebUrl.GetString()
	}
	directorAd := &server_structs.DirectorAd{
		AdvertiseUrl: adUrl,
	}
	directorAd.Initialize(name)

	// Insert the current director's ad into directorAds so that its
	// lifetime is independent of any gossip round-trip through a peer.
	egrp := ctx.Value(config.EgrpKey).(*errgroup.Group)
	directorAdMutex.Lock()
	updateInternalDirectorCache(ctx, egrp, directorAd)
	directorAdMutex.Unlock()

	directorAdMutex.RLock()
	defer directorAdMutex.RUnlock()
	// Use Items() instead of Range() to avoid race conditions with the cache's internal eviction goroutine
	items := directorAds.Items()
	for _, item := range items {
		dinfo := item.Value()
		ad := dinfo.ad.Load()
		if ad == nil {
			continue
		}
		if self, err := server_utils.IsDirectorAdFromSelf(ctx, ad); err == nil && !self {
			dinfo.forwardDirector(directorAd)
		}
	}
}

// Update the internal directorAds cache with the provided ad
//
// MUST be called with the directorAdMutex write lock held
func updateInternalDirectorCache(ctx context.Context, egrp *errgroup.Group, directorAd *server_structs.DirectorAd) {
	if directorAd == nil {
		log.Debugln("Received nil director ad, skipping update")
		return
	}

	info := &directorInfo{}
	if directorAd.Name == "" {
		log.Debugln("Received director ad with empty name, skipping update")
		return
	}
	adTTL := time.Until(directorAd.Expiration)
	if directorAd.Expiration.IsZero() {
		adTTL = param.Director_AdvertisementTTL.GetDuration()
		if adTTL == 0 {
			log.Info(param.Director_AdvertisementTTL.GetName(), "is set to 0; increasing to 15 minutes")
			adTTL = 15 * time.Minute
		}
	} else if adTTL <= 0 {
		return
	}
	if item, found := directorAds.GetOrSet(directorAd.Name, info, ttlcache.WithTTL[string, *directorInfo](adTTL)); found {
		if item.Value() != nil {
			if after := directorAd.After(item.Value().ad.Load()); after == server_structs.AdAfterTrue || after == server_structs.AdAfterUnknown {
				item.Value().ad.Store(directorAd)
				directorAds.Set(directorAd.Name, item.Value(), adTTL)
				if after == server_structs.AdAfterTrue {
					// Use Items() instead of Range() to avoid race conditions with the cache's internal eviction goroutine
					items := directorAds.Items()
					for _, item := range items {
						if item.Value() != nil {
							if ad := item.Value().ad.Load(); ad != nil {
								if self, err := server_utils.IsDirectorAdFromSelf(ctx, ad); err == nil && !self {
									item.Value().forwardDirector(directorAd)
								}
							}
						}
					}
				}
			}
		}
	} else {
		info.ad.Store(directorAd)
		var fwdCtx context.Context
		fwdCtx, info.cancel = context.WithCancel(ctx)
		info.forwardAdChan = make(chan *forwardAdInfo, 5)
		go info.launchForwardAds(fwdCtx, egrp)
	}
}

// Go through the list of directors discovered via the periodic
// discovery routine in server_utils (done by every server) and add
// them to our known list of ads and channels
func updateDirectorAds(ctx context.Context) {
	egrp := ctx.Value(config.EgrpKey).(*errgroup.Group)
	directorAdMutex.Lock()
	defer directorAdMutex.Unlock()
	for _, directorAd := range server_utils.GetDirectorAds() {
		adCopy := directorAd
		updateInternalDirectorCache(ctx, egrp, &adCopy)
	}
}

// Periodically advertise our existence to all known directors
func LaunchPeriodicAdvertise(ctx context.Context) {
	updateDirectorAds(ctx)
	sendMyAd(ctx)
	egrp := ctx.Value(config.EgrpKey).(*errgroup.Group)
	adInterval := param.Server_AdvertisementInterval.GetDuration()
	expiryTime := param.Server_AdLifetime.GetDuration()
	if adInterval > expiryTime/3 {
		log.Warningln("The director advertise interval", adInterval.String(), "is set to above 1/3 of the ad lifetime.  Decreasing it to", expiryTime/3)
		adInterval = expiryTime / 3
	}

	shutdownAny := ctx.Value(AdvertiseShutdownKey)
	var shutdownChannel <-chan struct{} = nil
	if shutdownCtx, ok := shutdownAny.(context.Context); ok {
		shutdownChannel = shutdownCtx.Done()
	}

	ticker := time.NewTicker(adInterval)
	egrp.Go(func() error {
		defer ticker.Stop()
		for {
			select {
			case <-shutdownChannel:
				return nil
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				updateDirectorAds(ctx)
				sendMyAd(ctx)
			}
		}
	})
}

// Reset the internal state of the director
//
// Primarily intended for unit tests to clear out state.
func ResetState() {
	directorAds = ttlcache.New(
		ttlcache.WithTTL[string, *directorInfo](15*time.Minute),
		ttlcache.WithDisableTouchOnHit[string, *directorInfo](),
	)
	// Clear the prefix->registered-name cache so a stale entry (10-minute TTL)
	// can't leak across test federations that reuse a prefix (e.g. a fixed cache
	// sitename), which would otherwise silently disable downtime-name checks.
	registeredNameCache.DeleteAll()
}
