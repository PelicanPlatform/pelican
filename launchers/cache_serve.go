//go:build !windows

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

package launchers

import (
	"context"
	_ "embed"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/broker"
	"github.com/pelicanplatform/pelican/cache"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/daemon"
	"github.com/pelicanplatform/pelican/launcher_utils"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/lotman"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/web_ui"
	"github.com/pelicanplatform/pelican/xrootd"
)

// persistentCacheServer wraps the PersistentCache to implement server_structs.XRootDServer
// It embeds cache.CacheServer to inherit the XRootDServer interface implementation
type persistentCacheServer struct {
	*local_cache.PersistentCache
	*cache.CacheServer
	// fedTokRetry is signalled after the cache first advertises to the
	// director so that the federation token manager retries immediately.
	fedTokRetry chan struct{}
}

func (pcs *persistentCacheServer) GetServerType() server_structs.ServerType {
	return server_structs.CacheType
}

func (pcs *persistentCacheServer) SetPids(pids []int) {
	// No PIDs for the persistent cache (no external processes)
}

func (pcs *persistentCacheServer) GetPids() []int {
	return nil // No PIDs for the persistent cache
}

func CacheServe(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, modules server_structs.ServerType) (server_structs.XRootDServer, error) {
	// Check if we should use the new persistent cache implementation
	usePersistentCache := param.Cache_EnableV2.GetBool()

	if usePersistentCache {
		return cacheServeWithPersistentCache(ctx, engine, egrp, modules)
	}

	// Tiering targets are implemented only by the V2 cache.  Silently
	// ignoring them would leave an operator believing their objects are being
	// tiered to a target that is never written to.
	if param.Cache_TieringTargets.IsSet() {
		log.Warningln("Cache.TieringTargets is configured but Cache.EnableV2 is false; " +
			"tiering targets are only supported by the V2 cache and will be ignored")
	}

	return cacheServeWithXRootD(ctx, engine, egrp, modules)
}

// cacheServeWithPersistentCache launches the cache using the persistent cache implementation
func cacheServeWithPersistentCache(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, modules server_structs.ServerType) (server_structs.XRootDServer, error) {
	log.Info("Using new persistent cache implementation")

	// The persistent cache has no XRootD process to launch the monitoring
	// shoveler (which the XRootD-based cache does via xrootd config), so start
	// it here when enabled.  This lets the in-process XRootD-style monitoring
	// packets emitted on each served request reach the configured collectors.
	if param.Shoveler_Enable.GetBool() {
		if _, err := metrics.LaunchShoveler(ctx, egrp); err != nil {
			return nil, errors.Wrap(err, "failed to launch monitoring shoveler for persistent cache")
		}
	}

	// The director asks the cache to evict each test file it is done with.
	// The cache API is registered before the PersistentCache exists, so the
	// evictor finds it through pcReady once it does.
	var pcReady atomic.Pointer[local_cache.PersistentCache]
	cache.RegisterCacheAPI(engine, ctx, egrp, func(_ context.Context, testFilePath string) error {
		pc := pcReady.Load()
		if pc == nil {
			return errors.New("the cache is still starting")
		}
		return pc.EvictDirectorTestFile(testFilePath)
	})

	cacheServer := &cache.CacheServer{}
	err := cacheServer.GetNamespaceAdsFromDirector()
	cacheServer.SetFilters()
	if err != nil {
		return nil, err
	}
	err = launcher_utils.CheckDefaults(cacheServer)
	if err != nil {
		return nil, err
	}

	// Skipping PKCS#11 helper - no external XRootD processes to manage

	// Don't perform Broker operations for site-local caches.
	if !param.Cache_EnableSiteLocalMode.GetBool() {
		broker.InitializeBrokerClient(ctx, egrp, engine)
	}

	// Site-local caches aren't part of the federation, so they don't expect
	// Director tests or federation tokens.
	if !param.Cache_EnableSiteLocalMode.GetBool() {
		cache.LaunchDirectorTestFileCleanup(ctx, egrp)
		// Federation token manager is started below, after the PersistentCache
		// is created, so the token can be delivered in-memory via pc.SetFedToken.
	}

	concLimit := param.Cache_Concurrency.GetInt()
	if concLimit > 0 {
		server_utils.LaunchConcurrencyMonitoring(ctx, egrp, cacheServer.GetServerType())
	}

	// Director and origin also registers this metadata URL; avoid registering twice.
	if !modules.IsEnabled(server_structs.DirectorType) && !modules.IsEnabled(server_structs.OriginType) {
		server_utils.RegisterOIDCAPI(engine.Group("/", web_ui.ServerHeaderMiddleware), false)
	}

	log.Info("Initializing persistent cache")

	// Create the persistent cache instance in server mode.
	// CacheModeServer tells NewPersistentCache to read Cache.StorageLocation,
	// Cache.HighWaterMark, etc. instead of LocalCache.* params.
	cfg := local_cache.PersistentCacheConfig{
		Mode: local_cache.CacheModeServer,
		// The federation token manager started below delivers tokens to
		// the cache; site-local caches have no manager and must not wait
		// for one.
		ExpectFedToken: !param.Cache_EnableSiteLocalMode.GetBool(),
	}

	// Populate storage directories from config if set.
	storageDirs, err := local_cache.ParseStorageDirsConfig()
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse LocalCache.StorageDirs")
	}
	if len(storageDirs) > 0 {
		cfg.StorageDirs = storageDirs
	}

	// Federation-qualified lot tracking for the persistent (V2) cache. Lots live
	// in the shared server DB and their paths are prefixed with the federation
	// discovery host so the same path in different federations resolves to
	// distinct lots, matching the cache's resolution keys. InitLotman runs
	// before NewPersistentCache so the cache can build its lot index from the
	// bootstrapped lots and account/evict per lot.
	if param.Cache_EnableLotman.GetBool() {
		fedInfo, ferr := config.GetFederation(ctx)
		if ferr != nil {
			return nil, errors.Wrap(ferr, "failed to get federation info for lotman")
		}
		fedHost := ""
		if u, e := url.Parse(fedInfo.DiscoveryEndpoint); e == nil && u.Host != "" {
			fedHost = u.Host
		}
		if fedHost == "" {
			if u, e := url.Parse(fedInfo.DirectorEndpoint); e == nil {
				fedHost = u.Host
			}
		}
		if fedHost == "" {
			return nil, errors.New("could not determine federation host for lotman federation-qualification")
		}
		lotman.SetFederationPrefix("/" + fedHost)
		// Size the root lot from the filesystems this cache actually stores on.
		// Cache.DataLocations, lotman's default, describes the XRootD (V1)
		// cache's data directories; a V2 cache never populates it.
		lotDiskPaths := make([]string, 0, len(storageDirs))
		for _, dir := range storageDirs {
			lotDiskPaths = append(lotDiskPaths, dir.Path)
		}
		if len(lotDiskPaths) == 0 {
			// No explicit StorageDirs: the cache falls back to a single tree
			// under Cache.StorageLocation (see PersistentCacheConfig.BaseDir).
			if loc := param.Cache_StorageLocation.GetString(); loc != "" {
				lotDiskPaths = append(lotDiskPaths, filepath.Join(loc, "persistent-cache"))
			}
		}
		lotman.SetLotDiskPaths(lotDiskPaths)
		// Objects moved to tiering targets are accounted in their own tier of
		// lots, whose root is sized from the targets.
		tierTargets, err := local_cache.ParseTierTargetsConfig()
		if err != nil {
			return nil, errors.Wrap(err, "failed to parse the tiering targets for lotman")
		}
		var tierSizes []uint64
		for _, target := range tierTargets {
			tierSizes = append(tierSizes, target.MaxSize)
		}
		lotman.SetTieringTargets(tierSizes)
		if success := lotman.InitLotman(cacheServer.GetNamespaceAds()); !success {
			return nil, errors.New("failed to initialize lotman")
		}
		cfg.LotManager = lotman.GetManager()
		cfg.LotReconcileInterval = param.Cache_LotUsageReconcileInterval.GetDuration()
		// Pin the cache to the same federation host so its resolution keys match
		// the federation-qualified lot paths exactly.
		cfg.DefaultFederation = fedHost
	}

	pc, err := local_cache.NewPersistentCache(ctx, egrp, cfg)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create persistent cache")
	}
	pcReady.Store(pc)

	// Now that the PersistentCache exists, start the federation token manager.
	// The retryNow channel allows the launcher to trigger an immediate
	// federation token fetch after the cache is first registered and
	// advertised to the director (at which point CreateFedTok will succeed).
	fedTokRetry := make(chan struct{}, 1)
	if !param.Cache_EnableSiteLocalMode.GetBool() {
		cache.LaunchFedTokManager(ctx, egrp, cacheServer, func(_ *os.File) error {
			return nil // No XRootD processes to copy tokens to
		}, pc.SetFedToken, fedTokRetry)
	}

	// Check if director is enabled to determine handler registration path
	directorEnabled := modules.IsEnabled(server_structs.DirectorType)

	// Register HTTP handlers on the Gin engine
	if err := pc.RegisterCacheHandlers(engine, directorEnabled); err != nil {
		return nil, errors.Wrap(err, "failed to register persistent cache handlers")
	}

	// Lotman background work for the persistent cache: the REST API, periodic
	// per-namespace lot renewal, and GC of expired lot records. Lot
	// initialization and manager injection happened before NewPersistentCache.
	if param.Cache_EnableLotman.GetBool() {
		if param.Lotman_EnableAPI.GetBool() {
			if err := lotman.RegisterLotsAPI(engine.Group("/", web_ui.ServerHeaderMiddleware)); err != nil {
				return nil, errors.Wrap(err, "failed to register lotman API")
			}
		}
		lotman.LaunchRenewalRoutine(ctx, cacheServer.GetNamespaceAds)
		lotman.LaunchLotGcRoutine(ctx)
	}

	// Set Cache.Url to point to the API endpoint when director is enabled
	// This ensures the director advertises the correct URL for clients to reach the cache
	// The URL includes the discovery host:port (URL-encoded) to support multi-federation caches
	if directorEnabled {
		externalWebUrl := param.Server_ExternalWebUrl.GetString()
		fedInfo, fedErr := config.GetFederation(ctx)
		if fedErr != nil {
			return nil, errors.Wrap(fedErr, "failed to get federation info for cache URL")
		}
		if parsedUrl, err := url.Parse(externalWebUrl); err == nil {
			// Extract host:port from discovery endpoint (drop scheme) and URL-encode it
			discoveryHost := fedInfo.DiscoveryEndpoint
			if discoveryURL, err := url.Parse(fedInfo.DiscoveryEndpoint); err == nil {
				discoveryHost = discoveryURL.Host
			}
			encodedDiscovery := url.PathEscape(discoveryHost)
			parsedUrl.Path = "/api/v1.0/cache/data/" + encodedDiscovery
			cacheDataUrl := parsedUrl.String()
			if err := param.Cache_Url.Set(cacheDataUrl); err != nil {
				log.WithError(err).Warnf("Failed to set %s to %s", param.Cache_Url.GetName(), cacheDataUrl)
			} else {
				log.Debugf("Set %s to %s for persistent cache with director (discovery: %s)", param.Cache_Url.GetName(), cacheDataUrl, discoveryHost)
			}
		}
	} else {
		// For standalone cache, use the web URL directly
		externalWebUrl := param.Server_ExternalWebUrl.GetString()
		if err := param.Cache_Url.Set(externalWebUrl); err != nil {
			log.WithError(err).Warnf("Failed to set %s to %s", param.Cache_Url.GetName(), externalWebUrl)
		} else {
			log.Debugf("Set %s to %s for standalone persistent cache", param.Cache_Url.GetName(), externalWebUrl)
		}
	}

	// Create wrapper server that embeds CacheServer for XRootDServer interface
	pcServer := &persistentCacheServer{
		PersistentCache: pc,
		CacheServer:     cacheServer,
		fedTokRetry:     fedTokRetry,
	}

	log.Info("Persistent cache initialization complete")

	return pcServer, nil
}

// cacheServeWithXRootD launches the traditional XRootD-based cache
func cacheServeWithXRootD(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, modules server_structs.ServerType) (server_structs.XRootDServer, error) {
	metrics.SetComponentHealthStatus(metrics.OriginCache_XRootD, metrics.StatusCritical, "xrootd has not been started")
	err := xrootd.SetUpMonitoring(ctx, egrp)
	if err != nil {
		return nil, err
	}

	if err := cache.CheckCacheSentinelLocation(); err != nil {
		return nil, err
	}

	cache.RegisterCacheAPI(engine, ctx, egrp, nil)

	cacheServer := &cache.CacheServer{}
	err = cacheServer.GetNamespaceAdsFromDirector()
	cacheServer.SetFilters()
	if err != nil {
		return nil, err
	}
	err = launcher_utils.CheckDefaults(cacheServer)
	if err != nil {
		return nil, err
	}

	// Initialize PKCS#11 helper after the defaults are set up
	initPKCS11(ctx, modules)

	// Register Lotman
	if param.Cache_EnableLotman.GetBool() {
		// Register the web endpoints
		if param.Lotman_EnableAPI.GetBool() {
			log.Debugln("Registering Lotman API")
			if err := lotman.RegisterLotsAPI(engine.Group("/", web_ui.ServerHeaderMiddleware)); err != nil {
				return nil, errors.Wrap(err, "failed to register lotman API")
			}
		}

		// Open the lot database, apply schema migrations, and instantiate the
		// federation/config-derived lots.
		if success := lotman.InitLotman(cacheServer.GetNamespaceAds()); !success {
			return nil, errors.New("Failed to initialize lotman")
		}

		// Background loops:
		//   - LaunchRenewalRoutine periodically extends per-namespace lot
		//     coverage so no namespace is left without an active lot.
		//   - LaunchLotGcRoutine periodically removes lots whose
		//     deletion_time + Lotman.LotRecordRetention has passed.
		// Both exit when ctx is done.
		lotman.LaunchRenewalRoutine(ctx, cacheServer.GetNamespaceAds)
		lotman.LaunchLotGcRoutine(ctx)
	}

	// Don't perform Broker operations for site-local caches.
	if !param.Cache_EnableSiteLocalMode.GetBool() {
		broker.InitializeBrokerClient(ctx, egrp, engine)
	}
	configPath, err := xrootd.ConfigXrootd(ctx, false)
	if err != nil {
		return nil, err
	}

	xrootd.LaunchXrootdMaintenance(ctx, cacheServer, 2*time.Minute)

	// Site-local caches aren't part of the federation, so they don't expect
	// Director tests or federation tokens.
	if !param.Cache_EnableSiteLocalMode.GetBool() {
		cache.LaunchDirectorTestFileCleanup(ctx, egrp)
		cache.LaunchFedTokManager(ctx, egrp, cacheServer, func(f *os.File) error {
			// In drop-privileges mode, the token file is chown'ed to the xrootd user
			// and group by xrdhttp-pelican plugin by passing command "9" to the plugin.
			return xrootd.FileCopyToXrootdDir(false, 9, f)
		}, nil, nil)
	}

	concLimit := param.Cache_Concurrency.GetInt()
	if concLimit > 0 {
		server_utils.LaunchConcurrencyMonitoring(ctx, egrp, cacheServer.GetServerType())
	}

	if param.Cache_SelfTest.GetBool() {
		err = xrootd.InitSelfTestDir()
		if err != nil {
			return nil, err
		}

		xrootd.PeriodicSelfTest(ctx, egrp, false)
	}

	// Director and origin also registers this metadata URL; avoid registering twice.
	if !modules.IsEnabled(server_structs.DirectorType) && !modules.IsEnabled(server_structs.OriginType) {
		server_utils.RegisterOIDCAPI(engine.Group("/", web_ui.ServerHeaderMiddleware), false)
	}

	log.Info("Launching cache")
	useCMSD := false
	privileged := false
	launchers, err := xrootd.ConfigureLaunchers(privileged, configPath, useCMSD, true)
	if err != nil {
		return nil, err
	}

	portStartCallback := func(port int) {
		if err := param.Cache_Port.Set(port); err != nil {
			log.WithError(err).Warnf("Failed to set %s to %d", param.Cache_Port.GetName(), port)
		}
		if cacheUrl, err := url.Parse(param.Cache_Url.GetString()); err == nil {
			host := cacheUrl.Hostname()
			if host == "" {
				host = param.Server_Hostname.GetString()
			}
			currentPort := cacheUrl.Port()
			// Cache.Url's generated default is "https://${Server.Hostname}:${Cache.Port}"
			// resolved at SetDefault time, so an operator who later sets Cache.Port=0
			// (ephemeral) still ends up with a default Cache.Url that bakes in the
			// original Cache.Port default (e.g. :8442). Trust SourceTracker: if the
			// user didn't set Cache.Url, we own the port and should always rewrite it
			// to match what XRootD actually bound to.
			rewrite := currentPort == "" || currentPort == "0"
			if !rewrite {
				src, hasSrc := config.GetSourceTracker().Get(strings.ToLower(param.Cache_Url.GetName()))
				if !hasSrc || src.Type == config.SourceDefault {
					rewrite = true
				}
			}
			if rewrite {
				cacheUrl.Host = net.JoinHostPort(host, strconv.Itoa(port))
				if err := param.Cache_Url.Set(cacheUrl.String()); err != nil {
					log.WithError(err).Warnf("Failed to set %s to %s", param.Cache_Url.GetName(), cacheUrl.String())
				} else {
					log.Debugf("Resetting %s to %s", param.Cache_Url.GetName(), cacheUrl.String())
				}
			}
		}
		log.Infoln("Cache startup complete on port", port)
	}

	pids, err := xrootd.LaunchDaemons(ctx, launchers, egrp, portStartCallback)
	if err != nil {
		return nil, err
	}
	cacheServer.SetPids(pids)

	// Store restart information after PIDs are known
	launch := func(ls []daemon.Launcher) ([]int, error) {
		return xrootd.LaunchDaemons(ctx, ls, egrp, portStartCallback)
	}
	xrootd.StoreRestartInfo(pids, launch, cacheServer, true, useCMSD, privileged)

	// Watch for an XRootD that stops answering connections entirely; must follow
	// StoreRestartInfo so the monitor can find the PIDs it may need to signal.
	xrootd.LaunchXrootdLivenessCheck(ctx, egrp, true)

	// Register callback for xrootd logging configuration changes
	// This must be done after LaunchDaemons so the server has PIDs
	xrootd.RegisterXrootdLoggingCallback(ctx)

	if param.Cache_EnableEvictionMonitoring.GetBool() {
		metrics.LaunchXrootdCacheEvictionMonitoring(ctx, egrp)
	}

	metrics.LaunchXrdCurlStatsMonitoring(ctx, egrp)

	return cacheServer, nil
}

// Finish configuration of the cache server.
func CacheServeFinish(ctx context.Context, egrp *errgroup.Group, cacheServer server_structs.XRootDServer) error {
	if param.Cache_EnableSiteLocalMode.GetBool() {
		log.Debugf("Skipping Cache registration because site-local mode is enabled (see %s)", param.Cache_EnableSiteLocalMode.GetName())
		return nil
	}

	log.Debug("Register Cache")
	metrics.SetComponentHealthStatus(metrics.OriginCache_Registry, metrics.StatusWarning, "Start to register namespaces for the cache server")
	if err := launcher_utils.RegisterNamespaceWithRetry(ctx, egrp, server_structs.GetCacheNs(param.Xrootd_Sitename.GetString())); err != nil {
		return err
	}
	log.Debug("Cache is registered")
	return nil
}

// triggerPersistentCacheFedTokenRetry checks if the given cache server is a
// persistent cache server and, if so, triggers an immediate retry of the
// federation token fetch (useful after first advertisement to the director).
func triggerPersistentCacheFedTokenRetry(cacheServer server_structs.XRootDServer) {
	if pcs, ok := cacheServer.(*persistentCacheServer); ok && pcs.fedTokRetry != nil {
		select {
		case pcs.fedTokRetry <- struct{}{}:
		default:
		}
	}
}
