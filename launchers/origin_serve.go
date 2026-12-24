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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/daemon"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/launcher_utils"
	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/oa4mp"
	issuer "github.com/pelicanplatform/pelican/oauth2/issuer"
	"github.com/pelicanplatform/pelican/origin"
	"github.com/pelicanplatform/pelican/origin_serve"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/ssh_posixv2"
	"github.com/pelicanplatform/pelican/transfer"
	"github.com/pelicanplatform/pelican/web_ui"
	"github.com/pelicanplatform/pelican/xrootd"
)

// originUsesXRootD reports whether the configured Origin.StorageType is served
// by an XRootD process (as opposed to a native, in-process backend).
func originUsesXRootD() bool {
	return server_structs.OriginStorageType(param.Origin_StorageType.GetString()).UsesXRootD()
}

func OriginServe(ctx context.Context, engine *gin.Engine, egrp *errgroup.Group, modules server_structs.ServerType) (server_structs.XRootDServer, error) {
	originExports, err := server_utils.GetOriginExports()
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize origin exports")
	}

	// The transfer API authenticates clients with pelican.transfer tokens minted
	// by the server's local issuer, and that issuer is only stood up in
	// embedded-issuer mode (RegisterLocalProvider runs inside
	// configureEmbeddedIssuer). In OA4MP mode no local issuer exists, so a
	// transfer-enabled OA4MP origin could never issue or bootstrap its own
	// transfer credentials. Fail fast rather than serve a transfer API that
	// cannot mint tokens. (OA4MP is being retired in favor of the embedded
	// issuer, at which point this restriction becomes vacuous.)
	if param.Origin_EnableTransferAPI.GetBool() && param.Origin_IssuerMode.GetString() == "oa4mp" {
		return nil, errors.Errorf("the transfer API (%s=true) requires the embedded issuer, but %s is set to \"oa4mp\"; "+
			"set %s to \"embedded\" or disable the transfer API",
			param.Origin_EnableTransferAPI.GetName(), param.Origin_IssuerMode.GetName(), param.Origin_IssuerMode.GetName())
	}

	// Determine if we should use XRootD or native HTTP server
	useXRootD := originUsesXRootD()

	// A standalone origin never contacts a director or registry; every federation
	// touchpoint below is skipped.  config.InitServer has already rejected the
	// configurations where this mode cannot work (XRootD backends, co-located
	// federation modules, DisableDirectClients).
	standalone := config.IsStandaloneOrigin()
	if standalone {
		log.Infof("Origin is running in standalone mode (%s); it will not register at a registry or advertise to a director",
			param.Origin_EnableStandaloneMode.GetName())
	}

	if useXRootD {
		metrics.SetComponentHealthStatus(metrics.OriginCache_XRootD, metrics.StatusWarning, "XRootD is initializing")
		metrics.SetComponentHealthStatus(metrics.OriginCache_CMSD, metrics.StatusWarning, "CMSD is initializing")

		err = xrootd.SetUpMonitoring(ctx, egrp)
		if err != nil {
			return nil, err
		}
	} else {
		log.Info("Initializing POSIXv2 origin backend")
		// For non-XRootD backends, start the shoveler if enabled so that
		// internally-generated monitoring packets reach the message queue.
		if param.Shoveler_Enable.GetBool() {
			if _, err = metrics.LaunchShoveler(ctx, egrp); err != nil {
				return nil, errors.Wrap(err, "failed to launch shoveler for POSIXv2 backend")
			}
		}
	}

	originServer := &origin.OriginServer{}
	err = launcher_utils.CheckDefaults(originServer)
	if err != nil {
		return nil, err
	}

	// Initialize PKCS#11 helper after the defaults are set up
	initPKCS11(ctx, modules)

	if err := database.InitServerDatabase(server_structs.OriginType); err != nil {
		return nil, errors.Wrap(err, "failed to initialize server sqlite database")
	}

	origin.ConfigOriginTTLCache(ctx, egrp)

	if param.Origin_StorageType.GetString() == string(server_structs.OriginStorageGlobus) {
		if err := origin.InitGlobusBackend(originExports); err != nil {
			return nil, errors.Wrap(err, "failed to initialize Globus backend")
		}
		origin.LaunchGlobusTokenRefresh(ctx, egrp)
	} else if param.Origin_StorageType.GetString() == string(server_structs.OriginStorageGlobusv2) {
		// For native Globus v2, we still use the existing Globus init for OAuth
		// and DB management, but we don't persist tokens to disk.
		if err := origin.InitGlobusBackend(originExports); err != nil {
			return nil, errors.Wrap(err, "failed to initialize Globus v2 backend")
		}
		origin.LaunchGlobusTokenRefresh(ctx, egrp)
	}

	concLimit := param.Origin_Concurrency.GetInt()
	if concLimit > 0 {
		server_utils.LaunchConcurrencyMonitoring(ctx, egrp, originServer.GetServerType())
	}

	// Register Origin APIs
	baseAPIGroup := engine.Group("/api/v1.0")

	// Set up the APIs unrelated to UI, which only contains director-based health test reporting endpoint for now.
	// A standalone origin has no director to report to, so the endpoint (and the
	// timeout watchdog behind it, which would otherwise flip the origin's health
	// status to critical) is skipped entirely.
	if !standalone {
		originAPIGroup := baseAPIGroup.Group("", web_ui.ServerHeaderMiddleware)
		if err = origin.RegisterOriginAPI(originAPIGroup, ctx, egrp); err != nil {
			return nil, err
		}
	} else {
		log.Debugf("Skipping origin director-test API registration because %s is enabled", param.Origin_EnableStandaloneMode.GetName())
	}

	// Set up the APIs for the origin UI
	webUIRouterGroup := baseAPIGroup.Group("/origin_ui", web_ui.ServerHeaderMiddleware, web_ui.ReadOnlyMiddleware)
	if err = origin.RegisterOriginWebAPI(webUIRouterGroup); err != nil {
		return nil, err
	}

	// Publish this origin's OIDC discovery document and JWKS so other
	// servers (e.g. a peer origin or a transfer server verifying a
	// storage token this origin's embedded issuer minted) can resolve its
	// signing keys via OIDC auto-discovery.  The served path must match
	// GetServerIssuerURL(): when the director is co-located the origin's
	// issuer URL is a sub-path (/api/v1.0/origin) so the federation's
	// root-level metadata (registered by the director) stays distinct; a
	// standalone origin's issuer URL is the bare web URL, so its metadata
	// lives at the root.  Without the standalone branch the embedded
	// issuer advertises a jwks_uri that nothing serves and cross-server
	// token verification fails with a 404.
	if modules.IsEnabled(server_structs.DirectorType) {
		server_utils.RegisterOIDCAPI(engine.Group("/api/v1.0/origin", web_ui.ServerHeaderMiddleware), false)
	} else {
		server_utils.RegisterOIDCAPI(engine.Group("/", web_ui.ServerHeaderMiddleware), false)
	}

	// Configure the issuer (OA4MP proxy or embedded fosite) if enabled
	if param.Origin_EnableIssuer.GetBool() {
		issuerMode := param.Origin_IssuerMode.GetString()
		switch issuerMode {
		case "embedded", "":
			if err := configureEmbeddedIssuer(ctx, egrp, engine); err != nil {
				return nil, errors.Wrap(err, "failed to configure embedded OIDC issuer")
			}
		case "oa4mp":
			warnUnusedIssuerLifetimesKnobs()
			oa4mpRouterGroup := baseAPIGroup.Group("/issuer")
			if err = oa4mp.RegisterOA4MPProxy(oa4mpRouterGroup); err != nil {
				return nil, err
			}
		default:
			return nil, errors.Errorf("unsupported Origin.IssuerMode %q; valid values are \"embedded\" and \"oa4mp\"", issuerMode)
		}
	}

	// Handle XRootD-specific initialization
	if useXRootD {
		configPath, err := xrootd.ConfigXrootd(ctx, true)
		if err != nil {
			return nil, err
		}

		if param.Origin_SelfTest.GetBool() {
			xrootd.PeriodicSelfTest(ctx, egrp, true)
		}

		privileged := param.Origin_Multiuser.GetBool()
		useCMSD := param.Origin_EnableCmsd.GetBool()
		launchers, err := xrootd.ConfigureLaunchers(privileged, configPath, useCMSD, false)
		if err != nil {
			return nil, err
		}

		if param.Origin_EnableIssuer.GetBool() && param.Origin_IssuerMode.GetString() == "oa4mp" {
			oa4mp_launcher, err := oa4mp.ConfigureOA4MP()
			if err != nil {
				return nil, err
			}
			launchers = append(launchers, oa4mp_launcher)
		}

		portStartCallback := func(port int) {
			if err := param.Origin_Port.Set(port); err != nil {
				log.WithError(err).Warnf("Failed to set Origin.Port to %d", port)
			}
			if originUrl, err := url.Parse(param.Origin_Url.GetString()); err == nil {
				originUrl.Host = originUrl.Hostname() + ":" + strconv.Itoa(port)
				if err := param.Origin_Url.Set(originUrl.String()); err != nil {
					log.WithError(err).Warnf("Failed to set Origin.Url to %s", originUrl.String())
				}
				log.Debugln("Resetting Origin.Url to", originUrl.String())
			}
			log.Infoln("Origin startup complete on port", port)
		}

		pids, err := xrootd.LaunchDaemons(ctx, launchers, egrp, portStartCallback)
		if err != nil {
			return nil, err
		}
		originServer.SetPids(pids)

		// Store restart information after PIDs are known
		launch := func(ls []daemon.Launcher) ([]int, error) {
			return xrootd.LaunchDaemons(ctx, ls, egrp, portStartCallback)
		}
		xrootd.StoreRestartInfo(pids, launch, originServer, false, useCMSD, privileged)

		// Watch for an XRootD that stops answering connections entirely; must follow
		// StoreRestartInfo so the monitor can find the PIDs it may need to signal.
		xrootd.LaunchXrootdLivenessCheck(ctx, egrp, false)

		// Register callback for xrootd logging configuration changes
		// This must be done after LaunchDaemons so the server has PIDs
		xrootd.RegisterXrootdLoggingCallback(ctx)

		// LaunchOriginDaemons may edit the viper config; these launched goroutines are purposely
		// delayed until after the viper config is done.
		xrootd.LaunchXrootdMaintenance(ctx, originServer, 2*time.Minute)
	}
	// POSIXv2-specific initialization is deferred to OriginServeFinish()

	// Launch origin file test maintenance (not XRootD specific). It only cleans up
	// after director- and self-tests, neither of which runs in standalone mode.
	if !standalone {
		origin.LaunchOriginFileTestMaintenance(ctx)
	}
	origin.LaunchDiskUsageCalculator(ctx, egrp)

	return originServer, nil
}

// Finish configuration of the origin server.  To be invoked after the web UI components
// have been launched.
func OriginServeFinish(ctx context.Context, egrp *errgroup.Group, engine *gin.Engine, modules server_structs.ServerType) error {
	originExports, err := server_utils.GetOriginExports()
	if err != nil {
		return err
	}

	// Handle POSIXv2 and SSH-specific initialization now that the web server is running
	storageType := param.Origin_StorageType.GetString()
	useXRootD := originUsesXRootD()
	if !useXRootD {
		// For SSH backend, initialize the SSH connection before setting up handlers
		if storageType == string(server_structs.OriginStorageSSH) {
			// Register WebSocket handlers for keyboard-interactive auth with admin authentication
			ssh_posixv2.RegisterWebSocketHandler(engine, ctx, egrp, web_ui.AuthHandler, web_ui.AdminAuthHandler)

			// Initialize the SSH backend (creates helper broker and starts connection manager).
			// In tunnel mode the origin dials the helper through SSH channels;
			// in broker mode the helper polls and calls back with reversed connections.
			if err := ssh_posixv2.InitializeBackend(ctx, egrp, originExports); err != nil {
				return errors.Wrap(err, "failed to initialize SSH backend")
			}
			log.Info("SSH backend initialized")
		}

		// Launch the OA4MP token issuer daemon for non-XRootD backends.
		// For XRootD backends, it is launched alongside XRootD via xrootd.LaunchDaemons.
		if param.Origin_EnableIssuer.GetBool() && param.Origin_IssuerMode.GetString() == "oa4mp" {
			oa4mpLauncher, err := oa4mp.ConfigureOA4MP()
			if err != nil {
				return errors.Wrap(err, "failed to configure OA4MP for non-XRootD backend")
			}
			if _, err := daemon.LaunchDaemons(ctx, []daemon.Launcher{oa4mpLauncher}, egrp); err != nil {
				return errors.Wrap(err, "failed to launch OA4MP daemon for non-XRootD backend")
			}
			log.Info("OA4MP token issuer daemon launched for non-XRootD backend")
		}

		if err := origin_serve.InitAuthConfig(ctx, egrp, originExports); err != nil {
			return errors.Wrap(err, "failed to initialize origin_serve auth config")
		}

		if err := origin_serve.InitializeHandlers(ctx, egrp, originExports); err != nil {
			return errors.Wrap(err, "failed to initialize origin_serve handlers")
		}
		if stop := origin_serve.StoragePluginStopper(); stop != nil {
			// Shut down only once the plugin has exited, or been killed
			// after its grace period, and its socket is gone.
			egrp.Go(func() error {
				<-ctx.Done()
				stop()
				return nil
			})
		}

		// For Globus v2, activate backends with tokens from the Globus init
		if storageType == string(server_structs.OriginStorageGlobusv2) {
			collections, err := origin.GetActivatedGlobusCollections()
			if err != nil {
				log.Warningf("Failed to get activated Globus collections: %v", err)
			} else {
				gBackends := origin_serve.GetGlobusBackends()
				for _, col := range collections {
					if gb, ok := gBackends[col.CollectionID]; ok {
						gb.Activate(col.CollectionToken, col.TransferToken, col.HTTPSServer, col.OAuth2Config)
						log.Infof("Activated Globus v2 backend for collection %s", col.CollectionID)
					}
				}
			}
			origin_serve.LaunchGlobusv2TokenRefresh(ctx, egrp)
		}

		// A standalone origin has no director sharing this web server, so its
		// exports stay mounted at their federation prefix -- an object is served
		// from the URL a client already knows, with nothing to redirect through.
		directorEnabled := modules.IsEnabled(server_structs.DirectorType)
		if err := origin_serve.RegisterHandlers(engine, directorEnabled); err != nil {
			return errors.Wrap(err, "failed to register origin_serve handlers")
		}

		// Administrative introspection for the storage backend.  Registers
		// nothing unless the backend actually has such an interface, so an
		// origin on any other backend simply has no such routes.
		//
		// AuthHandler establishes who the caller is; AdminAuthHandler decides
		// whether they are an administrator.  The pair is required: nothing
		// else in this engine authenticates, and AdminAuthHandler alone reads
		// an empty "User" from the context and 401s every request, so the
		// routes would exist but be reachable by no one.
		origin_serve.RegisterStorageAPI(engine.Group("/api/v1.0"),
			web_ui.AuthHandler, web_ui.AdminAuthHandler)

		// For POSIXv2, the origin serves files directly via the web server, not XRootD.
		// Update Origin.Url to use the external web URL which is now set to the correct port.
		externalWebUrl := param.Server_ExternalWebUrl.GetString()
		if err := param.Origin_Url.Set(externalWebUrl); err != nil {
			log.WithError(err).Warnf("Failed to set Origin.Url to %s", externalWebUrl)
		}
		log.Debugf("Set Origin.Url to %s for POSIXv2 origin", externalWebUrl)

		log.Info("POSIXv2 origin backend initialized successfully")
	}

	// Register the transfer API on the origin if enabled
	if err := transfer.RegisterTransferAPIForOrigin(ctx, engine, egrp); err != nil {
		return errors.Wrap(err, "failed to register transfer API on origin")
	}

	// A standalone origin owns its namespaces outright: there is no registry to
	// claim them at, and no director that would need the registration to route
	// clients here.  Skipping this also keeps the "registry" component out of the
	// health status the web UI renders.
	if config.IsStandaloneOrigin() {
		log.Debugf("Skipping Origin registration because standalone mode is enabled (see %s)", param.Origin_EnableStandaloneMode.GetName())
		// The local metadata record is normally written as a side effect of
		// advertising. Write it here so the web UI can still show a server name
		// (and downtime records still carry one) without a director in the loop.
		metadata, err := server_utils.GetServerMetadata(ctx, server_structs.OriginType)
		if err != nil {
			return errors.Wrap(err, "failed to determine the standalone origin's server name")
		}
		if err := database.UpsertServerLocalMetadata(metadata); err != nil {
			return errors.Wrapf(err, "failed to record server name %s in the local database", metadata.Name)
		}
		// A pelican:// URL names a federation, so the client still begins by
		// asking this origin what services the federation has.  It answers with
		// a document naming no director, which is what tells the client to
		// resolve objects against this origin directly.
		if err := origin.RegisterStandaloneFederationMetadata(engine); err != nil {
			return errors.Wrap(err, "failed to register the standalone origin's federation metadata")
		}
	} else {
		metrics.SetComponentHealthStatus(metrics.OriginCache_Registry, metrics.StatusWarning, "Start to register namespaces for the origin server")
		log.Debug("Register Origin")
		extUrlStr := param.Server_ExternalWebUrl.GetString()
		extUrl, _ := url.Parse(extUrlStr)
		// Only use hostname:port
		if err := launcher_utils.RegisterNamespaceWithRetry(ctx, egrp, server_structs.GetOriginNs(extUrl.Host)); err != nil {
			return err
		}
		log.Debug("Origin is registered")
		for _, export := range originExports {
			if err := launcher_utils.RegisterNamespaceWithRetry(ctx, egrp, export.FederationPrefix); err != nil {
				return err
			}
		}
	}

	egrp.Go(func() error {
		<-ctx.Done()
		return database.ShutdownDB()
	})

	return nil
}

// warnUnusedIssuerLifetimesKnobs logs a warning when an origin admin
// explicitly configured one of the embedded-issuer token lifetime knobs
// while running with Origin.IssuerMode set to "oa4mp". Those knobs only
// affect the fosite-based "embedded" issuer; they are silently ignored
// by the external OA4MP issuer.
func warnUnusedIssuerLifetimesKnobs() {
	lifetimeParams := []param.DurationParam{
		param.Issuer_AccessTokenLifetime,
		param.Issuer_AuthorizationCodeLifetime,
		param.Issuer_IDTokenLifetime,
		param.Issuer_RefreshTokenLifetime,
	}

	var explicitlySet []string
	for _, p := range lifetimeParams {
		// SourceTracker (rather than a plain zero-value check) is used to tell a
		// user-supplied value apart from the parameter's own default, since the
		// default is also loaded into viper and would otherwise look identical to
		// an explicit setting.
		src, hasSrc := config.GetSourceTracker().Get(strings.ToLower(p.GetName()))
		if hasSrc && src.Type != config.SourceDefault {
			explicitlySet = append(explicitlySet, p.GetName())
		}
	}

	if len(explicitlySet) > 0 {
		log.Warnf("The following embedded-issuer token lifetime settings are configured but will have "+
			"no effect because Origin.IssuerMode is \"oa4mp\": %s. These settings only apply when "+
			"Origin.IssuerMode is set to \"embedded\"; the external OA4MP issuer manages its own token "+
			"lifetimes independently.", strings.Join(explicitlySet, ", "))
	}
}

// webUIClientRedirectURI returns the OIDC redirect URI for the origin's
// web UI object-browser page (app/origin/client/, served under the /view
// basePath), derived from Server.ExternalWebUrl. It returns "" when the
// web UI is disabled or no external web URL is configured.
//
// The browser client performs its PKCE login against this exact URI, so
// the embedded issuer's public client must allow it or the login fails
// silently — auto-deriving it saves origin admins from having to add it
// to Issuer.RedirectUris by hand.
func webUIClientRedirectURI() string {
	if !param.Server_EnableUI.GetBool() {
		return ""
	}
	extUrl := param.Server_ExternalWebUrl.GetString()
	if extUrl == "" {
		return ""
	}
	return strings.TrimRight(extUrl, "/") + "/view/origin/client/"
}

// configureEmbeddedIssuer initializes the fosite-based embedded OIDC issuer,
// compiles authorization rules, and registers routes on the Gin engine.
//
// A separate OIDCProvider is created for each origin export that requires
// authentication (non-public reads or writes).  Each provider uses the
// export's FederationPrefix as the namespace so that clients and tokens are
// scoped per-namespace.
func configureEmbeddedIssuer(ctx context.Context, egrp *errgroup.Group, engine *gin.Engine) error {
	// Compile Issuer.AuthorizationTemplates as the global fallback for
	// any namespace that does not have per-namespace rules.
	if err := oa4mp.InitAuthzRules(); err != nil {
		return errors.Wrap(err, "failed to compile issuer authorization templates")
	}

	originExports, err := server_utils.GetOriginExports()
	if err != nil {
		return errors.Wrap(err, "failed to get origin exports for embedded issuer")
	}

	gracePeriod := param.Issuer_RefreshTokenGracePeriod.GetDuration()
	if gracePeriod == 0 {
		gracePeriod = 5 * time.Minute
	}

	registry := issuer.NewProviderRegistry()

	// Redirect URIs allowed for the pre-allocated public client used by
	// browser-based (PKCE) logins. Start from the admin-configured list
	// and, when the origin's web UI is enabled, auto-add its
	// object-browser page so a missing Issuer.RedirectUris entry doesn't
	// silently break login. Computed once and shared by every per-export
	// provider below.
	publicClientID := param.Issuer_PublicClientID.GetString()
	redirectURIs := param.Issuer_RedirectUris.GetStringSlice()
	if uiRedirect := webUIClientRedirectURI(); uiRedirect != "" && !slices.Contains(redirectURIs, uiRedirect) {
		redirectURIs = append(redirectURIs, uiRedirect)
		log.Debugf("Auto-added origin web UI redirect URI %q to embedded issuer public client", uiRedirect)
	}

	for _, export := range originExports {
		// Only create an issuer for exports that need authentication
		if export.Capabilities.PublicReads && !export.Capabilities.Writes {
			if export.IssuerJwks != "" {
				log.Warnf("Export %s sets IssuerJwks (%q) but is public-read with no writes, so it "+
					"gets no embedded issuer and no per-namespace JWKS endpoint. The file will not "+
					"be read and its keys will not be published.",
					export.FederationPrefix, export.IssuerJwks)
			}
			continue
		}

		namespace := export.FederationPrefix
		issuerURL := issuer.IssuerURLForNamespace(namespace)

		provider, err := issuer.NewOIDCProvider(database.ServerDatabase, issuerURL, gracePeriod, namespace)
		if err != nil {
			return errors.Wrapf(err, "failed to create embedded OIDC provider for namespace %s", namespace)
		}

		// Attach any extra public keys this export wants merged into its
		// per-namespace JWKS endpoint. The zero value (empty string)
		// means "no extra keys" and is handled by the JWKS endpoint.
		provider.ExtraJwksPath = export.IssuerJwks

		// Probe the extra file once now so an unpublishable IssuerJwks
		// (unreadable/corrupt file, a symmetric key, or one kid used twice
		// within the file) shows up in the logs at startup rather than only
		// on the first request. This is never fatal: the namespace still
		// serves its base keys, and the JWKS endpoint degrades the same way
		// at request time.
		if export.IssuerJwks != "" {
			// The keys are only trusted by XRootD and by caches if this
			// export actually advertises the per-namespace issuer whose JWKS
			// endpoint publishes them. handleIssuersIfNeeded assigns that URL
			// only to exports with no IssuerUrls of their own, so an export
			// that names its issuers explicitly publishes these keys at an
			// endpoint nothing consults.
			if !slices.Contains(export.IssuerUrls, issuerURL) {
				log.Warnf("Export %s sets IssuerJwks (%q) but its configured issuer URLs (%v) do "+
					"not include this origin's per-namespace issuer %q. The keys will be published "+
					"at that issuer's JWKS endpoint, but caches and XRootD resolve keys through the "+
					"issuers named above, so the keys will not authorize anything. Remove the "+
					"export's IssuerUrls to use the embedded per-namespace issuer.",
					namespace, export.IssuerJwks, export.IssuerUrls, issuerURL)
			}

			// Load through the endpoint's own method rather than logging here,
			// so that each fault is reported with the endpoint's wording and
			// de-duplication state: the first request then stays quiet
			// instead of repeating the startup report in other words, and a
			// base-key failure is reported once server-wide rather than once
			// per export. The error needs no handling, since it has already
			// been reported and the probe is not fatal.
			_, _ = provider.NamespaceJWKS()
		}

		registry.Register(namespace, provider)

		// If the export defines its own AuthorizationTemplates, compile
		// them and attach to this provider so they override the global
		// rules for this namespace.
		if len(export.AuthorizationTemplates) > 0 {
			rules, err := oa4mp.CompileAuthzTemplates(export.AuthorizationTemplates)
			if err != nil {
				return errors.Wrapf(err, "failed to compile per-export authorization templates for namespace %s", namespace)
			}
			provider.SetAuthzRules(rules)
		}

		// Trusted external issuers for token exchange. Parsed and validated
		// here so a bad configuration fails the launch with a clear error
		// rather than at exchange time.
		externalIssuerCfg, err := exportExternalIssuerConfig(export.ExternalIssuers)
		if err != nil {
			return err
		}
		if len(externalIssuerCfg) > 0 {
			extIssuers, err := issuer.ParseExternalIssuers(externalIssuerCfg)
			if err != nil {
				return errors.Wrapf(err, "invalid ExternalIssuers configuration for namespace %s", namespace)
			}
			provider.SetExternalIssuers(ctx, extIssuers)
		}

		// Seed the pre-allocated public client for browser-based flows (PKCE).
		if publicClientID != "" {
			if err := provider.EnsurePublicClient(ctx, publicClientID, redirectURIs); err != nil {
				return errors.Wrapf(err, "failed to seed public client %q for namespace %s", publicClientID, namespace)
			}
		}

		// Start background cleanup for each provider
		unusedTimeout := param.Issuer_DynamicClientUnusedTimeout.GetDuration()
		if unusedTimeout == 0 {
			unusedTimeout = 1 * time.Hour
		}
		staleTimeout := param.Issuer_DynamicClientStaleTimeout.GetDuration()
		if staleTimeout == 0 {
			staleTimeout = 336 * time.Hour // 2 weeks
		}
		provider.StartCleanup(ctx, egrp, unusedTimeout, staleTimeout)

		log.Infof("Embedded OIDC issuer configured for namespace %s", namespace)
	}

	// Register the server's "local" issuer into the shared registry. It is the
	// generic local-identity issuer (iss = config.GetLocalIssuerUrl()) behind
	// every local-identity OAuth flow, independent of any data-export namespace:
	//   - the (group-gated) pelican.transfer scope the transfer middleware's
	//     LocalIssuer check accepts, and
	//   - the namespace-agnostic collection.* management scopes the collections
	//     API accepts (verified by web_ui.AuthHandler, which also pins the issuer
	//     to GetLocalIssuerUrl()).
	// It is registered whenever the embedded issuer is enabled — not gated on any
	// one feature — so those flows always have a discovery endpoint, and so a
	// transfer-enabled origin can authenticate the CLI even with only public
	// exports. (A standalone transfer server does the equivalent in its own
	// launch path via transfer.RegisterLocalIssuer.)
	if err := issuer.RegisterLocalProvider(ctx, egrp, registry, database.ServerDatabase, gracePeriod); err != nil {
		return errors.Wrap(err, "failed to register local issuer")
	}

	// Apply a non-aborting middleware to the issuer route group so that
	// handlers which inspect ctx.GetString("User") (e.g., device-verify)
	// will see the identity extracted from the login cookie.  Unlike
	// AuthHandler, this middleware never aborts—it lets the handler decide
	// how to react to an unauthenticated request.
	issuer.RegisterRoutesWithMiddleware(engine, registry, func(ctx *gin.Context) {
		user, userId, groups, _ := web_ui.GetUserGroups(ctx)
		if user != "" {
			ctx.Set("User", user)
			if userId != "" {
				ctx.Set("UserId", userId)
			}
			if len(groups) > 0 {
				ctx.Set("Groups", groups)
			}
		}
		ctx.Next()
	})

	// Register admin client-management endpoints behind full admin auth.
	// Admin routes live under /api/v1.0/issuer/admin/ns/*namespace so that
	// Gin route groups apply the middleware natively.
	issuer.RegisterAdminRoutes(engine, registry, web_ui.AuthHandler, web_ui.AdminAuthHandler)

	log.Info("Embedded OIDC issuer configured successfully")
	return nil
}

// exportExternalIssuerConfig picks the external-issuer configuration for one
// export. An export that sets ExternalIssuers uses only its own list, even an
// empty one, which is how an export opts out of the global list; an export
// that leaves it unset uses the global Issuer.ExternalIssuers.
func exportExternalIssuerConfig(exportCfg []interface{}) ([]interface{}, error) {
	if exportCfg != nil {
		return exportCfg, nil
	}
	var global []interface{}
	if err := param.Issuer_ExternalIssuers.Unmarshal(&global); err != nil {
		return nil, errors.Wrap(err, "invalid Issuer.ExternalIssuers configuration")
	}
	return global, nil
}
