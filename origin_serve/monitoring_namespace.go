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
	"net/http"
	"os"

	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// The director checks an origin's health by writing a small object under
// server_utils.MonitoringBaseNs, reading it back, and deleting it. An
// XRootD-backed origin exports that namespace from its generated XRootD
// config; a native origin serves everything from the web server and so has
// to mount the namespace itself, alongside its exports. The namespace is
// deliberately not an OriginExport: it is never advertised, never
// registered, and carries no capabilities of its own.

// monitoringNamespaceEnabled reports whether the origin serves the monitoring
// namespace. Config validation already clears Origin.DirectorTest for
// backends that cannot take the probe and for standalone origins, so the
// parameter alone decides.
func monitoringNamespaceEnabled() bool {
	return param.Origin_DirectorTest.GetBool()
}

// isMonitoringPath reports whether a federation path lies inside the
// monitoring namespace.
func isMonitoringPath(resource string) bool {
	return hasPathPrefix(resource, server_utils.MonitoringBaseNs)
}

// newMonitoringBackend builds the backend that serves the monitoring
// namespace from server_utils.OriginMonitoringDir, creating the directory if
// needed. It returns the backend and the directory it serves.
//
// The backend is a bare local filesystem: no multiuser identity switch, no
// POSC staging, no metadata tracking. The test objects are written and
// deleted by the pelican process itself, and nothing downstream should ever
// learn of them.
func newMonitoringBackend(logger func(*http.Request, error)) (server_utils.OriginBackend, string, error) {
	dir := server_utils.OriginMonitoringDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, "", errors.Wrapf(err, "failed to create the monitoring directory %s", dir)
	}
	rootFs, err := server_utils.NewOsRootFs(dir)
	if err != nil {
		return nil, "", errors.Wrapf(err, "failed to open the monitoring directory %s", dir)
	}
	// The probe writes into a subdirectory it never creates; auto-create it.
	fs := newAferoFileSystem(newAutoCreateDirFs(rootFs), "", logger)
	return newLocalBackend(fs, dir), dir, nil
}

// isFederationIssuer reports whether the federation mints tokens under issuer.
func isFederationIssuer(issuer string) bool {
	issuers, err := federationIssuers(context.Background())
	return err == nil && issuers[issuer]
}

// federationIssuers returns the issuer URLs the federation itself mints
// tokens under: the discovery endpoint, and the director, which signs on the
// federation's behalf before the discovery URL is settled. The lookup is
// deliberately not cached on the authConfig because the federation may only
// become reachable after the origin has started.
func federationIssuers(ctx context.Context) (map[string]bool, error) {
	fedInfo, err := config.GetFederation(ctx)
	if err != nil {
		return nil, err
	}
	issuers := make(map[string]bool, 2)
	if fedInfo.DiscoveryEndpoint != "" {
		issuers[fedInfo.DiscoveryEndpoint] = true
	}
	if fedInfo.DirectorEndpoint != "" {
		issuers[fedInfo.DirectorEndpoint] = true
	}
	return issuers, nil
}
