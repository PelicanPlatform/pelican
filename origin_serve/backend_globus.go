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
	"fmt"
	"net/http"
	"sync"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/webdav"
	"golang.org/x/oauth2"

	"github.com/pelicanplatform/pelican/server_utils"
)

// ---------------------------------------------------------------------------
// globusBackend — OriginBackend for Globus v2 (via HTTPS + Globus tokens)
// ---------------------------------------------------------------------------

// GlobusBackendActivator is how the rest of the origin drives the globusv2
// backends of one collection.  The backends never refresh tokens themselves:
// they ask the token source they are activated with, which the origin's Globus
// code owns.  A second refresher would redeem the same refresh token, which
// fails if Globus rotates refresh tokens.
type GlobusBackendActivator interface {
	// Activate starts serving the collection from its HTTPS server, sending
	// the collection access token that collectionTokens hands out.
	Activate(httpsServer string, collectionTokens oauth2.TokenSource)
	// IsActivated returns whether the Globus collection has been activated.
	IsActivated() bool
}

// globusBackend serves one export of a Globus collection from the
// collection's HTTPS server, sending the collection's access token.
type globusBackend struct {
	inner *httpsBackend

	collectionID string
	mu           sync.RWMutex
	httpsServer  string // Collection HTTPS endpoint
	activated    bool
}

// GlobusBackendConfig holds the parameters needed to construct a Globus backend.
type GlobusBackendConfig struct {
	// CollectionID is the Globus collection UUID
	CollectionID string
	// HTTPSServer is the HTTPS URL for the collection (e.g. https://g-12345.data.globus.org)
	HTTPSServer string
	// StoragePrefix is the path prefix within the collection
	StoragePrefix string
	// CollectionTokens hands out the collection access token; the backend
	// starts activated when it is set.
	CollectionTokens oauth2.TokenSource
}

// NewGlobusBackend creates a new native Globus backend.
func NewGlobusBackend(cfg GlobusBackendConfig) *globusBackend {
	inner := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:        cfg.HTTPSServer,
		StoragePrefix:     cfg.StoragePrefix,
		TokenMode:         HTTPSTokenOAuth2,
		OAuth2TokenSource: cfg.CollectionTokens,
		EnableAutoMkdir:   true,
	})

	return &globusBackend{
		inner:        inner,
		collectionID: cfg.CollectionID,
		httpsServer:  cfg.HTTPSServer,
		activated:    cfg.CollectionTokens != nil,
	}
}

func (b *globusBackend) CheckAvailability() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.activated {
		return &globusUnavailableError{
			collectionID: b.collectionID,
			msg:          "Globus collection not activated",
		}
	}
	return nil
}

func (b *globusBackend) FileSystem() webdav.FileSystem { return b.inner.FileSystem() }

func (b *globusBackend) Checksummer() server_utils.OriginChecksummer {
	// TODO: Globus collections may provide checksums via the Transfer API
	// (GET /endpoint/<id>/ls with checksum fields).  Investigate whether
	// we can surface those through the OriginChecksummer interface.
	return nil
}

// IsActivated returns whether the Globus collection has been activated.
func (b *globusBackend) IsActivated() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activated
}

// Activate starts serving the collection from httpsServer, with the
// collection access token from collectionTokens.
func (b *globusBackend) Activate(httpsServer string, collectionTokens oauth2.TokenSource) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.httpsServer = httpsServer
	b.activated = true

	b.inner.SetServiceURL(httpsServer)
	b.inner.SetOAuth2TokenSource(collectionTokens)

	// Re-probe backend mode (WebDAV vs plain HTTP) since SetServiceURL
	// resets it to Unknown.
	if err := b.inner.CheckAvailability(); err != nil {
		log.Warningf("Globus collection %s: failed to probe backend mode: %v", b.collectionID, err)
	}
}

// globusBackendGroup is the backends serving the exports of one collection.
// A collection is activated once, for all of its exports.
type globusBackendGroup struct {
	// mu keeps two activations from interleaving, so every export of the
	// collection ends in the same state.
	mu       sync.Mutex
	backends []*globusBackend
}

func (g *globusBackendGroup) add(b *globusBackend) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.backends = append(g.backends, b)
}

func (g *globusBackendGroup) Activate(httpsServer string, collectionTokens oauth2.TokenSource) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.backends {
		b.Activate(httpsServer, collectionTokens)
	}
}

// IsActivated returns whether every export of the collection has been activated.
func (g *globusBackendGroup) IsActivated() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.backends {
		if !b.IsActivated() {
			return false
		}
	}
	return len(g.backends) > 0
}

// ---------------------------------------------------------------------------
// globusUnavailableError — HTTP 503 when collection is not activated
// ---------------------------------------------------------------------------

type globusUnavailableError struct {
	collectionID string
	msg          string
}

func (e *globusUnavailableError) Error() string {
	return fmt.Sprintf("Globus collection %s: %s", e.collectionID, e.msg)
}

func (e *globusUnavailableError) HTTPStatusCode() int {
	return http.StatusServiceUnavailable
}

// GetGlobusBackends returns the map of Globus v2 backends keyed by collection ID.
// This is used by the launcher to activate backends after Globus OAuth is initialized.
func GetGlobusBackends() map[string]GlobusBackendActivator {
	result := make(map[string]GlobusBackendActivator, len(globusBackends))
	for k, v := range globusBackends {
		result[k] = v
	}
	return result
}
