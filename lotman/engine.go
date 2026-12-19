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

package lotman

import (
	"errors"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// errNotInitialized is returned by the wrappers when InitLotman has not yet
// built the manager.
var errNotInitialized = errors.New("lotman: manager is not initialized")

// requireManager returns the initialized manager or errNotInitialized.
func requireManager() (*core.Manager, error) {
	m := getManager()
	if m == nil {
		return nil, errNotInitialized
	}
	return m, nil
}

// This file holds the native lotman engine: a process-wide core.Manager plus
// the mapping layer that converts the adapter's GB-based public types into the
// core's byte-based specs (and back). The wrapper functions delegate to the
// manager held here instead of a binding to an external libLotMan.so.

var (
	mgr   *core.Manager
	mgrMu sync.RWMutex
	// mgrOwnsDB is true when lotman opened the manager's database itself (the V1
	// dedicated lots.sqlite under lot_home) and is therefore responsible for
	// closing it. It is false for the V2 cache, whose manager runs on the shared
	// Pelican server database owned (and closed) by the server.
	mgrOwnsDB bool

	// fedPrefix, when non-empty, is prepended to every namespace ad path during
	// lot auto-creation so V2 (persistent cache) lots are federation-qualified
	// (e.g. "/osg-htc.org/atlas"), matching the cache's federation-qualified
	// resolution keys. It MUST stay empty for the V1 (XRootD) cache: the purge
	// plugin and xrootd have no concept of federation prefixes and bare paths
	// are required there.
	fedPrefix   string
	fedPrefixMu sync.RWMutex

	// lotDiskPaths, when non-empty, overrides the filesystems whose capacity
	// sizes the synthesized root lot. The V2 cache launcher sets it to the
	// persistent cache's own storage directories BEFORE InitLotman, because a
	// V2 cache stores objects under LocalCache.StorageDirs (or
	// Cache.StorageLocation) and never populates Cache.DataLocations -- that
	// setting describes the XRootD cache's data directories. Sizing the root lot
	// from the wrong filesystem hands out a quota the cache cannot back, and
	// when the XRootD directory does not exist at all the statfs fails and
	// takes cache startup down with it. V1 leaves this unset.
	lotDiskPaths   []string
	lotDiskPathsMu sync.RWMutex

	// tieringTargetSizes holds the MaxSize of each of the V2 cache's tiering
	// targets (0 for a target without one). Non-nil means the cache tiers,
	// and InitLotman then creates the tiered tier's root and default lots.
	// V1 leaves it unset.
	tieringTargetSizes   []uint64
	tieringTargetSizesMu sync.RWMutex
)

// getManager returns the initialized core manager, or nil if InitLotman has not
// run. Wrappers should treat nil as "lotman not initialized".
func getManager() *core.Manager {
	mgrMu.RLock()
	defer mgrMu.RUnlock()
	return mgr
}

// GetManager returns the initialized lot core manager (or nil before
// InitLotman). The persistent (V2) cache uses it to resolve objects to lots and
// to track/evict per-lot usage.
func GetManager() *core.Manager {
	return getManager()
}

// setManager installs the process-wide manager (called by tests that exercise
// the wrappers against a database they own and close themselves). It does not
// touch the previous manager's connection; use installManager for the
// lotman-owned lifecycle.
func setManager(m *core.Manager) {
	mgrMu.Lock()
	defer mgrMu.Unlock()
	mgr = m
}

// installManager replaces the process-wide manager on (re)initialization. If the
// previous manager's database was opened by lotman (V1 dedicated lots.sqlite),
// its handle is closed first so re-init does not leak a connection; the V2
// shared server database is left open. ownsDB records whether lotman opened the
// new manager's database.
func installManager(m *core.Manager, ownsDB bool) {
	mgrMu.Lock()
	defer mgrMu.Unlock()
	if mgr != nil && mgrOwnsDB {
		_ = mgr.Close()
	}
	mgr = m
	mgrOwnsDB = ownsDB
}

// shutdownManager releases the process-wide manager, closing its database only
// if lotman owns it (V1). Intended for orderly shutdown and test cleanup; the
// V2 shared server database is never closed here.
func shutdownManager() {
	mgrMu.Lock()
	defer mgrMu.Unlock()
	if mgr != nil && mgrOwnsDB {
		_ = mgr.Close()
	}
	mgr = nil
	mgrOwnsDB = false
}

// SetFederationPrefix sets the path prefix prepended to namespace ad paths
// during lot auto-creation. The V2 cache launcher calls it with "/<discovery
// host>" BEFORE InitLotman so lots are federation-qualified; V1 must never call
// it. Pass "" to disable.
func SetFederationPrefix(prefix string) {
	fedPrefixMu.Lock()
	defer fedPrefixMu.Unlock()
	fedPrefix = prefix
}

// SetLotDiskPaths overrides the filesystems used to size the root lot. The V2
// cache launcher calls it with the persistent cache's storage directories
// BEFORE InitLotman; V1 must never call it, so that Cache.DataLocations (the
// XRootD data directories) stays the source. Pass nil to clear.
func SetLotDiskPaths(paths []string) {
	lotDiskPathsMu.Lock()
	defer lotDiskPathsMu.Unlock()
	lotDiskPaths = append([]string(nil), paths...)
}

// SetTieringTargets tells lotman the cache moves objects to tiering targets,
// with the given capacities in bytes (0 for a target that sets none). The V2
// cache launcher calls it BEFORE InitLotman. Pass nil when the cache has no
// tiering targets.
func SetTieringTargets(maxSizes []uint64) {
	tieringTargetSizesMu.Lock()
	defer tieringTargetSizesMu.Unlock()
	if maxSizes == nil {
		tieringTargetSizes = nil
		return
	}
	tieringTargetSizes = append([]uint64{}, maxSizes...)
}

// getTieringTargets returns the capacities SetTieringTargets recorded, and
// whether the cache tiers at all.
func getTieringTargets() ([]uint64, bool) {
	tieringTargetSizesMu.RLock()
	defer tieringTargetSizesMu.RUnlock()
	return append([]uint64(nil), tieringTargetSizes...), len(tieringTargetSizes) > 0
}

// getLotDiskPaths returns the root-lot sizing override (nil if none).
func getLotDiskPaths() []string {
	lotDiskPathsMu.RLock()
	defer lotDiskPathsMu.RUnlock()
	return append([]string(nil), lotDiskPaths...)
}

// getFederationPrefix returns the configured federation path prefix ("" if none).
func getFederationPrefix() string {
	fedPrefixMu.RLock()
	defer fedPrefixMu.RUnlock()
	return fedPrefix
}

// coreLogger adapts logrus to the core.Logger interface so the standalone core
// emits through Pelican's logging without importing logrus itself.
type coreLogger struct{}

func (coreLogger) Debugf(format string, args ...any) { log.Debugf(format, args...) }
func (coreLogger) Warnf(format string, args ...any)  { log.Warnf(format, args...) }
