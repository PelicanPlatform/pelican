/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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

package local_cache

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestHeadObjectFromOriginWithoutChecksums covers a HEAD for an object the
// cache does not hold, from an origin that answers every checksum request with
// 501.  The cache asks for checksums so its response can carry a Digest, but
// the origin described the object, so the HEAD must still succeed.
func TestHeadObjectFromOriginWithoutChecksums(t *testing.T) {
	const objectSize = 11
	var digestRequests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/pelican-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case r.Header.Get("Want-Digest") != "" || r.Header.Get("Want-Repr-Digest") != "":
			digestRequests.Add(1)
			w.WriteHeader(http.StatusNotImplemented)
		case r.Method == "PROPFIND":
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>%s</D:href><D:propstat><D:prop>
<D:getcontentlength>%d</D:getcontentlength><D:resourcetype/>
<D:getlastmodified>Mon, 01 Jan 2024 00:00:00 GMT</D:getlastmodified>
</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`, r.URL.Path, objectSize)
		case r.Method == http.MethodHead:
			w.Header().Set("Content-Length", strconv.Itoa(objectSize))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	test_utils.InitClient(t, map[param.Param]any{
		param.TLSSkipVerify: true,
	})
	InitIssuerKeyForTests(t) // the cache encrypts its master key with it
	config.SetFederation(pelican_url.FederationDiscovery{
		DiscoveryEndpoint: srv.URL,
		DirectorEndpoint:  srv.URL,
	})

	ctx, cancel := context.WithCancel(context.Background())
	egrp, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = egrp.Wait()
	})

	tmpDir := t.TempDir()
	pc, err := NewPersistentCache(ctx, egrp, PersistentCacheConfig{
		Mode:        CacheModeServer,
		BaseDir:     tmpDir,
		StorageDirs: []StorageDirConfig{{Path: tmpDir}},
		DeferConfig: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })

	require.NoError(t, pc.ac.updateConfig([]server_structs.NamespaceAd{{
		Path: "/data",
		Caps: server_structs.Capabilities{PublicReads: true, Reads: true},
	}}))

	res, err := pc.HeadObject("/data/object", "")
	require.NoError(t, err, "an origin that cannot compute checksums must not fail the HEAD")
	assert.Equal(t, int64(objectSize), res.ContentLength)
	assert.Empty(t, res.Checksums)
	assert.Positive(t, digestRequests.Load(), "the cache must still have asked for checksums")
}
