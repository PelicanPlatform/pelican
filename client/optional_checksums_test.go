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

package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/test_utils"
)

const noChecksumObjectSize = 11

// noChecksumOrigin is a directorless federation whose only server describes
// objects but answers every checksum request with 501, as an origin whose
// storage cannot compute checksums does.  It counts the checksum requests so
// a test can tell they were actually made.
func noChecksumOrigin(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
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
</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`, r.URL.Path, noChecksumObjectSize)
		case r.Method == http.MethodHead:
			w.Header().Set("Content-Length", strconv.Itoa(noChecksumObjectSize))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &digestRequests
}

// TestStatOptionalChecksumsFromOriginWithout covers a cache answering a HEAD
// for an object it does not hold: it stats the origin and asks for checksums
// so the response can carry a Digest.  An origin that cannot compute them used
// to make the whole stat fail, and the client's HEAD with it, though the
// origin had described the object perfectly well.
func TestStatOptionalChecksumsFromOriginWithout(t *testing.T) {
	srv, digestRequests := noChecksumOrigin(t)
	test_utils.InitClient(t, map[param.Param]any{
		param.TLSSkipVerify: true,
	})
	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)
	object := "pelican://" + srvURL.Host + "/data/object"

	t.Run("optional checksums do not fail the stat", func(t *testing.T) {
		before := digestRequests.Load()
		info, err := DoStat(context.Background(), object, WithOptionalChecksums(KnownChecksumTypes()))
		require.NoError(t, err)
		assert.Equal(t, int64(noChecksumObjectSize), info.Size)
		assert.Empty(t, info.Checksums)
		assert.Greater(t, digestRequests.Load(), before, "the checksums must still have been asked for")
	})

	t.Run("requested checksums still do", func(t *testing.T) {
		// `pelican object stat --checksums` asked for the checksum itself;
		// reporting success without it would be wrong.
		_, err := DoStat(context.Background(), object, WithRequestChecksums(KnownChecksumTypes()))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to fetch checksums")
	})
}
