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

package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/test_utils"
)

// refusingOrigin is a directorless federation whose only server refuses
// objects by name: "limited" with 503 and a Retry-After, "gated" with 403,
// "broken" with 502 and no Retry-After.
func refusingOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/pelican-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		switch path.Base(r.URL.Path) {
		case "limited":
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusServiceUnavailable)
		case "gated":
			w.WriteHeader(http.StatusForbidden)
		case "broken":
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestStatRefusals covers a stat that the server refuses with a status the
// WebDAV client does not report, or reports without the response: it must be
// classified by that status, as a download is, and keep the server's
// Retry-After.  A cache answering a HEAD passes both on, and used to answer
// every one of these with 500.
func TestStatRefusals(t *testing.T) {
	srv := refusingOrigin(t)
	test_utils.InitClient(t, map[param.Param]any{
		param.TLSSkipVerify: true,
	})
	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)
	object := func(name string) string { return "pelican://" + srvURL.Host + "/data/" + name }

	t.Run("rate-limited", func(t *testing.T) {
		_, err := DoStat(context.Background(), object("limited"))
		require.Error(t, err)
		var sce *StatusCodeError
		require.True(t, errors.As(err, &sce), "the status is kept: %v", err)
		assert.Equal(t, http.StatusServiceUnavailable, int(*sce))
		after, ok := RetryAfterHint(err)
		assert.True(t, ok, "the Retry-After is kept: %v", err)
		assert.Equal(t, 30*time.Second, after)
		var pe *error_codes.PelicanError
		require.True(t, errors.As(err, &pe))
		assert.True(t, pe.IsRetryable(), "a 503 is worth retrying")
	})

	t.Run("refused", func(t *testing.T) {
		_, err := DoStat(context.Background(), object("gated"))
		require.Error(t, err)
		var pde *PermissionDeniedError
		assert.True(t, errors.As(err, &pde), "a 403 is a refusal of the credential: %v", err)
		var pe *error_codes.PelicanError
		require.True(t, errors.As(err, &pe))
		assert.Equal(t, 4, pe.Code()/1000, "classified as an authorization error: %v", err)
	})

	t.Run("failed without a hint", func(t *testing.T) {
		_, err := DoStat(context.Background(), object("broken"))
		require.Error(t, err)
		var sce *StatusCodeError
		require.True(t, errors.As(err, &sce), "the status is kept: %v", err)
		assert.Equal(t, http.StatusBadGateway, int(*sce))
		_, ok := RetryAfterHint(err)
		assert.False(t, ok, "no Retry-After was sent")
	})
}

func TestRetryAfterHint(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Retry-After": {"7"}}}
	err := responseStatusError(resp)
	after, ok := RetryAfterHint(err)
	assert.True(t, ok)
	assert.Equal(t, 7*time.Second, after)

	var sce *StatusCodeError
	require.True(t, errors.As(err, &sce), "the hint does not hide the status")
	assert.Equal(t, http.StatusServiceUnavailable, int(*sce))
	assert.Equal(t, "Transfer Error: Error code 6000: server returned 503 Service Unavailable", err.Error(),
		"nor change the message")

	resp.Header = http.Header{}
	_, ok = RetryAfterHint(responseStatusError(resp))
	assert.False(t, ok, "no header, no hint")

	throttled := newCacheThrottleError("", "", "cache.example", 12*time.Second)
	after, ok = RetryAfterHint(throttled)
	assert.True(t, ok, "a throttle carries its hint too")
	assert.Equal(t, 12*time.Second, after)
}
