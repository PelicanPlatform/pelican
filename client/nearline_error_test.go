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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestDownloadHTTPNearline checks that the download path tells an origin's
// refusal to read a nearline object apart from any other 409, and reports it
// as a final error rather than one worth retrying.
func TestDownloadHTTPNearline(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	test_utils.InitClient(t, map[param.Param]any{})

	cases := []struct {
		name     string
		locality string
		wantType string
	}{
		{"nearline", "nearline", "Specification.FileNearline"},
		{"case-insensitive", "Nearline", "Specification.FileNearline"},
		// Any other 409 keeps the generic classification.
		{"no locality header", "", "Specification"},
		{"online is not a reason to refuse", "online, nearline", "Specification"},
		{"unparsable locality", "tape", "Specification"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _, _ := test_utils.TestContext(context.Background(), t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.locality != "" {
					w.Header().Set(archive.LocalityHeader, tc.locality)
				}
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"type":"` + archive.ProblemNearline + `","status":409}`))
			}))
			defer server.Close()
			serverURL, err := url.Parse(server.URL)
			require.NoError(t, err)

			fname := filepath.Join(t.TempDir(), "test.txt")
			writer, err := os.OpenFile(fname, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
			require.NoError(t, err)
			defer writer.Close()

			_, _, _, _, _, err = downloadHTTP(ctx, nil, nil,
				transferAttemptDetails{Url: serverURL, Proxy: false},
				fname, writer, 0, -1, -1, "", "", nil, nil)
			require.Error(t, err)

			var pe *error_codes.PelicanError
			require.ErrorAs(t, err, &pe)
			assert.Equal(t, tc.wantType, pe.ErrorType())
			assert.False(t, ShouldRetry(err), "a refused read of a nearline object must not be retried")
			if tc.wantType == "Specification.FileNearline" {
				assert.Contains(t, err.Error(), "nearline")
			}
		})
	}
}
