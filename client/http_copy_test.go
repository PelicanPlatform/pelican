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

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestMonitorTPC tests parsing of TPC performance markers
func TestMonitorTPC(t *testing.T) {
	t.Run("SuccessfulTransferWithPerfMarkers", func(t *testing.T) {
		body := strings.NewReader(
			"Perf Marker\n" +
				"Stripe Index: 0\n" +
				"Stripe Bytes Transferred: 1024\n" +
				"Total Stripe Count: 1\n" +
				"End\n" +
				"Perf Marker\n" +
				"Stripe Index: 0\n" +
				"Stripe Bytes Transferred: 2048\n" +
				"Total Stripe Count: 1\n" +
				"End\n" +
				"success: Created\n",
		)

		messages := make(chan tpcStatus, 3)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		// Should get two progress updates + one done
		msg1 := <-messages
		assert.Equal(t, uint64(1024), msg1.xferred)
		assert.False(t, msg1.done)

		msg2 := <-messages
		assert.Equal(t, uint64(2048), msg2.xferred)
		assert.False(t, msg2.done)

		msg3 := <-messages
		assert.True(t, msg3.done)
		assert.NoError(t, msg3.err)

		// Verify no additional unexpected messages (channel should be closed)
		select {
		case extra, ok := <-messages:
			if ok {
				t.Fatalf("unexpected extra message on channel: %+v", extra)
			}
		default:
		}
	})

	t.Run("FailedTransfer", func(t *testing.T) {
		body := strings.NewReader(
			"failure: Copy failed: no such file\n",
		)

		messages := make(chan tpcStatus, 2)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		msg := <-messages
		assert.True(t, msg.done)
		assert.Error(t, msg.err)
		assert.Contains(t, msg.err.Error(), "Copy failed")

		// Verify no additional unexpected messages (channel should be closed)
		select {
		case extra, ok := <-messages:
			if ok {
				t.Fatalf("unexpected extra message on channel: %+v", extra)
			}
		default:
		}
	})

	t.Run("MultipleStripes", func(t *testing.T) {
		body := strings.NewReader(
			"Perf Marker\n" +
				"Stripe Index: 0\n" +
				"Stripe Bytes Transferred: 500\n" +
				"Total Stripe Count: 2\n" +
				"End\n" +
				"Perf Marker\n" +
				"Stripe Index: 1\n" +
				"Stripe Bytes Transferred: 700\n" +
				"Total Stripe Count: 2\n" +
				"End\n" +
				"success: Created\n",
		)

		messages := make(chan tpcStatus, 3)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		msg1 := <-messages
		assert.Equal(t, uint64(500), msg1.xferred)
		assert.False(t, msg1.done)

		msg2 := <-messages
		// Both stripes: 500 + 700 = 1200
		assert.Equal(t, uint64(1200), msg2.xferred)
		assert.False(t, msg2.done)

		msg3 := <-messages
		assert.True(t, msg3.done)
		assert.NoError(t, msg3.err)

		// Verify no additional unexpected messages (channel should be closed)
		select {
		case extra, ok := <-messages:
			if ok {
				t.Fatalf("unexpected extra message on channel: %+v", extra)
			}
		default:
		}
	})

	// A destination that says nothing at all has not reported a successful
	// copy.  This used to be read as success -- the caller got a completed
	// transfer, carrying the source's byte count, and exited 0.
	t.Run("EmptyBody", func(t *testing.T) {
		body := strings.NewReader("")

		messages := make(chan tpcStatus, 1)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		msg := <-messages
		assert.True(t, msg.done)
		require.Error(t, msg.err, "a stream carrying no verdict must not be reported as a successful copy")
		assert.Contains(t, msg.err.Error(), "without reporting success or failure")
	})

	// The dangerous shape: real progress markers, so the transfer looks alive
	// and the byte counts land, and then the stream simply stops.
	t.Run("PerfMarkersThenSilence", func(t *testing.T) {
		body := strings.NewReader(
			"Perf Marker\n" +
				"Stripe Index: 0\n" +
				"Stripe Bytes Transferred: 1024\n" +
				"Total Stripe Count: 1\n" +
				"End\n",
		)

		messages := make(chan tpcStatus, 2)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		msg1 := <-messages
		assert.Equal(t, uint64(1024), msg1.xferred)
		assert.False(t, msg1.done)

		msg2 := <-messages
		assert.True(t, msg2.done)
		require.Error(t, msg2.err, "progress markers are not a verdict; only \"success:\" is")
		assert.Contains(t, msg2.err.Error(), "without reporting success or failure")
	})

	// The verdict is what decides the outcome, not the presence of markers:
	// a bare "success:" with no perf markers at all is still a success.
	t.Run("SuccessWithoutPerfMarkers", func(t *testing.T) {
		body := strings.NewReader("success: Created\n")

		messages := make(chan tpcStatus, 1)
		err := monitorTPC(context.Background(), messages, body)
		require.NoError(t, err)

		msg := <-messages
		assert.True(t, msg.done)
		assert.NoError(t, msg.err)
	})
}

// TestSummarizeCopyFailure covers what a destination's refusal looks like by
// the time it reaches the caller.  Before issue #3663 the body was logged and
// then dropped, leaving the user with a bare "TPC COPY failed (HTTP status
// 409)" and no way to learn that the destination they named is a collection.
func TestSummarizeCopyFailure(t *testing.T) {
	t.Run("carries the destination's reason", func(t *testing.T) {
		body := []byte("failure: Unable to create /ospool/ap40/data/user/tpc2; is a directory, " +
			"local=/ospool/ap40/data/user/tpc2, remote=https://dtn.example:8443/ospool/ap40/data/user/tpc1/file")
		got := summarizeCopyFailure(body)
		assert.Contains(t, got, "is a directory")
		assert.False(t, strings.HasPrefix(got, "failure:"),
			"XRootD's \"failure:\" prefix adds nothing to a message that already says the copy failed")
	})

	t.Run("flattens a multi-line body to one line", func(t *testing.T) {
		got := summarizeCopyFailure([]byte("  first line\n\tsecond line\n\n"))
		assert.Equal(t, "first line second line", got)
	})

	t.Run("bounds a hostile body", func(t *testing.T) {
		got := summarizeCopyFailure([]byte(strings.Repeat("A", 4096)))
		assert.Less(t, len(got), 4096, "a remote peer must not choose how long the error message is")
	})

	t.Run("says nothing when the body is empty", func(t *testing.T) {
		assert.Empty(t, summarizeCopyFailure(nil))
		assert.Empty(t, summarizeCopyFailure([]byte("   \n ")))
	})
}

// TestCopyHTTPStartStatus verifies that both COPY start responses are
// followed through to the destination's final result.
func TestCopyHTTPStartStatus(t *testing.T) {
	const failureMessage = "destination could not open the file"
	cases := []struct {
		name    string
		body    string
		wantErr string
	}{
		{
			name: "success",
			body: "Perf Marker\n" +
				"Stripe Index: 0\n" +
				"Stripe Bytes Transferred: 2048\n" +
				"Total Stripe Count: 1\n" +
				"End\n" +
				"success: Created\n",
		},
		{
			name:    "failure",
			body:    "failure: " + failureMessage + "\n",
			wantErr: failureMessage,
		},
	}

	for _, status := range []int{http.StatusCreated, http.StatusAccepted} {
		for _, tc := range cases {
			t.Run(http.StatusText(status)+"/"+tc.name, func(t *testing.T) {
				test_utils.InitClient(t, map[param.Param]any{})
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", "2048")
					w.WriteHeader(http.StatusOK)
				}))
				defer src.Close()
				dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != "COPY" {
						w.WriteHeader(http.StatusMethodNotAllowed)
						return
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer dest.Close()

				srcURL, err := url.Parse(src.URL + "/ns/object")
				require.NoError(t, err)
				destURL, err := url.Parse(dest.URL + "/ns/object")
				require.NoError(t, err)

				xfer := newTPCTestTransfer(ctx, srcURL, destURL)
				xfer.engine = &TransferEngine{egrp: &errgroup.Group{}}
				results, err := copyHTTP(xfer)
				require.NoError(t, xfer.engine.egrp.Wait())
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, int64(2048), results.TransferredBytes)
			})
		}
	}
}

// TestCopyHTTPSourceRefusal checks that a COPY the destination refused
// because its source refused the read is attributed to the source, and
// classified by the source's answer: a nearline source is not retried, nor is
// one that does not have the object, while a source's server error is.
func TestCopyHTTPSourceRefusal(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		headers      map[string]string
		body         string
		wantErr      string
		retryable    bool
		wantNearline bool
		// fromSource is false for a refusal the destination does not
		// attribute to the source, which is reported as the destination's.
		notFromSource bool
	}{
		{
			name:   "nearline",
			status: http.StatusConflict,
			headers: map[string]string{
				archive.LocalityHeader: "nearline",
				"Content-Type":         archive.ProblemContentType,
			},
			body:         `{"type":"` + archive.ProblemNearline + `","title":"Source object is nearline","status":409,"sourceStatus":409}`,
			wantErr:      "is nearline",
			wantNearline: true,
		},
		{
			name:    "missing",
			status:  http.StatusFailedDependency,
			headers: map[string]string{"Content-Type": archive.ProblemContentType + "; charset=utf-8"},
			body:    `{"type":"` + archive.ProblemTPCSourceRefused + `","title":"Copy source refused the read","status":424,"sourceStatus":404}`,
			wantErr: "refused the destination's read (HTTP status 404)",
		},
		{
			name:      "server error",
			status:    http.StatusBadGateway,
			headers:   map[string]string{"Content-Type": archive.ProblemContentType},
			body:      `{"type":"` + archive.ProblemTPCSourceRefused + `","title":"Copy source refused the read","status":502,"sourceStatus":503}`,
			wantErr:   "refused the destination's read (HTTP status 503)",
			retryable: true,
		},
		{
			// The destination's own failure, with no source status.
			name:          "destination's own failure",
			status:        http.StatusBadGateway,
			headers:       map[string]string{"Content-Type": "text/plain"},
			body:          "Source returned HTTP 404",
			wantErr:       "destination COPY returned",
			retryable:     true,
			notFromSource: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test_utils.InitClient(t, map[param.Param]any{})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			// A nearline object's HEAD succeeds: only its GET is refused.
			src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "2048")
				w.WriteHeader(http.StatusOK)
			}))
			defer src.Close()
			dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer dest.Close()

			srcURL, err := url.Parse(src.URL + "/ns/object")
			require.NoError(t, err)
			destURL, err := url.Parse(dest.URL + "/ns/object")
			require.NoError(t, err)

			xfer := newTPCTestTransfer(ctx, srcURL, destURL)
			xfer.engine = &TransferEngine{egrp: &errgroup.Group{}}
			_, err = copyHTTP(xfer)
			require.NoError(t, xfer.engine.egrp.Wait())
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.wantErr)
			assert.Equal(t, tc.retryable, IsRetryable(err))
			if tc.notFromSource {
				return
			}
			assert.ErrorContains(t, err, srcURL.String(), "the error names the source")
			assert.NotContains(t, err.Error(), "destination COPY returned")
			var pe *error_codes.PelicanError
			require.ErrorAs(t, err, &pe)
			if tc.wantNearline {
				assert.Equal(t, "Specification.FileNearline", pe.ErrorType())
				assert.ErrorContains(t, err, "rerun with --stage")
			} else if tc.status == http.StatusFailedDependency {
				assert.Equal(t, "Specification.FileNotFound", pe.ErrorType())
			}
		})
	}
}
