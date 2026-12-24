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

package origin_serve

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/metrics"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// verifyMetricValue verifies that a metric exists with specific labels and has a non-zero value
func verifyMetricValue(t *testing.T, metricsText, metricName string, labels map[string]string) {
	found := false
	for _, line := range strings.Split(metricsText, "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		if !strings.Contains(line, metricName) {
			continue
		}

		// Check all required labels are present on this line
		allLabelsMatch := true
		for key, value := range labels {
			expectedLabel := fmt.Sprintf(`%s="%s"`, key, value)
			if !strings.Contains(line, expectedLabel) {
				allLabelsMatch = false
				break
			}
		}

		if allLabelsMatch {
			found = true
			t.Logf("Found metric: %s", line)

			// Extract and verify non-zero value
			parts := strings.Fields(line)
			require.GreaterOrEqual(t, len(parts), 2, "Metric line should have at least 2 parts")
			value := parts[len(parts)-1]
			assert.NotEqual(t, "0", value, "Metric %s should have non-zero value", metricName)
			break
		}
	}
	assert.True(t, found, "Should find %s with labels %v", metricName, labels)
}

// queryPrometheusMetrics fetches and returns the Prometheus metrics text
func queryPrometheusMetrics(t *testing.T, serverURL string) string {
	resp, err := http.Get(serverURL + "/metrics")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(body)
}

// setupE2ETestServer creates a complete test server with POSIXv2 backend
// It returns the server, storage directory, and cleanup function
func setupE2ETestServer(t *testing.T) (*httptest.Server, string, func()) {
	// Create temporary directory for storage
	storageDir := t.TempDir()
	testFile := filepath.Join(storageDir, "test.txt")
	err := os.WriteFile(testFile, []byte("test content"), 0644)
	require.NoError(t, err)

	// Reset handlers for clean test state
	ResetHandlers()

	// Initialize exports
	exports := []server_utils.OriginExport{
		{
			FederationPrefix: "/test",
			StoragePrefix:    storageDir,
			Capabilities: server_structs.Capabilities{
				PublicReads: true, // Allow public reads for testing
			},
		},
	}

	// Initialize handlers
	archiveSvc, err := InitializeHandlers(t.Context(), nil, exports)
	require.NoError(t, err)

	// Initialize auth config for the test (required even for public reads)
	// Create a dummy key for auth (won't be used since reads are public)
	_, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ac := &authConfig{}
	ac.exports.Store(&exports)
	globalAuthConfig = ac

	// Create Gin router
	gin.SetMode(gin.TestMode)
	router := gin.New()

	// Register handlers
	err = RegisterHandlers(router, false, archiveSvc)
	require.NoError(t, err)

	// Add Prometheus metrics endpoint
	router.GET("/metrics", gin.WrapH(promhttp.Handler()))

	// Create test server
	server := httptest.NewServer(router)

	cleanup := func() {
		server.Close()
		ResetHandlers()
		// Give handlers time to release file handles (important on Windows)
		time.Sleep(50 * time.Millisecond)
	}

	return server, storageDir, cleanup
}

// TestMetricsEndToEnd tests the complete metrics pipeline:
// HTTP request -> WebDAV handler -> filesystem operation -> metrics published
func TestMetricsEndToEnd(t *testing.T) {
	// Setup server
	server, storageDir, cleanup := setupE2ETestServer(t)
	defer cleanup()

	_ = storageDir // storageDir is from setupE2ETestServer

	// Reset metrics for clean test
	metrics.HttpRequestsTotal.Reset()
	metrics.HttpBytesTotal.Reset()
	metrics.StorageReadsTotal.Reset()
	metrics.StorageBytesRead.Reset()

	// Get initial metric values
	initialHTTPRequests := promtest.ToFloat64(metrics.HttpRequestsTotal.WithLabelValues(originServerType, "GET", "200", ""))
	initialHTTPBytesOut := promtest.ToFloat64(metrics.HttpBytesTotal.WithLabelValues(originServerType, metrics.DirectionOut, "GET", ""))
	initialStorageReads := promtest.ToFloat64(metrics.StorageReadsTotal.WithLabelValues("posixv2", ""))
	initialStorageBytes := promtest.ToFloat64(metrics.StorageBytesRead.WithLabelValues("posixv2", ""))

	// Make GET request to download file
	resp, err := http.Get(server.URL + "/test/test.txt")
	require.NoError(t, err)
	defer resp.Body.Close()

	// Verify HTTP response
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "test content", string(body))

	// Verify HTTP metrics were updated
	httpRequests := promtest.ToFloat64(metrics.HttpRequestsTotal.WithLabelValues(originServerType, "GET", "200", ""))
	assert.Greater(t, httpRequests, initialHTTPRequests, "HTTP request metric should increment")

	httpBytesOut := promtest.ToFloat64(metrics.HttpBytesTotal.WithLabelValues(originServerType, metrics.DirectionOut, "GET", ""))
	assert.Greater(t, httpBytesOut, initialHTTPBytesOut, "HTTP bytes out metric should increment")

	// Verify storage metrics were updated
	storageReads := promtest.ToFloat64(metrics.StorageReadsTotal.WithLabelValues("posixv2", ""))
	assert.Greater(t, storageReads, initialStorageReads, "Storage read metric should increment for backend=posixv2")

	storageBytes := promtest.ToFloat64(metrics.StorageBytesRead.WithLabelValues("posixv2", ""))
	assert.GreaterOrEqual(t, storageBytes, initialStorageBytes+float64(len(body)), "Storage read bytes should track actual bytes read")

	// Verify metrics are scrapable from /metrics endpoint
	metricsText := queryPrometheusMetrics(t, server.URL)

	// Verify unified storage metrics with backend label and non-zero values
	verifyMetricValue(t, metricsText, "pelican_storage_reads_total", map[string]string{
		"backend": "posixv2",
	})
	verifyMetricValue(t, metricsText, "pelican_storage_bytes_read_total", map[string]string{
		"backend": "posixv2",
	})

	// Verify HTTP metrics with proper labels and non-zero values
	verifyMetricValue(t, metricsText, "pelican_http_requests_total", map[string]string{
		"code":        "200",
		"method":      "GET",
		"server_type": "origin",
	})
	verifyMetricValue(t, metricsText, "pelican_http_bytes_total", map[string]string{
		"direction":   "out",
		"method":      "GET",
		"server_type": "origin",
	})
}

// TestMetricsPrometheusIntegration tests that metrics are properly exported in Prometheus format
func TestMetricsPrometheusIntegration(t *testing.T) {
	server, _, cleanup := setupE2ETestServer(t)
	defer cleanup()

	// Make some requests to generate metrics
	resp, err := http.Get(server.URL + "/test/test.txt")
	require.NoError(t, err)
	resp.Body.Close()

	// Scrape metrics endpoint
	metricsText := queryPrometheusMetrics(t, server.URL)

	// Verify Prometheus format
	assert.Contains(t, metricsText, "# HELP", "Should include metric help text")
	assert.Contains(t, metricsText, "# TYPE", "Should include metric type declarations")

	// Verify storage metrics structure with proper label verification
	verifyMetricValue(t, metricsText, "pelican_storage_reads_total", map[string]string{
		"backend": "posixv2",
	})

	// Verify HTTP metrics structure with all labels together
	verifyMetricValue(t, metricsText, "pelican_http_requests_total", map[string]string{
		"server_type": "origin",
		"method":      "GET",
	})

	// Verify histogram metrics (should have _bucket, _sum, _count)
	assert.Contains(t, metricsText, "pelican_http_request_duration_seconds_bucket", "Should have duration histogram buckets")
	assert.Contains(t, metricsText, "pelican_http_request_duration_seconds_sum", "Should have duration sum")
	assert.Contains(t, metricsText, "pelican_http_request_duration_seconds_count", "Should have duration count")

	// Verify gauge metrics are present
	assert.Contains(t, metricsText, "pelican_http_active_requests", "Should have active requests gauge")
}

// TestMetricsRecordedForAuthRejection is a regression test for the middleware
// ordering in RegisterHandlers. httpMetricsMiddleware must run before
// authMiddleware so that auth-rejected requests (401/403) are still counted
// in Prometheus. If the ordering were reversed, httpMetricsMiddleware would
// never execute for rejected requests and the dashboard would undercount.
func TestMetricsRecordedForAuthRejection(t *testing.T) {
	metrics.HttpRequestsTotal.Reset()

	storageDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(storageDir, "secret.txt"), []byte("secret"), 0644))

	ResetHandlers()
	t.Cleanup(ResetHandlers)

	// Export without PublicReads — every GET requires a valid token
	exports := []server_utils.OriginExport{
		{
			FederationPrefix: "/protected",
			StoragePrefix:    storageDir,
			Capabilities:     server_structs.Capabilities{PublicReads: false},
		},
	}

	archiveSvc2, err := InitializeHandlers(context.Background(), nil, exports)
	require.NoError(t, err)

	ac := &authConfig{}
	ac.exports.Store(&exports)
	oldAC := globalAuthConfig
	globalAuthConfig = ac
	t.Cleanup(func() { globalAuthConfig = oldAC })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	require.NoError(t, RegisterHandlers(router, false, archiveSvc2))

	// Request without a token — authMiddleware will abort with 401
	req := httptest.NewRequest("GET", "/protected/secret.txt", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code, "Request without token should be rejected")

	// The key assertion: Prometheus must have recorded this rejected request.
	count := promtest.ToFloat64(metrics.HttpRequestsTotal.WithLabelValues(originServerType, "GET", "401", ""))
	assert.Equal(t, float64(1), count,
		"Auth-rejected requests must be counted in Prometheus metrics")
}
