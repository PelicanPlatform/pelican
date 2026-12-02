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

package test_utils

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

// recordingT captures Errorf calls so the detector's failures can be asserted.
type recordingT struct {
	testing.TB
	errors []string
}

func (r *recordingT) Errorf(format string, args ...any) {
	r.errors = append(r.errors, format)
}

func serve(t testing.TB, handler gin.HandlerFunc) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(FailOnSecondResponse(t))
	router.GET("/x", handler)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x", nil))
	return w
}

func TestFailOnSecondResponse(t *testing.T) {
	cases := []struct {
		name    string
		handler gin.HandlerFunc
		flagged bool
	}{
		{"single JSON", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"a": 1}) }, false},
		{"status then JSON", func(c *gin.Context) {
			c.Status(http.StatusTeapot)
			c.JSON(http.StatusCreated, gin.H{"a": 1})
		}, false},
		{"streamed writes", func(c *gin.Context) {
			c.String(http.StatusOK, "a")
			_, _ = c.Writer.Write([]byte("b"))
		}, false},
		{"single redirect", func(c *gin.Context) {
			c.Redirect(http.StatusTemporaryRedirect, "/elsewhere")
		}, false},
		{"server-sent events", func(c *gin.Context) {
			c.SSEvent("message", "a")
			c.SSEvent("message", "b")
		}, false},
		{"error then redirect", func(c *gin.Context) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "x"})
			c.Redirect(http.StatusTemporaryRedirect, "/elsewhere")
		}, true},
		{"error then success", func(c *gin.Context) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "x"})
			c.JSON(http.StatusOK, gin.H{"a": 1})
		}, true},
		{"same status twice", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"a": 1})
			c.JSON(http.StatusOK, gin.H{"a": 2})
		}, true},
		{"abort then JSON", func(c *gin.Context) {
			c.AbortWithStatus(http.StatusForbidden)
			c.JSON(http.StatusOK, gin.H{"a": 1})
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingT{TB: t}
			serve(rt, tc.handler)
			if tc.flagged {
				assert.Len(t, rt.errors, 1)
			} else {
				assert.Empty(t, rt.errors)
			}
		})
	}
}
