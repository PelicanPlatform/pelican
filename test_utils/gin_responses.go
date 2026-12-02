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
	"testing"

	"github.com/gin-gonic/gin"
)

// FailOnSecondResponse returns Gin middleware that fails t when a handler
// starts a second response after the first one was sent.
//
// The usual cause is a missing return after ctx.JSON or ctx.AbortWithStatusJSON
// on an error path: Gin keeps the first status, logs a warning, and appends the
// second body to the first, so the client receives invalid JSON. Put the
// middleware first on the router in handler tests:
//
//	router := gin.New()
//	router.Use(test_utils.FailOnSecondResponse(t))
func FailOnSecondResponse(t testing.TB) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Writer = &secondResponseDetector{ResponseWriter: ctx.Writer, t: t, ctx: ctx}
		ctx.Next()
	}
}

// secondResponseDetector flags a WriteHeader call with a real status code
// made after the response headers were sent. Gin's renderers (ctx.JSON,
// ctx.String, ctx.AbortWithStatus and the like) set the status through
// WriteHeader before writing, so such a call after the first write marks a
// second response. Gin also calls WriteHeader(-1) from ctx.Redirect and
// ctx.SSEvent to mean "keep the current status"; that is not a response, so
// it is ignored, as Gin ignores it. A redirect still reaches WriteHeader with
// its real status through http.Redirect. Plain ctx.Writer.Write calls are
// not checked, so streaming several writes into one response is allowed.
type secondResponseDetector struct {
	gin.ResponseWriter
	t   testing.TB
	ctx *gin.Context
}

func (w *secondResponseDetector) WriteHeader(code int) {
	if code > 0 && w.Written() {
		w.t.Errorf("%s %s: handler started a second response (status %d) after sending status %d",
			w.ctx.Request.Method, w.ctx.Request.URL.Path, code, w.Status())
	}
	w.ResponseWriter.WriteHeader(code)
}
