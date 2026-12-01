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

package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"
)

type ginContextKey struct{}

// handledKey marks a request whose handler wrote the response itself
// through Gin and returned (nil, nil).
const handledKey = "httpapi.handled"

// GinContext returns the Gin context of the request a Mount handler is
// serving, or nil if ctx did not come from one.
func GinContext(ctx context.Context) *gin.Context {
	c, _ := ctx.Value(ginContextKey{}).(*gin.Context)
	return c
}

// WithGinContext returns a context that GinContext resolves to c. Mount
// does this for every request; tests that call a handler directly can use
// it to build the handler's context.
func WithGinContext(c *gin.Context) context.Context {
	return context.WithValue(c.Request.Context(), ginContextKey{}, c)
}

// capturingAdapter turns the single operation registered on it into a
// gin.HandlerFunc; the caller decides where to route it.
type capturingAdapter struct {
	ginHandler gin.HandlerFunc
}

func (a *capturingAdapter) Handle(op *huma.Operation, handler func(huma.Context)) {
	a.ginHandler = func(c *gin.Context) {
		c.Request = c.Request.WithContext(WithGinContext(c))
		handler(&ginCtx{humaContext: humagin.NewContext(op, c), gin: c})
	}
}

func (a *capturingAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Routes are served by the Gin engine they were mounted on.
	http.NotFound(w, r)
}

// ginCtx is humagin's context, except that it does not overwrite a
// response the handler already produced through Gin.
type ginCtx struct {
	humaContext
	gin *gin.Context
}

// humaContext lets ginCtx embed huma.Context; embedding it directly would
// name the field Context, which collides with the interface's Context method.
type humaContext = huma.Context

func (c *ginCtx) SetStatus(code int) {
	if c.gin.GetBool(handledKey) || c.gin.Writer.Written() {
		return
	}
	c.humaContext.SetStatus(code)
}

// Unwrap lets humagin.Unwrap find the underlying Gin context.
func (c *ginCtx) Unwrap() huma.Context { return c.humaContext }

// nopAdapter backs the catalog API, whose operations are documented but
// never served.
type nopAdapter struct{}

func (nopAdapter) Handle(*huma.Operation, func(huma.Context)) {}

func (nopAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
