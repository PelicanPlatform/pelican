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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
)

type testItem struct {
	Name  string   `json:"name"`
	Notes string   `json:"notes,omitempty"`
	Tags  []string `json:"tags"`
}

type testInput struct {
	ID    string `path:"id"`
	Limit string `query:"limit"`
}

type testWildcardInput struct {
	Path string `path:"path"`
}

var (
	testGetRoute = Define[testInput, Response[testItem]](huma.Operation{
		OperationID: "httpapiTestGet",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/httpapi-test/items/{id}",
		Tags:        []string{TagCommon},
	}, AuthRequired(), Errors(http.StatusNotFound))

	testListRoute = Define[struct{}, Response[[]testItem]](huma.Operation{
		OperationID: "httpapiTestList",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/httpapi-test/items",
		Tags:        []string{TagCommon},
	})

	testCreateRoute = Define[struct{}, StatusResponse[server_structs.SimpleApiResp]](huma.Operation{
		OperationID: "httpapiTestCreate",
		Method:      http.MethodPost,
		Path:        "/api/v1.0/httpapi-test/items",
		Tags:        []string{TagCommon},
	}, RequestBody[testItem](true), ResponseBody[server_structs.SimpleApiResp](http.StatusCreated, "Created"))

	testWildcardRoute = Define[testWildcardInput, Response[map[string]string]](huma.Operation{
		OperationID: "httpapiTestWildcard",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/httpapi-test/files/{path}",
		Tags:        []string{TagCommon},
	}, Wildcard("path"))
)

func serve(t *testing.T, engine *gin.Engine, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// ginBaseline returns what a plain Gin handler would have produced.
func ginBaseline(t *testing.T, handler gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	engine := gin.New()
	engine.GET("/baseline", handler)
	return serve(t, engine, http.MethodGet, "/baseline", "")
}

func assertSameResponse(t *testing.T, want, got *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, want.Code, got.Code, "status")
	assert.Equal(t, want.Header().Get("Content-Type"), got.Header().Get("Content-Type"), "content type")
	assert.Equal(t, want.Body.String(), got.Body.String(), "body")
}

func TestMountMatchesGinJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	item := testItem{Name: "<a & b>", Notes: "ünïcode"}

	engine := gin.New()
	group := engine.Group("/api/v1.0/httpapi-test")
	testGetRoute.Mount(group, func(ctx context.Context, in *testInput) (*Response[testItem], error) {
		switch in.ID {
		case "missing":
			return nil, Error(http.StatusNotFound, "item not found")
		case "gin-error":
			c := GinContext(ctx)
			c.JSON(http.StatusTeapot, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "written by gin"})
			return nil, nil
		case "abort-no-body":
			GinContext(ctx).AbortWithStatus(http.StatusForbidden)
			return nil, nil
		case "limit":
			return OK(testItem{Name: in.Limit}), nil
		}
		return OK(item), nil
	})

	t.Run("success", func(t *testing.T) {
		want := ginBaseline(t, func(c *gin.Context) { c.JSON(http.StatusOK, item) })
		assertSameResponse(t, want, serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items/1", ""))
	})

	t.Run("returned error", func(t *testing.T) {
		want := ginBaseline(t, func(c *gin.Context) {
			c.JSON(http.StatusNotFound, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "item not found"})
		})
		assertSameResponse(t, want, serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items/missing", ""))
	})

	t.Run("handler wrote through gin", func(t *testing.T) {
		want := ginBaseline(t, func(c *gin.Context) {
			c.JSON(http.StatusTeapot, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "written by gin"})
		})
		assertSameResponse(t, want, serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items/gin-error", ""))
	})

	t.Run("status without body is kept", func(t *testing.T) {
		got := serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items/abort-no-body", "")
		assert.Equal(t, http.StatusForbidden, got.Code)
		assert.Empty(t, got.Body.String())
	})

	t.Run("query parameter", func(t *testing.T) {
		got := serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items/limit?limit=5", "")
		assert.Equal(t, http.StatusOK, got.Code)
		assert.JSONEq(t, `{"name":"5","tags":null}`, got.Body.String())
	})

	t.Run("accept header is ignored like gin", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1.0/httpapi-test/items/1", nil)
		req.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, jsonContentType, w.Header().Get("Content-Type"))
	})
}

func TestMountNilSliceAndStatusResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	group := engine.Group("/api/v1.0/httpapi-test")
	testListRoute.Mount(group, func(context.Context, *struct{}) (*Response[[]testItem], error) {
		return OK[[]testItem](nil), nil
	})
	testCreateRoute.Mount(group, func(ctx context.Context, _ *struct{}) (*StatusResponse[server_structs.SimpleApiResp], error) {
		// The handler still reads the body through Gin.
		var item testItem
		if err := GinContext(ctx).ShouldBindJSON(&item); err != nil {
			return nil, Error(http.StatusBadRequest, err.Error())
		}
		return &StatusResponse[server_structs.SimpleApiResp]{
			Status: http.StatusCreated,
			Body:   server_structs.SimpleApiResp{Status: server_structs.RespOK, Msg: item.Name},
		}, nil
	})

	want := ginBaseline(t, func(c *gin.Context) { c.JSON(http.StatusOK, []testItem(nil)) })
	assertSameResponse(t, want, serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items", ""))

	got := serve(t, engine, http.MethodPost, "/api/v1.0/httpapi-test/items", `{"name":"x"}`)
	assert.Equal(t, http.StatusCreated, got.Code)
	assert.Equal(t, `{"status":"success","msg":"x"}`, got.Body.String())

	got = serve(t, engine, http.MethodPost, "/api/v1.0/httpapi-test/items", `not json`)
	assert.Equal(t, http.StatusBadRequest, got.Code)
}

func TestMountMiddlewareAndWildcard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	group := engine.Group("/api/v1.0/httpapi-test")
	var order []string
	testWildcardRoute.Mount(group, func(ctx context.Context, in *testWildcardInput) (*Response[map[string]string], error) {
		order = append(order, "handler")
		return OK(map[string]string{"path": in.Path, "user": GinContext(ctx).GetString("User")}), nil
	}, func(c *gin.Context) {
		order = append(order, "middleware")
		c.Set("User", "alice")
	})

	got := serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/files/a/b/c.txt", "")
	require.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, `{"path":"/a/b/c.txt","user":"alice"}`, got.Body.String())
	assert.Equal(t, []string{"middleware", "handler"}, order)

	// Aborting middleware keeps the handler from running.
	engine2 := gin.New()
	testWildcardRoute.Mount(engine2.Group("/api/v1.0/httpapi-test"), func(context.Context, *testWildcardInput) (*Response[map[string]string], error) {
		t.Fatal("handler must not run")
		return nil, nil
	}, func(c *gin.Context) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "no"})
	})
	got = serve(t, engine2, http.MethodGet, "/api/v1.0/httpapi-test/files/x", "")
	assert.Equal(t, http.StatusUnauthorized, got.Code)
	assert.Equal(t, `{"status":"error","msg":"no"}`, got.Body.String())
}

func TestMountOnEngine(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	testListRoute.Mount(engine, func(context.Context, *struct{}) (*Response[[]testItem], error) {
		return OK([]testItem{}), nil
	})
	got := serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/items", "")
	assert.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, "[]", got.Body.String())
}

func TestMountGin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	testWildcardRoute.MountGin(engine.Group("/api/v1.0/httpapi-test"), func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "https://example.com"+c.Param("path"))
	})
	got := serve(t, engine, http.MethodGet, "/api/v1.0/httpapi-test/files/a/b", "")
	assert.Equal(t, http.StatusTemporaryRedirect, got.Code)
	assert.Equal(t, "https://example.com/a/b", got.Header().Get("Location"))
}

func TestCatalogDocumentsRoutes(t *testing.T) {
	spec := Spec()
	b, err := json.Marshal(spec)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(b, &doc))

	paths := doc["paths"].(map[string]any)
	item := paths["/api/v1.0/httpapi-test/items/{id}"].(map[string]any)["get"].(map[string]any)
	assert.Contains(t, item["description"], authRequiredNote)
	responses := item["responses"].(map[string]any)
	assert.Contains(t, responses, "200")
	assert.Contains(t, responses, "404")
	assert.NotContains(t, responses, "422", "no validation errors are documented; Huma does not validate")

	create := paths["/api/v1.0/httpapi-test/items"].(map[string]any)["post"].(map[string]any)
	assert.Contains(t, create, "requestBody")
	assert.Contains(t, create["responses"], "201")

	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	assert.NotContains(t, schemas, "APIError", "errors are documented as SimpleApiResp")
	apiErr := schemas["SimpleApiResp"].(map[string]any)["properties"].(map[string]any)
	assert.Contains(t, apiErr, "status")
	assert.Contains(t, apiErr, "msg")
	assert.Len(t, apiErr, 2)
}

func TestDefineRejectsDuplicates(t *testing.T) {
	assert.Panics(t, func() {
		Define[struct{}, Response[testItem]](huma.Operation{
			OperationID: "httpapiTestDuplicate",
			Method:      http.MethodGet,
			Path:        "/api/v1.0/httpapi-test/items",
			Tags:        []string{TagCommon},
		})
	})
	assert.Panics(t, func() {
		Define[struct{}, Response[testItem]](huma.Operation{
			OperationID: "httpapiTestList",
			Method:      http.MethodGet,
			Path:        "/api/v1.0/httpapi-test/other",
			Tags:        []string{TagCommon},
		})
	})
}

func TestSchemaNamerDisambiguates(t *testing.T) {
	type Namespace struct{ A string }
	other := func() reflect.Type {
		type Namespace struct{ B string }
		return reflect.TypeFor[Namespace]()
	}()

	n := newSchemaNamer()
	assert.Equal(t, "Namespace", n.name(reflect.TypeFor[Namespace](), ""))
	assert.Equal(t, "HttpapiNamespace", n.name(other, ""))
	// Names are stable on repeated lookups.
	assert.Equal(t, "Namespace", n.name(reflect.TypeFor[*Namespace](), ""))
	assert.Equal(t, "HttpapiNamespace", n.name(other, ""))
}

func TestStatusResponseWithoutStatusUsesDefault(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	testCreateRoute.Mount(engine, func(context.Context, *struct{}) (*StatusResponse[server_structs.SimpleApiResp], error) {
		return &StatusResponse[server_structs.SimpleApiResp]{Body: server_structs.SimpleApiResp{Status: server_structs.RespOK}}, nil
	})
	got := serve(t, engine, http.MethodPost, "/api/v1.0/httpapi-test/items", `{}`)
	assert.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, `{"status":"success"}`, got.Body.String())
}
