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
	"reflect"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"gorm.io/gorm"
)

type customJSON struct{ A int }

func (customJSON) MarshalJSON() ([]byte, error) { return []byte(`"custom"`), nil }

type hiddenEmbedded struct {
	Name string `json:"name"`
}

type withHiddenEmbedded struct {
	hiddenEmbedded
	ID string `json:"id"`
}

type providesSchema struct{ A int }

func (providesSchema) MarshalJSON() ([]byte, error) { return []byte(`"x"`), nil }

func (providesSchema) Schema(huma.Registry) *huma.Schema { return &huma.Schema{Type: "string"} }

type wellDescribed struct {
	When      time.Time             `json:"when"`
	Deleted   gorm.DeletedAt        `json:"deleted"`
	Provided  providesSchema        `json:"provided"`
	Ignored   customJSON            `json:"-"`
	Recursive *wellDescribed        `json:"recursive"`
	ByKey     map[string]APIError   `json:"byKey"`
	Items     []*Response[struct{}] `json:"items"`
	private   customJSON            //nolint:unused // checks that unexported fields are skipped
}

func TestSchemaProblems(t *testing.T) {
	assert.Empty(t, schemaProblems(reflect.TypeFor[wellDescribed](), "wellDescribed", map[reflect.Type]bool{}))

	problems := schemaProblems(reflect.TypeFor[[]map[string]*customJSON](), "list", map[reflect.Type]bool{})
	if assert.Len(t, problems, 1) {
		assert.Contains(t, problems[0], "list[]{}")
		assert.Contains(t, problems[0], "custom MarshalJSON")
	}

	problems = schemaProblems(reflect.TypeFor[withHiddenEmbedded](), "withHiddenEmbedded", map[reflect.Type]bool{})
	if assert.Len(t, problems, 1) {
		assert.Contains(t, problems[0], "embeds unexported struct")
	}
}

func TestDefineRejectsMisdescribedTypes(t *testing.T) {
	assert.PanicsWithValue(t,
		"httpapi: httpapiTestMisdescribed output: the documented schema would not match the JSON sent:\n"+
			"  httpapi.Response[github.com/pelicanplatform/pelican/httpapi.withHiddenEmbedded].Body embeds unexported struct httpapi.hiddenEmbedded; export it",
		func() {
			Define[struct{}, Response[withHiddenEmbedded]](huma.Operation{
				OperationID: "httpapiTestMisdescribed",
				Method:      "GET",
				Path:        "/api/v1.0/httpapi-test/misdescribed",
				Tags:        []string{TagCommon},
			})
		})
}
