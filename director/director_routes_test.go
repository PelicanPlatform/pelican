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

package director

import (
	"encoding/json"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// advertiseApprovalError replaced a gin.H; it must marshal to the same bytes.
func TestAdvertiseApprovalErrorMatchesMap(t *testing.T) {
	msg := `Origin "a<b>&c" was not approved by an administrator. Contact x@example.org for help.`
	want, err := json.Marshal(gin.H{"approval_error": true, "error": msg})
	require.NoError(t, err)
	got, err := json.Marshal(advertiseApprovalError{ApprovalError: true, Error: msg})
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
}

// objectMetadataJSON documents objectMetadata.MarshalJSON; keep them in step.
func TestObjectMetadataJSONMatchesMarshaler(t *testing.T) {
	u, err := url.Parse("https://origin.example.org:8443/foo/bar.txt")
	require.NoError(t, err)
	want, err := json.Marshal(&objectMetadata{URL: *u, Checksum: "md5=abc", ContentLength: 42, CacheAge: -1})
	require.NoError(t, err)
	got, err := json.Marshal(objectMetadataJSON{URL: u.String(), Checksum: "md5=abc", ContentLength: 42, CacheAge: -1})
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
}
