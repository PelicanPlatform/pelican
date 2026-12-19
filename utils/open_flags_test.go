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

package utils

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOpenReplacesObject(t *testing.T) {
	tests := []struct {
		name string
		flag int
		want bool
	}{
		{"read", os.O_RDONLY, false},
		// The flags webdav's PROPPATCH opens with.
		{"properties only", os.O_RDWR, false},
		// The flags webdav's PUT, COPY and LOCK open with.
		{"webdav write", os.O_RDWR | os.O_CREATE | os.O_TRUNC, true},
		// The flags the origin's third-party-copy pull opens with.
		{"tpc write", os.O_WRONLY | os.O_CREATE | os.O_TRUNC, true},
		{"write only", os.O_WRONLY, true},
		{"create", os.O_RDWR | os.O_CREATE, true},
		{"truncate", os.O_RDWR | os.O_TRUNC, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, OpenReplacesObject(tt.flag))
		})
	}
}
