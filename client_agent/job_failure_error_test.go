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

package client_agent

import (
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
)

// TestJobFailureError verifies that a failed job's error says which transfer
// failed and why, since it is all most readers of a finished job get to see.
func TestJobFailureError(t *testing.T) {
	first := &Transfer{
		Source:      "pelican://fed/a/file1",
		Destination: "pelican://fed/b/file1",
		Error:       errors.New("permission denied"),
	}
	second := &Transfer{Source: "pelican://fed/a/file2", Error: errors.New("timeout")}

	assert.Equal(t,
		"1 of 3 transfers failed: pelican://fed/a/file1 -> pelican://fed/b/file1: permission denied",
		jobFailureError([]*Transfer{first}, 3).Error())
	assert.Equal(t,
		"2 of 3 transfers failed; first failure: pelican://fed/a/file1 -> pelican://fed/b/file1: permission denied",
		jobFailureError([]*Transfer{first, second}, 3).Error())
	assert.Equal(t,
		"1 of 1 transfers failed: pelican://fed/a/file2: timeout",
		jobFailureError([]*Transfer{second}, 1).Error())
}
