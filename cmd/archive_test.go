//go:build client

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

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/client"
)

func TestLoadArchiveRequests(t *testing.T) {
	reqs, err := loadArchiveRequests("https://origin.example.org/api/v1.0/archive/stage/abc/")
	require.NoError(t, err)
	assert.Equal(t, []client.ArchiveRequest{{URL: "https://origin.example.org/api/v1.0/archive/stage/abc"}}, reqs)
	// A request named by URL is managed with the user's token, which must
	// not travel in the clear.
	_, err = loadArchiveRequests("http://origin.example.org/api/v1.0/archive/stage/abc")
	assert.ErrorContains(t, err, "not an https URL")

	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	require.NoError(t, os.WriteFile(good, []byte(`{"requests":[
		{"url":"https://a.example.org/api/v1.0/archive/stage/1","capability":"secret-1"},
		{"url":"https://b.example.org/api/v1.0/archive/stage/2","capability":"secret-2"}]}`), 0600))
	reqs, err = loadArchiveRequests(good)
	require.NoError(t, err)
	require.Len(t, reqs, 2)
	assert.Equal(t, "secret-2", reqs[1].Capability)

	for name, contents := range map[string]string{
		"empty.json":   `{"requests":[]}`,
		"garbage.json": `not json`,
	} {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(contents), 0600))
		_, err := loadArchiveRequests(p)
		assert.Error(t, err, name)
	}
	_, err = loadArchiveRequests(filepath.Join(dir, "missing.json"))
	assert.ErrorContains(t, err, "neither the URL of a stage request nor a request file")
}

func TestParseHints(t *testing.T) {
	hints, err := parseHints([]string{"family=raw", "note=a=b", "empty="})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"family": "raw", "note": "a=b", "empty": ""}, hints)

	for _, bad := range []string{"family", "=raw"} {
		_, err := parseHints([]string{bad})
		assert.Error(t, err, bad)
	}
}

func TestDescribeStageFile(t *testing.T) {
	assert.Equal(t, "waiting", describeStageFile(archive.StageFileStatus{State: archive.StateSubmitted}))
	assert.Equal(t, "staging", describeStageFile(archive.StageFileStatus{State: archive.StateStarted}))
	assert.Equal(t, "failed: no such object",
		describeStageFile(archive.StageFileStatus{State: archive.StateFailed, Error: "no such object"}))
}
