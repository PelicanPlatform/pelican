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

package archive

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRecallOptions(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want RecallOptions
	}{
		{[]string{"lifetime=3600"}, RecallOptions{Lifetime: time.Hour}},
		{[]string{""}, RecallOptions{}},
		// An old client's wait is ignored like any other unknown key: the
		// origin answers at once.
		{[]string{"wait=21600, lifetime=3600"}, RecallOptions{Lifetime: time.Hour}},
		{[]string{"wait=5", "lifetime=7"}, RecallOptions{Lifetime: 7 * time.Second}},
		{[]string{"wait=-1, colour=blue"}, RecallOptions{}},
	} {
		got, err := ParseRecallOptions(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}

	got, err := ParseRecallOptions([]string{"lifetime=999999999999999"})
	require.NoError(t, err)
	assert.Positive(t, got.Lifetime, "a lifetime too long for a Duration does not wrap around")

	for _, bad := range []string{"lifetime", "lifetime=0", "lifetime=-1", "lifetime=1.5", `lifetime="1"`, "lifetime=(1 2)", "lifetime=1,,"} {
		_, err := ParseRecallOptions([]string{bad})
		assert.Error(t, err, bad)
	}
}

func TestRecallHeadersRoundTrip(t *testing.T) {
	o := RecallOptions{Lifetime: 1500 * time.Millisecond}
	assert.Equal(t, "lifetime=2", o.String())
	assert.Empty(t, RecallOptions{}.String())

	s := RecallStatus{State: StateStarted, RequestURL: "https://origin.example:8443/api/v1.0/archive/stage/x"}
	assert.Equal(t, `state="STARTED", request="https://origin.example:8443/api/v1.0/archive/stage/x"`, s.String())
	back, err := ParseRecallStatus([]string{s.String()})
	require.NoError(t, err)
	assert.Equal(t, s, back)
	_, err = ParseRecallStatus([]string{`request="x"`})
	assert.Error(t, err)
}

func TestWriteProblem(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteProblem(rec, Problem{Type: ProblemRecallFailed, Title: "No", Status: http.StatusBadGateway})
	assert.Equal(t, http.StatusBadGateway, rec.Code)
	assert.Equal(t, ProblemContentType, rec.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"type":"https://pelicanplatform.org/errors/recall-failed","title":"No","status":502}`, rec.Body.String())
	assert.Empty(t, rec.Header().Get("Retry-After"))

	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		rec = httptest.NewRecorder()
		WriteProblem(rec, Problem{Title: "Later", Status: status})
		assert.Equal(t, "60", rec.Header().Get("Retry-After"), status)
	}
}
