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

package origin_serve

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin the exact bytes of the admin responses that used to be
// written from gin.H maps and are now typed structs: encoding/json sorts
// map keys, so the structs must declare their fields in that order.

func doRequest(t *testing.T, method, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// assertSortedObject checks that body is a JSON object with exactly the
// given keys, written in the order a map (gin.H) would have written them.
func assertSortedObject(t *testing.T, body string, keys ...string) {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &fields))
	got := make([]string, 0, len(fields))
	for k := range fields {
		got = append(got, k)
	}
	assert.ElementsMatch(t, keys, got)
	remarshaled, err := json.Marshal(fields)
	require.NoError(t, err)
	assert.Equal(t, string(remarshaled), body)
}

func TestMetadataQueueAdminWireFormat(t *testing.T) {
	ctl := installControllerForAdminTest(t)
	srv := newAdminTestServer(t)
	base := srv.URL + "/api/v1.0/origin_ui/metadata_queue"

	code, body := doRequest(t, http.MethodGet, base+"?limit=7&offset=2")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, `{"limit":7,"offset":2,"rows":[]}`, body)

	code, body = doRequest(t, http.MethodGet, base+"/_health")
	assert.Equal(t, http.StatusOK, code)
	assertSortedObject(t, body, "per_namespace", "state", "total")

	ev := NewObjectCommitEvent("/foo", "/foo/x.bin", 1, "", time.Now().UTC(), nil)
	_, err := ctl.queue.EnqueueEvent(context.Background(), ev, managementTokens{}, 0)
	require.NoError(t, err)

	code, body = doRequest(t, http.MethodGet, base+"/_health")
	assert.Equal(t, http.StatusOK, code)
	assertSortedObject(t, body, "oldest_created_at", "per_namespace", "state", "total")

	code, body = doRequest(t, http.MethodPost, base+"/"+ev.ID+"/retry")
	assert.Equal(t, http.StatusOK, code)
	assertSortedObject(t, body, "event_id", "next_attempt_at")

	code, body = doRequest(t, http.MethodGet, base+"/no-such-event")
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, `{"error":"event not found"}`, body)
}

func TestMetadataQueueAdminDisabledWireFormat(t *testing.T) {
	prev := metadataCtl
	metadataCtl = nil
	t.Cleanup(func() { metadataCtl = prev })
	srv := newAdminTestServer(t)

	code, body := doRequest(t, http.MethodGet, srv.URL+"/api/v1.0/origin_ui/metadata_queue")
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, `{"error":"metadata publishing is not enabled on this origin"}`, body)
}

func TestMetadataStatusWireFormat(t *testing.T) {
	ctl := installControllerForAdminTest(t)
	srv := newStatusAPIServer(t)

	ev := NewObjectCommitEvent("/exp", "/exp/watch.dat", 3, "", time.Now().UTC(), nil)
	_, err := ctl.queue.EnqueueEvent(context.Background(), ev,
		managementTokens{Query: "querytok", Manage: "managetok"}, time.Hour)
	require.NoError(t, err)
	base := srv.URL + "/api/v1.0/origin_ui/metadata_publish/"

	code, body := doRequest(t, http.MethodGet, base+"querytok")
	assert.Equal(t, http.StatusOK, code)
	assertSortedObject(t, body, "attempts", "created_at", "event_id", "last_error",
		"namespace", "next_attempt_at", "object_path", "state")

	code, body = doRequest(t, http.MethodDelete, base+"managetok")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, `{"cancelled":true,"event_id":"`+ev.ID+`"}`, body)
}

func TestObjectMetadataAdminWireFormat(t *testing.T) {
	installObjectMetaDAOForTest(t)
	srv := newObjectMetadataAdminTestServer(t)
	defer srv.Close()
	base := srv.URL + "/api/v1.0/origin_ui/object_metadata"

	code, body := doRequest(t, http.MethodGet, base+"?namespace=/foo")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, `{"count":0,"limit":100,"namespace":"/foo","offset":0,"rows":[]}`, body)

	code, body = doRequest(t, http.MethodGet, base+"/history?namespace=/foo&path=/foo/x")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, `{"count":0,"limit":100,"namespace":"/foo","path":"/foo/x","rows":[]}`, body)

	// No live row but history was asked for: 200 with an empty history.
	code, body = doRequest(t, http.MethodGet, base+"/lookup?namespace=/foo&path=/foo/x&history=2")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, `{"history":[],"namespace":"/foo","path":"/foo/x"}`, body)

	code, body = doRequest(t, http.MethodGet, base+"/lookup?namespace=/foo&path=/foo/x")
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, `{"error":"no live row for the supplied (namespace, path)"}`, body)

	code, body = doRequest(t, http.MethodGet, base)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, `{"error":"missing required query parameter: namespace"}`, body)
}
