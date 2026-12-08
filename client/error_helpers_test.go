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

package client

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cache sends its federation token to an origin in the URL's query, as
// access_token.  These tests check that the error from a failed request does
// not quote the query.

const (
	testFedTokenParam = "access_token"
	testFedToken      = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzY29wZSI6InN0b3JhZ2UucmVhZDovIn0.c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmUtc2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU"
)

// assertNoFedToken checks that text holds no part of the federation token.
func assertNoFedToken(t *testing.T, text string) {
	t.Helper()
	assert.NotContains(t, text, testFedToken)
	assert.NotContains(t, text, testFedTokenParam, "the whole query must be gone, not only the token's signature")
}

// closedPort returns the address of a local port at which nothing listens.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestStripURLQuery(t *testing.T) {
	for input, want := range map[string]string{
		"https://origin.example.com/public/object?access_token=" + testFedToken: "https://origin.example.com/public/object",
		"https://origin.example.com/public/object?authz=abc&other=1":            "https://origin.example.com/public/object",
		"https://origin.example.com/public/object?a=1#fragment":                 "https://origin.example.com/public/object",
		"https://origin.example.com/public/object#fragment":                     "https://origin.example.com/public/object",
		"https://origin.example.com/public/object":                              "https://origin.example.com/public/object",
		"": "",
	} {
		assert.Equal(t, want, stripURLQuery(input), input)
	}
}

func TestRedactRequestError(t *testing.T) {
	t.Run("error-from-a-request", func(t *testing.T) {
		target := "http://" + closedPort(t) + "/public/object"
		resp, err := http.Get(target + "?" + testFedTokenParam + "=" + testFedToken)
		if resp != nil {
			resp.Body.Close()
		}
		require.Error(t, err)
		require.Contains(t, err.Error(), testFedToken, "the test needs an error that quotes the token")

		redacted := redactRequestError(err)
		assertNoFedToken(t, redacted.Error())
		assert.Contains(t, redacted.Error(), target, "the error still names the server and the object")

		var ue *url.Error
		require.ErrorAs(t, redacted, &ue, "the error keeps its type")
		var opErr *net.OpError
		assert.ErrorAs(t, redacted, &opErr, "the error keeps what it wraps")
	})

	t.Run("wrapped-error", func(t *testing.T) {
		inner := &url.Error{Op: "Get", URL: "https://origin.example.com/o?" + testFedTokenParam + "=" + testFedToken, Err: io.EOF}
		redacted := redactRequestError(errors.Wrap(inner, "request failed"))
		assert.Equal(t, `request failed: Get "https://origin.example.com/o": EOF`, redacted.Error())
		assert.ErrorIs(t, redacted, io.EOF)
	})

	t.Run("other-errors-are-untouched", func(t *testing.T) {
		assert.NoError(t, redactRequestError(nil))
		assert.Equal(t, io.EOF, redactRequestError(io.EOF))
	})
}

func TestConnectionSetupErrorOmitsQuery(t *testing.T) {
	err := &ConnectionSetupError{
		URL: "https://origin.example.com/public/object?" + testFedTokenParam + "=" + testFedToken,
		Err: errors.New("connection refused"),
	}
	assert.Equal(t, "failed connection setup to https://origin.example.com/public/object: connection refused", err.Error())
}
