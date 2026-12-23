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
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client"
)

const (
	md5OfFoo   = "rL0Y20zC+Fzt72VPzMSk2A=="
	crc32cText = "1a2b3c4d"
)

func TestExpectedChecksumKey(t *testing.T) {
	const want = "pelican://osg-htc.org/ospool/ap40/data/x.tgz"
	for _, raw := range []string{
		"osdf:///ospool/ap40/data/x.tgz",
		"osdf://ospool/ap40/data/x.tgz",
		"stash:///ospool/ap40/data/x.tgz",
		"stash://ospool/ap40/data/x.tgz",
		"pelican://osg-htc.org/ospool/ap40/data/x.tgz",
		"pelican://OSG-HTC.org:443/ospool/ap40/data/x.tgz",
		"mytoken+osdf:///ospool/ap40/data/x.tgz",
		"OSDF:///ospool/ap40//data/./x.tgz",
		"osdf:///ospool/ap40/data/x.tgz?directread",
		"osdf:///ospool/ap40/data/x.tgz#frag",
	} {
		got, err := expectedChecksumKey(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}

	// The first component of a two-slash osdf:// URL is part of the path, so
	// its case is kept
	upper, err := expectedChecksumKey("osdf://Data/x")
	require.NoError(t, err)
	assert.Equal(t, "pelican://osg-htc.org/Data/x", upper)
	for _, raw := range []string{"osdf:///Data/x", "stash://Data/x"} {
		got, err := expectedChecksumKey(raw)
		require.NoError(t, err)
		assert.Equal(t, upper, got, raw)
	}
	lower, err := expectedChecksumKey("osdf:///data/x")
	require.NoError(t, err)
	assert.NotEqual(t, upper, lower)

	got, err := expectedChecksumKey("pelican://fed.example.org:8443/a/b")
	require.NoError(t, err)
	assert.Equal(t, "pelican://fed.example.org:8443/a/b", got)

	for _, raw := range []string{"https://osg-htc.org/a", "pelican:///a/b", "osdf:///", "file:///a"} {
		_, err := expectedChecksumKey(raw)
		assert.Error(t, err, raw)
	}
}

func TestParseExpectedChecksums(t *testing.T) {
	crc, err := client.ChecksumFromHttpDigestValue("crc32c", crc32cText)
	require.NoError(t, err)
	md5, err := client.ChecksumFromHttpDigestValue("md5", md5OfFoo)
	require.NoError(t, err)

	got := parseExpectedChecksums([]string{
		"osdf:///a/x.tgz=crc32c:" + crc32cText + ",md5:" + md5OfFoo + "; pelican://fed.example.org/b=md5:" + md5OfFoo,
		// An "=" in the URL does not end it.
		"osdf:///c/k=v.dat=crc32c:" + crc32cText,
		// Malformed entries, each ignored on its own.
		"osdf:///d/no-checksums",
		"osdf:///e/bad=crc32c:zzzz",
		"osdf:///f/unknown=sha256:AAAA",
		"osdf:///g/twice=crc32c:" + crc32cText + ",crc32c:" + crc32cText,
		"https://example.org/h=crc32c:" + crc32cText,
		"osdf:///i/missing-value=crc32c",
		// A second entry for an object already given is ignored.
		"osdf://a/x.tgz=crc32c:00000000",
		"",
	})
	assert.Equal(t, map[string][]client.ChecksumInfo{
		"pelican://osg-htc.org/a/x.tgz":   {crc, md5},
		"pelican://fed.example.org/b":     {md5},
		"pelican://osg-htc.org/c/k=v.dat": {crc},
	}, got)
}

func TestPluginExpectedChecksums(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		writeJobAd(t, `PelicanExpectedChecksums = "osdf:///a/x=crc32c:`+crc32cText+`;osdf:///b/y=md5:`+md5OfFoo+`"`)
		got := pluginExpectedChecksums(readPluginJobAd())
		assert.Len(t, got, 2)
	})
	t.Run("list", func(t *testing.T) {
		writeJobAd(t, `PelicanExpectedChecksums = {"osdf:///a/x=crc32c:`+crc32cText+`", "osdf:///b/y=md5:`+md5OfFoo+`"}`)
		got := pluginExpectedChecksums(readPluginJobAd())
		assert.Len(t, got, 2)
	})
	t.Run("a-non-string-element-is-skipped", func(t *testing.T) {
		writeJobAd(t, `PelicanExpectedChecksums = {42, "osdf:///b/y=md5:`+md5OfFoo+`"}`)
		got := pluginExpectedChecksums(readPluginJobAd())
		assert.Len(t, got, 1)
	})
	t.Run("wrong-type", func(t *testing.T) {
		writeJobAd(t, `PelicanExpectedChecksums = 42`)
		assert.Empty(t, pluginExpectedChecksums(readPluginJobAd()))
	})
	t.Run("malformed", func(t *testing.T) {
		writeJobAd(t, `PelicanExpectedChecksums = "this is not a checksum list"`)
		assert.Empty(t, pluginExpectedChecksums(readPluginJobAd()))
	})
	t.Run("absent", func(t *testing.T) {
		writeJobAd(t)
		assert.Nil(t, pluginExpectedChecksums(readPluginJobAd()))
	})
}

func TestExpectedChecksumOptions(t *testing.T) {
	expected := parseExpectedChecksums([]string{"pelican://osg-htc.org/a/x.tgz=crc32c:" + crc32cText})
	require.Len(t, expected, 1)
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u
	}

	// The same object, however the transfer names it.
	for _, raw := range []string{"osdf:///a/x.tgz", "osdf://a/x.tgz", "tok+osdf:///a/x.tgz", "pelican://osg-htc.org/a/x.tgz"} {
		assert.Len(t, expectedChecksumOptions(expected, parse(raw)), 1, raw)
	}
	// Another object, a recursive or pack= transfer, or no expectations.
	for _, raw := range []string{"osdf:///a/other.tgz", "osdf:///a/x.tgz?recursive", "osdf:///a/x.tgz?pack=auto", "pelican://fed.example.org/a/x.tgz"} {
		assert.Empty(t, expectedChecksumOptions(expected, parse(raw)), raw)
	}
	assert.Empty(t, expectedChecksumOptions(nil, parse("osdf:///a/x.tgz")))
}

// TestExpectedChecksumsCaseDistinct checks that objects whose paths differ
// only in case keep their own checksums, however their URLs are written.
func TestExpectedChecksumsCaseDistinct(t *testing.T) {
	upper, err := client.ChecksumFromHttpDigestValue("crc32c", "aaaaaaaa")
	require.NoError(t, err)
	lower, err := client.ChecksumFromHttpDigestValue("crc32c", "bbbbbbbb")
	require.NoError(t, err)
	expected := parseExpectedChecksums([]string{"osdf://Data/x=crc32c:aaaaaaaa; osdf:///data/x=crc32c:bbbbbbbb"})
	require.Len(t, expected, 2)

	for raw, want := range map[string]client.ChecksumInfo{
		"osdf:///data/x": lower,
		"osdf://data/x":  lower,
		"osdf:///Data/x": upper,
		"osdf://Data/x":  upper,
	} {
		key, err := expectedChecksumKey(raw)
		require.NoError(t, err)
		assert.Equal(t, []client.ChecksumInfo{want}, expected[key], raw)
	}
}
