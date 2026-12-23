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
	"path"
	"strings"

	classad "github.com/PelicanPlatform/classad/classad"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/pelican_url"
)

// jobAdExpectedChecksums is the job ad attribute through which the access
// point gives the checksums the origin reported for the job's input objects:
// "<url>=<alg>:<value>[,<alg>:<value>...]" entries, in a list or separated by
// ";" in a string.
const jobAdExpectedChecksums = "PelicanExpectedChecksums"

// expectedChecksumSource describes the expected values in error messages.
const expectedChecksumSource = "job ad attribute " + jobAdExpectedChecksums

// expectedChecksumKey reduces an object URL to the form expected checksums are
// looked up by, so that the URL in the job ad and the one HTCondor hands the
// plugin match however each is written: a "name+" token prefix in the scheme,
// the query and the fragment are dropped, osdf:// and stash:// URLs (with two
// or three slashes) become pelican://osg-htc.org URLs, and a pelican:// host
// is lowercased.
func expectedChecksumKey(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if idx := strings.LastIndex(scheme, "+"); idx >= 0 {
		scheme = scheme[idx+1:]
	}
	host := u.Host
	objPath := u.Path
	switch scheme {
	case pelican_url.OsdfScheme, pelican_url.StashScheme:
		// In osdf://a/b the "host" is the first path component, so its case
		// is kept.
		objPath = path.Join("/", host, objPath)
		host = pelican_url.OsdfDiscoveryHost
	case pelican_url.PelicanScheme:
		host = strings.ToLower(host)
		if host == "" {
			return "", errors.Errorf("%s has no host", raw)
		}
		host = strings.TrimSuffix(host, ":443")
	default:
		return "", errors.Errorf("%s is not an osdf, stash or pelican URL", raw)
	}
	objPath = path.Clean(path.Join("/", objPath))
	if objPath == "/" {
		return "", errors.Errorf("%s names no object", raw)
	}
	return (&url.URL{Scheme: pelican_url.PelicanScheme, Host: host, Path: objPath}).String(), nil
}

// splitExpectedChecksumEntry splits "<url>=<alg>:<value>,..." at the "="
// that introduces the checksums: the first one followed by a known algorithm
// name and a colon, so an "=" inside the URL does not end it.
func splitExpectedChecksumEntry(entry string) (key, checksums string, ok bool) {
	for idx := strings.Index(entry, "="); idx >= 0; {
		rest := entry[idx+1:]
		if alg, _, found := strings.Cut(rest, ":"); found && client.ChecksumFromHttpDigest(strings.ToLower(strings.TrimSpace(alg))) != client.AlgUnknown {
			return entry[:idx], rest, true
		}
		next := strings.Index(rest, "=")
		if next < 0 {
			break
		}
		idx += 1 + next
	}
	return "", "", false
}

// parseExpectedChecksums parses PelicanExpectedChecksums values into checksums
// keyed by expectedChecksumKey.  An entry that does not parse, or that names
// an object an earlier entry already did, is ignored with a warning.
func parseExpectedChecksums(values []string) map[string][]client.ChecksumInfo {
	result := map[string][]client.ChecksumInfo{}
	for _, value := range values {
		for _, entry := range strings.Split(value, ";") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			checksums, err := parseExpectedChecksumEntry(entry)
			if err != nil {
				log.Warningf("Ignoring entry %q of job ad attribute %s: %v", entry, jobAdExpectedChecksums, err)
				continue
			}
			if _, dup := result[checksums.key]; dup {
				log.Warningf("Ignoring entry %q of job ad attribute %s: an earlier entry names the same object", entry, jobAdExpectedChecksums)
				continue
			}
			result[checksums.key] = checksums.values
		}
	}
	return result
}

type expectedChecksumEntry struct {
	key    string
	values []client.ChecksumInfo
}

func parseExpectedChecksumEntry(entry string) (expectedChecksumEntry, error) {
	rawURL, list, ok := splitExpectedChecksumEntry(entry)
	if !ok {
		return expectedChecksumEntry{}, errors.New("expected <url>=<algorithm>:<value>[,<algorithm>:<value>...]")
	}
	key, err := expectedChecksumKey(rawURL)
	if err != nil {
		return expectedChecksumEntry{}, err
	}
	parsed := expectedChecksumEntry{key: key}
	seen := map[client.ChecksumType]bool{}
	for _, item := range strings.Split(list, ",") {
		alg, value, found := strings.Cut(strings.TrimSpace(item), ":")
		if !found {
			return expectedChecksumEntry{}, errors.Errorf("checksum %q is not <algorithm>:<value>", item)
		}
		info, err := client.ChecksumFromHttpDigestValue(strings.TrimSpace(alg), strings.TrimSpace(value))
		if err != nil {
			return expectedChecksumEntry{}, err
		}
		if seen[info.Algorithm] {
			return expectedChecksumEntry{}, errors.Errorf("%s is given more than once", alg)
		}
		seen[info.Algorithm] = true
		parsed.values = append(parsed.values, info)
	}
	return parsed, nil
}

// pluginExpectedChecksums returns the checksums the job ad's
// PelicanExpectedChecksums gives, keyed by expectedChecksumKey.  An attribute
// of the wrong type, or a list element that is not a string, is ignored with a
// warning.
func pluginExpectedChecksums(jobAd *classad.ClassAd) map[string][]client.ChecksumInfo {
	values, found, err := jobAdStrings(jobAd, jobAdExpectedChecksums)
	if err != nil {
		log.Warningf("Ignoring part of job ad attribute %s: %v", jobAdExpectedChecksums, err)
	}
	if !found {
		return nil
	}
	return parseExpectedChecksums(values)
}

// expectedChecksumOptions returns the transfer option holding the download of
// transferURL to the checksums expected for it, if there are any.  Recursive
// and pack= downloads are not checked: their checksums would be of a
// collection or an archive, not of what the plugin writes.
func expectedChecksumOptions(expected map[string][]client.ChecksumInfo, transferURL *url.URL) []client.TransferOption {
	if len(expected) == 0 || transferURL == nil {
		return nil
	}
	query := transferURL.Query()
	if query.Has(pelican_url.QueryRecursive) || query.Has(pelican_url.QueryPack) {
		return nil
	}
	key, err := expectedChecksumKey(transferURL.String())
	if err != nil {
		return nil
	}
	checksums, ok := expected[key]
	if !ok {
		return nil
	}
	log.Debugf("Holding %s to the checksums in job ad attribute %s", transferURL, jobAdExpectedChecksums)
	return []client.TransferOption{client.WithExpectedChecksums(expectedChecksumSource, checksums...)}
}
