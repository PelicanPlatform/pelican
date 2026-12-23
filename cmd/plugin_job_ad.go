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
	"os"
	"strings"
	"unicode"

	classad "github.com/PelicanPlatform/classad/classad"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
)

// Job ad attributes through which the access point hands the plugin the
// caches it chose for this execution point and the keys those caches present.
const (
	// The caches to try, in Client.PreferredCaches syntax: a list, or a
	// string of entries separated by commas or whitespace, optionally ending
	// in "+".
	jobAdPreferredCaches = "PelicanPreferredCaches"
	// Per-cache TLS key pins: "<host>:<port>=sha256/<base64>[,...]" entries,
	// in a list or separated by ";" in a string (see config.ParseTLSKeyPins).
	jobAdCachePins = "PelicanCachePins"
)

// readPluginJobAd returns the job's ClassAd, from the file _CONDOR_JOB_AD
// names or .job.ad in the working directory, or nil when there is none.
func readPluginJobAd() *classad.ClassAd {
	filename, isSet := os.LookupEnv("_CONDOR_JOB_AD")
	if !isSet {
		if _, err := os.Stat(".job.ad"); err != nil {
			return nil
		}
		filename = ".job.ad"
	}
	file, err := os.Open(filename)
	if err != nil {
		log.Debugf("Unable to open job ad file %s: %v", filename, err)
		return nil
	}
	defer file.Close()
	reader := classad.NewOldReader(file)
	if !reader.Next() {
		if err := reader.Err(); err != nil {
			log.Warningf("Unable to parse job ad file %s: %v", filename, err)
		}
		return nil
	}
	return reader.ClassAd()
}

// jobAdStrings returns a string attribute's value, or a list attribute's
// elements, which must all be strings. found is false when the attribute is
// absent or undefined.
func jobAdStrings(ad *classad.ClassAd, attr string) (values []string, found bool, err error) {
	if ad == nil {
		return nil, false, nil
	}
	val := ad.EvaluateAttr(attr)
	switch {
	case val.IsUndefined():
		return nil, false, nil
	case val.IsString():
		s, err := val.StringValue()
		return []string{s}, true, err
	case val.IsList():
		items, err := val.ListValue()
		if err != nil {
			return nil, true, err
		}
		for i, item := range items {
			if !item.IsString() {
				return nil, true, errors.Errorf("element %d of %s is not a string", i, attr)
			}
			s, err := item.StringValue()
			if err != nil {
				return nil, true, err
			}
			values = append(values, s)
		}
		return values, true, nil
	default:
		return nil, true, errors.Errorf("%s is neither a string nor a list of strings", attr)
	}
}

// splitCacheList validates a preferred-cache list: no empty entries, "+" at
// most once and only last. A single string is split on commas and whitespace.
func splitCacheList(values []string) ([]string, error) {
	var out []string
	for _, v := range values {
		out = append(out, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })...)
	}
	for i, entry := range out {
		if entry == "+" && i != len(out)-1 {
			return nil, errors.New("'+' must be the last cache in the list")
		}
	}
	return out, nil
}

// cacheHostKey identifies a cache entry by its host and port, so the same
// cache written two ways is recognized.
func cacheHostKey(entry string) string {
	if u, err := url.Parse(entry); err == nil && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	return strings.ToLower(entry)
}

// mergePreferredCaches returns the caches the EP's own configuration
// prefers, then those the job ad adds that the configuration does not name.
// The result ends in "+", letting the client fall back to the director's
// caches, if either list does.
//
// A configured list that does not end in "+" names the only caches the EP
// may use, so the job ad's caches are dropped; ignoredJob reports when that
// happened.
func mergePreferredCaches(configured, fromJob []string) (merged []string, ignoredJob bool) {
	if len(fromJob) == 0 {
		return configured, false
	}
	if len(configured) > 0 && configured[len(configured)-1] != "+" {
		return configured, true
	}
	appendDirector := false
	merged = make([]string, 0, len(configured)+len(fromJob))
	configuredHosts := map[string]bool{}
	for _, entry := range configured {
		if entry == "+" {
			appendDirector = true
			continue
		}
		configuredHosts[cacheHostKey(entry)] = true
		merged = append(merged, entry)
	}
	for _, entry := range fromJob {
		if entry == "+" {
			appendDirector = true
			continue
		}
		if configuredHosts[cacheHostKey(entry)] {
			continue
		}
		merged = append(merged, entry)
	}
	if appendDirector {
		merged = append(merged, "+")
	}
	return merged, false
}

// pluginPreferredCaches returns the caches the plugin should prefer:
// Client.PreferredCaches, then any the job ad's PelicanPreferredCaches adds,
// unless the configured list is closed (see mergePreferredCaches). A job ad
// list that does not parse is ignored with a warning.
func pluginPreferredCaches(jobAd *classad.ClassAd) ([]*url.URL, error) {
	configured := param.Client_PreferredCaches.GetStringSlice()
	var fromJob []string
	if values, found, err := jobAdStrings(jobAd, jobAdPreferredCaches); err != nil {
		log.Warningf("Ignoring job ad attribute %s: %v", jobAdPreferredCaches, err)
	} else if found {
		if fromJob, err = splitCacheList(values); err != nil {
			log.Warningf("Ignoring job ad attribute %s: %v", jobAdPreferredCaches, err)
			fromJob = nil
		}
	}

	merged, ignoredJob := mergePreferredCaches(configured, fromJob)
	if ignoredJob {
		log.Infof("Ignoring the caches in job ad attribute %s: %s lists the only caches this EP uses (it does not end in '+')",
			jobAdPreferredCaches, param.Client_PreferredCaches.GetName())
	}
	var caches []*url.URL
	for _, cacheStr := range merged {
		cache, err := url.Parse(cacheStr)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to parse preferred cache URL %s", cacheStr)
		}
		caches = append(caches, cache)
	}
	return caches, nil
}

// installJobAdCachePins makes the client trust the keys the job ad's
// PelicanCachePins gives for each cache. A value that does not parse is
// ignored, with a warning, leaving every connection verified as usual.
func installJobAdCachePins(jobAd *classad.ClassAd) {
	values, found, err := jobAdStrings(jobAd, jobAdCachePins)
	if err == nil && found {
		var pins config.TLSKeyPins
		if pins, err = config.ParseTLSKeyPins(values...); err == nil {
			config.SetTLSKeyPins(pins)
			for hostPort := range pins {
				log.Debugf("Trusting the keys pinned by job ad attribute %s for %s", jobAdCachePins, hostPort)
			}
			return
		}
	}
	if err != nil {
		log.Warningf("Ignoring job ad attribute %s: %v", jobAdCachePins, err)
	}
}
