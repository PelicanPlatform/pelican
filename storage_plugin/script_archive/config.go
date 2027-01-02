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

// Package script_archive is a storage plugin whose archive is a set of site
// scripts, in the tradition of dCache's HSM scripts and iRODS's univMSS.  It
// keeps an online tier in a local directory, archives each object written to
// it by running a script, recalls nearline objects by running another, and
// evicts archived objects nothing holds online when the directory fills.
//
// Its configuration is a YAML file of its own, not Pelican configuration.
// See docs/archival-storage-design.md, section 7.6.
package script_archive

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pelicanplatform/pelican/utils"
)

// RecallMode says how the Recall script is run.
type RecallMode string

const (
	// RecallPerFile runs the Recall script once per object, with the
	// object's path, archive ID and the file to write as arguments.
	RecallPerFile RecallMode = "per-file"
	// RecallBatch runs the Recall script once per batch, writing the batch
	// to its standard input as JSON lines and reading a JSON line back as
	// each object finishes.
	RecallBatch RecallMode = "batch"
)

// Scripts are the programs that move objects to and from the archive.
type Scripts struct {
	// Archive is run as `Archive <path> <online-file>` for each object
	// written, and prints the object's archive ID.
	Archive string `yaml:"Archive"`
	// Recall is run as `Recall <path> <archive-id> <online-file>` in
	// per-file mode, writing the object to online-file, or with no
	// arguments in batch mode.
	Recall string `yaml:"Recall"`
	// Remove is run as `Remove <path> <archive-id>` when an archived object
	// is deleted or replaced.  It is optional; without it the archive copy
	// is left where it is.
	Remove string `yaml:"Remove"`
}

// Config is the plugin's configuration file.
type Config struct {
	// OnlineDirectory is the directory the plugin keeps its online tier
	// and its records in.  The plugin owns it: nothing else should write
	// there.
	OnlineDirectory string `yaml:"OnlineDirectory"`
	// OnlineHighWater is when eviction starts: a percentage of the file
	// system holding OnlineDirectory ("90%"), or a size of online objects
	// ("500GB").  Empty means never.
	OnlineHighWater string `yaml:"OnlineHighWater"`
	// OnlineLowWater is where eviction stops, in the same terms as
	// OnlineHighWater.  It defaults to 5 points below a percentage, or 95%
	// of a size.
	OnlineLowWater string `yaml:"OnlineLowWater"`
	// Scripts are the archive's scripts.
	Scripts Scripts `yaml:"Scripts"`
	// RecallMode is per-file (the default) or batch.
	RecallMode RecallMode `yaml:"RecallMode"`
	// MaxConcurrent bounds the Recall processes running at once, and
	// separately the Archive and Remove processes.  The default is 4.
	MaxConcurrent int `yaml:"MaxConcurrent"`
}

// waterMark is a fill level: a fraction of the file system, or a number of
// bytes of online objects.
type waterMark struct {
	fraction float64 // in (0, 1], when set
	bytes    uint64  // when fraction is 0
}

func (w waterMark) set() bool { return w.fraction > 0 || w.bytes > 0 }

func parseWaterMark(name, v string) (waterMark, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return waterMark{}, nil
	}
	if pct, ok := strings.CutSuffix(v, "%"); ok {
		f, err := strconv.ParseFloat(strings.TrimSpace(pct), 64)
		if err != nil || f <= 0 || f > 100 {
			return waterMark{}, fmt.Errorf("%s %q is not a percentage above 0 and at most 100", name, v)
		}
		return waterMark{fraction: f / 100}, nil
	}
	b, err := utils.ParseBytes(v)
	if err != nil || b == 0 {
		return waterMark{}, fmt.Errorf("%s %q is neither a percentage nor a size such as 500GB", name, v)
	}
	return waterMark{bytes: b}, nil
}

// LoadConfig reads a configuration file.  Unknown keys are refused, so that
// a misspelt setting is not silently ignored.
func LoadConfig(file string) (*Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading the script archive configuration: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing the script archive configuration %s: %w", file, err)
	}
	return &cfg, nil
}

// settings is a checked Config.
type settings struct {
	dir       string
	high, low waterMark
	scripts   Scripts
	mode      RecallMode
	max       int
}

func (c *Config) check() (*settings, error) {
	s := &settings{scripts: c.Scripts, mode: c.RecallMode, max: c.MaxConcurrent}
	if c.OnlineDirectory == "" || !filepath.IsAbs(c.OnlineDirectory) {
		return nil, fmt.Errorf("OnlineDirectory must be an absolute path, got %q", c.OnlineDirectory)
	}
	s.dir = filepath.Clean(c.OnlineDirectory)
	if s.scripts.Archive == "" || s.scripts.Recall == "" {
		return nil, errors.New("Scripts.Archive and Scripts.Recall must both be set")
	}
	for _, sc := range []struct{ key, path string }{
		{"Scripts.Archive", s.scripts.Archive},
		{"Scripts.Recall", s.scripts.Recall},
		{"Scripts.Remove", s.scripts.Remove},
	} {
		if sc.path == "" {
			continue
		}
		if !filepath.IsAbs(sc.path) {
			return nil, fmt.Errorf("%s must be an absolute path, got %q", sc.key, sc.path)
		}
		if err := checkScript(sc.path); err != nil {
			return nil, fmt.Errorf("%s: %w", sc.key, err)
		}
	}
	switch s.mode {
	case "":
		s.mode = RecallPerFile
	case RecallPerFile, RecallBatch:
	default:
		return nil, fmt.Errorf("RecallMode must be %q or %q, got %q", RecallPerFile, RecallBatch, c.RecallMode)
	}
	switch {
	case s.max == 0:
		s.max = 4
	case s.max < 0:
		return nil, fmt.Errorf("MaxConcurrent must be positive, got %d", c.MaxConcurrent)
	}
	var err error
	if s.high, err = parseWaterMark("OnlineHighWater", c.OnlineHighWater); err != nil {
		return nil, err
	}
	if s.low, err = parseWaterMark("OnlineLowWater", c.OnlineLowWater); err != nil {
		return nil, err
	}
	switch {
	case !s.high.set() && s.low.set():
		return nil, errors.New("OnlineLowWater needs OnlineHighWater")
	case !s.high.set():
	case !s.low.set() && s.high.fraction > 0:
		s.low.fraction = max(s.high.fraction-0.05, s.high.fraction/2)
	case !s.low.set():
		s.low.bytes = s.high.bytes - s.high.bytes/20
	case (s.high.fraction > 0) != (s.low.fraction > 0):
		return nil, errors.New("OnlineHighWater and OnlineLowWater must both be percentages or both be sizes")
	case s.low.fraction > s.high.fraction || s.low.bytes > s.high.bytes:
		return nil, errors.New("OnlineLowWater must not be above OnlineHighWater")
	}
	if s.high.fraction > 0 && !statfsSupported {
		return nil, errors.New("OnlineHighWater as a percentage is not supported on this platform; give a size instead")
	}
	return s, nil
}
