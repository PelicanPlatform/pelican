//go:build cgo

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
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// These pin inputs the published header documents, which the library once
// accepted and then silently dropped: a path's exclude flag, a new lot's
// children, and context keys it does not implement.

const testOwner = "https://fed.example"

func nonExpiringMPAJSON(dedicatedGB int) string {
	b, _ := json.Marshal(map[string]any{
		"dedicated_GB": dedicatedGB, "opportunistic_GB": -1, "max_num_objects": -1,
		"creation_time": 0, "expiration_time": 0, "deletion_time": 0,
	})
	return `"management_policy_attrs":` + string(b)
}

// seedLots builds root (100 GB) -> a (10 GB, owning /a recursively).
func seedLots(t *testing.T) {
	t.Helper()
	resetStateForTest()
	t.Cleanup(resetStateForTest)
	setContextStrGo("lot_home", t.TempDir())
	setContextStrGo("caller", testOwner)
	if err := addLotGo(`{"lot_name":"root","owner":"` + testOwner + `","parents":["root"],` +
		`"paths":[{"path":"/","recursive":false}],` + nonExpiringMPAJSON(100) + `}`); err != nil {
		t.Fatalf("add root: %v", err)
	}
	if err := addLotGo(`{"lot_name":"a","owner":"` + testOwner + `","parents":["root"],` +
		`"paths":[{"path":"/a","recursive":true}],` + nonExpiringMPAJSON(10) + `}`); err != nil {
		t.Fatalf("add a: %v", err)
	}
}

func lotsFor(t *testing.T, dir string) []string {
	t.Helper()
	lots, err := lotsFromDirGo(dir)
	if err != nil {
		t.Fatalf("get_lots_from_dir(%s): %v", dir, err)
	}
	return lots
}

type lotDirEntry struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive"`
	Exclude   *bool  `json:"exclude"`
	LotName   string `json:"lot_name"`
}

func dirsOf(t *testing.T, name string) []lotDirEntry {
	t.Helper()
	out, err := lotDirsGo(name)
	if err != nil {
		t.Fatalf("get_lot_dirs(%s): %v", name, err)
	}
	var dirs []lotDirEntry
	if err := json.Unmarshal([]byte(out), &dirs); err != nil {
		t.Fatalf("decoding %s: %v", out, err)
	}
	return dirs
}

// An exclusion carves a subtree out of the lot's own inclusion; it was stored
// as an ordinary path, which claimed the subtree instead.
func TestAddLotHonoursExclude(t *testing.T) {
	seedLots(t)
	if err := addLotGo(`{"lot_name":"b","owner":"` + testOwner + `","parents":["root"],` +
		`"paths":[{"path":"/b","recursive":true},{"path":"/b/private","recursive":true,"exclude":true}],` +
		nonExpiringMPAJSON(10) + `}`); err != nil {
		t.Fatalf("add b: %v", err)
	}
	if got := lotsFor(t, "/b/file"); !slices.Equal(got, []string{"b"}) {
		t.Errorf("lots for /b/file = %v, want [b]", got)
	}
	if got := lotsFor(t, "/b/private/file"); slices.Contains(got, "b") {
		t.Errorf("lots for the excluded /b/private/file = %v; b must not claim it", got)
	}

	dirs := dirsOf(t, "b")
	if len(dirs) != 2 {
		t.Fatalf("get_lot_dirs(b) = %+v, want two paths", dirs)
	}
	for _, d := range dirs {
		if d.Exclude == nil {
			t.Fatalf("get_lot_dirs entry %+v has no exclude field", d)
		}
		if want := d.Path == "/b/private"; *d.Exclude != want {
			t.Errorf("get_lot_dirs entry %s: exclude = %v, want %v", d.Path, *d.Exclude, want)
		}
	}
}

func TestAddToLotHonoursExclude(t *testing.T) {
	seedLots(t)
	if err := addToLotGo(`{"lot_name":"a","paths":[{"path":"/a/x","recursive":true,"exclude":true}]}`); err != nil {
		t.Fatalf("add_to_lot: %v", err)
	}
	if got := lotsFor(t, "/a/x/file"); slices.Contains(got, "a") {
		t.Errorf("lots for the excluded /a/x/file = %v; a must not claim it", got)
	}
}

// update_lot keeps a path's exclude flag across a rename unless told
// otherwise, and can flip it in place without losing the path.
func TestUpdateLotPathExclude(t *testing.T) {
	seedLots(t)
	if err := addToLotGo(`{"lot_name":"a","paths":[{"path":"/a/x","recursive":true,"exclude":true}]}`); err != nil {
		t.Fatalf("add_to_lot: %v", err)
	}
	if err := updateLotGo(`{"lot_name":"a","paths":[{"current":"/a/x","new":"/a/y","recursive":true}]}`); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if got := lotsFor(t, "/a/y/file"); slices.Contains(got, "a") {
		t.Errorf("renamed exclusion became an inclusion: lots for /a/y/file = %v", got)
	}
	if got := lotsFor(t, "/a/x/file"); !slices.Equal(got, []string{"a"}) {
		t.Errorf("lots for /a/x/file after the rename = %v, want [a]", got)
	}

	if err := updateLotGo(`{"lot_name":"a","paths":[{"current":"/a/y","new":"/a/y","recursive":true,"exclude":false}]}`); err != nil {
		t.Fatalf("flip exclude in place: %v", err)
	}
	dirs := dirsOf(t, "a")
	var found bool
	for _, d := range dirs {
		if d.Path == "/a/y" {
			found = true
			if d.Exclude == nil || *d.Exclude {
				t.Errorf("/a/y after flipping exclude off: %+v", d)
			}
		}
	}
	if !found {
		t.Fatalf("/a/y was dropped by an in-place update: %+v", dirs)
	}
}

// A lot added with children is inserted between its parent and them.
func TestAddLotHonoursChildren(t *testing.T) {
	seedLots(t)
	if err := addLotGo(`{"lot_name":"mid","owner":"` + testOwner + `","parents":["root"],"children":["a"],` +
		`"paths":[],` + nonExpiringMPAJSON(50) + `}`); err != nil {
		t.Fatalf("add mid: %v", err)
	}
	parents, err := parentNamesGo("a")
	if err != nil {
		t.Fatalf("get_parent_names(a): %v", err)
	}
	if !slices.Equal(parents, []string{"mid"}) {
		t.Errorf("parents of a = %v, want [mid]", parents)
	}

	if err := addLotGo(`{"lot_name":"ghost","owner":"` + testOwner + `","parents":["root"],"children":["nope"],` +
		`"paths":[],` + nonExpiringMPAJSON(5) + `}`); err == nil {
		t.Error("add_lot accepted a child that does not exist")
	}
	if rc, _ := lotExistsGo("ghost"); rc != 0 {
		t.Error("a refused lot was created")
	}
}

func TestContextKeys(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	// Keys the library implements.
	for _, kv := range [][2]string{
		{"lot_home", t.TempDir()}, {"caller", testOwner},
		{"strict_hierarchy", "true"}, {"strict_hierarchy", "1"},
		{"admin_override", "false"}, {"contraction_policy", "none"},
	} {
		if err := setContextStrErrGo(kv[0], kv[1]); err != nil {
			t.Errorf("set_context_str(%s=%s): %v", kv[0], kv[1], err)
		}
	}
	if got, err := getContextStrGo("caller"); err != nil || got != testOwner {
		t.Errorf("get_context_str(caller) = %q, %v", got, err)
	}
	for key, want := range map[string]string{"strict_hierarchy": "true", "admin_override": "false", "contraction_policy": "none"} {
		if got, err := getContextStrGo(key); err != nil || got != want {
			t.Errorf("get_context_str(%s) = %q, %v; want %q", key, got, err, want)
		}
	}

	// Behaviour the library does not have, and keys it does not know, are
	// errors rather than a success that does nothing.
	for _, kv := range [][2]string{
		{"strict_hierarchy", "false"}, {"strict_hierarchy", "maybe"},
		{"admin_override", "true"},
		{"contraction_policy", "always"}, {"contraction_policy", "alive"}, {"contraction_policy", "sometimes"},
		{"lothome", "/typo"},
	} {
		if err := setContextStrErrGo(kv[0], kv[1]); err == nil {
			t.Errorf("set_context_str(%s=%s) succeeded", kv[0], kv[1])
		}
	}
	if _, err := getContextStrGo("lothome"); err == nil {
		t.Error("get_context_str of an unknown key succeeded")
	}

	if got, err := getContextIntGo("db_timeout"); err != nil || got != defaultBusyTimeoutMs {
		t.Errorf("get_context_int(db_timeout) before any set = %d, %v; want %d", got, err, defaultBusyTimeoutMs)
	}
	if err := setContextIntGo("db_timeout", 1234); err != nil {
		t.Fatalf("set_context_int(db_timeout): %v", err)
	}
	if got, err := getContextIntGo("db_timeout"); err != nil || got != 1234 {
		t.Errorf("get_context_int(db_timeout) = %d, %v; want 1234", got, err)
	}
	if err := setContextIntGo("timeout", 1); err == nil {
		t.Error("set_context_int of an unknown key succeeded")
	}
	if _, err := getContextIntGo("timeout"); err == nil {
		t.Error("get_context_int of an unknown key succeeded")
	}
}

// goose reports each migration through the standard logger, which inside
// xrootd is the xrootd log. Opening (and so migrating) a lot database must
// write nothing there.
func TestMigrationsDoNotLog(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	seedLots(t) // a fresh database: every migration applies
	resetStateForTest()
	setContextStrGo("lot_home", t.TempDir())
	if _, err := listAllLotsGo(); err != nil { // and an up-to-date one
		t.Fatalf("list_all_lots: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("opening the lot database logged:\n%s", buf.String())
	}
}

// Changing a path's flags in place is one change to the lot: when the new row
// cannot be stored, the lot keeps the old one rather than losing the path.
func TestUpdateLotPathFlagsIsAtomic(t *testing.T) {
	seedLots(t)
	if err := addToLotGo(`{"lot_name":"a","paths":[{"path":"/a/x","recursive":true}]}`); err != nil {
		t.Fatalf("add_to_lot: %v", err)
	}

	// Refuse any new row for /a/x, as a full disk or a crash between two
	// writes would.
	lotHome, _ := getContextStr(ctxKeyLotHome)
	db, err := gorm.Open(sqlite.Open(lotDBDSN(filepath.Join(lotHome, "lots.sqlite"), defaultBusyTimeoutMs)), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeGormDB(db) })
	if err := db.Exec(`CREATE TRIGGER refuse_ax BEFORE INSERT ON lot_paths WHEN NEW.path = '/a/x'
		BEGIN SELECT RAISE(ABORT, 'refused'); END`).Error; err != nil {
		t.Fatal(err)
	}

	if err := updateLotGo(`{"lot_name":"a","paths":[{"current":"/a/x","new":"/a/x","recursive":false,"exclude":true}]}`); err == nil {
		t.Fatal("the update succeeded although its new row was refused")
	}
	dirs := dirsOf(t, "a")
	for _, d := range dirs {
		if d.Path == "/a/x" {
			if !d.Recursive || (d.Exclude != nil && *d.Exclude) {
				t.Errorf("/a/x after a refused update: %+v, want it unchanged", d)
			}
			return
		}
	}
	t.Fatalf("a refused update dropped /a/x: %+v", dirs)
}
