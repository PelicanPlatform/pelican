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

import "testing"

// A delta-mode usage update of exactly -1 GB must subtract a gigabyte, as the
// C++ library did, rather than be read as the unbounded quota sentinel.
func TestUsageDeltaOfMinusOneGB(t *testing.T) {
	resetStateForTest()
	defer resetStateForTest()

	setContextStrGo("lot_home", t.TempDir())
	setContextStrGo("caller", "https://fed.example")
	rootJSON := `{"lot_name":"root","owner":"https://fed.example","parents":["root"],` +
		`"paths":[{"path":"/","recursive":true}],` +
		`"management_policy_attrs":{"dedicated_GB":100,"opportunistic_GB":-1,"max_num_objects":-1,` +
		`"creation_time":0,"expiration_time":0,"deletion_time":0}}`
	if err := addLotGo(rootJSON); err != nil {
		t.Fatalf("add_lot: %v", err)
	}

	if err := updateLotUsageGo(`{"lot_name":"root","self_GB":3,"self_GB_being_written":3}`, false); err != nil {
		t.Fatalf("set usage: %v", err)
	}
	if err := updateLotUsageGo(`{"lot_name":"root","self_GB":-1,"self_GB_being_written":-1}`, true); err != nil {
		t.Fatalf("delta usage: %v", err)
	}
	m, err := manager()
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	u, err := m.GetLotUsage("root")
	if err != nil {
		t.Fatalf("get usage: %v", err)
	}
	if u.SelfBytes != 2e9 || u.SelfBytesBeingWritten != 2e9 {
		t.Fatalf("after a -1 GB delta, self = %d and being written = %d; want 2e9 each", u.SelfBytes, u.SelfBytesBeingWritten)
	}

	// lotman_update_lot_usage_by_dir parses its sizes the same way.
	entries, err := parseDirUsage(`[{"path":"/a","size_GB":-1}]`)
	if err != nil {
		t.Fatalf("parse by-dir usage: %v", err)
	}
	if len(entries) != 1 || entries[0].SizeBytes != -1e9 {
		t.Fatalf("by-dir -1 GB parsed as %+v, want -1e9 bytes", entries)
	}
}
