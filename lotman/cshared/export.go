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

/*
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"unsafe"

	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/lotman/lotjson"
)

func main() {}

// versionC is allocated once and never freed, matching the "static const char *"
// lifetime the original lotman_version exposed.
var versionC = C.CString(lotmanVersion)

// --- C memory / error helpers -------------------------------------------------

// guard converts a Go panic escaping a C entry point into the library's generic
// error return. Without it a panic unwinds out of an //export function and, in
// -buildmode=c-shared, terminates the *host* process -- which for the purge
// plugin is xrootd itself. The C++ library this replaces wrapped every entry
// point in try/catch; this is the equivalent. Pair with a named `rc` return:
//
//	func lotman_x(..., errMsg **C.char) (rc C.int) {
//		defer guard(errMsg, &rc)
//
// Note this catches Go panics only: a fault from a bad C pointer is a runtime
// throw, not a panic, and is not recoverable. Clearing out-params on entry (see
// clearStr/clearList/clearInt) is what defends against that class.
func guard(errMsg **C.char, rc *C.int) {
	if r := recover(); r != nil {
		if rc != nil {
			*rc = -1
		}
		if errMsg != nil {
			*errMsg = C.CString(fmt.Sprintf("panic in lotman: %v", r))
		}
	}
}

// clearStr, clearList and clearInt zero a caller-supplied out-parameter on entry
// to a C entry point. The historical ABI leaves out-params untouched on failure,
// and real consumers free them without first checking the return code (the
// XRootD purge plugin wraps `output` in a freeing unique_ptr before testing rv),
// so an untouched parameter means walking and free()ing indeterminate stack
// data. Writing NULL up front makes that a no-op instead.
func clearStr(out **C.char) {
	if out != nil {
		*out = nil
	}
}

func clearList(out ***C.char) {
	if out != nil {
		*out = nil
	}
}

func clearInt(out *C.int) {
	if out != nil {
		*out = 0
	}
}

// fail stores err's message in *errMsg (newly C-allocated; caller frees) and
// returns -1, the library's generic error code.
func fail(errMsg **C.char, err error) C.int {
	if errMsg != nil {
		*errMsg = C.CString(err.Error())
	}
	return -1
}

// putString writes a single C string (caller frees) into *out.
func putString(out **C.char, s string) {
	if out != nil {
		*out = C.CString(s)
	}
}

// putJSON marshals v and writes it as a C string into *out.
func putJSON(out **C.char, errMsg **C.char, v any) C.int {
	b, err := json.Marshal(v)
	if err != nil {
		return fail(errMsg, err)
	}
	putString(out, string(b))
	return 0
}

// putStringList writes list as a NULL-terminated array of C strings into *out,
// freeable with lotman_free_string_list.
func putStringList(out ***C.char, list []string) {
	if out == nil {
		return
	}
	ptrSize := unsafe.Sizeof((*C.char)(nil))
	arr := C.malloc(C.size_t(uintptr(len(list)+1) * ptrSize))
	view := unsafe.Slice((**C.char)(arr), len(list)+1)
	for i, s := range list {
		view[i] = C.CString(s)
	}
	view[len(list)] = nil
	*out = (**C.char)(arr)
}

//export lotman_free_string_list
func lotman_free_string_list(strList **C.char) {
	if strList == nil {
		return
	}
	ptrSize := unsafe.Sizeof((*C.char)(nil))
	for p := unsafe.Pointer(strList); ; p = unsafe.Add(p, ptrSize) {
		s := *(**C.char)(p)
		if s == nil {
			break
		}
		C.free(unsafe.Pointer(s))
	}
	C.free(unsafe.Pointer(strList))
}

//export lotman_version
func lotman_version() *C.char {
	return versionC
}

// --- lifecycle: create / update / add / remove --------------------------------

//export lotman_add_lot
func lotman_add_lot(lotmanJSON *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	in := []byte(C.GoString(lotmanJSON))
	var l lotjson.Lot
	if err := json.Unmarshal(in, &l); err != nil {
		return fail(errMsg, err)
	}
	spec := lotjson.LotToSpec(&l)
	// lotjson.Lot is shared with the REST API and the config, and its paths
	// carry no exclude flag; read the paths again in the C ABI's shape.
	if spec.Paths, err = cPathSpecs(in); err != nil {
		return fail(errMsg, err)
	}
	if l.Children != nil {
		spec.Children = *l.Children
	}
	// The XRootD cache has one tier of storage. Its purge plugin knows nothing
	// of tiers, so a tiered lot here would hold bytes it could never see.
	if tier, err := core.ParseTier(string(spec.Tier)); err != nil {
		return fail(errMsg, err)
	} else if tier != core.TierLocal {
		return fail(errMsg, fmt.Errorf("lot %q: only the %q tier is supported by libLotMan", l.LotName, core.TierLocal))
	}
	if err := m.AddLot(spec, caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_update_lot
func lotman_update_lot(lotmanJSON *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	in := []byte(C.GoString(lotmanJSON))
	var u lotjson.LotUpdate
	if err := json.Unmarshal(in, &u); err != nil {
		return fail(errMsg, err)
	}
	// lotjson.PathUpdate has no exclude flag; read the path updates again in
	// the C ABI's shape, which does.
	var pathUpdates struct {
		Paths []struct {
			Current   string `json:"current"`
			New       string `json:"new"`
			Recursive bool   `json:"recursive"`
			Exclude   *bool  `json:"exclude"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(in, &pathUpdates); err != nil {
		return fail(errMsg, err)
	}

	// Owner / MPA / parent-attribution changes go through the core update. A
	// non-nil MPA is merged onto the lot's existing MPA so unspecified fields
	// (notably creation_time) are preserved.
	if u.Owner != nil || u.MPA != nil || u.ParentAttributions != nil {
		cu := core.LotUpdate{
			LotName:            u.LotName,
			Owner:              u.Owner,
			ParentAttributions: lotjson.ParentAttrToCore(u.ParentAttributions),
		}
		if u.MPA != nil {
			existing, err := m.GetLot(u.LotName)
			if err != nil {
				return fail(errMsg, err)
			}
			mpa := lotjson.MergeMPAToCore(u.MPA, existing.Lot)
			cu.MPA = &mpa
		}
		if err := m.UpdateLot(cu, caller()); err != nil {
			return fail(errMsg, err)
		}
	}

	// Path "renames": add-new then remove-old (the core update does not replace
	// paths in place).
	if len(pathUpdates.Paths) > 0 {
		v, err := m.GetLot(u.LotName)
		if err != nil {
			return fail(errMsg, err)
		}
		for _, pu := range pathUpdates.Paths {
			current := normalizeLotPath(pu.Current)
			var existing *core.PathSpec
			for i := range v.Paths {
				if v.Paths[i].Path == current {
					existing = &v.Paths[i]
				}
			}
			// An update that does not mention exclude keeps the flag the path
			// already has, as the reference does: renaming an exclusion must
			// not turn it into an inclusion.
			exclude := existing != nil && existing.Exclude
			if pu.Exclude != nil {
				exclude = *pu.Exclude
			}
			next := core.PathSpec{Path: pu.New, Recursive: pu.Recursive, Exclude: exclude}
			add := core.LotAddition{LotName: u.LotName, Paths: []core.PathSpec{next}}
			remove := core.LotPathRemoval{LotName: u.LotName, Paths: []string{pu.Current}}
			if normalizeLotPath(pu.New) != current {
				// A rename: add the new path before dropping the old one, so a
				// refused addition leaves the lot as it was.
				if err := m.AddToLot(add, caller()); err != nil {
					return fail(errMsg, err)
				}
				if err := m.RemovePaths(remove, caller()); err != nil {
					return fail(errMsg, err)
				}
				continue
			}
			// The same path with new flags. Adding first would be a no-op on
			// the existing row and the removal would then drop the path, so
			// replace it, restoring the old row if the new one is refused.
			if err := m.RemovePaths(remove, caller()); err != nil {
				return fail(errMsg, err)
			}
			if err := m.AddToLot(add, caller()); err != nil {
				if existing != nil {
					_ = m.AddToLot(core.LotAddition{LotName: u.LotName, Paths: []core.PathSpec{*existing}}, caller())
				}
				return fail(errMsg, err)
			}
		}
	}

	// Parent "renames": add the new parent before removing the old to keep the
	// at-least-one-parent invariant.
	if u.Parents != nil {
		for _, pu := range *u.Parents {
			if err := m.AddToLot(core.LotAddition{LotName: u.LotName, Parents: []string{pu.New}}, caller()); err != nil {
				return fail(errMsg, err)
			}
			if err := m.RemoveParents(core.LotParentRemoval{LotName: u.LotName, Parents: []string{pu.Current}}, caller()); err != nil {
				return fail(errMsg, err)
			}
		}
	}
	return 0
}

//export lotman_add_to_lot
func lotman_add_to_lot(additionsJSON *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	in := []byte(C.GoString(additionsJSON))
	var a lotjson.LotAddition
	if err := json.Unmarshal(in, &a); err != nil {
		return fail(errMsg, err)
	}
	paths, err := cPathSpecs(in)
	if err != nil {
		return fail(errMsg, err)
	}
	add := core.LotAddition{
		LotName:            a.LotName,
		Parents:            a.Parents,
		Paths:              paths,
		ParentAttributions: lotjson.ParentAttrToCore(a.ParentAttributions),
	}
	if err := m.AddToLot(add, caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_remove_lot
func lotman_remove_lot(lotName *C.char, assignLTBRParentToOrphans, assignLTBRParentToNonOrphans, assignPolicyToChildren, overridePolicy C._Bool, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	// The core implements exactly one of the reassignment behaviours this entry
	// point can express: orphaned and non-orphaned children alike are reparented
	// onto the removed lot's parents, and their policy attributes are left
	// alone. Rather than accept the other combinations and quietly do something
	// else -- an operator asking for orphans to fall back to `default` so their
	// data becomes reclaimable would instead get children keeping their original
	// quota, and a success return -- refuse what is not implemented.
	//
	// override_policy is documented upstream as "THIS FEATURE IS NOT YET
	// IMPLEMENTED", so it is accepted and ignored, matching the reference.
	if !bool(assignLTBRParentToOrphans) || !bool(assignLTBRParentToNonOrphans) {
		return fail(errMsg, errors.New(
			"assign_LTBR_parent_as_parent_to_orphans and assign_LTBR_parent_as_parent_to_non_orphans must both be true: "+
				"this implementation always reparents children onto the removed lot's parents, and cannot reassign them to the default lot"))
	}
	if bool(assignPolicyToChildren) {
		return fail(errMsg, errors.New(
			"assign_policy_to_children is not implemented: the removed lot's management policy attributes are never copied onto its children"))
	}
	if err := m.RemoveLot(C.GoString(lotName), core.RemoveOptions{}, caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_remove_lots_recursive
func lotman_remove_lots_recursive(lotName *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	if err := m.RemoveLotRecursive(C.GoString(lotName), caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_rm_parents_from_lot
func lotman_rm_parents_from_lot(removeParentsJSON *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	var r lotjson.LotParentRemoval
	if err := json.Unmarshal([]byte(C.GoString(removeParentsJSON)), &r); err != nil {
		return fail(errMsg, err)
	}
	if err := m.RemoveParents(core.LotParentRemoval{LotName: r.LotName, Parents: r.Parents}, caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_rm_paths_from_lots
func lotman_rm_paths_from_lots(removeDirsJSON *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	var r lotjson.LotPathRemoval
	if err := json.Unmarshal([]byte(C.GoString(removeDirsJSON)), &r); err != nil {
		return fail(errMsg, err)
	}
	// A path belongs to at most one lot; resolve the owning lot per path.
	for _, p := range r.Paths {
		owner, err := m.LotForPath(p)
		if err != nil {
			return fail(errMsg, err)
		}
		if owner == "" {
			continue
		}
		if err := m.RemovePaths(core.LotPathRemoval{LotName: owner, Paths: []string{p}}, caller()); err != nil {
			return fail(errMsg, err)
		}
	}
	return 0
}

//export lotman_reclaim_lot
func lotman_reclaim_lot(lotName *C.char, reclaimedAt C.int64_t, reason *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	res, err := m.ReclaimLot(C.GoString(lotName), int64(reclaimedAt), C.GoString(reason), caller())
	if err != nil {
		return fail(errMsg, err)
	}
	return C.int(int(res))
}

// --- predicates ---------------------------------------------------------------

//export lotman_lot_exists
func lotman_lot_exists(lotName *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	exists, err := m.LotExists(C.GoString(lotName))
	if err != nil {
		return fail(errMsg, err)
	}
	if exists {
		return 1
	}
	return 0
}

//export lotman_is_root
func lotman_is_root(lotName *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	isRoot, err := m.IsRoot(C.GoString(lotName))
	if err != nil {
		return fail(errMsg, err)
	}
	if isRoot {
		return 1
	}
	return 0
}

// --- name / relationship queries (string-list output) -------------------------

//export lotman_get_owners
func lotman_get_owners(lotName *C.char, recursive C._Bool, output ***C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearList(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	owners, err := m.GetOwners(C.GoString(lotName), bool(recursive))
	if err != nil {
		return fail(errMsg, err)
	}
	putStringList(output, owners)
	return 0
}

//export lotman_get_parent_names
func lotman_get_parent_names(lotName *C.char, recursive, getSelf C._Bool, output ***C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearList(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	parents, err := m.GetParents(C.GoString(lotName), bool(recursive), bool(getSelf))
	if err != nil {
		return fail(errMsg, err)
	}
	putStringList(output, parents)
	return 0
}

//export lotman_get_children_names
func lotman_get_children_names(lotName *C.char, recursive, getSelf C._Bool, output ***C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearList(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	children, err := m.GetChildren(C.GoString(lotName), bool(recursive), bool(getSelf))
	if err != nil {
		return fail(errMsg, err)
	}
	putStringList(output, children)
	return 0
}

//export lotman_list_all_lots
func lotman_list_all_lots(output ***C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearList(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	names, err := m.ListAllLots()
	if err != nil {
		return fail(errMsg, err)
	}
	putStringList(output, names)
	return 0
}

//export lotman_get_lots_from_dir
func lotman_get_lots_from_dir(dir *C.char, recursive C._Bool, queryTime C.int64_t, output ***C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearList(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	lots, err := m.LotsFromDir(C.GoString(dir), bool(recursive), int64(queryTime))
	if err != nil {
		return fail(errMsg, err)
	}
	putStringList(output, lots)
	return 0
}

// Window-aware variant of lotman_get_lots_from_dir. The published contract is
//
//	int lotman_get_lots_for_path(const char *path, bool recursive,
//	                             int64_t time_lo_ms, int64_t time_hi_ms,
//	                             bool include_reclaimed, char **output, char **err_msg)
//
// where `output` is a *single* JSON array string whose elements are full lot
// objects, each identical in shape to a lotman_get_lot_as_json(name, false)
// result -- not a NULL-terminated string list. The caller free()s it.
//
//export lotman_get_lots_for_path
func lotman_get_lots_for_path(path *C.char, recursive C._Bool, timeLoMs, timeHiMs C.int64_t, includeReclaimed C._Bool, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	// The window is half-open, [lo, hi); an empty or inverted one is a caller
	// error rather than an empty result.
	if timeHiMs <= timeLoMs {
		return fail(errMsg, fmt.Errorf("time_hi_ms (%d) must be strictly greater than time_lo_ms (%d)", int64(timeHiMs), int64(timeLoMs)))
	}
	names, err := m.LotsForPath(C.GoString(path), bool(recursive), int64(timeLoMs), int64(timeHiMs), bool(includeReclaimed))
	if err != nil {
		return fail(errMsg, err)
	}
	lots := make([]*lotjson.Lot, 0, len(names))
	for _, name := range names {
		// recursive=false: the winners (and, when the caller asked for it, their
		// ancestors) are already enumerated in names; each element is the plain
		// per-lot document.
		lot, err := buildLotJSON(m, name, false)
		if err != nil {
			return fail(errMsg, err)
		}
		lots = append(lots, lot)
	}
	return putJSON(output, errMsg, lots)
}

// The eviction-priority queries (lotman_get_lots_past_*) and
// lotman_update_lot_usage_by_dir changed their C signatures between lotman
// v0.0.4 and v0.1.0 (added include_reclaimed/hierarchical/query_time
// parameters). Their exported definitions therefore live in the build-tag-gated
// files export_api_v1.go (default, v0.1.0+ ABI) and export_api_legacy.go
// (-tags lotman_legacy_api, v0.0.4 ABI) so the library can be built to match the
// libXrdPurgeLotMan plugin it will be loaded by. The shared parsing/usage
// helpers they call live below and in this file.

// --- C ABI path objects --------------------------------------------------------

// cPathInput is a path object as the C ABI documents it. lotjson.LotPath, which
// the REST API and the config share, has no exclude flag, so the entry points
// that take paths read them through this instead of dropping the flag.
type cPathInput struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive"`
	Exclude   bool   `json:"exclude"`
}

// cPathSpecs reads the "paths" array of a lot or addition document.
func cPathSpecs(doc []byte) ([]core.PathSpec, error) {
	var in struct {
		Paths []cPathInput `json:"paths"`
	}
	if err := json.Unmarshal(doc, &in); err != nil {
		return nil, err
	}
	out := make([]core.PathSpec, 0, len(in.Paths))
	for _, p := range in.Paths {
		out = append(out, core.PathSpec{Path: p.Path, Recursive: p.Recursive, Exclude: p.Exclude})
	}
	return out, nil
}

// lotDir is one element of lotman_get_lot_dirs' output, in the reference's
// shape (which always carries exclude).
type lotDir struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive"`
	Exclude   bool   `json:"exclude"`
	LotName   string `json:"lot_name"`
}

// normalizeLotPath is the form the core stores paths in (absolute, cleaned,
// no trailing slash), so a caller's spelling can be matched against them.
func normalizeLotPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	return path.Clean(p)
}

// --- JSON-document queries (single-string output) -----------------------------

// buildLotJSON mirrors the adapter's GetLot: a lot view plus its parents,
// owners and parent attributions, and (when recursive) the most-restrictive
// hierarchical MPA.
func buildLotJSON(m *core.Manager, name string, recursive bool) (*lotjson.Lot, error) {
	v, err := m.GetLot(name)
	if err != nil {
		return nil, err
	}
	lot := lotjson.LotViewToAdapter(v)
	parents, err := m.GetParents(name, recursive, true)
	if err != nil {
		return nil, err
	}
	lot.Parents = parents
	owners, err := m.GetOwners(name, recursive)
	if err != nil {
		return nil, err
	}
	lot.Owners = owners
	attrs, err := m.Attributions(name)
	if err != nil {
		return nil, err
	}
	lot.ParentAttributions = lotjson.AttrValuesToAdapter(attrs)
	if recursive {
		rv, err := m.PolicyAttributes(core.PolicyAttrsRequest{LotName: name, Recursive: true})
		if err != nil {
			return nil, err
		}
		lot.RestrictiveMPA = lotjson.RestrictiveToAdapter(rv)
	}
	return lot, nil
}

//export lotman_get_lot_as_json
func lotman_get_lot_as_json(lotName *C.char, recursive C._Bool, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	lot, err := buildLotJSON(m, C.GoString(lotName), bool(recursive))
	if err != nil {
		return fail(errMsg, err)
	}
	return putJSON(output, errMsg, lot)
}

//export lotman_get_lot_dirs
func lotman_get_lot_dirs(lotName *C.char, recursive C._Bool, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	name := C.GoString(lotName)
	v, err := m.GetLot(name)
	if err != nil {
		return fail(errMsg, err)
	}
	paths := []lotDir{}
	for _, p := range v.Paths {
		paths = append(paths, lotDir{Path: p.Path, Recursive: p.Recursive, Exclude: p.Exclude, LotName: name})
	}
	if bool(recursive) {
		children, err := m.GetChildren(name, true, false)
		if err != nil {
			return fail(errMsg, err)
		}
		for _, c := range children {
			cv, err := m.GetLot(c)
			if err != nil {
				return fail(errMsg, err)
			}
			for _, p := range cv.Paths {
				paths = append(paths, lotDir{Path: p.Path, Recursive: p.Recursive, Exclude: p.Exclude, LotName: c})
			}
		}
	}
	return putJSON(output, errMsg, paths)
}

//export lotman_get_lot_usage
func lotman_get_lot_usage(usageJSON *C.char, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	var req lotjson.UsageRequest
	if err := json.Unmarshal([]byte(C.GoString(usageJSON)), &req); err != nil {
		return fail(errMsg, err)
	}
	v, err := m.GetLot(req.LotName)
	if err != nil {
		return fail(errMsg, err)
	}
	return putJSON(output, errMsg, lotjson.UsageRowToLotUsage(v.Usage, v.Lot))
}

//export lotman_get_policy_attributes
func lotman_get_policy_attributes(policyJSON *C.char, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	var req lotjson.PolicyAttrsRequest
	if err := json.Unmarshal([]byte(C.GoString(policyJSON)), &req); err != nil {
		return fail(errMsg, err)
	}
	keys := []string{}
	if req.DedicatedGB {
		keys = append(keys, core.MpaKeyDedicatedBytes)
	}
	if req.OpportunisticGB {
		keys = append(keys, core.MpaKeyOpportunisticBytes)
	}
	if req.MaxNumObjects {
		keys = append(keys, core.MpaKeyMaxNumObjects)
	}
	if req.CreationTime {
		keys = append(keys, "creation_time")
	}
	if req.ExpirationTime {
		keys = append(keys, "expiration_time")
	}
	if req.DeletionTime {
		keys = append(keys, "deletion_time")
	}
	rv, err := m.PolicyAttributes(core.PolicyAttrsRequest{LotName: req.LotName, Recursive: true, Keys: keys})
	if err != nil {
		return fail(errMsg, err)
	}
	return putJSON(output, errMsg, lotjson.RestrictiveToAdapter(rv))
}

//export lotman_get_available_capacity
func lotman_get_available_capacity(parentLot *C.char, startTime, endTime C.int64_t, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	c, err := m.AvailableCapacity(C.GoString(parentLot), int64(startTime), int64(endTime))
	if err != nil {
		return fail(errMsg, err)
	}
	return putJSON(output, errMsg, lotjson.CapacityToAdapter(c))
}

// --- usage updates ------------------------------------------------------------

//export lotman_update_lot_usage
func lotman_update_lot_usage(updateJSON *C.char, deltaMode C._Bool, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	m, err := manager()
	if err != nil {
		return fail(errMsg, err)
	}
	var in struct {
		LotName                 string   `json:"lot_name"`
		SelfGB                  *float64 `json:"self_GB"`
		SelfObjects             *int64   `json:"self_objects"`
		SelfGBBeingWritten      *float64 `json:"self_GB_being_written"`
		SelfObjectsBeingWritten *int64   `json:"self_objects_being_written"`
	}
	if err := json.Unmarshal([]byte(C.GoString(updateJSON)), &in); err != nil {
		return fail(errMsg, err)
	}
	u := core.UsageUpdate{LotName: in.LotName, SelfObjects: in.SelfObjects, SelfObjectsBeingWritten: in.SelfObjectsBeingWritten}
	if in.SelfGB != nil {
		b := lotjson.UsageGbToBytes(*in.SelfGB)
		u.SelfBytes = &b
	}
	if in.SelfGBBeingWritten != nil {
		b := lotjson.UsageGbToBytes(*in.SelfGBBeingWritten)
		u.SelfBytesBeingWritten = &b
	}
	if err := m.UpdateLotUsage(u, bool(deltaMode), caller()); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

type dirUsageNode struct {
	Path    string         `json:"path"`
	SizeGB  *float64       `json:"size_GB"`
	NumObj  *int64         `json:"num_obj"`
	Subdirs []dirUsageNode `json:"subdirs"`
}

// parseDirUsage flattens the nested by-dir usage JSON into core.DirUsage
// entries. Shared by the new- and legacy-ABI lotman_update_lot_usage_by_dir.
func parseDirUsage(updateJSON string) ([]core.DirUsage, error) {
	var nodes []dirUsageNode
	if err := json.Unmarshal([]byte(updateJSON), &nodes); err != nil {
		return nil, err
	}
	var entries []core.DirUsage
	var walk func(n dirUsageNode)
	walk = func(n dirUsageNode) {
		e := core.DirUsage{Path: n.Path}
		if n.SizeGB != nil {
			e.SizeBytes = lotjson.UsageGbToBytes(*n.SizeGB)
		}
		if n.NumObj != nil {
			e.NumObjects = *n.NumObj
		}
		entries = append(entries, e)
		for _, c := range n.Subdirs {
			walk(c)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return entries, nil
}

// --- context ------------------------------------------------------------------

// The reference library accepts five string keys and one integer key, and
// refuses any other. This engine always enforces the strict hierarchy, has no
// contraction policy (the reference's "none") and no per-call admin override,
// so those three keys accept only the value that describes this library. A
// caller asking for behaviour the library lacks gets an error rather than a
// success that quietly does something else; a misspelled key is an error too.
const (
	ctxKeyCaller            = "caller"
	ctxKeyLotHome           = "lot_home"
	ctxKeyStrictHierarchy   = "strict_hierarchy"
	ctxKeyContractionPolicy = "contraction_policy"
	ctxKeyAdminOverride     = "admin_override"
	ctxKeyDBTimeout         = "db_timeout"
)

// checkFixedContext validates a value for one of the keys whose setting this
// library cannot change.
func checkFixedContext(key, value string) error {
	isTrue := value == "true" || value == "1"
	isFalse := value == "false" || value == "0"
	switch key {
	case ctxKeyStrictHierarchy:
		if isTrue {
			return nil
		}
		if isFalse {
			return errors.New("strict_hierarchy cannot be disabled: this implementation always enforces the strict hierarchy")
		}
		return errors.New("value for strict_hierarchy must be 'true', 'false', '1', or '0'")
	case ctxKeyAdminOverride:
		if isFalse {
			return nil
		}
		if isTrue {
			return errors.New("admin_override is not supported by this implementation: callers are always authorized against lot ownership")
		}
		return errors.New("value for admin_override must be 'true', 'false', '1', or '0'")
	case ctxKeyContractionPolicy:
		switch value {
		case "none":
			return nil
		case "alive", "always":
			return fmt.Errorf("contraction_policy %q is not supported by this implementation, which never refuses a contraction (policy \"none\")", value)
		}
		return fmt.Errorf("invalid contraction_policy %q: must be 'none', 'alive', or 'always'", value)
	}
	return fmt.Errorf("unrecognized context key %q", key)
}

//export lotman_set_context_str
func lotman_set_context_str(key, value *C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	if key == nil {
		return fail(errMsg, errors.New("a context key must be provided"))
	}
	k, v := C.GoString(key), C.GoString(value)
	switch k {
	case ctxKeyCaller, ctxKeyLotHome:
		setContextStr(k, v)
		return 0
	}
	if err := checkFixedContext(k, v); err != nil {
		return fail(errMsg, err)
	}
	return 0
}

//export lotman_get_context_str
func lotman_get_context_str(key *C.char, output **C.char, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearStr(output)
	if key == nil {
		return fail(errMsg, errors.New("a context key must be provided"))
	}
	var v string
	switch k := C.GoString(key); k {
	case ctxKeyCaller, ctxKeyLotHome:
		v, _ = getContextStr(k)
	case ctxKeyStrictHierarchy:
		v = "true"
	case ctxKeyContractionPolicy:
		v = "none"
	case ctxKeyAdminOverride:
		v = "false"
	default:
		return fail(errMsg, fmt.Errorf("unrecognized context key %q", k))
	}
	putString(output, v)
	return 0
}

//export lotman_set_context_int
func lotman_set_context_int(key *C.char, value C.int, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	if key == nil {
		return fail(errMsg, errors.New("a context key must be provided"))
	}
	if k := C.GoString(key); k != ctxKeyDBTimeout {
		return fail(errMsg, fmt.Errorf("unrecognized context key %q", k))
	}
	setContextInt(ctxKeyDBTimeout, int(value))
	return 0
}

//export lotman_get_context_int
func lotman_get_context_int(key *C.char, output *C.int, errMsg **C.char) (rc C.int) {
	defer guard(errMsg, &rc)
	clearStr(errMsg)
	clearInt(output)
	if key == nil {
		return fail(errMsg, errors.New("a context key must be provided"))
	}
	if k := C.GoString(key); k != ctxKeyDBTimeout {
		return fail(errMsg, fmt.Errorf("unrecognized context key %q", k))
	}
	// Unset reports the timeout in effect, as the reference does.
	v, ok := getContextInt(ctxKeyDBTimeout)
	if !ok {
		v = defaultBusyTimeoutMs
	}
	if output != nil {
		*output = C.int(v)
	}
	return 0
}
