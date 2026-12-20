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

package core

// PathSpec is a path association for a lot. Recursive controls whether
// subdirectories belong to the lot; Exclude marks a path ignored by resolution.
type PathSpec struct {
	Path      string
	Recursive bool
	Exclude   bool
}

// MPA bundles a lot's management-policy attributes. All quantities are int64;
// the storage axes are in bytes. Each axis uses -1 for "unbounded". A
// (creation, expiration, deletion) triple of all zeros denotes a non-expiring lot.
type MPA struct {
	DedicatedBytes     int64
	OpportunisticBytes int64
	MaxNumObjects      int64
	CreationTime       int64 // Unix ms
	ExpirationTime     int64 // Unix ms
	DeletionTime       int64 // Unix ms
}

// ParentAttribution optionally specifies how much of a child's MPA on each
// axis is attributed to a particular parent (absolute values). Nil fields are
// left to the equal-split remainder distribution. Used only under strict
// hierarchy.
type ParentAttribution struct {
	DedicatedBytes     *int64
	OpportunisticBytes *int64
	MaxNumObjects      *int64
}

// LotSpec is the input to AddLot.
type LotSpec struct {
	LotName string
	Owner   string
	Parents []string
	Paths   []PathSpec
	MPA     MPA
	// ParentAttributions maps a (non-self) parent name to its explicit share of
	// this lot's MPA. Parents omitted here split the remainder equally.
	ParentAttributions map[string]ParentAttribution
	// Tier is the storage the lot accounts for. Empty means TierLocal. Every
	// parent must be in the same tier. There is no way to change it later.
	Tier Tier
	// Renewable marks the lot as a generation of a reservation that is
	// renewed: one of the successive lots, made by the renewal scheduler,
	// that carry a namespace's reservation from window to window. Only such
	// lots continue one another (see lineage.go). There is no way to change
	// it later.
	Renewable bool
	// Children are existing lots to hang below the new lot. Each must
	// currently be a child of one of Parents; that edge moves to the new lot,
	// inserting it between the two.
	Children []string
}

// LotUpdate is the input to UpdateLot. Nil fields are left unchanged. A non-nil
// MPA replaces the lot's management-policy attributes wholesale.
type LotUpdate struct {
	LotName            string
	Owner              *string
	MPA                *MPA
	ParentAttributions map[string]ParentAttribution
}

// LotAddition is the input to AddToLot: parents and/or paths to add.
type LotAddition struct {
	LotName            string
	Parents            []string
	Paths              []PathSpec
	ParentAttributions map[string]ParentAttribution
}

// LotParentRemoval is the input to RemoveParents.
type LotParentRemoval struct {
	LotName string
	Parents []string
}

// LotPathRemoval is the input to RemovePaths.
type LotPathRemoval struct {
	LotName string
	Paths   []string
}

// PathReplacement replaces one of a lot's paths in ReplacePaths. Current and
// New may be the same path, to change only its flags. A nil Exclude keeps the
// flag Current has.
type PathReplacement struct {
	Current   string
	New       string
	Recursive bool
	Exclude   *bool
}

// RemoveOptions controls RemoveLot. When Recursive is true the lot and all its
// descendants are deleted; otherwise direct children are reparented to the
// removed lot's parents.
type RemoveOptions struct {
	Recursive bool
}

// LotView is the aggregate returned by GetLot.
type LotView struct {
	Lot
	Parents []string
	Paths   []PathSpec
	Usage   LotUsage
}

// mpaOf extracts the MPA from a Lot row.
func mpaOf(l Lot) MPA {
	return MPA{
		DedicatedBytes:     l.DedicatedBytes,
		OpportunisticBytes: l.OpportunisticBytes,
		MaxNumObjects:      l.MaxNumObjects,
		CreationTime:       l.CreationTime,
		ExpirationTime:     l.ExpirationTime,
		DeletionTime:       l.DeletionTime,
	}
}

// toPathSpecs converts persisted LotPath rows to PathSpec values.
func toPathSpecs(rows []LotPath) []PathSpec {
	out := make([]PathSpec, 0, len(rows))
	for _, r := range rows {
		out = append(out, PathSpec{Path: r.Path, Recursive: r.Recursive, Exclude: r.Exclude})
	}
	return out
}
