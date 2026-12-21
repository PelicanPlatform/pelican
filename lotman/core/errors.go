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

import (
	"errors"
	"fmt"
)

// Sentinel errors. Callers may test with errors.Is.
var (
	// ErrNilDB is returned when New is given a nil database handle.
	ErrNilDB = errors.New("lotman/core: nil database handle")
	// ErrLotNotFound is returned when a referenced lot does not exist.
	ErrLotNotFound = errors.New("lotman/core: lot not found")
	// ErrLotExists is returned when creating a lot whose name is already taken.
	ErrLotExists = errors.New("lotman/core: lot already exists")
	// ErrInvalidLot is returned when a lot specification violates an invariant
	// (missing parent, invalid MPA sentinel combination, partial-zero timestamps).
	ErrInvalidLot = errors.New("lotman/core: invalid lot specification")
	// ErrNotAuthorized is returned when the caller is not an owner/parent
	// permitted to perform the requested mutation.
	ErrNotAuthorized = errors.New("lotman/core: caller not authorized for lot")
	// ErrReclaimed is returned when a mutation targets an already-reclaimed lot.
	ErrReclaimed = errors.New("lotman/core: lot is reclaimed")
	// ErrChildrenDoNotFit is returned, together with ErrInvalidLot, when a
	// change to a lot is valid in itself but its existing children no longer
	// fit within it under the strict hierarchy (for example, a contraction
	// below what they reserve). Removing those children resolves it; nothing
	// else reported as ErrInvalidLot is resolved that way.
	ErrChildrenDoNotFit = errors.New("lotman/core: the lot's children do not fit within it")
)

// errAttributionsMissing marks, together with ErrInvalidLot, a child that has
// no attribution rows for one of its parents: damage to the record, which no
// change to the parent's quota explains or cures.
var errAttributionsMissing = errors.New("attribution rows missing")

// childrenDoNotFit marks an axiom violation found while checking a lot's
// children as ErrChildrenDoNotFit, keeping ErrInvalidLot in the chain.
func childrenDoNotFit(err error) error {
	if !errors.Is(err, ErrInvalidLot) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrChildrenDoNotFit, err)
}

// wrap annotates an error with context, preserving the chain for errors.Is/As.
// Returns nil if err is nil.
func wrap(err error, msg string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("lotman/core: %s: %w", msg, err)
}

// wrapf is the formatted variant of wrap.
func wrapf(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("lotman/core: "+format+": %w", append(args, err)...)
}
