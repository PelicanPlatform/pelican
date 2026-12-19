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

package storage_plugin

import (
	"context"
	"os"
)

// FDRead is a file descriptor a plugin hands the origin for one read.
type FDRead struct {
	// File is the descriptor to pass.  It belongs to the handler from then
	// on, which closes the plugin's copy once the origin has received its
	// own.
	//
	// A regular file must hold the whole object, with the object's byte N
	// at file offset N.  The origin keeps it for as long as the client's
	// read lasts and serves every range from it, so later seeks never come
	// back to the plugin.
	//
	// Anything else (a pipe, a socket) is read once, from its current
	// position, and must carry the object's bytes starting at the offset
	// ReadFD was asked for.  A later seek asks the plugin again.
	File *os.File

	// Length is, for a pipe or socket, the number of bytes File will
	// carry.  The origin treats an early end of stream as an error, so a
	// plugin that dies mid-write cannot hand out a truncated object.  It
	// is ignored for a regular file, whose size the origin reads itself.
	Length int64
}

// FDReader is implemented by a plugin filesystem that can hand the origin a
// file descriptor for an object, for storage that has one: a local or
// mounted filesystem, or a library that produces a pipe.
//
// offset is where the origin wants reading to start; only a pipe or socket
// has to honor it.  Return nil, nil to decline, and the request falls
// through to delegation (if the filesystem is also a ReadDelegator) and then
// to streaming.  A returned error that wraps os.ErrNotExist becomes a 404;
// any other becomes a 500.
//
// Descriptor passing works only on Unix, and only on a socket the plugin
// serves with ServeListener or Serve.
type FDReader interface {
	ReadFD(ctx context.Context, name string, offset int64) (*FDRead, error)
}
