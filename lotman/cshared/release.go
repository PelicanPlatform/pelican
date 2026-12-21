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

// pelicanRelease is the Pelican release this library was built from, set at
// link time by the packaging (rpm/pelican-lotman.spec):
//
//	-ldflags "-X main.pelicanRelease=<release>"
//
// It is empty in a development build. Nothing in the library reads it: a
// pelican-server starting an XRootD cache reads it back out of the library's
// Go build information, where the linker flags are recorded, to refuse a
// library from another release (see xrootd/lotman_library_check.go). That
// record is omitted for a build with -trimpath, so the packaging must not use
// it.
var pelicanRelease string
