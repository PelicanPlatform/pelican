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

package archive

import (
	"encoding/xml"
	"errors"
)

// LocalityHeader carries an object's locality on HEAD and GET responses, in
// the wire form of Locality.String.  An origin sends it only for exports with
// archive support, except on the 409 that refuses to read a nearline object,
// which always carries it so a client can tell why it was refused.
const LocalityHeader = "X-Pelican-Locality"

// WebDAVNamespace is the XML namespace of Pelican's WebDAV properties.
const WebDAVNamespace = "https://pelicanplatform.org/webdav"

// LocalityProperty is the WebDAV property that reports an object's locality
// in PROPFIND responses, holding the same value as LocalityHeader.
var LocalityProperty = xml.Name{Space: WebDAVNamespace, Local: "locality"}

// ProblemNearline is the RFC 9457 problem type of the 409 an origin returns
// when asked to read an object whose data is nearline.
const ProblemNearline = "https://pelicanplatform.org/errors/object-nearline"

// ProblemTPCSourceRefused is the RFC 9457 problem type of a third-party copy's
// failure because its source refused the destination's GET for a reason other
// than the object being nearline.  The problem's SourceStatus is the source's
// status.
const ProblemTPCSourceRefused = "https://pelicanplatform.org/errors/tpc-source-refused"

// ErrNearline reports that an object exists but is not online, so its data
// cannot be read until it is recalled from archival storage.
//
// Backends wrap it with the object's name; callers test for it with
// errors.Is.
var ErrNearline = errors.New("object is nearline: its data is in archival storage and must be staged before it can be read")
