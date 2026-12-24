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

package server_structs

// TPCSourceStatusHeader is the response header through which the destination
// of a third-party copy that failed before it began says what HTTP status the
// copy's source answered its GET with, so that a client can tell a failure at
// the source from one at the destination and classify it as the source's.
//
// It lives here because the origin writing it and the client reading it are
// in different packages.  See docs/pelican-http-headers.md.
const TPCSourceStatusHeader = "X-Pelican-TPC-Source-Status"
