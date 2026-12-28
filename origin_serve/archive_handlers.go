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

package origin_serve

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/metrics"
)

// countNearlineRefusal counts a GET of an export that was answered with the
// nearline problem, whichever way the handlers came to it.
func countNearlineRefusal(c *gin.Context, export string) {
	if c.Writer.Status() == http.StatusConflict && c.Writer.Header().Get(archive.LocalityHeader) == archive.LocalityNearline.String() {
		metrics.OriginArchiveNearlineRefusals.WithLabelValues(export).Inc()
	}
}

// writeNearlineProblem answers a read of an object whose data is not online.
//
// The locality header goes on this response whether or not the export reports
// locality otherwise: it is how a client tells this 409 from any other.
func writeNearlineProblem(w http.ResponseWriter) {
	w.Header().Set(archive.LocalityHeader, archive.LocalityNearline.String())
	archive.WriteProblem(w, archive.Problem{
		Type:   archive.ProblemNearline,
		Title:  "Object is nearline",
		Status: http.StatusConflict,
		Detail: "The object's data is in archival storage and must be staged before it can be read.",
	})
}
