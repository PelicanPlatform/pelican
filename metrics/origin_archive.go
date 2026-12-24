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

// Metrics for an origin's archival storage; see docs/archival-storage-design.md
// §9.4.
//
// No metric is labelled by user or path: an origin may serve many of either.

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	OriginArchiveNearlineRefusals = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pelican_origin_archive_nearline_refusals_total",
		Help: "GETs the origin answered 409 because the object's data is nearline, by export, including those that asked for a recall and were told to come back.",
	}, []string{"export"})
)
