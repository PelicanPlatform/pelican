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

// Metrics for the storage plugin an origin starts and supervises.  An origin
// runs at most one, so they carry no labels.

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	OriginStoragePluginUp = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pelican_origin_storage_plugin_up",
		Help: "1 while the storage plugin the origin started is running, 0 while it is not (between a crash and its restart, or before it first starts).",
	})

	OriginStoragePluginRestarts = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_origin_storage_plugin_restarts_total",
		Help: "Times the storage plugin the origin started exited while the origin ran, each followed by a restart.",
	})
)
