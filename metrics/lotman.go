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

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// LotmanCarryOverFailuresTotal counts lots that outlast the namespace lot
	// they sit under and could not be moved onto the lot renewing it, so
	// they expire early, with that lot. Counted once per lot.
	LotmanCarryOverFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pelican_lotman_carry_over_failures_total",
		Help: "Lots that outlast the namespace lot they sit under but could not be moved onto " +
			"the lot renewing it, and so expire early, with it. Counted once per lot.",
	})
)
