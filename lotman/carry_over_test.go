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

package lotman

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/lotman/core"
	"github.com/pelicanplatform/pelican/metrics"
)

// A lot that cannot be moved onto the lot renewing its parent -- here,
// because that renewal was removed after the lot was created -- is reported,
// once.
func TestCarryOverFailureReportedOnce(t *testing.T) {
	m, err := core.New(newAdapterTestDB(t), core.Options{StrictHierarchy: true, Logger: coreLogger{}})
	require.NoError(t, err)
	require.NoError(t, m.Migrate())
	setManager(m)
	t.Cleanup(func() { setManager(nil) })

	require.NoError(t, m.AddLot(core.LotSpec{LotName: "root", Owner: "https://fed", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: "/"}}, MPA: core.MPA{DedicatedBytes: 1000, OpportunisticBytes: -1, MaxNumObjects: -1}}, ""))
	hour := time.Hour.Milliseconds()
	g1Exp := time.Now().UnixMilli() + hour/2
	for _, g := range []struct {
		name    string
		c, e, d int64
	}{
		{"g1", g1Exp - hour, g1Exp, g1Exp + 24*hour},
		{"g2", g1Exp, g1Exp + 24*hour, g1Exp + 48*hour},
	} {
		require.NoError(t, m.AddLot(core.LotSpec{LotName: g.name, Owner: "https://ns", Parents: []string{"root"},
			Renewable: true, Paths: []core.PathSpec{{Path: "/ns", Recursive: true}},
			MPA: core.MPA{DedicatedBytes: 100, OpportunisticBytes: -1, MaxNumObjects: -1,
				CreationTime: g.c, ExpirationTime: g.e, DeletionTime: g.d}}, ""))
	}
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "kid", Owner: "https://ns", Parents: []string{"g1"},
		Paths: []core.PathSpec{{Path: "/ns/kid", Recursive: true}},
		MPA: core.MPA{DedicatedBytes: 10, OpportunisticBytes: -1, MaxNumObjects: -1,
			CreationTime: g1Exp - hour, ExpirationTime: g1Exp + hour, DeletionTime: g1Exp + 2*hour}}, ""))
	require.NoError(t, m.RemoveLot("g2", core.RemoveOptions{}, ""))

	before := testutil.ToFloat64(metrics.LotmanCarryOverFailuresTotal)
	carryOverChildLots(time.Now().Add(2 * time.Hour))
	carryOverChildLots(time.Now().Add(2 * time.Hour))
	require.Equal(t, before+1, testutil.ToFloat64(metrics.LotmanCarryOverFailuresTotal))
}
