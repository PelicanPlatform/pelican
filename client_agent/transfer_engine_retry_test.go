//go:build !windows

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

package client_agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// TestTransferEngineRetriesAfterFailure verifies that a manager whose first
// transfer ran before the client was initialized builds its engine once the
// client is ready, rather than failing every transfer until it restarts.
func TestTransferEngineRetriesAfterFailure(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	ctx, cancel := context.WithCancel(context.Background())
	tm := NewTransferManager(ctx, 1, nil)
	t.Cleanup(func() {
		cancel()
		tm.shutdownEngine()
	})

	_, err := tm.transferEngine()
	require.Error(t, err, "no engine before the client is initialized")

	test_utils.InitClient(t, nil)
	require.True(t, config.IsClientInitialized())
	te, err := tm.transferEngine()
	require.NoError(t, err)
	assert.NotNil(t, te)
}
