/***************************************************************
 *
 * Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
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

package director

import (
	"context"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/test_utils"
)

// newTestRouter returns an engine set up like gin.Default that also fails t
// when a handler starts a second response. Director handler tests use it in
// place of gin.Default so every test guards against that class of bug.
func newTestRouter(t testing.TB) *gin.Engine {
	r := gin.Default()
	r.Use(test_utils.FailOnSecondResponse(t))
	return r
}

// newTestContext is gin.CreateTestContext for tests that call a handler
// directly: a second response started on the returned context fails t, as does
// one started while serving a request through the returned engine.
func newTestContext(t testing.TB, w http.ResponseWriter) (*gin.Context, *gin.Engine) {
	c, r := gin.CreateTestContext(w)
	r.Use(test_utils.FailOnSecondResponse(t))
	// Running the middleware on c wraps c.Writer. Its ctx.Next also moves c's
	// handler index from -1 to 0, which is harmless here: c has no handlers,
	// and tests call handlers on c directly.
	test_utils.FailOnSecondResponse(t)(c)
	return c, r
}

// initServerForTest wraps config.InitServer and restores the previous log level
// after the test to avoid leaking debug logging into subsequent tests.
func initServerForTest(t *testing.T, ctx context.Context, serverType server_structs.ServerType) error {
	t.Helper()

	originLevel := config.GetEffectiveLogLevel()
	err := config.InitServer(ctx, serverType)
	t.Cleanup(func() {
		config.SetLogging(originLevel)
	})

	return err
}
