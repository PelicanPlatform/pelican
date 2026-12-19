//go:build server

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

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/pstore"
)

// runDowngradeCmd runs one of the downgrade-schema commands and returns what it
// printed.
func runDowngradeCmd(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}

// TestCacheDowngradeSchemaCommand runs the command against a cache's database:
// while it is in use, once it is free, and again when there is nothing left to
// do.
func TestCacheDowngradeSchemaCommand(t *testing.T) {
	local_cache.InitIssuerKeyForTests(t)
	done := introspectConfigDone
	introspectConfigDone = true
	t.Cleanup(func() { introspectConfigDone = done })

	dir := t.TempDir()
	db, err := local_cache.NewCacheDB(t.Context(), dir)
	require.NoError(t, err)
	require.NoError(t, db.EnsureStoreMode(local_cache.StoreModeCache))
	run := func(args ...string) (string, error) {
		return runDowngradeCmd(t, newCacheDowngradeSchemaCmd(), append(args, "--cache-dir", dir)...)
	}

	_, err = run("--to", "2")
	require.ErrorContains(t, err, "the server is still running; stop it")
	require.NoError(t, db.Close())

	_, err = run()
	require.ErrorContains(t, err, `required flag(s) "to" not set`)
	_, err = run("--to", "1")
	require.ErrorContains(t, err, "can only downgrade a database to schema version 2")

	out, err := run("--to", "2")
	require.NoError(t, err)
	assert.Contains(t, out, "was downgraded from schema version 3 to 2")
	assert.Contains(t, out, `refuses to start while an entry of Cache.TieringTargets
has "Cold: true"`)

	out, err = run("--to", "2")
	require.NoError(t, err)
	assert.Contains(t, out, "is already at schema version 2. Nothing was changed.")
}

// TestPStoreDowngradeSchemaCommand runs the command against a pstore, which
// must come through with its objects in place.
func TestPStoreDowngradeSchemaCommand(t *testing.T) {
	t.Cleanup(config.ResetConfig)
	local_cache.InitIssuerKeyForTests(t)
	dir := t.TempDir()
	const content = "kept across the downgrade"

	// withStore opens the store for the length of use.
	withStore := func(use func(store *pstore.Store)) {
		ctx, cancel := context.WithCancel(t.Context())
		egrp, egrpCtx := errgroup.WithContext(ctx)
		store, err := pstore.Open(egrpCtx, egrp, pstore.Config{BaseDir: dir})
		require.NoError(t, err)
		use(store)
		require.NoError(t, store.Close())
		cancel()
		if err := egrp.Wait(); err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	}
	withStore(func(store *pstore.Store) {
		require.NoError(t, store.MkdirAll("/data"))
		w, err := store.Create("/data/object")
		require.NoError(t, err)
		_, err = io.WriteString(w, content)
		require.NoError(t, err)
		require.NoError(t, w.Close())
	})

	cmd := newPStoreDowngradeSchemaCmd()
	cmd.Flags().String("location", "", "") // a persistent flag of the parent
	out, err := runDowngradeCmd(t, cmd, "--to", "2", "--location", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "was downgraded from schema version 3 to 2")
	assert.NotContains(t, out, "Cold", "a pstore has no tiering targets")

	withStore(func(store *pstore.Store) {
		got, err := store.ReadAll("/data/object")
		require.NoError(t, err)
		assert.Equal(t, content, string(got))
	})
}

// TestPrintSchemaDowngrade checks the summary of a cache's downgrade that had
// something to do.
func TestPrintSchemaDowngrade(t *testing.T) {
	var out bytes.Buffer
	printSchemaDowngrade(&out, "/cache", local_cache.StoreModeCache, 2, &local_cache.SchemaDowngrade{
		Found: 3, Versioned: true, Changed: true,
		CopiesForgotten: 2, ForgottenBytes: 3 << 30, ObjectsMovedBack: 1,
	})
	text := out.String()
	assert.Contains(t, text, "moved back to their cold tiering target, being only partly local: 1")
	assert.Contains(t, text, "without their copy on a cold target:  2")
	assert.Contains(t, text, "until the older version deletes them: 3.0 GiB")
	assert.NotContains(t, text, "removed", "nothing was removed")
	assert.Contains(t, text, "Remove the whole entry.")
}
