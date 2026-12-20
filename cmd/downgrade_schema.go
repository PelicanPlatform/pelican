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
	"fmt"
	"io"

	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/utils"
)

// The commands here take a stopped server's database back to the schema
// version an older Pelican can open.  They are run by hand, from the newer
// version; see local_cache.DowngradeSchema.

func init() {
	cacheCmd.AddCommand(newCacheDowngradeSchemaCmd())
}

func newCacheDowngradeSchemaCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "downgrade-schema --to <version>",
		Short: "Prepare the cache's database for an older version of Pelican",
		Long: `Take the cache's database back to an older schema version, so that an older
version of Pelican can open it.

An older version refuses to start on a database that a newer one has used, and
names the schema version it supports. To go back to it, stop the cache, run this
command with the NEWER version of Pelican, and then start the older one. Schema
version 2 is the only one this command can go back to; Pelican 26.0 supports
only version 1.

Cached objects stay cached. Objects that were only partly copied back from a
cold tiering target are on that target again, as they were before they were
read. Copies that cold targets kept of objects now on local storage are no
longer used; they stay on the targets until the older version deletes them.
Nothing on a tiering target is touched, and the targets do not need to be
reachable.

The older version refuses to start while an entry of Cache.TieringTargets has
"Cold: true". Remove that line, and the older version uses the target as an
ordinary tiering target: it moves complete objects there, including those
already cached, and redirects clients to them. If you do not want that, remove
the whole entry instead; the objects that were on that target are then fetched
again from the origin.

The command can be run again if it is interrupted. A database that is already
at the requested version is left as it is.

The cache directory is derived from Cache.StorageLocation configuration.

Example:
  pelican-server cache downgrade-schema --to 2`,
		Args:         cobra.NoArgs,
		RunE:         runCacheDowngradeSchema,
		SilenceUsage: true,
	}
	cmd.Flags().String("cache-dir", "", "Override cache directory (default: from config)")
	addDowngradeToFlag(cmd)
	return cmd
}

func newPStoreDowngradeSchemaCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "downgrade-schema --to <version>",
		Short: "Prepare the store for an older version of Pelican",
		Long: `Take the store's database back to an older schema version, so that an older
version of Pelican can open it.

An older version refuses to start on a store that a newer one has used, and
names the schema version it supports. To go back to it, stop the origin, run this
command with the NEWER version of Pelican, and then start the older one. Schema
version 2 is the only one this command can go back to; Pelican 26.0 supports
only version 1.

Only the recorded version changes. Every object in the store stays as it is.

An older version also refuses to restore a metadata backup that a newer one
took. Restore it with the newer version, and then run this command on the
restored store.

Example:
  pelican-server origin pstore downgrade-schema --to 2`,
		Args:         cobra.NoArgs,
		RunE:         runPStoreDowngradeSchema,
		SilenceUsage: true,
	}
	addDowngradeToFlag(cmd)
	return cmd
}

// addDowngradeToFlag adds --to, the schema version to go back to, which has no
// default: the operator says where they are going.
func addDowngradeToFlag(cmd *cobra.Command) {
	cmd.Flags().Uint32("to", 0, "Schema version to go back to (only 2 is supported)")
	if err := cmd.MarkFlagRequired("to"); err != nil {
		panic(err) // the flag was just defined
	}
}

func runCacheDowngradeSchema(cmd *cobra.Command, _ []string) error {
	// Needed even with --cache-dir: the database is encrypted under the
	// cache's issuer keys.
	if err := initIntrospectConfig(); err != nil {
		return err
	}
	override, err := cmd.Flags().GetString("cache-dir")
	if err != nil {
		return err
	}
	cacheDir, err := resolveCacheDir(override)
	if err != nil {
		return err
	}
	return downgradeSchema(cmd, cacheDir, local_cache.StoreModeCache)
}

func runPStoreDowngradeSchema(cmd *cobra.Command, _ []string) error {
	location, err := pstoreLocationForCLI(cmd)
	if err != nil {
		return err
	}
	return downgradeSchema(cmd, location, local_cache.StoreModePStore)
}

// downgradeSchema downgrades the database under dir and says what it did.
func downgradeSchema(cmd *cobra.Command, dir string, mode local_cache.StoreMode) error {
	to, err := cmd.Flags().GetUint32("to")
	if err != nil {
		return err
	}
	result, err := local_cache.DowngradeSchema(cmd.Context(), dir, mode, local_cache.SchemaVersion(to))
	if err != nil {
		return errors.Wrap(err, "failed to downgrade the database")
	}
	printSchemaDowngrade(cmd.OutOrStdout(), dir, mode, local_cache.SchemaVersion(to), result)
	return nil
}

func printSchemaDowngrade(w io.Writer, dir string, mode local_cache.StoreMode, to local_cache.SchemaVersion, result *local_cache.SchemaDowngrade) {
	switch {
	case !result.Versioned:
		fmt.Fprintf(w, "The database at %s records no schema version, so it needs no downgrade. Nothing was changed.\n", dir)
		return
	case !result.Changed:
		fmt.Fprintf(w, "The database at %s is already at schema version %d. Nothing was changed.\n", dir, result.Found)
		return
	}
	fmt.Fprintf(w, "The database at %s was downgraded from schema version %d to %d.\n", dir, result.Found, to)
	if mode != local_cache.StoreModeCache {
		return
	}
	fmt.Fprintf(w, "  Objects moved back to their cold tiering target, being only partly local: %d\n", result.ObjectsMovedBack)
	fmt.Fprintf(w, "  Objects that stay on local storage without their copy on a cold target:  %d\n", result.CopiesForgotten)
	if result.CopiesForgotten > 0 {
		fmt.Fprintf(w, "    Those copies stay on the targets, unused, until the older version deletes them: %s\n",
			utils.HumanBytes(result.ForgottenBytes))
	}
	if result.ObjectsRemoved > 0 {
		fmt.Fprintf(w, "  Objects removed because their cold tiering target is unknown:           %d\n", result.ObjectsRemoved)
	}
	if n := len(result.FilesLeft); n > 0 {
		fmt.Fprintf(w, "  Local files that could not be deleted:                                   %d\n", n)
		for _, path := range result.FilesLeft {
			fmt.Fprintf(w, "    %s\n", path)
		}
		fmt.Fprintln(w, "  The cache deletes these itself once it can.")
	}
	fmt.Fprintf(w, `
The older version of Pelican refuses to start while an entry of %[1]s
has "Cold: true". Before you start it, change each such entry in one of two ways:
  - Remove "Cold: true". The older version then uses the target as an ordinary
    tiering target: it moves complete objects there, including those already
    cached, and redirects clients to them.
  - Remove the whole entry. The objects that were on that target are then
    fetched again from the origin.
`, param.Cache_TieringTargets.GetName())
}
