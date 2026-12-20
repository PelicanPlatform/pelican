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

// File storage_plugin.go implements `pelican-server storage-plugin`, the
// storage plugins built into Pelican.  An origin runs one by naming it in
// Origin.StoragePluginCommand.

package main

import (
	"context"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/storage_plugin/script_archive"
)

func init() {
	rootCmd.AddCommand(newStoragePluginCmd())
}

func newStoragePluginCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "storage-plugin",
		Short: "Run a storage plugin built into Pelican",
		Long: `Run a storage plugin built into Pelican.

An origin with Origin.StorageType set to "plugin" starts the command in
Origin.StoragePluginCommand and serves its exports from it; name one of
these commands there.`,
		SilenceUsage: true,
	}
	cmd.AddCommand(newScriptArchiveCmd())
	return cmd
}

func newScriptArchiveCmd() *cobra.Command {
	var configFile, socket string
	cmd := &cobra.Command{
		Use:   "script-archive --config <file>",
		Short: "Serve an archive driven by site scripts",
		Long: `Serve an archive driven by site scripts.

The plugin keeps recently written and recalled objects in an online
directory and runs the site's Archive, Recall and Remove scripts to move
them to and from the archive.  Its configuration file, given with --config,
is its own YAML file, not a Pelican configuration file.

Run by an origin (Origin.StoragePluginCommand), it serves the socket the
origin passes it.  Run by something else, give it --socket and point the
origin's Origin.StoragePluginSocket at the same path.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configFile == "" {
				return errors.New("--config is required")
			}
			// The plugin reads no Pelican configuration, so nothing
			// else applies --debug to its log.
			if debug, _ := cmd.Flags().GetBool("debug"); debug {
				log.SetLevel(log.DebugLevel)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runScriptArchive(ctx, configFile, socket)
		},
	}
	// This --config replaces the Pelican configuration file flag: the
	// plugin reads no Pelican configuration.
	cmd.Flags().StringVar(&configFile, "config", "", "the plugin's YAML configuration file (required)")
	cmd.Flags().StringVar(&socket, "socket", "", "Unix socket to listen on; default: the socket the origin passes")
	return cmd
}

func runScriptArchive(ctx context.Context, configFile, socket string) error {
	cfg, err := script_archive.LoadConfig(configFile)
	if err != nil {
		return err
	}
	p, err := script_archive.New(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.Start(ctx)
	// Runs first: no script outlives the plugin.  An origin waits longer
	// for its plugin to exit than this takes.
	defer p.Stop()
	if socket == "" {
		return storage_plugin.Serve(ctx, p)
	}
	// A previous run's socket file would make Listen fail.
	if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(socket)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return errors.Wrapf(err, "listening on %s", socket)
	}
	return storage_plugin.ServeListener(ctx, l, p)
}
