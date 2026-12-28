//go:build client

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

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/client_agent"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/param"
)

var (
	getCmd = &cobra.Command{
		Use:   "get {source ...} {destination}",
		Short: "Get a file from a Pelican federation",
		Run:   getMain,
		PreRun: func(cmd *cobra.Command, args []string) {
			commaFlagsListToViperSlice(cmd, map[string]string{"cache": param.Client_PreferredCaches.GetName()})
		},
	}
)

func init() {
	flagSet := getCmd.Flags()
	flagSet.StringP("cache", "c", "", `A comma-separated list of preferred caches to try for the transfer, where a "+" in the list indicates
the client should fallback to discovered caches if all preferred caches fail.`)
	flagSet.StringP("token", "t", "", "Token file to use for transfer")
	flagSet.String("source-token", "", "Token file for the source (overrides --token for reads)")
	flagSet.BoolP("recursive", "r", false, "Recursively download a collection.  Forces methods to only be http to get the freshest collection contents")
	flagSet.Bool("inplace", false, "Write files directly to destination (default: use temporary files)")
	flagSet.Bool("dry-run", false, "Show what would be downloaded without actually downloading")
	flagSet.StringP("cache-list-name", "n", "xroot", "(Deprecated) Cache list to use, currently either xroot or xroots; may be ignored")
	flagSet.Lookup("cache-list-name").Hidden = true
	flagSet.String("caches", "", "A JSON file containing the list of caches")
	flagSet.String("transfer-stats", "", "A path to a file to write transfer statistics to")
	flagSet.String("pack", "", "Package transfer using remote packing functionality (same as '?pack=' query). Options: auto, tar, tar.gz, tar.xz, zip. Default: auto when flag is provided without an explicit value")
	flagSet.Bool("direct", false, "Download directly from an origin, bypassing any caches (same as '?directread' query)")
	flagSet.Bool("async", false, "Run the transfer asynchronously through the client API server and return a job ID")
	flagSet.Bool("wait", false, "When used with --async, wait for the job to complete before returning")
	flagSet.Bool("stage", false, "Bring objects online from archival storage first, and wait for that, where needed")
	flagSet.Duration("stage-lifetime", 0, "With --stage, how long to keep the objects online, such as 48h (default: set by the origin)")
	objectCmd.AddCommand(getCmd)
}

func getMain(cmd *cobra.Command, args []string) {
	ctx := cmd.Context()

	err := config.InitClient()
	if err != nil {
		log.Errorln(err)

		if client.IsRetryable(err) {
			log.Errorln("Errors are retryable")
			os.Exit(11)
		} else {
			os.Exit(1)
		}
	}

	// Check for async mode
	isAsync, _ := cmd.Flags().GetBool("async")
	stage, _ := cmd.Flags().GetBool("stage")
	stageLifetime, _ := cmd.Flags().GetDuration("stage-lifetime")
	switch {
	case stage && isAsync:
		log.Errorln("--stage cannot be used with --async")
		os.Exit(1)
	case stage && cmd.Flags().Changed("pack"):
		log.Errorln("--stage cannot be used with --pack")
		os.Exit(1)
	case !stage && cmd.Flags().Changed("stage-lifetime"), stageLifetime < 0:
		log.Errorln("--stage-lifetime needs --stage, and must not be negative")
		os.Exit(1)
	}
	if isAsync {
		// Validate arguments
		if len(args) < 2 {
			log.Errorln("No Source or Destination\nTry 'pelican object get --help' for more information.")
			os.Exit(1)
		}
		source := args[:len(args)-1]
		dest := args[len(args)-1]

		// Ensure server is running, starting it if necessary
		apiClient, err := ensureClientAgentRunning(cmd.Context(), 5)
		if err != nil {
			log.Errorln("Failed to ensure API server is running:", err)
			log.Errorln("You can manually start it with 'pelican client-api serve --daemonize'")
			os.Exit(1)
		}

		// Get flags for transfer options
		isRecursive, _ := cmd.Flags().GetBool("recursive")
		tokenLocation, _ := cmd.Flags().GetString("token")
		packOption, _ := cmd.Flags().GetString("pack")

		// Get preferred caches
		caches, err := getPreferredCaches()
		if err != nil {
			log.Errorln("Failed to get preferred caches:", err)
			os.Exit(1)
		}

		// Convert caches to strings
		cacheStrings := make([]string, len(caches))
		for i, cache := range caches {
			cacheStrings[i] = cache.String()
		}

		// Build transfer options
		options := client_agent.TransferOptions{
			Token:      tokenLocation,
			Caches:     cacheStrings,
			PackOption: packOption,
		}

		// Create transfers for each source
		transfers := make([]client_agent.TransferRequest, len(source))
		for i, src := range source {
			transfers[i] = client_agent.TransferRequest{
				Operation:   "get",
				Source:      src,
				Destination: dest,
				Recursive:   isRecursive,
			}
		}

		// Warm the wallet (interactively) and open the agent's wallet so the
		// agent can authorize the transfer non-interactively. Skipped when an
		// explicit token file was provided.
		if tokenLocation == "" {
			warmItems := make([]asyncWarmItem, len(source))
			for i, src := range source {
				warmItems[i] = asyncWarmItem{url: src, write: false}
			}
			if err := warmWalletForAsync(ctx, apiClient, warmItems); err != nil {
				log.Errorln("Failed to prepare credentials for async transfer:", err)
				os.Exit(1)
			}
		}

		// Create job
		jobID, err := apiClient.CreateJob(ctx, transfers, options)
		if err != nil {
			log.Errorln("Failed to create job:", err)
			os.Exit(1)
		}

		if outputJSON {
			result := map[string]interface{}{
				"job_id": jobID,
				"status": "created",
			}
			jsonBytes, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				log.Errorln("Failed to marshal JSON:", err)
				os.Exit(1)
			}
			fmt.Println(string(jsonBytes))
		} else {
			fmt.Printf("Job created: %s\n", jobID)
		}

		// Check if we should wait for completion
		shouldWait, _ := cmd.Flags().GetBool("wait")
		if shouldWait {
			if !outputJSON {
				fmt.Println("Waiting for job to complete...")
			}

			// Wait with a reasonable timeout (e.g., 1 hour)
			err := apiClient.WaitForJob(ctx, jobID, 1*time.Hour)
			if err != nil {
				log.Errorln("Error waiting for job:", err)
				os.Exit(1)
			}

			// Get final status
			finalStatus, err := apiClient.GetJobStatus(ctx, jobID)
			if err != nil {
				log.Errorln("Error getting final job status:", err)
				os.Exit(1)
			}

			if outputJSON {
				jsonBytes, err := json.MarshalIndent(finalStatus, "", "  ")
				if err != nil {
					log.Errorln("Failed to marshal JSON:", err)
					os.Exit(1)
				}
				fmt.Println(string(jsonBytes))
			} else {
				fmt.Printf("Job completed successfully\n")
				if finalStatus.Progress != nil {
					fmt.Printf("Transferred: %d bytes\n", finalStatus.Progress.BytesTransferred)
				}
			}
		} else {
			if !outputJSON {
				fmt.Printf("Check status with: pelican job status %s\n", jobID)
			}
		}
		return
	}

	tokenOpts := resolveTokenOptions(cmd)
	inPlace, _ := cmd.Flags().GetBool("inplace")

	if stage {
		// Staging may take hours, so an interrupt calls it off rather than
		// killing the command, which then deletes the stage requests it
		// made before it exits.  A second interrupt kills it.
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		context.AfterFunc(ctx, stop)
	}

	pb := newProgressBar()
	defer pb.shutdown()

	if shouldDisplayProgressBars() {
		pb.launchDisplay(ctx)
	}

	log.Debugln("Len of source:", len(args))
	if len(args) < 2 {
		log.Errorln("No Source or Destination\nTry 'pelican object get --help' for more information.")
		os.Exit(1)
	}
	source := args[:len(args)-1]
	dest := args[len(args)-1]

	// Handle --pack flag by appending the appropriate query parameter to each source URL
	packOption, _ := cmd.Flags().GetString("pack")
	if cmd.Flags().Changed("pack") {
		if packOption == "" {
			packOption = "auto"
		}
		if _, err := client.GetBehavior(packOption); err != nil {
			log.Errorln(err)
			os.Exit(1)
		}
		for i, src := range source {
			newSrc, err := addQueryParam(src, "pack", packOption)
			if err != nil {
				log.Errorln("Failed to process --pack option:", err)
				os.Exit(1)
			}
			source[i] = newSrc
		}
	}

	// Handle --direct flag by appending the directread query parameter to each source URL
	directRead, _ := cmd.Flags().GetBool("direct")
	if directRead {
		for i, src := range source {
			// Check for conflicting prefercached parameter
			u, err := url.Parse(src)
			if err != nil {
				log.Errorln("Failed to parse URL:", err)
				os.Exit(1)
			}
			if u.Query().Has("prefercached") {
				log.Errorln("Cannot use --direct flag with URLs that have '?prefercached' query parameter")
				os.Exit(1)
			}

			if u.RawQuery != "" {
				u.RawQuery += "&directread"
			} else {
				u.RawQuery = "directread"
			}
			source[i] = u.String()
		}
	}

	log.Debugln("Sources:", source)
	log.Debugln("Destination:", dest)

	// Get any configured preferred caches, to be passed along to the client
	// as options.
	caches, err := getPreferredCaches()
	if err != nil {
		log.Errorln("Failed to get preferred caches:", err)
		os.Exit(1)
	}

	if len(source) > 1 {
		if destStat, err := os.Stat(dest); err != nil {
			log.Errorln("Destination does not exist")
			os.Exit(1)
		} else if !destStat.IsDir() {
			log.Errorln("Destination is not a directory")
			os.Exit(1)
		}
	}

	isRecursive, _ := cmd.Flags().GetBool("recursive")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	options := []client.TransferOption{
		client.WithCallback(pb.callback),
		client.WithCaches(caches...),
		client.WithInPlace(inPlace),
		client.WithDryRun(dryRun),
		client.WithRejectCollections(!isRecursive),
	}
	options = append(options, tokenOpts...)

	// One engine and one transfer client for the whole command, with every
	// source submitted as a job.  Built per source instead -- as this was --
	// each object stood up its own engine and so its own empty
	// director-response cache, and a workflow naming a few hundred objects put
	// a few hundred queries through the director to learn one thing about one
	// namespace.  Sharing the engine makes that one query, and sharing the
	// client lets the objects transfer together rather than one at a time.
	//
	// The engine has a context of its own so that a command that stages and
	// then fails can call off what it started and wait for that to end
	// before it exits: that is when jobs given WithStage delete their stage
	// requests.  A command that does not stage exits at once, as it always
	// has.
	engineCtx, cancelEngine := context.WithCancel(ctx)
	defer cancelEngine()
	engine, err := client.NewTransferEngine(engineCtx)
	if err != nil {
		log.Errorln("Failed to create transfer engine:", err)
		os.Exit(1)
	}
	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			if err := engine.Shutdown(); err != nil {
				log.Errorln("Failure when shutting down transfer engine:", err)
			}
		})
	}
	defer shutdown()
	exit := func(code int) {
		if stage {
			cancelEngine()
			shutdown()
		}
		os.Exit(code)
	}

	tc, err := engine.NewClient(options...)
	if err != nil {
		log.Errorln("Failed to create transfer client:", err)
		exit(1)
	}

	// Each source stages its own nearline objects, waiting for them before
	// downloading them, and releases them once its job is done.  The
	// progress the user sees is that of all the sources together.
	var staging *stagingProgress
	if stage {
		staging = &stagingProgress{report: reportStaging}
	}
	finalResults, failedIdx, attemptErr := submitAndDrain(ctx, tc, source,
		func(ctx context.Context, src string) (*client.TransferJob, error) {
			plan, planErr := engine.PlanDownload(ctx, src, dest, isRecursive, options...)
			if planErr != nil {
				return nil, planErr
			}
			var jobOpts []client.TransferOption
			if staging != nil {
				jobOpts = append(jobOpts, client.WithStage(stageLifetime), client.WithStageProgress(staging.reporter()))
			}
			return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, false, plan.Recursive, jobOpts...)
		})

	if stage && ctx.Err() != nil {
		log.Errorln("Interrupted; deleting the stage requests that were made")
		exit(1)
	}

	lastSrc := ""
	if failedIdx >= 0 {
		lastSrc = source[failedIdx]
	}

	// Exit with failure
	if attemptErr != nil {
		// Print the list of errors
		if handleCredentialPasswordError(attemptErr) {
			exit(1)
		}
		errMsg := attemptErr.Error()
		var pe error_codes.PelicanError
		var te *client.TransferErrors
		if errors.As(attemptErr, &te) {
			errMsg = te.UserError()
		}
		if errors.Is(attemptErr, &pe) {
			errMsg = pe.Error()
			log.Errorln("Failure getting " + lastSrc + ": " + errMsg)
			exit(pe.ExitCode())
		} else { // For now, keeping this else here to catch any errors that are not classified PelicanErrors
			log.Errorln("Failure getting " + lastSrc + ": " + errMsg)
			if client.ShouldRetry(attemptErr) {
				log.Errorln("Errors are retryable")
				exit(11)
			}
			exit(1)
		}
	}

	// No failures so we can write the transfer stats
	transferStatsFile, _ := cmd.Flags().GetString("transfer-stats")
	if transferStatsFile != "" {
		transferStats, err := json.MarshalIndent(finalResults, "", "  ")
		if err != nil {
			log.Errorln("Failed to marshal transfer results:", err)
		}
		err = os.WriteFile(transferStatsFile, transferStats, 0644)
		if err != nil {
			log.Errorln("Failed to write transfer stats to file:", err)
		}
	}
}

// stagingProgress sums the staging progress of a command's jobs, each of which
// stages its own sources, and reports the sum when it changes.
type stagingProgress struct {
	report func(client.StageProgress)

	mu   sync.Mutex
	each []client.StageProgress
	last client.StageProgress
}

// reporter returns what reports the progress of one more job.
func (s *stagingProgress) reporter() func(client.StageProgress) {
	s.mu.Lock()
	i := len(s.each)
	s.each = append(s.each, client.StageProgress{})
	s.mu.Unlock()
	return func(p client.StageProgress) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.each[i] = p
		var sum client.StageProgress
		for _, e := range s.each {
			sum.Total += e.Total
			sum.Online += e.Online
			sum.Failed += e.Failed
			sum.Cancelled += e.Cancelled
		}
		if sum != s.last {
			s.last = sum
			s.report(sum)
		}
	}
}

// addQueryParam appends or updates a query parameter on the provided URL string.
func addQueryParam(rawURL string, key string, value string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if value == "" {
		// Valueless flag parameter: append without "=" so the URL
		// reads "?directread" instead of "?directread=".
		if u.RawQuery != "" {
			u.RawQuery += "&" + url.QueryEscape(key)
		} else {
			u.RawQuery = url.QueryEscape(key)
		}
	} else {
		q := u.Query()
		q.Set(key, value)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}
