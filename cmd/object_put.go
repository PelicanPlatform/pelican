//go:build client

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
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/client_agent"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
)

var (
	putCmd = &cobra.Command{
		Use:   "put {source ...} {destination}",
		Short: "Send a file to a Pelican federation",
		Run:   putMain,
	}
)

// putMainBindPFlags binds all pflags for putMain
func putMainBindPFlags(flagSet *pflag.FlagSet) {
	// Since `--checksum-algorithm` has a client-side config parameter in `pelican.yaml`,
	// we will need to bind that config param to this pflag
	err := viper.BindPFlag(param.Client_DefaultChecksumAlgo.GetName(), flagSet.Lookup("checksum-algorithm"))
	if err != nil {
		panic(err)
	}
}

func init() {
	flagSet := putCmd.Flags()
	flagSet.StringP("token", "t", "", "Token file to use for transfer")
	flagSet.String("dest-token", "", "Token file for the destination (overrides --token for writes)")
	flagSet.BoolP("recursive", "r", false, "Recursively upload a collection.  Forces methods to only be http to get the freshest collection contents")
	flagSet.Bool("dry-run", false, "Show what would be uploaded without actually uploading")
	flagSet.Bool("skip-existing", false, "Skip, rather than fail, the upload of any object that already exists at the destination (same as the '?skipexisting' query). The existing object is not compared against the local one. With --async, skipped objects are not reported")
	flagSet.String("checksum-algorithm", "",
		fmt.Sprintf("Checksum algorithm to use for upload and validation. Available algorithms are: %s",
			strings.Join(client.KnownChecksumTypesAsHttpDigest(), ", ")))
	flagSet.Bool("require-checksum", false, "Require the server to return a checksum for the uploaded file (uses crc32c algorithm if no specific algorithm is specified)")
	flagSet.String("checksums", "", "Verify files against a checksums manifest. The format is ALGORITHM:FILENAME")
	flagSet.String("transfer-stats", "", "File to write transfer stats to")
	flagSet.String("pack", "", "Package transfer using remote packing functionality (same as '?pack=' query). Options: auto, tar, tar.gz, tar.xz, zip. Default: auto when flag is provided without an explicit value")
	flagSet.Bool("async", false, "Run the transfer asynchronously through the client API server and return a job ID")
	flagSet.Bool("wait", false, "When used with --async, wait for the job to complete before returning")
	flagSet.String("metadata-file", "", "Path to a JSON file whose top-level keys are forwarded to the origin's metadata-publish endpoint via the X-Pelican-Object-Metadata header. Values must be string, number, or boolean. The keys 'path', 'size', 'etag', and 'created_at' are reserved and will be rejected.")
	flagSet.String("metadata-body", "", "Path to a file holding an opaque metadata blob (e.g. an XML manifest). When supplied, the upload PUT is sent as multipart/form-data and the blob is forwarded to the origin's metadata-publish endpoint byte-for-byte. May be used alongside --metadata-file.")
	flagSet.String("metadata-content-type", "", "Override the Content-Type of the metadata blob supplied via --metadata-body. Defaults to a value sniffed from the file extension (.xml ⇒ application/xml, .json ⇒ application/json, .yaml/.yml ⇒ application/yaml, .txt ⇒ text/plain, .csv ⇒ text/csv, otherwise application/octet-stream).")
	objectCmd.AddCommand(putCmd)
	putMainBindPFlags(flagSet)
}

type manifestEntry struct {
	checksum string
	filePath string
}

func parseManifest(filePath string) ([]manifestEntry, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var entries []manifestEntry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return nil, errors.Errorf("invalid manifest line format: %s", line)
		}
		entries = append(entries, manifestEntry{checksum: parts[0], filePath: parts[1]})
	}

	return entries, scanner.Err()
}

func verifyFileChecksum(filePath, expectedChecksum string, alg client.ChecksumType) error {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	var h hash.Hash
	switch alg {
	case client.AlgMD5:
		h = md5.New()
	case client.AlgSHA1:
		h = sha1.New()
	case client.AlgCRC32:
		h = crc32.NewIEEE()
	case client.AlgCRC32C:
		crc32cTable := crc32.MakeTable(crc32.Castagnoli)
		h = crc32.New(crc32cTable)
	default:
		return errors.Errorf("unsupported checksum algorithm: %v", alg)
	}

	if _, err := io.Copy(h, file); err != nil {
		return err
	}

	computedChecksum := hex.EncodeToString(h.Sum(nil))

	if !strings.EqualFold(computedChecksum, expectedChecksum) {
		return errors.Errorf("checksum mismatch: expected %s, got %s", expectedChecksum, computedChecksum)
	}

	return nil
}

// inferRemoteObjectName joins the base name of a local source onto a remote
// collection URL, producing the per-source destination used by rows P3, P8,
// and P9 of docs/object-transfer-semantics.md.
func inferRemoteObjectName(destURL *url.URL, localSource string) (string, error) {
	return joinInferredObjectName(destURL, filepath.Base(localSource), localSource)
}

// joinInferredObjectName joins an already-extracted object name onto a remote
// collection URL.  `object copy` infers names from remote sources too, where
// the base name comes off a URL path rather than a filesystem path, so the
// join and its guard live apart from the extraction.
//
// The base name is validated rather than trusted.  path.Join cleans its
// result, so a source named "/data/tree/.." would otherwise resolve to the
// parent of the collection the caller asked for and upload there without
// saying so.  Refusing is the only safe answer: there is no object name to
// infer, and the caller has to name the destination object explicitly.
func joinInferredObjectName(destURL *url.URL, name, source string) (string, error) {
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) ||
		strings.ContainsAny(name, `/\`) {
		return "", errors.Errorf("cannot infer a remote object name from source %q; "+
			"name the destination object explicitly", source)
	}

	inferred := *destURL
	inferred.Path = path.Join(destURL.Path, name)
	// Path no longer matches the escaped form parsed out of the original
	// string, so the stale RawPath has to go or String() would emit it.
	inferred.RawPath = ""
	return inferred.String(), nil
}

// withSkipExistingQuery adds the `skipexisting` query to a destination URL
// that does not already carry it.
func withSkipExistingQuery(dest string) (string, error) {
	destURL, err := url.Parse(dest)
	if err != nil {
		return "", err
	}
	if _, exists := destURL.Query()[pelican_url.QuerySkipExisting]; exists {
		return dest, nil
	}
	if destURL.RawQuery != "" {
		destURL.RawQuery += "&"
	}
	destURL.RawQuery += pelican_url.QuerySkipExisting
	return destURL.String(), nil
}

// countSkipped reports how many of the transfer results were uploads skipped
// because the object already exists, and how many results there were.
func countSkipped(results [][]client.TransferResults) (skipped, total int) {
	for _, perSource := range results {
		for _, result := range perSource {
			total++
			if result.Skipped {
				skipped++
			}
		}
	}
	return
}

// getChecksumOptions add checksum options if requested
func getChecksumOptions(requireChecksum bool) ([]client.TransferOption, error) {
	options := make([]client.TransferOption, 0, 10)
	checksumAlgorithm := param.Client_DefaultChecksumAlgo.GetString()
	if requireChecksum || checksumAlgorithm != "" {
		options = append(options, client.WithRequireChecksum())
	}
	if checksumAlgorithm != "" {
		checksumType := client.ChecksumFromHttpDigest(checksumAlgorithm)
		if checksumType == client.AlgUnknown {
			return nil, errors.Errorf("Unknown checksum algorithm: %q. Valid algorithms are: %s", checksumAlgorithm,
				strings.Join(client.KnownChecksumTypesAsHttpDigest(), ", "))
		}
		options = append(options, client.WithRequestChecksums([]client.ChecksumType{checksumType}))
	}
	return options, nil
}

func putMain(cmd *cobra.Command, args []string) {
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
	if isAsync {
		// The async path builds client_agent.TransferOptions, which carries
		// no metadata fields, so the metadata-publish flags would be silently
		// dropped. Fail loudly instead (mirrors the --metadata-content-type
		// guard on the synchronous path).
		for _, f := range []string{"metadata-file", "metadata-body", "metadata-content-type"} {
			if v, _ := cmd.Flags().GetString(f); v != "" {
				log.Errorf("--%s is not yet supported with --async", f)
				os.Exit(1)
			}
		}
		// Validate arguments
		if len(args) < 2 {
			log.Errorln("No Source or Destination")
			if err := cmd.Help(); err != nil {
				log.Errorln("Failed to print out help:", err)
			}
			os.Exit(1)
		}
		source := args[:len(args)-1]
		dest := args[len(args)-1]
		// The agent builds its jobs from the destination URL, so the flag travels as the query
		if skipExisting, _ := cmd.Flags().GetBool("skip-existing"); skipExisting {
			dest, err = withSkipExistingQuery(dest)
			if err != nil {
				log.Errorln("Failed to apply --skip-existing to the destination:", err)
				os.Exit(1)
			}
			fmt.Fprintln(os.Stderr, "Note: with --async, objects skipped because they already exist are not reported")
		}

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

		// Build transfer options
		options := client_agent.TransferOptions{
			Token:      tokenLocation,
			PackOption: packOption,
		}

		// Create transfers for each source
		transfers := make([]client_agent.TransferRequest, len(source))
		for i, src := range source {
			transfers[i] = client_agent.TransferRequest{
				Operation:   "put",
				Source:      src,
				Destination: dest,
				Recursive:   isRecursive,
			}
		}

		// Warm the wallet (interactively) and open the agent's wallet so the
		// agent can authorize the upload non-interactively. Skipped when an
		// explicit token file was provided.
		if tokenLocation == "" {
			if err := warmWalletForAsync(ctx, apiClient, []asyncWarmItem{{url: dest, write: true}}); err != nil {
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

	var options []client.TransferOption

	// Set the progress bars to the command line option
	tokenOpts := resolveTokenOptions(cmd)

	// Get checksum algorithm if required
	requireChecksum, _ := cmd.Flags().GetBool("require-checksum")
	checksumOptions, err := getChecksumOptions(requireChecksum)
	if err != nil {
		log.Errorln(err)
		os.Exit(1)
	}
	options = append(options, checksumOptions...)

	pb := newProgressBar()
	defer pb.shutdown()

	if shouldDisplayProgressBars() {
		pb.launchDisplay(ctx)
	}

	if len(args) < 2 {
		log.Errorln("No Source or Destination")
		if err := cmd.Help(); err != nil {
			log.Errorln("Failed to print out help:", err)
		}
		os.Exit(1)
	}
	source := args[:len(args)-1]
	dest := args[len(args)-1]

	// Handle --pack flag by appending the appropriate query parameter to the destination URL
	packOption, _ := cmd.Flags().GetString("pack")
	if cmd.Flags().Changed("pack") {
		if packOption == "" {
			packOption = "auto"
		}
		if _, err := client.GetBehavior(packOption); err != nil {
			log.Errorln(err)
			os.Exit(1)
		}
		var err error
		dest, err = addQueryParam(dest, "pack", packOption)
		if err != nil {
			log.Errorln("Failed to process --pack option:", err)
			os.Exit(1)
		}
	}

	checksumsFile, _ := cmd.Flags().GetString("checksums")
	if checksumsFile != "" {
		parts := strings.SplitN(checksumsFile, ":", 2)
		if len(parts) != 2 {
			log.Errorln("invalid format for --checksums. Expected ALGORITHM:FILENAME")
			os.Exit(1)
		}
		algName, manifestPath := parts[0], parts[1]
		checksumType := client.ChecksumFromHttpDigest(algName)
		if checksumType == client.AlgUnknown {
			log.Errorln("Unknown checksum algorithm:", algName)
			var validAlgorithms []string
			for _, alg := range client.KnownChecksumTypes() {
				validAlgorithms = append(validAlgorithms, client.HttpDigestFromChecksum(alg))
			}
			log.Errorln("Valid algorithms are:", strings.Join(validAlgorithms, ", "))
			os.Exit(1)
		}
		log.Debugln("Parsing manifest file:", manifestPath)
		manifestEntries, err := parseManifest(manifestPath)
		if err != nil {
			log.Errorf("failed to parse manifest file %s: %v", manifestPath, err)
			os.Exit(1)
		}

		manifestMap := make(map[string]string)
		for _, entry := range manifestEntries {
			manifestMap[entry.filePath] = entry.checksum
		}

		for _, src := range source {
			expectedChecksum, ok := manifestMap[src]
			if !ok {
				log.Errorf("source file %s not found in checksums manifest", src)
				os.Exit(1)
			}
			if err := verifyFileChecksum(src, expectedChecksum, checksumType); err != nil {
				log.Errorf("checksum validation failed for %s: %v", src, err)
				os.Exit(1)
			}
			log.Infof("Checksum verified for %s", src)
		}
	}

	log.Debugln("Sources:", source)
	log.Debugln("Destination:", dest)

	// Optional uploader-supplied metadata file. The option lazily
	// loads + validates the file inside NewTransferJob's option-
	// apply pass, so any malformed JSON / reserved-key violation
	// surfaces as an error from DoPut before any network I/O.
	if metadataFile, _ := cmd.Flags().GetString("metadata-file"); metadataFile != "" {
		options = append(options, client.WithObjectMetadataFile(metadataFile))
	}

	// Optional opaque-blob metadata (multipart upload). The
	// extension-sniff happens inside WithObjectMetadataBlobFile;
	// an explicit --metadata-content-type wins via the last-write
	// semantics of the option-apply pass below.
	if metadataBody, _ := cmd.Flags().GetString("metadata-body"); metadataBody != "" {
		options = append(options, client.WithObjectMetadataBlobFile(metadataBody))
		if ct, _ := cmd.Flags().GetString("metadata-content-type"); ct != "" {
			options = append(options, client.WithObjectMetadataContentType(ct))
		}
	} else if ct, _ := cmd.Flags().GetString("metadata-content-type"); ct != "" {
		log.Errorln("--metadata-content-type was supplied without --metadata-body; nothing to override")
		os.Exit(1)
	}

	var result error
	lastSrc := ""

	dryRun, _ := cmd.Flags().GetBool("dry-run")
	options = append(options, client.WithCallback(pb.callback), client.WithDryRun(dryRun))
	if skipExisting, _ := cmd.Flags().GetBool("skip-existing"); skipExisting {
		options = append(options, client.WithSkipExisting(true))
	}
	options = append(options, tokenOpts...)

	var finalResults [][]client.TransferResults

	isRecursive, _ := cmd.Flags().GetBool("recursive")
	multipleObjects := len(source) > 1

	// client.DoPut also enables recursion from a `?recursive` query
	// parameter, so the destination has to be consulted for it here as well.
	// A recursive upload requested that way must not take the
	// filename-inference branch below, or the tree would land nested under
	// basename(src) instead of flat under the collection (row P6 of
	// docs/object-transfer-semantics.md).
	destURL, destParseErr := url.Parse(dest)
	packRequested := false
	if destParseErr == nil {
		destQuery := destURL.Query()
		if _, exists := destQuery[pelican_url.QueryRecursive]; exists {
			isRecursive = true
		}
		packRequested = destQuery.Get(pelican_url.QueryPack) != ""
	}

	// Object-name inference is off the table entirely for a recursive upload
	// (P6 lays entries flat), for an archive request (`--pack` names the
	// archive from the source), and for a destination that would not parse
	// (DoPut reports that error).
	canInferNames := !isRecursive && !packRequested && destParseErr == nil

	// Pre-flight the destination once, outside the source loop, to learn
	// whether it names an existing collection.  Several sources mean the
	// destination has to be a container no matter what the stat says or
	// whether it ran at all, so that is the starting point (row P9) -- which
	// also keeps `--dry-run`, where the stat is skipped so nothing touches
	// the network, printing the paths a real run would use.
	//
	// A stat failure is soft (row P10): uploads legitimately succeed against
	// namespaces where the stat cannot -- a write-only token, no `listings`
	// capability, a transient collections-endpoint outage -- so the
	// destination is used as given and DoPut makes the real decision.
	destIsDir := canInferNames && multipleObjects

	// One engine for the whole command, not one per source.  The engine is
	// what remembers the director's answer about the destination namespace;
	// built per source instead, every object would re-ask for a response the
	// previous one had already been given.  It is built before the pre-flight
	// stat below so that stat's answer is the one the uploads reuse.
	engine, err := client.NewTransferEngine(ctx)
	if err != nil {
		log.Errorln("Failed to create transfer engine:", err)
		os.Exit(1)
	}
	defer func() {
		if err := engine.Shutdown(); err != nil {
			log.Errorln("Failure when shutting down transfer engine:", err)
		}
	}()

	if canInferNames && !dryRun {
		// The pre-flight is a convenience: it must never block a scripted
		// upload on an interactive token acquisition, and it has to be
		// told this is a write destination so that --dest-token applies
		// and the Director hands back origins rather than caches.
		statOptions := make([]client.TransferOption, 0, len(options)+2)
		statOptions = append(statOptions, options...)
		statOptions = append(statOptions,
			client.WithStatUploadDestination(true),
			client.WithAcquireToken(false))

		statInfo, statErr := engine.Stat(ctx, dest, statOptions...)
		if statErr != nil {
			if !errors.Is(statErr, client.ErrObjectNotFound) {
				log.Debugf("Stat of destination %q failed (%v); using the destination as given", dest, statErr)
			}
		} else if statInfo != nil {
			// A successful stat is authoritative in both directions: a
			// collection takes the container reading, and anything else
			// takes the literal one even when several sources were named.
			destIsDir = statInfo.IsCollection
		}
	}

	tc, err := engine.NewClient(options...)
	if err != nil {
		log.Errorln("Failed to create transfer client:", err)
		os.Exit(1)
	}

	var failedIdx int
	finalResults, failedIdx, result = submitAndDrain(ctx, tc, source,
		func(ctx context.Context, src string) (*client.TransferJob, error) {
			actualDest := dest
			if destIsDir {
				inferredDest, inferErr := inferRemoteObjectName(destURL, src)
				if inferErr != nil {
					return nil, errors.Wrap(inferErr, "failed to infer destination object name")
				}
				actualDest = inferredDest
				log.Debugf("Inferred destination for %s: %s", src, actualDest)
			}
			plan, planErr := engine.PlanUpload(ctx, src, actualDest, isRecursive, options...)
			if planErr != nil {
				return nil, planErr
			}
			return tc.NewTransferJob(ctx, plan.RemoteURL, plan.LocalPath, true, plan.Recursive, options...)
		})
	if failedIdx >= 0 {
		lastSrc = source[failedIdx]
	}

	if skipped, total := countSkipped(finalResults); skipped > 0 {
		fmt.Fprintf(os.Stderr, "Skipped %d of %d object(s) because they already exist at the destination; they were not compared with the local files\n", skipped, total)
	}

	// Exit with failure
	if result != nil {
		if handleCredentialPasswordError(result) {
			os.Exit(1)
		}
		// Print the list of errors
		errMsg := result.Error()
		var te *client.TransferErrors
		if errors.As(result, &te) {
			errMsg = te.UserError()
		}
		log.Errorln("Failure putting " + lastSrc + ": " + errMsg)
		if client.ShouldRetry(result) {
			log.Errorln("Errors are retryable")
			os.Exit(11)
		}
		os.Exit(1)
	}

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
