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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/pelican_url"
)

var (
	archiveCmd = &cobra.Command{
		Use:   "archive",
		Short: "Bring objects online from archival storage",
		Long: `Bring objects online from archival storage.

An object in archival storage, such as tape or Amazon S3 Glacier, may have to be
staged -- brought online -- before it can be read, which can take hours.  These
commands ask for that and follow its progress.

A request to stage objects is named by the URL that "pelican archive stage"
prints, or by a file written with its --request-file flag.  The file also holds
a secret that allows managing the request without a token, so treat it like one.`,
	}

	archiveStageCmd = &cobra.Command{
		Use:   "stage {object ...}",
		Short: "Ask for objects to be brought online",
		Long: `Ask for objects to be brought online and kept so for a time.

Staging needs a token with the storage.stage scope for every object.`,
		Example: `  # Stage two objects, keep them online for two days, and wait for them
  pelican archive stage --lifetime 48h --wait \
    pelican://example.org/lab/run1.tar pelican://example.org/lab/run2.tar

  # Stage an object, and read it later
  pelican archive stage --request-file run1.json pelican://example.org/lab/run1.tar
  pelican archive status --wait run1.json
  pelican object get pelican://example.org/lab/run1.tar .
  pelican archive release run1.json`,
		Args: cobra.MinimumNArgs(1),
	}

	archiveStatusCmd = &cobra.Command{
		Use:   "status {request ...}",
		Short: "Show the progress of requests to stage objects",
		Args:  cobra.MinimumNArgs(1),
	}

	archiveCancelCmd = &cobra.Command{
		Use:   "cancel {request} [object ...]",
		Short: "Stop staging objects",
		Long: `Stop staging a request's objects: those named, or all of them.

Objects already staged stay online for the rest of their lifetime; use
"pelican archive release" if they are not needed.`,
		Args: cobra.MinimumNArgs(1),
	}

	archiveReleaseCmd = &cobra.Command{
		Use:   "release {request} [object ...]",
		Short: "Say that staged objects are no longer needed online",
		Long: `Say that a request's objects are no longer needed online: those named, or all of
them.  Objects not yet staged are cancelled.`,
		Args: cobra.MinimumNArgs(1),
	}

	archiveUsageCmd = &cobra.Command{
		Use:   "usage {location}",
		Short: "Show how much of your staging quota you are using",
		Long: `Show what your pins cost at the origin that holds a location, on each of its
exports with archival storage: the objects you have staged or are staging, which
count against your quotas, and those not yet admitted against them, which are
waiting for room under a quota or have only just been submitted.`,
		Example: `  pelican archive usage pelican://example.org/lab/archive`,
		Args:    cobra.ExactArgs(1),
	}

	archiveListCmd = &cobra.Command{
		Use:   "list {location}",
		Short: "List your requests to stage objects",
		Long: `List your requests to stage objects at the origin that holds a location, newest
first.  Each is named by a URL that the other archive commands accept.`,
		Example: `  # Requests still under way
  pelican archive list --active pelican://example.org/lab/archive`,
		Args: cobra.ExactArgs(1),
	}

	archiveInfoCmd = &cobra.Command{
		Use:   "info {object ...}",
		Short: "Show whether objects are online",
		Long: `Show where objects' data is: "online" if it can be read now, "nearline" if it must
be staged first, or both if the archive also keeps a copy of an online object.`,
		Args: cobra.MinimumNArgs(1),
	}
)

func init() {
	archiveCmd.CompletionOptions.DisableDefaultCmd = true
	for _, c := range []*cobra.Command{archiveStageCmd, archiveStatusCmd, archiveCancelCmd, archiveReleaseCmd, archiveInfoCmd, archiveUsageCmd, archiveListCmd} {
		c.SilenceUsage = true
		c.Flags().StringP("token", "t", "", "Token file to use")
		archiveCmd.AddCommand(c)
	}
	archiveStageCmd.Flags().Duration("lifetime", 0, "How long to keep the objects online, such as 48h (default: set by the origin)")
	archiveStageCmd.Flags().StringArray("hint", nil, "A hint for the archive, as name=value; may be repeated")
	archiveStageCmd.Flags().Bool("wait", false, "Wait until the objects are online")
	archiveStageCmd.Flags().String("request-file", "", "Write a file that the other archive commands accept as the request")
	archiveStatusCmd.Flags().Bool("wait", false, "Wait until no object is waiting to be staged")

	archiveStageCmd.RunE = runArchive(archiveStageMain)
	archiveStatusCmd.RunE = runArchive(archiveStatusMain)
	archiveCancelCmd.RunE = runArchive(func(ctx context.Context, ac *client.ArchiveClient, _ *cobra.Command, args []string) error {
		return endArchiveFiles(ctx, ac, args, ac.Cancel)
	})
	archiveReleaseCmd.RunE = runArchive(func(ctx context.Context, ac *client.ArchiveClient, _ *cobra.Command, args []string) error {
		return endArchiveFiles(ctx, ac, args, ac.Release)
	})
	archiveInfoCmd.RunE = runArchive(archiveInfoMain)
	archiveListCmd.Flags().Bool("active", false, "List only requests still under way")
	archiveListCmd.Flags().Int("limit", 100, "The most requests to list; 0 lists all")
	archiveUsageCmd.RunE = runArchive(archiveUsageMain)
	archiveListCmd.RunE = runArchive(archiveListMain)
	rootCmd.AddCommand(archiveCmd)
}

// runArchive gives a command a client to work with, and turns its failure into
// the exit code the other client commands would use.
func runArchive(run func(context.Context, *client.ArchiveClient, *cobra.Command, []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		err := func() error {
			if err := config.InitClient(); err != nil {
				return errors.Wrap(err, "failed to initialize the client")
			}
			engine, err := client.NewTransferEngine(cmd.Context())
			if err != nil {
				return errors.Wrap(err, "failed to create the transfer engine")
			}
			defer func() {
				if err := engine.Shutdown(); err != nil {
					log.Errorln("Failure when shutting down transfer engine:", err)
				}
			}()
			ac := engine.NewArchiveClient(resolveTokenOptions(cmd)...)
			defer ac.Close()
			return run(cmd.Context(), ac, cmd, args)
		}()
		if err != nil {
			if handleCredentialPasswordError(err) {
				exitWithFlush(1)
			}
			if client.ShouldRetry(err) {
				log.Errorln(err)
				log.Errorln("Errors are retryable")
				exitWithFlush(11)
			}
		}
		return err
	}
}

// archiveRequestFile is the content of a request file, and the JSON output of
// the stage command.
type archiveRequestFile struct {
	Requests []client.ArchiveRequest `json:"requests"`
}

// loadArchiveRequests reads the requests an argument names.
func loadArchiveRequests(arg string) ([]client.ArchiveRequest, error) {
	if strings.HasPrefix(arg, "https://") {
		return []client.ArchiveRequest{{URL: strings.TrimSuffix(arg, "/")}}, nil
	}
	if strings.HasPrefix(arg, "http://") {
		// The request would be managed with the user's token, in the clear.
		return nil, errors.Errorf("%s is not an https URL", arg)
	}
	contents, err := os.ReadFile(arg)
	if err != nil {
		return nil, errors.Wrapf(err, "%s is neither the URL of a stage request nor a request file", arg)
	}
	var f archiveRequestFile
	if err := json.Unmarshal(contents, &f); err != nil || len(f.Requests) == 0 {
		return nil, errors.Errorf("%s is not a request file", arg)
	}
	return f.Requests, nil
}

// parseHints reads name=value arguments.
func parseHints(args []string) (map[string]string, error) {
	hints := make(map[string]string, len(args))
	for _, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok || name == "" {
			return nil, errors.Errorf("hint %q is not of the form name=value", arg)
		}
		hints[name] = value
	}
	return hints, nil
}

func archiveStageMain(ctx context.Context, ac *client.ArchiveClient, cmd *cobra.Command, args []string) error {
	lifetime, _ := cmd.Flags().GetDuration("lifetime")
	if lifetime < 0 {
		return errors.New("--lifetime must not be negative")
	}
	hintArgs, _ := cmd.Flags().GetStringArray("hint")
	hints, err := parseHints(hintArgs)
	if err != nil {
		return err
	}

	// Open the file before staging, so that a bad path does not lose the
	// request.
	var file *os.File
	if name, _ := cmd.Flags().GetString("request-file"); name != "" {
		if file, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); err != nil {
			return errors.Wrap(err, "failed to create the request file")
		}
	}

	// Some requests may have been made even if there was an error.
	reqs, stageErr := ac.Stage(ctx, args, client.StageOptions{Lifetime: lifetime, Hints: hints})
	if err := reportArchiveRequests(os.Stdout, file, reqs, outputJSON); err != nil {
		return err
	}
	if stageErr != nil {
		return stageErr
	}
	if wait, _ := cmd.Flags().GetBool("wait"); !wait {
		return nil
	}
	statuses, err := ac.FollowAll(ctx, reqs, reportStaging)
	if err != nil {
		return err
	}
	return checkStaged(statuses)
}

// reportArchiveRequests prints the requests made, then writes them to the
// request file, if there is one, and closes it, or removes it if there are
// none.  The requests are printed first so that they are not lost if the file
// cannot be written.
func reportArchiveRequests(out io.Writer, file *os.File, reqs []client.ArchiveRequest, asJSON bool) error {
	if len(reqs) > 0 {
		if asJSON {
			if err := printJSON(out, archiveRequestFile{Requests: reqs}); err != nil {
				return err
			}
		} else {
			for _, r := range reqs {
				fmt.Fprintln(out, r.URL)
			}
		}
	}
	if file == nil {
		return nil
	}
	var writeErr error
	if len(reqs) > 0 {
		writeErr = printJSON(file, archiveRequestFile{Requests: reqs})
	}
	// Windows cannot remove a file that is open.
	closeErr := file.Close()
	if len(reqs) == 0 {
		_ = os.Remove(file.Name())
		return nil
	}
	if writeErr == nil {
		writeErr = closeErr
	}
	return errors.Wrap(writeErr, "failed to write the request file")
}

// reportStaging tells the user how staging is going.
func reportStaging(p client.StageProgress) {
	msg := fmt.Sprintf("Staging: %d of %d online", p.Online, p.Total)
	if p.Failed > 0 {
		msg += fmt.Sprintf(", %d failed", p.Failed)
	}
	if p.Cancelled > 0 {
		msg += fmt.Sprintf(", %d cancelled", p.Cancelled)
	}
	fmt.Fprintln(os.Stderr, time.Now().Format(time.TimeOnly), msg)
}

// checkStaged returns an error unless every file was staged, after saying
// which were not.
func checkStaged(statuses []*archive.StageStatus) error {
	bad := 0
	for _, st := range statuses {
		for _, f := range st.Files {
			if f.State != archive.StateCompleted {
				bad++
				fmt.Fprintf(os.Stderr, "%s: %s\n", f.Path, describeStageFile(f))
			}
		}
	}
	if bad > 0 {
		return errors.Errorf("%d objects were not staged", bad)
	}
	return nil
}

func describeStageFile(f archive.StageFileStatus) string {
	var s string
	switch f.State {
	case archive.StateSubmitted:
		s = "waiting"
	case archive.StateStarted:
		s = "staging"
	case archive.StateCompleted:
		s = "staged"
	default:
		s = strings.ToLower(string(f.State))
	}
	if f.Error != "" {
		s += ": " + f.Error
	}
	return s
}

func archiveStatusMain(ctx context.Context, ac *client.ArchiveClient, cmd *cobra.Command, args []string) error {
	var reqs []client.ArchiveRequest
	for _, arg := range args {
		r, err := loadArchiveRequests(arg)
		if err != nil {
			return err
		}
		reqs = append(reqs, r...)
	}

	wait, _ := cmd.Flags().GetBool("wait")
	var statuses []*archive.StageStatus
	if wait {
		var err error
		if statuses, err = ac.FollowAll(ctx, reqs, reportStaging); err != nil {
			return err
		}
	} else {
		for _, r := range reqs {
			st, err := ac.Status(ctx, r)
			if err != nil {
				return err
			}
			statuses = append(statuses, st)
		}
	}

	if outputJSON {
		if err := printJSON(os.Stdout, statuses); err != nil {
			return err
		}
	} else {
		for _, st := range statuses {
			for _, f := range st.Files {
				fmt.Printf("%s: %s\n", f.Path, describeStageFile(f))
			}
		}
	}
	if wait {
		return checkStaged(statuses)
	}
	return nil
}

// endArchiveFiles cancels or releases the objects of args[0] named in the rest
// of args.
func endArchiveFiles(ctx context.Context, ac *client.ArchiveClient, args []string, end func(context.Context, client.ArchiveRequest, []string) error) error {
	reqs, err := loadArchiveRequests(args[0])
	if err != nil {
		return err
	}
	if len(args) == 1 {
		for _, r := range reqs {
			if err := end(ctx, r, nil); err != nil {
				return err
			}
		}
		return nil
	}

	wanted := map[string]bool{}
	for _, arg := range args[1:] {
		p := arg
		if pelican_url.IsPelicanURL(arg) {
			u, err := pelican_url.Parse(arg, []pelican_url.ParseOption{pelican_url.ShouldDiscover(false)}, nil)
			if err != nil {
				return errors.Wrapf(err, "failed to parse %s", arg)
			}
			p = u.Path
		}
		wanted[p] = true
	}
	// A request file may hold several requests, so find which has what.
	found := make([][]string, len(reqs))
	for i, r := range reqs {
		st, err := ac.Status(ctx, r)
		if err != nil {
			return err
		}
		for _, f := range st.Files {
			if wanted[f.Path] {
				found[i] = append(found[i], f.Path)
				delete(wanted, f.Path)
			}
		}
	}
	for p := range wanted {
		return errors.Errorf("%s is not part of the request", p)
	}
	for i, r := range reqs {
		if len(found[i]) == 0 {
			continue
		}
		if err := end(ctx, r, found[i]); err != nil {
			return err
		}
	}
	return nil
}

func archiveInfoMain(ctx context.Context, ac *client.ArchiveClient, _ *cobra.Command, args []string) error {
	info, err := ac.Info(ctx, args)
	if err != nil {
		return err
	}
	type entry struct {
		Object   string `json:"object"`
		Locality string `json:"locality,omitempty"`
		Error    string `json:"error,omitempty"`
	}
	bad := 0
	entries := make([]entry, len(info))
	for i, o := range info {
		entries[i] = entry{Object: o.Object, Locality: o.Locality.String()}
		if o.Err != nil {
			entries[i].Error = o.Err.Error()
			bad++
		}
	}
	if outputJSON {
		if err := printJSON(os.Stdout, entries); err != nil {
			return err
		}
	} else {
		for _, e := range entries {
			if e.Error != "" {
				fmt.Fprintf(os.Stderr, "%s: %s\n", e.Object, e.Error)
			} else {
				fmt.Printf("%s: %s\n", e.Object, e.Locality)
			}
		}
	}
	if bad > 0 {
		return errors.Errorf("%d objects could not be looked up", bad)
	}
	return nil
}

func archiveUsageMain(ctx context.Context, ac *client.ArchiveClient, _ *cobra.Command, args []string) error {
	u, err := ac.Usage(ctx, args[0])
	if err != nil {
		return err
	}
	if outputJSON {
		return printJSON(os.Stdout, u)
	}
	fmt.Print(describeUsage(u))
	return nil
}

// describeUsage says what a usage report means.
func describeUsage(u *archive.UsageResponse) string {
	var b strings.Builder
	for _, e := range u.Exports {
		fmt.Fprintf(&b, "%s:\n", e.Path)
		fmt.Fprintf(&b, "  staged or staging: %s in %s%s\n", humanize.IBytes(e.PinnedBytes),
			plural(e.PinnedObjects, "object"), describeLimits(e.Limits))
		if e.HeldObjects > 0 {
			fmt.Fprintf(&b, "  not yet admitted against the quotas: %s in %s\n", humanize.IBytes(e.HeldBytes), plural(e.HeldObjects, "object"))
		}
		if e.Limits.MaxPinnedBytes > 0 {
			fmt.Fprintf(&b, "  everyone together: %s of %s\n", humanize.IBytes(e.ExportPinnedBytes), humanize.IBytes(e.Limits.MaxPinnedBytes))
		}
	}
	fmt.Fprintf(&b, "Objects not yet staged, on every export: %d of at most %d\n", u.FilesWaiting, u.MaxFilesWaiting)
	return b.String()
}

func describeLimits(l archive.ExportLimits) string {
	var parts []string
	if l.MaxPinnedBytesPerUser > 0 {
		parts = append(parts, humanize.IBytes(l.MaxPinnedBytesPerUser))
	}
	if l.MaxPinnedObjectsPerUser > 0 {
		parts = append(parts, plural(l.MaxPinnedObjectsPerUser, "object"))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (your limit: " + strings.Join(parts, " or ") + ")"
}

func plural(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func archiveListMain(ctx context.Context, ac *client.ArchiveClient, cmd *cobra.Command, args []string) error {
	opts := client.ListOptions{}
	opts.Limit, _ = cmd.Flags().GetInt("limit")
	if active, _ := cmd.Flags().GetBool("active"); active {
		opts.Active = &active
	}
	reqs, err := ac.ListRequests(ctx, args[0], opts)
	if err != nil {
		return err
	}
	if outputJSON {
		if reqs == nil {
			reqs = []client.ArchiveRequestSummary{}
		}
		return printJSON(os.Stdout, reqs)
	}
	for _, r := range reqs {
		fmt.Printf("%s\n  %s\n", r.URL, describeRequestSummary(r.RequestSummary))
	}
	return nil
}

// describeRequestSummary says when a request was made, and how its files are.
func describeRequestSummary(r archive.RequestSummary) string {
	states := make([]string, 0, len(r.Files))
	for _, st := range []archive.FileState{archive.StateSubmitted, archive.StateStarted, archive.StateCompleted,
		archive.StateCancelled, archive.StateFailed} {
		if n := r.Files[st]; n > 0 {
			states = append(states, fmt.Sprintf("%d %s", n, strings.ToLower(string(st))))
		}
	}
	desc := "made " + time.Unix(r.CreatedAt, 0).Format(time.DateTime)
	if r.CompletedAt != nil {
		desc += ", finished " + time.Unix(*r.CompletedAt, 0).Format(time.DateTime)
	}
	if r.OnRead {
		desc += ", by a read"
	}
	return desc + ": " + strings.Join(states, ", ")
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
