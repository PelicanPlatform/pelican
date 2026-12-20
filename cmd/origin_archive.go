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

// File origin_archive.go implements `pelican-server origin archive`, a thin
// CLI over the administrative API of an origin's archival storage (see
// origin_archive.Service.RegisterAdminRoutes).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/origin_archive"
)

var (
	originArchiveCmd = &cobra.Command{
		Use:   "archive",
		Short: "Administer the origin's archival storage",
		Long: `See every user's use of the origin's archival storage, and manage anyone's
requests to stage objects.

These commands need an administrator's token for the origin; pass one with
--token, or run them on the origin's host, where one is made from its signing
key.`,
	}

	originArchiveUsageCmd = &cobra.Command{
		Use:   "usage",
		Short: "Show every user's use of each export with archival storage",
		Args:  cobra.NoArgs,
	}

	originArchiveRequestsCmd = &cobra.Command{
		Use:   "requests",
		Short: "List requests to stage objects, newest first",
		Args:  cobra.NoArgs,
	}

	originArchiveStatusCmd = &cobra.Command{
		Use:   "status {request ID}",
		Short: "Show a request to stage objects",
		Args:  cobra.ExactArgs(1),
	}

	originArchiveCancelCmd = &cobra.Command{
		Use:   "cancel {request ID} [path ...]",
		Short: "Stop staging a request's objects: those named, or all of them",
		Args:  cobra.MinimumNArgs(1),
	}

	originArchiveReleaseCmd = &cobra.Command{
		Use:   "release {request ID} [path ...]",
		Short: "Unpin a request's objects, those named or all of them, cancelling those not yet staged",
		Args:  cobra.MinimumNArgs(1),
	}

	originArchiveDeleteCmd = &cobra.Command{
		Use:   "delete {request ID}",
		Short: "Cancel a request, release its objects and forget it",
		Args:  cobra.ExactArgs(1),
	}
)

func init() {
	originCmd.AddCommand(originArchiveCmd)
	originArchiveCmd.PersistentFlags().StringVarP(&serverURLStr, "server", "s", "",
		"Web URL of the Pelican origin (e.g. https://my-origin.com:8447)")
	originArchiveCmd.PersistentFlags().StringVarP(&tokenLocation, "token", "t", "",
		"Path to the admin token file")

	originArchiveRequestsCmd.Flags().String("user", "", "List only this user's requests, by the userId that usage reports")
	originArchiveRequestsCmd.Flags().Bool("active", false, "List only requests still under way")
	originArchiveRequestsCmd.Flags().Int("limit", 100, "The most requests to list (at most 1000)")
	originArchiveRequestsCmd.Flags().String("before", "", "Continue a list from the next value it ended with")

	originArchiveUsageCmd.RunE = func(cmd *cobra.Command, _ []string) error {
		return originArchiveCall(cmd, http.MethodGet, "/usage", nil, nil)
	}
	originArchiveRequestsCmd.RunE = func(cmd *cobra.Command, _ []string) error {
		q := url.Values{}
		if user, _ := cmd.Flags().GetString("user"); user != "" {
			q.Set("user", user)
		}
		if active, _ := cmd.Flags().GetBool("active"); active {
			q.Set("active", "true")
		}
		if limit, _ := cmd.Flags().GetInt("limit"); limit > 0 {
			q.Set("limit", strconv.Itoa(limit))
		}
		if before, _ := cmd.Flags().GetString("before"); before != "" {
			q.Set("before", before)
		}
		return originArchiveCall(cmd, http.MethodGet, "/requests", q, nil)
	}
	originArchiveStatusCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return originArchiveCall(cmd, http.MethodGet, "/requests/"+url.PathEscape(args[0]), nil, nil)
	}
	originArchiveCancelCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return originArchiveEndFiles(cmd, args, "/cancel")
	}
	originArchiveReleaseCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return originArchiveEndFiles(cmd, args, "/release")
	}
	originArchiveDeleteCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return originArchiveCall(cmd, http.MethodDelete, "/requests/"+url.PathEscape(args[0]), nil, nil)
	}

	for _, c := range []*cobra.Command{originArchiveUsageCmd, originArchiveRequestsCmd, originArchiveStatusCmd,
		originArchiveCancelCmd, originArchiveReleaseCmd, originArchiveDeleteCmd} {
		c.SilenceUsage = true
		originArchiveCmd.AddCommand(c)
	}
}

// originArchiveEndFiles cancels or releases the files of the request args[0]
// named in the rest of args, or all of them.
func originArchiveEndFiles(cmd *cobra.Command, args []string, verb string) error {
	where := "/requests/" + url.PathEscape(args[0])
	paths := args[1:]
	if len(paths) == 0 {
		body, err := originArchiveRequest(cmd.Context(), http.MethodGet, where, nil, nil)
		if err != nil {
			return err
		}
		var st archive.StageStatus
		if err := json.Unmarshal(body, &st); err != nil {
			return errors.Wrap(err, "the origin's answer is not a stage request")
		}
		for _, f := range st.Files {
			paths = append(paths, f.Path)
		}
	}
	return originArchiveCall(cmd, http.MethodPost, where+verb, nil, archive.PathsRequest{Paths: paths})
}

// originArchiveCall makes one call of the administrative API and prints any
// answer.
func originArchiveCall(cmd *cobra.Command, method, endpoint string, query url.Values, in any) error {
	body, err := originArchiveRequest(cmd.Context(), method, endpoint, query, in)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	return printObjectMetadataJSONOrYAML(cmd, body)
}

// originArchiveRequest calls the administrative API with the web-API admin
// token that `pelican-server downtime` uses, and returns the answer's body.
func originArchiveRequest(ctx context.Context, method, endpoint string, query url.Values, in any) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := config.InitClient(); err != nil {
		log.Errorln("Failed to initialize client:", err)
	}
	apiURL, err := url.Parse(serverURLStr)
	if err != nil || apiURL.Scheme == "" {
		return nil, errors.Errorf("the --server flag must be a full URL, e.g. https://origin.example.com:8447 (got %q)", serverURLStr)
	}
	apiURL.Path = "/api/v1.0/origin_ui" + origin_archive.AdminPath + endpoint
	apiURL.RawQuery = query.Encode()

	tok, err := fetchOrGenerateWebAPIAdminToken(serverURLStr, tokenLocation)
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain admin token")
	}
	var reqBody io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		reqBody = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, apiURL.String(), reqBody)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create HTTP request")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("User-Agent", "pelican-client/"+config.GetVersion())
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	log.Debugf("Archive administration: %s %s", method, apiURL.String())
	resp, err := (&http.Client{Transport: config.GetTransport()}).Do(req)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to execute request to %s", apiURL.String())
	}
	defer resp.Body.Close()
	return handleAdminApiResponse(resp)
}
