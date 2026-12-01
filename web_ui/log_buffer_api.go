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

package web_ui

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// logTailCursor encodes an int64 seq as a URL-safe base64 string so the
// wire format stays opaque. The zero seq round-trips to the empty string,
// so a client with no cursor sends `?since=` and gets everything.
func logTailCursor(seq int64) string {
	if seq == 0 {
		return ""
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(seq))
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// parseLogTailCursor decodes what logTailCursor produced. The empty
// string is a valid "give me everything" cursor and maps to seq 0.
func parseLogTailCursor(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) != 8 {
		return 0, fmt.Errorf("invalid cursor")
	}
	return int64(binary.BigEndian.Uint64(raw)), nil
}

// LogTailResponse is the payload of GET /logs/tail. FirstCursor and
// LastCursor are opaque tokens that bracket the seq range covered by
// Content -- pass LastCursor back as the next `since=` for forward
// polling, or FirstCursor back as the next `before=` for scrolling into
// older history. Reached is true when scroll-up has hit the wall: no
// content older than FirstCursor is currently held.
type LogTailResponse struct {
	Enabled     bool   `json:"enabled" doc:"False when log buffering is disabled; every other field is then empty"`
	Content     string `json:"content" doc:"The log lines, as text"`
	FirstCursor string `json:"firstCursor" doc:"Cursor of the oldest line in content; pass as before= to page backwards"`
	LastCursor  string `json:"lastCursor" doc:"Cursor of the newest line in content; pass as since= to poll for newer lines"`
	Reached     bool   `json:"reached" doc:"True when no line older than firstCursor is held"`
	// Dropped is how many lines are missing between the caller's `since`
	// cursor and the start of Content, because they were evicted from the
	// buffer before the caller asked for them or trimmed to satisfy
	// `limit`. Content is contiguous only when this is 0. Cursors are
	// opaque, so a client cannot derive this and must read it here to know
	// whether what it is displaying has holes in it.
	Dropped int64 `json:"dropped" doc:"Lines missing between the since cursor and the start of content (evicted, or trimmed by limit); content is contiguous only when this is 0"`
	// InstanceID identifies the buffer that produced this response. It
	// changes when the server restarts (or the buffer is otherwise
	// re-initialized); clients use a change here as a signal to drop
	// their local state and start fresh -- cursors from a previous
	// instance are meaningless against the new one.
	InstanceID string `json:"instanceId" doc:"Identifies the buffer; when it changes (for example after a restart), earlier cursors are meaningless"`
	// BufferOldest and BufferNewest bracket everything the buffer holds --
	// i.e. what GET /logs/download would return -- as RFC3339 timestamps,
	// empty when the buffer holds nothing datable. This is deliberately not
	// the range covered by Content: a reader has usually paged in only the
	// newest lines, so it cannot tell from its own state how much history a
	// download would give it.
	BufferOldest string `json:"bufferOldest,omitempty" doc:"RFC 3339 time of the oldest line the buffer holds (what a download would start with)"`
	BufferNewest string `json:"bufferNewest,omitempty" doc:"RFC 3339 time of the newest line the buffer holds"`
}

// LogReadAuthHandler is the middleware that gates every log-read endpoint.
// Requires either server.admin (already implies everything) or the
// dedicated pelican.log_read scope.
func LogReadAuthHandler(ctx *gin.Context) {
	user := ctx.GetString("User")
	if user == "" {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Login required to view server logs",
			})
		return
	}
	var groups []string
	if v, exists := ctx.Get("Groups"); exists {
		if s, ok := v.([]string); ok {
			groups = s
		}
	}
	identity := UserIdentity{
		Username: user,
		Groups:   groups,
		ID:       ctx.GetString("UserId"),
		Sub:      ctx.GetString("OIDCSub"),
	}
	// server.admin implies all lower scopes -- match the pattern
	// EffectiveScopesForIdentity uses in the derivation path.
	if isAdmin, _ := CheckAdmin(identity); isAdmin {
		ctx.Next()
		return
	}
	if hasScope(identity, token_scopes.Pelican_LogRead) {
		ctx.Next()
		return
	}
	ctx.AbortWithStatusJSON(http.StatusForbidden,
		server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You do not have permission to read server logs",
		})
}

// logReadAccessNote describes who may call the log-read routes.
const logReadAccessNote = "Access requires either the `server.admin` role or the " +
	"`pelican.log_read` scope. The scope is resolved from the authenticated user's grants, not read out of the " +
	"presented credential, so it cannot be used to narrow what a credential may do."

// LogTailInput holds the cursor parameters of GET /logs/tail.
type LogTailInput struct {
	Since  string `query:"since" doc:"Opaque cursor. Return lines strictly newer than this cursor. Mutually exclusive with before. Omit or pass an empty string for a fresh read."`
	Before string `query:"before" doc:"Opaque cursor. Return lines strictly older than this cursor. Mutually exclusive with since. Typically the previous response's firstCursor when paging backwards."`
	Count  string `query:"count" doc:"A non-negative integer: lower bound on how many lines to return when using before. The server rounds up to whole internal storage units. Ignored when before is not used. Defaults to one storage unit's worth."`
	Limit  string `query:"limit" doc:"A non-negative integer: upper bound on how many lines to return when not using before. When the delta exceeds limit, only the newest limit lines are returned; older lines can still be reached with before=<firstCursor>. Ignored when before is used. Zero or absent means unbounded."`
}

var logTailRoute = httpapi.Define[LogTailInput, httpapi.Response[LogTailResponse]](huma.Operation{
	OperationID: "getLogTail",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/logs/tail",
	Tags:        []string{httpapi.TagLogs},
	Summary:     "Read a page of buffered log lines",
	Description: logReadAccessNote + "\n\n" +
		"Returns log lines from the server's in-memory buffer relative to an opaque cursor. " +
		"The caller supplies at most one of `since` or `before`:\n\n" +
		"- `?since=<cursor>` returns lines newer than the cursor (live tail / forward polling); pass the response's " +
		"`lastCursor` back as the next request's `since`. An empty (or omitted) `since` yields every line the buffer currently holds.\n" +
		"- `?before=<cursor>&count=<n>` returns lines older than the cursor; pass the response's `firstCursor` back as the next request's `before`.\n\n" +
		"Cursors are opaque URL-safe base64 tokens; callers must not interpret them beyond echoing them back. " +
		"When log buffering is disabled, the response is `{\"enabled\": false, ...}` with every other field empty.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden))

var logDownloadRoute = httpapi.Define[struct{}, struct{}](huma.Operation{
	OperationID: "downloadLogs",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/logs/download",
	Tags:        []string{httpapi.TagLogs},
	Summary:     "Download the current buffered logs as a gzip archive",
	Description: logReadAccessNote + "\n\n" +
		"Streams every log line the buffer currently holds as a gzip file (`Content-Type: application/gzip`). " +
		"The `Content-Disposition` filename embeds the server hostname and a UTC timestamp so downloads saved into " +
		"the same directory from different servers or times don't collide. " +
		"When log buffering is disabled, the file is a valid but empty gzip archive.",
	DefaultStatus: http.StatusOK,
	Responses: map[string]*huma.Response{
		"200": {
			Description: "The buffered log lines, gzip-compressed",
			Headers: map[string]*huma.Header{
				"Content-Disposition": {
					Description: "`attachment; filename=\"pelican-logs-<host>-<YYYYMMDD-HHMMSSZ>.log.gz\"`",
					Schema:      &huma.Schema{Type: huma.TypeString},
				},
			},
			Content: map[string]*huma.MediaType{
				"application/gzip": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
			},
		},
	},
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden))

// HandleLogTail returns log lines relative to an opaque cursor. The
// caller supplies exactly one of:
//
//	?since=<cursor>              -- lines strictly after cursor (forward
//	                                polling / live tail); pass
//	                                response.lastCursor back as the next
//	                                since. Empty (or absent) since yields
//	                                every line currently held.
//	?before=<cursor>&count=<N>   -- lines strictly before cursor
//	                                (scroll-up into older history); pass
//	                                response.firstCursor back as the
//	                                next before. count is a hint
//	                                (default: one batch's worth) -- the
//	                                server rounds up to whole batches so
//	                                a batch is decompressed at most once
//	                                per scroll session.
//
// Providing both since and before is a bad request. Cursors are opaque
// URL-safe base64 tokens; internal structure (batching, LZ4 compression,
// pending buffer) is not part of the API contract and clients must not
// interpret cursors beyond echoing them.
func HandleLogTail(_ context.Context, in *LogTailInput) (*httpapi.Response[LogTailResponse], error) {
	buf := config.GlobalLogRingBuffer()
	if buf == nil {
		return httpapi.OK(LogTailResponse{Enabled: false}), nil
	}

	sinceRaw := in.Since
	beforeRaw := in.Before
	countRaw := in.Count
	limitRaw := in.Limit

	if sinceRaw != "" && beforeRaw != "" {
		return nil, httpapi.Error(http.StatusBadRequest, "since= and before= are mutually exclusive")
	}

	var tail config.LogTail
	switch {
	case beforeRaw != "":
		before, err := parseLogTailCursor(beforeRaw)
		if err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, "invalid before= cursor")
		}
		count := 0
		if countRaw != "" {
			n, err := parseCount(countRaw)
			if err != nil {
				return nil, httpapi.Error(http.StatusBadRequest, err.Error())
			}
			count = n
		}
		tail = buf.TailBefore(before, count)
	default:
		since, err := parseLogTailCursor(sinceRaw)
		if err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, "invalid since= cursor")
		}
		// limit caps the number of newest lines returned (used by the
		// viewer to bound its initial load when the server is
		// configured with a large buffer). 0 means unbounded.
		limit := 0
		if limitRaw != "" {
			n, err := parseCount(limitRaw)
			if err != nil {
				return nil, httpapi.Error(http.StatusBadRequest, "invalid limit=")
			}
			limit = n
		}
		tail = buf.TailSince(since, limit)
	}

	resp := LogTailResponse{
		Enabled:     true,
		Content:     string(tail.Content),
		FirstCursor: logTailCursor(tail.FirstSeq),
		LastCursor:  logTailCursor(tail.LastSeq),
		Reached:     tail.Reached,
		Dropped:     tail.Dropped,
		InstanceID:  buf.InstanceID(),
	}
	if oldest, newest, ok := buf.Span(); ok {
		resp.BufferOldest = oldest.Format(time.RFC3339)
		resp.BufferNewest = newest.Format(time.RFC3339)
	}
	return httpapi.OK(resp), nil
}

// parseCount decodes the `count=` hint that accompanies a before= scroll-up
// request. Negative or non-numeric input is rejected. strconv.Atoi parses
// strictly (unlike fmt.Sscanf, which would accept a partly-numeric "100abc").
func parseCount(raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid count=")
	}
	return n, nil
}

// downloadFilenameSanitizer strips characters from a hostname that would
// need shell-quoting in a Content-Disposition filename. A conservative
// allow-list keeps the download filename copy-pastable on every shell.
var downloadFilenameSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// HandleLogTailDownload gzip-streams every log line the buffer currently
// holds. The filename embeds the server hostname and a UTC timestamp so
// downloads from different servers or times don't collide when saved
// into the same directory.
func HandleLogTailDownload(ctx *gin.Context) {
	// buf may be nil when buffering is disabled. Rather than return a JSON
	// body (which the browser, navigated here via window.location, would just
	// display), fall through and serve a valid but empty .gz -- TailSince is
	// nil-safe and yields empty content, so the client still gets a file.
	buf := config.GlobalLogRingBuffer()
	host := downloadFilenameSanitizer.ReplaceAllString(param.Server_Hostname.GetString(), "-")
	if host == "" {
		host = "server"
	}
	stamp := time.Now().UTC().Format("20060102-150405Z")
	fname := fmt.Sprintf("pelican-logs-%s-%s.log.gz", host, stamp)
	ctx.Header("Content-Type", "application/gzip")
	ctx.Header("Content-Disposition", `attachment; filename="`+fname+`"`)

	gz := gzip.NewWriter(ctx.Writer)
	defer func() {
		if err := gz.Close(); err != nil {
			log.Debugln("log buffer: gzip close failed:", err)
		}
	}()

	// TailSince(0) returns everything the buffer currently holds in a
	// single call: batches concatenated in seq order, followed by the
	// pending body. Handing the whole thing to gzip is fine at the
	// buffer's cap (default 1 MB compressed / ~5 MB raw).
	tail := buf.TailSince(0, 0)
	if _, err := gz.Write(tail.Content); err != nil {
		log.Debugln("log buffer: gzip write failed:", err)
	}
}
