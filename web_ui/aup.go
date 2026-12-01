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

// AUP (Acceptable Use Policy) handling lives in this file as a single
// surface so the gate (RequireAUPCompliance), the rendering endpoint
// (handleGetAUP / versioned variants), and the agreement bookkeeping
// (handleRecordMyAUPAgreement) all read from the same place.
//
// Source-of-truth resolution (see resolveAUP):
//   1. Active row in aup_documents (the operator-edited copy).
//   2. The file at Server.AUPFile (legacy operator path).
//   3. The Pelican-shipped default in resources/default_aup.md.
//   4. None — when Server.AUPFile is the literal "none" the AUP
//      requirement is disabled entirely.
//
// Embedding a default means a fresh Pelican install enforces an AUP out
// of the box. Operators can either point Server.AUPFile at a file
// they manage out-of-band, or edit the AUP through the Settings UI
// (which writes to aup_documents and supersedes both the file and the
// embedded default).

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
)

//go:embed resources/default_aup.md
var defaultAUPMarkdown string

// aupSourceNone is the literal Server.AUPFile value that disables the
// AUP requirement entirely. Distinct from "" (which falls through to
// the embedded default).
const aupSourceNone = "none"

// AUPSource describes where the served AUP came from. Useful so the
// UI can label which kind of policy is active and so logs make it
// obvious which copy was used during a given request.
type AUPSource string

const (
	AUPSourceNone     AUPSource = "none"     // explicitly disabled
	AUPSourceDefault  AUPSource = "default"  // embedded default
	AUPSourceOperator AUPSource = "operator" // file pointed at by Server.AUPFile
	AUPSourceDB       AUPSource = "db"       // operator-edited copy in aup_documents
)

// AUPDocumentResp is everything a caller needs to render the AUP: the
// content (Markdown), the version hash, the source the content came
// from, and the optional last-updated / canonical-link footer fields.
type AUPDocumentResp struct {
	Content      string    `json:"content" doc:"The AUP text, in Markdown"`
	Version      string    `json:"version" doc:"The AUP version: the first 16 hex characters of the SHA-256 of the content" example:"3f2a9c1b7d4e5f60"`
	Source       AUPSource `json:"source" doc:"Where the content came from: db (edited in the web UI), operator (the file at Server.AUPFile) or default (shipped with Pelican)" enum:"db,operator,default"`
	LastUpdated  string    `json:"lastUpdated,omitempty" doc:"Human-readable last-updated label for the footer"`
	CanonicalURL string    `json:"canonicalUrl,omitempty" doc:"Server.AUPCanonicalURL, a link to the authoritative copy of the policy"`
	// Editable indicates that the active copy is operator-managed
	// in-DB (Source == AUPSourceDB) — the Settings UI uses this to
	// decide whether to show "you are editing the active version" vs
	// "you are about to override the embedded/file default with a
	// fresh DB copy."
	Editable bool `json:"editable" doc:"True when the served copy is the active operator-edited copy stored in the database"`
}

// resolveAUP returns the active AUP, or (nil, nil) when AUPs are
// disabled via Server.AUPFile = "none". Errors are returned only for
// the "operator-pointed file is unreadable" case so callers can decide
// whether to fall back; the embedded default never errors and the DB
// path returns nil when no row exists.
//
// Resolution order:
//  1. Active row in aup_documents (operator-edited via Settings UI).
//  2. File at Server.AUPFile (legacy operator path).
//  3. Embedded default.
//
// "none" short-circuits before any of those — operators who want zero
// AUP requirement set Server.AUPFile = "none" explicitly.
func resolveAUP() (*AUPDocumentResp, error) {
	configured := param.Server_AUPFile.GetString()
	if configured == aupSourceNone {
		return nil, nil
	}

	// 1. DB-stored, operator-edited copy. Wins over file + embedded.
	if database.ServerDatabase != nil {
		dbDoc, err := database.GetActiveAUPDocument(database.ServerDatabase)
		if err == nil && dbDoc != nil {
			lastUpdated := strings.TrimSpace(dbDoc.LastUpdatedLabel)
			if lastUpdated == "" {
				lastUpdated = strings.TrimSpace(param.Server_AUPLastUpdated.GetString())
			}
			return &AUPDocumentResp{
				Content:      dbDoc.Content,
				Version:      dbDoc.Version,
				Source:       AUPSourceDB,
				LastUpdated:  lastUpdated,
				CanonicalURL: strings.TrimSpace(param.Server_AUPCanonicalURL.GetString()),
				Editable:     true,
			}, nil
		} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			// Unexpected DB error; log and fall through to file/embedded
			// rather than failing the request entirely.
			log.Warnf("Failed to read aup_documents: %v", err)
		}
	}

	// 2/3. File or embedded default.
	var content string
	var source AUPSource
	if configured == "" {
		content = defaultAUPMarkdown
		source = AUPSourceDefault
	} else {
		raw, err := os.ReadFile(configured)
		if err != nil {
			return nil, err
		}
		content = string(raw)
		source = AUPSourceOperator
	}

	return &AUPDocumentResp{
		Content:      content,
		Version:      database.HashAUPContent(content),
		Source:       source,
		LastUpdated:  strings.TrimSpace(param.Server_AUPLastUpdated.GetString()),
		CanonicalURL: strings.TrimSpace(param.Server_AUPCanonicalURL.GetString()),
		Editable:     false,
	}, nil
}

// CurrentAUPVersion is a thin convenience wrapper around resolveAUP for
// callers that only need the version string (e.g. the AUP gate). Keeps
// the file path in the result for diagnostic logging — empty when
// Server.AUPFile is unset (default) or "none" (disabled).
func CurrentAUPVersion() (path string, version string, err error) {
	doc, err := resolveAUP()
	if err != nil {
		return param.Server_AUPFile.GetString(), "", err
	}
	if doc == nil {
		return "", "", nil
	}
	return param.Server_AUPFile.GetString(), doc.Version, nil
}

// AUPVersionInput selects an AUP version.
type AUPVersionInput struct {
	Version string `path:"version" doc:"The AUP version: the first 16 hex characters of the SHA-256 of the AUP content"`
}

var getAUPRoute = httpapi.Define[struct{}, httpapi.Response[AUPDocumentResp]](huma.Operation{
	OperationID: "getAUP",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/aup",
	Tags:        []string{httpapi.TagAUP},
	Summary:     "Read the active Acceptable Use Policy",
	Description: "Public (no authentication). Returns the active AUP: the operator-edited copy stored in the database " +
		"if one exists, otherwise the file at `Server.AUPFile`, otherwise the Pelican-shipped default. " +
		"Returns 404 when the operator has disabled the AUP (`Server.AUPFile = \"none\"`).",
}, httpapi.Errors(http.StatusNotFound, http.StatusInternalServerError))

var getAUPVersionRoute = httpapi.Define[AUPVersionInput, httpapi.Response[AUPDocumentResp]](huma.Operation{
	OperationID: "getAUPVersion",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/aup/{version}",
	Tags:        []string{httpapi.TagAUP},
	Summary:     "Read a specific AUP version",
	Description: "Public (no authentication). When `version` matches the active AUP, returns the active AUP. " +
		"Otherwise returns the stored copy of that version from the database history (with `source` `db` and " +
		"`editable` false), so users can audit exactly what they signed. " +
		"Returns 404 when the version is neither active nor stored, or when the AUP is disabled; operators wanting " +
		"a long-term external archive should publish past texts at `Server.AUPCanonicalURL`.",
}, httpapi.Errors(http.StatusNotFound, http.StatusInternalServerError))

// handleGetAUP serves the active AUP. Public (no auth) by design: the
// AUP must be readable BEFORE login so a prospective user can decide
// whether to accept it before signing up. The endpoint also accepts an
// optional :version path parameter; when supplied and the value
// matches the active version, the response is unchanged. When it
// doesn't match, the handler tries to resolve it as a historical row
// in aup_documents (so users can audit the exact text they signed)
// and falls back to 404 when that misses too.
func handleGetAUP(context.Context, *struct{}) (*httpapi.Response[AUPDocumentResp], error) {
	return getAUP("")
}

// handleGetAUPVersion serves the versioned form, GET /aup/:version.
func handleGetAUPVersion(_ context.Context, in *AUPVersionInput) (*httpapi.Response[AUPDocumentResp], error) {
	return getAUP(in.Version)
}

// getAUP implements handleGetAUP and handleGetAUPVersion; requested is the
// version path parameter, empty for the bare /aup path.
func getAUP(requested string) (*httpapi.Response[AUPDocumentResp], error) {
	doc, err := resolveAUP()
	if err != nil {
		log.Warnf("Failed to read configured AUP file: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to read AUP file")
	}
	if doc == nil {
		return nil, httpapi.Error(http.StatusNotFound, "No AUP is configured on this server")
	}

	// Versioned URL form. The bare /aup path serves the active doc;
	// /aup/:version returns the active doc when its hash matches, or
	// looks up the historical row by version for older signed copies.
	if requested != "" {
		if requested != doc.Version {
			if database.ServerDatabase != nil {
				if histDoc, histErr := database.GetAUPDocumentByVersion(database.ServerDatabase, requested); histErr == nil {
					return httpapi.OK(AUPDocumentResp{
						Content:      histDoc.Content,
						Version:      histDoc.Version,
						Source:       AUPSourceDB,
						LastUpdated:  histDoc.LastUpdatedLabel,
						CanonicalURL: strings.TrimSpace(param.Server_AUPCanonicalURL.GetString()),
						Editable:     false,
					}), nil
				}
			}
			return nil, httpapi.Error(http.StatusNotFound, "That AUP version is not available on this server. The current version is "+doc.Version+".")
		}
	}

	return httpapi.OK(*doc), nil
}

// updateAUPReq is the body for PUT /aup — admin-only AUP edit.
type updateAUPReq struct {
	// Content is the full Markdown body of the new AUP. Required.
	Content string `json:"content" doc:"The full Markdown body of the new AUP; must not be blank"`
	// LastUpdated is the human-readable date the operator wants
	// rendered in the footer. Optional; empty falls back to the
	// row's CreatedAt.
	LastUpdated string `json:"lastUpdated" required:"false" doc:"Optional human-readable last-updated label for the rendered footer"`
}

var updateAUPRoute = httpapi.Define[struct{}, httpapi.Response[AUPDocumentResp]](huma.Operation{
	OperationID: "updateAUP",
	Method:      http.MethodPut,
	Path:        "/api/v1.0/aup",
	Tags:        []string{httpapi.TagAUP},
	Summary:     "Save a new AUP version and make it active",
	Description: "System administrators only. Stores the supplied Markdown as a new version in the database and " +
		"makes it the active AUP. Earlier versions are kept, so users can still look up the exact text they signed. " +
		"Every user's recorded acceptance is invalidated, so every user must accept the new AUP. " +
		"The caller does not need to have accepted the current AUP.",
}, httpapi.AdminRequired(), httpapi.RequestBody[updateAUPReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// handleUpdateAUP saves a new AUP version and flips it to active.
// Admin-only (route is gated by AdminAuthHandler upstream). The
// resulting row's version hash is what gets compared against
// users.aup_version, so this rotation forces every user to re-accept.
func handleUpdateAUP(reqCtx context.Context, _ *struct{}) (*httpapi.Response[AUPDocumentResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	var req updateAUPReq
	if err := ctx.ShouldBindJSON(&req); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body")
	}
	if strings.TrimSpace(req.Content) == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "AUP content is required")
	}

	authMethod, authMethodID := captureAuthMethod(ctx)
	creator := database.Creator{
		UserID:       ctx.GetString("UserId"),
		AuthMethod:   authMethod,
		AuthMethodID: authMethodID,
	}
	doc, err := database.SaveActiveAUPDocument(database.ServerDatabase, req.Content, strings.TrimSpace(req.LastUpdated), creator)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to save AUP: "+err.Error())
	}

	// Echo back the resolved view (same shape handleGetAUP returns)
	// so the UI doesn't need a second fetch to refresh the editor.
	resp := AUPDocumentResp{
		Content:      doc.Content,
		Version:      doc.Version,
		Source:       AUPSourceDB,
		LastUpdated:  doc.LastUpdatedLabel,
		CanonicalURL: strings.TrimSpace(param.Server_AUPCanonicalURL.GetString()),
		Editable:     true,
	}
	return httpapi.OK(resp), nil
}

var listAUPVersionsRoute = httpapi.Define[struct{}, httpapi.Response[[]database.AUPDocument]](huma.Operation{
	OperationID: "listAUPVersions",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/aup/versions",
	Tags:        []string{httpapi.TagAUP},
	Summary:     "List every stored AUP version",
	Description: "System administrators only. Returns every AUP version stored in the database, newest first " +
		"(`null` when none has been stored). " +
		"AUPs served from `Server.AUPFile` or the shipped default are not listed.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// handleListAUPVersions returns the full version history. Useful for
// the admin UI and for incident-response work where you need to know
// what users actually signed.
func handleListAUPVersions(context.Context, *struct{}) (*httpapi.Response[[]database.AUPDocument], error) {
	docs, err := database.ListAUPDocuments(database.ServerDatabase)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list AUP versions")
	}
	return httpapi.OK(docs), nil
}
