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

// Package httpapi defines Pelican's JSON HTTP API in code, so that the
// OpenAPI document is generated from the same types the handlers return.
//
// Each endpoint is declared once with Define, which records its contract
// (path, parameters, request and response types) in a process-wide catalog.
// The catalog is what `generate/openapi` writes to swagger/pelican-swagger.yaml.
// At server start-up the endpoint is attached to a Gin router with Mount
// (a typed Huma handler) or MountGin (a plain Gin handler, for responses
// that cannot be described by a Go type, such as redirects and streams).
//
// The wire format is deliberately identical to what Gin's ctx.JSON writes:
// the same encoder, the same Content-Type, and errors shaped as
// server_structs.SimpleApiResp.
package httpapi

import (
	"encoding/json"
	"io"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/danielgtaylor/huma/v2"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/byte_rate"
	"github.com/pelicanplatform/pelican/server_structs"
)

// jsonContentType is the Content-Type Gin's ctx.JSON sets; using the same
// value keeps response headers unchanged for converted handlers.
const jsonContentType = "application/json; charset=utf-8"

// ginJSONFormat marshals exactly like Gin's render.JSON: json.Marshal
// (HTML-escaped, no trailing newline). Huma's default encoder disables HTML
// escaping and appends a newline, which would change response bytes.
var ginJSONFormat = huma.Format{
	Marshal: func(w io.Writer, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	},
	Unmarshal: json.Unmarshal,
}

// typeAliases maps types whose JSON encoding differs from their Go structure
// (because they implement json.Marshaler) to a type with the same JSON shape,
// so the generated schema describes what is actually sent.
//
// Add an entry here whenever a response type contains a field whose type has
// a custom MarshalJSON.
var typeAliases = map[reflect.Type]reflect.Type{
	reflect.TypeFor[gorm.DeletedAt](): reflect.TypeFor[*time.Time](),
	// APIError marshals as the SimpleApiResp it embeds.
	reflect.TypeFor[APIError](): reflect.TypeFor[server_structs.SimpleApiResp](),
	// Huma describes url.URL as a URI string, but url.URL has no JSON
	// marshaler, so encoding/json writes it as an object of its fields.
	reflect.TypeFor[url.URL](): reflect.TypeFor[urlObject](),
	// Sent as a human-readable string such as "10 MB/s".
	reflect.TypeFor[byte_rate.ByteRate](): reflect.TypeFor[string](),
}

// urlObject has the JSON shape encoding/json gives a url.URL (its fields,
// in declaration order).
type urlObject struct {
	Scheme      string    `json:"Scheme"`
	Opaque      string    `json:"Opaque"`
	User        *struct{} `json:"User" doc:"An empty object when the URL has user info (its fields are unexported), otherwise null"`
	Host        string    `json:"Host"`
	Path        string    `json:"Path"`
	Fragment    string    `json:"Fragment"`
	RawQuery    string    `json:"RawQuery"`
	RawPath     string    `json:"RawPath"`
	RawFragment string    `json:"RawFragment"`
	ForceQuery  bool      `json:"ForceQuery"`
	OmitHost    bool      `json:"OmitHost"`
}

// schemaNamer names component schemas after their Go type, as Huma does by
// default, but disambiguates two different types that share a name (for
// example two packages that each declare `Namespace`) by prefixing the
// package name, instead of panicking.
type schemaNamer struct {
	mu     sync.Mutex
	byName map[string]reflect.Type
}

func newSchemaNamer() *schemaNamer {
	return &schemaNamer{byName: map[string]reflect.Type{}}
}

func (n *schemaNamer) name(t reflect.Type, hint string) string {
	name := huma.DefaultSchemaNamer(t, hint)
	dt := t
	for dt.Kind() == reflect.Pointer {
		dt = dt.Elem()
	}
	if dt.Kind() != reflect.Struct || dt.Name() == "" {
		return name
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if existing, ok := n.byName[name]; ok && existing != dt {
		name = packagePrefix(dt.PkgPath()) + name
	}
	n.byName[name] = dt
	return name
}

// packagePrefix turns "github.com/pelicanplatform/pelican/server_structs"
// into "ServerStructs".
func packagePrefix(pkgPath string) string {
	last := pkgPath[strings.LastIndex(pkgPath, "/")+1:]
	var b strings.Builder
	upper := true
	for _, r := range last {
		if r == '_' || r == '-' || r == '.' {
			upper = true
			continue
		}
		if upper {
			r = unicode.ToUpper(r)
			upper = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// newConfig returns the Huma configuration shared by the catalog and every
// mounted route: OpenAPI 3.1, Gin-compatible JSON, and no extra routes
// (docs, spec and schema endpoints) or response transformers.
func newConfig() huma.Config {
	registry := huma.NewMapRegistry("#/components/schemas/", newSchemaNamer().name)
	for from, to := range typeAliases {
		registry.RegisterTypeAlias(from, to)
	}
	return huma.Config{
		OpenAPI: &huma.OpenAPI{
			OpenAPI: "3.1.0",
			Info:    specInfo(),
			Components: &huma.Components{
				Schemas:         registry,
				SecuritySchemes: securitySchemes(),
			},
			Tags: specTags(),
		},
		Formats:       map[string]huma.Format{jsonContentType: ginJSONFormat},
		DefaultFormat: jsonContentType,
	}
}

// Security scheme names used in operation security requirements.
const (
	securityCookie = "cookieAuth"
	securityBearer = "bearerAuth"
)

func securitySchemes() map[string]*huma.SecurityScheme {
	return map[string]*huma.SecurityScheme{
		securityCookie: {
			Type:        "apiKey",
			In:          "cookie",
			Name:        "login",
			Description: "The `login` cookie, a JWT issued by a successful `POST /api/v1.0/auth/login`.",
		},
		securityBearer: {
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "JWT",
			Description:  "A Pelican-issued token in the `Authorization: Bearer <token>` header.",
		},
	}
}

func specInfo() *huma.Info {
	return &huma.Info{
		Title: "Pelican Server APIs",
		Description: "[Pelican](https://pelicanplatform.org/) provides an open-source software platform for federating " +
			"dataset repositories together and delivering the objects to computing capacity such as the " +
			"[OSPool](https://osg-htc.org/services/open_science_pool.html).\n\n" +
			"This is the API documentation for the APIs Pelican servers (director, registry, origin, cache, etc.) " +
			"use to communicate with each other and with users.\n\n" +
			"This document is generated from the Go source by `generate/openapi`; do not edit it by hand.\n\n" +
			"Endpoints that need a logged-in user are marked `Authentication Required`; " +
			"endpoints restricted to administrators are marked `Admin privilege Required` " +
			"(or `User Admin Required` for user-administration endpoints).\n\n" +
			"For how to set up Pelican servers, please refer to the documentation at " +
			"[docs.pelicanplatform.org](https://docs.pelicanplatform.org/)",
		License: &huma.License{
			Name: "Apache 2.0",
			URL:  "http://www.apache.org/licenses/LICENSE-2.0",
		},
		Contact: &huma.Contact{
			Name: "API Support via Pelican GitHub Issue",
			URL:  "https://github.com/PelicanPlatform/pelican/issues",
		},
		Version: "1.0",
	}
}

// Tag names. Every operation must use one of these.
const (
	TagAuth        = "auth"
	TagCommon      = "common"
	TagMetrics     = "metrics"
	TagRegistry    = "registry"
	TagRegistryUI  = "registry_ui"
	TagDirectorUI  = "director_ui"
	TagDirector    = "director"
	TagOrigin      = "origin"
	TagOriginUI    = "origin_ui"
	TagCache       = "cache"
	TagCacheUI     = "cache_ui"
	TagCollections = "collections"
	TagGroups      = "groups"
	TagUsers       = "users"
	TagMe          = "me"
	TagInvites     = "invites"
	TagScopes      = "scopes"
	TagAUP         = "aup"
	TagIssuerAdmin = "issuer-admin"
	TagLogs        = "logs"
	TagDowntime    = "downtime"
	TagLots        = "lots"
	TagBroker      = "broker"
	TagTransfer    = "transfer"
)

func specTags() []*huma.Tag {
	return []*huma.Tag{
		{Name: TagAuth, Description: "Authentication APIs for all servers"},
		{Name: TagCommon, Description: "Common APIs for all servers"},
		{Name: TagMetrics, Description: "APIs for server metrics"},
		{Name: TagRegistry, Description: "Non-UI facing APIs for the Registry server"},
		{Name: TagRegistryUI, Description: "APIs for the Registry server Web UI"},
		{Name: TagDirectorUI, Description: "APIs for the Director server Web UI"},
		{Name: TagDirector, Description: "Non-UI facing APIs for the Director server"},
		{Name: TagOrigin, Description: "Non-UI facing APIs for the Origin server"},
		{Name: TagOriginUI, Description: "APIs for the Origin server Web UI"},
		{Name: TagCache, Description: "Non-UI facing APIs for the Cache server"},
		{Name: TagCacheUI, Description: "APIs for the Cache server Web UI"},
		{Name: TagCollections, Description: "APIs for managing collections of objects"},
		{Name: TagGroups, Description: "Admin APIs for managing groups (list, create, update, delete, ownership, members, invite links)"},
		{Name: TagUsers, Description: "Admin APIs for managing user accounts (list, create, update, delete, identities, password invites)"},
		{Name: TagMe, Description: "Self-service APIs scoped to the calling user (no :id in the path; the target is always the caller)"},
		{Name: TagInvites, Description: "Invite-link redemption APIs"},
		{Name: TagScopes, Description: "First-class user/group scope grants (server.admin, server.user_admin, server.collection_admin) and the catalog of user-grantable scopes"},
		{Name: TagAUP, Description: "Acceptable Use Policy — public reads (current and versioned), admin edit, and persisted version history"},
		{Name: TagIssuerAdmin, Description: "Admin APIs for managing the embedded OIDC issuer clients and token exchange"},
		{Name: TagLogs, Description: "Read the server's in-memory log buffer. Gated by the `pelican.log_read` scope, or by the `server.admin` role, which carries it. " +
			"The buffer is bounded by `Logging.Buffer.MaxSize`; older lines are evicted as new ones arrive, and a read reports how many it missed."},
		{Name: TagDowntime, Description: "APIs for scheduling and listing server downtimes"},
		{Name: TagLots, Description: "Storage-quota (lot) management APIs for caches using LotMan"},
		{Name: TagBroker, Description: "Connection-broker APIs used between origins and caches behind firewalls"},
		{Name: TagTransfer, Description: "Server-side transfer service APIs (credentials, OAuth clients and transfer jobs)"},
	}
}

func knownTag(name string) bool {
	for _, t := range specTags() {
		if t.Name == name {
			return true
		}
	}
	return false
}
