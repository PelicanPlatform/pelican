# Pelican - AI Agent Instructions

This document provides guidance for AI coding agents (including GitHub Copilot) when working with the Pelican codebase.

## Problem-Solving Approach

When presented with an issue or bug, always ask: "Is this an isolated bug, or does it represent a _class_ of bugs that can be fixed?"

For example, if an issue reports "there's a typo in the config name we pass as a string to a function," the immediate fix is correcting the typo. However, the better observation is: "this function takes config params as strings rather than as typed params, which introduces the ability to make typos. I can solve this and all future typo bugs by changing the signature to make typos impossible."

Always seek to prevent entire classes of problems by asking: "How can I prevent other bugs like this in the future?"

## Project Overview

Pelican is a data federation platform that allows users to serve and access datasets through a distributed network of origins and caches. The project includes both server components (Registry, Director, Origin, Cache) and client tools for data transfer.

## Tech Stack

### Backend (Go)

- **Language**: Go 1.26+
- **Web Framework**: Gin (HTTP server)
- **CLI Framework**: Cobra
- **Configuration**: Viper
- **Logging**: Logrus
- **Database**: SQLite with GORM (ORM) and Goose (migrations)
- **API Documentation**: OpenAPI V2.0
- **Storage Backend**: XRootD

### Frontend (TypeScript/React)

- **Language**: TypeScript
- **Framework**: React 19.x with Next.js 15.x
- **UI Library**: Material-UI (MUI) v7
- **Charts**: Chart.js with various plugins
- **Build Tool**: Next.js with Turbo
- **Testing**: Jest
- **Linting**: ESLint
- **Formatting**: Prettier

### Additional Dependencies

- **XRootD**: Underlying storage management for Origins and Caches
- **Prometheus**: Server observability and monitoring
- **OA4MP**: OAuth Server

## Code Organization

- `api_token/` - API token creation and validation
- `broker/` - Broker service implementation
- `byte_rate/` - Byte rate tracking utilities
- `cache/` - Cache server implementation
- `client/` - Client-side code for data transfers
- `client_agent/` - Background client agent for data transfer operations
- `cmd/` - CLI commands using Cobra
- `config/` - Configuration management
- `daemon/` - Daemon utilities
- `database/` - Database models and migrations
- `director/` - Director service for federation coordination
- `docs/` - Documentation and parameter definitions (use one sentence per line for markdown files)
- `e2e_fed_tests/` - End-to-end federation tests
- `error_codes/` - Error code definitions and helpers
- `features/` - Feature/version compatibility definitions and generated metadata
- `fed_test_utils/` - Shared utilities for federation tests
- `generate/` - Code generation tools (error codes, Next.js assets, etc.)
- `htb/` - Hierarchical token bucket (rate limiting)
- `httpapi/` - Code-first HTTP API declarations (Huma) from which the OpenAPI spec is generated
- `identity/` - Identity lookup and caching
- `launcher_utils/` - Utilities for service startup and namespace registration
- `launchers/` - Service launcher implementations (cache, director, origin, registry)
- `local_cache/` - Local (single-node) cache implementation
- `logging/` - Logging level management utilities
- `lotman/` - Lot (storage quota) management
- `metrics/` - Prometheus metrics for all services
- `mock/` - Mock implementations for testing
- `oa4mp/` - OA4MP OAuth server proxy
- `oauth2/` - OAuth 2.0 device auth and DCRP flows
- `origin/` - Origin server implementation
- `origin_serve/` - Origin serving logic and authorization
- `p11proxy/` - PKCS#11 proxy
- `param/` - Typed configuration parameter wrappers around Viper
- `pelican_url/` - Pelican URL parsing and federation discovery
- `registry/` - Registry service for namespace management
- `server_structs/` - Shared server data structures (API responses, auth, DB models)
- `server_utils/` - Shared utilities for server components
- `ssh_posixv2/` - SSH POSIX v2 authentication backend
- `swagger/` - Generated OpenAPI specification (see API Documentation)
- `test_utils/` - Shared utilities for unit tests
- `token/` - Token generation and validation
- `token_scopes/` - Token scope definitions and utilities
- `utils/` - General utility functions (crypto, HTTP, etc.)
- `version/` - Version information
- `web_ui/` - Go backend for the embedded web UI (API handlers, auth/session, middleware, static asset serving)
- `web_ui/frontend/` - Next.js web interface
- `xrootd/` - XRootD integration

## Building and Testing

### Build Commands

First, generate the GoReleaser config:

```bash
make goreleaser-config
```

**Full build with GoReleaser:**

```bash
goreleaser build --clean --snapshot --config .goreleaser.generated.yml
```

**Faster build for testing (single architecture):**

```bash
goreleaser build --clean --snapshot --single-target --config .goreleaser.generated.yml
```

**Development build (faster):**

```bash
make pelican-dev-build
```

_Note: Requires creating a `.goreleaser.dev.yml` configuration file. See README.md for an example configuration._

**Build web UI:**

```bash
make web-build
```

### Test Commands

**Go tests:**

Some packages use `client` and `server` build tags to gate tests. Running `go test ./...` without tags skips those tests. For Go tests, Linux and macOS CI runs every package with the `client` tag, then reruns with the `server` tag only the packages whose files differ between the tags. As of this writing, those are `cmd` and `launchers`, but run `.github/scripts/go-test/build_tag_packages.sh` to get the current list, which CI computes on each run:

```bash
go test -tags client ./...
go test -tags server ./cmd ./launchers
```

For Go tests on Windows, CI runs only client-tagged tests:

```bash
go test -tags client ./...
```

To run the widest possible set of unit tests locally (a superset of both CI passes), use:

```bash
go test -tags "client,server" ./...
```

Tests that run `pelican` or `pelican-server` as a subprocess get them from the helpers in `test_utils/binaries.go`, which build each binary on first use. CI instead points them at its GoReleaser builds by setting `TEST_PELICAN_BINARY` and `TEST_PELICAN_SERVER_BINARY` (Windows sets only the former). To test the same kind of binaries locally, build them with GoReleaser (see above) and set these variables to the binaries' absolute paths, which `.github/scripts/go-test/goreleaser_binaries.sh` prints; `test_utils/binaries.go` documents these and the other `TEST_PELICAN_*` variables.

**Test tiers:** The presumption is that every test runs everywhere, always. CI passes `-short` to `go test` on every push and runs the full suite on a schedule. Mark a test with `test_utils.SkipIfShort(t, "reason")` as its first statement only when one of two things holds. First, it exercises something esoteric: a backend, service or privilege the per-push runners should not depend on, such as HTCondor, rclone, minio or root. Second, measurement shows that the time it adds to a CI run is not worth what it checks; a test that is off the critical path, or that takes a second, saves nothing by being skipped. Both are judgement calls, and the second must rest on observed timings (the JUnit artifacts give per-test times), not on reading the code. To reproduce what a push runs, add `-short`:

```bash
go test -short -tags "client,server" ./...
```

**Test individual modules (use whichever tags apply to that module):**

```bash
go test -tags client ./cmd/
go test -tags server ./cmd/
```

**Frontend tests:**

```bash
cd web_ui/frontend
npm test
```

### Linting

**Go linting:**

```bash
golangci-lint run
```

The `client` and `server` build tags come from `.golangci.yaml`, so the command above already covers all of package `cmd`. CI additionally lints the platform-specific files, which are invisible on Linux. The whole-program `unused` linter is turned off there because a symbol's only callers often sit in files that the other GOOS excludes:

```bash
GOOS=darwin golangci-lint run --disable=unused
GOOS=windows golangci-lint run --disable=unused
```

**Go formatting:**

```bash
gofmt -w .
```

**Frontend linting:**

```bash
cd web_ui/frontend
pnpm run lint
```

**Frontend formatting:**

```bash
cd web_ui/frontend
pnpm run format        # Check formatting
pnpm run format:fix    # Fix formatting
```

The frontend uses pnpm, not npm; the version is pinned by the `packageManager` field in `web_ui/frontend/package.json`. Use `pnpm install --frozen-lockfile` (the `npm ci` equivalent) for a non-mutating install.

## Code Conventions

### Go Code

1. **License Headers**: All Go files must include the Apache 2.0 license header at the top (use current year):

   ```go
   /***************************************************************
    *
    * Copyright (C) {YEAR}, Pelican Project, Morgridge Institute for Research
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
   ```

1. **Package Naming**: Use lowercase package names matching the directory name

1. **Error Handling**: Always check and handle errors appropriately

1. **Testing**: Place test files alongside source files with `_test.go` suffix. Tests should be isolated (use temp directories and config reset functions) and not depend on state from other tests. Tests should *avoid* arbitrary sleeps (`time.Sleep` calls will be rejected) for a condition to occur as they lead to unreliable tests Instead, use `require.Eventually` or similar to wait for a specific condition to become true.

1. **Imports**: Organize imports in three groups separated by blank lines:

   ```go
   import (
       // Standard library imports (alphabetized)
       "encoding/json"
       "net/http"
       "time"

       // External dependencies (alphabetized)
       "github.com/google/uuid"
       "github.com/pkg/errors"

       // Pelican internal packages (alphabetized)
       "github.com/pelicanplatform/pelican/param"
       "github.com/pelicanplatform/pelican/utils"
   )
   ```

1. **Configuration**: Where possible, configuration should be set using the `param` package which is a wrapper around the commonly-used `viper` with project-specific conventions. Do not use `viper` directly unless making edits to `param` or `config` modules; instead, use `param`.

### TypeScript/React Code

1. **Components**: Use functional components with hooks

1. **Type Safety**: Prefer explicit types over `any`

1. **File Organization**:

   - Components in `web_ui/frontend/components/`
   - Pages/routes in `web_ui/frontend/app/`
   - Utilities in `web_ui/frontend/helpers/`
   - Custom hooks in `web_ui/frontend/hooks/`

1. **Styling**: Use Material-UI components and styling system

1. **Formatting**: Follow Prettier configuration (`.prettierrc.json`)

## Development Workflow

### Environment Setup

Pelican uses Docker containers and VSCode Dev Containers for development. See [CONTRIBUTE.md](CONTRIBUTE.md) for detailed setup instructions.

Key steps:

1. Fork and clone the repository
1. Install Docker and VSCode
1. Pull the development container: `hub.osg-htc.org/pelican-ci/pelican-dev:latest-itb`
1. Create `.devcontainer/devcontainer.json` using the template from `dev/devcontainer.json`
1. Build Pelican from source inside the container

### Pull Request Guidelines

- Address a single concern with minimal changes
- Add tests for new functionality or bug fixes
- Update documentation in `docs/` folder if needed (use one sentence per line for markdown)
- Follow the ["fork-and-pull" Git workflow](https://github.com/susam/gitpr)
- At least one core contributor must review and approve changes
- Run linters and tests before submitting
- Rebase against main and wait for passing tests before merge (tests run in dev container built from main branch)

### Configuration

- Server configuration: Prefer YAML files (typically `pelican.yaml`) over command-line arguments (except when testing command-line arguments)
- Client configuration: Can use federation discovery URLs or explicit configuration
- Parameters documented in `docs/parameters.yaml`

## Key Features and Patterns

### Object Transfer

- Client commands: `pelican object get`, `pelican object put`, `pelican object copy`
- All transfers use HTTP (pelican:// and osdf:// URLs specify federation discovery, not transfer protocol)
- Checksum verification (MD5, SHA1, CRC32)
- Resume capabilities for interrupted transfers

### Federation Model

- **Director**: Routes client requests to appropriate origins/caches
- **Registry**: Manages namespace registrations
- **Origins**: Serve data from storage backends
- **Caches**: Provide distributed caching layer

### Authorization

- Token-based authorization (not authentication) with support for various issuers
- OAuth integration via CILogon for web authentication
- Support for WLCG tokens (https://github.com/WLCG-AuthZ-WG/common-jwt-profile/blob/master/profile.md)
- Support for SciTokens (https://scitokens.org/technical_docs/Claims)

### Monitoring

- Prometheus metrics integration
- Health checks for all services
- Performance monitoring through web UI

## API Documentation

API endpoints are documented with OpenAPI 3.1, generated from code: `swagger/pelican-swagger.yaml` is written by `generate/openapi` and must not be edited by hand. Every JSON endpoint is declared with `httpapi.Define` (package `httpapi`, built on [Huma](https://huma.rocks/)), next to its handler, as a package-level var; the declaration's input and output types are the documented contract. After adding, removing, or changing an endpoint or one of its request/response types, run `go generate ./generate/openapi` and commit the regenerated file; `TestSpecUpToDate` fails otherwise. Conventions to follow:

- Serve a declared route with `route.Mount(router, handler, middleware...)` (typed handler returning `httpapi.Response[T]` or an `httpapi.Error`), or with `route.MountGin` only when the response is not a typed JSON body (redirects, downloads, streams).
- Keep the wire format stable: `httpapi` writes exactly what Gin's `ctx.JSON` writes, so return the same Go value the old code passed to `ctx.JSON`. When replacing a `gin.H` with a struct, declare its fields in alphabetical order of JSON key.
- Path and query parameters are `string` fields with `path:"..."`/`query:"..."` tags and no validation tags; request bodies are still read through the Gin context and documented with `httpapi.RequestBody[T]`.
- Use a tag constant from `httpapi/config.go` (add one there with a description if none fits), and an OperationID that is unique across the codebase.
- Document authorization with `httpapi.AuthRequired()`, `httpapi.AdminRequired()` or `httpapi.UserAdminRequired()`, matching the middleware on the route; say in the description when behavior depends on the *kind* of caller (system admin vs owner vs anonymous-token-bearer).
- Document field meanings with `doc:"..."` and `example:"..."` struct tags; reuse existing types where the contract genuinely matches.
- A type with a custom `MarshalJSON` needs an entry in `typeAliases` in `httpapi/config.go` so its schema matches its JSON.
- Declare routes in files without build tags, so the generated document is the same on every OS.

## Testing Philosophy

- Unit tests for individual functions and components
- Integration tests for service interactions
- End-to-end tests in `e2e_fed_tests/`
- Test utilities in `test_utils/` and `fed_test_utils/`

## Security Considerations

- TLS/HTTPS by default for all services
- Token validation for authenticated operations
- Regular dependency updates
- CodeQL analysis in CI/CD pipeline

## Documentation

- User documentation: [docs.pelicanplatform.org](https://docs.pelicanplatform.org/)
- API documentation: Available through web UI at `/api/docs`
- Parameter reference: `docs/parameters.yaml`
- HTTP headers: `docs/pelican-http-headers.md`
- Error codes: `docs/error_codes.yaml`
- `object get` / `object put` source and destination semantics: `docs/object-transfer-semantics.md`

## Common Gotchas

1. **XRootD Integration**: Origins and Caches require XRootD to be properly configured
1. **MaxMind License**: Director benefits from a MaxMind license key for GeoIP lookups (functions without it, but cannot use GeoIP services)
1. **OAuth Setup**: Registry requires CILogon OAuth credentials for web authentication
1. **Port Conflicts**: Default ports may conflict with local services
1. **TLS Certificates**: Development often uses `TLSSkipVerify: true` but production requires proper certificates

## Useful Commands

```bash
# Run a local federation ("federation in a box")
pelican-server serve --module director,registry,origin,cache

# Serve an origin
pelican-server origin serve -f https://director.example.com -v /tmp/stash/:/test

# Download an object
pelican object get /test/file ./local-file

# Generate configuration
go generate ./...

# Validate parameters
make validate-parameters
```

## Resources

- Main Repository: https://github.com/PelicanPlatform/pelican
- Documentation: https://docs.pelicanplatform.org/
- Website: https://pelicanplatform.org/
- Contributing Guide: [CONTRIBUTE.md](CONTRIBUTE.md)
- Security Policy: [SECURITY.md](SECURITY.md)
