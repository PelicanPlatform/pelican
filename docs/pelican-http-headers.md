# Pelican HTTP Headers

This document describes the custom HTTP headers used throughout the Pelican platform for communication between clients, directors, origins, caches, and other components.

## Table of Contents

- [Request Headers](#request-headers)
  - [X-Pelican-Timeout](#x-pelican-timeout)
  - [X-Pelican-JobId](#x-pelican-jobid)
  - [X-Pelican-Debug](#x-pelican-debug)
  - [X-Pelican-User](#x-pelican-user)
  - [X-Transfer-Status](#x-transfer-status)
  - [X-Pelican-Object-Metadata](#x-pelican-object-metadata)
  - [X-Pelican-Accept-Redirect](#x-pelican-accept-redirect)
  - [X-Pelican-Recall](#x-pelican-recall)
  - [X-Pelican-Coordinate](#x-pelican-coordinate)
  - [X-Pelican-Client-Location](#x-pelican-client-location)
- [Response Headers](#response-headers)
  - [X-Pelican-Authorization](#x-pelican-authorization)
  - [X-Pelican-Token-Generation](#x-pelican-token-generation)
  - [X-Pelican-Namespace](#x-pelican-namespace)
  - [X-Pelican-Broker](#x-pelican-broker)
  - [X-Pelican-JobId](#x-pelican-jobid-response)
  - [X-Transfer-Status](#x-transfer-status-trailer)
  - [X-Pelican-Metadata-Status](#x-pelican-metadata-status)
  - [X-Pelican-Metadata-Query-Url / X-Pelican-Metadata-Manage-Url](#x-pelican-metadata-query-url--x-pelican-metadata-manage-url)
  - [X-Pelican-File-Target](#x-pelican-file-target)
  - [X-Pelican-Locality](#x-pelican-locality)
  - [X-Pelican-Recall-Status](#x-pelican-recall-status)
  - [X-Pelican-Request-Capability](#x-pelican-request-capability)
  - [X-Pelican-Client-Location-Applied](#x-pelican-client-location-applied)
- [Metadata Webhook Headers (Origin → External Catalog)](#metadata-webhook-headers-origin--external-catalog)
  - [X-Pelican-Idempotency-Key](#x-pelican-idempotency-key)
- [Storage Plugin Headers (Origin ↔ Storage Plugin)](#storage-plugin-headers-origin--storage-plugin)
  - [X-Pelican-Delegate-Accept](#x-pelican-delegate-accept)
  - [X-Pelican-Delegate](#x-pelican-delegate)
  - [X-Pelican-Fd-Accept](#x-pelican-fd-accept)
  - [X-Pelican-Fd](#x-pelican-fd)
  - [X-Pelican-Fd-Length](#x-pelican-fd-length)
- [Other Headers](#other-headers)
  - [X-CSRF-Token](#x-csrf-token)

---

## Request Headers

Headers sent by clients or components making requests.

### X-Pelican-Timeout

**Direction:** Client → Director/Cache/Origin

**Purpose:** Specifies the timeout duration for the request.

**Format:** Duration string (e.g., `5s`, `100ms`, `1m30s`)

**Description:** This header allows clients to specify how long they are willing to wait for a response. The server uses this to set context timeouts and manage request lifecycles. If parsing fails, the header is ignored and a default timeout may be used.

**Example:**

```
X-Pelican-Timeout: 9.5s
```

**Related Code:**

- Used in client requests to director, cache, and broker
- Parsed using Go's `time.ParseDuration()`
- Can also be specified as a query parameter `pelican.timeout`

---

### X-Pelican-JobId

**Direction:** Client → Director/Cache/Origin

**Purpose:** Provides a unique identifier for tracking requests through the system.

**Format:** UUID string

**Description:** This header is used for request correlation and debugging. It allows administrators to trace a request as it flows through various Pelican components (client → director → cache/origin). The same job ID is propagated through all related requests.

**Example:**

```
X-Pelican-JobId: 550e8400-e29b-41d4-a716-446655440000
```

**Related Code:**

- Set by clients on initial requests
- Propagated to subsequent requests (e.g., HEAD requests before downloads)
- Can be extracted from context with canonical header key lookup

---

### X-Pelican-Debug

**Direction:** Client → Director

**Purpose:** Enables debug mode for the request.

**Format:** Boolean string (`"true"` or `"false"`)

**Description:** When set to `"true"`, the director returns additional debugging information in the response, including detailed redirect information stored in the context.

**Example:**

```
X-Pelican-Debug: true
```

**Usage:**

- Typically set when PELICAN_DEBUG environment variable is enabled in the client
- Helps developers and administrators troubleshoot routing and redirection issues

---

### X-Pelican-User

**Direction:** Pelican Server → OA4MP Server (internal)

**Purpose:** Passes authenticated user information to the OA4MP (OAuth for MyProxy) server.

**Format:** Base64-encoded JSON object

**Description:** This is an internal header used when proxying requests from the Pelican server to the OA4MP server. The JSON object contains user authentication information, groups, and allowed scopes.

**JSON Structure:**

```json
{
  "u": "username",
  "g": ["group1", "group2"],
  "s": ["scope1", "scope2"]
}
```

**Example:**

```
X-Pelican-User: eyJ1IjoidXNlcm5hbWUiLCJnIjpbImdyb3VwMSJdLCJzIjpbInNjb3BlMSJdfQ==
```

**Notes:**

- This is a workaround for OA4MP 5.4.x limitations with the device authorization grant
- The header is set/deleted internally and should not be sent by external clients

---

### X-Transfer-Status

**Direction:** Client → Cache/Origin

**Purpose:** Requests that the server send transfer status information in HTTP trailers.

**Format:** Boolean string (`"true"`)

**Description:** When set to `"true"` and the client supports trailers (indicated by `TE: trailers`), the server will include an `X-Transfer-Status` trailer in the response with detailed transfer status information.

**Example:**

```
X-Transfer-Status: true
TE: trailers
```

**Notes:**

- Client must support HTTP trailers
- Used in conjunction with the `TE` header
- Response status is sent in the trailer (see [X-Transfer-Status Trailer](#x-transfer-status-trailer))

---

### X-Pelican-Object-Metadata

**Direction:** Client → Origin (V2 / POSIXv2 origin)

**Purpose:** Attaches uploader-supplied custom metadata to an object on upload, to be forwarded to the origin's configured metadata catalog when object-commit publishing is enabled.

**Format:** A single [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) Structured-Fields **dictionary**.

**Description:** On a `PUT`, the origin parses this header and inlines its typed key/value pairs into the `object` field of the outbound webhook JSON. Structured Fields are used (rather than embedding JSON in a header) so values keep their type across intermediaries — e.g. `run_number=4172` round-trips as a JSON integer. The reserved keys `path`, `size`, `etag`, and `created_at` are origin-computed and cannot be overridden by the client. The client rejects a custom key that collides with a reserved key before sending the request, and the origin independently ignores (overwrites) any colliding key that still arrives.

**Example:**

```
X-Pelican-Object-Metadata: experiment="atlas", run_number=4172, is_test=?0
```

**Notes:**

- Only meaningful when `Origin.Metadata.Enabled` is true for the export.
- See the [metadata publish design doc](metadata-publish-design.md) for the full webhook contract.

---

### X-Pelican-Accept-Redirect

**Direction:** Client → Cache

**Purpose:** Tells a cache which non-HTTP URL schemes this client is able to follow if it is redirected to one.

**Format:** A comma-separated list of URL schemes, or of tokens naming a scheme and a condition. The one defined today is `file-verified`: the client can follow a `file://` redirect, and will first check that the directory it reaches is the one the cache names in [X-Pelican-File-Target](#x-pelican-file-target).

**Description:** A cache that has tiered an object to storage the client also has direct access to can answer a request by redirecting to that storage rather than sending the bytes itself. When the redirect target is `http`/`https` no advertisement is needed, since every client can follow it. Anything else only works if the client is in a position to use it, and nothing observable about a request says whether it is — the same subnet does not imply the same mount, and a containerized client can share a host without sharing a mount namespace. So the client states what it can follow and the cache sends such a redirect only to a client that asked.

Silence means "none", which is what keeps the default behavior unchanged for every existing client.

**Example:**

```
X-Pelican-Accept-Redirect: file-verified
```

**Notes:**

- The Pelican client sends `file-verified` only when `Client.FileRedirectRoots` is non-empty and the platform reports inodes (not on Windows), and refuses to read a path outside those roots even if a cache sends one anyway.
- A cache sends a `file://` redirect only to a client that advertises `file-verified`; a bare `file` is not enough. Whoever can rearrange a directory above the cache's could rename it away and put their own in its place, and a client that did not check would read their files.
- This is an assertion by the client about itself and cannot be verified by the cache, which is why it is required rather than inferred: a cache must never direct a client to read an unrelated local file.
- Enabling it grants the cache a say in which local paths the client reads, so it is off by default. See `Client.FileRedirectRoots` for the full rationale.

### X-Pelican-Recall

**Direction:** Client → Origin (on `GET`)

**Purpose:** Asks the origin to stage the object from archival storage if it is not online.

**Format:** An RFC 9651 dictionary, which may be empty: `lifetime`, a whole number of seconds the object should stay online once staged, which the origin caps. Other keys are ignored, including the `wait` of earlier versions.

**Description:** Needs a token with the `storage.stage` scope for the object as well as permission to read it; without it the answer is `403 Forbidden`, whether or not the object is online. If the object is online it is returned; otherwise the origin starts staging it, or joins the client's staging of it already under way, and answers at once with `409 Conflict`, carrying [`X-Pelican-Recall-Status`](#x-pelican-recall-status), `Retry-After` (seconds to wait before reading again) and `Location` (the URL to read again). The client reads again until it gets the object, or follows the stage request.

**Example:**

```
X-Pelican-Recall: lifetime=3600
```

**Notes:**

- See [X-Pelican-Recall-Status](#x-pelican-recall-status) and [X-Pelican-Request-Capability](#x-pelican-request-capability) for what the origin sends back.
- The origin ignores this header on exports without an `Archive` block, and where `DisableRecallOnRead` is set.
- The read and the stage may be allowed by different tokens; the stage request then belongs to the account of the token that allows the stage.
- Caches never send it, and do not pass it on.

---

### X-Pelican-Coordinate

**Direction:** Client → Director

**Purpose:** Declares the client's own location for the director's sort of origins and caches.

**Format:** `lat=<degrees>,long=<degrees>`, in decimal degrees.

**Description:** The Pelican client sends this header when `GeoLocation` is set in its configuration. The director places the client at these coordinates instead of looking up its address. A malformed value is ignored.

**Example:**

```
X-Pelican-Coordinate: lat=43.0739,long=-89.3848
```

---

### X-Pelican-Client-Location

**Direction:** Client → Director

**Purpose:** Asks the director to sort origins and caches for another location than the one the request comes from.

**Format:** Either `ip=<address>`, an IPv4 or IPv6 address without a zone, or `lat=<degrees>,long=<degrees>`, in decimal degrees. Keys are lowercase and appear once; the two forms cannot be mixed.

**Description:** A service asking on behalf of another host sends this header, for example an access point choosing caches for the execution point a job will run on. The director locates an `ip=` address the way it locates a client's own address, including `GeoIPOverrides`, and uses `lat=`/`long=` coordinates as they are. The header outranks `X-Pelican-Coordinate`.

The location is used only to sort. Logs, metrics and every other use of the client's address still see the address the request came from; with `X-Pelican-Debug`, the decision information reports that address as `ipAddr` and the header's value as `locationHint`.

A malformed value is answered with `400 Bad Request`. A director with `Director.EnableClientLocationHint` set to false ignores the header. A director that sorted for the location says so in the [`X-Pelican-Client-Location-Applied`](#x-pelican-client-location-applied) response header.

**Example:**

```
X-Pelican-Client-Location: ip=203.0.113.7
X-Pelican-Client-Location: lat=43.07,long=-89.40
```

**Related Code:**

- Go callers set it with `client.WithDirectorClientLocation`.

---

## Response Headers

Headers returned by directors, origins, and caches in their responses.

### X-Pelican-Authorization

**Direction:** Director → Client

**Purpose:** Informs the client about token issuers that can provide authorization tokens for the requested resource.

**Format:** Comma-separated list of issuer URLs

**Description:** This header is sent by the director when a request is made for a resource that requires authentication. It lists the issuer(s) that can provide valid tokens for accessing the resource.

**Field Structure:**

```
issuer=<issuer_url>[, issuer=<issuer_url>, ...]
```

**Example:**

```
X-Pelican-Authorization: issuer=https://get-your-tokens.org, issuer=https://get-your-tokens2.org
```

**Usage:**

- Sent only for namespaces that require authentication
- Client can use these issuers to obtain valid access tokens
- Multiple issuers may be listed if the namespace accepts tokens from multiple sources

**CORS:**

- Exposed via `Access-Control-Expose-Headers` for web clients

---

### X-Pelican-Token-Generation

**Direction:** Director → Client

**Purpose:** Provides information about how to generate tokens for the requested resource.

**Format:** Comma-separated key-value pairs

**Description:** This header guides clients on the token generation strategy and parameters needed to obtain access to protected resources.

**Fields:**

- `issuer`: The credential issuer URL
- `base-path`: The base path for which the token should be scoped
- `strategy`: The token generation strategy (e.g., `OAuth2`, `Vault`)
- `max-scope-depth`: Maximum depth for token scopes (integer)

**Example:**

```
X-Pelican-Token-Generation: issuer=https://get-your-tokens.org, base-path=/foo/bar, max-scope-depth=2, strategy=OAuth2
```

**Notes:**

- Only sent for authenticated namespaces
- The `base-path` may be omitted if not available
- A `max-scope-depth` of 0 indicates the header should not be sent

**CORS:**

- Exposed via `Access-Control-Expose-Headers` for web clients

---

### X-Pelican-Namespace

**Direction:** Director → Client

**Purpose:** Provides metadata about the namespace that serves the requested resource.

**Format:** Comma-separated key-value pairs

**Description:** This header contains information about the namespace properties, including whether authentication is required and where to access directory listings.

**Fields:**

- `namespace`: The namespace path (e.g., `/foo/bar`)
- `require-token`: Boolean indicating if token authentication is required (`true` or `false`)
- `collections-url`: (Optional) URL for accessing directory listings/collections

**Example:**

```
X-Pelican-Namespace: namespace=/foo/bar, require-token=true, collections-url=https://my-collections.com
```

**Notes:**

- The `collections-url` is only included if:
  - Both the namespace and origin allow directory listings
  - For authenticated namespaces, the origin has an `AuthURL`
  - For public namespaces, the origin has a regular URL
- Used by clients to determine authentication requirements and discover additional namespace capabilities

**CORS:**

- Exposed via `Access-Control-Expose-Headers` for web clients

---

### X-Pelican-Broker

**Direction:** Director → Client

**Purpose:** Provides the broker URL for the origin serving the requested resource.

**Format:** Single URL string

**Description:** This header contains the broker service URL associated with the origin. The broker is used for connection reversing, allowing origins (or the admin interface of a cache, in the future) to be behind firewalls.

**Example:**

```
X-Pelican-Broker: https://broker.example.com
```

**Notes:**

- Only included if the origin advertises a broker URL
- Typically sent with origin ads (not cache ads)

---

### X-Pelican-JobId (Response)

**Direction:** Director → Client

**Purpose:** Returns the request ID assigned by the director for tracking purposes.

**Format:** UUID string

**Description:** The director generates and returns a unique job ID for each request, which can be used to correlate requests across the system for debugging and monitoring.

**Example:**

```
X-Pelican-JobId: 550e8400-e29b-41d4-a716-446655440000
```

**Notes:**

- Automatically generated by the director if not provided in the request
- Can be used to trace request flow through logs

---

### X-Transfer-Status (Trailer)

**Direction:** Cache/Origin → Client (as HTTP Trailer)

**Purpose:** Provides detailed status information about the file transfer after the response body.

**Format:** HTTP status code followed by status text

**Description:** This trailer is sent at the end of the response body when the client requests it via the `X-Transfer-Status` request header. It indicates whether the transfer completed successfully or encountered errors.

**Format:**

```
<status_code>: <status_text>
```

**Examples:**

```
X-Transfer-Status: 200: OK
X-Transfer-Status: 500: Unable to read test.txt; input/output error
X-Transfer-Status: 500: unexpected EOF
```

**Note:** The format includes a colon and space after the status code, followed by the status text (e.g., "200: OK" or "500: error message").

**Notes:**

- Sent as an HTTP trailer (after the response body)
- Only sent if client sets `X-Transfer-Status: true` and `TE: trailers` headers
- Allows error reporting even after response headers have been sent
- Client must support HTTP trailers to receive this information

---

### X-Pelican-Metadata-Status

**Direction:** Origin → Client (on the upload `PUT` response)

**Purpose:** Tells the uploading client the outcome of the origin's *initial* attempt to publish the object-commit event to the metadata catalog.

**Format:** One of `published`, `queued`, `rejected`.

**Description:** When metadata publishing is enabled, the origin makes one synchronous publish attempt during the `PUT` so the client learns the result immediately:

- `published` — the catalog accepted the event on the first try (nothing left to track).
- `queued` — the first attempt failed transiently; the origin durably queued the event and a background worker will retry (eventual mode only). Accompanied by the query/manage URLs below.
- `rejected` — the catalog permanently refused the event (HTTP 422); it will not be retried. Accompanied by the query/manage URLs so the client can inspect / clean it up.

In transactional mode a failed publish fails the `PUT` itself (5xx), so only `published` is ever reported there.

**Example:**

```
X-Pelican-Metadata-Status: queued
```

---

### X-Pelican-Metadata-Query-Url / X-Pelican-Metadata-Manage-Url

**Direction:** Origin → Client (on the upload `PUT` response, eventual mode)

**Purpose:** Give the uploader unguessable **capability URLs** to check on, and cancel, its own queued publish — without needing a separate bearer token. Possession of the URL is the authorization.

**Format:** Absolute URL.

**Description:** Sent only when the event persists in the queue (`queued` or `rejected`). Each URL embeds a long random per-object token:

- **Query URL** — `GET` returns the current publish state (`pending`/`rejected`, attempt count, last error). Read-only.
- **Manage URL** — `GET` also returns state; `DELETE` cancels/deletes the queued publish. The manage token is required to cancel; the query token cannot.

A `GET` that returns `404` means the token is unknown *or* the publish already completed successfully (successful rows are deleted). Operators can also manage the queue through the admin API (which is gated by the origin admin scope) — these capability URLs are the client-facing equivalent scoped to a single object.

**Example:**

```
X-Pelican-Metadata-Query-Url: https://origin.example.org:8447/api/v1.0/origin_ui/metadata_publish/8Zreal0Random1Token2Here
X-Pelican-Metadata-Manage-Url: https://origin.example.org:8447/api/v1.0/origin_ui/metadata_publish/9OtherRandomManageToken3
```

---

### X-Pelican-File-Target

**Direction:** Cache → Client (on a `307` redirect to a `file://` URL)

**Purpose:** Identifies the directory a `file://` redirect points into, so the client can check it is the cache's before reading anything from it.

**Format:** URL query encoding of three fields: `root`, the directory's absolute path as the cache sees it; `inode`, its inode number; and `id`, the ID the cache keeps in `objects/.pelican-cache-id` below it.

**Description:** The client opens `root` within its `Client.FileRedirectRoots`, checks that the directory's inode is `inode` and that its identity file holds `id`, and only then opens the redirected path, relative to that open directory. The inode defeats a directory swapped in at the same path: the original still exists under another name, so the replacement cannot have its inode. The ID tells apart a different filesystem mounted at the same path, whose directory might share the inode number. No device number is sent, since on a network filesystem each host's kernel assigns its own when the filesystem is mounted. Each transfer engine in the client keeps a checked directory open for as long as the engine runs and reads every later object through it, so a swap made after the check never reaches that engine. A redirect naming a different inode or ID, as after the cache's directory is recreated, is checked afresh.

**Example:**

```
X-Pelican-File-Target: id=0b1e6c1a-4a8e-4d47-9a51-3f3f5b1c2d10&inode=1835012&root=%2Fmnt%2Fshared%2Fpelican-cache
```

**Notes:**

- A redirect without this header, or whose directory does not match it, is refused, and the client reads nothing.
- On a filesystem whose clients do not all see the same inode numbers (some FUSE filesystems, CIFS mounted with `noserverino`), the check fails and the object is not read from the filesystem.

---

### X-Pelican-Locality

**Direction:** Origin → Client (on `HEAD` and `GET` responses)

**Purpose:** Says whether an object's data can be read now or is in archival storage.

**Format:** A comma-separated list of the object's copies, `online` and `nearline`, or one of `lost`, `unavailable` or `empty`.

**Description:** `online` means the object can be read now. `nearline` means a copy is in archival storage, such as tape or a cloud archive tier; an object that is only `nearline` must be staged before it can be read. An object that is both can be read now and also has an archive copy. `lost` means no recoverable copy exists, `unavailable` that the data is temporarily unreachable, and `empty` that the object has no data. The same value is available in `PROPFIND` responses as the `locality` property in the `https://pelicanplatform.org/webdav` namespace.

**Example:**

```
X-Pelican-Locality: online, nearline
```

**Notes:**

- An origin sends this header only for exports configured with an `Archive` block (see `Origin.Exports`).
- A `GET` of an object that is only `nearline` is refused with `409 Conflict` and an `application/problem+json` body whose `type` is `https://pelicanplatform.org/errors/object-nearline`. That response always carries `X-Pelican-Locality: nearline`, on any export that can tell a nearline object (an `s3v2` export, or any with an `Archive` block), so a client can tell it from other conflicts.
- A `HEAD` of a nearline object succeeds and reports the object's size and other metadata.
- A third-party `COPY` whose source object is nearline is refused by the destination with the same `409 Conflict`, nearline problem and `X-Pelican-Locality: nearline`. If the source refuses the destination's read for another reason, the destination answers `424 Failed Dependency` when the source would refuse again (another `4xx`) and `502 Bad Gateway` when the failure may pass (`5xx`, `408` or `429`), with an `application/problem+json` body whose `type` is `https://pelicanplatform.org/errors/tpc-source-refused`. Either problem carries the source's status in its `sourceStatus` member.

### X-Pelican-Recall-Status

**Direction:** Origin → Client (on responses to a `GET` with [`X-Pelican-Recall`](#x-pelican-recall))

**Purpose:** Says how the recall of the object is going, and where to follow it.

**Format:** An RFC 9651 dictionary with two strings: `state`, the object's state in the stage request (`SUBMITTED`, `STARTED`, `COMPLETED`, `FAILED` or `CANCELLED`), and `request`, the stage request's URL.

**Description:** Sent on the `409 Conflict` that says the object is still nearline.

**Example:**

```
X-Pelican-Recall-Status: state="STARTED", request="https://origin.example.org:8443/api/v1.0/archive/stage/5f0c8a4e-…"
```

### X-Pelican-Request-Capability

**Direction:** Origin → Client (on responses to a `GET` with [`X-Pelican-Recall`](#x-pelican-recall))

**Purpose:** Gives the client the manage capability of the stage request its `GET` created.

**Format:** A secret, to be presented as a bearer token.

**Description:** The capability by itself authorizes following, cancelling, releasing and deleting that one stage request, as the `capability` in the answer to a stage request does. It is sent on the `409 Conflict` that answers the `GET` that made the request. A `GET` that joined a recall already under way does not receive one.

**Example:**

```
X-Pelican-Request-Capability: pelican-stage-v1.manage.Zm9v…
```

---

### X-Pelican-Client-Location-Applied

**Direction:** Director → Client

**Purpose:** Reports that the director sorted origins and caches for the location named in the request's [`X-Pelican-Client-Location`](#x-pelican-client-location) header.

**Format:** The canonical form of that header's value: `ip=<address>` or `lat=<degrees>,long=<degrees>`.

**Description:** The director sets this header on a response whose servers it sorted for the hinted location: object and origin redirects and the `Link` header listing the servers. It is absent when the request carried no hint, when `Director.EnableClientLocationHint` is false, and when the configured sort does not use the client's location (`random`). A caller can use it to tell a director that honors the hint from one that predates it, without `X-Pelican-Debug`.

**Example:**

```
X-Pelican-Client-Location-Applied: ip=203.0.113.7
X-Pelican-Client-Location-Applied: lat=43.07,long=-89.4
```

---

## Metadata Webhook Headers (Origin → External Catalog)

Headers the origin sets on the outbound object-commit webhook `POST` to a configured external metadata catalog.

### X-Pelican-Idempotency-Key

**Direction:** Origin → External Catalog

**Purpose:** Lets the catalog dedupe redelivered events (the origin retries on failure, so the same event may arrive more than once).

**Format:** UUID string (the event's `id`, repeated from the JSON body).

**Description:** Every webhook `POST` carries this header set to the event's stable UUIDv4. Receivers that prefer HTTP-level dedup can key off it without parsing the body; the same value also appears as `id` in the JSON. The non-RFC `Idempotency-Key` name (still an IETF draft) is namespaced with the `X-Pelican-` prefix per project convention.

**Example:**

```
X-Pelican-Idempotency-Key: 8d9d5f3e-4f5b-4f1e-9c1f-2a8a7b1d6c43
```

**Notes:**

- The `POST` is also authenticated with a `Bearer` JWT carrying the `pelican.metadata:/<namespace>` scope (see the [metadata publish design doc](metadata-publish-design.md)).

---

## Storage Plugin Headers (Origin ↔ Storage Plugin)

Headers exchanged between an origin with `Origin.StorageType: plugin` and its storage plugin, over the plugin's Unix socket. They never appear on a client's connection. The [storage plugin design doc](storage-plugin-design.md) has the full protocol.

### X-Pelican-Delegate-Accept

**Direction:** Origin → Storage Plugin

**Purpose:** Tells the plugin that it may answer this read with a delegation instead of the object's bytes.

**Format:** The protocol version, currently `1`.

**Description:** The origin sends this on every read `GET` to a plugin. A plugin that understands it may reply with an `X-Pelican-Delegate` response; a plugin that does not, or that chooses to stream this object, answers with the bytes as usual. A request without this header must always be answered with the bytes.

**Example:**

```
X-Pelican-Delegate-Accept: 1
```

### X-Pelican-Delegate

**Direction:** Storage Plugin → Origin

**Purpose:** Marks a response whose body tells the origin where to fetch the object's bytes, rather than containing them.

**Format:** The protocol version, currently `1`. The body is a JSON object with either `url` (an absolute `https` URL) or `chunks` (the pieces a stored object is split into, each with `offset`, `length`, `url` and optionally `start` and `header`), and optionally `header` (request headers to send) and `expires` (an RFC 3339 time).

**Description:** On receiving this, the origin issues its own range `GET` to `url` with the given headers and streams the result to the client, so the bytes never cross the plugin's socket. The origin reuses the delegation for later ranges of the same open file until `expires`, and asks the plugin again once if the target refuses it.

**Example:**

```
HTTP/1.1 200 OK
X-Pelican-Delegate: 1
Content-Type: application/json

{"url": "https://storage.example/objects/abc123", "header": {"X-Api-Key": "..."}, "expires": "2026-12-19T15:04:05Z"}
```

**Notes:**

- Only sent in reply to a request carrying `X-Pelican-Delegate-Accept`.
- `header` may not set `Range` or `Host`; the origin supplies those.
- `chunks` must cover the object exactly, in order from offset 0; see `docs/storage-plugin-design.md` for how reads map onto them.

### X-Pelican-Fd-Accept

**Direction:** Origin → Storage Plugin

**Purpose:** Tells a storage plugin that it may answer this read by passing an open file descriptor.

**Format:** The protocol version, currently `1`.

**Description:** The origin sends this on read `GET`s when it can receive descriptors, which is on Unix. The request is the only one on its connection. A plugin that does not understand it, or has no descriptor for this object, answers with the bytes or a delegation as usual.

**Example:**

```
X-Pelican-Fd-Accept: 1
```

### X-Pelican-Fd

**Direction:** Storage Plugin → Origin

**Purpose:** Marks a response that carries an open file descriptor, attached with `SCM_RIGHTS` to the response's header bytes, instead of the object's bytes.

**Format:** The protocol version, currently `1`.

**Description:** A regular file must hold the whole object at matching offsets; the origin keeps it for the rest of the client's read and serves every range from it. A pipe or socket must carry the object's bytes from the request's range offset, and the response must also carry `X-Pelican-Fd-Length`. The origin refuses any other kind of descriptor.

**Example:**

```
HTTP/1.1 200 OK
X-Pelican-Fd: 1
Content-Length: 0
Connection: close
```

**Notes:**

- Only sent in reply to a request carrying `X-Pelican-Fd-Accept`.
- The plugin must close the connection after the response, and should keep its copy of the descriptor open until the origin closes its end.

### X-Pelican-Fd-Length

**Direction:** Storage Plugin → Origin

**Purpose:** Gives the number of bytes a passed pipe or socket will carry.

**Format:** A non-negative decimal integer.

**Description:** Required with `X-Pelican-Fd` when the descriptor is a pipe or socket; it must equal the object's size less the request's range offset. The origin fails the read if the stream ends before that many bytes.

**Example:**

```
X-Pelican-Fd-Length: 1048576
```

---

## Other Headers

### X-CSRF-Token

**Direction:** Server → Web Client

**Purpose:** Provides CSRF (Cross-Site Request Forgery) protection for web UI requests.

**Format:** Token string

**Description:** This header contains a CSRF token that must be included in state-modifying requests (POST, PUT, DELETE) to the Pelican web UI. The token is validated server-side to prevent CSRF attacks.

**Notes:**

- Generated using the Gorilla CSRF package
- Shares the same authentication key as the session secret
- Invalid CSRF tokens result in HTTP 403 Forbidden responses
- Missing or invalid authentication tokens result in HTTP 401 Unauthorized responses
- Uses `SameSite=Strict` mode for additional security

---

## Standard Headers Used by Pelican

In addition to custom headers, Pelican also uses standard HTTP headers:

### Authorization

- **Format:** `Bearer <token>`
- **Purpose:** Carries authentication tokens (typically SciTokens or JWTs)
- **Used by:** Clients, directors, origins, caches

### User-Agent

- **Format:** `pelican-<component>/<version>` (e.g., `pelican-client/7.8.0`)
- **Purpose:** Identifies the Pelican component and version making the request
- **Used by:** All Pelican components

### Link

- **Purpose:** Provides metalink-formatted list of redirect servers with priorities
- **Format:** RFC 5988 Web Linking format
- **Used by:** Director responses for client-side load balancing

### Content-Type

- **Purpose:** Standard MIME type header for request/response bodies
- **Common values:** `application/json`, `application/xml`

### Want-Digest / Digest

- **Purpose:** Checksum verification for file transfers
- **Supported algorithms:** CRC32C, MD5
- **Used by:** Clients and servers for data integrity verification

---

## CORS Configuration

The following Pelican headers are configured for CORS (Cross-Origin Resource Sharing) requests:

**Access-Control-Expose-Headers:**

- `X-Pelican-User` (exposed but currently only used internally)
- `X-Pelican-Timeout`
- `X-Pelican-Token-Generation`
- `X-Pelican-Authorization`
- `X-Pelican-Namespace`

**Note:** While `X-Pelican-User` is included in the CORS exposed headers configuration, it is currently only used internally between the Pelican Server and OA4MP Server and is not set by the director in client responses. The CORS configuration may be prepared for future use or is overly permissive.

**Additional Note:** There is a TODO in the codebase to potentially add more headers to `Access-Control-Allow-Headers`:

- Currently allowed: `Content-Type`, `Authorization`, `Depth`
- Potential additions: `X-Pelican-User`, `X-Pelican-Timeout`, `X-Pelican-Token-Generation`, `X-Pelican-Authorization`, `X-Pelican-Namespace`

---

## Header Precedence and Fallbacks

### X-Pelican-Timeout

Can be specified in two ways (in order of precedence):

1. Query parameter: `?pelican.timeout=5s`
1. HTTP header: `X-Pelican-Timeout: 5s`

### X-Pelican-JobId

- If provided by client in request, it is propagated through the system
- If not provided, the director generates a new UUID
- The same job ID is used for all related requests (HEAD, GET, etc.)

---

## Implementation Notes

### Header Parsing

Most Pelican headers use a key-value format that is parsed using the `utils.HeaderParser` function:

```
key1=value1, key2=value2, key3=value3
```

This format is used by:

- `X-Pelican-Namespace`
- `X-Pelican-Token-Generation`

### Canonical Header Keys

When looking up headers from HTTP request objects, Pelican sometimes uses `http.CanonicalHeaderKey()` to ensure proper case handling:

```go
canonicalKey := http.CanonicalHeaderKey("X-Pelican-JobId")
if jobID := ctx.Request.Header[canonicalKey]; len(jobID) > 0 {
    // Use jobID
}
```

### Director Header Generation

The director generates several response headers through dedicated functions:

- `generateXAuthHeader()` - Creates `X-Pelican-Authorization`
- `generateXTokenGenHeader()` - Creates `X-Pelican-Token-Generation`
- `generateXNamespaceHeader()` - Creates `X-Pelican-Namespace`
- `generateXBrokerHeader()` - Creates `X-Pelican-Broker`
- `generateXJobIdHeader()` - Creates `X-Pelican-JobId`

---

## Version History

This documentation is current as of Pelican version 7.x. Header behavior may change in future versions. Check the source code or release notes for the most up-to-date information.

---

## Related Documentation

- [Pelican Architecture](https://docs.pelicanplatform.org/)
- [Token Authentication](https://docs.pelicanplatform.org/)
- [Director API](https://docs.pelicanplatform.org/)

---

## Contributing

If you find any inaccuracies in this documentation or notice new headers that should be documented, please open an issue or pull request on the [Pelican GitHub repository](https://github.com/PelicanPlatform/pelican).
