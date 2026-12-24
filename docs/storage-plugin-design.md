# Origin Storage Plugin Design

## 1. Overview

A storage plugin lets an origin serve data from a storage system that Pelican has no backend for, without that backend's code living in Pelican. The plugin is a separate program that speaks HTTP/1.1 WebDAV on a Unix socket. The origin does everything it does for any other native ("v2") backend: authorization, the federation's view of the namespace, rate limiting, metrics, transfer records and TLS to clients. It then forwards each request it has allowed to the plugin.

The motivating case is a one-off storage service, reached through its own custom HTTPS API, whose lifetime is uncertain. Merging a backend for it into Pelican would commit the project to maintaining code that few sites use and that may soon be dead. A plugin keeps that code with the site that needs it.

### 1.1 Goals

- An external program can back an origin's exports, with no Pelican change per storage system.
- The protocol is one that plugin authors already know and can test by hand: `curl --unix-socket` works against a plugin.
- A plugin written in Go is a few dozen lines, and its filesystem code ports into Pelican mechanically if the backend later earns a place there.
- Bulk data does not have to cross the plugin. For storage reached over HTTPS, the origin can fetch the bytes itself (§4.5), so a plugin costs no more copies than the `httpsv2` backend. For storage with local file descriptors, the plugin can hand the origin the descriptor (§4.6).
- The origin manages the plugin's process when asked: starting, restarting after a crash, and stopping on shutdown.

### 1.2 Non-goals

- A stable ABI for in-process plugins. Go plugins (`-buildmode=plugin`) tie a plugin to the exact toolchain and dependency versions of the origin binary, and a crash in one takes the origin with it.
- Letting a plugin make authorization decisions. The origin authorizes before forwarding; the plugin trusts the origin.
- Running on Windows with an origin-managed plugin (§5.5).

## 2. Architecture

```
client ──TLS──▶ origin ──HTTP/1.1 over Unix socket──▶ plugin ──(its own protocol)──▶ storage
                  │                                                                      ▲
                  └──────────── delegated reads: HTTPS range GETs (§4.5) ────────────────┘
```

The origin's `plugin` storage type is the `httpsv2` backend's filesystem pointed at a Unix socket instead of a URL, plus three changes:

1. The transport dials the plugin's socket.
1. Checksums pass through: a client's `Want-Digest` on HEAD is forwarded and the plugin's `Digest` values returned (§4.4).
1. A plugin may answer a read with a *delegation* (§4.5) or an open file descriptor (§4.6) instead of the bytes.

All of an origin's exports go to one plugin. An export's `StoragePrefix` names a directory in the plugin's namespace, so one plugin can back several exports, and the plugin sees paths such as `/data/run7/file` for an export with `StoragePrefix: /data`.

## 3. Configuration

```yaml
Origin:
  StorageType: plugin
  # Either have the origin run the plugin...
  StoragePluginCommand: ["/usr/libexec/pelican/my-storage-plugin", "--config", "/etc/my-storage.yaml"]
  # Variables the origin-run plugin gets beyond the defaults (§5.1):
  # StoragePluginEnv: ["HTTPS_PROXY", "MY_STORAGE_REGION=us-west"]
  # ...or connect to one run by something else (systemd, a container sidecar):
  # StoragePluginSocket: /run/my-storage-plugin/plugin.sock
  Exports:
    - FederationPrefix: /my/namespace
      StoragePrefix: /data
      Capabilities: ["PublicReads", "Writes", "Listings", "DirectReads"]
```

Exactly one of `Origin.StoragePluginCommand` and `Origin.StoragePluginSocket` must be set. The choice between them is about who supervises the process; the protocol is the same.

## 4. Protocol

### 4.1 Transport

HTTP/1.1 over a Unix stream socket. The origin uses the placeholder host `storage-plugin` in request URLs; a plugin should ignore the `Host` header. The origin keeps a pool of idle connections and opens several concurrently, so a plugin must handle concurrent requests and keep-alive.

### 4.2 Methods

A plugin is a WebDAV server. Before serving its first request, the origin sends `OPTIONS /`, repeating it on each later request until one gets an answer. If the answer's `DAV` header is set or its `Allow` header lists `PROPFIND`, the origin uses WebDAV; otherwise it falls back to plain HTTP, where listings, `MKCOL` and `MOVE` are unavailable.

| Method               | Used for                                           | Notes                                                                        |
| -------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------- |
| `PROPFIND` (depth 0) | stat, and the first step of every open             | Must report size, modification time and, if available, `getetag`.            |
| `PROPFIND` (depth 1) | directory listings                                 |                                                                              |
| `GET`                | reads                                              | Always carries `Range: bytes=N-`. Answer `206`, or `200` only when `N` is 0. |
| `HEAD`               | checksums (§4.4); stat in plain-HTTP mode          |                                                                              |
| `PUT`                | writes                                             | The body is streamed; it is chunked unless the client declared a length.     |
| `MKCOL`              | creating missing parent directories before a `PUT` | `405` for an existing collection is tolerated.                               |
| `DELETE`, `MOVE`     | delete, rename                                     |                                                                              |

A Go plugin built on `storage_plugin.NewHandler` gets all of this from `golang.org/x/net/webdav` by implementing `webdav.FileSystem`.

### 4.3 What the plugin is told about a request

The origin forwards `X-Pelican-JobId` and `X-Pelican-Timeout` when the client sent them (see `docs/pelican-http-headers.md`). It does not forward the client's token or identity. A plugin that needs a per-user identity is future work (§9).

### 4.4 Checksums

When a client sends `HEAD` with `Want-Digest`, the origin forwards that header to the plugin and returns the plugin's `Digest` values (RFC 3230, for example `md5=<base64>`) to the client. A plugin returns digests only for the algorithms it can supply cheaply, and none at all if it has none; the origin then omits the `Digest` header. In Go, implementing `storage_plugin.Digester` is enough.

### 4.5 Read delegation

On every read `GET`, the origin adds `X-Pelican-Delegate-Accept: 1`. A plugin may then answer with a pointer to the bytes instead of the bytes:

```http
HTTP/1.1 200 OK
X-Pelican-Delegate: 1
Content-Type: application/json
Cache-Control: no-store

{"url": "https://storage.example/objects/abc123?sig=…",
 "header": {"X-Api-Key": "…"},
 "expires": "2026-12-19T15:04:05Z"}
```

| Field     | Meaning                                                                                             |
| --------- | --------------------------------------------------------------------------------------------------- |
| `url`     | Absolute `https` URL to `GET`. Exactly one of `url` and `chunks` is required.                       |
| `chunks`  | The pieces the object is stored in (§4.5.1).                                                        |
| `header`  | Headers to send with every `GET`, such as a credential or signature. May not set `Range` or `Host`. |
| `expires` | Optional. After this time the origin asks the plugin again instead of reusing the delegation.       |

The origin then `GET`s `url` itself with `header` and its own `Range: bytes=N-`, and streams the response to the client. The target must therefore serve any byte range of the object, answering `206` (or `200` for a range starting at 0).

The body is limited to 1 MiB.

#### 4.5.1 Chunked objects

Storage that keeps an object in pieces (multipart uploads, fixed-size blocks, several objects packed into one blob) answers with `chunks` instead of `url`:

```json
{"chunks": [
   {"offset": 0,       "length": 8388608, "url": "https://storage.example/obj/part0"},
   {"offset": 8388608, "length": 4194304, "url": "https://storage.example/pack7", "start": 1048576,
    "header": {"X-Pack-Key": "…"}}
 ],
 "header": {"X-Api-Key": "…"},
 "expires": "2026-12-19T15:04:05Z"}
```

| Field    | Meaning                                                                                                       |
| -------- | ------------------------------------------------------------------------------------------------------------- |
| `offset` | Where the chunk begins in the object.                                                                         |
| `length` | The chunk's size in bytes; positive.                                                                          |
| `url`    | Absolute `https` URL holding the chunk.                                                                       |
| `start`  | Optional, default 0. Where the chunk begins in the target.                                                    |
| `header` | Optional. Headers for this chunk only, added to the delegation's `header` and replacing any of the same name. |

The chunks must cover the object exactly and in order: the first starts at offset 0, each starts where the one before it ends, and the last ends at the object's size as the plugin lists it. The origin checks this before using any of them and fails the read otherwise, so a wrong map is an error rather than wrong bytes.

To read object byte *N* in a chunk, the origin sends `Range: bytes=S-E` to the chunk's `url`, with *S* = `start` + (*N* − `offset`) and *E* = `start` + `length` − 1. It stops after the chunk's last byte even if the target sends more, and fails the read if the target sends fewer. When a read reaches the end of a chunk, the origin opens the next chunk the same way it opens any read, so the reuse and refresh rules below apply to each chunk: a signature that lapses midway through a download is refreshed when the read reaches the next chunk.

Chunks must be plain byte ranges of the object. A compressed or encrypted chunk cannot be mapped onto object offsets; a plugin should stream such an object, or decode it into a pipe and pass that (§4.6).

Rules the origin follows:

- **Reuse.** A delegation is kept on the open file and reused for every later range the client reads through it, until 5 seconds before `expires`. One client download costs one plugin round trip, however many ranges it reads.
- **Refresh.** If the target answers `401`, `403`, `404` or `410` to a reused delegation, the origin asks the plugin for a fresh one, once. A fresh delegation that fails is an error; there is no loop.
- **Isolation.** Nothing from the client's request reaches the target: not its token, not the `X-Pelican-*` headers. The target sees only what the plugin put in the delegation.
- **Transport security.** Every `url` must be `https`, and the origin refuses redirects to anything else. The origin verifies the target's certificate with the same trust store it uses for its other outbound connections.
- **Redirects.** The origin follows a target's redirects. On a redirect to a different host it sends only its own `Range`, not the delegation's `header`: those headers are credentials for the host the plugin named, and a storage service that redirects to a CDN or a presigned URL must not pass them on.
- **Checked answers.** A `206` must carry a `Content-Range` starting at the requested offset and, for a single `url`, giving the object's size; a `200` must be exactly the object's size. Some storage services answer an error with a `200` and a short text body, which would otherwise be served as the object's first bytes.
- **Opt-in per request.** A plugin may delegate some objects and stream others, for example objects its storage cannot serve by range. A request without `X-Pelican-Delegate-Accept` must always get the bytes, so a plugin stays testable with plain `curl`.

Writes are not delegated yet (§9).

### 4.6 Passing a file descriptor

When the origin can receive descriptors (on Unix), a read `GET` also carries `X-Pelican-Fd-Accept: 1`. A plugin whose data is behind a local file descriptor may then answer with the descriptor itself, attached with `SCM_RIGHTS` to the bytes of the response's status line and headers:

```http
HTTP/1.1 200 OK
X-Pelican-Fd: 1
X-Pelican-Fd-Length: 1048576
Content-Length: 0
Connection: close
```

The origin accepts two kinds of descriptor, distinguished by `fstat`:

| Kind           | What it must hold                                                                                                                                    | How the origin uses it                                                                                                                    |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Regular file   | The whole object, with the object's byte *N* at file offset *N*. Its size must match the `PROPFIND` size.                                            | Kept on the open file and read with `pread` for every later range the client reads through it, so later seeks never return to the plugin. |
| Pipe or socket | The object's bytes from the request's `Range` offset onward. `X-Pelican-Fd-Length` gives how many, and must equal the object's size less the offset. | Read once, to the end of that length. A stream that ends early fails the read. A later seek asks the plugin again.                        |

Anything else (a directory, a device) is refused and fails the read. A plugin that cannot pass a descriptor for a given object just answers with the bytes or a delegation instead.

Rules both sides follow:

- **One request per connection.** A request that offers to take a descriptor goes on a connection of its own, and the plugin answers with `Connection: close`. Go's HTTP client can return a connection to its pool before the caller sees the response, so a descriptor sent on a shared connection could be matched to the wrong request.
- **The plugin keeps its copy until the origin hangs up.** The origin closes the connection as soon as it has taken the descriptor. If the plugin closed its copy sooner, the descriptor's only reference could be in flight, and macOS's collector for in-flight Unix sockets has been seen to discard a passed socket's buffered data in that window. `storage_plugin` handles this; a plugin in another language should do the same.
- **Close-on-exec.** The origin marks a received descriptor close-on-exec. On Linux this is atomic with receipt; macOS has no such flag, so there is a brief window in which a process the origin starts on another thread could inherit it.
- **Cancellation.** The origin reads a pipe or socket without blocking, so a client that goes away interrupts the read.
- **Early close.** The origin closes a passed pipe or socket as soon as it no longer needs it, which may be before the end: the client went away, or moved to another offset. A plugin writing into it must expect `EPIPE`, and a plugin not written in Go must ignore `SIGPIPE`.

In Go, implementing `storage_plugin.FDReader` is enough; `ReadFD` is called with the object's name and the read's starting offset.

### 4.7 Behind the origin's storage cache

An origin with `Origin.StorageCacheLocation` set keeps local copies of what it reads from a plugin, as it does for remote backends, except for an export with an `Archive` block (§4.9), whose plugin keeps the online copies. The cache stores an object only if the plugin's `PROPFIND` reports a strong `getetag` for it, and pins every copy to that tag, so a plugin that wants its objects cached must give tags that change whenever an object's bytes do. A Go plugin does this by implementing `webdav.ETager` on its file information; without that, `x/net/webdav` derives a tag from size and modification time, which is only as good as the modification times the plugin reports.

The cache fills a copy with ranged `GET`s carrying `If-Match`, and without `X-Pelican-Delegate-Accept`, so the plugin streams those bytes itself (§9). It must answer `206` for the range asked, or `412` if the object has changed. `x/net/webdav` does both, given a file that seeks.

A copy is fresh for `Origin.StorageCacheDefaultMaxAge`, after which the cache revalidates it with one `PROPFIND`.

### 4.8 Failures

A plugin answers a request it cannot serve with a status that says why. The status matters because of what sits in front of the origin: a cache remembers a `404` as "no such object", so a rate limit or an outage reported as a `404` outlives the rate limit or the outage.

| The storage                     | Plugin answers                | Client sees                  |
| ------------------------------- | ----------------------------- | ---------------------------- |
| does not have the object        | `404`                         | `404`                        |
| refuses access (`401` or `403`) | `403`                         | `403`                        |
| is rate-limiting the plugin     | `429` or `503`, `Retry-After` | the same, with `Retry-After` |
| is down or overloaded           | `503`, `Retry-After` if known | `503`, with `Retry-After`    |
| fails in some other way         | `500`                         | `502`                        |

The origin passes on `403`, `429` and `503`, and `Retry-After` with them, whatever method failed: a `PROPFIND` or `HEAD` that stats the object as well as the `GET` that reads it. It answers `401` as `403`, since the client's own credentials were already accepted, and any other `5xx` as `502`. A plugin that does not answer at all is a `503`. Other statuses get the origin's WebDAV handler's default, which for a failed read is usually `404`; so a plugin must not answer, say, `400` for a transient failure.

`golang.org/x/net/webdav` picks a failure's status itself: `404` for any error opening a file, and `404` or `405` for any error from a stat. A Go plugin built on `storage_plugin.NewHandler` chooses the status instead by returning a `*storage_plugin.StatusError` (possibly wrapped) from any method of its filesystem or of the extension interfaces:

```go
return nil, &storage_plugin.StatusError{
	Code:       http.StatusServiceUnavailable,
	RetryAfter: 30 * time.Second,
	Err:        err,
}
```

An error that wraps `os.ErrPermission` gets a `403` without one. The handler holds back an error status until the WebDAV handler has returned, then replaces it with the one the error asks for; a successful response streams as before.

### 4.9 Archives

A plugin may front an archive: storage whose objects must be recalled before they can be read, as described in `docs/archival-storage-design.md` (§7.5 there). An export with an `Archive` block may use the `plugin` storage type only if its plugin says it fronts one.

**Declaration.** The plugin adds `X-Pelican-Archive` to its answer to `OPTIONS /`: a comma-separated list whose first element is the shape, `backend-buffered` (the plugin holds the online copies) or `origin-buffered` (the origin would), followed by capability tokens:

| Token                  | Meaning                                                                     |
| ---------------------- | --------------------------------------------------------------------------- |
| `locality-stat`        | A depth-0 `PROPFIND` reports an object's locality.                          |
| `locality-listing`     | A depth-1 `PROPFIND` reports every entry's locality.                        |
| `locality-bulk`        | `archiveinfo` is cheaper than one `PROPFIND` per object.                    |
| `archive-confirmation` | Locality tells an online object with an archive copy from one without.      |
| `cancel`               | A recall in progress can be stopped.                                        |
| `release`              | Releasing frees the online copy early; otherwise a release only drops pins. |
| `recall-lasts`         | A recall's online copy lasts its whole pin lifetime, however soon released. |

Unknown tokens are ignored, so tokens can be added later; an unknown shape is an error. The origin checks the declaration once, at startup, and refuses to start an export with an `Archive` block whose plugin declares nothing, declares `origin-buffered` (not supported yet), or does not speak WebDAV.

**Locality.** The property `{https://pelicanplatform.org/webdav}locality` carries the locality vocabulary of the archival design (`online`, `nearline`, `online, nearline`, `lost`, `unavailable`, `empty`), and the `X-Pelican-Locality` header carries it on `HEAD` and `GET`. A `GET` of an object that is not readable is answered `409` with the nearline problem document (`410` for `lost`, `503` for `unavailable`). The origin asks for the property with every open, and never sends a `GET` for an object the plugin does not report readable; it passes the property and header through to clients.

**Hints.** On a `PUT`, the origin sends `X-Pelican-Archive-Hints`, an RFC 9651 dictionary of the export's `Archive.Hints` and any others the client gives; where both name a hint, the export's value wins. On a stage, hints arrive as the `targetedMetadata` of each file under the site name `storage-plugin`.

**Recalls** use the WLCG Tape REST API v1, served by the plugin on its socket: the discovery document at `/.well-known/wlcg-tape-rest-api`, and the API under `/api/v1/` (`stage`, `stage/{id}`, `stage/{id}/cancel`, `DELETE stage/{id}`, `release/{id}`, `archiveinfo`), plus the event stream `GET /api/v1/stage/{id}/events` of the archival design (§6.3 there). Paths are the plugin's own, that is, with the export's `StoragePrefix`. These paths are reserved: an archive plugin cannot serve objects at `/api/v1` and below, or at `/.well-known/wlcg-tape-rest-api`. The origin's archive service drives the API with the same client and backend it uses for an upstream tape system; it sends no credential, since the socket is the origin's alone. Requests and pins live only in the plugin's memory: after a plugin restart, the origin's pins are no longer known to the plugin.

**In Go**, a `webdav.FileSystem` that also implements `storage_plugin.Archiver` gets all of the above from `storage_plugin.NewHandler`:

```go
type Archiver interface {
	ArchiveCapabilities() ArchiveCapabilities
	Locality(ctx context.Context, name string) (archive.Locality, error)
	// Recall brings a batch online, calling done once per item; ctx ends when every
	// item in the batch is cancelled.
	Recall(ctx context.Context, batch []RecallItem, done func(name string, err error))
	// Release says that a release or a deleted request left the objects with
	// no pin; a pin that merely expires is not reported (see PinWatcher).
	Release(ctx context.Context, names []string) error
}
```

Optionally, `RecallCanceler` stops single items of a batch, and `PinWatcher` lets the plugin ask whether a stage request still holds an object before evicting it. `ArchiveHints(ctx)` gives a `PUT`'s hints to `OpenFile`. A `GET` of an object that leaves the online tier between the handler's locality check and its open is still refused with `409`, since nothing has been sent yet. The handler keeps the Tape REST bookkeeping: it stats each staged path, completes objects that are already readable at once, merges requests for the same object into one recall, calls `Recall` once per stage request, holds pins for the requested lifetime, and forgets finished requests after an hour.

`pelican-server storage-plugin script-archive` is the plugin Pelican ships on this interface (§7.6 of the archival design).

### 4.8 Aborted uploads

`golang.org/x/net/webdav` closes the file it opened for a `PUT` whether or not the request's body arrived, so a filesystem cannot tell a finished upload from an aborted one by `Close` alone. The handler therefore watches every `PUT` body, and `storage_plugin.UploadComplete(ctx)` tells a filesystem, in `Close`, whether the body was read to its end without error and as long as its `Content-Length` said, and how long it was. A filesystem that must never replace an object with part of an upload commits only then; the script archive plugin does. It returns false for anything but a `PUT`, such as a WebDAV `COPY`, which such a filesystem therefore refuses.

## 5. Process lifecycle

### 5.1 The socket belongs to the origin

When the origin runs the plugin, it creates the listening socket itself, in a fresh directory that only the origin's user can enter. It passes a copy to each plugin process as file descriptor 3 and sets `STORAGE_PLUGIN_LISTEN_FD=3` in the plugin's environment; `storage_plugin.Listener()` turns that into a `net.Listener`. The variable deliberately avoids the `PELICAN_` prefix, which Pelican reads as configuration.

Because the origin's copy of the socket stays open across plugin restarts:

- a request that arrives while the plugin is restarting waits in the socket's backlog for the next process instead of failing;
- no restart ever finds a stale socket file in its way;
- the plugin cannot get the socket's location or permissions wrong.

An origin started as root with `Server.DropPrivileges` starts its plugin before it gives up root. So that the first plugin and every restart run alike, and the origin can still reach the socket once it is unprivileged, the plugin always runs as `Server.UnprivilegedUser`, and that user owns the socket and its directory.

An origin-run plugin does not inherit the origin's environment. The origin's environment can carry its configuration, including secrets in `PELICAN_*` variables, and on an origin started as root it is root's. The plugin gets a fixed set of harmless variables (`PATH`, `TZ`, `TMPDIR`, `LANG`, `LC_*`, `SSL_CERT_FILE`, `SSL_CERT_DIR`), `HOME`, `USER` and `LOGNAME` describing the user it runs as, whatever `Origin.StoragePluginEnv` lists, and `STORAGE_PLUGIN_LISTEN_FD`. An `Origin.StoragePluginEnv` entry is a bare name, passed through from the origin's environment, or `NAME=VALUE`. Configuration validation refuses `PELICAN_*` names and `STORAGE_PLUGIN_LISTEN_FD`. A plugin should read secrets from files rather than its environment where it can.

### 5.2 Restarts

A plugin that exits is restarted after a delay that starts at 1 second and doubles with each quick exit, up to 30 seconds; a run that lasts a minute resets it. While no plugin process is running, the origin answers requests with `503` and the reason (for example, the last exit status) instead of letting them wait.

### 5.3 Shutdown

When the origin shuts down it sends the plugin `SIGTERM` and kills it 10 seconds later if it has not exited; the origin does not exit until the plugin has, and its socket is removed. An origin that crashes cannot do that, so a plugin must also exit when its parent goes away. On Linux the kernel sends the plugin `SIGTERM` when the origin dies; elsewhere, `storage_plugin.Serve` watches its parent process ID.

### 5.4 Logs

Each line a plugin writes to standard output or standard error goes into the origin's log at `info` level, tagged `storage_plugin=stdout` or `storage_plugin=stderr`.

### 5.5 Windows

A child process on Windows cannot inherit a listening socket this way, so `Origin.StoragePluginCommand` is rejected there. `Origin.StoragePluginSocket` works wherever Go supports Unix sockets.

## 6. Data path and copies

Streaming through a plugin costs copies that a native backend does not. For a storage service reached over HTTPS, each block of a read is handled like this:

| Step                                 | Streamed through plugin | Delegated |
| ------------------------------------ | ----------------------- | --------- |
| Storage TLS → user space (decrypt)   | plugin                  | origin    |
| Plugin → socket (copy into kernel)   | yes                     | —         |
| Socket → origin (copy out of kernel) | yes                     | —         |
| Origin → client (encrypt)            | origin                  | origin    |
| Context switches per block           | origin, plugin          | origin    |

Delegation removes both copies through the socket and the plugin's whole share of the work, leaving exactly the data path of the `httpsv2` backend. With TLS on both legs implemented in user space, the remaining decrypt and encrypt passes are as few as the data can take: no handoff between processes can avoid them without kernel TLS (§8.3).

For storage behind a local descriptor, a passed regular file leaves the data path of the `posixv2` backend: one `pread` into the origin, then encryption to the client. A passed pipe or socket costs whatever its writer spends filling it, but nothing of the plugin's HTTP server, and none of the socket copies above.

## 7. Writing a plugin in Go

```go
package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

type myFS struct{ /* client for the storage API */ }

// webdav.FileSystem: Mkdir, OpenFile, RemoveAll, Rename, Stat.
// Optionally storage_plugin.Digester, storage_plugin.ReadDelegator,
// storage_plugin.FDReader and storage_plugin.Archiver (§4.9).

func (fs *myFS) DelegateRead(ctx context.Context, name string) (*storage_plugin.DelegatedRead, error) {
	url, key, err := fs.signedObjectURL(ctx, name)
	if err != nil {
		return nil, err // wrap os.ErrNotExist for a 404; see §4.8 for the rest
	}
	return &storage_plugin.DelegatedRead{URL: url, Header: map[string]string{"X-Api-Key": key}}, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := storage_plugin.Serve(ctx, &myFS{}); err != nil {
		log.Fatal(err)
	}
}
```

`storage_plugin` depends on nothing else in Pelican but the leaf package `archive`, which holds the archival vocabulary and wire types, so a plugin does not pull in the server's configuration machinery. A plugin in another language implements §4 directly; any WebDAV server library will do.

## 8. Alternatives considered

### 8.1 The GAHP protocol

HTCondor's GAHP is a line-oriented ASCII protocol for driving helper processes, and `golang-gahp` implements it in Go. It was rejected:

- GAHP supplies framing and argument escaping, but no file operations: we would still have to define stat, list, open, read and write, so we would be designing a protocol either way.
- Its value in HTCondor comes from an installed base: the gridmanager already speaks it, and many GAHPs exist. Pelican has neither, and no existing GAHP dialect deals in files.
- Its asynchronous mode (request IDs, then polling with `RESULTS`) suits long-running job operations. Serving a file needs seekable reads and streaming writes, which HTTP `Range` and `PUT` already provide.
- It carries no binary data, so file contents would need a second channel.

### 8.2 gRPC (for example HashiCorp's `go-plugin`)

This would add a service definition to maintain and require plugins to use a gRPC stack. WebDAV over HTTP already has a specification, a client in Pelican (`httpsv2`), a server in Go's extended library and debugging tools everyone has.

### 8.3 Handing the client's connection to the plugin

The plugin would write the response straight to the client's socket and hand it back afterwards. This does not work with the origin's HTTP server:

- The client connection is TLS, and its keys and record sequence numbers live in the origin's `crypto/tls` state, which the plugin cannot use. Kernel TLS could share them, but Go does not expose that state, and syncing it back afterwards is not possible.
- The origin negotiates HTTP/2, which interleaves many requests on one connection.
- Go's HTTP server can give up a connection but cannot take one back.
- Rate limiting, byte accounting and transfer records sit on the origin's write path and would be bypassed.

It would also save little: the origin has to encrypt every byte regardless, and that costs more than the copy it would avoid.

### 8.4 Passing descriptors on a side channel

Descriptor passing (§4.6) works in the reverse direction from §8.3, in the style of nginx's `X-Accel-Redirect`. A second Unix socket just for descriptors, with requests matched by an ID, was considered and rejected: it would add a second protocol and a matching step for no gain, when a dedicated connection per descriptor-capable read already ties each descriptor to its request.

Supporting only regular files was also considered. It would be simpler, since a regular file can be read at any offset and kept for the whole download, but storage that produces data on the fly (a decompressor, a tape recall, a helper process) only has a pipe to give. The origin therefore accepts both and tells them apart with `fstat`, so a plugin need not say which it is sending.

## 9. Future work

- **Write delegation.** A plugin answering a `PUT` with an upload target, so writes also skip the socket. Many custom APIs upload in several parts, so this probably needs a richer answer than a single URL.
- **Client identity.** Forwarding the authenticated user, for plugins that map users to storage accounts.
- **Capacity.** Letting a plugin report free space, so the origin can refuse a `PUT` that will not fit before streaming it.
- **Health.** A plugin-defined health check, beyond "the process is running and answers `OPTIONS`".
- **Delegated cache fills.** The origin's storage cache fills its copies with ranged `GET`s pinned by `If-Match`, which a plugin must serve itself: delegation is not offered for them, since nothing yet ties a delegation to the entity tag the cache asked for. A plugin could answer such a request with a delegation that names the version it covers.
- **Freshness.** Letting a plugin report an object's `Cache-Control`, for example as a `PROPFIND` property, so the storage cache can keep copies of objects that never change for longer than the origin's default.

## 10. Changes outside the plugin backend

- The `httpsv2` backend's read path now treats a `200` answer to a `Range: bytes=N-` request with `N > 0` as an error. It used to accept it, and served the object from its start at the wrong offset.
- The read path shared by `httpsv2` and plugins keeps the first 512 bytes of a read that starts at offset 0, and a seek moves the stream only when the next read needs it. `http.ServeContent` reads those bytes to guess a content type, seeks to the end to learn the size, and seeks back; each of those used to open a new upstream request, and now none does. For a pipe a plugin passed, it used to run the plugin's producer twice.
- The `httpsv2`, `globusv2` and `s3v2` backends report a failed read of their storage with the statuses in §4.8, instead of the `404` (or `405`) the origin's WebDAV handler gave any failed open or stat; so does the `posixv2` backend for a file the origin may not read (`403`). The origin's storage cache passes these through and remembers none of them. A write the storage refuses keeps its earlier status.
- The `httpsv2` backend probes its upstream with `OPTIONS` on every request. The plugin backend probes until it gets an answer and then keeps the result; the `httpsv2` behavior is unchanged here.
