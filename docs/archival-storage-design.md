# Archival Storage Design

> **Status:** Draft proposal, 2026-12-19, revised after a first review the same day. The phases of §13 are implemented one pull request at a time; this document describes the whole design.
>
> **Scope:** How a Pelican origin serves data whose storage is not always online: tape, cloud archive tiers, and slow or costly remote sources. V2 (non-XRootD) origins only. Written for developers; operator documentation comes later.

## 1. Problem

Pelican's data path is WebDAV-shaped: a client sends `GET` and expects bytes now, or sends `PUT` and expects the data to be safe when it gets `201`. Archival storage breaks both assumptions.

- **Reads are deferred.** A tape recall takes minutes to hours, and a Glacier Deep Archive restore up to 48 hours. A federation cache cannot hold a connection open that long to find out.
- **Reads are expensive in bulk, cheap in order.** A tape mount and seek costs the same for one file as for a thousand files on that tape. Recalls issued one at a time, in the order cache misses arrive, thrash the library. The server can order recalls well only if it sees many of them at once.
- **Writes are deferred too.** A `PUT` lands on an online tier and reaches the archive later. "The server accepted my bytes" and "my bytes are archived" are different events, and a client that is about to delete its own copy needs the second.
- **Online space is finite and shared.** A recalled object occupies online space until someone says they are done with it.
- **Some reads cost money.** Cloud archive tiers bill per retrieval. A scanner, a misconfigured job, or a cache probing the namespace must not be able to start recalls by reading.

What Pelican does today with such storage is undefined. A `GET` for an object that is not online either hangs until something times out or fails with an error that says nothing about why. There is no way to ask for 10,000 objects to be brought online, to learn when they are, or to learn whether a written object has reached the archive. The cache's prestage API (`/pelican/api/v1.0/prestage`) warms a cache one object at a time over a held connection; it is the wrong shape for this.

## 2. Goals and non-goals

### 2.1 Goals

1. **Bulk, asynchronous staging.** A client submits a set of objects, gets a request ID back immediately, follows per-object progress (by polling or as a server-sent event stream), and can cancel or release.
1. **Visible locality.** Any reader can see whether an object is online, nearline, or both, from `HEAD`, `PROPFIND` and a bulk query, without starting a recall.
1. **Archive confirmation for writes.** A client can learn when an object it wrote has reached the archive.
1. **Online reads are unchanged.** Once an object is staged, a plain `GET` through the federation, caches included, works as it does for any other origin.
1. **Reading never implies staging.** A `GET` for a nearline object fails at once, and starts a recall only if it explicitly asks for one *and* carries `storage.stage` for the object.
1. **Requests manageable without identity.** Submitting a stage request returns a capability that alone can follow, cancel and release it.
1. **Archives without Pelican code.** A site with a one-off archive can back an origin with an out-of-process plugin, extending the storage plugin protocol of [PR #4088](https://github.com/PelicanPlatform/pelican/pull/4088); a script-driven plugin ships with Pelican.
1. **A standard front door.** The bulk API is the WLCG Tape REST API v1, wire-compatible, so FTS, gfal2 and Rucio can drive a Pelican origin as they drive dCache, EOS+CTA and StoRM.

### 2.2 Non-goals

- XRootD support (`kXR_prepare` and friends). Everything here is V2 origin code.
- Managing tape libraries, drives or cartridges. Pelican fronts archive systems; it does not replace dCache, CTA, HPSS or ScoutAM.
- Preservation features such as OAIS packaging, BagIt bags or scheduled fixity audits. They are compatible with this design and out of its scope.
- Aggregating small files into larger archive objects. That belongs to the archive backend, which knows its medium.

## 3. Prior art

The protocols below differ in transport and in who keeps state, but they agree on the model: a locality attribute per object, an asynchronous bring-online request with a lifetime, and an explicit release.

### 3.1 WLCG Tape REST API v1

Defined jointly by dCache, EOS+CTA and StoRM, with FTS as the main client, and released in 2022. It is the closest match to what we need, and it is what FTS speaks to every WLCG tape site.

- **Discovery.** `GET <webdav endpoint>/.well-known/wlcg-tape-rest-api` returns `{"sitename", "description", "endpoints": [{"uri", "version", "metadata"}]}`. `sitename` is the endpoint's globally unique identifier.
- **STAGE.** `POST <uri>/stage` with `{"files": [{"path", "diskLifetime"?, "targetedMetadata"?}]}` returns `201` with a `Location` header and `{"requestId"}`. `diskLifetime` is an ISO 8601 duration after which the server may assume the online copy is no longer needed; the server may ignore it. `targetedMetadata` is keyed by `sitename`; an endpoint uses only the entry carrying its own name and ignores the rest. The server should reject anything it would not archive, such as directories and empty files, with a per-file error, and must not reject files that are already online.
- **Progress.** `GET <uri>/stage/{id}` returns `id`, `createdAt`, `startedAt`, an optional `completedAt` (Unix seconds), and `files[]`. Each file carries `path`, optional `error`, and *either* `onDisk` (boolean) *or* `state` with `startedAt` and `finishedAt`. States are `SUBMITTED` → `STARTED` → one of `COMPLETED`, `FAILED` or `CANCELLED`.
- **Cancel and delete.** `POST <uri>/stage/{id}/cancel` with `{"paths": [...]}` cancels a subset, and fails the whole call if any path is not in the request. `DELETE <uri>/stage/{id}` cancels everything and forgets the request.
- **RELEASE.** `POST <uri>/release/{id}` with `{"paths": [...]}` says the online copies are no longer needed; the server may then evict them.
- **ARCHIVEINFO.** `POST <uri>/archiveinfo` with `{"paths": [...]}` returns `[{"path", "locality"?, "error"?}]`. Locality is one of `DISK`, `TAPE`, `DISK_AND_TAPE`, `LOST`, `NONE` (empty file) and `UNAVAILABLE` (temporary failure). A request for too many files is answered for as many as the server could fetch, never with an error.
- **Errors** are RFC 7807 problem documents.
- **Authorization** is X.509+VOMS or WLCG JWTs; the specification defines no scopes. The WLCG token profile's `storage.stage` scope, which Pelican already knows (`token_scopes.Wlcg_Storage_Stage`), is the natural fit.
- **Request management is by identity**: whoever submitted a request manages it. The specification's wish list for a later version includes limit hints, advertising which `targetedMetadata` keys an endpoint understands, and notifications instead of polling. Pelican offers capabilities, limit hints and event streams as compatible extensions (§6).

### 3.2 SRM v2.2

The grid's previous storage interface: `srmBringOnline` and `srmPrepareToGet` with pin lifetimes, `srmReleaseFiles`, and a `TFileLocality` attribute (`ONLINE`, `NEARLINE`, `ONLINE_AND_NEARLINE`, `LOST`, `NONE`, `UNAVAILABLE`). Tape REST's locality values are SRM's renamed for tape; Pelican's own vocabulary (§5.1) goes back to SRM's medium-neutral names. dCache still reports SRM properties such as `AccessLatency` and `RetentionPolicy` over WebDAV `PROPFIND`, in the `http://srm.lbl.gov/StorageResourceManager` namespace, which is precedent for showing archive state as WebDAV properties.

### 3.3 XRootD prepare

`kXR_prepare` with stage, evict and cancel options, a request ID, and a query for its progress. It has the same shape as Tape REST over a different transport, which confirms the model, but it is out of scope.

### 3.4 Amazon S3 archive storage classes

- Objects in `GLACIER` (Flexible Retrieval) and `DEEP_ARCHIVE` cannot be read until restored; a `GET` fails with `403 InvalidObjectState`.
- `RestoreObject` (`POST ?restore`) makes a *temporary copy* that lives for `Days` days, at a chosen tier: `Expedited`, `Standard` or `Bulk`. Deep Archive offers no Expedited tier, and Bulk typically completes within 48 hours.
- `HEAD` reports progress in `x-amz-restore` (`ongoing-request="true"`, or `"false"` with an `expiry-date`).
- Bulk restore is S3 Batch Operations: one `RestoreObject` per object, and a job that reports complete when every restore has been *initiated*, not when the data is readable.
- A restore can be neither cancelled nor shortened.

The restored copy is a pin with a lifetime, which maps directly onto `diskLifetime`; retrieval cost is a client-visible choice; and "bulk" is a batch of per-object calls that still has to be polled per object. Versity's S3 gateway emulates these semantics in front of tape (§7.4).

### 3.5 Azure Blob archive tier

An archived blob is offline; reading it returns `409 BlobArchived`, and `409 BlobBeingRehydrated` while rehydration runs. Rehydration either changes the blob's tier (`Set Blob Tier`, Standard or High priority) or copies it to a new blob in an online tier. Standard priority can take up to 15 hours. Rehydration by tier change has no lifetime: the blob stays online until something archives it again. The design therefore allows "online until released" as well as "online until a deadline".

### 3.6 Google Cloud Storage Archive class

Archive-class objects are readable immediately, with retrieval fees and a minimum storage duration. "Archive" does not always mean "nearline". A backend like this reports objects as online; the cost question is the one the origin storage cache ([#3684](https://github.com/PelicanPlatform/pelican/pull/3684)) answers, by keeping a local copy.

### 3.7 HSM interfaces: dCache, Lustre, iRODS

These are the interfaces between a storage system and the archive behind it, the role a Pelican archive plugin plays.

- **dCache nearline storage.** A pool drives a pluggable nearline storage provider (or a site script) with three operations: flush (write to tape), stage (read from tape) and remove. Ordering and batching are the provider's job.
- **Lustre HSM.** A coordinator queues archive, restore and remove actions for external *copytool* processes (for example `lhsmtool_posix`). A read of a released file blocks until the restore completes, which is transparent to POSIX programs and is exactly what an HTTP federation cannot afford by default.
- **iRODS compound resources.** A cache resource paired with an archive resource, where data is reached only through the cache. The universal mass-storage driver (`univMSS`) is a site script implementing `syncToArch`, `stageToCache`, and a few namespace operations (`mkdir`, `rm`, `stat`). It is the model for Pelican's script archive plugin (§7.6).

### 3.8 Orchestrators: FTS, Globus, Rucio

FTS does "bring online, then transfer" as one job, polling Tape REST. Globus models every transfer as an asynchronous task with an ID. Rucio expresses intent as replication rules and lets FTS do the staging. Pelican's transfer server (`docs/transfer-server-design.md`) is in the same family and is where stage-then-copy belongs (§10.4).

## 4. Where it lives: the origin

**Archival support is built into the origin, not a new server type.**

- An archive is a property of where a namespace's data lives, which is the origin's job. The origin already owns the export configuration, the backend, authorization for the namespace, its registration and its advertisement to the director.
- Staging needs an online tier next to the backend. For backends without their own, that is the V2 block store (`local_cache.SourcedCache`) that the origin storage cache puts in front of remote backends (§5.3). A separate service would add a hop between that tier and the server that serves it.
- Every operation is authorized against the namespace with the same tokens and issuer configuration as reads and writes. A separate service would duplicate that, and two copies of an authorization policy eventually disagree.
- The origin already has a server database (`Server.DbLocation`) and an embedded transfer API (`Origin.EnableTransferAPI`), so persistent asynchronous requests are not new to it.
- Clients already find an origin per namespace through the director, as they do for writes.

The case for a separate service is a gateway in front of an existing tape system that has its own online tier, such as a dCache instance. That is still an origin: an `httpsv2` export pointed at the dCache WebDAV door, with its archive operations passed through to dCache's Tape REST endpoint (§7.2).

## 5. Model

### 5.1 Vocabulary

Pelican's code, configuration, headers, properties and command-line output use medium-neutral terms. Tape REST's tape-specific names appear only on the Tape REST wire (§6.1), and one function in the facade maps between them.

| Pelican locality   | Meaning                                           | Tape REST       |
| ------------------ | ------------------------------------------------- | --------------- |
| `online`           | Readable now; no archive copy (yet).              | `DISK`          |
| `nearline`         | Only an archive copy; must be recalled to read.   | `TAPE`          |
| `online, nearline` | Readable now, and archived.                       | `DISK_AND_TAPE` |
| `lost`             | No recoverable copy.                              | `LOST`          |
| `unavailable`      | Temporarily unreachable (hardware, maintenance).  | `UNAVAILABLE`   |
| `empty`            | Zero-length object; nothing to archive or recall. | `NONE`          |

On the HTTP wire `online, nearline` is a list, in the usual HTTP sense. In Go, locality is a set of copies plus a condition, so "is there an archive copy?" is a field test, not a comparison against two enum values.

Two alternatives were rejected:

- *Hot* and *cold* are taken by the clouds for **online** tiers (Azure's Hot, Cool and Cold tiers are all readable immediately), so `cold` would mislead exactly the users most likely to see it.
- *Offline* traditionally means media that needs a person, such as a cartridge on a shelf. It is reserved for that, in case a backend ever needs to report it; nothing reports it in the first version.

The rest of the Tape REST vocabulary is not medium-specific and is used as is: request states (`SUBMITTED`, `STARTED`, `COMPLETED`, `FAILED`, `CANCELLED`), *stage*, *release* and *archive info*. Where Tape REST says `diskLifetime`, Pelican says *pin lifetime*.

### 5.2 Concepts

- **Stage request**: a set of objects with a pin lifetime, following Tape REST's request and per-file state machine, owned by the user who submitted it and also controllable through its capabilities (§6.2).
- **Pin**: a stage request's claim on an object's online copy, lasting until the request releases or cancels it, or its lifetime runs out. Pins are what stop an online tier from evicting data someone asked for, and they are what quotas count (§9.3). They are distinct from the reader pins in `local_cache/pin.go`, which protect a file being read from deletion.
- **Recall**: the origin's unit of backend work, one per object, shared by every stage request for that object. Two users staging the same file cost one recall.
- **Flush**: the reverse, for backends where the origin holds written data before archiving it (§5.3).

### 5.3 Two shapes of backend

**Backend-buffered.** The archive system has its own online tier, and the origin only asks it to move data between tiers: dCache, EOS+CTA, HPSS, Versity/ScoutAM, S3 Glacier (the restored copy lives in S3), Azure, the script archive plugin (§7.6), and HSM file systems. The origin keeps request state and translates; it never holds object data. Reads go to the backend once the object is online there.

**Origin-buffered.** The backend can only produce an object's bytes eventually, or accept them: a custom tape robot API, a vault-style archive API, or another Pelican origin that is slow, distant or costly to read. The origin provides the online tier with the V2 block store, through the origin storage cache's layer.

- **Stage** fills the online tier from the backend and pins the object.
- **Release** drops the pin, and the object becomes ordinary least-recently-used data the tier may evict.
- **Write** lands in the online tier as *dirty*: it is never evicted and is flushed to the backend in batches. Its locality is `online` until the backend confirms the archive copy, then `online, nearline`.

The backend declares its shape (§7.1); everything above the backend is the same for both.

### 5.4 States

Per file in a stage request, exactly as Tape REST defines them:

```
SUBMITTED ──▶ STARTED ──▶ COMPLETED
                │  └────▶ FAILED
                └───────▶ CANCELLED
```

- An object that is already online moves straight to `COMPLETED`, and is pinned like any other. Staging something that is already online is how a client keeps it online.
- A directory or an empty object goes to `FAILED` with an error, as the specification asks.
- A file's state is derived from its recall plus the request's own cancel or release. A recall that fails fails every request waiting on it; a cancel affects only the request that sent it.
- `COMPLETED` means the object was online with the request's pin in place. If the pin later expires and the online copy is evicted, the request still says `COMPLETED`; current locality comes from archive info or `HEAD`.
- A file waiting for quota headroom (§9.3) stays `SUBMITTED`.

## 6. Client-facing API

### 6.1 Bulk operations: Tape REST v1

The origin serves `GET /.well-known/wlcg-tape-rest-api` on its data URL (`Origin.Url`), as the specification requires of the WebDAV endpoint:

```json
{
  "sitename": "<origin's registered name>",
  "description": "Pelican origin archive endpoint",
  "endpoints": [{
    "uri": "https://origin.example.org:8443/api/v1.0/archive",
    "version": "v1",
    "metadata": { "pelican": { "maxFilesPerRequest": 10000, "events": true, "capabilities": true } }
  }]
}
```

Under `uri` it implements `stage`, `stage/{id}`, `stage/{id}/cancel`, `DELETE stage/{id}`, `release/{id}` and `archiveinfo` exactly as specified. Specifics for Pelican:

- **Paths are federation paths**, such as `/ligo/frames/O4/H-H1-1400000000-4096.gwf`, the same strings clients use everywhere else. The origin maps them to storage paths through the export, as it does for `GET`. A path outside every archive-enabled export fails that file, and a request with no path in one gets `400`; only a request that has something to stage gives a token's identity an account.
- **Per-file progress uses `state`**, never `onDisk`, because `state` also reports failure and cancellation. The specification requires clients to accept either.
- **Request IDs** are random UUIDs.
- **Errors** use the RFC 7807 shape the specification requires, rather than Pelican's usual API error format.
- **Limits.** A request with more files than the export's limit gets `400`. A request that could never fit the submitter's pin quota gets `507` (§9.3). A user with too many files waiting gets `429` with `Retry-After`, as the cache's prestage API already does. Archive info never fails for asking too much, which the specification forbids; it answers for the first paths, up to the limit.
- **Deviations.** Two, both deliberate. `startedAt` is absent from a request until one of its files starts, because there is no true value to give before then, although the specification makes it mandatory. A request carrying an unknown `pelican.` hint, or an entry for this site that is not an object, gets `400`, although the specification forbids refusing site-specific metadata (§6.6).
- **`targetedMetadata`** under the origin's `sitename` is passed to the backend as opaque hints, with the reserved keys of §6.6.
- **Extensions.** Beside the specified operations, `GET usage` reports the caller's pins against the quotas of §9.3, and `GET requests` lists the caller's requests, newest first, a page at a time. Both need a token that names the caller and grants `storage.stage` somewhere in an export with archival storage, so that a token handed out only to read cannot find the caller's requests; a capability names only a request. The specification has neither, and a client finds a lost request ID no other way.

### 6.2 Request capabilities

The `201` answer to `stage` carries, besides `requestId`, a **capability**: a secret that by itself authorizes managing that one request.

```http
HTTP/1.1 201 Created
Location: https://origin.example.org:8443/api/v1.0/archive/stage/5f0c…
Content-Type: application/json

{"requestId": "5f0c…", "capability": "pelican-stage-v1.manage.Zm9v…"}
```

- It is presented as `Authorization: Bearer <capability>`, so any HTTP tool that can send a token can use it, or in the `access_token` query parameter, which is all a browser's `EventSource` can send. The origin recognizes the `pelican-stage-v1.` prefix and checks the value against the request; it never parses it as a JWT.
- A **manage** capability allows `GET`, events, `cancel`, `release` and `DELETE` on its request, and nothing else. It cannot add files, read data, or lengthen pins, so it can only reduce what the request costs.
- A **status** capability, which allows only `GET` and events, is derived from the manage capability by the holder, offline: `HMAC-SHA256(manage, "status")`, with the `status` prefix. A user can hand a monitor read-only access without asking the server for anything.
- The origin stores only hashes of both, and both die with the request (`DELETE`, or the retention period of §9.1).
- The submitting user can still manage the request with an ordinary token that grants `storage.stage` on every file in it, as submitting it did, which is all a Tape REST client like FTS needs. Origin administrators can as well, through the administrative API (§8).
- Capabilities are redacted from logs like tokens.

The extra `capability` field is the only change to a Tape REST response body; JSON clients ignore fields they do not know.

### 6.3 Progress as events

`GET <uri>/stage/{id}/events` with `Accept: text/event-stream` streams the request's progress as server-sent events, following the conventions of the existing job event streams in `client_agent/job_events.go`:

```
id: 0
event: snapshot
data: {"id":"5f0c…","createdAt":…,"files":[{"path":"/ligo/…","state":"SUBMITTED"}, …]}

id: 17
event: file
data: {"path":"/ligo/frames/…","state":"COMPLETED","startedAt":…,"finishedAt":…}

: keepalive

id: 43
event: complete
data: {"completedAt":…}
```

- The stream opens with a `snapshot` of the whole request, then sends one `file` event per state change, and ends with `complete` once every file is terminal.
- Event IDs are a per-request sequence number stored with each file's state (§9.1). A client reconnecting with `Last-Event-ID` gets only later changes, in place of the snapshot, so a dropped connection loses nothing and repeats nothing. An ID the request never issued gets a snapshot. The `complete` event's ID is one past the last file event's, so a client that missed only `complete` gets it on reconnecting, and one that saw it gets `204 No Content`, which is what stops an `EventSource` from reconnecting for ever.
- Each `file` event gives the file's current state, so two changes in quick succession may appear as one event.
- A `: keepalive` comment is sent every 15 seconds so idle connections are not cut by intermediaries.
- Authorization is the same as for `GET stage/{id}`: the submitting user's staging token, a capability, or an administrator through the administrative API (§8).

Events replace polling for Pelican's own clients and for the origin's own use of plugins (§7.5). Plain Tape REST clients keep polling, which still works.

### 6.4 Locality on WebDAV

- `HEAD` and `GET` responses for objects in an archive-enabled export carry `X-Pelican-Locality`, for example `X-Pelican-Locality: online, nearline`. Exports without archive support send it only on the `409` of §6.5, which every export that can tell a nearline object (today, `s3v2`) returns for one; before, such a read failed with an opaque `404`.
- `PROPFIND` reports a `locality` property in a Pelican XML namespace, at depth 0 and 1, so a listing shows which objects are online. A backend that cannot report locality cheaply in a listing omits the property (§7.1).
- `HEAD` on a nearline object succeeds: size, modification time and ETag are online metadata. So does `HEAD` with `Want-Digest` when the backend has the checksum stored, as tape systems generally do. `pelican object stat` and `ls -l` therefore work on nearline data without recalling it.

### 6.5 Reading a nearline object

**By default a `GET` for a nearline object returns at once**:

```http
HTTP/1.1 409 Conflict
X-Pelican-Locality: nearline
Content-Type: application/problem+json

{"type": "https://pelicanplatform.org/errors/object-nearline", "status": 409,
 "title": "Object is nearline", "detail": "Stage it before reading it, or retry with X-Pelican-Recall."}
```

The refusal comes before preconditions are evaluated, so a conditional `GET` of a nearline object without `X-Pelican-Recall` also gets `409`, never `304`, as RFC 9110 allows for a request whose unconditional answer would not be a success. A cache revalidating bytes it already holds is therefore told the object is nearline rather than that its copy is current.

`409` matches what the two big clouds do (S3's `403 InvalidObjectState`, Azure's `409 BlobArchived`), and it states the problem accurately: the request is fine, the object is in the wrong state. `503` would tell caches and clients to retry a server that is healthy, and would affect the director's view of origin health. The error gets its own entry in `docs/error_codes.yaml`, and `lost` and `unavailable` objects get their own problem types.

**A `GET` may ask for a recall** with the `X-Pelican-Recall` request header, an RFC 9651 Structured Fields dictionary, which may be empty:

```
X-Pelican-Recall: lifetime=3600
```

- `lifetime` is the pin lifetime to request, as in a stage request.
- Keys the origin does not know are ignored, so more can be defined. Among them is `wait`, which an earlier design used to hold the `GET` open for the recall (see below); a client that sends it gets the immediate answer.

The origin then requires `storage.stage` for the object **in addition to** read authorization. Read authorization alone never starts a recall, whatever headers the request carries; a request with `X-Pelican-Recall` but without `storage.stage` gets `403` with a problem type that says which scope is missing.

With both, the origin creates an ordinary one-file stage request owned by the caller, which counts against the caller's quota and is visible through every API above. If the object is online already, the `GET` is served normally. Otherwise the answer comes at once: the `409` above, plus

```http
X-Pelican-Recall-Status: state="SUBMITTED", request="https://origin…/api/v1.0/archive/stage/5f0c…"
X-Pelican-Request-Capability: pelican-stage-v1.manage.Zm9v…
Location: https://origin…/archive/run1.tar
Retry-After: 60
Cache-Control: no-store
```

`Location` is the `GET`'s own URL, less any token in its query, and `Retry-After` is how often the origin checks on recalls in flight, a minute: reading again sooner learns nothing new. The capability goes only to the read that created the request. A plain HTTP client therefore needs nothing but a loop: `GET` with `X-Pelican-Recall`; on `409`, wait `Retry-After` and `GET` again, or follow the request's events with the capability (§6.3) and `GET` once it completes. If the recall has already failed, the answer says why instead: `502` with `recall-failed`, or `410 Gone` with `object-lost`. Starting a recall is bounded in time (30 seconds, well inside common proxies' idle timeouts); a read that outlasts it gets `503`, and the start carries on, so the next read joins the request it makes. A read whose client leaves stops waiting for the start, which carries on for other reads. A read with conditions or a range that the object could never meet is answered from the object's metadata with `304`, `412` or `416`, and recalls nothing.

- **Reads by the same user share a recall.** A client that retries, or that reads ranges in parallel, joins its own recall of the object while that is under way, unless it asks for a longer lifetime. Otherwise each retry would leave another request behind, until the client reached its limit on waiting files (§9.4). Only requests made by reading are shared, so finishing a read never releases what a user staged explicitly. The capability goes only to the read that created the request, even among reads that arrive together.

- **A finished read releases the pin.** A user's reads of an object with the header are counted from before any looks for a request until each ends, whether or not the object needed a recall; when the last ends, and every one of them read the whole object, the user's requests made by reading for that object are released, which cancels any of them still waiting for the object. The release runs in the background, so that the end of the body is not held up. After a `206` the pin keeps its lifetime, because the client is probably coming back for other ranges. A read that begins while that release is under way waits for it, so the release never takes a pin from a read that has begun. So the read that ends the loop above releases the pin.

- **Disconnect** does not cancel the recall: other readers may share it and the tape may already be mounted. The pin expires with its lifetime, or the client cancels with the capability it was given.

**Why the `GET` is not held open.** An earlier design let a client ask (`wait=N`) for the origin to hold the `GET` for the recall, sending interim `102 Processing` responses with the request's status until it could answer with the data. It was dropped before release:

- `102` was dropped from the standard by RFC 4918 for lack of implementations. Python's `http.client` takes it for the final response; other clients and proxies vary.
- A request that sends nothing final for hours meets the idle timeouts of proxies and load balancers.
- Answering `202 Accepted` instead would not help: a `2xx` to a `GET` is taken for the object, and `curl -o` and the like would save the problem document as the data.
- Nothing used it: the Pelican client stages through the API and follows events.

The immediate `409` with `Location` and `Retry-After` gives a client without Pelican code the same result with a loop, and the event stream gives Pelican's own client prompt notice without polling.

A recall-on-read `GET` goes from the client directly to the origin, as a `PUT` does.

### 6.6 Writes and archive hints

`PUT` is unchanged: `201` means the bytes are durable on the online tier. Archive confirmation is archive info (or `HEAD`) moving from `online` to `online, nearline`, which is how FTS already monitors archiving. A backend may refuse to overwrite archived objects, as write-once tape systems do, with `409` and a problem type of its own.

Tape systems place data better when they know what will be read together (file families, collocation, activity). A `PUT` may carry **archive hints**:

```
X-Pelican-Archive-Hints: family="raw-o4", activity="t0_export"
```

- The header is an RFC 9651 Structured Fields dictionary, like `X-Pelican-Object-Metadata`, so values keep their types.
- Hints are **opaque** to Pelican. The origin passes them to the backend verbatim; what they mean is between the client and that archive.
- **Keys beginning with `pelican.` are reserved** for hints Pelican defines in the future. The origin rejects a request carrying a `pelican.` key it does not know with `400`, so no client comes to depend on a reserved key's meaning before Pelican gives it one.
- The export's `Archive.Hints` (§11) are the administrator's and win: a client may add keys the export does not set, but its value for a key the export sets, in any case, is dropped. So an administrator can fix a placement, such as a tape family, that no writer can redirect.
- The same rules apply to a stage request's `targetedMetadata` entry for this origin, which is how hints reach the backend on recalls. For example, `pelican.restoreTier` is the first Pelican-defined key (§7.3).

## 7. Backends

### 7.1 Contract

Each archive-capable backend reports:

| Capability           | Meaning                                                                   |
| -------------------- | ------------------------------------------------------------------------- |
| shape                | Backend-buffered or origin-buffered (§5.3).                               |
| locality on stat     | Locality is known from a single-object stat.                              |
| locality in listings | Locality is known for every entry of a listing at no extra cost.          |
| bulk locality        | A batch query is cheaper than per-object stats.                           |
| archive confirmation | It can tell an online object with an archive copy from one without.       |
| cancel               | A recall in progress can be stopped.                                      |
| release              | Releasing frees the online copy early; otherwise release only drops pins. |
| recall lasts         | How long a recall's online copy lasts, where it expires by itself.        |

and implements, in Go, something close to:

```go
type ArchiveBackend interface {
	Capabilities() ArchiveCapabilities
	Locality(ctx context.Context, paths []string) ([]LocalityResult, error)
	// SubmitRecalls hands the backend a batch, with any hints; the backend orders it as it likes.
	SubmitRecalls(ctx context.Context, batch []RecallSpec) (BatchRef, error)
	// RecallEvents reports per-object progress until ctx ends.
	RecallEvents(ctx context.Context, ref BatchRef) (<-chan RecallStatus, error)
	CancelRecalls(ctx context.Context, ref BatchRef, paths []string) error
	Release(ctx context.Context, paths []string) error
}
```

The origin always holds client-facing state: requests, pins, capabilities, quotas and the recall table (§9). The backend sees only batches of storage paths with their hints. This keeps backends simple, lets the origin merge duplicate requests from different users, and makes the origin the place where fairness and quotas are enforced. Requests also survive a backend restart: if the backend no longer knows a batch, the origin submits its outstanding recalls again.

The origin coalesces recalls for a short window (`Origin.ArchiveBatchWindow`, for example 30 seconds or 10,000 objects) before submitting, because ordering is only possible over a batch. The backend owns ordering; the origin never tries to guess tape positions.

A recall the backend stops reporting as in progress, while the object is still not online, is submitted again a bounded number of times and then fails. Backends that do not surface stage failures (§7.4) need this, and it costs nothing for those that do.

### 7.2 Upstream Tape REST (dCache, EOS+CTA, StoRM)

An `httpsv2` export pointed at a tape site's WebDAV door can use that site's own Tape REST endpoint, found through its discovery document:

- Recalls become upstream `stage` requests, locality comes from upstream archive info, and release and cancel pass straight through.
- The upstream must grant the origin's own staging credential `storage.stage`; client tokens never reach it, consistent with the other backends.

This is cheap to build and strategic: it turns any WLCG tape site into a Pelican origin with staging, and it is a reference implementation of §7.1 that can be tested against a real dCache.

Built as an `Archive.TapeREST` block on an `httpsv2` export, with an optional discovery URL (default: the well-known document on the `HttpServiceUrl` host) and a path prefix for the upstream's namespace. The protocol client lives in package `archive`, independent of the transport, so the `pelican archive` commands and plugin-fronted archives (§7.5) use the same code:

- **Locality** comes from upstream `archiveinfo`, which dCache, EOS+CTA and StoRM all implement and which batches, rather than from dCache's WebDAV locality property, which only dCache has. Answers are paired with paths by their paths, since dCache answers in hash-map order, falling back to position for servers that echo paths in a form of their own. Answers are remembered for ten seconds; a listing asks once for all its entries.
- **Reads are never forwarded for an object the upstream last reported as not online**, since a GET can make the upstream stage it. A read trusts a remembered answer for at most the ten seconds, and never trusts the origin's own estimate of its upstream pins, which the upstream may cap (dCache caps them at `pinmanager.limits.pin-duration`) or drop without saying so. `HEAD` and `PROPFIND` never read the object at all.
- **The race between the answer and the GET** cannot be closed by configuring dCache: it decides whether a request may stage from the token's `storage.stage` scope, and its stage-protection policy matches on protocol, which is HTTP for both a Tape REST stage and a WebDAV GET. So an export may have a staging credential of its own (`Archive.TapeREST.TokenFile` or an OAuth2 client); reads then use the httpsv2 read credential, which should lack `storage.stage`, so a read that loses the race fails instead of staging. With one credential the race remains: a read of an object evicted in the last few seconds starts a stage, and waits on it or fails. The origin warns at startup when a separate staging credential is set and the read token file holds a JWT with `storage.stage`.
- **An object online upstream that the origin has not pinned** is still staged, since the upstream may evict it at any moment; the stage completes at once and gives the origin a pin. An object only on disk (Tape REST `DISK`) is staged too, since the upstream may yet migrate and evict it; one the upstream will never put on tape fails the stage (dCache: "Cannot stage DISK only files"), and if a fresh lookup still finds it only on disk it is online for good. A remembered locality never completes a stage by itself. Upstream pins last the requested lifetime plus an hour, from when the origin last saw the object waiting, and are released when no request at the origin still pins the object; a request whose recalls are all cancelled is deleted upstream.
- **Progress** follows the upstream's event stream where it has one (§6.3) and polls otherwise. Stage status, like archiveinfo, is paired with the paths sent by path, then position.
- The origin's storage cache is not layered over such an export: the upstream's disk is the online tier.

Upstream request IDs are kept in memory only, so a restart loses the ability to release pins made before it early; they end with their lifetime.

### 7.3 S3 archive classes (`s3v2`)

Backend-buffered and in-process, because the S3 API is mainstream rather than one-off:

- **Locality** from `HeadObject` and from listings, which carry each object's storage class. `GLACIER` or `DEEP_ARCHIVE` (or an Intelligent-Tiering archive tier) is `nearline`; with `x-amz-restore: ongoing-request="false"` and an `expiry-date` it is `online, nearline` until that date. Any other class is `online`; `GLACIER_IR` is readable immediately and so is `online`.
- **Recall** is `RestoreObject`, with `Days` taken from the pin lifetime and rounded up to whole days, minimum 1. The tier is the hint `pelican.restoreTier`, defaulting to the export's `Archive.S3.RestoreTier` (`Bulk`), and limited to the export's `Archive.S3.AllowedRestoreTiers`, since faster tiers cost more.
- **Progress** is polled with `HeadObject` at a bounded rate per batch. Batch Operations and event notifications are later optimizations.
- **Cancel and release** cannot shorten an S3 restore; they drop pins only. The capabilities say so, so the origin never reports a release as freeing space.

Azure Blob fits the same mold through gocloud, with rehydrate-by-tier-change as a recall that has no lifetime. It is not proposed for the first version.

### 7.4 Versity

Versity's S3 gateway (`versitygw`, Go, Apache 2.0) has a ScoutFS backend whose *glacier mode* (`VGW_SCOUTFS_GLACIER=true`) presents ScoutAM's tape tiering as Glacier semantics:

- A `GET` of an object with offline extents fails with `InvalidObjectState`, as on S3.
- `HEAD` reports storage class `GLACIER` for such an object, with `x-amz-restore: ongoing-request="true"` while it is being staged. An online object reports `STANDARD` with `ongoing-request="false"` and a fixed far-future `expiry-date`.
- Listings report `GLACIER` per object, so locality in listings is free.
- `RestoreObject` sets ScoutAM's stage request flag on the file; `Days` and the tier are ignored.

So **a Versity backend is the S3 archive backend of §7.3 with a few tolerances, not a new backend**:

- Read an absent or empty `x-amz-restore` on a `GLACIER` object as "nearline, no recall running", and ignore the far-future expiry date.
- Detect failed stages by the rule at the end of §7.1: ScoutAM records a stage failure on the file, but the gateway does not report it, so a failed recall looks like one that silently stopped.
- Report the capabilities honestly: no cancel, no early release (ScoutAM releases by its own policy), pin lifetime advisory.
- **Archive confirmation is not available.** An online object reports `STANDARD` whether or not ScoutAM has archived it, so archive info can say `online` but never `online, nearline`. Closing that gap needs the gateway to expose the archive state, which would be a small upstream change, or a plugin that asks ScoutAM directly.

Glacier mode needs a ScoutFS file system, which CI does not have. CI needs a stand-in with Glacier semantics, either a small fake S3 in Pelican's tests or a glacier mode for versitygw's posix backend driven by an extended attribute, which would also be worth offering upstream.

### 7.5 Plugins

The storage plugin protocol of PR #4088 (WebDAV over a Unix socket) gains archive support:

- The plugin declares it in its `OPTIONS` answer: `X-Pelican-Archive: backend-buffered` or `origin-buffered`, plus capability tokens from §7.1.
- Locality is the `PROPFIND` property of §6.4, which the origin passes through.
- Archive hints arrive as `X-Pelican-Archive-Hints` on `PUT` and in `targetedMetadata` on stage, unchanged.
- **The recall interface is Tape REST v1, served by the plugin on the socket** under `/api/v1/`, with storage paths, plus the event stream of §6.3. The origin uses it as the wire form of `SubmitRecalls`, `RecallEvents`, `CancelRecalls` and `Release`.
  - A plugin in front of a system that already speaks Tape REST is almost a proxy.
  - Any Tape REST server, including a few dozen lines of Go, is a test plugin.
  - Plugin authors learn one specification, not a Pelican-only protocol.
- For an **origin-buffered** plugin, a file reaching `COMPLETED` means "a `GET` now returns the bytes promptly; read it soon". The origin then reads the object into its online tier and sends the plugin a `release` for it. The plugin decides *when* each object becomes readable, for example while the right tape is mounted, and the origin decides where the bytes go.
- Flushes for origin-buffered plugins are ordinary `PUT`s, which may be slow. The plugin reports the archive copy through locality, and the origin keeps its copy dirty until it does.
- The `storage_plugin` Go package gains an `Archiver` interface and keeps the plugin-side request bookkeeping in memory. The plugin may forget everything on restart, because the origin resubmits (§7.1).

Built for backend-buffered plugins; `docs/storage-plugin-design.md` (§4.9) specifies the protocol. Where it differs from the sketch above:

- **The declaration** is a comma-separated list, shape first, then the tokens `locality-stat`, `locality-listing`, `locality-bulk`, `archive-confirmation`, `cancel`, `release` and `recall-lasts`. Unknown tokens are ignored and an unknown shape is an error. The origin checks it at startup and refuses an export whose plugin declares no archive, or declares `origin-buffered`: the origin-buffered half of this section is not built.
- **Reads** ask the plugin for the locality property with every open, without caching, since the plugin is local; a `GET` is sent only for an object the plugin reports readable. An object the plugin evicts during a read yields a truncated `200`, since the response has started.
- **The origin's storage cache** is not layered over an archive plugin's export, though it may be over other plugin exports: a cached copy would be served without the plugin's locality report, and would outlive the pins and releases that govern the plugin's copies.
- **Recalls** go through the generic upstream Tape REST backend of §7.2, unchanged, over the plugin's socket and with no credential. Its rules apply: Pelican's own `pelican.` hints are refused for staging, and `recall-lasts` is declared but not yet used.
- **Hints** on `PUT` are the export's `Archive.Hints` plus the client's, the export's winning where both name a hint, as an RFC 9651 dictionary; on stage they are `targetedMetadata` under the site name `storage-plugin`.
- **The plugin-side bookkeeping** in `storage_plugin` admits each staged file by stat and locality, completes readable ones at once and fails missing, empty, `lost` and `unavailable` ones; merges requests for the same object into one recall; calls `Archiver.Recall` once per stage request; counts an object as pinned while it is being admitted or recalled and while any request's pin on it lasts; calls `Archiver.Release` when a release or a deleted request leaves an object with no pin (a pin that merely expires does not call it, so a plugin with an online tier asks `PinWatcher` before it evicts); and forgets finished requests after an hour. `/api/v1` and the discovery path are reserved in the plugin's namespace.

### 7.6 Script archive plugin

Pelican ships a plugin whose archive operations are site scripts, in the tradition of dCache's HSM scripts and iRODS's `univMSS`. It is the smallest real archive backend, the conformance test for §7.5, and a demonstration that needs no tape:

```yaml
Origin:
  StorageType: plugin
  StoragePluginCommand: ["/usr/bin/pelican-server", "storage-plugin", "script-archive", "--config", "/etc/pelican/script-archive.yaml"]
```

```yaml
# /etc/pelican/script-archive.yaml
OnlineDirectory: /srv/archive-online     # the online tier this plugin owns
OnlineHighWater: 90%                     # evict released, archived objects above this
Scripts:
  Archive: /etc/pelican/archive.sh       # archive.sh <path> <online-file>  -> prints an archive ID
  Recall:  /etc/pelican/recall.sh        # recall.sh <path> <archive-id> <online-file>
  Remove:  /etc/pelican/remove.sh        # remove.sh <path> <archive-id>
RecallMode: batch                        # or per-file
MaxConcurrent: 4
```

- **Backend-buffered.** The plugin owns a POSIX directory as its online tier and records each object's archive ID and state beside it. It does not depend on the origin storage cache.
- **Writes** land in the online directory; the plugin runs `Archive` for each, records the archive ID it prints, and from then on reports the object as `online, nearline`.
- **Recalls** run `Recall`. In `per-file` mode the plugin runs one process per object, up to `MaxConcurrent`. In `batch` mode it runs one process per batch, writes the batch to its standard input as JSON lines, and reads a JSON line back as each object finishes, so a script that knows its medium can sort the batch first.
- **Hints** are passed to scripts as `ARCHIVE_HINT_<KEY>` environment variables. They avoid the `PELICAN_` prefix, which Pelican reads as configuration, in case a script runs a Pelican command.
- A script's exit status decides success; its standard error becomes the per-file `error`.

Uses: tests and CI (`sleep 30 && cp` is a fake tape), demos, and small sites whose archive is reachable with a command (`rclone` to a cloud archive tier, `hsi` to HPSS, `cp` to an LTFS mount).

Built as package `storage_plugin/script_archive` and the command above; the user documentation is the archival storage page. Beyond the sketch:

- **Layout.** `OnlineDirectory` holds `data/` (online copies), `records/` (one JSON record per object, with size, modification time, ETag, archive ID and upload hints; directories are directories) and `tmp/` (uploads and recalls in progress, cleared at start). Each online copy is named after its object and ETag, and a write puts the new copy in place before the record that names it, so a record and its data are replaced together or not at all. An upload replaces the object only if it arrived whole (the handler's `UploadComplete`); an aborted one leaves the object, its version and its archive copy untouched. A restart keeps what is archived and online, and drops online copies no record names. Names are cleaned to the namespace root and, on Windows, refused if they hold a backslash or a colon, as `webdav.Dir` does.
- **Eviction.** `OnlineLowWater` is added, defaulting to 5 points below a percentage high water mark or 95% of a size. Only archived objects that nothing reads, archives, recalls or pins are evicted, least recently used first. A percentage needs `statfs`, so Linux and macOS only.
- **Archiving** runs after each upload, retried every minute after a failure. Replacing or deleting an archived object runs `Remove` for the old copy, asynchronously; failures are logged.
- **Recalls** write to a file in `tmp/` and are moved into place only if the object has not been replaced meanwhile. `per-file` mode cancels a single object's script (killing its process group); `batch` mode stops a batch only when all its objects are cancelled. An object is never recalled twice at once: staging it while a recall of it, even a cancelled one, still runs waits for that recall. Batch output is read to its end, however long its lines; a line over 1 MiB fails the object it names. Batch lines are `{"path", "archiveId", "onlineFile", "hints"}` in and `{"path"[, "error"]}` out; batch hints travel in the JSON, not the environment.
- **`MaxConcurrent`** bounds `Recall`, `Archive` and `Remove` processes separately.
- **Errors** are the last 4 KiB of a script's standard error, or the script's name and exit status if it printed none. Only the first 4 KiB of `Archive`'s standard output is kept.
- **Scripts** must be absolute paths to executable files, checked at startup. Their environment is the plugin's without the storage plugin protocol's `STORAGE_PLUGIN_*` variables and without inherited `ARCHIVE_HINT_*` ones; hints whose names would map to the same variable are refused (with the upload, or for that object's recall).
- **Shutdown** kills every running script's process group and waits for it before the plugin exits, well within the origin's grace period. A plugin killed outright (`SIGKILL`) still leaves its scripts running.
- **Pins are not persistent**, as for every plugin: after a restart the plugin may evict an object that the origin still pins, which a read then reports as nearline.

### 7.7 Another origin as the archive

This is the "staging from another origin" case, and it builds on the origin storage cache: an origin-buffered export whose backend is a source reached through the federation, with the storage cache as the online tier. A recall is a pinned fill from the source, and a flush is an upload to it.

- The storage cache fills from `s3v2`, `httpsv2`, `globusv2`, storage plugins, `ssh` and `posixv2`. `httpsv2` pointed at another origin works today; a native `pelican://` source, with director lookup and token handling through the client library, is the new piece.
- If the source is itself an archive origin, a recall first submits a stage request to the source's Tape REST endpoint, follows its event stream, and fills once the source reports `COMPLETED`. Archive origins chain without special cases.
- Third-party copy through the transfer server is the complement: it moves data *into* an archive origin from elsewhere, as a user-initiated ingest. Recalls use the cache fill rather than TPC, because the fill already integrates with pins and eviction.

### 7.8 HSM file systems (`posixv2`)

Lustre HSM, GPFS with Spectrum Archive, ScoutFS without the Versity gateway, and similar file systems report state through extended attributes or tools such as `lfs hsm_state`, and block reads of released files. Each does this differently, so they are left to plugins, and the script archive plugin of §7.6 covers many of them. Whatever serves them must never let a federation read block on a released file except through the explicit wait of §6.5.

## 8. Authorization

| Operation                                   | Requirement                                                                                                                                           |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `stage`                                     | `storage.stage` covering *every* path in the request, on every export, public ones included.                                                          |
| `GET` with `X-Pelican-Recall`               | Read authorization *and* `storage.stage` for the object.                                                                                              |
| `GET`, events on a request                  | The submitting user's token with `storage.stage` on every file in the request, an origin administrator, or the request's manage or status capability. |
| `cancel`, `release`, `DELETE` on a request  | The submitting user's token with `storage.stage` on every file in the request, an origin administrator, or the request's manage capability.           |
| `GET usage`, `GET requests`                 | A token that names the caller and grants `storage.stage` somewhere in an export with archival storage.                                                |
| archive info, locality on `HEAD`/`PROPFIND` | The same as reading the object's metadata (`storage.read`, or public on a public export).                                                             |

- **Reading never stages.** No read scope, public export or cache credential can start a recall. Only `storage.stage` can, and it is never implied by anything else.
- **Nor does it manage staging.** A user's token follows, ends or lists the user's requests only with the `storage.stage` that submitting them needed, as the WLCG proposal for tokens in Tape REST asks of polling and cancelling. A token handed to a job to read data cannot find or cancel its owner's requests. Capabilities, which the user hands out deliberately, are the way to share a request without that scope.
- A stage request that is not authorized for every path is rejected whole with `403`, without per-file detail, so that a request cannot probe which paths exist. The specification prefers per-file errors for *data* problems, and allows a request-level `403`.
- Likewise for request IDs: tokens are checked before the request is looked up, and a request the caller may not see is answered `404`, as one that does not exist is.
- Credentials are taken as for reading data: the `Authorization` header may list several tokens, and the `access_token` and `authz` query parameters may carry more. The first that is authorized for the operation is used.
- Origin administrators act through an administrative API beside the rest of the origin web UI's (`/api/v1.0/origin_ui/archive`), behind the same login, administrator check and read-only mode (`Server.WebReadOnly`), rather than on the Tape REST endpoints, whose credentials stay tokens and capabilities. There they can read, follow, cancel, release and delete any request, list everyone's requests, and see usage by account. `pelican-server origin archive` is its command line.
- Users signed in to the origin web UI see and manage their own staging through a user API beside it (`/api/v1.0/origin_ui/archive/me`), which answers as the Tape REST usage, requests and request routes do for a staging token of theirs. What such a token would grant is what the origin's issuer would put in it, from the export's authorization templates and the collections shared with the user, so the web UI lets a user do exactly what a staging token from the origin would. The user API takes only the web UI's sign-in: a request carrying a token or a capability is refused, and tokens go to the Tape REST API, where their own scopes apply.
- A token is resolved to the Pelican account it was issued to, by the rule every service that takes tokens shares (see [Tokens and accounts](user-group-design.md#tokens-and-accounts)), and requests, pins and quotas belong to that account. A token that names no account is given one at its first stage request. An inactive account's tokens are refused by the same rule, and so are the capabilities of its requests, which act for it. An FTS service token is one user, and FTS keeps its own per-user bookkeeping, as it does at every tape site.
- Staging spends drive time or money, so it is never anonymous, and it is bounded by the quotas of §9.3.

## 9. Origin internals

### 9.1 Persistence

New tables in the server database, through a goose migration:

```
users (existing)
  └──< archive_stage_requests   (id uuid, user_id FK, created_at, started_at, completed_at,
  │                              deleted_at, manage_cap_hash, status_cap_hash, seq)
  │        └──< archive_stage_files  (request_id FK, path, ordinal, export, size, pin_lifetime,
  │                                   hints json, state, error, admitted, needs_recall, seq,
  │                                   started_at, finished_at, pin_expires_at, released_at,
  │                                   charged_until)
  │                                   PK(request_id, path)
archive_recalls                 (id, export, path, state, batch_ref, attempts,
                                 queued_at, submitted_at)   PK(export, path)
archive_flushes                 (export, path, etag, hints json, state, attempts, last_error)   -- origin-buffered only
```

- There is no separate pin table. An object is pinned while any `archive_stage_files` row for it is unreleased, not cancelled, and has `pin_expires_at` in the future. The pin and the request file are one row, so they cannot disagree.
- `seq` on a file row is the request's sequence number at its last change, which is the event ID of §6.3; resuming a stream is a range query.
- Requests are deleted by `DELETE`, or a retention period (`Origin.ArchiveRequestRetention`, for example 7 days) after both `completed_at` and the end of their last pin and charge (`charged_until`), and their capabilities with them. A deleted request whose files still count against quotas (§9.3) is only marked with `deleted_at`, which hides it from every client, and goes once they no longer do.
- `archive_recalls.id` tells one recall of an object from a later one, so that a late answer from the backend about the first is not taken for the second.
- After a restart the origin reloads outstanding recalls and resumes their batches, resubmitting any the backend no longer knows (§7.1).

### 9.2 Online tier integration (origin-buffered)

- An `httpsv2`, `globusv2`, `ssh` or `posixv2` export with an `Archive` block is origin-buffered; `s3v2` keeps its backend-buffered S3 archive classes. For `posixv2` this is for a network file system (a local disk is online already), and it cannot be combined with `Origin.Multiuser`, where the file system decides per user what may be read but the storage cache is shared. An `ssh` export names a version by the helper's entity tag (modification time and size), and a `posixv2` export by its own (device, inode, size, modification time). Its storage cache layer becomes the online tier, and `origin_archive.BufferedBackend` recalls into it.
- **Reads never fill.** An object is online while the tier holds a complete copy of its current version; otherwise a read is refused with the `409` of §6.5, and `HEAD` and `PROPFIND` report it nearline. A recall is the only fill: the whole object, through the same block store and source as the cache's reads. The tier's copies are its export's own (its cache scope includes the federation prefix), so a plain export of the same storage cannot fill it and two archives over one storage cannot share or overwrite each other's copies; a write through another export is seen once the tier's copy is no longer fresh, as a change at the source is. The cache's step-aside path, which serves from the backend when the disk is full or the fetch pool busy, is therefore never taken for these exports.
- **Eviction asks the service.** The service's database is the only record of pins (§9.1), so the tier keeps no pins of its own: eviction, which already spares reader-pinned objects (`local_cache/pin.go`), also asks the archive service whether a copy's federation path is pinned (`Service.Pinned`). A pinned copy is moved behind the others in the LRU order rather than skipped, so that however many pinned copies are old, they neither use up eviction's skip budget nor keep it from the unpinned copies behind them. Nothing has to be rebuilt after a restart, and a pin's expiry needs no notice. Until the service is running, or when it cannot answer, the tier keeps everything. A copy is held as a reader would hold it, from when a recall finishes it or the service, staging it, finds it already online, for a few minutes, which covers the gap before its pins are recorded; finding it again extends that one hold. Looking up an object's locality holds nothing.
- **Room is a configuration check.** Every pinned byte was admitted within the export's `MaxPinnedBytes` (§9.3), which counts recalls in flight (a recall refuses a version larger than the size its files were admitted at, which fails them; staging again admits the new size), so the tier has room for every recall if the `MaxPinnedBytes` of all origin-buffered exports together fits below the cache's low-water mark, 80% of `Origin.StorageCacheSize` (above it, every eviction pass would evict everything unpinned and still not reach the mark). The origin refuses to start otherwise, and requires both to be set; unpinned copies are evicted as usual to make room.
- **A copy is kept whatever the source's `Cache-Control` says.** A stage request asked for it, so a `private` or `no-store` answer from the source, which keeps a plain cache from storing an object, neither stops a recall nor drops the copy.
- **A changed source object** is nearline again: the copy is of a version the source no longer has, and is not served once the cache's freshness window has passed. Staging it again copies the new version.
- Recalls hold no state across a restart: a recall the backend no longer knows is reported stopped, and the service submits it again (§7.1).
- Not yet built: writes buffered in the tier (*dirty* copies that are never evicted, and flushes to the source, §5.3), archive confirmation for them, and a native `pelican://` source (§7.7). Until then a write goes straight to the source, and the new object is nearline.

### 9.3 Pin quotas

Pins are what an archive's online tier, or an S3 restore bill, is made of, so they are what quotas count. Each export's `Archive` block sets three limits:

| Limit                     | Counts                                                          |
| ------------------------- | --------------------------------------------------------------- |
| `MaxPinnedBytesPerUser`   | Bytes of objects pinned or awaiting recall for one user.        |
| `MaxPinnedObjectsPerUser` | The same, in objects; small files strain tape and the database. |
| `MaxPinnedBytes`          | All users together.                                             |

- An object's size is known at submission from its metadata, which is online even when the object is not.
- **Quotas delay; they do not fail.** A request is admitted whole, and files beyond the submitter's headroom stay `SUBMITTED`, recalled in submission order as earlier pins of the same user are released, cancelled or expire.
- A request that could never fit, because it alone exceeds a per-user limit, is rejected with `507 Insufficient Storage` and a problem document naming the limit.
- An object pinned by several users is charged to each, since each would keep it online by itself, but counts once toward `MaxPinnedBytes`, since it is recalled and kept online once. Several requests of one user for the same object are charged once.
- Where a recall cannot be stopped and its copy cannot be evicted early, as with S3, cancelling, releasing or deleting does not refund it: the charge (`charged_until`) lasts until the copy expires. Otherwise a user could restore without limit by submitting and cancelling.
- Recall-on-read requests (§6.5) count like any other. Capabilities charge nothing new, because they cannot add files or extend pins.
- For S3 and Versity, pinned bytes are restored bytes, so the quota bounds the restore bill as well as the space.
- Usage is visible to each user at `GET <uri>/usage` (`pelican archive usage`) and on the origin web UI's Archival Storage page, and to administrators per user through the administrative API of §8 (`pelican-server origin archive usage`) and their own Archival Storage page. Metrics report each export's totals but not identities, which are unbounded. Per-group quotas, using Pelican's user groups, are future work.
- **Known limit: admission rereads every charge.** Each admission pass reads what every user is charged for on the export, object by object, inside its write transaction. A pass runs every 30 seconds and after submissions, whenever a file of the export is waiting, which on an export at its quota is all the time. Its cost therefore grows with what is pinned, not with what is waiting: about 0.35 s at 95,000 charged objects, so about 3.5 s at a million. Past about 1.4 million it holds the write lock longer than the 5 s that other writers to the origin's database wait for it, and their writes fail. The fix is a table of charges, one row per user and object, kept up to date as files are admitted, finish and expire, so that a pass reads per-user totals and looks up only the objects of the waiting files.

### 9.4 Other limits and metrics

- Per export: maximum files per request. Per user: maximum files waiting, which is ten times the largest per-request maximum of any export.
- A recall that the archive does not accept, or stops answering about, is given up after three days.
- Per origin: maximum concurrent backend recalls and flushes.
- Event streams, each of which holds a connection for as long as hours: at most 64 at once on one request, 1,000 that a user opens with their own tokens on their requests, and 10,000 on the origin. Streams opened with a capability count toward the first and the last only, so that those a user hands a capability to cannot keep the user from following. Beyond the first two an event stream gets `429`, and beyond the last `503`. The watchers one change wakes share one read of the request.
- Metrics, all labelled by export where that applies: GETs refused because the object is nearline; files by state, and how long the oldest waiting file has waited; recalls in flight by state; pinned bytes and objects, each object counted once, and the `MaxPinnedBytes` limit; for an origin-buffered export, the copies in its tier held until their pins are recorded; files submitted, by source (the API or a read); recalls completed, their latency from the archive accepting them, and the bytes they brought online; how long files waited from submission to being online; calls of the archive, by operation and result, and their latency; recall failures by reason (refused, failed, stopped, unavailable, lost, not stageable, error), including those found when a request is submitted; refusals by limit (quota, files waiting, watchers); and open event streams. The gauges read from the database are refreshed by the engine every 30 seconds, never by a scrape, and counters change only once the change they count is committed. The flush backlog comes with origin-buffered exports.

## 10. Federation integration

### 10.1 Director and discovery

- The namespace advertisement gains an archive flag, so clients know to expect nearline semantics and to send stage requests, and recall-on-read `GET`s, to the origin rather than a cache.
- Clients reach the origin for a namespace as they do for writes. Request IDs are scoped to one origin.
- **An origin-buffered namespace has exactly one origin**, because a stage at origin A does nothing for a cache that fills from origin B. Backend-buffered namespaces may have several origins, because the online copy lives in the shared backend.
- The director's object tests must never read nearline objects. How that is guaranteed needs checking against the current test-file layout.

### 10.2 Caches

- Caches never trigger recalls. A cache does not forward `X-Pelican-Recall` when it fills from an origin, and its own credentials never carry `storage.stage`, so even a mistaken forward would be refused (§8).
- A cache passes the origin's `409` nearline answer to the client unchanged. It must not turn it into a `502`, retry it, or negative-cache it for long, because staging will soon make the object readable.
- Once staged, objects flow through caches normally, and a cache's own eviction does not matter: the origin's pin keeps the online copy available.
- The cache prestage API is unchanged. A cache prestage of a nearline object fails fast with the same error.

### 10.3 Client

- A new command group, `pelican archive`, with `stage` (`--lifetime`, `--wait`, `--hint`, `--request-file`), `status` (following the event stream), `cancel`, `release`, `info`, `usage` and `list`. It is separate from `pelican object prestage`, which warms caches, so the two are not confused. Objects are named by federation URL; the client finds each object's origin by asking the director for origin routing (a `PROPFIND`, which needs no `DirectReads`), reads its Tape REST discovery document, and makes one request per origin, split at its `maxFilesPerRequest`. A request is named by its URL or by a request file (mode 0600) holding the URL and capability of each request; text output prints only URLs, since the capability is a secret.
- `pelican object get --stage` looks up the locality of everything it will download, stages the nearline objects in bulk through Tape REST, one request per origin for all its sources, follows the event streams (falling back to polling), downloads through caches as usual, and deletes the requests after a successful download. After a failed download it keeps them, so the objects stay online for their lifetime for a second try; an interrupt deletes them. The client library offers the same as `ArchiveClient.StageSources`, which returns a handle to release or keep the requests, and per job as the `WithStage` option, which stages in a goroutine of its own so that neither the engine's job handler nor other jobs wait for it. This replaces an earlier plan to hold one `GET` per object open with `X-Pelican-Recall`: a bulk request lets the archive order recalls by tape, does not depend on proxies tolerating long-held responses, and leaves the transfers themselves unchanged. `X-Pelican-Recall` remains for clients that speak only HTTP. The cost is that downloads start only once everything is online, so pins could expire first if staging spans more than their lifetime; `--stage-lifetime` lengthens them.
- Tokens: the client asks for `storage.stage` only for a staging operation. A dynamically registered client that lacks the scope is registered again; tokens from the old registration are kept until they expire, but not their refresh tokens, which the issuer would refuse from the new client. The embedded issuer advertises and registers `storage.stage:/`, and `stage` is an action in `AuthorizationTemplates`.
- Not yet: `pelican object put --hint` (the server does not yet take hints on write), and locality in `pelican object stat` and `ls -l` (the WebDAV client exposes no custom properties).

### 10.4 Transfer server

A transfer job may set "stage the source first", giving FTS-style bring-online-then-copy semantics, with the job's stored credential used for both steps and the job following the source's event stream.

## 11. Configuration

Archive support is configured per export, in an `Archive` block whose presence enables it:

```yaml
Origin:
  StorageType: s3v2
  Exports:
    - FederationPrefix: /ligo/archive
      StoragePrefix: /ligo-archive-bucket
      Capabilities: ["Reads", "Writes", "Listings"]
      Archive:
        DefaultPinLifetime: 24h
        MaxPinLifetime: 168h
        MaxFilesPerRequest: 10000
        MaxPinnedBytesPerUser: 10TB
        MaxPinnedObjectsPerUser: 100000
        MaxPinnedBytes: 200TB
        DisableRecallOnRead: false   # X-Pelican-Recall is available unless disabled
        Hints:                       # defaults, passed to the backend
          family: raw-o4
        S3:
          RestoreTier: Bulk
          AllowedRestoreTiers: [Bulk, Standard]
```

Origin-wide settings are few: `Origin.ArchiveBatchWindow` and `Origin.ArchiveRequestRetention`. An origin-buffered export also uses the origin storage cache's settings for its online tier, and requires `Origin.StorageCacheLocation`, `Origin.StorageCacheSize` and the export's `MaxPinnedBytes`. Recall-on-read is on by default, as a `Disable` setting, because it is already gated by `storage.stage`.

## 12. Open questions

1. **Proxies in front of origins.** Some deployments put HAProxy or nginx in front of an origin. No request waits on a recall any more, so their idle timeouts matter only for event streams, which send a comment every 15 seconds. Whether a common proxy buffers `text/event-stream` responses, delaying events, is still to be checked.
1. **Capability transport.** `Authorization: Bearer` lets any token-capable tool use a capability, but it means the origin's token middleware must recognize capabilities before trying to parse a JWT. The alternative is a dedicated header, which is cleaner to parse and less convenient to use.
1. **Versity archive confirmation.** Is an upstream change that exposes ScoutAM's archive state worth proposing, or should Versity sites that need archive confirmation use a ScoutAM plugin?
1. **Charging shared pins.** Charging every requester for a shared object is simple and never undercounts; is overcounting acceptable for, say, a popular calibration file that hundreds of jobs stage?

## 13. Phasing

1. **Locality.** The vocabulary, `X-Pelican-Locality`, the `PROPFIND` property, the fail-fast `409`, and S3 archive-class and Versity detection. On its own this turns today's opaque error into a clear answer for clients that read from the origin directly; a read through a cache still fails opaquely until caches pass the `409` through (phase 5).
1. **Staging.** The request engine, tables, capabilities, event streams, pin quotas and the Tape REST facade; `storage.stage` enforcement; recall-on-read; `pelican archive`; and the S3 (with Versity) and upstream Tape REST backends (all built). Test against a real dCache with the harness in the cache tiering work.
1. **Plugins.** Archive support in the plugin protocol and the script archive plugin, which also becomes the CI backend for everything above (built for backend-buffered plugins; origin-buffered plugins remain).
1. **Origin-buffered exports**: recalls into the origin storage cache as the online tier (built); then flushes, dirty pins, archive confirmation for writes, and a native `pelican://` source.
1. **Federation.** Director advertisement, cache pass-through, and stage-then-copy in the transfer server.

## 14. Alternatives considered

- **A new server type** (§4): it would duplicate authorization, registration and the online tier's integration with the server that serves it, for no new capability.
- **Blocking reads by default**, POSIX-HSM style: one held connection per pending recall at every hop, and no batch for the backend to order. A read asks for a recall only explicitly, with authorization, straight to the origin, and is answered at once.
- **Recall on any read**: every cache miss, scanner and mistaken job would start a recall.
- **`200` and empty chunks as a keepalive while recalling**: the status would be committed before the outcome is known (§6.5).
- **Chunk extensions for progress**: discarded by Go's reader, not writable through Go's `ResponseWriter`, and absent from HTTP/2.
- **Long polling** for progress: events (§6.3) do the same job with resumption built in, and Pelican already serves them elsewhere.
- **A Pelican-native bulk API with a Tape REST adapter**: two APIs to keep consistent. Tape REST v1 already has the right model, and its gaps are all fillable compatibly.
- **Tape REST's vocabulary throughout**: `TAPE` on a Glacier object or a federation source misleads, so it stays on the Tape REST wire.
- **Per-object staging through WebDAV**, for example `POST <object>?restore` as in S3: it leaves the backend nothing to order, and S3 needed Batch Operations on top of it. Recall-on-read is the per-object convenience, and it creates an ordinary request that the origin batches with the rest.
- **Plugins owning request state** (§7.1): no merging of requests across users, no central quotas, and requests lost when a plugin crashes.
- **A custom recall protocol between origin and plugin**, in the spirit of `univMSS` or dCache's script interface: one more protocol for plugin authors to learn, when Tape REST is already specified and already implemented by the systems most plugins will front. The script interface lives *inside* the script archive plugin instead.

## 15. References

- WLCG Tape REST API v1 reference document: <https://github.com/wlcg-storage/wlcg-tape-rest-api>
- WLCG common JWT profile (`storage.stage`): <https://github.com/WLCG-AuthZ-WG/common-jwt-profile/blob/master/profile.md>
- RFC 9110 §10.2.3 (`Retry-After`); RFC 2518 §10.1 and RFC 4918 Appendix F.3 (`102 Processing`, and why it was dropped); RFC 9651 (Structured Fields)
- Server-sent events: <https://html.spec.whatwg.org/multipage/server-sent-events.html>
- Amazon S3 `RestoreObject`: <https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html>
- Amazon S3 Batch Operations restore: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/batch-ops-initiate-restore-object.html>
- Azure Blob rehydration: <https://learn.microsoft.com/en-us/azure/storage/blobs/archive-rehydrate-overview>
- Azure Blob error codes: <https://learn.microsoft.com/rest/api/storageservices/blob-service-error-codes>
- Versity S3 gateway, ScoutFS glacier mode: <https://github.com/versity/versitygw> (`backend/scoutfs`, `extra/example.conf`)
- iRODS near-line storage integration (`univMSS`): <https://eudat.eu/public/411-integrating-near-line-storage-irods>
- Pelican storage plugins: PR #4088, `docs/storage-plugin-design.md`
- Pelican origin storage cache: PelicanPlatform/pelican PR #3684
- Pelican transfer server: `docs/transfer-server-design.md`
