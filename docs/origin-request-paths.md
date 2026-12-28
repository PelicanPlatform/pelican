# Origin request paths

This document describes how a Go-native origin resolves the path of an incoming request, and which responses that resolution can produce. It applies to every data route an origin serves, both at the federation prefix on a standalone origin and under `/api/v1.0/origin/data` when the origin is co-located with a director.

## One resolution per request

Gin and Go's `net/http` do not normalize dot-segments before routing, so a request reaches the origin with `..`, `%2e%2e` and repeated slashes intact. The origin resolves them once, in its authorization middleware, against the export whose route matched the request.

Everything downstream reads that one result rather than deriving its own:

- the resource the request is authorized against,
- the path handed to the storage backend,
- the destination of a third-party COPY,
- the path recorded in transfer monitoring.

A request may therefore be authorized for exactly the object it is served, and no spelling of a path can authorize one object while reaching another.

## Paths that stay inside the export

Dot-segments that resolve within the export are honored. `GET /data/sub/../x` is authorized and served as `/data/x`, and monitoring records `/data/x`. A path that leaves the export and returns to it, such as `/data/../data/sub/x`, resolves to `/data/sub/x` and is treated as that object.

## Paths that leave the export

A path whose dot-segments resolve outside the export its route selected is refused with **400 Bad Request** and a body of `{"error": "bad_request", "detail": "request path resolves outside the export it addresses"}`.

The origin answers 400 rather than redirecting or re-routing because the route has already been chosen by the time the path is resolved, so the origin cannot serve the export the path actually names. The reply is the same whether or not an object exists at the resolved path, so it reveals nothing about another export's contents. On a standalone origin this refusal is returned before the `X-Pelican-*` namespace and issuer hints are attached, so it carries none of them; clients should not expect a token hint on this response.

## COPY, MOVE and third-party COPY

The `Destination` header of a COPY or MOVE is resolved the same way, and the resolved form is what the WebDAV handler acts on.

- A destination that resolves outside the export is refused with **403 Forbidden**.
- A relative destination is refused with **403 Forbidden**, because it names no export.
- A destination inside the export that the request's token does not cover is refused with **403 Forbidden**.

A third-party COPY resolves its destination from the same request path as any other method, so its destination cannot differ from the path that was authorized.
