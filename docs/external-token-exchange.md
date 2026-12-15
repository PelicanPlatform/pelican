# External identity-provider token exchange

An origin can accept external JWTs at its existing issuer token endpoint using the RFC 8693 token-exchange grant. The feature is disabled by default and leaves existing origins' token-exchange behavior unchanged. External exchange validates identity and client trust before applying the origin's authorization templates and collection grants. It issues a Pelican access token with the permitted scope intersection and never issues a refresh token.

## Origin configuration

Configure `Issuer.ExternalExchange` in `pelican.yaml` using the parameters in [parameters.yaml](parameters.yaml). Restart the origin after changing these parameters; the signed federation list refreshes independently on demand. For federation trust with a required actor token:

```yaml
Federation:
  DiscoveryUrl: https://federation.example.org
Issuer:
  ExternalExchange:
    Enabled: true
    TrustSource: federation
    RefreshInterval: 5m
    RequireActor: true
    AutoCreateUser: false
    UsernameClaim: sub
    LocalBlockedClients: []
    FederationListUrl: ""
    RequirePelicanClient: false
```

`AutoCreateUser: false` requires the verified `(issuer, subject)` identity to have a local user record. Setting it to `true` permits user creation; it does not grant access to data. `UsernameClaim` selects a claim for the new user's name and falls back to `sub` when the claim is absent. Choose a claim whose values cannot collide with another user's authorization-template username. Federation mode does not import external token groups into authorization.

`TrustSource` defaults to `local`, `RefreshInterval` to `5m`, and `UsernameClaim` to `sub`. `Enabled`, `RequireActor`, `AutoCreateUser`, and `RequirePelicanClient` default to `false`. Both client-block and local-issuer lists default to empty, and `FederationListUrl` defaults to an empty string. An enabled configuration with an unknown trust source, nonpositive refresh interval, or invalid local issuer rules fails closed with HTTP 503. The parameters support Pelican's usual configuration mechanisms, including names such as `PELICAN_ISSUER_EXTERNALEXCHANGE_ENABLED`; no separate JSON configuration file is needed.

`LocalBlockedClients` vetoes any matching subject audience or `azp`, or actor `azp`. A block applies even when the same subject token also names a trusted client. `RequirePelicanClient` additionally requires Pelican client authentication; supplied client credentials are checked even when this setting is false, and that client's scope allowance limits the result.

For local trust, define issuer-specific rules:

```yaml
Issuer:
  ExternalExchange:
    Enabled: true
    TrustSource: local
    LocalIssuers:
      - Issuer: https://identity.example.org
        TrustedClients: [example-client]
        AutoCreateUser: false
        UsernameClaim: sub
        UseTokenGroups: false
        GroupsClaim: groups
```

Local mode uses these per-issuer user and group settings instead of the federation user settings. The local issuer must publish OIDC discovery metadata and JWKS. `Issuer` and a nonempty `TrustedClients` list are required; omitted boolean fields are false. Local mode rejects actor tokens and `RequireActor: true`, because it has no actor trust definition.

## Exchange request and checks

Send a form-encoded POST to `<issuer>/token`, where an origin issuer commonly has the form `/api/v1.0/issuer/ns/<namespace>`:

```text
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<external subject JWT>
subject_token_type=urn:ietf:params:oauth:token-type:id_token
actor_token=<application access JWT>
actor_token_type=urn:ietf:params:oauth:token-type:access_token
scope=storage.read:/dataset storage.create:/dataset
```

Federation mode accepts subject-token types `id_token`, `access_token`, and `jwt` under the `urn:ietf:params:oauth:token-type:` prefix. Actor tokens must use `access_token`. When `RequireActor` is false, the actor may be omitted; if supplied, it must pass every actor check. The local mode retains the prototype's behavior of validating the subject JWT without enforcing `subject_token_type`.

Each request must satisfy one complete delegation:

1. Verify the subject signature against the delegation's subject issuer JWKS, require `exp`, `iat`, and a nonempty `sub`, and validate issuer and times.
1. Require at least one subject `aud` or `azp` value in `subject.clients`, with no locally blocked client among those values.
1. Verify the actor signature, issuer, expiry, and nonempty subject; require its `azp` in `actor.clients` and its audience to contain `actor.audience`.
1. Require the actor claim named by `actor.subject_claim` to equal the verified subject's `sub`.
1. Require the origin's exact namespace in `namespaces` when that list is nonempty.
1. Require every requested authorization-scope verb in `allowed_scopes`, then intersect the request with local grants and any authenticated Pelican client's scope allowance.

Rules from different delegations are never combined. Standard protocol scopes (`openid`, `offline_access`, `wlcg`, `profile`, and `email`) are exempt from the delegation verb cap; `offline_access` is removed from the granted scopes. Inactive local users and users with no permitted storage scope are rejected. A verified actor adds `act: {sub: <actor azp>, iss: <actor issuer>, delegation: <delegation id>}` to the Pelican token.

## Signed federation trust list

The default list URL is `<discovery endpoint>/.well-known/pelican-trusted-delegations`. Discovery uses `Federation.DiscoveryUrl`, or Pelican's federation discovery fallback when that value is empty. Discovery URLs infer HTTPS when the scheme is omitted and strip port 443, consistent with federation configuration normalization. `FederationListUrl` can override the list's fetch location; it cannot change the expected issuer or the discovery document's `jwks_uri` trust anchor.

Serve a compact JWS with content type `application/jose`. Its protected header must contain `alg: ES256`, `typ: pelican-trust+jwt`, and a `kid` present in the federation JWKS. The payload has this shape:

```json
{
  "iss": "https://federation.example.org",
  "iat": 1800000000,
  "exp": 1800003600,
  "version": 1,
  "delegations": [{
    "id": "example",
    "organization": "Example organization",
    "agreement": {"ref": "EXAMPLE-AGREEMENT", "expires": "2027-12-31"},
    "subject": {
      "issuer": "https://identity.example.org",
      "clients": ["example-client"]
    },
    "actor": {
      "issuer": "https://applications.example.org",
      "clients": ["example-frontend", "example-notebook"],
      "audience": "pelican",
      "subject_claim": "identity_sub"
    },
    "allowed_scopes": ["storage.read", "storage.create"],
    "namespaces": ["/example"]
  }]
}
```

Use current timestamps when signing; the numbers above illustrate the format. The signed issuer must equal the normalized federation discovery endpoint, `iat` must not be in the future, and `exp` must be later than both `iat` and the current time. Versions must be positive integers and delegation IDs must be unique and nonempty. Subject and actor issuers, their nonempty client lists, the actor audience, and the binding claim are required even when the origin permits exchanges without actors. An empty `delegations` array revokes all delegation-based exchanges. Empty or omitted `namespaces` means any namespace; empty or omitted `allowed_scopes` grants no storage verbs. `agreement` is published metadata: the origin does not enforce its expiry date, so the federation must stop renewing agreements that should no longer authorize exchanges.

## Signing and publication

The server binary includes an offline admin command:

```sh
pelican-server director trust-list sign \
  --input delegations.json \
  --key /path/to/federation-key.pem \
  --version 1 \
  --output /path/to/pelican-trusted-delegations
```

The input is a JSON object containing `iss` and a `delegations` array. The signer accepts SEC1 or PKCS#8 EC P-256 private keys and derives `kid` using the same RFC 7638 SHA-256 thumbprint as Pelican's PEM loader. The corresponding public key must appear in the federation's discovered JWKS. `--issuer` overrides the input issuer, while `--iat` and `--exp` set Unix timestamps; their defaults are the current time and one hour after issuance. `--version` is required and replaces any version in the input. The signer preserves other input fields and checks the envelope, key type, and lifetime; the origin validates delegation records before trusting the result. File output uses an atomic rename in the destination directory; `--output -` writes the compact JWS to standard output.

Increase the version whenever delegation rules change, including revocations. Re-signing unchanged rules can retain the version. Origins reject lower versions, older issuance times, and changes to delegations under the same version. Schedule signing frequently enough to publish a replacement before expiry and serve the result through the federation's HTTPS endpoint. This change does not add Director file serving or a signing scheduler; publication remains an operator responsibility.

## Caching, status, and security

A refresh happens on demand when the interval has elapsed, with concurrent refreshes coalesced. A failed refresh retains the last verified list only until its signed expiry; failures also observe the retry interval. An unexpired cached list remains usable by other requests while a refresh is in progress. After expiry, requests wait for an in-flight refresh or fail with HTTP 503, `temporarily_unavailable`, and `federation trust list unavailable`. Cache waiters honor request cancellation, and network requests run outside cache mutexes. Issuer discovery and JWKS are cached for ten minutes; warm exchanges make no IdP calls. Cold or expired key caches need network access, and an unknown key ID does not trigger an immediate refresh.

`GET <issuer>/external-trust` is public, read-only, and permits cross-origin reads. It returns the source, version, fetch and expiry times, effective delegations after client blocks, and the last loading error. Local mode also returns the local issuer rules after client blocks; its fetch and expiry timestamps are null. Expired rules remain visible for diagnosis but cannot authorize exchanges. Do not put confidential information in the published agreement metadata or local issuer rules.

An ID token is a bearer credential normally addressed to its original relying party. This exchange deliberately accepts tokens addressed to approved subject clients; it does not require their audience to name the origin or prove possession by that original client. Possession of a subject token is sufficient when actors and Pelican client authentication are optional. Require actors when application identity matters, and ensure the actor issuer securely binds its configured subject claim to the same person. The actor token is also a bearer credential: binding two tokens does not provide cryptographic proof of possession or prevent replay before expiry.

In federation mode, local client blocks, namespace checks, delegation caps, and existing origin grants can only narrow federation trust. Local issuer rules cannot add trust to federation mode. Keep `UseTokenGroups` disabled in local mode unless that issuer is authorized to assert groups used by the origin's authorization rules. Trust lists, issuer keys, and rollback history are cached only in memory and reset on process restart. Revocation propagation depends on list refresh, signed expiry, and any Pelican access tokens already issued; a list update does not revoke an issued access token. Use HTTPS endpoints, protect the federation signing key, and choose short list and access-token lifetimes appropriate to the deployment.
