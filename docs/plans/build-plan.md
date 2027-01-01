# Matcha build plan

Matcha is delivered in PR-sized phases. The plan takes the library from an empty module to every **Planned for v1** and **Later** row in [docs/SPEC_SUPPORT.md](../SPEC_SUPPORT.md). **Out of scope** rows stay out. Stage 1 (Phases 01–06) is complete: every Planned-for-v1 row is Implemented. Phase 07 is complete: server-side key backup is Implemented. Phase 08 is complete: registration and account management is Implemented. Stage 2 Phases 09–17 remain the delivery plan for remaining Later rows. Support claims live in `docs/SPEC_SUPPORT.md`.

Each phase is one or more pull requests against `main`. Later phases wait until the previous phase has a working path. Releases are tagged only when Zach says so. This plan does not merge, tag, or publish.

The target specification is Matrix [v1.20](https://spec.matrix.org/v1.20/). Coverage rows and links live in `docs/SPEC_SUPPORT.md`. This plan maps those rows onto phases, packages, tests, and version milestones.

## Hard constraints

Every phase respects these rules.

- Pure Go. `CGO_ENABLED=0`. No `import "C"` and no dependency that requires cgo.
- When `go.mod` exists, the `go` directive is `go 1.27` (major.minor only). No `toolchain` line.
- Builds and tests run offline with `GOTOOLCHAIN=local`. Unit tests use `httptest` fakes and recorded fixtures. Default tests never contact a live homeserver.
- Cryptography uses the Go standard library and `golang.org/x/crypto` only.
- Every dependency, direct and transitive, uses a permissive license: MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, or ISC.
- Do not copy from or depend on [mautrix-go](https://github.com/mautrix/go) (MPL-2.0). [libolm](https://gitlab.matrix.org/matrix-org/olm) and [vodozemac](https://github.com/matrix-org/vodozemac) (Apache-2.0) are references. Their published test vectors may be used as test data with attribution.
- Crypto phases add fuzzing. Opt-in interop against Element, or a local Conduit or Synapse, sits behind a build tag or an environment variable so default tests stay offline.
- Each phase is one or more PRs. Every PR adds an Unreleased `CHANGELOG.md` entry. `CHANGELOG.md` is a running log; no workflow may overwrite it.
- Do not merge, tag, or release unless Zach asks.

Verification used once a module exists:

```bash
gofmt -l .
GOTOOLCHAIN=local CGO_ENABLED=0 go vet ./...
GOTOOLCHAIN=local CGO_ENABLED=0 go test ./...
GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 go build ./...
```

`gofmt -l .` must print nothing. `GOPROXY=off` assumes modules are already in the module cache.

## Open decisions

These stay open until Zach decides. Phases that touch them must not treat a guess as settled.

| Decision | Why it is open | Default until decided |
| --- | --- | --- |
| Persistent storage backend | Event store and crypto store are interfaces. An on-disk backend is not chosen. SQLite and similar engines often pull cgo or a large dependency graph. | In-memory implementations ship with the interfaces. Callers may supply their own stores. |
| Minimum supported room versions | [SPEC_SUPPORT](../SPEC_SUPPORT.md) lists room versions 1–12 as Planned for v1. How far back Matcha must actually join, redact, and decrypt is a product choice for LibNuri and Bento. | Join any stable version the homeserver offers. Apply the redaction rules of the room's version. Record the chosen minimum when it is set. |
| Default homeserver interop pair | Crypto interop needs a homeserver. Conduit versus Synapse, and which Element build, is unset. | Fixtures and in-process fakes only, until an opt-in interop job is configured. |
| OAuth redirect URI for Bento and a terminal host | Authorization-code plus PKCE needs a redirect. Device authorization fits a TTY. Which flow Bento and LibNuri prefer is a consumer choice. | Matcha implements both. The host picks. |
| Sliding Sync adoption | [MSC4186](https://github.com/matrix-org/matrix-spec-proposals/pull/4186) is Later. v1.20 still specifies `GET /_matrix/client/v3/sync`. | `/sync` is the only sync path until a stable spec adopts Sliding Sync and Zach asks for it. |
| VoIP media | 1:1 signalling is a Client-Server concern. Media transport sits outside this library. | Matcha implements signalling events and `m.call.*` state. Audio/video transport is the host's problem. |

## Architecture

This section is the shape every phase fills in. Packages and types below are sketches of the public surface, not committed code.

### Package layout

The module path is `github.com/IMetZach/matcha`. The root package is the public client facade. Supporting packages stay small and import inward.

| Package | Role |
| --- | --- |
| `matcha` (root) | `Client`, `Options`, session lifecycle, sync loop, room and messaging methods that LibNuri and Bento call. |
| `id` | Identifier types and appendix grammar: `UserID`, `RoomID`, `EventID`, `DeviceID`, room aliases, unpadded base64 helpers. |
| `event` | PDU and EDU shapes: `Event`, stripped state, unsigned fields, relation helpers, redaction of content by room version. |
| `api` | Typed Client-Server requests and responses. The HTTP client, retries, and rate-limit handling live here or in an unexported helper used only by this package. |
| `store` | `EventStore` interface and the in-memory implementation. |
| `crypto` | Olm, Megolm, device keys, verification, cross-signing, secret storage, key backup. `CryptoStore` interface and the in-memory implementation. |
| `crypto/olm` | Pure-Go Olm ratchet and session. |
| `crypto/megolm` | Pure-Go Megolm ratchet and session. |
| `media` | Authenticated upload, download, thumbnail, and later encrypted attachments. |

Unexported helpers stay under `internal/`. Matcha does not import LibNuri, Daifuku, or Bento.

### HTTP client, retries, and rate limiting

`api.Client` wraps `net/http`. It sends JSON over HTTPS, sets `Authorization: Bearer` after login, and never puts the access token on the query string.

Retries cover transient transport failures and `M_LIMIT_EXCEEDED`. Backoff follows the homeserver's `retry_after_ms` when present, otherwise exponential backoff with jitter and a cap. Other Matrix error codes fail the call. The caller sees a typed error, not a raw status body.

Send paths attach a transaction ID. The same txn ID is reused on retry of that send so the homeserver can deduplicate.

Every request takes a `context.Context`. Cancelling the context aborts the HTTP call and any backoff wait.

Default unit tests point `api.Client` at `httptest.Server`. Recorded JSON fixtures cover well-known, versions, login, sync, and error bodies.

### Sync loop and event store

`Client.Sync` runs the long-poll loop against `GET /_matrix/client/v3/sync`. It keeps `next_batch`, applies filters (including lazy-loading members when asked), and fills limited timelines with `/messages`.

Decoded events, room state, account data, and the sync token go through `store.EventStore`. The interface is storage-agnostic. Phase 02 ships `store.Memory` as the in-memory implementation. A persistent backend is an open decision; the interface is the contract a later backend must satisfy.

Sketch:

- `EventStore` — save and load the sync token; upsert room state; append timeline events; read a room's recent events; store global and per-room account data.
- `store.Memory` — process-local maps, safe for concurrent readers after a sync apply.

`Client` owns one sync goroutine per session. The loop stops when the session context is cancelled or `Client.Close` is called.

### Crypto store

`crypto.Store` holds identity keys, one-time and fallback keys, Olm sessions, inbound and outbound Megolm sessions, device lists, cross-signing keys, and secret-storage material. Like the event store, it is an interface with an in-memory implementation first. Persistence is the same open decision.

Soft logout keeps crypto state. A full logout or a token invalidation that is not a soft logout discards it.

### Context and cancellation

Public methods that talk to the homeserver or wait on the sync loop take `context.Context` as the first argument after the receiver. `Client` also holds a session context created at login or restore and cancelled on `Close`. Child calls inherit that session context when the caller passes `context.Background()`, and they still honour a tighter caller deadline.

### Error types

Errors are typed and unwrap with `errors.Is` / `errors.As`.

- `api.Error` — Matrix `errcode`, message, HTTP status, and optional `retry_after_ms`. Callers can test `M_UNKNOWN_TOKEN`, `M_FORBIDDEN`, `M_LIMIT_EXCEEDED`, and the rest of the standard set.
- `api.SoftLogoutError` — token rejected with `soft_logout: true`. Crypto state is kept.
- Network and decode failures wrap the underlying error.
- Crypto failures (unknown session, bad MAC, withheld key) use distinct types so the chat layer can show "unable to decrypt" without treating it as a transport error.

### Logging

Matcha logs through `log/slog`. The default logger discards. The host passes a logger in `Options`. Tokens, passwords, recovery keys, and raw message bodies are not logged. Request paths, error codes, sync token movement, and decryption failures (event ID, room ID, reason) are.

### How LibNuri's chat layer consumes Matcha

LibNuri is planned to grow a protocol-neutral chat layer. Bento is the future unified XMPP+Matrix client. Neither library exists as a Matcha consumer yet. The intended split:

- Matcha owns Matrix: discovery, login, refresh, sync, rooms, media, and E2EE.
- LibNuri's chat layer owns presentation and protocol-neutral types (conversation, message, member, send request). A Matrix adapter in LibNuri or Bento maps those types onto `matcha.Client`.
- Matcha does not import LibNuri. LibNuri does not need to know Olm internals; it asks Matcha to send, to list rooms, and to decrypt through the client.
- Session secrets (access token, refresh token, device keys) are stored by the host through Matcha's store interfaces, or by a host-supplied store.

Bento follows the same adapter pattern for Matrix, beside an XMPP backend.

## Release mapping

Version numbers below are milestones. Completing a phase on `main` does not create a tag or a GitHub Release. The `v0.x` milestones were not tagged. `v1.0.0` is the first release: Planned-for-v1 is complete after Phase 06. `v1.1.0` is Phase 07 key backup. `v1.2.0` is Phase 08 registration and account management. The tag and GitHub Release wait until Zach asks.

| Milestone | Meaning |
| --- | --- |
| `v0.1.0` | Phase 01 — foundation, discovery, authentication |
| `v0.2.0` | Phase 02 — sync, rooms, state |
| `v0.3.0` | Phase 03 — messaging, receipts, media, account data |
| `v0.4.0` | Phase 04 — Olm |
| `v0.5.0` | Phase 05 — Megolm |
| `v0.6.0` | Phase 06 — verification, cross-signing, secret storage |
| **`v1.0.0`** | Planned-for-v1 complete after Phase 06. Usable encrypted client library for LibNuri and Bento. |
| `v1.1.0` | Phase 07 — key backup |
| `v1.2.0` | Phase 08 — registration and account management |
| `v1.3.0` | Phase 09 — spaces and room extras |
| `v1.4.0` | Phase 10 — presence |
| `v1.5.0` | Phase 11 — push notifications and push rules |
| `v1.6.0` | Phase 12 — search, directory, and related lookups |
| `v1.7.0` | Phase 13 — URL previews and media preview configuration |
| `v1.8.0` | Phase 14 — QR verification and history sharing |
| `v1.9.0` | Phase 15 — VoIP signalling and MatrixRTC |
| `v1.10.0` | Phase 16 — Sliding Sync, only if it is stable and Zach asks |
| `v1.11.0` | Phase 17 — remaining Later rows |

A `v0.x` tag was allowed after that phase landed, and only when Zach said so; those tags were not cut. `v1.0.0` is ready because every Planned-for-v1 row has a working path. `v1.1.0` is ready because Phase 07 key backup has a working path. `v1.2.0` is ready because Phase 08 registration and account management has a working path. Remaining Later work is `v1.x` after that line.

---

## Stage 1 — Planned for v1

**Status:** complete. Phases 01–06 have working paths. `v1.0.0` may claim this stage.

Phase order follows [SPEC_SUPPORT.md](../SPEC_SUPPORT.md): plain Client-Server API, Olm, Megolm, verification and cross-signing and secret storage, then key backup as Later in Stage 2. Client-Server work is split into three phases so each stays reviewable.

### Phase 01 — Foundation, discovery, and authentication

**Depends on:** nothing.  
**Release mapping:** `v0.1.0`.  
**Status:** complete.

#### Goal

Stand up the module and the HTTP client. Discover a homeserver, learn its versions and capabilities, and log in on the legacy API or the OAuth 2.0 API, including refresh, logout, whoami, SSO, and user-interactive authentication needed later for device deletion.

#### Spec rows covered

- [API standards, errors, rate limits, transaction IDs](https://spec.matrix.org/v1.20/client-server-api/#api-standards)
- [Server discovery](https://spec.matrix.org/v1.20/client-server-api/#server-discovery)
- [API versions](https://spec.matrix.org/v1.20/client-server-api/#api-versions)
- [Capabilities negotiation](https://spec.matrix.org/v1.20/client-server-api/#capabilities-negotiation)
- [Appendices (identifiers, base64)](https://spec.matrix.org/v1.20/appendices/)
- [Client authentication overview](https://spec.matrix.org/v1.20/client-server-api/#client-authentication)
- [Authentication API discovery](https://spec.matrix.org/v1.20/client-server-api/#authentication-api-discovery)
- [Using access tokens](https://spec.matrix.org/v1.20/client-server-api/#using-access-tokens)
- [Relationship between access tokens and devices](https://spec.matrix.org/v1.20/client-server-api/#relationship-between-access-tokens-and-devices)
- [Refreshing access tokens](https://spec.matrix.org/v1.20/client-server-api/#refreshing-access-tokens)
- [Soft logout](https://spec.matrix.org/v1.20/client-server-api/#soft-logout)
- [Legacy login](https://spec.matrix.org/v1.20/client-server-api/#legacy-login) and logout
- [User-Interactive Authentication API](https://spec.matrix.org/v1.20/client-server-api/#user-interactive-authentication-api)
- [Current account information](https://spec.matrix.org/v1.20/client-server-api/#current-account-information)
- [OAuth 2.0 API](https://spec.matrix.org/v1.20/client-server-api/#oauth-20-api), including [authorisation code flow](https://spec.matrix.org/v1.20/client-server-api/#authorisation-code-flow), [device authorisation flow](https://spec.matrix.org/v1.20/client-server-api/#device-authorisation-flow), [token refresh flow](https://spec.matrix.org/v1.20/client-server-api/#token-refresh-flow), [server metadata discovery](https://spec.matrix.org/v1.20/client-server-api/#server-metadata-discovery), [client registration](https://spec.matrix.org/v1.20/client-server-api/#client-registration), [scope](https://spec.matrix.org/v1.20/client-server-api/#scope), [grant types](https://spec.matrix.org/v1.20/client-server-api/#grant-types), [token revocation](https://spec.matrix.org/v1.20/client-server-api/#token-revocation), [OAuth 2.0 aware clients](https://spec.matrix.org/v1.20/client-server-api/#oauth-20-aware-clients)
- [SSO client login/authentication](https://spec.matrix.org/v1.20/client-server-api/#sso-client-loginauthentication)

#### Package / API surface

- Module `github.com/IMetZach/matcha`, `go 1.27`, no `toolchain` line.
- `id.UserID`, `id.DeviceID`, and related parsers.
- `api.Client`, `api.Error`, `api.Versions`, `api.Capabilities`.
- `matcha.Client`, `matcha.Options`, `matcha.Session` (user ID, device ID, access token, refresh token, homeserver URL, which auth API issued the token).
- Login helpers: password, SSO token, OAuth authorization-code plus PKCE, OAuth device authorization.
- `Whoami`, `Refresh`, `Logout`, `LogoutAll`.

#### Dependencies on earlier phases

None.

#### Acceptance criteria

- Well-known discovery follows 30x redirects and falls back as the spec describes.
- `/versions` and `/capabilities` are readable from a fake homeserver.
- Password login returns a session bound to a `device_id`. Access tokens travel only as `Authorization: Bearer`.
- Legacy refresh and OAuth refresh both renew a session. Soft logout is distinguishable from a hard token failure.
- OAuth metadata discovery, dynamic client registration, authorization-code plus PKCE, and device authorization all complete against fakes.
- SSO `m.login.sso` / `m.login.token` completes against a fake.
- `M_LIMIT_EXCEEDED` retries with backoff. Txn IDs are accepted on the HTTP helper used later for sends.
- Default tests stay offline.

#### Test strategy

`httptest` homeserver for discovery, versions, login, refresh, whoami, logout, OAuth metadata, and rate-limit bodies. Recorded well-known and login JSON. Identifier grammar table tests. No live homeserver.

#### Suggested PRs

1. Module, `id`, HTTP client, errors, rate limits.
2. Discovery, versions, capabilities.
3. Legacy login, refresh, whoami, logout, UIA skeleton, SSO.
4. OAuth 2.0 discovery, registration, grants, refresh, revocation.

---

### Phase 02 — Sync, rooms, and state

**Depends on:** Phase 01.  
**Release mapping:** `v0.2.0`.  
**Status:** complete.

#### Goal

Run `/sync`, persist the result in the event store, and cover room membership, state, aliases, power levels, upgrades, history visibility, and direct-message account data. Authenticated session required.

#### Spec rows covered

- [Filtering](https://spec.matrix.org/v1.20/client-server-api/#filtering)
- [Events](https://spec.matrix.org/v1.20/client-server-api/#events)
- [Syncing](https://spec.matrix.org/v1.20/client-server-api/#syncing)
- [Getting events for a room](https://spec.matrix.org/v1.20/client-server-api/#getting-events-for-a-room)
- [Sending events to a room](https://spec.matrix.org/v1.20/client-server-api/#sending-events-to-a-room) (state send; message send lands in Phase 03)
- [Room versions 1–12](https://spec.matrix.org/v1.20/rooms/) (join and interpret; minimum supported set stays an open decision)
- [Rooms](https://spec.matrix.org/v1.20/client-server-api/#rooms) — create, join, leave, forget, invite, state
- [Room membership](https://spec.matrix.org/v1.20/client-server-api/#room-membership) — kick, ban, unban
- [Room aliases](https://spec.matrix.org/v1.20/client-server-api/#room-aliases)
- [Room state](https://spec.matrix.org/v1.20/client-server-api/#rooms)
- [Permissions / power levels](https://spec.matrix.org/v1.20/client-server-api/#permissions) (read; editing levels can follow)
- [Room upgrades](https://spec.matrix.org/v1.20/client-server-api/#room-upgrades) (follow `m.room.tombstone`)
- [Room history visibility](https://spec.matrix.org/v1.20/client-server-api/#room-history-visibility)
- [Direct messaging](https://spec.matrix.org/v1.20/client-server-api/#direct-messaging)
- [Instant messaging](https://spec.matrix.org/v1.20/client-server-api/#instant-messaging) room name and topic
- [Device management](https://spec.matrix.org/v1.20/client-server-api/#device-management) (list, rename, delete; deletion uses UIA on the legacy API)

#### Package / API surface

- `event.Event`, `event.StrippedState`.
- `store.EventStore`, `store.Memory`.
- `matcha.Client.Sync`, `SyncOptions`, `Filter`.
- Room methods: `CreateRoom`, `Join`, `Leave`, `Forget`, `Invite`, `Kick`, `Ban`, `Unban`.
- State methods: get/set create, member, join rules, power levels, name, topic, avatar, canonical alias, encryption flag, tombstone.
- `ResolveAlias`, `ListAliases`, `ListDevices`, `RenameDevice`, `DeleteDevice`.

#### Dependencies on earlier phases

Phase 01 session, HTTP client, and error types. Device deletion uses Phase 01 UIA.

#### Acceptance criteria

- Initial sync and incremental sync update the event store. `next_batch` is stored and reused.
- Limited timelines fetch `/messages` until the gap is filled or the caller stops.
- Lazy-loading member filters can be requested.
- Create, join by ID or alias, leave, forget, invite, kick, ban, and unban work against fakes.
- Room aliases can be resolved and listed. Publishing to the public directory waits for Phase 09.
- Room state for the listed types round-trips. Power levels report what the local user may send.
- A tombstone exposes the replacement room ID.
- `m.direct` account data can be read and written.
- Devices can be listed, renamed, and deleted (UIA when the fake demands it).
- Cancelling the sync context stops the loop.

#### Test strategy

`httptest` sync sequences, including limited timelines and token expiry. Recorded sync fixtures. In-memory store tests for apply order and token persistence. Membership and state calls against fakes. No live homeserver.

#### Suggested PRs

1. Event types, `EventStore`, in-memory store.
2. Sync loop, filters, `/messages` gap fill.
3. Room membership, state, aliases, upgrades, history visibility, `m.direct`.
4. Device list, rename, delete.

---

### Phase 03 — Messaging, receipts, media, and account data

**Depends on:** Phase 02.  
**Release mapping:** `v0.3.0`. Completes the plain Client-Server path for unencrypted chat.  
**Status:** complete.

#### Goal

Send and receive the usual message relations, redactions, receipts, typing, authenticated media, profiles, and account data. After this phase a caller can log in, sync, and talk in unencrypted rooms.

#### Spec rows covered

- [Instant messaging](https://spec.matrix.org/v1.20/client-server-api/#instant-messaging) — `m.text`, `m.emote`, `m.notice`, media msgtypes, HTML `formatted_body`
- [Rich replies](https://spec.matrix.org/v1.20/client-server-api/#rich-replies)
- [Event replacements](https://spec.matrix.org/v1.20/client-server-api/#event-replacements)
- [Event annotations and reactions](https://spec.matrix.org/v1.20/client-server-api/#event-annotations-and-reactions)
- [Threading](https://spec.matrix.org/v1.20/client-server-api/#threading)
- [Reference relations](https://spec.matrix.org/v1.20/client-server-api/#reference-relations)
- [User and room mentions](https://spec.matrix.org/v1.20/client-server-api/#user-and-room-mentions)
- [Forming relationships between events](https://spec.matrix.org/v1.20/client-server-api/#forming-relationships-between-events)
- [Redactions](https://spec.matrix.org/v1.20/client-server-api/#redactions)
- [Receipts](https://spec.matrix.org/v1.20/client-server-api/#receipts)
- [Read and unread markers](https://spec.matrix.org/v1.20/client-server-api/#read-and-unread-markers)
- [Typing notifications](https://spec.matrix.org/v1.20/client-server-api/#typing-notifications)
- [Content repository](https://spec.matrix.org/v1.20/client-server-api/#content-repository) — authenticated media (encrypted attachments wait for Phase 05)
- [Client Config](https://spec.matrix.org/v1.20/client-server-api/#client-config)
- [Profiles](https://spec.matrix.org/v1.20/client-server-api/#profiles)

#### Package / API surface

- `matcha.Client.SendMessage`, `Reply`, `Edit`, `React`, `Redact`, `SendThread`.
- Relation helpers on `event.Event`.
- `SendReceipt`, `SetFullyRead`, `SendTyping`.
- `media.Client` upload, download, thumbnail, media config.
- `GetAccountData`, `SetAccountData`, room account data.
- `GetProfile`, `SetDisplayName`, `SetAvatar`.

#### Dependencies on earlier phases

Phase 02 sync and rooms. Sends use Phase 01 txn IDs.

#### Acceptance criteria

- Text, emote, notice, and media messages send with mentions and optional HTML.
- Replies, edits, reactions, threads, and references use `/relations` and `m.relates_to` as specified.
- Redactions apply room-version rules on receive. The in-memory store reflects redacted content.
- Receipts, fully-read markers, unread counts from sync, and typing send and receive.
- Authenticated media upload, download, and thumbnail work. Deprecated unauthenticated `/_matrix/media/v3/*` is unused.
- Global and per-room account data persist through the store after sync.
- Profiles can be read; the local user's display name and avatar can be set.

#### Test strategy

`httptest` for send, relations, redaction, receipts, typing, media, account data, and profiles. Fixture events for each relation type. Redaction tables per room version once the minimum-version decision is recorded; until then, cover versions 1–12 with table tests. No live homeserver.

#### Suggested PRs

1. Message send, mentions, replies, edits, reactions, threads, references.
2. Redactions.
3. Receipts, unread markers, typing.
4. Authenticated media.
5. Account data and profiles.

---

### Phase 04 — Olm

**Depends on:** Phase 03.  
**Release mapping:** `v0.4.0`.  
**Status:** complete.

#### Goal

Publish device keys, manage one-time and fallback keys, open Olm sessions, and send and receive encrypted to-device messages. Room Megolm comes next.

#### Spec rows covered

- [Send-to-Device messaging](https://spec.matrix.org/v1.20/client-server-api/#send-to-device-messaging)
- [End-to-End Encryption](https://spec.matrix.org/v1.20/client-server-api/#end-to-end-encryption) (device and to-device parts)
- [Key distribution](https://spec.matrix.org/v1.20/client-server-api/#key-distribution)
- [Key algorithms](https://spec.matrix.org/v1.20/client-server-api/#key-algorithms) — Ed25519 and Curve25519 identity keys
- [One-time and fallback keys](https://spec.matrix.org/v1.20/client-server-api/#one-time-and-fallback-keys)
- [Olm: A Cryptographic Ratchet](https://spec.matrix.org/v1.20/olm-megolm/olm/)
- [`m.olm.v1.curve25519-aes-sha2`](https://spec.matrix.org/v1.20/client-server-api/#molmv1curve25519-aes-sha2)

#### Package / API surface

- `crypto.Store`, `crypto.MemoryStore`.
- `crypto.Account` — identity keys, OTK generation, fallback key rotation.
- `crypto/olm.Session` — encrypt, decrypt, pickle-equivalent export for the store.
- `matcha.Client` hooks: upload keys, query keys, claim keys, process to-device from sync.

#### Dependencies on earlier phases

Phase 01 device-bound session and soft logout. Phase 02 sync delivers to-device events. Phase 03 is the unencrypted client this phase extends. Device list/delete from Phase 02.

#### Acceptance criteria

- Ed25519 and Curve25519 identity keys are generated and uploaded.
- OTKs replenish when the homeserver count drops. Fallback keys rotate after use.
- Two Matcha accounts can establish an Olm session from claimed OTKs and exchange to-device payloads.
- To-device events from `/sync` decrypt or report a typed failure.
- libolm / vodozemac published test vectors decrypt and encrypt where the vector applies, with attribution in the test data.
- Soft logout keeps the crypto store. Hard logout clears it.
- Default tests stay offline. Fuzz targets exist for Olm decrypt and key decode.

#### Test strategy

Unit tests and published Olm vectors. Fuzzing on decrypt and on key JSON. Two in-process accounts against an `httptest` key and to-device fake. Opt-in interop (`-tags interop` or `MATCHA_INTEROP=1`) against Element or a local Conduit/Synapse is allowed and skipped by default.

#### Suggested PRs

1. Identity keys, crypto store, `/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`.
2. Pure-Go Olm ratchet and session.
3. Encrypted to-device send and receive, OTK replenish, fallback rotation.
4. Fuzz targets and attributed test vectors.

---

### Phase 05 — Megolm

**Depends on:** Phase 04.  
**Release mapping:** `v0.5.0`.  
**Status:** complete.

#### Goal

Encrypt and decrypt room events with Megolm, rotate sessions, share and forward room keys between a user's devices, honour withheld keys, and encrypt attachments.

#### Spec rows covered

- [End-to-End Encryption](https://spec.matrix.org/v1.20/client-server-api/#end-to-end-encryption) — `m.room.encryption`, encrypted events, withheld keys
- [Recommended client behaviour](https://spec.matrix.org/v1.20/client-server-api/#recommended-client-behaviour) (prefer not to send room keys to unverified devices; full trust policy lands with Phase 06)
- [Megolm group ratchet](https://spec.matrix.org/v1.20/olm-megolm/megolm/)
- [`m.megolm.v1.aes-sha2`](https://spec.matrix.org/v1.20/client-server-api/#mmegolmv1aes-sha2)
- [Sharing keys between devices](https://spec.matrix.org/v1.20/client-server-api/#sharing-keys-between-devices)
- [Reporting that decryption keys are withheld](https://spec.matrix.org/v1.20/client-server-api/#reporting-that-decryption-keys-are-withheld)
- [Sending encrypted attachments](https://spec.matrix.org/v1.20/client-server-api/#sending-encrypted-attachments)

#### Package / API surface

- `crypto/megolm.Session`, inbound and outbound.
- `crypto.RoomCrypto` — encrypt outbound events, decrypt inbound, request missing keys.
- To-device types: `m.room_key`, `m.room_key_request`, `m.forwarded_room_key`, `m.room_key.withheld`.
- `media` encrypted upload and decrypt-on-download (AES-CTR as specified; stdlib plus `golang.org/x/crypto` only).

#### Dependencies on earlier phases

Phase 04 Olm to-device is the transport for room keys. Phase 03 messaging and media are the plaintext path Megolm wraps.

#### Acceptance criteria

- A room with `m.room.encryption` sends `m.room.encrypted` events that another Matcha device of the same user can decrypt after key share.
- Inbound sessions decrypt events from other members once the room key arrives.
- Outbound sessions rotate on the specified conditions (member change, message count, or age — as implemented to spec).
- Key requests and forwarding work between two devices of one user.
- Withheld keys surface as a typed decrypt failure.
- Encrypted attachments round-trip.
- Megolm test vectors from the published Apache-2.0 references pass with attribution.
- Fuzz targets exist for Megolm decrypt. Default tests stay offline. Opt-in interop as in Phase 04.

#### Test strategy

Published Megolm vectors, two-device in-process key share, encrypted attachment fixtures, fuzz decrypt. Opt-in homeserver interop skipped by default.

#### Suggested PRs

1. Megolm ratchet and room encrypt/decrypt.
2. Key share, request, forward, withheld.
3. Encrypted attachments.
4. Fuzz targets and vectors.

---

### Phase 06 — Verification, cross-signing, and secret storage

**Depends on:** Phase 05.  
**Release mapping:** `v0.6.0`, then **`v1.0.0`**.  
**Status:** complete. Planned-for-v1 coverage is complete.

#### Goal

Verify devices with SAS, cross-sign devices and users, and store secrets so cross-signing keys survive a new login. After this phase the Planned-for-v1 set in `docs/SPEC_SUPPORT.md` is complete.

#### Spec rows covered

- [Recommended client behaviour](https://spec.matrix.org/v1.20/client-server-api/#recommended-client-behaviour)
- [Device verification](https://spec.matrix.org/v1.20/client-server-api/#device-verification)
- [Short Authentication String (SAS) verification](https://spec.matrix.org/v1.20/client-server-api/#short-authentication-string-sas-verification)
- [Reference relations](https://spec.matrix.org/v1.20/client-server-api/#reference-relations) as used by in-room verification
- [Cross-signing](https://spec.matrix.org/v1.20/client-server-api/#cross-signing)
- [Secrets](https://spec.matrix.org/v1.20/client-server-api/#secrets) — SSSS `m.secret_storage.v1.aes-hmac-sha2` and secret sharing
- [Sharing keys between devices](https://spec.matrix.org/v1.20/client-server-api/#sharing-keys-between-devices) (trust: prefer verified devices)

#### Package / API surface

- `crypto.Verification` — in-room and to-device verification transactions.
- `crypto.SAS` — decimal and emoji methods, start/accept/key/MAC/done.
- `crypto.CrossSigning` — master, self-signing, user-signing keys; `/keys/device_signing/upload`, `/keys/signatures/upload`.
- `crypto.SecretStorage` — SSSS, recovery key, secret request/share over to-device.
- `matcha.Client` methods to start SAS, confirm a match, bootstrap cross-signing, and unlock secret storage.

#### Dependencies on earlier phases

Phase 04 to-device and Olm. Phase 05 Megolm trust decisions consume verification state. Phase 03 in-room relations carry in-room verification.

#### Acceptance criteria

- Two devices complete SAS with decimal and with emoji, in-room and over to-device.
- Cross-signing keys upload. Device signatures verify. A new device can be signed by the self-signing key.
- SSSS stores the cross-signing private keys. A fresh login with the recovery key restores them and can decrypt existing Megolm history that those keys authorize.
- Secret requests between a user's devices complete over Olm to-device.
- Recommended behaviour: room keys are not sent to unverified devices unless the host overrides.
- SAS, HKDF, and SSSS constructions have tests, including attributed vectors where the references publish them. Fuzz targets cover SAS message decode and SSSS decrypt. Default tests stay offline. Opt-in interop as in Phase 04.

#### Test strategy

In-process two-device SAS and cross-signing. SSSS round-trip with a recovery key. Fuzz verification and SSSS payloads. Opt-in Element / local homeserver interop skipped by default.

#### Suggested PRs

1. Verification framework (in-room and to-device).
2. SAS decimal and emoji.
3. Cross-signing upload and signature checks.
4. SSSS and secret sharing.
5. Trust policy for room-key share; `v1.0.0` readiness notes in docs.

#### v1.0.0 line

**`v1.0.0` is the first release that claims Planned-for-v1.** It includes Phases 01–06: login and refresh, sync, rooms, messaging relations, authenticated media, account data, Olm, Megolm, key share, SAS, cross-signing, and secret storage. Presence, search, push rules, key backup, and other Later rows were still outstanding at that line. Tag `v1.0.0` only when Zach says so.

---

## Stage 2 — Later

**Status:** in progress. Phase 07 is complete. `v1.1.0` may claim key backup. Phase 08 is complete. `v1.2.0` may claim registration and account management. Phases 09–17 remain.

Later phases start after the v1.0.0 line. Key backup is Stage 2 even though `docs/SPEC_SUPPORT.md` lists it as implementation phase 5: that row was **Later** after the v1.0.0 line, and "What v1 is for" stops at SAS and cross-signing.

### Phase 07 — Key backup

**Depends on:** Phase 06.  
**Release mapping:** `v1.1.0`.  
**Status:** complete. Create, upload, restore, trust checks, and secret-storage backup keys work against offline fakes. `v1.1.0` may claim this phase. Tag `v1.1.0` only when Zach says so.

#### Goal

Create, upload, restore, and rotate server-side Megolm key backup so a new device can recover room keys after verification and secret storage exist.

#### Spec rows covered

- [Server-side key backups](https://spec.matrix.org/v1.20/client-server-api/#server-side-key-backups) — `m.megolm_backup.v1.curve25519-aes-sha2`

#### Package / API surface

- `crypto.KeyBackup` — create backup version, encrypt session keys, upload, download, restore into the crypto store.
- Recovery key integration with Phase 06 secret storage.

#### Dependencies on earlier phases

Phase 05 Megolm sessions. Phase 06 verification and SSSS hold the backup secret.

#### Acceptance criteria

- A backup version can be created and room keys uploaded.
- A verified device with the recovery secret restores inbound sessions and decrypts historical events.
- Backup uses stdlib plus `golang.org/x/crypto` only.
- Default tests stay offline. Fuzz backup decrypt. Opt-in interop skipped by default.

#### Test strategy

In-process backup round-trip against `httptest` `/room_keys` fakes. Attributed vectors if the references publish them. Fuzz decrypt.

#### v1.1.0 line

**`v1.1.0` is the release that claims Phase 07 key backup.** It includes server-side Megolm backup create, upload, restore, trust checks, and `m.megolm_backup.v1` in secret storage. QR-code verification, presence, search, push rules, and the other remaining Later rows are still outstanding. Tag `v1.1.0` only when Zach says so.

---

### Phase 08 — Registration and account management

**Depends on:** Phase 01 (auth, UIA). Independent of crypto except where 3PID or deactivation must clear stores.  
**Release mapping:** `v1.2.0`.  
**Status:** complete. Registration, password change, deactivation, 3PID bind, login token for another device, locked/suspended errors, OpenID, invite permission, and third-party invites work against offline fakes. `v1.2.0` may claim this phase. Tag `v1.2.0` only when Zach says so.

#### Goal

Cover Later account rows: registration, password change, deactivation, 3PID bind, login token for another device, locked/suspended errors, OpenID, and invite permission.

#### Spec rows covered

- [`m.get_login_token` capability](https://spec.matrix.org/v1.20/client-server-api/#mget_login_token-capability)
- [Account registration](https://spec.matrix.org/v1.20/client-server-api/#account-registration)
- [Password management](https://spec.matrix.org/v1.20/client-server-api/#password-management)
- [Account deactivation](https://spec.matrix.org/v1.20/client-server-api/#account-deactivation)
- [Adding Account Administrative Contact Information](https://spec.matrix.org/v1.20/client-server-api/#adding-account-administrative-contact-information)
- [Account moderation](https://spec.matrix.org/v1.20/client-server-api/#account-moderation) — `M_USER_LOCKED` / `M_USER_SUSPENDED` as error states
- [OpenID](https://spec.matrix.org/v1.20/client-server-api/#openid)
- [Invite permission](https://spec.matrix.org/v1.20/client-server-api/#invite-permission)
- [Third-party invites](https://spec.matrix.org/v1.20/client-server-api/#third-party-invites)

Identity Service lookups stay out of scope.

#### Package / API surface

- `Register`, `ChangePassword`, `Deactivate`.
- `RequestLoginToken`.
- 3PID add/bind helpers that talk to the homeserver only.
- `IssueOpenIDToken`.
- Invite-permission account data.
- Third-party invite send through the homeserver.

#### Dependencies on earlier phases

Phase 01 UIA and session. Phase 03 account data for invite permission.

#### Acceptance criteria

- Legacy register, password change, and deactivate complete against fakes, including UIA.
- Login token can be requested when the capability is present.
- Locked and suspended accounts surface as typed errors.
- OpenID token issue works against a fake.
- 3PID bind uses homeserver endpoints only.
- Third-party invites go through the homeserver.

#### Test strategy

`httptest` for each endpoint. UIA challenge fixtures. No identity-service client.

#### v1.2.0 line

**`v1.2.0` is the release that claims Phase 08 registration and account management.** It includes legacy registration, password change, deactivation, login tokens for another device, OpenID issue, homeserver 3PID add and bind, invite permission, and third-party invites. QR-code verification, presence, search, push rules, and the other remaining Later rows are still outstanding. Tag `v1.2.0` only when Zach says so.

---

### Phase 09 — Spaces and room extras

**Depends on:** Phase 02.  
**Release mapping:** `v1.3.0`.

#### Goal

Add spaces and the Later room-navigation rows a flat room list can live without.

#### Spec rows covered

- [Knocking on rooms](https://spec.matrix.org/v1.20/client-server-api/#knocking-on-rooms)
- [Restricted rooms](https://spec.matrix.org/v1.20/client-server-api/#restricted-rooms)
- [Published room directory](https://spec.matrix.org/v1.20/client-server-api/#published-room-directory) — public rooms browse/search; alias resolve already landed in Phase 02
- [Room Summaries](https://spec.matrix.org/v1.20/client-server-api/#room-summaries)
- [Room Tagging](https://spec.matrix.org/v1.20/client-server-api/#room-tagging)
- [Spaces](https://spec.matrix.org/v1.20/client-server-api/#spaces)
- [Room Previews](https://spec.matrix.org/v1.20/client-server-api/#room-previews)

#### Package / API surface

- `Knock`, restricted join options on `Join`.
- `PublicRooms`, `RoomSummary`, `RoomPreview`.
- Tag get/set on account data (`m.favourite`, `m.lowpriority`, custom).
- `Space` hierarchy: children, parents, `/hierarchy`.

#### Dependencies on earlier phases

Phase 02 rooms, aliases, and account data. Directory listing of aliases in Phase 02 is reused.

#### Acceptance criteria

- Knock and restricted join work on fakes for room versions that support them.
- Public room list, summaries, and previews return typed results.
- Tags round-trip.
- Space child state and hierarchy listing work. A client that ignores spaces still sees a flat room list.

#### Test strategy

`httptest` fixtures for knock, restricted join, directory, hierarchy, tags, previews.

---

### Phase 10 — Presence

**Depends on:** Phase 02.  
**Release mapping:** `v1.4.0`.

#### Goal

Send and receive presence.

#### Spec rows covered

- [Presence](https://spec.matrix.org/v1.20/client-server-api/#presence)

#### Package / API surface

- `SetPresence`, presence events on the sync callback or store.

#### Dependencies on earlier phases

Phase 02 sync loop.

#### Acceptance criteria

- Presence can be set to online, unavailable, or offline.
- Presence events from sync are visible to the caller.

#### Test strategy

`httptest` presence PUT and sync presence EDU fixtures.

---

### Phase 11 — Push notifications and push rules

**Depends on:** Phase 02.  
**Release mapping:** `v1.5.0`.

#### Goal

Manage pushers, push rules, and `/notifications`. The Push Gateway API stays out of scope.

#### Spec rows covered

- [Push Notifications](https://spec.matrix.org/v1.20/client-server-api/#push-notifications)

#### Package / API surface

- `Pushers`, `PushRules`, `Notifications`.

#### Dependencies on earlier phases

Phase 02 authenticated session and sync (unread/highlight counts).

#### Acceptance criteria

- Pushers can be listed and set.
- Push rules can be listed and updated.
- `/notifications` paginates against a fake.

#### Test strategy

`httptest` pusher, rules, and notifications fixtures.

---

### Phase 12 — Search, directory, and related lookups

**Depends on:** Phase 03. Encrypted search is a client-side index and stays part of this Later phase, after Megolm if the index must read decrypted text.  
**Release mapping:** `v1.6.0`.

#### Goal

Homeserver search and the Later lookup rows around people and shared rooms.

#### Spec rows covered

- [User Directory](https://spec.matrix.org/v1.20/client-server-api/#user-directory)
- [Ignoring Users](https://spec.matrix.org/v1.20/client-server-api/#ignoring-users)
- [Mutual Rooms](https://spec.matrix.org/v1.20/client-server-api/#mutual-rooms)
- [Server Side Search](https://spec.matrix.org/v1.20/client-server-api/#server-side-search)

#### Package / API surface

- `SearchUsers`, `IgnoreUser`, `UnignoreUser`, `MutualRooms`.
- `Search` for `POST /search`.
- Optional client-side index over decrypted events for encrypted rooms, still Later and host-driven.

#### Dependencies on earlier phases

Phase 03 account data for the ignored-user list. Encrypted search needs Phase 05 decrypt.

#### Acceptance criteria

- User directory search returns typed results.
- Ignore list round-trips through account data.
- Mutual rooms lists shared room IDs.
- Server-side search posts a query and paginates results on a fake.

#### Test strategy

`httptest` search, directory, mutual rooms. Account-data fixture for ignore.

---

### Phase 13 — URL previews and media preview configuration

**Depends on:** Phase 03.  
**Release mapping:** `v1.7.0`.

#### Goal

Fetch URL previews and honour v1.20 media preview configuration.

#### Spec rows covered

- [Content repository](https://spec.matrix.org/v1.20/client-server-api/#content-repository) — `preview_url` and the v1.20 `m.preview_url` capability
- [Media preview configuration](https://spec.matrix.org/v1.20/client-server-api/#media-preview-configuration)

#### Package / API surface

- `media.PreviewURL`.
- Preview configuration get/set on account data or the specified endpoint.

#### Dependencies on earlier phases

Phase 03 authenticated media client. Phase 01 capabilities for `m.preview_url`.

#### Acceptance criteria

- Preview is requested only when the homeserver advertises the capability (or the legacy path the spec still allows).
- Preview configuration round-trips.

#### Test strategy

`httptest` preview and configuration fixtures.

---

### Phase 14 — QR verification and history sharing

**Depends on:** Phase 06. History sharing also needs Phase 05.  
**Release mapping:** `v1.8.0`.

#### Goal

Add QR verification beside SAS, and Later encrypted history sharing on invite.

#### Spec rows covered

- [QR code format](https://spec.matrix.org/v1.20/client-server-api/#qr-code-format)
- [Sharing keys between users](https://spec.matrix.org/v1.20/client-server-api/#sharing-keys-between-users)

#### Package / API surface

- `crypto.QRVerification` — encode/decode the specified QR payload; Matcha does not open a camera.
- History-bundle send/receive on invite.

#### Dependencies on earlier phases

Phase 06 verification framework. Phase 05 Megolm for history keys.

#### Acceptance criteria

- QR payloads round-trip and complete a verification transaction in-process.
- History sharing bundles can be sent and imported on invite against fakes.
- Default tests stay offline. Fuzz QR decode. Opt-in interop skipped by default.

#### Test strategy

Payload fixtures, two-device in-process QR verify, invite history-bundle fixtures, fuzz decode.

---

### Phase 15 — VoIP signalling and MatrixRTC

**Depends on:** Phase 03. Encrypted calls need Phase 05.  
**Release mapping:** `v1.9.0`.

#### Goal

Implement 1:1 call signalling and MatrixRTC membership. Media transport stays with the host (open decision recorded above).

#### Spec rows covered

- [Voice over IP](https://spec.matrix.org/v1.20/client-server-api/#voice-over-ip)
- [Real-Time Communication (MatrixRTC)](https://spec.matrix.org/v1.20/client-server-api/#matrixrtc)

#### Package / API surface

- `voip.Call` — invite, candidates, answer, hangup, reject as specified events.
- `rtc.Membership` — MatrixRTC membership state.

#### Dependencies on earlier phases

Phase 03 event send and relations. Encrypted rooms use Phase 05.

#### Acceptance criteria

- Signalling events send and appear on sync against fakes.
- MatrixRTC membership can be set and read.
- No media stack, no cgo, no WebRTC dependency in Matcha.

#### Test strategy

Event fixtures for `m.call.*` and RTC membership. No live media.

---

### Phase 16 — Sliding Sync if it becomes stable

**Depends on:** Phase 02. Start only if a later stable Matrix spec adopts Sliding Sync, or Zach asks to implement [MSC4186](https://github.com/matrix-org/matrix-spec-proposals/pull/4186) anyway.  
**Release mapping:** `v1.10.0` if the phase runs. Skip the tag if the phase stays parked.

#### Goal

Offer Simplified Sliding Sync as an optional sync path for large accounts, without replacing `/sync` as the default.

#### Spec rows covered

- [MSC4186](https://github.com/matrix-org/matrix-spec-proposals/pull/4186) Simplified Sliding Sync (Later; not in the v1.20 Client-Server API)

#### Package / API surface

- `matcha.Client.SlidingSync` beside `Sync`.
- Same `EventStore` apply path as `/sync`.

#### Dependencies on earlier phases

Phase 02 store and room model. Auth from Phase 01.

#### Acceptance criteria

- If implemented: sliding sync updates the same store as `/sync`, against fakes.
- Default sync remains `/sync` until the stable spec changes and Zach says otherwise.
- If the MSC is still unstable and Zach has not asked, this phase stays parked and no code lands.

#### Test strategy

`httptest` sliding-sync fixtures if the phase runs. Default tests stay offline.

---

### Phase 17 — Remaining Later rows

**Depends on:** Phase 03, plus earlier Later phases where noted.  
**Release mapping:** `v1.11.0`.

#### Goal

Finish every remaining Later row in `docs/SPEC_SUPPORT.md` that the named phases above did not take.

#### Spec rows covered

- [Sticker Messages](https://spec.matrix.org/v1.20/client-server-api/#sticker-messages)
- [Image packs](https://spec.matrix.org/v1.20/client-server-api/#image-packs)
- [Recently used emoji](https://spec.matrix.org/v1.20/client-server-api/#recently-used-emoji)
- [Delayed Events](https://spec.matrix.org/v1.20/client-server-api/#delayed-events)
- [Sticky Events](https://spec.matrix.org/v1.20/client-server-api/#sticky-events)
- [Event Context](https://spec.matrix.org/v1.20/client-server-api/#event-context)
- [Reporting Content](https://spec.matrix.org/v1.20/client-server-api/#reporting-content)
- [Server Notices](https://spec.matrix.org/v1.20/client-server-api/#server-notices) — receive if they appear in sync
- [Moderation policy lists](https://spec.matrix.org/v1.20/client-server-api/#moderation-policy-lists)

#### Package / API surface

- Sticker send, image-pack account data / state, recently used emoji account data.
- Delayed event schedule/cancel, sticky event helpers.
- `EventContext`.
- `ReportEvent`, `ReportRoom`, `ReportUser`.
- Read-only consume of policy-list state and server-notice rooms.

#### Dependencies on earlier phases

Phase 03 messaging. Policy lists use Phase 02 state. Server notices use Phase 02 sync.

#### Acceptance criteria

- Each listed row has a working path against fakes.
- Server notices need no special product UI; they are ordinary room events if the homeserver sends them.
- Policy lists can be read when the host asks.

#### Test strategy

`httptest` and event fixtures per row.

---

## Out of scope

These `docs/SPEC_SUPPORT.md` rows are not planned:

- Web browser clients (CORS)
- Deprecated `/events` and `/initialSync`
- Appservice login
- Guest access
- Server ACLs
- Push Gateway API
- Third-party networks
- Policy servers
- Server administration
- Server-Server API
- Application Service API
- Identity Service API

## Coverage check

Every Planned-for-v1 row maps to Phases 01–06. Every Later row maps to Phases 07–17. Out of scope rows have no phase.

When a stable Matrix spec newer than v1.20 ships, update `docs/SPEC_SUPPORT.md` first, then adjust this plan.
