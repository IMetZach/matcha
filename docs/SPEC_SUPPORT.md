# Spec support roadmap

Matcha is a pure-Go, cgo-free Matrix **client** library. This file is a roadmap of Matrix specification areas Matcha intends to cover. Rows marked **Implemented** have a working path in the library; other status values remain planning labels.

## Spec version

This roadmap targets the current stable Matrix specification:

- **Version:** [v1.20](https://spec.matrix.org/v1.20/)
- **Release date:** 17 December 2026
- **Changelog:** [v1.20 changelog](https://spec.matrix.org/v1.20/changelog/v1.20/)
- **Source tag:** [matrix-org/matrix-spec v1.20](https://github.com/matrix-org/matrix-spec/tree/v1.20)

Looked up live at [spec.matrix.org](https://spec.matrix.org) (`/latest` currently serves v1.20). Unstable drafts exist at [spec.matrix.org/unstable](https://spec.matrix.org/unstable/); Matcha does not target unstable drafts as the baseline. When a later stable version ships, this document should name the new version and note what moved.

The Matrix specification is licensed under the Apache License, Version 2.0.

## Status legend

| Status | Meaning |
| --- | --- |
| **Implemented** | The library has a working path for this row, covered by offline tests. |
| **Planned for v1** | Needed for a usable client library that LibNuri and Bento can build on. `v1.0.0` has no remaining rows in this status. |
| **Later** | Useful, but not required for the first usable library. |
| **Out of scope** | Server-side, identity-service product work, or anything a client library does not need. |

Rows that are not **Implemented** are not claimed as support.

## Implementation phase order

Work is planned in this order. Later phases wait until the previous phase has a working path. Delivery phases, architecture, acceptance criteria, and release mapping are in [docs/plans/build-plan.md](plans/build-plan.md).

1. **Plain Client-Server API** — discovery, login (legacy and OAuth 2.0), token refresh, `/sync`, rooms, state, messaging, edits, replies, reactions, threads, redactions, receipts, typing, authenticated media, account data.
2. **Olm** — device keys, one-time and fallback keys, Olm sessions, encrypted to-device.
3. **Megolm** — room encryption, inbound/outbound sessions, key sharing and forwarding between a user's devices.
4. **Verification and cross-signing** — SAS verification, cross-signing, and secure secret storage so a usable encrypted client can trust devices.
5. **Key backup** — server-side Megolm key backup, after verification and secret storage exist. Implemented. `v1.1.0` claims this row.

## What v1 is for

v1 should be enough for Bento and the protocol-neutral chat layer in LibNuri: log in (including refresh), sync, talk in rooms with the usual message relations, fetch authenticated media, persist account data, and run a solid E2EE path (Olm, Megolm, device / one-time / fallback keys, to-device, key sharing, SAS, cross-signing). Presence, search, push rules, and richer extras stay in Later unless a later decision moves them.

Every former **Planned for v1** row is **Implemented** and has a working path. That set is what `v1.0.0` claims. Server-side key backup is **Implemented**. That row is what `v1.1.0` claims. Registration and account management rows are **Implemented**. That set is what `v1.2.0` claims. QR-code verification, presence, search, and the other remaining **Later** rows stay outstanding. No row remains marked **Planned for v1**.

---

## Client-Server API core

These sections apply to every Client-Server client. They are not optional modules.

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| API standards, errors, rate limits, transaction IDs | [API Standards](https://spec.matrix.org/v1.20/client-server-api/#api-standards) | Implemented | JSON over HTTP, standard error codes, `M_LIMIT_EXCEEDED` backoff, txn ID helper. |
| Server discovery | [Server Discovery](https://spec.matrix.org/v1.20/client-server-api/#server-discovery) | Implemented | `GET /.well-known/matrix/client`. Follows 30x redirects and falls back on 404. |
| API versions | [API Versions](https://spec.matrix.org/v1.20/client-server-api/#api-versions) | Implemented | `GET /_matrix/client/versions`. |
| Capabilities negotiation | [Capabilities negotiation](https://spec.matrix.org/v1.20/client-server-api/#capabilities-negotiation) | Implemented | Typed `/capabilities`, including room versions and password change. |
| Filtering | [Filtering](https://spec.matrix.org/v1.20/client-server-api/#filtering) | Implemented | Sync filters, including lazy-loading members. |
| Events | [Events](https://spec.matrix.org/v1.20/client-server-api/#events) | Implemented | Room event format, stripped state, size limits. |
| Syncing | [Syncing](https://spec.matrix.org/v1.20/client-server-api/#syncing) | Implemented | `GET /_matrix/client/v3/sync` long-poll, `next_batch`, limited timelines, `/messages` gap fill. |
| Historical events | [Getting events for a room](https://spec.matrix.org/v1.20/client-server-api/#getting-events-for-a-room) | Implemented | `/messages` and single event fetch. `/context` stays Later (see Event Context). |
| Sending events | [Sending events to a room](https://spec.matrix.org/v1.20/client-server-api/#sending-events-to-a-room) | Implemented | State send, message send with txn IDs, and redaction send. |
| Redactions | [Redactions](https://spec.matrix.org/v1.20/client-server-api/#redactions) | Implemented | Redact events; apply room-version redaction rules on receive. |
| Event relationships | [Forming relationships between events](https://spec.matrix.org/v1.20/client-server-api/#forming-relationships-between-events) | Implemented | `/relations` used by edits, reactions, replies, and threads. |
| Web browser clients | [Web Browser Clients](https://spec.matrix.org/v1.20/client-server-api/#web-browser-clients) | Out of scope | CORS and browser-only rules. Matcha is a Go library. |
| Deprecated `/events` and `/initialSync` | [Syncing](https://spec.matrix.org/v1.20/client-server-api/#syncing) | Out of scope | Deprecated since r0. Clients use `/sync`. |

## Authentication

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Client authentication overview | [Client Authentication](https://spec.matrix.org/v1.20/client-server-api/#client-authentication) | Implemented | Session records which API issued the token; refresh and logout use that API only. |
| Authentication API discovery | [Authentication API discovery](https://spec.matrix.org/v1.20/client-server-api/#authentication-api-discovery) | Implemented | `GET /login` for legacy; `GET /auth_metadata` for OAuth 2.0. |
| Access tokens | [Using access tokens](https://spec.matrix.org/v1.20/client-server-api/#using-access-tokens) | Implemented | `Authorization: Bearer`. Query-string tokens are rejected. |
| Tokens and devices | [Relationship between access tokens and devices](https://spec.matrix.org/v1.20/client-server-api/#relationship-between-access-tokens-and-devices) | Implemented | Login and OAuth grants bind the session to a `device_id`. |
| Token refresh (legacy) | [Refreshing access tokens](https://spec.matrix.org/v1.20/client-server-api/#refreshing-access-tokens) | Implemented | `POST /_matrix/client/v3/refresh`, `refresh_token: true` on login. |
| Soft logout | [Soft logout](https://spec.matrix.org/v1.20/client-server-api/#soft-logout) | Implemented | `SoftLogoutError` is distinct from a hard `M_UNKNOWN_TOKEN`. Soft logout keeps the crypto store; hard logout clears it. |
| Legacy login | [Login](https://spec.matrix.org/v1.20/client-server-api/#legacy-login) | Implemented | `GET`/`POST /login` with `m.login.password` and `m.login.token`. |
| User-Interactive Authentication | [User-Interactive Authentication API](https://spec.matrix.org/v1.20/client-server-api/#user-interactive-authentication-api) | Implemented | Challenge parsing and password, dummy, and session auth helpers. Device deletion completes UIA with a password on the legacy API. |
| Logout | [Login](https://spec.matrix.org/v1.20/client-server-api/#legacy-login) | Implemented | `/logout` and `/logout/all` on the legacy API; token revocation on OAuth. |
| Whoami | [Current account information](https://spec.matrix.org/v1.20/client-server-api/#current-account-information) | Implemented | Confirms user and device after login. |
| OAuth 2.0 API | [OAuth 2.0 API](https://spec.matrix.org/v1.20/client-server-api/#oauth-20-api) | Implemented | Metadata, registration, grants, refresh, and revocation against fakes. |
| OAuth authorisation code + PKCE | [Authorisation code flow](https://spec.matrix.org/v1.20/client-server-api/#authorisation-code-flow) | Implemented | S256 PKCE, state check, and token exchange. |
| OAuth device authorisation | [Device authorisation flow](https://spec.matrix.org/v1.20/client-server-api/#device-authorisation-flow) | Implemented | Device code start and token polling, including `authorization_pending`. |
| OAuth token refresh | [Token refresh flow](https://spec.matrix.org/v1.20/client-server-api/#token-refresh-flow) | Implemented | Refresh-token grant on the OAuth token endpoint. |
| OAuth metadata discovery | [Server metadata discovery](https://spec.matrix.org/v1.20/client-server-api/#server-metadata-discovery) | Implemented | `GET /_matrix/client/v1/auth_metadata`. |
| OAuth dynamic client registration | [Client registration](https://spec.matrix.org/v1.20/client-server-api/#client-registration) | Implemented | RFC 7591 registration before the grant. |
| OAuth scopes and grants | [Scope](https://spec.matrix.org/v1.20/client-server-api/#scope), [Grant types](https://spec.matrix.org/v1.20/client-server-api/#grant-types) | Implemented | `urn:matrix:client:api:*` and `urn:matrix:client:device:<device_id>`. |
| OAuth token revocation | [Token revocation](https://spec.matrix.org/v1.20/client-server-api/#token-revocation) | Implemented | Logout equivalent for OAuth sessions. |
| OAuth 2.0 aware clients | [OAuth 2.0 aware clients](https://spec.matrix.org/v1.20/client-server-api/#oauth-20-aware-clients) | Implemented | Reads `oauth_aware_preferred`, SSO `action`, and the account-management URL from metadata. |
| SSO client login | [SSO client login/authentication](https://spec.matrix.org/v1.20/client-server-api/#sso-client-loginauthentication) | Implemented | Builds the SSO redirect URL and completes `m.login.token` against a fake. |
| Login token for another device | [`m.get_login_token` capability](https://spec.matrix.org/v1.20/client-server-api/#mget_login_token-capability) | Implemented | `POST /login/get_token` with UIA when the capability is enabled. |
| Account registration | [Account registration](https://spec.matrix.org/v1.20/client-server-api/#account-registration) | Implemented | Legacy `/register` with UIA, username availability, and registration-token validity. OAuth registration happens in the homeserver web UI (`prompt=create`). |
| Password change | [Password management](https://spec.matrix.org/v1.20/client-server-api/#password-management) | Implemented | Legacy UIA. OAuth accounts manage this in the homeserver UI. |
| Account deactivation | [Account deactivation](https://spec.matrix.org/v1.20/client-server-api/#account-deactivation) | Implemented | Same split as password change. Deactivation clears the session and crypto store. |
| 3PID add/bind | [Adding Account Administrative Contact Information](https://spec.matrix.org/v1.20/client-server-api/#adding-account-administrative-contact-information) | Implemented | Email/phone on the account through homeserver endpoints. Identity Service lookups stay out of scope. |
| Appservice login | [Appservice Login](https://spec.matrix.org/v1.20/client-server-api/#appservice-login) | Out of scope | Application Service API, not a user client. |
| Guest access | [Guest Access](https://spec.matrix.org/v1.20/client-server-api/#guest-access) | Out of scope | Not needed for LibNuri or Bento. |
| Account locking and suspension | [Account moderation](https://spec.matrix.org/v1.20/client-server-api/#account-moderation) | Implemented | `M_USER_LOCKED` and `M_USER_SUSPENDED` surface as typed errors. A lock keeps the session and crypto store. No admin UI. |

## Rooms, versions, and state

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Room versions 1–12 | [Room Versions](https://spec.matrix.org/v1.20/rooms/) | Implemented | All listed versions are stable. Default for new rooms is 12. Clients join rooms of any stable version the homeserver offers; they do not run federation state resolution. The minimum supported set stays an open decision. |
| Create, join, leave, forget, invite | [Rooms](https://spec.matrix.org/v1.20/client-server-api/#rooms) | Implemented | Including join by ID or alias. |
| Knocking | [Knocking on rooms](https://spec.matrix.org/v1.20/client-server-api/#knocking-on-rooms) | Implemented | `POST /knock` by ID or alias. Leave retracts a knock. Room versions 7+. |
| Restricted join rules | [Restricted rooms](https://spec.matrix.org/v1.20/client-server-api/#restricted-rooms) | Implemented | Versions 8+ (`restricted`, `knock_restricted`). Allow conditions are written on `m.room.join_rules`; join uses the usual `/join` path. |
| Kick, ban, unban | [Room membership](https://spec.matrix.org/v1.20/client-server-api/#room-membership) | Implemented | Basic moderation a chat client exposes. |
| Room aliases and directory listing | [Room aliases](https://spec.matrix.org/v1.20/client-server-api/#room-aliases), [Published room directory](https://spec.matrix.org/v1.20/client-server-api/#published-room-directory) | Implemented | Resolve and list aliases. Directory visibility can be read and set. |
| Public rooms | [Published room directory](https://spec.matrix.org/v1.20/client-server-api/#published-room-directory) | Implemented | `GET`/`POST /publicRooms` browse and search. |
| Room summaries | [Room Summaries](https://spec.matrix.org/v1.20/client-server-api/#room-summaries) | Implemented | `GET /_matrix/client/v1/room_summary/{roomIdOrAlias}` without join. |
| Room state | [Rooms](https://spec.matrix.org/v1.20/client-server-api/#rooms) | Implemented | Get/set state: create, member, join rules, power levels, name, topic, avatar, canonical alias, encryption, tombstone. |
| Power levels | [Permissions](https://spec.matrix.org/v1.20/client-server-api/#permissions) | Implemented | Read levels to know what the user can send. Editing levels can follow. |
| Room upgrades | [Room Upgrades](https://spec.matrix.org/v1.20/client-server-api/#room-upgrades) | Implemented | Follow `m.room.tombstone` so upgraded rooms stay reachable. Initiating an upgrade can wait. |
| Room history visibility | [Room History Visibility](https://spec.matrix.org/v1.20/client-server-api/#room-history-visibility) | Implemented | Needed to interpret history and, later, encrypted history sharing. |
| Direct messaging | [Direct Messaging](https://spec.matrix.org/v1.20/client-server-api/#direct-messaging) | Implemented | `m.direct` account data. |
| Room tagging | [Room Tagging](https://spec.matrix.org/v1.20/client-server-api/#room-tagging) | Later | `m.favourite`, `m.lowpriority`, custom tags. |
| Spaces | [Spaces](https://spec.matrix.org/v1.20/client-server-api/#spaces) | Later | `m.space.child` / hierarchy. A usable first client can treat rooms as a flat list. |
| Room previews | [Room Previews](https://spec.matrix.org/v1.20/client-server-api/#room-previews) | Implemented | World-readable history through `/messages` without join. Deprecated `/events` and `/initialSync` stay unused. |
| Instant messaging room info | [Instant Messaging](https://spec.matrix.org/v1.20/client-server-api/#instant-messaging) | Implemented | Name and topic as part of day-to-day room use. |
| Server ACLs | [Server Access Control Lists (ACLs) for rooms](https://spec.matrix.org/v1.20/client-server-api/#server-access-control-lists-acls-for-rooms) | Out of scope | Federation control. A client library does not enforce ACLs. |

## Messaging and relations

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Instant messaging | [Instant Messaging](https://spec.matrix.org/v1.20/client-server-api/#instant-messaging) | Implemented | `m.room.message` with `m.text`, `m.emote`, `m.notice`, and media msgtypes. HTML `formatted_body` as specified. |
| Rich replies | [Rich replies](https://spec.matrix.org/v1.20/client-server-api/#rich-replies) | Implemented | `m.in_reply_to`. |
| Event replacements (edits) | [Event replacements](https://spec.matrix.org/v1.20/client-server-api/#event-replacements) | Implemented | `m.replace` / `m.new_content`. |
| Annotations and reactions | [Event annotations and reactions](https://spec.matrix.org/v1.20/client-server-api/#event-annotations-and-reactions) | Implemented | `m.annotation`. |
| Threading | [Threading](https://spec.matrix.org/v1.20/client-server-api/#threading) | Implemented | `m.thread` and thread listing. |
| Reference relations | [Reference relations](https://spec.matrix.org/v1.20/client-server-api/#reference-relations) | Implemented | `m.reference`, used with verification in a room. |
| User and room mentions | [User and room mentions](https://spec.matrix.org/v1.20/client-server-api/#user-and-room-mentions) | Implemented | `m.mentions`. |
| Sticker messages | [Sticker Messages](https://spec.matrix.org/v1.20/client-server-api/#sticker-messages) | Later | `m.sticker`. |
| Image packs | [Image packs](https://spec.matrix.org/v1.20/client-server-api/#image-packs) | Later | Custom emoji and stickers. |
| Recently used emoji | [Recently used emoji](https://spec.matrix.org/v1.20/client-server-api/#recently-used-emoji) | Later | Client convenience data. |
| Voice over IP | [Voice over IP](https://spec.matrix.org/v1.20/client-server-api/#voice-over-ip) | Later | 1:1 call signalling. Media is outside this library. |
| MatrixRTC | [Real-Time Communication (MatrixRTC)](https://spec.matrix.org/v1.20/client-server-api/#matrixrtc) | Later | Added in v1.20. Group call membership, not a first library target. |
| Delayed events | [Delayed Events](https://spec.matrix.org/v1.20/client-server-api/#delayed-events) | Later | Added in v1.20 ([MSC4140](https://github.com/matrix-org/matrix-spec-proposals/pull/4140)). |
| Sticky events | [Sticky Events](https://spec.matrix.org/v1.20/client-server-api/#sticky-events) | Later | Added in v1.20 ([MSC4354](https://github.com/matrix-org/matrix-spec-proposals/pull/4354)). |
| Event context | [Event Context](https://spec.matrix.org/v1.20/client-server-api/#event-context) | Later | `/context` around an event. Gap fill can use `/messages` first. |
| Reporting content | [Reporting Content](https://spec.matrix.org/v1.20/client-server-api/#reporting-content) | Later | Report event, room, or user. |

## Receipts, typing, presence, push

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Receipts | [Receipts](https://spec.matrix.org/v1.20/client-server-api/#receipts) | Implemented | `m.read`, `m.read.private`, fully-read helpers as needed. |
| Read and unread markers | [Read and unread markers](https://spec.matrix.org/v1.20/client-server-api/#read-and-unread-markers) | Implemented | `m.fully_read` and unread counts from sync. |
| Typing notifications | [Typing Notifications](https://spec.matrix.org/v1.20/client-server-api/#typing-notifications) | Implemented | Send and receive `m.typing`. |
| Presence | [Presence](https://spec.matrix.org/v1.20/client-server-api/#presence) | Later | Online/offline/unavailable. A usable chat library can ship without it. |
| Push notifications and push rules | [Push Notifications](https://spec.matrix.org/v1.20/client-server-api/#push-notifications) | Later | Pushers, rules, and `/notifications`. The app can add this after sync works. |
| Push Gateway API | [Push Gateway API](https://spec.matrix.org/v1.20/push-gateway-api/) | Out of scope | Push gateway servers, not a client library. |

## Media

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Authenticated media | [Content repository](https://spec.matrix.org/v1.20/client-server-api/#content-repository) | Implemented | Upload, `GET /_matrix/client/v1/media/config`, authenticated download and thumbnail. Unauthenticated `/_matrix/media/v3/*` is deprecated since v1.11 and unused. |
| Encrypted attachments | [Sending encrypted attachments](https://spec.matrix.org/v1.20/client-server-api/#sending-encrypted-attachments) | Implemented | AES-256-CTR file encryption, SHA-256 ciphertext hash, and `EncryptedFile` message metadata. |
| URL previews | [Content repository](https://spec.matrix.org/v1.20/client-server-api/#content-repository) | Later | `preview_url` and the v1.20 `m.preview_url` capability. |
| Media preview configuration | [Media preview configuration](https://spec.matrix.org/v1.20/client-server-api/#media-preview-configuration) | Later | Added in v1.20 ([MSC4278](https://github.com/matrix-org/matrix-spec-proposals/pull/4278)). |

## Account data, profiles, and related modules

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Account data (Client Config) | [Client Config](https://spec.matrix.org/v1.20/client-server-api/#client-config) | Implemented | Global and per-room account data, including store apply from `/sync`. |
| Profiles | [Profiles](https://spec.matrix.org/v1.20/client-server-api/#profiles) | Implemented | Read display name and avatar; set the local user's profile. |
| User directory | [User Directory](https://spec.matrix.org/v1.20/client-server-api/#user-directory) | Later | Homeserver user search. |
| Ignoring users | [Ignoring Users](https://spec.matrix.org/v1.20/client-server-api/#ignoring-users) | Later | `m.ignored_user_list`. |
| Invite permission | [Invite permission](https://spec.matrix.org/v1.20/client-server-api/#invite-permission) | Implemented | `m.invite_permission_config` account data. |
| Mutual rooms | [Mutual Rooms](https://spec.matrix.org/v1.20/client-server-api/#mutual-rooms) | Later | Shared-room listing. |
| Server-side search | [Server Side Search](https://spec.matrix.org/v1.20/client-server-api/#server-side-search) | Later | `POST /search`. Encrypted search is a client-side index, also Later. |
| OpenID | [OpenID](https://spec.matrix.org/v1.20/client-server-api/#openid) | Implemented | Issue an OpenID token for a third-party service. |
| Server notices | [Server Notices](https://spec.matrix.org/v1.20/client-server-api/#server-notices) | Later | Receive homeserver notices if they appear in sync; no special product work. |
| Third-party invites | [Third-party invites](https://spec.matrix.org/v1.20/client-server-api/#third-party-invites) | Implemented | Invite by 3PID through the homeserver. |
| Third-party networks | [Third-party Networks](https://spec.matrix.org/v1.20/client-server-api/#third-party-networks) | Out of scope | Bridged-network protocol listing is not needed for a client library. |
| Moderation policy lists | [Moderation policy lists](https://spec.matrix.org/v1.20/client-server-api/#moderation-policy-lists) | Later | Consume lists if the app wants them; not a v1 library requirement. |
| Policy servers | [Policy Servers](https://spec.matrix.org/v1.20/client-server-api/#policy-servers) | Out of scope | Server-side policy signing. |
| Server administration | [Server Administration](https://spec.matrix.org/v1.20/client-server-api/#server-administration) | Out of scope | Homeserver admin APIs. |

## Device management and to-device

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Device management | [Device Management](https://spec.matrix.org/v1.20/client-server-api/#device-management) | Implemented | List, rename, and delete devices. Deletion uses UIA on the legacy API. OAuth sessions use the account-management URL. |
| Send-to-device messaging | [Send-to-Device messaging](https://spec.matrix.org/v1.20/client-server-api/#send-to-device-messaging) | Implemented | `PUT /sendToDevice/{eventType}/{txnId}` and to-device delivery from `/sync`. |

## End-to-end encryption

E2EE is optional in the spec feature profiles and required for Matcha's v1 encrypted path. Cryptography is implemented in pure Go. Reference implementations [libolm](https://gitlab.matrix.org/matrix-org/olm) and [vodozemac](https://github.com/matrix-org/vodozemac) (both Apache-2.0) and the Olm/Megolm spec may be used as references. Matcha does not depend on mautrix-go (MPL-2.0).

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| E2EE module overview | [End-to-End Encryption](https://spec.matrix.org/v1.20/client-server-api/#end-to-end-encryption) | Implemented | `m.room.encryption`, Megolm room events, withheld keys, and cross-signing trust for room-key share. |
| Recommended client behaviour | [Recommended client behaviour](https://spec.matrix.org/v1.20/client-server-api/#recommended-client-behaviour) | Implemented | Room keys and forwarded keys are sent to cross-signed or locally verified devices. Unverified devices receive `m.unverified`. `Options.ShareKeysWithUnverifiedDevices` overrides the default. |
| Key distribution | [Key Distribution](https://spec.matrix.org/v1.20/client-server-api/#key-distribution) | Implemented | `/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`. Device-key and one-time-key signatures are verified. |
| Device keys | [Key algorithms](https://spec.matrix.org/v1.20/client-server-api/#key-algorithms) | Implemented | Ed25519 and Curve25519 identity keys, generated locally and uploaded as signed `device_keys`. |
| One-time and fallback keys | [One-time and fallback keys](https://spec.matrix.org/v1.20/client-server-api/#one-time-and-fallback-keys) | Implemented | Replenish OTKs when the server count drops; rotate fallback keys after use. |
| Olm ratchet | [Olm: A Cryptographic Ratchet](https://spec.matrix.org/v1.20/olm-megolm/olm/) | Implemented | Pure-Go Olm v1 double ratchet, pre-key and normal messages. |
| Olm messaging | [`m.olm.v1.curve25519-aes-sha2`](https://spec.matrix.org/v1.20/client-server-api/#molmv1curve25519-aes-sha2) | Implemented | Encrypted to-device events; `/sync` decrypts them or reports `crypto.DecryptError`. Accounts and sessions pickle to `crypto.FileStore`. |
| Megolm ratchet | [Megolm group ratchet](https://spec.matrix.org/v1.20/olm-megolm/megolm/) | Implemented | Pure-Go Megolm v1 sessions, share/export, replay protection, and pickling. |
| Megolm messaging | [`m.megolm.v1.aes-sha2`](https://spec.matrix.org/v1.20/client-server-api/#mmegolmv1aes-sha2) | Implemented | Encrypt and decrypt room events; rotate sessions; share `m.room_key` over Olm. |
| Key sharing between devices | [Sharing keys between devices](https://spec.matrix.org/v1.20/client-server-api/#sharing-keys-between-devices) | Implemented | `m.room_key`, `m.room_key_request`, and same-user `m.forwarded_room_key`. Forwarding checks that the requesting device is cross-signed or locally verified. |
| Withheld keys | [Reporting that decryption keys are withheld](https://spec.matrix.org/v1.20/client-server-api/#reporting-that-decryption-keys-are-withheld) | Implemented | `m.room_key.withheld` surfaces as `crypto.DecryptError` with `Withheld` set. |
| Key verification framework | [Device verification](https://spec.matrix.org/v1.20/client-server-api/#device-verification) | Implemented | In-room and to-device `m.key.verification.request`, `ready`, `start`, `cancel`, and `done`. |
| SAS verification | [Short Authentication String (SAS) verification](https://spec.matrix.org/v1.20/client-server-api/#short-authentication-string-sas-verification) | Implemented | Decimal and emoji SAS with `curve25519-hkdf-sha256` and `hkdf-hmac-sha256.v2`. |
| QR code verification | [QR code format](https://spec.matrix.org/v1.20/client-server-api/#qr-code-format) | Later | Useful on devices with cameras; SAS covers v1. |
| Cross-signing | [Cross-signing](https://spec.matrix.org/v1.20/client-server-api/#cross-signing) | Implemented | Master, self-signing, and user-signing keys; `/keys/device_signing/upload`, `/keys/signatures/upload`, and trust checks. |
| Secrets / secure secret storage | [Secrets](https://spec.matrix.org/v1.20/client-server-api/#secrets) | Implemented | SSSS (`m.secret_storage.v1.aes-hmac-sha2`), recovery keys, PBKDF2 passphrases, and secret sharing between verified devices. |
| History sharing between users | [Sharing keys between users](https://spec.matrix.org/v1.20/client-server-api/#sharing-keys-between-users) | Later | Added in v1.19. Encrypted history bundles on invite. |
| Server-side key backup | [Server-side key backups](https://spec.matrix.org/v1.20/client-server-api/#server-side-key-backups) | Implemented | `m.megolm_backup.v1.curve25519-aes-sha2` create, upload, restore, trust checks, and `m.megolm_backup.v1` in secret storage. |

## Other Matrix APIs

| Area | Spec | Status | Note |
| --- | --- | --- | --- |
| Server-Server API | [Server-Server API](https://spec.matrix.org/v1.20/server-server-api/) | Out of scope | Federation between homeservers. |
| Application Service API | [Application Service API](https://spec.matrix.org/v1.20/application-service-api/) | Out of scope | Bridges and appservices. |
| Identity Service API | [Identity Service API](https://spec.matrix.org/v1.20/identity-service-api/) | Out of scope | Matcha is not an identity service and does not treat 3PID lookup as a product focus. |
| Push Gateway API | [Push Gateway API](https://spec.matrix.org/v1.20/push-gateway-api/) | Out of scope | See push section above. |
| Appendices (identifiers, base64) | [Appendices](https://spec.matrix.org/v1.20/appendices/) | Implemented | User IDs, room IDs, event IDs, aliases, device IDs, server names, unpadded base64. |

## MSCs not in v1.20

Mentioned only where the stable spec does not cover something a client may need.

| MSC | Why it is listed | Status | Note |
| --- | --- | --- | --- |
| [MSC4186](https://github.com/matrix-org/matrix-spec-proposals/pull/4186) Simplified Sliding Sync | v1.20 still specifies `GET /_matrix/client/v3/sync`. Sliding Sync is not in the v1.20 Client-Server API. Large accounts may want it later. | Later | Do not treat unstable Sliding Sync as the v1 sync path. Revisit if a later stable spec adopts it. |

v1.20 already includes items that were MSCs until this release (authenticated-media successors, OAuth 2.0, delayed events, sticky events, MatrixRTC, media preview configuration). Those are listed in the tables above against the stable spec, not as open MSCs.

## License and references

- This repository is MIT. See [LICENSE](../LICENSE).
- Spec text is Apache-2.0 and is linked, not copied.
- Olm/Megolm references: libolm and vodozemac (Apache-2.0).
- Do not copy or depend on mautrix-go (MPL-2.0).
