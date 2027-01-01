# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Knock on rooms (`POST /knock`) and restricted join options, including `restricted` and `knock_restricted` allow conditions.
- Published room directory browse and search, directory visibility, peek-style room summaries, and world-readable room previews through `/messages`.

## [1.2.0] - 2027-01-01

### Changed

- Release notes, spec coverage, and the build plan now describe Matcha 1.2.0: Phase 08 registration and account management is Implemented, and remaining Later rows stay outstanding.

### Added

- Homeserver 3PID list, add, bind, delete, and unbind; invite-permission account data; and third-party invites through the homeserver. Identity Service lookups stay out of scope.
- Login tokens for another device (`POST /login/get_token`) when `m.get_login_token` is enabled, and OpenID token issue for the current user.
- Password change and account deactivation on the legacy API, including UIA and homeserver password-reset requestToken. Deactivation clears the session and crypto store. `M_USER_LOCKED` and `M_USER_SUSPENDED` surface as typed errors.
- Legacy account registration: username availability, registration-token validity, `/register` with UIA (dummy, registration token, and terms), and homeserver email or MSISDN requestToken for registration.

## [1.1.0] - 2026-12-31

### Changed

- Release notes, spec coverage, and the build plan now describe Matcha 1.1.0: Phase 07 server-side key backup is Implemented, and remaining Later rows stay outstanding.

### Added

- Megolm key-backup cryptography for `m.megolm_backup.v1.curve25519-aes-sha2`: encrypt and decrypt backed-up sessions, and sign or verify backup `auth_data`.
- Client-Server key backup endpoints: create, get, update, and delete backup versions, and upload or download `/room_keys/keys`.
- Server-side Megolm key backup: create and trust a backup version, upload and restore room keys, and store or fetch `m.megolm_backup.v1` through secret storage.

## [1.0.0] - 2026-12-31

### Changed

- Release notes, spec coverage, and the build plan now describe Matcha 1.0.0: every Planned-for-v1 row is Implemented, and Later rows stay outstanding.

### Fixed

- `TestSecretStorageRecoveryRoundTrip` now changes a recovery-key character that is guaranteed to differ, so a generated key that already ends in `x` is no longer treated as a bad key.

### Added

- Recommended trust policy for Megolm: room keys and forwarded keys go to cross-signed or locally verified devices. Unverified devices receive `m.room_key.withheld` with `m.unverified`. `Options.ShareKeysWithUnverifiedDevices` overrides that policy. An active in-room verification still shares the current room key so verification messages can be decrypted.
- Secret storage (`m.secret_storage.v1.aes-hmac-sha2`) with a default key, recovery keys, PBKDF2 passphrases, and `m.secret.request` / `m.secret.send` sharing of cross-signing private keys between verified devices.
- Cross-signing master, self-signing, and user-signing keys, `/keys/device_signing/upload`, `/keys/signatures/upload`, signature checks, and trust state for users and devices.
- SAS verification (`m.sas.v1`) with decimal and emoji strings, `curve25519-hkdf-sha256` key agreement, and `hkdf-hmac-sha256.v2` MACs. The deprecated `curve25519` and `hkdf-hmac-sha256` methods are accepted for incoming verifications.
- Key verification framework: in-room and to-device `m.key.verification.request`, `ready`, `start`, `cancel`, and `done`.
- Encrypted attachments: AES-256-CTR upload and decrypt-on-download with SHA-256 ciphertext hashes, plus `file` and `thumbnail_file` metadata on `m.room.message`.
- Megolm key requests (`m.room_key_request`), same-user key forwarding (`m.forwarded_room_key`), and withheld keys (`m.room_key.withheld`) as typed decrypt failures.
- Encrypted room send and decrypt with `m.megolm.v1.aes-sha2`. Outbound sessions rotate on `rotation_period_ms`, `rotation_period_msgs`, or a member/device leave. Room keys are shared as Olm `m.room_key` to-device events. Device lists for encrypted-room members are tracked, including `/keys/changes` after restart.
- Pure-Go Megolm v1 group ratchet: outbound and inbound sessions, session share and export, message-index replay protection, ratchet fast-forward, pickling, and a decrypt fuzz target. `crypto.Store` persists inbound and outbound group-session pickles.
- Olm account and session pickling, plus `crypto.FileStore` so identity keys, one-time keys, and sessions survive a process restart. Hard logout clears the store.
- Encrypted to-device messaging (`m.room.encrypted` with Olm), send-to-device, one-time key replenish, and fallback key rotation. To-device decrypt failures are typed `crypto.DecryptError`.
- Pure-Go Olm v1 sessions: pre-key and normal messages, out-of-order decrypt, and a decrypt fuzz target.
- Device key upload, query, and claim (`/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`) with signature checks, plus an in-memory `crypto.Store`. Hard logout clears crypto state; a soft logout keeps it.
- Olm identity keys (Ed25519 and Curve25519), one-time keys, fallback keys, Canonical JSON signing, and the Curve25519 / HKDF / AES-CBC / HMAC-SHA256 primitives used by Olm v1.
- Global and per-room account data get/set, with store updates after write and after `/sync`. Profiles can be read; the local user's display name and avatar can be set.
- Authenticated media: `GET /_matrix/client/v1/media/config`, upload via `POST /_matrix/media/v3/upload`, and authenticated download and thumbnail. Deprecated unauthenticated `/_matrix/media/v3` download, thumbnail, and config paths are unused. Redirects are followed without putting the access token on the query string.
- Read receipts (`m.read`, `m.read.private`), fully-read markers, `m.marked_unread`, unread counts from sync, and typing send/receive.
- Redact events and apply room-version redaction rules on receive. The in-memory store rewrites redacted timeline and state content and records `unsigned.redacted_because`.
- Message send with transaction IDs for `m.room.message` (`m.text`, `m.emote`, `m.notice`, media msgtypes) including HTML `formatted_body` and `m.mentions`. Rich replies, edits, reactions, threads, and references use `m.relates_to`; `/relations` and `/threads` list related events.
- Device list, rename, and delete. Legacy deletion completes UIA with a password when the homeserver demands it. OAuth sessions refuse the legacy delete endpoints and point at the account-management URL.
- Room create, join by ID or alias, leave, forget, invite, kick, ban, and unban. State get/set for create, member, join rules, power levels (read), name, topic, avatar, canonical alias, encryption, tombstone, and history visibility. Alias resolve and list. `m.direct` account data. Path segments with Matrix identifiers are percent-encoded.
- `/sync` long-poll loop with stored `next_batch`, filter upload and inline filters (including lazy-loading members), `/messages` gap fill for limited timelines, and single-event fetch. Cancelling the sync context or an expired token stops the loop.
- Client-Server event types in `event` (`Event`, `StrippedState`, unsigned fields, size-limit checks) and `store.EventStore` with an in-memory `store.Memory` for sync tokens, room state, timelines, account data, and membership.
- Module `github.com/IMetZach/matcha` (`go 1.27`, no toolchain line), identifier types and unpadded base64 in `id`, and an HTTP client in `api` with Bearer-only tokens, typed Matrix errors, `M_LIMIT_EXCEEDED` retries, and a transaction ID helper.
- Well-known homeserver discovery with 30x redirects and 404 fallback, plus `/versions` and `/capabilities`.
- CI workflow on Ubuntu: gofmt, go.mod directive, vet, test, race, cgo-off, and offline build. macOS runners are omitted.
- Legacy login (`m.login.password` and `m.login.token`), refresh, whoami, logout, UIA challenge parsing, and SSO redirect helpers. Sessions bind tokens to a `device_id`.
- OAuth 2.0 metadata discovery, dynamic client registration, authorization-code plus PKCE, device authorization, token refresh, and revocation.
- Spec support roadmap in `docs/SPEC_SUPPORT.md`, targeting Matrix specification v1.20. Every listed area is marked not implemented yet.
- Build plan in `docs/plans/build-plan.md` covering Planned-for-v1 and Later spec rows, architecture, and v0.x / v1.0.0 release mapping. README and `docs/SPEC_SUPPORT.md` link the plan.
- Running changelog convention documented in `AGENTS.md` and `CONTRIBUTING.md`: every pull request adds an Unreleased entry; a release moves those entries under the new version heading. No workflow may overwrite `CHANGELOG.md`.

[Unreleased]: https://github.com/IMetZach/matcha/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/IMetZach/matcha/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/IMetZach/matcha/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/IMetZach/matcha/releases/tag/v1.0.0
