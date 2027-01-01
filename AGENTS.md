# Agent notes — Matcha

Matcha is a pure-Go, cgo-free Matrix client library. It is the planned Matrix backend for the protocol-neutral chat layer in [LibNuri](https://github.com/IMetZach/LibNuri) and for Bento, the unified XMPP+Matrix client that replaces NuriX and NuriMat.

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for changelog, license, dependency, and Go rules.

Phase 01 (foundation, discovery, and authentication), Phase 02 (sync, rooms, and state), Phase 03 (messaging, receipts, authenticated media, account data, and profiles), Phase 04 (Olm: device keys, sessions, encrypted to-device, and pickling), Phase 05 (Megolm: room encryption, key share, requests, forwarding, withheld keys, and encrypted attachments), Phase 06 (verification, cross-signing, secret storage, and room-key trust policy), Phase 07 (server-side Megolm key backup), and Phase 08 (registration and account management) are implemented against offline fakes. Spec coverage lives in [docs/SPEC_SUPPORT.md](docs/SPEC_SUPPORT.md). Rows marked Implemented have a working path. Planned-for-v1 coverage is complete in the library. Matcha 1.0.0 is the first release that claims that set. Matcha 1.1.0 claims Phase 07 key backup. Matcha 1.2.0 claims Phase 08 registration and account management.

## Changelog

`CHANGELOG.md` is a running log in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Keep the existing file and add to it.

- Every pull request adds a bullet under `## [Unreleased]`, grouped as Added, Changed, Deprecated, Removed, Fixed, or Security.
- Keep earlier version sections. Newest release stays first. Dates are ISO 8601 (`YYYY-MM-DD`).
- A release moves the Unreleased groups under a new `## [X.Y.Z] - YYYY-MM-DD` heading, leaves `## [Unreleased]` in place (empty groups omitted), and updates the compare links at the bottom. Older versions stay in the file.
- Do not invent a tag or a compare URL for a version that does not exist. Version sections use `[X.Y.Z]` headings. Compare links use the `vX.Y.Z` tag. The latest prepared version section is `1.2.0`.
- No workflow or script may overwrite, regenerate, or delete `CHANGELOG.md`. If a workflow is added later, it appends or moves Unreleased entries and keeps every earlier version.

## Go version

When a `go.mod` exists, the `go` line is major.minor only (for example `go 1.27`), never a patch, and there is no `toolchain` line. Builds and tests use `GOTOOLCHAIN=local` and `CGO_ENABLED=0`.

## License and dependencies

Keep the MIT license. Do not change `LICENSE` unless something is wrong. Dependencies must stay permissive (MIT, BSD, Apache-2.0, ISC). Do not copy or depend on mautrix-go (MPL-2.0).

Do not merge, tag, or release unless Zach asks.
