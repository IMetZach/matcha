# Matcha

Matcha is a pure-Go, cgo-free Matrix client library, written from scratch.

It is the planned Matrix backend for a protocol-neutral chat layer in [LibNuri](https://github.com/IMetZach/LibNuri) and for Bento, a future unified XMPP+Matrix client that replaces NuriX and NuriMat.

Matcha 1.2.0 is the usable encrypted client library with server-side Megolm key backup and Phase 08 registration and account management. It covers identifier types, the HTTP client, homeserver discovery, API versions, capabilities, and authentication on the legacy and OAuth 2.0 APIs; event types, an in-memory event store, `/sync`, rooms, and device management; message send and relations, redactions, receipts, typing, authenticated media, account data, and profiles; Olm identity keys, one-time keys, fallback keys, `/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`, Olm sessions, encrypted to-device messaging, and pickling; Megolm room encryption, session rotation, room-key share, key requests, forwarding, withheld keys, and encrypted attachments; in-room and to-device key verification, SAS (decimal and emoji), cross-signing, secret storage, and the recommended policy of withholding room keys from unverified devices; server-side Megolm key backup (`m.megolm_backup.v1.curve25519-aes-sha2`) with version create, upload, restore, trust checks, and `m.megolm_backup.v1` in secret storage; and legacy registration, password change, deactivation, login tokens for another device, OpenID issue, homeserver 3PID add and bind, invite permission, and third-party invites. Matrix specification coverage is in [docs/SPEC_SUPPORT.md](docs/SPEC_SUPPORT.md). That roadmap targets Matrix specification [v1.20](https://spec.matrix.org/v1.20/). Every Planned-for-v1 row is Implemented. `v1.1.0` claims server-side key backup. `v1.2.0` claims registration and account management. Remaining Later rows, including QR-code verification, presence, and search, stay outstanding. Delivery phases are in [docs/plans/build-plan.md](docs/plans/build-plan.md).

Install the module with Go 1.27:

```bash
go get github.com/IMetZach/matcha@v1.2.0
```

```bash
GOTOOLCHAIN=local CGO_ENABLED=0 go test ./...
```

Default tests use `httptest` fakes and recorded fixtures. They do not contact a live homeserver.

Notable changes are recorded in [CHANGELOG.md](CHANGELOG.md). Contribution rules, including the changelog and Go version conventions, are in [CONTRIBUTING.md](CONTRIBUTING.md).

License: [MIT](LICENSE).
