# Matcha

Matcha is a pure-Go, cgo-free Matrix client library, written from scratch.

It is the planned Matrix backend for a protocol-neutral chat layer in [LibNuri](https://github.com/IMetZach/LibNuri) and for Bento, a future unified XMPP+Matrix client that replaces NuriX and NuriMat.

Phase 01 covers identifier types, the HTTP client, homeserver discovery, API versions, capabilities, and authentication on the legacy and OAuth 2.0 APIs. Phase 02 adds event types, an in-memory event store, `/sync`, rooms, and device management. Phase 03 adds message send and relations, redactions, receipts, typing, authenticated media, account data, and profiles. Phase 04 starts Olm: identity keys, one-time keys, fallback keys, the crypto primitives those keys use, `/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`, Olm sessions, encrypted to-device messaging, and account and session pickling. Phase 05 adds the Megolm group ratchet in `crypto/megolm`, encrypted room messaging, session rotation, Olm room-key share, key requests, forwarding, withheld keys, and encrypted attachments. Phase 06 adds in-room and to-device key verification, SAS (decimal and emoji), cross-signing, secret storage, and the recommended policy of withholding room keys from unverified devices. Matrix specification coverage is in [docs/SPEC_SUPPORT.md](docs/SPEC_SUPPORT.md). That roadmap targets Matrix specification [v1.20](https://spec.matrix.org/v1.20/). Delivery phases through Planned-for-v1 and Later coverage are in [docs/plans/build-plan.md](docs/plans/build-plan.md). Every Planned-for-v1 row has a working path. The library is not tagged `v1.0.0` until the maintainer asks.

```bash
GOTOOLCHAIN=local CGO_ENABLED=0 go test ./...
```

Default tests use `httptest` fakes and recorded fixtures. They do not contact a live homeserver.

Notable changes are recorded in [CHANGELOG.md](CHANGELOG.md). Contribution rules, including the changelog and Go version conventions, are in [CONTRIBUTING.md](CONTRIBUTING.md).

License: [MIT](LICENSE).
