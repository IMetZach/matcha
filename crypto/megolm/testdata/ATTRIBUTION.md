# Test data attribution

Megolm session and message tests follow the formats in the Matrix Megolm
specification (Apache-2.0):

- https://spec.matrix.org/v1.20/olm-megolm/megolm/

The inbound decrypt vectors in `session_test.go` are the published
`session_key` and ciphertext fixtures from libolm
`tests/test_group_session.cpp` (Apache-2.0, OpenMarket Ltd). The outbound
session-key and ciphertext checks reuse that file's 160-byte random seed
(`0123456789ABDEF…`). Matcha does not copy the libolm implementation.

- https://gitlab.matrix.org/matrix-org/olm/-/blob/master/tests/test_group_session.cpp

Round-trip plaintext `It's a secret to everybody` is the same phrase used
in published libolm and vodozemac examples (Apache-2.0).
