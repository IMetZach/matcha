# Test data attribution

Olm session tests follow the handshake described in the Matrix Olm
specification, which is in the public domain:

- https://spec.matrix.org/v1.20/olm-megolm/olm/

Round-trip plaintext `It's a secret to everybody` is the same phrase used
in published libolm and vodozemac examples (Apache-2.0). Matcha does not
copy those implementations.

HKDF-SHA-256 known-answer data in `crypto/primitives_test.go` is from
IETF RFC 5869 Appendix A.1.
