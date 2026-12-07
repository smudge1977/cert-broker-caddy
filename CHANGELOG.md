# Changelog

## 0.1.1 - 2026-12-07

- Add Apache License 2.0 and security policy.
- Add public repository CI for formatting, tests, vet, and module verification.
- Generalize examples and link the maintained core broker product.

## 0.1.0 - 2026-12-07

Initial proof-of-concept release.

- Implement `tls.issuance.cert_broker`.
- Submit only PKCS#10 CSRs over mTLS.
- Preserve served private keys in Caddy/CertMagic storage.
- Validate returned certificate public keys and requested names.
- Support normal broker server verification and optional private CA trust.
