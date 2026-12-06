# Caddy cert-broker plugin

- Keep broker issuance separate from ACME/DNS-01: the Caddy plugin submits a CSR over mTLS and never handles DNS credentials.
- Target Caddy's `tls.issuance.cert_broker` module and implement `certmagic.Issuer`.
- Keep served private keys on Caddy; only CSRs leave the Caddy host.
- Preserve normal TLS server verification; never disable certificate verification.
- Use structured Caddy logging and correlate broker responses with `request_id`.
- Validate returned certificate chains against the CSR public key and requested names.
- Prefer standard Go/Caddy module patterns, `xcaddy`, context-aware HTTP, and interface guards.
