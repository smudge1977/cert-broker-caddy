# Security policy

Report suspected vulnerabilities privately through GitHub Security Advisories for this repository. Do not open a public issue for authentication bypasses, TLS verification problems, private-key exposure, or certificate-chain validation defects.

Include the affected version, Caddy version, broker behavior, reproduction steps, impact, and proposed mitigation. Never include login private keys, client certificates, production broker URLs, DNS credentials, or service private keys.

The plugin must preserve normal broker HTTPS verification, keep Caddy service private keys local, submit only CSRs, and validate returned certificate chains before use.
