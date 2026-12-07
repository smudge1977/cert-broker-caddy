# Caddy cert-broker issuer

A proof-of-concept Caddy module that obtains and renews certificates through the [cert-broker-core](https://github.com/smudge1977/cert-broker-core) `/renew` API using mutual TLS.

The plugin never performs ACME or DNS-01. Caddy generates and retains the served private key, submits only a CSR, and cert-broker remains responsible for authorization, ACME, DNS credentials, and issuance.

## Build with xcaddy

Install `xcaddy` with a current Go toolchain:

```sh
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`:

```sh
export PATH="$(go env GOPATH)/bin:$PATH"
```

Then build Caddy:

```sh
xcaddy build --with github.com/smudge1977/cert-broker-caddy@v0.1.0
```

For local development:

```sh
xcaddy build --with github.com/smudge1977/cert-broker-caddy=.
```

## Caddyfile

```caddyfile
thing.site.example.com {
    tls {
        issuer cert_broker {
            broker_url https://broker.example.com/renew
            client_cert /etc/caddy/cert-broker/client.crt
            client_key /etc/caddy/cert-broker/client.key
            # server_ca /etc/caddy/cert-broker/server-ca.pem
            timeout 5m
        }
    }

    respond "cert-broker Caddy PoC"
}
```

A combined login PEM can be used instead:

```caddyfile
login_pem /etc/caddy/cert-broker/login.pem
```

## JSON configuration

```json
{
  "module": "cert_broker",
  "broker_url": "https://broker.example.com/renew",
  "client_cert": "/etc/caddy/cert-broker/client.crt",
  "client_key": "/etc/caddy/cert-broker/client.key",
  "timeout": "5m"
}
```

## Design decisions and current limitations

- **Issuer identity:** `IssuerKey` includes the broker endpoint and a fingerprint of the provisioned mTLS client certificate. This keeps certificates obtained through different brokers or login identities in separate Caddy storage namespaces without embedding secret material in the key.
- **Credential loading:** the mTLS certificate/key are loaded when Caddy provisions the issuer and retained by its HTTP client. Current broker login certificates have approximately ten-year validity, but replacing the files does not update an already-running Caddy instance. A Caddy reload/restart is required after client credential rotation. Dynamic reload of login credentials is a backlog item.
- **Retries:** the plugin returns issuance failures to CertMagic. Caddy/CertMagic remains responsible for backoff and retrying transient broker, ACME, DNS-01, timeout, and availability failures while continuing to serve an existing certificate.
- **Broker names:** cert-broker accepts multiple names from one CSR, but current Caddy/CertMagic automation normally obtains one managed certificate per subject. Multi-name handling remains tracked and tested before it is guaranteed.
- **Wildcards:** wildcard CSR names are currently rejected by cert-broker. Wildcard Caddy sites are not supported by this integration until broker-side wildcard authorization, DNS-01, and issuance are added.
- **Trust domains:** broker HTTPS server trust, the mTLS login CA, and the CA issuing Caddy service certificates are independent trust decisions. The public-root case needs no configured `server_ca`; local/private issuers still require the service certificate CA to be trusted by clients.

## Security properties

- The served private key is generated and stored by Caddy/CertMagic.
- Only the PEM-encoded CSR is posted to cert-broker.
- Broker connections always require normal HTTPS verification and mutual TLS.
- `request_id` is included in Caddy's structured logs and CertMagic issuer metadata.
- The returned leaf certificate is checked against the CSR public key and requested names.
- No AWS, Route 53, ACME account, or DNS-01 credentials belong on the Caddy host.

A broker using a private CA for issued site certificates requires clients of the Caddy service to trust that CA. This is distinct from both the broker HTTPS trust and the mTLS client-login CA.

## Broker backlog

The PoC is tracked alongside these broker follow-ups:

- dynamic/reloadable mTLS client credential rotation;
- explicit multi-name certificate support and client tooling coverage;
- authorized wildcard issuance;
- health, readiness, and metrics endpoints;
- compatibility testing with the broker health/readiness contract where applicable.

## Development

```sh
go test ./...
go vet ./...
xcaddy list-modules | grep tls.issuance.cert_broker
```

The integration test generates a private test CA and verifies a full mTLS request/response cycle against an HTTPS test broker.

Related work is tracked in this repository's issues and in the [cert-broker-core backlog](https://github.com/smudge1977/cert-broker-core/issues).

Published under the [Apache License 2.0](LICENSE). Release procedure: [RELEASING.md](RELEASING.md).
