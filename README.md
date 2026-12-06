# Caddy cert-broker issuer

A proof-of-concept Caddy module that obtains and renews certificates through the cert-broker `/renew` API using mutual TLS.

The plugin never performs ACME or DNS-01. Caddy generates and retains the served private key, submits only a CSR, and cert-broker remains responsible for authorization, ACME, DNS credentials, and issuance.

## Build with xcaddy

```sh
xcaddy build --with github.com/fl-kmarston/caddy-cert-broker
```

For local development:

```sh
xcaddy build --with github.com/fl-kmarston/caddy-cert-broker=.
```

## Caddyfile

```caddyfile
thing.lab181.keithmarston.me.uk {
    tls {
        issuer cert_broker {
            broker_url https://broker.keithmarston.me.uk/renew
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
  "broker_url": "https://broker.keithmarston.me.uk/renew",
  "client_cert": "/etc/caddy/cert-broker/client.crt",
  "client_key": "/etc/caddy/cert-broker/client.key",
  "timeout": "5m"
}
```

## Security properties

- The served private key is generated and stored by Caddy/CertMagic.
- Only the PEM-encoded CSR is posted to cert-broker.
- Broker connections always require normal HTTPS verification and mutual TLS.
- `request_id` is included in Caddy's structured logs and CertMagic issuer metadata.
- The returned leaf certificate is checked against the CSR public key and requested names.
- No AWS, Route 53, ACME account, or DNS-01 credentials belong on the Caddy host.

A broker using a private CA for issued site certificates requires clients of the Caddy service to trust that CA. This is distinct from both the broker HTTPS trust and the mTLS client-login CA.

## Development

```sh
go test ./...
go vet ./...
xcaddy list-modules | grep tls.issuance.cert_broker
```

The integration test generates a private test CA and verifies a full mTLS request/response cycle against an HTTPS test broker.

Related work: cert-broker issues 18 and 19.
