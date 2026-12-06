// Package certbroker provides a Caddy certificate issuer backed by cert-broker.
package certbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Issuer{})
}

// Issuer obtains certificates by sending a Caddy-generated CSR to cert-broker over mTLS.
type Issuer struct {
	BrokerURL  string         `json:"broker_url,omitempty"`
	ClientCert string         `json:"client_cert,omitempty"`
	ClientKey  string         `json:"client_key,omitempty"`
	LoginPEM   string         `json:"login_pem,omitempty"`
	ServerCA   string         `json:"server_ca,omitempty"`
	Timeout    caddy.Duration `json:"timeout,omitempty"`

	client    *http.Client
	issuerKey string
	logger    *zap.Logger
}

// CaddyModule identifies this plugin in Caddy's TLS issuance namespace.
func (Issuer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.issuance.cert_broker",
		New: func() caddy.Module { return new(Issuer) },
	}
}

// Provision prepares the mTLS HTTP client without making network requests.
func (iss *Issuer) Provision(ctx caddy.Context) error {
	iss.logger = ctx.Logger()

	if iss.Timeout == 0 {
		iss.Timeout = caddy.Duration(5 * time.Minute)
	}

	cert, err := iss.loadClientCertificate()
	if err != nil {
		return err
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if iss.ServerCA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		caPEM, err := os.ReadFile(iss.ServerCA)
		if err != nil {
			return fmt.Errorf("reading broker server CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("broker server CA contains no certificates")
		}
		tlsConfig.RootCAs = roots
	}

	iss.client = &http.Client{
		Timeout: time.Duration(iss.Timeout),
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
			Proxy:           http.ProxyFromEnvironment,
		},
	}
	fingerprint := sha256.Sum256(cert.Certificate[0])
	key := sha256.Sum256([]byte(iss.BrokerURL + "\n" + hex.EncodeToString(fingerprint[:])))
	iss.issuerKey = "cert-broker-" + hex.EncodeToString(key[:12])
	return nil
}

// Validate checks the plugin's static configuration.
func (iss Issuer) Validate() error {
	u, err := url.ParseRequestURI(iss.BrokerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("broker_url must be an absolute https URL")
	}
	if time.Duration(iss.Timeout) < 0 {
		return fmt.Errorf("timeout cannot be negative")
	}
	if iss.LoginPEM != "" {
		if iss.ClientCert != "" || iss.ClientKey != "" {
			return fmt.Errorf("login_pem cannot be combined with client_cert/client_key")
		}
		return nil
	}
	if iss.ClientCert == "" || iss.ClientKey == "" {
		return fmt.Errorf("configure login_pem or both client_cert and client_key")
	}
	return nil
}

func (iss Issuer) loadClientCertificate() (tls.Certificate, error) {
	if iss.LoginPEM != "" {
		cert, err := tls.LoadX509KeyPair(iss.LoginPEM, iss.LoginPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("loading mTLS login PEM: %w", err)
		}
		return cert, nil
	}
	cert, err := tls.LoadX509KeyPair(iss.ClientCert, iss.ClientKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("loading mTLS client certificate: %w", err)
	}
	return cert, nil
}

// Issue submits a Caddy-generated CSR to cert-broker and returns the issued chain.
func (iss *Issuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	if iss.client == nil {
		return nil, fmt.Errorf("cert-broker issuer is not provisioned")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}

	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	body, err := json.Marshal(struct {
		CSRPEM string `json:"csr_pem"`
	}{CSRPEM: string(csrPEM)})
	if err != nil {
		return nil, fmt.Errorf("encoding broker request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, iss.BrokerURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating broker request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := iss.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("requesting certificate from broker: %w", err)
	}
	defer resp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading broker response: %w", err)
	}
	var reply struct {
		RequestID string   `json:"request_id"`
		Type      string   `json:"type"`
		Fullchain string   `json:"fullchain_pem"`
		Names     []string `json:"names"`
		NotAfter  string   `json:"not_after"`
		Error     string   `json:"error"`
	}
	if err := json.Unmarshal(payload, &reply); err != nil {
		return nil, fmt.Errorf("decoding broker response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		iss.logger.Warn("cert-broker issuance failed",
			zap.Int("status", resp.StatusCode),
			zap.String("request_id", reply.RequestID))
		if reply.Error == "" {
			return nil, fmt.Errorf("broker returned HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("broker request %s failed with HTTP %d: %s", reply.RequestID, resp.StatusCode, reply.Error)
	}
	if reply.Type != "certificate" || reply.Fullchain == "" {
		return nil, fmt.Errorf("broker request %s returned an invalid certificate response", reply.RequestID)
	}

	if err := validateIssuedChain(csr, []byte(reply.Fullchain)); err != nil {
		return nil, fmt.Errorf("broker request %s returned invalid certificate: %w", reply.RequestID, err)
	}
	iss.logger.Info("cert-broker issued certificate",
		zap.String("request_id", reply.RequestID),
		zap.Strings("names", reply.Names),
		zap.String("not_after", reply.NotAfter))

	return &certmagic.IssuedCertificate{
		Certificate: []byte(reply.Fullchain),
		Metadata: map[string]any{
			"request_id": reply.RequestID,
			"not_after":  reply.NotAfter,
			"names":      reply.Names,
		},
	}, nil
}

func validateIssuedChain(csr *x509.CertificateRequest, fullchainPEM []byte) error {
	var leaf *x509.Certificate
	for rest := fullchainPEM; len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return fmt.Errorf("invalid PEM data in fullchain")
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parsing certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
		}
	}
	if leaf == nil {
		return fmt.Errorf("fullchain contains no certificate")
	}

	csrKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return fmt.Errorf("encoding CSR public key: %w", err)
	}
	certKey, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("encoding certificate public key: %w", err)
	}
	if !bytes.Equal(csrKey, certKey) {
		return fmt.Errorf("certificate public key does not match CSR")
	}

	names := append([]string(nil), csr.DNSNames...)
	if csr.Subject.CommonName != "" && !contains(names, csr.Subject.CommonName) {
		names = append(names, csr.Subject.CommonName)
	}
	for _, name := range names {
		if err := leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("certificate does not cover %q: %w", name, err)
		}
	}
	return nil
}

func contains(values []string, candidate string) bool {
	for _, value := range values {
		if strings.EqualFold(value, candidate) {
			return true
		}
	}
	return false
}

// IssuerKey uniquely identifies this broker/login configuration in Caddy storage.
func (iss *Issuer) IssuerKey() string {
	if iss.issuerKey != "" {
		return iss.issuerKey
	}
	key := sha256.Sum256([]byte(iss.BrokerURL))
	return "cert-broker-" + hex.EncodeToString(key[:12])
}

// UnmarshalCaddyfile supports use beneath the tls issuer directive.
func (iss *Issuer) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch d.Val() {
			case "broker_url":
				if !d.AllArgs(&iss.BrokerURL) {
					return d.ArgErr()
				}
			case "client_cert":
				if !d.AllArgs(&iss.ClientCert) {
					return d.ArgErr()
				}
			case "client_key":
				if !d.AllArgs(&iss.ClientKey) {
					return d.ArgErr()
				}
			case "login_pem":
				if !d.AllArgs(&iss.LoginPEM) {
					return d.ArgErr()
				}
			case "server_ca":
				if !d.AllArgs(&iss.ServerCA) {
					return d.ArgErr()
				}
			case "timeout":
				var raw string
				if !d.AllArgs(&raw) {
					return d.ArgErr()
				}
				duration, err := caddy.ParseDuration(raw)
				if err != nil {
					return d.Errf("invalid timeout: %v", err)
				}
				iss.Timeout = caddy.Duration(duration)
			default:
				return d.Errf("unknown cert_broker option %q", d.Val())
			}
		}
	}
	return nil
}

var (
	_ caddy.Module          = (*Issuer)(nil)
	_ caddy.Provisioner     = (*Issuer)(nil)
	_ caddy.Validator       = (*Issuer)(nil)
	_ certmagic.Issuer      = (*Issuer)(nil)
	_ caddyfile.Unmarshaler = (*Issuer)(nil)
)
