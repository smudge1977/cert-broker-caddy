package certbroker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestIssueOverMTLS(t *testing.T) {
	ca, caKey, caPEM := newCA(t)
	serverCert, serverKeyPEM, serverCertPEM := newLeaf(t, ca, caKey, "127.0.0.1", true, false)
	clientCert, clientKeyPEM, clientCertPEM := newLeaf(t, ca, caKey, "test-client", false, true)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Fatal("request did not contain a client certificate")
		}
		var req struct {
			CSRPEM string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Errorf("parse CSR: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fullchain := issueFromCSR(t, ca, caKey, csr)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"request_id":    "test-request",
			"type":          "certificate",
			"names":         csr.DNSNames,
			"fullchain_pem": string(fullchain),
			"not_after":     time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		})
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{tls.Certificate{Certificate: [][]byte{serverCert.Raw}, PrivateKey: serverCertKey(t, serverKeyPEM)}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    certPool(t, caPEM),
	}
	server.StartTLS()
	defer server.Close()

	files := t.TempDir()
	clientCertPath := filepath.Join(files, "client.crt")
	clientKeyPath := filepath.Join(files, "client.key")
	serverCAPath := filepath.Join(files, "server-ca.pem")
	mustWrite(t, clientCertPath, clientCertPEM)
	mustWrite(t, clientKeyPath, clientKeyPEM)
	mustWrite(t, serverCAPath, caPEM)

	loginCert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{
		BrokerURL: server.URL,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{loginCert},
			RootCAs:      certPool(t, caPEM),
		}}},
		logger:    zap.NewNop(),
		issuerKey: "test",
	}

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"thing.lab181.example.test"}}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := iss.Issue(context.Background(), csr)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(issued.Certificate) == 0 {
		t.Fatal("no certificate returned")
	}
	_ = clientCert
	_ = serverCertPEM
}

func TestValidate(t *testing.T) {
	valid := Issuer{BrokerURL: "https://broker.example.test/renew", LoginPEM: "login.pem"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, test := range []Issuer{
		{BrokerURL: "http://broker.example.test/renew", LoginPEM: "login.pem"},
		{BrokerURL: "https://broker.example.test/renew"},
		{BrokerURL: "https://broker.example.test/renew", LoginPEM: "login.pem", ClientCert: "client.crt"},
	} {
		if err := test.Validate(); err == nil {
			t.Fatalf("invalid config accepted: %+v", test)
		}
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, server, client bool) (*x509.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if client {
		tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issueFromCSR(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, csr *x509.CertificateRequest) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: csr.DNSNames,
		Subject: csr.Subject, PublicKeyAlgorithm: csr.PublicKeyAlgorithm,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	return append(leaf, chain...)
}

func serverCertKey(t *testing.T, pemBytes []byte) any {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func certPool(t *testing.T, pemBytes []byte) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("append CA certificate")
	}
	return pool
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
