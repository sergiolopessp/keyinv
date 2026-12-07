package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanTreeDetectsAlgorithmsAndPrivateKeyHeaderWithoutLeakingSecret(t *testing.T) {
	tmp := t.TempDir()

	// Arquivo simulando configurações legadas vulneráveis e um cabeçalho PEM fictício
	sample := strings.Join([]string{
		`const jwtAlg = "RS256";`,
		`const curve = "secp256r1";`,
		`const walletCurve = "secp256k1";`,
		`const sshAlg = "ssh-ed25519";`,
		`const kex = "X25519";`,
		`ssl_dhparam /etc/nginx/dhparam.pem;`,
		`-----BEGIN RSA PRIVATE KEY-----`,
		`FAKE-SECRET-MATERIAL-MUST-NEVER-BE-PRINTED`,
	}, "\n")

	if err := os.WriteFile(filepath.Join(tmp, "service.conf"), []byte(sample), 0o600); err != nil {
		t.Fatalf("failed to write sample file: %v", err)
	}

	// Arquivo dentro de node_modules deve ser ignorado
	nm := filepath.Join(tmp, "node_modules")
	if err := os.MkdirAll(nm, 0o755); err != nil {
		t.Fatalf("failed to mkdir node_modules: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nm, "ignored.js"), []byte(`const alg = "RS256";`), 0o600); err != nil {
		t.Fatalf("failed to write ignored file: %v", err)
	}

	findings := scanTree(tmp)
	if len(findings) == 0 {
		t.Fatal("expected findings, got none")
	}

	expectedLabels := map[string]bool{
		"RSA / RS256":                    false,
		"ECDSA / ES256":                  false,
		"secp256k1":                      false,
		"Ed25519 / EdDSA":                false,
		"ECDH / X25519":                  false,
		"Diffie-Hellman":                 false,
		"PRIVATE KEY IN REPO (RSA PRIVATE KEY)": false,
	}

	for _, f := range findings {
		if strings.Contains(f.where, "node_modules") {
			t.Fatalf("node_modules should be skipped, got finding in %s", f.where)
		}
		if strings.Contains(f.found, "FAKE-SECRET") || strings.Contains(f.note, "FAKE-SECRET") {
			t.Fatalf("secret material leaked in finding: %+v", f)
		}
		if _, ok := expectedLabels[f.found]; ok {
			expectedLabels[f.found] = true
		}
	}

	for label, seen := range expectedLabels {
		if !seen {
			t.Errorf("expected finding %q was not detected (all findings: %+v)", label, findings)
		}
	}
}

func TestCheckP256CAsFlagsOnlyECDSAP256CA(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-256 key: %v", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-384 key: %v", err)
	}

	now := time.Now()
	p256CA := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Legacy P-256 Intermediate CA"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		IsCA:         true,
		PublicKey:    &p256Key.PublicKey,
	}
	p384CA := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Modern P-384 Root CA"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		IsCA:         true,
		PublicKey:    &p384Key.PublicKey,
	}
	p256Leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		IsCA:         false,
		PublicKey:    &p256Key.PublicKey,
	}

	findings := checkP256CAs("app.example.com:443", []*x509.Certificate{p256Leaf, p256CA, p384CA})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 P-256 CA finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].found, "Legacy P-256 Intermediate CA") {
		t.Errorf("unexpected finding label: %s", findings[0].found)
	}
}

func TestParseHostsHandlesSingleMultipleAndWhitespace(t *testing.T) {
	if got := parseHosts(""); len(got) != 0 {
		t.Fatalf("expected 0 hosts for empty input, got %v", got)
	}

	got := parseHosts(" cloudflare.com , dev.to:443 , , ")
	if len(got) != 2 || got[0] != "cloudflare.com" || got[1] != "dev.to:443" {
		t.Fatalf("unexpected parsed hosts: %v", got)
	}
}
