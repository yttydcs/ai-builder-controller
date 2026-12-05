package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestControllerTLSFilesAreExplicitAndPaired(t *testing.T) {
	if validateTLSFiles("", "") != nil {
		t.Fatal("default HTTP configuration changed")
	}
	for _, pair := range [][2]string{{"certificate.pem", ""}, {"", "key.pem"}, {"missing-cert.pem", "missing-key.pem"}} {
		if validateTLSFiles(pair[0], pair[1]) == nil {
			t.Fatal("invalid or incomplete TLS configuration accepted")
		}
	}
}
func TestControllerTLSAcceptsValidExplicitPair(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	pair := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal("test key serialization failed")
	}
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	if os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600) != nil || os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600) != nil {
		t.Fatal("test certificate fixture failed")
	}
	if validateTLSFiles(certPath, keyPath) != nil {
		t.Fatal("valid explicit TLS pair was rejected")
	}
}
