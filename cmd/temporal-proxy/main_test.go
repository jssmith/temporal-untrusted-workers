package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/02strich/temporal-untrusted-workers/internal/config"
)

func TestValkeyTLSConfigPlaintext(t *testing.T) {
	tlsConfig, err := valkeyTLSConfig(config.ValkeyConfig{TLSMode: config.TLSModePlaintext})
	if err != nil {
		t.Fatalf("valkeyTLSConfig: %v", err)
	}
	if tlsConfig != nil {
		t.Fatalf("expected nil TLS config when valkey TLS mode is plaintext")
	}
}

func TestValkeyTLSConfigRejectsInvalidCAFile(t *testing.T) {
	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, err := valkeyTLSConfig(config.ValkeyConfig{TLSMode: config.TLSModeTLS, TLSCAFile: path})
	if err == nil {
		t.Fatalf("expected invalid CA file to fail")
	}
}

func TestSubstrateAuthenticatorFallsBackToKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	body := `{"keys": {"wk_1": {"namespace": "default", "task_queues": ["q"]}},
	          "actors": {"actor/ns/sb-1": {"namespace": "default", "task_queues": ["sb-1"]}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := buildSubstrateAuthenticator(config.Config{StaticAuthFile: path, SubstrateIssuer: "https://issuer.invalid", SubstrateAudience: "temporal-proxy"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := a.Authenticate(context.Background(), "wk_1")
	if err != nil || !id.Valid || !id.AllowsTaskQueue("q") {
		t.Fatalf("static key through the chain: %+v %v", id, err)
	}
}
