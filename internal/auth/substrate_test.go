package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSubstrateJWT(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var srv *httptest.Server
	fetches := 0
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/openid/v1/jwks"})
		case "/openid/v1/jwks":
			fetches++
			enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "EC", "kid": "k1", "crv": "P-256", "x": enc(key.X.FillBytes(make([]byte, 32))), "y": enc(key.Y.FillBytes(make([]byte, 32))),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	resolve := func(sub string) (Identity, bool) {
		if sub == "actor/ns1/sandbox-abc" {
			return Identity{Valid: true, Namespace: "default", TaskQueues: []string{"sandbox-abc"}, Subject: "sandbox-abc"}, true
		}
		return Identity{}, false
	}
	a := NewSubstrateJWTAuthenticator(srv.URL, "temporal-proxy", resolve)
	mint := func(kid string, mut func(c jwt.MapClaims)) string {
		now := time.Now()
		c := jwt.MapClaims{"iss": srv.URL, "aud": []string{"temporal-proxy"}, "sub": "actor/ns1/sandbox-abc",
			"iat": now.Unix(), "nbf": now.Add(-5 * time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix()}
		if mut != nil {
			mut(c)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, c)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := []struct {
		name  string
		token string
		valid bool
	}{
		{"valid", mint("k1", nil), true},
		{"expired", mint("k1", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }), false},
		{"not yet valid", mint("k1", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(time.Hour).Unix() }), false},
		{"wrong aud", mint("k1", func(c jwt.MapClaims) { c["aud"] = []string{"other"} }), false},
		{"wrong iss", mint("k1", func(c jwt.MapClaims) { c["iss"] = "https://evil" }), false},
		{"unknown sub", mint("k1", func(c jwt.MapClaims) { c["sub"] = "actor/ns1/other" }), false},
		{"not an actor", mint("k1", func(c jwt.MapClaims) { c["sub"] = "user/x" }), false},
		{"no exp", mint("k1", func(c jwt.MapClaims) { delete(c, "exp") }), false},
		{"unknown kid", mint("k9", nil), false},
		{"garbage", "placeholder", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := a.Authenticate(context.Background(), tc.token)
			if err != nil {
				t.Fatal(err)
			}
			if id.Valid != tc.valid {
				t.Fatalf("valid=%v want %v", id.Valid, tc.valid)
			}
			if tc.valid && id.Subject != "sandbox-abc" {
				t.Fatalf("identity %+v", id)
			}
		})
	}
	if fetches > 2 {
		t.Fatalf("JWKS fetched %d times; unknown kid refresh must be rate limited", fetches)
	}
}

func TestSubstrateJWTFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"actors": {"actor/ns1/sandbox-abc": {"namespace": "default", "task_queues": ["sandbox-abc"]}}}`)
	a, err := NewSubstrateJWTAuthenticatorFromFile(path, "https://issuer", "temporal-proxy")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := a.Resolve("actor/ns1/sandbox-abc")
	if !ok || !id.Valid || id.Namespace != "default" || !id.AllowsTaskQueue("sandbox-abc") || id.Subject != "actor/ns1/sandbox-abc" {
		t.Fatalf("resolved %+v %v", id, ok)
	}
	if _, ok := a.Resolve("actor/ns1/other"); ok {
		t.Fatal("unknown actor resolved")
	}
	if _, err := NewSubstrateJWTAuthenticatorFromFile(path, "https://issuer", ""); err == nil {
		t.Fatal("empty audience accepted")
	}
	write(`{"actors": {"sandbox-abc": {"namespace": "default", "task_queues": ["sandbox-abc"]}}}`)
	if _, err := NewSubstrateJWTAuthenticatorFromFile(path, "https://issuer", "temporal-proxy"); err == nil {
		t.Fatal("non-actor subject accepted")
	}
}

type fixedAuth struct {
	id  Identity
	err error
}

func (f fixedAuth) Authenticate(context.Context, string) (Identity, error) { return f.id, f.err }

func TestChain(t *testing.T) {
	good := Identity{Valid: true, Namespace: "default", TaskQueues: []string{"q"}}
	boom := errors.New("boom")
	if id, err := (Chain{fixedAuth{}, fixedAuth{id: good}}).Authenticate(context.Background(), "k"); err != nil || !id.Valid {
		t.Fatalf("second authenticator not tried: %+v %v", id, err)
	}
	if id, err := (Chain{fixedAuth{err: boom}, fixedAuth{id: good}}).Authenticate(context.Background(), "k"); err != nil || !id.Valid {
		t.Fatalf("error stopped the chain: %+v %v", id, err)
	}
	if id, err := (Chain{fixedAuth{err: boom}, fixedAuth{}}).Authenticate(context.Background(), "k"); !errors.Is(err, boom) || id.Valid {
		t.Fatalf("no identity: %+v %v", id, err)
	}
}
