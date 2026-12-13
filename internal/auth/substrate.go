package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SubjectResolver maps a verified actor subject (actor/<atespace>/<name>) to
// an Identity; unknown subjects are invalid. NewSubstrateJWTAuthenticatorFromFile
// resolves from the auth file's "actors" section.
type SubjectResolver func(subject string) (Identity, bool)

// SubstrateJWTAuthenticator verifies Agent Substrate actor JWTs (minted by the
// Substrate egress gateway and injected in place of the sandbox's placeholder
// API key) and maps their `sub` to an Identity.
//
// Keys come from the issuer's OIDC discovery document (jwks_uri), cached and
// refreshed on an unknown `kid` (at most once per minRefresh).
type SubstrateJWTAuthenticator struct {
	Issuer   string
	Audience string
	Resolve  SubjectResolver
	HTTP     *http.Client

	minRefresh time.Duration
	mu         sync.Mutex
	keys       map[string]any
	lastFetch  time.Time
	now        func() time.Time
}

// NewSubstrateJWTAuthenticator creates an authenticator for issuer/audience.
func NewSubstrateJWTAuthenticator(issuer, audience string, resolve SubjectResolver) *SubstrateJWTAuthenticator {
	return &SubstrateJWTAuthenticator{
		Issuer:     strings.TrimRight(issuer, "/"),
		Audience:   audience,
		Resolve:    resolve,
		HTTP:       &http.Client{Timeout: 10 * time.Second},
		minRefresh: 30 * time.Second,
		keys:       map[string]any{},
		now:        time.Now,
	}
}

// NewSubstrateJWTAuthenticatorFromFile loads the "actors" section of the
// unified auth file (actor subject -> identity, as "emails" does for Google
// ID tokens) and verifies actor JWTs from issuer for audience.
func NewSubstrateJWTAuthenticatorFromFile(path, issuer, audience string) (*SubstrateJWTAuthenticator, error) {
	if issuer == "" || audience == "" {
		return nil, fmt.Errorf("auth: Substrate JWT authenticator requires an issuer and a non-empty audience")
	}
	cfg, err := loadAuthFile(path)
	if err != nil {
		return nil, err
	}
	identities, err := buildIdentities(cfg.Actors, false)
	if err != nil {
		return nil, err
	}
	for sub, id := range identities {
		if !strings.HasPrefix(sub, "actor/") {
			return nil, fmt.Errorf("auth: auth file: actor %q must look like actor/<atespace>/<name>", sub)
		}
		if id.Subject == "" {
			id.Subject = sub
			identities[sub] = id
		}
	}
	return NewSubstrateJWTAuthenticator(issuer, audience, func(sub string) (Identity, bool) {
		id, ok := identities[sub]
		return id, ok
	}), nil
}

// Authenticate implements Authenticator.
func (a *SubstrateJWTAuthenticator) Authenticate(ctx context.Context, token string) (Identity, error) {
	claims := jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return a.key(ctx, kid)
	},
		jwt.WithIssuer(a.Issuer),
		jwt.WithAudience(a.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "EdDSA"}),
		jwt.WithTimeFunc(a.now),
	)
	if err != nil {
		// Invalid credentials, not an internal error.
		return Identity{}, nil
	}
	if !strings.HasPrefix(claims.Subject, "actor/") {
		return Identity{}, nil
	}
	id, ok := a.Resolve(claims.Subject)
	if !ok {
		return Identity{}, nil
	}
	return id, nil
}

func (a *SubstrateJWTAuthenticator) key(ctx context.Context, kid string) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k, ok := a.keys[kid]; ok {
		return k, nil
	}
	if !a.lastFetch.IsZero() && a.now().Sub(a.lastFetch) < a.minRefresh {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}
	keys, err := a.fetch(ctx)
	a.lastFetch = a.now()
	if err != nil {
		return nil, err
	}
	a.keys = keys
	if k, ok := a.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (a *SubstrateJWTAuthenticator) getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(v)
}

func (a *SubstrateJWTAuthenticator) fetch(ctx context.Context) (map[string]any, error) {
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := a.getJSON(ctx, a.Issuer+"/.well-known/openid-configuration", &disc); err != nil {
		return nil, fmt.Errorf("substrate oidc discovery: %w", err)
	}
	if strings.TrimRight(disc.Issuer, "/") != a.Issuer || disc.JWKSURI == "" {
		return nil, errors.New("substrate oidc discovery: issuer mismatch or no jwks_uri")
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := a.getJSON(ctx, disc.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("substrate jwks: %w", err)
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if pk, err := k.public(); err == nil {
			keys[k.Kid] = pk
		}
	}
	return keys, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (k jwk) public() (any, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64(k.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: c, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case "OKP":
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unsupported kty %q", k.Kty)
}
