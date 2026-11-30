package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// writeKeyFile writes a JWKS file into a temp dir and returns its path.
func writeKeyFile(t *testing.T, jwks ...map[string]string) string {
	t.Helper()

	body, err := json.Marshal(map[string]any{"keys": jwks})
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "jwks.json")
	replaceFile(t, path, body)

	return path
}

// replaceFile overwrites a file the way an operator rotating keys would.
func replaceFile(t *testing.T, path string, body []byte) {
	t.Helper()

	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fileConfig reads keys from path and makes no network call.
func fileConfig(path string) Config {
	return Config{JWKSFile: path, Issuer: testIssuer, Audience: testAudience}
}

func TestFileModeVerifiesWithoutNetwork(t *testing.T) {
	pub, priv := edKey(t)
	v := newVerifier(t, fileConfig(writeKeyFile(t, edJWK("ed", pub))))

	token := sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())

	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if claims.Subject != testSubject {
		t.Fatalf("Subject = %q, want %q", claims.Subject, testSubject)
	}
}

func TestFileModeStillChecksTheToken(t *testing.T) {
	pub, _ := edKey(t)
	_, strangerPriv := edKey(t)
	v := newVerifier(t, fileConfig(writeKeyFile(t, edJWK("ed", pub))))

	token := sign(t, jwt.SigningMethodEdDSA, strangerPriv, "ed", validClaims())

	if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
}

func TestFileModeRejectsBadConfig(t *testing.T) {
	pub, _ := edKey(t)
	x25519 := map[string]string{"kty": "OKP", "crv": "X25519", "kid": "dh", "x": b64(make([]byte, 32))}
	dir := t.TempDir()

	notJSON := filepath.Join(dir, "not-json")
	replaceFile(t, notJSON, []byte("this is not json"))

	oversized := filepath.Join(dir, "oversized")
	replaceFile(t, oversized, []byte(`{"keys":[],"pad":"`+strings.Repeat("a", maxJWKSResponseBytes)+`"}`))

	tests := []struct {
		name string
		cfg  Config
	}{
		{"missing file", fileConfig(filepath.Join(dir, "nope.json"))},
		{"a directory", fileConfig(dir)},
		{"not json", fileConfig(notJSON)},
		{"empty set", fileConfig(writeKeyFile(t))},
		{"only unusable keys", fileConfig(writeKeyFile(t, x25519))},
		{"oversized file", fileConfig(oversized)},
		{"no issuer", Config{JWKSFile: writeKeyFile(t, edJWK("ed", pub)), Audience: testAudience}},
		{"no audience", Config{JWKSFile: writeKeyFile(t, edJWK("ed", pub)), Issuer: testIssuer}},
		{"file and base URL", Config{
			JWKSFile: writeKeyFile(t, edJWK("ed", pub)),
			BaseURL:  "https://auth.test",
			Issuer:   testIssuer,
			Audience: testAudience,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(context.Background(), tt.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestFileModeRotatedKeyIsPickedUp(t *testing.T) {
	oldPub, _ := edKey(t)
	newPub, newPriv := edKey(t)

	path := writeKeyFile(t, edJWK("old", oldPub))
	v := newVerifier(t, fileConfig(path))
	v.refreshInterval = 0

	body, err := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("old", oldPub), edJWK("new", newPub)}})
	if err != nil {
		t.Fatal(err)
	}

	replaceFile(t, path, body)

	token := sign(t, jwt.SigningMethodEdDSA, newPriv, "new", validClaims())
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("token signed with the rotated key: %v", err)
	}
}

func TestFileModeRereadIsRateLimited(t *testing.T) {
	oldPub, _ := edKey(t)
	newPub, newPriv := edKey(t)

	path := writeKeyFile(t, edJWK("old", oldPub))
	v := newVerifier(t, fileConfig(path))

	body, err := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("new", newPub)}})
	if err != nil {
		t.Fatal(err)
	}

	replaceFile(t, path, body)

	// The file was just read by New, so a made-up key id must not read it again.
	token := sign(t, jwt.SigningMethodEdDSA, newPriv, "new", validClaims())
	if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken within the refresh interval", err)
	}
}

func TestFileModeBadRewriteKeepsCachedKeys(t *testing.T) {
	pub, priv := edKey(t)

	path := writeKeyFile(t, edJWK("ed", pub))
	v := newVerifier(t, fileConfig(path))
	v.refreshInterval = 0

	replaceFile(t, path, []byte("{ broken"))
	v.refresh(context.Background())

	token := sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("cached key was dropped: %v", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	v.refresh(context.Background())

	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("cached key was dropped after the file vanished: %v", err)
	}
}

// Settings that only make sense for a download must not be silently ignored when
// the keys come from a file: the caller would believe they were in force.
func TestFileModeRejectsNetworkSettings(t *testing.T) {
	pub, _ := edKey(t)
	path := writeKeyFile(t, edJWK("ed", pub))

	tests := []struct {
		name   string
		change func(*Config)
	}{
		{"JWKSPath", func(c *Config) { c.JWKSPath = "/keys.json" }},
		{"AllowInsecureHTTP", func(c *Config) { c.AllowInsecureHTTP = true }},
		{"HTTPClient", func(c *Config) { c.HTTPClient = &http.Client{} }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := fileConfig(path)
			tt.change(&cfg)

			if _, err := New(context.Background(), cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
