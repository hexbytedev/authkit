package authkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "https://auth.test"
	testAudience = "https://app.test"
	testSubject  = "019f4b55-c451-7122-8ef4-36b8a28c3bcf"
)

// keyServer serves a JWKS over TLS and counts how often it was asked.
type keyServer struct {
	*httptest.Server

	mu     sync.Mutex
	status int
	body   []byte
	hits   atomic.Int32
}

// newKeyServer starts an https server that serves the given keys at DefaultJWKSPath.
func newKeyServer(t *testing.T, jwks ...map[string]string) *keyServer {
	t.Helper()

	ks := &keyServer{status: http.StatusOK}
	ks.setKeys(t, jwks...)

	ks.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ks.hits.Add(1)

		if r.URL.Path != DefaultJWKSPath {
			http.NotFound(w, r)
			return
		}

		ks.mu.Lock()
		defer ks.mu.Unlock()

		w.WriteHeader(ks.status)
		_, _ = w.Write(ks.body)
	}))

	t.Cleanup(ks.Close)

	return ks
}

// setKeys replaces the key set the server hands out.
func (ks *keyServer) setKeys(t *testing.T, jwks ...map[string]string) {
	t.Helper()

	body, err := json.Marshal(map[string]any{"keys": jwks})
	if err != nil {
		t.Fatal(err)
	}

	ks.mu.Lock()
	ks.body = body
	ks.mu.Unlock()
}

// setStatus makes the server answer with this HTTP status.
func (ks *keyServer) setStatus(status int) {
	ks.mu.Lock()
	ks.status = status
	ks.mu.Unlock()
}

// config points a verifier at this server, trusting its test TLS certificate.
func (ks *keyServer) config() Config {
	return Config{
		BaseURL:    ks.URL,
		Issuer:     testIssuer,
		Audience:   testAudience,
		HTTPClient: ks.Client(),
	}
}

// newVerifier builds a verifier and fails the test on a config error.
func newVerifier(t *testing.T, cfg Config) *Verifier {
	t.Helper()

	v, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return v
}

// b64 encodes the way JWKS does: base64url, no padding.
func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// edKey makes a fresh Ed25519 key pair, the kind Better Auth signs with.
func edKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return pub, priv
}

// edJWK publishes an Ed25519 public key as a JWKS entry.
func edJWK(kid string, pub ed25519.PublicKey) map[string]string {
	return map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(pub)}
}

// rsaJWK publishes an RSA public key as a JWKS entry.
func rsaJWK(kid string, pub *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"n":   b64(pub.N.Bytes()),
		"e":   b64(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// validClaims returns claims that pass every check; tests break one at a time.
func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"sub": testSubject,
		"iss": testIssuer,
		"aud": testAudience,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

// sign makes a token; an empty kid leaves the key id out of the header.
func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()

	token := jwt.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}

	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	return signed
}

// with sets one claim, for building a broken token.
func with(claims jwt.MapClaims, key string, value any) jwt.MapClaims {
	claims[key] = value
	return claims
}

// without removes one claim, for building a broken token.
func without(claims jwt.MapClaims, key string) jwt.MapClaims {
	delete(claims, key)
	return claims
}

func TestVerify(t *testing.T) {
	edPub, edPriv := edKey(t)
	_, otherPriv := edKey(t)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	ks := newKeyServer(t, edJWK("ed", edPub), rsaJWK("rsa", &rsaPriv.PublicKey))
	v := newVerifier(t, ks.config())

	tests := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"EdDSA token", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", validClaims()), nil},
		{"RS256 token", sign(t, jwt.SigningMethodRS256, rsaPriv, "rsa", validClaims()), nil},
		{"audience in a list", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "aud", []string{"other", testAudience})), nil},
		{"wrong issuer", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "iss", "https://evil.test")), ErrInvalidToken},
		{"no issuer", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", without(validClaims(), "iss")), ErrInvalidToken},
		{"wrong audience", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "aud", "https://other-app.test")), ErrInvalidToken},
		{"no audience", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", without(validClaims(), "aud")), ErrInvalidToken},
		{"expired", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "exp", time.Now().Add(-time.Minute).Unix())), ErrInvalidToken},
		{"no expiry", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", without(validClaims(), "exp")), ErrInvalidToken},
		{"not valid yet", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "nbf", time.Now().Add(time.Hour).Unix())), ErrInvalidToken},
		{"no subject", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", without(validClaims(), "sub")), ErrNoSubject},
		{"blank subject", sign(t, jwt.SigningMethodEdDSA, edPriv, "ed", with(validClaims(), "sub", "  ")), ErrNoSubject},
		{"signed by another key under a known kid", sign(t, jwt.SigningMethodEdDSA, otherPriv, "ed", validClaims()), ErrInvalidToken},
		{"unknown kid", sign(t, jwt.SigningMethodEdDSA, otherPriv, "nope", validClaims()), ErrInvalidToken},
		{"no kid", sign(t, jwt.SigningMethodEdDSA, edPriv, "", validClaims()), ErrInvalidToken},
		{"kid of an RSA key on an EdDSA token", sign(t, jwt.SigningMethodEdDSA, edPriv, "rsa", validClaims()), ErrInvalidToken},
		{"alg none", sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "ed", validClaims()), ErrInvalidToken},
		{"HMAC with the public key as secret", sign(t, jwt.SigningMethodHS256, []byte(edPub), "ed", validClaims()), ErrInvalidToken},
		{"garbage", "not.a.token", ErrInvalidToken},
		{"empty", "", ErrInvalidToken},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := v.Verify(context.Background(), tt.token)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if claims.Subject != testSubject {
				t.Fatalf("subject = %q, want %q", claims.Subject, testSubject)
			}
		})
	}
}

// ErrInvalidToken promises to wrap every reason a token is rejected, so a caller
// that answers 401 for it must also catch a token that names nobody. The older
// check, errors.Is(err, ErrNoSubject), has to keep working too.
func TestNoSubjectIsAlsoAnInvalidToken(t *testing.T) {
	pub, priv := edKey(t)
	v := newVerifier(t, newKeyServer(t, edJWK("ed", pub)).config())

	tests := []struct {
		name   string
		claims jwt.MapClaims
	}{
		{"no subject", without(validClaims(), "sub")},
		{"blank subject", with(validClaims(), "sub", "  ")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", tt.claims))

			if !errors.Is(err, ErrNoSubject) {
				t.Fatalf("err = %v, want it to satisfy ErrNoSubject", err)
			}

			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v, want it to satisfy ErrInvalidToken too", err)
			}
		})
	}
}

// Padding around Issuer or Audience (a trailing newline from an env file, say)
// must not make every token fail: New checks the trimmed value, so it has to
// compare the trimmed value too.
func TestNewTrimsIssuerAndAudience(t *testing.T) {
	pub, priv := edKey(t)
	cfg := newKeyServer(t, edJWK("ed", pub)).config()
	cfg.Issuer = " " + testIssuer + "\n"
	cfg.Audience = "\t" + testAudience + " "

	v := newVerifier(t, cfg)

	if _, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())); err != nil {
		t.Fatalf("padded Issuer and Audience: %v", err)
	}
}

// A blank subject names nobody, but a real one is returned exactly as the auth
// server wrote it: trimming would turn it into a different id.
func TestSubjectIsReturnedAsIs(t *testing.T) {
	pub, priv := edKey(t)
	v := newVerifier(t, newKeyServer(t, edJWK("ed", pub)).config())

	got, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", with(validClaims(), "sub", " user-1 ")))
	if err != nil {
		t.Fatal(err)
	}

	if got.Subject != " user-1 " {
		t.Fatalf("Subject = %q, want it unchanged", got.Subject)
	}
}

// RFC 7519: "iss" and "aud" are strings; only a value containing ":" must be a
// URI. A plain name is as good as a URL, and the comparison is exact.
func TestIssuerAndAudienceCanBePlainNames(t *testing.T) {
	pub, priv := edKey(t)
	cfg := newKeyServer(t, edJWK("ed", pub)).config()
	cfg.Issuer = "hexbyte-auth"
	cfg.Audience = "hr-app"

	v := newVerifier(t, cfg)
	claims := with(with(validClaims(), "iss", "hexbyte-auth"), "aud", "hr-app")

	if _, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", claims)); err != nil {
		t.Fatalf("plain-name issuer and audience: %v", err)
	}

	// Exact, case-sensitive match: no folding, no guessing.
	claims = with(claims, "aud", "HR-App")
	if _, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", claims)); err == nil {
		t.Fatal("audience with different case was accepted")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	good := Config{BaseURL: "https://auth.test", Issuer: testIssuer, Audience: testAudience}

	tests := []struct {
		name   string
		change func(*Config)
	}{
		{"empty base URL", func(c *Config) { c.BaseURL = "" }},
		{"relative base URL", func(c *Config) { c.BaseURL = "auth.test" }},
		{"plain http", func(c *Config) { c.BaseURL = "http://auth.test" }},
		{"other scheme", func(c *Config) { c.BaseURL = "ftp://auth.test" }},
		{"query in base URL", func(c *Config) { c.BaseURL = "https://auth.test/?tenant=a" }},
		{"query without slash", func(c *Config) { c.BaseURL = "https://auth.test?tenant=a" }},
		{"empty query mark", func(c *Config) { c.BaseURL = "https://auth.test?" }},
		{"fragment in base URL", func(c *Config) { c.BaseURL = "https://auth.test/#top" }},
		{"no issuer", func(c *Config) { c.Issuer = " " }},
		{"no audience", func(c *Config) { c.Audience = "" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := good
			tt.change(&cfg)

			if _, err := New(context.Background(), cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// Two keys with one id: which one signs a token is a guess, so the whole set is
// refused (the previous keys stay in use) rather than letting the last one win.
func TestParseKeySetRejectsDuplicateKeyID(t *testing.T) {
	pubA, _ := edKey(t)
	pubB, _ := edKey(t)

	body, err := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("ed", pubA), edJWK("ed", pubB)}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parseKeySet(body); err == nil {
		t.Fatal("parseKeySet accepted two keys with the same kid")
	}
}

func TestConfigJWKSURL(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"default path", Config{BaseURL: "https://auth.test"}, "https://auth.test/api/auth/jwks"},
		{"trailing slash", Config{BaseURL: "https://auth.test/"}, "https://auth.test/api/auth/jwks"},
		{"custom path", Config{BaseURL: "https://auth.test", JWKSPath: "keys.json"}, "https://auth.test/keys.json"},
		{"http when allowed", Config{BaseURL: "http://localhost:3000", AllowInsecureHTTP: true}, "http://localhost:3000/api/auth/jwks"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.jwksURL()
			if err != nil {
				t.Fatal(err)
			}

			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// One caller who gives up mid-fetch must not make the fetch fail for the others
// waiting behind it: the download belongs to the verifier, not to that request.
func TestCancelledCallerDoesNotSpoilTheFetchForOthers(t *testing.T) {
	pub, priv := edKey(t)

	pubOther, _ := edKey(t)

	// Before the test arms the server it knows only "zz"; afterwards also "ed".
	oldBody, err := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("zz", pubOther)}})
	if err != nil {
		t.Fatal(err)
	}

	body, err := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("zz", pubOther), edJWK("ed", pub)}})
	if err != nil {
		t.Fatal(err)
	}

	var (
		armed   atomic.Bool
		started = make(chan struct{})
		release = make(chan struct{})
		once    sync.Once
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The first fetch (inside New) works, but the key "ed" is not in it yet.
		if !armed.Load() {
			_, _ = w.Write(oldBody)
			return
		}

		once.Do(func() { close(started) })
		<-release

		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	cfg := Config{BaseURL: srv.URL, Issuer: testIssuer, Audience: testAudience, HTTPClient: srv.Client()}
	v := newVerifier(t, cfg)

	// The one-minute rate limit stays in force, so B cannot simply fetch for itself
	// after A's fetch fails; only this first, eligible attempt is allowed.
	v.lastAttempt = time.Time{}

	armed.Store(true)

	token := sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()

	go func() { _, _ = v.Verify(ctxA, token) }()

	<-started // A is inside the download

	resultB := make(chan error, 1)

	go func() {
		_, err := v.Verify(context.Background(), token)
		resultB <- err
	}()

	time.Sleep(50 * time.Millisecond) // let B queue up behind A

	cancelA() // A leaves

	time.Sleep(50 * time.Millisecond)
	close(release)

	select {
	case err := <-resultB:
		if err != nil {
			t.Fatalf("B, who never left: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("B never got an answer")
	}
}

// A caller's own HTTP client keeps working the way they set it up, and still
// gets our protections: a time limit, and no downgrade to plain http.
func TestCustomHTTPClientKeepsItsRulesAndOurs(t *testing.T) {
	t.Run("a client with no timeout gets one", func(t *testing.T) {
		if got := httpClient(&http.Client{}).Timeout; got <= 0 {
			t.Fatalf("Timeout = %v, want a positive limit", got)
		}
	})

	t.Run("the caller's own timeout is kept", func(t *testing.T) {
		if got := httpClient(&http.Client{Timeout: 3 * time.Second}).Timeout; got != 3*time.Second {
			t.Fatalf("Timeout = %v, want 3s", got)
		}
	})

	t.Run("the caller's redirect rule still runs", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/end", http.StatusFound)
				return
			}

			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(srv.Close)

		theirs := srv.Client()
		theirs.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("no redirects here") }

		resp, err := httpClient(theirs).Get(srv.URL + "/start")
		if err == nil {
			_ = resp.Body.Close()

			t.Fatal("redirect was followed although the caller's client forbids it")
		}

		if !strings.Contains(err.Error(), "no redirects here") {
			t.Fatalf("err = %v, want the caller's own error", err)
		}
	})

	t.Run("our downgrade guard still applies", func(t *testing.T) {
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
		t.Cleanup(plain.Close)

		secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))
		t.Cleanup(secure.Close)

		// The caller's rule says "follow everything"; ours must still say no.
		theirs := secure.Client()
		theirs.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }

		resp, err := httpClient(theirs).Get(secure.URL)
		if err == nil {
			_ = resp.Body.Close()

			t.Fatal("https to http redirect was followed")
		}
	})
}

// A password inside BaseURL ("http://user:secret@host") must never reach the logs.
func TestLogsDoNotLeakBaseURLPassword(t *testing.T) {
	var buf bytes.Buffer

	old := slog.Default()

	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	// Port 1 refuses the connection at once, so New logs the plain-http warning
	// and then the failed fetch, and finally gives up.
	fastStartup(t, 100*time.Millisecond, 20*time.Millisecond)

	_, err := New(context.Background(), Config{
		BaseURL:           "http://user:hunter2@127.0.0.1:1",
		AllowInsecureHTTP: true,
		Issuer:            testIssuer,
		Audience:          testAudience,
	})
	if !errors.Is(err, ErrKeysNotLoaded) {
		t.Fatalf("err = %v, want ErrKeysNotLoaded", err)
	}

	// The returned error ends up in the caller's logs too.
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("the password is in the error: %v", err)
	}

	logged := buf.String()

	if !strings.Contains(logged, "plain http") || !strings.Contains(logged, "loading verification keys failed") {
		t.Fatalf("expected both warnings in the log, got:\n%s", logged)
	}

	if strings.Contains(logged, "hunter2") {
		t.Fatalf("the password reached the log:\n%s", logged)
	}
}

// fastStartup shrinks the startup wait so a test does not take 30 seconds.
func fastStartup(t *testing.T, timeout, backoff time.Duration) {
	t.Helper()

	oldTimeout, oldBackoff := startupTimeout, startupBackoff
	startupTimeout, startupBackoff = timeout, backoff

	t.Cleanup(func() { startupTimeout, startupBackoff = oldTimeout, oldBackoff })
}

// A service that cannot load its keys must not start and then answer 503 to
// everybody: New waits for the auth server a while, then fails.
func TestNewRetriesUntilTheAuthServerAnswers(t *testing.T) {
	fastStartup(t, 5*time.Second, 20*time.Millisecond)

	pub, priv := edKey(t)
	ks := newKeyServer(t, edJWK("ed", pub))
	ks.setStatus(http.StatusInternalServerError)

	go func() {
		time.Sleep(100 * time.Millisecond)
		ks.setStatus(http.StatusOK)
	}()

	v := newVerifier(t, ks.config())

	if ks.hits.Load() < 2 {
		t.Fatalf("auth server was asked %d times, want a retry", ks.hits.Load())
	}

	if _, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())); err != nil {
		t.Fatalf("after the auth server came up: %v", err)
	}
}

func TestNewFailsWhenKeysNeverLoad(t *testing.T) {
	fastStartup(t, 150*time.Millisecond, 20*time.Millisecond)

	pub, _ := edKey(t)
	ks := newKeyServer(t, edJWK("ed", pub))
	ks.setStatus(http.StatusInternalServerError)

	v, err := New(context.Background(), ks.config())
	if !errors.Is(err, ErrKeysNotLoaded) {
		t.Fatalf("err = %v, want ErrKeysNotLoaded", err)
	}

	if v != nil {
		t.Fatal("New returned a verifier although no key was loaded")
	}

	if errors.Is(err, ErrInvalidConfig) {
		t.Fatal("an unreachable server is not a config error")
	}
}

func TestNewStopsWhenItsContextIsCancelled(t *testing.T) {
	fastStartup(t, time.Minute, 20*time.Millisecond)

	pub, _ := edKey(t)
	ks := newKeyServer(t, edJWK("ed", pub))
	ks.setStatus(http.StatusInternalServerError)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()

	if _, err := New(ctx, ks.config()); !errors.Is(err, ErrKeysNotLoaded) {
		t.Fatalf("err = %v, want ErrKeysNotLoaded", err)
	}

	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("New kept waiting for %v after its context was cancelled", took)
	}
}

func TestRotatedKeyIsFetched(t *testing.T) {
	oldPub, _ := edKey(t)
	newPub, newPriv := edKey(t)

	ks := newKeyServer(t, edJWK("old", oldPub))
	v := newVerifier(t, ks.config())
	v.refreshInterval = 0

	ks.setKeys(t, edJWK("old", oldPub), edJWK("new", newPub))

	token := sign(t, jwt.SigningMethodEdDSA, newPriv, "new", validClaims())
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("token signed with the rotated key: %v", err)
	}
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	pub, _ := edKey(t)
	_, strangerPriv := edKey(t)

	ks := newKeyServer(t, edJWK("ed", pub))
	v := newVerifier(t, ks.config())

	afterStartup := ks.hits.Load()

	for range 20 {
		token := sign(t, jwt.SigningMethodEdDSA, strangerPriv, "made-up", validClaims())
		if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v, want ErrInvalidToken", err)
		}
	}

	if extra := ks.hits.Load() - afterStartup; extra != 0 {
		t.Fatalf("made-up key ids caused %d fetches within the refresh interval, want 0", extra)
	}
}

func TestBadKeySetKeepsCachedKeys(t *testing.T) {
	pub, priv := edKey(t)
	x25519 := map[string]string{"kty": "OKP", "crv": "X25519", "kid": "dh", "x": b64(make([]byte, 32))}

	tests := []struct {
		name   string
		update func(*keyServer)
	}{
		{"empty set", func(ks *keyServer) { ks.setKeys(t) }},
		{"only unusable keys", func(ks *keyServer) { ks.setKeys(t, x25519) }},
		{"server error", func(ks *keyServer) { ks.setStatus(http.StatusBadGateway) }},
		{"oversized response", func(ks *keyServer) {
			ks.mu.Lock()
			ks.body = []byte(`{"keys":[],"pad":"` + strings.Repeat("a", maxJWKSResponseBytes) + `"}`)
			ks.mu.Unlock()
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := newKeyServer(t, edJWK("ed", pub))
			v := newVerifier(t, ks.config())
			v.refreshInterval = 0

			tt.update(ks)
			v.refresh(context.Background())

			token := sign(t, jwt.SigningMethodEdDSA, priv, "ed", validClaims())
			if _, err := v.Verify(context.Background(), token); err != nil {
				t.Fatalf("cached key was dropped: %v", err)
			}
		})
	}
}

func TestParseKeySetRejectsX25519(t *testing.T) {
	body := []byte(`{"keys":[{"kty":"OKP","crv":"X25519","kid":"dh","x":"` + b64(make([]byte, 32)) + `"}]}`)

	if _, err := parseKeySet(body); err == nil {
		t.Fatal("an X25519 key was accepted as a signing key")
	}
}

func TestRedirectToPlainHTTPIsRefused(t *testing.T) {
	pub, _ := edKey(t)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, _ := json.Marshal(map[string]any{"keys": []map[string]string{edJWK("ed", pub)}})
		_, _ = w.Write(body)
	}))
	t.Cleanup(plain.Close)

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+DefaultJWKSPath, http.StatusFound)
	}))
	t.Cleanup(secure.Close)

	fastStartup(t, 100*time.Millisecond, 20*time.Millisecond)

	_, err := New(context.Background(), Config{
		BaseURL:    secure.URL,
		Issuer:     testIssuer,
		Audience:   testAudience,
		HTTPClient: secure.Client(),
	})
	if !errors.Is(err, ErrKeysNotLoaded) {
		t.Fatalf("err = %v, want ErrKeysNotLoaded (keys from a downgraded redirect must not be used)", err)
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
		ok     bool
	}{
		{"Bearer abc.def.ghi", "abc.def.ghi", true},
		{"Bearer   abc  ", "abc", true},
		{"Bearer ", "", false},
		{"bearer abc", "abc", true},
		{"BEARER abc", "abc", true},
		{"Bearerabc", "", false},
		{"Bearer", "", false},
		{"Basic abc", "", false},
		{"Basic dXNlcjpwYXNz", "", false},
		{"", "", false},
	}

	for _, tt := range tests {
		got, ok := BearerToken(tt.header)
		if got != tt.want || ok != tt.ok {
			t.Errorf("BearerToken(%q) = %q, %v; want %q, %v", tt.header, got, ok, tt.want, tt.ok)
		}
	}
}

func TestVerifyReadsEmailClaims(t *testing.T) {
	pub, priv := edKey(t)
	v := newVerifier(t, newKeyServer(t, edJWK("ed", pub)).config())

	nested := func(email string, verified bool) jwt.MapClaims {
		return with(validClaims(), "user", map[string]any{"id": "u1", "email": email, "emailVerified": verified})
	}

	tests := []struct {
		name         string
		claims       jwt.MapClaims
		wantEmail    string
		wantVerified bool
	}{
		{"no email in token", validClaims(), "", false},
		{"Better Auth nested, verified", nested("a@example.com", true), "a@example.com", true},
		{"Better Auth nested, unverified", nested("a@example.com", false), "a@example.com", false},
		{"standard OIDC claims", with(with(validClaims(), "email", "b@example.com"), "email_verified", true), "b@example.com", true},
		{"top level beats nested", with(with(nested("old@example.com", true), "email", "new@example.com"), "email_verified", false), "new@example.com", false},
		{"verified flag without an email", nested("", true), "", false},
		{"padding trimmed", nested("  a@example.com ", true), "a@example.com", true},
		{"blank top-level email is no email", with(with(validClaims(), "email", "   "), "email_verified", true), "", false},
		{"blank top-level email falls through to nested", with(with(nested("a@example.com", true), "email", "   "), "email_verified", false), "a@example.com", true},
		{"nested address keeps its own verified flag", with(with(nested("a@example.com", false), "email", "   "), "email_verified", true), "a@example.com", false},
		{"blank nested email is no email", nested("   ", true), "", false},
		{"Better Auth default: top-level camelCase, verified", with(with(validClaims(), "email", "a@example.com"), "emailVerified", true), "a@example.com", true},
		{"Better Auth default: top-level camelCase, unverified", with(with(validClaims(), "email", "a@example.com"), "emailVerified", false), "a@example.com", false},
		{"both spellings agree", with(with(with(validClaims(), "email", "a@example.com"), "email_verified", true), "emailVerified", true), "a@example.com", true},
		{"spellings disagree, snake_case says no", with(with(with(validClaims(), "email", "a@example.com"), "email_verified", false), "emailVerified", true), "a@example.com", false},
		{"spellings disagree, camelCase says no", with(with(with(validClaims(), "email", "a@example.com"), "email_verified", true), "emailVerified", false), "a@example.com", false},
		{"flag of the wrong type is not verified", with(with(with(validClaims(), "email", "a@example.com"), "email_verified", "true"), "emailVerified", true), "a@example.com", false},
		{"wrong types are ignored", with(with(validClaims(), "email", 5), "user", "not-an-object"), "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", tt.claims))
			if err != nil {
				t.Fatal(err)
			}

			if got.Email != tt.wantEmail || got.EmailVerified != tt.wantVerified {
				t.Fatalf("email=%q verified=%v, want %q %v", got.Email, got.EmailVerified, tt.wantEmail, tt.wantVerified)
			}
		})
	}
}
