// Package authkit verifies access tokens issued by a Better Auth server, or any
// issuer that publishes its public keys as a JWKS, and returns who they name.
//
// Verification is local: the key set is fetched once and cached, so no network
// call is made per request. It is fetched again only when a token names a key id
// the cache does not hold, at most once per refresh interval.
package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pilinux/unjwks"
)

// DefaultJWKSPath is where Better Auth's JWT plugin publishes its key set.
const DefaultJWKSPath = "/api/auth/jwks"

const (
	// Real key sets are a few kilobytes; anything larger is broken or hostile.
	maxJWKSResponseBytes = 1 << 20

	// Bounds how often a token naming an unknown key id can make us refetch, so
	// tokens with made-up key ids cannot turn into a flood against the auth server.
	defaultRefreshInterval = time.Minute

	defaultHTTPTimeout = 10 * time.Second
)

// allowedAlgs pins verification to asymmetric algorithms. Without the pin a token
// could claim "none", or claim HMAC and be checked against the public key as if
// it were a shared secret.
var allowedAlgs = []string{
	"EdDSA",
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
}

var (
	// ErrKeysNotLoaded means no key set has been fetched yet. It is an outage on
	// our side, not a bad token: callers should answer 503, not 401.
	ErrKeysNotLoaded = errors.New("authkit: verification keys are not loaded")

	// ErrInvalidToken wraps every reason a token is rejected.
	ErrInvalidToken = errors.New("authkit: invalid token")

	// ErrNoSubject means the token verified but names nobody.
	ErrNoSubject = errors.New("authkit: token has no subject")

	// ErrInvalidConfig is returned by New for a configuration it refuses to run with.
	ErrInvalidConfig = errors.New("authkit: invalid config")
)

// Config describes the auth server to trust.
type Config struct {
	// BaseURL is the auth server's root, e.g. https://auth.example.com.
	BaseURL string

	// JWKSPath is appended to BaseURL. Defaults to DefaultJWKSPath.
	JWKSPath string

	// Issuer must equal the token's "iss" claim exactly. Better Auth sets it to
	// its BETTER_AUTH_SERVER_URL.
	Issuer string

	// Audience must appear in the token's "aud" claim. Better Auth sets it to
	// its CLIENT_URL.
	Audience string

	// AllowInsecureHTTP permits a plain-http BaseURL. For local development only:
	// over http anyone on the path can hand us their own keys.
	AllowInsecureHTTP bool

	// HTTPClient fetches the key set. Optional; its redirect policy is replaced so
	// a fetch can never be downgraded from https to http.
	HTTPClient *http.Client
}

// Claims is what a verified token tells us about the caller.
type Claims struct {
	// Subject is the auth server's user id ("sub").
	Subject string

	// Email is the caller's email address, or "" when the token carries none.
	// Tokens only carry it if the auth server puts it in the payload.
	Email string

	// EmailVerified is true only when the token says the address was verified.
	// Never treat Email as proof of ownership without it.
	EmailVerified bool
}

// Verifier checks tokens against the auth server's cached public keys.
type Verifier struct {
	jwksURL         string
	issuer          string
	audience        string
	client          *http.Client
	refreshInterval time.Duration

	mu   sync.RWMutex
	keys map[string]any

	// refreshMu makes concurrent refreshes wait for the one in flight instead of
	// each fetching.
	refreshMu   sync.Mutex
	lastAttempt time.Time
}

// New validates cfg and fetches the key set once.
//
// A failed first fetch does not stop the service from starting: it is logged,
// tokens are refused with ErrKeysNotLoaded, and the fetch is retried on demand.
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	// Work out where the keys live; this also refuses plain http.
	jwksURL, err := cfg.jwksURL()
	if err != nil {
		return nil, err
	}

	// Issuer and audience are required on purpose: a service that forgot them
	// would accept tokens from any issuer, or meant for any app.
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, fmt.Errorf("%w: Issuer is required", ErrInvalidConfig)
	}

	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, fmt.Errorf("%w: Audience is required", ErrInvalidConfig)
	}

	// Start with an empty key cache; refresh fills it.
	v := &Verifier{
		jwksURL:         jwksURL,
		issuer:          cfg.Issuer,
		audience:        cfg.Audience,
		client:          httpClient(cfg.HTTPClient),
		refreshInterval: defaultRefreshInterval,
		keys:            make(map[string]any),
	}

	// First fetch. If it fails, refresh logs it and the cache stays empty;
	// Verify will try again on demand.
	v.refresh(ctx)

	return v, nil
}

// jwksURL joins BaseURL and JWKSPath into the full address of the key set.
func (cfg Config) jwksURL() (string, error) {
	// "auth.test" (no scheme) parses without error but has no host, so check it.
	base, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(cfg.BaseURL), "/"))
	if err != nil || base.Host == "" {
		return "", fmt.Errorf("%w: BaseURL %q is not an absolute URL", ErrInvalidConfig, cfg.BaseURL)
	}

	// The keys decide which tokens we trust, so they must arrive over https.
	switch {
	case base.Scheme == "https":
	case base.Scheme == "http" && cfg.AllowInsecureHTTP:
		slog.Warn("authkit: fetching verification keys over plain http", "base_url", base.String())
	default:
		return "", fmt.Errorf("%w: BaseURL must be https (got %q)", ErrInvalidConfig, base.Scheme)
	}

	// No path given means Better Auth's default.
	path := cfg.JWKSPath
	if path == "" {
		path = DefaultJWKSPath
	}

	// Accept the path with or without a leading slash.
	return base.String() + "/" + strings.TrimPrefix(path, "/"), nil
}

// httpClient returns the client used to fetch keys, with the redirect guard set.
func httpClient(c *http.Client) *http.Client {
	client := &http.Client{Timeout: defaultHTTPTimeout}

	// Copy the caller's client instead of changing it: they may use it elsewhere.
	if c != nil {
		clone := *c
		client = &clone
	}

	// Always ours, even on a caller's client, so the https guarantee holds.
	client.CheckRedirect = refuseDowngrade

	return client
}

// refuseDowngrade follows redirects, but never from https onto plain http: that
// would hand the keys every token is trusted against to anyone on the path.
func refuseDowngrade(req *http.Request, via []*http.Request) error {
	// Same limit as Go's default client, so a redirect loop ends.
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}

	// via[0] is the first request we made; req is where we're being sent next.
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
	}

	return nil
}

// Verify checks the token's signature, algorithm, expiry, issuer and audience,
// and returns its claims. It fails closed: any doubt is an error.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	// Remember why a key lookup failed, so "keys not loaded" (our outage) is not
	// reported as "invalid token" (their problem).
	var keyErr error

	// jwt.Parse checks the algorithm first, then calls this function to get the
	// key, then checks the signature and the claims we ask for below.
	parsed, err := jwt.Parse(token, func(t *jwt.Token) (any, error) {
		// "kid" (key id) says which of the server's keys signed this token.
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("token header has no kid")
		}

		key, err := v.key(ctx, kid)
		if err != nil {
			keyErr = err
		}

		return key, err
	},
		jwt.WithValidMethods(allowedAlgs), // only asymmetric algorithms
		jwt.WithExpirationRequired(),      // a token without "exp" never expires; refuse it
		jwt.WithIssuer(v.issuer),          // "iss" must be our auth server
		jwt.WithAudience(v.audience),      // "aud" must name our app
	)

	if errors.Is(keyErr, ErrKeysNotLoaded) {
		return Claims{}, ErrKeysNotLoaded
	}

	// Checking Valid as well keeps this fail-closed even if the library ever
	// returned an invalid token without an error.
	if err != nil || parsed == nil || !parsed.Valid {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	// "sub" is the user's id on the auth server: the whole point of the token.
	sub, err := parsed.Claims.GetSubject()
	if err != nil || strings.TrimSpace(sub) == "" {
		return Claims{}, ErrNoSubject
	}

	claims := Claims{Subject: sub}

	if mapClaims, ok := parsed.Claims.(jwt.MapClaims); ok {
		claims.Email, claims.EmailVerified = emailFrom(mapClaims)
	}

	return claims, nil
}

// emailFrom reads the email and its verified flag. It accepts the standard OIDC
// claims ("email", "email_verified") and Better Auth's JWT payload, which nests
// them in a "user" object ("email", "emailVerified"). Top level wins.
func emailFrom(c jwt.MapClaims) (email string, verified bool) {
	if email, _ = c["email"].(string); email != "" {
		verified, _ = c["email_verified"].(bool)
		return strings.TrimSpace(email), verified
	}

	user, ok := c["user"].(map[string]any)
	if !ok {
		return "", false
	}

	email, _ = user["email"].(string)
	verified, _ = user["emailVerified"].(bool)

	return strings.TrimSpace(email), verified && email != ""
}

// key finds the public key for kid, refetching the key set once if it is unknown.
func (v *Verifier) key(ctx context.Context, kid string) (any, error) {
	// Normal case: the key is already cached, no network call.
	if key, ok := v.lookup(kid); ok {
		return key, nil
	}

	// Unknown kid: maybe the server rotated its keys, or never loaded. Refetch
	// (rate-limited inside refresh) and look again.
	v.refresh(ctx)

	if key, ok := v.lookup(kid); ok {
		return key, nil
	}

	// Still nothing at all cached means the auth server can't be reached.
	if v.keyCount() == 0 {
		return nil, ErrKeysNotLoaded
	}

	return nil, fmt.Errorf("unknown key id %q", kid)
}

// lookup reads one key from the cache. Read lock: many requests may read at once.
func (v *Verifier) lookup(kid string) (any, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	key, ok := v.keys[kid]

	return key, ok
}

// keyCount reports how many keys are cached.
func (v *Verifier) keyCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return len(v.keys)
}

// refresh fetches the key set unless an attempt was made within the refresh
// interval. Failures are logged and leave the cached keys in place.
func (v *Verifier) refresh(ctx context.Context) {
	// One refresh at a time; others wait here, then see the fresh attempt time
	// below and return without fetching again.
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	// Tried recently (whether it worked or not)? Don't ask the server again yet.
	if !v.lastAttempt.IsZero() && time.Since(v.lastAttempt) < v.refreshInterval {
		return
	}

	// Record the attempt before fetching, so a failure is rate-limited too.
	v.lastAttempt = time.Now()

	// On failure keep whatever keys we had: old keys beat no keys.
	keys, err := v.fetch(ctx)
	if err != nil {
		slog.WarnContext(ctx, "authkit: fetching verification keys failed", "url", v.jwksURL, "err", err)
		return
	}

	// Swap the whole map at once, under the write lock.
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()

	slog.DebugContext(ctx, "authkit: verification keys loaded", "count", len(keys))
}

// fetch downloads and parses the key set. It does not touch the cache.
func (v *Verifier) fetch(ctx context.Context) (map[string]any, error) {
	// The request carries ctx, so a cancelled caller stops the download.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	// Keep a little of an error body for the log, never all of it.
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

		return nil, fmt.Errorf("endpoint returned %d: %s", resp.StatusCode, body)
	}

	// Read one byte past the cap, so an oversized response is detected rather
	// than silently truncated into invalid JSON.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxJWKSResponseBytes)
	}

	return parseKeySet(body)
}

// parseKeySet turns JWKS JSON into a map of key id → public key.
func parseKeySet(body []byte) (map[string]any, error) {
	var set unjwks.JWKS
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}

	keys := make(map[string]any, len(set.Keys))

	for _, jwk := range set.Keys {
		// Tokens find their key by id, so a key without one can never be used.
		if jwk.Kid == "" {
			continue
		}

		// One bad key shouldn't throw away the good ones; skip it and log.
		pub, err := parseJWK(jwk)
		if err != nil {
			slog.Warn("authkit: skipping unusable key", "kid", jwk.Kid, "err", err)
			continue
		}

		keys[jwk.Kid] = pub
	}

	// An empty set would reject every token; keep the old keys instead.
	if len(keys) == 0 {
		return nil, errors.New("key set has no usable keys")
	}

	return keys, nil
}

// parseJWK turns one JSON key into a Go public key, by key type ("kty").
func parseJWK(jwk unjwks.JWK) (any, error) {
	switch jwk.Kty {
	case "OKP":
		// OKP also covers X25519, a key-exchange key that unjwks would accept.
		if jwk.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", jwk.Crv)
		}

		return unjwks.ParseEd25519PublicKey(jwk)
	case "RSA":
		return unjwks.ParseRSAPublicKey(jwk)
	case "EC":
		return unjwks.ParseECDSAPublicKey(jwk)
	default:
		return nil, fmt.Errorf("unsupported key type %q", jwk.Kty)
	}
}

// BearerToken extracts the token from an "Authorization: Bearer <token>" header.
func BearerToken(header string) (string, bool) {
	// The scheme is matched exactly ("Bearer "), so "Basic ..." or a bare token
	// is refused rather than guessed at.
	token, found := strings.CutPrefix(header, "Bearer ")
	token = strings.TrimSpace(token)

	if !found || token == "" {
		return "", false
	}

	return token, true
}
