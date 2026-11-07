// Package authkit verifies access tokens issued by a Better Auth server, or any
// issuer that publishes its public keys as a JWKS, and returns who they name.
//
// Verification is local: the key set is loaded once and cached, so no network
// call is made per request. It is loaded again only when a token names a key id
// the cache does not hold, at most once per refresh interval.
//
// The key set comes from the auth server over https (Config.BaseURL) or from a
// JWKS file on disk (Config.JWKSFile), whichever suits where the service runs.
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
	"os"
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

	// Reading a local file is cheap and cannot flood anyone, so a rotated file is
	// picked up sooner than a rotated remote key set.
	defaultFileRefreshInterval = 5 * time.Second

	defaultHTTPTimeout = 10 * time.Second

	// The wait between startup attempts doubles up to this.
	maxStartupBackoff = 5 * time.Second
)

// How long New keeps trying to load the keys before it gives up, and how long it
// waits after the first failed attempt. Variables, not constants, so tests can
// shrink them.
var (
	startupTimeout = 30 * time.Second
	startupBackoff = 500 * time.Millisecond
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
	// ErrKeysNotLoaded means no key set could be fetched. New returns it (wrapped)
	// when the auth server stays unreachable for 30 seconds, so a service that
	// cannot check tokens does not start. It is an outage on our side, not a bad
	// token: a custom verifier that returns it should be answered with 503, not 401.
	ErrKeysNotLoaded = errors.New("authkit: verification keys are not loaded")

	// ErrInvalidToken wraps every reason a token is rejected.
	ErrInvalidToken = errors.New("authkit: invalid token")

	// ErrNoSubject means the token verified but names nobody. Verify returns it
	// wrapped in ErrInvalidToken, so both errors.Is checks work.
	ErrNoSubject = errors.New("authkit: token has no subject")

	// ErrInvalidConfig is returned by New for a configuration it refuses to run with.
	ErrInvalidConfig = errors.New("authkit: invalid config")
)

// Config describes the auth server to trust.
type Config struct {
	// BaseURL is the auth server's root, e.g. https://auth.example.com. Set it
	// or JWKSFile, not both.
	BaseURL string

	// JWKSPath is appended to BaseURL. Defaults to DefaultJWKSPath.
	JWKSPath string

	// JWKSFile is the path of a JWKS JSON file on disk: the same JSON the auth
	// server serves at JWKSPath. When set, no network call is ever made, so
	// BaseURL, JWKSPath, AllowInsecureHTTP and HTTPClient must all be left unset:
	// New returns ErrInvalidConfig rather than silently ignoring them.
	//
	// The file must be readable when New runs, or New fails. To rotate keys,
	// replace the file: it is read again when a token names an unknown key id.
	// Protect it like configuration: whoever can write it decides which tokens
	// are trusted.
	JWKSFile string

	// Issuer must equal the token's "iss" claim exactly (spaces around the value
	// you give here are removed first). It is a plain string: a URL or just a
	// name, whatever the auth server writes. No URL check is made. Better Auth sets "iss" to
	// its own baseURL unless the server sets jwt.issuer. Copy it from a real token.
	Issuer string

	// Audience must appear in the token's "aud" claim. Like Issuer, it can be a
	// URL or just a name, compared exactly. Better Auth sets "aud" to
	// its own baseURL (not your app's URL) unless the server sets jwt.audience.
	// Copy it from a real token.
	Audience string

	// AllowInsecureHTTP permits a plain-http BaseURL. For local development only:
	// over http anyone on the path can hand us their own keys.
	AllowInsecureHTTP bool

	// HTTPClient fetches the key set. Optional. Your client is copied, not changed.
	// A client with no Timeout gets a 10 s one, and a redirect from https to http
	// is always refused, before your own CheckRedirect (if any) is asked.
	HTTPClient *http.Client
}

// Claims is what a verified token tells us about the caller.
type Claims struct {
	// Subject is the auth server's user id ("sub"), exactly as the token has it.
	// A token whose "sub" is missing or only spaces is refused (ErrNoSubject).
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
	jwksFile        string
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

// New validates cfg and loads the key set once.
//
// With BaseURL, New asks the auth server for its keys and, if that fails, tries
// again for up to 30 seconds (the auth server may be starting at the same time).
// If no key set has arrived by then, New returns an error satisfying
// errors.Is(err, ErrKeysNotLoaded): a service that cannot check a single token
// should not start. With JWKSFile, a file that cannot be read or holds no usable
// key is a configuration mistake, so New returns ErrInvalidConfig.
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	// Keys come from a file or from the auth server, never both: nobody should
	// have to guess which one wins.
	file := strings.TrimSpace(cfg.JWKSFile)
	if file != "" && strings.TrimSpace(cfg.BaseURL) != "" {
		return nil, fmt.Errorf("%w: set BaseURL or JWKSFile, not both", ErrInvalidConfig)
	}

	// These only steer a download. Next to a file they would do nothing, and the
	// caller would not find out; say so instead.
	if file != "" && (cfg.JWKSPath != "" || cfg.AllowInsecureHTTP || cfg.HTTPClient != nil) {
		return nil, fmt.Errorf("%w: JWKSPath, AllowInsecureHTTP and HTTPClient do not apply to JWKSFile", ErrInvalidConfig)
	}

	// Work out where the keys live; for the network this also refuses plain http.
	var jwksURL string

	if file == "" {
		var err error

		jwksURL, err = cfg.jwksURL()
		if err != nil {
			return nil, err
		}
	}

	// Issuer and audience are required on purpose: a service that forgot them
	// would accept tokens from any issuer, or meant for any app.
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, fmt.Errorf("%w: Issuer is required", ErrInvalidConfig)
	}

	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, fmt.Errorf("%w: Audience is required", ErrInvalidConfig)
	}

	// Start with an empty key cache; loading fills it.
	v := &Verifier{
		jwksURL:         jwksURL,
		jwksFile:        file,
		issuer:          strings.TrimSpace(cfg.Issuer),
		audience:        strings.TrimSpace(cfg.Audience),
		client:          httpClient(cfg.HTTPClient),
		refreshInterval: defaultRefreshInterval,
		keys:            make(map[string]any),
	}

	// A key file is configuration, not a server that can have a bad day: if it
	// is unusable now, say so at startup instead of answering 503 later.
	if file != "" {
		keys, err := v.readFile()
		if err != nil {
			return nil, fmt.Errorf("%w: JWKSFile %q: %w", ErrInvalidConfig, file, err)
		}

		v.keys = keys
		v.lastAttempt = time.Now()
		v.refreshInterval = defaultFileRefreshInterval

		return v, nil
	}

	if err := v.loadAtStart(ctx); err != nil {
		return nil, err
	}

	return v, nil
}

// jwksURL joins BaseURL and JWKSPath into the full address of the key set.
func (cfg Config) jwksURL() (string, error) {
	// "auth.test" (no scheme) parses without error but has no host, so check it.
	base, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(cfg.BaseURL), "/"))
	if err != nil || base.Host == "" {
		return "", fmt.Errorf("%w: BaseURL %q is not an absolute URL", ErrInvalidConfig, cfg.BaseURL)
	}

	// The path is added to the end of BaseURL, so a "?" or "#" would swallow it
	// (https://host/?a=b/api/auth/jwks). Refuse instead of guessing. The check is
	// on the text, because a bare "?" or "#" leaves no trace in the parsed URL.
	if strings.ContainsAny(cfg.BaseURL, "?#") {
		return "", fmt.Errorf("%w: BaseURL %q must not have a query or fragment", ErrInvalidConfig, cfg.BaseURL)
	}

	// The keys decide which tokens we trust, so they must arrive over https.
	switch {
	case base.Scheme == "https":
	case base.Scheme == "http" && cfg.AllowInsecureHTTP:
		slog.Warn("authkit: fetching verification keys over plain http", "base_url", base.Redacted())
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

// httpClient returns the client used to fetch keys. It keeps the caller's client
// as configured, except that it always has a time limit and always refuses a
// redirect from https to http.
func httpClient(c *http.Client) *http.Client {
	client := &http.Client{Timeout: defaultHTTPTimeout}

	// Copy the caller's client instead of changing it: they may use it elsewhere.
	if c != nil {
		clone := *c
		client = &clone
	}

	// A client with no time limit would let a server that never answers hold the
	// refresh lock (and every request behind it) for as long as it likes.
	if client.Timeout <= 0 {
		client.Timeout = defaultHTTPTimeout
	}

	// Our guard goes first and cannot be switched off, so the https guarantee
	// holds. The caller's own redirect rule, if any, runs after it.
	theirs := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := refuseDowngrade(req, via); err != nil {
			return err
		}

		if theirs != nil {
			return theirs(req, via)
		}

		return nil
	}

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
		if err == nil {
			err = errors.New("token is not valid")
		}

		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	// "sub" is the user's id on the auth server: the whole point of the token.
	// Spaces only names nobody, so refuse it; but a real id is returned as written,
	// because trimming it would give a different id.
	sub, err := parsed.Claims.GetSubject()
	if err != nil || strings.TrimSpace(sub) == "" {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, ErrNoSubject)
	}

	claims := Claims{Subject: sub}

	if mapClaims, ok := parsed.Claims.(jwt.MapClaims); ok {
		claims.Email, claims.EmailVerified = emailFrom(mapClaims)
	}

	return claims, nil
}

// emailFrom reads the email and its verified flag from the token's payload.
//
// At the top level it accepts the standard OIDC claims ("email",
// "email_verified") and Better Auth's default payload, which is its user object
// spread at the top level ("email", "emailVerified"). If the server nests the
// user under "user" instead (a custom payload), that is read as a fallback. Top
// level wins.
//
// Two rules keep the answer honest: an address that is blank after trimming is
// no address, so it is never "verified"; and the verified flag is read from the
// same place as the address it describes, never borrowed from the other one.
func emailFrom(c jwt.MapClaims) (email string, verified bool) {
	if email = trimmedString(c["email"]); email != "" {
		return email, verifiedFlag(c, "email_verified", "emailVerified")
	}

	// No usable top-level address: look in the nested "user" object.
	user, ok := c["user"].(map[string]any)
	if !ok {
		return "", false
	}

	if email = trimmedString(user["email"]); email == "" {
		return "", false
	}

	return email, verifiedFlag(user, "emailVerified")
}

// verifiedFlag reads an email-verified flag that may be spelled several ways. It
// fails closed: the answer is true only if at least one spelling is present and
// every spelling that is present is the boolean true. A token that disagrees with
// itself, or holds a flag that is not a boolean, is not verified.
func verifiedFlag(claims map[string]any, names ...string) bool {
	verified := false

	for _, name := range names {
		raw, present := claims[name]
		if !present {
			continue
		}

		flag, ok := raw.(bool)
		if !ok || !flag {
			return false
		}

		verified = true
	}

	return verified
}

// trimmedString returns v without surrounding spaces, or "" when v is not a string.
func trimmedString(v any) string {
	s, _ := v.(string)

	return strings.TrimSpace(s)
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

// loadAtStart fetches the first key set, retrying with a growing pause until
// startupTimeout (or the caller's ctx) runs out. Unlike refresh it is not rate
// limited: nothing is cached yet, and New is the only caller.
func (v *Verifier) loadAtStart(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	pause := startupBackoff

	for {
		fetchCtx, cancelFetch := context.WithTimeout(ctx, defaultHTTPTimeout)
		keys, err := v.fetch(fetchCtx)

		cancelFetch()

		if err == nil {
			v.mu.Lock()
			v.keys = keys
			v.mu.Unlock()

			// Counts as the first attempt for the rate limit in refresh.
			v.refreshMu.Lock()
			v.lastAttempt = time.Now()
			v.refreshMu.Unlock()

			slog.DebugContext(ctx, "authkit: verification keys loaded", "count", len(keys))

			return nil
		}

		slog.WarnContext(ctx, "authkit: loading verification keys failed", "source", v.source(), "err", err)

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: no key set from %s: %w", ErrKeysNotLoaded, v.source(), err)
		case <-time.After(pause):
		}

		pause = min(pause*2, maxStartupBackoff)
	}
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

	// The download serves every request waiting behind this one, so it must not
	// die because this caller left. Keep the caller's values (logging) but not its
	// cancellation, and give the download its own time limit instead.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultHTTPTimeout)
	defer cancel()

	// On failure keep whatever keys we had: old keys beat no keys.
	keys, err := v.fetch(fetchCtx)
	if err != nil {
		slog.WarnContext(ctx, "authkit: loading verification keys failed", "source", v.source(), "err", err)
		return
	}

	// Swap the whole map at once, under the write lock.
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()

	slog.DebugContext(ctx, "authkit: verification keys loaded", "count", len(keys))
}

// source says where the keys come from, for log lines.
func (v *Verifier) source() string {
	if v.jwksFile != "" {
		return v.jwksFile
	}

	// The address may carry "user:password@"; a log line must never show it.
	u, err := url.Parse(v.jwksURL)
	if err != nil {
		return "(unreadable key URL)"
	}

	return u.Redacted()
}

// readFile loads and parses the key set from JWKSFile, with the same size cap
// as a download.
func (v *Verifier) readFile() (map[string]any, error) {
	f, err := os.Open(v.jwksFile)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	defer func() { _ = f.Close() }()

	// One byte past the cap, so an oversized file is detected, not truncated.
	body, err := io.ReadAll(io.LimitReader(f, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxJWKSResponseBytes)
	}

	return parseKeySet(body)
}

// fetch loads and parses the key set, from the file or the auth server. It does
// not touch the cache.
func (v *Verifier) fetch(ctx context.Context) (map[string]any, error) {
	if v.jwksFile != "" {
		return v.readFile()
	}

	// The request carries ctx; refresh gives it a time limit but no caller's cancellation.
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
	seen := make(map[string]bool, len(set.Keys))

	for _, jwk := range set.Keys {
		// Tokens find their key by id, so a key without one can never be used.
		if jwk.Kid == "" {
			continue
		}

		// Two keys with one id: we cannot know which one signs. Refuse the whole
		// set (the caller keeps its old keys) instead of letting the last one win.
		if seen[jwk.Kid] {
			return nil, fmt.Errorf("key set has the key id %q twice", jwk.Kid)
		}

		seen[jwk.Kid] = true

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
	// The scheme name is case-insensitive (RFC 9110 §11.1): "bearer x" is fine.
	// Anything else ("Basic ...", a bare token) is refused rather than guessed at.
	const scheme = "Bearer "

	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}

	token := strings.TrimSpace(header[len(scheme):])
	if token == "" {
		return "", false
	}

	return token, true
}
