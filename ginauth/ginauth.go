// Package ginauth plugs an authkit verifier into Gin.
//
// It establishes only who is calling. Mapping the subject to a user of your own
// service, and deciding what that user may do, stays in your service.
package ginauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hexbytedev/authkit"
)

// claimsKey is where Require stores the claims in the Gin context. Namespaced so
// it can't clash with keys your own middleware sets.
const claimsKey = "authkit.claims"

// retryAfterSeconds is sent with a 503. The verifier retries loading keys every
// 2 seconds while none are cached, so a few seconds is an honest answer.
const retryAfterSeconds = "5"

// outageLogInterval is how often a running outage is written to the log.
const outageLogInterval = time.Minute

// outageLog turns "every request failed" into one log line per interval, with a
// count of the requests refused since the last line.
type outageLog struct {
	mu      sync.Mutex
	last    time.Time
	skipped int
}

// report logs the outage unless it was logged within the last interval.
func (o *outageLog) report(ctx context.Context) {
	o.mu.Lock()

	if !o.last.IsZero() && time.Since(o.last) < outageLogInterval {
		o.skipped++
		o.mu.Unlock()

		return
	}

	skipped := o.skipped
	o.last = time.Now()
	o.skipped = 0
	o.mu.Unlock()

	slog.ErrorContext(ctx, "ginauth: rejecting requests, verification keys are not loaded",
		"also_refused_since_last_log", skipped)
}

// TokenVerifier is satisfied by *authkit.Verifier; tests can supply their own.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (authkit.Claims, error)
}

// Require rejects requests without a valid bearer token and stores the token's
// claims for ClaimsFrom. It panics if v is nil: that is a setup mistake, and
// failing at startup is better than failing on the first request.
func Require(v TokenVerifier) gin.HandlerFunc {
	if v == nil {
		panic("ginauth: Require needs a verifier, got nil")
	}

	outage := &outageLog{}

	return func(c *gin.Context) {
		// 1. Pull the token out of "Authorization: Bearer <token>".
		token, ok := authkit.BearerToken(c.GetHeader("Authorization"))
		if !ok {
			// RFC 6750 §3: no credentials, so the challenge carries no error code.
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or malformed authorization header"})

			return
		}

		// 2. Check it. The request's context lets a key fetch stop if the client leaves.
		claims, err := v.Verify(c.Request.Context(), token)
		if err != nil {
			abort(c, err, outage)
			return
		}

		// 3. Hand the claims to the handlers that run after this one.
		c.Set(claimsKey, claims)
		c.Next()
	}
}

// abort turns a verification error into the right status code and stops the chain.
func abort(c *gin.Context, err error, outage *outageLog) {
	// Keys not loaded is our outage, not a bad token: telling the caller to sign
	// in again would not help.
	if errors.Is(err, authkit.ErrKeysNotLoaded) {
		outage.report(c.Request.Context())
		c.Header("Retry-After", retryAfterSeconds)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "authentication is not ready, retry shortly"})

		return
	}

	// The caller never learns which check failed; the detail goes to the log.
	slog.DebugContext(c.Request.Context(), "ginauth: rejecting token", "err", err)
	c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
}

// ClaimsFrom returns the claims Require stored, or false when Require did not run.
func ClaimsFrom(c *gin.Context) (authkit.Claims, bool) {
	val, ok := c.Get(claimsKey)
	if !ok {
		return authkit.Claims{}, false
	}

	// Gin stores values as "any"; check the type rather than trusting it.
	claims, ok := val.(authkit.Claims)

	return claims, ok
}
