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

	"github.com/gin-gonic/gin"

	"github.com/hexbytedev/authkit"
)

// claimsKey is where Require stores the claims in the Gin context. Namespaced so
// it can't clash with keys your own middleware sets.
const claimsKey = "authkit.claims"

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

	return func(c *gin.Context) {
		// 1. Pull the token out of "Authorization: Bearer <token>".
		token, ok := authkit.BearerToken(c.GetHeader("Authorization"))
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or malformed authorization header"})
			return
		}

		// 2. Check it. The request's context lets a key fetch stop if the client leaves.
		claims, err := v.Verify(c.Request.Context(), token)
		if err != nil {
			abort(c, err)
			return
		}

		// 3. Hand the claims to the handlers that run after this one.
		c.Set(claimsKey, claims)
		c.Next()
	}
}

// abort turns a verification error into the right status code and stops the chain.
func abort(c *gin.Context, err error) {
	// Keys not loaded is our outage, not a bad token: telling the caller to sign
	// in again would not help.
	if errors.Is(err, authkit.ErrKeysNotLoaded) {
		slog.ErrorContext(c.Request.Context(), "ginauth: rejecting request, verification keys are not loaded")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "authentication is not ready, retry shortly"})

		return
	}

	// The caller never learns which check failed; the detail goes to the log.
	slog.DebugContext(c.Request.Context(), "ginauth: rejecting token", "err", err)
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
