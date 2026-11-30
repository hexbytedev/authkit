package ginauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/hexbytedev/authkit"
)

// stubVerifier returns fixed answers and records the token it was given.
type stubVerifier struct {
	claims authkit.Claims
	err    error
	got    string
}

// Verify records the token and returns the stub's fixed answer.
func (s *stubVerifier) Verify(_ context.Context, token string) (authkit.Claims, error) {
	s.got = token
	return s.claims, s.err
}

func TestRequire(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		header     string
		verifier   *stubVerifier
		wantStatus int
		wantToken  string
	}{
		{"valid token", "Bearer good", &stubVerifier{claims: authkit.Claims{Subject: "user-1"}}, http.StatusOK, "good"},
		{"no header", "", &stubVerifier{}, http.StatusUnauthorized, ""},
		{"not bearer", "Basic dXNlcjpwYXNz", &stubVerifier{}, http.StatusUnauthorized, ""},
		{"invalid token", "Bearer bad", &stubVerifier{err: fmt.Errorf("%w: expired", authkit.ErrInvalidToken)}, http.StatusUnauthorized, "bad"},
		{"no subject", "Bearer nosub", &stubVerifier{err: authkit.ErrNoSubject}, http.StatusUnauthorized, "nosub"},
		{"keys not loaded", "Bearer good", &stubVerifier{err: authkit.ErrKeysNotLoaded}, http.StatusServiceUnavailable, "good"},
		{"unexpected error", "Bearer good", &stubVerifier{err: errors.New("boom")}, http.StatusUnauthorized, "good"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen authkit.Claims

			r := gin.New()
			r.GET("/", Require(tt.verifier), func(c *gin.Context) {
				seen, _ = ClaimsFrom(c)
				c.Status(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}

			if tt.verifier.got != tt.wantToken {
				t.Fatalf("verifier got token %q, want %q", tt.verifier.got, tt.wantToken)
			}

			if tt.wantStatus == http.StatusOK && seen.Subject != "user-1" {
				t.Fatalf("handler saw subject %q, want user-1", seen.Subject)
			}
		})
	}
}

// RFC 6750 §3: a 401 must say how to authenticate. 503 says when to come back.
func TestRequireSetsChallengeHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name           string
		header         string
		err            error
		wantStatus     int
		wantAuthHeader string
		wantRetryAfter string
	}{
		{"no credentials", "", nil, http.StatusUnauthorized, "Bearer", ""},
		{"wrong scheme", "Basic dXNlcjpwYXNz", nil, http.StatusUnauthorized, "Bearer", ""},
		{"bad token", "Bearer bad", fmt.Errorf("%w: expired", authkit.ErrInvalidToken), http.StatusUnauthorized, `Bearer error="invalid_token"`, ""},
		{"keys not loaded", "Bearer good", authkit.ErrKeysNotLoaded, http.StatusServiceUnavailable, "", "5"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := gin.New()
			r.GET("/", Require(&stubVerifier{err: tt.err}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}

			if got := rec.Header().Get("WWW-Authenticate"); got != tt.wantAuthHeader {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tt.wantAuthHeader)
			}

			if got := rec.Header().Get("Retry-After"); got != tt.wantRetryAfter {
				t.Fatalf("Retry-After = %q, want %q", got, tt.wantRetryAfter)
			}
		})
	}
}

// During an outage every request is refused with 503, but the log should say so
// once, not once per request.
func TestOutageIsLoggedOncePerMinute(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var buf bytes.Buffer

	old := slog.Default()

	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	r := gin.New()
	r.GET("/", Require(&stubVerifier{err: authkit.ErrKeysNotLoaded}))

	for range 50 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer good")

		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	}

	if got := strings.Count(buf.String(), "keys are not loaded"); got != 1 {
		t.Fatalf("outage logged %d times for 50 requests, want 1:\n%s", got, buf.String())
	}
}

// A nil verifier is a setup mistake; it should stop the program at startup, not
// panic on the first request.
func TestRequireNilVerifierPanicsAtSetup(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Require(nil) did not panic")
		}
	}()

	Require(nil)
}

func TestClaimsFromWithoutRequire(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	if _, ok := ClaimsFrom(c); ok {
		t.Fatal("ClaimsFrom reported claims that Require never stored")
	}
}
