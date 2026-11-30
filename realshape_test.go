package authkit

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// serverPayload has the shape of a token from a real Better Auth server whose
// JWT plugin builds its own payload: the user object is nested under "user", it
// carries emailVerified but no email, and the audience is not the issuer. Only
// the values are made up.
func serverPayload() jwt.MapClaims {
	now := time.Now()

	return jwt.MapClaims{
		"iat": now.Unix(),
		"user": map[string]any{
			"id":                 testSubject,
			"emailVerified":      true,
			"isTwoFactorEnabled": false,
			"isCredentialBased":  true,
			"createdAt":          "2026-09-01T07:10:25.796Z",
			"updatedAt":          "2026-09-01T07:11:56.576Z",
			"image":              "",
		},
		"sub": testSubject,
		"exp": now.Add(time.Hour).Unix(),
		"iss": testIssuer,
		"aud": testAudience,
	}
}

func TestVerifyServerPayloadShape(t *testing.T) {
	pub, priv := edKey(t)
	v := newVerifier(t, newKeyServer(t, edJWK("ed", pub)).config())

	t.Run("no email in the token", func(t *testing.T) {
		got, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", serverPayload()))
		if err != nil {
			t.Fatal(err)
		}

		if got.Subject != testSubject {
			t.Fatalf("Subject = %q, want %q", got.Subject, testSubject)
		}

		// The flag is true but there is no address to be verified.
		if got.Email != "" || got.EmailVerified {
			t.Fatalf("email=%q verified=%v, want an empty email that is not verified", got.Email, got.EmailVerified)
		}
	})

	t.Run("email added to the nested user", func(t *testing.T) {
		claims := serverPayload()
		claims["user"].(map[string]any)["email"] = "a@example.com"

		got, err := v.Verify(context.Background(), sign(t, jwt.SigningMethodEdDSA, priv, "ed", claims))
		if err != nil {
			t.Fatal(err)
		}

		if got.Email != "a@example.com" || !got.EmailVerified {
			t.Fatalf("email=%q verified=%v, want a@example.com true", got.Email, got.EmailVerified)
		}
	})
}
