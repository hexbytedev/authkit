# authkit

Verifies access tokens from a [Better Auth](https://www.better-auth.com/) server
(or any issuer that publishes a JWKS) and tells you who the caller is.

- `authkit`: the verifier. No web framework needed.
- `authkit/ginauth`: Gin middleware on top of it.

Mapping the token's subject to a user of *your* service, and deciding what that
user may do, stays in your service.

## Install

```bash
go get github.com/hexbytedev/authkit
```

Requires Go 1.27 or newer.

## Use

```go
v, err := authkit.New(ctx, authkit.Config{
	BaseURL:  "https://authtest.hexbyte.dev", // the auth server
	Issuer:   "https://authtest.hexbyte.dev", // its BETTER_AUTH_SERVER_URL
	Audience: "https://app.hexbyte.dev",      // its CLIENT_URL
})
if err != nil {
	return err // bad config; a failed key fetch is not an error here
}

api := r.Group("/api/v1", ginauth.Require(v))
api.GET("/me", func(c *gin.Context) {
	claims, _ := ginauth.ClaimsFrom(c)
	// claims.Subject is the auth server's user id
})
```

Without Gin: `authkit.BearerToken(header)`, then `v.Verify(ctx, token)`.

## What a token must pass

| Check | Rejected when |
|---|---|
| Algorithm | not asymmetric (`none` and HMAC are refused) |
| Key id | names no key in the auth server's key set |
| Signature | does not verify against that key |
| `exp` | missing or in the past |
| `nbf` | in the future |
| `iss` | not exactly `Config.Issuer` |
| `aud` | does not contain `Config.Audience` |
| `sub` | missing or blank |

A verified token also gives `Claims.Email` and `Claims.EmailVerified` when the auth server puts them in
the payload (the standard `email` / `email_verified` claims, or Better Auth's `user.email` /
`user.emailVerified`). Only trust `Email` when `EmailVerified` is true.

## Errors

| Error | Meaning | Answer with |
|---|---|---|
| `ErrInvalidToken` (wraps the reason) | the token failed a check | 401 |
| `ErrNoSubject` | valid token that names nobody | 401 |
| `ErrKeysNotLoaded` | the key set could not be fetched yet | 503 |
| `ErrInvalidConfig` | from `New` only | fix the config |

`ginauth.Require` already answers this way.

## Keys

The key set is fetched once in `New` and cached; verification is local. It is
fetched again only when a token names an unknown key id, at most once a minute.
So a rotated key is picked up without a restart, and an auth server that was down
at startup is retried on demand. A failed or empty fetch keeps the cached keys.

Keys are only fetched over https (`AllowInsecureHTTP` exists for local
development), redirects from https to http are refused, and responses over 1 MiB
are rejected.

## Develop

```bash
go test -race ./...
golangci-lint run ./...   # needs a golangci-lint built with Go >= 1.27.3
```
