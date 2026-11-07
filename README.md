# authkit

Verifies access tokens from the HexByte auth server (a customised
[Better Auth](https://www.better-auth.com/)) and tells you who the caller is. It
is built and tested against that server's token shape. It also works with any
issuer that publishes a JWKS and uses the standard claims, but that is not what it
is designed for.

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
	BaseURL:  "https://auth.example.com", // the auth server
	Issuer:   "https://auth.example.com", // the token's "iss", copied exactly (a URL or any name)
	Audience: "https://app.example.com",  // the token's "aud", copied exactly (a URL or any name)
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

### Finding the right `Issuer` and `Audience`

Both must equal what the token says, character for character, so copy them from a
real token, not from a guess. They are plain strings: a URL, or just a name such as
`hexbyte-auth` (RFC 7519 allows any string; only a value containing `:` must be a URI). Our server sets `iss` to its own URL and `aud` to a different value (it sets
`jwt.audience`). A stock Better Auth sets both to its own base URL (`baseURL`), so
the audience is **not** your app's URL unless the server is told to make it so. If
every token gets 401, compare these first.

Read them from one real token, locally (do not paste live tokens into websites):

```bash
printf '%s' "$TOKEN" | cut -d. -f2 | python3 -c 'import sys,base64,json; s=sys.stdin.read().strip(); print(json.dumps(json.loads(base64.urlsafe_b64decode(s+"="*(-len(s)%4))),indent=2))'
```

`ginauth` logs the reason for a refused token at debug level
(`ginauth: rejecting token`), for example `token has invalid audience`.

## The token our server issues

A decoded payload looks like this (placeholder values):

```json
{
  "iat": 1790000000,
  "exp": 1790003600,
  "iss": "https://auth.example.com",
  "aud": "https://app.example.com",
  "sub": "<user id>",
  "user": {
    "id": "<user id>",
    "emailVerified": true,
    "isTwoFactorEnabled": false,
    "isCredentialBased": true,
    "createdAt": "...",
    "updatedAt": "...",
    "image": ""
  }
}
```

- The user is nested under `user`, because the server builds its own payload.
- `sub` is the user id; authkit returns it as `Claims.Subject`.
- In the sample we captured, a token lived for one hour.
- There is **no `email`** unless the server's payload function adds
  `user.email`. Until it does, `Claims.Email` is empty and `EmailVerified` is false.

`realshape_test.go` pins this shape, so a change in what the server sends shows up
as a failing test, not as users who cannot log in.

## What a token must pass

| Check     | Rejected when                                |
| --------- | -------------------------------------------- |
| Algorithm | not asymmetric (`none` and HMAC are refused) |
| Key id    | names no key in the auth server's key set    |
| Signature | does not verify against that key             |
| `exp`     | missing or in the past                       |
| `nbf`     | in the future                                |
| `iss`     | not exactly `Config.Issuer`                  |
| `aud`     | does not contain `Config.Audience`           |
| `sub`     | missing or blank                             |

A verified token also gives `Claims.Email` and `Claims.EmailVerified` when the auth server puts them in
the payload. For our server that is `user.email` and `user.emailVerified`. To work with other
servers too, the top level is read as well: `email` with `email_verified` (the OIDC name) or
`emailVerified` (a stock Better Auth payload). `EmailVerified` is false when the email is blank or when
the token's own flags disagree. Only trust `Email` when `EmailVerified` is true.

## Errors

| Error                                | Meaning                                       | Answer with    |
| ------------------------------------ | --------------------------------------------- | -------------- |
| `ErrInvalidToken` (wraps the reason) | the token failed a check                      | 401            |
| `ErrNoSubject`                       | valid token that names nobody                 | 401            |
| `ErrKeysNotLoaded`                   | from `New`: no key set within 30 seconds      | fail to start  |
| `ErrInvalidConfig`                   | from `New` only (also an unusable `JWKSFile`) | fix the config |

`ginauth.Require` already answers this way. A token that names nobody comes back as
`ErrNoSubject` wrapped in `ErrInvalidToken`, so either `errors.Is` check catches it.

## Keys

The key set is fetched in `New` and cached; verification is local. If the auth
server does not answer, `New` retries for up to 30 seconds (it may be starting at the
same time as your service), then returns an error satisfying
`errors.Is(err, authkit.ErrKeysNotLoaded)`. A service that cannot check a single token
does not start.

After that the keys are fetched again only when a token names an unknown key id, at
most once a minute. So a rotated key is picked up without a restart. A failed or
empty fetch keeps the cached keys.

`BaseURL` is the server's address, with no `?query` or `#fragment` (`New` returns
`ErrInvalidConfig` if it has one). Keys are only fetched over https
(`AllowInsecureHTTP` exists for local development), redirects from https to http are refused, and responses over 1 MiB
are rejected.

### From a file

Set `JWKSFile` instead of `BaseURL` to load the key set from disk and make no
network call at all, for example when the auth server's key endpoint is not
reachable from your service:

```bash
curl -s https://auth.example.com/api/auth/jwks -o /etc/myapp/jwks.json
```

```go
v, err := authkit.New(ctx, authkit.Config{
	JWKSFile: "/etc/myapp/jwks.json",
	Issuer:   "https://auth.example.com",
	Audience: "https://app.example.com",
})
```

- Set `JWKSFile` or `BaseURL`, not both, and leave `JWKSPath`, `AllowInsecureHTTP` and
  `HTTPClient` unset (`New` returns `ErrInvalidConfig` otherwise).
- The file is the same JSON the server serves (`{"keys": [...]}`), so the key
  ids are kept. A PEM file is not supported: it has no key id.
- A file that is missing, unreadable, over 1 MiB or without a usable key makes
  `New` return `ErrInvalidConfig`. Unlike a server, it will not fix itself.
- To rotate keys, replace the file. It is read again when a token names an
  unknown key id (at most every 5 seconds), so no restart is needed. A bad
  replacement keeps the keys already loaded.
- Whoever can write the file decides which tokens you trust: protect it like
  configuration.
- A key the auth server removes stays trusted until you replace the file.

## Develop

```bash
go test -race ./...
golangci-lint run ./...   # needs golangci-lint v2.15.0 or newer
```
