# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A small Go library that verifies access tokens (JWTs) from HexByte's own auth server, a customised Better Auth whose payload nests the user under `user` and sets its own `aud` (see the token shape in the README and `realshape_test.go`). It also works with any issuer that publishes a JWKS, but do not spend effort on supporting other issuers or token shapes. It answers "who is the caller"; mapping the subject to a user of the consuming service and deciding permissions stay out of this repo. See [README.md](README.md) for usage and the token-check and error-to-status tables.

Module `github.com/hexbytedev/authkit`, Go 1.27 (toolchain 1.27.4).

## Commands

```bash
go test -race ./...                      # all tests
go test -race -run TestVerify ./...      # one test (add -v for subtests)
go test -race ./ginauth/                 # one package
golangci-lint run ./...                  # lint
govulncheck ./...                        # known vulnerabilities in code we call
```

- Needs golangci-lint v2.15.0 or newer (a v1 binary cannot read `.golangci.yml`). v2.13.2 fails on Go 1.27.3 with "export data version 5 is greater than maximum supported version 4" and reports bogus `undefined: jwt` typecheck errors; that is the linter being too old, not the code. If the binary is too old, build one with `GOTOOLCHAIN=go1.27.3 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest`. On the author's machine v2 lives in `~/bin`.
- The enabled linters are staticcheck, errcheck, revive and **wsl_v5**. wsl enforces the "code paragraph" style: blank lines split a function into small steps, lines stick together only when they are about the same variable, and a blank line goes after a closing `}` and before a `return` that ends a longer block. Write new code that way. `golangci-lint run --fix` repairs most wsl findings.

## Architecture

Two packages:

- `authkit` ([authkit.go](authkit.go)): the framework-free verifier. `New(ctx, Config)` returns a `*Verifier`; `Verify(ctx, token)` returns `Claims`. `BearerToken(header)` extracts the token from an `Authorization` header.
- `authkit/ginauth` ([ginauth/ginauth.go](ginauth/ginauth.go)): Gin middleware `Require` and the accessor `ClaimsFrom`. It depends on a small `TokenVerifier` interface, not on `*authkit.Verifier`, and maps errors to 401 or 503.

Things that span several functions in `authkit.go`:

- **Key cache.** `New` calls `refresh` once. `Verify` reads the key by `kid` through `key` -> `lookup` (read lock, no network). Only an unknown `kid` triggers `refresh`.
- **`refresh` is rate-limited and serialized.** `refreshMu` makes concurrent callers wait for the one fetch in flight. `lastAttempt` is stamped before the fetch, so failures are rate-limited too (once per `refreshInterval`, 1 minute). A failed or empty fetch keeps the old keys; success swaps the whole map under `mu`.
- **Startup fails if no keys load.** In URL mode `New` retries the first fetch with a growing pause for `startupTimeout` (30 s, a variable so tests can shrink it with `fastStartup`), then returns an error wrapping `ErrKeysNotLoaded` (not `ErrInvalidConfig`: the server is unreachable, the config may be fine). So after a successful `New` the cache is never empty; `key` still guards an empty cache defensively, and `ginauth` still maps `ErrKeysNotLoaded` to 503 for custom verifiers. Keep it distinct from `ErrInvalidToken` (-> 401).
- **Two key sources, one cache.** `Config.BaseURL` downloads the JWKS; `Config.JWKSFile` reads it from disk (mutually exclusive). Both go through `fetch` -> `parseKeySet` and the same `key`/`refresh` path; file mode only swaps the reader (`readFile`) and uses a 5 s refresh interval. A bad file at startup makes `New` fail with `ErrInvalidConfig`, with no retry: a file does not fix itself.
- **Issuer and Audience are required** in `Config` on purpose, so a service cannot accidentally accept tokens from any issuer or for any app.
- **Transport hardening** is in `jwksURL`, `httpClient` and `refuseDowngrade`: https only (unless `AllowInsecureHTTP`), no https -> http redirects, 1 MiB response cap. Only asymmetric algorithms are allowed (`allowedAlgs`); `none` and HMAC are refused.
- **Email claims** (`emailFrom`) read top-level `email` with `email_verified` (OIDC) or `emailVerified` (Better Auth's default payload), falling back to a nested `user.email` / `user.emailVerified`. The flag is always read from the same place as the address. `verifiedFlag` fails closed: `EmailVerified` is false when the email is blank after trimming, when the flags disagree, or when a flag is not a boolean.

## Tests

[authkit_test.go](authkit_test.go) builds its own fixtures: `newKeyServer` is an `httptest` JWKS server whose keys and status can change mid-test (`setKeys`, `setStatus`), and `sign`, `validClaims`, `with` and `without` build tokens. Add cases with these helpers rather than new setup. Tests that need an immediate refetch set `v.refreshInterval = 0` to bypass the rate limit. File-mode tests are in [jwksfile_test.go](jwksfile_test.go) (`writeKeyFile`, `replaceFile`, `fileConfig`).
