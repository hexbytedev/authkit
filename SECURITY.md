# Security policy

authkit decides who a caller is, so a flaw in it can let the wrong person in. Please report problems privately.

## Reporting a vulnerability

Use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue for a suspected vulnerability.

Include what you found, how to reproduce it (a failing test is ideal), and which version you used. You will get a reply within a few days; a fix is released as a new patch version and credited to you unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: token verification (`Verify`), key fetching and caching, and the Gin middleware.

Out of scope: how your service maps the token's subject to a user and what that user may do. That stays in your service.
