## 0.6.4 — 2026-12-12

- Fix: the CLI retries once with the server's nonce when the token endpoint answers the RFC 9449 §8 challenge (`400 use_dpop_nonce` with a `DPoP-Nonce` header). Before, only the resource-server form (401) was recognised, so a login or silent refresh against a DPoP nonce-enforcing token endpoint failed instead of retrying.

## 0.6.3 — 2026-12-09

- Internal dependency updates.

## 0.6.2 — 2026-12-05

- `rakomi tenants memberships` and `rakomi use <slug>` no longer report every 403 as "your account e-mail is not verified". The message follows the API's error code: a session that is not your Rakomi platform account (for example one signed in to a customer tenant) says memberships are available only when signed in to the platform account; an unverified e-mail and a disabled account each get their own text; an unknown 403 quotes the API's code.

## 0.6.1 — 2026-11-15

- Version 0.6.0 was never published to npm; 0.6.1 is the first published release with the changes listed under 0.6.0.

## 0.6.0 — 2026-11-15

- `rakomi whoami` after `rakomi login --ci` now describes the CI session: it asks the API (`GET /v1/oidc-federation/session`, with the session's DPoP proof) and prints the server's answer — the tenant, the environment and the trust policy the token was issued under, the CI identity that signed in (the OIDC token's `sub` claim) and the granted scopes — plus where the session is stored and when it expires (`--json` gives the same as fields). Before, it asked the account endpoint, which has no account for a CI token, and failed. Breaking: `RAKOMI_API_URL` must be an `https://` URL (plain `http://` only on localhost); any other value is refused before a request is made. In a GitHub Actions job without the `id-token: write` permission, `rakomi login --ci` now says that this permission is missing and how to add it.

# rakomi
