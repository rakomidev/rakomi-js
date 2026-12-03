## 0.16.0 — 2026-12-03

- Security: token verification no longer has a default issuer.
  - Breaking: `RakomiClient.verifyToken()` and `middleware()` need `issuer` in the client config. Without it they return `config/missing_issuer` and accept no token; no keys are fetched. Previously a client without `issuer` expected the issuer derived from `baseUrl`, which for `https://api.rakomi.com` (the default), any other rakomi.com host or a local development host is the platform issuer, so it accepted access tokens the Rakomi platform tenant issues (Rakomi dashboard users) instead of only the tokens of your environment. Set `issuer` to the issuer of the environment whose tokens you accept (the exact `iss` its tokens carry). A client used only for the management API (flags, credentials and the like) still needs no `issuer`.
  - Breaking: `verifyRakomiToken()` and `verifyLogoutToken()` require `issuer` (no longer optional, no longer defaulting to `https://api.rakomi.com`). A call without it returns `config/missing_issuer` before any network fetch.
  - New error code `config/missing_issuer` (`ERROR_CODES.CONFIG_MISSING_ISSUER`, `CONFIG_MISSING_ISSUER()`).
  - `rakomi-doctor` requires `--issuer` and checks token verification against it; it no longer falls back to `--base-url`.
- `client.tokens.exchange()` and the CIBA calls now form-encode the client ID and secret before they are put in the HTTP Basic `Authorization` header, as RFC 6749 §2.3.1 requires. A client ID or secret made only of letters, digits, `-`, `.`, `_` and `~` is sent exactly as before.

## 0.15.0 — 2026-11-23

- Breaking: `rakomi-doctor` no longer accepts `--api-key`; a key on the command line leaks into shell history and the process list. It now exits with an error when the flag is given. Set the `RAKOMI_API_KEY` environment variable instead.
- Breaking: linking a provider now takes two calls. After `link.initiate()` and the provider, the user returns to your `redirectUri` with `?link_code=...&provider=...` instead of `?linked=1`, and nothing is linked until you call the new `link.complete(provider, { userToken, code, redirectUri })` with the access token of the session that started the link. A code from another session, a used or expired code, or another `redirectUri` is refused with `account_linking/link_completion_invalid`. New types: `LinkCompleteOptions`, `LinkCompleteResponse`.

## 0.13.4 — 2026-11-16

- No changes to the package. This release restores the CLI's changelog in the public repository, which the 0.13.2 release removed by mistake.

## 0.13.2 — 2026-11-15

- Versions 0.13.0 and 0.13.1 were never published to npm; 0.13.2 is the first published release with the changes listed under 0.13.0.

## 0.13.1 — 2026-11-15

- Version 0.13.0 was never published to npm; 0.13.1 is the first published release with the changes listed under 0.13.0.

## 0.13.0 — 2026-11-14

- Added: `refreshAgentToken()` takes `dpop`, the `DpopSession` you passed to `exchangeCode` when the human approved the background-agent grant. A grant approved through a DPoP-bound code exchange is bound to that key: every renewal needs a proof from it, and the SDK attaches one when the server has confirmed the binding (`token_type` is `DPoP`). The renewed access token is bound to the same key. A bearer grant attaches no proof.

## 0.12.0 — 2026-11-11

- Breaking: `RakomiConfig.strictEnvironment` is removed. `verifyToken()`, `verifyRakomiToken()` and `verifyLogoutToken()` now always reject a token without an `rkm_env` claim, with `auth/environment_mismatch`, whichever environment the client is configured for. `TokenPayload.environment` is no longer optional. Tokens issued before the claim was on them no longer verify; sign in again or refresh to get one that does. Remove the option from your config.
- Added: `refreshAgentToken()` (also `RakomiClient.refreshAgentToken()`) renews a background-agent grant: `grant_type=refresh_token` with the agent client's credentials in the request body. The refresh token is single-use; the result carries its successor in `refreshToken`, and you MUST store it before using the new access token. Presenting a consumed token ends the grant and every session of the human. A response without a successor is an error, never a success. `OAuthRefreshOptions.scope` lets a refresh narrow the scope. `buildAuthorizeUrl()` takes `offlineAccess: true`, which adds `offline_access` to the scope and sends `prompt=consent`.

## 0.11.0 — 2026-10-21

- `link.remove()` accepts an optional `stepUpToken`, sent as the `X-Step-Up-Token` header.

# @rakomi/node
