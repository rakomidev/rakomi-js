## 0.19.0 — 2026-12-12

- Breaking: token exchange errors follow RFC 8693 §2.2.2. An invalid, expired, revoked or otherwise unacceptable `subject_token` now answers `invalid_request` (before: `invalid_grant`), so `client.tokens.exchange()` throws the new `TokenExchangeInvalidRequestError` where it threw `TokenExchangeInvalidGrantError`; the result form carries `token_exchange/invalid_request`. A plan without token exchange answers `403 plan_upgrade_required` (before: `invalid_client`) and throws the new `TokenExchangePlanUpgradeRequiredError`. `TokenExchangeInvalidGrantError` remains for a suspended tenant.
- Breaking: `RakomiClient.verifyToken()` and `middleware()` accept only a JWT whose `typ` header is `at+jwt` or `application/at+jwt` (RFC 9068 §4), as `verifyRakomiToken()` already did. An ID token, a logout token, a Security Event Token or a JWT without `typ` is rejected with `token/malformed` (401 from `middleware()`) before any claim is read, even when the issuer's own key signed it. Every access token Rakomi issues carries `typ: at+jwt`.
- Sign-in with `maxAge` checks the ID token's `auth_time`, and the authorization request builders are stricter.
  - Breaking: `@rakomi/react` (redirect `signIn`) and `@rakomi/react-native` (`startSocialSignIn`): when `maxAge` was requested, the ID token of the code exchange must carry an `auth_time` within it (OpenID Connect Core §3.1.2.1 / §3.1.3.7) plus one minute of clock tolerance, and not more than one minute in the future. Otherwise the sign-in fails with `SIGN_IN_FAILED` (`id_token_missing`, `id_token_auth_time_missing`, `id_token_auth_time_too_old` or `id_token_auth_time_future`) and the issued refresh token is revoked. `auth_time` is read only from an ID token whose `iss`, `aud` and `azp` name the configured issuer and client; React Native refuses any other with `id_token_verify_failed` before reading it. `maxAge: 0` is read as the 5-minute window the server applies to it. React remembers the `maxAge` for the sign-in that asked for it only; a sign-in that did not come back does not pass it on, and a remembered entry that cannot be read fails the sign-in (`max_age_invalid`) before the code exchange.
  - Breaking: `@rakomi/sdk-core`: `buildAuthorizationUrl` and `authenticationRequestParameters` throw `InvalidAuthorizationParameterError` for a `prompt` that combines `none` with another value (OpenID Connect Core §3.1.2.1), and several `prompt` values are sent separated by one space. `buildAuthorizationUrl` also throws for a `maxAge` without the `openid` scope, a `maxAge` above 2^53 - 1, an authorization endpoint with a fragment or one that is not an absolute URL, and an `extra` entry naming a reserved parameter. `RESERVED_AUTHORIZATION_PARAMETERS` is the list every Rakomi SDK uses: besides the parameters the builder sets, it holds `scope`, `provider`, `acr_values`, `prompt` and `max_age` (typed options only), `resource`, `audience`, `request`, `request_uri`, `response_mode`, `nonce` and `id_token_hint`. The endpoint's own query is kept.
  - Breaking: `@rakomi/react-native`: `startSocialSignIn` returns `INVALID_CONFIG` before any state is stored where it used to open the browser: for an authorization endpoint with a fragment, `maxAge` without `openid` in `scope`, a `prompt` that combines `none` with another value, a plain-http token endpoint other than `localhost` / `127.0.0.1`, and, with `maxAge`, a relative token endpoint (it must be absolute: https, plain http only on `localhost` / `127.0.0.1`). A refused sign-in revokes its refresh token only at an https `revocation_endpoint` (plain http only on `localhost` / `127.0.0.1`) and reports a token it could not revoke in the outcome's `revocationError` (`revocation_endpoint_missing`, `revocation_endpoint_insecure`, `discovery_untrusted`, `discovery_unavailable`, `revocation_unavailable`). A plain-http `revocation_endpoint` does not change which callbacks need `iss`.
  - Breaking: `@rakomi/node`: `buildAuthorizeUrl` throws `oauth/invalid_request` for `prompt: 'none'` with another prompt value or with `offlineAccess` (which adds `consent`), instead of sending a request the server refuses, and for an `authorizationEndpoint` with a fragment.
  - Breaking: `@rakomi/react`: the redirect back from the hosted login is checked against `issuer` (RFC 9207), as `@rakomi/react-native` does: an `iss` that is not the issuer, two `iss` values, or no `iss` when the issuer's discovery document announces `authorization_response_iss_parameter_supported` (or cannot be read, or names another issuer) fail with `OAUTH_CALLBACK_ERROR` (`oauth_state_mismatch`, `iss_mismatch` / `iss_duplicate` / `iss_missing`) before the code exchange, on an error response too.
  - All four: `null` for `acrValues`, `prompt` or `maxAge` (and a `null` entry in an `acrValues` array) is treated as unset instead of throwing a `TypeError`. New `@rakomi/sdk-core` exports: `authTimeMaxAgeFailure`, `AUTH_TIME_CLOCK_TOLERANCE_SECONDS` and `MAX_AGE_ZERO_WINDOW_SECONDS`.
  - The client-side `auth_time` check protects only the app's own state. The application server checks `acr` and `auth_time` on the token it verifies.
- Sign-in can request step-up and re-authentication. The authorization request now carries `acr_values`, `prompt` and `max_age` when you set them:
  - `@rakomi/react`: `signIn({ mode: 'redirect', acrValues: ['aal2'], prompt: 'login', maxAge: 0 })`. `InvalidAuthorizationParameterError` is exported; `signIn` throws it before navigating when `maxAge` is not a non-negative integer.
  - `@rakomi/react-native`: `startSocialSignIn` takes `prompt` and `maxAge`, and `acrValues` now also takes an array. An invalid `maxAge` fails with `INVALID_CONFIG` before the browser opens.
  - `@rakomi/node`: `buildAuthorizeUrl` takes `acrValues`, `prompt` and `maxAge`; with `offlineAccess`, `consent` is added to the given `prompt`. An invalid `maxAge` throws `oauth/invalid_request`.
  - `@rakomi/sdk-core`: `buildAuthorizationUrl` takes `prompt` and `maxAge`, and `acrValues` as a string or an array; new `authenticationRequestParameters` and `InvalidAuthorizationParameterError`.
  - An array of `acrValues` is sent space-separated. Unset or empty values are not sent. Requesting `aal2` does not enrol a second factor for a user who has none.

## 0.18.0 — 2026-12-09

- Breaking: the minimum Node.js version is now 24 (`engines.node` is `>=24`; before it was `>=20` for `@rakomi/node`, `>=22` for `create-rakomi-app` and unset for the others). Rakomi's own runtime and test suites run on Node 24. Upgrade Node before updating these packages.

## 0.17.0 — 2026-12-05

- Security: `middleware()` compares a DPoP proof's `htu` only with the origin you configure (RFC 9449 §4.3).
  - Breaking: to accept DPoP-bound tokens, `middleware()` needs `dpop.origin`, the public origin clients call (for example `middleware({ dpop: { origin: 'https://api.example.com' } })`). Without it, every `Authorization: DPoP` request is rejected with `401 token/invalid_dpop_proof` and `details.reason` `origin_not_configured`. Previously the URL was built from the request's `Host` header and `req.protocol`, which the client chooses, so a proof captured for another of your resource servers that accepts the same token could be replayed with that server's `Host`. Bearer tokens without `cnf` need no DPoP settings.
  - Breaking: an invalid `dpop.origin` (not an absolute `http:` or `https:` URL, or one with credentials, a query or a fragment) throws `RakomiError` with `config/invalid_option` when the middleware is built. A path prefix is allowed for a proxy that strips it.
  - Breaking: `MiddlewareRequest.protocol` is removed; the middleware no longer reads it.
  - Without `dpop.onJti`, `middleware()` now rejects a reused DPoP proof (`jti_replay`) with an in-memory store per middleware instance. It covers one process; with more than one instance, pass `onJti` backed by a shared store.
  - New `DpopProofRejectionReason` value `origin_not_configured`.

## 0.16.1 — 2026-12-03

- DPoP proof verification (`verifyToken(..., { dpop })`) now accepts a proof `jti` of 16 to 128 characters of any kind, as RFC 9449 §4.2 allows. It used to refuse a `jti` shorter than 22 characters or one with characters outside the base64url alphabet, which refused the RFC's own example `jti` and clients that encode 96 random bits in base64url. Your `onJti` hook can now receive any text up to 128 characters; store it, or a hash of it, as an opaque key.
- The HTTP Basic client credentials of `client.tokens.exchange()` and the CIBA calls now come from one encoder that also percent-encodes `!`, `'`, `(`, `)` and `*` (RFC 6749 Appendix B), and a client ID or secret with characters outside Latin-1 no longer makes `btoa()` throw where `Buffer` is missing.
- Security: a redirect URI the authorization server would refuse to register now fails where the app passes it, with the reason, instead of as an error page in the browser. The rules are the server's registration rules: `https`; `http` only on a loopback host (`127.0.0.1`, `[::1]`, `localhost`); a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g. `com.example.app:/callback`), never a bare scheme such as `myapp://`, which another app on the device can claim, nor one in an operating-system or browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`, `ms-…`, `x-apple…`; case-insensitive); no fragment and no `*`.
  - `@rakomi/sdk-core`: new `assertRedirectUriShape()`, `redirectUriShapeError()` and `InvalidRedirectUriError`; `buildAuthorizationUrl()` throws `InvalidRedirectUriError` for such a `redirectUri`.
  - `@rakomi/node`: `buildAuthorizeUrl()` throws, and `exchangeCode()` returns, an `oauth/invalid_request` error for such a `redirectUri`, before any request is sent.
  - `@rakomi/react`: `buildAuthorizeUrl()` and the social sign-in buttons throw `InvalidRedirectUriError`; the development preflight names the problem.
  - `@rakomi/react-native`: social sign-in returns an `INVALID_CONFIG` error before it opens the browser. A `redirectUri` in the single-slash form `com.example.app:/callback` now completes sign-in; the callback check previously required `://` and refused it.
  - Every URI these checks refuse is one the server refuses to register, so no working configuration changes.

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
