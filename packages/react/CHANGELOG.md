## 0.18.0 — 2026-12-12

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

## 0.17.0 — 2026-12-09

- Breaking: the minimum Node.js version is now 24 (`engines.node` is `>=24`; before it was `>=20` for `@rakomi/node`, `>=22` for `create-rakomi-app` and unset for the others). Rakomi's own runtime and test suites run on Node 24. Upgrade Node before updating these packages.

## 0.16.0 — 2026-12-05

- Internal dependency updates.

## 0.15.0 — 2026-12-04

- `signOut()` now ends the session on the server too, after clearing it in the browser, by the kind of session recorded at sign-in: a hosted-login session's refresh token is revoked (RFC 7009) at the `revocation_endpoint` of the issuer's discovery document, with `client_id` in the body; a first-party session (password, magic link, code, passkey, anonymous) is logged out at `POST /v1/auth/logout` with its access token, since the revocation ends only sessions of the client. A transport failure, a 429 or a 5xx is retried twice, honouring a `Retry-After` up to five seconds. The discovery document must name the configured issuer and https endpoints, or nothing in it is used. A session that cannot be ended (a first-party one with no access token in memory, a stored session without a recorded kind) is reported `not_confirmed`, never `none`.
  - New required `<RakomiProvider issuer>` prop: the issuer of your environment (the exact `iss` of its tokens; https, plain http only on localhost). The provider throws without it. Sign-out reads its endpoints from this issuer, and the ID token of a hosted-login sign-in is verified against its signing keys (signature, `iss`, `aud` and `azp` = the client, `sub` = the user, `exp` with five minutes of clock tolerance) and kept only then; an ID token that fails verification fails the sign-in and the issued tokens are revoked. `OAuthTokenResponse.id_token` is new.
  - A session that came from the hosted login is also ended in the browser: `signOut()` navigates to the issuer's `end_session_endpoint` (OpenID Connect RP-Initiated Logout 1.0) with the ID token as `id_token_hint`, returning to the new `postLogoutRedirectUrl` prop (default `redirectUrl`, which must be registered as a post-logout redirect URI). On return the provider checks the `state` and emits a `signed_out` event with `metadata.browserSession: 'ended'`. `signOut({ endBrowserSession: false })` skips it.
  - A refresh still in flight when the session ends stores nothing; `signOut()` waits for it, ends the tokens the server rotated to, and reports `ended` only when that end was confirmed too. No refresh starts while a sign-out runs. A return from the logout page with another `state` no longer consumes the pending one.
  - Breaking: `signOut` returns `Promise<SignOutResult>` (was `Promise<void>`): `serverSession` is `'ended'`, `'not_confirmed'` with `serverError`, or `'none'`; `browserSession` is `'redirecting'`, `'not_needed'`, `'not_requested'` or `'not_ended'` with `browserReason`. `issuer` is a required prop of `<RakomiProvider>` (a missing or non-https one throws). The `browser_login` storage key is replaced by `session_kind` (`client` or `first_party`).
- A first-party refresh refused for its publishable key (`missing_api_key`, `invalid_api_key`, `api_key_disabled`, `api_key_expired`, `api_key_over_plan_limit`, …) no longer ends the session: the stored session is kept, and `auth.error` / `getToken()` carry `INVALID_CONFIG` with the HTTP `status` and the server's `oauthError`. The refresh is not retried on a backoff; the next `getToken()`, reconnect or tab focus tries again.
- A first-party session (direct, anonymous, magic-link, code or passkey sign-in) now refreshes at `POST /v1/auth/refresh` (JSON body, the client id as `X-API-Key`), like the native SDKs; the token endpoint refuses a session bound to no OAuth client, so these sessions ended at their first refresh. A hosted-login session still refreshes at the token endpoint. A stored session without a recorded kind is not refreshed: its token is not presented and the session ends locally.
  - `signOut()` with a stored session that has no recorded kind (stored by an earlier version) tries both the revocation and the logout, and reports `ended` when either confirms. A sign-in now records its kind before its refresh token and reports a failure (`session_ended_during_sign_in`) instead of success when a sign-out or another user's session overtook it; no refresh starts while a sign-in stores its session.
  - Sign-out holds the cross-tab refresh lock while it reads and erases the session, so a refresh in another tab finishes first. A refresh token that cannot be read is reported `not_confirmed`, never `none`. An `issuer` with a trailing slash is refused. The inactivity timeout (`sessionTimeout`) ends the server session without navigating to the hosted logout page. A return from the logout page with another `state` is reported only when it is not a sign-in callback, and a new sign-in drops a pending logout state.
- A refresh of an ended session that finishes late no longer drops the handle of the newer session's refresh, so concurrent callers keep sharing that one instead of sending a second refresh.
- A sign-in no longer leaves the previous session's refresh in flight as the shared one: callers of the new session start their own refresh instead of waiting for an answer about the old session.

## 0.14.1 — 2026-12-03

- Security: a redirect URI the authorization server would refuse to register now fails where the app passes it, with the reason, instead of as an error page in the browser. The rules are the server's registration rules: `https`; `http` only on a loopback host (`127.0.0.1`, `[::1]`, `localhost`); a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g. `com.example.app:/callback`), never a bare scheme such as `myapp://`, which another app on the device can claim, nor one in an operating-system or browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`, `ms-…`, `x-apple…`; case-insensitive); no fragment and no `*`.
  - `@rakomi/sdk-core`: new `assertRedirectUriShape()`, `redirectUriShapeError()` and `InvalidRedirectUriError`; `buildAuthorizationUrl()` throws `InvalidRedirectUriError` for such a `redirectUri`.
  - `@rakomi/node`: `buildAuthorizeUrl()` throws, and `exchangeCode()` returns, an `oauth/invalid_request` error for such a `redirectUri`, before any request is sent.
  - `@rakomi/react`: `buildAuthorizeUrl()` and the social sign-in buttons throw `InvalidRedirectUriError`; the development preflight names the problem.
  - `@rakomi/react-native`: social sign-in returns an `INVALID_CONFIG` error before it opens the browser. A `redirectUri` in the single-slash form `com.example.app:/callback` now completes sign-in; the callback check previously required `://` and refused it.
  - Every URI these checks refuse is one the server refuses to register, so no working configuration changes.

## 0.14.0 — 2026-11-26

- Bot challenge (Cloudflare Turnstile). When the environment requires one for a publishable key, `<SignUp />` and `<SignIn />` (password form and inline forgot-password form) render the Turnstile widget with the site key from `GET /v1/auth/config`, keep submit disabled until it is solved, send `turnstile_token` and ask for a new token after each attempt. The script is loaded only when needed, from `https://challenges.cloudflare.com` (allow it in `script-src` and `frame-src` under a Content Security Policy).
  - `AuthConfig.botChallenge` (`{ siteKey }`, exported type `BotChallengeConfig`).
  - `signIn({ mode: 'direct', ..., turnstileToken })` for headless UIs.
  - A refusal is an `AuthError` with code `BOT_CHALLENGE_FAILED` (reason `missing`, `invalid` or `unavailable`).
  - The config cache key moved to a new version, so a cached entry without `botChallenge` is not reused.

## 0.13.1 — 2026-11-25

- `@rakomi/sdk-core` 0.9.0, `@rakomi/react` 0.13.0, `@rakomi/react-native` 0.9.0 and `create-rakomi-app` 0.2.1 were tagged but never published to npm. This release (`@rakomi/sdk-core` 0.9.1, `@rakomi/react` 0.13.1, `@rakomi/react-native` 0.9.1, `create-rakomi-app` 0.2.2) is the first published one after `@rakomi/sdk-core` 0.8.0, `@rakomi/react` 0.12.0, `@rakomi/react-native` 0.8.0 and `create-rakomi-app` 0.2.0, and contains everything listed under the unpublished versions. If you upgrade from those versions, note the breaking changes made there:

## 0.13.0 — 2026-11-25

- The sign-up binding is a list: a resend's answer is added, never put in place of what was kept.
- Sign-up keeps the password chosen at registration when the verification link is opened where the user signed up.

## 0.12.0 — 2026-11-23

- Changed: `useLinkedAccounts()` completes a link by itself. When the page `link()` started from loads with `?link_code=...&provider=...`, the hook removes both from the URL, calls `POST /v1/users/me/link/complete` with the signed-in session's token and refreshes `methods`; a refusal is in `error` (`account_linking/link_completion_invalid` for a used, expired or foreign code). Mount the hook on the page you link from.

## 0.11.0 — 2026-11-11

- Internal dependency updates.

## 0.10.0 — 2026-10-21

- `useLinkedAccounts().unlink()` accepts an optional second argument, `{ stepUpToken }`, sent as the `X-Step-Up-Token` header.

# @rakomi/react
