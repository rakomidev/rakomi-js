## 0.16.0 — 2026-12-12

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

## 0.15.0 — 2026-12-09

- Breaking: the minimum Node.js version is now 24 (`engines.node` is `>=24`; before it was `>=20` for `@rakomi/node`, `>=22` for `create-rakomi-app` and unset for the others). Rakomi's own runtime and test suites run on Node 24. Upgrade Node before updating these packages.

## 0.14.0 — 2026-12-05

- Internal dependency updates.

## 0.13.0 — 2026-12-04

- Breaking: the unused `signin.mfa.title`, `signin.mfa.code`, `signin.mfa.submit` and `signin.mfa.unavailable` translation keys are removed (no component reads them; MFA of a browser sign-in is asked on the hosted login).
- A refresh refused for its publishable key (`missing_api_key`, `invalid_api_key`, `api_key_disabled`, `api_key_expired`, `api_key_over_plan_limit`, …) is `INVALID_CONFIG`, not `REFRESH_FAILED` with `reason: 'revoked'`: the key is wrong, the session on the server is untouched, and the runtime keeps it. `INVALID_CONFIG` carries the optional `status` and `oauthError` of the response, and the machine action `RESTORE_FAILED` takes an optional `error`.
- `refreshAccessToken` takes an optional `firstPartyApiKey`: the refresh then goes to the given `POST /v1/auth/refresh` endpoint with a JSON `{ refresh_token }` body and the key as `X-API-Key`, the refresh of a session bound to no OAuth client. A failure body's error is read from the RFC 6749 `error` or an RFC 9457 problem `code` (new export `refreshErrorCodeOf`).
- `StorageKeyPurpose` has `'session_kind'`, for the kind of session a native SDK records at sign-in (issued to the OAuth client, or first-party), which decides how sign-out ends it on the server.

## 0.12.0 — 2026-12-04

- `OAuthTokenResponse` has an optional `id_token` (returned when the authorization request asks for the `openid` scope), and `StorageKeyPurpose` has `'id_token'`, for the ID token a native SDK keeps as the `id_token_hint` of an RP-initiated logout.

## 0.11.1 — 2026-12-03

- Security: a redirect URI the authorization server would refuse to register now fails where the app passes it, with the reason, instead of as an error page in the browser. The rules are the server's registration rules: `https`; `http` only on a loopback host (`127.0.0.1`, `[::1]`, `localhost`); a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g. `com.example.app:/callback`), never a bare scheme such as `myapp://`, which another app on the device can claim, nor one in an operating-system or browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`, `ms-…`, `x-apple…`; case-insensitive); no fragment and no `*`.
  - `@rakomi/sdk-core`: new `assertRedirectUriShape()`, `redirectUriShapeError()` and `InvalidRedirectUriError`; `buildAuthorizationUrl()` throws `InvalidRedirectUriError` for such a `redirectUri`.
  - `@rakomi/node`: `buildAuthorizeUrl()` throws, and `exchangeCode()` returns, an `oauth/invalid_request` error for such a `redirectUri`, before any request is sent.
  - `@rakomi/react`: `buildAuthorizeUrl()` and the social sign-in buttons throw `InvalidRedirectUriError`; the development preflight names the problem.
  - `@rakomi/react-native`: social sign-in returns an `INVALID_CONFIG` error before it opens the browser. A `redirectUri` in the single-slash form `com.example.app:/callback` now completes sign-in; the callback check previously required `://` and refused it.
  - Every URI these checks refuse is one the server refuses to register, so no working configuration changes.

## 0.11.0 — 2026-12-03

- Security: no issuer is derived from a base URL in the public API.
  - Breaking: `resolveExpectedIssuer()` is no longer exported. It mapped any rakomi.com or local development base URL to the issuer of the Rakomi platform tenant, which is not the issuer of your environment's tokens. Verify a token against the issuer of your environment (the exact `iss` its tokens carry); there is no default. The SDKs built on this package take that issuer as configuration. `discoveryOriginFor()` stays: it only chooses where the configured issuer's discovery document is fetched from, and the document must name that issuer exactly.

## 0.10.0 — 2026-11-26

- Bot challenge (Cloudflare Turnstile) on the public auth endpoints. An environment can require that register, password sign-in and forgot-password, called with a publishable key, carry a Turnstile token.
  - `parseAuthConfigResponse()` returns `botChallenge: { siteKey }` when the environment requires one for this key.
  - `register()` takes `turnstileToken` or `turnstileTokenProvider(action)`; new `signInWithPassword()` (`POST /v1/auth/login`) and `forgotPassword()` (`POST /v1/auth/forgot-password`) take the same options.
  - A refusal is a new `AuthError` variant: `{ code: 'BOT_CHALLENGE_FAILED', reason: 'missing' | 'invalid' | 'unavailable' }`. Breaking: an exhaustive `switch` over `AuthError['code']` needs the new case.
  - `botChallengeError()` and `resolveBotChallengeToken()` are exported for UI layers that call these endpoints themselves.
- Breaking: (introduced in 0.9.0, missing from the 0.9.0 and 0.9.1 changelogs) `register()` takes a required `consent` (the API refuses a registration without it) and returns `signupBinding`.
  - Breaking: `verifyEmail()` and `resendVerification()` take `signupBindings` (every binding kept since the registration, at most 5) instead of `signupBinding`.
- Bot challenge (Cloudflare Turnstile) pass-through. When `useAuthConfig().config.botChallenge` is present, the environment requires a Turnstile token on sign-up, password sign-in and forgot-password; this package renders no widget, the app supplies the token.
  - `useRegister().register(email, password, consent, { turnstileToken | turnstileTokenProvider })`.
  - New `usePasswordSignIn()` (`signIn(email, password, options)`, stores the session on success) and `useForgotPassword()` (`request(email, options)`).
  - `<SignUp turnstileTokenProvider={...} />`.
  - A refusal is an `AuthError` with code `BOT_CHALLENGE_FAILED`.
  - `@rakomi/sdk-core`: `SignInOptions.turnstileToken`, matching `@rakomi/react`.

## 0.9.1 — 2026-11-25

- `@rakomi/sdk-core` 0.9.0, `@rakomi/react` 0.13.0, `@rakomi/react-native` 0.9.0 and `create-rakomi-app` 0.2.1 were tagged but never published to npm. This release (`@rakomi/sdk-core` 0.9.1, `@rakomi/react` 0.13.1, `@rakomi/react-native` 0.9.1, `create-rakomi-app` 0.2.2) is the first published one after `@rakomi/sdk-core` 0.8.0, `@rakomi/react` 0.12.0, `@rakomi/react-native` 0.8.0 and `create-rakomi-app` 0.2.0, and contains everything listed under the unpublished versions. If you upgrade from those versions, note the breaking changes made there:

## 0.9.0 — 2026-11-25

- `@rakomi/react-native`: `<SignUp />` asks for consent and sends `consent: true` with the registration; before, every registration was refused with `400 auth/consent_required`. New optional props `termsOfServiceUrl` and `privacyPolicyUrl` (https only) turn the document names in the consent label into links. `@rakomi/sdk-core`: the translator has the keys `signUp.consentLabel`, `signUp.consentRequired`, `signUp.termsOfService`, `signUp.privacyPolicy` (en, pl, de, fr, es).
- The sign-up binding is a list: a resend's answer is added, never put in place of what was kept.
- Sign-up keeps the password chosen at registration when the verification link is opened where the user signed up.

## 0.8.0 — 2026-10-16

- **A token refresh answered with a 5xx other than 503 and 521–523, or one that gets no response, is retried once, immediately — and if that does not settle it, the session ends instead of being retried later.** The server may have rotated the refresh token before it failed or before its answer was lost, and it hands that rotation back only to an identical retry (same client, same network address and user agent, same DPoP key) within 10 seconds. The SDKs now send that one retry at once, with a fresh DPoP proof from the same key on a bound session, when the first failure arrived within 8 seconds. If the retry is neither a success nor a definitive rejection (another 5xx, a 503, a 429, a network failure), the outcome is unknown and the session ends: before, the failure was transient and the same refresh token was sent again with backoff — after the window, a rotated token sent again is a reuse, and the server revokes every session of the user. A 503, 521–523, 429 or 408 is unchanged: transient, the session kept. **Breaking:** a network failure on the first request is no longer transient on its own — it gets the same one immediate retry, and two in a row end the session.

## 0.7.1 — 2026-10-13

- `<RakomiProvider>` no longer reads the clock or draws a random value while it renders, so a Next.js app with Cache Components turned on (the default in the current `create-next-app` template) builds without wrapping the provider in `<Suspense>`.
- **A token refresh answered with an unreadable success response now ends the session instead of being retried.** When the token endpoint answers a refresh with a 2xx whose body cannot be read (not JSON, truncated, or missing `access_token` / `expires_in`), the server has already rotated the refresh token. The SDKs used to treat this as a transient failure and retry with the same, already spent refresh token, which the server treats as refresh-token reuse and answers by revoking every session of the user on every device. The SDKs now clear the local session and never send that refresh token again; the error is `REFRESH_FAILED` with `reason: 'revoked'` and the 2xx `status`. A 5xx, 429 or 408 response and a network failure are still transient: the session is kept and the refresh is retried with backoff. A sign-in code exchange answered the same way still fails with `CODE_EXCHANGE_FAILED`. `@rakomi/sdk-core` (re-exported by `@rakomi/react`) adds `unreadableRefreshResponseError(status, message)`, which builds that error. No `AuthError` variant or `reason` value changes.

## 0.7.0 — 2026-10-04

- **Issuer-bound signing keys.** New exports resolve an issuer's keys from its discovery document: `createIssuerJwksUriResolver`, `issuerDiscoveryUrls`, `extractJwksUri`, `IssuerMismatchError` and `discoveryOriginFor`. Discovery tries OAuth 2.0 Authorization Server Metadata first, then OpenID Connect Discovery, both path-aware, and uses a document only when its `issuer` equals the expected issuer exactly.
- **A server outage during token refresh no longer reads as a revoked session.** `refreshAccessToken()` and `parseTokenEndpointError()` now classify a refresh failure by what it means for the session:

## 0.6.0 — 2026-09-29

- **Security fix: `isSafeUrl()` rejects relative values that leave the current origin.** A value starting with `/` was accepted as a relative path unless it started with `//`, so backslash forms such as `/\evil.example` and a `/` followed by a tab or newline and another `/` were accepted even though browsers resolve them to another origin. Relative values must now resolve back to the current origin; ordinary paths (`/dashboard`, `/a/b?x=1#frag`) and allow-listed absolute URLs and deep links are unaffected. Packages that validate `returnTo` with `isSafeUrl()` pick up the fix through this dependency.
- **The JWKS cache picks up a rotated signing key.** `createJwksCache` now offers `withKeyRotationRetry(verify)`: it runs your verification against the cached key set and, when the only failure is that no cached key matches the token (`ERR_JWKS_NO_MATCHING_KEY`), refreshes the key set once and retries. Such a refresh happens at most once per 30-second window, so tokens carrying never-seen key ids cannot turn the verifier into a stream of JWKS requests. Previously a key rotated in after the last fetch was not found until the cached document expired (24 hours by default).
- **Passkey ceremonies no longer give up before the server does, and a timeout is its own error.**

## 0.5.0 — 2026-09-19

- **BREAKING (trust-model change).** `createAuthorizationEndpointCache()`'s discovery path now validates the fetched document's `issuer` field against the `baseUrl` it was requested for, per RFC 8414 §3.3 ("The 'issuer' value returned MUST be identical to the authorization server's issuer identifier value ... If these values are not identical, the data contained in the response MUST NOT be used") — strict equality (tolerating one trailing slash), never a prefix/substring match.
- **Correction to the issuer-trust model shipped in the immediately-preceding release.** The default expected `iss` (and, for `@rakomi/sdk-core`/`@rakomi/node` discovery, the trust anchor a fetched discovery document's `issuer` field must match) is now resolved from `baseUrl` through a platform-host-aware two-tier rule, not a bare pass-through of `baseUrl` itself:

# @rakomi/sdk-core
