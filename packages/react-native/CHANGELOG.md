## 0.12.0 — 2026-12-04

- A claimed `https` `redirectUri` now returns to the app on iOS 17.4+ and macOS 14.4+: the Expo adapter passes `preferUniversalLinks` to `expo-web-browser` (55.0.11 or later), which otherwise takes `https` as a custom callback scheme so the sign-in sheet never returns. On iOS before 17.4 and macOS before 14.4, where `ASWebAuthenticationSession` has no `https` callback, `startSocialSignIn` refuses an `https` `redirectUri` with `INVALID_CONFIG` (`redirect_uri_https_unsupported_os`) before the browser opens, as the Swift and Flutter SDKs do.
  - Breaking: `SystemBrowser` has a required `supportsHttpsCallback()` method; a custom adapter must implement it. `createBareRnAdapter` takes a required `platform` option (`Platform` from `react-native`) and refuses an `https` `redirectUri` on iOS and macOS, because `react-native-inappbrowser-reborn` passes only the scheme to `ASWebAuthenticationSession`; Android App Links are unaffected.
  - Breaking: the `expo` peer is `>=55` (was `>=54`) and `expo-web-browser` `>=55.0.11` is a new optional peer: earlier `expo-web-browser` versions cannot return a claimed `https` redirect on iOS.
- `signOut()` (`useAuth`, the provider context) returns a `SignOutResult`: `serverSession` is `'ended'` when the server confirmed the end, `'not_confirmed'` with `serverError` when it could not, `'none'` without a session; `browserSession` is `'ended'`, `'not_requested'`, `'not_needed'` or `'not_ended'` with `browserReason`. The revocation goes to the `revocation_endpoint` of the issuer's discovery document (the `revocationEndpoint` option still overrides it), and a transport failure, a 429 or a 5xx is retried twice, honouring a `Retry-After` up to five seconds.
  - With `browserPreferEphemeralSession: false`, and on Android in every mode (the browser tab shares the browser's cookies), `signOut()` ends the hosted login at the issuer's `end_session_endpoint` (OpenID Connect RP-Initiated Logout 1.0) with the ID token of the sign-in as `id_token_hint`, returning to the new `postLogoutRedirectUri` prop (default `redirectUri`); `endSessionTimeoutMs` bounds the wait. `signOut({ endBrowserSession: false })` skips it. `SystemBrowser.ephemeralSessionGuaranteed()` is a new optional adapter method (absent counts as `false`).
  - The ID token of a browser sign-in is verified (issuer, `aud` = the client, `sub` = the user) and kept for that hint; a token that fails fails the sign-in and the issued tokens are ended. `startSocialSignIn` returns it as `tokens.id_token`. `<SignIn>` now requests its documented default scope `openid profile email` and stores the session it gets.
  - `startSocialSignIn` applies the native redirect rules of the Swift and Flutter SDKs before the browser opens: plain `http` (loopback included) is refused, and a claimed `https` `redirectUri` must be a dotted DNS name on the default port without user information or a backslash. The callback must be the redirect URI sent, path included. An https redirect is detected from the parsed scheme. The Expo adapter reports no https callback on iOS and macOS when the installed `expo-web-browser` is older than 55.0.11.
  - Breaking: `signOut` returns `Promise<SignOutResult>` (was `Promise<void>`); `http` redirect URIs and `https` ones on `localhost`, an IP address, a single label or with a port are refused; `<RakomiProvider>` throws on a `postLogoutRedirectUri` it cannot use; without a `revocationEndpoint` option the revocation URL is no longer derived from `tokenEndpoint`.
- `<RakomiProvider browserPreferEphemeralSession>` now reaches the browser: `<SignIn>` passes it to `startSocialSignIn` (it was declared but never read, so `false` had no effect). The default stays `true`.
- A claimed `https` redirect URI (RFC 8252 §7.2) is documented and tested as the recommended `redirectUri`: `expo-web-browser` hands it to `ASWebAuthenticationSession` as an `https` callback on iOS 17.4+ and to a verified App Link on Android. The server reuses the user's stored consent for a claimed `https` redirect, so the consent screen no longer shows at every sign-in, which it does for a private-use scheme.

## 0.11.1 — 2026-12-03

- Security: a redirect URI the authorization server would refuse to register now fails where the app passes it, with the reason, instead of as an error page in the browser. The rules are the server's registration rules: `https`; `http` only on a loopback host (`127.0.0.1`, `[::1]`, `localhost`); a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g. `com.example.app:/callback`), never a bare scheme such as `myapp://`, which another app on the device can claim, nor one in an operating-system or browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`, `ms-…`, `x-apple…`; case-insensitive); no fragment and no `*`.
  - `@rakomi/sdk-core`: new `assertRedirectUriShape()`, `redirectUriShapeError()` and `InvalidRedirectUriError`; `buildAuthorizationUrl()` throws `InvalidRedirectUriError` for such a `redirectUri`.
  - `@rakomi/node`: `buildAuthorizeUrl()` throws, and `exchangeCode()` returns, an `oauth/invalid_request` error for such a `redirectUri`, before any request is sent.
  - `@rakomi/react`: `buildAuthorizeUrl()` and the social sign-in buttons throw `InvalidRedirectUriError`; the development preflight names the problem.
  - `@rakomi/react-native`: social sign-in returns an `INVALID_CONFIG` error before it opens the browser. A `redirectUri` in the single-slash form `com.example.app:/callback` now completes sign-in; the callback check previously required `://` and refused it.
  - Every URI these checks refuse is one the server refuses to register, so no working configuration changes.

## 0.11.0 — 2026-12-03

- Security: token verification no longer has a default issuer.
  - Breaking: `<RakomiProvider>` requires `issuer`: the issuer of your environment, the exact `iss` its tokens carry (for example `https://api.rakomi.com/t/tn_…`, or your custom domain). Without a valid one (an absolute `https` URL; `http` only on localhost) the provider throws at render. Previously the SDK expected an issuer derived from `baseUrl`, which for `https://api.rakomi.com`, any other rakomi.com host or a local development host is the issuer of the Rakomi platform tenant (Rakomi dashboard users), not of your environment: offline verification rejected your own tokens and would have accepted the platform tenant's.
  - Offline verification reads signing keys from the configured issuer's discovery document and rejects a token whose `iss` differs. With no issuer it accepts no token and fetches no keys.
- Security: sign-out now ends the session on the server, and a refresh no longer keeps a token after its session ends.
  - `signOut()` clears the session on the device first, then ends it on the server: it revokes the refresh token (`POST /oauth/revoke`, RFC 7009) and, when an access token is held in memory, calls `POST /v1/auth/logout`. This works in every state (signed in, after an error, before the stored session was restored), because the refresh token is read from storage. Both calls are best effort: a failed call does not fail `signOut()`, and the device is already cleared when they are sent. Previously `signOut()` only cleared the device, and the server session stayed valid until the refresh token expired.
  - Known limit: a session not issued to an OAuth client (a first-party sign-in, such as password or passkey) can only be ended on the server with its access token. If no access token is held in memory (for example, sign-out before the stored session was restored), or the access token is DPoP-bound, such a session is cleared on the device only and expires on the server.
  - When a refresh answer carries an access token the SDK cannot read, the session is cleared and the tokens in that answer are revoked. Previously the already-used refresh token stayed stored; presenting it again counts as refresh-token reuse, which makes the server end every session of the user.
  - A refresh still in flight when the user signs out, or when a new sign-in replaces the session, stores nothing, does not report the user as signed in, ends the tokens it received, and fails. Previously it stored its new refresh token after the sign-out and signed the user back in.

## 0.10.0 — 2026-11-26

- Breaking: (introduced in 0.9.0, missing from the 0.9.0 and 0.9.1 changelogs) `useRegister().register(email, password, consent)`.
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

- **A token refresh answered with an unreadable success response now ends the session instead of being retried.** When the token endpoint answers a refresh with a 2xx whose body cannot be read (not JSON, truncated, or missing `access_token` / `expires_in`), the server has already rotated the refresh token. The SDKs used to treat this as a transient failure and retry with the same, already spent refresh token, which the server treats as refresh-token reuse and answers by revoking every session of the user on every device. The SDKs now clear the local session and never send that refresh token again; the error is `REFRESH_FAILED` with `reason: 'revoked'` and the 2xx `status`. A 5xx, 429 or 408 response and a network failure are still transient: the session is kept and the refresh is retried with backoff. A sign-in code exchange answered the same way still fails with `CODE_EXCHANGE_FAILED`. `@rakomi/sdk-core` (re-exported by `@rakomi/react`) adds `unreadableRefreshResponseError(status, message)`, which builds that error. No `AuthError` variant or `reason` value changes.

## 0.7.0 — 2026-10-04

- **Breaking: offline token verification reads the expected issuer's own `jwks_uri`.** When `jwksUri` is not set, keys come from the expected issuer's discovery document instead of a fixed `/.well-known/jwks.json` next to the token endpoint, so a key published by any other issuer is never trusted. RS256, PS256 and ES256 (P-256) tokens verify; the header `alg` must equal the key's own `alg`. Persisted key sets are now stored per issuer, so the first verification after upgrading fetches the key set once.
- **The session survives a server outage during token refresh, including DPoP-bound sessions.**

## 0.6.0 — 2026-09-29

- **Offline token verification follows a signing-key rotation.** A token signed with a key published after the last JWKS fetch now triggers one refresh of the cached key set, at most once per 30 seconds, instead of failing until the cached document expires. Tokens signed with a key already in the cache verify as before, with no network call.
- **Passkey ceremonies follow the server's `timeout`, and a timeout is its own error.** The ceremony time budget now follows the `timeout` in the server's WebAuthn options (see `@rakomi/sdk-core`) instead of a fixed 60 seconds. When it elapses, the SDK asks your native module to cancel the request (`cancelPasskeyRequest`, as it already does for an abort) and returns `PASSKEY_CEREMONY_TIMED_OUT` instead of `PASSKEY_CEREMONY_CANCELLED`. Handle the new code wherever you branch on `error.code`; its `nextAction` is `retry`.

## 0.5.0 — 2026-09-19

- **BREAKING (offline verification trust-model change).** `TokenRuntime`'s offline JWT verification (`verifyAccessToken`, wired through `<RakomiProvider>`) now derives its default expected `iss` from the SDK's own configured `baseUrl` instead of a single hardcoded platform constant. A tenant that has bound its own custom domain as its issuer host is issued access tokens whose `iss` is that domain; the SDK now correctly expects and accepts that value by default, offline, without any consumer-side configuration.
- **Correction to the issuer-trust model shipped in the immediately-preceding release.** The default expected `iss` (and, for `@rakomi/sdk-core`/`@rakomi/node` discovery, the trust anchor a fetched discovery document's `issuer` field must match) is now resolved from `baseUrl` through a platform-host-aware two-tier rule, not a bare pass-through of `baseUrl` itself:

# @rakomi/react-native
