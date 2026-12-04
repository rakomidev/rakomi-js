# @rakomi/react

React SDK for Rakomi Auth — `<RakomiProvider>`, hooks, pre-built UI components.

- Zero runtime dependencies beyond `react` (peer).
- Typed public API (`AuthState`, `UserResource`, `SessionResource`, …).
- Pre-built `<SignIn>`, `<SignUp>`, `<UserButton>`, `<UserProfile>` with localisation.

## Ask your agent

Add the Rakomi MCP server to your coding agent, then ask it directly:

```sh
claude mcp add --transport http rakomi https://mcp.rakomi.com/mcp
```

"List the AI agents connected to my Rakomi tenant."

## Install

```bash
pnpm add @rakomi/react
```

## Quick start

```tsx
import { RakomiProvider, SignIn } from '@rakomi/react';

export function App() {
  return (
    <RakomiProvider clientId="01961234-5678-7abc-8def-0123456789ab" issuer="https://api.rakomi.com/t/tn_your_tenant">
      <SignIn />
    </RakomiProvider>
  );
}
```

## Bot challenge (Cloudflare Turnstile)

An environment can require a Cloudflare Turnstile token on sign-up, password sign-in and forgot-password
calls made with a publishable key. `<SignUp />` and `<SignIn />` handle it: when `GET /v1/auth/config`
says a challenge is required, they render the Turnstile widget with the environment's site key, keep the
submit button disabled until it is solved, and send the token. The script is loaded only then, from
`https://challenges.cloudflare.com`. A page with a Content Security Policy must allow that origin in
`script-src` and `frame-src`. The widget must be solved on a host of one of the environment's allowed
redirect URIs.

Headless: read `useAuthConfig().config?.botChallenge?.siteKey`, render the widget yourself and pass the
token to `signIn({ mode: 'direct', email, password, turnstileToken })`. A token is single-use. A refusal
is an `AuthError` with code `BOT_CHALLENGE_FAILED` and reason `missing`, `invalid` or `unavailable`.

## Localization

The SDK ships with 5 GA locales: **English (`en`)**, **Polish (`pl`)**, **German (`de`)**,
**French (`fr`)**, **Spanish (`es`)**.

### Explicit locale

```tsx
<RakomiProvider clientId="01961234-5678-7abc-8def-0123456789ab" issuer="https://api.rakomi.com/t/tn_your_tenant" locale="de">
  <SignIn />
</RakomiProvider>
```

### Per-component override

Every pre-built component (`SignIn`, `SignUp`, `UserButton`, `UserProfile`, `PricingTable`,
`SubscriptionManager`) also accepts its own optional `locale` prop, typed against the same 5-locale
`Locale` union as `RakomiProvider`. A component-level `locale` overrides the provider's locale for that
component only; omitted, it falls back to the provider's locale, then `'en'`.

### Tenant default (auto-detected)

Omit the `locale` prop — the SDK falls back to the tenant's configured default
locale (`GET /v1/public/tenant-config`), then the browser's `navigator.language`,
then `'en'`.

```tsx
<RakomiProvider clientId="01961234-5678-7abc-8def-0123456789ab" issuer="https://api.rakomi.com/t/tn_your_tenant">
  <SignIn />
</RakomiProvider>
```

### Custom translation overrides

Pass a partial `Translations` object via `translations` — missing keys fall through
to the selected locale dictionary, then to English.

```tsx
import { RakomiProvider } from '@rakomi/react';
import type { Translations } from '@rakomi/react';

const overrides: Partial<Translations> = {
  'signIn.title': 'Welcome back',
  'signIn.submitButton': 'Let me in',
};

<RakomiProvider clientId="01961234-5678-7abc-8def-0123456789ab" issuer="https://api.rakomi.com/t/tn_your_tenant" locale="en" translations={overrides}>
  <SignIn />
</RakomiProvider>;
```

Priority order (highest first):
1. Component-level override
2. `RakomiProvider translations` prop
3. Locale dictionary (`de` / `fr` / `es` / `pl` / `en`)
4. English fallback

### Plural forms

The SDK supports ICU-style plural patterns:

```tsx
// 2-form (en, de, es, fr)
'{count, plural, one {# item} other {# items}}'

// French uses CLDR: 0 and 1 are both "one".
// Polish 4-form (one / few / many / other):
'{count, plural, one {# sesja} few {# sesje} many {# sesji} other {# sesji}}'
```

### Error messages

If the API returns `message_localized` (see `error.message_localized`), render it
in preference to `error.message`:

```tsx
const text = err.message_localized ?? err.message;
```

`error.message` is always English (machine-oriented); `error.message_localized` is
optional — never substitute one for the other.

### Translation quality

DE / FR / ES translations are AI-generated and glossary-enforced for terminology
consistency. Report any end-user-facing translation bug via GitHub Issues —
corrections are rolled into the next minor release.

## Security & support

- Vulnerability reporting and the coordinated-disclosure policy: [`SECURITY.md`](./SECURITY.md).
- Dated support windows (CRA Art. 13(8)): [SDK Support & Lifecycle](https://rakomi.com/sdk-support).

## License

See [`LICENSE`](./LICENSE).
