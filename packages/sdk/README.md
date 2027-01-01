# @rakomi/node

Server-side Node.js SDK for [Rakomi](https://rakomi.com) — EU-native auth-as-a-service.

**Intended purpose & user:** for backend developers verifying Rakomi access tokens and webhook
signatures in a trusted Node.js runtime.

- **1 runtime dependency** — only [`jose`](https://github.com/panva/jose) for JWT/JWKS operations.
- **ESM-first** — ships as ES modules; CJS supported via Node.js `require(esm)`.
- **Result pattern** — `verifyToken()` / `verifyWebhook()` never throw; they return
  `{ ok: true, data }` or `{ ok: false, error }`.
- **Type-safe** — full TypeScript types with generic payload support.

## Ask your agent

Add the Rakomi MCP server to your coding agent, then ask it directly:

```sh
claude mcp add --transport http rakomi https://mcp.rakomi.com/mcp
```

"List the AI agents connected to my Rakomi tenant."

## Install

```bash
pnpm add @rakomi/node
```

Requires **Node.js 24+** (global `fetch` and Web Crypto — no polyfills, no runtime detection).

## Quick start

```typescript
import { RakomiClient } from '@rakomi/node';

const rakomi = new RakomiClient({
  apiKey: 'akm_live_xxx', // akm_test_* in development
  // The issuer of the environment whose tokens you accept: the exact `iss` they carry,
  // e.g. https://api.rakomi.com/t/tn_…
  issuer: process.env.RAKOMI_ISSUER!,
});

const result = await rakomi.verifyToken(token);
if (!result.ok) {
  console.error('Error:', result.error.code);
} else if (result.data.isM2M) {
  console.log('Client ID:', result.data.clientId); // an M2M token has no userId
} else {
  console.log('User ID:', result.data.userId);
}
```

API keys must start with `akm_live_` (production) or `akm_test_` (testing).

`issuer` has no default. Without it, `verifyToken()` and `middleware()` return `config/missing_issuer` and
accept no token, and the OAuth calls (code exchange, refresh, device flow, CIBA, token exchange) send nothing:
their endpoints are the ones the issuer's discovery document names. A client used only for the management API
needs no `issuer`. `verifyRakomiToken()` and
`verifyLogoutToken()` take `issuer` as a required option.

An `akm_test_` key acts on the test environment's data only; a record of the live environment answers `404`. The
account compliance endpoints (DPA, audit package, breach assessments, DPIAs and the like) need a live key; a test key
gets `404 auth/environment_not_permitted`. A user's data export works with a key of the user's environment.

## Secure defaults

Token signatures are verified with a fixed asymmetric algorithm (never read from the token header),
the signing-key set is fetched only from the pinned issuer host, and issuer/audience/expiry are
enforced. See the [Secure defaults](https://docs.rakomi.dev/sdk/secure-defaults/) guide.

The token endpoint, the device authorization endpoint, the CIBA endpoint and the revocation endpoint are used only when the
discovery document names them on its own origin (the origin it was read from); otherwise the
document is refused with `oauth/discovery_untrusted`, and no client secret, code or token is sent.
The same holds for `jwks_uri`. The same holds for the revocation endpoint.

Every request to the token endpoint ends after 10 seconds (connection, response and body), a refresh
after 6 seconds, so its one immediate retry still reaches the server while a lost answer is kept. A
request that times out returns `oauth/network_error`, a refresh or a key rotation
`auth/refresh_outcome_unknown`, also after a success the SDK cannot use. A `signal` ends the call at once with
`oauth/network_error` (a refresh already sent: `auth/refresh_outcome_unknown`), and nothing is retried. A
request already sent goes on in the background under its own time limit, and tokens it still brings that no
other call waits for are revoked. A runtime frozen after the response, such as a serverless function, may
stop that; those tokens then stay valid until they expire. After `auth/refresh_outcome_unknown` nobody knows
whether the server used the refresh token up: never send it again; the user may have to sign in again.
Set `timeoutMs` and `fetch` on the client, or `timeoutMs`, `signal` and `fetch` on a call:

```typescript
const rakomi = new RakomiClient({ apiKey, issuer, clientId, clientSecret, timeoutMs: 8000 });
const tokens = await rakomi.exchangeCode({ code, codeVerifier, redirectUri, signal: request.signal });
```

## Background agents

An agent that must keep working after its human has signed out asks for a background-agent grant
once, then renews its own access token. The grant exists only for a confidential agent client, in
a tenant whose policy allows it, on a plan that includes it.

```typescript
// 1. Ask the human: adds `offline_access` to the scope and sends `prompt=consent`.
const endpoint = await rakomi.resolveAuthorizationEndpoint(); // from the issuer's discovery document
if (!endpoint.ok) throw new Error(endpoint.error.code);
const url = rakomi.buildAuthorizeUrl({
  authorizationEndpoint: endpoint.data,
  redirectUri,
  codeChallenge,
  state,
  offlineAccess: true,
});

// 2. Renew, server-side, with the agent client's own credentials.
const renewed = await rakomi.refreshAgentToken({ refreshToken: stored });
if (renewed.ok) {
  await save(renewed.data.refreshToken); // single-use: store the successor FIRST
  use(renewed.data.accessToken);
} else if (renewed.error.code === 'auth/invalid_refresh_token') {
  // The grant has ended; ask the human again.
}
```

The refresh token is single-use. Presenting a consumed one ends the grant and every session of the
human. See [Background agents](https://docs.rakomi.dev/guides/background-agents/).

## Documentation

- [SDK reference](https://docs.rakomi.dev/sdk/) · [Quickstart](https://docs.rakomi.dev/getting-started/quickstart-sdk/)
- [Error codes](https://docs.rakomi.dev/sdk/errors/)

## Security & support

- Vulnerability reporting and the coordinated-disclosure policy: [`SECURITY.md`](./SECURITY.md).
- Dated support windows (CRA Art. 13(8)): [SDK Support & Lifecycle](https://rakomi.com/sdk-support).

## License

See [`LICENSE`](./LICENSE).
