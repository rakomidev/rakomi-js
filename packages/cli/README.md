# rakomi

The [Rakomi](https://rakomi.com) CLI. EU-native authentication as a service.

## Ask your agent

Add the Rakomi MCP server to your coding agent, then ask it directly:

```sh
claude mcp add --transport http rakomi https://mcp.rakomi.com/mcp
```

"List the AI agents connected to my Rakomi tenant."

## Getting started

```sh
npx rakomi login
```

Signs you in with your browser (loopback OAuth + PKCE). Add `--no-browser` on a headless/SSH
session to get a short code to enter on another device instead. If you don't already have a
`accounts.rakomi.com` session or an invitation link, pass `--tenant-id <uuid>` (or set
`RAKOMI_PLATFORM_TENANT_ID`) so sign-in knows which tenant to authenticate against — ask your
Rakomi administrator for the right value.

`rakomi login --tenant-admin` signs in to administer the tenants you own (for example their OAuth clients)
and their SSO connections (`/v1/sso/*`) from scripts and agents. It uses the browser only, binds its tokens
to a key kept on this machine (DPoP), and its access tokens are short-lived; tenant administration and SSO
changes are granted only if you own a tenant, reading SSO settings if you are a member of one, and every
request is checked against your role in the tenant you name. Concurrent `rakomi` processes refresh such a session
one at a time, so a refresh token is never presented twice.

`rakomi whoami` shows the tenant you signed in against ("Home tenant") and the tenant your other
commands should treat as active ("Active tenant") — including whether that active selection was
confirmed by the server or only remembered locally. `rakomi tenants memberships` lists every tenant
your account is a verified member of, with your role in each. `rakomi use <slug>` looks one up from
that list and remembers it — a slug you don't belong to fails with a plain "not found" rather than
confirming the tenant exists; `rakomi use <tenant-id>` (a full id) remembers it directly without a
lookup, and `--tenant <tenant-id>` overrides it for one command.

## Connect an AI agent

```sh
npx rakomi connect
```

Detects Claude Code and writes its config entry for you. Pass `--client <name>` for any other known
client — a config file is written in that client's own shape for one that supports it, or its own
connection steps are printed for a UI-only client (Claude Desktop, ChatGPT, JetBrains). Run
`rakomi --help` for the current client list. Read access works immediately once the client finishes
its own sign-in; write access is a separate step your tenant owner approves — see the
[Connect an AI Agent guide](https://docs.rakomi.dev/guides/connect-an-ai-agent).

Pass `--cimd-url <url>` (find it in your MCP client's own connection diagnostics) and `rakomi`
confirms the connection for you instead of leaving you to check the dashboard; add `--write` to
also request owner-granted write access once it's found. `--status --cimd-url <url>` re-checks
later without rewriting `.mcp.json` — the resume path when you weren't ready to approve yet.

## Provision a tenant

```sh
npx rakomi tenants create "Acme staging"
```

Creates a new tenant with you as the owner by default (`--owner me`) — no invitation round trip, and
the response includes a freshly minted API key (shown once — save it). Pass `--owner <email>` to hand
ownership to someone else instead; that requires a partner API credential (a `client_credentials`
token), sends a real invitation e-mail, and is refused under `--ci` — see
[Provision Tenants](https://docs.rakomi.dev/guides/provision-tenants) for both flows end to end.

## Commands

| Command | Description |
| --- | --- |
| `login` | sign in (browser by default; `--no-browser` for a device code) |
| `logout` | clear the local session |
| `whoami` | show the signed-in account, home tenant, and active tenant; after `login --ci`, the tenant, environment and trust policy of the CI session |
| `use <tenant-id-or-slug>` | remember a tenant locally for `whoami`/future commands; a slug is server-verified |
| `connect` | connect an MCP client (Claude Code, Claude Desktop, and others — see `--help`) to your tenant (read access) |
| `tenants create <name>` | create a tenant (`--owner me\|<email>`, `--slug <slug>`) |
| `tenants list` | list tenants you provisioned |
| `tenants memberships` | list tenants you're a verified member of |
| `tenants rename` | rename a tenant you own (`--tenant <tenant-id>`, `--env <environment>`, `--name <name>`; needs `login --tenant-admin`); prints the old and the new name |
| `oauth-clients create-bot-principal` | create a confidential `client_credentials` client and mark it as a bot-challenge principal (`--tenant <tenant-id>`, `--env <environment>`, `--name <name>`; needs `login --tenant-admin`); the secret goes to standard output only, and only into a pipe (never a terminal or a file) — pipe it into your secret manager, with `set -o pipefail` |
| `oauth-clients mark-bot-principal <id>` | mark an existing client (its record id) as a bot-challenge principal (`--tenant`, `--env`) |
| `oauth-clients list` | list the OAuth clients of a tenant's environment (`--tenant`, `--env`; `--json`); no secrets |

## Global options

| Option | Meaning |
| --- | --- |
| `--json` | machine-readable output |
| `--yes`, `--ci` | never prompt; fail fast on any step needing a human |
| `--dry-run` | print what would happen, make no writes or mutating calls |
| `--no-browser` | use the device-code flow instead of opening a browser |
| `--no-keychain` | store the session in a `0600` file instead of the OS keychain |
| `--tenant-id <uuid>` | (`login`) the tenant to sign in against, if `RAKOMI_PLATFORM_TENANT_ID` isn't set for you |
| `--tenant <tenant-id>` | override the active tenant for a single command (`whoami`; for `oauth-clients` and `tenants rename`, the tenant to act in) |
| `--env <environment>` | (`oauth-clients`, `tenants rename`) required — the slug of the tenant's environment to act in |
| `--client <name>` | (`connect`) one of the known MCP clients (`connect --help` prints the current list) — required when more than one applies |
| `--client <client-id>` | (`login`) sign in with this OAuth client (or set `RAKOMI_CLIENT_ID`) |
| `--issuer <url>` | (`login`) the issuer of that client when it is not the API URL's own, e.g. a tenant's (or set `RAKOMI_ISSUER`); its RFC 8414 metadata names the endpoints and the `iss` the sign-in must carry |
| `--name <server-name>` | (`connect`) the config key to write the entry under (default `rakomi`) — one name per workspace on a machine; a client keeps one login per server name |
| `--undo` | restore the config file `connect` last backed up (for the same `--name`) |
| `--cimd-url <url>` | (`connect`) the connecting client's own CIMD document URL — confirms/re-checks the connection |
| `--status` | (`connect`) re-check status only — needs `--cimd-url`, never rewrites the config file |
| `-h`, `--help` | show help |
| `-V`, `--version` | print the version |

## Caveats

- **Your session lives in your OS keychain** — macOS Keychain, the Linux Secret Service (via
  `secret-tool`), or a Data-Protection-API-encrypted file on Windows — whichever is available.
  On macOS the Keychain holds a random encryption key and the session itself is stored encrypted
  (AES-256-GCM) in a file in the CLI config directory. `rakomi whoami` names the exact backend in use. When none is available (or you pass
  `--no-keychain`, or `CI` is set), the CLI falls back to a `0600` file under
  `~/.config/rakomi/session.json` (or `RAKOMI_CONFIG_DIR` if set) and prints a one-line notice the
  first time it does. An existing `0600` file from an older install is imported into the keychain
  automatically, then removed. `rakomi logout` clears whichever backend is in use.
- **A `0600` file protects on macOS and Linux only.** On Windows the file mode has no effect, so the
  fallback file is readable under the normal access rules of your user profile; use the keychain
  backend there. A Windows file-permission lock for the fallback is not supported yet.
- **The key your tokens are bound to is stored, not hardware-protected.** The CLI binds its tokens
  to a key pair generated on this machine. The private key is kept in the same store as your session
  (the OS keychain, or the `0600` file when no keychain is used) and is never printed or logged. A
  key that cannot be exported at all (Secure Enclave, TPM) is not supported yet: Node.js has no
  built-in access to one and the CLI ships with no native modules.
- **The access token is never printed, logged, or included in `--json` output.**
- **No telemetry.** The CLI collects nothing and phones home about nothing beyond the Rakomi API
  calls a command actually needs to make.
- **`--owner <email>` sends a real invitation e-mail** — it always requires interactive
  confirmation and is refused under `--ci`.

## License

[MIT](./LICENSE) © CRE8EVE Sp. z o.o.
