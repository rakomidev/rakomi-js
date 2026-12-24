// SPDX-License-Identifier: MIT

import { KNOWN_CLIENTS } from './clients.js';

export interface OutputStream {
  write(text: string): void;
}

export function helpText(): string {
  const clientList = KNOWN_CLIENTS.join(' | ');
  return [
    'rakomi — the Rakomi CLI: sign in, connect an AI agent, and provision tenants',
    '',
    'Usage:',
    '  rakomi <command> [options]',
    '',
    'Commands:',
    '  login                    sign in (browser by default; --no-browser for a device code)',
    '    --ci                   sign in from CI via the runner\'s own OIDC identity (no browser/device code)',
    '    --oidc-token-file <p>  read the OIDC token from a file instead of the CI platform\'s own env',
    '    --tenant-id <uuid>     the tenant to authenticate against (or set RAKOMI_PLATFORM_TENANT_ID); required with --ci: the tenant whose trust policy to use',
    '    --tenant-admin         sign in to administer the tenants you own (short-lived, key-bound tokens; browser only)',
    '    --client <client-id>   sign in with this OAuth client (or set RAKOMI_CLIENT_ID)',
    '    --issuer <url>         the issuer of that client when it is not the API URL\'s own, e.g. a tenant\'s (or set RAKOMI_ISSUER)',
    '  logout                   clear the local session',
    '  whoami                   show the signed-in account, home tenant, and active tenant (after login --ci: tenant, environment, trust policy)',
    '  use <tenant-id-or-slug>  remember a tenant locally (whoami/future commands); a UUID is stored as-is, a slug is server-verified',
    '  upgrade                  open your current tenant\'s upgrade page in the browser',
    '  connect                  connect an MCP client to your tenant (read access)',
    '    --write                also request write access for the connected client',
    `    --client <name>        ${clientList} (required if more than one applies)`,
    '    --name <server-name>   the config key to write the entry under (default: rakomi) — one name per workspace on a machine',
    '    --undo                 restore the config file this command last backed up (for the same --name)',
    '    --cimd-url <url>       the connecting client\'s own CIMD document URL — confirms the connection',
    '    --status               re-check status only (needs --cimd-url; never rewrites the config file)',
    '  tenants create <name>    create a tenant (parent-tenant only; depth-1 enforced server-side)',
    '    --owner <me|email>     who becomes the new tenant\'s owner (default: me)',
    '    --slug <slug>          optional; auto-derived + suffixed if omitted',
    '  tenants list             list tenants you provisioned',
    '  tenants memberships      list tenants your account is a verified member of',
    '  tenants claim --ci       claim a temporary, self-expiring tenant under your own tenant',
    '    --tenant <id>          your own tenant to claim under (or run `rakomi use <tenant-id>` first)',
    '    --ttl-seconds <n>      how long the claim should live, in seconds (only for a freshly-created tenant)',
    '    --label <text>         optional label, stored and echoed back, never interpreted',
    '  tenants release --ci <tenant-id>  release a tenant claimed by `tenants claim`',
    '    --tenant <id>          the tenant it was claimed under (or run `rakomi use <tenant-id>` first)',
    '  tenants rename           rename a tenant you own (needs a `rakomi login --tenant-admin` session)',
    '    --tenant <tenant-id>   the tenant to rename (required)',
    '    --env <environment>    the slug of an environment of the tenant, e.g. live (required; the name is tenant-wide)',
    '    --name <name>          the new name (required); the server refuses a name that looks like a web or e-mail address',
    '  oauth-clients create-bot-principal  create a client_credentials client and mark it as a bot-challenge principal',
    '    --tenant <tenant-id>   the tenant (needs a `rakomi login --tenant-admin` session)',
    '    --env <environment>    the slug of the tenant\'s environment, e.g. live (required)',
    '    --name <name>          the client\'s name (required)',
    '                           the client secret goes to standard output only, and only into a pipe (never a terminal or a file)',
    '  oauth-clients mark-bot-principal <id>  mark an existing client (its record id) as a bot-challenge principal (--tenant, --env)',
    '  oauth-clients list       list the OAuth clients of a tenant\'s environment (--tenant, --env; --json)',
    '  mcp tools --ci --tenant-id <uuid>  list MCP read tools your CI identity can invoke (no login needed first)',
    '',
    'Global options:',
    '  --json                   machine-readable output',
    '  --yes, --ci              never prompt; fail fast on any step needing a human',
    '  --dry-run                print what would happen, make no writes or mutating calls',
    '  --no-browser             use the RFC 8628 device-code flow instead of opening a browser',
    '  --no-keychain            store the session in a 0600 file instead of the OS keychain',
    '  --tenant <id>            the tenant for this invocation (whoami, upgrade, tenants claim/release/rename, oauth-clients)',
    '  -h, --help               show this help and exit',
    '  -V, --version            print the version and exit',
    '',
    'Exit codes: 0 ok, 1 failure, 2 usage error, 3 not logged in, 4 needs a human (see --ci).',
    '',
  ].join('\n');
}

export function usageLine(): string {
  return 'Usage: rakomi <command> [options] (see --help)';
}
