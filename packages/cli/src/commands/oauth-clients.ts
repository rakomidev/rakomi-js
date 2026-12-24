// SPDX-License-Identifier: MIT

import { type CliEnv, DEFAULT_PLATFORM_TENANT_ID, platformTenantId, TENANT_ADMIN_CLIENT_ID } from '../env.js';
import { CliError, EXIT, NotLoggedInError, UsageError } from '../errors.js';
import type { HttpDeps } from '../http.js';
import { resolveDpopKey } from '../install-key.js';
import { createClientCredentialsClient, listOAuthClients, markBotChallengePrincipal, type TenantAdminCall } from '../oauth-clients-client.js';
import type { KeyStore, SessionStore } from '../session.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NAME_MAX_LENGTH = 100;

/** A server-supplied value for a tab-separated line: control characters (tabs, newlines, escape sequences) become spaces. */
function printable(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ');
}

export interface OAuthClientsDeps extends HttpDeps {
  readonly env: CliEnv;
  readonly session: SessionStore;
  readonly keys: KeyStore;
  readonly dryRun: boolean;
  readonly json?: boolean;
  /** Whether standard output is a pipe or a socket; the secret is written only to one. */
  readonly stdoutIsPipe: boolean;
  readonly stdout: { write(s: string): void };
  readonly stderr: { write(s: string): void };
}

export interface TenantEnvironmentArgs {
  readonly tenantId?: string;
  readonly environment?: string;
}

export interface CreateBotPrincipalArgs extends TenantEnvironmentArgs {
  readonly name?: string;
}

function requireTenantAndEnvironment(command: string, args: TenantEnvironmentArgs): { tenantId: string; environment: string } {
  if (!args.tenantId) throw new UsageError(`rakomi oauth-clients ${command}: --tenant <tenant-id> is required.`);
  if (!UUID.test(args.tenantId)) throw new UsageError(`rakomi oauth-clients ${command}: --tenant must be a tenant id (a UUID), got "${args.tenantId}".`);
  const environment = args.environment?.trim();
  if (!environment) {
    throw new UsageError(`rakomi oauth-clients ${command}: --env <environment> is required (the slug of the tenant's environment, e.g. live).`);
  }
  return { tenantId: args.tenantId, environment };
}

/** The platform tenant has no bot-challenge principal (the server answers 422); refused here before any request. */
function refusePlatformTenant(deps: OAuthClientsDeps, command: string, tenantId: string): void {
  const platform = new Set([DEFAULT_PLATFORM_TENANT_ID, platformTenantId(deps.env)].filter((id): id is string => id !== undefined).map((id) => id.toLowerCase()));
  if (platform.has(tenantId.toLowerCase())) {
    throw new UsageError(`rakomi oauth-clients ${command}: ${tenantId} is the Rakomi platform tenant, which cannot have a bot-challenge principal.`);
  }
}

/**
 * The tenant-administration session as it is NOW, DPoP-bound, or a `NotLoggedInError` naming the sign-in that gives one.
 * Shared with `rakomi tenants rename`.
 */
export function tenantAdminCall(deps: { readonly session: SessionStore; readonly keys: KeyStore }, tenantId: string, environment: string): TenantAdminCall {
  const session = deps.session.read();
  const dpop = session && session.client_id === TENANT_ADMIN_CLIENT_ID ? resolveDpopKey(deps.keys, session) : undefined;
  if (!session || !dpop) {
    throw new NotLoggedInError('This command needs a tenant-administration session bound to this machine. Run `rakomi login --tenant-admin` first.');
  }
  return { apiBaseUrl: session.api_base_url, accessToken: session.access_token, dpop, tenantId, environment };
}

function refuseNonPipeStdout(deps: OAuthClientsDeps, command: string): void {
  if (!deps.stdoutIsPipe) {
    throw new UsageError(
      `rakomi oauth-clients ${command} writes the client secret to standard output, and only into a pipe: it refuses a terminal ` +
        'and a file. Pipe it into your secret manager instead, e.g. ' +
        '`set -o pipefail; rakomi oauth-clients create-bot-principal ... | <secret-manager-command>`.',
    );
  }
}

export async function runOAuthClientsCreateBotPrincipal(deps: OAuthClientsDeps, args: CreateBotPrincipalArgs): Promise<void> {
  const command = 'create-bot-principal';
  const { tenantId, environment } = requireTenantAndEnvironment(command, args);
  const name = args.name?.trim();
  if (!name) throw new UsageError(`rakomi oauth-clients ${command}: --name <name> is required.`);
  if (name.length > NAME_MAX_LENGTH) throw new UsageError(`rakomi oauth-clients ${command}: --name must be at most ${NAME_MAX_LENGTH} characters.`);
  refusePlatformTenant(deps, command, tenantId);

  if (deps.dryRun) {
    deps.stderr.write(
      `Would create the confidential client_credentials client "${name}" in tenant ${tenantId}, environment ${environment}, ` +
        'and mark it as a bot-challenge principal. No request sent (--dry-run).\n',
    );
    return;
  }
  refuseNonPipeStdout(deps, command);

  const created = await createClientCredentialsClient(deps, tenantAdminCall(deps, tenantId, environment), name);
  if (typeof created.client_secret !== 'string' || created.client_secret.length === 0) {
    throw new CliError(`The OAuth client ${created.client_id} (id ${created.id}) was created, but the API returned no client secret.`, EXIT.FAIL);
  }
  deps.stdout.write(created.client_secret);
  deps.stderr.write(`Created OAuth client ${created.client_id} (id ${created.id}) in environment ${created.environment}; its secret was written to standard output.\n`);

  const notMarked = (cause: string): CliError =>
    new CliError(`The OAuth client ${created.client_id} (id ${created.id}) was created, but it is NOT marked as a bot-challenge principal: ${cause}`, EXIT.FAIL);
  if (!UUID.test(created.id)) throw notMarked(`the API returned a client record id that is not a UUID ("${created.id}").`);

  let marked: boolean;
  try {
    marked = await markBotChallengePrincipal(deps, tenantAdminCall(deps, tenantId, environment), created.id);
  } catch (e) {
    const cause = e instanceof CliError ? e.message : 'an unexpected error occurred.';
    throw notMarked(`${cause}\nRetry the mark with: rakomi oauth-clients mark-bot-principal ${created.id} --tenant ${tenantId} --env ${environment}`);
  }
  if (!marked) {
    throw notMarked(`the API did not confirm the mark.\nRetry the mark with: rakomi oauth-clients mark-bot-principal ${created.id} --tenant ${tenantId} --env ${environment}`);
  }
  deps.stderr.write(`Marked ${created.client_id} as a bot-challenge principal.\n`);
}

export async function runOAuthClientsMarkBotPrincipal(deps: OAuthClientsDeps, args: TenantEnvironmentArgs & { readonly clientRecordId?: string }): Promise<void> {
  const command = 'mark-bot-principal';
  if (!args.clientRecordId) throw new UsageError(`Usage: rakomi oauth-clients ${command} <client-record-id> --tenant <tenant-id> --env <environment>`);
  if (!UUID.test(args.clientRecordId)) {
    throw new UsageError(`rakomi oauth-clients ${command}: the client record id must be a UUID (the "id" field, not the client_id), got "${args.clientRecordId}".`);
  }
  const { tenantId, environment } = requireTenantAndEnvironment(command, args);
  refusePlatformTenant(deps, command, tenantId);
  if (deps.dryRun) {
    deps.stderr.write(`Would mark the OAuth client ${args.clientRecordId} in tenant ${tenantId}, environment ${environment}, as a bot-challenge principal. No request sent (--dry-run).\n`);
    return;
  }
  const marked = await markBotChallengePrincipal(deps, tenantAdminCall(deps, tenantId, environment), args.clientRecordId);
  if (!marked) throw new CliError(`Could not mark the OAuth client ${args.clientRecordId}: the API did not confirm the mark.`, EXIT.FAIL);
  deps.stderr.write(`Marked the OAuth client ${args.clientRecordId} as a bot-challenge principal.\n`);
}

/** `rakomi oauth-clients list` — read-only; no secret is part of the answer. */
export async function runOAuthClientsList(deps: OAuthClientsDeps, args: TenantEnvironmentArgs): Promise<void> {
  const { tenantId, environment } = requireTenantAndEnvironment('list', args);
  const clients = (await listOAuthClients(deps, () => tenantAdminCall(deps, tenantId, environment))).map((c) => ({
    id: c.id,
    client_id: c.client_id,
    name: c.name,
    environment: c.environment,
    client_type: c.client_type,
    grant_types: c.grant_types,
    bot_challenge_exempt: c.bot_challenge_exempt === true,
  }));
  if (deps.json) {
    deps.stdout.write(JSON.stringify({ data: clients }) + '\n');
    return;
  }
  if (clients.length === 0) {
    deps.stderr.write(`No OAuth clients in environment ${environment}.\n`);
    return;
  }
  const line = (c: (typeof clients)[number]): string =>
    [c.id, c.client_id, printable(c.name), c.client_type, c.grant_types.join(','), c.bot_challenge_exempt ? 'bot-challenge-principal' : '-'].join('\t');
  deps.stdout.write(clients.map(line).join('\n') + '\n');
}
