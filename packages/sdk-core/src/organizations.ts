/**
 * Organizations client for the signed-in user.
 *
 * Platform-neutral wrapper around the `/v1/auth/me/organizations*` endpoints, which authenticate with the
 * user's own access token only (no API key), plus the public invitation lookup
 * `GET /v1/auth/org-invitations/{token}` that an invitee without an account uses before registering.
 *
 * Requests go through the injected `HttpClient`. The access token is presented per request by an
 * {@link AuthHeadersProvider}, so a DPoP-bound session (RFC 9449) sends a proof for exactly that method and
 * URL. No call is retried: accepting an invitation is single-use (a second accept answers 410), and
 * creating or inviting twice would act twice.
 *
 * Wire shapes are snake_case, as the API sends them (the same convention as the passkey types).
 * Failures never throw: every method resolves to `{ ok: true, data }` or `{ ok: false, error }`.
 */

import { extractRequestId } from './internal/request-id.js';
import { parseRetryAfterMs } from './passkeys/errors.js';
import type { AuthHeadersProvider } from './passkeys/http.js';
import type { HttpClient } from './types/adapters.js';

/** Built-in organization roles. A custom role's key is any other string. */
export type OrganizationRole = 'owner' | 'admin' | 'member';

/** Cursor pagination of a list response. */
export interface OrganizationPagination {
  next_cursor: string | null;
  has_more: boolean;
}

/** One organization the signed-in user belongs to. */
export interface MyOrganizationMembership {
  org_id: string;
  org_slug: string;
  org_name: string;
  /** The key of the member's role: owner, admin, member or a custom role's key. */
  org_role: string;
  membership_public_metadata?: unknown;
  expires_at?: string;
}

export interface MyOrganizationsList {
  data: MyOrganizationMembership[];
  pagination: OrganizationPagination;
  /** The `activeOrgId` hint when it names a live membership, otherwise `null`. */
  active_organization_id: string | null;
  /** Whether the tenant lets users create organizations themselves. */
  self_serve_creation_enabled: boolean;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  enrollment_mode: 'invite_only' | 'public' | 'public_with_approval';
  member_count: number;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  logo_url?: string;
  metadata?: unknown;
  allowed_email_domains?: string[];
  max_members_override?: number | null;
}

export interface OrganizationMember {
  id: string;
  org_id: string;
  user_id: string;
  role: OrganizationRole;
  role_id: string;
  status: 'active' | 'suspended';
  joined_at: string;
  expires_at?: string;
  membership_public_metadata?: unknown;
  /** Present only when the caller is an admin or owner. */
  email?: string;
  display_name?: string | null;
}

export interface OrganizationMembersList {
  data: OrganizationMember[];
  pagination: OrganizationPagination;
}

/** An invitation addressed to the signed-in user. */
export interface MyPendingOrganizationInvitation {
  id: string;
  org_id: string;
  org_name: string;
  org_slug: string;
  role: OrganizationRole;
  expires_at: string;
}

export interface MyPendingOrganizationInvitationsList {
  data: MyPendingOrganizationInvitation[];
  pagination: OrganizationPagination;
}

/** An invitation an organization admin sent and that is still open. */
export interface OrganizationPendingInvitation {
  id: string;
  invited_email: string;
  role: string;
  expires_at: string;
  created_at: string;
}

export interface OrganizationPendingInvitationsList {
  data: OrganizationPendingInvitation[];
  pagination: OrganizationPagination;
}

export interface SentOrganizationInvitation {
  id: string;
  org_id: string;
  invited_email: string;
  role: string;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface AcceptedOrganizationInvitation {
  org_id: string;
  role: string;
}

export interface ActiveOrganization {
  /** The organization now active, or `null` when the selection was cleared. */
  active_organization_id: string | null;
  org_role: string | null;
}

/** What the public invitation lookup tells an invitee. */
export interface OrganizationInvitationLookup {
  /** The address the invitation is locked to. */
  email: string;
  tenant_id: string;
  org_name: string;
  /** Whether that address already has an account: sign in when `true`, register with the locked address when `false`. */
  has_account: boolean;
}

export interface CreateOrganizationInput {
  name: string;
  /** Lowercase letters, digits and hyphens. Derived from `name` when omitted. */
  slug?: string;
}

export interface InviteOrganizationMemberInput {
  email: string;
  /** Defaults to `member` on the server. */
  role?: 'admin' | 'member';
}

export interface UpdateOrganizationMemberRoleInput {
  role?: OrganizationRole;
  /** ISO 8601 date-time in the future, or `null` to clear the expiry. */
  membershipExpiresAt?: string | null;
}

export interface OrganizationPageInput {
  cursor?: string;
  /** 1 to 100; the server default is 20. */
  limit?: number;
}

/**
 * Why a call failed.
 * - `api`: the server answered non-2xx; `code` is the server's error code and `status` its HTTP status.
 * - `network`: no response arrived.
 * - `request_not_authorized`: the access token could not be presented (signed out, refresh failed, DPoP proof
 *   could not be built); nothing was sent.
 * - `malformed_response`: a 2xx whose body is not the documented shape.
 * - `invalid_input`: an argument was empty or out of range; nothing was sent.
 */
export type OrganizationErrorKind = 'api' | 'network' | 'request_not_authorized' | 'malformed_response' | 'invalid_input';

export interface OrganizationError {
  kind: OrganizationErrorKind;
  /**
   * The server's error code (`organization/...`, `auth/...`) for `kind: 'api'`; otherwise a local code
   * (`sdk/network_error`, `sdk/request_not_authorized`, `sdk/malformed_response`, `sdk/invalid_input`).
   * Branch on `code` and `status`, never on `message`.
   */
  code: string;
  /** HTTP status, when the server answered. */
  status?: number;
  /**
   * Machine-readable text: `organizations_http_<status>` for `kind: 'api'` (the server's free-text `detail`
   * may name a person and is never copied here), a fixed description otherwise. Not a stable contract.
   */
  message: string;
  requestId?: string;
  /** From `Retry-After` (429, 503, …), when the server sent it. Never retried automatically. */
  retryAfterMs?: number;
}

export type OrganizationResult<T> = { ok: true; data: T } | { ok: false; error: OrganizationError };

export interface OrganizationsClientOptions {
  http: HttpClient;
  /** API base URL without a trailing slash. */
  baseUrl: string;
  /** Presents the signed-in user's access token on each request. */
  authHeaders: AuthHeadersProvider;
}

type CallOptions = { signal?: AbortSignal };

export interface OrganizationsClient {
  listMyOrganizations(input?: { activeOrgId?: string } & CallOptions): Promise<OrganizationResult<MyOrganizationsList>>;
  createMyOrganization(input: CreateOrganizationInput & CallOptions): Promise<OrganizationResult<Organization>>;
  /**
   * Validates the membership and records the organization as the user's most recently active one
   * (`null` clears it). It does not re-issue the access token: its `org_*` claims are unchanged until the
   * next token refresh.
   */
  setMyActiveOrganization(orgId: string | null, options?: CallOptions): Promise<OrganizationResult<ActiveOrganization>>;
  listMyPendingOrgInvitations(options?: CallOptions): Promise<OrganizationResult<MyPendingOrganizationInvitationsList>>;
  /** Single-use: a second accept answers 410. Never retried automatically. */
  acceptMyOrgInvitation(invitationId: string, options?: CallOptions): Promise<OrganizationResult<AcceptedOrganizationInvitation>>;
  declineMyOrgInvitation(invitationId: string, options?: CallOptions): Promise<OrganizationResult<void>>;
  listMyOrganizationMembers(orgId: string, input?: OrganizationPageInput & CallOptions): Promise<OrganizationResult<OrganizationMembersList>>;
  listMyOrganizationInvitations(orgId: string, options?: CallOptions): Promise<OrganizationResult<OrganizationPendingInvitationsList>>;
  inviteMyOrganizationMember(orgId: string, input: InviteOrganizationMemberInput & CallOptions): Promise<OrganizationResult<SentOrganizationInvitation>>;
  updateMyOrganizationMemberRole(orgId: string, userId: string, input: UpdateOrganizationMemberRoleInput & CallOptions): Promise<OrganizationResult<OrganizationMember>>;
  removeMyOrganizationMember(orgId: string, userId: string, options?: CallOptions): Promise<OrganizationResult<void>>;
  leaveMyOrganization(orgId: string, options?: CallOptions): Promise<OrganizationResult<void>>;
}

function fail(kind: OrganizationErrorKind, code: string, message: string, extra: Partial<OrganizationError> = {}): { ok: false; error: OrganizationError } {
  return { ok: false, error: { kind, code, message, ...extra } };
}

function invalid(what: string): { ok: false; error: OrganizationError } {
  return fail('invalid_input', 'sdk/invalid_input', `${what} is required and may not be blank, "." or ".."`);
}

async function readBody(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown;
  } catch {
    return null;
  }
}

/**
 * Map a non-2xx response: RFC 9457 `application/problem+json`, `code` at the top level. The `detail` is free
 * text that may name a person; it stays out of the error, which carries `organizations_http_<status>`.
 */
async function apiFailure(response: Response): Promise<{ ok: false; error: OrganizationError }> {
  const body = await readBody(response);
  const record = body !== null && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  const code = typeof record['code'] === 'string' && record['code'] !== '' ? record['code'] : `http_${response.status}`;
  const message = `organizations_http_${response.status}`;
  const requestId = extractRequestId(body);
  const retryAfterMs = parseRetryAfterMs(response.headers?.get?.('Retry-After') ?? null, Date.now());
  return fail('api', code, message, {
    status: response.status,
    ...(requestId !== undefined ? { requestId } : {}),
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
  });
}

interface SendInput {
  http: HttpClient;
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: Record<string, unknown>;
  authHeaders?: AuthHeadersProvider;
  signal?: AbortSignal;
}

async function send(input: SendInput): Promise<{ ok: true; response: Response } | { ok: false; error: OrganizationError }> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (input.body !== undefined) headers['Content-Type'] = 'application/json';
  if (input.authHeaders !== undefined) {
    try {
      Object.assign(headers, await input.authHeaders(input.method, input.url));
    } catch (err) {
      return fail('request_not_authorized', 'sdk/request_not_authorized', err instanceof Error ? err.message : 'the request could not be authorized');
    }
    const authorization = Object.entries(headers).find(([name]) => name.toLowerCase() === 'authorization')?.[1];
    if (typeof authorization !== 'string' || !/^\S+ \S+/.test(authorization.trim())) {
      return fail('request_not_authorized', 'sdk/request_not_authorized', 'no access token to present; nothing was sent');
    }
  }
  let response: Response;
  try {
    response = await input.http.fetch(input.url, {
      method: input.method,
      headers,
      ...(input.body === undefined ? {} : { body: JSON.stringify(input.body) }),
      ...(input.signal === undefined ? {} : { signal: input.signal }),
    });
  } catch (err) {
    return fail('network', 'sdk/network_error', err instanceof Error ? err.message : 'fetch failed');
  }
  if (!response.ok) return apiFailure(response);
  return { ok: true, response };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object';
}

/** Read a JSON object body and check the keys the contract promises are there. */
async function readObject<T>(response: Response, what: string, requiredKeys: readonly string[]): Promise<OrganizationResult<T>> {
  const body = await readBody(response);
  if (!isObject(body) || requiredKeys.some((key) => !(key in body))) {
    return fail('malformed_response', 'sdk/malformed_response', `${what} response malformed`, { status: response.status });
  }
  return { ok: true, data: body as T };
}

const enc = encodeURIComponent;

/** Empty, `.` and `..` are refused before sending: percent-encoding leaves dot segments intact. */
function badSegment(value: string): boolean {
  return typeof value !== 'string' || value.trim() === '' || value === '.' || value === '..';
}

/**
 * Build the organizations client for one signed-in session.
 *
 * Path parameters are percent-encoded. Access tokens and invitation tokens are never logged.
 */
export function createOrganizationsClient(options: OrganizationsClientOptions): OrganizationsClient {
  const { http, baseUrl, authHeaders } = options;
  const root = `${baseUrl}/v1/auth/me/organizations`;

  async function object<T>(
    method: SendInput['method'],
    url: string,
    what: string,
    keys: readonly string[],
    extra: { body?: Record<string, unknown>; signal?: AbortSignal } = {},
  ): Promise<OrganizationResult<T>> {
    const sent = await send({ http, url, method, authHeaders, ...extra });
    if (!sent.ok) return sent;
    return readObject<T>(sent.response, what, keys);
  }

  async function empty(method: SendInput['method'], url: string, signal?: AbortSignal): Promise<OrganizationResult<void>> {
    const sent = await send({ http, url, method, authHeaders, ...(signal === undefined ? {} : { signal }) });
    if (!sent.ok) return sent;
    return { ok: true, data: undefined };
  }

  const LIST_KEYS = ['data', 'pagination'] as const;

  return {
    listMyOrganizations(input = {}) {
      const query = input.activeOrgId === undefined ? '' : `?active_org_id=${enc(input.activeOrgId)}`;
      return object('GET', `${root}${query}`, 'list organizations', [...LIST_KEYS, 'active_organization_id'], { signal: input.signal });
    },

    createMyOrganization(input) {
      if (input.name === '') return Promise.resolve(invalid('name'));
      const body: Record<string, unknown> = { name: input.name };
      if (input.slug !== undefined) body['slug'] = input.slug;
      return object('POST', root, 'create organization', ['id', 'slug'], { body, signal: input.signal });
    },

    setMyActiveOrganization(orgId, callOptions = {}) {
      return object('PUT', `${root}/active`, 'set active organization', ['active_organization_id'], {
        body: { organization_id: orgId },
        signal: callOptions.signal,
      });
    },

    listMyPendingOrgInvitations(callOptions = {}) {
      return object('GET', `${root}/invitations`, 'list pending invitations', LIST_KEYS, { signal: callOptions.signal });
    },

    acceptMyOrgInvitation(invitationId, callOptions = {}) {
      if (badSegment(invitationId)) return Promise.resolve(invalid('invitationId'));
      return object('POST', `${root}/invitations/${enc(invitationId)}/accept`, 'accept invitation', ['org_id', 'role'], { signal: callOptions.signal });
    },

    declineMyOrgInvitation(invitationId, callOptions = {}) {
      if (badSegment(invitationId)) return Promise.resolve(invalid('invitationId'));
      return empty('DELETE', `${root}/invitations/${enc(invitationId)}`, callOptions.signal);
    },

    listMyOrganizationMembers(orgId, input = {}) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      const params = new URLSearchParams();
      if (input.cursor !== undefined) params.set('cursor', input.cursor);
      if (input.limit !== undefined) params.set('limit', String(input.limit));
      const query = params.toString();
      return object('GET', `${root}/${enc(orgId)}/members${query === '' ? '' : `?${query}`}`, 'list members', LIST_KEYS, { signal: input.signal });
    },

    listMyOrganizationInvitations(orgId, callOptions = {}) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      return object('GET', `${root}/${enc(orgId)}/invitations`, 'list invitations', LIST_KEYS, { signal: callOptions.signal });
    },

    inviteMyOrganizationMember(orgId, input) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      if (input.email === '') return Promise.resolve(invalid('email'));
      const body: Record<string, unknown> = { email: input.email };
      if (input.role !== undefined) body['role'] = input.role;
      return object('POST', `${root}/${enc(orgId)}/members/invite`, 'invite member', ['id', 'invited_email'], { body, signal: input.signal });
    },

    updateMyOrganizationMemberRole(orgId, userId, input) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      if (badSegment(userId)) return Promise.resolve(invalid('userId'));
      const body: Record<string, unknown> = {};
      if (input.role !== undefined) body['role'] = input.role;
      if (input.membershipExpiresAt !== undefined) body['membership_expires_at'] = input.membershipExpiresAt;
      return object('PATCH', `${root}/${enc(orgId)}/members/${enc(userId)}`, 'update member', ['id', 'user_id'], { body, signal: input.signal });
    },

    removeMyOrganizationMember(orgId, userId, callOptions = {}) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      if (badSegment(userId)) return Promise.resolve(invalid('userId'));
      return empty('DELETE', `${root}/${enc(orgId)}/members/${enc(userId)}`, callOptions.signal);
    },

    leaveMyOrganization(orgId, callOptions = {}) {
      if (badSegment(orgId)) return Promise.resolve(invalid('orgId'));
      return empty('DELETE', `${root}/${enc(orgId)}/members/me`, callOptions.signal);
    },
  };
}

export interface ValidateOrgInvitationInput {
  http: HttpClient;
  baseUrl: string;
  /** The invitation token from the link in the invitation e-mail. */
  token: string;
  signal?: AbortSignal;
}

/**
 * Look up an organization invitation by the token in its e-mail link. Public: no access token and no API key
 * is sent, so an invitee without an account can call it. When `has_account` is `false`, register with the
 * returned `email`; when `true`, sign in and accept the invitation from {@link OrganizationsClient.listMyPendingOrgInvitations}.
 * An unknown, expired or used token answers `404`.
 */
export async function validateOrgInvitation(input: ValidateOrgInvitationInput): Promise<OrganizationResult<OrganizationInvitationLookup>> {
  if (badSegment(input.token)) return invalid('token');
  const sent = await send({
    http: input.http,
    url: `${input.baseUrl}/v1/auth/org-invitations/${enc(input.token)}`,
    method: 'GET',
    ...(input.signal === undefined ? {} : { signal: input.signal }),
  });
  if (!sent.ok) return sent;
  return readObject<OrganizationInvitationLookup>(sent.response, 'invitation lookup', ['email', 'org_name', 'has_account']);
}
