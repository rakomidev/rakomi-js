'use client';

import { useMemo, useRef } from 'react';

import {
  createOrganizationsClient,
  type OrganizationInvitationLookup,
  type OrganizationResult,
  type OrganizationsClient,
  validateOrgInvitation,
} from '@rakomi/sdk-core';

import { useRakomiInternals } from '../internal/use-auth-internals.js';
import { createSdkHttpClient } from '../lib/http-client-adapter.js';
import { useAuth } from './use-auth.js';

export interface UseOrganizationsResult extends OrganizationsClient {
  /**
   * Look up an organization invitation by the token in its e-mail link. Public: sends no access token, so it
   * works for an invitee who is not signed in (and may not have an account yet).
   */
  validateOrgInvitation: (token: string, options?: { signal?: AbortSignal }) => Promise<OrganizationResult<OrganizationInvitationLookup>>;
}

/**
 * The signed-in user's organizations: list and create organizations, choose the active one, answer
 * invitations, and (for an admin or owner) manage members and invitations.
 *
 * Every method resolves to `{ ok: true, data }` or `{ ok: false, error }` and never throws. A call made
 * while signed out resolves `error.kind === 'request_not_authorized'` without any request being sent.
 * The returned object is stable across renders. Call `useOrganizations()` inside `<RakomiProvider>`.
 *
 * Changing the active organization with `setMyActiveOrganization` records the user's choice; it does not
 * re-issue the access token, so the `org_*` claims that `useOrganization()` reads change at the next token
 * refresh.
 */
export function useOrganizations(): UseOrganizationsResult {
  const auth = useAuth();
  const { baseUrl } = useRakomiInternals();
  const getTokenRef = useRef(auth.getToken);
  getTokenRef.current = auth.getToken;

  return useMemo(() => {
    const http = createSdkHttpClient();
    const client = createOrganizationsClient({
      http,
      baseUrl,
      authHeaders: async () => {
        const token = await getTokenRef.current();
        if (!token.ok) {
          throw new Error('message' in token.error ? token.error.message : token.error.code);
        }
        return { Authorization: `Bearer ${token.token}` };
      },
    });
    return {
      ...client,
      validateOrgInvitation: (token, options = {}) =>
        validateOrgInvitation({ http, baseUrl, token, ...(options.signal === undefined ? {} : { signal: options.signal }) }),
    };
  }, [baseUrl]);
}
