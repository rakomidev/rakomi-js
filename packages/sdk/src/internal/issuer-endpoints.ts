
import {
  CONFIG_MISSING_ISSUER,
  OAUTH_DISCOVERY_UNAVAILABLE,
  OAUTH_DISCOVERY_UNTRUSTED,
  OAUTH_ENDPOINT_MISSING,
} from '../errors.js';
import type { SdkError, VerifyResult } from '../types.js';
import { discoveryOriginFor } from './issuer.js';
import { issuerDiscoveryUrls } from './issuer-jwks.js';
import { isValidRequestTimeoutMs, type RequestSignal, requestSignal, requestTimeoutMs } from './request-timeout.js';

/** The endpoints of the discovery document this SDK may call. */
export type IssuerEndpointName =
  | 'authorization_endpoint'
  | 'token_endpoint'
  | 'device_authorization_endpoint'
  | 'backchannel_authentication_endpoint'
  | 'revocation_endpoint';

const ENDPOINT_NAMES: readonly IssuerEndpointName[] = [
  'authorization_endpoint',
  'token_endpoint',
  'device_authorization_endpoint',
  'backchannel_authentication_endpoint',
  'revocation_endpoint',
];

type IssuerEndpoints = Partial<Record<IssuerEndpointName, string>>;

/** Endpoints that receive the client's credentials, a code or a token: on the document's origin, or the document is refused. */
const SAME_ORIGIN_ENDPOINTS: ReadonlySet<IssuerEndpointName> = new Set([
  'token_endpoint',
  'device_authorization_endpoint',
  'backchannel_authentication_endpoint',
  'revocation_endpoint',
]);

/** Default limit of one discovery read (both well-known URLs). */
export const DISCOVERY_TIMEOUT_MS = 5000;

/** How one discovery read is bounded: the caller's time limit and signal. */
export interface DiscoveryRequestOptions {
  /** Time limit of the whole read in milliseconds (default 5 000); an unusable value (0, NaN, out of range) uses the default. */
  timeoutMs?: number;
  /** Cancels the read. */
  signal?: AbortSignal;
  /** The `fetch` the read is sent with (a proxy agent, instrumentation, tests). Default: the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}
const CACHE_TTL_MS = 60 * 60 * 1000;
/** A failed read is kept this long, so a refresh loop against a document that is down stays cheap. */
const FAILURE_TTL_MS = 5000;
const MAX_DOCUMENT_BYTES = 64 * 1024;

interface CacheEntry {
  result: VerifyResult<IssuerEndpoints>;
  expiresAt: number;
}

/** Discovered documents by `issuerEndpointCacheKey`. Internal: tests seed it through their fixture. */
export const issuerEndpointCache = new Map<string, CacheEntry>();
const inFlight = new Map<string, Promise<VerifyResult<IssuerEndpoints>>>();
/** What each caller's own `fetch` read: a proxy or a mock never answers for the other callers. */
let ownFetchCaches = new WeakMap<typeof globalThis.fetch, Map<string, CacheEntry>>();

function ownFetchCache(ownFetch: typeof globalThis.fetch): Map<string, CacheEntry> {
  let cache = ownFetchCaches.get(ownFetch);
  if (cache === undefined) {
    cache = new Map();
    ownFetchCaches.set(ownFetch, cache);
  }
  return cache;
}

function freshEntry(cache: Map<string, CacheEntry>, key: string): CacheEntry | undefined {
  const entry = cache.get(key);
  return entry !== undefined && Date.now() < entry.expiresAt ? entry : undefined;
}

/** The cache key of `issuer`'s document read from `baseUrl` (platform issuer) or its own origin. */
export function issuerEndpointCacheKey(issuer: string, baseUrl: string | undefined): string {
  return `${issuer} ${discoveryOriginFor(issuer, baseUrl) ?? ''}`;
}

function isLoopback(url: URL): boolean {
  return url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
}

/** Drops a body that is not read; a stream that already failed has nothing left to release. */
async function discard(body: ReadableStream<Uint8Array> | null): Promise<void> {
  try {
    await body?.cancel();
  } catch {
  }
}

function isCallableUrl(value: unknown, documentIsLoopback: boolean): boolean {
  if (typeof value !== 'string') return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username !== '' || url.password !== '' || url.hash !== '') return false;
  if (url.protocol === 'https:') return true;
  return documentIsLoopback && url.protocol === 'http:' && isLoopback(url);
}

/** The body as JSON, or why it is not read: over MAX_DOCUMENT_BYTES, a failed or stalled stream, or not JSON. */
async function readJson(response: Response): Promise<{ ok: true; doc: unknown } | { ok: false; problem: string }> {
  const tooLarge = { ok: false as const, problem: 'the document is too large' };
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_DOCUMENT_BYTES) {
    await discard(response.body);
    return tooLarge;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (response.body !== null) {
    const reader = response.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_DOCUMENT_BYTES) {
          await reader.cancel().catch(() => undefined);
          return tooLarge;
        }
        chunks.push(value);
      }
    } catch (err) {
      return { ok: false, problem: err instanceof Error ? err.message : 'the document body failed' };
    }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { ok: true, doc: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return { ok: false, problem: 'the document is not JSON' };
  }
}

/** The callable endpoints of a document whose `issuer` equals `issuer`, or why it is refused. */
function endpointsOf(doc: unknown, issuer: string, documentUrl: string): VerifyResult<IssuerEndpoints> {
  const documentIsLoopback = isLoopback(new URL(documentUrl));
  const record = (typeof doc === 'object' && doc !== null ? doc : {}) as Record<string, unknown>;
  if (typeof record.issuer !== 'string' || record.issuer !== issuer) {
    return {
      ok: false,
      error: OAUTH_DISCOVERY_UNTRUSTED(
        `the document names issuer ${JSON.stringify(record.issuer)}, expected "${issuer}"`,
      ),
    };
  }
  const endpoints: IssuerEndpoints = {};
  for (const name of ENDPOINT_NAMES) {
    const value = record[name];
    if (value === undefined || value === null || value === '') continue;
    if (!isCallableUrl(value, documentIsLoopback)) {
      return {
        ok: false,
        error: OAUTH_DISCOVERY_UNTRUSTED(`${name} must be an https URL without credentials or fragment`),
      };
    }
    const onDocumentOrigin = new URL(value as string).origin === new URL(documentUrl).origin;
    if (SAME_ORIGIN_ENDPOINTS.has(name) && !onDocumentOrigin) {
      return {
        ok: false,
        error: OAUTH_DISCOVERY_UNTRUSTED(`${name} must be on the origin of the discovery document`),
      };
    }
    endpoints[name] = new URL(value as string).href;
  }
  return { ok: true, data: endpoints };
}

/** The answer of a read cut short by its signal: cancelled by the caller, or out of time. */
function abortedRead(control: RequestSignal): VerifyResult<IssuerEndpoints> {
  return {
    ok: false,
    error: OAUTH_DISCOVERY_UNAVAILABLE(
      control.cancelledByCaller()
        ? 'the request was cancelled by the caller'
        : `the discovery document did not answer within ${control.timeoutMs} ms`,
    ),
  };
}

async function readEndpoints(
  issuer: string,
  discoveryOrigin: string | undefined,
  control: RequestSignal,
  fetchImpl: typeof globalThis.fetch = fetch,
): Promise<VerifyResult<IssuerEndpoints>> {
  let urls: string[];
  try {
    urls = issuerDiscoveryUrls(issuer, discoveryOrigin);
  } catch {
    return { ok: false, error: CONFIG_MISSING_ISSUER() };
  }
  let lastProblem = 'no discovery document at either well-known URL';
  for (const url of urls) {
    if (control.signal.aborted) return abortedRead(control);
    let response: Response;
    try {
      response = await fetchImpl(url, {
        headers: { Accept: 'application/json' },
        redirect: 'error',
        signal: control.signal,
      });
    } catch (err) {
      if (control.signal.aborted) return abortedRead(control);
      lastProblem = err instanceof Error ? err.message : 'network error';
      continue;
    }
    if (response.status === 404) {
      await discard(response.body);
      continue;
    }
    if (!response.ok) {
      await discard(response.body);
      lastProblem = `HTTP ${response.status}`;
      continue;
    }
    const body = await readJson(response);
    if (!body.ok) {
      if (control.signal.aborted) return abortedRead(control);
      lastProblem = body.problem;
      continue;
    }
    return endpointsOf(body.doc, issuer, url);
  }
  return { ok: false, error: OAUTH_DISCOVERY_UNAVAILABLE(lastProblem) };
}

function keep(cache: Map<string, CacheEntry>, key: string, read: VerifyResult<IssuerEndpoints>): void {
  cache.set(key, { result: read, expiresAt: Date.now() + (read.ok ? CACHE_TTL_MS : FAILURE_TTL_MS) });
}

/**
 * The endpoint `name` of `issuer`, read from its verified discovery document (fetched from
 * `baseUrl` for a platform issuer, from the issuer's own origin otherwise). A trusted document is
 * kept for an hour, a failure for five seconds. `request` bounds a read: its `timeoutMs` and
 * `signal` (see the file header). A read by `request.fetch` is kept for that `fetch` only; it still uses a
 * trusted document the global `fetch` read. Never rejects.
 */
export async function resolveIssuerEndpoint(
  issuer: string | undefined,
  baseUrl: string | undefined,
  name: IssuerEndpointName,
  request: DiscoveryRequestOptions = {},
): Promise<VerifyResult<string>> {
  if (issuer === undefined || issuer === '') return { ok: false, error: CONFIG_MISSING_ISSUER() };
  const origin = discoveryOriginFor(issuer, baseUrl);
  const key = issuerEndpointCacheKey(issuer, baseUrl);

  let result: VerifyResult<IssuerEndpoints>;
  const cache = request.fetch === undefined ? issuerEndpointCache : ownFetchCache(request.fetch);
  const shared = freshEntry(issuerEndpointCache, key);
  const hit = request.fetch === undefined || shared?.result.ok === true ? shared : freshEntry(cache, key);
  const callerBound =
    request.signal !== undefined || request.fetch !== undefined || isValidRequestTimeoutMs(request.timeoutMs);
  if (hit !== undefined) {
    result = hit.result;
  } else if (callerBound) {
    const control = requestSignal(request.signal, requestTimeoutMs(request.timeoutMs, DISCOVERY_TIMEOUT_MS));
    result = await readEndpoints(issuer, origin, control, request.fetch);
    if (result.ok || !control.signal.aborted) keep(cache, key, result);
  } else {
    let pending = inFlight.get(key);
    if (pending === undefined) {
      pending = readEndpoints(issuer, origin, requestSignal(undefined, DISCOVERY_TIMEOUT_MS))
        .then((read) => {
          keep(issuerEndpointCache, key, read);
          return read;
        })
        .finally(() => inFlight.delete(key));
      inFlight.set(key, pending);
    }
    result = await pending;
  }
  if (!result.ok) return result;
  const endpoint = result.data[name];
  if (endpoint === undefined) {
    const error: SdkError = OAUTH_ENDPOINT_MISSING(name);
    return { ok: false, error };
  }
  return { ok: true, data: endpoint };
}

/** Forget every discovered document. */
export function clearIssuerEndpointCache(): void {
  issuerEndpointCache.clear();
  ownFetchCaches = new WeakMap();
  inFlight.clear();
}
