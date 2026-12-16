/**
 * The magic-link device secret in the browser, derived from a key that cannot be read out.
 *
 * Each publishable key gets one HMAC-SHA-256 Web Crypto key, generated non-extractable and kept in
 * IndexedDB (stored by structured clone, so the key material never becomes a script-readable value).
 * A request draws a fresh random nonce; its device secret is the base64url HMAC of the nonce under
 * that key. Only the nonce is kept with the request record, so the record alone cannot produce the
 * secret: verify recomputes it in this browser, in any of its tabs, and nowhere else.
 */

const DB_NAME = 'rakomi-magic-link';
const STORE = 'device-keys';

/**
 * `value` without its trailing `=` padding, by a linear scan: the regex `/=+$/` backtracks in
 * polynomial time on a long run of `=` followed by another character (js/polynomial-redos).
 */
function withoutPadding(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 61) end--;
  return value.slice(0, end);
}

function base64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return withoutPadding(btoa(bin)).replace(/\+/g, '-').replace(/\//g, '_');
}

function ascii(text: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

/** Thrown when this browser offers no IndexedDB or no Web Crypto: magic-link sign-in fails closed. */
export class MagicLinkDeviceKeyUnavailable extends Error {
  constructor() {
    super('Magic-link sign-in needs IndexedDB and the Web Crypto API (HTTPS or localhost) in this browser.');
    this.name = 'MagicLinkDeviceKeyUnavailable';
  }
}

function platform(): { idb: IDBFactory; subtle: SubtleCrypto } {
  const idb = typeof indexedDB === 'undefined' ? undefined : indexedDB;
  const subtle = typeof crypto === 'undefined' ? undefined : crypto.subtle;
  if (!idb || !subtle || typeof crypto.getRandomValues !== 'function') throw new MagicLinkDeviceKeyUnavailable();
  return { idb, subtle };
}

function openDb(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    let blocked = false;
    const req = idb.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => {
      if (blocked) req.result.close();
      else resolve(req.result);
    };
    req.onerror = () => reject(req.error ?? new MagicLinkDeviceKeyUnavailable());
    req.onblocked = () => {
      blocked = true;
      reject(new MagicLinkDeviceKeyUnavailable());
    };
  });
}

function isHmacSigningKey(value: unknown): value is CryptoKey {
  if (!value || typeof value !== 'object') return false;
  const k = value as Partial<CryptoKey>;
  return k.type === 'secret' && k.extractable === false && k.algorithm?.name === 'HMAC' && Array.isArray(k.usages) && k.usages.includes('sign');
}

/**
 * The device key of `apiKey`. With `fresh`, a missing key is stored as `fresh` (in the same
 * transaction as the read, so two tabs asking at once end with one key); without it, a missing key
 * is `null`.
 */
async function deviceKey(idb: IDBFactory, apiKey: string, fresh: CryptoKey | null): Promise<CryptoKey | null> {
  const db = await openDb(idb);
  try {
    return await new Promise<CryptoKey | null>((resolve, reject) => {
      const tx = db.transaction(STORE, fresh ? 'readwrite' : 'readonly');
      const store = tx.objectStore(STORE);
      let found: CryptoKey | null = null;
      const read = store.get(apiKey);
      read.onsuccess = () => {
        if (isHmacSigningKey(read.result)) found = read.result;
        else if (fresh) {
          store.put(fresh, apiKey);
          found = fresh;
        }
      };
      tx.oncomplete = () => resolve(found);
      tx.onerror = () => reject(tx.error ?? new MagicLinkDeviceKeyUnavailable());
      tx.onabort = () => reject(tx.error ?? new MagicLinkDeviceKeyUnavailable());
    });
  } finally {
    db.close();
  }
}

async function secretFor(subtle: SubtleCrypto, key: CryptoKey, nonce: string): Promise<string> {
  return base64url(new Uint8Array(await subtle.sign('HMAC', key, ascii(nonce))));
}

/** A fresh nonce for a new magic-link request: 32 random bytes, base64url. Only this is kept in web storage. */
export function newMagicLinkNonce(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

/**
 * The device secret of a new magic-link request recorded with `nonce`, derived under this browser's
 * device key, created on first use. Throws {@link MagicLinkDeviceKeyUnavailable} without IndexedDB
 * or Web Crypto; never falls back to a secret kept in clear.
 */
export async function newMagicLinkDeviceSecret(apiKey: string, nonce: string): Promise<string> {
  const { idb, subtle } = platform();
  const fresh = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const key = await deviceKey(idb, apiKey, fresh);
  if (!key) throw new MagicLinkDeviceKeyUnavailable();
  return secretFor(subtle, key, nonce);
}

/**
 * The device secret of a request recorded with `nonce`, recomputed under this browser's device key;
 * `null` when the key is gone (site data cleared, another browser or profile) or cannot be used.
 */
export async function magicLinkDeviceSecret(apiKey: string, nonce: string): Promise<string | null> {
  try {
    const { idb, subtle } = platform();
    const key = await deviceKey(idb, apiKey, null);
    return key ? await secretFor(subtle, key, nonce) : null;
  } catch {
    return null;
  }
}
