
import type { DpopProver } from '../native/types.js';
import { canonicalizeUrl } from './canonical-url.js';

/** Reason a DPoP-requested session was downgraded to Bearer by the server. */
export interface DpopDowngradeInfo {
  /** The server returned `token_type: "Bearer"` for a session that presented a DPoP proof. */
  reason: 'server_returned_bearer';
}

export interface CreateDpopSessionOptions {
  /**
   * The native-keystore-backed prover for this session (one keypair per session).
   * Wire the consumer's native adapter (`NativeAuthAdapter.dpopProver`) here. The
   * SAME instance MUST serve issuance and refresh — never construct a new prover
   * per refresh.
   */
  prover: DpopProver;
  /**
   * Base URL of the Rakomi API (e.g. `https://api.rakomi.com`). Used to build the
   * canonical `htu` of the proof; MUST match the host the refresh call targets or
   * the server rejects the proof (`htu` mismatch, RFC 9449 §4.3).
   */
  baseUrl: string;
  /**
   * Invoked at most once if the server downgrades a DPoP-requested session to
   * `Bearer`. The session does NOT become bound. No secret material (proof / key
   * / jwk / jti) is ever passed to this hook.
   */
  onDowngrade?: (info: DpopDowngradeInfo) => void;
}

export const ISSUANCE_ENTRY_TTL_MS = 10 * 60 * 1000;

export interface IssuanceHandle {
  seq: number;
  before: { bound: boolean; boundJkt: string | undefined };
  observed: { bound: boolean; boundJkt: string | undefined } | undefined;
  proofFailure: boolean;
  accessToken: string | undefined;
}

/**
 * Opaque, session-scoped DPoP binding handle. Create ONE per logged-in session,
 * pass it to the auth ceremony AND every refresh for that session. Never share an
 * instance across distinct sessions or across a refresh-token boundary.
 *
 * @public — additive-only.
 */
export class DpopSession {
  private readonly prover: DpopProver;
  private readonly baseUrl: string;
  private readonly onDowngrade?: (info: DpopDowngradeInfo) => void;
  private _bound = false;
  private _downgraded = false;
  private _downgradeNotified = false;
  private _boundJkt: string | undefined;

  constructor(options: CreateDpopSessionOptions) {
    this.prover = options.prover;
    this.baseUrl = options.baseUrl.endsWith('/') ? options.baseUrl.slice(0, -1) : options.baseUrl;
    this.onDowngrade = options.onDowngrade;
  }

  /**
   * `true` once the server has confirmed (`token_type === "DPoP"`) that this
   * session's key is sender-bound. The SDK attaches a refresh proof IFF this is
   * `true`. Starts `false`; set by observing issuance/refresh responses.
   */
  get isBound(): boolean {
    return this._bound;
  }

  /**
   * `true` if a session that presented a DPoP proof was returned as `Bearer` by
   * the server (a security downgrade — flag off / server-side downgrade).
   */
  get isDowngraded(): boolean {
    return this._downgraded;
  }

  /** The committed RFC 7638 thumbprint (`jkt`) of the session keypair, once bound. */
  get boundJkt(): string | undefined {
    return this._boundJkt;
  }

  async resolveProof(htm: string, target: string, opts?: { nonce?: string; ath?: string }): Promise<string> {
    const absolute = /^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : `${this.baseUrl}${target}`;
    const htu = canonicalizeUrl(absolute);
    const input = {
      htm,
      htu,
      ...(opts?.nonce !== undefined ? { nonce: opts.nonce } : {}),
      ...(opts?.ath !== undefined ? { ath: opts.ath } : {}),
    };
    return this.prover.createProof(input);
  }

  async restoreBound(persistedJkt: string): Promise<'bound' | 'key_changed' | 'prover_failed'> {
    let current: string;
    try {
      current = await this.prover.jktHint();
    } catch {
      return 'prover_failed';
    }
    if (typeof current !== 'string' || current === '') return 'prover_failed';
    if (current !== persistedJkt) return 'key_changed';
    this._bound = true;
    this._downgraded = false;
    this._boundJkt = current;
    return 'bound';
  }

  private _settleSeq = 0;
  private _settled: { seq: number; bound: boolean; boundJkt: string | undefined } | undefined;
  private readonly _byAccessToken = new Map<string, { handle: IssuanceHandle; observedAt: number }>();

  private remember(accessToken: string, handle: IssuanceHandle): void {
    const now = Date.now();
    for (const [token, entry] of this._byAccessToken) {
      if (now - entry.observedAt > ISSUANCE_ENTRY_TTL_MS) this._byAccessToken.delete(token);
    }
    this._byAccessToken.set(accessToken, { handle, observedAt: now });
  }

  beginIssuance(): IssuanceHandle {
    return {
      seq: this._settleSeq,
      before: { bound: this._bound, boundJkt: this._boundJkt },
      observed: undefined,
      proofFailure: false,
      accessToken: undefined,
    };
  }

  issuanceFor(accessToken: string): IssuanceHandle {
    return this._byAccessToken.get(accessToken)?.handle ?? this.beginIssuance();
  }

  issuedBound(accessToken: string): boolean {
    return this._byAccessToken.get(accessToken)?.handle.observed?.bound ?? this._bound;
  }

  async observeIssuance(handle: IssuanceHandle, accessToken: string, tokenType: string | undefined, attachedProof: boolean): Promise<void> {
    await this.observeTokenType(tokenType, attachedProof);
    handle.observed = { bound: this._bound, boundJkt: this._boundJkt };
    handle.accessToken = accessToken;
    this.remember(accessToken, handle);
  }

  noteIssuanceUnbound(handle: IssuanceHandle, accessToken: string): void {
    this.reset();
    handle.observed = { bound: false, boundJkt: undefined };
    handle.accessToken = accessToken;
    this.remember(accessToken, handle);
  }

  private forget(handle: IssuanceHandle): void {
    if (handle.accessToken !== undefined && this._byAccessToken.get(handle.accessToken)?.handle === handle) {
      this._byAccessToken.delete(handle.accessToken);
    }
  }

  settleIssuance(handle: IssuanceHandle): void {
    this.forget(handle);
    const state = handle.observed ?? { bound: this._bound, boundJkt: this._boundJkt };
    this._settled = { seq: ++this._settleSeq, ...state };
    this._bound = state.bound;
    this._boundJkt = state.boundJkt;
  }

  rollbackIssuance(handle: IssuanceHandle): void {
    this.forget(handle);
    const target = this._settled !== undefined && this._settled.seq > handle.seq ? this._settled : handle.before;
    this._bound = target.bound;
    this._boundJkt = target.boundJkt;
  }

  noteProofFailure(handle: IssuanceHandle, failed: boolean): void {
    handle.proofFailure = failed;
  }

  takeProofFailure(handle: IssuanceHandle): boolean {
    const failed = handle.proofFailure;
    handle.proofFailure = false;
    return failed;
  }

  reset(): void {
    this._bound = false;
    this._boundJkt = undefined;
  }

  end(): void {
    this.reset();
    this._byAccessToken.clear();
    this._settled = { seq: ++this._settleSeq, bound: false, boundJkt: undefined };
  }

  async deleteKey(): Promise<void> {
    return this.prover.deleteKey();
  }

  async jktHint(): Promise<string> {
    return this.prover.jktHint();
  }

  async observeTokenType(tokenType: string | undefined, attachedProof: boolean): Promise<void> {
    if (tokenType === 'DPoP') {
      this._bound = true;
      this._downgraded = false;
      if (this._boundJkt === undefined) {
        this._boundJkt = await this.prover.jktHint();
      }
      return;
    }
    this._bound = false;
    this._boundJkt = undefined;
    if (attachedProof) {
      this._downgraded = true;
      if (!this._downgradeNotified) {
        this._downgradeNotified = true;
        this.onDowngrade?.({ reason: 'server_returned_bearer' });
      }
    }
  }
}

/**
 * Factory for a {@link DpopSession}. Equivalent to `new DpopSession(options)`.
 *
 * @public — additive-only.
 */
export function createDpopSession(options: CreateDpopSessionOptions): DpopSession {
  return new DpopSession(options);
}
