import { AgentsClient } from './agents.js';
import {
  anonymousSignin,
  type AnonymousSigninOptions,
  type AnonymousSigninResult,
} from './anonymous.js';
import { AuthzClient } from './authz.js';
import {
  awaitCibaDecision as awaitCibaDecisionImpl,
  type CibaAwaitDecisionOptions,
  type CibaInitiateOptions,
  type CibaInitiateResponse,
  type CibaPollResponse,
  initiateCiba as initiateCibaImpl,
  pollCiba as pollCibaImpl,
} from './ciba.js';
import { CredentialsClient } from './credentials.js';
import {
  resolveAuthorizationEndpoint as resolveAuthorizationEndpointImpl,
  type ResolveAuthorizationEndpointOptions,
} from './discovery.js';
import {
  CONFIG_INVALID_BASE_URL,
  CONFIG_INVALID_OPTION,
  CONFIG_INVALID_URL,
  CONFIG_MISSING_API_KEY,
  CONFIG_MISSING_ISSUER,
  CONFIG_MISSING_WEBHOOK_SECRET,
  OAUTH_MISSING_CLIENT_ID,
  RakomiError,
} from './errors.js';
import { FlagsClient } from './flags.js';
import { discoveryOriginFor } from './internal/issuer.js';
import { isValidRequestTimeoutMs } from './internal/request-timeout.js';
import { JwksCache } from './jwks-cache.js';
import { LinkClient } from './link.js';
import type { MiddlewareRequest, MiddlewareResponse, NextFunction } from './middleware.js';
import { createMiddleware } from './middleware.js';
import {
  buildAuthorizeUrl as buildAuthorizeUrlImpl,
  clientCredentials as clientCredentialsImpl,
  exchangeCode as exchangeCodeImpl,
  generateNonce as generateNonceImpl,
  generatePKCE as generatePKCEImpl,
  generateState as generateStateImpl,
  refreshAgentToken as refreshAgentTokenImpl,
  refreshToken as refreshTokenImpl,
  revokeToken as revokeTokenImpl,
} from './oauth.js';
import { OrganizationsClient } from './organizations.js';
import {
  exchangeTokenOrThrow as exchangeTokenOrThrowImpl,
  exchangeTokenViaApi as exchangeTokenViaApiImpl,
  type TokenExchangeOptions,
  type TokenExchangeResponse,
} from './token-exchange.js';
import type {
  AgentTokenRefreshOptions,
  AgentTokenRefreshResult,
  AuthorizeUrlOptions,
  ClientCredentialsOptions,
  MiddlewareOptions,
  OAuthExchangeOptions,
  OAuthRefreshOptions,
  OAuthRevokeOptions,
  OAuthTokenResponse,
  PkceChallenge,
  RakomiConfig,
  SdkEnvironment,
  TokenEndpointRequestOptions,
  TokenPayload,
  VerifyResult,
  VerifyTokenOptions,
  WebhookEvent,
  WebhookVerifyData,
} from './types.js';
import { verifyToken } from './verify-token.js';
import { verifyWebhook as verifyWebhookImpl } from './verify-webhook.js';

const DEFAULT_BASE_URL = 'https://api.rakomi.com';
const DEFAULT_CLOCK_TOLERANCE = 30;
const MAX_CLOCK_TOLERANCE = 120;
const DEFAULT_WEBHOOK_TOLERANCE = 300;
const MAX_WEBHOOK_TOLERANCE = 600;

/**
 * Clamp a tolerance (seconds) into [0, max]. A non-number or non-finite value (NaN, ±Infinity)
 * falls back to `fallback`: NaN would otherwise slip through Math.min/Math.max and turn every
 * "is this too old?" comparison false, silently disabling the check.
 */
function clampTolerance(value: unknown, fallback: number, max: number): number {
  const raw = typeof value === 'number' && Number.isFinite(value) ? value : fallback;
  return Math.min(Math.max(0, raw), max);
}

const API_KEY_PREFIXES = ['ca_live_', 'ca_test_', 'akm_live_', 'akm_test_', 'akp_live_', 'akp_test_'];

export class RakomiClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly jwksUrl?: string;
  private readonly issuer: string | undefined;
  private readonly audience: string | undefined;
  private readonly clockTolerance: number;
  private readonly environment?: SdkEnvironment;
  private readonly webhookSecret?: string;
  private readonly webhookTolerance: number;
  private readonly clientId?: string;
  private readonly clientSecret?: string;
  /** Defaults of the token-endpoint requests (`timeoutMs`, `fetch`); a call's own value wins. */
  private readonly tokenRequestDefaults: TokenEndpointRequestOptions;
  private jwksCache: JwksCache | null = null;
  readonly flags: FlagsClient;
  /** Verifiable Credentials issuance (tenant server-to-server). */
  readonly credentials: CredentialsClient;
  /** c: user-scoped account-linking resource. Requires end-user JWT per call. */
  readonly link: LinkClient;
  /** Organizations: create, read and manage organizations, members, invitations, policy, domains and roles. Member-acting calls take the end user's access token per call. */
  readonly organizations: OrganizationsClient;
  /** end-user agent management (`users.me.agents.list/.revoke`). Requires end-user JWT per call. */
  readonly users: { readonly me: { readonly agents: AgentsClient } };
  /**
   * Experimental AuthZEN Authorization API 1.0 subset PDP-client (`authz.evaluate/.evaluateBatch/
   * .searchSubjects/.searchResources/.searchActions/.discover`). Requires an end-user or M2M/agent JWT per call — NOT the SDK's own API
   * key. See {@link AuthzClient}'s module doc comment and docs.rakomi.dev/guides/authzen-pdp before use.
   */
  readonly authz: AuthzClient;

  constructor(config: RakomiConfig) {
    if (!config.apiKey) {
      throw new RakomiError(CONFIG_MISSING_API_KEY());
    }
    if (!API_KEY_PREFIXES.some((prefix) => config.apiKey.startsWith(prefix))) {
      throw new RakomiError(CONFIG_MISSING_API_KEY());
    }
    this.apiKey = config.apiKey;

    if (config.baseUrl !== undefined) {
      let url: URL;
      try {
        url = new URL(config.baseUrl);
      } catch {
        throw new RakomiError(CONFIG_INVALID_BASE_URL());
      }
      const isLocalhost = url.hostname === '127.0.0.1' || url.hostname === 'localhost';
      if (url.protocol !== 'https:' && !isLocalhost) {
        throw new RakomiError(CONFIG_INVALID_BASE_URL());
      }
      let end = config.baseUrl.length;
      while (end > 0 && config.baseUrl.charCodeAt(end - 1) === 47) end--;
      this.baseUrl = config.baseUrl.slice(0, end);
    } else {
      this.baseUrl = DEFAULT_BASE_URL;
    }

    if (config.jwksUrl !== undefined) {
      let jwksUrl: URL;
      try {
        jwksUrl = new URL(config.jwksUrl);
      } catch {
        throw new RakomiError(CONFIG_INVALID_URL('jwksUrl'));
      }
      const jwksUrlIsLocalhost = jwksUrl.hostname === '127.0.0.1' || jwksUrl.hostname === 'localhost';
      if (jwksUrl.protocol !== 'https:' && !jwksUrlIsLocalhost) {
        throw new RakomiError(CONFIG_INVALID_URL('jwksUrl'));
      }
      this.jwksUrl = config.jwksUrl;
    }

    if (config.issuer !== undefined) {
      let issuerUrl: URL;
      try {
        issuerUrl = new URL(config.issuer);
      } catch {
        throw new RakomiError(CONFIG_INVALID_URL('issuer'));
      }
      const issuerIsLocalhost = issuerUrl.hostname === '127.0.0.1' || issuerUrl.hostname === 'localhost';
      if ((issuerUrl.protocol !== 'https:' && !issuerIsLocalhost) || issuerUrl.search || issuerUrl.hash) {
        throw new RakomiError(CONFIG_INVALID_URL('issuer'));
      }
      this.issuer = config.issuer;
    }

    if (config.audience !== undefined) {
      if (typeof config.audience !== 'string' || config.audience.length === 0) {
        throw new RakomiError(CONFIG_INVALID_OPTION('audience'));
      }
      this.audience = config.audience;
    }

    this.clockTolerance = clampTolerance(config.clockTolerance, DEFAULT_CLOCK_TOLERANCE, MAX_CLOCK_TOLERANCE);

    this.environment = config.environment;

    this.webhookSecret = config.webhookSecret;
    this.webhookTolerance = clampTolerance(
      config.webhookTolerance,
      DEFAULT_WEBHOOK_TOLERANCE,
      MAX_WEBHOOK_TOLERANCE,
    );

    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.tokenRequestDefaults = {
      ...(config.timeoutMs !== undefined ? { timeoutMs: config.timeoutMs } : {}),
      ...(config.fetch !== undefined ? { fetch: config.fetch } : {}),
    };

    this.flags = new FlagsClient(this.baseUrl, this.apiKey);

    this.credentials = new CredentialsClient(this.baseUrl, this.apiKey);

    this.link = new LinkClient({ baseUrl: this.baseUrl });

    this.organizations = new OrganizationsClient({ baseUrl: this.baseUrl, apiKey: this.apiKey });

    this.users = { me: { agents: new AgentsClient({ baseUrl: this.baseUrl }) } };

    this.authz = new AuthzClient({ baseUrl: this.baseUrl });
  }

  /**
   * Verify a Rakomi access token offline (JWKS-cached signature and claim checks).
   *
   * Checks `aud` against `audience` from the client config (default: the platform audience).
   *
   * Needs `issuer` in the client config: without it the result is `config/missing_issuer`, and no
   * token is accepted. There is no default issuer.
   *
   * A DPoP-bound token (`cnf.jkt`, RFC 9449) is rejected with `token/invalid_dpop_proof`
   * unless `options.dpop` supplies the request's `DPoP` header value, method and absolute URL
   * and that proof verifies for this token and this key. `verifyToken()` keeps no replay state:
   * pass `dpop.onJti` to reject a reused proof, otherwise that check is your application's
   * responsibility. `middleware({ dpop: { origin } })` reads the headers and request for you and
   * keeps an in-memory replay store unless you pass `onJti`.
   */
  async verifyToken<T extends TokenPayload = TokenPayload>(
    token: string,
    options?: VerifyTokenOptions,
  ): Promise<VerifyResult<T>> {
    if (this.issuer === undefined) {
      return { ok: false, error: CONFIG_MISSING_ISSUER() };
    }

    if (!this.jwksCache) {
      this.jwksCache = this.jwksUrl !== undefined
        ? JwksCache.fromJwksUrl(this.jwksUrl)
        : JwksCache.forIssuer(this.issuer, discoveryOriginFor(this.issuer, this.baseUrl));
    }

    const sdkEnv = this.apiKey.startsWith('akm_test_') || this.apiKey.startsWith('akp_test_') ? 'test' : 'live';
    return verifyToken<T>(token, this.jwksCache, this.clockTolerance, this.issuer, sdkEnv, options?.dpop, this.audience);
  }

  async verifyWebhook<T = WebhookEvent>(
    body: string | Buffer,
    headers: Record<string, string | string[] | undefined>,
    options?: { tolerance?: number },
  ): Promise<VerifyResult<WebhookVerifyData<T>>> {
    if (!this.webhookSecret) {
      return { ok: false, error: CONFIG_MISSING_WEBHOOK_SECRET() };
    }

    const tolerance = clampTolerance(options?.tolerance, this.webhookTolerance, MAX_WEBHOOK_TOLERANCE);
    return verifyWebhookImpl<T>(body, headers, this.webhookSecret, tolerance);
  }

  middleware(
    options?: MiddlewareOptions,
  ): (req: MiddlewareRequest, res: MiddlewareResponse, next: NextFunction) => void {
    return createMiddleware((token, verifyOptions) => this.verifyToken(token, verifyOptions), options, this.environment);
  }

  generatePKCE(): PkceChallenge {
    return generatePKCEImpl();
  }

  generateState(): string {
    return generateStateImpl();
  }

  /** An OpenID Connect `nonce` for {@link buildAuthorizeUrl}; pass the same one to {@link exchangeCode}. */
  generateNonce(): string {
    return generateNonceImpl();
  }

  buildAuthorizeUrl(options: Omit<AuthorizeUrlOptions, 'clientId'> & { clientId?: string }): string {
    const clientId = options.clientId ?? this.clientId;
    if (!clientId) {
      throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
    }
    return buildAuthorizeUrlImpl({ ...options, clientId });
  }

  /**
   * The `authorization_endpoint` of this client's `issuer`, from its discovery document (fetched
   * from `baseUrl` for a platform issuer) — pass it as {@link AuthorizeUrlOptions.authorizationEndpoint}
   * to {@link buildAuthorizeUrl}. `timeoutMs` bounds the discovery read (default 5 000), `signal`
   * cancels it, `fetch` sends it (default: the client's `fetch` config). Never throws;
   * `config/missing_issuer` without an `issuer`.
   */
  resolveAuthorizationEndpoint(
    options: Omit<ResolveAuthorizationEndpointOptions, 'baseUrl'> = {},
  ): Promise<VerifyResult<string>> {
    const fetchImpl = options.fetch ?? this.tokenRequestDefaults.fetch;
    return resolveAuthorizationEndpointImpl(this.issuer ?? '', {
      baseUrl: this.baseUrl,
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
      ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
    });
  }

  /**
   * Revoke one token (RFC 7009) at the `revocation_endpoint` of this client's `issuer`, with this
   * client's credentials in the request body. `timeoutMs` and `fetch` default to the client's config.
   * Never throws; see {@link revokeTokenImpl | revokeToken}.
   */
  async revokeToken(
    options: Omit<OAuthRevokeOptions, 'clientId' | 'clientSecret'> & { clientId?: string; clientSecret?: string },
  ): Promise<VerifyResult<void>> {
    const issuer = options.issuer ?? this.issuer;
    return revokeTokenImpl({
      ...options,
      ...this.tokenRequestFor(options),
      clientId: options.clientId ?? this.clientId,
      clientSecret: options.clientSecret ?? this.clientSecret,
      baseUrl: options.baseUrl ?? this.baseUrl,
      ...(issuer !== undefined ? { issuer } : {}),
    });
  }

  /** `timeoutMs` and `fetch` of a call: its own when set (not undefined), otherwise the client's default. */
  private tokenRequestFor(options: TokenEndpointRequestOptions): TokenEndpointRequestOptions {
    const timeoutMs = isValidRequestTimeoutMs(options.timeoutMs) ? options.timeoutMs : this.tokenRequestDefaults.timeoutMs;
    const fetchImpl = options.fetch ?? this.tokenRequestDefaults.fetch;
    return {
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
    };
  }

  async exchangeCode(
    options: Omit<OAuthExchangeOptions, 'clientId' | 'clientSecret'> & { clientId?: string; clientSecret?: string },
  ): Promise<VerifyResult<OAuthTokenResponse>> {
    const issuer = options.issuer ?? this.issuer;
    return exchangeCodeImpl({
      ...options,
      ...this.tokenRequestFor(options),
      clientId: options.clientId ?? this.clientId,
      clientSecret: options.clientSecret ?? this.clientSecret,
      baseUrl: options.baseUrl ?? this.baseUrl,
      ...(issuer !== undefined ? { issuer } : {}),
    });
  }

  async refreshToken(
    options: Omit<OAuthRefreshOptions, 'clientId' | 'clientSecret'> & { clientId?: string; clientSecret?: string },
  ): Promise<VerifyResult<OAuthTokenResponse>> {
    const issuer = options.issuer ?? this.issuer;
    return refreshTokenImpl({
      ...options,
      ...this.tokenRequestFor(options),
      clientId: options.clientId ?? this.clientId,
      clientSecret: options.clientSecret ?? this.clientSecret,
      baseUrl: options.baseUrl ?? this.baseUrl,
      ...(issuer !== undefined ? { issuer } : {}),
    });
  }

  /**
   * An access token for this client itself (RFC 6749 §4.4 `client_credentials`), cached per scope and
   * `resource` until shortly before it ends; concurrent calls share one request and a failure is never
   * cached. See {@link clientCredentials}. Never throws.
   */
  async clientCredentials(
    options: Omit<ClientCredentialsOptions, 'clientId' | 'clientSecret'> & { clientId?: string; clientSecret?: string } = {},
  ): Promise<VerifyResult<OAuthTokenResponse>> {
    const issuer = options.issuer ?? this.issuer;
    return clientCredentialsImpl({
      ...options,
      ...this.tokenRequestFor(options),
      clientId: options.clientId ?? this.clientId,
      clientSecret: options.clientSecret ?? this.clientSecret,
      baseUrl: options.baseUrl ?? this.baseUrl,
      ...(issuer !== undefined ? { issuer } : {}),
    });
  }

  /**
   * Renew a background-agent grant (RFC 6749 §6, client authentication in the body). The refresh
   * token is single-use: store `refreshToken` from the result before anything else. Never throws.
   */
  async refreshAgentToken(
    options: Omit<AgentTokenRefreshOptions, 'clientId' | 'clientSecret'> & { clientId?: string; clientSecret?: string },
  ): Promise<VerifyResult<AgentTokenRefreshResult>> {
    const issuer = options.issuer ?? this.issuer;
    return refreshAgentTokenImpl({
      ...options,
      ...this.tokenRequestFor(options),
      clientId: options.clientId ?? this.clientId,
      clientSecret: options.clientSecret ?? this.clientSecret,
      baseUrl: options.baseUrl ?? this.baseUrl,
      ...(issuer !== undefined ? { issuer } : {}),
    });
  }

  /**
 * RFC 8693 token-exchange resource.
 *
 * Exchange a user's currently-valid access token for a scoped-down agent
 * token. Returns RFC 8693 §2.2.1 response. Throwing variant for ergonomic
 * try/catch flows (typed errors per RFC 6749 §5.2 codes); the underlying
 * Result-based variant is exposed as `tokens.exchangeViaApi(...)`.
 *
 * The SDK client MUST be constructed with `clientId` + `clientSecret`
 * referencing an agent-type OAuth client (server-side only — never embed
 * `clientSecret` in browser/mobile code). Invocations without those credentials
 * throw `TokenExchangeInvalidClientError` synchronously.
 */
  readonly tokens = {
    exchange: async (options: TokenExchangeOptions): Promise<TokenExchangeResponse> => {
      if (!this.clientId || !this.clientSecret) {
        throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
      }
      return exchangeTokenOrThrowImpl(
        { baseUrl: this.baseUrl, issuer: this.issuer, clientId: this.clientId, clientSecret: this.clientSecret },
        options,
      );
    },
    exchangeViaApi: async (options: TokenExchangeOptions): Promise<VerifyResult<TokenExchangeResponse>> => {
      if (!this.clientId || !this.clientSecret) {
        return { ok: false, error: OAUTH_MISSING_CLIENT_ID() };
      }
      return exchangeTokenViaApiImpl(
        { baseUrl: this.baseUrl, issuer: this.issuer, clientId: this.clientId, clientSecret: this.clientSecret },
        options,
      );
    },
  };

  /**
 * OIDC CIBA Core 1.0 (asynchronous user consent) resource.
 *
 * Three operations:
 * - `initiate(options)` → POST to the issuer's `backchannel_authentication_endpoint`.
 * - `poll(authReqId)` → POST to the issuer's `token_endpoint`, grant=ciba.
 *
 * Both endpoints come from the discovery document of the client's `issuer` (required).
 * - `awaitDecision(opts)` → poll-loop until decision / abort.
 *
 * The SDK client MUST be constructed with `clientId` + `clientSecret`
 * referencing a confidential or agent-type OAuth client registered with
 * `grantTypes` including `urn:openid:params:grant-type:ciba` and the
 * Pro+ tier flag. Invocations without those credentials reject the
 * Result with `OAUTH_MISSING_CLIENT_ID`.
 */
  readonly ciba = {
    initiate: async (options: CibaInitiateOptions): Promise<VerifyResult<CibaInitiateResponse>> => {
      if (!this.clientId || !this.clientSecret) {
        return { ok: false, error: OAUTH_MISSING_CLIENT_ID() };
      }
      return initiateCibaImpl(
        { baseUrl: this.baseUrl, issuer: this.issuer, clientId: this.clientId, clientSecret: this.clientSecret },
        options,
      );
    },
    poll: async (authReqId: string): Promise<VerifyResult<CibaPollResponse>> => {
      if (!this.clientId || !this.clientSecret) {
        return { ok: false, error: OAUTH_MISSING_CLIENT_ID() };
      }
      return pollCibaImpl(
        { baseUrl: this.baseUrl, issuer: this.issuer, clientId: this.clientId, clientSecret: this.clientSecret },
        authReqId,
      );
    },
    awaitDecision: async (options: CibaAwaitDecisionOptions): Promise<CibaPollResponse> => {
      if (!this.clientId || !this.clientSecret) {
        throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
      }
      return awaitCibaDecisionImpl(
        { baseUrl: this.baseUrl, issuer: this.issuer, clientId: this.clientId, clientSecret: this.clientSecret },
        options,
      );
    },
  };

  /**
 * Create an anonymous user and return its token pair.
 *
 * Call from a trusted backend. Returns a Result (never throws on known API
 * errors); on 403/402/429 the error is mapped to a stable SDK error code.
 */
  async anonymous(
    options: AnonymousSigninOptions = {},
  ): Promise<VerifyResult<AnonymousSigninResult>> {
    return anonymousSignin(
      {
        baseUrl: this.baseUrl,
        apiKey: this.apiKey,
      },
      options,
    );
  }
}
