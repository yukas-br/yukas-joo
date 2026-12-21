import { createCodeChallenge, createCodeVerifier, decodeJwtPayload, randomToken, verifyJwtSignature } from "./pkce.js";
import { JooError } from "./types.js";
import type { AuthProvider, JooSession, LoginOptions, PermissionMapper, StorageAdapter } from "./types.js";

/**
 * Provedor OIDC Authorization Code + PKCE genérico, direto no browser.
 * Funciona com qualquer IdP com discovery `.well-known/openid-configuration`:
 * Zitadel (primeiro alvo), Keycloak, Auth0, Google, Entra ID...
 *
 * OAuth2 puro (sem discovery/id_token) é o mesmo motor com endpoints
 * explícitos — ver `oauth2Provider` em oauth2.ts.
 */

export interface OidcEndpoints {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint?: string;
  endSessionEndpoint?: string;
  /** Endpoint de revogação de tokens (RFC 7009), ex.: Zitadel /oauth/v2/revoke. */
  revocationEndpoint?: string;
  jwksUri?: string;
  issuer?: string;
}

export interface OidcProviderOptions {
  /** Issuer para discovery, ex.: "https://auth.exemplo.com" (Zitadel). */
  issuer?: string;
  /** Endpoints explícitos (dispensa discovery; é o modo OAuth2 puro). */
  endpoints?: OidcEndpoints;
  clientId: string;
  /** URI registrada no IdP, ex.: "https://app.exemplo.com/auth/callback". */
  redirectUri: string;
  scope?: string;
  /** Pós-logout registrado no IdP. */
  postLogoutRedirectUri?: string;
  /** Parâmetros extras do authorize (ex.: prompt, ui_locales, audience). */
  extraAuthParams?: Record<string, string>;
  /**
   * Claims → permissões de rota. Padrão: roles do Zitadel
   * (`urn:zitadel:iam:org:project:roles`), `roles`, `groups` e `scope`.
   */
  mapPermissions?: PermissionMapper;
  /** Mapa role → permissões de rota, aplicado sobre as roles encontradas. */
  rolePermissions?: Record<string, readonly string[]>;
  /**
   * Onde guardar tokens: "session" (padrão, some ao fechar a aba),
   * "local" (sobrevive no PWA — mais cômodo, mais exposto a XSS) ou
   * "memory" (some no refresh; exige refresh via cookie do IdP).
   */
  storage?: "session" | "local" | "memory" | StorageAdapter;
  /** Verificar assinatura do id_token via JWKS (padrão: true se houver jwks_uri). */
  verifyIdToken?: boolean;
  /** Injetáveis para teste/ambientes especiais. */
  fetch?: typeof fetch;
  redirect?: (url: string) => void;
  now?: () => number;
}

interface StoredTokens {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  expiresAt: number;
  claims: Record<string, unknown>;
}

interface PendingLogin {
  verifier: string;
  state: string;
  nonce: string;
  returnTo: string;
}

const TOKENS_KEY = "joo:tokens";
const PENDING_KEY = "joo:pending-login";
const CLOCK_SKEW_MS = 30_000;

export function memoryStorage(): StorageAdapter {
  const map = new Map<string, string>();
  return {
    get: (k) => map.get(k) ?? null,
    set: (k, v) => void map.set(k, v),
    remove: (k) => void map.delete(k),
  };
}

function resolveStorage(opt: OidcProviderOptions["storage"]): StorageAdapter {
  if (opt && typeof opt === "object") return opt;
  if (opt === "memory" || typeof localStorage === "undefined") return memoryStorage();
  const store = opt === "local" ? localStorage : sessionStorage;
  return {
    get: (k) => store.getItem(k),
    set: (k, v) => store.setItem(k, v),
    remove: (k) => store.removeItem(k),
  };
}

/** Roles dos formatos comuns: Zitadel, Keycloak, genérico. */
export function extractRoles(claims: Record<string, unknown>): string[] {
  const roles = new Set<string>();
  const zitadel = claims["urn:zitadel:iam:org:project:roles"];
  if (zitadel && typeof zitadel === "object") for (const r of Object.keys(zitadel)) roles.add(r);
  for (const key of ["roles", "groups", "permissions"]) {
    const v = claims[key];
    if (Array.isArray(v)) for (const r of v) if (typeof r === "string") roles.add(r);
  }
  const realm = (claims["realm_access"] as { roles?: unknown } | undefined)?.roles;
  if (Array.isArray(realm)) for (const r of realm) if (typeof r === "string") roles.add(r);
  return [...roles];
}

export class OidcProvider implements AuthProvider {
  readonly kind: string = "oidc";
  protected endpointsPromise: Promise<OidcEndpoints> | null = null;
  protected storage: StorageAdapter;
  protected fetchFn: typeof fetch;
  protected redirectFn: (url: string) => void;
  protected now: () => number;

  constructor(protected options: OidcProviderOptions) {
    if (!options.issuer && !options.endpoints)
      throw new JooError("informe `issuer` (discovery) ou `endpoints` explícitos");
    this.storage = resolveStorage(options.storage);
    this.fetchFn = options.fetch ?? ((...a) => fetch(...a));
    this.redirectFn = options.redirect ?? ((url) => { location.assign(url); });
    this.now = options.now ?? (() => Date.now());
  }

  protected async endpoints(): Promise<OidcEndpoints> {
    if (this.options.endpoints) return this.options.endpoints;
    this.endpointsPromise ??= (async () => {
      const issuer = this.options.issuer!.replace(/\/$/, "");
      const res = await this.fetchFn(`${issuer}/.well-known/openid-configuration`);
      if (!res.ok) throw new JooError(`discovery falhou (${res.status}) em ${issuer}`, "discovery");
      const doc = (await res.json()) as Record<string, string>;
      return {
        authorizationEndpoint: doc.authorization_endpoint,
        tokenEndpoint: doc.token_endpoint,
        userinfoEndpoint: doc.userinfo_endpoint,
        endSessionEndpoint: doc.end_session_endpoint,
        revocationEndpoint: doc.revocation_endpoint,
        jwksUri: doc.jwks_uri,
        issuer: doc.issuer,
      };
    })();
    return this.endpointsPromise;
  }

  async init(currentUrl: string): Promise<{ session: JooSession | null; returnTo?: string }> {
    const url = new URL(currentUrl, "http://joo.local");
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const error = url.searchParams.get("error");
    if (error) {
      this.storage.remove(PENDING_KEY);
      throw new JooError(
        `provedor recusou o login: ${error} ${url.searchParams.get("error_description") ?? ""}`.trim(),
        error,
      );
    }
    if (code && state) {
      const pending = this.readPending();
      if (!pending || pending.state !== state)
        throw new JooError("state do callback não confere (possível CSRF ou login expirado)", "state");
      this.storage.remove(PENDING_KEY);
      const tokens = await this.exchangeCode(code, pending);
      return { session: this.toSession(tokens), returnTo: pending.returnTo };
    }
    const stored = this.readTokens();
    if (!stored) return { session: null };
    if (stored.expiresAt - CLOCK_SKEW_MS > this.now())
      return { session: this.toSession(stored) };
    const refreshed = await this.refresh(stored).catch(() => null);
    return { session: refreshed ? this.toSession(refreshed) : null };
  }

  async login(returnTo: string, opts: LoginOptions = {}): Promise<void> {
    const ep = await this.endpoints();
    const pending: PendingLogin = {
      verifier: createCodeVerifier(),
      state: randomToken(24),
      nonce: randomToken(24),
      returnTo,
    };
    this.storage.set(PENDING_KEY, JSON.stringify(pending));
    const params = new URLSearchParams({
      response_type: "code",
      client_id: this.options.clientId,
      redirect_uri: this.options.redirectUri,
      scope: this.options.scope ?? "openid profile email offline_access",
      state: pending.state,
      nonce: pending.nonce,
      code_challenge: await createCodeChallenge(pending.verifier),
      code_challenge_method: "S256",
      ...this.options.extraAuthParams,
      ...(opts.prompt ? { prompt: opts.prompt } : {}),
    });
    this.redirectFn(`${ep.authorizationEndpoint}?${params}`);
  }

  async logout(opts: { returnTo?: string } = {}): Promise<void> {
    const stored = this.readTokens();
    this.storage.remove(TOKENS_KEY);
    this.storage.remove(PENDING_KEY);
    const ep = await this.endpoints().catch(() => null);
    if (ep?.endSessionEndpoint) {
      const params = new URLSearchParams();
      if (stored?.idToken) params.set("id_token_hint", stored.idToken);
      const post = opts.returnTo ?? this.options.postLogoutRedirectUri;
      if (post) params.set("post_logout_redirect_uri", post);
      this.redirectFn(`${ep.endSessionEndpoint}?${params}`);
    } else if (opts.returnTo) {
      this.redirectFn(opts.returnTo);
    }
  }

  /**
   * Logout local com revogação: revoga refresh e access token no IdP
   * (RFC 7009, revocation_endpoint do discovery) e apaga os tokens
   * locais. A sessão SSO do IdP NÃO é encerrada (sem end_session) —
   * o próximo clique em Entrar pode reaproveitá-la. Best-effort:
   * se a revogação falhar (rede/endpoint ausente), a sessão local é
   * apagada mesmo assim, para o usuário nunca ficar preso logado.
   */
  async clearSession(): Promise<void> {
    const stored = this.readTokens();
    try {
      if (stored?.refreshToken || stored?.accessToken) {
        const ep = await this.endpoints().catch(() => null);
        if (ep?.revocationEndpoint) {
          if (stored.refreshToken)
            await this.revoke(ep.revocationEndpoint, stored.refreshToken, "refresh_token");
          if (stored.accessToken)
            await this.revoke(ep.revocationEndpoint, stored.accessToken, "access_token");
        }
      }
    } finally {
      this.storage.remove(TOKENS_KEY);
      this.storage.remove(PENDING_KEY);
    }
  }

  private async revoke(endpoint: string, token: string, hint: string): Promise<void> {
    await this.fetchFn(endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token,
        token_type_hint: hint,
        client_id: this.options.clientId,
      }),
    }).catch(() => null);
  }

  async ensureFresh(session: JooSession): Promise<JooSession | null> {
    if (!session.expiresAt || session.expiresAt - CLOCK_SKEW_MS > this.now()) return session;
    const stored = this.readTokens();
    if (!stored?.refreshToken) return null;
    const refreshed = await this.refresh(stored).catch(() => null);
    return refreshed ? this.toSession(refreshed) : null;
  }

  private async exchangeCode(code: string, pending: PendingLogin): Promise<StoredTokens> {
    const ep = await this.endpoints();
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.options.redirectUri,
      client_id: this.options.clientId,
      code_verifier: pending.verifier,
    });
    const tokens = await this.tokenRequest(ep, body);
    await this.validateIdToken(tokens, pending.nonce, ep);
    tokens.claims = await this.collectClaims(tokens, ep);
    this.storage.set(TOKENS_KEY, JSON.stringify(tokens));
    return tokens;
  }

  private async refresh(stored: StoredTokens): Promise<StoredTokens | null> {
    if (!stored.refreshToken) return null;
    const ep = await this.endpoints();
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: stored.refreshToken,
      client_id: this.options.clientId,
    });
    const tokens = await this.tokenRequest(ep, body).catch(() => null);
    if (!tokens) {
      this.storage.remove(TOKENS_KEY);
      return null;
    }
    // Rotação: se o IdP não mandar refresh/id novos, mantém os anteriores.
    tokens.refreshToken ??= stored.refreshToken;
    tokens.idToken ??= stored.idToken;
    tokens.claims = tokens.idToken ? decodeJwtPayload(tokens.idToken) : stored.claims;
    this.storage.set(TOKENS_KEY, JSON.stringify(tokens));
    return tokens;
  }

  private async tokenRequest(ep: OidcEndpoints, body: URLSearchParams): Promise<StoredTokens> {
    const res = await this.fetchFn(ep.tokenEndpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
    });
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok || typeof json.access_token !== "string")
      throw new JooError(
        `troca de token falhou (${res.status}): ${String(json.error ?? "sem access_token")}`,
        String(json.error ?? "token"),
      );
    return {
      accessToken: json.access_token,
      refreshToken: typeof json.refresh_token === "string" ? json.refresh_token : undefined,
      idToken: typeof json.id_token === "string" ? json.id_token : undefined,
      expiresAt: this.now() + (typeof json.expires_in === "number" ? json.expires_in : 3600) * 1000,
      claims: {},
    };
  }

  private async validateIdToken(tokens: StoredTokens, nonce: string, ep: OidcEndpoints): Promise<void> {
    if (!tokens.idToken) return; // OAuth2 puro: sem id_token para validar
    const claims = decodeJwtPayload(tokens.idToken);
    if (claims.nonce !== nonce) throw new JooError("nonce do id_token não confere", "nonce");
    if (ep.issuer && claims.iss !== ep.issuer)
      throw new JooError(`iss inesperado: ${String(claims.iss)}`, "iss");
    const aud = claims.aud;
    if (aud !== this.options.clientId && !(Array.isArray(aud) && aud.includes(this.options.clientId)))
      throw new JooError("aud do id_token não é este client", "aud");
    if (typeof claims.exp === "number" && claims.exp * 1000 < this.now() - CLOCK_SKEW_MS)
      throw new JooError("id_token expirado", "exp");
    if (this.options.verifyIdToken !== false && ep.jwksUri) {
      const res = await this.fetchFn(ep.jwksUri);
      if (!res.ok) throw new JooError(`JWKS indisponível (${res.status})`, "jwks");
      await verifyJwtSignature(tokens.idToken, (await res.json()) as { keys: never[] });
    }
  }

  private async collectClaims(tokens: StoredTokens, ep: OidcEndpoints): Promise<Record<string, unknown>> {
    const fromId = tokens.idToken ? decodeJwtPayload(tokens.idToken) : {};
    if (!ep.userinfoEndpoint) return fromId;
    const res = await this.fetchFn(ep.userinfoEndpoint, {
      headers: { authorization: `Bearer ${tokens.accessToken}` },
    }).catch(() => null);
    if (!res?.ok) return fromId;
    return { ...fromId, ...((await res.json()) as Record<string, unknown>) };
  }

  protected toSession(tokens: StoredTokens): JooSession {
    const claims = tokens.claims;
    return {
      user: {
        id: String(claims.sub ?? ""),
        name: typeof claims.name === "string" ? claims.name : undefined,
        email: typeof claims.email === "string" ? claims.email : undefined,
        picture: typeof claims.picture === "string" ? claims.picture : undefined,
        claims,
      },
      permissions: new Set(this.mapPermissions(claims)),
      accessToken: tokens.accessToken,
      idToken: tokens.idToken,
      expiresAt: tokens.expiresAt,
    };
  }

  protected mapPermissions(claims: Record<string, unknown>): string[] {
    if (this.options.mapPermissions) return [...this.options.mapPermissions(claims)];
    const roles = extractRoles(claims);
    const scope = typeof claims.scope === "string" ? claims.scope.split(" ") : [];
    const mapped = roles.flatMap((r) => this.options.rolePermissions?.[r] ?? [r]);
    return [...new Set([...mapped, ...scope])];
  }

  private readTokens(): StoredTokens | null {
    try {
      const raw = this.storage.get(TOKENS_KEY);
      return raw ? (JSON.parse(raw) as StoredTokens) : null;
    } catch { return null; }
  }

  private readPending(): PendingLogin | null {
    try {
      const raw = this.storage.get(PENDING_KEY);
      return raw ? (JSON.parse(raw) as PendingLogin) : null;
    } catch { return null; }
  }
}

export function oidcProvider(options: OidcProviderOptions): OidcProvider {
  return new OidcProvider(options);
}
