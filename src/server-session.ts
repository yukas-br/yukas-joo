import type { AuthProvider, JooSession, LoginOptions, PermissionMapper } from "./types.js";

/**
 * Provedor de sessão via backend do app — é o caminho do SAML (e de
 * OIDC/OAuth server-side, BFF).
 *
 * Por que SAML não roda no browser puro: a assertion SAML é XML assinado
 * que precisa ser validado (assinatura, condições, replay) e entregue num
 * ACS endpoint com a chave privada do Service Provider. Isso é trabalho
 * de servidor; fingir o contrário no front seria inseguro. Então o desenho
 * honesto é: o backend do app faz SAML/OIDC com o IdP, guarda a sessão em
 * cookie httpOnly, e o Joo só pergunta "quem sou eu e o que posso?".
 *
 * Contrato esperado do backend:
 * - GET  sessionEndpoint → 200 { user: {id,name,email,...}, permissions: [...] }
 *                          ou 401 quando deslogado
 * - GET  loginEndpoint?returnTo=/pt/resumo → redirect ao IdP (SAML/OIDC)
 * - POST logoutEndpoint → encerra a sessão (cookie) [ou GET com redirect]
 */
export interface ServerSessionOptions {
  /** Ex.: "/api/auth/session" */
  sessionEndpoint: string;
  /** Ex.: "/api/auth/login" — recebe ?returnTo= com a URL original. */
  loginEndpoint: string;
  /** Ex.: "/api/auth/logout" */
  logoutEndpoint?: string;
  /** Nome do parâmetro de retorno no login (padrão: "returnTo"). */
  returnToParam?: string;
  /** Traduz a resposta do backend em permissões, se ela não vier pronta. */
  mapPermissions?: PermissionMapper;
  fetch?: typeof fetch;
  redirect?: (url: string) => void;
}

interface SessionResponse {
  user?: { id?: string; sub?: string; name?: string; email?: string; picture?: string; [k: string]: unknown };
  permissions?: string[];
  expiresAt?: number;
  [k: string]: unknown;
}

export class ServerSessionProvider implements AuthProvider {
  readonly kind = "server-session";
  private fetchFn: typeof fetch;
  private redirectFn: (url: string) => void;

  constructor(private options: ServerSessionOptions) {
    this.fetchFn = options.fetch ?? ((...a) => fetch(...a));
    this.redirectFn = options.redirect ?? ((url) => { location.assign(url); });
  }

  async init(_currentUrl: string): Promise<{ session: JooSession | null; returnTo?: string }> {
    // O backend já devolve o navegador na URL original após o ACS/callback,
    // então aqui não há callback para processar nem returnTo para aplicar.
    return { session: await this.fetchSession() };
  }

  async login(returnTo: string, opts: LoginOptions = {}): Promise<void> {
    const param = this.options.returnToParam ?? "returnTo";
    const sep = this.options.loginEndpoint.includes("?") ? "&" : "?";
    // Repassa prompt/reauth: o backend traduz para o IdP (SAML/OIDC).
    const prompt = opts.prompt ?? (opts.reauth ? "login" : undefined);
    const extra = prompt ? `&prompt=${encodeURIComponent(prompt)}` : "";
    this.redirectFn(`${this.options.loginEndpoint}${sep}${param}=${encodeURIComponent(returnTo)}${extra}`);
  }

  async logout(opts: { returnTo?: string } = {}): Promise<void> {
    if (this.options.logoutEndpoint) {
      await this.fetchFn(this.options.logoutEndpoint, {
        method: "POST",
        credentials: "same-origin",
      }).catch(() => null);
    }
    if (opts.returnTo) this.redirectFn(opts.returnTo);
  }

  async ensureFresh(_session: JooSession): Promise<JooSession | null> {
    // Quem renova é o backend (cookie de sessão); revalidamos a sessão.
    return this.fetchSession();
  }

  private async fetchSession(): Promise<JooSession | null> {
    const res = await this.fetchFn(this.options.sessionEndpoint, {
      credentials: "same-origin",
      headers: { accept: "application/json" },
    }).catch(() => null);
    if (!res?.ok) return null;
    const data = (await res.json().catch(() => null)) as SessionResponse | null;
    if (!data?.user) return null;
    const claims = { ...data, ...data.user } as Record<string, unknown>;
    const permissions = this.options.mapPermissions
      ? [...this.options.mapPermissions(claims)]
      : (data.permissions ?? []);
    return {
      user: {
        id: String(data.user.id ?? data.user.sub ?? ""),
        name: data.user.name,
        email: data.user.email,
        picture: data.user.picture,
        claims,
      },
      permissions: new Set(permissions),
      expiresAt: data.expiresAt,
    };
  }
}

export function serverSessionProvider(options: ServerSessionOptions): ServerSessionProvider {
  return new ServerSessionProvider(options);
}
