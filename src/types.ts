/** Tipos centrais do Joo (じょー, portão) — camada de auth do Junee. */

/** Usuário autenticado, normalizado a partir dos claims do provedor. */
export interface JooUser {
  /** Subject (`sub`) do provedor. */
  id: string;
  name?: string;
  email?: string;
  picture?: string;
  /** Claims brutos (id_token/userinfo ou resposta do backend). */
  claims: Record<string, unknown>;
}

/** Sessão ativa. Tokens só existem no fluxo browser (OIDC/OAuth2). */
export interface JooSession {
  user: JooUser;
  /** Permissões já traduzidas para o vocabulário das rotas do Junee. */
  permissions: ReadonlySet<string>;
  accessToken?: string;
  idToken?: string;
  /** Epoch ms em que o access token / sessão expira, se conhecido. */
  expiresAt?: number;
}

export type JooStatus = "unknown" | "authenticated" | "anonymous";

export interface JooState {
  status: JooStatus;
  session: JooSession | null;
}

/**
 * Contrato de provedor de autenticação. O núcleo do Joo só conhece esta
 * interface — OIDC/PKCE no browser, OAuth2 genérico e sessão via backend
 * (SAML/OIDC server-side) são implementações dela.
 */
/** Opções de um login iniciado manualmente (botão "entrar"). */
export interface LoginOptions {
  /**
   * `prompt` do OIDC (ex.: "login" força reautenticação mesmo com
   * sessão SSO viva no IdP). Só quando o app pede explicitamente;
   * provedores sem suporte ignoram.
   */
  prompt?: string;
  /**
   * Atalho para reautenticação: `true` equivale a `prompt: "login"`
   * (pede senha de novo mesmo com SSO vivo, sem encerrar o SSO).
   * `prompt` explícito tem precedência.
   */
  reauth?: boolean;
}

export interface AuthProvider {
  readonly kind: string;
  /**
   * Restaura a sessão ao abrir o app. Se a URL atual for o callback do
   * provedor, conclui o login e devolve também `returnTo` (URL original
   * com estado, ex.: link compartilhado).
   */
  init(currentUrl: string): Promise<{ session: JooSession | null; returnTo?: string }>;
  /** Inicia o login redirecionando ao provedor, guardando `returnTo`. */
  login(returnTo: string, opts?: LoginOptions): Promise<void>;
  /** Encerra a sessão local e, se o provedor suportar, a do IdP (end_session). */
  logout(opts?: { returnTo?: string }): Promise<void>;
  /** Revoga os tokens do app no IdP (RFC 7009) e limpa a sessão local, sem tocar na sessão SSO do IdP. */
  clearSession?(): Promise<void> | void;
  /** Renova a sessão se estiver expirada/perto de expirar. */
  ensureFresh(session: JooSession): Promise<JooSession | null>;
}

/** Storage mínimo (sessionStorage/localStorage/memória/testes). */
export interface StorageAdapter {
  get(key: string): string | null;
  set(key: string, value: string): void;
  remove(key: string): void;
}

/** Traduz claims do provedor em permissões de rota do Junee. */
export type PermissionMapper = (claims: Record<string, unknown>) => Iterable<string>;

/**
 * O que acontece quando o usuário está logado mas sem a permissão da rota:
 * - "render": fica no match `forbidden` (o front renderiza "sem acesso",
 *   ex.: slot `forbidden` do <junee-outlet>);
 * - "home": redireciona para a home do app;
 * - "notFound": redireciona para uma URL inexistente, fingindo que a
 *   rota não existe (o notFound do Junee assume daí).
 * Deslogado é outro caminho: vai para o login do provedor e volta para
 * a URL original — exceto logo após um logout explícito, quando o Joo
 * NÃO dispara login automático (o front mostra a tela de login e só o
 * clique em Entrar volta, reaproveitando o SSO se ele estiver vivo).
 */
export type ForbiddenBehavior = "render" | "home" | "notFound";

export interface JooOptions {
  provider: AuthProvider;
  forbidden?: ForbiddenBehavior;
  /** URL usada no comportamento "notFound" (padrão: "/__joo-not-found"). */
  notFoundUrl?: string;
  /**
   * Chamado quando deslogado tenta rota protegida, antes do redirect ao
   * provedor. Retornar `false` cancela o redirect automático (o front
   * mostra a própria tela de login, por exemplo).
   */
  onLoginRequired?: (returnTo: string) => boolean | void;
}

/** Subconjunto estrutural do JuneeRouter que o Joo usa (sem acoplar). */
export interface JuneeRouterLike {
  current: { url: string; locale: string; status: string };
  href(name: string, opts?: { locale?: string }): string;
  navigateToUrl(url: string, opts?: { replace?: boolean }): Promise<unknown>;
}

export class JooError extends Error {
  constructor(message: string, readonly code?: string) {
    super(`[joo] ${message}`);
    this.name = "JooError";
  }
}
