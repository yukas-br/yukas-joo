import type {
  ForbiddenBehavior, JooOptions, JooSession, JooState, JuneeRouterLike, LoginOptions,
} from "./types.js";

/**
 * Marca "acabou de sair" na aba (sessionStorage): sobrevive ao redirect
 * de ida e volta do end_session do IdP, para a tela pós-logout não
 * disparar login automático e cair de novo na sessão SSO. Some no
 * próximo login manual ou ao fechar a aba.
 */
const LOGGED_OUT_KEY = "joo:logged-out";

function readLoggedOut(): boolean {
  try {
    return typeof sessionStorage !== "undefined" &&
      sessionStorage.getItem(LOGGED_OUT_KEY) === "1";
  } catch { return false; }
}
function writeLoggedOut(on: boolean): void {
  try {
    if (typeof sessionStorage === "undefined") return;
    if (on) sessionStorage.setItem(LOGGED_OUT_KEY, "1");
    else sessionStorage.removeItem(LOGGED_OUT_KEY);
  } catch { /* storage indisponível: vale a flag em memória */ }
}

/**
 * Joo (じょー, portão) — plugin de autenticação do Junee.
 *
 * Junee cuida de roteamento (agnóstico de auth); Joo cuida de quem pode
 * passar: sessão, usuário e permissões expostos ao roteador, login no
 * provedor com retorno à URL original (estado incluso) e comportamento
 * configurável para quem está logado mas sem permissão.
 *
 * Uso:
 * ```ts
 * const joo = createJoo({ provider: oidcProvider({ issuer, clientId, redirectUri }) });
 * await joo.init();                       // callback/restaura sessão
 * const router = createRouter(def, { ...joo.routerOptions() });
 * joo.attach(router);                     // home/refresh de rota pós-auth
 * ```
 */
export class Joo {
  private state: JooState = { status: "unknown", session: null };
  private listeners = new Set<(s: JooState) => void>();
  private router: JuneeRouterLike | null = null;
  private loginInFlight = false;
  private loggedOut = readLoggedOut();

  constructor(private options: JooOptions) {}

  get status(): JooState["status"] { return this.state.status; }
  get session(): JooSession | null { return this.state.session; }
  get user() { return this.state.session?.user ?? null; }
  get isAuthenticated(): boolean { return this.state.status === "authenticated"; }

  subscribe(cb: (s: JooState) => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }

  private setState(session: JooSession | null): void {
    this.state = { status: session ? "authenticated" : "anonymous", session };
    for (const cb of this.listeners) cb(this.state);
  }

  /**
   * Chamar na abertura do app, antes de criar o router se possível.
   * Se a URL for o callback do provedor, conclui o login e navega de
   * volta para a URL original com estado (link compartilhado).
   */
  async init(currentUrl?: string): Promise<JooState> {
    const url = currentUrl ??
      (typeof location !== "undefined" ? location.pathname + location.search + location.hash : "/");
    const { session, returnTo } = await this.options.provider.init(url);
    if (session) { this.loggedOut = false; writeLoggedOut(false); }
    this.setState(session);
    if (returnTo && session) {
      if (this.router) await this.router.navigateToUrl(returnTo, { replace: true });
      else if (typeof history !== "undefined") history.replaceState(null, "", returnTo);
    }
    return this.state;
  }

  /** Liga o Joo ao router já criado (home, reavaliar rota após auth). */
  attach(router: JuneeRouterLike): void {
    this.router = router;
    // Deep link inicial em rota protegida: o Junee só chama onForbidden
    // em navegação, então o portão avalia a rota atual ao ser ligado.
    if (router.current.status === "forbidden") {
      const redirect = this.handleForbidden(router.current);
      if (redirect) void router.navigateToUrl(redirect, { replace: true });
    }
  }

  /**
   * Opções prontas para o createRouter do Junee: permissões da sessão e
   * destino do forbidden. Herança/exceção de permissão por rota continuam
   * sendo do Junee — sub-rota pública dentro de rota protegida funciona.
   */
  routerOptions(): {
    getPermissions: () => ReadonlySet<string>;
    onForbidden: (match: { url: string; locale: string }) => string | void;
  } {
    return {
      getPermissions: () => this.state.session?.permissions ?? new Set<string>(),
      onForbidden: (match) => this.handleForbidden(match),
    };
  }

  /**
   * Guard opcional por rota, para além do campo `permissions`:
   * garante sessão fresca antes de entrar (refresh transparente).
   */
  guard(): (ctx: { permissions: ReadonlySet<string> }) => Promise<boolean> {
    return async () => {
      const fresh = await this.ensureFresh();
      return fresh !== null;
    };
  }

  async ensureFresh(): Promise<JooSession | null> {
    if (!this.state.session) return null;
    const fresh = await this.options.provider.ensureFresh(this.state.session);
    if (fresh !== this.state.session) {
      this.setState(fresh);
      await this.reevaluateRoute();
    }
    return fresh;
  }

  /**
   * Login manual (botão "entrar"), voltando para `returnTo` ou a rota
   * atual. Após um logout local, o clique pode reaproveitar a sessão
   * SSO do IdP sem senha — prompt só se o app pedir explicitamente.
   */
  async login(returnTo?: string, opts: LoginOptions = {}): Promise<void> {
    const target = returnTo ?? this.router?.current.url ?? "/";
    this.loggedOut = false;
    writeLoggedOut(false);
    const prompt = opts.prompt ?? (opts.reauth ? "login" : undefined);
    await this.options.provider.login(target, prompt ? { prompt } : undefined);
  }

  /**
   * Sair só deste app: revoga refresh/access token no IdP (RFC 7009)
   * e limpa a sessão local, SEM end_session —
   * a sessão SSO do IdP permanece e o próximo clique em Entrar pode
   * reaproveitá-la. Fica na tela de login, sem login automático.
   */
  async logoutLocal(): Promise<void> {
    this.loggedOut = true;
    writeLoggedOut(true);
    await this.options.provider.clearSession?.();
    this.setState(null);
    await this.reevaluateRoute();
  }

  async logout(opts: { returnTo?: string } = {}): Promise<void> {
    // Marca ANTES de sair: o provider redireciona ao end_session do IdP
    // e, no retorno (post_logout_redirect_uri), a rota protegida não
    // pode disparar login automático — quem entra de novo é o clique.
    this.loggedOut = true;
    writeLoggedOut(true);
    await this.options.provider.logout(opts);
    this.setState(null);
    await this.reevaluateRoute();
  }

  /** Tem todas as permissões pedidas? (UI: mostrar/esconder ações.) */
  can(...permissions: string[]): boolean {
    const granted = this.state.session?.permissions;
    return !!granted && permissions.every((p) => granted.has(p));
  }

  private handleForbidden(match: { url: string; locale: string }): string | void {
    if (!this.isAuthenticated) {
      // Pós-logout: nada de login automático — o front mostra a tela
      // de login e só o clique em Entrar volta (SSO pode reaproveitar).
      if (this.loggedOut) return;
      // Deslogado em rota protegida: login no provedor e volta para cá,
      // com a query/estado da URL original preservados.
      if (this.options.onLoginRequired?.(match.url) === false) return;
      if (!this.loginInFlight) {
        this.loginInFlight = true;
        void this.options.provider.login(match.url).finally(() => {
          this.loginInFlight = false;
        });
      }
      return; // fica no forbidden enquanto o navegador sai para o IdP
    }
    const behavior: ForbiddenBehavior = this.options.forbidden ?? "render";
    if (behavior === "home" && this.router) {
      try { return this.router.href("home", { locale: match.locale }); }
      catch { return "/"; }
    }
    if (behavior === "notFound") return this.options.notFoundUrl ?? "/__joo-not-found";
    return; // "render": o front mostra a tela de sem acesso
  }

  private async reevaluateRoute(): Promise<void> {
    if (!this.router) return;
    await this.router.navigateToUrl(this.router.current.url, { replace: true });
  }
}

export function createJoo(options: JooOptions): Joo {
  return new Joo(options);
}
