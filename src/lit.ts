import type { Joo } from "./joo.js";
import type { JooState } from "./types.js";

/**
 * Adaptador Lit/Web Components — zero dependência: o controller satisfaz
 * estruturalmente o ReactiveController do Lit sem importar o Lit
 * (mesma linha do @yukas/junee).
 */
export interface ReactiveControllerHost {
  addController(controller: unknown): void;
  requestUpdate(): void;
}

export class AuthController {
  state: JooState;
  private unsubscribe?: () => void;
  constructor(
    private host: ReactiveControllerHost,
    readonly joo: Joo,
  ) {
    host.addController(this);
    this.state = { status: joo.status, session: joo.session };
  }
  hostConnected(): void {
    this.state = { status: this.joo.status, session: this.joo.session };
    this.unsubscribe = this.joo.subscribe((s) => {
      this.state = s;
      this.host.requestUpdate();
    });
  }
  hostDisconnected(): void {
    this.unsubscribe?.();
  }
  get user() { return this.state.session?.user ?? null; }
  get isAuthenticated(): boolean { return this.state.status === "authenticated"; }
  can(...permissions: string[]): boolean { return this.joo.can(...permissions); }
}

/**
 * Registra <joo-gate>: mostra o conteúdo só para quem tem a(s)
 * permissão(ões) do atributo `permission` (separadas por espaço);
 * sem acesso, mostra o slot `denied` (ou nada).
 */
export function defineJooElements(joo: Joo): void {
  if (typeof customElements === "undefined") return;
  if (customElements.get("joo-gate")) return;

  class JooGate extends HTMLElement {
    static observedAttributes = ["permission"];
    private unsubscribe?: () => void;
    private content: Node[] = [];

    connectedCallback(): void {
      if (!this.content.length) this.content = [...this.childNodes];
      this.render();
      this.unsubscribe = joo.subscribe(() => this.render());
    }
    disconnectedCallback(): void { this.unsubscribe?.(); }
    attributeChangedCallback(): void { this.render(); }

    private render(): void {
      const required = (this.getAttribute("permission") ?? "").split(/\s+/).filter(Boolean);
      const allowed = required.length ? joo.can(...required) : joo.isAuthenticated;
      this.innerHTML = "";
      if (allowed) {
        this.append(...this.content.filter(
          (n) => !(n instanceof HTMLElement && n.getAttribute("slot") === "denied"),
        ));
      } else {
        const denied = this.content.find(
          (n) => n instanceof HTMLElement && n.getAttribute("slot") === "denied",
        );
        if (denied) this.append(denied);
      }
    }
  }
  customElements.define("joo-gate", JooGate);
}
