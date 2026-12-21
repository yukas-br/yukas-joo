<p align="center">
  <img src="assets/logo.svg" alt="Joo — carimbo com shisa guardando o caminho" width="160">
</p>

# @yukas/joo — じょー, o portão

Plugin de autenticação do [@yukas/junee](https://github.com/yukas-br/yukas-junee):
o Junee cuida de **roteamento** (agnóstico de auth); o Joo cuida de **quem pode
passar** — OIDC/PKCE, OAuth2 e sessão via backend (SAML) plugáveis nas rotas.
Zero dependências de runtime (Web Crypto), TypeScript strict, ESM,
Lit/Web Components.

> *Joo* (じょー) é o portão em uchinaguchi — como o portão de pedras
> empilhadas (*ishikabui-joo*) de Nakagusuku. O Junee percorre os caminhos;
> o Joo guarda a passagem.

## Instalação

```sh
npm install @yukas/junee @yukas/joo
```

## Uso — Zitadel + Junee (exemplo: app de finanças da família)

```ts
import { createRouter, defineRoutes } from "@yukas/junee";
import { createJoo, oidcProvider } from "@yukas/joo";

const joo = createJoo({
  provider: oidcProvider({
    issuer: "https://auth.exemplo.com",          // Zitadel (discovery)
    clientId: "financas-web",
    redirectUri: "https://financas.exemplo.com/auth/callback",
    postLogoutRedirectUri: "https://financas.exemplo.com/",
    // Roles do Zitadel → permissões de rota do Junee
    rolePermissions: {
      admin: ["familia:ler", "familia:escrever", "conexao:gerenciar"],
      esposa: ["familia:ler", "familia:anotar"],
    },
  }),
  forbidden: "render", // logado sem permissão: tela "sem acesso"
});

await joo.init(); // conclui callback / restaura sessão

const router = createRouter(definition, { ...joo.routerOptions() });
joo.attach(router);
```

Nas rotas, permissão é do Junee (herda para sub-rotas; definir na sub-rota
é a exceção programática — inclusive sub-rota pública dentro de área
protegida):

```ts
conexao: {
  path: { pt: "conexao", en: "connection" },
  permissions: ["conexao:gerenciar"],
  children: { ajuda: { path: { pt: "ajuda", en: "help" }, permissions: [] } },
}
```

Comportamento:

- **Deslogado em rota protegida** → redirect ao login do provedor → volta
  para a **URL original com estado** (link compartilhado funciona:
  `/pt/simulador?parcelas=18` abre no estado certo depois do login).
- **Logado sem permissão** → configurável: `"render"` (slot `forbidden`),
  `"home"` ou `"notFound"` (finge que a rota não existe).
- `joo.user`, `joo.can("familia:anotar")`, `joo.subscribe(...)`,
  `joo.login()`, `joo.logout()`, `joo.guard()` para guard de rota com
  refresh transparente.
- Lit: `AuthController` e `<joo-gate permission="conexao:gerenciar">`.

## Provedores

| Provedor | Quando | Como |
|---|---|---|
| `oidcProvider` | OIDC no browser (Zitadel, Keycloak, Auth0, Google...) | Authorization Code + PKCE, discovery `.well-known`, validação de id_token (assinatura JWKS RS256/ES256, nonce, iss, aud, exp), refresh com rotação, logout `end_session` |
| `oauth2Provider` | OAuth2 puro, sem OIDC | Mesmo motor, endpoints explícitos, identidade via userinfo |
| `serverSessionProvider` | **SAML**, OIDC/OAuth server-side, BFF | Backend faz o protocolo e guarda sessão em cookie httpOnly; o Joo consulta `GET /api/auth/session` |

### Sobre SAML — o limite honesto

SAML **não roda no browser puro**: a assertion é XML assinado que exige
validação de assinatura/condições/replay num ACS endpoint com a chave
privada do Service Provider. Isso é trabalho de servidor. O Joo não finge
o contrário: para SAML, o backend do app (ex.: um serviço Rust) fala com
o IdP e o `serverSessionProvider` só pergunta "quem sou eu e o que posso?" —
o resto (guards, permissões, retorno à URL original) funciona igual.

Contrato do backend:

- `GET /api/auth/session` → `200 { user: {id,name,email}, permissions: [...] }` ou `401`
- `GET /api/auth/login?returnTo=/pt/resumo` → redirect ao IdP
- `POST /api/auth/logout` → encerra a sessão

## Segurança / decisões

- PKCE S256 sempre; `state` e `nonce` conferidos; `alg: none` recusado.
- Tokens em `sessionStorage` por padrão (`storage: "local" | "memory"` —
  local sobrevive no PWA, mas é mais exposto a XSS; escolha consciente).
- Permissões de rota são **UX**, não fronteira de segurança: o backend
  precisa autorizar cada chamada de API do mesmo jeito.

## English

`@yukas/joo` is the auth gate for the Junee router: Junee routes, Joo
decides who may pass. Pluggable providers — OIDC Authorization Code + PKCE
in the browser (discovery, JWKS id_token verification, refresh rotation,
RP-initiated logout), plain OAuth2 with explicit endpoints, and a
server-session provider for SAML / server-side OIDC (SAML assertions must
be validated by a backend ACS endpoint; Joo asks your backend who the user
is instead of pretending otherwise). Anonymous users hitting a protected
route are sent to the provider login and returned to the original URL with
its state; authenticated users without permission get a configurable
forbidden behavior (`render` / `home` / `notFound`). Zero runtime
dependencies, TypeScript strict, ESM, Lit/Web Components adapter.

MIT © YuKAS
