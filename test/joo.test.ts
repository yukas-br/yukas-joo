import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, createSign, createHash } from "node:crypto";
import { createRouter, defineRoutes, MemoryHistory } from "@yukas/junee";
import {
  createJoo, memoryStorage, oauth2Provider, oidcProvider, serverSessionProvider,
} from "../src/index.js";

/** IdP mockado: discovery, token (valida PKCE), JWKS, userinfo, refresh. */
function mockIdp(opts: { roles?: string[]; signWithWrongKey?: boolean } = {}) {
  const issuer = "https://auth.exemplo.com";
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const wrong = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: "jwk" }) as object), kid: "k1", alg: "RS256", use: "sig" };
  const state = { nonce: "", challenge: "", refreshCount: 0, lastTokenBody: new URLSearchParams(), revoked: [] as URLSearchParams[] };

  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const signIdToken = (nonce: string) => {
    const header = b64({ alg: "RS256", kid: "k1", typ: "JWT" });
    const payload = b64({
      iss: issuer, aud: "financas-web", sub: "user-1", name: "Akira",
      email: "akira@exemplo.com", nonce,
      exp: Math.floor(Date.now() / 1000) + 3600,
      "urn:zitadel:iam:org:project:roles": Object.fromEntries(
        (opts.roles ?? ["admin"]).map((r) => [r, { "org-1": "yukas" }]),
      ),
    });
    const signer = createSign("RSA-SHA256");
    signer.update(`${header}.${payload}`);
    const sig = signer.sign(opts.signWithWrongKey ? wrong.privateKey : privateKey).toString("base64url");
    return `${header}.${payload}.${sig}`;
  };

  const fetchMock = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url === `${issuer}/.well-known/openid-configuration`)
      return json({
        issuer,
        authorization_endpoint: `${issuer}/oauth/v2/authorize`,
        token_endpoint: `${issuer}/oauth/v2/token`,
        userinfo_endpoint: `${issuer}/oidc/v1/userinfo`,
        end_session_endpoint: `${issuer}/oidc/v1/end_session`,
        revocation_endpoint: `${issuer}/oauth/v2/revoke`,
        jwks_uri: `${issuer}/oauth/v2/keys`,
      });
    if (url === `${issuer}/oauth/v2/keys`) return json({ keys: [jwk] });
    if (url === `${issuer}/oauth/v2/revoke`) {
      state.revoked.push(new URLSearchParams(String(init?.body)));
      return new Response(null, { status: 200 });
    }
    if (url === `${issuer}/oidc/v1/userinfo`)
      return json({ sub: "user-1", name: "Akira", email: "akira@exemplo.com" });
    if (url === `${issuer}/oauth/v2/token`) {
      const body = new URLSearchParams(String(init?.body));
      state.lastTokenBody = body;
      if (body.get("grant_type") === "authorization_code") {
        const verifier = body.get("code_verifier") ?? "";
        const challenge = createHash("sha256").update(verifier).digest("base64url");
        if (challenge !== state.challenge) return json({ error: "invalid_grant" }, 400);
        return json({
          access_token: "at-1", refresh_token: "rt-1", id_token: signIdToken(state.nonce),
          token_type: "Bearer", expires_in: 3600,
        });
      }
      if (body.get("grant_type") === "refresh_token") {
        state.refreshCount++;
        if (body.get("refresh_token") !== `rt-${state.refreshCount}`)
          return json({ error: "invalid_grant" }, 400);
        return json({
          access_token: `at-${state.refreshCount + 1}`,
          refresh_token: `rt-${state.refreshCount + 1}`,
          id_token: signIdToken(state.nonce), token_type: "Bearer", expires_in: 3600,
        });
      }
    }
    return json({ error: "not_found" }, 404);
  }) as typeof fetch;

  return { issuer, fetchMock, state };
}

function makeJoo(idp: ReturnType<typeof mockIdp>, extra: object = {}) {
  const redirects: string[] = [];
  const storage = memoryStorage();
  const provider = oidcProvider({
    issuer: idp.issuer,
    clientId: "financas-web",
    redirectUri: "https://financas.exemplo.com/auth/callback",
    postLogoutRedirectUri: "https://financas.exemplo.com/",
    rolePermissions: { admin: ["familia:ler", "familia:escrever", "conexao:gerenciar"], esposa: ["familia:ler", "familia:anotar"] },
    storage,
    fetch: idp.fetchMock,
    redirect: (u) => redirects.push(u),
  });
  const joo = createJoo({ provider, ...extra });
  return { joo, provider, redirects, storage };
}

/** Simula o navegador voltando do IdP com code+state. */
async function loginViaCallback(
  ctx: ReturnType<typeof makeJoo>, idp: ReturnType<typeof mockIdp>, returnTo: string,
) {
  await ctx.joo.login(returnTo);
  const authorize = new URL(ctx.redirects.at(-1)!);
  idp.state.nonce = authorize.searchParams.get("nonce")!;
  idp.state.challenge = authorize.searchParams.get("code_challenge")!;
  const callback = `/auth/callback?code=code-1&state=${authorize.searchParams.get("state")}`;
  return ctx.joo.init(callback);
}

test("login monta authorize com PKCE S256, state, nonce e scope", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  await ctx.joo.login("/pt/simulador?parcelas=18");
  const url = new URL(ctx.redirects[0]);
  assert.equal(url.origin + url.pathname, `${idp.issuer}/oauth/v2/authorize`);
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.ok(url.searchParams.get("code_challenge")!.length >= 43);
  assert.ok(url.searchParams.get("state"));
  assert.ok(url.searchParams.get("nonce"));
  assert.match(url.searchParams.get("scope")!, /openid/);
});

test("callback troca code, valida id_token e volta à URL original com estado", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  const state = await loginViaCallback(ctx, idp, "/pt/simulador?parcelas=18&taxaCartao=3.5");
  assert.equal(state.status, "authenticated");
  assert.equal(ctx.joo.user?.name, "Akira");
  assert.ok(ctx.joo.can("conexao:gerenciar")); // role admin mapeada
  assert.equal(idp.state.lastTokenBody.get("grant_type"), "authorization_code");
});

test("state divergente e assinatura inválida são recusados", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  await ctx.joo.login("/pt/resumo");
  await assert.rejects(() => ctx.joo.init("/auth/callback?code=x&state=errado"), /state/);

  const idp2 = mockIdp({ signWithWrongKey: true });
  const ctx2 = makeJoo(idp2);
  await assert.rejects(() => loginViaCallback(ctx2, idp2, "/pt/resumo"), /assinatura/);
});

test("refresh rotaciona token e ensureFresh renova sessão expirada", async () => {
  const idp = mockIdp();
  let now = Date.now();
  const redirects: string[] = [];
  const provider = oidcProvider({
    issuer: idp.issuer, clientId: "financas-web",
    redirectUri: "https://financas.exemplo.com/auth/callback",
    storage: memoryStorage(), fetch: idp.fetchMock,
    redirect: (u) => redirects.push(u), now: () => now,
  });
  const joo = createJoo({ provider });
  await loginViaCallback({ joo, provider, redirects, storage: memoryStorage() }, idp, "/pt/resumo");
  assert.equal(joo.session?.accessToken, "at-1");
  now += 3601_000; // expira
  const fresh = await joo.ensureFresh();
  assert.equal(fresh?.accessToken, "at-2");
  assert.equal(idp.state.refreshCount, 1);
});

test("logout limpa sessão e redireciona ao end_session com id_token_hint", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  await loginViaCallback(ctx, idp, "/pt/resumo");
  await ctx.joo.logout();
  assert.equal(ctx.joo.status, "anonymous");
  const url = new URL(ctx.redirects.at(-1)!);
  assert.equal(url.pathname, "/oidc/v1/end_session");
  assert.ok(url.searchParams.get("id_token_hint"));
  assert.equal(url.searchParams.get("post_logout_redirect_uri"), "https://financas.exemplo.com/");
});

// Rotas de um app de finanças da família: esposa lê/anota, só admin gerencia conexão;
// sub-rota pública dentro de área protegida é a exceção programática.
const definition = defineRoutes({
  locales: ["pt", "en"] as const,
  defaultLocale: "pt",
  home: "home",
  routes: {
    home: { path: { pt: "", en: "" } },
    resumo: { path: { pt: "resumo", en: "summary" }, permissions: ["familia:ler"] },
    conexao: {
      path: { pt: "conexao", en: "connection" },
      permissions: ["conexao:gerenciar"],
      children: {
        ajuda: { path: { pt: "ajuda", en: "help" }, permissions: [] },
      },
    },
  },
});

test("integração Junee: deslogado vai ao login voltando à URL compartilhada", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  await ctx.joo.init("/pt");
  const router = createRouter(definition, {
    history: new MemoryHistory("/pt/resumo?mes=2026-12"),
    ...ctx.joo.routerOptions(),
  });
  ctx.joo.attach(router);
  assert.equal(router.current.status, "forbidden");
  // onForbidden disparou o login guardando a URL original com estado
  for (let i = 0; i < 50 && !ctx.redirects.length; i++)
    await new Promise((r) => setTimeout(r, 10));
  assert.match(ctx.redirects.at(-1)!, /\/oauth\/v2\/authorize/);
  const authorize = new URL(ctx.redirects.at(-1)!);
  idp.state.nonce = authorize.searchParams.get("nonce")!;
  idp.state.challenge = authorize.searchParams.get("code_challenge")!;
  await ctx.joo.init(`/auth/callback?code=c&state=${authorize.searchParams.get("state")}`);
  assert.equal(router.current.url, "/pt/resumo?mes=2026-12"); // voltou com estado
  assert.equal(router.current.status, "matched");
});

test("integração Junee: esposa sem permissão renderiza forbidden; exceção pública passa", async () => {
  const idp = mockIdp({ roles: ["esposa"] });
  const ctx = makeJoo(idp);
  await loginViaCallback(ctx, idp, "/pt/resumo");
  const router = createRouter(definition, {
    history: new MemoryHistory("/pt/resumo"),
    ...ctx.joo.routerOptions(),
  });
  ctx.joo.attach(router);
  assert.equal(router.current.status, "matched");
  const denied = await router.navigate("conexao");
  assert.equal(denied.status, "forbidden"); // comportamento "render"
  const help = await router.navigate("conexao.ajuda");
  assert.equal(help.status, "matched"); // exceção: sub-rota pública
});

test("forbidden configurável: home e notFound", async () => {
  const idp = mockIdp({ roles: ["esposa"] });
  const ctxHome = makeJoo(idp, { forbidden: "home" });
  await loginViaCallback(ctxHome, idp, "/pt/resumo");
  const r1 = createRouter(definition, {
    history: new MemoryHistory("/pt/resumo"), ...ctxHome.joo.routerOptions(),
  });
  ctxHome.joo.attach(r1);
  const home = await r1.navigate("conexao");
  assert.equal(home.name, "home");

  const ctxNf = makeJoo(idp, { forbidden: "notFound" });
  await loginViaCallback(ctxNf, idp, "/pt/resumo");
  const r2 = createRouter(definition, {
    history: new MemoryHistory("/pt/resumo"), ...ctxNf.joo.routerOptions(),
  });
  ctxNf.joo.attach(r2);
  const nf = await r2.navigate("conexao");
  assert.equal(nf.status, "notFound");
});

test("server-session (caminho SAML): sessão do backend, login com returnTo, 401 anônimo", async () => {
  const redirects: string[] = [];
  let logged = true;
  const fetchMock = (async (input: string | URL) => {
    if (String(input) === "/api/auth/session")
      return logged
        ? new Response(JSON.stringify({
            user: { id: "u-9", name: "Esposa", email: "esposa@exemplo.com" },
            permissions: ["familia:ler", "familia:anotar"],
          }), { status: 200, headers: { "content-type": "application/json" } })
        : new Response("{}", { status: 401 });
    return new Response("{}", { status: 200 });
  }) as typeof fetch;
  const joo = createJoo({
    provider: serverSessionProvider({
      sessionEndpoint: "/api/auth/session",
      loginEndpoint: "/api/auth/login",
      logoutEndpoint: "/api/auth/logout",
      fetch: fetchMock,
      redirect: (u) => redirects.push(u),
    }),
  });
  await joo.init("/pt/resumo");
  assert.equal(joo.user?.name, "Esposa");
  assert.ok(joo.can("familia:anotar"));
  await joo.logout({ returnTo: "/pt" });
  assert.equal(joo.status, "anonymous");
  logged = false;
  await joo.init("/pt/resumo");
  assert.equal(joo.status, "anonymous");
  await joo.login("/pt/simulador?parcelas=18");
  assert.equal(redirects.at(-1), "/api/auth/login?returnTo=%2Fpt%2Fsimulador%3Fparcelas%3D18");
});

test("oauth2 puro: endpoints explícitos, identidade via userinfo, sem id_token", async () => {
  const redirects: string[] = [];
  let challenge = "";
  const fetchMock = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "https://idp.exemplo.com/token") {
      const body = new URLSearchParams(String(init?.body));
      const expected = createHash("sha256").update(body.get("code_verifier")!).digest("base64url");
      assert.equal(expected, challenge);
      return new Response(JSON.stringify({ access_token: "at-x", expires_in: 600 }),
        { status: 200, headers: { "content-type": "application/json" } });
    }
    if (url === "https://idp.exemplo.com/me")
      return new Response(JSON.stringify({ sub: "u-2", name: "Dev", roles: ["admin"] }),
        { status: 200, headers: { "content-type": "application/json" } });
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
  const joo = createJoo({
    provider: oauth2Provider({
      authorizationEndpoint: "https://idp.exemplo.com/authorize",
      tokenEndpoint: "https://idp.exemplo.com/token",
      userinfoEndpoint: "https://idp.exemplo.com/me",
      clientId: "app", redirectUri: "https://app.exemplo.com/cb",
      scope: "read", storage: memoryStorage(), fetch: fetchMock,
      redirect: (u) => redirects.push(u),
    }),
  });
  await joo.login("/pt/resumo");
  const authorize = new URL(redirects[0]);
  challenge = authorize.searchParams.get("code_challenge")!;
  await joo.init(`/cb?code=c1&state=${authorize.searchParams.get("state")}`);
  assert.equal(joo.user?.name, "Dev");
  assert.ok(joo.can("admin"));
});

test("logoutLocal: limpa sessão do app sem end_session e sem login automático", async () => {
  const idp = mockIdp();
  const ctx = makeJoo(idp);
  await loginViaCallback(ctx, idp, "/pt/resumo");
  const router = createRouter(definition, {
    history: new MemoryHistory("/pt/resumo"), ...ctx.joo.routerOptions(),
  });
  ctx.joo.attach(router);
  assert.equal(router.current.status, "matched");
  const redirectsBefore = ctx.redirects.length;
  await ctx.joo.logoutLocal();
  assert.equal(ctx.joo.status, "anonymous");
  // Nenhum redirect: sem end_session, sessão SSO do IdP intacta.
  assert.equal(ctx.redirects.length, redirectsBefore);
  // Rota protegida fica forbidden (tela de login), sem auto-login.
  assert.equal(router.current.status, "forbidden");
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(ctx.redirects.length, redirectsBefore);
  // Tokens revogados no IdP (RFC 7009): refresh e access, com client_id.
  assert.equal(idp.state.revoked.length, 2);
  assert.equal(idp.state.revoked[0].get("token"), "rt-1");
  assert.equal(idp.state.revoked[0].get("token_type_hint"), "refresh_token");
  assert.equal(idp.state.revoked[0].get("client_id"), "financas-web");
  assert.equal(idp.state.revoked[1].get("token"), "at-1");
  assert.equal(idp.state.revoked[1].get("token_type_hint"), "access_token");
  // Tokens locais apagados: init não restaura sessão.
  await ctx.joo.init("/pt/resumo");
  assert.equal(ctx.joo.status, "anonymous");
  // Clique em Entrar: login manual, sem prompt forçado (SSO reaproveita).
  await ctx.joo.login("/pt/resumo");
  const authorize = new URL(ctx.redirects.at(-1)!);
  assert.match(authorize.pathname, /\/oauth\/v2\/authorize/);
  assert.equal(authorize.searchParams.get("prompt"), null);
  // Reauth explícito (pós-Sair): prompt=login força senha de novo
  // mesmo com SSO vivo, sem end_session.
  await ctx.joo.login("/pt/resumo", { reauth: true });
  const reauth = new URL(ctx.redirects.at(-1)!);
  assert.equal(reauth.searchParams.get("prompt"), "login");
  await ctx.joo.login("/pt/resumo", { prompt: "consent" });
  assert.equal(new URL(ctx.redirects.at(-1)!).searchParams.get("prompt"), "consent");
});
