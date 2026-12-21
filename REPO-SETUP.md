# Setup do repo e primeira publicação — @yukas/joo

Estado: lib pronta e testada localmente em `~/workspace/yukas-joo`
(build limpo, 10/10 testes com IdP mockado + integração com o Junee real,
`npm pack --dry-run` ok, 13,4 kB).
Nome confirmado livre no npm em 2026-12-21 (`npm view @yukas/joo` → 404).

**Logo**: oficial, aprovada pelo Akira em 2026-12-21 — carimbo Bengara
com shisa guardando o caminho (estudo B da rodada 4), em
`assets/logo.svg` (+ `assets/favicon.svg`), raster embutido.

## Sequência de estreia (ordem importa)

O Joo é plugin do Junee e os testes de integração consomem o Junee de
verdade (hoje via `file:../yukas-junee` no devDependencies). Por isso:

1. **Junee estreia primeiro** (`@yukas/junee@0.1.0` no npm).
2. No `package.json` do Joo, trocar o devDependency
   `"@yukas/junee": "file:../yukas-junee"` por `"@yukas/junee": "^0.1.0"`
   e regenerar o lockfile (`npm install`) — sem isso o `npm ci` do CI
   quebra, porque o repo sozinho não tem a pasta irmã.
3. Só então repo + tag do Joo.

## 1. Criar o repo (navegador logado do Akira)

GitHub App do Muse não cria repo na org `yukas-br` (403 conhecido).

- github.com/organizations/yukas-br/repositories/new
- Nome: `yukas-joo` · **Public** (lib open source, como DS e Junee) · sem README inicial
- Descrição: `Joo (じょー) — portão de autenticação do Junee: OIDC/PKCE, OAuth2 e sessão via backend (SAML), zero dependências`

## 2. Subir o código

Pelo conector do Muse (texto UTF-8) ou pelo terminal do Akira:

```sh
cd ~/workspace/yukas-joo
git init -b main && git add -A
git commit -m "feat(joo): portão de autenticação do Junee v0.1.0"
git remote add origin https://github.com/yukas-br/yukas-joo.git
git push -u origin main
```

## 3. Workflows (navegador logado)

GitHub App não escreve `.github/workflows/`. Criar os dois arquivos com o
conteúdo já pronto em `.github/workflows/` desta pasta:
`ci.yml` (build+testes) e `release.yml` (publica no npm por tag SemVer).

## 4. Primeira publicação no npm (credencial do Akira)

O token npm do Akira é **all packages**, então o mesmo valor serve —
mas secret não se copia entre repos pelo GitHub: colar uma vez neste repo
(ou criar secret de organização para os repos YuKAS herdarem).

1. GitHub repo → Settings → Secrets and variables → Actions →
   `NPM_TOKEN` = token all-packages atual.
2. Tag e push: `git tag v0.1.0 && git push origin v0.1.0`
   → workflow `release` builda, testa e publica `@yukas/joo@0.1.0`
   com provenance.
3. **Mesmo dia**: npmjs.com → pacote `@yukas/joo` → Settings →
   Trusted Publisher → GitHub Actions (owner `yukas-br`, repo
   `yukas-joo`, workflow `release.yml`); validar com um patch
   (`v0.1.1` com um `fix:` real) publicado via OIDC. A revogação do
   token bypass é decisão do Akira (ele é all-packages e serve aos
   outros pacotes até cada um migrar para OIDC).

## 5. Integração no app consumidor

Junto do Junee no app consumidor: Zitadel como provedor OIDC, papéis
admin/esposa virando permissões de rota, link compartilhado com estado
sobrevivendo ao login.
