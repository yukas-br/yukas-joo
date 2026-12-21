import { OidcProvider } from "./oidc.js";
import type { OidcEndpoints, OidcProviderOptions } from "./oidc.js";

/**
 * OAuth2 puro (Authorization Code + PKCE, sem OIDC): mesmo motor do
 * provedor OIDC, com endpoints explícitos e sem id_token — a identidade
 * vem do endpoint de userinfo/perfil do provedor, se houver.
 * Ex.: GitHub, provedores internos, APIs com OAuth2 próprio.
 */
export interface OAuth2ProviderOptions extends Omit<OidcProviderOptions, "issuer" | "endpoints"> {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** Endpoint de perfil (Bearer access token) para montar o usuário. */
  userinfoEndpoint?: string;
  /** Endpoint de logout do provedor, se existir. */
  endSessionEndpoint?: string;
  /** Endpoint de revogação de tokens (RFC 7009), se existir. */
  revocationEndpoint?: string;
}

export class OAuth2Provider extends OidcProvider {
  override readonly kind = "oauth2";
  constructor(options: OAuth2ProviderOptions) {
    const endpoints: OidcEndpoints = {
      authorizationEndpoint: options.authorizationEndpoint,
      tokenEndpoint: options.tokenEndpoint,
      userinfoEndpoint: options.userinfoEndpoint,
      endSessionEndpoint: options.endSessionEndpoint,
      revocationEndpoint: options.revocationEndpoint,
    };
    super({ ...options, endpoints, scope: options.scope ?? "" });
  }
}

export function oauth2Provider(options: OAuth2ProviderOptions): OAuth2Provider {
  return new OAuth2Provider(options);
}
