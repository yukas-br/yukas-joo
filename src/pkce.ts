/** PKCE + utilidades cripto via Web Crypto — zero dependências. */

const subtle = (): SubtleCrypto => {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("[joo] Web Crypto indisponível neste ambiente");
  return c.subtle;
};

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(text: string): Uint8Array {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  const bin = atob(b64);
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
}

export function randomToken(bytes = 32): string {
  return base64UrlEncode(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

/** code_verifier RFC 7636 (43–128 chars, charset seguro). */
export function createCodeVerifier(): string {
  return randomToken(48);
}

export async function createCodeChallenge(verifier: string): Promise<string> {
  const digest = await subtle().digest("SHA-256", new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

export function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("[joo] JWT malformado");
  return JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as Record<string, unknown>;
}

interface Jwk { kid?: string; kty?: string; alg?: string; [k: string]: unknown }

/**
 * Verifica a assinatura de um JWT contra o JWKS do provedor (RS256/ES256)
 * com Web Crypto. Lança erro se inválida — nunca aceita `alg: none`.
 */
export async function verifyJwtSignature(jwt: string, jwks: { keys: Jwk[] }): Promise<void> {
  const [headerB64, payloadB64, signatureB64] = jwt.split(".");
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(headerB64))) as {
    alg?: string; kid?: string;
  };
  const algMap: Record<string, { name: string; hash: string; importAlg: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams }> = {
    RS256: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } },
    ES256: { name: "ECDSA", hash: "SHA-256", importAlg: { name: "ECDSA", namedCurve: "P-256" } },
  };
  const alg = header.alg ? algMap[header.alg] : undefined;
  if (!alg) throw new Error(`[joo] alg de id_token não suportado: ${header.alg ?? "?"}`);
  const jwk = jwks.keys.find((k) => !header.kid || k.kid === header.kid) ?? jwks.keys[0];
  if (!jwk) throw new Error("[joo] JWKS sem chaves");
  const key = await subtle().importKey("jwk", jwk as JsonWebKey, alg.importAlg, false, ["verify"]);
  const verifyAlg: AlgorithmIdentifier | EcdsaParams =
    alg.name === "ECDSA" ? { name: "ECDSA", hash: alg.hash } : alg.name;
  const ok = await subtle().verify(
    verifyAlg, key,
    base64UrlDecode(signatureB64) as BufferSource,
    new TextEncoder().encode(`${headerB64}.${payloadB64}`) as BufferSource,
  );
  if (!ok) throw new Error("[joo] assinatura do id_token inválida");
}
