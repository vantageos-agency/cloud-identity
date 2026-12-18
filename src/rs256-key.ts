import { exportJWK, importJWK, importPKCS8, type JWK } from "jose";

/**
 * @internal The RS256 signing key an application holds and the public key set
 * it publishes for a verifier such as Convex `customJwt`. Shared by
 * `./google-domain-session` (the session token) and `./machine-identity` (the
 * machine identity). Not a package export.
 *
 * Each key is derived once, lazily, from the PKCS8 PEM; the published JWK is
 * the public part only (`kty`, `n`, `e`) with `alg`, `use` and the `kid`.
 */

export const RS256 = "RS256";

export interface Rs256KeyMaterial {
  /** The private key the token is signed with. */
  signingKey(): Promise<CryptoKey>;
  /** The public JWK to publish: no private member. */
  publicJwk(): Promise<JWK>;
  /** The public key, imported back, for verifying a token this key signed. */
  verifyKey(): Promise<CryptoKey | Uint8Array>;
}

/** Accepts a PEM whose newlines arrived escaped (`\n`), as an environment variable often carries it. */
export function normalizePem(pem: string): string {
  return pem.includes("\\n") ? pem.replace(/\\n/g, "\n") : pem;
}

/**
 * Builds the key material. `notRsa` produces the error thrown when the PEM
 * imports but is not an RSA key; an import failure itself propagates from
 * `jose` unchanged, and the caller decides how to report it.
 */
export function createRs256KeyMaterial(privateKeyPem: string, keyId: string, notRsa: () => Error): Rs256KeyMaterial {
  const pem = normalizePem(privateKeyPem);

  let privateKey: Promise<CryptoKey> | undefined;
  const signingKey = () => (privateKey ??= importPKCS8(pem, RS256, { extractable: true }));

  let publicJwk: Promise<JWK> | undefined;
  const publicKeyJwk = () =>
    (publicJwk ??= signingKey().then(async (key) => {
      const jwk = await exportJWK(key);
      if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) throw notRsa();
      return { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: RS256, use: "sig", kid: keyId };
    }));

  let verifyKey: Promise<CryptoKey | Uint8Array> | undefined;
  const publicVerifyKey = () => (verifyKey ??= publicKeyJwk().then((jwk) => importJWK(jwk, RS256)));

  return { signingKey, publicJwk: publicKeyJwk, verifyKey: publicVerifyKey };
}
