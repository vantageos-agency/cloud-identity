import { fromBase64Url, utf8 } from "./authorize-shared.js";
import type { VerifiedClerkSession } from "./clerk-session.js";

/**
 * Provider adapters for the resource server (0.42.0).
 *
 * An MCP server is a protected resource; the authorization server that issues
 * its access tokens is a per-tenant CONFIGURATION, never code. Each adapter is
 * data plus one pure function: from the provider id and its per-tenant
 * settings it derives the exact issuer, the discovery URL, the JWKS URL, the
 * accepted algorithms and the one documented organisation claim (or null).
 * Nothing here fetches a key set or calls the network: the consumer fetches
 * and caches the keys at the URL this returns.
 *
 * Algorithms: asymmetric only, verified with WebCrypto (`crypto.subtle`):
 * RS256, ES256 (P-256) and EdDSA (Ed25519). HMAC (HS256/HS384/HS512) is
 * refused always: a shared-secret token is verifiable only by a party that
 * can also mint it, so a resource server holding that secret could forge any
 * tenant's caller. `none` is refused always. Neither can be configured in.
 *
 * Design note: the per-provider split (one adapter per authorization server,
 * issuer and JWKS derived from a base URL) was compared with mcp-use
 * (MIT, libraries/typescript/packages/server/src/oauth/*) for design only. No
 * code was copied or adapted from it; every URL and algorithm below is taken
 * from the provider's own documentation, cited per adapter.
 */

/** The algorithms this package can verify. Nothing else is ever accepted. */
export type ProviderAlgorithm = "RS256" | "ES256" | "EdDSA";

const SUPPORTED_ALGORITHMS: readonly ProviderAlgorithm[] = ["RS256", "ES256", "EdDSA"];

/** Narrowing of a provider's accepted algorithms; intersected, never widened. */
interface AlgorithmNarrowing {
  algorithms?: readonly ProviderAlgorithm[];
}

/**
 * The authorization server of one tenant. Configuration, stored per tenant;
 * the `provider` field selects the adapter.
 */
export type ProviderConfig =
  /** Clerk. `issuer`: the instance's Frontend API URL (https). */
  | ({ provider: "clerk"; issuer: string } & AlgorithmNarrowing)
  /** Convex Auth. `issuer`: the exact `iss` (https), e.g. the deployment's `CONVEX_SITE_URL`. */
  | ({ provider: "convex-auth"; issuer: string } & AlgorithmNarrowing)
  /** Auth0. `domain`: the tenant domain or custom domain, a host name only. */
  | ({ provider: "auth0"; domain: string } & AlgorithmNarrowing)
  /** Keycloak. `baseUrl`: the server root (https); `realm`: the realm name. */
  | ({ provider: "keycloak"; baseUrl: string; realm: string } & AlgorithmNarrowing)
  /** WorkOS AuthKit (MCP). `authkitDomain`: the AuthKit domain, a host name only. */
  | ({ provider: "workos"; authkitDomain: string } & AlgorithmNarrowing)
  /** Supabase Auth. `projectUrl`: `https://<project-ref>.supabase.co` or the custom domain. */
  | ({ provider: "supabase"; projectUrl: string } & AlgorithmNarrowing)
  /**
   * Better Auth. `baseUrl`: the app's BASE_URL (https). `basePath` defaults to
   * `/api/auth`. `issuer` defaults to `baseUrl`; set it when the deployment
   * signs another `iss` (e.g. an OAuth provider plugin issuing under the base path).
   */
  | ({
      provider: "better-auth";
      baseUrl: string;
      basePath?: string;
      issuer?: string;
    } & AlgorithmNarrowing);

export type ProviderId = ProviderConfig["provider"];

export const PROVIDER_IDS: readonly ProviderId[] = [
  "clerk",
  "convex-auth",
  "auth0",
  "keycloak",
  "workos",
  "supabase",
  "better-auth",
];

/** The derivation of one provider config. */
export interface ResolvedProvider {
  provider: ProviderId;
  /** The exact `iss` a token must carry. */
  issuer: string;
  /** The provider's discovery document (OIDC or RFC 8414), for the consumer to fetch. */
  discoveryUrl: string;
  /** The key set, for the consumer to fetch and cache. */
  jwksUrl: string;
  /** Accepted `alg` values: the provider's documented list, narrowed by config. */
  algorithms: readonly ProviderAlgorithm[];
  /** The one documented organisation claim, or null when the provider documents none. */
  orgClaim: string | null;
  /** True only where the provider documents tokens without a `kid`. */
  kidOptional: boolean;
  /** A claim value the provider documents as "reject at the resource server". */
  refusedClaims: readonly { claim: string; value: string }[];
}

/** A JSON Web Key as served by any of the providers (public members only). */
export interface ProviderJwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  /** RSA */
  n?: string;
  e?: string;
  /** EC / OKP */
  crv?: string;
  x?: string;
  y?: string;
}

export interface ProviderJwks {
  keys: readonly ProviderJwk[];
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

const FN = "resolveProviderConfig";

function fail(message: string): never {
  throw new Error(`cloud-identity: ${FN}: ${message}`);
}

function httpsBase(name: string, value: unknown): string {
  if (typeof value !== "string" || value.length === 0) fail(`requires a non-empty ${name}`);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    fail(`${name} must be an absolute URL`);
  }
  if (url.protocol !== "https:") fail(`${name} must use https`);
  if (url.search !== "" || url.hash !== "" || value.includes("#") || value.includes("?")) {
    fail(`${name} must not carry a query or a fragment`);
  }
  if (url.username !== "" || url.password !== "") fail(`${name} must not carry credentials`);
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

const HOST_NAME = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

function hostOnly(name: string, value: unknown): string {
  if (typeof value !== "string" || value.length === 0) fail(`requires a non-empty ${name}`);
  if (!HOST_NAME.test(value)) fail(`${name} must be a host name only (no scheme, port or path)`);
  return value.toLowerCase();
}

function pathSegment(name: string, value: unknown): string {
  if (typeof value !== "string" || value.length === 0) fail(`requires a non-empty ${name}`);
  if (/[/\\?#\s]/.test(value) || value === "." || value === "..") {
    fail(`${name} must be a single path segment`);
  }
  return encodeURIComponent(value);
}

function basePathOf(value: unknown): string {
  if (value === undefined) return "/api/auth";
  if (typeof value !== "string" || !/^(\/[A-Za-z0-9._~-]+)*$/.test(value) || value.includes("..")) {
    fail("basePath must be an absolute path such as /api/auth");
  }
  return value;
}

function narrow(
  documented: readonly ProviderAlgorithm[],
  requested: unknown,
): readonly ProviderAlgorithm[] {
  if (requested === undefined) return [...documented];
  if (!Array.isArray(requested) || requested.length === 0) {
    fail("algorithms must be a non-empty list when given");
  }
  for (const alg of requested) {
    if (!documented.includes(alg as ProviderAlgorithm)) {
      fail(`algorithm ${String(alg)} is not accepted for this provider`);
    }
  }
  return documented.filter((a) => (requested as unknown[]).includes(a));
}

// ---------------------------------------------------------------------------
// The adapters
// ---------------------------------------------------------------------------

/**
 * Derives issuer, discovery URL, JWKS URL, accepted algorithms and the org
 * claim of a provider config. Throws on an unknown provider, a missing or
 * malformed setting, or an algorithm outside the provider's list: a config
 * that cannot be resolved is never verified against.
 */
export function resolveProviderConfig(config: ProviderConfig): ResolvedProvider {
  if (config === null || typeof config !== "object") fail("requires a provider config");
  const c = config as ProviderConfig & Record<string, unknown>;

  switch (c.provider) {
    case "clerk": {
      // https://clerk.com/docs/guides/sessions/manual-jwt-verification
      // JWKS: Frontend API URL + /.well-known/jwks.json; algorithms: ['RS256'].
      const issuer = httpsBase("issuer", c.issuer);
      return {
        provider: "clerk",
        issuer: c.issuer as string,
        discoveryUrl: `${issuer}/.well-known/openid-configuration`,
        jwksUrl: `${issuer}/.well-known/jwks.json`,
        algorithms: narrow(["RS256"], c.algorithms),
        orgClaim: "org_id",
        kidOptional: false,
        refusedClaims: [],
      };
    }
    case "convex-auth": {
      // https://labs.convex.dev/auth/setup/manual (RS256 key pair, domain CONVEX_SITE_URL).
      // @convex-dev/auth 0.0.90 serves /.well-known/openid-configuration and
      // /.well-known/jwks.json under CONVEX_SITE_URL and signs RS256 with no
      // `kid` header (published dist, server/implementation). Its stock access
      // token has aud "convex": it is refused here unless issued for this resource.
      const issuer = httpsBase("issuer", c.issuer);
      return {
        provider: "convex-auth",
        issuer: c.issuer as string,
        discoveryUrl: `${issuer}/.well-known/openid-configuration`,
        jwksUrl: `${issuer}/.well-known/jwks.json`,
        algorithms: narrow(["RS256"], c.algorithms),
        orgClaim: null,
        kidOptional: true,
        refusedClaims: [],
      };
    }
    case "auth0": {
      // https://auth0.com/docs/secure/tokens/json-web-tokens/locate-json-web-key-sets
      // https://auth0.com/docs/get-started/applications/signing-algorithms (RS256 recommended;
      //   HS256 refused here; PS256 not supported by this package).
      // https://auth0.com/docs/manage-users/organizations/using-tokens (org_id; iss has a trailing slash).
      const domain = hostOnly("domain", c.domain);
      return {
        provider: "auth0",
        issuer: `https://${domain}/`,
        discoveryUrl: `https://${domain}/.well-known/openid-configuration`,
        jwksUrl: `https://${domain}/.well-known/jwks.json`,
        algorithms: narrow(["RS256"], c.algorithms),
        orgClaim: "org_id",
        kidOptional: false,
        refusedClaims: [],
      };
    }
    case "keycloak": {
      // https://www.keycloak.org/securing-apps/oidc-layers
      //   /realms/{realm-name}/.well-known/openid-configuration
      //   /realms/{realm-name}/protocol/openid-connect/certs
      // https://www.keycloak.org/docs/latest/server_admin/index.html (realm keys: RS256, ES256).
      // The `organization` claim is keyed by alias, may name several
      // organisations and carries no ID by default: not read as an org.
      const base = httpsBase("baseUrl", c.baseUrl);
      const realm = pathSegment("realm", c.realm);
      const issuer = `${base}/realms/${realm}`;
      return {
        provider: "keycloak",
        issuer,
        discoveryUrl: `${issuer}/.well-known/openid-configuration`,
        jwksUrl: `${issuer}/protocol/openid-connect/certs`,
        algorithms: narrow(["RS256", "ES256"], c.algorithms),
        orgClaim: null,
        kidOptional: false,
        refusedClaims: [],
      };
    }
    case "workos": {
      // https://workos.com/docs/authkit/mcp
      //   issuer https://<authkit_domain>, jwks_uri https://<authkit_domain>/oauth2/jwks,
      //   metadata at /.well-known/oauth-authorization-server; org_id claim;
      //   "Agent tokens are signed by the same issuer; reject them here"
      //   (sub_profile === 'ai_agent').
      // The algorithm is not stated on that page; RS256 is declared here.
      const domain = hostOnly("authkitDomain", c.authkitDomain);
      return {
        provider: "workos",
        issuer: `https://${domain}`,
        discoveryUrl: `https://${domain}/.well-known/oauth-authorization-server`,
        jwksUrl: `https://${domain}/oauth2/jwks`,
        algorithms: narrow(["RS256"], c.algorithms),
        orgClaim: "org_id",
        kidOptional: false,
        refusedClaims: [{ claim: "sub_profile", value: "ai_agent" }],
      };
    }
    case "supabase": {
      // https://supabase.com/docs/guides/auth/signing-keys
      //   JWKS https://<project>.supabase.co/auth/v1/.well-known/jwks.json;
      //   ES256 and RS256 (Ed25519 "coming soon", so not accepted); HS256 legacy, refused.
      // https://supabase.com/docs/guides/auth/jwt-fields (iss .../auth/v1, aud "authenticated").
      const project = httpsBase("projectUrl", c.projectUrl);
      const issuer = `${project}/auth/v1`;
      return {
        provider: "supabase",
        issuer,
        discoveryUrl: `${issuer}/.well-known/openid-configuration`,
        jwksUrl: `${issuer}/.well-known/jwks.json`,
        algorithms: narrow(["RS256", "ES256"], c.algorithms),
        orgClaim: null,
        kidOptional: false,
        refusedClaims: [],
      };
    }
    case "better-auth": {
      // https://www.better-auth.com/docs/plugins/jwt
      //   JWKS at /api/auth/jwks; issuer defaults to BASE_URL; key pair
      //   default EdDSA (Ed25519), ES256 and RS256 also offered (PS256,
      //   Ed448 and others are not supported by this package).
      const base = httpsBase("baseUrl", c.baseUrl);
      const basePath = basePathOf(c.basePath);
      if (c.issuer !== undefined) httpsBase("issuer", c.issuer);
      const issuer = (c.issuer ?? c.baseUrl) as string;
      const issuerBase = issuer.endsWith("/") ? issuer.slice(0, -1) : issuer;
      return {
        provider: "better-auth",
        issuer,
        discoveryUrl: `${issuerBase}/.well-known/openid-configuration`,
        jwksUrl: `${base}${basePath}/jwks`,
        algorithms: narrow(["EdDSA", "ES256", "RS256"], c.algorithms),
        orgClaim: null,
        kidOptional: false,
        refusedClaims: [],
      };
    }
    default:
      return fail(`unknown provider ${JSON.stringify(String((config as { provider?: unknown }).provider))}`);
  }
}

/**
 * The organisation ID a VERIFIED token carries under its provider's one
 * documented claim, or null: a provider that documents none answers null
 * whatever the claims hold. The value is an ID in the PROVIDER's namespace;
 * it is never a fleet organisation ID and must be joined per (issuer, value).
 */
export function readProviderOrgId(
  config: ProviderConfig,
  claims: Readonly<Record<string, unknown>>,
): string | null {
  const resolved = resolveProviderConfig(config);
  if (resolved.orgClaim === null) return null;
  const value = claims[resolved.orgClaim];
  return typeof value === "string" && value.length > 0 ? value : null;
}

// ---------------------------------------------------------------------------
// Verification (internal): signature, iss, aud, exp, nbf, sub.
// ---------------------------------------------------------------------------

/** @internal */
export type ProviderVerifyResult =
  | { ok: true; session: VerifiedClerkSession }
  | { ok: false; reason: "token-invalid" | "jwks-unavailable" };

function parseJson(bytes: Uint8Array | null): Record<string, unknown> | null {
  if (!bytes) return null;
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return typeof v === "object" && v !== null && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function keyMatchesAlg(jwk: ProviderJwk, alg: ProviderAlgorithm): boolean {
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (jwk.use !== undefined && jwk.use !== "sig") return false;
  switch (alg) {
    case "RS256":
      return jwk.kty === "RSA" && typeof jwk.n === "string" && typeof jwk.e === "string";
    case "ES256":
      return (
        jwk.kty === "EC" &&
        jwk.crv === "P-256" &&
        typeof jwk.x === "string" &&
        typeof jwk.y === "string"
      );
    case "EdDSA":
      return jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string";
  }
}

async function verifySignature(
  alg: ProviderAlgorithm,
  jwk: ProviderJwk,
  sig: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const sigBuf = sig as unknown as BufferSource;
  const dataBuf = data as unknown as BufferSource;
  if (alg === "RS256") {
    const n = fromBase64Url(jwk.n as string);
    // RSA under 2048 bits is refused (RFC 7518 section 3.3).
    if (!n || n.length < 256) return false;
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBuf, dataBuf);
  }
  if (alg === "ES256") {
    // JWS ES256 is the raw 64-byte r||s (RFC 7518 section 3.4), WebCrypto's form.
    if (sig.length !== 64) return false;
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigBuf, dataBuf);
  }
  if (sig.length !== 64) return false;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify({ name: "Ed25519" }, key, sigBuf, dataBuf);
}

/**
 * @internal Verifies a compact JWS against a resolved provider. Every failure
 * is `token-invalid`, except an unreachable key set (`jwks-unavailable`).
 */
export async function verifyProviderToken(
  token: string,
  provider: ResolvedProvider,
  jwksSource: ProviderJwks | (() => Promise<ProviderJwks>),
  audience: string,
  clockToleranceSeconds: number | undefined,
  nowMs: number,
): Promise<ProviderVerifyResult> {
  const bad: ProviderVerifyResult = { ok: false, reason: "token-invalid" };

  const parts = token.split(".");
  if (parts.length !== 3) return bad;
  const [h, p, s] = parts as [string, string, string];
  const header = parseJson(fromBase64Url(h));
  const claims = parseJson(fromBase64Url(p));
  const sig = fromBase64Url(s);
  if (!header || !claims || !sig || sig.length === 0) return bad;

  const alg = header.alg;
  if (typeof alg !== "string") return bad;
  if (!SUPPORTED_ALGORITHMS.includes(alg as ProviderAlgorithm)) return bad;
  if (!provider.algorithms.includes(alg as ProviderAlgorithm)) return bad;
  // No JWS extension is understood, so none may be marked critical (RFC 7515 section 4.1.11).
  if (header.crit !== undefined) return bad;
  const kid = header.kid;
  if (kid !== undefined && (typeof kid !== "string" || kid.length === 0)) return bad;
  if (kid === undefined && !provider.kidOptional) return bad;

  let jwks: ProviderJwks;
  try {
    jwks = typeof jwksSource === "function" ? await jwksSource() : jwksSource;
  } catch {
    return { ok: false, reason: "jwks-unavailable" };
  }
  if (!jwks || !Array.isArray(jwks.keys)) return { ok: false, reason: "jwks-unavailable" };

  const typedAlg = alg as ProviderAlgorithm;
  let jwk: ProviderJwk | undefined;
  if (kid !== undefined) {
    const byKid = jwks.keys.filter((k) => k.kid === kid);
    if (byKid.length !== 1) return bad;
    jwk = byKid[0];
  } else {
    // Kid-less (only where the provider documents it): exactly one candidate.
    const candidates = jwks.keys.filter((k) => keyMatchesAlg(k, typedAlg));
    if (candidates.length !== 1) return bad;
    jwk = candidates[0];
  }
  if (!jwk || !keyMatchesAlg(jwk, typedAlg)) return bad;

  let valid = false;
  try {
    valid = await verifySignature(typedAlg, jwk, sig, utf8(`${h}.${p}`));
  } catch {
    return bad;
  }
  if (!valid) return bad;

  const tol = clockToleranceSeconds ?? 5;
  const nowSec = Math.floor(nowMs / 1000);
  if (claims.iss !== provider.issuer) return bad;
  if (typeof claims.exp !== "number" || claims.exp + tol < nowSec) return bad;
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || claims.nbf - tol > nowSec) return bad;
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) return bad;
  const aud = Array.isArray(claims.aud) ? (claims.aud as unknown[]) : [claims.aud];
  if (!aud.some((a) => a === audience)) return bad;
  for (const r of provider.refusedClaims) {
    if (claims[r.claim] === r.value) return bad;
  }

  return {
    ok: true,
    session: {
      userId: claims.sub,
      sessionId: typeof claims.sid === "string" ? claims.sid : null,
      claims,
    },
  };
}
