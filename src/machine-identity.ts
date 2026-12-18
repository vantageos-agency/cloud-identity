import { type JWK, SignJWT } from "jose";
import { type IdentityRefusal, refusal } from "./identity-refusal.js";
import { MACHINE_IDENTITY_CLAIMS, MACHINE_PRINCIPAL } from "./machine-identity-claims.js";
import {
  type AgentPresence,
  type PresentedBearerDeps,
  type ValidatePresentedBearerResult,
  validatePresentedBearer,
} from "./presented-bearer.js";
import { createRs256KeyMaterial, RS256 } from "./rs256-key.js";

/**
 * The machine identity exchange (0.42.0): the identity route for a caller with
 * no human behind it.
 *
 * A service presents its machine credential ONCE, in the `Authorization`
 * header of a request to the consumer's token endpoint. `exchange` decides on
 * it with `validatePresentedBearer`, the package's one credential decision
 * (SHA-256 digest, indexed lookup, constant-time re-compare, row shape,
 * revocation, `active`, expiry, optional tenant binding), and on success signs
 * a short-lived RS256 identity carrying the tenant, the agent and the scopes.
 * The service then calls Convex with that identity as its auth token; Convex
 * verifies it through the `customJwt` provider `convexAuthProvider` returns,
 * and a Convex function reads the caller with `resolveMachineCallerFromAuth`
 * (`./machine-identity-claims`) from `ctx.auth`.
 *
 * This supersedes, for new consumers, the argument route of
 * `./machine-caller`: there the credential (or its digest, which is just as
 * replayable) rides in every Convex request body.
 *
 * Every business value (issuer, audience, key, key id) is the consumer's; the
 * package holds no default for any of them. The lifetime defaults to
 * `DEFAULT_MACHINE_IDENTITY_TTL_SECONDS` and may never exceed
 * `MAX_MACHINE_IDENTITY_TTL_SECONDS`.
 *
 * @security The credential and its digest never appear in the token, a
 * returned refusal, or a thrown message. A thrown `MachineIdentityConfigError`
 * carries a fixed sentence, never key material.
 */

/** Lifetime of a machine identity when the configuration names none, in seconds. */
export const DEFAULT_MACHINE_IDENTITY_TTL_SECONDS = 300;

/** The longest lifetime a machine identity may be given, in seconds. A larger value throws at construction. */
export const MAX_MACHINE_IDENTITY_TTL_SECONDS = 900;

export type MachineIdentityConfigReason =
  | "issuer-missing"
  | "audience-missing"
  | "key-missing"
  | "key-id-missing"
  | "key-invalid"
  | "ttl-invalid"
  | "ttl-above-maximum"
  | "jwks-url-invalid";

/** Thrown for a configuration or programming error, never for a refused credential. */
export class MachineIdentityConfigError extends Error {
  readonly reason: MachineIdentityConfigReason;
  constructor(reason: MachineIdentityConfigReason, message: string) {
    super(message);
    this.name = "MachineIdentityConfigError";
    this.reason = reason;
  }
}

export interface MachineIdentityIssuerConfig {
  /** `iss` of the identity; the `issuer` of the consumer's `customJwt` provider. */
  issuer: string;
  /** `aud` of the identity; the `applicationID` of the consumer's `customJwt` provider. */
  audience: string;
  /** PKCS8 PEM of the consumer's RSA signing key. Escaped `\n` sequences are accepted. */
  privateKeyPem: string;
  /** `kid` placed in the token header and in the published JWKS. */
  keyId: string;
  /** Lifetime in seconds: a positive integer, at most `MAX_MACHINE_IDENTITY_TTL_SECONDS`. Default `DEFAULT_MACHINE_IDENTITY_TTL_SECONDS`. */
  ttlSeconds?: number;
  /** Injectable clock for `iat` / `exp`, in milliseconds. */
  now?: () => number;
}

/** The credential decision's dependencies (`validatePresentedBearer`'s), plus the door named on refusals. */
export type MachineIdentityExchangeDeps = PresentedBearerDeps & {
  /** The consumer's name for the token endpoint; carried on every refusal. */
  door: string;
};

export type MachineIdentityExchangeResult =
  | {
      ok: true;
      /** The signed identity. Hand it to the service; Convex receives it as the auth token. */
      accessToken: string;
      tokenType: "Bearer";
      /** Seconds until `exp`. */
      expiresIn: number;
      tenantId: string;
      agent: AgentPresence;
      scopes: readonly string[];
    }
  | { ok: false; refusal: IdentityRefusal };

/** The entry a consumer adds to `providers` in `convex/auth.config.ts`. */
export interface ConvexCustomJwtProvider {
  type: "customJwt";
  issuer: string;
  applicationID: string;
  jwks: string;
  algorithm: "RS256";
}

export interface MachineIdentityIssuer {
  exchange(authHeader: string | null | undefined, deps: MachineIdentityExchangeDeps): Promise<MachineIdentityExchangeResult>;
  publicJwks(): Promise<{ keys: JWK[] }>;
  convexAuthProvider(jwksUrl: string): ConvexCustomJwtProvider;
}

const INVALID_DETAIL = "The machine credential is not valid.";
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

function requireText(value: unknown, reason: MachineIdentityConfigReason, what: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new MachineIdentityConfigError(reason, `machine-identity: ${what} is required`);
  }
}

/** Scopes as the one space-delimited `vp_scope` string; null when a scope cannot be carried faithfully. */
function encodeScopeClaim(scopes: readonly string[]): string | null {
  for (const s of scopes) {
    if (typeof s !== "string" || s === "" || /\s/.test(s)) return null;
  }
  return scopes.join(" ");
}

function refusalFor(result: Exclude<ValidatePresentedBearerResult, { ok: true }>, door: string): IdentityRefusal {
  switch (result.error) {
    case "missing":
      return refusal("CREDENTIAL_REFUSED", "bearer-missing", door, "No machine credential was presented.");
    case "malformed":
      return refusal("CREDENTIAL_REFUSED", "bearer-malformed", door, "The Authorization header is not a Bearer credential.");
    case "unavailable":
      return refusal(
        "RBAC_DENIED",
        "principal-lookup-failed",
        door,
        "The machine credential could not be checked, so no identity is issued.",
      );
    default:
      return refusal("CREDENTIAL_REFUSED", "credential-invalid", door, INVALID_DETAIL);
  }
}

/**
 * Builds the exchange, the JWKS and the Convex provider entry from the
 * consumer's configuration. Throws `MachineIdentityConfigError` when a value
 * is missing or the lifetime is out of bounds; never substitutes a value.
 */
export function createMachineIdentityIssuer(config: MachineIdentityIssuerConfig): MachineIdentityIssuer {
  requireText(config?.issuer, "issuer-missing", "issuer");
  requireText(config.audience, "audience-missing", "audience");
  requireText(config.privateKeyPem, "key-missing", "privateKeyPem");
  requireText(config.keyId, "key-id-missing", "keyId");
  const ttl = config.ttlSeconds ?? DEFAULT_MACHINE_IDENTITY_TTL_SECONDS;
  if (!Number.isInteger(ttl) || ttl <= 0) {
    throw new MachineIdentityConfigError("ttl-invalid", "machine-identity: ttlSeconds must be a positive integer");
  }
  if (ttl > MAX_MACHINE_IDENTITY_TTL_SECONDS) {
    throw new MachineIdentityConfigError(
      "ttl-above-maximum",
      `machine-identity: ttlSeconds may not exceed ${MAX_MACHINE_IDENTITY_TTL_SECONDS}`,
    );
  }

  const { issuer, audience, keyId } = config;
  const notUsable = () =>
    new MachineIdentityConfigError("key-invalid", "machine-identity: privateKeyPem is not a usable PKCS8 RSA private key");
  const key = createRs256KeyMaterial(config.privateKeyPem, keyId, notUsable);

  async function signingKey(): Promise<CryptoKey> {
    try {
      return await key.signingKey();
    } catch {
      // The import error may quote the key; report a fixed sentence instead.
      throw notUsable();
    }
  }

  return {
    async exchange(authHeader, deps) {
      const door = typeof deps?.door === "string" && deps.door !== "" ? deps.door : "machine-identity:exchange";
      const decided = await validatePresentedBearer(authHeader, deps);
      if (!decided.ok) return { ok: false, refusal: refusalFor(decided, door) };

      const { tenantId, agent, scopes } = decided.identity;
      const scope = encodeScopeClaim(scopes);
      // A stored scope the identity cannot carry is refused, never truncated:
      // the same refusal as an invalid credential, so it discloses nothing.
      if (scope === null) return { ok: false, refusal: refusalFor({ ok: false, error: "mismatch" }, door) };

      const iat = Math.floor((config.now ? config.now() : Date.now()) / 1000);
      const exp = iat + ttl;
      const body: Record<string, unknown> = {
        [MACHINE_IDENTITY_CLAIMS.principal]: MACHINE_PRINCIPAL,
        [MACHINE_IDENTITY_CLAIMS.tenant]: tenantId,
        [MACHINE_IDENTITY_CLAIMS.scope]: scope,
        [MACHINE_IDENTITY_CLAIMS.expiresAt]: exp,
      };
      if (agent.present) body[MACHINE_IDENTITY_CLAIMS.agent] = agent.agentId;

      const accessToken = await new SignJWT(body)
        .setProtectedHeader({ alg: RS256, kid: keyId })
        .setIssuer(issuer)
        .setAudience(audience)
        .setSubject(`machine:${tenantId}:${agent.present ? agent.agentId : "*"}`)
        .setIssuedAt(iat)
        .setExpirationTime(exp)
        .sign(await signingKey());

      return { ok: true, accessToken, tokenType: "Bearer", expiresIn: ttl, tenantId, agent, scopes };
    },

    async publicJwks() {
      await signingKey();
      return { keys: [await key.publicJwk()] };
    },

    convexAuthProvider(jwksUrl) {
      let url: URL;
      try {
        url = new URL(jwksUrl);
      } catch {
        throw new MachineIdentityConfigError("jwks-url-invalid", "machine-identity: jwksUrl is not a URL");
      }
      const secure = url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
      if (!secure) {
        throw new MachineIdentityConfigError(
          "jwks-url-invalid",
          "machine-identity: jwksUrl must be https (plain http only on a loopback host)",
        );
      }
      return { type: "customJwt", issuer, applicationID: audience, jwks: jwksUrl, algorithm: RS256 };
    },
  };
}
