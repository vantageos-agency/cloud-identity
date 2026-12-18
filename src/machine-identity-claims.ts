/**
 * The machine caller, read from the identity Convex verified.
 *
 * The identity route (0.42.0): a service presents its machine credential ONCE,
 * in an `Authorization` header at the consumer's token endpoint, and receives
 * a short-lived RS256 identity (`./machine-identity`). It then calls Convex
 * with that identity as its auth token. Convex verifies it through the
 * `customJwt` provider in `convex/auth.config.ts`, and a Convex function reads
 * the caller here, from `ctx.auth.getUserIdentity()`. No credential, raw or
 * digest, is ever a Convex function argument, so no argument-validation error
 * can echo one into a log, and no request body carries a replayable value.
 *
 * This module is the Convex side only: it imports neither `jose` nor `zod`
 * nor `@clerk`, so a Convex function bundle stays small. It verifies no
 * signature (Convex did); it checks that the verified identity is a MACHINE
 * identity from the expected issuer, unexpired, with well-formed claims.
 *
 * @security A refusal carries a reason, the door and a fixed sentence. It never
 * carries a claim value, an issuer, a token or an error message.
 */

import { type IdentityRefusal, refusal } from "./identity-refusal.js";
import type { AgentPresence } from "./presented-bearer.js";

/**
 * Names of the custom claims a machine identity carries. Top-level and flat,
 * because Convex exposes custom claims as top-level fields of `UserIdentity`.
 * Scopes travel as ONE space-delimited string (the OAuth `scope` form), so the
 * claim is a plain string whatever a verifier does with arrays.
 *
 * `vp_exp` repeats `exp`: `UserIdentity` does not promise to expose the
 * registered claims, so the helper reads its own copy to refuse an expired
 * identity even where the verifier's own expiry check is not visible to it.
 */
export const MACHINE_IDENTITY_CLAIMS = Object.freeze({
  principal: "vp_principal",
  tenant: "vp_tenant",
  agent: "vp_agent",
  scope: "vp_scope",
  expiresAt: "vp_exp",
} as const);

/** The value of the `vp_principal` claim on a machine identity. Any other value (or none) is not a machine. */
export const MACHINE_PRINCIPAL = "machine";

/** A scope claim: empty, or non-whitespace tokens separated by exactly one space. */
const SCOPE_CLAIM_SHAPE = /^(?:\S+(?: \S+)*)?$/;

export type MachineCallerFromIdentityOptions = {
  /** The issuer the identity must carry: the `issuer` of the `customJwt` provider. */
  issuer: string;
  /** The consumer's name for the entry point; carried on every refusal. */
  door: string;
  /** Injectable clock, in milliseconds. */
  now?: () => number;
};

export type MachineCallerFromIdentityResult =
  | { ok: true; tenantId: string; agent: AgentPresence; scopes: readonly string[] }
  | { ok: false; refusal: IdentityRefusal };

/** What `resolveMachineCallerFromAuth` reads: Convex's `ctx.auth`. */
export type MachineIdentityAuth = {
  getUserIdentity(): Promise<unknown>;
};

/**
 * Resolves a verified identity (the value of `ctx.auth.getUserIdentity()`)
 * into the machine caller's tenant, agent and scopes, or a typed refusal.
 * Synchronous and pure.
 *
 * Checked in this order:
 *   1. No identity: `CREDENTIAL_REFUSED` `machine-identity-absent`.
 *   2. Not an object: `CREDENTIAL_REFUSED` `machine-identity-claims-invalid`.
 *   3. `vp_principal` is not `"machine"` (a person's session, any identity
 *      from another provider): `RBAC_DENIED` `machine-identity-not-machine`.
 *   4. `issuer` is not `options.issuer`: `CREDENTIAL_REFUSED`
 *      `machine-identity-issuer-mismatch`.
 *   5. `vp_tenant` not a non-empty string, `vp_agent` present but not a
 *      non-empty string, `vp_scope` not a well-formed scope string, `vp_exp`
 *      not a positive integer: `CREDENTIAL_REFUSED`
 *      `machine-identity-claims-invalid`.
 *   6. `vp_exp` at or before now: `CREDENTIAL_REFUSED` `machine-identity-expired`.
 *
 * An empty `options.issuer` or `options.door` is a programming error and
 * throws `TypeError`; it is never read as a refusal of the caller.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export function machineCallerFromIdentity(
  identity: unknown,
  options: MachineCallerFromIdentityOptions,
): MachineCallerFromIdentityResult {
  const { issuer, door } = checkOptions(options, "machineCallerFromIdentity");

  if (identity === null || identity === undefined) return absent(door);
  if (typeof identity !== "object" || Array.isArray(identity)) return claimsInvalid(door);

  const claims = identity as Record<string, unknown>;
  if (claims[MACHINE_IDENTITY_CLAIMS.principal] !== MACHINE_PRINCIPAL) {
    return {
      ok: false,
      refusal: refusal(
        "RBAC_DENIED",
        "machine-identity-not-machine",
        door,
        "The verified identity is not a machine identity.",
      ),
    };
  }

  if (claims.issuer !== issuer) {
    return {
      ok: false,
      refusal: refusal(
        "CREDENTIAL_REFUSED",
        "machine-identity-issuer-mismatch",
        door,
        "The machine identity was not issued by the expected issuer.",
      ),
    };
  }

  const tenantId = claims[MACHINE_IDENTITY_CLAIMS.tenant];
  const agentId = claims[MACHINE_IDENTITY_CLAIMS.agent];
  const scope = claims[MACHINE_IDENTITY_CLAIMS.scope];
  const expiresAt = claims[MACHINE_IDENTITY_CLAIMS.expiresAt];

  if (typeof tenantId !== "string" || tenantId === "") return claimsInvalid(door);
  if (agentId !== undefined && (typeof agentId !== "string" || agentId === "")) return claimsInvalid(door);
  if (typeof scope !== "string" || !SCOPE_CLAIM_SHAPE.test(scope)) return claimsInvalid(door);
  if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) || expiresAt <= 0) {
    return claimsInvalid(door);
  }

  const nowMs = options.now ? options.now() : Date.now();
  if (expiresAt * 1000 <= nowMs) {
    return {
      ok: false,
      refusal: refusal("CREDENTIAL_REFUSED", "machine-identity-expired", door, "The machine identity has expired."),
    };
  }

  const agent: AgentPresence =
    typeof agentId === "string"
      ? { present: true, agentId }
      : { present: false, code: "AGENT_ABSENT", reason: "organization-wide-token" };

  return { ok: true, tenantId, agent, scopes: scope === "" ? [] : scope.split(" ") };
}

/**
 * Reads `auth.getUserIdentity()` (Convex's `ctx.auth`) and resolves it with
 * `machineCallerFromIdentity`. A `getUserIdentity` that throws (an HTTP action
 * with no identity throws rather than returning null) is
 * `machine-identity-absent`; the thrown error is not echoed.
 *
 * @example
 * ```ts
 * export const step = mutation({
 *   args: { worldId: v.id("worlds") },
 *   handler: async (ctx, args) => {
 *     const caller = await resolveMachineCallerFromAuth(ctx.auth, {
 *       issuer: process.env.MACHINE_JWT_ISSUER!,
 *       door: "world:step",
 *     });
 *     if (!caller.ok) throw new ConvexError(caller.refusal);
 *     // caller.tenantId, caller.agent, caller.scopes
 *   },
 * });
 * ```
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolveMachineCallerFromAuth(
  auth: MachineIdentityAuth,
  options: MachineCallerFromIdentityOptions,
): Promise<MachineCallerFromIdentityResult> {
  const { door } = checkOptions(options, "resolveMachineCallerFromAuth");
  if (typeof auth?.getUserIdentity !== "function") {
    throw new TypeError("resolveMachineCallerFromAuth: auth.getUserIdentity must be a function.");
  }
  let identity: unknown;
  try {
    identity = await auth.getUserIdentity();
  } catch {
    return absent(door);
  }
  return machineCallerFromIdentity(identity, options);
}

function checkOptions(options: MachineCallerFromIdentityOptions, fn: string): { issuer: string; door: string } {
  const issuer: unknown = options?.issuer;
  const door: unknown = options?.door;
  if (typeof issuer !== "string" || issuer.trim() === "") {
    throw new TypeError(`${fn}: options.issuer must be a non-empty string.`);
  }
  if (typeof door !== "string" || door.trim() === "") {
    throw new TypeError(`${fn}: options.door must be a non-empty string.`);
  }
  return { issuer, door };
}

function absent(door: string): MachineCallerFromIdentityResult {
  return {
    ok: false,
    refusal: refusal(
      "CREDENTIAL_REFUSED",
      "machine-identity-absent",
      door,
      "No machine identity is attached to this request.",
    ),
  };
}

function claimsInvalid(door: string): MachineCallerFromIdentityResult {
  return {
    ok: false,
    refusal: refusal(
      "CREDENTIAL_REFUSED",
      "machine-identity-claims-invalid",
      door,
      "The machine identity's claims are missing or malformed.",
    ),
  };
}
