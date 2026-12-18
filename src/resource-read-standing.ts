/**
 * Standing of an MCP caller asking to READ a resource (`resources/read`).
 *
 * An MCP transport verifies the caller's credential and attaches a context to
 * the request. A resource read is admitted for three populations and refused
 * for every other caller, with a typed refusal the consumer forwards instead of
 * minting its own:
 *
 *   - "master"        the master bearer context (`bearerStanding` is
 *                     "service-bearer" or "local-trust");
 *   - "clerk-session" the transport verified a Clerk session JWT for this request;
 *   - "org-bound"     a token bound to one organisation by its permanent ID
 *                     (`orgClerkId`) whose verified slug (`orgSlug`) resolved.
 *
 * Pure: reads its input, never mutates it, never performs I/O.
 */

import { type IdentityRefusal, refusal } from "./identity-refusal.js";
import { bearerStanding } from "./scope-standing.js";

/** The fields of a verified MCP caller context this module reads. Other fields are ignored. */
export type ResourceReadCaller = {
  /** Same meaning as `StandingBearer.isMaster`. */
  isMaster: boolean;
  /** Same meaning as `StandingBearer.viaMasterBearer`. */
  viaMasterBearer?: boolean;
  /** The transport verified a Clerk session JWT for this request. */
  clerkSession?: boolean;
  /** Permanent organisation ID the verified token is bound to (non-empty, or absent). */
  orgClerkId?: string;
  /** Verified organisation slug the door claim is built from (non-empty, or absent). */
  orgSlug?: string;
};

export type ResourceReadAdmission =
  | { ok: true; via: "master" | "clerk-session" | "org-bound" }
  | { ok: false; refusal: IdentityRefusal };

const NOT_EMPTY = "This is a refusal, not an empty result.";

function optionalNonEmptyString(value: unknown): boolean {
  return value === undefined || (typeof value === "string" && value.length > 0);
}

function deny(
  reason: "credential-invalid" | "bearer-not-tenant-scoped" | "verified-org-unresolved",
  door: string,
  detail: string,
): ResourceReadAdmission {
  return { ok: false, refusal: refusal("RBAC_DENIED", reason, door, `${detail} ${NOT_EMPTY}`) };
}

/**
 * Judges whether a verified MCP caller context may read a resource at `door`.
 * First rule that applies:
 *   1. not a well-formed caller, or an empty `door` -> refused `credential-invalid`;
 *   2. master (`bearerStanding` "service-bearer" or "local-trust") -> admitted via "master";
 *   3. `clerkSession === true` -> admitted via "clerk-session";
 *   4. no `orgClerkId` -> refused `bearer-not-tenant-scoped`;
 *   5. `orgClerkId` but no `orgSlug` -> refused `verified-org-unresolved`;
 *   6. otherwise admitted via "org-bound".
 * Every refusal is `RBAC_DENIED` naming `door`.
 *
 * @standingGate — judges a resolved scope or a verified bearer context; consumers may credit a call to it as a delegated gate.
 */
export function judgeResourceReadCaller(caller: unknown, door: string): ResourceReadAdmission {
  const doorName = typeof door === "string" ? door : "";
  const standing = bearerStanding(caller);
  if (standing === "refused" || doorName.length === 0) {
    return deny("credential-invalid", doorName, "The caller context is not a well-formed verified credential.");
  }
  const c = caller as Record<string, unknown>;
  if (
    (c.clerkSession !== undefined && typeof c.clerkSession !== "boolean") ||
    !optionalNonEmptyString(c.orgClerkId) ||
    !optionalNonEmptyString(c.orgSlug)
  ) {
    return deny("credential-invalid", doorName, "The caller context is not a well-formed verified credential.");
  }

  if (standing === "service-bearer" || standing === "local-trust") return { ok: true, via: "master" };
  if (c.clerkSession === true) return { ok: true, via: "clerk-session" };
  if (c.orgClerkId === undefined) {
    return deny(
      "bearer-not-tenant-scoped",
      doorName,
      "The bearer is not bound to an organisation by its permanent ID.",
    );
  }
  if (c.orgSlug === undefined) {
    return deny(
      "verified-org-unresolved",
      doorName,
      "The bearer's organisation did not resolve to a verified slug.",
    );
  }
  return { ok: true, via: "org-bound" };
}
