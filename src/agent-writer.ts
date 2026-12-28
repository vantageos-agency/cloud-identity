/**
 * The agent behind a write the fleet service account makes on its behalf.
 *
 * A Convex mutation reached through the MCP transport is called by the fleet
 * service account. When the write is an agent's, the transport has already
 * verified which agent (its stored ID and organisation ID) and carries that
 * claim as an argument. The claim is only as good as the caller that presents
 * it, so a door must not decide identity itself: this module is the one
 * decision. It resolves the claim to the stored agent principal, or throws.
 *
 * It only RESOLVES. It writes nothing and returns no permission to write. The
 * door still writes, and still compares the stored IDs of the row it touches
 * with `principalId` / `orgId` of the principal returned here.
 *
 * Every step reuses an existing primitive and adds no rule of its own:
 *
 *   1. the caller must be the fleet service account (`requireServiceAccountStanding`);
 *   2. the claim must be exactly `{ agentId, orgId }`, IDs only (strict: a name beside
 *      the IDs refuses it whole);
 *   3. when the call names its target organisation, the claim must be for it;
 *   4. the agent is read by ID and must be active, stamped with the claim's
 *      organisation, and that organisation active (`resolveActingPrincipal`).
 *
 * Nothing is resolved by a name, and nothing falls back to a default principal.
 *
 * @security `verifiedActor` must be the transport's own result of verifying the
 * agent, never a value the end client chose. This module proves that the caller
 * is the service account and that the IDs name one live agent of that
 * organisation; it cannot prove the transport verified the right agent.
 */

import { z } from "zod";
import {
  type IdentityRefusal,
  IdentityRefusalError,
  type IdentityRefusalReason,
  refusal,
} from "./identity-refusal.js";
import { type OrgMappingLookups, orgMappingRowSchema } from "./org-by-id.js";
import {
  type ActingPrincipal,
  organisationRowSchema,
  type PrincipalLookups,
  type PrincipalRow,
  resolveActingPrincipal,
} from "./principal-by-id.js";
import { requireServiceAccountStanding } from "./scope-standing.js";
import { requireSubjectFromIdentity } from "./tenant-from-identity.js";

const verifiedActorSchema = z.strictObject({
  agentId: z.string().min(1),
  orgId: z.string().min(1),
});

/** The transport-verified claim: the agent's stored ID and the organisation ID it was verified in. */
export type AgentWriterClaim = z.input<typeof verifiedActorSchema>;

export type AgentWriterInput = {
  /** The caller's resolved scope; it must be the fleet service account's. */
  scope: unknown;
  /** The `verifiedActor` claim the transport carried; absent or malformed is refused. */
  verifiedActor: AgentWriterClaim | null | undefined;
  /** The organisation ID the call acts in, when the call names one; the claim must be for it. */
  targetOrgId?: string | null;
};

export type AgentWriterDeps = {
  /**
   * Indexed reads BY ID. Used: `agentById`, `organisationById`, `orgKindOf`
   * (the same three `resolveActingPrincipal` reads for an agent).
   */
  principalLookups: PrincipalLookups;
};

export type AgentWriterOptions = {
  /** The consumer's name for the door; carried on every refusal. */
  door?: string;
};

/**
 * Resolves a service-account agent write to the stored agent principal
 * `{ principalId, orgId, kind: "agent" }`, or throws `IdentityRefusalError`
 * RBAC_DENIED naming the door:
 *
 *   - "scope-not-resolved" / "standing-not-allowed"  the caller is not the service account
 *     (a member, the internal opt-in and an operator admin are all refused);
 *   - "credential-invalid"       `verifiedActor` is absent, or is not exactly `{ agentId, orgId }`;
 *   - "other-organisation"       the claim is for another organisation than `targetOrgId`, or
 *     the stored agent sits in another organisation than the claim;
 *   - "principal-not-found" / "principal-inactive" / "principal-record-invalid" /
 *     "principal-lookup-failed"  the agent lookup missed, found a deactivated or malformed
 *     row, was not supplied, or threw (its text is never surfaced);
 *   - "organisation-not-active"  the organisation is not mapped or not active.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolveAgentWriter(
  input: AgentWriterInput,
  deps: AgentWriterDeps,
  options?: AgentWriterOptions,
): Promise<ActingPrincipal> {
  const door = options?.door ?? "resolveAgentWriter";

  requireServiceAccountStanding(input?.scope, door);

  return resolveClaim(input?.verifiedActor, input?.targetOrgId, deps?.principalLookups, door);
}

/** Steps 2 to 4, shared by both entry points once the caller is proven to be the service account. */
async function resolveClaim(
  verifiedActor: unknown,
  target: string | null | undefined,
  principalLookups: PrincipalLookups,
  door: string,
): Promise<ActingPrincipal> {
  const parsed = verifiedActorSchema.safeParse(verifiedActor);
  if (!parsed.success) {
    throw new IdentityRefusalError(
      refusal("RBAC_DENIED", "credential-invalid", door, "The call carries no verified agent identified by ID."),
    );
  }
  const claim = parsed.data;

  if (target !== undefined && target !== null && target !== claim.orgId) {
    throw new IdentityRefusalError(
      refusal(
        "RBAC_DENIED",
        "other-organisation",
        door,
        "The verified agent belongs to another organisation than the one this call acts in.",
      ),
    );
  }

  const resolved = await resolveActingPrincipal(
    { kind: "agent", agentId: claim.agentId, verifiedOrgId: claim.orgId },
    principalLookups,
    door,
  );
  if (!resolved.ok) throw new IdentityRefusalError(resolved.refusal);
  return resolved.principal;
}

// ---------------------------------------------------------------------------
// From the transport (0.27.0)
// ---------------------------------------------------------------------------

/**
 * A stored service-account row, as the consumer reads it by the verified
 * subject: the row's own ID, organisation and active flag (`PrincipalRow`),
 * and the auth subject the row carries. The package compares `subject`
 * byte-equal with the verified one, so a row the lookup returns for another
 * subject is ignored rather than believed.
 */
export type ServiceAccountRow = PrincipalRow & { subject: string };

type Lookup<A extends unknown[], R> = (
  ...args: A
) => Promise<R | null | undefined> | R | null | undefined;

/** The one service-account read: the stored rows carrying a verified subject. */
export type ServiceAccountIdentityLookups = {
  /** The stored service-account rows carrying `subject` as their auth subject (an indexed read, bounded). */
  serviceAccountsBySubject?: Lookup<[subject: string], readonly ServiceAccountRow[]>;
};

/**
 * The host transport's auth object, as Convex hands it to a function
 * (`ctx.auth`). The package calls `getUserIdentity()` itself; the host has
 * verified the token (signature, issuer) before it answers.
 */
export type TransportAuth = {
  getUserIdentity(): Promise<unknown> | unknown;
};

export type AgentWriterFromIdentityInput = {
  /** The `verifiedActor` claim the transport carried; absent or malformed is refused. */
  verifiedActor: AgentWriterClaim | null | undefined;
  /** The organisation ID the call acts in, when the call names one; the claim must be for it. */
  targetOrgId?: string | null;
};

export type AgentWriterFromIdentityDeps = {
  /**
   * Indexed reads BY ID. Used: `organisationById`, `orgKindOf` (the service
   * account's organisation, which must be the operator's) and `agentById`.
   */
  principalLookups: PrincipalLookups;
  /**
   * The mapping store, read BY organisation ID (`orgById`, the same adapter
   * `resolveCallerFromClaims` reads). The row's `serviceAccountId` must name
   * the service-account row back.
   */
  orgLookups: Pick<OrgMappingLookups, "orgById">;
  /** The service-account read by verified subject. */
  serviceAccountLookups: ServiceAccountIdentityLookups;
};

function deny(reason: IdentityRefusalReason, door: string, detail: string): IdentityRefusalError {
  return new IdentityRefusalError(refusal("RBAC_DENIED", reason, door, detail));
}

function notTheServiceAccount(door: string): IdentityRefusalError {
  return deny(
    "standing-not-allowed",
    door,
    "Only the fleet service account is allowed here; the verified identity is not it.",
  );
}

/**
 * The verified subject, read by the package from the transport. Throws on absence, malformation or failure.
 * @internal Shared with `./door-caller`; not exported from the package.
 */
export async function subjectFromTransport(auth: TransportAuth | null | undefined, door: string): Promise<string> {
  if (auth === null || typeof auth !== "object" || typeof auth.getUserIdentity !== "function") {
    throw deny("no-verified-subject", door, "No verified identity was presented.");
  }
  let raw: unknown;
  try {
    raw = await auth.getUserIdentity();
  } catch {
    throw deny("credential-invalid", door, "The transport could not produce a verified identity.");
  }
  const identity =
    raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
  return requireSubjectFromIdentity(identity, { door });
}

/** Whether the organisation's own mapping row (read by its ID) names `serviceAccountId` as its service account. */
async function orgNamesServiceAccount(
  orgId: string,
  serviceAccountId: string,
  orgLookups: Pick<OrgMappingLookups, "orgById"> | undefined,
  door: string,
): Promise<boolean> {
  const orgById = orgLookups?.orgById;
  if (typeof orgById !== "function") {
    throw deny("org-mapping-lookup-failed", door, "The organisation lookup was not supplied or failed.");
  }
  let raw: unknown;
  try {
    raw = await orgById(orgId);
  } catch {
    throw deny("org-mapping-lookup-failed", door, "The organisation lookup was not supplied or failed.");
  }
  if (raw === null || raw === undefined) return false;
  const row = orgMappingRowSchema.safeParse(raw);
  if (!row.success || row.data.id !== orgId) {
    throw deny("org-mapping-record-invalid", door, "The organisation record is not a valid record of that organisation.");
  }
  return row.data.serviceAccountId === serviceAccountId;
}

/**
 * The answer of the service-account lookup for a verified subject, as a list
 * (`null` and `undefined` are the empty list). A lookup that is not supplied,
 * throws or answers a non-list refuses.
 *
 * @internal Shared with `./door-caller`; not exported from the package.
 */
export async function readServiceAccountRows(
  subject: string,
  lookups: ServiceAccountIdentityLookups | undefined,
  door: string,
): Promise<readonly unknown[]> {
  const bySubject = lookups?.serviceAccountsBySubject;
  const lookupFailed = () =>
    deny("principal-lookup-failed", door, "The service-account lookup was not supplied or failed.");
  if (typeof bySubject !== "function") throw lookupFailed();

  let rows: unknown;
  try {
    rows = await bySubject(subject);
  } catch {
    throw lookupFailed();
  }
  if (rows === null || rows === undefined) return [];
  if (!Array.isArray(rows)) throw lookupFailed();
  return rows;
}

/** @internal The rows that carry exactly this subject. */
export function rowsOfSubject(rows: readonly unknown[], subject: string): ServiceAccountRow[] {
  return rows.filter(
    (r): r is ServiceAccountRow =>
      r !== null && typeof r === "object" && (r as { subject?: unknown }).subject === subject,
  );
}

/**
 * The `fleet` principal of the service account among the rows carrying the
 * subject: a row named back by its own organisation's mapping row, that
 * resolves (`resolveActingPrincipal`) to `fleet`. Throws `IdentityRefusalError`
 * RBAC_DENIED naming the door when none does (an empty list included).
 *
 * @internal Shared with `./door-caller`; not exported from the package.
 */
export async function fleetPrincipalOfRows(
  own: readonly ServiceAccountRow[],
  deps: Pick<AgentWriterFromIdentityDeps, "orgLookups" | "principalLookups">,
  door: string,
): Promise<ActingPrincipal> {
  let last: IdentityRefusalError = notTheServiceAccount(door);
  for (const row of own) {
    const orgId = row.orgId;
    if (typeof orgId !== "string" || orgId.length === 0) {
      last = deny("no-verified-organisation", door, "The service account is stamped with no organisation.");
      continue;
    }
    if (!(await orgNamesServiceAccount(orgId, row.id, deps.orgLookups, door))) {
      last = notTheServiceAccount(door);
      continue;
    }
    const resolved = await resolveActingPrincipal(
      { kind: "service", serviceAccountId: row.id },
      {
        ...deps.principalLookups,
        serviceAccountById: (id) => (id === row.id ? row : null),
      },
      door,
    );
    if (!resolved.ok) {
      last = new IdentityRefusalError(resolved.refusal);
      continue;
    }
    if (resolved.principal.kind === "fleet" && resolved.principal.principalId === row.id) {
      return resolved.principal;
    }
    last = notTheServiceAccount(door);
  }
  throw last;
}

/** Whether the verified subject is the fleet service account, decided from stored rows only. */
async function requireServiceAccountSubject(
  subject: string,
  deps: AgentWriterFromIdentityDeps,
  door: string,
): Promise<void> {
  const rows = await readServiceAccountRows(subject, deps?.serviceAccountLookups, door);
  await fleetPrincipalOfRows(rowsOfSubject(rows, subject), deps, door);
}

/** The result of `resolveAgentWriterFromIdentity`: the stored agent principal, or the refusal. */
export type AgentWriterFromIdentityResult =
  | { ok: true; principal: ActingPrincipal }
  | { ok: false; refusal: IdentityRefusal };

/**
 * `resolveAgentWriter`, with the caller's standing decided by the package from
 * the TRANSPORT rather than from a scope the consumer resolved. The consumer
 * passes its host's auth object (for Convex, `ctx.auth`) and never reads the
 * identity itself; the package calls `getUserIdentity()`.
 *
 *   1. the transport yields a verified subject (`requireSubjectFromIdentity`);
 *   2. that subject is the fleet service account: a stored service-account row
 *      carries it, the row's organisation names that row as its own
 *      (`orgById(row.orgId).serviceAccountId`), and the row resolves through
 *      `resolveActingPrincipal` to the `fleet` principal (the operator
 *      organisation, active, the row active). An org claim on the identity
 *      plays no part: neither upgrade nor downgrade;
 *   3. then exactly `resolveAgentWriter`'s steps 2 to 4 on the claim.
 *
 * Returns `{ ok: true, principal }` with `principal = { principalId, orgId, kind: "agent" }`,
 * or `{ ok: false, refusal }`, a RBAC_DENIED refusal naming the door; it never throws a
 * refusal (unlike `resolveAgentWriter`, which keeps its throwing contract). Reasons:
 *
 *   - "no-verified-subject"      no auth object, no identity, or an identity with no subject;
 *   - "credential-invalid"       `getUserIdentity()` threw (its text is never surfaced);
 *   - "standing-not-allowed"     no service account carries the subject (a member, a person),
 *     its organisation does not name it, or it is not the operator's (a client service account);
 *   - "principal-lookup-failed"  the subject lookup was not supplied, threw, or answered a non-list;
 *   - "org-mapping-lookup-failed" / "org-mapping-record-invalid"  the organisation lookup was not
 *     supplied, threw, or answered a malformed row or a row of another organisation;
 *   - "principal-inactive" / "no-verified-organisation" / "organisation-not-active"  the
 *     service-account row or its organisation does not hold;
 *   - then every refusal of `resolveAgentWriter` for the claim.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolveAgentWriterFromIdentity(
  auth: TransportAuth | null | undefined,
  input: AgentWriterFromIdentityInput,
  deps: AgentWriterFromIdentityDeps,
  options?: AgentWriterOptions,
): Promise<AgentWriterFromIdentityResult> {
  const door = options?.door ?? "resolveAgentWriterFromIdentity";
  try {
    const subject = await subjectFromTransport(auth, door);
    await requireServiceAccountSubject(subject, deps, door);
    const principal = await resolveClaim(input?.verifiedActor, input?.targetOrgId, deps?.principalLookups, door);
    return { ok: true, principal };
  } catch (err) {
    // Every step refuses by an IdentityRefusalError built here; anything else is a
    // programming error and propagates unchanged.
    if (err instanceof IdentityRefusalError) return { ok: false, refusal: err.refusal };
    throw err;
  }
}

// ---------------------------------------------------------------------------
// An operator agent writing in a client organisation (0.50.0)
// ---------------------------------------------------------------------------

export type OperatorAgentWriterInput = {
  /** The transport-verified proof: the agent's stored ID and the organisation it belongs to. */
  verifiedActor: AgentWriterClaim | null | undefined;
  /** The operator organisation ID. A claim: its kind is read from `orgKindOf`. */
  operatorOrgId: string | null | undefined;
  /** The CLIENT organisation ID written in. Required: there is no default target. */
  targetClientOrgId: string | null | undefined;
};

/**
 * The agent and the organisation written in, apart. `principal.orgId` is the
 * OPERATOR organisation (who writes); `targetClientOrgId` is the CLIENT
 * organisation (where the write lands).
 */
export type OperatorAgentWriterResult =
  | { ok: true; principal: ActingPrincipal; targetClientOrgId: string }
  | { ok: false; refusal: IdentityRefusal };

/** Reads the target organisation by ID: it must exist, be active and be of kind client. */
async function requireActiveClientOrg(orgId: string, lookups: PrincipalLookups, door: string): Promise<void> {
  const unreadable = () =>
    deny("org-mapping-lookup-failed", door, "The target organisation could not be read, so none is resolved.");
  if (typeof lookups.organisationById !== "function") throw unreadable();
  let raw: unknown;
  try {
    raw = await lookups.organisationById(orgId);
  } catch {
    throw unreadable();
  }
  if (raw === null || raw === undefined) {
    throw deny("org-mapping-not-found", door, "No organisation holds the target ID.");
  }
  const row = organisationRowSchema.safeParse(raw);
  if (!row.success || row.data.id !== orgId) {
    throw deny("org-mapping-record-invalid", door, "The target organisation record is not well formed.");
  }
  if (row.data.active !== true) {
    throw deny("organisation-not-active", door, "The target organisation is not active.");
  }
  if ((await readOrgKind(orgId, lookups, door)) !== "client") {
    throw deny("target-other-organisation", door, "The target is not a client organisation.");
  }
}

/** The raw stored kind; a missing or throwing adapter refuses. */
async function readOrgKind(orgId: string, lookups: PrincipalLookups, door: string): Promise<unknown> {
  const failed = () =>
    deny("principal-lookup-failed", door, "The organisation kind could not be read, so none is resolved.");
  if (typeof lookups.orgKindOf !== "function") throw failed();
  try {
    return await lookups.orgKindOf(orgId);
  } catch {
    throw failed();
  }
}

/**
 * The EXPLICIT form for an agent of the OPERATOR organisation writing inside a
 * named CLIENT organisation. `resolveAgentWriter` and
 * `resolveAgentWriterFromIdentity` admit only an agent of the organisation
 * written in, and keep refusing this call.
 *
 * Admits only when all hold, each read from the lookups:
 *
 *   1. the caller is the fleet service account (as `resolveAgentWriterFromIdentity`);
 *   2. the proof names an agent that exists, is active and is stamped with the
 *      organisation the proof claims, which is `operatorOrgId`;
 *   3. that organisation is active and of kind `"operator"`;
 *   4. `targetClientOrgId` is given, exists, is active and is of kind `"client"`.
 *
 * Returns `{ ok: true, principal, targetClientOrgId }`, or `{ ok: false, refusal }`
 * (RBAC_DENIED naming the door). It resolves only: it writes nothing, and
 * `assertTargetBelongsTo` still refuses this agent a client row, so the door
 * compares the row's stored organisation ID with `targetClientOrgId` itself.
 * Reasons:
 *
 *   - those of `resolveAgentWriterFromIdentity` for the caller;
 *   - "credential-invalid"         no proof, or no `operatorOrgId`;
 *   - "other-organisation"         the proof claims another organisation than
 *     `operatorOrgId` (a client's agent), or the stored agent sits elsewhere than claimed;
 *   - "standing-not-allowed"       the named organisation is not of kind operator;
 *   - "principal-not-found" / "principal-inactive" / "principal-record-invalid" /
 *     "principal-lookup-failed"    the agent, or a lookup, missed, failed or threw;
 *   - "organisation-not-active"    the operator or the target organisation is not active;
 *   - "target-unstamped"           no target;
 *   - "target-other-organisation"  the target is the operator, or not of kind client;
 *   - "org-mapping-not-found" / "org-mapping-record-invalid" / "org-mapping-lookup-failed"
 *     the target is unknown, malformed or could not be read.
 *
 * @security `verifiedActor` must be the transport's own result of verifying the
 * agent, and `targetClientOrgId` the organisation the door acts in.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolveOperatorAgentWriterFromIdentity(
  auth: TransportAuth | null | undefined,
  input: OperatorAgentWriterInput,
  deps: AgentWriterFromIdentityDeps,
  options?: AgentWriterOptions,
): Promise<OperatorAgentWriterResult> {
  const door = options?.door ?? "resolveOperatorAgentWriterFromIdentity";
  try {
    const subject = await subjectFromTransport(auth, door);
    await requireServiceAccountSubject(subject, deps, door);

    const claim = verifiedActorSchema.safeParse(input?.verifiedActor);
    if (!claim.success) {
      throw deny("credential-invalid", door, "The call carries no verified agent identified by ID.");
    }
    const operatorOrgId: unknown = input.operatorOrgId;
    if (typeof operatorOrgId !== "string" || operatorOrgId.length === 0) {
      throw deny("credential-invalid", door, "The call names no operator organisation.");
    }
    if (claim.data.orgId !== operatorOrgId) {
      throw deny("other-organisation", door, "The verified agent does not belong to the operator organisation.");
    }
    const principal = await resolveClaim(claim.data, operatorOrgId, deps.principalLookups, door);
    if ((await readOrgKind(operatorOrgId, deps.principalLookups, door)) !== "operator") {
      throw deny("standing-not-allowed", door, "The agent's organisation is not the operator organisation.");
    }

    const target: unknown = input.targetClientOrgId;
    if (typeof target !== "string" || target.length === 0) {
      throw deny("target-unstamped", door, "The call names no target organisation.");
    }
    if (target === operatorOrgId) {
      throw deny("target-other-organisation", door, "The target is the operator organisation, not a client one.");
    }
    await requireActiveClientOrg(target, deps.principalLookups, door);
    return { ok: true, principal, targetClientOrgId: target };
  } catch (err) {
    if (err instanceof IdentityRefusalError) return { ok: false, refusal: err.refusal };
    throw err;
  }
}
