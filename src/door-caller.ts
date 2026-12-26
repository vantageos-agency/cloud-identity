/**
 * Who is calling this door.
 *
 * A consumer's door (a Convex query, mutation or action) hands over the host's
 * auth object, the lookups that read its own tables, and what the door is. The
 * answer is one of eight kinds, or a typed refusal. The consumer reads no
 * identity and takes no decision about it.
 *
 * It composes the existing primitives, in this order:
 *
 *   1. no identity at all: `anonymous`;
 *   2. the SERVICE ACCOUNT, by subject, before any organisation claim is read:
 *      an organisation claim never upgrades or downgrades it;
 *   3. otherwise a person, by `resolveCallerFromClaims`.
 *
 * Only the service account is believed on `verifiedOrg` and `verifiedPerson`,
 * and only it is narrowed by `actingOrgId`. Organisations and agents are
 * compared by permanent ID only. The absence of a credential or of an
 * organisation is answered as such, never as a grant.
 *
 * @security The package verifies no token: `auth` must be the host's own
 * transport object, and `actingOrgId`, `verifiedOrg` and `verifiedPerson` must
 * be what the transport verified, never a value the end client chose freely.
 */

import { z } from "zod";
import {
  type AgentWriterFromIdentityDeps,
  type TransportAuth,
  fleetPrincipalOfRows,
  readServiceAccountRows,
  rowsOfSubject,
  subjectFromTransport,
} from "./agent-writer.js";
import { claimsAnOrganisationRole, resolveCallerFromClaims } from "./caller-from-claims.js";
import {
  type IdentityRefusal,
  IdentityRefusalError,
  type IdentityRefusalReason,
  noOrganisationRefusal,
  refusal,
} from "./identity-refusal.js";
import { type ResolvedOrg, resolveOrgFromClaim } from "./org-by-id.js";
import { type PersonTokenRecord, personActorName, resolvePersonPrincipal } from "./person-principal.js";
import { compactOrgIds } from "./person-without-organisation.js";
import { type ActingPrincipal, assertOrgAdmin, resolveActingPrincipal } from "./principal-by-id.js";

type Lookup<A extends unknown[], R> = (
  ...args: A
) => Promise<R | null | undefined> | R | null | undefined;

/** The reads the consumer supplies. Only those of the path taken are called. */
export type DoorCallerDeps = AgentWriterFromIdentityDeps & {
  /**
   * The access-token record stored under this digest, or null. Read only when
   * the service account carries `verifiedPerson`. A token the consumer holds
   * dead for its own reasons is answered null.
   */
  personTokenByHash?: Lookup<[accessTokenHash: string], PersonTokenRecord>;
};

export type DoorCallerOptions = {
  /** The consumer's name for the door; carried on every refusal. */
  door: string;
  /** The roles that make a person an admin of their organisation, byte-equal. Non-empty. */
  adminRoles: readonly string[];
  /**
   * `"read"` when the door cannot write. Only then is an admin of the operator
   * organisation answered `operator-admin`. Absent or any other value: write.
   */
  access?: "read" | "write";
  /**
   * The permanent ID of the organisation the service account acts for on this
   * call. It only narrows the service account; it changes nothing for anyone
   * else. Present but unusable is refused.
   */
  actingOrgId?: string;
  /**
   * The organisation the transport verified for its bearer, as the whole claim
   * object the call carried. Only `orgId` decides; a claim without one is
   * refused, never dropped. Refused from anyone but the service account.
   */
  verifiedOrg?: { orgId?: string; orgSlug?: string };
  /** The digest of the person's access token. Refused from anyone but the service account. */
  verifiedPerson?: { accessTokenHash: string };
  /** Epoch milliseconds for the token's expiry. Default: now. */
  now?: number;
};

type PersonInOrg = {
  /** The person's verified subject. */
  subject: string;
  /** `user:<subject>`, the person's actor name. */
  actorName: string;
  /** Resolved by permanent ID, with the roster and scopes of its mapping row. */
  org: ResolvedOrg;
  principal: ActingPrincipal;
  /** The verified role, or null when the credential carries none. */
  role: string | null;
};

export type DoorCaller =
  /** No identity at all. `refusal` is what a door that needs a caller throws. */
  | { kind: "anonymous"; refusal: IdentityRefusal }
  /** A verified identity naming no organisation. `refusal` as above. */
  | { kind: "no-organisation"; subject: string; refusal: IdentityRefusal }
  | ({ kind: "member" } & PersonInOrg)
  | ({ kind: "org-admin" } & PersonInOrg)
  /** An admin of the operator organisation at a read: reads the fleet, is not the fleet. */
  | ({ kind: "operator-admin" } & PersonInOrg)
  /** The fleet service account carrying no claim at all. A door may refuse exactly this. */
  | { kind: "claimless-service-account"; subject: string; principal: ActingPrincipal }
  /**
   * The service account limited to one organisation. `principal` is
   * `kind: "service"` IN that organisation; `assertTargetBelongsTo` therefore
   * refuses it for the operator organisation (`reserved-fleet-scope`).
   */
  | { kind: "service-for-org"; subject: string; principal: ActingPrincipal; org: ResolvedOrg }
  /** The service account carrying a verified person: that person, never the fleet. */
  | ({ kind: "service-for-person"; isOrgAdmin: boolean } & PersonInOrg);

export type ServiceAccountCallerOptions = {
  /** The consumer's name for the door; carried on every refusal. */
  door: string;
  /** As in `DoorCallerOptions`. A call acting for an organisation is not the fleet: refused. */
  actingOrgId?: string;
};

export type ServiceAccountCaller = { subject: string; principal: ActingPrincipal };

const personProofSchema = z.strictObject({ accessTokenHash: z.string().min(1) });

function deny(reason: IdentityRefusalReason, door: string, detail: string): IdentityRefusalError {
  return new IdentityRefusalError(refusal("RBAC_DENIED", reason, door, detail));
}

function requireDoor(door: unknown, fn: string): asserts door is string {
  if (typeof door !== "string" || door === "") {
    throw new TypeError(`${fn}: \`door\` must name the entry point.`);
  }
}

/** The host's identity: null or undefined when there is none. Refuses a missing or throwing transport. */
async function identityOf(auth: TransportAuth | null | undefined, door: string): Promise<unknown> {
  if (auth === null || typeof auth !== "object" || typeof auth.getUserIdentity !== "function") {
    throw deny("no-verified-subject", door, "No auth object was presented.");
  }
  try {
    return await auth.getUserIdentity();
  } catch {
    throw deny("credential-invalid", door, "The transport could not produce a verified identity.");
  }
}

/** Every row must be one the decision can read; a stray one could hide a service account. */
async function serviceRowsOf(subject: string, deps: DoorCallerDeps, door: string) {
  const rows = await readServiceAccountRows(subject, deps?.serviceAccountLookups, door);
  if (!rows.every((r) => typeof (r as { subject?: unknown } | null)?.subject === "string")) {
    throw deny("principal-record-invalid", door, "The service-account record is not well formed.");
  }
  return rowsOfSubject(rows, subject);
}

async function orgOf(orgId: unknown, deps: DoorCallerDeps, door: string): Promise<ResolvedOrg> {
  const resolved = await resolveOrgFromClaim({ org_id: orgId }, deps?.orgLookups, { door });
  if (!resolved.ok) throw new IdentityRefusalError(resolved.refusal);
  return resolved.org;
}

/** The organisation this call is held to: the acting one and the claimed one, which must agree. */
async function heldOrg(options: DoorCallerOptions, deps: DoorCallerDeps): Promise<ResolvedOrg | undefined> {
  const { door, actingOrgId, verifiedOrg } = options;
  const acting = actingOrgId === undefined ? undefined : await orgOf(actingOrgId, deps, door);
  if (verifiedOrg === undefined) return acting;
  if (verifiedOrg === null || typeof verifiedOrg !== "object") {
    throw deny("credential-invalid", door, "The verified organisation claim is not well formed.");
  }
  const claimed = await orgOf(verifiedOrg.orgId, deps, door);
  if (acting !== undefined && acting.id !== claimed.id) {
    throw deny("claim-outside-acting-org", door, "The claim names another organisation than the call acts for.");
  }
  return claimed;
}

async function personBehindService(
  serviceAccountId: string,
  held: ResolvedOrg | undefined,
  deps: DoorCallerDeps,
  options: DoorCallerOptions,
): Promise<DoorCaller> {
  const { door, adminRoles } = options;
  const proof = personProofSchema.safeParse(options.verifiedPerson);
  if (!proof.success) {
    throw deny("credential-invalid", door, "The verified person claim is not well formed.");
  }
  const lookupFailed = () =>
    deny("principal-lookup-failed", door, "The person token lookup was not supplied or failed.");
  const read = deps.personTokenByHash;
  if (typeof read !== "function") throw lookupFailed();
  let record: unknown;
  try {
    record = (await read(proof.data.accessTokenHash)) ?? null;
  } catch {
    throw lookupFailed();
  }

  let org: ResolvedOrg | undefined;
  let orgRefusal: IdentityRefusal | undefined;
  const person = await resolvePersonPrincipal(
    // The label the token was minted under is dropped: an organisation is its ID.
    (record !== null && typeof record === "object"
      ? { ...record, orgSlug: undefined }
      : null) as PersonTokenRecord | null,
    {
      now: options.now ?? Date.now(),
      lookupOrganisationById: async (orgId) => {
        const resolved = await resolveOrgFromClaim({ org_id: orgId }, deps.orgLookups, { door });
        if (!resolved.ok) {
          orgRefusal = resolved.refusal;
          return null;
        }
        org = resolved.org;
        return { isActive: true };
      },
    },
    door,
  );
  if (!person.ok) {
    if (orgRefusal !== undefined) throw new IdentityRefusalError(orgRefusal);
    // What remains is about the token itself, spelled as the person path spells it.
    throw deny(person.refusal.reason as IdentityRefusalReason, door, person.refusal.detail);
  }
  // An accepted person with no ID-resolved organisation cannot happen with the
  // dependencies above; the check keeps it a refusal if it ever did.
  if (org === undefined) {
    throw deny("person-token-no-org", door, "The person's token is bound to no organisation.");
  }
  if (held !== undefined && held.id !== org.id) {
    throw deny("claim-outside-acting-org", door, "The person's token is for another organisation than this call.");
  }

  const { subject, orgRole } = person.principal;
  const resolved = await resolveActingPrincipal(
    {
      kind: "person",
      personId: subject,
      verifiedOrgId: org.id,
      ...(orgRole !== undefined && orgRole !== "" ? { verifiedOrgRole: orgRole } : {}),
    },
    deps.principalLookups,
    door,
  );
  if (!resolved.ok) throw new IdentityRefusalError(resolved.refusal);
  return {
    kind: "service-for-person",
    subject,
    actorName: personActorName(subject),
    org,
    principal: { ...resolved.principal, viaServiceAccountId: serviceAccountId },
    role: orgRole ?? null,
    isOrgAdmin: assertOrgAdmin(resolved.principal, org.id, { adminRoles, door }).ok,
  };
}

/**
 * Resolves the caller of a door, or throws `IdentityRefusalError` RBAC_DENIED
 * naming the door. `anonymous` and `no-organisation` are answers, not grants:
 * each carries the refusal a door that needs more throws unchanged.
 *
 * Reasons, beside those of the primitives it composes
 * (`resolveCallerFromClaims`, `resolveOrgFromClaim`, `resolveActingPrincipal`):
 *
 *   - "no-verified-subject"       no auth object, or an identity with no subject;
 *   - "credential-invalid"        `getUserIdentity()` threw, or a claim is not well formed;
 *   - "principal-lookup-failed"   a lookup was not supplied, threw or answered a non-list;
 *   - "principal-record-invalid"  a service-account row is not well formed;
 *   - "standing-not-allowed"      the subject claims a service account that does not hold
 *     (never served as an ordinary member);
 *   - "no-verified-organisation"  an organisation is named (slug, role, compact claim) with no usable ID;
 *   - "claim-not-trusted"         `verifiedOrg` or `verifiedPerson` from anyone but the service account;
 *   - "claim-outside-acting-org"  two claims, or a claim and the acting organisation, disagree;
 *   - "person-token-not-live", "not-a-person-token", "person-token-no-org"  the person's token.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolveDoorCaller(
  auth: TransportAuth | null | undefined,
  deps: DoorCallerDeps,
  options: DoorCallerOptions,
): Promise<DoorCaller> {
  const door = options?.door;
  requireDoor(door, "resolveDoorCaller");
  const adminRoles = options.adminRoles;
  if (!Array.isArray(adminRoles) || adminRoles.length === 0 || !adminRoles.every((r) => !!r)) {
    throw new TypeError("resolveDoorCaller: `adminRoles` must name at least one role.");
  }
  const claims = options.verifiedOrg !== undefined || options.verifiedPerson !== undefined;
  const untrusted = () =>
    deny("claim-not-trusted", door, "A transport claim is accepted only from the fleet service account.");

  const identity = await identityOf(auth, door);
  if (identity === null || identity === undefined) {
    if (claims) throw untrusted();
    return {
      kind: "anonymous",
      refusal: refusal("RBAC_DENIED", "no-verified-subject", door, "No verified identity was presented."),
    };
  }
  const subject = await subjectFromTransport({ getUserIdentity: () => identity }, door);

  const serviceRows = await serviceRowsOf(subject, deps, door);
  if (serviceRows.length > 0) {
    const principal = await fleetPrincipalOfRows(serviceRows, deps, door);
    const held = await heldOrg(options, deps);
    if (options.verifiedPerson !== undefined) {
      return personBehindService(principal.principalId, held, deps, options);
    }
    if (held === undefined) return { kind: "claimless-service-account", subject, principal };
    return {
      kind: "service-for-org",
      subject,
      principal: {
        principalId: principal.principalId,
        orgId: held.id,
        kind: "service",
        viaServiceAccountId: principal.principalId,
      },
      org: held,
    };
  }
  if (claims) throw untrusted();

  const record = identity as Record<string, unknown>;
  const caller = await resolveCallerFromClaims(record, deps, { adminRoles, door });
  if (!caller.ok) {
    const none = noOrganisationRefusal(caller.refusal);
    // "No organisation" only when the credential names none in any form.
    if (
      none !== null &&
      !caller.claimsOrg &&
      !claimsAnOrganisationRole(record) &&
      compactOrgIds(record).length === 0
    ) {
      return { kind: "no-organisation", subject, refusal: none };
    }
    throw new IdentityRefusalError(caller.refusal);
  }
  const { org, principal, role, actorName, isOrgAdmin } = caller;
  const kind = !isOrgAdmin
    ? "member"
    : org.orgKind === "operator" && options.access === "read"
      ? "operator-admin"
      : "org-admin";
  return { kind, subject, actorName, org, principal, role };
}

/**
 * The door states which kinds it serves; returns the caller narrowed to them.
 * `anonymous` and `no-organisation` not listed are refused with the refusal
 * the answer carries, unchanged; any other unlisted kind is refused
 * `standing-not-allowed`. `anonymous` is refused whatever the list says. An
 * empty list is a programming error (TypeError), never a pass.
 *
 * It reads `kind` and `refusal` of the answer and nothing else. It is not tagged
 * `@standingGate`: the kinds it admits are the door's, so a call to it proves no
 * fleet standing.
 */
export function requireCallerKind<
  W extends { kind: DoorCaller["kind"]; refusal?: IdentityRefusal },
  K extends Exclude<W["kind"], "anonymous">,
>(who: W, door: string, allowed: readonly K[]): Extract<W, { kind: K }> {
  requireDoor(door, "requireCallerKind");
  if (!Array.isArray(allowed) || allowed.length === 0) {
    throw new TypeError("requireCallerKind: `allowed` must name at least one kind.");
  }
  if (who.kind !== "anonymous" && (allowed as readonly string[]).includes(who.kind)) {
    return who as Extract<W, { kind: K }>;
  }
  if (who.refusal !== undefined) {
    throw new IdentityRefusalError(who.refusal);
  }
  throw deny("standing-not-allowed", door, `A caller of kind "${who.kind}" is not admitted here.`);
}

/**
 * For a door reserved to the fleet service account: its `fleet` principal, or
 * `IdentityRefusalError` RBAC_DENIED naming the door. Organisation claims on the
 * identity are not read. Everyone else is refused `standing-not-allowed`, a
 * call acting for an organisation included; an absent credential is
 * `no-verified-subject`.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function requireServiceAccountCaller(
  auth: TransportAuth | null | undefined,
  deps: DoorCallerDeps,
  options: ServiceAccountCallerOptions,
): Promise<ServiceAccountCaller> {
  const door = options?.door;
  requireDoor(door, "requireServiceAccountCaller");
  const subject = await subjectFromTransport(auth, door);
  const principal = await fleetPrincipalOfRows(await serviceRowsOf(subject, deps, door), deps, door);
  if (options.actingOrgId !== undefined) {
    throw deny("standing-not-allowed", door, "A call acting for an organisation is not the fleet's own.");
  }
  return { subject, principal };
}
