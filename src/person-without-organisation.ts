/**
 * A verified PERSON before any organisation: the caller of a door that serves
 * someone whose SESSION is in no organisation the deployment knows (for example,
 * a request to have one opened). It judges the session, never the membership: a
 * member of a known organisation who signs in with none active is admitted.
 *
 * The identity is the one the host has ALREADY verified (for a Convex function,
 * `ctx.auth.getUserIdentity()`, or null). Refusal by default: a missing,
 * throwing or malformed lookup refuses and never admits. Nothing is compared or
 * looked up by slug or name.
 */

import type { ServiceAccountIdentityLookups } from "./agent-writer.js";
import { claimsAnOrganisation, claimsAnOrganisationRole } from "./caller-from-claims.js";
import { type IdentityRefusal, IdentityRefusalError, refusal } from "./identity-refusal.js";
import { type OrgMappingLookups, resolveOrgFromClaim } from "./org-by-id.js";
import { type EmailVerification, readSessionEmail } from "./session-email.js";
import { requireSubjectFromIdentity } from "./tenant-from-identity.js";

export type PersonSubjectDeps = {
  /** Which stored service-account rows carry a subject. Any row makes the caller not a person. */
  serviceAccounts: ServiceAccountIdentityLookups;
};

export type PersonDoorOptions = {
  /** The consumer's name for the door; carried on every refusal. */
  door: string;
};

export type PersonWithoutOrganisationDeps = PersonSubjectDeps & {
  /** The mapping store, read by `resolveOrgFromClaim` (only `orgById` is used). */
  orgLookups: OrgMappingLookups;
};

export type PersonWithoutOrganisationResult =
  | {
      ok: true;
      subject: string;
      /** The e-mail claim, trimmed; null when absent, blank or marked unverified. */
      email: string | null;
      /** `unstated` means the identity carries no mark: such an e-mail decides no right. */
      emailVerification: EmailVerification;
    }
  | { ok: false; refusal: IdentityRefusal };

export type PersonSubjectResult =
  | { ok: true; subject: string }
  | { ok: false; refusal: IdentityRefusal };

const ORG_ID_CLAIMS = ["org_id", "orgId", "organizationId"] as const;

/** Clerk's compact organisation claim: `o`, or `o.<field>` where the host flattens nested claims. */
function carriesCompactOrgClaim(claims: Record<string, unknown>): boolean {
  if (claims.o !== undefined && claims.o !== null) return true;
  return Object.keys(claims).some((key) => key.startsWith("o.") && claims[key] !== null && claims[key] !== undefined);
}

type Refused = { ok: false; refusal: IdentityRefusal };

function denied(reason: IdentityRefusal["reason"], door: string, detail: string): Refused {
  return { ok: false, refusal: refusal("RBAC_DENIED", reason, door, detail) };
}

/**
 * The verified subject of a caller who is not a service account, or the refusal:
 * `no-verified-subject` (anonymous), `principal-not-a-person` (a service
 * account), `principal-lookup-failed`.
 */
async function personSubject(
  identity: Record<string, unknown> | null | undefined,
  deps: PersonSubjectDeps | null | undefined,
  door: string,
): Promise<{ ok: true; subject: string } | Refused> {
  let subject: string;
  try {
    subject = requireSubjectFromIdentity(identity, { door });
  } catch (error) {
    if (error instanceof IdentityRefusalError) return { ok: false, refusal: error.refusal };
    throw error;
  }
  const failed = () =>
    denied("principal-lookup-failed", door, "The service-account lookup was not supplied or failed.");
  const lookup = deps?.serviceAccounts?.serviceAccountsBySubject;
  if (typeof lookup !== "function") return failed();
  let rows: unknown;
  try {
    rows = (await lookup(subject)) ?? [];
  } catch {
    return failed();
  }
  if (!Array.isArray(rows)) return failed();
  if (rows.length > 0) {
    return denied("principal-not-a-person", door, "This door admits a signed-in person only.");
  }
  return { ok: true, subject };
}

/**
 * The subject of a verified PERSON: `requireSubjectFromIdentity` for a door a
 * service account must not use. Organisation claims are not read.
 *
 * Refusals: `no-verified-subject` (anonymous), `principal-not-a-person` (a
 * service account), `principal-lookup-failed`.
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolvePersonSubjectFromIdentity(
  identity: Record<string, unknown> | null | undefined,
  deps: PersonSubjectDeps,
  options: PersonDoorOptions,
): Promise<PersonSubjectResult> {
  return personSubject(identity, deps, options.door);
}

/**
 * Admits a verified person whose session is in no known organisation and
 * answers their subject and e-mail claim. This is not proof that the person is a
 * member of none: a door that must know reads its own memberships. Admitted: no organisation claim at all, or a
 * claimed organisation ID that no mapping holds. Refused, in this order:
 *
 *   - anonymous (`no-verified-subject`);
 *   - a service account (`principal-not-a-person`);
 *   - a member of a known organisation: `standing-not-allowed` when active,
 *     `organisation-not-active` when not;
 *   - an ambiguous or unreadable mapping (`org-mapping-lookup-failed`, the
 *     adapter throws on two rows for one ID) or a malformed row
 *     (`org-mapping-record-invalid`);
 *   - an organisation named with no usable ID, a slug alone included
 *     (`no-verified-organisation`);
 *   - an organisation role with no organisation ID (`no-verified-organisation`);
 *   - organisation ID claims that disagree (`no-verified-organisation`);
 *   - Clerk's compact claim `o`, or a dotted `o.*` key (`no-verified-organisation`).
 *
 * @callerResolver — resolves a verified caller; consumers may derive their accepted sinks from this tag.
 */
export async function resolvePersonWithoutOrganisation(
  identity: Record<string, unknown> | null | undefined,
  deps: PersonWithoutOrganisationDeps,
  options: PersonDoorOptions,
): Promise<PersonWithoutOrganisationResult> {
  const { door } = options;
  const person = await personSubject(identity, deps, door);
  if (!person.ok) return person;
  const record = identity as Record<string, unknown>;

  if (claimsAnOrganisation(record)) {
    const resolved = await resolveOrgFromClaim(record, deps.orgLookups, { door });
    if (resolved.ok) {
      return denied("standing-not-allowed", door, "This door admits a person with no organisation only.");
    }
    if (resolved.refusal.reason !== "org-mapping-not-found") return { ok: false, refusal: resolved.refusal };
    // The claim reader takes the first valid ID claim; the others must agree.
    const ids = ORG_ID_CLAIMS.map((name) => record[name]).filter((id) => id !== undefined && id !== null);
    if (ids.some((id) => id !== ids[0])) {
      return denied("no-verified-organisation", door, "The credential's organisation ID claims disagree.");
    }
  } else if (claimsAnOrganisationRole(record)) {
    return denied("no-verified-organisation", door, "The credential carries an organisation role and no organisation ID.");
  }
  if (carriesCompactOrgClaim(record)) {
    return denied("no-verified-organisation", door, "The credential carries a compact organisation claim.");
  }
  return { ok: true, subject: person.subject, ...readSessionEmail(record) };
}
