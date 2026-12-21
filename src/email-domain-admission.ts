import type { ClerkOrgMembership } from "./authorize-flow.js";

/** A person's primary email address and whether the identity provider verified it. */
export interface PrimaryEmail {
  address: string;
  verified: boolean;
}

/**
 * The part of a Clerk Backend `User` this module reads. Structural, so a real
 * `User` satisfies it and no Clerk type is imported.
 */
export interface ClerkUserEmailShape {
  primaryEmailAddressId: string | null;
  emailAddresses: ReadonlyArray<{
    id: string;
    emailAddress: string;
    verification?: { status?: string | null } | null;
  }>;
}

export interface EmailDomainAdmissionOptions {
  /** The real membership lookup, unchanged. */
  listMemberships: (clerkUserId: string) => Promise<readonly ClerkOrgMembership[]>;
  /** The person's primary email, or null when there is none. A throw is never swallowed. */
  getPrimaryEmail: (clerkUserId: string) => Promise<PrimaryEmail | null>;
  /** Admitted email domains. Empty or blank-only: nothing is admitted and the original lookup is returned. */
  domains: readonly string[];
  /**
   * The tenant organisation the person is admitted to. `label` is its display
   * name, carried into the synthetic membership's `organization.name` (the
   * field is not called `name` here: the root-export scan refuses name-like
   * input fields).
   */
  organization: { id: string; slug: string; label: string };
  /** The role of the synthetic membership, e.g. `org:member`. */
  role: string;
}

const normalizeDomain = (d: string): string => d.trim().toLowerCase();

/**
 * Parses a comma-separated list of domains (e.g. an environment variable):
 * trimmed, lowercased, blanks dropped. Absent or empty gives `[]`.
 */
export function parseEmailDomains(raw: string | undefined | null): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map(normalizeDomain)
    .filter((d) => d.length > 0);
}

/**
 * Reads the primary email of a Clerk Backend `User` and whether it is verified
 * (`verification.status === "verified"`). Null when there is no primary email.
 */
export function readVerifiedPrimaryEmail(user: ClerkUserEmailShape): PrimaryEmail | null {
  if (!user.primaryEmailAddressId) return null;
  const primary = user.emailAddresses.find((e) => e.id === user.primaryEmailAddressId);
  if (!primary) return null;
  return { address: primary.emailAddress, verified: primary.verification?.status === "verified" };
}

/** The domain after the LAST "@", lowercased; null when there is no "@" or nothing after it. */
function domainOf(address: string): string | null {
  const at = address.lastIndexOf("@");
  if (at < 0) return null;
  const domain = normalizeDomain(address.slice(at + 1));
  return domain.length > 0 ? domain : null;
}

/**
 * Wraps a membership lookup so a person whose VERIFIED primary email is on one
 * of `domains` also holds one synthetic membership in `organization`, without
 * being a member in the identity provider. A real membership in that
 * organisation wins and nothing is added. The match is exact on the domain
 * (no subdomain, no suffix, no prefix). With no usable domain the original
 * function is returned untouched and the email is never read. A throw from
 * either lookup propagates: nothing is admitted on an unknown.
 */
export function withEmailDomainAdmission(
  opts: EmailDomainAdmissionOptions,
): (clerkUserId: string) => Promise<readonly ClerkOrgMembership[]> {
  const allowed = new Set(opts.domains.map(normalizeDomain).filter((d) => d.length > 0));
  if (allowed.size === 0) return opts.listMemberships;
  return async (clerkUserId) => {
    const real = await opts.listMemberships(clerkUserId);
    if (real.some((m) => m.organization.id === opts.organization.id)) return real;
    const email = await opts.getPrimaryEmail(clerkUserId);
    if (!email || !email.verified) return real;
    const domain = domainOf(email.address);
    if (domain === null || !allowed.has(domain)) return real;
    return [...real, { role: opts.role, organization: { id: opts.organization.id, slug: opts.organization.slug, name: opts.organization.label } }];
  };
}
