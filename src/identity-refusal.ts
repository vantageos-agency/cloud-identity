/**
 * Typed refusal shared by the 0.10.0 primitives (role policy, membership,
 * org-admin proof, namespace write, secret comparison), the 0.11.0
 * principal-by-id resolver and target check, the 0.12.0 org-admin check, and the 0.13.0 list-membership check.
 *
 * A refusal is a value carrying its own code, reason and door, so a caller
 * branches on content rather than on the mere presence of an exception, and an
 * absence can never be mistaken for a refusal. It carries no credential.
 *
 * Mirrors the shape of `PersonRefusal` / `PersonRefusalError` on purpose: same
 * `code`/`reason`/`door`/`detail` fields, same `ERROR: detail (reason, door)`
 * message form. It is a separate type only because `PersonRefusalCode` is a
 * closed vocabulary for the person path.
 */

export type IdentityRefusalCode = "RBAC_DENIED" | "CREDENTIAL_REFUSED";

export type IdentityRefusalReason =
  // role policy
  | "unknown-role"
  | "unknown-minimum-role"
  | "invalid-role-order"
  | "role-below-minimum"
  | "role-claim-absent"
  | "role-claim-unmapped"
  | "invalid-role-mapping"
  // membership and tenant
  | "membership-invalid-input"
  | "membership-lookup-failed"
  | "membership-not-found"
  | "membership-record-invalid"
  | "membership-inactive"
  | "other-organisation"
  // org-admin proof
  | "no-verified-organisation"
  | "no-verified-subject"
  | "role-not-admin"
  // door caller: a transport claim, and the person token behind one (0.49.0)
  | "claim-not-trusted"
  | "claim-outside-acting-org"
  | "person-token-not-live"
  | "not-a-person-token"
  | "person-token-no-org"
  // namespace read (0.49.0)
  | "no-read-prefixes"
  | "namespace-read-denied"
  // namespace write
  | "namespace-invalid"
  | "no-write-prefixes"
  | "namespace-write-denied"
  // synchronous secret comparison
  | "secret-not-configured"
  | "secret-mismatch"
  // principal by id (0.11.0)
  | "credential-invalid"
  | "principal-lookup-failed"
  | "principal-not-found"
  | "principal-record-invalid"
  | "principal-inactive"
  | "organisation-not-active"
  | "reserved-fleet-scope"
  | "acting-agent-other-organisation"
  | "target-unstamped"
  | "target-other-organisation"
  | "target-owner-mismatch"
  // org admin by id (0.12.0)
  | "principal-not-a-person"
  // list membership by agent ID (0.13.0)
  | "list-absent"
  | "list-empty"
  | "principal-not-an-agent"
  | "principal-not-listed"
  // standing of a resolved org scope (0.20.0)
  | "scope-not-resolved"
  | "standing-not-allowed"
  // person scope inside an organisation
  | "person-scope-absent"
  | "person-scope-empty"
  | "person-scope-grant-unreasoned"
  | "person-scope-malformed"
  | "person-scope-lookup-failed"
  // agent bound to its human owner
  | "agent-owner-mismatch"
  | "agent-owner-not-member"
  | "agent-not-owned"
  // resource server: MCP access token (0.15.0)
  | "bearer-missing"
  | "bearer-malformed"
  | "token-invalid"
  | "jwks-unavailable"
  // organisation by ID (0.16.0)
  | "org-mapping-lookup-failed"
  | "org-mapping-not-found"
  | "org-mapping-record-invalid"
  // support access grant (0.21.5)
  | "support-grant-absent"
  | "support-grant-expired"
  | "support-grant-revoked"
  | "support-grant-mismatch"
  | "support-grant-own-organisation"
  | "support-grant-not-a-person"
  | "support-grant-invalid"
  | "support-grant-lookup-failed"
  // agent link across organisations (0.23.0)
  | "agent-link-absent"
  | "agent-link-revoked"
  | "agent-link-mismatch"
  | "agent-link-invalid"
  | "agent-link-same-organisation"
  | "agent-link-grantor-not-admin"
  | "agent-link-grantor-void"
  | "agent-link-agent-unavailable"
  | "agent-link-lookup-failed"
  // Clerk membership webhook (0.21.6)
  | "webhook-secret-invalid"
  | "webhook-headers-missing"
  | "webhook-timestamp-out-of-window"
  | "webhook-signature-mismatch"
  | "membership-event-invalid"
  // acting principal and member-writer doors (0.28.0)
  | "assignee-not-an-agent-of-org"
  | "no-organisation"
  // decision on a set of token scopes (0.37.0)
  | "scope-policy-invalid"
  | "scope-required-unknown"
  | "scopes-absent"
  | "scope-not-granted"
  // token/args workspace cross-check (0.37.0)
  | "workspace-binding-missing"
  | "workspace-mismatch"
  // machine identity read from ctx.auth (0.42.0)
  | "machine-identity-absent"
  | "machine-identity-not-machine"
  | "machine-identity-issuer-mismatch"
  | "machine-identity-claims-invalid"
  | "machine-identity-expired"
  // resource read standing of an MCP caller (0.44.0)
  | "bearer-not-tenant-scoped"
  | "verified-org-unresolved";

export type IdentityRefusal = {
  code: IdentityRefusalCode;
  reason: IdentityRefusalReason;
  /** The consumer's own name for the entry point that refused. */
  door: string;
  /** One sentence, safe to show to the caller. Never a credential. */
  detail: string;
};

/** Thrown by the asserting forms. Carries the typed refusal untouched. */
export class IdentityRefusalError extends Error {
  readonly refusal: IdentityRefusal;
  constructor(refusal: IdentityRefusal) {
    super(`${refusal.code}: ${refusal.detail} (${refusal.reason}, ${refusal.door})`);
    this.name = "IdentityRefusalError";
    this.refusal = refusal;
  }
}

/** @internal Build a refusal. Not exported from the package. */
export function refusal(
  code: IdentityRefusalCode,
  reason: IdentityRefusalReason,
  door: string,
  detail: string,
): IdentityRefusal {
  return { code, reason, door, detail };
}

/**
 * The producer of the `no-organisation` refusal (0.32.0): a verified identity
 * with no organisation attached.
 *
 * The package's resolvers (`resolveCallerFromClaims`, `resolveOrgFromClaim`,
 * `resolveActingPrincipal`, `resolveTenantFromAccessToken`, the membership
 * assertion) refuse such an identity with `no-verified-organisation`, the
 * resolver's own reason. A consumer's door that tells "signed in, no
 * organisation" apart from every other refusal forwards the refusal this
 * returns instead of minting its own: same `code`, the refusing `door`, reason
 * `no-organisation`. Any other refusal answers null (an anonymous caller is
 * `credential-invalid`, not "no organisation"; an organisation claimed but not
 * provable is its own reason). Never mutates its input.
 */
export function noOrganisationRefusal(from: IdentityRefusal): IdentityRefusal | null {
  if (from.reason !== "no-verified-organisation") return null;
  return refusal(
    "RBAC_DENIED",
    "no-organisation",
    from.door,
    "The verified identity has no organisation attached.",
  );
}
