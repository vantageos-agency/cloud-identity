/**
 * Namespace WRITE and READ assertions.
 *
 * `OAuthCtx.namespaceWritePrefixes` has always been on the type with the note
 * "enforced by the caller". This is that enforcement, so no consumer carries
 * its own copy. It uses `namespaceMatchesPrefix` from `./scope-filter`, the
 * same boundary rule as the read filter: prefix equality, or prefix + '/'.
 *
 * A write is never granted by a READ prefix, by an empty prefix list (for a
 * non-master) or by an empty-string prefix.
 */

import { IdentityRefusalError, refusal } from "./identity-refusal.js";
import { isMasterScope, namespaceMatchesPrefix } from "./scope-filter.js";
import type { OAuthCtx } from "./types.js";

type Access = "read" | "write";

/** The one rule both assertions apply, over the prefixes of the access asked for. */
function assertNamespace(access: Access, oauthCtx: OAuthCtx, namespace: string, door: string): void {
  if (oauthCtx == null) {
    throw new TypeError(
      `assertNamespace${access === "read" ? "Read" : "Write"}: oauthCtx is required — pass an explicit OAuthCtx.`,
    );
  }
  const deny = (
    reason:
      | "namespace-invalid"
      | "no-write-prefixes"
      | "namespace-write-denied"
      | "no-read-prefixes"
      | "namespace-read-denied",
    detail: string,
  ): never => {
    throw new IdentityRefusalError(refusal("RBAC_DENIED", reason, door, detail));
  };

  if (isMasterScope(oauthCtx)) return;

  if (typeof namespace !== "string" || namespace.length === 0) {
    deny("namespace-invalid", "A non-empty namespace is required.");
  }
  const held = access === "read" ? oauthCtx.namespaceReadPrefixes : oauthCtx.namespaceWritePrefixes;
  const prefixes = (held ?? []).filter((p) => typeof p === "string" && p.length > 0);
  if (prefixes.length === 0) {
    deny(
      access === "read" ? "no-read-prefixes" : "no-write-prefixes",
      `This caller holds no namespace ${access} prefix.`,
    );
  }
  if (!prefixes.some((p) => namespaceMatchesPrefix(namespace, p))) {
    deny(
      access === "read" ? "namespace-read-denied" : "namespace-write-denied",
      `The namespace is outside this caller's ${access} prefixes.`,
    );
  }
}

/**
 * Throws `IdentityRefusalError` unless the caller may write `namespace`.
 * Master scope passes, as decided by `isMasterScope`: `scope === "master"`,
 * or the deprecated `"*"` entry in `fromAllowList`. An absent
 * `fromAllowList` is fine: the decision is on the write prefixes.
 *
 * @param door The consumer's own name for the entry point, for the refusal.
 */
export function assertNamespaceWrite(
  oauthCtx: OAuthCtx,
  namespace: string,
  door = "assertNamespaceWrite",
): void {
  assertNamespace("write", oauthCtx, namespace, door);
}

/**
 * The read counterpart of `assertNamespaceWrite`, over
 * `namespaceReadPrefixes`: same boundary rule, same master rule. A caller that
 * is not master is refused an absent namespace (`namespace-invalid`): a
 * listing with none would span every namespace. A WRITE prefix never grants a
 * read.
 *
 * @param door The consumer's own name for the entry point, for the refusal.
 */
export function assertNamespaceRead(
  oauthCtx: OAuthCtx,
  namespace: string | null | undefined,
  door = "assertNamespaceRead",
): void {
  assertNamespace("read", oauthCtx, namespace as string, door);
}
