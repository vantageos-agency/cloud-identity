/**
 * A guard on the ARGUMENT KEYS a host exposes to a client.
 *
 * The tenancy contract is that a host function derives the tenant from the
 * verified identity (`requireTenantFromIdentity`) and accepts NO caller-supplied
 * tenant. A test that looks for an argument NAMED `tenantId` is bypassed by a
 * wrapper that takes the caller's tenant under any other name (`org`, `scope`,
 * ...). This module closes that gap structurally: each public function's
 * declared argument keys must equal an allowlist a human wrote on purpose, so
 * any new key, whatever its name, fails until it is added to the list.
 *
 * The module is framework-agnostic and depends on no Convex package. It reads
 * the shape a Convex registered function exposes at runtime, duck-typed:
 * `exportArgs()` (a JSON string describing the args validator), and the
 * `isInternal` flag. An export without an `exportArgs` function is not a
 * registered function and is reported as skipped.
 *
 * Keys only: the check reads the TOP LEVEL of each args object. Nested object
 * fields are NOT inspected, because the caller's tenant enters a function
 * through a top-level argument key.
 */

/** Why a function or an allowlist entry is reported. */
export type HostArgsViolationKind =
  /** A public function the allowlist does not name. `keys` carries its declared argument keys, when readable. */
  | "undeclared-function"
  /** Declared top-level argument keys the function's allowlist entry does not contain. `keys` lists them. */
  | "extra-keys"
  /** The args validator is not an object (for example `{"type":"any"}`, which Convex reports when `args` is omitted and any argument is accepted), or it could not be read. */
  | "args-not-object"
  /** An allowlist entry names a function the module does not export as a public registered function. */
  | "stale-allowlist-entry";

export interface HostArgsViolation {
  /** The exported function name (or the allowlist entry name for `stale-allowlist-entry`). */
  fn: string;
  kind: HostArgsViolationKind;
  /** The offending keys: the extra keys for `extra-keys`, all declared keys for `undeclared-function`. */
  keys?: string[];
}

export interface HostArgsSkipped {
  fn: string;
  /** `internal`: not callable by a client. `not-a-registered-function`: the export has no `exportArgs`. */
  reason: "internal" | "not-a-registered-function";
}

export interface HostArgsReport {
  violations: HostArgsViolation[];
  skipped: HostArgsSkipped[];
}

interface RegisteredFunction {
  exportArgs: () => unknown;
  isInternal?: unknown;
}

function isRegisteredFunction(value: unknown): value is RegisteredFunction {
  return (
    (typeof value === "function" || (typeof value === "object" && value !== null)) &&
    typeof (value as { exportArgs?: unknown }).exportArgs === "function"
  );
}

/** The top-level argument keys of a function, or null when the validator is not an object. Never throws. */
function declaredKeys(fn: RegisteredFunction): string[] | null {
  try {
    const raw = fn.exportArgs();
    const parsed: unknown = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (typeof parsed !== "object" || parsed === null) return null;
    const { type, value } = parsed as { type?: unknown; value?: unknown };
    if (type !== "object" || typeof value !== "object" || value === null || Array.isArray(value)) return null;
    return Object.keys(value);
  } catch {
    return null;
  }
}

/**
 * Compare the declared argument keys of every PUBLIC function in `module`
 * with `allowlist` (function name to its permitted top-level argument keys).
 * Fail-closed and never throws:
 *
 * - a public function absent from the allowlist: `undeclared-function`;
 * - a declared top-level key not in its entry: `extra-keys`;
 * - an args validator that is not an object, or unreadable: `args-not-object`;
 * - an allowlist entry whose function is not exported as a public registered
 *   function: `stale-allowlist-entry`, so the list cannot rot.
 *
 * A registered function that does not say it is internal is treated as public.
 * Internal functions and non-function exports are not checked; they are listed
 * in `skipped`. Only top-level keys are read; nested fields are not inspected.
 */
export function hostArgsOutsideAllowlist(
  module: Record<string, unknown>,
  allowlist: Record<string, readonly string[]>,
): HostArgsReport {
  const violations: HostArgsViolation[] = [];
  const skipped: HostArgsSkipped[] = [];
  const publicNames = new Set<string>();

  for (const name of Object.keys(module)) {
    const value = module[name];
    if (!isRegisteredFunction(value)) {
      skipped.push({ fn: name, reason: "not-a-registered-function" });
      continue;
    }
    if (value.isInternal === true) {
      skipped.push({ fn: name, reason: "internal" });
      continue;
    }
    publicNames.add(name);
    const keys = declaredKeys(value);
    const entry = Object.hasOwn(allowlist, name) ? allowlist[name] : undefined;
    if (entry === undefined) {
      violations.push(keys === null ? { fn: name, kind: "undeclared-function" } : { fn: name, kind: "undeclared-function", keys });
    } else if (keys === null) {
      violations.push({ fn: name, kind: "args-not-object" });
    } else {
      const extra = keys.filter((k) => !entry.includes(k));
      if (extra.length > 0) violations.push({ fn: name, kind: "extra-keys", keys: extra });
    }
  }

  for (const name of Object.keys(allowlist)) {
    if (!publicNames.has(name)) violations.push({ fn: name, kind: "stale-allowlist-entry" });
  }
  return { violations, skipped };
}

/**
 * Throw an `Error` listing every violation `hostArgsOutsideAllowlist` finds
 * (function name, kind, offending keys), for direct use inside a test. Returns
 * normally when the host's public functions declare no key outside the
 * allowlist.
 */
export function assertHostArgsWithinAllowlist(
  module: Record<string, unknown>,
  allowlist: Record<string, readonly string[]>,
): void {
  const { violations } = hostArgsOutsideAllowlist(module, allowlist);
  if (violations.length === 0) return;
  const lines = violations.map((v) => `  - ${v.fn}: ${v.kind}${v.keys ? ` [${v.keys.join(", ")}]` : ""}`);
  throw new Error(
    `Host argument keys fall outside the allowlist (${violations.length} violation${violations.length === 1 ? "" : "s"}):\n${lines.join("\n")}\n` +
      "Add a key to the allowlist only on purpose: a caller-supplied tenant under any name breaks the tenancy contract.",
  );
}
