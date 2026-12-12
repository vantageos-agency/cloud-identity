/**
 * A guard on the ARGUMENT KEY PATHS a host exposes to a client.
 *
 * The tenancy contract is that a host function derives the tenant from the
 * verified identity (`requireTenantFromIdentity`) and accepts NO caller-supplied
 * tenant. A test that looks for an argument NAMED `tenantId` is bypassed by a
 * wrapper that takes the caller's tenant under any other name (`org`, `scope`,
 * ...), at the top level or inside an object the function already accepts
 * (`schedule.org`). This module closes both gaps structurally: every field path
 * a public function declares must be listed in an allowlist a human wrote on
 * purpose, so any new field, whatever its name and however deep, fails until it
 * is added.
 *
 * The module is framework-agnostic and depends on no Convex package. It reads
 * the shape a Convex registered function exposes at runtime, duck-typed:
 * `exportArgs()` (a JSON string describing the args validator), and the
 * `isInternal` flag. An export without an `exportArgs` function is not a
 * registered function and is reported as skipped.
 *
 * Paths: the validator is walked through `object` fields, the element of an
 * `array`, and every member of a `union`. Each LEAF (a field whose validator is
 * not a non-empty object) contributes one path: `environment`,
 * `models.drafting`, `items[].sub` (an array of objects), `tags` (an array of
 * scalars). A `record` or `any` accepts keys no list can pin: it is reported as
 * `opaque-field` unless the allowlist declares it opaque with a path ending in
 * `.*` (`payload.*`), after which nothing below it is compared.
 */

/** Why a function or an allowlist entry is reported. */
export type HostArgsViolationKind =
  /** A public function the allowlist does not name. `keys` carries its declared leaf paths, when readable. */
  | "undeclared-function"
  /** Declared leaf paths (top level or nested) the function's allowlist entry does not contain. `keys` lists them. */
  | "extra-paths"
  /** A `record` or `any` validator at a path the entry does not declare opaque with `<path>.*`. `keys` lists the paths. */
  | "opaque-field"
  /** The args validator is not an object (for example `{"type":"any"}`, which Convex reports when `args` is omitted and any argument is accepted), or it could not be read. */
  | "args-not-object"
  /** An allowlist entry names a function the module does not export as a public registered function, or (with `keys`) a path the function's validator no longer carries. */
  | "stale-allowlist-entry";

export interface HostArgsViolation {
  /** The exported function name (or the allowlist entry name for `stale-allowlist-entry`). */
  fn: string;
  kind: HostArgsViolationKind;
  /** The offending paths: the extra paths for `extra-paths`, the opaque paths for `opaque-field`, the unmatched entries for a per-path `stale-allowlist-entry`, all declared paths for `undeclared-function`. */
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

interface Declared {
  /** Every leaf path that is not opaque. */
  paths: string[];
  /** Every path whose validator is a `record` or `any`. */
  opaque: string[];
}

function isObj(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/** Walk one validator JSON. `path` carries any `[]` suffixes of the arrays above it. Throws on a malformed object. */
function walk(v: unknown, path: string, out: Declared): void {
  if (!isObj(v)) throw new Error(`unreadable validator at ${path || "<args>"}`);
  const leaf = path.replace(/(\[\])+$/, "");
  switch (v.type) {
    case "object": {
      if (!isObj(v.value)) throw new Error(`object without fields at ${path || "<args>"}`);
      const entries = Object.entries(v.value);
      if (entries.length === 0) {
        if (leaf !== "") out.paths.push(leaf);
        return;
      }
      for (const [k, f] of entries) {
        if (!isObj(f)) throw new Error(`unreadable field ${k}`);
        walk(f.fieldType, path === "" ? k : `${path}.${k}`, out);
      }
      return;
    }
    case "array":
      walk(v.value, `${path}[]`, out);
      return;
    case "union":
      if (!Array.isArray(v.value)) throw new Error(`union without members at ${path}`);
      for (const m of v.value) walk(m, path, out);
      return;
    case "record":
    case "any":
      out.opaque.push(leaf);
      return;
    default:
      out.paths.push(leaf);
  }
}

/** The declared leaf and opaque paths of a function, or null when the validator is not an object. Never throws. */
function declaredPaths(fn: RegisteredFunction): Declared | null {
  try {
    const raw = fn.exportArgs();
    const parsed: unknown = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (!isObj(parsed) || parsed.type !== "object" || !isObj(parsed.value)) return null;
    const out: Declared = { paths: [], opaque: [] };
    walk(parsed, "", out);
    out.paths = [...new Set(out.paths)];
    out.opaque = [...new Set(out.opaque)];
    return out;
  } catch {
    return null;
  }
}

/**
 * Compare the declared field paths of every PUBLIC function in `module` with
 * `allowlist` (function name to its permitted paths). Fail-closed and never
 * throws:
 *
 * - a public function absent from the allowlist: `undeclared-function`;
 * - a declared leaf path, at any depth, not in its entry: `extra-paths`;
 * - a `record` or `any` at a path whose entry lacks `<path>.*`: `opaque-field`;
 * - an args validator that is not an object, or unreadable: `args-not-object`;
 * - an allowlist entry whose function is not exported as a public registered
 *   function: `stale-allowlist-entry`; a path in an entry that the function's
 *   validator does not carry (or a `<path>.*` with no opaque field at `<path>`):
 *   `stale-allowlist-entry` with that path in `keys`. The list cannot rot.
 *
 * A registered function that does not say it is internal is treated as public.
 * Internal functions and non-function exports are not checked; they are listed
 * in `skipped`.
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
    const declared = declaredPaths(value);
    const entry = Object.hasOwn(allowlist, name) ? allowlist[name] : undefined;
    if (entry === undefined) {
      violations.push(
        declared === null
          ? { fn: name, kind: "undeclared-function" }
          : { fn: name, kind: "undeclared-function", keys: [...declared.paths, ...declared.opaque] },
      );
    } else if (declared === null) {
      violations.push({ fn: name, kind: "args-not-object" });
    } else {
      const opaque = declared.opaque.filter((p) => !entry.includes(`${p}.*`));
      if (opaque.length > 0) violations.push({ fn: name, kind: "opaque-field", keys: opaque });
      const extra = declared.paths.filter((p) => !entry.includes(p));
      if (extra.length > 0) violations.push({ fn: name, kind: "extra-paths", keys: extra });
      const known = new Set([...declared.paths, ...declared.opaque.map((p) => `${p}.*`)]);
      const stale = entry.filter((p) => !known.has(p));
      if (stale.length > 0) violations.push({ fn: name, kind: "stale-allowlist-entry", keys: stale });
    }
  }

  for (const name of Object.keys(allowlist)) {
    if (!publicNames.has(name)) violations.push({ fn: name, kind: "stale-allowlist-entry" });
  }
  return { violations, skipped };
}

/**
 * Throw an `Error` listing every violation `hostArgsOutsideAllowlist` finds
 * (function name, kind, offending paths), for direct use inside a test. Returns
 * normally when the host's public functions declare no path outside the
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
    `Host argument paths fall outside the allowlist (${violations.length} violation${violations.length === 1 ? "" : "s"}):\n${lines.join("\n")}\n` +
      "Add a path to the allowlist only on purpose: a caller-supplied tenant under any name, at any depth, breaks the tenancy contract.",
  );
}
