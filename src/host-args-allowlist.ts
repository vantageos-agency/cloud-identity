export type HostArgsViolationKind = "undeclared-function" | "extra-keys" | "args-not-object" | "stale-allowlist-entry";

export interface HostArgsViolation {
  fn: string;
  kind: HostArgsViolationKind;
  keys?: string[];
}

export interface HostArgsReport {
  violations: HostArgsViolation[];
  skipped: { fn: string; reason: "internal" | "not-a-registered-function" }[];
}

export function hostArgsOutsideAllowlist(
  _module: Record<string, unknown>,
  _allowlist: Record<string, readonly string[]>,
): HostArgsReport {
  return { violations: [], skipped: [] };
}

export function assertHostArgsWithinAllowlist(
  _module: Record<string, unknown>,
  _allowlist: Record<string, readonly string[]>,
): void {}
