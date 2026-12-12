import { describe, expect, it } from "vitest";
import { assertHostArgsWithinAllowlist, hostArgsOutsideAllowlist } from "../src/host-args-allowlist.js";

/**
 * A Convex registered function, read duck-typed: `exportArgs()` returns the JSON of
 * the args validator. The JSON strings below are the bytes `exportArgs()` returned
 * for the draft-engine host (public functions), pasted unedited.
 */
type Kind = "isQuery" | "isMutation" | "isAction";
function fn(args: string, kind: Kind, vis: "isPublic" | "isInternal" = "isPublic") {
  return { exportArgs: () => args, [vis]: true, [kind]: true };
}

const SCHEDULE =
  '{"type":"object","value":{"cadenceMinutes":{"fieldType":{"type":"number"},"optional":false},"activeFromHour":{"fieldType":{"type":"number"},"optional":false},"activeToHour":{"fieldType":{"type":"number"},"optional":false},"timezone":{"fieldType":{"type":"string"},"optional":false}}}';

const draftEngine = {
  setSettings: fn(
    `{"type":"object","value":{"environment":{"fieldType":{"type":"string"},"optional":false},"models":{"fieldType":{"type":"object","value":{"drafting":{"fieldType":{"type":"string"},"optional":false},"triage":{"fieldType":{"type":"string"},"optional":false}}},"optional":false},"passSchedule":{"fieldType":${SCHEDULE},"optional":false},"testAllowlist":{"fieldType":{"type":"array","value":{"type":"string"}},"optional":false}}}`,
    "isMutation",
  ),
  getSettings: fn('{"type":"object","value":{}}', "isQuery"),
  upsertMailbox: fn(
    `{"type":"object","value":{"address":{"fieldType":{"type":"string"},"optional":false},"ownerRef":{"fieldType":{"type":"string"},"optional":false},"role":{"fieldType":{"type":"string"},"optional":false},"schedule":{"fieldType":${SCHEDULE},"optional":false},"contextSources":{"fieldType":{"type":"array","value":{"type":"string"}},"optional":false},"status":{"fieldType":{"type":"string"},"optional":false}}}`,
    "isMutation",
  ),
  listMailboxes: fn('{"type":"object","value":{}}', "isQuery"),
  upsertContact: fn(
    '{"type":"object","value":{"mailbox":{"fieldType":{"type":"string"},"optional":false},"correspondent":{"fieldType":{"type":"string"},"optional":false},"register":{"fieldType":{"type":"string"},"optional":false},"nameUsed":{"fieldType":{"type":"string"},"optional":false},"relation":{"fieldType":{"type":"string"},"optional":false},"origin":{"fieldType":{"type":"string"},"optional":false},"tuVousMismatch":{"fieldType":{"type":"boolean"},"optional":true}}}',
    "isMutation",
  ),
  getContact: fn(
    '{"type":"object","value":{"mailbox":{"fieldType":{"type":"string"},"optional":false},"correspondent":{"fieldType":{"type":"string"},"optional":false}}}',
    "isQuery",
  ),
  addPromptBlockVersion: fn(
    '{"type":"object","value":{"kind":{"fieldType":{"type":"string"},"optional":false},"scopeRef":{"fieldType":{"type":"string"},"optional":false},"key":{"fieldType":{"type":"string"},"optional":false},"body":{"fieldType":{"type":"string"},"optional":false}}}',
    "isMutation",
  ),
  getActivePromptBlock: fn(
    '{"type":"object","value":{"kind":{"fieldType":{"type":"string"},"optional":false},"scopeRef":{"fieldType":{"type":"string"},"optional":false},"key":{"fieldType":{"type":"string"},"optional":false}}}',
    "isQuery",
  ),
};

const ALLOWLIST: Record<string, readonly string[]> = {
  setSettings: ["environment", "models", "passSchedule", "testAllowlist"],
  getSettings: [],
  upsertMailbox: ["address", "ownerRef", "role", "schedule", "contextSources", "status"],
  listMailboxes: [],
  upsertContact: ["mailbox", "correspondent", "register", "nameUsed", "relation", "origin", "tuVousMismatch"],
  getContact: ["mailbox", "correspondent"],
  addPromptBlockVersion: ["kind", "scopeRef", "key", "body"],
  getActivePromptBlock: ["kind", "scopeRef", "key"],
};

describe("pass pole: the draft-engine host against its allowlist", () => {
  it("reports zero violations, and does not require nested fields in the allowlist", () => {
    const report = hostArgsOutsideAllowlist(draftEngine, ALLOWLIST);
    expect(report.violations).toEqual([]);
    expect(report.skipped).toEqual([]);
    expect(() => assertHostArgsWithinAllowlist(draftEngine, ALLOWLIST)).not.toThrow();
  });
});

describe("block pole: a wrapper taking the caller's tenant under another name (reviewer mutation M2)", () => {
  const mutated = {
    ...draftEngine,
    listMailboxes: fn('{"type":"object","value":{"org":{"fieldType":{"type":"string"},"optional":true}}}', "isQuery"),
  };
  it("reports extra-keys [org] for listMailboxes", () => {
    const report = hostArgsOutsideAllowlist(mutated, ALLOWLIST);
    expect(report.violations).toEqual([{ fn: "listMailboxes", kind: "extra-keys", keys: ["org"] }]);
  });
  it("the assertion throws naming listMailboxes and org", () => {
    expect(() => assertHostArgsWithinAllowlist(mutated, ALLOWLIST)).toThrow(/listMailboxes[\s\S]*org/);
  });
});

describe("further probes", () => {
  it("args-not-object: an omitted args validator (type any) accepts any argument", () => {
    const m = { ...draftEngine, getSettings: fn('{"type":"any"}', "isQuery") };
    expect(hostArgsOutsideAllowlist(m, ALLOWLIST).violations).toEqual([{ fn: "getSettings", kind: "args-not-object" }]);
  });
  it("args-not-object: unparseable JSON and a throwing exportArgs do not throw out of the report", () => {
    const m = {
      ...draftEngine,
      getSettings: fn("not json", "isQuery"),
      listMailboxes: { exportArgs: () => { throw new Error("boom"); }, isPublic: true, isQuery: true },
    };
    const kinds = hostArgsOutsideAllowlist(m, ALLOWLIST).violations.map((v) => `${v.fn}:${v.kind}`);
    expect(kinds).toEqual(["getSettings:args-not-object", "listMailboxes:args-not-object"]);
  });
  it("undeclared-function: a public function absent from the allowlist, with its keys", () => {
    const m = { ...draftEngine, deleteAll: fn('{"type":"object","value":{"tenantId":{"fieldType":{"type":"string"},"optional":false}}}', "isMutation") };
    expect(hostArgsOutsideAllowlist(m, ALLOWLIST).violations).toEqual([
      { fn: "deleteAll", kind: "undeclared-function", keys: ["tenantId"] },
    ]);
  });
  it("stale-allowlist-entry: an allowlist entry naming a function the module does not export", () => {
    const list = { ...ALLOWLIST, removedFn: ["x"] };
    expect(hostArgsOutsideAllowlist(draftEngine, list).violations).toEqual([{ fn: "removedFn", kind: "stale-allowlist-entry" }]);
  });
  it("stale-allowlist-entry: an entry naming an internal function is stale too", () => {
    const m = { ...draftEngine, helper: fn('{"type":"object","value":{}}', "isMutation", "isInternal") };
    const list = { ...ALLOWLIST, helper: [] };
    const report = hostArgsOutsideAllowlist(m, list);
    expect(report.violations).toEqual([{ fn: "helper", kind: "stale-allowlist-entry" }]);
  });
  it("internal functions are skipped and listed", () => {
    const m = { ...draftEngine, sweep: fn('{"type":"object","value":{"orgId":{"fieldType":{"type":"string"},"optional":false}}}', "isMutation", "isInternal") };
    const report = hostArgsOutsideAllowlist(m, ALLOWLIST);
    expect(report.violations).toEqual([]);
    expect(report.skipped).toEqual([{ fn: "sweep", reason: "internal" }]);
  });
  it("non-function exports are skipped and listed by name", () => {
    const m = { ...draftEngine, CONSTANT: 42, helper: () => 1, nothing: null };
    const report = hostArgsOutsideAllowlist(m, ALLOWLIST);
    expect(report.violations).toEqual([]);
    expect(report.skipped).toEqual([
      { fn: "CONSTANT", reason: "not-a-registered-function" },
      { fn: "helper", reason: "not-a-registered-function" },
      { fn: "nothing", reason: "not-a-registered-function" },
    ]);
  });
  it("a registered function that is neither public nor internal is treated as public (fail-closed)", () => {
    const m = { ...draftEngine, odd: { exportArgs: () => '{"type":"object","value":{"a":{"fieldType":{"type":"string"},"optional":false}}}' } };
    expect(hostArgsOutsideAllowlist(m, ALLOWLIST).violations).toEqual([{ fn: "odd", kind: "undeclared-function", keys: ["a"] }]);
  });
  it("the assertion lists every violation in one message", () => {
    const m = {
      ...draftEngine,
      listMailboxes: fn('{"type":"object","value":{"org":{"fieldType":{"type":"string"},"optional":true}}}', "isQuery"),
      getSettings: fn('{"type":"any"}', "isQuery"),
    };
    expect(() => assertHostArgsWithinAllowlist(m, { ...ALLOWLIST, gone: [] })).toThrow(
      /listMailboxes[\s\S]*org[\s\S]*getSettings[\s\S]*gone|getSettings[\s\S]*listMailboxes[\s\S]*gone/,
    );
  });
});
