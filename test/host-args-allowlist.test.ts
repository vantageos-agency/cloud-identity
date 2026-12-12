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
  setSettings: [
    "environment",
    "models.drafting",
    "models.triage",
    "passSchedule.cadenceMinutes",
    "passSchedule.activeFromHour",
    "passSchedule.activeToHour",
    "passSchedule.timezone",
    "testAllowlist",
  ],
  getSettings: [],
  upsertMailbox: [
    "address",
    "ownerRef",
    "role",
    "schedule.cadenceMinutes",
    "schedule.activeFromHour",
    "schedule.activeToHour",
    "schedule.timezone",
    "contextSources",
    "status",
  ],
  listMailboxes: [],
  upsertContact: ["mailbox", "correspondent", "register", "nameUsed", "relation", "origin", "tuVousMismatch"],
  getContact: ["mailbox", "correspondent"],
  addPromptBlockVersion: ["kind", "scopeRef", "key", "body"],
  getActivePromptBlock: ["kind", "scopeRef", "key"],
};

describe("pass pole: the draft-engine host against its allowlist", () => {
  it("reports zero violations when every leaf path is listed", () => {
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
  it("reports extra-paths [org] for listMailboxes", () => {
    const report = hostArgsOutsideAllowlist(mutated, ALLOWLIST);
    expect(report.violations).toEqual([{ fn: "listMailboxes", kind: "extra-paths", keys: ["org"] }]);
  });
  it("the assertion throws naming listMailboxes and org", () => {
    expect(() => assertHostArgsWithinAllowlist(mutated, ALLOWLIST)).toThrow(/listMailboxes[\s\S]*org/);
  });
});

describe("block pole: the caller's tenant one level down (reviewer finding L3, PR #84)", () => {
  const SCHEDULE_ORG = SCHEDULE.replace(
    '"timezone":',
    '"org":{"fieldType":{"type":"string"},"optional":true},"timezone":',
  );
  const mutated = {
    ...draftEngine,
    upsertMailbox: fn(
      `{"type":"object","value":{"address":{"fieldType":{"type":"string"},"optional":false},"ownerRef":{"fieldType":{"type":"string"},"optional":false},"role":{"fieldType":{"type":"string"},"optional":false},"schedule":{"fieldType":${SCHEDULE_ORG},"optional":false},"contextSources":{"fieldType":{"type":"array","value":{"type":"string"}},"optional":false},"status":{"fieldType":{"type":"string"},"optional":false}}}`,
      "isMutation",
    ),
  };
  it("the fixture really carries schedule.org", () => {
    expect(SCHEDULE_ORG).toContain('"org"');
  });
  it("reports extra-paths [schedule.org] for upsertMailbox", () => {
    expect(hostArgsOutsideAllowlist(mutated, ALLOWLIST).violations).toEqual([
      { fn: "upsertMailbox", kind: "extra-paths", keys: ["schedule.org"] },
    ]);
  });
  it("the assertion throws naming upsertMailbox and schedule.org", () => {
    expect(() => assertHostArgsWithinAllowlist(mutated, ALLOWLIST)).toThrow(/upsertMailbox[\s\S]*schedule\.org/);
  });
  it("a field added inside an object element of an array is caught as field[].sub", () => {
    const m = {
      ...draftEngine,
      listMailboxes: fn(
        '{"type":"object","value":{"items":{"fieldType":{"type":"array","value":{"type":"object","value":{"org":{"fieldType":{"type":"string"},"optional":false}}}},"optional":false}}}',
        "isQuery",
      ),
    };
    expect(hostArgsOutsideAllowlist(m, ALLOWLIST).violations).toEqual([
      { fn: "listMailboxes", kind: "extra-paths", keys: ["items[].org"] },
    ]);
    expect(hostArgsOutsideAllowlist(m, { ...ALLOWLIST, listMailboxes: ["items[].org"] }).violations).toEqual([]);
  });
  it("a field added inside an object member of a union is caught", () => {
    const m = {
      ...draftEngine,
      listMailboxes: fn(
        '{"type":"object","value":{"u":{"fieldType":{"type":"union","value":[{"type":"string"},{"type":"object","value":{"org":{"fieldType":{"type":"string"},"optional":false}}}]},"optional":false}}}',
        "isQuery",
      ),
    };
    expect(hostArgsOutsideAllowlist(m, { ...ALLOWLIST, listMailboxes: ["u"] }).violations).toEqual([
      { fn: "listMailboxes", kind: "extra-paths", keys: ["u.org"] },
    ]);
  });
});

describe("opaque fields: record and any inside an allowed object", () => {
  const withAny = (list: readonly string[]) => ({
    m: {
      ...draftEngine,
      upsertMailbox: fn(
        `{"type":"object","value":{"schedule":{"fieldType":{"type":"object","value":{"timezone":{"fieldType":{"type":"string"},"optional":false},"extra":{"fieldType":{"type":"any"},"optional":false}}},"optional":false}}}`,
        "isMutation",
      ),
    },
    list: { ...ALLOWLIST, upsertMailbox: list },
  });
  it("an any field at schedule.extra is reported as opaque-field", () => {
    const { m, list } = withAny(["schedule.timezone"]);
    expect(hostArgsOutsideAllowlist(m, list).violations).toEqual([
      { fn: "upsertMailbox", kind: "opaque-field", keys: ["schedule.extra"] },
    ]);
    expect(() => assertHostArgsWithinAllowlist(m, list)).toThrow(/upsertMailbox[\s\S]*opaque-field[\s\S]*schedule\.extra/);
  });
  it("listing schedule.extra as a plain path does not declare it opaque", () => {
    const { m, list } = withAny(["schedule.timezone", "schedule.extra"]);
    expect(hostArgsOutsideAllowlist(m, list).violations.map((v) => v.kind)).toContain("opaque-field");
  });
  it("the entry schedule.extra.* declares it opaque: no violation", () => {
    const { m, list } = withAny(["schedule.timezone", "schedule.extra.*"]);
    expect(hostArgsOutsideAllowlist(m, list).violations).toEqual([]);
  });
  it("a record field is opaque too, and payload.* declares it", () => {
    const rec =
      '{"type":"object","value":{"payload":{"fieldType":{"type":"record","keys":{"type":"string"},"values":{"fieldType":{"type":"string"},"optional":false}},"optional":false}}}';
    const m = { ...draftEngine, listMailboxes: fn(rec, "isQuery") };
    expect(hostArgsOutsideAllowlist(m, ALLOWLIST).violations).toEqual([
      { fn: "listMailboxes", kind: "opaque-field", keys: ["payload"] },
    ]);
    expect(hostArgsOutsideAllowlist(m, { ...ALLOWLIST, listMailboxes: ["payload.*"] }).violations).toEqual([]);
  });
  it("an opaque declaration with no opaque field behind it is a stale path entry", () => {
    expect(hostArgsOutsideAllowlist(draftEngine, { ...ALLOWLIST, getContact: ["mailbox", "correspondent", "payload.*"] }).violations).toEqual([
      { fn: "getContact", kind: "stale-allowlist-entry", keys: ["payload.*"] },
    ]);
  });
});

describe("stale paths", () => {
  it("a listed path the validator no longer carries is stale-allowlist-entry with the path", () => {
    const list = { ...ALLOWLIST, setSettings: [...ALLOWLIST.setSettings, "models.legacy"] };
    expect(hostArgsOutsideAllowlist(draftEngine, list).violations).toEqual([
      { fn: "setSettings", kind: "stale-allowlist-entry", keys: ["models.legacy"] },
    ]);
  });
  it("listing an intermediate object path instead of its leaves does not satisfy the leaves", () => {
    const list = { ...ALLOWLIST, getContact: ["mailbox", "correspondent"], setSettings: ["environment", "models", "passSchedule", "testAllowlist"] };
    const kinds = hostArgsOutsideAllowlist(draftEngine, list).violations.map((v) => v.kind).sort();
    expect(kinds).toEqual(["extra-paths", "stale-allowlist-entry"]);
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
