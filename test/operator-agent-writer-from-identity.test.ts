import { describe, expect, it, vi } from "vitest";
import {
  type IdentityRefusal,
  type IdentityRefusalReason,
  type OperatorAgentWriterResult,
  type OrgMappingRow,
  type PrincipalLookups,
  type PrincipalRow,
  resolveAgentWriter,
  resolveAgentWriterFromIdentity,
  resolveOperatorAgentWriterFromIdentity,
  type ServiceAccountIdentityLookups,
  type ServiceAccountRow,
} from "../src/index.js";

/**
 * resolveOperatorAgentWriterFromIdentity: an agent of the OPERATOR
 * organisation writes inside a named CLIENT organisation. An explicit form; the
 * two ordinary agent-writer forms keep refusing the same call.
 */

const OP = "org_op";
const CLIENT = "org_a";
const OTHER_CLIENT = "org_b";
const SVC_SUBJECT = "user_svc";
const DOOR = "memories:storeForClient";

const SERVICE_ROWS: ServiceAccountRow[] = [{ id: "svc_1", orgId: OP, active: true, subject: SVC_SUBJECT }];

const AGENTS: Record<string, PrincipalRow> = {
  agent_station: { id: "agent_station", orgId: OP, active: true },
  agent_off: { id: "agent_off", orgId: OP, active: false },
  agent_client: { id: "agent_client", orgId: CLIENT, active: true },
  agent_other: { id: "agent_other", orgId: OTHER_CLIENT, active: true },
};

const ORGS: Record<string, { id: string; active: boolean }> = {
  [OP]: { id: OP, active: true },
  [CLIENT]: { id: CLIENT, active: true },
  [OTHER_CLIENT]: { id: OTHER_CLIENT, active: true },
  org_off: { id: "org_off", active: false },
};

const INPUT = {
  verifiedActor: { agentId: "agent_station", orgId: OP },
  operatorOrgId: OP,
  targetClientOrgId: CLIENT,
};

function orgRow(id: string): OrgMappingRow {
  return {
    id,
    label: id,
    active: true,
    scopes: [],
    orgKind: id === OP ? "operator" : "client",
    serviceAccountId: id === OP ? "svc_1" : null,
  };
}

function deps(
  p: Partial<PrincipalLookups> = {},
  s: Partial<ServiceAccountIdentityLookups> = {},
  orgById: (id: string) => OrgMappingRow | null = orgRow,
) {
  return {
    principalLookups: {
      agentById: (id: string) => AGENTS[id] ?? null,
      organisationById: (id: string) => ORGS[id] ?? null,
      orgKindOf: (id: string) => (id === OP ? ("operator" as const) : ("client" as const)),
      ...p,
    },
    orgLookups: { orgById },
    serviceAccountLookups: {
      serviceAccountsBySubject: (subject: string) => SERVICE_ROWS.filter((r) => r.subject === subject),
      ...s,
    },
  };
}

const auth = (identity: unknown) => ({ getUserIdentity: async () => identity });
const SVC = auth({ subject: SVC_SUBJECT });

const call = (input: unknown = INPUT, d = deps(), who = SVC) =>
  resolveOperatorAgentWriterFromIdentity(who, input as typeof INPUT, d, { door: DOOR });

async function refused(p: Promise<OperatorAgentWriterResult>, reason: IdentityRefusalReason): Promise<IdentityRefusal> {
  const r = await p;
  if (r.ok) throw new Error("expected a refusal, the call resolved");
  expect(Object.keys(r).sort()).toEqual(["ok", "refusal"]);
  expect(r.refusal.code).toBe("RBAC_DENIED");
  expect(r.refusal.door).toBe(DOOR);
  expect(r.refusal.reason).toBe(reason);
  return r.refusal;
}

const boom = () => {
  throw new Error("secret-xyz db down");
};

describe("resolveOperatorAgentWriterFromIdentity: admission", () => {
  it("returns the operator agent as principal and the client organisation apart", async () => {
    expect(await call()).toEqual({
      ok: true,
      principal: { principalId: "agent_station", orgId: OP, kind: "agent" },
      targetClientOrgId: CLIENT,
    });
  });

  it("reads every condition from the lookups", async () => {
    const agentById = vi.fn((id: string) => AGENTS[id] ?? null);
    const organisationById = vi.fn((id: string) => ORGS[id] ?? null);
    const orgKindOf = vi.fn((id: string) => (id === OP ? ("operator" as const) : ("client" as const)));
    expect((await call(INPUT, deps({ agentById, organisationById, orgKindOf }))).ok).toBe(true);
    expect(agentById).toHaveBeenCalledWith("agent_station");
    expect(organisationById).toHaveBeenCalledWith(OP);
    expect(organisationById).toHaveBeenCalledWith(CLIENT);
    expect(orgKindOf).toHaveBeenCalledWith(OP);
    expect(orgKindOf).toHaveBeenCalledWith(CLIENT);
  });

  it("condition: the caller is the fleet service account (a member is refused before any agent read)", async () => {
    const agentById = vi.fn(() => AGENTS.agent_station);
    await refused(
      call(INPUT, deps({ agentById }), auth({ subject: "user_alice", org_id: OP, org_role: "org:admin" })),
      "standing-not-allowed",
    );
    expect(agentById).not.toHaveBeenCalled();
  });

  it("condition: a client organisation's service account is refused", async () => {
    const rows = [{ id: "svc_c", orgId: CLIENT, active: true, subject: SVC_SUBJECT }];
    await refused(
      call(INPUT, deps({}, { serviceAccountsBySubject: () => rows }, (id) => ({ ...orgRow(id), serviceAccountId: "svc_c" }))),
      "standing-not-allowed",
    );
  });

  it("condition: an anonymous caller is refused", async () => {
    await refused(call(INPUT, deps(), auth(null)), "no-verified-subject");
  });

  it("condition: the agent's organisation is active", async () => {
    // The service account's own organisation is the operator's, so it is read
    // active once, then inactive for the agent.
    let reads = 0;
    const organisationById = (id: string) => (id === OP && ++reads > 1 ? { id, active: false } : (ORGS[id] ?? null));
    await refused(call(INPUT, deps({ organisationById })), "organisation-not-active");
  });

  it("condition: the agent's organisation is of kind operator, whatever the caller names", async () => {
    await refused(
      call({ ...INPUT, verifiedActor: { agentId: "agent_other", orgId: OTHER_CLIENT }, operatorOrgId: OTHER_CLIENT }),
      "standing-not-allowed",
    );
  });
});

describe("resolveOperatorAgentWriterFromIdentity: refusals", () => {
  it("an agent of another client writing in this client", async () => {
    await refused(call({ ...INPUT, verifiedActor: { agentId: "agent_other", orgId: OTHER_CLIENT } }), "other-organisation");
  });

  it("an agent of the client itself (it has the ordinary form)", async () => {
    await refused(call({ ...INPUT, verifiedActor: { agentId: "agent_client", orgId: CLIENT } }), "other-organisation");
  });

  it.each([undefined, null, { agentId: "agent_station" }, { agentId: "agent_station", orgId: OP, name: "eta" }])(
    "no proof (%j)",
    async (verifiedActor) => {
      await refused(call({ ...INPUT, verifiedActor }), "credential-invalid");
    },
  );

  it.each([undefined, null, ""])("no operator organisation named (%j)", async (operatorOrgId) => {
    await refused(call({ ...INPUT, operatorOrgId }), "credential-invalid");
  });

  it("unknown agent", async () => {
    await refused(call({ ...INPUT, verifiedActor: { agentId: "agent_nobody", orgId: OP } }), "principal-not-found");
  });

  it("inactive agent", async () => {
    await refused(call({ ...INPUT, verifiedActor: { agentId: "agent_off", orgId: OP } }), "principal-inactive");
  });

  it("wrong claimed organisation: a client agent claiming the operator's", async () => {
    await refused(call({ ...INPUT, verifiedActor: { agentId: "agent_client", orgId: OP } }), "other-organisation");
  });

  it.each([undefined, null, ""])("no target (%j)", async (targetClientOrgId) => {
    await refused(call({ ...INPUT, targetClientOrgId }), "target-unstamped");
  });

  it("target unknown", async () => {
    await refused(call({ ...INPUT, targetClientOrgId: "org_nobody" }), "org-mapping-not-found");
  });

  it("target inactive", async () => {
    await refused(call({ ...INPUT, targetClientOrgId: "org_off" }), "organisation-not-active");
  });

  it("target is the operator itself", async () => {
    await refused(call({ ...INPUT, targetClientOrgId: OP }), "target-other-organisation");
  });

  it.each(["operator", null])("target of kind %j is not a client", async (kind) => {
    const orgKindOf = (id: string) => (id === OP ? ("operator" as const) : (kind as "operator" | null));
    await refused(call(INPUT, deps({ orgKindOf })), "target-other-organisation");
  });

  it("target row of another organisation than asked", async () => {
    const organisationById = (id: string) => (id === CLIENT ? { id: OTHER_CLIENT, active: true } : (ORGS[id] ?? null));
    await refused(call(INPUT, deps({ organisationById })), "org-mapping-record-invalid");
  });

  it.each([
    ["agentById", deps({ agentById: boom }), "principal-lookup-failed"],
    ["organisationById", deps({ organisationById: boom }), "principal-lookup-failed"],
    ["orgKindOf", deps({ orgKindOf: boom }), "principal-lookup-failed"],
    ["orgById", deps({}, {}, boom), "org-mapping-lookup-failed"],
    ["serviceAccountsBySubject", deps({}, { serviceAccountsBySubject: boom }), "principal-lookup-failed"],
    [
      "organisationById on the target",
      deps({ organisationById: (id) => (id === CLIENT ? boom() : (ORGS[id] ?? null)) }),
      "org-mapping-lookup-failed",
    ],
    [
      "orgKindOf on the target",
      deps({ orgKindOf: (id) => (id === CLIENT ? boom() : "operator") }),
      "principal-lookup-failed",
    ],
  ] as const)("a lookup that throws is a refusal (%s)", async (_n, d, reason) => {
    const r = await refused(call(INPUT, d), reason);
    expect(JSON.stringify(r)).not.toContain("secret-xyz");
  });
});

describe("the ordinary forms still refuse the same call", () => {
  const ordinary = { verifiedActor: INPUT.verifiedActor, targetOrgId: CLIENT };

  it("resolveAgentWriterFromIdentity", async () => {
    const r = await resolveAgentWriterFromIdentity(SVC, ordinary, deps());
    expect(r.ok ? "admitted" : r.refusal.reason).toBe("other-organisation");
  });

  it("resolveAgentWriter", async () => {
    const scope = { isMaster: true, isFleetWide: true, masterSource: "service-account" };
    await expect(resolveAgentWriter({ scope, ...ordinary }, deps())).rejects.toMatchObject({
      refusal: { reason: "other-organisation" },
    });
  });
});
