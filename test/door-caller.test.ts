/**
 * `resolveDoorCaller` and `requireServiceAccountCaller`: one admitted and one
 * refused case per kind of caller, over a store the test holds in memory.
 */
import { describe, expect, it } from "vitest";
import {
  assertTargetBelongsTo,
  type DoorCaller,
  type DoorCallerDeps,
  type DoorCallerOptions,
  IdentityRefusalError,
  requireCallerKind,
  requireServiceAccountCaller,
  resolveDoorCaller,
} from "../src/index.js";

const OP = "org_operator";
const ACME = "org_acme";
const GLOBEX = "org_globex";
const DEAD = "org_dead";
const NOW = 1_000_000;

const mappings: Record<string, Record<string, unknown>> = {
  [OP]: { id: OP, label: "operator", active: true, scopes: ["a"], orgKind: "operator", serviceAccountId: "sa1" },
  [ACME]: { id: ACME, label: "acme", active: true, scopes: ["b"], orgKind: "client", allowedAgentIds: ["ag1"] },
  [GLOBEX]: { id: GLOBEX, label: "globex", active: true, scopes: [], orgKind: "client" },
  [DEAD]: { id: DEAD, label: "dead", active: false, scopes: [] },
};

const serviceRow = { id: "sa1", orgId: OP, active: true, subject: "svc" };

const token = { principal: "person", subject: "u_pat", orgId: ACME, orgRole: "org:member", expiresAt: NOW + 1 };

function deps(overrides: Partial<DoorCallerDeps> = {}): DoorCallerDeps {
  return {
    orgLookups: { orgById: (id) => (mappings[id] ?? null) as never },
    principalLookups: {
      personById: (id, orgId) => ({ id, orgId, active: true }),
      organisationById: (id) => (mappings[id] ? { id, active: mappings[id]!.active as boolean } : null),
      orgKindOf: (id) => (mappings[id]?.orgKind as "operator" | "client" | undefined) ?? null,
    },
    serviceAccountLookups: { serviceAccountsBySubject: (s) => (s === "svc" ? [serviceRow] : []) },
    personTokenByHash: (hash) => (hash === "h1" ? token : null),
    ...overrides,
  };
}

const auth = (identity: unknown) => ({ getUserIdentity: async () => identity });
const options = (extra: Partial<DoorCallerOptions> = {}): DoorCallerOptions => ({
  door: "tasks:list",
  adminRoles: ["org:admin"],
  now: NOW,
  ...extra,
});

const member = { subject: "u_ann", org_id: ACME, org_role: "org:member" };
const svc = { subject: "svc" };

function ask(identity: unknown, extra: Partial<DoorCallerOptions> = {}, d: DoorCallerDeps = deps()) {
  return resolveDoorCaller(auth(identity), d, options(extra));
}

async function refused(run: Promise<unknown>): Promise<string> {
  const err = await run.then(
    (value) => {
      throw new Error(`admitted: ${JSON.stringify(value)}`);
    },
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(IdentityRefusalError);
  const r = (err as IdentityRefusalError).refusal;
  expect(r.code).toBe("RBAC_DENIED");
  expect(r.door).toBe("tasks:list");
  return r.reason;
}

function as<K extends DoorCaller["kind"]>(who: DoorCaller, kind: K): Extract<DoorCaller, { kind: K }> {
  expect(who.kind).toBe(kind);
  return who as Extract<DoorCaller, { kind: K }>;
}

describe("anonymous", () => {
  it("is answered as an absence, carrying the refusal a door relays", async () => {
    for (const none of [null, undefined]) {
      const who = as(await ask(none), "anonymous");
      expect(who.refusal).toMatchObject({ reason: "no-verified-subject", door: "tasks:list" });
      expect(who).not.toHaveProperty("principal");
    }
  });

  it("presenting a transport claim is refused", async () => {
    expect(await refused(ask(null, { verifiedOrg: { orgId: ACME } }))).toBe("claim-not-trusted");
    expect(await refused(ask(null, { verifiedPerson: { accessTokenHash: "h1" } }))).toBe("claim-not-trusted");
  });

  it("a missing or throwing auth object, and an identity with no subject, are refused", async () => {
    expect(await refused(resolveDoorCaller(undefined, deps(), options()))).toBe("no-verified-subject");
    const broken = {
      getUserIdentity: () => {
        throw new Error("secret");
      },
    };
    expect(await refused(resolveDoorCaller(broken, deps(), options()))).toBe("credential-invalid");
    expect(await refused(ask({ org_id: ACME }))).toBe("no-verified-subject");
  });
});

describe("signed in with no organisation", () => {
  it("is answered as such, never as a grant", async () => {
    const who = as(await ask({ subject: "u_new" }), "no-organisation");
    expect(who.subject).toBe("u_new");
    expect(who.refusal.reason).toBe("no-organisation");
    expect(who).not.toHaveProperty("principal");
    expect(who).not.toHaveProperty("org");
  });

  it.each([
    ["a slug alone", { org_slug: "acme" }],
    ["a role alone", { org_role: "org:admin" }],
    ["the compact claim alone", { o: { id: ACME } }],
    ["the flattened compact claim alone", { "o.id": ACME }],
  ])("is refused when the credential names one it cannot prove: %s", async (_n, claim) => {
    expect(await refused(ask({ subject: "u_new", ...claim }))).toBe("no-verified-organisation");
  });
});

describe("member and organisation admin", () => {
  it("member: the organisation by ID with its roster, and a person principal", async () => {
    const who = as(await ask(member), "member");
    expect(who.org).toMatchObject({ id: ACME, allowedAgentIds: ["ag1"], scopes: ["b"] });
    expect(who.principal).toMatchObject({ kind: "person", principalId: "u_ann", orgId: ACME });
    expect(who.actorName).toBe("user:u_ann");
    expect(who.role).toBe("org:member");
  });

  it("org admin: the admin role, in a client organisation even on a read", async () => {
    as(await ask({ ...member, org_role: "org:admin" }, { access: "read" }), "org-admin");
  });

  it("refused: unknown organisation, inactive organisation, no membership", async () => {
    expect(await refused(ask({ ...member, org_id: "org_nope" }))).toBe("org-mapping-not-found");
    expect(await refused(ask({ ...member, org_id: DEAD }))).toBe("organisation-not-active");
    const d = deps();
    d.principalLookups.personById = () => null;
    expect(await refused(ask(member, {}, d))).toBe("principal-not-found");
  });
});

describe("operator-organisation admin", () => {
  const boss = { subject: "u_boss", org_id: OP, org_role: "org:admin" };

  it("has read reach only when the door says it reads", async () => {
    const who = as(await ask(boss, { access: "read" }), "operator-admin");
    expect(who.principal.kind).toBe("person");
  });

  it("is an ordinary organisation admin on a write, on silence and on any other word", async () => {
    as(await ask(boss, { access: "write" }), "org-admin");
    as(await ask(boss), "org-admin");
    as(await ask(boss, { access: "Read" as never }), "org-admin");
  });

  it("an operator member without the role is a member on a read", async () => {
    as(await ask({ ...boss, org_role: "org:member" }, { access: "read" }), "member");
  });
});

describe("fleet service account, claimless", () => {
  it("is reported distinctly, with the fleet principal", async () => {
    const who = as(await ask(svc), "claimless-service-account");
    expect(who.principal).toMatchObject({ kind: "fleet", principalId: "sa1", orgId: OP });
  });

  it("is recognised by subject before any organisation claim is read", async () => {
    for (const org_id of [ACME, DEAD, "org_nope"]) {
      as(await ask({ ...svc, org_id, org_role: "org:admin" }), "claimless-service-account");
    }
  });

  it("a subject that claims it and does not hold is refused, never a member", async () => {
    const identity = { ...svc, org_id: ACME };
    const rows = (row: unknown) => deps({ serviceAccountLookups: { serviceAccountsBySubject: () => [row] as never } });
    expect(await refused(ask(identity, {}, rows({ ...serviceRow, id: "sa2" })))).toBe("standing-not-allowed");
    expect(await refused(ask(identity, {}, rows({ ...serviceRow, active: false })))).toBe("principal-inactive");
    expect(await refused(ask(identity, {}, rows({ ...serviceRow, orgId: null })))).toBe("no-verified-organisation");
  });

  it("a malformed row refuses", async () => {
    for (const row of [null, "svc", { id: "sa1" }, { ...serviceRow, subject: 4 }]) {
      const d = deps({ serviceAccountLookups: { serviceAccountsBySubject: () => [row] as never } });
      expect(await refused(ask(member, {}, d))).toBe("principal-record-invalid");
    }
  });

  it("a lookup that throws, is absent or answers a non-list refuses every signed-in caller", async () => {
    const boom = () => {
      throw new Error("secret");
    };
    for (const serviceAccountsBySubject of [boom, undefined, () => ({}) as never]) {
      const d = deps({ serviceAccountLookups: { serviceAccountsBySubject } });
      expect(await refused(ask(member, {}, d))).toBe("principal-lookup-failed");
    }
  });

  it("an ambiguous mapping (the adapter throws on two rows) refuses", async () => {
    const d = deps({
      orgLookups: {
        orgById: () => {
          throw new Error("unique() returned more than one result");
        },
      },
    });
    expect(await refused(ask(svc, {}, d))).toBe("org-mapping-lookup-failed");
    expect(await refused(ask(member, {}, d))).toBe("org-mapping-lookup-failed");
  });
});

describe("service account acting for one organisation", () => {
  it.each([
    ["the acting organisation", { actingOrgId: ACME }],
    ["the verified organisation claim", { verifiedOrg: { orgId: ACME, orgSlug: "anything" } }],
    ["both, naming one organisation", { actingOrgId: ACME, verifiedOrg: { orgId: ACME } }],
  ])("is narrowed to it by %s", async (_n, extra) => {
    const who = as(await ask(svc, extra), "service-for-org");
    expect(who.org).toMatchObject({ id: ACME, allowedAgentIds: ["ag1"] });
    expect(who.principal).toEqual({ principalId: "sa1", orgId: ACME, kind: "service", viaServiceAccountId: "sa1" });
    const lookups = deps().principalLookups;
    expect((await assertTargetBelongsTo(who.principal, { orgId: ACME }, lookups)).ok).toBe(true);
    for (const orgId of [GLOBEX, OP]) {
      expect((await assertTargetBelongsTo(who.principal, { orgId }, lookups, { fleetCrossOrg: true })).ok).toBe(false);
    }
  });

  it.each([
    ["inactive", { actingOrgId: DEAD }, "organisation-not-active"],
    ["unknown", { actingOrgId: "org_nope" }, "org-mapping-not-found"],
    ["empty", { actingOrgId: "" }, "no-verified-organisation"],
    ["claimed by slug only", { verifiedOrg: { orgSlug: "acme" } }, "no-verified-organisation"],
    ["claimed and inactive", { verifiedOrg: { orgId: DEAD } }, "organisation-not-active"],
    ["claimed outside the acting one", { actingOrgId: ACME, verifiedOrg: { orgId: GLOBEX } }, "claim-outside-acting-org"],
    ["a claim that is no object", { verifiedOrg: null as never }, "credential-invalid"],
  ])("is refused, never served as the fleet: %s", async (_n, extra, reason) => {
    expect(await refused(ask(svc, extra))).toBe(reason);
  });

  it("an acting organisation changes nothing for another caller; a claim is refused", async () => {
    const who = as(await ask(member, { actingOrgId: GLOBEX }), "member");
    expect(who.org.id).toBe(ACME);
    expect(await refused(ask(member, { verifiedOrg: { orgId: ACME } }))).toBe("claim-not-trusted");
    expect(await refused(ask({ subject: "u_new" }, { verifiedOrg: { orgId: ACME } }))).toBe("claim-not-trusted");
  });
});

describe("service account carrying a verified person", () => {
  const proof = { verifiedPerson: { accessTokenHash: "h1" } };
  const withToken = (record: unknown) => deps({ personTokenByHash: () => record as never });

  it("is the person in the token's organisation, never the fleet", async () => {
    const who = as(await ask(svc, { ...proof, access: "read", actingOrgId: ACME }), "service-for-person");
    expect(who.subject).toBe("u_pat");
    expect(who.actorName).toBe("user:u_pat");
    expect(who.org.id).toBe(ACME);
    expect(who.principal).toMatchObject({ kind: "person", principalId: "u_pat", orgId: ACME, viaServiceAccountId: "sa1" });
    expect(who.isOrgAdmin).toBe(false);
  });

  it("an operator admin's token gives no fleet reach", async () => {
    const record = { ...token, orgId: OP, orgRole: "org:admin" };
    const who = as(await ask(svc, { ...proof, access: "read" }, withToken(record)), "service-for-person");
    expect(who.isOrgAdmin).toBe(true);
  });

  it.each([
    ["absent", null, "person-token-not-live"],
    ["revoked", { ...token, revokedAt: 1 }, "person-token-not-live"],
    ["expired", { ...token, expiresAt: NOW - 1 }, "person-token-not-live"],
    ["malformed", { subject: 3 }, "person-token-not-live"],
    ["a seat's", { ...token, principal: undefined }, "not-a-person-token"],
    ["stamped with a slug only", { ...token, orgId: undefined, orgSlug: "acme" }, "person-token-no-org"],
    ["of an inactive organisation", { ...token, orgId: DEAD }, "organisation-not-active"],
    ["of an unknown organisation", { ...token, orgId: "org_nope" }, "org-mapping-not-found"],
  ])("a token that is %s is refused", async (_n, record, reason) => {
    expect(await refused(ask(svc, proof, withToken(record)))).toBe(reason);
  });

  it("a token of another organisation than the call's is refused", async () => {
    expect(await refused(ask(svc, { ...proof, actingOrgId: GLOBEX }))).toBe("claim-outside-acting-org");
    expect(await refused(ask(svc, { ...proof, verifiedOrg: { orgId: GLOBEX } }))).toBe("claim-outside-acting-org");
  });

  it("a person who is no member is refused", async () => {
    const d = deps();
    d.principalLookups.personById = () => null;
    expect(await refused(ask(svc, proof, d))).toBe("principal-not-found");
  });

  it("a throwing or absent token lookup, and a proof carrying anything else, are refused", async () => {
    const boom = () => {
      throw new Error("secret");
    };
    for (const personTokenByHash of [boom, undefined]) {
      expect(await refused(ask(svc, proof, deps({ personTokenByHash })))).toBe("principal-lookup-failed");
    }
    for (const verifiedPerson of [{ accessTokenHash: "" }, { accessTokenHash: "h1", subject: "u_x" }, null]) {
      expect(await refused(ask(svc, { verifiedPerson: verifiedPerson as never }))).toBe("credential-invalid");
    }
  });

  it("only the service account is believed", async () => {
    expect(await refused(ask(member, proof))).toBe("claim-not-trusted");
  });
});

describe("options", () => {
  it("an empty admin role list or door is a programming error", async () => {
    for (const identity of [member, svc, null]) {
      await expect(ask(identity, { adminRoles: [] })).rejects.toThrow(TypeError);
    }
    await expect(ask(member, { door: "" })).rejects.toThrow(TypeError);
    await expect(
      requireServiceAccountCaller(auth(svc), deps(), { door: "" }),
    ).rejects.toThrow(TypeError);
  });
});

describe("requireServiceAccountCaller", () => {
  const need = (identity: unknown, extra: { actingOrgId?: string } = {}, d = deps()) =>
    requireServiceAccountCaller(auth(identity), d, { door: "tasks:list", ...extra });

  it("returns the fleet principal, whatever organisation the token claims", async () => {
    const who = await need({ ...svc, org_id: ACME });
    expect(who).toEqual({ subject: "svc", principal: { principalId: "sa1", orgId: OP, kind: "fleet" } });
  });

  it("refuses anonymous, a member, an operator admin and a service account acting for an organisation", async () => {
    expect(await refused(need(null))).toBe("no-verified-subject");
    expect(await refused(need(member))).toBe("standing-not-allowed");
    expect(await refused(need({ subject: "u_boss", org_id: OP, org_role: "org:admin" }))).toBe("standing-not-allowed");
    expect(await refused(need(svc, { actingOrgId: ACME }))).toBe("standing-not-allowed");
    expect(await refused(need(svc, { actingOrgId: "" }))).toBe("standing-not-allowed");
  });

  it("refuses a row its organisation does not name, a malformed row and a throwing lookup", async () => {
    const rows = (serviceAccountsBySubject: () => never) => deps({ serviceAccountLookups: { serviceAccountsBySubject } });
    const other = rows((() => [{ ...serviceRow, id: "sa2" }]) as never);
    expect(await refused(need(svc, {}, other))).toBe("standing-not-allowed");
    expect(await refused(need(svc, {}, rows((() => [null]) as never)))).toBe("principal-record-invalid");
    const boom = rows(() => {
      throw new Error("secret");
    });
    expect(await refused(need(svc, {}, boom))).toBe("principal-lookup-failed");
  });
});

describe("requireCallerKind", () => {
  const reasonOf = (run: () => unknown) => {
    try {
      run();
    } catch (e) {
      expect(e).toBeInstanceOf(IdentityRefusalError);
      return (e as IdentityRefusalError).refusal;
    }
    throw new Error("admitted");
  };

  it("returns the caller whose kind the door lists", async () => {
    const who = await ask(member);
    const admitted = requireCallerKind(who, "tasks:list", ["member", "org-admin"]);
    expect(admitted).toBe(who);
    // typecheck: the narrowed answer carries the organisation without a further test
    expect(admitted.org.id).toBe(ACME);
  });

  it("relays the carried refusal of an absence unchanged", async () => {
    for (const identity of [null, { subject: "u_new" }]) {
      const who = await ask(identity);
      const carried = (who as { refusal: unknown }).refusal;
      expect(reasonOf(() => requireCallerKind(who, "other-door", ["member"]))).toBe(carried);
    }
  });

  it("admits a caller with no organisation only where listed, anonymous never", async () => {
    const newcomer = await ask({ subject: "u_new" });
    expect(requireCallerKind(newcomer, "tasks:list", ["no-organisation"])).toBe(newcomer);
    const nobody = await ask(null);
    expect(reasonOf(() => requireCallerKind(nobody, "tasks:list", ["anonymous" as never])).reason).toBe(
      "no-verified-subject",
    );
  });

  it("refuses a kind the door does not list, the claimless service account included", async () => {
    for (const identity of [svc, member]) {
      const who = await ask(identity);
      const refusal = reasonOf(() => requireCallerKind(who, "tasks:list", ["service-for-org"]));
      expect(refusal).toMatchObject({ code: "RBAC_DENIED", reason: "standing-not-allowed", door: "tasks:list" });
    }
  });

  it("an empty list or door is a programming error", async () => {
    const who = await ask(member);
    expect(() => requireCallerKind(who, "tasks:list", [])).toThrow(TypeError);
    expect(() => requireCallerKind(who, "", ["member"])).toThrow(TypeError);
  });
});
