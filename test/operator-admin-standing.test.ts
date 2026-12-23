import { describe, expect, it } from "vitest";
import { IdentityRefusalError, requireOperatorAdminStanding, resolveCallerFromClaims } from "../src/index.js";

const DOOR = "requests:decide";
const ROWS: Record<string, unknown> = {
  org_op1: { id: "org_op1", label: "anything", active: true, scopes: [], orgKind: "operator" },
  org_cl1: { id: "org_cl1", label: "operator", active: true, scopes: [], orgKind: "client" },
  org_nk1: { id: "org_nk1", label: "nokind", active: true, scopes: [] },
};

const deps = {
  orgLookups: { orgById: (id: string) => (ROWS[id] ?? null) as never },
  principalLookups: {
    personById: (id: string, orgId: string) => ({ id, orgId, active: true }),
    organisationById: (id: string) => ({ id, active: true }),
    orgKindOf: () => "client" as const,
  },
};

const options = { adminRoles: ["org:admin"], door: DOOR };

const resolve = (org_id: string, orgRole = "org:admin") =>
  resolveCallerFromClaims({ subject: "user_1", org_id, orgRole }, deps, options);

function refusalOf(caller: unknown) {
  try {
    requireOperatorAdminStanding(caller as never, options);
  } catch (error) {
    expect(error).toBeInstanceOf(IdentityRefusalError);
    return (error as IdentityRefusalError).refusal;
  }
  throw new Error("admitted");
}

describe("requireOperatorAdminStanding", () => {
  it("admits an admin of the operator organisation", async () => {
    expect(requireOperatorAdminStanding((await resolve("org_op1")) as never, options)).toBe("operator-admin");
  });

  it("refuses an admin of any other organisation, whatever its name", async () => {
    for (const org of ["org_cl1", "org_nk1"]) {
      expect(refusalOf(await resolve(org))).toMatchObject({ reason: "standing-not-allowed", door: DOOR });
    }
  });

  it("refuses an operator member who is not admin", async () => {
    expect(refusalOf(await resolve("org_op1", "org:member"))).toMatchObject({ reason: "role-not-admin", door: DOOR });
  });

  it("throws what `toError` makes of the refusal, for a host with its own wire error", async () => {
    class WireError extends Error {}
    const caller = await resolve("org_cl1");
    expect(() =>
      requireOperatorAdminStanding(caller as never, {
        ...options,
        toError: (refused) => new WireError(refused.reason),
      }),
    ).toThrow(new WireError("standing-not-allowed"));
  });

  it("refuses an operator admin whose result does not say `ok: true`", async () => {
    const admin = (await resolve("org_op1")) as Record<string, unknown>;
    for (const ok of [false, undefined, "true", 1]) {
      expect(refusalOf({ ...admin, ok })).toMatchObject({ reason: "scope-not-resolved", door: DOOR });
    }
  });

  it("throws the package's own refusal when `toError` answers nothing", async () => {
    const caller = await resolve("org_cl1");
    expect(() =>
      requireOperatorAdminStanding(caller as never, { ...options, toError: () => undefined as never }),
    ).toThrow(IdentityRefusalError);
  });

  it("refuses a caller that did not resolve, and anything that is not a caller", async () => {
    for (const caller of [await resolve("org_none1"), null, undefined, {}, { ok: true }]) {
      expect(refusalOf(caller)).toMatchObject({ reason: "scope-not-resolved", door: DOOR });
    }
  });
});
