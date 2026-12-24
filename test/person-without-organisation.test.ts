import { describe, expect, it, vi } from "vitest";
import { resolvePersonWithoutOrganisation } from "../src/index.js";

const DOOR = "requests:ask";
const KNOWN = "org_known1";
const OFF = "org_off1";
const UNKNOWN = "org_unknown1";

const ROWS: Record<string, unknown> = {
  [KNOWN]: { id: KNOWN, label: "known", active: true, scopes: [], orgKind: "client" },
  [OFF]: { id: OFF, label: "off", active: false, scopes: [], orgKind: "client" },
};

function deps(serviceRows: unknown = []) {
  return {
    orgLookups: { orgById: (id: string) => (ROWS[id] ?? null) as never },
    serviceAccounts: { serviceAccountsBySubject: () => serviceRows as never },
  };
}

const PERSON = { subject: "user_1", email: " Anne@Example.test ", emailVerified: true };

async function refused(identity: Record<string, unknown> | null, reason: string, d = deps()) {
  const result = await resolvePersonWithoutOrganisation(identity, d, { door: DOOR });
  expect(result).toMatchObject({ ok: false, refusal: { code: "RBAC_DENIED", reason, door: DOOR } });
}

describe("resolvePersonWithoutOrganisation: admitted", () => {
  it("a person with no organisation claim: subject and trimmed e-mail, no mapping read", async () => {
    const orgById = vi.fn();
    const result = await resolvePersonWithoutOrganisation(
      PERSON,
      { ...deps(), orgLookups: { orgById } },
      { door: DOOR },
    );
    expect(result).toEqual({ ok: true, subject: "user_1", email: "Anne@Example.test", emailVerification: "verified" });
    expect(orgById).not.toHaveBeenCalled();
  });

  it("a claimed organisation ID no mapping knows", async () => {
    const result = await resolvePersonWithoutOrganisation(
      { ...PERSON, org_id: UNKNOWN, organizationSlug: "whatever" },
      deps(),
      { door: DOOR },
    );
    expect(result).toMatchObject({ ok: true, subject: "user_1" });
  });

  it("an organisation role beside an organisation ID no mapping knows, or a null role", async () => {
    for (const claims of [{ org_id: UNKNOWN, org_role: "org:admin" }, { org_role: null }, { orgRole: undefined }]) {
      const result = await resolvePersonWithoutOrganisation({ ...PERSON, ...claims }, deps(), { door: DOOR });
      expect(result).toMatchObject({ ok: true, subject: "user_1" });
    }
  });

  it("a compact organisation claim whose ID no mapping knows, as an object, dotted keys or both, read by that ID", async () => {
    const compact = { id: UNKNOWN, slg: "known", rol: "admin", per: "read", fpm: "1" };
    for (const claims of [
      { o: compact },
      { "o.id": UNKNOWN, "o.slg": "known", "o.rol": "admin" },
      { o: compact, "o.id": UNKNOWN },
    ]) {
      const orgById = vi.fn(() => null);
      const result = await resolvePersonWithoutOrganisation(
        { ...PERSON, ...claims },
        { ...deps(), orgLookups: { orgById } },
        { door: DOOR },
      );
      expect(result).toMatchObject({ ok: true, subject: "user_1" });
      expect(orgById.mock.calls).toEqual([[UNKNOWN]]);
    }
  });

  it("a compact organisation claim beside long claims that do not contradict it: the same ID, a slug, a role", async () => {
    for (const claims of [
      { org_id: UNKNOWN },
      { orgId: UNKNOWN },
      { organizationId: UNKNOWN },
      { org_slug: "known", organizationSlug: "known" },
      { org_role: "org:admin" },
    ]) {
      const result = await resolvePersonWithoutOrganisation({ ...PERSON, ...claims, o: { id: UNKNOWN } }, deps(), {
        door: DOOR,
      });
      expect(result).toMatchObject({ ok: true, subject: "user_1" });
    }
  });

  it("a null compact organisation claim, and keys that only look like it", async () => {
    for (const claims of [{ o: null }, { o: undefined }, { "o.id": null }, { "o.id": undefined }, { oid: "x", "org.name": "x" }]) {
      const result = await resolvePersonWithoutOrganisation({ ...PERSON, ...claims }, deps(), { door: DOOR });
      expect(result).toMatchObject({ ok: true, subject: "user_1" });
    }
  });

  it("an e-mail marked unverified is not returned", async () => {
    const result = await resolvePersonWithoutOrganisation({ ...PERSON, emailVerified: false }, deps(), { door: DOOR });
    expect(result).toMatchObject({ ok: true, email: null, emailVerification: "refused" });
  });

  it("an e-mail with no mark is returned as unstated", async () => {
    const result = await resolvePersonWithoutOrganisation({ subject: "user_1", email: "a@b.test" }, deps(), {
      door: DOOR,
    });
    expect(result).toMatchObject({ ok: true, email: "a@b.test", emailVerification: "unstated" });
  });
});

describe("resolvePersonWithoutOrganisation: refused", () => {
  it("anonymous", async () => {
    await refused(null, "no-verified-subject");
    await refused({ email: "a@b.test" }, "no-verified-subject");
  });

  it("a service account, with or without an organisation claim", async () => {
    await refused(PERSON, "principal-not-a-person", deps([{ id: "sa" }]));
    await refused({ ...PERSON, org_id: UNKNOWN }, "principal-not-a-person", deps([{ id: "sa" }]));
  });

  it("a member of a known organisation, active or inactive", async () => {
    await refused({ ...PERSON, org_id: KNOWN }, "standing-not-allowed");
    await refused({ ...PERSON, org_id: OFF }, "organisation-not-active");
  });

  it("organisation ID claims that disagree", async () => {
    await refused({ ...PERSON, org_id: UNKNOWN, orgId: KNOWN }, "no-verified-organisation");
    await refused({ ...PERSON, org_id: UNKNOWN, organizationId: "org_other" }, "no-verified-organisation");
  });

  it("a slug with no organisation ID, and an ID claim that is not an organisation ID", async () => {
    await refused({ ...PERSON, organizationSlug: "known" }, "no-verified-organisation");
    await refused({ ...PERSON, org_slug: "nobody" }, "no-verified-organisation");
    await refused({ ...PERSON, org_id: "" }, "no-verified-organisation");
  });

  it("an organisation role with no organisation ID, under each of its names", async () => {
    for (const name of ["orgRole", "org_role", "organizationRole"]) {
      for (const role of ["org:admin", "", 1, ["org:member"]]) {
        await refused({ ...PERSON, [name]: role }, "no-verified-organisation");
      }
    }
  });

  it("an anonymous caller and a service account, whatever the compact claim says", async () => {
    await refused({ o: { id: UNKNOWN } }, "no-verified-subject");
    await refused({ ...PERSON, o: { id: UNKNOWN } }, "principal-not-a-person", deps([{ id: "sa" }]));
    await refused({ ...PERSON, o: {} }, "principal-not-a-person", deps([{ id: "sa" }]));
  });

  it("a member of a known organisation named by the compact claim, active or inactive", async () => {
    await refused({ ...PERSON, o: { id: KNOWN, slg: "known", rol: "admin" } }, "standing-not-allowed");
    await refused({ ...PERSON, "o.id": KNOWN, "o.rol": "admin" }, "standing-not-allowed");
    await refused({ ...PERSON, o: { id: OFF } }, "organisation-not-active");
    await refused({ ...PERSON, "o.id": OFF }, "organisation-not-active");
  });

  it("a compact claim that is not an object", async () => {
    for (const o of [UNKNOWN, "", 0, 1, false, true, [], [{ id: UNKNOWN }], Object.assign([], { id: UNKNOWN })]) {
      await refused({ ...PERSON, o }, "no-verified-organisation");
    }
  });

  it("a compact claim with no ID: empty, a slug alone, a role alone", async () => {
    for (const claims of [
      { o: {} },
      { o: { id: null } },
      { o: { slg: "known" } },
      { o: { rol: "admin" } },
      { "o.slg": "known" },
      { "o.rol": "admin" },
    ]) {
      await refused({ ...PERSON, ...claims }, "no-verified-organisation");
      await refused({ ...PERSON, ...claims, org_id: UNKNOWN }, "no-verified-organisation");
    }
  });

  it("a compact claim with a malformed ID", async () => {
    for (const id of ["", "acme", "org_", "known", 1, {}, ["org_unknown1"]]) {
      await refused({ ...PERSON, o: { id } }, "no-verified-organisation");
      await refused({ ...PERSON, "o.id": id }, "no-verified-organisation");
    }
  });

  it("a compact ID that differs from any long ID claim, whichever of the two is known", async () => {
    for (const name of ["org_id", "orgId", "organizationId"]) {
      for (const [long, compact] of [
        [UNKNOWN, KNOWN],
        [KNOWN, UNKNOWN],
        [UNKNOWN, OFF],
        [OFF, UNKNOWN],
        [UNKNOWN, "org_other"],
        ["", UNKNOWN],
      ]) {
        await refused({ ...PERSON, [name]: long, o: { id: compact } }, "no-verified-organisation");
        await refused({ ...PERSON, [name]: long, "o.id": compact }, "no-verified-organisation");
      }
    }
  });

  it("long claims that disagree stay refused when the compact claim agrees with one of them", async () => {
    await refused({ ...PERSON, org_id: UNKNOWN, orgId: KNOWN, o: { id: UNKNOWN } }, "no-verified-organisation");
    await refused({ ...PERSON, org_id: UNKNOWN, organizationId: KNOWN, "o.id": UNKNOWN }, "no-verified-organisation");
  });

  it("the object form and the dotted form both present and different", async () => {
    await refused({ ...PERSON, o: { id: UNKNOWN }, "o.id": KNOWN }, "no-verified-organisation");
    await refused({ ...PERSON, o: { id: KNOWN }, "o.id": UNKNOWN }, "no-verified-organisation");
    await refused({ ...PERSON, o: { id: UNKNOWN }, "o.id": "org_other" }, "no-verified-organisation");
    await refused({ ...PERSON, o: { id: UNKNOWN }, "o.rol": "admin" }, "no-verified-organisation");
    await refused({ ...PERSON, o: {}, "o.id": UNKNOWN }, "no-verified-organisation");
  });

  it("an ambiguous or unreadable mapping, a malformed row, and no mapping adapter", async () => {
    const throwing = {
      ...deps(),
      orgLookups: {
        orgById: () => {
          throw new Error("two rows");
        },
      },
    };
    await refused({ ...PERSON, org_id: UNKNOWN }, "org-mapping-lookup-failed", throwing);
    await refused({ ...PERSON, org_id: UNKNOWN }, "org-mapping-lookup-failed", { ...deps(), orgLookups: {} as never });
    await refused({ ...PERSON, org_id: UNKNOWN }, "org-mapping-record-invalid", {
      ...deps(),
      orgLookups: { orgById: () => ({ id: UNKNOWN }) as never },
    });
    await refused({ ...PERSON, o: { id: UNKNOWN } }, "org-mapping-lookup-failed", throwing);
    await refused({ ...PERSON, "o.id": UNKNOWN }, "org-mapping-lookup-failed", { ...deps(), orgLookups: {} as never });
    await refused({ ...PERSON, o: { id: UNKNOWN } }, "org-mapping-record-invalid", {
      ...deps(),
      orgLookups: { orgById: () => ({ id: UNKNOWN }) as never },
    });
  });

  it("a service-account lookup that is missing, throws or answers no list", async () => {
    await refused(PERSON, "principal-lookup-failed", { ...deps(), serviceAccounts: {} as never });
    await refused(PERSON, "principal-lookup-failed", deps("nope"));
    await refused(PERSON, "principal-lookup-failed", {
      ...deps(),
      serviceAccounts: {
        serviceAccountsBySubject: () => {
          throw new Error("down");
        },
      },
    });
  });
});
