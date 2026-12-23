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

  it("the compact organisation claim as an object, an empty one included", async () => {
    await refused({ ...PERSON, o: { id: KNOWN, slg: "known", rol: "admin" } }, "no-verified-organisation");
    await refused({ ...PERSON, o: {} }, "no-verified-organisation");
  });

  it("the compact organisation claim as dotted keys", async () => {
    await refused({ ...PERSON, "o.id": KNOWN, "o.rol": "admin" }, "no-verified-organisation");
    await refused({ ...PERSON, "o.slg": "known" }, "no-verified-organisation");
  });

  it("the compact organisation claim beside an organisation ID no mapping knows", async () => {
    await refused({ ...PERSON, org_id: UNKNOWN, o: { id: UNKNOWN } }, "no-verified-organisation");
    await refused({ ...PERSON, org_id: UNKNOWN, "o.id": UNKNOWN }, "no-verified-organisation");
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
