import { describe, expect, it } from "vitest";
import {
  judgeResourceReadCaller,
  type ResourceReadAdmission,
} from "../src/index.js";

/**
 * judgeResourceReadCaller reproduces the decision an MCP server makes today on
 * `resources/read` of a UI resource: admit the master, a verified Clerk
 * session, or a token bound to an organisation by permanent ID whose verified
 * slug resolved; refuse everything else with a typed RBAC_DENIED.
 */

const DOOR = "resources/read:ui://vp/v1/board";

function expectRefusal(
  admission: ResourceReadAdmission,
  reason: string,
  door: string = DOOR,
): void {
  expect(admission.ok).toBe(false);
  if (admission.ok) return;
  expect(admission.refusal.code).toBe("RBAC_DENIED");
  expect(admission.refusal.reason).toBe(reason);
  expect(admission.refusal.door).toBe(door);
  expect(admission.refusal.detail).toMatch(/This is a refusal, not an empty result\.$/);
}

describe("judgeResourceReadCaller — pass poles", () => {
  it("admits the master through the network master bearer (service-bearer)", () => {
    expect(judgeResourceReadCaller({ isMaster: true, viaMasterBearer: true }, DOOR)).toEqual({
      ok: true,
      via: "master",
    });
  });

  it("admits the process-local master (local-trust)", () => {
    expect(judgeResourceReadCaller({ isMaster: true }, DOOR)).toEqual({ ok: true, via: "master" });
  });

  it("admits a non-master caller carrying a verified Clerk session, with no org fields", () => {
    expect(judgeResourceReadCaller({ isMaster: false, clerkSession: true }, DOOR)).toEqual({
      ok: true,
      via: "clerk-session",
    });
  });

  it("admits a non-master token bound to an org by permanent ID with a verified slug", () => {
    expect(
      judgeResourceReadCaller(
        { isMaster: false, orgClerkId: "org_2abc", orgSlug: "acme" },
        DOOR,
      ),
    ).toEqual({ ok: true, via: "org-bound" });
  });
});

describe("judgeResourceReadCaller — block poles", () => {
  it("refuses an absent caller (undefined, null) as credential-invalid", () => {
    expectRefusal(judgeResourceReadCaller(undefined, DOOR), "credential-invalid");
    expectRefusal(judgeResourceReadCaller(null, DOOR), "credential-invalid");
  });

  it("refuses a non-master caller carrying nothing as bearer-not-tenant-scoped", () => {
    expectRefusal(judgeResourceReadCaller({ isMaster: false }, DOOR), "bearer-not-tenant-scoped");
  });

  it("refuses a slug without a permanent org ID as bearer-not-tenant-scoped (a slug is a label)", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, orgSlug: "acme" }, DOOR),
      "bearer-not-tenant-scoped",
    );
  });

  it("refuses a permanent org ID whose slug did not resolve as verified-org-unresolved", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, orgClerkId: "org_2abc" }, DOOR),
      "verified-org-unresolved",
    );
  });

  it("refuses a master-bearer flag on a non-master context as credential-invalid", () => {
    expectRefusal(
      judgeResourceReadCaller(
        { isMaster: false, viaMasterBearer: true, orgClerkId: "org_2abc", orgSlug: "acme" },
        DOOR,
      ),
      "credential-invalid",
    );
  });

  it("refuses an empty-string orgClerkId as credential-invalid, never as 'absent'", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, orgClerkId: "", orgSlug: "acme" }, DOOR),
      "credential-invalid",
    );
  });

  it("refuses an empty-string orgSlug as credential-invalid", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, orgClerkId: "org_2abc", orgSlug: "" }, DOOR),
      "credential-invalid",
    );
  });

  it("refuses a non-boolean clerkSession as credential-invalid, even on a master", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, clerkSession: "true" }, DOOR),
      "credential-invalid",
    );
    expectRefusal(
      judgeResourceReadCaller({ isMaster: true, clerkSession: 1 }, DOOR),
      "credential-invalid",
    );
  });

  it("refuses an empty door as credential-invalid, even for the master", () => {
    expectRefusal(judgeResourceReadCaller({ isMaster: true }, ""), "credential-invalid", "");
  });

  it("clerkSession false is not a session: falls through to the org-bound rules", () => {
    expectRefusal(
      judgeResourceReadCaller({ isMaster: false, clerkSession: false }, DOOR),
      "bearer-not-tenant-scoped",
    );
  });

  it("is pure: the caller object is not mutated", () => {
    const caller = Object.freeze({ isMaster: false, orgClerkId: "org_2abc" });
    expectRefusal(judgeResourceReadCaller(caller, DOOR), "verified-org-unresolved");
  });
});
