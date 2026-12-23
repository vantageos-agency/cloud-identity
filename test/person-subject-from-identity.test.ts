import { describe, expect, it } from "vitest";
import { resolvePersonSubjectFromIdentity } from "../src/index.js";

const DOOR = "requests:mine";
const none = { serviceAccounts: { serviceAccountsBySubject: () => [] } };

async function resolve(identity: Record<string, unknown> | null, deps: unknown = none) {
  return resolvePersonSubjectFromIdentity(identity, deps as never, { door: DOOR });
}

describe("resolvePersonSubjectFromIdentity", () => {
  it("answers the verified subject, whatever organisation the identity claims", async () => {
    expect(await resolve({ subject: "user_1" })).toEqual({ ok: true, subject: "user_1" });
    expect(await resolve({ subject: "user_1", org_id: "org_a1" })).toEqual({ ok: true, subject: "user_1" });
  });

  it("refuses anonymous", async () => {
    for (const identity of [null, {}, { subject: "" }]) {
      expect(await resolve(identity)).toMatchObject({
        ok: false,
        refusal: { reason: "no-verified-subject", door: DOOR },
      });
    }
  });

  it("refuses a service account", async () => {
    expect(
      await resolve({ subject: "svc" }, { serviceAccounts: { serviceAccountsBySubject: () => [{ id: "a" }] } }),
    ).toMatchObject({ ok: false, refusal: { reason: "principal-not-a-person" } });
  });

  it("refuses when the lookup fails or is missing", async () => {
    for (const deps of [
      {},
      undefined,
      {
        serviceAccounts: {
          serviceAccountsBySubject: () => Promise.reject(new Error("down")),
        },
      },
    ]) {
      expect(await resolve({ subject: "user_1" }, deps ?? {})).toMatchObject({
        ok: false,
        refusal: { reason: "principal-lookup-failed" },
      });
    }
  });
});
