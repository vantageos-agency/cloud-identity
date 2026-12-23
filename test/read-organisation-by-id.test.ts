import { describe, expect, it } from "vitest";
import { readOrganisationById } from "../src/index.js";

const row = (active: boolean) => ({ id: "org_a1", label: "acme", active, scopes: [] });
const read = (orgById: unknown, ...ids: unknown[]) =>
  readOrganisationById((ids.length === 0 ? "org_a1" : ids[0]) as string, { orgById } as never);

describe("readOrganisationById", () => {
  it("found and active", async () => {
    expect(await read(() => row(true))).toEqual({ kind: "active", orgId: "org_a1", label: "acme" });
  });

  it("found and inactive", async () => {
    expect(await read(() => row(false))).toEqual({ kind: "inactive", orgId: "org_a1", label: "acme" });
  });

  it("unknown", async () => {
    expect(await read(() => null)).toEqual({ kind: "unknown" });
  });

  it("unreadable is never unknown", async () => {
    expect(await read(undefined)).toEqual({ kind: "unreadable", reason: "lookup-failed" });
    expect(
      await read(() => {
        throw new Error("two rows");
      }),
    ).toEqual({ kind: "unreadable", reason: "lookup-failed" });
    expect(await read(() => ({ ...row(true), id: "org_b1" }))).toEqual({
      kind: "unreadable",
      reason: "record-invalid",
    });
    expect(await read(() => ({ id: "org_a1" }))).toEqual({ kind: "unreadable", reason: "record-invalid" });
    for (const id of ["", undefined, null]) {
      expect(await read(() => row(true), id)).toEqual({ kind: "unreadable", reason: "no-id" });
    }
  });
});
