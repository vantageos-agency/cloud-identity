/** `assertNamespaceRead`: the read counterpart of `assertNamespaceWrite`. */
import { describe, expect, it } from "vitest";
import { assertNamespaceRead, IdentityRefusalError, type OAuthCtx } from "../src/index.js";

const ctx: OAuthCtx = {
  scope: "tenant",
  namespaceReadPrefixes: ["team/finance", ""],
  namespaceWritePrefixes: ["team/legal"],
};

function reason(run: () => void): string {
  try {
    run();
  } catch (e) {
    expect(e).toBeInstanceOf(IdentityRefusalError);
    expect((e as IdentityRefusalError).refusal.door).toBe("recall");
    return (e as IdentityRefusalError).refusal.reason;
  }
  throw new Error("admitted");
}

describe("assertNamespaceRead", () => {
  it("admits a prefix and what sits under it", () => {
    expect(() => assertNamespaceRead(ctx, "team/finance", "recall")).not.toThrow();
    expect(() => assertNamespaceRead(ctx, "team/finance/q3", "recall")).not.toThrow();
  });

  it("never grants from a write prefix, a sibling or an empty prefix", () => {
    for (const ns of ["team/legal", "team/finance-archive", "team", "other"]) {
      expect(reason(() => assertNamespaceRead(ctx, ns, "recall"))).toBe("namespace-read-denied");
    }
  });

  it("refuses an absent namespace and an empty prefix list", () => {
    for (const ns of [undefined, "", null]) {
      expect(reason(() => assertNamespaceRead(ctx, ns as never, "recall"))).toBe("namespace-invalid");
    }
    const none = { ...ctx, namespaceReadPrefixes: [""] };
    expect(reason(() => assertNamespaceRead(none, "team/finance", "recall"))).toBe("no-read-prefixes");
  });

  it("lets the fleet pass, with or without a namespace", () => {
    const fleet: OAuthCtx = { scope: "master", namespaceReadPrefixes: [], namespaceWritePrefixes: [] };
    expect(() => assertNamespaceRead(fleet, undefined, "recall")).not.toThrow();
  });

  it("an absent context is a programming error", () => {
    expect(() => assertNamespaceRead(undefined as never, "team/finance")).toThrow(TypeError);
  });
});
