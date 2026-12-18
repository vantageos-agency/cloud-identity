import { generateKeyPairSync } from "node:crypto";
import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../src/crypto.js";
import { IdentityRefusalError } from "../src/identity-refusal.js";
import { createMachineIdentityIssuer } from "../src/machine-identity.js";
import {
  MACHINE_IDENTITY_CLAIMS,
  MACHINE_PRINCIPAL,
  machineCallerFromIdentity,
  resolveMachineCallerFromAuth,
} from "../src/machine-identity-claims.js";
import type { StoredBearerRow } from "../src/presented-bearer.js";

/**
 * The Convex side of the identity route: the machine caller's tenant, agent
 * and scopes are read from `ctx.auth.getUserIdentity()` (the claims Convex
 * verified through `customJwt`), never from a function argument.
 *
 * The identities below are shaped like Convex's `UserIdentity` (issuer,
 * subject, tokenIdentifier, custom claims as top-level fields). No real
 * deployment has issued one yet; the mapping from JWT to `UserIdentity` is
 * simulated in the round-trip test.
 */

const DOOR = "engine:world.step";
const ISSUER = "https://consumer.example/machine";
const ORG = "org_ALPHA1";
const NOW_MS = 1_700_000_000_000;
const NOW_S = NOW_MS / 1000;

function machineIdentity(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    tokenIdentifier: `${ISSUER}|machine:${ORG}:agent_7`,
    subject: `machine:${ORG}:agent_7`,
    issuer: ISSUER,
    [MACHINE_IDENTITY_CLAIMS.principal]: MACHINE_PRINCIPAL,
    [MACHINE_IDENTITY_CLAIMS.tenant]: ORG,
    [MACHINE_IDENTITY_CLAIMS.agent]: "agent_7",
    [MACHINE_IDENTITY_CLAIMS.scope]: "project/alpha orchestrator/agent_7",
    [MACHINE_IDENTITY_CLAIMS.expiresAt]: NOW_S + 300,
    ...over,
  };
}

const OPTS = { issuer: ISSUER, door: DOOR, now: () => NOW_MS };

function reasonOf(r: ReturnType<typeof machineCallerFromIdentity>) {
  if (r.ok) throw new Error("expected a refusal");
  return r.refusal;
}

describe("machineCallerFromIdentity: a valid machine identity", () => {
  it("resolves tenant, agent and scopes from the identity's claims", () => {
    expect(machineCallerFromIdentity(machineIdentity(), OPTS)).toEqual({
      ok: true,
      tenantId: ORG,
      agent: { present: true, agentId: "agent_7" },
      scopes: ["project/alpha", "orchestrator/agent_7"],
    });
  });

  it("an identity with no agent claim resolves with the agent as an explicit absence", () => {
    const id = machineIdentity({ [MACHINE_IDENTITY_CLAIMS.scope]: "" });
    delete id[MACHINE_IDENTITY_CLAIMS.agent];
    expect(machineCallerFromIdentity(id, OPTS)).toEqual({
      ok: true,
      tenantId: ORG,
      agent: { present: false, code: "AGENT_ABSENT", reason: "organization-wide-token" },
      scopes: [],
    });
  });
});

describe("machineCallerFromIdentity: each refusal is typed", () => {
  it("no identity: CREDENTIAL_REFUSED machine-identity-absent", () => {
    for (const id of [null, undefined]) {
      expect(reasonOf(machineCallerFromIdentity(id, OPTS))).toEqual({
        code: "CREDENTIAL_REFUSED",
        reason: "machine-identity-absent",
        door: DOOR,
        detail: "No machine identity is attached to this request.",
      });
    }
  });

  it("a human identity (a Clerk session, no machine marker): RBAC_DENIED machine-identity-not-machine", () => {
    const clerkHuman = {
      tokenIdentifier: "https://clerk.example|user_2abc",
      subject: "user_2abc",
      issuer: "https://clerk.example",
      email: "ada@example.com",
      org_id: ORG,
    };
    expect(reasonOf(machineCallerFromIdentity(clerkHuman, OPTS))).toMatchObject({
      code: "RBAC_DENIED",
      reason: "machine-identity-not-machine",
      door: DOOR,
    });
    const sameIssuerHuman = machineIdentity({ [MACHINE_IDENTITY_CLAIMS.principal]: "person" });
    expect(reasonOf(machineCallerFromIdentity(sameIssuerHuman, OPTS)).reason).toBe("machine-identity-not-machine");
  });

  it("wrong issuer: CREDENTIAL_REFUSED machine-identity-issuer-mismatch, without naming either issuer", () => {
    const r = reasonOf(machineCallerFromIdentity(machineIdentity({ issuer: "https://evil.example" }), OPTS));
    expect(r).toMatchObject({ code: "CREDENTIAL_REFUSED", reason: "machine-identity-issuer-mismatch", door: DOOR });
    expect(r.detail).not.toContain("evil.example");
    expect(r.detail).not.toContain(ISSUER);
  });

  it("expired: CREDENTIAL_REFUSED machine-identity-expired (exp equal to now is expired)", () => {
    for (const exp of [NOW_S, NOW_S - 1]) {
      expect(
        reasonOf(machineCallerFromIdentity(machineIdentity({ [MACHINE_IDENTITY_CLAIMS.expiresAt]: exp }), OPTS)),
      ).toMatchObject({ code: "CREDENTIAL_REFUSED", reason: "machine-identity-expired" });
    }
  });

  it("missing or malformed claims: CREDENTIAL_REFUSED machine-identity-claims-invalid, never echoing a value", () => {
    const bad: Array<Record<string, unknown>> = [
      { [MACHINE_IDENTITY_CLAIMS.tenant]: undefined },
      { [MACHINE_IDENTITY_CLAIMS.tenant]: "" },
      { [MACHINE_IDENTITY_CLAIMS.tenant]: 42 },
      { [MACHINE_IDENTITY_CLAIMS.agent]: "" },
      { [MACHINE_IDENTITY_CLAIMS.agent]: null },
      { [MACHINE_IDENTITY_CLAIMS.agent]: ["agent_7"] },
      { [MACHINE_IDENTITY_CLAIMS.scope]: undefined },
      { [MACHINE_IDENTITY_CLAIMS.scope]: ["project/alpha"] },
      { [MACHINE_IDENTITY_CLAIMS.scope]: "project/alpha  double" },
      { [MACHINE_IDENTITY_CLAIMS.scope]: " leading" },
      { [MACHINE_IDENTITY_CLAIMS.scope]: "tab\tsep" },
      { [MACHINE_IDENTITY_CLAIMS.expiresAt]: undefined },
      { [MACHINE_IDENTITY_CLAIMS.expiresAt]: "9999999999" },
      { [MACHINE_IDENTITY_CLAIMS.expiresAt]: Number.NaN },
      { [MACHINE_IDENTITY_CLAIMS.expiresAt]: 1.5e9 + 0.5 },
      { issuer: undefined },
    ];
    for (const over of bad) {
      const id = machineIdentity(over);
      for (const [k, v] of Object.entries(over)) if (v === undefined) delete id[k];
      const r = reasonOf(machineCallerFromIdentity(id, OPTS));
      expect(r.reason, JSON.stringify(over)).toMatch(/^machine-identity-(claims-invalid|issuer-mismatch)$/);
      expect(r.code).toBe("CREDENTIAL_REFUSED");
      expect(r.detail).not.toContain("agent_7");
      expect(r.detail).not.toContain(ORG);
    }
    // The issuer is checked before the claims: an absent issuer is a mismatch, every other case claims-invalid.
    const noIssuer = machineIdentity();
    delete noIssuer.issuer;
    expect(reasonOf(machineCallerFromIdentity(noIssuer, OPTS)).reason).toBe("machine-identity-issuer-mismatch");
    expect(
      reasonOf(machineCallerFromIdentity(machineIdentity({ [MACHINE_IDENTITY_CLAIMS.tenant]: "" }), OPTS)).reason,
    ).toBe("machine-identity-claims-invalid");
  });

  it("a non-object identity is claims-invalid, not a crash", () => {
    for (const id of ["a string", 42, true]) {
      expect(reasonOf(machineCallerFromIdentity(id, OPTS)).reason).toBe("machine-identity-claims-invalid");
    }
  });

  it("an empty expected issuer or door is a programming error (TypeError), not a refusal", () => {
    expect(() => machineCallerFromIdentity(machineIdentity(), { ...OPTS, issuer: "" })).toThrow(TypeError);
    expect(() => machineCallerFromIdentity(machineIdentity(), { ...OPTS, door: "" })).toThrow(TypeError);
  });
});

describe("resolveMachineCallerFromAuth: a consumer reading scope from ctx.auth", () => {
  // A consumer's Convex query, written as a consumer would write it: no
  // credential, no digest, no tenant in its arguments.
  async function listMyNamespaces(ctx: { auth: { getUserIdentity(): Promise<unknown> } }, _args: { limit: number }) {
    const caller = await resolveMachineCallerFromAuth(ctx.auth, { issuer: ISSUER, door: "memories:listMine", now: () => NOW_MS });
    if (!caller.ok) throw new IdentityRefusalError(caller.refusal);
    return { tenantId: caller.tenantId, scopes: caller.scopes };
  }

  it("serves the scope the identity carries", async () => {
    const getUserIdentity = vi.fn(async () => machineIdentity());
    await expect(listMyNamespaces({ auth: { getUserIdentity } }, { limit: 10 })).resolves.toEqual({
      tenantId: ORG,
      scopes: ["project/alpha", "orchestrator/agent_7"],
    });
    expect(getUserIdentity).toHaveBeenCalledTimes(1);
  });

  it("an anonymous call is refused with the typed refusal carried by the thrown error", async () => {
    const err = await listMyNamespaces({ auth: { getUserIdentity: async () => null } }, { limit: 10 }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(IdentityRefusalError);
    expect((err as IdentityRefusalError).refusal).toMatchObject({
      code: "CREDENTIAL_REFUSED",
      reason: "machine-identity-absent",
      door: "memories:listMine",
    });
  });

  it("getUserIdentity throwing (an HTTP action with no identity) is machine-identity-absent, without echoing the error", async () => {
    const r = await resolveMachineCallerFromAuth(
      {
        getUserIdentity: async () => {
          throw new Error("Unauthenticated: token eyJsecret");
        },
      },
      OPTS,
    );
    if (r.ok) throw new Error("expected a refusal");
    expect(r.refusal.reason).toBe("machine-identity-absent");
    expect(JSON.stringify(r.refusal)).not.toContain("eyJsecret");
  });

  it("round trip: an identity minted by the exchange, verified as Convex would, resolves to the credential's scope", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const issuer = createMachineIdentityIssuer({
      issuer: ISSUER,
      audience: "consumer-convex",
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      keyId: "k1",
      now: () => NOW_MS,
    });
    const secretHash = await sha256Hex("vpmc_round_trip");
    const row: StoredBearerRow = { tenantId: ORG, secretHash, agentId: "agent_7", scopes: ["project/alpha"] };
    const minted = await issuer.exchange("Bearer vpmc_round_trip", {
      door: "http:/machine/token",
      lookupBySecretHash: async (d) => (d === secretHash ? row : null),
    });
    if (!minted.ok) throw new Error("exchange refused");

    // Simulated Convex customJwt: verify against the published JWKS with the
    // provider's issuer and applicationID, then expose iss/sub and the custom
    // claims as a UserIdentity.
    const provider = issuer.convexAuthProvider("https://consumer.example/jwks");
    const { payload } = await jwtVerify(minted.accessToken, createLocalJWKSet(await issuer.publicJwks()), {
      issuer: provider.issuer,
      audience: provider.applicationID,
      algorithms: [provider.algorithm],
      currentDate: new Date(NOW_MS),
    });
    const { iss, sub, aud: _aud, iat: _iat, exp: _exp, ...custom } = payload;
    const identity = { issuer: iss, subject: sub, tokenIdentifier: `${iss}|${sub}`, ...custom };

    const resolved = await resolveMachineCallerFromAuth({ getUserIdentity: async () => identity }, OPTS);
    expect(resolved).toEqual({
      ok: true,
      tenantId: ORG,
      agent: { present: true, agentId: "agent_7" },
      scopes: ["project/alpha"],
    });
  });
});
