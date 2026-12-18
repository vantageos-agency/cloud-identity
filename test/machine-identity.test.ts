import { generateKeyPairSync } from "node:crypto";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../src/crypto.js";
import type { IdentityRefusal } from "../src/identity-refusal.js";
import {
  createMachineIdentityIssuer,
  DEFAULT_MACHINE_IDENTITY_TTL_SECONDS,
  MachineIdentityConfigError,
  type MachineIdentityExchangeResult,
  type MachineIdentityIssuerConfig,
  MAX_MACHINE_IDENTITY_TTL_SECONDS,
} from "../src/machine-identity.js";
import { MACHINE_IDENTITY_CLAIMS } from "../src/machine-identity-claims.js";
import type { StoredBearerRow } from "../src/presented-bearer.js";

/**
 * The exchange: a machine credential presented ONCE in an Authorization header
 * at the consumer's token endpoint becomes a short-lived RS256 identity that
 * Convex verifies through `customJwt`, so the credential (raw or digest) never
 * travels as a Convex function argument.
 *
 * The credential decision is `validatePresentedBearer`'s, unchanged; the rows
 * below are the same `StoredBearerRow` shapes `test/machine-caller.test.ts`
 * pins. No machine identity JWT has been issued by a real deployment yet, so
 * every pass pole here is synthetic.
 */

const DOOR = "http:/machine/token";
const ORG = "org_ALPHA1";
const OTHER_ORG = "org_BETA2";
const NOW_MS = 1_700_000_000_000;
const NOW_S = NOW_MS / 1000;
const ISSUER = "https://consumer.example/machine";
const AUDIENCE = "consumer-convex";
const KEY_ID = "machine-key-1";

function rsaPem(): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return privateKey.export({ type: "pkcs8", format: "pem" }).toString();
}
const PEM = rsaPem();

function config(over: Partial<MachineIdentityIssuerConfig> = {}): MachineIdentityIssuerConfig {
  return {
    issuer: ISSUER,
    audience: AUDIENCE,
    privateKeyPem: PEM,
    keyId: KEY_ID,
    now: () => NOW_MS,
    ...over,
  };
}

async function table(credential: string, row: Partial<StoredBearerRow> | null) {
  const secretHash = await sha256Hex(credential);
  const rows = new Map<string, unknown>();
  if (row !== null) rows.set(secretHash, { tenantId: ORG, secretHash, ...row });
  const lookupBySecretHash = vi.fn(async (d: string) => (rows.get(d) ?? null) as StoredBearerRow | null);
  return { secretHash, lookupBySecretHash };
}

function refusalOf(r: MachineIdentityExchangeResult): IdentityRefusal {
  if (r.ok) throw new Error("expected a refusal");
  return r.refusal;
}

describe("createMachineIdentityIssuer: configuration", () => {
  it("defaults the lifetime to DEFAULT_MACHINE_IDENTITY_TTL_SECONDS and caps it at MAX_MACHINE_IDENTITY_TTL_SECONDS", () => {
    expect(DEFAULT_MACHINE_IDENTITY_TTL_SECONDS).toBe(300);
    expect(MAX_MACHINE_IDENTITY_TTL_SECONDS).toBe(900);
    expect(() => createMachineIdentityIssuer(config({ ttlSeconds: 900 }))).not.toThrow();
    for (const [ttl, reason] of [
      [901, "ttl-above-maximum"],
      [86_400, "ttl-above-maximum"],
      [0, "ttl-invalid"],
      [-5, "ttl-invalid"],
      [1.5, "ttl-invalid"],
    ] as const) {
      try {
        createMachineIdentityIssuer(config({ ttlSeconds: ttl }));
        throw new Error(`ttl ${ttl} was accepted`);
      } catch (e) {
        expect(e).toBeInstanceOf(MachineIdentityConfigError);
        expect((e as MachineIdentityConfigError).reason).toBe(reason);
      }
    }
  });

  it("refuses a missing issuer, audience, key or key id at construction; nothing is defaulted", () => {
    const cases: Array<[Partial<MachineIdentityIssuerConfig>, string]> = [
      [{ issuer: "" }, "issuer-missing"],
      [{ audience: " " }, "audience-missing"],
      [{ privateKeyPem: "" }, "key-missing"],
      [{ keyId: "" }, "key-id-missing"],
    ];
    for (const [over, reason] of cases) {
      try {
        createMachineIdentityIssuer(config(over));
        throw new Error(`${reason} was accepted`);
      } catch (e) {
        expect(e).toBeInstanceOf(MachineIdentityConfigError);
        expect((e as MachineIdentityConfigError).reason).toBe(reason);
      }
    }
  });

  it("an unusable private key throws a config error that does not echo the key material", async () => {
    const bogus = "-----BEGIN PRIVATE KEY-----\nTk9UQUtFWQ==\n-----END PRIVATE KEY-----";
    const issuer = createMachineIdentityIssuer(config({ privateKeyPem: bogus }));
    const { lookupBySecretHash } = await table("vpmc_ok", { agentId: "agent_7" });
    const err = await issuer
      .exchange("Bearer vpmc_ok", { door: DOOR, lookupBySecretHash, now: () => NOW_MS })
      .then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(MachineIdentityConfigError);
    expect((err as MachineIdentityConfigError).reason).toBe("key-invalid");
    expect(String((err as Error).message)).not.toContain("Tk9UQUtFWQ");
    expect(String((err as Error).message)).not.toContain("vpmc_ok");
  });
});

describe("exchange: a valid machine credential yields a short-lived identity", () => {
  it("signs an RS256 JWT whose claims carry tenant, agent and scopes and which verifies against the published JWKS", async () => {
    const issuer = createMachineIdentityIssuer(config({ ttlSeconds: 120 }));
    const { lookupBySecretHash } = await table("vpmc_valid", {
      agentId: "agent_7",
      scopes: ["project/alpha", "orchestrator/agent_7"],
    });
    const result = await issuer.exchange("Bearer vpmc_valid", { door: DOOR, lookupBySecretHash, now: () => NOW_MS });
    if (!result.ok) throw new Error(`refused: ${result.refusal.reason}`);
    expect(result).toMatchObject({
      ok: true,
      tokenType: "Bearer",
      expiresIn: 120,
      tenantId: ORG,
      agent: { present: true, agentId: "agent_7" },
      scopes: ["project/alpha", "orchestrator/agent_7"],
    });
    expect(lookupBySecretHash).toHaveBeenCalledTimes(1);

    const jwks = createLocalJWKSet(await issuer.publicJwks());
    const { payload, protectedHeader } = await jwtVerify(result.accessToken, jwks, {
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithms: ["RS256"],
      currentDate: new Date(NOW_MS),
    });
    expect(protectedHeader).toMatchObject({ alg: "RS256", kid: KEY_ID });
    expect(payload.iat).toBe(NOW_S);
    expect(payload.exp).toBe(NOW_S + 120);
    expect(payload.sub).toBe(`machine:${ORG}:agent_7`);
    expect(payload[MACHINE_IDENTITY_CLAIMS.principal]).toBe("machine");
    expect(payload[MACHINE_IDENTITY_CLAIMS.tenant]).toBe(ORG);
    expect(payload[MACHINE_IDENTITY_CLAIMS.agent]).toBe("agent_7");
    expect(payload[MACHINE_IDENTITY_CLAIMS.scope]).toBe("project/alpha orchestrator/agent_7");
    expect(payload[MACHINE_IDENTITY_CLAIMS.expiresAt]).toBe(NOW_S + 120);
  });

  it("the token carries no credential and no digest", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const { secretHash, lookupBySecretHash } = await table("vpmc_secret_material", { agentId: "agent_7" });
    const result = await issuer.exchange("Bearer vpmc_secret_material", { door: DOOR, lookupBySecretHash });
    if (!result.ok) throw new Error("refused");
    const [, body] = result.accessToken.split(".");
    const decoded = Buffer.from(body, "base64url").toString("utf-8");
    expect(decoded).not.toContain("vpmc_secret_material");
    expect(decoded).not.toContain(secretHash);
    expect(JSON.stringify(result)).not.toContain(secretHash);
  });

  it("uses the default lifetime when none is configured", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const { lookupBySecretHash } = await table("vpmc_valid", { agentId: "agent_7" });
    const result = await issuer.exchange("Bearer vpmc_valid", { door: DOOR, lookupBySecretHash });
    if (!result.ok) throw new Error("refused");
    expect(result.expiresIn).toBe(DEFAULT_MACHINE_IDENTITY_TTL_SECONDS);
    const { payload } = await jwtVerify(result.accessToken, createLocalJWKSet(await issuer.publicJwks()), {
      currentDate: new Date(NOW_MS),
    });
    expect((payload.exp as number) - (payload.iat as number)).toBe(DEFAULT_MACHINE_IDENTITY_TTL_SECONDS);
  });

  it("an organisation-wide credential yields no agent claim and the agent as an explicit absence", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const { lookupBySecretHash } = await table("vpmc_orgwide", {});
    const result = await issuer.exchange("Bearer vpmc_orgwide", { door: DOOR, lookupBySecretHash });
    if (!result.ok) throw new Error("refused");
    expect(result.agent).toEqual({ present: false, code: "AGENT_ABSENT", reason: "organization-wide-token" });
    expect(result.scopes).toEqual([]);
    const { payload } = await jwtVerify(result.accessToken, createLocalJWKSet(await issuer.publicJwks()), {
      currentDate: new Date(NOW_MS),
    });
    expect(MACHINE_IDENTITY_CLAIMS.agent in payload).toBe(false);
    expect(payload[MACHINE_IDENTITY_CLAIMS.scope]).toBe("");
    expect(payload.sub).toBe(`machine:${ORG}:*`);
  });

  it("the published JWKS carries the public key only", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const { keys } = await issuer.publicJwks();
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ kty: "RSA", alg: "RS256", use: "sig", kid: KEY_ID });
    for (const priv of ["d", "p", "q", "dp", "dq", "qi"]) expect(keys[0]).not.toHaveProperty(priv);
  });

  it("a token signed by another key does not verify against the published JWKS", async () => {
    const a = createMachineIdentityIssuer(config());
    const b = createMachineIdentityIssuer(config({ privateKeyPem: rsaPem() }));
    const { lookupBySecretHash } = await table("vpmc_valid", { agentId: "agent_7" });
    const fromB = await b.exchange("Bearer vpmc_valid", { door: DOOR, lookupBySecretHash });
    if (!fromB.ok) throw new Error("refused");
    expect(decodeProtectedHeader(fromB.accessToken).kid).toBe(KEY_ID);
    await expect(
      jwtVerify(fromB.accessToken, createLocalJWKSet(await a.publicJwks()), { currentDate: new Date(NOW_MS) }),
    ).rejects.toThrow();
  });
});

describe("exchange: refusals are typed, fail closed and carry no credential", () => {
  it("revoked, expired, inactive, foreign-tenant, malformed-row, unknown and wrong-stored-digest credentials get ONE identical refusal", async () => {
    const credential = "vpmc_probe";
    const digest = await sha256Hex(credential);
    const rows: Record<string, unknown> = {
      unknown: null,
      revoked: { tenantId: ORG, secretHash: digest, revoked: true },
      expired: { tenantId: ORG, secretHash: digest, expiresAt: NOW_MS },
      inactive: { tenantId: ORG, secretHash: digest, active: false },
      foreignTenant: { tenantId: OTHER_ORG, secretHash: digest },
      malformed: { tenantId: "", secretHash: digest },
      wrongDigest: { tenantId: ORG, secretHash: "0".repeat(64) },
    };
    const issuer = createMachineIdentityIssuer(config());
    const refusals: IdentityRefusal[] = [];
    for (const row of Object.values(rows)) {
      const lookupBySecretHash = vi.fn(async () => row as StoredBearerRow | null);
      const result = await issuer.exchange(`Bearer ${credential}`, {
        door: DOOR,
        lookupBySecretHash,
        now: () => NOW_MS,
        expectedTenantId: ORG,
      });
      refusals.push(refusalOf(result));
    }
    const first = refusals[0];
    expect(first).toEqual({
      code: "CREDENTIAL_REFUSED",
      reason: "credential-invalid",
      door: DOOR,
      detail: "The machine credential is not valid.",
    });
    for (const r of refusals) expect(r).toEqual(first);
    for (const r of refusals) {
      const text = JSON.stringify(r);
      expect(text).not.toContain(credential);
      expect(text).not.toContain(digest);
      expect(text).not.toContain(OTHER_ORG);
    }
  });

  it("a row whose scopes cannot be carried faithfully in the identity is refused with the same refusal, never signed", async () => {
    const issuer = createMachineIdentityIssuer(config());
    for (const scopes of [["project/a b"], [""], ["ok", "tab\there"]]) {
      const { lookupBySecretHash } = await table("vpmc_scopes", { agentId: "agent_7", scopes });
      const result = await issuer.exchange("Bearer vpmc_scopes", { door: DOOR, lookupBySecretHash });
      expect(refusalOf(result)).toEqual({
        code: "CREDENTIAL_REFUSED",
        reason: "credential-invalid",
        door: DOOR,
        detail: "The machine credential is not valid.",
      });
    }
  });

  it("no Authorization header: CREDENTIAL_REFUSED bearer-missing, without a lookup", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const lookupBySecretHash = vi.fn(async () => null);
    for (const header of [undefined, null, ""]) {
      const r = refusalOf(await issuer.exchange(header, { door: DOOR, lookupBySecretHash }));
      expect(r).toMatchObject({ code: "CREDENTIAL_REFUSED", reason: "bearer-missing", door: DOOR });
    }
    expect(lookupBySecretHash).not.toHaveBeenCalled();
  });

  it("a header that is not `Bearer <token>`: CREDENTIAL_REFUSED bearer-malformed, without a lookup and without echoing it", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const lookupBySecretHash = vi.fn(async () => null);
    for (const header of ["Basic dnBtY19zZWNyZXQ=", "Bearer   ", "vpmc_bare_secret"]) {
      const r = refusalOf(await issuer.exchange(header, { door: DOOR, lookupBySecretHash }));
      expect(r).toMatchObject({ code: "CREDENTIAL_REFUSED", reason: "bearer-malformed", door: DOOR });
      expect(JSON.stringify(r)).not.toContain("vpmc_bare_secret");
      expect(JSON.stringify(r)).not.toContain("dnBtY19zZWNyZXQ");
    }
    expect(lookupBySecretHash).not.toHaveBeenCalled();
  });

  it("a lookup that throws is RBAC_DENIED principal-lookup-failed, never a token", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const lookupBySecretHash = vi.fn(async () => {
      throw new Error("db down: vpmc_valid");
    });
    const r = refusalOf(await issuer.exchange("Bearer vpmc_valid", { door: DOOR, lookupBySecretHash }));
    expect(r).toMatchObject({ code: "RBAC_DENIED", reason: "principal-lookup-failed", door: DOOR });
    expect(JSON.stringify(r)).not.toContain("vpmc_valid");
  });

  it("the internal reason still reaches onRefusal for the consumer's own log, as a reason word only", async () => {
    const issuer = createMachineIdentityIssuer(config());
    const { lookupBySecretHash } = await table("vpmc_revoked", { revoked: true });
    const onRefusal = vi.fn();
    await issuer.exchange("Bearer vpmc_revoked", { door: DOOR, lookupBySecretHash, onRefusal });
    expect(onRefusal).toHaveBeenCalledWith("revoked-token");
  });

  it("a missing lookup is a programming error (TypeError), not a credential refusal", async () => {
    const issuer = createMachineIdentityIssuer(config());
    await expect(
      issuer.exchange("Bearer x", { door: DOOR } as unknown as Parameters<typeof issuer.exchange>[1]),
    ).rejects.toBeInstanceOf(TypeError);
  });
});

describe("convexAuthProvider: the entry a consumer adds to convex/auth.config.ts", () => {
  it("returns a customJwt provider bound to the issuer, audience and the JWKS URL", () => {
    const issuer = createMachineIdentityIssuer(config());
    expect(issuer.convexAuthProvider("https://consumer.example/.well-known/machine-jwks.json")).toEqual({
      type: "customJwt",
      issuer: ISSUER,
      applicationID: AUDIENCE,
      jwks: "https://consumer.example/.well-known/machine-jwks.json",
      algorithm: "RS256",
    });
  });

  it("refuses a JWKS URL that is not https (plain http only on loopback)", () => {
    const issuer = createMachineIdentityIssuer(config());
    expect(issuer.convexAuthProvider("http://127.0.0.1:3210/jwks").jwks).toBe("http://127.0.0.1:3210/jwks");
    expect(issuer.convexAuthProvider("http://localhost:3210/jwks").jwks).toBe("http://localhost:3210/jwks");
    for (const bad of ["http://consumer.example/jwks", "file:///etc/jwks", "javascript:alert(1)", "not a url", ""]) {
      try {
        issuer.convexAuthProvider(bad);
        throw new Error(`${bad} was accepted`);
      } catch (e) {
        expect(e).toBeInstanceOf(MachineIdentityConfigError);
        expect((e as MachineIdentityConfigError).reason).toBe("jwks-url-invalid");
      }
    }
  });
});
