import { generateKeyPairSync } from "node:crypto";
import { decodeJwt } from "jose";
import { describe, expect, it } from "vitest";
import { createGoogleDomainSession } from "../src/google-domain-session.js";
import {
  IdentityRefusalError,
  requireSessionPersonFromIdentity,
  requireSubjectFromIdentity,
  requireTenantFromIdentity,
} from "../src/index.js";
import { requireSessionPersonFromIdentity as fromSubpath } from "../src/tenant-from-identity.js";

const DOOR = "keys:list";
const BASE = { subject: "user_1", org_id: "org_A1" };

function person(identity: Record<string, unknown> | null | undefined) {
  return requireSessionPersonFromIdentity(identity, { door: DOOR });
}

function refusalOf(run: () => unknown) {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(IdentityRefusalError);
    return (error as IdentityRefusalError).refusal;
  }
  throw new Error("expected a refusal");
}

function signIn() {
  const privateKeyPem = generateKeyPairSync("rsa", { modulusLength: 2048 })
    .privateKey.export({ type: "pkcs8", format: "pem" })
    .toString();
  return createGoogleDomainSession({
    allowedDomains: ["agency.example"],
    googleClientId: "client-123.apps.googleusercontent.com",
    session: {
      issuer: "https://app.example",
      audience: "app-audience",
      privateKeyPem,
      keyId: "app-key-1",
      maxAgeSeconds: 3600,
    },
  });
}

const ACCOUNT = { email: "anne@agency.example", hd: "agency.example", name: "Anne" };

/** A really signed session, decoded, with `sub` handed over as `subject` the way a verifying host does. */
async function signedIdentity(): Promise<Record<string, unknown>> {
  const token = await signIn().signSession(ACCOUNT, { org_id: "org_A1" });
  const claims = decodeJwt(token);
  return { ...claims, subject: claims.sub };
}

describe("requireSessionPersonFromIdentity: a session signed by createGoogleDomainSession", () => {
  it("gives the tenant, the subject, the name and a verified email", async () => {
    expect(person(await signedIdentity())).toEqual({
      tenantId: "org_A1",
      subject: "anne@agency.example",
      name: "Anne",
      email: "anne@agency.example",
      emailVerification: "verified",
    });
  });

  it("a session signed before the mark existed gives 'unstated' and the email", async () => {
    const { email_verified: _mark, ...older } = await signedIdentity();
    expect(person(older)).toMatchObject({ email: "anne@agency.example", emailVerification: "unstated" });
  });

  it("signSession writes email_verified: true", async () => {
    const claims = decodeJwt(await signIn().signSession(ACCOUNT));
    expect(claims.email_verified).toBe(true);
  });

  it("email_verified is refused as an extra claim", async () => {
    await expect(signIn().signSession(ACCOUNT, { email_verified: "false" })).rejects.toMatchObject({
      reason: "reserved-claim",
    });
  });
});

describe("requireSessionPersonFromIdentity: refusals are the two readers' own", () => {
  for (const [label, identity] of [
    ["null", null],
    ["undefined", undefined],
    ["no organisation", { subject: "user_1", email: "secret@agency.example", name: "Secret Name" }],
  ] as const) {
    it(`refuses ${label} with no-verified-organisation`, () => {
      const refusal = refusalOf(() => person(identity));
      expect(refusal).toMatchObject({ code: "RBAC_DENIED", reason: "no-verified-organisation", door: DOOR });
      expect(refusal).toEqual(refusalOf(() => requireTenantFromIdentity(identity, { door: DOOR })));
    });
  }

  it("refuses an identity with no subject with no-verified-subject", () => {
    const identity = { org_id: "org_A1", email: "secret@agency.example", name: "Secret Name" };
    const refusal = refusalOf(() => person(identity));
    expect(refusal).toMatchObject({ code: "RBAC_DENIED", reason: "no-verified-subject", door: DOOR });
    expect(refusal).toEqual(refusalOf(() => requireSubjectFromIdentity(identity, { door: DOOR })));
    expect(JSON.stringify(refusal)).not.toMatch(/secret/i);
  });
});

describe("requireSessionPersonFromIdentity: the verification marks", () => {
  const email = "anne@agency.example";

  for (const [label, marks] of [
    ["emailVerified false", { emailVerified: false }],
    ["email_verified false", { email_verified: false }],
    ['emailVerified "true"', { emailVerified: "true" }],
    ['email_verified "true"', { email_verified: "true" }],
    ["emailVerified true, email_verified false", { emailVerified: true, email_verified: false }],
    ["emailVerified false, email_verified true", { emailVerified: false, email_verified: true }],
  ] as const) {
    it(`${label} -> refused, email null`, () => {
      expect(person({ ...BASE, email, ...marks })).toMatchObject({ emailVerification: "refused", email: null });
    });
  }

  for (const [label, marks] of [
    ["emailVerified true", { emailVerified: true }],
    ["email_verified true", { email_verified: true }],
    ["both true", { emailVerified: true, email_verified: true }],
    ["emailVerified null, email_verified true", { emailVerified: null, email_verified: true }],
    ["emailVerified true, email_verified undefined", { emailVerified: true, email_verified: undefined }],
  ] as const) {
    it(`${label} -> verified`, () => {
      expect(person({ ...BASE, email, ...marks })).toMatchObject({ emailVerification: "verified", email });
    });
  }

  for (const [label, marks] of [
    ["no mark", {}],
    ["both null", { emailVerified: null, email_verified: null }],
  ] as const) {
    it(`${label} -> unstated, email returned`, () => {
      expect(person({ ...BASE, email, ...marks })).toMatchObject({ emailVerification: "unstated", email });
    });
  }
});

describe("requireSessionPersonFromIdentity: name and email values", () => {
  it("trims both and keeps their case", () => {
    expect(person({ ...BASE, name: "  Anne Martin ", email: " Anne.Martin@Agency.Example  " })).toMatchObject({
      name: "Anne Martin",
      email: "Anne.Martin@Agency.Example",
    });
  });

  for (const [label, value] of [
    ["absent", undefined],
    ["empty", ""],
    ["blank", "   "],
    ["a number", 42],
    ["an object", { first: "Anne" }],
  ] as const) {
    it(`name ${label} -> null`, () => {
      expect(person({ ...BASE, name: value }).name).toBeNull();
    });
    it(`email ${label} -> null`, () => {
      expect(person({ ...BASE, email: value }).email).toBeNull();
    });
  }

  it("is the same function on the ./tenant-from-identity subpath", () => {
    expect(fromSubpath).toBe(requireSessionPersonFromIdentity);
  });
});
