import { generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createLocalJWKSet, exportJWK, importPKCS8, type JWK, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import {
  checkGoogleDomainClaims,
  createGoogleDomainSession,
  GoogleDomainSessionError,
  type GoogleDomainSessionConfig,
} from "../src/google-domain-session.js";

/**
 * Domain-restricted Google sign-in, moved from the Pujol renamer viewer
 * (vantage-immo apps/immo-uc2-viewer/lib/auth.ts) into the shared package.
 * Every business value (allowed domains, issuer, audience, key) comes from the
 * caller; the package carries no default for any of them.
 *
 * Google's keys are replaced by a local key set so the gate is exercised
 * offline, through the same jwtVerify path the remote key set feeds.
 */

const REPO_ROOT = resolve(__dirname, "..");
const PKG = JSON.parse(readFileSync(resolve(REPO_ROOT, "package.json"), "utf-8"));

function rsaPem(): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return privateKey.export({ type: "pkcs8", format: "pem" }).toString();
}

const SESSION_PEM = rsaPem();
const GOOGLE_PEM = rsaPem();
const GOOGLE_KID = "google-test-kid";
const CLIENT_ID = "client-123.apps.googleusercontent.com";

async function googleKeySet() {
  const key = await importPKCS8(GOOGLE_PEM, "RS256", { extractable: true });
  const jwk = await exportJWK(key);
  const pub: JWK = { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", kid: GOOGLE_KID, use: "sig" };
  return createLocalJWKSet({ keys: [pub] });
}

async function googleIdToken(claims: Record<string, unknown>, opts: { aud?: string; iss?: string } = {}) {
  const key = await importPKCS8(GOOGLE_PEM, "RS256");
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: GOOGLE_KID })
    .setIssuedAt()
    .setIssuer(opts.iss ?? "https://accounts.google.com")
    .setAudience(opts.aud ?? CLIENT_ID)
    .setExpirationTime("10m")
    .sign(key);
}

async function config(over: Partial<GoogleDomainSessionConfig> = {}): Promise<GoogleDomainSessionConfig> {
  return {
    allowedDomains: ["agency.example"],
    googleClientId: CLIENT_ID,
    session: {
      issuer: "https://app.example",
      audience: "app-audience",
      privateKeyPem: SESSION_PEM,
      keyId: "app-key-1",
      maxAgeSeconds: 3600,
    },
    googleKeys: await googleKeySet(),
    ...over,
  };
}

const MEMBER = { email: "anne@agency.example", email_verified: true, hd: "agency.example", name: "Anne" };

describe("google-domain-session: the domain gate, both directions", () => {
  it("accepts a verified account of an allowed Workspace domain", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(await googleIdToken(MEMBER));
    expect(r).toEqual({ ok: true, account: { email: "anne@agency.example", hd: "agency.example", name: "Anne" } });
  });

  it("refuses an account of another Workspace domain", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(
      await googleIdToken({ email: "bob@other.example", email_verified: true, hd: "other.example" }),
    );
    expect(r).toEqual({ ok: false, reason: "domain-not-allowed" });
  });

  it("refuses an account without hd (personal Google account), even with a matching email suffix", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(
      await googleIdToken({ email: "anne@agency.example", email_verified: true }),
    );
    expect(r).toEqual({ ok: false, reason: "hd-missing" });
  });

  it("refuses to be built with an empty allowed-domain list (no permissive default)", async () => {
    const c = await config({ allowedDomains: [] });
    expect(() => createGoogleDomainSession(c)).toThrow(GoogleDomainSessionError);
    try {
      createGoogleDomainSession(c);
    } catch (e) {
      expect((e as GoogleDomainSessionError).reason).toBe("no-allowed-domains");
    }
  });

  it("refuses an unverified email", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(await googleIdToken({ ...MEMBER, email_verified: false }));
    expect(r).toEqual({ ok: false, reason: "email-not-verified" });
  });

  it("refuses an email whose domain differs from hd", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(await googleIdToken({ ...MEMBER, email: "anne@gmail.com" }));
    expect(r).toEqual({ ok: false, reason: "email-domain-mismatch" });
  });

  it("refuses a token issued for another client id", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(await googleIdToken(MEMBER, { aud: "someone-else" }));
    expect(r).toEqual({ ok: false, reason: "id-token-invalid" });
  });

  it("refuses a token not issued by Google", async () => {
    const s = createGoogleDomainSession(await config());
    const r = await s.verifyGoogleSignIn(await googleIdToken(MEMBER, { iss: "https://evil.example" }));
    expect(r).toEqual({ ok: false, reason: "issuer-not-google" });
  });

  it("refuses a token signed by a key Google does not publish", async () => {
    const other = rsaPem();
    const token = await new SignJWT(MEMBER)
      .setProtectedHeader({ alg: "RS256", kid: GOOGLE_KID })
      .setIssuer("https://accounts.google.com")
      .setAudience(CLIENT_ID)
      .setExpirationTime("10m")
      .sign(await importPKCS8(other, "RS256"));
    const s = createGoogleDomainSession(await config());
    expect(await s.verifyGoogleSignIn(token)).toEqual({ ok: false, reason: "id-token-invalid" });
  });

  it("matches domains case-insensitively and accepts any listed domain", async () => {
    const s = createGoogleDomainSession(await config({ allowedDomains: ["first.example", "Agency.Example"] }));
    const r = await s.verifyGoogleSignIn(await googleIdToken({ ...MEMBER, email: "Anne@AGENCY.example" }));
    expect(r.ok).toBe(true);
  });
});

describe("checkGoogleDomainClaims (pure gate)", () => {
  it("refuses an empty allowed list on its own too", () => {
    expect(checkGoogleDomainClaims(MEMBER, [])).toEqual({ ok: false, reason: "no-allowed-domains" });
  });

  it("refuses a missing email", () => {
    expect(checkGoogleDomainClaims({ email_verified: true, hd: "agency.example" }, ["agency.example"])).toEqual({
      ok: false,
      reason: "email-missing",
    });
  });
});

describe("google-domain-session: the app session token", () => {
  it("round-trips: a signed session verifies and carries the caller's extra claims", async () => {
    const s = createGoogleDomainSession(await config());
    const token = await s.signSession(
      { email: "anne@agency.example", hd: "agency.example", name: "Anne" },
      { orgId: "tenant-a" },
    );
    const r = await s.verifySession(token);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.session.email).toBe("anne@agency.example");
      expect(r.session.claims.orgId).toBe("tenant-a");
      expect(r.session.claims.sub).toBe("anne@agency.example");
      expect(r.session.claims.iss).toBe("https://app.example");
    }
  });

  it("refuses a session token signed for another audience", async () => {
    const a = createGoogleDomainSession(await config());
    const b = createGoogleDomainSession(
      await config({ session: { ...(await config()).session, audience: "other-app" } }),
    );
    const token = await b.signSession({ email: "anne@agency.example", hd: "agency.example" });
    const r = await a.verifySession(token);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe("session-invalid");
  });

  it("refuses an absent session token", async () => {
    const s = createGoogleDomainSession(await config());
    expect(await s.verifySession(undefined)).toEqual({ ok: false, reason: "session-missing" });
    expect(await s.verifySession("")).toEqual({ ok: false, reason: "session-missing" });
  });

  it("refuses extra claims that would overwrite a registered or identity claim", async () => {
    const s = createGoogleDomainSession(await config());
    await expect(
      s.signSession({ email: "anne@agency.example", hd: "agency.example" }, { sub: "someone-else" }),
    ).rejects.toThrow(GoogleDomainSessionError);
    await expect(
      s.signSession({ email: "anne@agency.example", hd: "agency.example" }, { email: "x@y.z" }),
    ).rejects.toThrow(GoogleDomainSessionError);
  });

  it("publishes a JWKS whose key verifies the session (what Convex customJwt fetches)", async () => {
    const s = createGoogleDomainSession(await config());
    const jwks = await s.publicJwks();
    expect(jwks.keys).toHaveLength(1);
    const [k] = jwks.keys;
    expect(k.kid).toBe("app-key-1");
    expect(k.alg).toBe("RS256");
    expect(k.use).toBe("sig");
    expect(k).not.toHaveProperty("d");
    const token = await s.signSession({ email: "anne@agency.example", hd: "agency.example" });
    const { jwtVerify } = await import("jose");
    const { protectedHeader } = await jwtVerify(token, createLocalJWKSet(jwks), {
      issuer: "https://app.example",
      audience: "app-audience",
    });
    expect(protectedHeader.kid).toBe("app-key-1");
  });

  it("accepts a key whose newlines arrive escaped (hosting env form)", async () => {
    const escaped = SESSION_PEM.replace(/\n/g, "\\n");
    const base = await config();
    const s = createGoogleDomainSession({ ...base, session: { ...base.session, privateKeyPem: escaped } });
    const token = await s.signSession({ email: "anne@agency.example", hd: "agency.example" });
    expect((await s.verifySession(token)).ok).toBe(true);
  });

  it("refuses to be built without each session value", async () => {
    const base = await config();
    for (const field of ["issuer", "audience", "privateKeyPem", "keyId"] as const) {
      expect(() => createGoogleDomainSession({ ...base, session: { ...base.session, [field]: "" } }), field).toThrow(
        GoogleDomainSessionError,
      );
    }
    expect(() => createGoogleDomainSession({ ...base, googleClientId: "" })).toThrow(GoogleDomainSessionError);
    expect(() => createGoogleDomainSession({ ...base, session: { ...base.session, maxAgeSeconds: 0 } })).toThrow(
      GoogleDomainSessionError,
    );
  });
});

describe("./google-domain-session subpath", () => {
  it("the exports map declares it for import and require", () => {
    expect(PKG.exports["./google-domain-session"]).toEqual({
      import: { types: "./dist/google-domain-session.d.ts", default: "./dist/google-domain-session.js" },
      require: {
        types: "./dist/cjs/google-domain-session.d.ts",
        default: "./dist/cjs/google-domain-session.js",
      },
      default: "./dist/google-domain-session.js",
    });
  });

  it("is not re-exported from the root, so a root import never pulls jose", () => {
    const index = readFileSync(resolve(REPO_ROOT, "src/index.ts"), "utf-8");
    expect(index).not.toMatch(/google-domain-session/);
    expect(existsSync(resolve(REPO_ROOT, "src/google-domain-session.ts"))).toBe(true);
  });
});

describe("declared Node floor", () => {
  // jose is ESM-only: the require entry of this subpath loads it through
  // require(esm), available from Node 20.19 (and 22.12). The declared floor
  // must not promise an older Node that cannot load it.
  it("engines.node is >=20.19", () => {
    const pkg = JSON.parse(readFileSync(resolve(REPO_ROOT, "package.json"), "utf8")) as { engines?: { node?: string } };
    expect(pkg.engines?.node).toBe(">=20.19");
  });
});
