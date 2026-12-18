import { beforeAll, describe, expect, it } from "vitest";
import {
  PROVIDER_IDS,
  readProviderOrgId,
  resolveProviderConfig,
  verifyMcpAccessToken,
  type McpProviderResourceServerConfig,
  type McpResourceServerConfig,
  type ProviderConfig,
  type ProviderJwk,
  type ProviderJwks,
} from "../src/resource-server.js";
import { resolveTenantFromAccessToken } from "../src/tenant-from-token.js";

/**
 * Provider adapters on the resource-server subpath (0.42.0).
 *
 * Every pass pole below is a LOCALLY MINTED fixture: a key pair generated
 * in-process with WebCrypto, a token shaped like the provider's documented
 * issuer and algorithm. No access token issued by Convex Auth, Auth0,
 * Keycloak, WorkOS, Supabase or Better Auth has been observed; these poles
 * prove the verifier against the documented shape, not against a real
 * provider.
 */

type Alg = "RS256" | "ES256" | "EdDSA";

const AUDIENCE = "https://mcp.tenant-a.example.com/mcp";
const OTHER_AUDIENCE = "https://mcp.tenant-b.example.com/mcp";
const PRM_URL = "https://mcp.tenant-a.example.com/.well-known/oauth-protected-resource";
const NOW = 1_800_000_000_000;
const NOW_S = NOW / 1000;

const b64u = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const b64uJson = (v: unknown) => b64u(new TextEncoder().encode(JSON.stringify(v)));

async function genKeyPair(alg: Alg, modulusLength = 2048): Promise<CryptoKeyPair> {
  if (alg === "RS256") {
    return crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
  }
  if (alg === "ES256") {
    return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
  }
  return (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
}

async function publicJwk(alg: Alg, pair: CryptoKeyPair, kid: string): Promise<ProviderJwk> {
  const j = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, string>;
  if (alg === "RS256") return { kty: "RSA", kid, n: j.n, e: j.e, alg: "RS256", use: "sig" };
  if (alg === "ES256") return { kty: "EC", kid, crv: "P-256", x: j.x, y: j.y, use: "sig" };
  return { kty: "OKP", kid, crv: "Ed25519", x: j.x, use: "sig" };
}

async function signBytes(alg: Alg, key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const buf = data as unknown as BufferSource;
  if (alg === "RS256") {
    return new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, buf));
  }
  if (alg === "ES256") {
    return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, buf));
  }
  return new Uint8Array(await crypto.subtle.sign("Ed25519", key, buf));
}

async function mintWith(
  alg: Alg,
  key: CryptoKey,
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
): Promise<string> {
  const h = b64uJson({ alg, typ: "JWT", ...header });
  const p = b64uJson(claims);
  const sig = await signBytes(alg, key, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${b64u(sig)}`;
}

async function mintHs256(header: Record<string, unknown>, claims: Record<string, unknown>) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode("a-shared-secret-of-thirty-two-bytes!!"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const h = b64uJson({ alg: "HS256", typ: "JWT", ...header });
  const p = b64uJson(claims);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${h}.${p}`)),
  );
  return `${h}.${p}.${b64u(sig)}`;
}

// ---------------------------------------------------------------------------
// The seven providers: config, the issuer it must derive, discovery and JWKS
// URLs, the fixture algorithm, and the org claim (or its documented absence).
// ---------------------------------------------------------------------------

interface ProviderCase {
  id: ProviderConfig["provider"];
  config: ProviderConfig;
  otherTenant: ProviderConfig;
  issuer: string;
  otherIssuer: string;
  discoveryUrl: string;
  jwksUrl: string;
  algorithms: readonly Alg[];
  fixtureAlg: Alg;
  /** A kid-less token, as the provider mints it. */
  omitKid?: boolean;
  extraClaims: Record<string, unknown>;
  /** The org ID `readProviderOrgId` must return, or null when the provider documents none. */
  orgId: string | null;
}

const CASES: ProviderCase[] = [
  {
    id: "clerk",
    config: { provider: "clerk", issuer: "https://tenant-a.clerk.accounts.dev" },
    otherTenant: { provider: "clerk", issuer: "https://tenant-b.clerk.accounts.dev" },
    issuer: "https://tenant-a.clerk.accounts.dev",
    otherIssuer: "https://tenant-b.clerk.accounts.dev",
    discoveryUrl: "https://tenant-a.clerk.accounts.dev/.well-known/openid-configuration",
    jwksUrl: "https://tenant-a.clerk.accounts.dev/.well-known/jwks.json",
    algorithms: ["RS256"],
    fixtureAlg: "RS256",
    extraClaims: { org_id: "org_clerkTenantA", sid: "sess_1" },
    orgId: "org_clerkTenantA",
  },
  {
    id: "convex-auth",
    config: { provider: "convex-auth", issuer: "https://happy-animal-123.convex.site" },
    otherTenant: { provider: "convex-auth", issuer: "https://sad-animal-456.convex.site" },
    issuer: "https://happy-animal-123.convex.site",
    otherIssuer: "https://sad-animal-456.convex.site",
    discoveryUrl: "https://happy-animal-123.convex.site/.well-known/openid-configuration",
    jwksUrl: "https://happy-animal-123.convex.site/.well-known/jwks.json",
    algorithms: ["RS256"],
    fixtureAlg: "RS256",
    omitKid: true,
    extraClaims: {},
    orgId: null,
  },
  {
    id: "auth0",
    config: { provider: "auth0", domain: "tenant-a.us.auth0.com" },
    otherTenant: { provider: "auth0", domain: "tenant-b.us.auth0.com" },
    issuer: "https://tenant-a.us.auth0.com/",
    otherIssuer: "https://tenant-b.us.auth0.com/",
    discoveryUrl: "https://tenant-a.us.auth0.com/.well-known/openid-configuration",
    jwksUrl: "https://tenant-a.us.auth0.com/.well-known/jwks.json",
    algorithms: ["RS256"],
    fixtureAlg: "RS256",
    extraClaims: { org_id: "org_9ybsU1dN2dKfDkBi" },
    orgId: "org_9ybsU1dN2dKfDkBi",
  },
  {
    id: "keycloak",
    config: { provider: "keycloak", baseUrl: "https://sso.example.com", realm: "tenant-a" },
    otherTenant: { provider: "keycloak", baseUrl: "https://sso.example.com", realm: "tenant-b" },
    issuer: "https://sso.example.com/realms/tenant-a",
    otherIssuer: "https://sso.example.com/realms/tenant-b",
    discoveryUrl: "https://sso.example.com/realms/tenant-a/.well-known/openid-configuration",
    jwksUrl: "https://sso.example.com/realms/tenant-a/protocol/openid-connect/certs",
    algorithms: ["RS256", "ES256"],
    fixtureAlg: "ES256",
    // A Keycloak organization claim is alias-keyed and may name several; and a
    // custom org_id mapper is not a documented claim. Neither is read.
    extraClaims: { organization: { "tenant-a": {} }, org_id: "org_customMapper" },
    orgId: null,
  },
  {
    id: "workos",
    config: { provider: "workos", authkitDomain: "tenant-a.authkit.app" },
    otherTenant: { provider: "workos", authkitDomain: "tenant-b.authkit.app" },
    issuer: "https://tenant-a.authkit.app",
    otherIssuer: "https://tenant-b.authkit.app",
    discoveryUrl: "https://tenant-a.authkit.app/.well-known/oauth-authorization-server",
    jwksUrl: "https://tenant-a.authkit.app/oauth2/jwks",
    algorithms: ["RS256"],
    fixtureAlg: "RS256",
    extraClaims: { org_id: "org_01HRDMC6CM357W30QMHMQ96Q0S", sid: "session_01" },
    orgId: "org_01HRDMC6CM357W30QMHMQ96Q0S",
  },
  {
    id: "supabase",
    config: { provider: "supabase", projectUrl: "https://abcdefghijklmnopqrst.supabase.co" },
    otherTenant: { provider: "supabase", projectUrl: "https://tsrqponmlkjihgfedcba.supabase.co" },
    issuer: "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
    otherIssuer: "https://tsrqponmlkjihgfedcba.supabase.co/auth/v1",
    discoveryUrl: "https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/openid-configuration",
    jwksUrl: "https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json",
    algorithms: ["RS256", "ES256"],
    fixtureAlg: "ES256",
    extraClaims: { role: "authenticated", session_id: "s-1" },
    orgId: null,
  },
  {
    id: "better-auth",
    config: { provider: "better-auth", baseUrl: "https://app.tenant-a.example.com" },
    otherTenant: { provider: "better-auth", baseUrl: "https://app.tenant-b.example.com" },
    issuer: "https://app.tenant-a.example.com",
    otherIssuer: "https://app.tenant-b.example.com",
    discoveryUrl: "https://app.tenant-a.example.com/.well-known/openid-configuration",
    jwksUrl: "https://app.tenant-a.example.com/api/auth/jwks",
    algorithms: ["EdDSA", "ES256", "RS256"],
    fixtureAlg: "EdDSA",
    extraClaims: {},
    orgId: null,
  },
];

interface Fixture {
  pair: CryptoKeyPair;
  jwks: ProviderJwks;
  otherPair: CryptoKeyPair;
  otherJwks: ProviderJwks;
}
const FX = new Map<string, Fixture>();

beforeAll(async () => {
  for (const c of CASES) {
    const pair = await genKeyPair(c.fixtureAlg);
    const otherPair = await genKeyPair(c.fixtureAlg);
    FX.set(c.id, {
      pair,
      otherPair,
      jwks: { keys: [await publicJwk(c.fixtureAlg, pair, `${c.id}-k1`)] },
      otherJwks: { keys: [await publicJwk(c.fixtureAlg, otherPair, `${c.id}-k2`)] },
    });
  }
});

function fx(c: ProviderCase): Fixture {
  const f = FX.get(c.id);
  if (!f) throw new Error(`no fixture for ${c.id}`);
  return f;
}

function claimsFor(c: ProviderCase, over: Record<string, unknown> = {}) {
  return {
    iss: c.issuer,
    aud: AUDIENCE,
    sub: `user-${c.id}`,
    exp: NOW_S + 300,
    nbf: NOW_S - 10,
    iat: NOW_S - 10,
    ...c.extraClaims,
    ...over,
  };
}

function headerFor(c: ProviderCase, over: Record<string, unknown> = {}) {
  return c.omitKid ? { ...over } : { kid: `${c.id}-k1`, ...over };
}

async function tokenFor(
  c: ProviderCase,
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
): Promise<string> {
  return mintWith(c.fixtureAlg, fx(c).pair.privateKey, headerFor(c, header), claimsFor(c, claims));
}

function pcfg(
  c: ProviderCase,
  over: Partial<McpProviderResourceServerConfig> = {},
): McpProviderResourceServerConfig {
  return {
    realm: "mcp",
    resourceMetadataUrl: PRM_URL,
    audience: AUDIENCE,
    providerConfig: c.config,
    jwks: fx(c).jwks,
    ...over,
  };
}

function expectTokenInvalid(r: Awaited<ReturnType<typeof verifyMcpAccessToken>>) {
  expect(r.ok).toBe(false);
  if (r.ok) return;
  expect(r.refusal.reason).toBe("token-invalid");
  expect(r.refusal.code).toBe("CREDENTIAL_REFUSED");
  expect(r.refusal.detail).toBe("The access token was refused.");
  expect(r.status).toBe(401);
  expect("headers" in r && r.headers["WWW-Authenticate"]).toContain('error="invalid_token"');
}

// ---------------------------------------------------------------------------
// Derivation: each adapter is data plus a pure function.
// ---------------------------------------------------------------------------

describe("resolveProviderConfig derives issuer, discovery, JWKS and algorithms", () => {
  it("names exactly the seven providers", () => {
    expect([...PROVIDER_IDS].sort()).toEqual(CASES.map((c) => c.id).sort());
  });

  for (const c of CASES) {
    it(`${c.id}: derives the documented URLs and algorithms`, () => {
      const r = resolveProviderConfig(c.config);
      expect(r.provider).toBe(c.id);
      expect(r.issuer).toBe(c.issuer);
      expect(r.discoveryUrl).toBe(c.discoveryUrl);
      expect(r.jwksUrl).toBe(c.jwksUrl);
      expect([...r.algorithms].sort()).toEqual([...c.algorithms].sort());
    });

    it(`${c.id}: never accepts HS256 or none`, () => {
      const r = resolveProviderConfig(c.config);
      expect(r.algorithms).not.toContain("HS256");
      expect(r.algorithms).not.toContain("none");
    });
  }

  it("refuses an unknown provider id", () => {
    expect(() => resolveProviderConfig({ provider: "okta", issuer: "https://x" } as never)).toThrow(
      /unknown provider/,
    );
  });

  it("refuses a missing setting", () => {
    expect(() => resolveProviderConfig({ provider: "auth0" } as never)).toThrow(/domain/);
    expect(() =>
      resolveProviderConfig({ provider: "keycloak", baseUrl: "https://sso.example.com" } as never),
    ).toThrow(/realm/);
  });

  it("refuses a non-https issuer and a domain carrying a scheme or a path", () => {
    expect(() =>
      resolveProviderConfig({ provider: "clerk", issuer: "http://tenant-a.clerk.accounts.dev" }),
    ).toThrow(/https/);
    expect(() =>
      resolveProviderConfig({ provider: "auth0", domain: "https://tenant-a.us.auth0.com" }),
    ).toThrow(/domain/);
    expect(() =>
      resolveProviderConfig({ provider: "auth0", domain: "tenant-a.us.auth0.com/evil" }),
    ).toThrow(/domain/);
  });

  it("narrows to a configured subset, never widens", () => {
    const r = resolveProviderConfig({
      provider: "better-auth",
      baseUrl: "https://app.tenant-a.example.com",
      algorithms: ["ES256"],
    });
    expect(r.algorithms).toEqual(["ES256"]);
    expect(() =>
      resolveProviderConfig({
        provider: "auth0",
        domain: "tenant-a.us.auth0.com",
        algorithms: ["EdDSA"],
      }),
    ).toThrow(/algorithm/);
    expect(() =>
      resolveProviderConfig({
        provider: "auth0",
        domain: "tenant-a.us.auth0.com",
        algorithms: ["HS256" as never],
      }),
    ).toThrow(/algorithm/);
  });

  it("better-auth honours an explicit issuer and base path", () => {
    const r = resolveProviderConfig({
      provider: "better-auth",
      baseUrl: "https://app.tenant-a.example.com",
      basePath: "/auth",
      issuer: "https://app.tenant-a.example.com/auth",
    });
    expect(r.issuer).toBe("https://app.tenant-a.example.com/auth");
    expect(r.jwksUrl).toBe("https://app.tenant-a.example.com/auth/jwks");
  });
});

// ---------------------------------------------------------------------------
// Pass poles: one locally minted token per provider, same verified shape.
// ---------------------------------------------------------------------------

describe("verifyMcpAccessToken with a provider config: pass poles (locally minted)", () => {
  for (const c of CASES) {
    it(`${c.id} (${c.fixtureAlg}): verifies into the same session shape`, async () => {
      const r = await verifyMcpAccessToken(`Bearer ${await tokenFor(c)}`, pcfg(c), NOW);
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(Object.keys(r).sort()).toEqual(["ok", "session"]);
      expect(Object.keys(r.session).sort()).toEqual(["claims", "sessionId", "userId"]);
      expect(r.session.userId).toBe(`user-${c.id}`);
      expect(r.session.claims.iss).toBe(c.issuer);
      expect(r.session.claims.sub).toBe(`user-${c.id}`);
      expect(readProviderOrgId(c.config, r.session.claims)).toBe(c.orgId);
    });

    it(`${c.id}: a jwks supplier function is accepted`, async () => {
      const r = await verifyMcpAccessToken(
        `Bearer ${await tokenFor(c)}`,
        pcfg(c, { jwks: async () => fx(c).jwks }),
        NOW,
      );
      expect(r.ok).toBe(true);
    });
  }

  it("clerk provider config and the legacy issuer config give the same session", async () => {
    const c = CASES[0] as ProviderCase;
    const token = await tokenFor(c);
    const viaProvider = await verifyMcpAccessToken(`Bearer ${token}`, pcfg(c), NOW);
    const legacy: McpResourceServerConfig = {
      realm: "mcp",
      resourceMetadataUrl: PRM_URL,
      audience: AUDIENCE,
      issuer: c.issuer,
      jwks: fx(c).jwks as never,
    };
    const viaLegacy = await verifyMcpAccessToken(`Bearer ${token}`, legacy, NOW);
    expect(viaProvider).toEqual(viaLegacy);
    expect(viaLegacy.ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Deny poles, per provider.
// ---------------------------------------------------------------------------

describe("verifyMcpAccessToken with a provider config: deny poles", () => {
  for (const c of CASES) {
    describe(c.id, () => {
      it("missing token: bearer-missing", async () => {
        const r = await verifyMcpAccessToken(undefined, pcfg(c), NOW);
        expect(r.ok).toBe(false);
        if (r.ok) return;
        expect(r.refusal.reason).toBe("bearer-missing");
      });

      it("expired: token-invalid", async () => {
        const t = await tokenFor(c, { exp: NOW_S - 60 });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("not yet valid (nbf): token-invalid", async () => {
        const t = await tokenFor(c, { nbf: NOW_S + 600 });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("wrong issuer: token-invalid", async () => {
        const t = await tokenFor(c, { iss: c.otherIssuer });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("wrong audience: token-invalid", async () => {
        const t = await tokenFor(c, { aud: OTHER_AUDIENCE });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("no audience: token-invalid", async () => {
        const t = await tokenFor(c, { aud: undefined });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("HS256 token: token-invalid", async () => {
        const t = await mintHs256(headerFor(c), claimsFor(c));
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("alg none: token-invalid", async () => {
        const h = b64uJson({ alg: "none", typ: "JWT", ...headerFor(c) });
        const p = b64uJson(claimsFor(c));
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${h}.${p}.`, pcfg(c), NOW));
      });

      it("signature by another key: token-invalid", async () => {
        const t = await mintWith(c.fixtureAlg, fx(c).otherPair.privateKey, headerFor(c), claimsFor(c));
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
      });

      it("tampered payload: token-invalid", async () => {
        const t = await tokenFor(c);
        const [h, , s] = t.split(".");
        const p = b64uJson(claimsFor(c, { sub: "someone-else" }));
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${h}.${p}.${s}`, pcfg(c), NOW));
      });

      it("tenant A's token against tenant B's config: token-invalid", async () => {
        const t = await tokenFor(c);
        const b = pcfg(c, { providerConfig: c.otherTenant, jwks: fx(c).otherJwks });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, b, NOW));
        // Even when B's key set also carries A's key, B's issuer is not A's.
        const merged = pcfg(c, {
          providerConfig: c.otherTenant,
          jwks: { keys: [...fx(c).otherJwks.keys, ...fx(c).jwks.keys] },
        });
        expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, merged, NOW));
      });

      it("key set unreachable: 503 jwks-unavailable, no challenge", async () => {
        const t = await tokenFor(c);
        const r = await verifyMcpAccessToken(
          `Bearer ${t}`,
          pcfg(c, {
            jwks: async () => {
              throw new Error("network down");
            },
          }),
          NOW,
        );
        expect(r.ok).toBe(false);
        if (r.ok) return;
        expect(r.status).toBe(503);
        expect(r.refusal.reason).toBe("jwks-unavailable");
        expect("headers" in r).toBe(false);
      });
    });
  }

  it("kid not found: token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0
    const t = await tokenFor(c, {}, { kid: "absent-kid" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("kid absent where the provider always sets one: token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0
    const t = await mintWith("RS256", fx(c).pair.privateKey, {}, claimsFor(c));
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("ES256 token to an RS256-only provider (auth0): token-invalid", async () => {
    const c = CASES[2] as ProviderCase;
    const ec = await genKeyPair("ES256");
    const jwk = await publicJwk("ES256", ec, "auth0-ec");
    const t = await mintWith("ES256", ec.privateKey, { kid: "auth0-ec" }, claimsFor(c));
    const r = await verifyMcpAccessToken(
      `Bearer ${t}`,
      pcfg(c, { jwks: { keys: [...fx(c).jwks.keys, jwk] } }),
      NOW,
    );
    expectTokenInvalid(r);
  });

  it("EdDSA token to a better-auth config narrowed to ES256: token-invalid", async () => {
    const c = CASES[6] as ProviderCase;
    const t = await tokenFor(c);
    const narrowed = pcfg(c, {
      providerConfig: { provider: "better-auth", baseUrl: "https://app.tenant-a.example.com", algorithms: ["ES256"] },
    });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, narrowed, NOW));
  });

  it("header alg and key type disagree (RS256 header, EC key under that kid): token-invalid", async () => {
    const c = CASES[3] as ProviderCase; // keycloak, RS256 + ES256
    const t = await tokenFor(c, {}, { alg: "RS256" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("RSA key under 2048 bits: token-invalid", async () => {
    const c = CASES[2] as ProviderCase;
    const weak = await genKeyPair("RS256", 1024);
    const jwk = await publicJwk("RS256", weak, "weak");
    const t = await mintWith("RS256", weak.privateKey, { kid: "weak" }, claimsFor(c));
    expectTokenInvalid(
      await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c, { jwks: { keys: [jwk] } }), NOW),
    );
  });

  it("a crit header is refused: token-invalid", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c, {}, { crit: ["b64"], b64: false });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  // Eta REVISE #90 (issuecomment-7850087063), M03: several keys under one kid.
  // The signing key is listed FIRST, so a "first match wins" lookup would accept it.
  it("two keys under the token's kid (signing key first): token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0
    const signing = fx(c).jwks.keys[0] as ProviderJwk;
    const other = { ...(fx(c).otherJwks.keys[0] as ProviderJwk), kid: signing.kid };
    const t = await tokenFor(c);
    expectTokenInvalid(
      await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c, { jwks: { keys: [signing, other] } }), NOW),
    );
  });

  // M05: keyMatchesAlg on the kid path. Same key type as the token (RSA for RS256),
  // so WebCrypto imports it and only keyMatchesAlg can refuse.
  it("the kid's RSA key is declared use=enc: token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0, RS256
    const enc = { ...(fx(c).jwks.keys[0] as ProviderJwk), use: "enc" };
    const t = await tokenFor(c);
    expectTokenInvalid(
      await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c, { jwks: { keys: [enc] } }), NOW),
    );
  });

  it("the kid's RSA key is declared alg=RS384 for an RS256 token: token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0, RS256
    const rs384 = { ...(fx(c).jwks.keys[0] as ProviderJwk), alg: "RS384" } as ProviderJwk;
    const t = await tokenFor(c);
    expectTokenInvalid(
      await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c, { jwks: { keys: [rs384] } }), NOW),
    );
  });

  // M12: a validly signed token must name its subject.
  it("a validly signed token with no sub: token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0
    const t = await tokenFor(c, { sub: undefined });
    expect(
      JSON.parse(Buffer.from(t.split(".")[1] as string, "base64url").toString("utf8")),
    ).not.toHaveProperty("sub");
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("a validly signed token with sub \"\": token-invalid", async () => {
    const c = CASES[2] as ProviderCase; // auth0
    const t = await tokenFor(c, { sub: "" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("convex-auth kid-less token with two candidate keys: token-invalid", async () => {
    const c = CASES[1] as ProviderCase;
    const t = await tokenFor(c);
    const two = pcfg(c, { jwks: { keys: [...fx(c).jwks.keys, ...fx(c).otherJwks.keys] } });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, two, NOW));
  });

  it("convex-auth stock audience (\"convex\") is not this resource: token-invalid", async () => {
    const c = CASES[1] as ProviderCase;
    const t = await tokenFor(c, { aud: "convex" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("supabase stock audience (\"authenticated\") is not this resource: token-invalid", async () => {
    const c = CASES[5] as ProviderCase;
    const t = await tokenFor(c, { aud: "authenticated" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("workos agent token (sub_profile ai_agent) is refused: token-invalid", async () => {
    const c = CASES[4] as ProviderCase;
    const t = await tokenFor(c, { sub_profile: "ai_agent" });
    expectTokenInvalid(await verifyMcpAccessToken(`Bearer ${t}`, pcfg(c), NOW));
  });

  it("unknown provider id: token-invalid, same opaque answer", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c);
    const r = await verifyMcpAccessToken(
      `Bearer ${t}`,
      pcfg(c, { providerConfig: { provider: "okta", domain: "x.okta.com" } as never }),
      NOW,
    );
    expectTokenInvalid(r);
  });

  it("missing provider setting: token-invalid, same opaque answer", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c);
    const r = await verifyMcpAccessToken(
      `Bearer ${t}`,
      pcfg(c, { providerConfig: { provider: "auth0" } as never }),
      NOW,
    );
    expectTokenInvalid(r);
  });

  it("a config carrying both issuer and providerConfig throws (ambiguous)", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c);
    await expect(
      verifyMcpAccessToken(`Bearer ${t}`, { ...pcfg(c), issuer: c.issuer } as never, NOW),
    ).rejects.toThrow(/issuer.*providerConfig|providerConfig.*issuer/);
  });

  it("a provider config still requires the audience", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c);
    await expect(
      verifyMcpAccessToken(`Bearer ${t}`, pcfg(c, { audience: "" }), NOW),
    ).rejects.toThrow(/audience/);
  });
});

describe("readProviderOrgId reads only the documented org claim", () => {
  it("returns null for a provider that documents none, whatever the claims carry", () => {
    expect(
      readProviderOrgId(
        { provider: "keycloak", baseUrl: "https://sso.example.com", realm: "r" },
        { org_id: "org_injected" },
      ),
    ).toBeNull();
    expect(
      readProviderOrgId(
        { provider: "supabase", projectUrl: "https://abcdefghijklmnopqrst.supabase.co" },
        { org_id: "org_injected" },
      ),
    ).toBeNull();
  });

  it("returns null when the documented claim is absent or not a non-empty string", () => {
    const auth0: ProviderConfig = { provider: "auth0", domain: "tenant-a.us.auth0.com" };
    expect(readProviderOrgId(auth0, {})).toBeNull();
    expect(readProviderOrgId(auth0, { org_id: "" })).toBeNull();
    expect(readProviderOrgId(auth0, { org_id: 42 })).toBeNull();
  });
});

describe("resolveTenantFromAccessToken stays on the issuer config", () => {
  it("refuses a provider config: an org ID minted by a tenant's own provider is not a fleet org ID", async () => {
    const c = CASES[2] as ProviderCase;
    const t = await tokenFor(c);
    await expect(
      resolveTenantFromAccessToken(`Bearer ${t}`, pcfg(c) as never, NOW),
    ).rejects.toThrow(/providerConfig/);
  });
});
