import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  type AuthorizeConfig,
  type AuthorizeDeps,
  type AuthorizationCodeRecord,
  type ClerkJwks,
  type ClerkOrgMembership,
  parseEmailDomains,
  readVerifiedPrimaryEmail,
  startAuthorize,
  pkceChallengeFromVerifier,
  withEmailDomainAdmission,
} from "../src/index.js";

// `label` (not `name`): the root-export scan refuses any name-like input field.
const TENANT = { id: "org_TENANT", slug: "pujol", label: "Pujol" };
const TENANT_ORG = { id: "org_TENANT", slug: "pujol", name: "Pujol" };
const ROLE = "org:member";
const DOMAINS = ["immobiliere-pujol.fr"];
const other: ClerkOrgMembership = {
  role: "org:admin",
  organization: { id: "org_OTHER", slug: "other", name: "Other" },
};

function build(opts: {
  real?: readonly ClerkOrgMembership[];
  email?: { address: string; verified: boolean } | null;
  domains?: readonly string[];
}) {
  const listMemberships = vi.fn(async (_u: string) => opts.real ?? []);
  const getPrimaryEmail = vi.fn(async (_u: string) => opts.email ?? null);
  const wrapped = withEmailDomainAdmission({
    listMemberships,
    getPrimaryEmail,
    domains: opts.domains ?? DOMAINS,
    organization: TENANT,
    role: ROLE,
  });
  return { wrapped, listMemberships, getPrimaryEmail };
}

const synthetic: ClerkOrgMembership = { role: ROLE, organization: TENANT_ORG };

describe("withEmailDomainAdmission", () => {
  it("D1: verified primary email on a listed domain, no membership in the tenant -> synthetic membership added", async () => {
    const { wrapped } = build({ real: [other], email: { address: "Bertrand@Immobiliere-Pujol.FR", verified: true } });
    expect(await wrapped("user_1")).toEqual([other, synthetic]);
  });

  it("D1: works with no real membership at all", async () => {
    const { wrapped } = build({ email: { address: "a@immobiliere-pujol.fr", verified: true } });
    expect(await wrapped("user_1")).toEqual([synthetic]);
  });

  it("D1b: already a real member of the tenant -> unchanged, real role wins", async () => {
    const real: ClerkOrgMembership = { role: "org:admin", organization: TENANT_ORG };
    const { wrapped } = build({ real: [real], email: { address: "a@immobiliere-pujol.fr", verified: true } });
    expect(await wrapped("user_1")).toEqual([real]);
  });

  it("D2: unverified email on the domain -> unchanged", async () => {
    const { wrapped } = build({ real: [other], email: { address: "a@immobiliere-pujol.fr", verified: false } });
    expect(await wrapped("user_1")).toEqual([other]);
  });

  it("D2: no primary email -> unchanged", async () => {
    const { wrapped } = build({ real: [other], email: null });
    expect(await wrapped("user_1")).toEqual([other]);
  });

  it.each([
    "a@gmail.com",
    "a@evil-immobiliere-pujol.fr",
    "a@immobiliere-pujol.fr.evil.com",
    "a@x.immobiliere-pujol.fr",
    "immobiliere-pujol.fr",
    "a@immobiliere-pujol.fr@evil.com",
    "",
  ])("D2: verified email %j is not on the domain -> unchanged", async (address) => {
    const { wrapped } = build({ real: [other], email: { address, verified: true } });
    expect(await wrapped("user_1")).toEqual([other]);
  });

  it("matches on the part after the LAST '@'", async () => {
    const { wrapped } = build({ email: { address: "weird@evil.com@immobiliere-pujol.fr", verified: true } });
    expect(await wrapped("user_1")).toEqual([synthetic]);
  });

  it.each([[[]], [["", "  "]]])("D3: domains %j -> the original function, email never read", async (domains) => {
    const { wrapped, listMemberships, getPrimaryEmail } = build({ domains });
    expect(wrapped).toBe(listMemberships);
    await wrapped("user_1");
    expect(getPrimaryEmail).not.toHaveBeenCalled();
  });

  it("getPrimaryEmail throwing makes the wrapper throw, never admits", async () => {
    const wrapped = withEmailDomainAdmission({
      listMemberships: async () => [],
      getPrimaryEmail: async () => {
        throw new Error("clerk down");
      },
      domains: DOMAINS,
      organization: TENANT,
      role: ROLE,
    });
    await expect(wrapped("user_1")).rejects.toThrow("clerk down");
  });

  it("listMemberships throwing makes the wrapper throw", async () => {
    const wrapped = withEmailDomainAdmission({
      listMemberships: async () => {
        throw new Error("lookup down");
      },
      getPrimaryEmail: async () => ({ address: "a@immobiliere-pujol.fr", verified: true }),
      domains: DOMAINS,
      organization: TENANT,
      role: ROLE,
    });
    await expect(wrapped("user_1")).rejects.toThrow("lookup down");
  });
});

describe("parseEmailDomains", () => {
  it("trims, lowercases, drops blanks", () => {
    expect(parseEmailDomains(" Immobiliere-Pujol.FR , ,b.com,")).toEqual(["immobiliere-pujol.fr", "b.com"]);
  });
  it("undefined and empty give an empty list", () => {
    expect(parseEmailDomains(undefined)).toEqual([]);
    expect(parseEmailDomains("")).toEqual([]);
    expect(parseEmailDomains(" , ")).toEqual([]);
  });
});

describe("readVerifiedPrimaryEmail", () => {
  const user = (over: Record<string, unknown> = {}) => ({
    primaryEmailAddressId: "idn_2",
    emailAddresses: [
      { id: "idn_1", emailAddress: "first@x.com", verification: { status: "verified" } },
      { id: "idn_2", emailAddress: "main@y.com", verification: { status: "verified" } },
    ],
    ...over,
  });
  it("returns the primary address, verified", () => {
    expect(readVerifiedPrimaryEmail(user())).toEqual({ address: "main@y.com", verified: true });
  });
  it("unverified primary -> verified false", () => {
    const u = user({
      emailAddresses: [{ id: "idn_2", emailAddress: "main@y.com", verification: { status: "unverified" } }],
    });
    expect(readVerifiedPrimaryEmail(u)).toEqual({ address: "main@y.com", verified: false });
  });
  it("missing verification -> verified false", () => {
    const u = user({ emailAddresses: [{ id: "idn_2", emailAddress: "main@y.com", verification: null }] });
    expect(readVerifiedPrimaryEmail(u)).toEqual({ address: "main@y.com", verified: false });
  });
  it("null when there is no primary id or it matches nothing", () => {
    expect(readVerifiedPrimaryEmail(user({ primaryEmailAddressId: null }))).toBeNull();
    expect(readVerifiedPrimaryEmail(user({ primaryEmailAddressId: "idn_9" }))).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Flow level: the real authorize entry with the wrapped listMemberships.
// ---------------------------------------------------------------------------
const ISSUER = "https://clerk.example.test";
const RESOURCE = "https://mcp.example.test/mcp";
const REDIRECT = "https://client.example.test/cb";
const NOW = 1_800_000_000_000;
const VERIFIER = "v".repeat(50);
const b64u = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64uJson = (v: unknown) => b64u(new TextEncoder().encode(JSON.stringify(v)));
let privateKey: CryptoKey;
let jwks: ClerkJwks;

beforeAll(async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  privateKey = pair.privateKey;
  const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwks = { keys: [{ kty: "RSA", kid: "k1", n: pub.n, e: pub.e, alg: "RS256" }] };
});

async function mintSession(): Promise<string> {
  const h = b64uJson({ alg: "RS256", kid: "k1", typ: "JWT" });
  const p = b64uJson({ iss: ISSUER, sub: "user_1", sid: "sess_1", exp: NOW / 1000 + 300, nbf: NOW / 1000 - 10 });
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${b64u(new Uint8Array(sig))}`;
}

async function runFlow(domains: readonly string[]) {
  const rows: AuthorizationCodeRecord[] = [];
  const cfg: AuthorizeConfig = {
    stateSecret: "s".repeat(40),
    signInUrl: `${ISSUER}/sign-in`,
    callbackUrl: "https://mcp.example.test/authorize/callback",
    allowedResources: [RESOURCE],
    session: { issuer: ISSUER, jwks },
    requireConsent: false,
  };
  const deps: AuthorizeDeps = {
    lookupClient: async () => ({ clientId: "client_1", redirectUris: [REDIRECT], clientName: "Claude" }),
    listMemberships: withEmailDomainAdmission({
      listMemberships: async () => [],
      getPrimaryEmail: async () => ({ address: "staff@immobiliere-pujol.fr", verified: true }),
      domains,
      organization: TENANT,
      role: ROLE,
    }),
    codeStore: {
      async put(rec) {
        rows.push(rec);
      },
      async consume() {
        return { status: "unknown" };
      },
    },
    now: () => NOW,
    generateCode: () => "code-1",
  };
  const out = await startAuthorize(
    {
      client_id: "client_1",
      redirect_uri: REDIRECT,
      response_type: "code",
      state: "s",
      code_challenge: await pkceChallengeFromVerifier(VERIFIER),
      code_challenge_method: ["S", "256"].join(""),
      resource: RESOURCE,
      scope: "openid email",
    },
    await mintSession(),
    cfg,
    deps,
  );
  return { out, rows };
}

describe("flow level", () => {
  it("zero real memberships + verified domain email reaches code issue for the tenant organisation", async () => {
    const { out, rows } = await runFlow(DOMAINS);
    expect(out.kind).toBe("redirect-to-client");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ clerkUserId: "user_1", orgId: "org_TENANT", orgSlug: "pujol", orgRole: ROLE });
  });
  it("same user with domains=[] is refused no-organization", async () => {
    const { out, rows } = await runFlow([]);
    expect(out).toMatchObject({ kind: "refused", refusal: { reason: "no-organization" } });
    expect(rows).toHaveLength(0);
  });
});
