# Machine identity: the credential exchange (`/machine-identity`, `/machine-identity-claims`, 0.42.0)

A service with no human behind it (a worker, a cron, a game engine) calls a
Convex backend. Its authority must reach the Convex function through
`ctx.auth`, never as a function argument: a credential in an argument, raw
or hashed, is a replayable value in every request body, and Convex echoes the
whole argument object into the error (and the deployment log) when any
argument fails validation.

The identity route:

1. The service presents its machine credential ONCE, in the `Authorization`
   header of a request to the consumer's token endpoint.
2. `exchange` decides on the credential with `validatePresentedBearer` (the
   package's one credential decision: SHA-256 digest, indexed lookup,
   constant-time re-compare, row shape, revocation, `active`, expiry,
   optional tenant binding) and signs a short-lived RS256 identity.
3. The service calls Convex with that identity as its auth token. Convex
   verifies it through a `customJwt` provider.
4. The Convex function reads the caller from `ctx.auth` with
   `resolveMachineCallerFromAuth`.

This supersedes, for new consumers, the argument route of `/machine-caller`
(`resolveConvexMachineCaller`, `resolveConvexMachineCallerFromDigest`), which
stays exported, unchanged, for existing consumers.

## 1. The token endpoint (`/machine-identity`)

```ts
import { createMachineIdentityIssuer } from "@vantageos/cloud-identity/machine-identity";

export const machineIdentity = createMachineIdentityIssuer({
  issuer: process.env.MACHINE_JWT_ISSUER!,       // e.g. https://api.example.com/machine
  audience: process.env.MACHINE_JWT_AUDIENCE!,   // the Convex provider's applicationID
  privateKeyPem: process.env.MACHINE_JWT_PRIVATE_KEY!,
  keyId: process.env.MACHINE_JWT_KEY_ID!,
  ttlSeconds: 300,
});

// POST /machine/token
export async function tokenEndpoint(req: Request): Promise<Response> {
  const result = await machineIdentity.exchange(req.headers.get("authorization"), {
    door: "http:/machine/token",
    lookupBySecretHash: (digest) => db.machineTokens.bySecretHash(digest),
    expectedTenantId: tenantOfThisDeployment, // optional: binds the credential to one tenant
  });
  if (!result.ok) {
    const status = result.refusal.reason === "principal-lookup-failed" ? 503 : 401;
    return Response.json({ error: result.refusal.code, reason: result.refusal.reason }, { status });
  }
  return Response.json({
    access_token: result.accessToken,
    token_type: result.tokenType,
    expires_in: result.expiresIn,
  });
}

// GET /.well-known/machine-jwks.json
export async function jwksEndpoint(): Promise<Response> {
  return Response.json(await machineIdentity.publicJwks());
}
```

`createMachineIdentityIssuer(config)` returns three functions:

| Function | Does |
|---|---|
| `exchange(authHeader, deps)` | Decides on the presented credential and, on success, returns `{ ok: true, accessToken, tokenType: "Bearer", expiresIn, tenantId, agent, scopes }`; otherwise `{ ok: false, refusal }`. `deps` is `validatePresentedBearer`'s (`lookupBySecretHash`, `now`, `expectedTenantId`, `onRefusal`) plus `door`. |
| `publicJwks()` | The public key set to serve: one RSA key with the configured `kid`, `alg: RS256`, `use: sig`, no private member. |
| `convexAuthProvider(jwksUrl)` | The `customJwt` entry for `convex/auth.config.ts`, bound to the configured issuer and audience. `jwksUrl` must be https (plain http only on a loopback host). |

Configuration: `issuer`, `audience`, `privateKeyPem` (PKCS8; escaped `\n`
accepted) and `keyId` are required, with no default. `ttlSeconds` defaults to
`DEFAULT_MACHINE_IDENTITY_TTL_SECONDS` (300) and may not exceed
`MAX_MACHINE_IDENTITY_TTL_SECONDS` (900). A missing value, an out-of-bounds
lifetime, an unusable key or a non-https JWKS URL throws
`MachineIdentityConfigError` with one of the reasons of
`MachineIdentityConfigReason`: `issuer-missing`, `audience-missing`,
`key-missing`, `key-id-missing`, `key-invalid`, `ttl-invalid`,
`ttl-above-maximum`, `jwks-url-invalid`. Its message is a fixed sentence and
never quotes the key.

### Exchange refusals

| Code | Reason | When |
|---|---|---|
| `CREDENTIAL_REFUSED` | `bearer-missing` | No `Authorization` header. No lookup. |
| `CREDENTIAL_REFUSED` | `bearer-malformed` | Not `Bearer <token>`. No lookup. |
| `CREDENTIAL_REFUSED` | `credential-invalid` | Unknown, revoked, inactive, expired, bound to another tenant, malformed row, stored digest mismatch, or stored scopes the identity cannot carry (a scope that is empty or contains whitespace). ONE identical refusal for all of them; the internal reason reaches `deps.onRefusal`. |
| `RBAC_DENIED` | `principal-lookup-failed` | The lookup threw. Answer 503; never a token. |

No refusal carries the credential, its digest or a tenant.

### The identity's claims

| Claim | Value |
|---|---|
| `iss`, `aud` | The configured issuer and audience. |
| `sub` | `machine:<tenantId>:<agentId>`, or `machine:<tenantId>:*` for an organisation-wide credential. |
| `iat`, `exp` | Issue time and `iat + ttlSeconds`. |
| `vp_principal` | `"machine"` (`MACHINE_PRINCIPAL`). |
| `vp_tenant` | The credential row's tenant. |
| `vp_agent` | The row's agent; absent for an organisation-wide credential. |
| `vp_scope` | The row's scopes, space-delimited (empty string when none). |
| `vp_exp` | A copy of `exp`, read by the Convex-side helper. |

The names are exported as `MACHINE_IDENTITY_CLAIMS`. The claims are flat
strings and one number because Convex exposes custom claims as top-level
fields of `UserIdentity`.

## 2. `convex/auth.config.ts`

```ts
export default {
  providers: [
    // ...existing providers (Clerk, etc.)
    {
      type: "customJwt",
      issuer: process.env.MACHINE_JWT_ISSUER!,
      applicationID: process.env.MACHINE_JWT_AUDIENCE!,
      jwks: "https://api.example.com/.well-known/machine-jwks.json",
      algorithm: "RS256",
    },
  ],
};
```

`machineIdentity.convexAuthProvider(jwksUrl)` returns exactly this object, if
the configuration module can be imported where the auth config is built. Keep
`applicationID`: without it Convex accepts a token minted for any audience.

## 3. The service calls Convex with the identity

```ts
import { ConvexHttpClient } from "convex/browser";

const { access_token } = await fetch("https://api.example.com/machine/token", {
  method: "POST",
  headers: { authorization: `Bearer ${process.env.MACHINE_CREDENTIAL}` },
}).then((r) => r.json());

const convex = new ConvexHttpClient(process.env.CONVEX_URL!);
convex.setAuth(access_token);
await convex.mutation(api.world.step, { worldId }); // no credential in the arguments
```

Fetch a new identity before `expires_in` runs out; the credential itself is
sent only to the token endpoint.

## 4. The Convex function (`/machine-identity-claims`)

```ts
import { resolveMachineCallerFromAuth } from "@vantageos/cloud-identity/machine-identity-claims";
import { ConvexError, v } from "convex/values";

export const step = mutation({
  args: { worldId: v.id("worlds") },
  handler: async (ctx, args) => {
    const caller = await resolveMachineCallerFromAuth(ctx.auth, {
      issuer: process.env.MACHINE_JWT_ISSUER!,
      door: "world:step",
    });
    if (!caller.ok) throw new ConvexError(caller.refusal);
    // caller.tenantId, caller.agent (present | AGENT_ABSENT), caller.scopes
  },
});
```

`resolveMachineCallerFromAuth(auth, options)` calls `auth.getUserIdentity()`
(`auth` is a `MachineIdentityAuth`: Convex's `ctx.auth`) and hands the result
to `machineCallerFromIdentity(identity, options)`, the pure form. `options` is a
`MachineCallerFromIdentityOptions` (`issuer`, `door`, optional `now`). Both
return a `MachineCallerFromIdentityResult`: `{ ok: true, tenantId, agent, scopes }`
or `{ ok: false, refusal }`. Both are also exported from the package root
(they are tagged `@callerResolver`); the subpath is the import for a Convex
bundle, since the root pulls in `@clerk/backend`. Neither verifies a signature (Convex did): they check
that the verified identity is a machine identity from the expected issuer,
unexpired, with well-formed claims.

| Code | Reason | When |
|---|---|---|
| `CREDENTIAL_REFUSED` | `machine-identity-absent` | No identity (`null`), or `getUserIdentity` threw (an HTTP action). |
| `RBAC_DENIED` | `machine-identity-not-machine` | `vp_principal` is not `"machine"`: a person's session (Clerk, Google) or any other provider's identity. |
| `CREDENTIAL_REFUSED` | `machine-identity-issuer-mismatch` | `issuer` is not `options.issuer`. |
| `CREDENTIAL_REFUSED` | `machine-identity-claims-invalid` | Not an object, or `vp_tenant` / `vp_agent` / `vp_scope` / `vp_exp` missing or malformed. |
| `CREDENTIAL_REFUSED` | `machine-identity-expired` | `vp_exp` at or before now. |

A refusal never carries a claim value, an issuer or the thrown error. An empty
`options.issuer` or `options.door` throws `TypeError` (a programming error).

The subpath imports neither `jose`, `zod` nor `@clerk`; measured with esbuild
in `test/machine-identity-subpath.test.ts`.

## Keys

Generate the signing key once and keep it in the consumer's secret store:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out machine-jwt.pem
```

To rotate, publish the new public key alongside the old one in the JWKS
before signing with it, and drop the old key after the longest lifetime
(`ttlSeconds`) has passed.
