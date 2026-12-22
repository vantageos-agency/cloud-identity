# Domain-restricted Google sign-in (`/google-domain-session`, 0.41.0)

An application that signs people in with Google, admits only accounts of its
own Google Workspace domains, and issues its own session token. The backend
(Convex `customJwt`, or any RS256/JWKS verifier) trusts that session token
through the key set the application publishes.

```ts
import { createGoogleDomainSession } from "@vantageos/cloud-identity/google-domain-session";

const signIn = createGoogleDomainSession({
  allowedDomains: process.env.ALLOWED_DOMAINS!.split(","),
  googleClientId: process.env.GOOGLE_CLIENT_ID!,
  session: {
    issuer: process.env.SESSION_JWT_ISSUER!,
    audience: process.env.SESSION_JWT_AUDIENCE!,
    privateKeyPem: process.env.SESSION_JWT_PRIVATE_KEY!,
    keyId: process.env.SESSION_JWT_KEY_ID!,
    maxAgeSeconds: 60 * 60 * 24 * 7,
  },
});
```

Every value comes from the application's configuration. The package has no
default for any of them; a missing value throws `GoogleDomainSessionError`
at construction, and an empty `allowedDomains` throws with reason
`no-allowed-domains`.

## The four functions

| Function | Does |
|---|---|
| `verifyGoogleSignIn(idToken)` | Verifies the Google ID token (signature against Google's keys, issuer, audience = `googleClientId`), then the domain gate. Returns `{ ok: true, account }` or `{ ok: false, reason }`. Never throws for a refused sign-in. |
| `signSession(account, extraClaims?)` | Mints the RS256 session token: `iss`, `aud`, `sub` = email, `iat`, `exp`, plus `email`, `email_verified: true` (0.46.0), `hd`, `name`, `picture` and the caller's extra claims (for instance a tenant id). An extra claim that would overwrite one of those throws `reserved-claim`. |
| `verifySession(token)` | Verifies a session token against the application's own key, issuer and audience. Returns `{ ok: true, session }`, `{ ok: false, reason: "session-missing" }` or `{ ok: false, reason: "session-invalid", detail }`; the detail carries the verifier's reason so a redirect loop is diagnosable. |
| `publicJwks()` | The public key set to serve (for instance at `/.well-known/jwks.json`): one RSA key with the configured `kid`, `alg: RS256`, `use: sig`, no private part. |

`checkGoogleDomainClaims(payload, allowedDomains)` is the pure gate on
already-verified claims, exported for tests.

## The verified-email mark

`signSession` writes `email_verified: true`, and `email_verified` cannot be
passed as an extra claim. It does not check where the account came from, so
pass it only an account returned by `verifyGoogleSignIn`, or one carried over
from a session this application verified. A hand-built account is signed as
verified. `checkGoogleDomainClaims` verifies no signature: use it only on
claims already verified. Sessions signed before 0.46.0 carry no mark and still
verify.

## Reading the person on the backend

`requireSessionPersonFromIdentity` (see [caller paths](caller-paths.md)) needs
the tenant in an organisation ID claim, for instance
`signSession(account, { org_id })`, with an ID of the `org_` shape. It reads
`subject`, which Convex fills from `sub`; a host that decodes the token itself
passes `sub` as `subject`. A session signed before 0.46.0 reads `unstated`.

## The domain gate

A sign-in is accepted only when all of these hold, in this order of refusal:

| Reason | Refused when |
|---|---|
| `id-token-invalid` | The signature, the audience or the expiry does not verify. |
| `issuer-not-google` | `iss` is not `https://accounts.google.com` or `accounts.google.com`. |
| `no-allowed-domains` | The allowed list is empty (also refused at construction). |
| `email-missing` | No `email` claim. |
| `email-not-verified` | `email_verified` is not `true`. |
| `hd-missing` | No `hd` claim: a personal Google account, refused even when its email suffix matches. |
| `domain-not-allowed` | `hd` is not in the allowed list (compared case-insensitively). |
| `email-domain-mismatch` | The email's domain differs from `hd`. |

`hd` is the claim that binds: Google signs it and sets it from the Workspace
the account belongs to. The email suffix is checked as well, against `hd`.

## Configuration notes

- `privateKeyPem` is a PKCS8 RSA key. Escaped `\n` sequences, as some hosting
  dashboards store them, are accepted.
- The same configuration must be readable wherever the session is verified.
  On Next.js the proxy runs on the edge runtime: a variable visible only to
  Node functions gives a different audience there, and every session fails
  `session-invalid` with an audience detail.
- The module uses Web Crypto through `jose`, so it runs on Node 20+, edge
  runtimes and Convex. `jose` is ESM-only: the `require` entry of this subpath
  needs a Node version that loads ES modules from `require` (20.19+, 22.12+),
  which is the package's declared `engines.node` floor (`>=20.19`).
- The root entry does not re-export this subpath, so importing the root never
  loads `jose`.
