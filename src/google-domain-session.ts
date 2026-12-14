import {
  createRemoteJWKSet,
  exportJWK,
  importJWK,
  importPKCS8,
  type JWK,
  type JWTPayload,
  type JWTVerifyGetKey,
  jwtVerify,
  SignJWT,
} from "jose";

/**
 * Domain-restricted Google sign-in for an application that mints its own
 * session token.
 *
 * The flow, end to end:
 * 1. The application runs the Google authorization-code flow (with `hd` set to
 *    its domain as a hint) and receives a Google ID token at its callback.
 * 2. `verifyGoogleSignIn(idToken)` verifies the token's signature against
 *    Google's published keys, its issuer and its audience (the application's
 *    Google client id), then the domain gate: a verified email, a Google-signed
 *    `hd` (hosted domain) in the caller's allowed list, and an email whose
 *    domain is that same `hd`. A personal Google account carries no `hd` and is
 *    refused even when its email suffix matches.
 * 3. `signSession(account, extraClaims)` mints an RS256 session token signed
 *    with the application's own key; `verifySession(token)` checks it.
 * 4. `publicJwks()` returns the public key set the application serves (for
 *    instance at `/.well-known/jwks.json`) so a backend such as Convex
 *    (`customJwt`) can verify the session token.
 *
 * Every business value — the allowed domains, the session issuer and
 * audience, the key, the Google client id — is passed in by the caller. The
 * package holds no default for any of them, and an empty allowed list refuses
 * at construction: nothing is permitted by omission.
 *
 * Moved from the Pujol renamer viewer (vantage-immo
 * apps/immo-uc2-viewer/lib/auth.ts), where the same gate was written locally.
 * Runs on any runtime with Web Crypto (Node 20+, edge runtimes, Convex).
 */

export type GoogleDomainRefusalReason =
  | "no-allowed-domains"
  | "id-token-invalid"
  | "issuer-not-google"
  | "email-missing"
  | "email-not-verified"
  | "hd-missing"
  | "domain-not-allowed"
  | "email-domain-mismatch";

export type GoogleDomainConfigReason =
  | "no-allowed-domains"
  | "google-client-id-missing"
  | "session-issuer-missing"
  | "session-audience-missing"
  | "session-key-missing"
  | "session-key-id-missing"
  | "session-max-age-invalid"
  | "reserved-claim";

/** Thrown for a configuration or programming error, never for a refused sign-in. */
export class GoogleDomainSessionError extends Error {
  readonly reason: GoogleDomainConfigReason;
  constructor(reason: GoogleDomainConfigReason, message: string) {
    super(message);
    this.name = "GoogleDomainSessionError";
    this.reason = reason;
  }
}

export interface GoogleDomainSessionConfig {
  /** Google Workspace domains whose accounts may sign in. Must be non-empty. */
  allowedDomains: readonly string[];
  /** The application's Google OAuth client id: the expected `aud` of the Google ID token. */
  googleClientId: string;
  session: {
    /** `iss` of the session token (the application's public origin, as the backend expects it). */
    issuer: string;
    /** `aud` of the session token (as the backend's `customJwt` provider expects it). */
    audience: string;
    /** PKCS8 PEM of the application's RSA signing key. Escaped `\n` sequences are accepted. */
    privateKeyPem: string;
    /** `kid` placed in the token header and in the published JWKS. */
    keyId: string;
    /** Session lifetime in seconds. */
    maxAgeSeconds: number;
  };
  /**
   * Google's signing keys. Defaults to Google's published key set
   * (https://www.googleapis.com/oauth2/v3/certs). Override only for tests or an
   * offline verifier.
   */
  googleKeys?: JWTVerifyGetKey;
}

/** The identity a successful Google sign-in yields. */
export interface GoogleDomainAccount {
  email: string;
  hd: string;
  name?: string;
  picture?: string;
}

export type GoogleSignInResult =
  | { ok: true; account: GoogleDomainAccount }
  | { ok: false; reason: GoogleDomainRefusalReason };

export interface VerifiedSession {
  email: string;
  hd?: string;
  name?: string;
  picture?: string;
  /** Every claim of the verified token, registered and extra. */
  claims: JWTPayload;
}

export type SessionResult =
  | { ok: true; session: VerifiedSession }
  | { ok: false; reason: "session-missing" }
  | { ok: false; reason: "session-invalid"; detail: string };

export interface GoogleDomainSession {
  verifyGoogleSignIn(idToken: string): Promise<GoogleSignInResult>;
  signSession(account: GoogleDomainAccount, extraClaims?: Record<string, string>): Promise<string>;
  verifySession(token: string | undefined | null): Promise<SessionResult>;
  publicJwks(): Promise<{ keys: JWK[] }>;
}

const GOOGLE_ISSUERS: ReadonlySet<string> = new Set(["https://accounts.google.com", "accounts.google.com"]);
const GOOGLE_CERTS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const ALG = "RS256";

/** Claims a caller may not set through `extraClaims`: the token's own identity and lifetime. */
const RESERVED_CLAIMS: ReadonlySet<string> = new Set([
  "iss",
  "sub",
  "aud",
  "exp",
  "nbf",
  "iat",
  "jti",
  "email",
  "hd",
  "name",
  "picture",
]);

function normalizeDomains(domains: readonly string[]): string[] {
  return domains.map((d) => d.trim().toLowerCase()).filter((d) => d.length > 0);
}

/**
 * The domain gate on claims whose signature, issuer and audience have already
 * been verified. Pure: no key, no network.
 */
export function checkGoogleDomainClaims(
  payload: Record<string, unknown>,
  allowedDomains: readonly string[],
): GoogleSignInResult {
  const allowed = normalizeDomains(allowedDomains);
  if (allowed.length === 0) return { ok: false, reason: "no-allowed-domains" };
  if (typeof payload.email !== "string" || payload.email.length === 0) return { ok: false, reason: "email-missing" };
  if (payload.email_verified !== true) return { ok: false, reason: "email-not-verified" };
  if (typeof payload.hd !== "string" || payload.hd.length === 0) return { ok: false, reason: "hd-missing" };
  const hd = payload.hd.toLowerCase();
  if (!allowed.includes(hd)) return { ok: false, reason: "domain-not-allowed" };
  const at = payload.email.lastIndexOf("@");
  if (at < 0 || payload.email.slice(at + 1).toLowerCase() !== hd) {
    return { ok: false, reason: "email-domain-mismatch" };
  }
  const account: GoogleDomainAccount = { email: payload.email.toLowerCase(), hd };
  if (typeof payload.name === "string") account.name = payload.name;
  if (typeof payload.picture === "string") account.picture = payload.picture;
  return { ok: true, account };
}

function requireText(value: string, reason: GoogleDomainConfigReason, what: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new GoogleDomainSessionError(reason, `google-domain-session: ${what} is required`);
  }
}

/**
 * Builds the sign-in and session functions from the caller's configuration.
 * Throws `GoogleDomainSessionError` when a value is missing; never substitutes one.
 */
export function createGoogleDomainSession(config: GoogleDomainSessionConfig): GoogleDomainSession {
  const allowed = normalizeDomains(config.allowedDomains ?? []);
  if (allowed.length === 0) {
    throw new GoogleDomainSessionError(
      "no-allowed-domains",
      "google-domain-session: allowedDomains is empty; at least one Workspace domain is required",
    );
  }
  requireText(config.googleClientId, "google-client-id-missing", "googleClientId");
  const s = config.session ?? ({} as GoogleDomainSessionConfig["session"]);
  requireText(s.issuer, "session-issuer-missing", "session.issuer");
  requireText(s.audience, "session-audience-missing", "session.audience");
  requireText(s.privateKeyPem, "session-key-missing", "session.privateKeyPem");
  requireText(s.keyId, "session-key-id-missing", "session.keyId");
  if (!Number.isInteger(s.maxAgeSeconds) || s.maxAgeSeconds <= 0) {
    throw new GoogleDomainSessionError(
      "session-max-age-invalid",
      "google-domain-session: session.maxAgeSeconds must be a positive integer",
    );
  }

  const pem = s.privateKeyPem.includes("\\n") ? s.privateKeyPem.replace(/\\n/g, "\n") : s.privateKeyPem;
  const googleKeys = config.googleKeys ?? createRemoteJWKSet(new URL(GOOGLE_CERTS_URL));

  let privateKey: Promise<CryptoKey> | undefined;
  const signingKey = () => (privateKey ??= importPKCS8(pem, ALG, { extractable: true }));

  let publicJwk: Promise<JWK> | undefined;
  const publicKeyJwk = () =>
    (publicJwk ??= signingKey().then(async (key) => {
      const jwk = await exportJWK(key);
      if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) {
        throw new GoogleDomainSessionError(
          "session-key-missing",
          "google-domain-session: session.privateKeyPem is not a PKCS8 RSA private key",
        );
      }
      return { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: ALG, use: "sig", kid: s.keyId };
    }));

  let verifyKey: Promise<CryptoKey | Uint8Array> | undefined;
  const sessionVerifyKey = () => (verifyKey ??= publicKeyJwk().then((jwk) => importJWK(jwk, ALG)));

  return {
    async verifyGoogleSignIn(idToken) {
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(idToken, googleKeys, {
          audience: config.googleClientId,
          algorithms: [ALG],
        }));
      } catch {
        return { ok: false, reason: "id-token-invalid" };
      }
      if (typeof payload.iss !== "string" || !GOOGLE_ISSUERS.has(payload.iss)) {
        return { ok: false, reason: "issuer-not-google" };
      }
      return checkGoogleDomainClaims(payload as Record<string, unknown>, allowed);
    },

    async signSession(account, extraClaims = {}) {
      for (const name of Object.keys(extraClaims)) {
        if (RESERVED_CLAIMS.has(name)) {
          throw new GoogleDomainSessionError(
            "reserved-claim",
            `google-domain-session: extra claim "${name}" would overwrite a registered or identity claim`,
          );
        }
      }
      const body: Record<string, unknown> = { ...extraClaims, email: account.email, hd: account.hd };
      if (account.name !== undefined) body.name = account.name;
      if (account.picture !== undefined) body.picture = account.picture;
      return new SignJWT(body)
        .setProtectedHeader({ alg: ALG, kid: s.keyId })
        .setIssuedAt()
        .setIssuer(s.issuer)
        .setAudience(s.audience)
        .setSubject(account.email)
        .setExpirationTime(`${s.maxAgeSeconds}s`)
        .sign(await signingKey());
    },

    async verifySession(token) {
      if (typeof token !== "string" || token.length === 0) return { ok: false, reason: "session-missing" };
      try {
        const { payload } = await jwtVerify(token, await sessionVerifyKey(), {
          issuer: s.issuer,
          audience: s.audience,
          algorithms: [ALG],
        });
        if (typeof payload.email !== "string") {
          return { ok: false, reason: "session-invalid", detail: "email claim is not a string" };
        }
        const session: VerifiedSession = { email: payload.email, claims: payload };
        if (typeof payload.hd === "string") session.hd = payload.hd;
        if (typeof payload.name === "string") session.name = payload.name;
        if (typeof payload.picture === "string") session.picture = payload.picture;
        return { ok: true, session };
      } catch (err) {
        const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
        return { ok: false, reason: "session-invalid", detail };
      }
    },

    async publicJwks() {
      return { keys: [await publicKeyJwk()] };
    },
  };
}
