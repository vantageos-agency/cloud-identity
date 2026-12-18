import type { ClerkJwks } from "./clerk-session.js";
import { verifyClerkSessionToken } from "./clerk-session.js";
import type { VerifiedClerkSession } from "./clerk-session.js";
import { refusal, type IdentityRefusal } from "./identity-refusal.js";
import {
  resolveProviderConfig,
  verifyProviderToken,
  type ProviderConfig,
  type ProviderJwks,
  type ResolvedProvider,
} from "./resource-server-providers.js";

export {
  PROVIDER_IDS,
  readProviderOrgId,
  resolveProviderConfig,
} from "./resource-server-providers.js";
export type {
  ProviderAlgorithm,
  ProviderConfig,
  ProviderId,
  ProviderJwk,
  ProviderJwks,
  ResolvedProvider,
} from "./resource-server-providers.js";

/**
 * Resource-server primitives for an MCP server that is an OAuth 2.1 protected
 * resource: the discovery document (RFC 9728), the `401` challenge (RFC 6750,
 * RFC 9728 section 5.1), the issuer discovery URLs, and the verification of an
 * inbound access token bound to this resource (RFC 8707 audience, RFC 9207
 * issuer).
 *
 * Token verification with the issuer config delegates signature, `iss`,
 * `aud`, `exp` and `nbf` to `verifyClerkSessionToken` (RS256 only); with a
 * provider config (0.42.0) to the provider adapter (RS256, ES256, EdDSA as the
 * provider documents). Both add the `Authorization` header handling, the
 * mandatory audience, and the HTTP envelope, and return the same session shape.
 * Nothing here fetches a key set or calls the network.
 */

const DEFAULT_DOOR = "mcp-resource-server";

function requireNonEmpty(fn: string, name: string, value: unknown): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`cloud-identity: ${fn} requires a non-empty ${name}`);
  }
}

function requireAbsoluteUrl(fn: string, name: string, value: unknown): URL {
  requireNonEmpty(fn, name, value);
  try {
    return new URL(value);
  } catch {
    throw new Error(`cloud-identity: ${fn}: ${name} must be an absolute URL`);
  }
}

/**
 * A resource identifier (RFC 8707 section 2, RFC 9728): an absolute URL with no
 * fragment. The one validator for the metadata `resource` and the token audience.
 */
function requireResourceIdentifier(fn: string, name: string, value: unknown): URL {
  const url = requireAbsoluteUrl(fn, name, value);
  if (url.hash !== "" || (value as string).includes("#")) {
    throw new Error(`cloud-identity: ${fn}: ${name} must not carry a fragment`);
  }
  return url;
}

// ---------------------------------------------------------------------------
// RFC 9728 Protected Resource Metadata
// ---------------------------------------------------------------------------

export interface ProtectedResourceMetadataConfig {
  /** Canonical identifier of this resource (the MCP server URL). Absolute URL, no fragment. */
  resource: string;
  /** Issuer URL(s) of the authorization server(s). At least one. */
  authorizationServers: readonly string[];
  /** Bearer transports accepted. Default `["header"]`. */
  bearerMethodsSupported?: readonly string[];
  /** Scopes this resource understands. */
  scopesSupported?: readonly string[];
  /** Human-readable label of the resource, emitted as RFC 9728 `resource_name`. A display string, never an identity: the package rule bans name-like inputs. */
  resourceLabel?: string;
  /** URL of developer documentation for the resource. */
  resourceDocumentation?: string;
}

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported: string[];
  scopes_supported?: string[];
  resource_name?: string;
  resource_documentation?: string;
}

/**
 * Builds the RFC 9728 document served at `/.well-known/oauth-protected-resource`.
 * A config that cannot produce a valid document throws: a document without a
 * resource or an authorization server leaves a client unable to discover where
 * to authenticate.
 */
export function buildProtectedResourceMetadata(
  config: ProtectedResourceMetadataConfig,
): ProtectedResourceMetadata {
  const fn = "buildProtectedResourceMetadata";
  requireResourceIdentifier(fn, "resource", config.resource);
  if (!Array.isArray(config.authorizationServers) || config.authorizationServers.length === 0) {
    throw new Error(`cloud-identity: ${fn} requires at least one authorizationServer`);
  }
  for (const as of config.authorizationServers) {
    requireAbsoluteUrl(fn, "authorizationServer", as);
  }
  const methods = config.bearerMethodsSupported ?? ["header"];
  if (methods.length === 0) {
    throw new Error(`cloud-identity: ${fn}: bearerMethodsSupported must not be empty`);
  }

  const doc: ProtectedResourceMetadata = {
    resource: config.resource,
    authorization_servers: [...config.authorizationServers],
    bearer_methods_supported: [...methods],
  };
  if (config.scopesSupported) doc.scopes_supported = [...config.scopesSupported];
  if (config.resourceLabel) doc.resource_name = config.resourceLabel;
  if (config.resourceDocumentation) doc.resource_documentation = config.resourceDocumentation;
  return doc;
}

// ---------------------------------------------------------------------------
// RFC 6750 / RFC 9728 challenge
// ---------------------------------------------------------------------------

export interface UnauthorizedChallengeConfig {
  /** Protection realm, for example `"mcp"`. */
  realm: string;
  /** Absolute URL of this resource's RFC 9728 metadata document. */
  resourceMetadataUrl: string;
  /** RFC 6750 `error`; omit when no token was presented. */
  error?: "invalid_request" | "invalid_token" | "insufficient_scope";
  /** RFC 6750 `error_description`. */
  errorDescription?: string;
  /** RFC 6750 `scope`: scopes needed, space separated. */
  scope?: string;
}

export interface UnauthorizedChallenge {
  status: 401;
  headers: { "WWW-Authenticate": string };
}

function quoted(fn: string, name: string, value: string): string {
  if (/[\r\n]/.test(value)) {
    throw new Error(`cloud-identity: ${fn}: ${name} must not contain a line break`);
  }
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Builds the `401` envelope: status and a `WWW-Authenticate: Bearer` value that
 * always carries `resource_metadata`, so a client can complete discovery. Every
 * value is quoted and escaped; a value cannot inject a parameter or a header.
 */
export function unauthorizedChallenge(config: UnauthorizedChallengeConfig): UnauthorizedChallenge {
  const fn = "unauthorizedChallenge";
  requireNonEmpty(fn, "realm", config.realm);
  requireAbsoluteUrl(fn, "resourceMetadataUrl", config.resourceMetadataUrl);
  const parts = [
    `Bearer realm=${quoted(fn, "realm", config.realm)}`,
    `resource_metadata=${quoted(fn, "resourceMetadataUrl", config.resourceMetadataUrl)}`,
  ];
  if (config.error) parts.push(`error=${quoted(fn, "error", config.error)}`);
  if (config.errorDescription) {
    parts.push(`error_description=${quoted(fn, "errorDescription", config.errorDescription)}`);
  }
  if (config.scope) parts.push(`scope=${quoted(fn, "scope", config.scope)}`);
  return { status: 401, headers: { "WWW-Authenticate": parts.join(", ") } };
}

// ---------------------------------------------------------------------------
// Issuer discovery URLs
// ---------------------------------------------------------------------------

export interface ClerkDiscoveryUrls {
  discoveryUrl: string;
  jwksUrl: string;
}

/**
 * Derives the OIDC discovery and JWKS URLs of a Clerk issuer. The issuer must
 * be an absolute `https` URL; anything else throws rather than producing a
 * URL the client fails against later.
 */
export function deriveClerkDiscoveryUrls(issuer: string): ClerkDiscoveryUrls {
  const fn = "deriveClerkDiscoveryUrls";
  const url = requireAbsoluteUrl(fn, "issuer", issuer);
  if (url.protocol !== "https:") {
    throw new Error(`cloud-identity: ${fn}: issuer must use https`);
  }
  const base = issuer.endsWith("/") ? issuer.slice(0, -1) : issuer;
  return {
    discoveryUrl: `${base}/.well-known/openid-configuration`,
    jwksUrl: `${base}/.well-known/jwks.json`,
  };
}

// ---------------------------------------------------------------------------
// Access-token verification
// ---------------------------------------------------------------------------

/**
 * The issuer config (0.15.0, unchanged): the exact `iss` and the key set,
 * verified by `verifyClerkSessionToken` (RS256).
 */
export interface McpResourceServerConfig {
  /** Realm of the challenge. */
  realm: string;
  /** Absolute URL of this resource's RFC 9728 metadata document. */
  resourceMetadataUrl: string;
  /** Exact `iss` the token must carry. */
  issuer: string;
  /** This resource's identifier: the token's `aud` must contain it. Required, never optional. */
  audience: string;
  /** The key set, or a function returning it (the consumer owns fetching and caching). */
  jwks: ClerkJwks | (() => Promise<ClerkJwks>);
  /** Clock tolerance in seconds for `exp` / `nbf`. Default 5. */
  clockToleranceSeconds?: number;
  /** The consumer's name for the entry point, carried in every refusal. */
  door?: string;
}

/**
 * The provider config (0.42.0): the tenant's authorization server as data.
 * `providerConfig` replaces `issuer`; the issuer, the accepted algorithms and
 * the org claim are derived by `resolveProviderConfig`. The audience stays
 * mandatory. Carrying both `issuer` and `providerConfig` throws.
 */
export interface McpProviderResourceServerConfig {
  /** Realm of the challenge. */
  realm: string;
  /** Absolute URL of this resource's RFC 9728 metadata document. */
  resourceMetadataUrl: string;
  /** The tenant's authorization server. */
  providerConfig: ProviderConfig;
  /** This resource's identifier: the token's `aud` must contain it. Required, never optional. */
  audience: string;
  /** The key set at `resolveProviderConfig(...).jwksUrl`, or a function returning it (the consumer owns fetching and caching). */
  jwks: ProviderJwks | (() => Promise<ProviderJwks>);
  /** Clock tolerance in seconds for `exp` / `nbf`. Default 5. */
  clockToleranceSeconds?: number;
  /** The consumer's name for the entry point, carried in every refusal. */
  door?: string;
}

export type VerifyMcpAccessTokenResult =
  | { ok: true; session: VerifiedClerkSession }
  | ({ ok: false; refusal: IdentityRefusal } & UnauthorizedChallenge)
  | { ok: false; refusal: IdentityRefusal; status: 503 };

/**
 * Verifies the `Authorization` header of an MCP request against this resource.
 *
 * - no header: `401`, `invalid_request`, reason `bearer-missing`
 * - not a non-empty `Bearer` credential: `401`, `invalid_request`, `bearer-malformed`
 * - signature, issuer, audience, expiry or not-before wrong: `401`,
 *   `invalid_token`, `token-invalid` (one answer, so the cause is not an oracle)
 * - key set unreachable: `503`, no challenge, `jwks-unavailable` (an outage is
 *   never reported as a bad credential)
 *
 * A missing issuer, or a missing or non-URL audience, in the config throws: the check is never skipped.
 * A config carrying both `issuer` and `providerConfig` throws. A `providerConfig`
 * that does not resolve (unknown provider, missing setting) is `token-invalid`.
 * `nowMs` is injectable for tests. The token never appears in a result.
 */
export async function verifyMcpAccessToken(
  authorization: string | undefined,
  config: McpResourceServerConfig | McpProviderResourceServerConfig,
  nowMs: number = Date.now(),
): Promise<VerifyMcpAccessTokenResult> {
  const fn = "verifyMcpAccessToken";
  const providerMode = isProviderResourceServerConfig(config);
  if (providerMode) {
    if ((config as { issuer?: unknown }).issuer !== undefined) {
      throw new Error(
        `cloud-identity: ${fn}: a config carries issuer or providerConfig, never both issuer and providerConfig`,
      );
    }
  } else {
    requireNonEmpty(fn, "issuer", config.issuer);
  }
  requireResourceIdentifier(fn, "audience", config.audience);
  requireNonEmpty(fn, "realm", config.realm);
  requireAbsoluteUrl(fn, "resourceMetadataUrl", config.resourceMetadataUrl);
  const door = config.door ?? DEFAULT_DOOR;

  const deny = (
    reason: "bearer-missing" | "bearer-malformed" | "token-invalid",
    error: "invalid_request" | "invalid_token",
    detail: string,
  ): VerifyMcpAccessTokenResult => ({
    ok: false,
    refusal: refusal("CREDENTIAL_REFUSED", reason, door, detail),
    ...unauthorizedChallenge({
      realm: config.realm,
      resourceMetadataUrl: config.resourceMetadataUrl,
      error,
    }),
  });

  if (authorization === undefined || authorization === null || authorization === "") {
    return deny("bearer-missing", "invalid_request", "No Authorization header was presented.");
  }
  const match = /^bearer[ \t]+(\S+)[ \t]*$/i.exec(authorization);
  if (!match || !match[1]) {
    return deny("bearer-malformed", "invalid_request", "The Authorization header is not a Bearer credential.");
  }

  let jwksUnavailable: boolean;
  if (providerMode) {
    let provider: ResolvedProvider;
    try {
      provider = resolveProviderConfig(config.providerConfig);
    } catch {
      // A tenant config that cannot be resolved verifies nothing: the same
      // opaque answer as a bad token, never a fall-through.
      return deny("token-invalid", "invalid_token", "The access token was refused.");
    }
    const verified = await verifyProviderToken(
      match[1],
      provider,
      config.jwks,
      config.audience,
      config.clockToleranceSeconds,
      nowMs,
    );
    if (verified.ok) return { ok: true, session: verified.session };
    jwksUnavailable = verified.reason === "jwks-unavailable";
  } else {
    const verified = await verifyClerkSessionToken(
      match[1],
      {
        issuer: config.issuer,
        jwks: config.jwks,
        audience: config.audience,
        clockToleranceSeconds: config.clockToleranceSeconds,
      },
      nowMs,
    );
    if (verified.ok) return { ok: true, session: verified.session };
    jwksUnavailable = verified.refusal.reason === "jwks-unavailable";
  }

  if (jwksUnavailable) {
    return {
      ok: false,
      status: 503,
      refusal: refusal(
        "CREDENTIAL_REFUSED",
        "jwks-unavailable",
        door,
        "The signing keys could not be retrieved; retry later.",
      ),
    };
  }
  return deny("token-invalid", "invalid_token", "The access token was refused.");
}

/**
 * Whether a resource-server config names its authorization server by
 * `providerConfig` (0.42.0) rather than by `issuer`. Any present
 * `providerConfig` key selects the provider path, so a malformed one is
 * refused there and never falls back to the issuer path.
 */
function isProviderResourceServerConfig(
  config: McpResourceServerConfig | McpProviderResourceServerConfig,
): config is McpProviderResourceServerConfig {
  return typeof config === "object" && config !== null && "providerConfig" in config;
}
