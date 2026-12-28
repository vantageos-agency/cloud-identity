/**
 * @vantageos/cloud-identity — public surface.
 *
 * Framework-agnostic building blocks for multi-tenant authorization:
 * tenant resolution, membership requirement, row filtering and bearer
 * validation.
 */

export { timingSafeEqual, sha256Hex } from "./crypto.js";
export {
  passesScopeFilter,
  scopeFilterList,
  scopeFilterGet,
  isMasterScope,
  isWildcardScope,
  namespaceMatchesPrefix,
  LEGACY_WILDCARD_CTX,
  type ScopeFilterable,
} from "./scope-filter.js";
export { validateMasterBearer } from "./bearer-validation.js";
export type {
  OAuthCtx,
  ScopeProfile,
  NamespacePrefix,
  FromAllowListEntry,
  ValidateMasterBearerResult,
} from "./types.js";

// 0.2.0 — Domain-tenancy layer (additive)
export {
  workspaceSchema,
  workspaceMemberSchema,
  workspaceRoleSchema,
  tenantContextSchema,
  ScopeViolationError,
  getEffectiveTenantId,
  decodeUnverifiedBearer,
} from "./tenancy-domain.js";
export type {
  Workspace,
  WorkspaceMember,
  WorkspaceRole,
  TenantContext,
  ScopeViolationPayload,
  BearerPayload,
} from "./tenancy-domain.js";

// Organization-membership guard (unified session + bearer + self-host contract)
export { requireTenantId, resolveTenantIdOrAbsent } from "./org-guard.js";
// A host-verified identity (e.g. Convex `ctx.auth.getUserIdentity()`) -> its tenant
export {
  requireSessionPersonFromIdentity,
  requireSubjectFromIdentity,
  requireTenantFromIdentity,
  tenantFromIdentityOrAbsent,
} from "./tenant-from-identity.js";
export type { IdentityTenantAbsenceReason, IdentityTenantResolution, SessionPerson } from "./tenant-from-identity.js";
// Tenancy guard: a host's public functions declare no argument key outside an allowlist
export { hostArgsOutsideAllowlist, assertHostArgsWithinAllowlist } from "./host-args-allowlist.js";
export type {
  HostArgsReport,
  HostArgsSkipped,
  HostArgsViolation,
  HostArgsViolationKind,
} from "./host-args-allowlist.js";
export type {
  TenantAbsence,
  TenantAbsenceReason,
  TenantResolution,
  SessionIdentity,
  TenantSource,
  DeploymentMode,
} from "./org-guard.js";

// 0.4.0 — Human-path resolver (Clerk-shaped session -> { tenant, subject, role })
export {
  humanAccountRoleSchema,
  normalizeVerifiedHumanSession,
  requireHumanRole,
  resolveHumanRoleOrRefusal,
} from "./human-path.js";
export type {
  RequiredHumanRole,
  RoleRefusal,
  RoleRefusalReason,
  RoleResolution,
  HumanAccountRole,
  ClerkSessionLike,
  ResolvedHumanIdentity,
} from "./human-path.js";

// Presented-bearer resolution — the opaque-token trust boundary for a
// NON-MASTER credential. The package's single answer to "who is calling"
// for a presented bearer; consumers must not keep a local variant.
export {
  validatePresentedBearer,
  resolvePresentedDigest,
  requireAgentScopedIdentity,
  storedBearerRowSchema,
} from "./presented-bearer.js";
export type {
  StoredBearerRow,
  AgentPresence,
  ResolvedBearerIdentity,
  AgentScopedIdentity,
  ValidatePresentedBearerResult,
  RequireAgentScopedResult,
  PresentedBearerDeps,
  PresentedBearerInternalReason,
} from "./presented-bearer.js";

// 0.21.4 — A service calling Convex: the machine credential travels as a
// function argument (Convex functions receive no request headers) and is
// resolved by the same core as `validatePresentedBearer`.
// 0.25.0 — the digest entry point: a Convex function receives sha256Hex(credential),
// never the credential (an argument-validation error echoes every argument).
export {
  resolveConvexMachineCaller,
  resolveConvexMachineCallerFromDigest,
  mintMachineCredential,
} from "./machine-caller.js";
export type {
  ConvexMachineCallerInput,
  ConvexMachineCallerDigestInput,
  ConvexMachineCallerDeps,
  ConvexMachineCallerResult,
  MintedMachineCredential,
} from "./machine-caller.js";

// 0.42.0 — the identity route: a Convex function reads the machine caller from
// ctx.auth (an identity minted by `./machine-identity`), never from an argument.
// The exchange itself (jose) stays on its subpath, off the root.
export {
  machineCallerFromIdentity,
  resolveMachineCallerFromAuth,
  MACHINE_IDENTITY_CLAIMS,
  MACHINE_PRINCIPAL,
} from "./machine-identity-claims.js";
export type {
  MachineCallerFromIdentityOptions,
  MachineCallerFromIdentityResult,
  MachineIdentityAuth,
} from "./machine-identity-claims.js";

// 0.8.0 — Authorize a PERSON: Clerk session -> verified organisation -> a code
// bound to both; the exchange that redeems it; the OIDC documents.
export {
  startAuthorize,
  resumeAuthorize,
} from "./authorize-flow.js";
export type {
  AuthorizeClient,
  ClerkOrgMembership,
  AuthorizationCodeRecord,
  AuthorizationCodeStore,
  ConsumeCodeResult,
  AuthorizeConfig,
  AuthorizeDeps,
  AuthorizeOutcome,
  OrgPickerModel,
  ResumeInput,
} from "./authorize-flow.js";
export {
  resolveClerkSessionForFormPost,
  resolveClerkSessionFromRequest,
  resumeAuthorizeFromRequest,
} from "./clerk-handshake.js";
export type {
  ClerkSessionForFormPostOptions,
  ClerkSessionFromRequest,
  ClerkSessionFromRequestOptions,
  ResumeFromRequestOutcome,
} from "./clerk-handshake.js";

// 0.20.0 — the standing of a resolved org scope: one reading of "isMaster".
export {
  scopeStanding,
  hasFleetRead,
  requireStanding,
  requireFleetStanding,
  // 0.20.1 — the service account apart from the internal opt-in; a verified bearer context.
  isServiceAccountScope,
  requireServiceAccountStanding,
  bearerStanding,
} from "./scope-standing.js";
export type {
  ScopeStanding,
  StandingScope,
  BearerStanding,
  StandingBearer,
} from "./scope-standing.js";

// Resource read — standing of an MCP caller reading a resource (`resources/read`).
export { judgeResourceReadCaller } from "./resource-read-standing.js";
export type { ResourceReadCaller, ResourceReadAdmission } from "./resource-read-standing.js";

// 0.20.0 — one entry from verified claims to org + person + role + admin.
export {
  resolveCallerFromClaims,
  // 0.47.0 — the standing gate of an admin of the operator organisation.
  requireOperatorAdminStanding,
  readOrgRoleClaim,
  claimsAnOrganisation,
} from "./caller-from-claims.js";
export type {
  CallerFromClaimsDeps,
  CallerFromClaimsOptions,
  CallerFromClaimsResult,
  OperatorStandingCaller,
} from "./caller-from-claims.js";
// An agent bound by ID to its human owner: the agent twin of the entry above.
export { resolveCallerFromAgentCredential } from "./agent-caller.js";
export type {
  AgentCallerCredential,
  AgentCallerDeps,
  AgentCallerOptions,
  AgentCallerResult,
} from "./agent-caller.js";
// The agent behind a write the fleet service account makes on its behalf.
export {
  resolveAgentWriter,
  resolveAgentWriterFromIdentity,
  resolveOperatorAgentWriterFromIdentity,
} from "./agent-writer.js";
export type {
  AgentWriterClaim,
  AgentWriterInput,
  AgentWriterDeps,
  AgentWriterOptions,
  AgentWriterFromIdentityInput,
  AgentWriterFromIdentityDeps,
  AgentWriterFromIdentityResult,
  OperatorAgentWriterInput,
  OperatorAgentWriterResult,
  ServiceAccountIdentityLookups,
  ServiceAccountRow,
  TransportAuth,
} from "./agent-writer.js";
// Who the caller of a door is, and the doors reserved to the fleet service account.
export { resolveDoorCaller, requireCallerKind, requireServiceAccountCaller } from "./door-caller.js";
export type {
  DoorCaller,
  DoorCallerDeps,
  DoorCallerOptions,
  ServiceAccountCaller,
  ServiceAccountCallerOptions,
} from "./door-caller.js";
// The agent a person acts as: the one active agent that designates them, or the person.
export { resolvePersonalAgent } from "./personal-agent.js";
export type {
  PersonalAgentDeps,
  PersonalAgentInput,
  PersonalAgentOptions,
  PersonalAgentResult,
  PersonalAgentRow,
  PersonalAgentStayReason,
} from "./personal-agent.js";
// Person scope inside an organisation: after organisation isolation
// (`filterTargetsBelongingTo`), keep the rows whose scope key is in the scope
// the person presents. Who sees which keys is the consumer's data.
export { filterTargetsInPersonScope } from "./person-scope.js";
export type {
  PersonScope,
  PersonScopeDeps,
  PersonScopeOptions,
  PersonScopeResult,
} from "./person-scope.js";
export {
  exchangeAuthorizationCode,
  exchangeRefreshToken,
  issueRefreshToken,
  REFRESH_TOKEN_TTL_MS,
} from "./token-exchange.js";
export type {
  AuthorizedTokenClaims,
  ExchangeInput,
  ExchangeDeps,
  ExchangeResult,
  ConsumeRefreshResult,
  RefreshExchangeDeps,
  RefreshExchangeInput,
  RefreshExchangeResult,
  RefreshTokenIssueDeps,
  RefreshTokenRecord,
  RefreshTokenStore,
} from "./token-exchange.js";
export { verifyClerkSessionToken } from "./clerk-session.js";
export type {
  ClerkJwk,
  ClerkJwks,
  ClerkSessionVerifierConfig,
  VerifiedClerkSession,
  VerifyClerkSessionResult,
} from "./clerk-session.js";
export { buildDiscoveryDocument, buildUserInfo } from "./oidc.js";
export type {
  DiscoveryConfig,
  DiscoveryDocument,
  DiscoveryResult,
  ClerkUserLike,
  UserInfo,
  UserInfoResult,
} from "./oidc.js";
export { oauthErrorFor, pkceChallengeFromVerifier } from "./authorize-shared.js";
export type {
  AuthorizeRefusal,
  AuthorizeRefusalReason,
} from "./authorize-shared.js";

// 0.9.0 — The person principal: a verified sign-in (person + organisation) as
// pure data, the own-name actor rule, the tenant compare and the writer-role
// assertion. Every consumer wires a person the same way.
export {
  PERSON_ACTOR_PREFIX,
  PersonRefusalError,
  personActorName,
  isPersonActorName,
  personTokenRecordSchema,
  resolvePersonPrincipal,
  resolvePersonActingName,
  checkPersonCallShape,
  resolvePersonTenantAccess,
  resolveWriterRole,
  requireWriterRole,
  selectWriterRoles,
  resolveWriterRoleForOrg,
} from "./person-principal.js";
export type {
  PersonRefusal,
  PersonRefusalCode,
  PersonRefusalReason,
  PersonTokenRecord,
  PersonPrincipal,
  OrganisationState,
  PersonPrincipalDeps,
  PersonPrincipalResult,
  PersonActingNameResult,
  PersonAccessResult,
  WriterRoleListSource,
  SelectedWriterRoles,
} from "./person-principal.js";

// 0.30.0 — The ordinary member scope, built from a resolved organisation and a
// verified principal.
export { memberScopeFrom, memberScopeOfPerson } from "./member-scope.js";
export type {
  MemberScope,
  MemberScopeOrg,
  MemberActor,
  MemberScopeOptions,
  MemberScopeResult,
} from "./member-scope.js";

// 0.47.0 — A verified person before any organisation.
export { resolvePersonSubjectFromIdentity, resolvePersonWithoutOrganisation } from "./person-without-organisation.js";
export type {
  PersonSubjectDeps,
  PersonDoorOptions,
  PersonSubjectResult,
  PersonWithoutOrganisationDeps,
  PersonWithoutOrganisationResult,
} from "./person-without-organisation.js";

// 0.21.5 — Support access: a time-bounded, audited grant instead of membership
export { buildSupportGrant, resolveSupportAccess } from "./support-access.js";
export type {
  StoredSupportGrant,
  BuildSupportGrantInput,
  BuildSupportGrantPolicy,
  BuildSupportGrantResult,
  SupportAccessEvent,
  SupportAccessDeps,
  SupportAccessOptions,
  SupportAccessResult,
} from "./support-access.js";

// 0.23.0 — Agent link: an explicit, revocable, directional channel between one agent
// of an organisation and one agent of another, granted by an admin of the TARGET side
export { buildAgentLink, resolveAgentLink } from "./agent-link.js";
export type {
  StoredAgentLink,
  AgentLinkLookups,
  BuildAgentLinkInput,
  BuildAgentLinkDeps,
  BuildAgentLinkResult,
  AgentLinkEvent,
  ResolveAgentLinkInput,
  ResolveAgentLinkDeps,
  ResolveAgentLinkResult,
} from "./agent-link.js";

// 0.22.0 — May a typed name be treated as the acting agent? One pure decision on
// the caller already resolved by ID; a typed name never overrides it.
export { decideActingClaim } from "./acting-claim.js";
export type {
  ActingCaller,
  ActingClaimMode,
  ActingClaimInput,
  ActingClaimRefusal,
  ActingClaimRefusalCode,
  ActingClaimRefusalReason,
  ActingClaimResult,
  ActingClaimVia,
} from "./acting-claim.js";

// 0.10.0 — Identity gaps closed in the package so consumers adapt, never copy.
export { IdentityRefusalError, noOrganisationRefusal } from "./identity-refusal.js";
export type {
  IdentityRefusal,
  IdentityRefusalCode,
  IdentityRefusalReason,
} from "./identity-refusal.js";
export {
  resolveMinRole,
  assertMinRole,
  mapRoleClaim,
  // 0.37.0 — a decision on a set of token scopes.
  resolveScopeGrant,
  hasScopeGrant,
  assertScopeGrant,
  filterByScopeGrant,
} from "./role-policy.js";
export type {
  MinRoleInput,
  MinRoleResult,
  MapRoleClaimInput,
  MapRoleClaimResult,
  ScopePolicy,
  ScopeGrantInput,
  ScopeGrantResult,
} from "./role-policy.js";
export {
  isRowInTenant,
  resolveMembership,
  requireOrgAdmin,
  membershipRecordSchema,
  // 0.37.0 — token/args workspace cross-check.
  checkWorkspaceMatchesToken,
  requireWorkspaceMatchesToken,
} from "./tenant-membership.js";
export type {
  WorkspaceMatchResult,
  MembershipRecord,
  ResolvedMembership,
  ResolveMembershipInput,
  ResolveMembershipResult,
  RequireOrgAdminInput,
} from "./tenant-membership.js";
export { assertNamespaceWrite, assertNamespaceRead } from "./namespace-write.js";
export { timingSafeEqualSync, assertSecretSync } from "./secret-compare-sync.js";

// 0.11.0 — The acting principal by ID and the target checked by ID. A name is
// a display label: it never selects a row and never authorises one.
// 0.12.0 — assertOrgAdmin: the org-admin proof on a principal resolved by ID.
export {
  actingCredentialSchema,
  principalRowSchema,
  organisationRowSchema,
  resolveActingPrincipal,
  assertTargetBelongsTo,
  filterTargetsBelongingTo,
  assertOrgAdmin,
  assertPrincipalListed,
  assertAgentOwnedBy,
  assertRecipientAddressable,
  resolveCallerStanding,
} from "./principal-by-id.js";
export type {
  ActingCredential,
  PrincipalRow,
  OrganisationRow,
  PrincipalLookups,
  OrgKind,
  OrgKindLookups,
  ActingPrincipalKind,
  ActingPrincipal,
  ResolveActingPrincipalResult,
  TargetIds,
  AssertTargetOptions,
  AssertTargetResult,
  FilterTargetsResult,
  AssertOrgAdminOptions,
  AssertOrgAdminResult,
  PrincipalIdList,
  AssertPrincipalListedOptions,
  AssertPrincipalListedResult,
  AssertAgentOwnedByOptions,
  AssertAgentOwnedByResult,
  RecipientIds,
  RecipientLookups,
  AssertRecipientAddressableOptions,
  AssertRecipientAddressableResult,
  CallerCredential,
  AssertCallerStandingOptions,
  CallerStanding,
} from "./principal-by-id.js";

// 0.15.0 — Resource-server primitives: RFC 9728 protected resource metadata,
// the RFC 6750 401 challenge, issuer discovery URLs and MCP access-token
// verification bound to this resource. Replaces the standalone resource-server
// package; one identity layer.
export {
  buildProtectedResourceMetadata,
  unauthorizedChallenge,
  deriveClerkDiscoveryUrls,
  verifyMcpAccessToken,
} from "./resource-server.js";
export type {
  ProtectedResourceMetadataConfig,
  ProtectedResourceMetadata,
  UnauthorizedChallengeConfig,
  UnauthorizedChallenge,
  ClerkDiscoveryUrls,
  McpResourceServerConfig,
  VerifyMcpAccessTokenResult,
} from "./resource-server.js";

// 0.43.0 — Provider adapters: the tenant's authorization server (Clerk, Convex
// Auth, Auth0, Keycloak, WorkOS, Supabase, Better Auth) as configuration;
// issuer, discovery and JWKS URLs and accepted algorithms derived, never fetched.
export {
  PROVIDER_IDS,
  readProviderOrgId,
  resolveProviderConfig,
} from "./resource-server.js";
export type {
  McpProviderResourceServerConfig,
  ProviderAlgorithm,
  ProviderConfig,
  ProviderId,
  ProviderJwk,
  ProviderJwks,
  ResolvedProvider,
} from "./resource-server.js";

// 0.16.0 — An organisation is its permanent ID: the credential's org_id claim to
// the org's mapping row, the ID comparisons and the operator org. Labels
// (slugs) never select or prove an org; no option turns that on. The
// label-to-ID derivation is exported only as
// `resolveOrgIdForLabelBackfillOnly`, for a one-off backfill, and as
// `resolveProvisioningLabel` (0.20.0), the one boundary where an operator's
// provisioning input names an organisation by label.
export {
  sameOrg,
  isFleetStamp,
  sameTenantStamp,
  resolveOrgFromClaim,
  readOrganisationById,
  resolveOrgIdForLabelBackfillOnly,
  resolveProvisioningLabel,
  findOperatorOrg,
  orgMappingRowSchema,
} from "./org-by-id.js";
export type {
  OrgRef,
  OrgMappingRow,
  OrgMappingLookups,
  ResolvedOrg,
  ResolveOrgFromClaimOptions,
  ResolveOrgFromClaimResult,
  OrganisationByIdResult,
  OrgIdAbsence,
  OrgIdAbsenceReason,
  OrgIdResolution,
  ProvisioningLabelResult,
  OperatorOrgLookups,
  FindOperatorOrgOptions,
  OperatorOrgResult,
} from "./org-by-id.js";

// 0.18.0 — Session to tenant: `{ principal, orgId }` from a verified access token,
// built on `verifyMcpAccessToken`, or a typed refusal. A downstream server never
// reads a raw claim.
export { resolveTenantFromAccessToken } from "./tenant-from-token.js";
export type {
  TokenPrincipal,
  ResolveTenantFromAccessTokenResult,
} from "./tenant-from-token.js";

// 0.21.6 — Clerk membership sync, store-agnostic: Svix webhook verification, the
// membership event parsed to ids and an event time, the ordering decision, the
// owner-membership lookup, and the backfill plan. The consumer keeps only its
// HTTP route and its own table reads and writes.
export {
  verifySvixWebhook,
  clerkMembershipEvent,
  decideMembershipEvent,
  membershipPersonLookups,
  planMembershipReconcile,
} from "./membership-sync.js";
// 0.28.0 — generic HMAC-SHA256 body-signature verification (Web Crypto, constant time).
export { verifyHmacSha256Signature } from "./hmac-signature.js";
export type {
  HmacSignatureEncoding,
  HmacSignatureDelivery,
  VerifyHmacSha256SignatureOptions,
  VerifyHmacSha256SignatureResult,
} from "./hmac-signature.js";
export type {
  SvixDelivery,
  VerifySvixWebhookOptions,
  VerifySvixWebhookResult,
  MembershipEvent,
  ClerkMembershipEventResult,
  StoredMembershipState,
  StoredMembershipRead,
  MembershipLookupResult,
  DecideMembershipEventResult,
  MembershipRow,
  ClerkMembershipRow,
  PlanMembershipReconcileOptions,
  MembershipUpsert,
  MembershipTombstone,
  MembershipReconcilePlan,
} from "./membership-sync.js";

// Unreleased — agent tool roles: one pure decision for `tools/list` (filter) and
// `tools/call` (refuse). Deny by default, TOOL_ROLE_DENIED with a reason per
// branch; a failed role-store read is TOOL_ROLE_UNRESOLVED, never "all tools".
export { decideToolRole, filterGrantedTools } from "./tool-role.js";
export type {
  ToolRoleRefusalCode,
  ToolRoleRefusalReason,
  ToolRoleRefusal,
  ToolMode,
  ToolDeclaration,
  ToolRoleDomainGrant,
  ToolRole,
  ToolRoleLookup,
  ToolRoleDecision,
  ToolRoleOptions,
} from "./tool-role.js";

// Email-domain admission: a person with a VERIFIED primary email on a listed
// domain is admitted to one tenant organisation without a Clerk membership.
export {
  withEmailDomainAdmission,
  parseEmailDomains,
  readVerifiedPrimaryEmail,
} from "./email-domain-admission.js";
export type {
  PrimaryEmail,
  ClerkUserEmailShape,
  EmailDomainAdmissionOptions,
} from "./email-domain-admission.js";
