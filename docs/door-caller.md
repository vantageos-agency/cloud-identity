# Who is calling a door, and the namespace read assertion

`resolveDoorCaller(auth, deps, options)` answers who calls a consumer's door (a
Convex query, mutation or action). The consumer passes its host's auth object
(`ctx.auth`) and the reads of its own tables; it never reads the identity and
takes no decision about it. Added in 0.49.0.

## The answers

`resolveDoorCaller` resolves to a `DoorCaller`, a union told apart by `kind`:

| `kind` | Caller | Carries |
|---|---|---|
| `anonymous` | no identity | `refusal` |
| `no-organisation` | verified identity naming no organisation | `subject`, `refusal` |
| `member` | person in an organisation | `subject`, `actorName`, `org`, `principal`, `role` |
| `org-admin` | the same, with an admin role | as `member` |
| `operator-admin` | admin of the operator organisation, on a door that says `access: "read"` | as `member` |
| `claimless-service-account` | the fleet service account with no claim | `subject`, `principal` (`fleet`) |
| `service-for-org` | the service account limited to one organisation | `subject`, `principal` (`service`), `org` |
| `service-for-person` | the service account carrying a verified person | `subject` (the person), `actorName`, `org`, `principal` (`person`), `role`, `isOrgAdmin` |

The service account is recognised by its subject before any organisation claim
is read, so an organisation claim on its token neither upgrades nor downgrades
it. A subject that a service-account row carries but that does not hold (not
named by the operator organisation, inactive, unstamped) is refused, never
served as an ordinary member.

`anonymous` and `no-organisation` are absences, not grants. A door states the
kinds it serves with `requireCallerKind(who, door, allowed)`, which returns the
caller narrowed to them:

```ts
const who = requireCallerKind(await callerOf(ctx, "tasks:rename"), "tasks:rename", [
  "member",
  "org-admin",
]);
```

An absence that is not listed is refused with the refusal it carries, unchanged;
any other unlisted kind is refused `standing-not-allowed`. `anonymous` is
refused whatever the list says.

## What the consumer supplies

Build these lookups in a function of your own and hand its result over whole;
the example above calls such an adapter `callerOf`.

`DoorCallerDeps`:

- `orgLookups.orgById`: the organisation mapping row by permanent ID. Return the
  package's `OrgMappingRow`; map your own service-account column to
  `serviceAccountId`. Throw on two rows for one ID.
- `principalLookups`: `personById`, `organisationById`, `orgKindOf`.
- `serviceAccountLookups.serviceAccountsBySubject`: the stored service-account
  rows carrying a verified subject (`{ id, orgId, active, subject }`).
- `personTokenByHash`: needed only where a door accepts `verifiedPerson`.

`DoorCallerOptions`: `door`, `adminRoles`, `access`, `actingOrgId`,
`verifiedOrg`, `verifiedPerson`, `now`.

`verifiedOrg` and `verifiedPerson` are believed from the service account only;
anyone else presenting one is refused `claim-not-trusted`. Pass the claim
object as received: a `verifiedOrg` with no `orgId` is refused rather than
read as no claim. `actingOrgId` only narrows the service account. Both must be
what your transport verified, never a value the end client chose.

A person's token must carry the organisation's permanent ID; a token stamped
with a slug only is refused `person-token-no-org`. A call that also presents an
agent proof or an acting name is judged by `checkPersonCallShape`, which the
consumer still calls.

`service-for-org` carries a `service` principal in that organisation, so
`assertTargetBelongsTo` admits that organisation's rows and no other. For the
operator organisation it refuses (`reserved-fleet-scope`).

## Doors reserved to the service account

`requireServiceAccountCaller(auth, deps, options)` takes
`ServiceAccountCallerOptions` (`{ door, actingOrgId? }`) and returns a
`ServiceAccountCaller` (`{ subject, principal }`) or throws. A person, an
operator admin and a service account acting for an organisation are refused
`standing-not-allowed`.

## Namespace reads

`assertNamespaceRead(oauthCtx, namespace, door?)` is the read counterpart of
`assertNamespaceWrite`, over `namespaceReadPrefixes`, with the same path
boundary and master rules. A caller that is not master is refused an absent
namespace (`namespace-invalid`), an empty prefix list (`no-read-prefixes`) and
a namespace outside its prefixes (`namespace-read-denied`). A `"*"` entry in a
prefix list is not a wildcard.
