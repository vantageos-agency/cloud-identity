# Host argument allowlist

Part of the `@vantageos/cloud-identity` documentation. Start at the [README](../README.md).

## The gap it closes

The tenancy contract is that a host function derives the tenant from the
verified identity (`requireTenantFromIdentity`) and accepts NO caller-supplied
tenant. A test that looks for an argument named `tenantId` does not enforce
that: a function declaring `args: { org: v.optional(v.string()) }` and reading
`args.org ?? requireTenantFromIdentity(...)` takes the caller's tenant under
another name and passes it.

`hostArgsOutsideAllowlist` and `assertHostArgsWithinAllowlist` assert the
declared argument KEY PATHS of every public function equal a list a human wrote
on purpose. Fail-closed: any new field, whatever its name and however deep, is a
failure until it is added to the list. The same wrapper one level down
(`schedule: v.object({ ..., org: v.optional(v.string()) })`, read as
`args.schedule.org`) is caught as `schedule.org`.

## Use, in a Convex host test

```ts
import { test } from "vitest";
import { assertHostArgsWithinAllowlist } from "@vantageos/cloud-identity";
import * as host from "../convex/draftEngine";

test("the host declares no argument key outside the allowlist", () => {
  assertHostArgsWithinAllowlist(host, {
    getSettings: [],
    listMailboxes: [],
    getContact: ["mailbox", "correspondent"],
    setSettings: ["environment", "models.drafting", "models.triage", "testAllowlist"],
    // one entry per public function, every leaf path of its arguments
  });
});
```

The assertion throws an `Error` whose message lists every violation (function
name, kind, offending paths). `hostArgsOutsideAllowlist(module, allowlist)`
returns the same findings as data and never throws:
`{ violations: [{ fn, kind, keys? }], skipped: [{ fn, reason }] }`.

The subpath `@vantageos/cloud-identity/host-args-allowlist` exports the same
two functions and has no other dependency.

## What it reads

The package does not depend on `convex`. It reads the shape a Convex
registered function exposes at runtime, duck-typed: `exportArgs()` (a JSON
string describing the args validator) and the `isInternal` flag. An export
without `exportArgs` is not a registered function.

## Paths

The validator is walked through `object` fields, the element of an `array`,
and every member of a `union` (an optional field is the same as the field). Each
LEAF contributes one path, and every leaf must be listed:

- `environment`, `models.drafting`: an object's fields are joined with `.`.
- `items[].sub`: a field of the objects in an array of objects.
- `tags`: an array of scalars is just the field.
- an object with no fields (`{}`) is a leaf at its own path.
- a union contributes the paths of all its members.

Listing an intermediate object (`models`) does not stand for its fields: list
the leaves, so a field added later fails.

## Opaque fields

A `record` or `any` validator accepts keys no list can pin. It is reported as
`opaque-field` unless the entry declares it opaque on purpose with a path ending
in `.*`: `"payload.*"` accepts a `record` or `any` at `payload`, and nothing
below it is compared. A `<path>.*` with no `record`/`any` at `<path>` is stale.

## Rules

- A public function absent from the allowlist: `undeclared-function` (with its paths).
- A declared leaf path, at any depth, not in its entry: `extra-paths` (with the extra paths).
- A `record` or `any` at a path whose entry lacks `<path>.*`: `opaque-field` (with the paths).
- An args validator that is not an object, for example `{"type":"any"}`, which
  Convex reports when `args` is omitted (any argument is accepted), or one that
  cannot be read: `args-not-object`.
- An allowlist entry naming a function the module does not export as a public
  registered function: `stale-allowlist-entry`. A path in an entry that the
  function's validator does not carry: `stale-allowlist-entry` with that path in
  `keys`. So the list cannot rot.
- Internal functions (`isInternal`) are not callable by a client: not checked,
  listed in `skipped` with reason `internal`. Non-function exports are listed
  with reason `not-a-registered-function`.
- A registered function that does not say it is internal is checked as public.

## What it does not read

Only the declared validator is read. A host handler that reads a value from
somewhere other than its arguments is outside this check, and so is a path the
allowlist lists on purpose: the list is the human decision.
