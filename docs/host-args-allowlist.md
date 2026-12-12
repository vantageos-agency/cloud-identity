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
declared argument KEYS of every public function equal a list a human wrote on
purpose. Fail-closed: any new key, whatever its name, is a failure until it is
added to the list.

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
    // one entry per public function, its top-level argument keys
  });
});
```

The assertion throws an `Error` whose message lists every violation (function
name, kind, offending keys). `hostArgsOutsideAllowlist(module, allowlist)`
returns the same findings as data and never throws:
`{ violations: [{ fn, kind, keys? }], skipped: [{ fn, reason }] }`.

The subpath `@vantageos/cloud-identity/host-args-allowlist` exports the same
two functions and has no other dependency.

## What it reads

The package does not depend on `convex`. It reads the shape a Convex
registered function exposes at runtime, duck-typed: `exportArgs()` (a JSON
string describing the args validator) and the `isInternal` flag. An export
without `exportArgs` is not a registered function.

## Rules

- A public function absent from the allowlist: `undeclared-function` (with its keys).
- A top-level key not in its entry: `extra-keys` (with the extra keys).
- An args validator that is not an object, for example `{"type":"any"}`, which
  Convex reports when `args` is omitted (any argument is accepted), or one that
  cannot be read: `args-not-object`.
- An allowlist entry naming a function the module does not export as a public
  registered function: `stale-allowlist-entry`, so the list cannot rot.
- Internal functions (`isInternal`) are not callable by a client: not checked,
  listed in `skipped` with reason `internal`. Non-function exports are listed
  with reason `not-a-registered-function`.
- A registered function that does not say it is internal is checked as public.

## Keys only

Only the TOP LEVEL of each args object is read. Nested object fields are not
inspected and need not appear in the allowlist: the caller's tenant enters a
function through a top-level argument key. A nested field named like a tenant
is not caught by this check.
