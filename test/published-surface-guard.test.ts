import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

/**
 * Guards the published npm tarball, not the whole repository.
 *
 *   (a) reads the PACKED file list via `npm pack --dry-run --json`
 *       (never the repo tree — files excluded by "files" / .npmignore must
 *       not fail this test, and files included must not escape it either).
 *   (b) asserts no packed file carries a derivable internal reference:
 *       a bare 32-hex id, a sprint identifier (S3.1, B2...), an absolute
 *       /root or /home path, or a path traversing another repo
 *       (vantage-memory/, mcp-server/).
 *   (c) asserts every symbol the built bundle actually exports (parsed from
 *       dist/index.d.ts by extractExportedSymbols below — export blocks, inline
 *       declarations and `export * as ns`; an `export *` fails the test — not a
 *       hand-typed list) is named in the PACKED
 *       documentation: README.md plus every docs/*.md the tarball carries
 *       (README is split under npm's 64 KiB readme limit and links each page;
 *       a docs page that is not packed does not count).
 */

const REPO_ROOT = resolve(__dirname, "..");

// ---------------------------------------------------------------------------
// Shared detector — exercised against real files AND, for the positive
// control, against an in-memory synthetic file so the detector itself is
// proven sensitive without mutating anything on disk.
// ---------------------------------------------------------------------------

interface InternalReferenceMatch {
  path: string;
  pattern: string;
  snippet: string;
}

const INTERNAL_REFERENCE_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "bare-32-hex-id", re: /\b[a-z0-9]{32}\b/ },
  { name: "sprint-identifier", re: /\b[SB]\d+(?:\.\d+)?\b/ },
  { name: "absolute-root-or-home-path", re: /(?:^|[\s"'`(])\/(?:root|home)\// },
  { name: "other-repo-path", re: /vantage-memory\/|mcp-server\// },
];

function findInternalReferences(
  files: Array<{ path: string; content: string }>,
): InternalReferenceMatch[] {
  const hits: InternalReferenceMatch[] = [];
  for (const file of files) {
    for (const { name, re } of INTERNAL_REFERENCE_PATTERNS) {
      const m = file.content.match(re);
      if (m) {
        hits.push({ path: file.path, pattern: name, snippet: m[0] });
      }
    }
  }
  return hits;
}

// Text-ish extensions only — binary packed content (there is none today, but
// this guards against a future binary asset short-circuiting the scan).
const TEXT_EXTENSIONS = [".md", ".json", ".ts", ".js", ".map"];

function isTextFile(path: string): boolean {
  return TEXT_EXTENSIONS.some((ext) => path.endsWith(ext));
}

// ---------------------------------------------------------------------------
// Export-surface extractor for a built `.d.ts` — a pure function so it can be
// unit-tested against real declaration text (see the describe block below).
//
// Forms READ (after block comments and whole-line `//` comments are removed):
//   1. `export { a, b as c, type d }` and `export type { ... }` blocks, with a
//      trailing comma, over several lines, with or without `from "..."`;
//      for `x as y` the exported name is y.
//   2. `export * as ns from "..."` — the exported name is ns.
//   3. Inline declarations at the start of a line, with or without `declare`:
//      `export [declare] [async] [abstract] function|const|let|var|class|
//      interface|type|enum|const enum|namespace NAME`.
// Form NOT readable by text: `export * from "..."`. Its names live in another
// file, so the function THROWS rather than return a surface that silently
// omits them. Not read either: `export default`, `export =`, and
// `declare module` / `declare global` bodies.
// ---------------------------------------------------------------------------

export function extractExportedSymbols(dts: string): string[] {
  const text = dts.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^[ \t]*\/\/.*$/gm, "");

  if (/\bexport\s*\*(?!\s*as\s)/.test(text)) {
    throw new Error(
      "dist/index.d.ts contains `export * from ...`: the exported names live in another file and cannot be judged by text. Replace it with explicit `export { ... }` or teach this extractor to follow it.",
    );
  }

  const symbols = new Set<string>();

  for (const match of text.matchAll(/export\s+(?:type\s+)?\{([^}]*)\}/g)) {
    for (const rawEntry of (match[1] ?? "").split(",")) {
      const entry = rawEntry
        .trim()
        .replace(/^type\s+/, "")
        .trim();
      if (entry.length === 0) continue;
      const aliased = entry.split(/\s+as\s+/);
      symbols.add((aliased[aliased.length - 1] ?? entry).trim());
    }
  }

  for (const match of text.matchAll(/\bexport\s*\*\s*as\s+([A-Za-z_$][\w$]*)/g)) {
    if (match[1]) symbols.add(match[1]);
  }

  const inlineRe =
    /^[ \t]*export\s+(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(?:function|const\s+enum|const|let|var|class|interface|type|enum|namespace)\s*\*?\s*([A-Za-z_$][\w$]*)/gm;
  for (const match of text.matchAll(inlineRe)) {
    if (match[1]) symbols.add(match[1]);
  }

  return [...symbols];
}

function getPackedFiles(): string[] {
  const json = execSync("npm pack --dry-run --json", {
    cwd: REPO_ROOT,
    encoding: "utf-8",
  });
  const parsed = JSON.parse(json) as Array<{ files: Array<{ path: string }> }>;
  return parsed[0].files.map((f) => f.path);
}

describe("published-surface guard", () => {
  let packedPaths: string[];

  beforeAll(() => {
    // Assertion (c) reads the REAL bundle surface from dist/index.d.ts —
    // build fresh so this test never depends on a stale or absent dist/.
    execSync("npm run build", { cwd: REPO_ROOT, stdio: "pipe" });
    packedPaths = getPackedFiles();
  }, 60_000);

  it("packs README.md (sanity check for the rest of this suite)", () => {
    expect(packedPaths).toContain("README.md");
  });

  it("(b) contains no internal reference in any packed file", () => {
    const files = packedPaths.filter(isTextFile).map((path) => ({
      path,
      content: readFileSync(resolve(REPO_ROOT, path), "utf-8"),
    }));

    const hits = findInternalReferences(files);

    expect(hits, hits.map((h) => `${h.path}: ${h.pattern} -> "${h.snippet}"`).join("\n")).toEqual(
      [],
    );
  });

  it("(b) positive control: the detector CAN catch a planted internal reference", () => {
    const files = packedPaths.filter(isTextFile).map((path) => ({
      path,
      content: readFileSync(resolve(REPO_ROOT, path), "utf-8"),
    }));

    // RED: an in-memory copy with a fake 32-char id planted in one file.
    // Nothing on disk is touched — this proves detector sensitivity without
    // any risk of leaving the repository dirty.
    const poisoned = files.map((f, i) =>
      i === 0
        ? {
            ...f,
            content: `${f.content}\n// id abcdef0123456789abcdef0123456789\n`,
          }
        : f,
    );
    const redHits = findInternalReferences(poisoned);
    expect(redHits.length).toBeGreaterThan(0);
    expect(redHits[0]?.pattern).toBe("bare-32-hex-id");

    // GREEN: the same files, unmodified, restored to their real content.
    const greenHits = findInternalReferences(files);
    expect(greenHits).toEqual([]);
  });

  it("(c) every symbol exported by the built bundle is named in the packed docs (README.md + docs/*.md)", () => {
    const dts = readFileSync(resolve(REPO_ROOT, "dist/index.d.ts"), "utf-8");
    const docPaths = [
      "README.md",
      ...packedPaths.filter((p) => p.startsWith("docs/") && p.endsWith(".md")),
    ];
    const readme = docPaths.map((p) => readFileSync(resolve(REPO_ROOT, p), "utf-8")).join("\n");

    // Parse the REAL export surface out of the built declaration file rather
    // than hand-maintaining a symbol list that drifts from the source.
    const symbols = new Set(extractExportedSymbols(dts));

    expect(symbols.size).toBeGreaterThan(0);

    const missing = [...symbols].filter((sym) => !new RegExp(`\\b${sym}\\b`).test(readme));

    expect(
      missing,
      `symbols exported by dist/index.d.ts but not named in ${docPaths.join(" + ")}: ${missing.join(", ")}`,
    ).toEqual([]);
  });
});

describe("extractExportedSymbols (the surface extractor of test (c))", () => {
  // Real material: @vantageos/cloud-identity@0.42.0 package/dist/index.d.ts:79-80
  const REAL_INDEX_LINES = [
    'export { verifyHmacSha256Signature } from "./hmac-signature.js";',
    'export type { HmacSignatureEncoding, HmacSignatureDelivery, VerifyHmacSha256SignatureOptions, VerifyHmacSha256SignatureResult, } from "./hmac-signature.js";',
  ].join("\n");
  // Real material: @vantageos/cloud-identity@0.42.0 package/dist/hmac-signature.d.ts:52
  const REAL_INLINE_LINE =
    "export declare function verifyHmacSha256Signature(delivery: HmacSignatureDelivery, options: VerifyHmacSha256SignatureOptions): Promise<VerifyHmacSha256SignatureResult>;";

  it("pass pole: reads the export blocks of the real index.d.ts, trailing comma included", () => {
    expect(extractExportedSymbols(REAL_INDEX_LINES)).toEqual([
      "verifyHmacSha256Signature",
      "HmacSignatureEncoding",
      "HmacSignatureDelivery",
      "VerifyHmacSha256SignatureOptions",
      "VerifyHmacSha256SignatureResult",
    ]);
  });

  it("block pole: an inline `export declare function` is extracted", () => {
    expect(extractExportedSymbols(REAL_INLINE_LINE)).toEqual(["verifyHmacSha256Signature"]);
  });

  it("reads every inline declaration form, with and without declare", () => {
    const dts = [
      "export declare async function a(): void;",
      "export declare const b: number;",
      "export declare let c: number;",
      "export declare var d: number;",
      "export declare class E {}",
      "export declare abstract class F {}",
      "export declare interface G {}",
      "export declare type H = string;",
      "export declare enum I {}",
      "export declare const enum J {}",
      "export declare namespace K {}",
      "export interface L {}",
      "export type M = string;",
      "export class N {}",
      "export enum O {}",
    ].join("\n");
    expect(extractExportedSymbols(dts)).toEqual([
      "a", "b", "c", "d", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O",
    ]);
  });

  it("an aliased entry `a as b` is the exported name b", () => {
    expect(extractExportedSymbols("export { a as b, type c as d, e };")).toEqual(["b", "d", "e"]);
  });

  it("text inside comments is not an export", () => {
    const dts = "/**\n * export declare function ghost(): void;\n */\n// export declare const phantom = 1;\nexport declare const real: number;";
    expect(extractExportedSymbols(dts)).toEqual(["real"]);
  });

  it("`export * as ns` is the named export ns", () => {
    expect(extractExportedSymbols('export * as ns from "./x.js";')).toEqual(["ns"]);
  });

  it("`export *` cannot be judged by text and fails loudly", () => {
    expect(() => extractExportedSymbols('export * from "./x.js";')).toThrow(/export \*/);
  });
});
