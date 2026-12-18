import { execSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { build } from "esbuild";
import { beforeAll, describe, expect, it } from "vitest";

/**
 * The identity route ships on two subpaths, measured with esbuild from the
 * published `exports` map, the method `test/machine-caller-subpath.test.ts`
 * uses:
 *
 *   - `./machine-identity`: the exchange, the JWKS and the Convex provider
 *     entry. Runs at the consumer's token endpoint; carries `jose`.
 *   - `./machine-identity-claims`: the helper a Convex function calls. Reads
 *     `ctx.auth`, so it needs neither `jose` nor `zod`, and never `@clerk`.
 */

const REPO_ROOT = resolve(__dirname, "..");
const PKG = JSON.parse(readFileSync(resolve(REPO_ROOT, "package.json"), "utf-8"));

async function bundle(spec: string, entry: string) {
  const r = await build({
    stdin: {
      contents: `import { ${entry} } from "${spec}"; export const f = ${entry};`,
      resolveDir: REPO_ROOT,
      loader: "js",
    },
    bundle: true,
    write: false,
    platform: "neutral",
    format: "esm",
    metafile: true,
    logLevel: "silent",
    mainFields: ["module", "main"],
    conditions: ["import"],
  });
  const inputs = Object.keys(r.metafile.inputs);
  return { bytes: r.outputFiles[0].contents.length, inputs, of: (pkg: string) => inputs.filter((i) => i.includes(`node_modules/${pkg}`)) };
}

function entryFor(name: string) {
  return {
    import: { types: `./dist/${name}.d.ts`, default: `./dist/${name}.js` },
    require: { types: `./dist/cjs/${name}.d.ts`, default: `./dist/cjs/${name}.js` },
    default: `./dist/${name}.js`,
  };
}

beforeAll(() => {
  const built = resolve(REPO_ROOT, "dist/machine-identity-claims.js");
  if (!existsSync(built) || !readFileSync(built, "utf-8").includes("resolveMachineCallerFromAuth")) {
    execSync("npx tsc", { cwd: REPO_ROOT, stdio: "ignore" });
  }
}, 120_000);

describe("./machine-identity and ./machine-identity-claims subpaths", () => {
  it("the exports map declares both, import + require + default", () => {
    expect(PKG.exports["./machine-identity"]).toEqual(entryFor("machine-identity"));
    expect(PKG.exports["./machine-identity-claims"]).toEqual(entryFor("machine-identity-claims"));
  });

  it("the Convex-side helper bundles no @clerk, no jose and no zod module", async () => {
    const b = await bundle("@vantageos/cloud-identity/machine-identity-claims", "resolveMachineCallerFromAuth");
    expect(b.of("@clerk")).toEqual([]);
    expect(b.of("jose")).toEqual([]);
    expect(b.of("zod")).toEqual([]);
    console.log(`[bundle] ./machine-identity-claims resolveMachineCallerFromAuth: ${b.bytes} bytes, ${b.inputs.length} inputs`);
  });

  it("the exchange bundles no @clerk module (jose is expected there)", async () => {
    const b = await bundle("@vantageos/cloud-identity/machine-identity", "createMachineIdentityIssuer");
    expect(b.of("@clerk")).toEqual([]);
    expect(b.of("jose").length).toBeGreaterThan(0);
    console.log(
      `[bundle] ./machine-identity createMachineIdentityIssuer: ${b.bytes} bytes, ${b.of("jose").length} jose / ${b.of("zod").length} zod / ${b.of("@clerk").length} @clerk modules`,
    );
  });

  it("the exchange stays off the root (jose); the Convex-side helper is on the root as the SAME function", async () => {
    const rootMod = await import("../dist/index.js");
    const claimsMod = await import("../dist/machine-identity-claims.js");
    expect("createMachineIdentityIssuer" in rootMod).toBe(false);
    expect("MachineIdentityConfigError" in rootMod).toBe(false);
    expect(rootMod.resolveMachineCallerFromAuth).toBe(claimsMod.resolveMachineCallerFromAuth);
    expect(rootMod.machineCallerFromIdentity).toBe(claimsMod.machineCallerFromIdentity);
  });

  it("docs/machine-identity.md names every runtime export of both subpaths and the provider entry", async () => {
    const doc = readFileSync(resolve(REPO_ROOT, "docs/machine-identity.md"), "utf-8");
    const issuerMod = await import("../dist/machine-identity.js");
    const claimsMod = await import("../dist/machine-identity-claims.js");
    for (const name of [...Object.keys(issuerMod), ...Object.keys(claimsMod)]) expect(doc, name).toContain(name);
    expect(doc).toContain("customJwt");
    expect(doc).toContain("auth.config.ts");
  });
});

describe("the argument route is marked superseded, not removed", () => {
  const src = readFileSync(resolve(REPO_ROOT, "src/machine-caller.ts"), "utf-8");

  function docBlockBefore(marker: string): string {
    const at = src.indexOf(marker);
    expect(at, marker).toBeGreaterThan(-1);
    const open = src.lastIndexOf("/**", at);
    return src.slice(open, at);
  }

  it("the module note and both resolvers point new consumers at the identity route", () => {
    expect(src.slice(0, src.indexOf("import "))).toMatch(/Superseded for new consumers[\s\S]*machine-identity/);
    for (const marker of [
      "export async function resolveConvexMachineCaller(",
      "export async function resolveConvexMachineCallerFromDigest(",
    ]) {
      expect(docBlockBefore(marker)).toMatch(/Superseded for new consumers[\s\S]*machine-identity/);
    }
  });

  it("both resolvers are still exported", async () => {
    const mod = await import("../dist/machine-caller.js");
    expect(typeof mod.resolveConvexMachineCaller).toBe("function");
    expect(typeof mod.resolveConvexMachineCallerFromDigest).toBe("function");
  });
});
