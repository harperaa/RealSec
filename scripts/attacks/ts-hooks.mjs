/**
 * Node module hooks for the attack suite.
 *
 * Lets node:test import the app's TypeScript (Convex functions, lib/) as-is:
 *  - resolve: extensionless relative imports (`./_generated/server`) and the
 *    `@/` path alias;
 *  - load: `.ts`/`.tsx` transpiled with the repo's own `typescript` package
 *    (which elides type-only imports correctly; Node's built-in stripping
 *    does not).
 * No extra dependency, so no install scripts.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const EXTENSIONS = [".ts", ".tsx", ".js", ".mjs"];

function candidate(base) {
  if (path.extname(base) && fs.existsSync(base) && fs.statSync(base).isFile()) return base;
  for (const ext of EXTENSIONS) if (fs.existsSync(base + ext)) return base + ext;
  for (const ext of EXTENSIONS) {
    const index = path.join(base, `index${ext}`);
    if (fs.existsSync(index)) return index;
  }
  return null;
}

// @clerk/nextjs's ESM build uses directory imports that only a bundler can
// resolve; its `errors` entry re-exports these helpers from @clerk/shared.
const ALIASES = { "@clerk/nextjs/errors": "@clerk/shared/error" };

export async function resolve(specifier, context, nextResolve) {
  if (ALIASES[specifier]) return nextResolve(ALIASES[specifier], context);
  let base = null;
  if (specifier.startsWith("@/")) base = path.join(ROOT, specifier.slice(2));
  else if ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL?.startsWith("file:")) {
    base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier);
  }
  if (base && !base.includes(`${path.sep}node_modules${path.sep}`)) {
    const file = candidate(base);
    if (file) return nextResolve(pathToFileURL(file).href, context);
  }
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  if (url.startsWith("file:") && /\.tsx?$/.test(url) && !url.includes("/node_modules/")) {
    const file = fileURLToPath(url);
    const { outputText } = ts.transpileModule(fs.readFileSync(file, "utf8"), {
      fileName: file,
      compilerOptions: {
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
        jsx: ts.JsxEmit.ReactJSX,
        esModuleInterop: true,
      },
    });
    return { format: "module", source: outputText, shortCircuit: true };
  }
  if (url.startsWith("file:") && /\/convex\/_generated\/[^/]+\.js$/.test(url)) {
    // Convex's generated files are ESM; say so instead of letting Node guess.
    return nextLoad(url, { ...context, format: "module" });
  }
  return nextLoad(url, context);
}
