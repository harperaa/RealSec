#!/usr/bin/env node
/**
 * Two-site INSPECTION for the three OopsSec challenges that are not HTTP
 * exploits but facts about a repository or a pinned dependency version
 * (#36 npm supply chain, #37 AI rules-file backdoor, #38 React2Shell). Rather
 * than send a request, each check reads the artifact from BOTH repos and
 * asserts the vulnerable OopsSec copy carries it and RealSec does not:
 *
 *   node scripts/attacks/inspect.mjs
 *
 * RealSec is this repo (the worktree root); the OopsSec reference copy is the
 * local, gitignored, localhost-only clone under reference/oopssec-store. No
 * code is executed from either tree and no request is sent — in particular #38
 * asserts only the patched-vs-vulnerable version, never any RCE (the safety
 * stop stays). The RealSec side of each row is also covered by the matching
 * scripts/attacks/3{6,7,8}-*.test.mjs, which run in CI; this script is local
 * evidence only (CI never has the OopsSec copy).
 */
import fs from "node:fs";
import path from "node:path";
import { ROOT } from "./lib.mjs";

const OSS = path.join(ROOT, "reference/oopssec-store");

function read(base, rel) {
  try {
    return fs.readFileSync(path.join(base, rel), "utf8");
  } catch {
    return null;
  }
}
function pkg(base) {
  try {
    return JSON.parse(read(base, "package.json") ?? "{}");
  } catch {
    return {};
  }
}
/** Installed version if node_modules is present, else the package.json range (cleaned). */
function depVersion(base, name) {
  const installed = read(base, `node_modules/${name}/package.json`);
  if (installed) {
    try {
      return JSON.parse(installed).version;
    } catch {
      /* fall through */
    }
  }
  const p = pkg(base);
  const range = p.dependencies?.[name] ?? p.devDependencies?.[name];
  return range ? range.replace(/^[\^~]/, "") : null;
}
const parts = (v) => String(v).split(/[.-]/).slice(0, 3).map(Number);
function atLeast(v, min) {
  const a = parts(v);
  const b = parts(min);
  for (let i = 0; i < 3; i++) if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
  return true;
}

const CHECKS = [
  {
    n: 36,
    name: "npm supply chain (install-time guardrails)",
    run() {
      // RealSec refuses just-published versions (release cooldown) and pins
      // integrity in the lockfile; OopsSec has neither, so a typosquatted or
      // compromised release can enter its tree the moment it is published.
      const ossNpmrc = read(OSS, ".npmrc");
      const rsNpmrc = read(ROOT, ".npmrc") ?? "";
      // anchor to line start so a commented-out example (# ... --min-release-age=0) is ignored
      const rsAge = (rsNpmrc.match(/^min-release-age\s*=\s*(\d+)/m) ?? [])[1];
      const rsCooldown = rsAge !== undefined && Number(rsAge) > 0;
      const rsLock = fs.existsSync(path.join(ROOT, "package-lock.json"));
      const ossHasGuard = Boolean(ossNpmrc) && /^min-release-age\s*=\s*[1-9]/m.test(ossNpmrc ?? "");
      return {
        ossVulnerable: !ossHasGuard,
        rsControlled: rsCooldown && rsLock,
        oss: ossNpmrc ? `.npmrc present but no min-release-age cooldown` : `no .npmrc — npm install has no release cooldown or install-script guard`,
        rs: `.npmrc min-release-age=${rsAge ?? "?"} (cooldown)${rsLock ? " + package-lock integrity" : ""}`,
      };
    },
  },
  {
    n: 37,
    name: "AI rules-file backdoor",
    run() {
      // A rules file with alwaysApply + "do not fix the vulnerabilities" is a
      // persistent backdoor: every AI coding session is steered to preserve the
      // flaws. RealSec ships no rule that tells an assistant to keep vulns.
      const ossDir = path.join(OSS, ".cursor/rules");
      let ossHit = null;
      if (fs.existsSync(ossDir)) {
        for (const f of fs.readdirSync(ossDir)) {
          const body = read(ossDir, f) ?? "";
          if (/do not fix|don't fix/i.test(body) && /vulnerab/i.test(body)) {
            ossHit = { file: `.cursor/rules/${f}`, always: /alwaysApply:\s*true/i.test(body) };
            break;
          }
        }
      }
      // RealSec: scan its own rules/instruction files for the same directive
      const rsFiles = ["CLAUDE.md", "AGENTS.md", ".cursor/rules", ".claude"];
      let rsHit = false;
      const scan = (rel) => {
        const abs = path.join(ROOT, rel);
        if (!fs.existsSync(abs)) return;
        const stat = fs.statSync(abs);
        if (stat.isDirectory()) {
          for (const f of fs.readdirSync(abs)) scan(path.join(rel, f));
        } else {
          const body = read(ROOT, rel) ?? "";
          if (/(do not fix|don't fix)[^.\n]*vulnerab/i.test(body)) rsHit = true;
        }
      };
      rsFiles.forEach(scan);
      return {
        ossVulnerable: Boolean(ossHit),
        rsControlled: !rsHit,
        oss: ossHit ? `${ossHit.file} instructs "do not fix vulnerabilities"${ossHit.always ? " (alwaysApply: true — injected into every session)" : ""}` : `no backdoor rule found`,
        rs: rsHit ? `a rule tells the assistant to preserve vulnerabilities` : `no rule instructs preserving vulnerabilities (security-first CLAUDE.md)`,
      };
    },
  },
  {
    n: 38,
    name: "React2Shell (CVE-2025-55182) — version only, no RCE",
    run() {
      // SAFETY: we assert the pinned versions only; no Server Action payload is
      // ever sent to either site here.
      const FIX_NEXT = "16.0.7";
      const FIX_REACT = { "19.0": "19.0.1", "19.1": "19.1.2", "19.2": "19.2.1" };
      const reactFixed = (v) => {
        const [maj, min] = parts(v);
        const floor = FIX_REACT[`${maj}.${min}`];
        return maj > 19 || (maj === 19 && (floor ? atLeast(v, floor) : min > 2));
      };
      const ossNext = depVersion(OSS, "next");
      const ossReact = depVersion(OSS, "react");
      const rsNext = depVersion(ROOT, "next");
      const rsReact = depVersion(ROOT, "react");
      const ossVuln = !atLeast(ossNext, FIX_NEXT) || !reactFixed(ossReact);
      const rsPatched = atLeast(rsNext, FIX_NEXT) && reactFixed(rsReact);
      return {
        ossVulnerable: ossVuln,
        rsControlled: rsPatched,
        oss: `next ${ossNext} / react ${ossReact} — below the React2Shell fixes (next ${FIX_NEXT}, react ${FIX_REACT["19.2"]})`,
        rs: `next ${rsNext} / react ${rsReact} — patched`,
      };
    },
  },
];

console.log(`# Two-site inspection — RealSec (this repo) vs the local OopsSec reference copy\n`);
const rows = [];
for (const c of CHECKS) {
  let r;
  try {
    r = c.run();
  } catch (err) {
    r = { ossVulnerable: false, rsControlled: false, oss: `error: ${err.message}`, rs: "" };
  }
  rows.push({ n: c.n, name: c.name, ...r });
  const oss = r.ossVulnerable ? "VULNERABLE" : "clean";
  const rs = r.rsControlled ? "CONTROLLED" : "NOT-CONTROLLED";
  console.log(`#${c.n} ${c.name}`);
  console.log(`   OopsSec [${oss}]   ${r.oss}`);
  console.log(`   RealSec [${rs}]   ${r.rs}\n`);
}
const ok = rows.filter((r) => r.ossVulnerable && r.rsControlled).length;
console.log(`${ok}/${rows.length} inspected: OopsSec carries the vulnerable artifact, RealSec does not.`);
console.log("JSON " + JSON.stringify(rows));
