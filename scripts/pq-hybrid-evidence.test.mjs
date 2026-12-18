// Post-quantum key-exchange evidence.
//
// Reuses the OS's existing PQ tooling (scripts/pq-check.mjs: HYBRID,
// handshake(), opensslOffersHybrid()) to show, with real TLS handshakes, that:
//
//   - a CLASSICAL baseline (the kind of `ecdhCurve` override the OS forbids)
//     negotiates a classical group and so FAILS the post-quantum bar; and
//   - RealSec's runtime, left at Node's defaults, negotiates the hybrid
//     X25519MLKEM768 and so PASSES.
//
// The guard scripts/tls-pq-guard.test.mjs is what keeps RealSec at that default
// (no code may set an ecdhCurve / groups option). See docs/security/POST-QUANTUM.md.
//
// Network- and runtime-gated: skips (never fails) when OpenSSL is below 3.5
// (cannot offer the hybrid) or a handshake cannot reach the reference host.
import { test } from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import { HYBRID, handshake, opensslOffersHybrid } from "./pq-check.mjs";

// A well-known host that offers the hybrid group in its TLS 1.3 key shares.
const PQ_HOST = "cloudflare.com";

/** One handshake that forces a single classical curve — the legacy baseline. */
function classicalHandshake(host, curve = "X25519", timeoutMs = 8000) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, ecdhCurve: curve }, () => {
      resolve({ group: socket.getEphemeralKeyInfo?.()?.name ?? null });
      socket.end();
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ error: "timeout" });
    });
    socket.on("error", (err) => resolve({ error: err.message }));
  });
}

const canHybrid = opensslOffersHybrid();

test("this runtime can offer the post-quantum hybrid (OpenSSL >= 3.5)", (t) => {
  if (!canHybrid) {
    return t.skip(`OpenSSL ${process.versions.openssl} is below 3.5; it cannot offer ${HYBRID}`);
  }
  assert.ok(canHybrid);
});

test("classical baseline fails the PQ bar: a forced classical curve is not hybrid", async (t) => {
  if (!canHybrid) return t.skip("runtime cannot offer the hybrid");
  const res = await classicalHandshake(PQ_HOST);
  if (res.error) return t.skip(`no network to ${PQ_HOST}: ${res.error}`);
  assert.notEqual(res.group, HYBRID, `classical baseline unexpectedly negotiated ${res.group}`);
  assert.match(res.group ?? "", /^(X25519|X448|P-\d{3}|secp)/, `expected a classical group, got ${res.group}`);
  t.diagnostic(`classical baseline negotiated ${res.group} (would FAIL the PQ bar)`);
});

test("RealSec passes: Node's defaults negotiate the hybrid X25519MLKEM768", async (t) => {
  if (!canHybrid) return t.skip("runtime cannot offer the hybrid");
  const res = await handshake(PQ_HOST);
  if (res.error) return t.skip(`no network to ${PQ_HOST}: ${res.error}`);
  assert.equal(res.group, HYBRID, `expected ${HYBRID}, negotiated ${res.group}`);
  t.diagnostic(`RealSec default negotiated ${res.group} (PASS)`);
});
