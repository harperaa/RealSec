// Poll a localhost URL every 2 s until it answers 200, for at most N seconds.
// Usage: node scripts/parity/wait-ready.mjs http://localhost:3210/ [90]
const url = new URL(process.argv[2] ?? "http://localhost:3210/");
if (url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
  console.error("localhost only");
  process.exit(2);
}
const deadline = Date.now() + Number(process.argv[3] ?? 90) * 1000;
while (Date.now() < deadline) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
    if (res.status === 200) {
      console.log(`ready ${url}`);
      process.exit(0);
    }
  } catch {
    // not up yet
  }
  await new Promise((r) => setTimeout(r, 2000));
}
console.error(`not ready after timeout: ${url}`);
process.exit(1);
