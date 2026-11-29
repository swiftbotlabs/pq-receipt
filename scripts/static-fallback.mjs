// Writes a static, no-JavaScript copy of the sample receipt check into web/index.html (inside #root, so React replaces it when JS runs).
// A reader or crawler without JavaScript (or with a slow RPC) still sees the verified receipt. Re-run after any new sample receipt:
//   node scripts/static-fallback.mjs     (runs `receipt verify` on docs/samples/release-notes-v2.txt, read-only)
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const out = execFileSync("npx", ["tsx", "scripts/receipt.ts", "verify", "docs/samples/release-notes-v2.txt"], { encoding: "utf8" });
const j = JSON.parse(out.slice(out.indexOf("{"), out.lastIndexOf("}") + 1));
if (!j.receipts?.length || !j.receipts.every((r) => r.mlDsa87Valid)) throw new Error("sample receipts do not verify: not writing a fallback");
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const when = new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC";
const card = (r) => `<div class="card"><div class="row"><b>Receipt #${esc(r.id)} <span class="pill">${r.kind === "qorex" ? "QoreX" : "CLI"}</span></b><span class="mut">ReceiptBook <code>${esc(r.book)}</code></span></div>
<ul class="checks"><li class="ok">✓ ML-DSA-87 signature valid (re-verified from the chain's event data)</li><li class="ok">✓ signed by the key registered for the signer</li><li class="${r.keyStillCurrent ? "ok" : "bad"}">${r.keyStillCurrent ? "✓ the signer still uses that key" : "✗ the signer has rotated its key since"}</li></ul>
<dl><dt>Signer</dt><dd><code>${esc(r.signer)}</code></dd><dt>Transaction</dt><dd><code>${esc(r.tx)}</code></dd></dl></div>`;
const html = `<!-- STATIC:BEGIN (scripts/static-fallback.mjs) --><main>
<p class="eyebrow">PQ Receipt · QoreChain testnet</p><h1>Who signed this file?</h1>
<p class="lede">Post-quantum receipts for files: the file's SHA-256 plus an ML-DSA-87 signature, checked on chain by QoreChain's PQC precompiles before it is stored.</p>
<h2>Sample: <code>release-notes-v2.txt</code>, signed in QoreX</h2>
<p class="mut">SHA-256 <code>${esc(j.docHash)}</code>. ${j.receipts.length} receipt(s), checked read-only from the chain by <code>npm run receipt -- verify</code> on ${when}. With JavaScript on, this page checks them again live in your browser, with a one-bit-flip control that must fail.</p>
${j.receipts.map(card).join("\n")}
<p class="mut">Check it yourself: <code>npm run receipt -- verify docs/samples/release-notes-v2.txt</code> in <a href="https://github.com/swiftbotlabs/pq-receipt">github.com/swiftbotlabs/pq-receipt</a>.</p>
</main><!-- STATIC:END -->`;
const p = new URL("../web/index.html", import.meta.url);
let s = readFileSync(p, "utf8");
s = /<!-- STATIC:BEGIN[\s\S]*?STATIC:END -->/.test(s) ? s.replace(/<!-- STATIC:BEGIN[\s\S]*?STATIC:END -->/, html) : s.replace('<div id="root"></div>', `<div id="root">${html}</div>`);
writeFileSync(p, s);
console.log(`static fallback written: ${j.receipts.length} receipts, ${when}`);
