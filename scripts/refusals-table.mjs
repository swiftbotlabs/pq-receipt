// Rewrites the README "Refused on chain" block (between the REFUSALS markers) from docs/REFUSALS.json (the latest `npm run refusals`,
// normally ReceiptBook v4) and docs/REFUSALS-v3.json (the 1 Dec run on v3). Reads files only; fails if a run is not all-reverted.
//   node scripts/refusals-table.mjs
import { readFileSync, writeFileSync, existsSync } from "node:fs";

const rd = (f) => JSON.parse(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
const readme = new URL("../README.md", import.meta.url);
const runs = [];
if (existsSync(new URL("../docs/REFUSALS.json", import.meta.url))) runs.push(["docs/REFUSALS.json", rd("docs/REFUSALS.json")]);
if (existsSync(new URL("../docs/REFUSALS-v3.json", import.meta.url))) runs.push(["docs/REFUSALS-v3.json", rd("docs/REFUSALS-v3.json")]);
const seen = new Set();
const books = { "0x56656ec9779ded1ac113f215a982b6076c2242e4": "v4", "0xd979d6924c1a20b6ee5aa21d2459acccf5d25f1b": "v3" };
let out = "";
for (const [file, r] of runs) {
  const book = String(r.book).toLowerCase();
  if (seen.has(book)) continue; seen.add(book);
  const ok = r.refusals.every((x) => x.status === "reverted") && r.receiptsBefore === r.receiptsAfter;
  if (!ok) { console.error(`${file}: not every stamp reverted, or the receipt count changed: not publishing it`); process.exit(1); }
  const v = books[book] || book;
  out += `\`npm run refusals\` sent ${r.refusals.length} bad stamps to ReceiptBook ${v} (\`${r.book}\`) as real transactions. Each reverted and nothing was\n`;
  out += `stored (receipt count ${r.receiptsBefore} before and after; [${file}](${file})):\n\n| Bad stamp | Expected error | Transaction (explore.qore.network, Testnet) |\n|---|---|---|\n`;
  for (const x of r.refusals) out += `| ${x.refusal} | \`${x.expectedError}\` | \`${x.tx}\` |\n`;
  out += "\n";
}
const s = readFileSync(readme, "utf8");
const a = s.indexOf("<!-- REFUSALS:BEGIN"), b = s.indexOf("<!-- REFUSALS:END -->");
if (a < 0 || b < 0) { console.error("README markers missing"); process.exit(1); }
const head = s.slice(0, s.indexOf("\n", a) + 1);
writeFileSync(readme, head + out.trimEnd() + "\n" + s.slice(b));
console.log(`README refusals block: ${seen.size} run(s)`);
