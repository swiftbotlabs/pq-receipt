#!/usr/bin/env node
/**
 * pq-receipt-verify: check a PQ Receipt straight from QoreChain, with nothing of ours in the path (no server, no web app, no key).
 *
 *   npx -y github:swiftbotlabs/pq-receipt#v1.1.0 <file>            every receipt for this exact file
 *   npx -y github:swiftbotlabs/pq-receipt#v1.1.0 --sha256 <hex>    the same, from a SHA-256 you already have
 *   npx -y github:swiftbotlabs/pq-receipt#v1.1.0 --sample          the repository's sample (docs/samples/release-notes-v2.txt)
 *
 * For each receipt it reads, from the public EVM RPC only: the stored record, the Stamped event (public key + signature), the message
 * the signer signed (stampMessage or qorexMessage), and the signer's key status from the PQC Key Status precompile (0x...0a02:
 * registered, algorithm, public key, possessionProven). It then verifies the ML-DSA-87 signature HERE with @noble/post-quantum, and
 * as a control flips one bit of the message: that copy must fail, or the check itself is broken and the run fails.
 * Exit 0 = PASSED (at least one receipt, every one valid). Exit 1 = BLOCKED, with the reason on the last line.
 * Options: --rpc <url> (default https://evm-testnet.qore.host), --book <0x...> (default: every ReceiptBook in deployments/testnet.json),
 *          --json (machine output only), EXPECT_SIGNER=0x.. (pass only if that account signed with a key it still uses).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createPublicClient, http, parseAbi, keccak256, hexToBytes, decodeAbiParameters, encodeFunctionData } from "viem";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const has = (k) => args.includes(k);
const here = (p) => new URL(`../${p}`, import.meta.url);
const RPC = opt("--rpc") || process.env.QORE_EVM_RPC_URL || "https://evm-testnet.qore.host";
const dep = JSON.parse(readFileSync(here("deployments/testnet.json"), "utf8"));
const BOOKS = opt("--book") ? [opt("--book")] : [dep.receiptBook, ...(dep.previous || [])];
const PQC_STATUS = "0x0000000000000000000000000000000000000a02";
const ML_DSA_87 = 1; // QoreChain algorithm id for ML-DSA-87, as ReceiptBook.ML_DSA_87
const say = (s) => { if (!has("--json")) console.log(s); };

const ABI = parseAbi([
  "function receiptsFor(bytes32 docHash) view returns (uint256[])",
  "function stampMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function qorexMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time, uint8 kind))",
  "function keyCurrent(uint256 id) view returns (bool)",
  "function revoked(uint256 id) view returns (bool)",
  "event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature)",
]);
const V1 = parseAbi(["function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time))"]);

let file, docHash;
if (has("--sha256")) { docHash = "0x" + opt("--sha256").replace(/^0x/, "").toLowerCase(); file = "(hash given)"; }
else {
  file = has("--sample") ? "docs/samples/release-notes-v2.txt" : args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--rpc" && args[args.indexOf(a) - 1] !== "--book");
  if (!file) { console.error("usage: pq-receipt-verify <file> | --sha256 <hex> | --sample  [--rpc url] [--book 0x..] [--json]"); process.exit(2); }
  docHash = "0x" + createHash("sha256").update(readFileSync(has("--sample") ? here(file) : file)).digest("hex");
}
if (!/^0x[0-9a-f]{64}$/.test(docHash)) { console.error("BLOCKED: not a SHA-256: " + docHash); process.exit(1); }

const pub = createPublicClient({ transport: http(RPC, { retryCount: 3, timeout: 30_000 }) });
const block = (why) => { console.error(`BLOCKED: ${why} (file ${file}, SHA-256 ${docHash})`); process.exit(1); };

async function keyStatus(account) {
  const { data } = await pub.call({ to: PQC_STATUS, data: encodeFunctionData({ abi: parseAbi(["function pqcKeyStatus(address)"]), args: [account] }) });
  const [registered, alg, pubkey, possessionProven] = decodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }], data);
  return { registered, alg, keyHash: keccak256(pubkey), possessionProven };
}

const chainId = await pub.getChainId().catch((e) => block(`RPC ${RPC} unreachable: ${e.shortMessage || e.message}`));
say(`PQ Receipt check, read-only from ${RPC} (EVM chain id ${chainId})`);
say(`file ${file}\nSHA-256 ${docHash}\n`);
const out = [];
for (const B of BOOKS) {
  const ids = await pub.readContract({ address: B, abi: ABI, functionName: "receiptsFor", args: [docHash] });
  for (const id of ids) {
    let r;
    try { r = await pub.readContract({ address: B, abi: ABI, functionName: "receipt", args: [id] }); }
    catch { r = { ...(await pub.readContract({ address: B, abi: V1, functionName: "receipt", args: [id] })), kind: 0 }; }
    const ev = (await pub.getContractEvents({ address: B, abi: ABI, eventName: "Stamped", args: { docHash }, fromBlock: r.blockNumber, toBlock: r.blockNumber }))
      .find((l) => l.args.id === id);
    if (!ev) { out.push({ book: B, id: String(id), ok: false, why: `Stamped event not found in block ${r.blockNumber}` }); continue; }
    const { signer, pubkey, signature, keyHash } = ev.args;
    const msg = hexToBytes(await pub.readContract({ address: B, abi: ABI, functionName: r.kind === 1 ? "qorexMessage" : "stampMessage", args: [signer, docHash] }));
    const flipped = msg.slice(); flipped[flipped.length - 1] ^= 1;
    const sigOk = ml_dsa87.verify(hexToBytes(signature), msg, hexToBytes(pubkey));
    const controlFails = !ml_dsa87.verify(hexToBytes(signature), flipped, hexToBytes(pubkey));
    const ks = await keyStatus(signer);
    const keyCurrent = await pub.readContract({ address: B, abi: ABI, functionName: "keyCurrent", args: [id] });
    let isRevoked = false;
    try { isRevoked = await pub.readContract({ address: B, abi: ABI, functionName: "revoked", args: [id] }); } catch { /* books before v4 have no revocation */ }
    const rec = { book: B, id: String(id), kind: r.kind === 1 ? "qorex" : "direct", signer, tx: ev.transactionHash, block: String(r.blockNumber),
      time: new Date(Number(r.time) * 1000).toISOString(), mlDsa87Valid: sigOk, oneBitFlipRejected: controlFails,
      keyHashMatchesEvent: keccak256(pubkey) === keyHash && keyHash === r.keyHash,
      signerKeyNow: { registered: ks.registered, mlDsa87: ks.alg === ML_DSA_87, possessionProven: ks.possessionProven, sameKey: ks.keyHash === keyHash },
      keyStillCurrent: keyCurrent, revoked: isRevoked };
    rec.ok = sigOk && controlFails && rec.keyHashMatchesEvent;
    out.push(rec);
    say(`receipt #${rec.id} in ReceiptBook ${B} (${rec.kind}), block ${rec.block}, ${rec.time}`);
    say(`  signer ${signer}   tx ${rec.tx}`);
    say(`  ${sigOk ? "OK " : "BAD"} ML-DSA-87 signature verified here (@noble/post-quantum), ${hexToBytes(signature).length} bytes`);
    say(`  ${controlFails ? "OK " : "BAD"} control: the same signature on a message with one bit flipped is rejected`);
    say(`  ${rec.keyHashMatchesEvent ? "OK " : "BAD"} key hash in the event = key hash in the stored receipt`);
    say(`  ${ks.possessionProven && ks.registered && ks.alg === ML_DSA_87 ? "OK " : "-- "} signer's key now (0x0a02): registered ${ks.registered}, ML-DSA-87 ${ks.alg === ML_DSA_87}, possessionProven ${ks.possessionProven}, same key ${ks.keyHash === keyHash}`);
    say(`  ${keyCurrent ? "OK " : "-- "} contract keyCurrent(${rec.id}) = ${keyCurrent}`);
    say(`  ${isRevoked ? "REVOKED by its signer (a signed revocation checked on chain)" : "OK  not revoked"}`);
  }
}
if (has("--json")) console.log(JSON.stringify({ rpc: RPC, chainId, file, docHash, receipts: out }, null, 1));
if (!out.length) block("no receipt for this exact file: nobody stamped it, or it changed since");
const bad = out.filter((x) => !x.ok);
if (bad.length) block(`receipt ${bad.map((x) => x.id).join(", ")} does not verify${bad.some((x) => x.oneBitFlipRejected === false) ? " (the one-bit control passed: the checker is broken)" : ""}`);
const live = out.filter((x) => !x.revoked);
if (!live.length) block("every receipt for this file was revoked by its signer");
const want = (process.env.EXPECT_SIGNER || "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
const ok = want.length ? live.filter((x) => want.includes(x.signer.toLowerCase()) && x.keyStillCurrent) : live;
if (!ok.length) block(`no valid receipt from ${want.join(", ")} with a key still in use`);
console.error(`PASSED: ${ok.length} valid ML-DSA-87 receipt(s)${want.length ? ` from ${want.join(", ")}` : ""}, each re-verified here with a failing one-bit control`);
