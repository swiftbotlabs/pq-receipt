/**
 * refusals.ts - put the contract's refusals on chain, as real reverted transactions a juror can open in the explorer.
 *
 *   npm run refusals            sends 3 bad stamps to ReceiptBook (deployments/<network>.json), each with a fixed gas limit so it is
 *                               mined and reverts on chain instead of being stopped by gas estimation:
 *     1. forged signature   stamp(docHash, a real ML-DSA-87 signature with one bit flipped)            -> BadSignature
 *     2. wrong document     stamp(docHash B, a valid signature made for document A)                   -> BadSignature
 *     3. wrong signer       stampFor(the QoreX account, docHash, a signature made by THIS account's key) -> BadSignature
 * Before each send it runs eth_call and prints the revert reason it expects; after, it checks status = reverted and that no receipt
 * was stored (count unchanged). Output: one JSON line per refusal (tx hash, expected error) + docs/REFUSALS.json.
 * Needs QORE_MNEMONIC (the command-line account) and an open EVM window, like `stamp`. Costs a little testnet QOR gas only.
 */
import { readFileSync, writeFileSync } from "node:fs";
try { process.loadEnvFile(".env"); } catch {}
import { createHash } from "node:crypto";
import { deriveUnifiedAccount, getNetwork, pqcSign } from "@qorechain/sdk";
import { createPublicClient, createWalletClient, http, parseAbi, toHex, hexToBytes, defineChain, type Hex, type Address } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const NET = (process.env.QORE_NETWORK ?? "testnet") as "testnet" | "mainnet";
const EVM_RPC = process.env.QORE_EVM_RPC_URL?.trim() || (NET === "testnet" ? "https://evm-testnet.qore.host" : "https://evm.qore.host");
const dep = JSON.parse(readFileSync(new URL(`../deployments/${NET}.json`, import.meta.url), "utf8"));
const B = dep.receiptBook as Address;
const QOREX_SIGNER = "0xf0b48e8350ea03f975315703a2b7e568eae651d9" as Address; // the QoreX account (README), a different key
const ABI = parseAbi([
  "function stampMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function qorexMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function stamp(bytes32 docHash, bytes pqSig) returns (uint256)",
  "function stampFor(address signer, bytes32 docHash, bytes pqSig) returns (uint256)",
  "function count() view returns (uint256)",
  "error BadSignature()", "error NoPqcKey(address account)", "error KeyNotProven(address account)", "error WrongAlgorithm(uint8 algorithmId)",
  "error PrecompileFailed(address precompile)", "error AlreadyStamped(uint256 id)",
]);
const m = process.env.QORE_MNEMONIC?.trim();
if (!m) throw new Error("set QORE_MNEMONIC");
const acc = await deriveUnifiedAccount(m);
const pub = createPublicClient({ transport: http(EVM_RPC) });
const chain = defineChain({ id: await pub.getChainId(), name: "QoreChain " + NET, nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 }, rpcUrls: { default: { http: [EVM_RPC] } } });
const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
const h = (s: string) => ("0x" + createHash("sha256").update(`pq-receipt refusal demo ${s} ${new Date().toISOString()}`).digest("hex")) as Hex;

const docA = h("A"), docB = h("B");
const msgA = await pub.readContract({ address: B, abi: ABI, functionName: "stampMessage", args: [acc.evm as Address, docA] });
const good = pqcSign(acc.pqc.secretKey, hexToBytes(msgA));
const flipped = good.slice(); flipped[100] ^= 0x01;
const qmsg = await pub.readContract({ address: B, abi: ABI, functionName: "qorexMessage", args: [QOREX_SIGNER, docA] });
const wrongKey = pqcSign(acc.pqc.secretKey, hexToBytes(qmsg)); // signed by the CLI account's key, claimed for the QoreX account

const cases: { name: string; fn: "stamp" | "stampFor"; args: readonly unknown[] }[] = [
  { name: "forged signature (one bit flipped)", fn: "stamp", args: [docA, toHex(flipped)] },
  { name: "valid signature, but for another document", fn: "stamp", args: [docB, toHex(good)] },
  { name: "signature by a key that is not the named signer's", fn: "stampFor", args: [QOREX_SIGNER, docA, toHex(wrongKey)] },
];
const out = [];
const before = await pub.readContract({ address: B, abi: ABI, functionName: "count" });
for (const c of cases) {
  let expected = "";
  try { await pub.simulateContract({ account: w.account, address: B, abi: ABI, functionName: c.fn, args: c.args as any }); expected = "NO REVERT (unexpected)"; }
  catch (e: any) { expected = e?.cause?.data?.errorName || e?.shortMessage || String(e).slice(0, 120); }
  if (expected.startsWith("NO REVERT")) throw new Error(`${c.name}: the contract would accept it; not sending`);
  const hash = await w.writeContract({ address: B, abi: ABI, functionName: c.fn, args: c.args as any, gas: 3_000_000n });
  const rc = await pub.waitForTransactionReceipt({ hash });
  const row = { refusal: c.name, call: c.fn, expectedError: expected, tx: hash, block: rc.blockNumber.toString(), status: rc.status };
  console.log(JSON.stringify(row)); out.push(row);
  if (rc.status !== "reverted") throw new Error(`${c.name}: tx ${hash} did not revert`);
}
const after = await pub.readContract({ address: B, abi: ABI, functionName: "count" });
if (after !== before) throw new Error(`receipt count changed ${before} -> ${after}`);
writeFileSync(new URL("../docs/REFUSALS.json", import.meta.url), JSON.stringify({ book: B, network: NET, receiptsBefore: before.toString(), receiptsAfter: after.toString(), refusals: out }, null, 1) + "\n");
console.log(`OK: ${out.length} refusals on chain, all reverted; receipts stored before ${before}, after ${after}`);
