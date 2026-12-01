/**
 * receipt.ts - post-quantum document receipts on QoreChain.
 *
 *   npm run receipt -- stamp <file>          hash the file (SHA-256), sign the ReceiptBook message with the account's ML-DSA-87 key,
 *                                            and record it on chain (the contract verifies the signature with precompile 0x0a01)
 *   npm run receipt -- verify <file>         every receipt for this file: re-verify each ML-DSA-87 signature locally from the
 *                                            Stamped event (public key + signature), and ask the chain whether the key is still current
 *   npm run receipt -- revoke <file>         withdraw this account's receipt for the file (ReceiptBook v4+): a fresh ML-DSA-87
 *                                            signature over revokeMessage(id), checked on chain against the key registered now
 *   npm run receipt -- deploy                deploy ReceiptBook from the QORE_MNEMONIC account (run `forge build` first)
 *   npm run receipt -- link <nonce>          one hybrid-signed (secp256k1 + ML-DSA-87) native self-send carrying <nonce> as memo
 *   npm run receipt -- relay <request.json>  record a receipt signed in QoreX (the web app's "Stamp with QoreX" file) with stampFor;
 *                                            any account can relay it: the ML-DSA-87 signature binds the signer and the document
 *
 * Account: QORE_MNEMONIC (m/44'/60'/0'/0/0; its ML-DSA-87 key is derived from it). Contract: RECEIPT_BOOK. Network: QORE_NETWORK.
 * Stamping is an EVM tx: the account needs a registered ML-DSA-87 key and an open EVM window (npm run window register / open).
 */
import { readFileSync, writeFileSync } from "node:fs";
// .env is optional: `verify` needs no settings at all; stamping, relaying and deploying read QORE_MNEMONIC from it.
try { process.loadEnvFile(".env"); } catch {}
import { createHash } from "node:crypto";
import { StargateClient } from "@cosmjs/stargate";
import { EthNativeSigner, deriveUnifiedAccount, getNetwork, pqcSign, pqcVerify } from "@qorechain/sdk";
import { createPublicClient, createWalletClient, http, parseAbi, parseEventLogs, toHex, hexToBytes, keccak256, defineChain, encodeFunctionData, decodeAbiParameters, type Hex, type Address } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const NET = (process.env.QORE_NETWORK ?? "testnet") as "testnet" | "mainnet";
const n = getNetwork(NET);
const EVM_RPC = process.env.QORE_EVM_RPC_URL?.trim() || (NET === "testnet" ? "https://evm-testnet.qore.host" : "https://evm.qore.host");
const REST = process.env.QORE_REST_URL?.trim() || n.endpoints.rest, RPC = process.env.QORE_RPC_URL?.trim() || n.endpoints.rpc;
const ABI = parseAbi([
  "function stampMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function stamp(bytes32 docHash, bytes pqSig) returns (uint256)",
  "function receiptsFor(bytes32 docHash) view returns (uint256[])",
  "function qorexMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function stampFor(address signer, bytes32 docHash, bytes pqSig) returns (uint256)",
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time, uint8 kind))",
  "function keyCurrent(uint256 id) view returns (bool)",
  "function revokeMessage(uint256 id) view returns (bytes)",
  "function revoke(uint256 id, bytes pqSig)",
  "function revoked(uint256 id) view returns (bool)",
  "event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature)",
]);

async function account() {
  const m = process.env.QORE_MNEMONIC?.trim();
  if (!m) throw new Error("set QORE_MNEMONIC (see .env.example)");
  return deriveUnifiedAccount(m);
}
const fileHash = (f: string) => ("0x" + createHash("sha256").update(readFileSync(f)).digest("hex")) as Hex;
function deployed(): { receiptBook: string; block: string; previous?: string[] } | undefined {
  try { return JSON.parse(readFileSync(new URL(`../deployments/${NET}.json`, import.meta.url), "utf8")); } catch { return undefined; }
}
function book(): Address {
  // Default: our latest deployment on this network (deployments/<network>.json, written by `deploy`); RECEIPT_BOOK overrides it.
  const a = process.env.RECEIPT_BOOK?.trim() || deployed()?.receiptBook || "";
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error("set RECEIPT_BOOK to the deployed ReceiptBook address");
  return a as Address;
}
async function clients() {
  const pub = createPublicClient({ transport: http(EVM_RPC) });
  const chain = defineChain({ id: await pub.getChainId(), name: "QoreChain " + NET, nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 }, rpcUrls: { default: { http: [EVM_RPC] } } });
  return { pub, chain };
}

async function stamp(file: string) {
  const acc = await account(), B = book(), { pub, chain } = await clients();
  const docHash = fileHash(file);
  const msg = await pub.readContract({ address: B, abi: ABI, functionName: "stampMessage", args: [acc.evm as Address, docHash] });
  const sig = pqcSign(acc.pqc.secretKey, hexToBytes(msg));
  if (!pqcVerify(acc.pqc.publicKey, hexToBytes(msg), sig)) throw new Error("local ML-DSA-87 self-check failed");
  const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
  const hash = await w.writeContract({ address: B, abi: ABI, functionName: "stamp", args: [docHash, toHex(sig)] });
  const rc = await pub.waitForTransactionReceipt({ hash });
  if (rc.status !== "success") throw new Error("stamp reverted: " + hash);
  const ev = parseEventLogs({ abi: ABI, logs: rc.logs, eventName: "Stamped" })[0];
  console.log(JSON.stringify({ file, docHash, receiptId: ev?.args.id?.toString(), signer: acc.evm, tx: hash, block: rc.blockNumber.toString(), sigBytes: sig.length }));
}

// v2 receipts carry `kind`; the first ReceiptBook (v1) returns the same struct without it (all DIRECT).
const V1_RECEIPT = parseAbi(["function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time))"]);
async function readReceipt(pub: any, B: Address, id: bigint): Promise<{ blockNumber: bigint; kind: number }> {
  try { return await pub.readContract({ address: B, abi: ABI, functionName: "receipt", args: [id] }); }
  catch { const r = await pub.readContract({ address: B, abi: V1_RECEIPT, functionName: "receipt", args: [id] }); return { ...r, kind: 0 }; }
}

async function verify(file: string) {
  const { pub } = await clients(), docHash = fileHash(file);
  // Every ReceiptBook we deployed on this network (the current one first), unless RECEIPT_BOOK names one.
  const books = (process.env.RECEIPT_BOOK?.trim() ? [book()] : [book(), ...((deployed()?.previous ?? []) as Address[])]);
  const out = [];
  for (const B of books) {
    const ids = await pub.readContract({ address: B, abi: ABI, functionName: "receiptsFor", args: [docHash] });
    for (const id of ids) {
      // Each receipt stores its block, so read the Stamped event from that one block: no scan from a start block, and no clash with
      // the public RPC's 10,000-block log range limit.
      const r = await readReceipt(pub, B, id);
      const logs = await pub.getContractEvents({ address: B, abi: ABI, eventName: "Stamped", args: { docHash }, fromBlock: r.blockNumber, toBlock: r.blockNumber });
      const ev = logs.find((l) => l.args.id === id);
      if (!ev) { out.push({ book: B, id: id.toString(), ok: false, why: `Stamped event not found in block ${r.blockNumber}` }); continue; }
      const { signer, pubkey, signature, keyHash } = ev.args as { signer: Address; pubkey: Hex; signature: Hex; keyHash: Hex };
      // DIRECT receipts sign stampMessage(); QOREX receipts sign the QoreSign message qorexMessage() (see ReceiptBook.sol)
      const msg = await pub.readContract({ address: B, abi: ABI, functionName: r.kind === 1 ? "qorexMessage" : "stampMessage", args: [signer, docHash] });
      const sigOk = pqcVerify(hexToBytes(pubkey), hexToBytes(msg), hexToBytes(signature));
      const keyMatches = keccak256(pubkey) === keyHash;
      const current = await pub.readContract({ address: B, abi: ABI, functionName: "keyCurrent", args: [id] });
      let isRevoked = false;
      try { isRevoked = await pub.readContract({ address: B, abi: ABI, functionName: "revoked", args: [id] }) as boolean; } catch { /* v1-v3 books have no revocation */ }
      out.push({ book: B, id: id.toString(), kind: r.kind === 1 ? "qorex" : "direct", signer, tx: ev.transactionHash, mlDsa87Valid: sigOk, keyHashMatches: keyMatches, keyStillCurrent: current, revoked: isRevoked });
    }
  }
  console.log(JSON.stringify({ file, docHash, receipts: out }, null, 1));
  // One clear last line for people and CI logs: PASSED or BLOCKED, and why.
  const block = (why: string) => { console.error(`BLOCKED: ${why} (file ${file}, SHA-256 ${docHash})`); process.exit(1); };
  if (!out.length) block("no receipt for this exact file: nobody stamped it, or it changed since");
  const bad = out.filter((x: any) => !x.mlDsa87Valid || !x.keyHashMatches);
  const live = out.filter((x: any) => !x.revoked);
  if (!live.length) block("every receipt for this file was revoked by its signer");
  if (bad.length) block(`receipt ${bad.map((x: any) => x.id).join(", ")} does not verify`);
  // CI use: EXPECT_SIGNER=0x... (or a comma-separated list) passes only if one of them signed this exact file with a key it still uses.
  const want = (process.env.EXPECT_SIGNER ?? "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  const ok = want.length ? live.filter((x: any) => want.includes(String(x.signer).toLowerCase()) && x.mlDsa87Valid && x.keyStillCurrent) : live;
  if (!ok.length) block(`no valid receipt from ${want.join(", ")} with a key still in use; this file was signed by ${[...new Set(out.map((x: any) => x.signer))].join(", ")}`);
  console.error(`PASSED: ${ok.length} valid ML-DSA-87 receipt(s) for ${file}${want.length ? ` from ${want.join(", ")}` : ""}`);
}

async function revoke(file: string) {
  const acc = await account(), B = book(), { pub, chain } = await clients(), docHash = fileHash(file);
  const ids = await pub.readContract({ address: B, abi: ABI, functionName: "receiptsFor", args: [docHash] });
  let mine: bigint | undefined;
  for (const id of ids) { const r = await readReceipt(pub, B, id) as any; if (String(r.signer).toLowerCase() === acc.evm.toLowerCase()) mine = id; }
  if (mine === undefined) throw new Error(`no receipt from ${acc.evm} for ${file} in ${B}`);
  const msg = await pub.readContract({ address: B, abi: ABI, functionName: "revokeMessage", args: [mine] });
  const sig = pqcSign(acc.pqc.secretKey, hexToBytes(msg));
  if (!pqcVerify(acc.pqc.publicKey, hexToBytes(msg), sig)) throw new Error("local ML-DSA-87 self-check failed");
  const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
  const hash = await w.writeContract({ address: B, abi: ABI, functionName: "revoke", args: [mine, toHex(sig)] });
  const rc = await pub.waitForTransactionReceipt({ hash });
  if (rc.status !== "success") throw new Error("revoke reverted: " + hash);
  console.log(JSON.stringify({ file, docHash, receiptId: mine.toString(), revokedBy: acc.evm, tx: hash, block: rc.blockNumber.toString() }));
}

async function deploy() {
  const acc = await account(), { pub, chain } = await clients();
  const art = JSON.parse(readFileSync(new URL("../out/ReceiptBook.sol/ReceiptBook.json", import.meta.url), "utf8"));
  const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
  const nativeChainId = n.chainId; // "qorechain-diana" on testnet: QoreX signs messages for this id
  const hash = await w.deployContract({ abi: art.abi, bytecode: art.bytecode.object as Hex, args: [nativeChainId] });
  const rc = await pub.waitForTransactionReceipt({ hash });
  if (rc.status !== "success" || !rc.contractAddress) throw new Error("deploy failed: " + hash);
  const prev = deployed();
  const rec = { receiptBook: rc.contractAddress, block: rc.blockNumber.toString(), deployTx: hash, deployer: acc.evm, nativeChainId,
    previous: prev ? [prev.receiptBook, ...(prev.previous ?? [])] : [] };
  writeFileSync(new URL(`../deployments/${NET}.json`, import.meta.url), JSON.stringify(rec, null, 1) + "\n");
  console.log(JSON.stringify(rec));
}

async function link(nonce: string) {
  if (!/^[\w:.-]{4,80}$/.test(nonce)) throw new Error("bad nonce");
  const acc = await account();
  const r = await fetch(`${REST}/cosmos/auth/v1beta1/account_info/${acc.cosmos}`);
  const j: any = r.ok ? await r.json() : {};
  const accountNumber = BigInt(j?.info?.account_number ?? "0"), sequence = BigInt(j?.info?.sequence ?? "0");
  const signer = new EthNativeSigner(acc, { rest: REST });   // hybrid (secp256k1 + ML-DSA-87) by default
  const transport = await StargateClient.connect(RPC);
  try {
    const res = await signer.bankSend(transport, acc.cosmos, [{ denom: "uqor", amount: "1" }], {
      chainId: n.chainId, accountNumber, sequence, memo: nonce, fee: { amount: [{ denom: "uqor", amount: "100000" }], gas: "400000" } });
    console.log(JSON.stringify({ from: acc.cosmos, memo: nonce, tx: res.transactionHash, code: res.code, hybrid: true }));
    if (res.code !== 0) process.exit(1);
  } finally { transport.disconnect(); }
}

async function relay(file: string) {
  const req = JSON.parse(readFileSync(file, "utf8")) as { book?: string; signer: Address; docHash: Hex; pqSignature: string };
  const B = book(), { pub, chain } = await clients();
  if (req.book && req.book.toLowerCase() !== B.toLowerCase()) throw new Error(`request is for ReceiptBook ${req.book}, not ${B}`);
  const sig = toHex(Buffer.from(req.pqSignature, "base64"));
  // Check before spending gas: the same verification the contract will run, against the signer's REGISTERED key.
  const msg = await pub.readContract({ address: B, abi: ABI, functionName: "qorexMessage", args: [req.signer, req.docHash] });
  const st = await pub.call({ to: "0x0000000000000000000000000000000000000a02", data: encodeFunctionData({ abi: parseAbi(["function pqcKeyStatus(address)"]), args: [req.signer] }) });
  const [registered, alg, pubkey, proven] = decodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }], st.data ?? "0x");
  if (!registered || alg !== 1) throw new Error(`${req.signer} has no registered ML-DSA-87 key`);
  if (!proven) throw new Error(`${req.signer}'s ML-DSA-87 key was registered without a proof of possession; ReceiptBook refuses it (re-register it with proof)`);
  if (!pqcVerify(hexToBytes(pubkey), hexToBytes(msg), hexToBytes(sig))) throw new Error("the QoreX signature does not verify against the signer's registered key; not sending");
  const acc = await account();
  const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
  const hash = await w.writeContract({ address: B, abi: ABI, functionName: "stampFor", args: [req.signer, req.docHash, sig] });
  const rc = await pub.waitForTransactionReceipt({ hash });
  if (rc.status !== "success") throw new Error("stampFor reverted: " + hash);
  const ev = parseEventLogs({ abi: ABI, logs: rc.logs, eventName: "Stamped" })[0];
  console.log(JSON.stringify({ relayedBy: acc.evm, signer: req.signer, docHash: req.docHash, receiptId: ev?.args.id?.toString(), tx: hash, messageBytes: (msg.length - 2) / 2 }));
}

const [cmd, arg] = process.argv.slice(2);
if (cmd === "stamp" && arg) await stamp(arg);
else if (cmd === "verify" && arg) await verify(arg);
else if (cmd === "link" && arg) await link(arg);
else if (cmd === "relay" && arg) await relay(arg);
else if (cmd === "deploy") await deploy();
else if (cmd === "revoke" && arg) await revoke(arg);
else { console.error("usage: receipt.ts stamp <file> | verify <file> | revoke <file> | relay <request.json> | deploy | link <nonce>"); process.exit(2); }
