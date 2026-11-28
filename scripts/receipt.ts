/**
 * receipt.ts - post-quantum document receipts on QoreChain.
 *
 *   npm run receipt -- stamp <file>          hash the file (SHA-256), sign the ReceiptBook message with the account's ML-DSA-87 key,
 *                                            and record it on chain (the contract verifies the signature with precompile 0x0a01)
 *   npm run receipt -- verify <file>         every receipt for this file: re-verify each ML-DSA-87 signature locally from the
 *                                            Stamped event (public key + signature), and ask the chain whether the key is still current
 *   npm run receipt -- deploy                deploy ReceiptBook from the QORE_MNEMONIC account (run `forge build` first)
 *   npm run receipt -- link <nonce>          one hybrid-signed (secp256k1 + ML-DSA-87) native self-send carrying <nonce> as memo
 *
 * Account: QORE_MNEMONIC (m/44'/60'/0'/0/0; its ML-DSA-87 key is derived from it). Contract: RECEIPT_BOOK. Network: QORE_NETWORK.
 * Stamping is an EVM tx: the account needs a registered ML-DSA-87 key and an open EVM window (npm run window register / open).
 */
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { StargateClient } from "@cosmjs/stargate";
import { EthNativeSigner, deriveUnifiedAccount, getNetwork, pqcSign, pqcVerify } from "@qorechain/sdk";
import { createPublicClient, createWalletClient, http, parseAbi, parseEventLogs, toHex, hexToBytes, keccak256, defineChain, type Hex, type Address } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const NET = (process.env.QORE_NETWORK ?? "testnet") as "testnet" | "mainnet";
const n = getNetwork(NET);
const EVM_RPC = process.env.QORE_EVM_RPC_URL?.trim() || (NET === "testnet" ? "https://evm-testnet.qore.host" : "https://evm.qore.host");
const REST = process.env.QORE_REST_URL?.trim() || n.endpoints.rest, RPC = process.env.QORE_RPC_URL?.trim() || n.endpoints.rpc;
const ABI = parseAbi([
  "function stampMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function stamp(bytes32 docHash, bytes pqSig) returns (uint256)",
  "function receiptsFor(bytes32 docHash) view returns (uint256[])",
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time))",
  "function keyCurrent(uint256 id) view returns (bool)",
  "event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature)",
]);

async function account() {
  const m = process.env.QORE_MNEMONIC?.trim();
  if (!m) throw new Error("set QORE_MNEMONIC (see .env.example)");
  return deriveUnifiedAccount(m);
}
const fileHash = (f: string) => ("0x" + createHash("sha256").update(readFileSync(f)).digest("hex")) as Hex;
function book(): Address {
  // Default: our testnet deployment (README "On testnet"); set RECEIPT_BOOK for your own.
  const a = process.env.RECEIPT_BOOK?.trim() || (NET === "testnet" ? "0xfb2e45e72502591ebda2abe66adc63a051d5a2f3" : "");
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

async function verify(file: string) {
  const B = book(), { pub } = await clients(), docHash = fileHash(file);
  const ids = await pub.readContract({ address: B, abi: ABI, functionName: "receiptsFor", args: [docHash] });
  const out = [];
  for (const id of ids) {
    // Each receipt stores its block, so read the Stamped event from that one block: no scan from a start block, and no clash with
    // the public RPC's 10,000-block log range limit.
    const r = await pub.readContract({ address: B, abi: ABI, functionName: "receipt", args: [id] });
    const logs = await pub.getContractEvents({ address: B, abi: ABI, eventName: "Stamped", args: { docHash }, fromBlock: r.blockNumber, toBlock: r.blockNumber });
    const ev = logs.find((l) => l.args.id === id);
    if (!ev) { out.push({ id: id.toString(), ok: false, why: `Stamped event not found in block ${r.blockNumber}` }); continue; }
    const { signer, pubkey, signature, keyHash } = ev.args as { signer: Address; pubkey: Hex; signature: Hex; keyHash: Hex };
    const msg = await pub.readContract({ address: B, abi: ABI, functionName: "stampMessage", args: [signer, docHash] });
    const sigOk = pqcVerify(hexToBytes(pubkey), hexToBytes(msg), hexToBytes(signature));
    const keyMatches = keccak256(pubkey) === keyHash;
    const current = await pub.readContract({ address: B, abi: ABI, functionName: "keyCurrent", args: [id] });
    out.push({ id: id.toString(), signer, tx: ev.transactionHash, mlDsa87Valid: sigOk, keyHashMatches: keyMatches, keyStillCurrent: current });
  }
  console.log(JSON.stringify({ file, docHash, receipts: out }, null, 1));
  if (!out.length || out.some((x: any) => !x.mlDsa87Valid || !x.keyHashMatches)) process.exit(1);
}

async function deploy() {
  const acc = await account(), { pub, chain } = await clients();
  const art = JSON.parse(readFileSync(new URL("../out/ReceiptBook.sol/ReceiptBook.json", import.meta.url), "utf8"));
  const w = createWalletClient({ account: privateKeyToAccount(acc.privateKey as Hex), chain, transport: http(EVM_RPC) });
  const hash = await w.deployContract({ abi: art.abi, bytecode: art.bytecode.object as Hex });
  const rc = await pub.waitForTransactionReceipt({ hash });
  if (rc.status !== "success" || !rc.contractAddress) throw new Error("deploy failed: " + hash);
  console.log(JSON.stringify({ receiptBook: rc.contractAddress, deployTx: hash, block: rc.blockNumber.toString(), deployer: acc.evm }));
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

const [cmd, arg] = process.argv.slice(2);
if (cmd === "stamp" && arg) await stamp(arg);
else if (cmd === "verify" && arg) await verify(arg);
else if (cmd === "link" && arg) await link(arg);
else if (cmd === "deploy") await deploy();
else { console.error("usage: receipt.ts stamp <file> | verify <file> | deploy | link <nonce>"); process.exit(2); }
