// Read-only check against the LIVE QoreChain testnet precompile 0x0a01 (eth_call, sends nothing): a real ML-DSA-87 signature over the
// exact ReceiptBook message must verify, and the same signature over a changed message must not. Proves the message format end to end.
//   node scripts/live-check.mjs [evmRpc]
import { generatePqcKeypair, pqcSign } from "@qorechain/sdk";
import { createPublicClient, http, encodeFunctionData, decodeFunctionResult, encodePacked, toHex, sha256, stringToHex } from "viem";
const RPC = process.argv[2] || "https://evm-testnet.qore.host";
const pub = createPublicClient({ transport: http(RPC) });
const ABI = [{ name: "pqcVerify", type: "function", stateMutability: "view", inputs: [{ name: "pubkey", type: "bytes" }, { name: "signature", type: "bytes" }, { name: "message", type: "bytes" }], outputs: [{ name: "valid", type: "bool" }] }];
const chainId = BigInt(await pub.getChainId());
const book = "0x000000000000000000000000000000000000b00c", signer = "0x428c437b8654049a4dE94f522c52588bE2808d8d";
const doc = sha256(stringToHex("live-check document"));
const msg = encodePacked(["string", "uint256", "address", "address", "bytes32"], ["PQ-RECEIPT v1", chainId, book, signer, doc]);
const kp = generatePqcKeypair();
const sig = pqcSign(kp.secretKey, Buffer.from(msg.slice(2), "hex"));
const call = async (m) => decodeFunctionResult({ abi: ABI, functionName: "pqcVerify", data: (await pub.call({ to: "0x0000000000000000000000000000000000000a01", data: encodeFunctionData({ abi: ABI, functionName: "pqcVerify", args: [toHex(kp.publicKey), toHex(sig), m] }) })).data });
const good = await call(msg), bad = await call(msg.slice(0, -2) + (msg.endsWith("00") ? "01" : "00"));
console.log(JSON.stringify({ rpc: RPC, chainId: Number(chainId), pubkeyBytes: kp.publicKey.length, sigBytes: sig.length, validSignature: good, changedMessage: bad }));
process.exit(good === true && bad === false ? 0 : 1);
