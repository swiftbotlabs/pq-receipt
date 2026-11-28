// Offline tests for everything that checks a receipt OUTSIDE the contract: the message builders the page and the CLI use (they must
// equal the contract's bytes), the in-browser ML-DSA-87 verification, the qor1 <-> 0x conversion and the QoreX anchor message.
// Fixtures: test/fixtures/receipts.json = two real testnet receipts (one signed in QoreX, one from the command line) with the
// contract's own message bytes, read once from the chain. Run: npm run test:ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { hexToBytes, keccak256, type Address, type Hex } from "viem";
import { MsgSend } from "cosmjs-types/cosmos/bank/v1beta1/tx";
import { b64, bech32ToHex, directMessage, msgSend, qorexMessage, qorexText, unb64 } from "../web/src/lib.ts";

type R = { kind: string; book: Address; signer: Address; docHash: Hex; keyHash: Hex; pubkey: Hex; signature: Hex; contractMessage: Hex; contractText: Hex | null };
const fx = JSON.parse(readFileSync(new URL("./fixtures/receipts.json", import.meta.url), "utf8")) as { evmChainId: number; nativeChainId: string; receipts: R[] };
const qx = fx.receipts.find((r) => r.kind === "qorex")!;
const dr = fx.receipts.find((r) => r.kind === "direct")!;
const msgOf = (r: R) => (r.kind === "qorex" ? qorexMessage(fx.nativeChainId, r.book, r.signer, r.docHash) : hexToBytes(directMessage(BigInt(fx.evmChainId), r.book, r.signer, r.docHash)));
const verify = (r: R, m: Uint8Array, sig = hexToBytes(r.signature), pk = hexToBytes(r.pubkey)) => ml_dsa87.verify(sig, m, pk);

// ---- message builders == the contract ----
test("qorexText equals ReceiptBook.qorexText on chain", () => {
  assert.equal(qorexText(qx.book, qx.signer, qx.docHash), new TextDecoder().decode(hexToBytes(qx.contractText!)));
});
test("qorexMessage equals ReceiptBook.qorexMessage on chain (QoreSign format)", () => {
  assert.deepEqual(qorexMessage(fx.nativeChainId, qx.book, qx.signer, qx.docHash), hexToBytes(qx.contractMessage));
});
test("qorexMessage starts with the QoreSign message domain and the native chain id", () => {
  assert.ok(new TextDecoder().decode(qorexMessage(fx.nativeChainId, qx.book, qx.signer, qx.docHash)).startsWith("qorechain-msg-v1|qorechain-diana|PQ-RECEIPT v1|"));
});
test("directMessage equals ReceiptBook.stampMessage on chain", () => {
  assert.equal(directMessage(BigInt(fx.evmChainId), dr.book, dr.signer, dr.docHash), dr.contractMessage);
});
test("qorexText ignores address case (checksummed and lowercase give the same text)", () => {
  assert.equal(qorexText(qx.book.toUpperCase().replace("0X", "0x") as Address, qx.signer, qx.docHash), qorexText(qx.book, qx.signer.toLowerCase() as Address, qx.docHash));
});

// ---- the real signatures verify; anything changed does not ----
for (const r of [qx, dr]) {
  test(`${r.kind}: the real ML-DSA-87 signature verifies`, () => assert.equal(verify(r, msgOf(r)), true));
  test(`${r.kind}: key and signature have FIPS 204 ML-DSA-87 sizes`, () => {
    assert.equal(hexToBytes(r.pubkey).length, 2592);
    assert.equal(hexToBytes(r.signature).length, 4627);
  });
  test(`${r.kind}: the public key matches the stored key hash`, () => assert.equal(keccak256(r.pubkey), r.keyHash));
  test(`${r.kind}: another document fails`, () => {
    const other = (r.docHash.slice(0, -1) + (r.docHash.endsWith("0") ? "1" : "0")) as Hex;
    const m = r.kind === "qorex" ? qorexMessage(fx.nativeChainId, r.book, r.signer, other) : hexToBytes(directMessage(BigInt(fx.evmChainId), r.book, r.signer, other));
    assert.equal(verify(r, m), false);
  });
  test(`${r.kind}: another signer fails`, () => {
    const s = "0x000000000000000000000000000000000000dEaD" as Address;
    const m = r.kind === "qorex" ? qorexMessage(fx.nativeChainId, r.book, s, r.docHash) : hexToBytes(directMessage(BigInt(fx.evmChainId), r.book, s, r.docHash));
    assert.equal(verify(r, m), false);
  });
  test(`${r.kind}: another contract fails`, () => {
    const b = "0x1111111111111111111111111111111111111111" as Address;
    const m = r.kind === "qorex" ? qorexMessage(fx.nativeChainId, b, r.signer, r.docHash) : hexToBytes(directMessage(BigInt(fx.evmChainId), b, r.signer, r.docHash));
    assert.equal(verify(r, m), false);
  });
  test(`${r.kind}: a truncated signature fails`, () => assert.equal(verify(r, msgOf(r), hexToBytes(r.signature).slice(0, -1)), false));
  test(`${r.kind}: another account's key fails`, () => {
    const other = r === qx ? dr : qx;
    assert.equal(verify(r, msgOf(r), undefined, hexToBytes(other.pubkey)), false);
  });
  test(`${r.kind}: 40 random single-bit flips of the signature all fail`, () => {
    const sig = hexToBytes(r.signature);
    for (let i = 0; i < 40; i++) {
      const s = sig.slice();
      const at = Math.floor(Math.random() * s.length);
      s[at] ^= 1 << Math.floor(Math.random() * 8);
      assert.equal(verify(r, msgOf(r), s), false, `bit flip at byte ${at} passed`);
    }
  });
  test(`${r.kind}: 40 random single-bit flips of the message all fail`, () => {
    const m0 = msgOf(r);
    for (let i = 0; i < 40; i++) {
      const m = m0.slice();
      m[Math.floor(Math.random() * m.length)] ^= 1 << Math.floor(Math.random() * 8);
      assert.equal(verify(r, m), false);
    }
  });
}
test("the QoreX path's message is not the command-line path's message (no cross-path reuse)", () => {
  assert.notDeepEqual(qorexMessage(fx.nativeChainId, qx.book, qx.signer, qx.docHash), hexToBytes(directMessage(BigInt(fx.evmChainId), qx.book, qx.signer, qx.docHash)));
  assert.equal(verify(qx, hexToBytes(directMessage(BigInt(fx.evmChainId), qx.book, qx.signer, qx.docHash))), false);
});
test("a QoreX signature for mainnet's chain id does not verify as testnet", () => {
  assert.equal(verify(qx, qorexMessage("qorechain-vladi", qx.book, qx.signer, qx.docHash)), false);
});

// ---- qor1 <-> 0x ----
test("bech32ToHex: our QoreX account", () => assert.equal(bech32ToHex("qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx"), "0xf0b48e8350ea03f975315703a2b7e568eae651d9"));
test("bech32ToHex: our command-line account", () => assert.equal(bech32ToHex("qor1g2xyx7ux2szf5n0ffafzc5jc303gprvd994pqk"), "0x428c437b8654049a4de94f522c52588be2808d8d"));
test("bech32ToHex: the QoreX receipt's signer is the QoreX account", () => assert.equal(bech32ToHex("qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx"), qx.signer.toLowerCase()));
test("bech32ToHex: upper case is accepted", () => assert.equal(bech32ToHex("QOR17Z6GAQ6SAGPLJAF32UP69DL9DR4WV5WEPJJRVX"), "0xf0b48e8350ea03f975315703a2b7e568eae651d9"));
test("bech32ToHex: a changed character fails the checksum", () => assert.throws(() => bech32ToHex("qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvq"), /checksum/));
test("bech32ToHex: every single-character change is caught", () => {
  const a = "qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx";
  const cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  for (let i = 4; i < a.length; i++) {
    const c = cs[(cs.indexOf(a[i]) + 1) % 32];
    assert.throws(() => bech32ToHex(a.slice(0, i) + c + a.slice(i + 1)), undefined, `change at ${i} passed`);
  }
});
test("bech32ToHex: another prefix is refused", () => assert.throws(() => bech32ToHex("cosmos1g2xyx7ux2szf5n0ffafzc5jc303gprvd5zfx2z"), /qor1/));
test("bech32ToHex: mixed case is refused", () => assert.throws(() => bech32ToHex("qor17Z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx"), /mixed/));
test("bech32ToHex: a bad character is refused", () => assert.throws(() => bech32ToHex("qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvb"), /character/));

// ---- the QoreX anchor transaction message ----
test("msgSend encodes a cosmos.bank MsgSend that cosmjs decodes back exactly", () => {
  const from = "qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx";
  const m = MsgSend.decode(msgSend(from, from, "uqor", "1"));
  assert.equal(m.fromAddress, from);
  assert.equal(m.toAddress, from);
  assert.deepEqual(m.amount, [{ denom: "uqor", amount: "1" }]);
});
test("msgSend equals cosmjs's own encoding byte for byte", () => {
  const from = "qor1g2xyx7ux2szf5n0ffafzc5jc303gprvd994pqk";
  const ours = msgSend(from, from, "uqor", "1");
  const theirs = MsgSend.encode(MsgSend.fromPartial({ fromAddress: from, toAddress: from, amount: [{ denom: "uqor", amount: "1" }] })).finish();
  assert.deepEqual(ours, theirs);
});
test("msgSend: long fields use multi-byte lengths (varint) correctly", () => {
  const long = "qor1" + "q".repeat(200);
  const m = MsgSend.decode(msgSend(long, "qor1x", "uqor", "123456789"));
  assert.equal(m.fromAddress, long);
  assert.equal(m.amount[0].amount, "123456789");
});
test("b64 / unb64 round trip on a real 4,627-byte signature", () => {
  const sig = hexToBytes(qx.signature);
  assert.deepEqual(unb64(b64(sig)), sig);
  assert.equal(b64(sig), Buffer.from(sig).toString("base64"));
});
