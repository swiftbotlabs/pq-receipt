// Pure helpers shared by the page and the tests (no React, no network).
import { bytesToHex, encodePacked, type Address, type Hex } from "viem";

// --- bech32 (qor1...) -> 20-byte address; the qor1 and 0x addresses are two encodings of the same account ---
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values: number[]): number {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
/** qor1... -> the same account as 0x + 40 hex. Checks the prefix and the bech32 checksum. */
export function bech32ToHex(addr: string, prefix = "qor"): Address {
  if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) throw new Error("mixed-case bech32 address");
  const s = addr.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || s.slice(0, pos) !== prefix) throw new Error(`not a ${prefix}1 address`);
  const all = [...s.slice(pos + 1)].map((c) => {
    const v = CHARSET.indexOf(c);
    if (v < 0) throw new Error("bad bech32 character");
    return v;
  });
  if (all.length < 7) throw new Error("bech32 address too short");
  const hrp = [...prefix].map((c) => c.charCodeAt(0));
  const expanded = [...hrp.map((c) => c >> 5), 0, ...hrp.map((c) => c & 31)];
  if (polymod([...expanded, ...all]) !== 1) throw new Error("bad bech32 checksum");
  const data = all.slice(0, -6);
  let acc = 0, bits = 0;
  const out: number[] = [];
  for (const v of data) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) throw new Error("bad bech32 padding");
  if (out.length !== 20) throw new Error("expected a 20-byte account");
  return bytesToHex(Uint8Array.from(out)) as Address;
}

// --- protobuf for cosmos.bank.v1beta1.MsgSend {from_address=1, to_address=2, amount=3 (Coin {denom=1, amount=2})} ---
const enc = new TextEncoder();
function varint(n: number): number[] {
  const o: number[] = [];
  while (n > 127) {
    o.push((n & 127) | 128);
    n >>>= 7;
  }
  o.push(n);
  return o;
}
const field = (tag: number, bytes: Uint8Array | number[]) => [(tag << 3) | 2, ...varint(bytes.length), ...bytes];
export function msgSend(from: string, to: string, denom: string, amount: string): Uint8Array {
  const coin = [...field(1, enc.encode(denom)), ...field(2, enc.encode(amount))];
  return Uint8Array.from([...field(1, enc.encode(from)), ...field(2, enc.encode(to)), ...field(3, coin)]);
}

export const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
export const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));


/** The text QoreX shows and signs for a receipt: must equal ReceiptBook.qorexText(signer, docHash). */
export function qorexText(book: Address, signer: Address, docHash: Hex): string {
  return `PQ-RECEIPT v1|${book.toLowerCase()}|${signer.toLowerCase()}|${docHash.toLowerCase()}`;
}

/** The bytes QoreX's ML-DSA-87 key signs (QoreSign message format): must equal ReceiptBook.qorexMessage(signer, docHash). */
export function qorexMessage(nativeChainId: string, book: Address, signer: Address, docHash: Hex): Uint8Array {
  return new TextEncoder().encode(`qorechain-msg-v1|${nativeChainId}|${qorexText(book, signer, docHash)}`);
}

/** The bytes a command-line stamp signs: must equal ReceiptBook.stampMessage(signer, docHash). */
export function directMessage(evmChainId: bigint, book: Address, signer: Address, docHash: Hex): Hex {
  return encodePacked(["string", "uint256", "address", "address", "bytes32"], ["PQ-RECEIPT v1", evmChainId, book, signer, docHash]);
}
