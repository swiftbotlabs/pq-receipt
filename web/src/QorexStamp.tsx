import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { QOREX_DOWNLOAD_URLS, getQorexNative, hasCapability } from "@qorechain/qorex-types";
import { useState } from "react";
import { bytesToHex, hexToBytes, type Address, type Hex } from "viem";
import { BOOK_ABI, client, pqcKey } from "./App.js";

/**
 * Stamp with QoreX, in three steps the user approves in the wallet:
 *  1. QoreX signs the receipt text with the account's ML-DSA-87 key (signArbitrary, QoreSign message format). The page checks that
 *     signature here against the key REGISTERED on chain (precompile 0x0a02) before going on.
 *  2. QoreX sends a hybrid-signed (secp256k1 + ML-DSA-87) native transaction that anchors the stamp: 1 uqor to yourself, with the
 *     document hash as memo. QoreX reports whether the committed transaction carries the ML-DSA-87 layer ("shielded").
 *  3. The signed request is recorded in ReceiptBook.stampFor(), which verifies the signature again ON CHAIN (0x0a01). QoreX does not
 *     send EVM transactions yet, so any account can relay it: the signature binds the contract, the signer and the document.
 */
const CHAIN_ID = "qorechain-diana";

// --- bech32 (qor1...) -> 20-byte address; the qor1 and 0x addresses are two encodings of the same account ---
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32ToHex(addr: string): Address {
  const s = addr.toLowerCase();
  const pos = s.lastIndexOf("1");
  const data = [...s.slice(pos + 1, -6)].map((c) => {
    const v = CHARSET.indexOf(c);
    if (v < 0) throw new Error("bad bech32 address");
    return v;
  });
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
function msgSend(from: string, to: string, denom: string, amount: string): Uint8Array {
  const coin = [...field(1, enc.encode(denom)), ...field(2, enc.encode(amount))];
  return Uint8Array.from([...field(1, enc.encode(from)), ...field(2, enc.encode(to)), ...field(3, coin)]);
}

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

type Step = { label: string; state: "todo" | "run" | "ok" | "bad"; detail?: string };
type Request = { book: Address; signer: Address; signerQor: string; docHash: Hex; pqSignature: string; anchorTx?: string; shield?: string };

export function QorexStamp({ book, doc }: { book: Address; doc: { name: string; hash: Hex } | null }) {
  const [steps, setSteps] = useState<Step[]>([]);
  const [req, setReq] = useState<Request | null>(null);
  const [busy, setBusy] = useState(false);
  const [acct, setAcct] = useState<{ qor: string; hex: Address; keyBytes: number; registered: boolean; receipts: string[] } | null>(null);
  const [acctErr, setAcctErr] = useState("");

  // The QoreX account that signs QoreX receipts is the native-lane (qor1) account. QoreX's EVM connection uses a separate
  // Ethereum-type address, so the post-quantum identity is read here, from the native provider.
  async function readAccount() {
    if (!native) return;
    setAcctErr("");
    try {
      await native.enable(CHAIN_ID);
      const qor = (await native.getKey(CHAIN_ID)).bech32Address;
      const hex = bech32ToHex(qor);
      const k = await pqcKey(hex);
      const receipts: string[] = [];
      const n = await client.readContract({ address: book, abi: BOOK_ABI, functionName: "count" });
      for (let i = 0n; i < n; i++) {
        const r = await client.readContract({ address: book, abi: BOOK_ABI, functionName: "receipt", args: [i] });
        if (r.signer.toLowerCase() === hex.toLowerCase()) receipts.push("#" + i.toString());
      }
      setAcct({ qor, hex, keyBytes: k.keyBytes, registered: k.registered && k.alg === 1, receipts });
    } catch (e) {
      setAcctErr((e as Error).message);
    }
  }
  const native = typeof window !== "undefined" ? getQorexNative() : undefined;

  const set = (i: number, s: Partial<Step>) => setSteps((all) => all.map((x, j) => (j === i ? { ...x, ...s } : x)));

  async function run() {
    if (!doc || !native) return;
    setBusy(true);
    setReq(null);
    setSteps([
      { label: "Connect QoreX and read your registered ML-DSA-87 key", state: "run" },
      { label: "Sign the receipt in QoreX (ML-DSA-87), check it here", state: "todo" },
      { label: "Anchor it with a hybrid-signed transaction from QoreX", state: "todo" },
    ]);
    let i = 0;
    try {
      await native.enable(CHAIN_ID);
      const key = await native.getKey(CHAIN_ID);
      const qor = key.bech32Address;
      const signer = bech32ToHex(qor);
      const k = await pqcKey(signer);
      if (!k.registered || k.alg !== 1) throw new Error("this account has no registered ML-DSA-87 key: register it in QoreX first");
      set(0, { state: "ok", detail: `${qor} · key ${k.keyBytes.toLocaleString()} bytes` });

      i = 1;
      set(1, { state: "run" });
      if (!hasCapability(native, "signArbitrary")) throw new Error("this QoreX build cannot sign messages yet (no signArbitrary): update QoreX");
      const text = new TextDecoder().decode(
        hexToBytes(await client.readContract({ address: book, abi: BOOK_ABI, functionName: "qorexText", args: [signer, doc.hash] })),
      );
      const sig = (await (native as any).signArbitrary(CHAIN_ID, qor, text)) as { pq?: { algorithmId: number; signature: string } };
      if (!sig?.pq?.signature) throw new Error("QoreX returned no ML-DSA-87 signature");
      const message = hexToBytes(await client.readContract({ address: book, abi: BOOK_ABI, functionName: "qorexMessage", args: [signer, doc.hash] }));
      const pqSig = unb64(sig.pq.signature);
      if (!ml_dsa87.verify(pqSig, message, hexToBytes(k.pubkey))) throw new Error("the signature does not verify against your registered key");
      set(1, { state: "ok", detail: `${pqSig.length.toLocaleString()}-byte ML-DSA-87 signature, verified against your registered key` });
      const r: Request = { book, signer, signerQor: qor, docHash: doc.hash, pqSignature: sig.pq.signature };
      setReq(r);

      i = 2;
      set(2, { state: "run" });
      const res = await native.signAndBroadcast({
        chainId: CHAIN_ID,
        messages: [{ typeUrl: "/cosmos.bank.v1beta1.MsgSend", value: b64(msgSend(qor, qor, "uqor", "1")) }],
        memo: `PQ-RECEIPT v1 ${doc.hash}`,
      });
      if (res.code !== 0) throw new Error(`the chain refused the transaction (code ${res.code})`);
      setReq({ ...r, anchorTx: res.txHash, shield: String(res.shield) });
      set(2, {
        state: res.shield === "downgraded" ? "bad" : "ok",
        detail: `tx ${res.txHash} · ${res.shield === "shielded" ? "ML-DSA-87 layer confirmed in the committed transaction" : "QoreX reports: " + res.shield}`,
      });
    } catch (e) {
      set(i, { state: "bad", detail: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  const download = () => {
    if (!req) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(req, null, 1)], { type: "application/json" }));
    a.download = `pq-receipt-${req.docHash.slice(2, 10)}.json`;
    a.click();
  };

  return (
    <section>
      <h2>Stamp it with QoreX</h2>
      {!native ? (
        <p className="mut">
          QoreX is not installed in this browser. Get it for <a href={QOREX_DOWNLOAD_URLS.chrome}>Chrome</a> or{" "}
          <a href={QOREX_DOWNLOAD_URLS.firefox}>Firefox</a>, or open this page in the QoreX mobile app's browser (testnet).
        </p>
      ) : (
        <>
          <p>
            {doc ? (
              <>
                Sign <b>{doc.name || "this hash"}</b> with your post-quantum key. QoreX shows you the exact text before you approve.
              </>
            ) : (
              "Choose a file above first."
            )}
          </p>
          <p className="row-buttons">
            <button type="button" disabled={!doc || busy} onClick={() => void run()}>
              {busy ? "Waiting for QoreX…" : "Stamp with QoreX"}
            </button>
            <button type="button" className="ghost" onClick={() => void readAccount()}>
              My QoreX account
            </button>
          </p>
          {acctErr && <p className="bad">{acctErr}</p>}
          {acct && (
            <div className="card">
              <p>
                <code>{acct.qor}</code> <span className="mut">= {acct.hex}</span>
              </p>
              <p>
                <span className={acct.registered ? "ok" : "bad"}>
                  {acct.registered
                    ? `✓ ML-DSA-87 key registered (${acct.keyBytes.toLocaleString()} bytes, read from 0x0a02)`
                    : "✗ No ML-DSA-87 key registered yet: QoreX registers it with your first transaction"}
                </span>
              </p>
              <p>QoreX receipts signed by this account: {acct.receipts.length ? acct.receipts.join(", ") : "none yet"}</p>
            </div>
          )}
        </>
      )}
      {steps.length > 0 && (
        <ol className="steps">
          {steps.map((s) => (
            <li key={s.label} className={s.state}>
              <b>{s.label}</b>
              {s.detail && <span className="mut"> · {s.detail}</span>}
            </li>
          ))}
        </ol>
      )}
      {req && (
        <div className="card">
          <b>Signed.</b> The receipt goes into ReceiptBook with <code>stampFor</code>, which checks the signature again on chain. QoreX does
          not send EVM transactions yet, so any account can relay it; the signature binds the contract, you and the file, so a relayer
          can't change it.
          <p>
            <button type="button" onClick={download}>
              Download the signed request
            </button>
          </p>
          <pre>npm run receipt -- relay {`pq-receipt-${req.docHash.slice(2, 10)}.json`}</pre>
        </div>
      )}
    </section>
  );
}
