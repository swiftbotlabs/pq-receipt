import { ConnectButton } from "@rainbow-me/rainbowkit";
import { qorechainTestnet } from "@qorechain/evm";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
  createPublicClient,
  decodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  hexToBytes,
  http,
  keccak256,
  parseAbi,
  parseEventLogs,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { useAccount } from "wagmi";

/** ReceiptBook on QoreChain testnet (chain 9800), deployed 27 Nov 2026. Override with VITE_RECEIPT_BOOK. */
export const BOOK = (import.meta.env.VITE_RECEIPT_BOOK ?? "0xfb2e45e72502591ebda2abe66adc63a051d5a2f3") as Address;
const PQC_STATUS = "0x0000000000000000000000000000000000000a02" as Address;

const abi = parseAbi([
  "function count() view returns (uint256)",
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time))",
  "function receiptsFor(bytes32 docHash) view returns (uint256[])",
  "function keyCurrent(uint256 id) view returns (bool)",
  "event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature)",
]);

// Reads go straight to the public EVM RPC (it sends CORS headers); no wallet is needed to check a receipt.
const client = createPublicClient({ chain: qorechainTestnet, transport: http() });

type Checked = {
  id: bigint;
  signer: Address;
  docHash: Hex;
  blockNumber: bigint;
  time: number;
  tx: Hex;
  keyCurrent: boolean;
  sigBytes: number;
  browserValid: boolean;
  tamperedValid: boolean;
  keyHashMatches: boolean;
};

/** Everything about one receipt, re-checked here: the stored record, the key's current status (0x0a02), and the
 *  ML-DSA-87 signature re-verified in this browser from the Stamped event (the chain already verified it with 0x0a01). */
async function checkReceipt(id: bigint): Promise<Checked> {
  const [r, keyCurrent] = await Promise.all([
    client.readContract({ address: BOOK, abi, functionName: "receipt", args: [id] }),
    client.readContract({ address: BOOK, abi, functionName: "keyCurrent", args: [id] }),
  ]);
  const logs = await client.getLogs({ address: BOOK, fromBlock: r.blockNumber, toBlock: r.blockNumber });
  const ev = parseEventLogs({ abi, logs, eventName: "Stamped" }).find((l) => l.args.id === id);
  if (!ev) throw new Error(`no Stamped event for receipt ${id} in block ${r.blockNumber}`);
  const chainId = BigInt(await client.getChainId());
  const message = hexToBytes(
    encodePacked(["string", "uint256", "address", "address", "bytes32"], ["PQ-RECEIPT v1", chainId, BOOK, r.signer, r.docHash]),
  );
  const pk = hexToBytes(ev.args.pubkey);
  const sig = hexToBytes(ev.args.signature);
  const tampered = message.slice();
  tampered[tampered.length - 1] ^= 1; // control: one flipped bit must fail
  return {
    id,
    signer: r.signer,
    docHash: r.docHash,
    blockNumber: r.blockNumber,
    time: Number(r.time),
    tx: ev.transactionHash,
    keyCurrent,
    sigBytes: sig.length,
    browserValid: ml_dsa87.verify(sig, message, pk),
    tamperedValid: ml_dsa87.verify(sig, tampered, pk),
    keyHashMatches: keccak256(ev.args.pubkey) === r.keyHash,
  };
}

async function sha256Hex(buf: ArrayBuffer): Promise<Hex> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)));
}

/** pqcKeyStatus(address) on the 0x0a02 precompile: is an ML-DSA-87 key registered for this account? */
async function pqcKey(account: Address) {
  const data = encodeFunctionData({ abi: parseAbi(["function pqcKeyStatus(address)"]), args: [account] });
  const { data: ret } = await client.call({ to: PQC_STATUS, data });
  if (!ret || ret.length < 2 + 192) return { registered: false, keyBytes: 0 };
  const [registered, , pubkey] = decodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }], ret);
  return { registered, keyBytes: (pubkey.length - 2) / 2 };
}

const short = (h: string) => `${h.slice(0, 10)}…${h.slice(-6)}`;
const when = (t: number) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";

function Mark({ ok, text }: { ok: boolean; text: string }) {
  return <span className={ok ? "ok" : "bad"}>{(ok ? "✓ " : "✗ ") + text}</span>;
}

function ReceiptCard({ c }: { c: Checked }) {
  return (
    <div className="card">
      <div className="row">
        <b>Receipt #{c.id.toString()}</b>
        <span className="mut">
          {when(c.time)} · block {c.blockNumber.toString()}
        </span>
      </div>
      <ul className="checks">
        <li>
          <Mark ok text="Verified on chain when it was stamped" />{" "}
          <span className="mut">the contract stores a receipt only after precompile 0x0a01 accepts the signature</span>
        </li>
        <li>
          <Mark
            ok={c.browserValid && !c.tamperedValid}
            text={c.browserValid ? `Re-verified in this browser: ${c.sigBytes.toLocaleString()}-byte ML-DSA-87 signature` : "Browser re-check failed"}
          />{" "}
          <span className="mut">control: one flipped bit {c.tamperedValid ? "passed (bad)" : "fails"}</span>
        </li>
        <li>
          <Mark ok={c.keyHashMatches} text={c.keyHashMatches ? "Public key matches the stored key hash" : "Key hash mismatch"} />
        </li>
        <li>
          <Mark
            ok={c.keyCurrent}
            text={c.keyCurrent ? "Signer still uses this key (0x0a02)" : "Signer has rotated or removed this key since"}
          />
        </li>
      </ul>
      <dl>
        <dt>Signer</dt>
        <dd>
          <code>{c.signer}</code>
        </dd>
        <dt>Document SHA-256</dt>
        <dd>
          <code>{c.docHash}</code>
        </dd>
        <dt>Transaction</dt>
        <dd>
          <code title={c.tx}>{short(c.tx)}</code>
        </dd>
      </dl>
    </div>
  );
}

function Checker() {
  const [doc, setDoc] = useState<{ name: string; hash: Hex } | null>(null);
  const [typed, setTyped] = useState("");
  const [typedBad, setTypedBad] = useState(false);
  const q = useQuery({
    queryKey: ["doc", doc?.hash],
    enabled: !!doc,
    queryFn: async () => {
      const ids = await client.readContract({ address: BOOK, abi, functionName: "receiptsFor", args: [doc!.hash] });
      return Promise.all(ids.map(checkReceipt));
    },
  });
  const onFile = async (f?: File | null) => {
    if (f) setDoc({ name: f.name, hash: await sha256Hex(await f.arrayBuffer()) });
  };
  return (
    <section>
      <h2>Check a document</h2>
      <label
        className="drop"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          void onFile(e.dataTransfer.files[0]);
        }}
      >
        <input type="file" onChange={(e) => void onFile(e.target.files?.[0])} />
        <b>Choose or drop a file</b>
        <span className="mut">It is hashed here with SHA-256. The file never leaves your device.</span>
      </label>
      <form
        className="hashform"
        onSubmit={(e) => {
          e.preventDefault();
          const v = typed.trim();
          const ok = /^0x[0-9a-fA-F]{64}$/.test(v);
          setTypedBad(!ok);
          if (ok) setDoc({ name: "", hash: v.toLowerCase() as Hex });
        }}
      >
        <input
          aria-label="Document SHA-256"
          placeholder="or paste a SHA-256: 0x + 64 hex"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
        <button type="submit">Check</button>
      </form>
      {typedBad && <p className="bad">That is not a SHA-256: it needs 0x and 64 hex characters.</p>}
      {doc && (
        <p className="mut hash">
          {doc.name && <>{doc.name} · </>}
          <code>{doc.hash}</code>
        </p>
      )}
      {q.isFetching && <p>Reading the chain and re-verifying…</p>}
      {q.error && <p className="bad">Could not read the chain: {(q.error as Error).message}</p>}
      {q.data && !q.isFetching && q.data.length === 0 && (
        <div className="card">
          <b>No receipt for this exact file.</b> Nobody stamped it, or it changed since: one changed byte gives a different hash.
        </div>
      )}
      {q.data?.map((c) => <ReceiptCard key={c.id.toString()} c={c} />)}
    </section>
  );
}

function Recent() {
  const q = useQuery({
    queryKey: ["recent"],
    queryFn: async () => {
      const n = await client.readContract({ address: BOOK, abi, functionName: "count" });
      const ids: bigint[] = [];
      for (let i = n - 1n; i >= 0n && ids.length < 5; i--) ids.push(i);
      return { n, list: await Promise.all(ids.map(checkReceipt)) };
    },
  });
  return (
    <section>
      <h2>
        Latest receipts {q.data && <span className="mut">({q.data.n.toString()} in total)</span>}
      </h2>
      {q.isLoading && <p>Loading and re-verifying…</p>}
      {q.error && <p className="bad">Could not read the chain: {(q.error as Error).message}</p>}
      {q.data?.list.map((c) => <ReceiptCard key={c.id.toString()} c={c} />)}
    </section>
  );
}

function MyAccount() {
  const { address, chainId, isConnected } = useAccount();
  const key = useQuery({ queryKey: ["pqc", address], enabled: !!address, queryFn: () => pqcKey(address!) });
  const mine = useQuery({
    queryKey: ["mine", address],
    enabled: !!address,
    queryFn: async () => {
      const n = await client.readContract({ address: BOOK, abi, functionName: "count" });
      const out: bigint[] = [];
      for (let i = 0n; i < n; i++) {
        const r = await client.readContract({ address: BOOK, abi, functionName: "receipt", args: [i] });
        if (r.signer.toLowerCase() === address!.toLowerCase()) out.push(i);
      }
      return out;
    },
  });
  return (
    <section>
      <h2>Your account</h2>
      <ConnectButton chainStatus="icon" showBalance={false} />
      {isConnected && address ? (
        <div className="card">
          <p>
            <code>{address}</code>
            {chainId !== qorechainTestnet.id && <span className="bad"> · switch to QoreChain Testnet (9800)</span>}
          </p>
          <p>
            {key.isLoading ? (
              "Reading the key registry…"
            ) : key.data?.registered ? (
              <Mark ok text={`ML-DSA-87 key registered (${key.data.keyBytes.toLocaleString()} bytes, read from 0x0a02)`} />
            ) : (
              <Mark ok={false} text="No post-quantum key registered for this account yet" />
            )}
          </p>
          <p>
            Receipts signed by this account:{" "}
            {mine.data ? (mine.data.length ? mine.data.map((i) => "#" + i.toString()).join(", ") : "none yet") : "…"}
          </p>
        </div>
      ) : (
        <p className="mut">Connect QoreX to see whether your account has a post-quantum key and which receipts it signed.</p>
      )}
    </section>
  );
}

export function App() {
  return (
    <main>
      <header>
        <p className="eyebrow">QoreChain testnet · ML-DSA-87</p>
        <h1>PQ Receipt</h1>
        <p className="lede">
          Who signed this file, with a key a quantum computer can't forge? Each receipt carries an ML-DSA-87 signature that the chain
          checked before storing it. Check any file here, and the signature is verified again in your browser.
        </p>
      </header>
      <Checker />
      <MyAccount />
      <Recent />
      <section>
        <h2>Stamp a document</h2>
        <p>
          Stamping needs your ML-DSA-87 secret key. QoreX keeps it to itself and does not sign EVM transactions yet, so stamps are made
          from the command line in the repository:
        </p>
        <pre>npm run receipt -- stamp contract.pdf</pre>
        <p className="mut">
          Contract <code>{BOOK}</code> on QoreChain Testnet (chain 9800). Source, tests and the on-chain record:{" "}
          <a href="https://github.com/swiftbotlabs/pq-receipt">github.com/swiftbotlabs/pq-receipt</a>
        </p>
      </section>
    </main>
  );
}
