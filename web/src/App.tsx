import { ConnectButton } from "@rainbow-me/rainbowkit";
import { qorechainTestnet } from "@qorechain/evm";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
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
import { QorexStamp } from "./QorexStamp.js";
import { directMessage } from "./lib.js";

/** Our ReceiptBook deployments on QoreChain testnet (chain 9800), newest first. books.json next to the page (written at deploy
 *  time) overrides this list; the first entry is the one new stamps go to. */
const FALLBACK_BOOKS: Address[] = ["0xfb2e45e72502591ebda2abe66adc63a051d5a2f3"];
export async function loadBooks(): Promise<Address[]> {
  try {
    const r = await fetch("./books.json", { cache: "no-cache" });
    if (r.ok) {
      const j = (await r.json()) as { books?: string[] };
      const ok = (j.books ?? []).filter((a) => /^0x[0-9a-fA-F]{40}$/.test(a)) as Address[];
      if (ok.length) return ok;
    }
  } catch {}
  return FALLBACK_BOOKS;
}
export const PQC_STATUS = "0x0000000000000000000000000000000000000a02" as Address;

const abi = parseAbi([
  "function count() view returns (uint256)",
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time, uint8 kind))",
  "function qorexMessage(address signer, bytes32 docHash) view returns (bytes)",
  "function stampFor(address signer, bytes32 docHash, bytes pqSig) returns (uint256)",
  "function qorexText(address signer, bytes32 docHash) view returns (bytes)",
  "function receiptsFor(bytes32 docHash) view returns (uint256[])",
  "function keyCurrent(uint256 id) view returns (bool)",
  "function revoked(uint256 id) view returns (bool)",
  "event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature)",
]);

const V1_RECEIPT = parseAbi([
  "function receipt(uint256 id) view returns ((address signer, bytes32 docHash, bytes32 keyHash, uint64 blockNumber, uint64 time))",
]);
export { abi as BOOK_ABI };

// Reads go straight to the public EVM RPC (it sends CORS headers); no wallet is needed to check a receipt.
// The public RPC sometimes leaves a request hanging: every request gets a short timeout and retries, and concurrent calls go out
// as one JSON-RPC batch.
export const client = createPublicClient({
  chain: qorechainTestnet,
  transport: http(undefined, { timeout: 8_000, retryCount: 3, retryDelay: 300, batch: { wait: 20 } }),
});

/** Shown when a chain read takes long: what is happening, and a way to try again. */
function SlowNote({ fetching, retry }: { fetching: boolean; retry: () => void }) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    setSlow(false);
    if (!fetching) return;
    const t = setTimeout(() => setSlow(true), 12_000);
    return () => clearTimeout(t);
  }, [fetching]);
  if (!fetching || !slow) return null;
  return (
    <p className="mut">
      The public testnet RPC is slow right now; the page keeps retrying.{" "}
      <button type="button" className="ghost" onClick={retry}>
        Try again now
      </button>
    </p>
  );
}

type Checked = {
  book: Address;
  kind: "direct" | "qorex";
  id: bigint;
  signer: Address;
  docHash: Hex;
  blockNumber: bigint;
  time: number;
  tx: Hex;
  keyCurrent: boolean;
  revoked: boolean;
  sigBytes: number;
  browserValid: boolean;
  tamperedValid: boolean;
  keyHashMatches: boolean;
};

/** Everything about one receipt, re-checked here: the stored record, the key's current status (0x0a02), and the
 *  ML-DSA-87 signature re-verified in this browser from the Stamped event (the chain already verified it with 0x0a01). */
async function readReceipt(book: Address, id: bigint) {
  try {
    return await client.readContract({ address: book, abi, functionName: "receipt", args: [id] });
  } catch {
    // the first ReceiptBook returns the struct without `kind` (all its receipts are DIRECT)
    return { ...(await client.readContract({ address: book, abi: V1_RECEIPT, functionName: "receipt", args: [id] })), kind: 0 };
  }
}

async function checkReceipt(book: Address, id: bigint): Promise<Checked> {
  const [r, keyCurrent] = await Promise.all([
    readReceipt(book, id),
    client.readContract({ address: book, abi, functionName: "keyCurrent", args: [id] }),
  ]);
  // ReceiptBook v4+ lets a signer withdraw a receipt with a signed revocation; older books have no revoked() (treated as not revoked)
  const revoked = await client.readContract({ address: book, abi, functionName: "revoked", args: [id] }).catch(() => false);
  const logs = await client.getLogs({ address: book, fromBlock: r.blockNumber, toBlock: r.blockNumber });
  const ev = parseEventLogs({ abi, logs, eventName: "Stamped" }).find((l) => l.args.id === id);
  if (!ev) throw new Error(`no Stamped event for receipt ${id} in block ${r.blockNumber}`);
  // DIRECT: the signer's key over stampMessage(); QOREX: QoreX's message signature over qorexMessage() (QoreSign format)
  const message =
    r.kind === 1
      ? hexToBytes(await client.readContract({ address: book, abi, functionName: "qorexMessage", args: [r.signer, r.docHash] }))
      : hexToBytes(directMessage(BigInt(await client.getChainId()), book, r.signer, r.docHash));
  const pk = hexToBytes(ev.args.pubkey);
  const sig = hexToBytes(ev.args.signature);
  const tampered = message.slice();
  tampered[tampered.length - 1] ^= 1; // control: one flipped bit must fail
  return {
    book,
    kind: r.kind === 1 ? "qorex" : "direct",
    id,
    signer: r.signer,
    docHash: r.docHash,
    blockNumber: r.blockNumber,
    time: Number(r.time),
    tx: ev.transactionHash,
    keyCurrent,
    revoked: revoked as boolean,
    sigBytes: sig.length,
    browserValid: ml_dsa87.verify(sig, message, pk),
    tamperedValid: ml_dsa87.verify(sig, tampered, pk),
    keyHashMatches: keccak256(ev.args.pubkey) === r.keyHash,
  };
}

export async function sha256Hex(buf: ArrayBuffer): Promise<Hex> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)));
}

/** pqcKeyStatus(address) on the 0x0a02 precompile: is an ML-DSA-87 key registered for this account, with proof of possession? */
export async function pqcKey(account: Address) {
  const data = encodeFunctionData({ abi: parseAbi(["function pqcKeyStatus(address)"]), args: [account] });
  const { data: ret } = await client.call({ to: PQC_STATUS, data });
  if (!ret || ret.length < 2 + 320) return { registered: false, alg: 0, keyBytes: 0, pubkey: "0x" as Hex, proven: false };
  const [registered, alg, pubkey, proven] = decodeAbiParameters([{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }], ret);
  return { registered, alg, keyBytes: (pubkey.length - 2) / 2, pubkey, proven };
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
        <b>
          Receipt #{c.id.toString()}
          {c.kind === "qorex" && (
            <>
              {" "}
              <span className="pill">QoreX</span>
            </>
          )}
        </b>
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
        <li>
          <Mark ok={!c.revoked} text={c.revoked ? "Revoked by its signer (a signed revocation, checked on chain)" : "Not revoked"} />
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
        <dt>Signed with</dt>
        <dd>{c.kind === "qorex" ? "QoreX wallet (message signature, relayed)" : "the signer's own key (command line)"}</dd>
        <dt>Transaction</dt>
        <dd>
          <code title={c.tx}>{short(c.tx)}</code>
        </dd>
      </dl>
    </div>
  );
}

type Doc = { name: string; hash: Hex };

function Checker({ books, doc, setDoc }: { books: Address[]; doc: Doc | null; setDoc: (d: Doc) => void }) {
  const [typed, setTyped] = useState("");
  const [typedBad, setTypedBad] = useState(false);
  const q = useQuery({
    queryKey: ["doc", doc?.hash, books.join()],
    enabled: !!doc,
    queryFn: async () => {
      const perBook = await Promise.all(
        books.map(async (b) => {
          const ids = await client.readContract({ address: b, abi, functionName: "receiptsFor", args: [doc!.hash] });
          return Promise.all(ids.map((id) => checkReceipt(b, id)));
        }),
      );
      return perBook.flat();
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
        <input aria-label="Document SHA-256" placeholder="or paste a SHA-256: 0x + 64 hex" value={typed} onChange={(e) => setTyped(e.target.value)} />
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
      <SlowNote fetching={q.isFetching} retry={() => void q.refetch({ cancelRefetch: true })} />
      {q.error && !q.isFetching && (
        <p className="bad">
          Could not read the chain: {(q.error as Error).message.split("\n")[0]}{" "}
          <button type="button" className="ghost" onClick={() => void q.refetch()}>
            Try again
          </button>
        </p>
      )}
      {q.data && !q.isFetching && q.data.length === 0 && (
        <div className="card">
          <b>No receipt for this exact file.</b> Nobody stamped it, or it changed since: one changed byte gives a different hash.
        </div>
      )}
      {q.data?.map((c) => <ReceiptCard key={c.book + c.id.toString()} c={c} />)}
    </section>
  );
}

function Recent({ books }: { books: Address[] }) {
  const q = useQuery({
    queryKey: ["recent", books.join()],
    queryFn: async () => {
      const perBook = await Promise.all(
        books.map(async (b) => {
          const n = await client.readContract({ address: b, abi, functionName: "count" });
          const ids: bigint[] = [];
          for (let i = n - 1n; i >= 0n && ids.length < 6; i--) ids.push(i);
          return { n, list: await Promise.all(ids.map((i) => checkReceipt(b, i))) };
        }),
      );
      const total = perBook.reduce((t, x) => t + x.n, 0n);
      const list = perBook.flatMap((x) => x.list).slice(0, 6);
      return { total, list };
    },
  });
  return (
    <section>
      <h2>
        Latest receipts {q.data && <span className="mut">({q.data.total.toString()} in total)</span>}
      </h2>
      {q.isLoading && <p>Loading and re-verifying…</p>}
      <SlowNote fetching={q.isFetching} retry={() => void q.refetch({ cancelRefetch: true })} />
      {q.error && <p className="bad">Could not read the chain: {(q.error as Error).message}</p>}
      {q.data?.list.map((c) => <ReceiptCard key={c.book + c.id.toString()} c={c} />)}
    </section>
  );
}

function MyAccount({ books }: { books: Address[] }) {
  const { address, chainId, isConnected } = useAccount();
  const key = useQuery({ queryKey: ["pqc", address], enabled: !!address, queryFn: () => pqcKey(address!) });
  const mine = useQuery({
    queryKey: ["mine", address, books.join()],
    enabled: !!address,
    queryFn: async () => {
      const out: string[] = [];
      for (const [bi, b] of books.entries()) {
        const n = await client.readContract({ address: b, abi, functionName: "count" });
        for (let i = 0n; i < n; i++) {
          const r = await readReceipt(b, i);
          if (r.signer.toLowerCase() === address!.toLowerCase()) out.push((bi ? "v1 " : "") + "#" + i.toString());
        }
      }
      return out;
    },
  });
  return (
    <section>
      <h2>Your account (EVM)</h2>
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
              <Mark ok={false} text="No post-quantum key registered for this EVM account (for QoreX, see My QoreX account above)" />
            )}
          </p>
          <p>Receipts signed by this account: {mine.data ? (mine.data.length ? mine.data.join(", ") : "none yet") : "…"}</p>
        </div>
      ) : (
        <p className="mut">
          Connect a wallet to see whether its EVM account has a post-quantum key and which receipts it signed. QoreX connects here with a
          separate Ethereum-type account; your QoreX post-quantum account is under "My QoreX account" above.
        </p>
      )}
    </section>
  );
}

// Opens with a result already on screen: the sample release file from the repository (signed in QoreX), or ?hash=0x... from the URL.
const SAMPLE: Doc = {
  name: "Example: docs/samples/release-notes-v2.txt from the repository (signed in QoreX)",
  hash: "0x5223130bbc1c4d44bc88889cfacbf235904f3348aae4fbc793806e90e5674a43",
};
function initialDoc(): Doc {
  const h = new URLSearchParams(location.search).get("hash");
  return h && /^0x[0-9a-fA-F]{64}$/.test(h) ? { name: "", hash: h.toLowerCase() as Hex } : SAMPLE;
}

export function App() {
  const [doc, setDoc] = useState<Doc | null>(initialDoc);
  const booksQ = useQuery({ queryKey: ["books"], queryFn: loadBooks, staleTime: Infinity });
  const books = booksQ.data;
  return (
    <main>
      <header>
        <p className="eyebrow">QoreChain testnet · ML-DSA-87</p>
        <h1>PQ Receipt</h1>
        <p className="lede">
          Who signed this file, with a key a quantum computer can't forge? Each receipt carries an ML-DSA-87 signature that the chain
          checked before storing it. Check any file here, and the signature is verified again in your browser. Sign one yourself with
          QoreX.
        </p>
      </header>
      {books ? (
        <>
          <Checker books={books} doc={doc} setDoc={setDoc} />
          <QorexStamp book={books[0]} doc={doc} />
          <MyAccount books={books} />
          <Recent books={books} />
        </>
      ) : (
        <p>Loading…</p>
      )}
      <section>
        <h2>Stamp from the command line</h2>
        <p>With your own ML-DSA-87 key (no wallet), from the repository:</p>
        <pre>npm run receipt -- stamp contract.pdf</pre>
        <p className="mut">
          Contracts on QoreChain Testnet (chain 9800): {books?.map((b, i) => <code key={b}>{(i ? " · earlier " : "") + b}</code>)}. Source,
          tests and the on-chain record: <a href="https://github.com/swiftbotlabs/pq-receipt">github.com/swiftbotlabs/pq-receipt</a>
        </p>
      </section>
    </main>
  );
}
