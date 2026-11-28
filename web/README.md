# PQ Receipt web checker

Check who signed a file with a post-quantum key, in the browser:

- choose or drop a file (hashed locally with SHA-256; the file never leaves the device), or paste a hash;
- the page finds its receipts in `ReceiptBook` on QoreChain testnet and shows, for each one:
  verified on chain when stamped (the contract stores a receipt only after precompile `0x0a01` accepts the signature),
  **re-verified in this browser** (the ML-DSA-87 public key and signature come from the `Stamped` event and are checked again with
  `@noble/post-quantum`, plus a one-flipped-bit control that must fail), the key hash match, and whether the signer still uses that key
  (`keyCurrent`, precompile `0x0a02`);
- **Stamp with QoreX** (`src/QorexStamp.tsx`, `window.qorex.native`): QoreX signs the receipt text with your ML-DSA-87 key
  (`signArbitrary`), the page checks it against your registered key, QoreX sends a hybrid-signed anchor transaction (1 uqor to yourself,
  the file hash as memo), and you get a signed request that any account records with `npm run receipt -- relay <file>.json`
  (`ReceiptBook.stampFor` verifies it again on chain);
- connect **QoreX** on the EVM side (RainbowKit, `@qorechain/qorex-rainbowkit`) to see whether your account has a registered ML-DSA-87
  key and which receipts it signed.

Reads go straight to the public EVM RPC (it sends CORS headers), so the build is plain static files.

```sh
npm ci
npm run dev       # http://localhost:5173
npm run build     # type-check, then static files in dist/
```

Contracts: `books.json` next to the page (`{"books": [newest, ..., oldest]}`, written when a ReceiptBook is deployed) lists every
ReceiptBook to read; new stamps go to the first. Without it the page reads the first testnet deployment.

Generated with `npx create-qorechain-dapp web -t viem-wagmi --network testnet` (0.14.0, QoreChain, Apache-2.0): `src/wagmi.ts` and
`src/main.tsx` are the template's; `src/App.tsx`, `src/QorexStamp.tsx`, `index.html` and `vite.config.ts` are ours.
