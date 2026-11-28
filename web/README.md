# PQ Receipt web checker

Check who signed a file with a post-quantum key, in the browser:

- choose or drop a file (hashed locally with SHA-256; the file never leaves the device), or paste a hash;
- the page finds its receipts in `ReceiptBook` on QoreChain testnet and shows, for each one:
  verified on chain when stamped (the contract stores a receipt only after precompile `0x0a01` accepts the signature),
  **re-verified in this browser** (the ML-DSA-87 public key and signature come from the `Stamped` event and are checked again with
  `@noble/post-quantum`, plus a one-flipped-bit control that must fail), the key hash match, and whether the signer still uses that key
  (`keyCurrent`, precompile `0x0a02`);
- connect **QoreX** (RainbowKit, `@qorechain/qorex-rainbowkit`) to see whether your account has a registered ML-DSA-87 key and which
  receipts it signed.

Reads go straight to the public EVM RPC (it sends CORS headers), so the build is plain static files.

```sh
npm ci
npm run dev       # http://localhost:5173
npm run build     # type-check, then static files in dist/
```

`VITE_RECEIPT_BOOK` overrides the contract address (default: the testnet deployment in the main README).

Scaffolded with `create-qorechain-dapp` 0.14.0, template `viem-wagmi` (QoreChain, Apache-2.0): `src/wagmi.ts` and `src/main.tsx` are
the template's; `src/App.tsx`, `index.html` and `vite.config.ts` are ours.
