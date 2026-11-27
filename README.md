# PQ Receipt

**Prove you signed a document, in a way a quantum computer can't forge later.**

PQ Receipt records that an account vouched for a file: the file's SHA-256 plus an **ML-DSA-87** (post-quantum, NIST FIPS 204) signature.
The signature is checked **on chain**, by QoreChain's PQC Verify precompile (`0x…0a01`), against the key the account has **registered**
(PQC Key Status precompile, `0x…0a02`). Only a valid signature is stored. Anyone can re-check a receipt later, from the chain alone, and see
whether the signer has since rotated its key.

Use it for an invoice you approved, a contract you agreed to, a release you shipped: things that must still be provably yours in 20 years.

> Status: QoreChain **testnet** (`qorechain-diana`, EVM chain 9800). Contract address and tx links: see "On testnet" below.

## How it works
1. `npm run receipt -- stamp invoice.pdf`: hashes the file, asks the contract for the exact message to sign
   (`"PQ-RECEIPT v1" ‖ chainId ‖ contract ‖ signer ‖ docHash`, so a signature can't be replayed by another account, contract or chain),
   signs it with the account's ML-DSA-87 key (4,627-byte signature), and sends `stamp(docHash, signature)`.
2. `ReceiptBook.stamp` reads the signer's registered key from `0x…0a02`, requires ML-DSA-87, verifies the signature with `0x…0a01`, and only
   then stores the receipt (signer, docHash, keccak of the key, block, time). The `Stamped` event carries the public key and the signature.
3. `npm run receipt -- verify invoice.pdf`: finds every receipt for the file and re-verifies each ML-DSA-87 signature **locally** from the
   event (no trust in us or the contract's storage), then asks the chain whether that key is still the signer's current key.

QoreChain makes every EVM transaction post-quantum too: the account needs a registered ML-DSA-87 key and an EVM window opened by a
**hybrid-signed** (secp256k1 + ML-DSA-87) native transaction. `npm run window register` / `npm run window open` do both.

## Run it
Node 20+, Foundry.
```bash
npm install
forge test                                   # 13 tests; the precompiles are stood in by mocks (see test/ReceiptBook.t.sol)
npm run live-check                           # read-only: a real ML-DSA-87 signature over the receipt message verifies on the
                                             # LIVE testnet precompile 0x0a01, and fails when one byte changes
cp .env.example .env                         # QORE_MNEMONIC of a testnet account with faucet QOR
npm run window register && npm run window open   # register the ML-DSA-87 key; open the EVM window (a hybrid-signed tx)
forge build && npm run receipt -- deploy     # prints the ReceiptBook address -> RECEIPT_BOOK in .env
npm run receipt -- stamp README.md
npm run receipt -- verify README.md
```

## On testnet
<!-- ONCHAIN:BEGIN -->
Filled in after the first deploy: the ReceiptBook address, the hybrid-signed window tx, the deploy tx and the first receipt.
<!-- ONCHAIN:END -->

## Limits
Testnet only. A receipt proves that the registered key signed the document hash; it says nothing about the document's contents being true.
If an account's ML-DSA-87 key is rotated, old receipts stay valid as records of the old key (`keyCurrent` shows the change). The browser
page and QoreX connection come next.

## Credits
Scaffolded with `create-qorechain-dapp` 0.14.0, template `foundry` (QoreChain, Apache-2.0); `scripts/window.ts` is the template's EVM
window helper, unchanged. Uses `@qorechain/sdk` and `@qorechain/evm` (Apache-2.0), forge-std (MIT/Apache-2.0, vendored in `lib/`), viem (MIT).
How AI was used to build it: [AI_USAGE.md](AI_USAGE.md).

## License
Apache-2.0
