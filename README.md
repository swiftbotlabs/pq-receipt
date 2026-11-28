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
npm run receipt -- verify LICENSE           # no .env needed: verify is read-only and defaults to our testnet ReceiptBook
```

## On testnet
<!-- ONCHAIN:BEGIN -->
QoreChain testnet (`qorechain-diana`, EVM chain 9800), 27 Nov 2026. Account `qor1g2xyx7ux2szf5n0ffafzc5jc303gprvd994pqk` = `0x428c437b8654049a4dE94f522c52588bE2808d8d`.
| Step | Transaction |
| --- | --- |
| ML-DSA-87 key registered (`MsgRegisterPQCKeyV2`) | `446346375276B00EFABC7C371B21FD6A5307970B94756D20A1F320FA46D79A6C` |
| Hybrid-signed (secp256k1 + ML-DSA-87) native tx, the QoreX link | `90BEABCE6654252125E814E884DAFEF5BE608EE42870F28648F28BBC41C0EBB1` |
| EVM window opened (hybrid-signed) | `669536F7B40381930C88BB1A2669DA684E912A6B834CD2257D3D8629855B42E9` |
| ReceiptBook deployed at `0xfb2e45e72502591ebda2abe66adc63a051d5a2f3` (block 10853951) | `0x4cb3231037ecf2800b236a05f81547da0859af92ea37a1ae27ad4f1fcb930164` |
| Receipt 0: this README, docHash `0xf857ec17…c2b746`, 4,627-byte ML-DSA-87 signature verified on chain | `0x218d8d5bf46041847060d138446b4b1756fbc59f1c98a9fc17b06c3d0f050371` |
| Receipt 1: `LICENSE` (verify it: `npm run receipt -- verify LICENSE`) | `0xb35546087ef36c232cfd8213c2aead5ccda9359862c2215a346b235df5982559` |
| Receipt 2: an earlier `web/README.md` | `0x97c5daeb9dcf599bea81ffd5d7e3f5553d5985bdcdc0b94e2db866b9473500f9` |

`receipt verify README.md` on that version of the file: `mlDsa87Valid: true`, `keyHashMatches: true`, `keyStillCurrent: true`.
(The README has changed since, so verifying today's file finds no receipt: that is the point.)
<!-- ONCHAIN:END -->

## Check a receipt in the browser
Live: **https://apps.swiftbotlab.workers.dev/proof/pq-receipt/** (drop `LICENSE` from this repo on it to see receipt 1).
`web/` is a static page (Vite + React, scaffolded with create-qorechain-dapp's `viem-wagmi` template): drop a file and it shows every
receipt for that exact file, re-verifies each ML-DSA-87 signature in the browser from the `Stamped` event (with a one-bit-flipped
control), and checks whether the signer still uses that key. Connect QoreX to see your account's registered key and its receipts.
`cd web && npm ci && npm run dev`. Details in [web/README.md](web/README.md).

## Limits
Testnet only. A receipt proves that the registered key signed the document hash; it says nothing about the document's contents being true.
If an account's ML-DSA-87 key is rotated, old receipts stay valid as records of the old key (`keyCurrent` shows the change).

## Credits
Scaffolded with `create-qorechain-dapp` 0.14.0, template `foundry` (QoreChain, Apache-2.0); `scripts/window.ts` is the template's EVM
window helper, unchanged. Uses `@qorechain/sdk` and `@qorechain/evm` (Apache-2.0), forge-std (MIT/Apache-2.0, vendored in `lib/`), viem (MIT).
How AI was used to build it: [AI_USAGE.md](AI_USAGE.md).

## License
Apache-2.0
