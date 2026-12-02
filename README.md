# PQ Receipt

[![release-gate](https://github.com/swiftbotlabs/pq-receipt/actions/workflows/release-gate.yml/badge.svg?branch=master)](https://github.com/swiftbotlabs/pq-receipt/actions/workflows/release-gate.yml) (5 jobs on every push: passes for the real signer, BLOCKED for a wrong signer, BLOCKED for a tampered file, contract tests, verifier tests)

**Prove you signed a document, in a way a quantum computer can't forge later.**

PQ Receipt records that an account vouched for a file: the file's SHA-256 plus an **ML-DSA-87** (post-quantum, NIST FIPS 204) signature.
The signature is checked **on chain**, by QoreChain's PQC Verify precompile (`0x…0a01`), against the key the account has **registered**
(PQC Key Status precompile, `0x…0a02`). Only a valid signature is stored. Anyone can re-check a receipt later, from the chain alone, and see
whether the signer has since rotated its key.

**Check it yourself in 30 seconds (read-only, no key, no transaction).** One `cast` line asks ReceiptBook v4 to store a stamp from an
account with no post-quantum key, and the contract refuses it:

```
cast call 0x56656ec9779ded1ac113f215a982b6076c2242e4 "stamp(bytes32,bytes)" 0x$(printf 'b%.0s' {1..64}) 0x00 \
  --from 0x000000000000000000000000000000000000dEaD --rpc-url https://evm-testnet.qore.host
# -> execution reverted, data 0x1443bd08... = NoPqcKey(address)
```

The full juror check, `git clone https://github.com/swiftbotlabs/pq-receipt && cd pq-receipt && bash scripts/juror-check.sh`, re-runs the
PQC precompiles on the real v4 receipt ([run log](docs/juror-check.txt)):

```
0x0a01 pqcVerify(real key, real signature, stampMessage)          = true
0x0a01 pqcVerify(same, signature with its last bit flipped)        = false
0x0a02 pqcKeyStatus(signer) = registered true, algorithm 1 (ML-DSA-87), possessionProven true
ReceiptBook v4 revoked(0) = true
eth_call stamp(another document, the same valid signature) from the signer -> reverted BadSignature() (0x5cd5d233)
eth_call stamp(...) from an address with no PQC key -> reverted NoPqcKey(address) (0x1443bd08)
```

**How it differs from a notary.** A timestamp notary such as OpenTimestamps proves that a hash existed at a time; an attestation registry such as EAS records a statement signed with an ordinary (ECDSA) key. PQ Receipt records *who* signed the file, with a post-quantum ML-DSA-87 key that the chain's own precompile checks before anything is stored.

**PQ Receipt and Forrel, side by side.** Forrel (https://build.qorechain.io/p/forrel) is another Quantum Pass entry with a strong design; both check
ML-DSA-87 on chain with `pqcVerify`. They solve different jobs, as far as Forrel's public page describes it (read 2 Dec 2026):

| | PQ Receipt | Forrel |
|---|---|---|
| What is signed | any file, by any account: "this account signed this document" (several signers per file) | a project's releases / firmware, in sequence |
| Whose key | the account's own chain-registered ML-DSA-87 key, read from `pqcKeyStatus` (0x0a02) at every stamp and revoke | a per-project key registered once (0x0a02 checked at registration), with epochs and an offline recovery key |
| Signing in the wallet | QoreX signs the receipt text itself (`signArbitrary` with the account's ML-DSA-87 key) | writes approved in QoreX under an EVM window; the release signature comes from the maintainer's ML-DSA-87 key |
| Revocation | yes: a fresh signature from the key registered now | yes, ML-DSA-87 signed |
| Where signatures live | key hash in contract state; public key and signature in the `Stamped` event (verifiers read logs) | public keys and signatures in contract state (SSTORE2), so pruned logs don't matter |
| Hash | SHA-256 | SHA3-256 |

Use it for an invoice you approved, a contract you agreed to, a release you shipped: things that must still be provably yours in 20 years.

> Status: QoreChain **testnet** (`qorechain-diana`, EVM chain 9800). Contract address and tx links: see "On testnet" below.

## Refused on chain

<!-- REFUSALS:BEGIN (written by scripts/refusals-table.mjs from docs/REFUSALS*.json) -->
`npm run refusals` sent 3 bad stamps to ReceiptBook v4 (`0x56656ec9779ded1ac113f215a982b6076c2242e4`) as real transactions. Each reverted and nothing was
stored (receipt count 2 before and after; [docs/REFUSALS.json](docs/REFUSALS.json)):

| Bad stamp | Expected error | Transaction (explore.qore.network, Testnet) |
|---|---|---|
| forged signature (one bit flipped) | `BadSignature` | `0x06ffafe2608bb76dfd932b970be59335e70472a98ff3303515b4ca7947d361a1` |
| valid signature, but for another document | `BadSignature` | `0x8d9340045aaa7c6591423355a3a9c357d6901dbff64d5dec318f256ca718a1d8` |
| signature by a key that is not the named signer's | `BadSignature` | `0x8c47f5ff4972cda02c99a8389e15411136460eda1179a6c2792d951d331d6d18` |

`npm run refusals` sent 3 bad stamps to ReceiptBook v3 (`0xd979d6924c1a20b6ee5aa21d2459acccf5d25f1b`) as real transactions. Each reverted and nothing was
stored (receipt count 2 before and after; [docs/REFUSALS-v3.json](docs/REFUSALS-v3.json)):

| Bad stamp | Expected error | Transaction (explore.qore.network, Testnet) |
|---|---|---|
| forged signature (one bit flipped) | `BadSignature` | `0xfd6f56dc5d13256fec46a2c59f26a9367a9cf32073e837616f7ee5604d954702` |
| valid signature, but for another document | `BadSignature` | `0x1cc7149753ee3b9e297a27d2d2de2117905464faf8592aaf1a969470ae27e17f` |
| signature by a key that is not the named signer's | `BadSignature` | `0x519975d111fe657505a05621bfcdb0f26f39a957a95a2cf1c590c9f459aa8161` |
<!-- REFUSALS:END -->

The platform's own contract checker awarded ReceiptBook v3 the Ship Weeks badge "First contract with a PQC check" (deploy
`0x125ce539abb9f052535ab1d2f0d5900d0803bab10e148eee49e54c7fb481fbfc`); it shows on the project page timeline, https://build.qorechain.io/p/pq-receipt .

## Check a receipt yourself, in one command

No clone, no key, no server of ours: it reads the public QoreChain RPC and verifies the ML-DSA-87 signature on your machine.

```
npx -y github:swiftbotlabs/pq-receipt#v1.1.0 --sample          # the repository's sample file, stamped in QoreX
npx -y github:swiftbotlabs/pq-receipt#v1.1.0 ./my-file.pdf     # every receipt for your own file
npx -y github:swiftbotlabs/pq-receipt#v1.1.0 --sha256 <hex>    # from a hash you already have
```
Needs npm 10 or later (the default since Node 20). On an older npm, `npx` from a GitHub repo can stop with "could not determine
executable to run"; install it instead: `npm i -g github:swiftbotlabs/pq-receipt#v1.1.0 && pq-receipt-verify --sample`.

For each receipt it prints the stored record and its transaction, re-verifies the signature locally with `@noble/post-quantum`, flips one
bit of the signed message as a control (that copy must be rejected, or the run fails), and reads the signer's key **now** from the PQC Key
Status precompile (`0x…0a02`): registered, ML-DSA-87, **`possessionProven`**, same key. The last line is `PASSED` (exit 0) or `BLOCKED: <why>`
(exit 1). Output on the sample (1 Dec 2026, Node 22, ~35 s from a clean npm cache):

```
receipt #0 in ReceiptBook 0xd979d6924c1a20b6ee5aa21d2459acccf5d25f1b (qorex), block 10967015, 2026-11-29T11:37:59.000Z
  OK  ML-DSA-87 signature verified here (@noble/post-quantum), 4627 bytes
  OK  control: the same signature on a message with one bit flipped is rejected
  OK  key hash in the event = key hash in the stored receipt
  OK  signer's key now (0x0a02): registered true, ML-DSA-87 true, possessionProven true, same key true
  OK  contract keyCurrent(0) = true
PASSED: 2 valid ML-DSA-87 receipt(s), each re-verified here with a failing one-bit control
```
Source: [bin/pq-receipt-verify.mjs](bin/pq-receipt-verify.mjs) (one file, two libraries: viem and @noble/post-quantum). The commands pin the tagged release `v1.1.0` (ReceiptBook v4: it reports revoked receipts and BLOCKs a file whose receipts were all revoked), so you run exactly the reviewed code; drop `#v1.1.0` for the newest.

## How it works
There are two ways to sign a receipt; both end in the same on-chain check.

**With QoreX, in the browser** ([live page](https://apps.swiftbotlab.workers.dev/proof/pq-receipt/), `web/`):
1. Choose a file; it is hashed on your device. **Stamp with QoreX** asks the wallet to sign the receipt text
   `PQ-RECEIPT v1|<contract>|<your address>|<file SHA-256>` with your account's ML-DSA-87 key (QoreX `signArbitrary`, QoreSign
   message format: the key signs `"qorechain-msg-v1|qorechain-diana|" + text`). QoreX shows you the text before you approve. The page then
   verifies the signature against the key registered for your account (`0x…0a02`) before it goes on.
2. QoreX sends a **hybrid-signed** (secp256k1 + ML-DSA-87) native transaction that anchors the stamp: 1 uqor to yourself with the file's
   hash as memo. QoreX reports whether the committed transaction carries the ML-DSA-87 layer.
3. `ReceiptBook.stampFor(signer, docHash, signature)` records it: the contract rebuilds the exact QoreSign bytes, reads the signer's
   registered key, and verifies the signature with `0x…0a01`. QoreX does not send EVM transactions yet, so any account can relay the signed
   request (`npm run receipt -- relay <file>.json`): the signature binds the contract, the signer and the document, so a relayer can't change
   or redirect it.
   No relayer of ours is needed: the page's "Record it from my EVM wallet" sends `stampFor` from any EVM wallet you connect (MetaMask or
   similar; QoreChain requires that account to have a registered ML-DSA-87 key and an open EVM window). That button has not been used
   with a real wallet yet; the QoreX receipt on testnet was relayed with the CLI.

**From the command line, with your own key** (`scripts/receipt.ts`):
1. `npm run receipt -- stamp invoice.pdf` hashes the file, signs `"PQ-RECEIPT v1" ‖ chainId ‖ contract ‖ signer ‖ docHash` with the
   account's ML-DSA-87 key (4,627-byte signature) and sends `stamp(docHash, signature)`, which runs the same checks.

**Checking** (`npm run receipt -- verify <file>`, or the live page): every receipt for the file, each ML-DSA-87 signature re-verified
locally from the `Stamped` event (public key + signature), whether the key matches the stored key hash, and whether the signer still uses
that key (`keyCurrent`). The page does the same in the browser, with a control that must fail (one flipped bit).

QoreChain makes every EVM transaction post-quantum too: the sending account needs a registered ML-DSA-87 key and an EVM window opened by
a hybrid-signed native transaction. `npm run window register` / `npm run window open` do both from the command line; QoreX does them for
its own accounts.

Why the design is safe, and what it does not protect: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Check a release in CI
`action.yml` makes a CI job fail unless a file carries a valid receipt from the signer you expect: sign the release once in QoreX, and
a tampered artifact, a receipt from someone else or a revoked key stops the release. Read-only, no secrets. Usage: [docs/CI.md](docs/CI.md).
This repository runs it on every push ([.github/workflows/release-gate.yml](.github/workflows/release-gate.yml)): one job must pass
for the real signer, one must be blocked for a wrong signer, one must be blocked for a file with one byte changed, plus the Foundry and
verifier tests. [Runs on GitHub](https://github.com/swiftbotlabs/pq-receipt/actions/workflows/release-gate.yml).

## What is different
- **Anyone can re-check a receipt from the chain alone.** The `Stamped` event carries the public key and the signature; the CLI and the
  page re-verify ML-DSA-87 themselves (the page with a one-bit-flip control that must fail), instead of trusting a stored "valid" flag.
- **QoreX signs, the contract verifies.** The wallet's ML-DSA-87 message signature is checked on chain against the registered key, so the
  relay is open to anyone and can't forge or redirect a stamp.
- **Key rotation stays visible.** Each receipt keeps the hash of the key that signed it; `keyCurrent` shows when that key is no longer
  the signer's.
- **A release gate**, not only a notary: the CI action above.

## Security in short
Forgery needs the signer's ML-DSA-87 key (checked on chain against the registered key); replay across accounts, contracts, networks,
files or the two signing paths fails because the message binds them all; a key registered without a proof of possession is refused
(`pqcKeyStatus`' fourth output, `possessionProven`, since ReceiptBook v3); a dead precompile fails closed. Each threat and its test:
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Run it
Node 20+, Foundry.
```bash
npm install
forge test                                   # 49 unit + fuzz tests and 6 invariants (one invariant campaign); precompiles are mocks
npm run test:ts                              # 40 offline verifier tests on two real testnet receipts (page + CLI checks)
npm run live-check                           # read-only: a real ML-DSA-87 signature over the receipt message verifies on the
                                             # LIVE testnet precompile 0x0a01, and fails when one byte changes
npm run receipt -- verify LICENSE            # read-only, no .env needed: our testnet deployments are in deployments/testnet.json
EXPECT_SIGNER=0xf0b48e8350ea03f975315703a2b7e568eae651d9 npm run receipt -- verify docs/samples/release-notes-v2.txt  # the CI check
cp .env.example .env                         # QORE_MNEMONIC of a testnet account with faucet QOR
npm run window register && npm run window open   # register the ML-DSA-87 key; open the EVM window (a hybrid-signed tx)
forge build && npm run receipt -- deploy     # deploys ReceiptBook and records it in deployments/<network>.json
npm run receipt -- stamp README.md
npm run receipt -- relay pq-receipt-xxxx.json  # record a request signed with QoreX on the web page
```

Live check, as run on 29 Nov 2026 07:23 UTC (`npm run live-check`, read-only `eth_call` to the testnet precompile 0x0a01, sends nothing):
```text
{"rpc":"https://evm-testnet.qore.host","chainId":9800,"pubkeyBytes":2592,"sigBytes":4627,"validSignature":true,"changedMessage":false}
```
A fresh ML-DSA-87 key signs the exact receipt message; the chain's precompile accepts it (`validSignature: true`) and rejects the same
signature once one byte of the message changes (`changedMessage: false`). Exit code 0 only in that case.

Test coverage: `forge coverage` reports **100% of lines, statements, branches and functions of src/ReceiptBook.sol** (56 tests): [docs/COVERAGE.md](docs/COVERAGE.md).

## Juror check in one command (read-only, about 30 s)

`bash scripts/juror-check.sh` (needs Foundry's `cast`; no key, no transaction, only `eth_call`) re-runs QoreChain's PQC precompiles on the real
v4 receipt and asks ReceiptBook v4 to accept bad input. Its output (the three 0x0a02 lines joined on one; the full run log is [docs/juror-check.txt](docs/juror-check.txt)):

```
0x0a01 pqcVerify(real key, real signature, stampMessage)          = true
0x0a01 pqcVerify(same, signature with its last bit flipped)        = false
0x0a02 pqcKeyStatus(signer) = registered true, algorithm 1 (ML-DSA-87), possessionProven true
ReceiptBook v4 revoked(0) = true
eth_call stamp(another document, the same valid signature) from the signer -> reverted BadSignature() (0x5cd5d233)
eth_call stamp(...) from an address with no PQC key -> reverted NoPqcKey(address) (0x1443bd08)
```

## On testnet
<!-- ONCHAIN:BEGIN -->
QoreChain testnet (`qorechain-diana`, EVM chain 9800). Command-line account (`QORE_MNEMONIC`, @qorechain/sdk): `qor1g2xyx7ux2szf5n0ffafzc5jc303gprvd994pqk` = `0x428c437b8654049a4dE94f522c52588bE2808d8d`; every transaction in this table was sent by it. Look any of them up on [explore.qore.network](https://explore.qore.network) (switch the explorer to Testnet first; it opens on mainnet).

**ReceiptBook v4** (1 Dec 2026, CURRENT; adds signed revocation): `0x56656ec9779ded1ac113f215a982b6076c2242e4`, block 11089644,
deploy tx `0xb8e5352020d27f00e2c1036fbd678c09e4a5aa0d7b7cf3c6d92511022d1ee5f0` (command-line account). Run log: [docs/v4-run.log](docs/v4-run.log).
| Step | Sent by | Transaction |
| --- | --- | --- |
| Receipt 0 on v4: `docs/samples/revoke-demo.txt` stamped (4,627-byte ML-DSA-87 signature verified on chain, block 11089647) | command-line account | `0x3ab99b2449e818b45ddd877058c10759f050a7f3d1595cc3a39cad299174413a` |
| Receipt 0 revoked: a fresh ML-DSA-87 signature over `revokeMessage(0)` by the signer's registered key, checked on chain (block 11089654) | command-line account | `0x9de5f71e2e940d2107a3e3056d43843c7885b64309bd418b926ab1b0f31a47d9` |
| `docs/samples/qorex-v4-note.txt` signed in the QoreX wallet (`signArbitrary`, the receipt text shown by the wallet), anchored by a hybrid-signed native tx (ML-DSA-87 layer confirmed) | QoreX | `B2580B01B7253A93D1E167047E8A244155FAF0B97DE5DC2C30E3FC51D638664B` |
| Receipt 1 on v4 via `stampFor` for the QoreX account (its registered, proven key; checked on chain), 2 Dec | command-line account (relayer) | `0x8885e6f242db6dd613a4664cf1c51a7e6340d745d41e6af27cd78c1811dbbb04` |

`npx -y github:swiftbotlabs/pq-receipt#v1.1.0 --sha256 0x6971b6cf9dc2f6caef82c276e4c0450b8984c87110c76a899f1650c48cd5051d` (the hash of `docs/samples/revoke-demo.txt`) shows the
receipt with `revoked: true` and ends `BLOCKED: every receipt for this file was revoked by its signer`.

**ReceiptBook v3** (29 Nov 2026, previous; refuses keys registered without proof of possession): `0xd979d6924c1a20b6ee5aa21d2459acccf5d25f1b`
(`qor1m9uadyjvrgstdmj65gwjgkdven6ayhcmh0tdps`), block 10966889, deploy tx `0x125ce539abb9f052535ab1d2f0d5900d0803bab10e148eee49e54c7fb481fbfc`.
| Step | Sent by | Transaction |
| --- | --- | --- |
| `release-notes-v2.txt` signed again in QoreX for v3 (the signature binds the contract), anchored by a hybrid-signed native tx (ML-DSA-87 layer confirmed) | QoreX | `D7216BB3C7E73C0003F216A713F58E1813E2D32F323A6D79A210B17826A49C06` |
| Receipt 0 on v3 via `stampFor` (QoreX key: registered with proof of possession, checked on chain) | command-line account (relayer) | `0xd7bc7f2e8a085f0585837cdd273722d68d6e00f40157d83740c597844ccad2b5` |
| Receipt 1 on v3 via `stamp`: `LICENSE`, command-line key (also registered with proof of possession) | command-line account | `0xcbf5f08c36d4e81cbc89fa855cd77cd251f8bad171c6baabb6fe6241d01336e9` |

`npm run receipt -- verify docs/samples/release-notes-v2.txt` now lists the v3 receipt (`kind: qorex`, `mlDsa87Valid: true`, `keyStillCurrent: true`)
next to the v2 one.

**Through QoreX** (28 Nov 2026, ReceiptBook v2). QoreX account `qor17z6gaq6sagpljaf32up69dl9dr4wv5wepjjrvx` = `0xf0b48e8350ea03f975315703a2b7e568eae651d9`
(QoreX browser extension 0.4.5, testnet):
| Step | Sent by | Transaction |
| --- | --- | --- |
| ML-DSA-87 key registered (QoreX adds it to the account's first send, with proof of possession) | QoreX | `DB8F65314C476418FDA69C8B3AE0F46B05BC27A95EF665A18D47303B0A15D5DB` |
| `release-notes-v2.txt` signed in QoreX (`signArbitrary`, message shown by the wallet before approval; no transaction) | QoreX | n/a |
| Anchor: hybrid-signed (secp256k1 + ML-DSA-87) native tx, 1 uqor to self, memo `PQ-RECEIPT v1 0x5223130b…5e674a43`; QoreX reported the ML-DSA-87 layer present ("shielded") | QoreX | `76BC365EF2F7EDEC6AB53E541AF8A0D9AEF6D5038F3E6C3252193D5451FA4CA8` |
| Receipt 0 on ReceiptBook v2 via `stampFor`, ML-DSA-87 signature verified on chain against the QoreX account's registered key | command-line account (relayer) | `0x5fb91f4b09cea3c3cd153c69b588782705efbd4db12ed92fa0365d51602e5006` |

The QoreX account's test QOR came from the command-line account (`20E344CC5E9721AB3BECFA47E4EC1F6E9504DB34ED5B258DB4DAEB277B09DA4D`).

**ReceiptBook v2** (`stampFor` + `stamp`): `0xc27d0f6d2600aa37f9d2f3c80e70666bc5950d8e`, block 10887733, deploy tx
`0xcae9d28ffca847ec8087d307e4e6aa811de06ee04aaec46d0414da2f9db6f965` (command-line account). Check the QoreX receipt yourself:
`npm run receipt -- verify release-notes-v2.txt` on the file in [docs/samples/](docs/samples/) gives `kind: qorex`, `mlDsa87Valid: true`.

First ReceiptBook (v1, 27 Nov 2026; command-line stamps only):
| Step | Transaction |
| --- | --- |
| ML-DSA-87 key registered (`MsgRegisterPQCKeyV2`) | `446346375276B00EFABC7C371B21FD6A5307970B94756D20A1F320FA46D79A6C` |
| Hybrid-signed (secp256k1 + ML-DSA-87) native self-send with the fest's registration memo, sent from the command line (`receipt.ts link`, @qorechain/sdk `EthNativeSigner`), not from the QoreX wallet | `90BEABCE6654252125E814E884DAFEF5BE608EE42870F28648F28BBC41C0EBB1` |
| EVM window opened (hybrid-signed) | `669536F7B40381930C88BB1A2669DA684E912A6B834CD2257D3D8629855B42E9` |
| ReceiptBook deployed at `0xfb2e45e72502591ebda2abe66adc63a051d5a2f3` (block 10853951) | `0x4cb3231037ecf2800b236a05f81547da0859af92ea37a1ae27ad4f1fcb930164` |
| Receipt 0: this README, docHash `0xf857ec17…c2b746`, 4,627-byte ML-DSA-87 signature verified on chain | `0x218d8d5bf46041847060d138446b4b1756fbc59f1c98a9fc17b06c3d0f050371` |
| Receipt 1: `LICENSE` (verify it: `npm run receipt -- verify LICENSE`) | `0xb35546087ef36c232cfd8213c2aead5ccda9359862c2215a346b235df5982559` |
| Receipt 2: an earlier `web/README.md` | `0x97c5daeb9dcf599bea81ffd5d7e3f5553d5985bdcdc0b94e2db866b9473500f9` |

`receipt verify README.md` on that version of the file: `mlDsa87Valid: true`, `keyHashMatches: true`, `keyStillCurrent: true`.
(The README has changed since, so verifying today's file finds no receipt: that is the point.)
<!-- ONCHAIN:END -->

## The web app
Live: **https://apps.swiftbotlab.workers.dev/proof/pq-receipt/**. It opens with `docs/samples/release-notes-v2.txt` (signed in QoreX) already
checked, so you see a verified receipt with no wallet and no clicks; drop any file to check it, e.g. `LICENSE` for a command-line receipt.
`?hash=0x...` opens any other file's receipts.
`web/` was generated with `npx create-qorechain-dapp web -t viem-wagmi` (Vite + React + wagmi + RainbowKit with
`@qorechain/qorex-rainbowkit`) and keeps the template's structure. It checks any file (every receipt, each ML-DSA-87 signature verified
again in the browser), stamps with QoreX (above), and, connected to QoreX, shows your account's registered key and its receipts.
`cd web && npm ci && npm run dev`. Details in [web/README.md](web/README.md).

## When it was built
During the fest: the first commit is 27 Nov 2026 (`git log`), after the 4 Nov start; nothing was copied from earlier projects.

## Limits
Testnet only. A receipt proves that the registered key signed the document hash; it says nothing about the document's contents being true.
If an account's ML-DSA-87 key is rotated, old receipts stay valid as records of the old key (`keyCurrent` shows the change).

## Credits
Scaffolded with `create-qorechain-dapp` 0.14.0 (QoreChain, Apache-2.0): the repository root from template `foundry`
(`scripts/window.ts` is the template's EVM window helper, unchanged) and `web/` from template `viem-wagmi`.

Runtime dependencies, with their licences (from each package's own package.json):
- ML-DSA-87 verification in the browser and in the one-command verifier: `@noble/post-quantum` 0.7.1 (MIT, Paul Miller).
- QoreChain: `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/qorex-rainbowkit`, `@qorechain/qorex-types` (Apache-2.0); `@cosmjs/stargate` (Apache-2.0).
- EVM and wallet: viem (MIT), wagmi (MIT), `@rainbow-me/rainbowkit` (MIT), `@tanstack/react-query` (MIT), React and React DOM (MIT).
- Contracts and tests: forge-std (MIT/Apache-2.0, vendored in `lib/`), Foundry.
How AI was used to build it: [AI_USAGE.md](AI_USAGE.md).

## License
Apache-2.0
