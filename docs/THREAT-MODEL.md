# Threat model

What a receipt claims: **the account `signer` approved the file with SHA-256 `docHash`, using the ML-DSA-87 key registered for that
account on QoreChain at the time, and the chain checked that signature before storing it.** Nothing more: not that the file's contents are
true, and not who controls the account off chain.

**In short:** forging a receipt needs the signer's ML-DSA-87 key; every signature is bound to one contract, signer, network and file;
relayers can't change what they relay; failures fail closed; and anyone can re-verify everything from the chain alone.

| Threat | What stops it | Test / check |
| --- | --- | --- |
| A quantum attacker who recovers the account's secp256k1 key forges a receipt | Every receipt needs an ML-DSA-87 signature verified on chain (`0x…0a01`) against the REGISTERED key (`0x…0a02`); the classical key alone can't produce one. The EVM transaction itself also needs the account's EVM window, opened by a hybrid-signed tx. | `test_bad_signature_reverts`, `testFuzz_any_bit_flip_in_the_signature_is_refused`, `npm run live-check` (real precompile) |
| A signature is replayed by another account, on another contract or chain, or for another file | The signed message binds them all: direct stamps sign `"PQ-RECEIPT v1" ‖ chainId ‖ contract ‖ signer ‖ docHash`; QoreX stamps sign `qorechain-msg-v1|<native chain id>|PQ-RECEIPT v1|<contract>|<signer>|<docHash>`. | `test_signature_replayed_by_another_account_reverts`, `test_signature_for_another_document_reverts`, `testFuzz_signature_is_bound_to_its_document`, `test_message_is_domain_separated`, `test_qorex_signature_for_another_network_is_refused` |
| A relayer of a QoreX stamp redirects it to another signer or document | `stampFor` verifies against the key registered for the `signer` argument over a message containing that signer and document; anything else fails. | `test_relayer_cannot_redirect_a_qorex_signature_to_another_signer` |
| A signature made for one path is used on the other | The two messages are different byte strings (different prefixes), so neither verifies as the other. QoreX's prefix also keeps a message signature from ever being a transaction or key registration. | `test_qorex_signature_does_not_work_as_a_direct_stamp_and_back` |
| Someone registers a public key they don't control (proof of possession is optional at registration), so `registered` alone doesn't show the account holds the key | Since v3, `_registeredKey` requires `pqcKeyStatus`' fourth output `possessionProven`; otherwise `KeyNotProven`, nothing stored, and `keyCurrent` is false. A status answer without that output fails closed. | `test_key_registered_without_proof_of_possession_cannot_stamp`, `..._cannot_be_relayed`, `test_keyCurrent_false_when_key_loses_proof_of_possession`, `test_legacy_three_output_key_status_is_refused` |
| A key that is not ML-DSA-87 (e.g. the account's ML-KEM encryption key) is used | `WrongAlgorithm` unless the registered algorithm id is 1 (ML-DSA-87). | `test_wrong_algorithm_reverts` |
| The precompile is missing or answers garbage (other chain, upgrade gone wrong) | Fails closed: `PrecompileFailed`, nothing stored. | `test_dead_precompile_fails_closed` |
| Receipt spam / duplicate receipts for the same approval | One receipt per (signer, document) across both paths. | `test_same_signer_same_document_once`, `test_one_receipt_per_signer_and_document_across_both_paths` |
| The signer rotates its key (lost device, suspected compromise) | Old receipts stay as records of the key that signed them (`keyHash`); `keyCurrent(id)` turns false, and the page shows it. | `test_key_rotation_shows_on_old_receipts`, invariant `every_receipt_names_a_key_its_signer_registered` |
| We (or our page) lie about a receipt | Anyone can re-verify from the chain alone: the `Stamped` event carries the public key and the signature; `receipt verify` and the page re-verify ML-DSA-87 locally, and the page runs a one-bit-flip control that must fail. | `npm run receipt -- verify <file>`, the live page |
| A file is swapped for a look-alike | The receipt binds the exact SHA-256; one changed byte finds no receipt. | the film, and the page with an edited file |

Not covered: a compromised wallet or ML-DSA-87 key (rotate it; old receipts then show `keyCurrent: false`), what the document says, the
time source (block time), and mainnet: the PQC precompiles are live on the diana testnet only for now.
