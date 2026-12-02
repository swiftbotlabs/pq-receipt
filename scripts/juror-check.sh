#!/usr/bin/env bash
# Juror check, read-only (eth_call only: no key, no transaction, nothing spent). Needs Foundry's `cast`.
# Re-runs QoreChain's PQC precompiles on the REAL v4 stamp and shows ReceiptBook v4 refusing bad input:
#   1. reads the Stamped event of receipt 0 on v4 (public key + ML-DSA-87 signature, as the contract stored them)
#   2. 0x0a01 pqcVerify(pubkey, signature, stampMessage) -> true;  the same with one bit of the signature flipped -> false
#   3. 0x0a02 pqcKeyStatus(signer) -> registered, ML-DSA-87, possessionProven
#   4. revoked(0) -> true (the signer withdrew it with a signed revocation)
#   5. eth_call stamp(otherDoc, theSameSignature) from the signer -> reverts BadSignature() (0x5cd5d233): a valid signature for one
#      document is refused for another; eth_call stamp(...) from an address with no PQC key -> reverts NoPqcKey (0x1443bd08)
# Usage: bash scripts/juror-check.sh   (RPC defaults to the public QoreChain testnet EVM endpoint)
set -euo pipefail
R=${QORE_EVM_RPC_URL:-https://evm-testnet.qore.host}
BOOK=0x56656ec9779ded1ac113f215a982b6076c2242e4          # ReceiptBook v4 (testnet)
TX=0x3ab99b2449e818b45ddd877058c10759f050a7f3d1595cc3a39cad299174413a  # receipt 0 on v4: docs/samples/revoke-demo.txt
command -v cast >/dev/null || { echo "needs Foundry's cast: https://getfoundry.sh"; exit 2; }

DATA=$(cast receipt "$TX" --rpc-url "$R" --json | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["logs"][0]["data"])')
SIGNER=0x$(cast receipt "$TX" --rpc-url "$R" --json | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["logs"][0]["topics"][2][-40:])')
DOC=$(cast receipt "$TX" --rpc-url "$R" --json | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["logs"][0]["topics"][3])')
read -r KEYHASH PUB SIG < <(cast abi-decode --input "f(bytes32,bytes,bytes)" "$DATA" | tr '\n' ' '; echo)
MSG=$(cast call "$BOOK" "stampMessage(address,bytes32)(bytes)" "$SIGNER" "$DOC" --rpc-url "$R")
echo "receipt 0 on v4: signer $SIGNER, doc $DOC, public key $(( (${#PUB} - 2) / 2 )) bytes, signature $(( (${#SIG} - 2) / 2 )) bytes"

echo -n "0x0a01 pqcVerify(real key, real signature, stampMessage)          = "
cast call 0x0000000000000000000000000000000000000a01 "pqcVerify(bytes,bytes,bytes)(bool)" "$PUB" "$SIG" "$MSG" --rpc-url "$R"
LAST=${SIG: -2}; FLIP=$(printf '%02x' $(( 0x$LAST ^ 1 )))
echo -n "0x0a01 pqcVerify(same, signature with its last bit flipped)        = "
cast call 0x0000000000000000000000000000000000000a01 "pqcVerify(bytes,bytes,bytes)(bool)" "$PUB" "${SIG:0:${#SIG}-2}$FLIP" "$MSG" --rpc-url "$R"
echo "0x0a02 pqcKeyStatus(signer) = (registered, algorithm, public key, possessionProven):"
cast call 0x0000000000000000000000000000000000000a02 "pqcKeyStatus(address)(bool,uint8,bytes,bool)" "$SIGNER" --rpc-url "$R" | sed -n '1,2p;4p' | sed 's/^/  /'
echo -n "ReceiptBook v4 revoked(0) = "; cast call "$BOOK" "revoked(uint256)(bool)" 0 --rpc-url "$R"

OTHER=0x$(printf 'b%.0s' $(seq 64))
echo -n "eth_call stamp(another document, the same valid signature) from the signer -> "
cast call "$BOOK" "stamp(bytes32,bytes)" "$OTHER" "$SIG" --from "$SIGNER" --rpc-url "$R" 2>&1 | grep -o 'data: "0x[0-9a-f]*' | sed 's/data: "//; s/^0x5cd5d233$/reverted BadSignature() (0x5cd5d233)/' || true
echo -n "eth_call stamp(...) from an address with no PQC key -> "
cast call "$BOOK" "stamp(bytes32,bytes)" "$OTHER" "$SIG" --from 0x000000000000000000000000000000000000dEaD --rpc-url "$R" 2>&1 | grep -o 'data: "0x[0-9a-f]\{8\}' | sed 's/data: "//; s/^0x1443bd08$/reverted NoPqcKey(address) (0x1443bd08)/' || true
