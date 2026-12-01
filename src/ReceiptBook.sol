// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title ReceiptBook
/// @notice Post-quantum receipts for documents. An account stamps the SHA-256 of a document together with an ML-DSA-87
///         signature over a fixed message; the contract verifies that signature ON CHAIN against the account's REGISTERED
///         ML-DSA-87 key (QoreChain precompiles 0x0a02 pqcKeyStatus and 0x0a01 pqcVerify) and only then stores the receipt.
///         The key must have been registered WITH a verified proof of possession (pqcKeyStatus' 4th output, possessionProven):
///         proof of possession is optional at registration, so `registered` alone does not show the account controls the key.
///         Anyone can re-check a receipt later, including whether the signer has since rotated its key.
contract ReceiptBook {
    address internal constant PQC_VERIFY = address(0x0a01);
    address internal constant PQC_STATUS = address(0x0a02);
    uint8 internal constant ML_DSA_87 = 1; // QoreChain algorithm id for ML-DSA-87 (Dilithium-5)
    /// pqcKeyStatus returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven): 4 head words + the bytes length.
    uint256 internal constant STATUS_MIN_LEN = 160;

    /// How the signature was made: DIRECT = the signer's own ML-DSA-87 key over stampMessage(), sent by the signer;
    /// QOREX = the QoreX wallet's message signature (signArbitrary) over qorexMessage(), sent by anyone (a relayer).
    uint8 public constant DIRECT = 0;
    uint8 public constant QOREX = 1;

    struct Receipt {
        address signer;
        bytes32 docHash;   // SHA-256 of the document
        bytes32 keyHash;   // keccak256 of the ML-DSA-87 public key that signed it
        uint64 blockNumber;
        uint64 time;
        uint8 kind;        // DIRECT or QOREX
    }

    /// @notice The native chain id QoreX signs messages for ("qorechain-diana" on testnet). Part of every QOREX message.
    string public nativeChainId;

    Receipt[] internal receipts;
    mapping(bytes32 => uint256[]) internal byDoc;                      // docHash -> receipt ids
    mapping(bytes32 => mapping(address => uint256)) internal stampedBy;  // docHash -> signer -> id + 1 (0 = none)
    /// @notice Receipts their own signer withdrew (v4). A revoked receipt stays in the book and in its event, marked revoked.
    mapping(uint256 => bool) public revoked;

    /// @dev The event carries the public key and the signature, so anyone can re-verify a receipt off chain without trusting us.
    event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature);

    error NoPqcKey(address account);
    error KeyNotProven(address account);
    error WrongAlgorithm(uint8 algorithmId);
    error BadSignature();
    error PrecompileFailed(address precompile);
    error AlreadyStamped(uint256 id);
    error NoSuchReceipt(uint256 id);
    error AlreadyRevoked(uint256 id);

    /// @dev Emitted when a signer withdraws a receipt with a fresh ML-DSA-87 signature (checked on chain like a stamp).
    event Revoked(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes signature);

    constructor(string memory nativeChainId_) {
        nativeChainId = nativeChainId_;
    }

    /// @notice The exact bytes an account signs with ML-DSA-87 to stamp `docHash` (domain-separated: chain, contract, signer).
    function stampMessage(address signer, bytes32 docHash) public view returns (bytes memory) {
        return abi.encodePacked("PQ-RECEIPT v1", block.chainid, address(this), signer, docHash);
    }

    /// @notice Stamp a document hash. Reverts unless `pqSig` is a valid ML-DSA-87 signature of stampMessage(msg.sender, docHash)
    ///         by the key registered for msg.sender. One receipt per (signer, document).
    function stamp(bytes32 docHash, bytes calldata pqSig) external returns (uint256 id) {
        return _stamp(msg.sender, docHash, pqSig, stampMessage(msg.sender, docHash), DIRECT);
    }

    /// @notice The text the signer approves in QoreX for `docHash` (QoreX shows it before signing):
    ///         "PQ-RECEIPT v1|<this contract>|<signer>|<docHash>", addresses and hash as lowercase 0x-hex.
    function qorexText(address signer, bytes32 docHash) public view returns (bytes memory) {
        return abi.encodePacked("PQ-RECEIPT v1|", _hex(abi.encodePacked(address(this))), "|", _hex(abi.encodePacked(signer)), "|",
            _hex(abi.encodePacked(docHash)));
    }

    /// @notice The exact bytes QoreX's ML-DSA-87 key signs for qorexText(): QoreSign message-signing v1,
    ///         "qorechain-msg-v1|" + nativeChainId + "|" + text.
    function qorexMessage(address signer, bytes32 docHash) public view returns (bytes memory) {
        return abi.encodePacked("qorechain-msg-v1|", nativeChainId, "|", qorexText(signer, docHash));
    }

    /// @notice Record a receipt signed in the QoreX wallet. Anyone may send it (QoreX does not send EVM transactions yet): the
    ///         ML-DSA-87 signature binds this contract, the signer and the document, and is checked against the signer's
    ///         REGISTERED key, so a relayer can neither forge nor redirect it.
    function stampFor(address signer, bytes32 docHash, bytes calldata pqSig) external returns (uint256 id) {
        return _stamp(signer, docHash, pqSig, qorexMessage(signer, docHash), QOREX);
    }

    /// @notice The exact bytes the signer signs with ML-DSA-87 to withdraw receipt `id` (domain-separated like stampMessage).
    function revokeMessage(uint256 id) public view returns (bytes memory) {
        if (id >= receipts.length) revert NoSuchReceipt(id);
        Receipt memory r = receipts[id];
        return abi.encodePacked("PQ-RECEIPT-REVOKE v1", block.chainid, address(this), r.signer, r.docHash, id);
    }

    /// @notice Withdraw a receipt. Only its signer can: `pqSig` must be a valid ML-DSA-87 signature of revokeMessage(id) by the key
    ///         the signer has registered NOW (proven, ML-DSA-87), verified on chain. Anyone may relay it. A lost or rotated key
    ///         therefore can't be used to revoke; a stolen old key can't either. The receipt stays readable, marked revoked.
    function revoke(uint256 id, bytes calldata pqSig) external {
        bytes memory message = revokeMessage(id);
        if (revoked[id]) revert AlreadyRevoked(id);
        address signer = receipts[id].signer;
        bytes memory pubkey = _registeredKey(signer);
        if (!_verify(pubkey, pqSig, message)) revert BadSignature();
        revoked[id] = true;
        emit Revoked(id, signer, receipts[id].docHash, keccak256(pubkey), pqSig);
    }

    function _stamp(address signer, bytes32 docHash, bytes calldata pqSig, bytes memory message, uint8 kind) internal returns (uint256 id) {
        uint256 prior = stampedBy[docHash][signer];
        if (prior != 0) revert AlreadyStamped(prior - 1);
        bytes memory pubkey = _registeredKey(signer);
        if (!_verify(pubkey, pqSig, message)) revert BadSignature();
        id = receipts.length;
        bytes32 kh = keccak256(pubkey);
        receipts.push(Receipt(signer, docHash, kh, uint64(block.number), uint64(block.timestamp), kind));
        byDoc[docHash].push(id);
        stampedBy[docHash][signer] = id + 1;
        emit Stamped(id, signer, docHash, kh, pubkey, pqSig);
    }

    function _hex(bytes memory b) internal pure returns (bytes memory out) {
        bytes16 digits = "0123456789abcdef";
        out = new bytes(2 + 2 * b.length);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i = 0; i < b.length; i++) {
            out[2 + 2 * i] = digits[uint8(b[i]) >> 4];
            out[3 + 2 * i] = digits[uint8(b[i]) & 0x0f];
        }
    }

    function count() external view returns (uint256) { return receipts.length; }

    function receipt(uint256 id) external view returns (Receipt memory) {
        if (id >= receipts.length) revert NoSuchReceipt(id);
        return receipts[id];
    }

    function receiptsFor(bytes32 docHash) external view returns (uint256[] memory) { return byDoc[docHash]; }

    /// @notice Is the key that signed receipt `id` still the signer's registered key? (false after a rotation or removal)
    function keyCurrent(uint256 id) external view returns (bool) {
        if (id >= receipts.length) revert NoSuchReceipt(id);
        Receipt memory r = receipts[id];
        (bool ok, bytes memory ret) = PQC_STATUS.staticcall(abi.encodeWithSignature("pqcKeyStatus(address)", r.signer));
        if (!ok || ret.length < STATUS_MIN_LEN) return false;
        (bool registered, uint8 alg, bytes memory pubkey, bool proven) = abi.decode(ret, (bool, uint8, bytes, bool));
        return registered && proven && alg == ML_DSA_87 && keccak256(pubkey) == r.keyHash;
    }

    function _registeredKey(address account) internal view returns (bytes memory pubkey) {
        (bool ok, bytes memory ret) = PQC_STATUS.staticcall(abi.encodeWithSignature("pqcKeyStatus(address)", account));
        if (!ok || ret.length < STATUS_MIN_LEN) revert PrecompileFailed(PQC_STATUS);
        bool registered; uint8 alg; bool proven;
        (registered, alg, pubkey, proven) = abi.decode(ret, (bool, uint8, bytes, bool));
        if (!registered || pubkey.length == 0) revert NoPqcKey(account);
        if (alg != ML_DSA_87) revert WrongAlgorithm(alg);
        if (!proven) revert KeyNotProven(account);
    }

    function _verify(bytes memory pubkey, bytes calldata sig, bytes memory message) internal view returns (bool) {
        (bool ok, bytes memory ret) = PQC_VERIFY.staticcall(abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pubkey, sig, message));
        if (!ok || ret.length < 32) revert PrecompileFailed(PQC_VERIFY);
        return abi.decode(ret, (bool));
    }
}
