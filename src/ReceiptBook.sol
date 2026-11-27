// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title ReceiptBook
/// @notice Post-quantum receipts for documents. An account stamps the SHA-256 of a document together with an ML-DSA-87
///         signature over a fixed message; the contract verifies that signature ON CHAIN against the account's REGISTERED
///         ML-DSA-87 key (QoreChain precompiles 0x0a02 pqcKeyStatus and 0x0a01 pqcVerify) and only then stores the receipt.
///         Anyone can re-check a receipt later, including whether the signer has since rotated its key.
contract ReceiptBook {
    address internal constant PQC_VERIFY = address(0x0a01);
    address internal constant PQC_STATUS = address(0x0a02);
    uint8 internal constant ML_DSA_87 = 1; // QoreChain algorithm id for ML-DSA-87 (Dilithium-5)

    struct Receipt {
        address signer;
        bytes32 docHash;   // SHA-256 of the document
        bytes32 keyHash;   // keccak256 of the ML-DSA-87 public key that signed it
        uint64 blockNumber;
        uint64 time;
    }

    Receipt[] internal receipts;
    mapping(bytes32 => uint256[]) internal byDoc;                      // docHash -> receipt ids
    mapping(bytes32 => mapping(address => uint256)) internal stampedBy;  // docHash -> signer -> id + 1 (0 = none)

    /// @dev The event carries the public key and the signature, so anyone can re-verify a receipt off chain without trusting us.
    event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature);

    error NoPqcKey(address account);
    error WrongAlgorithm(uint8 algorithmId);
    error BadSignature();
    error PrecompileFailed(address precompile);
    error AlreadyStamped(uint256 id);
    error NoSuchReceipt(uint256 id);

    /// @notice The exact bytes an account signs with ML-DSA-87 to stamp `docHash` (domain-separated: chain, contract, signer).
    function stampMessage(address signer, bytes32 docHash) public view returns (bytes memory) {
        return abi.encodePacked("PQ-RECEIPT v1", block.chainid, address(this), signer, docHash);
    }

    /// @notice Stamp a document hash. Reverts unless `pqSig` is a valid ML-DSA-87 signature of stampMessage(msg.sender, docHash)
    ///         by the key registered for msg.sender. One receipt per (signer, document).
    function stamp(bytes32 docHash, bytes calldata pqSig) external returns (uint256 id) {
        uint256 prior = stampedBy[docHash][msg.sender];
        if (prior != 0) revert AlreadyStamped(prior - 1);
        bytes memory pubkey = _registeredKey(msg.sender);
        if (!_verify(pubkey, pqSig, stampMessage(msg.sender, docHash))) revert BadSignature();
        id = receipts.length;
        bytes32 kh = keccak256(pubkey);
        receipts.push(Receipt(msg.sender, docHash, kh, uint64(block.number), uint64(block.timestamp)));
        byDoc[docHash].push(id);
        stampedBy[docHash][msg.sender] = id + 1;
        emit Stamped(id, msg.sender, docHash, kh, pubkey, pqSig);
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
        if (!ok || ret.length < 96) return false;
        (bool registered, uint8 alg, bytes memory pubkey) = abi.decode(ret, (bool, uint8, bytes));
        return registered && alg == ML_DSA_87 && keccak256(pubkey) == r.keyHash;
    }

    function _registeredKey(address account) internal view returns (bytes memory pubkey) {
        (bool ok, bytes memory ret) = PQC_STATUS.staticcall(abi.encodeWithSignature("pqcKeyStatus(address)", account));
        if (!ok || ret.length < 96) revert PrecompileFailed(PQC_STATUS);
        bool registered; uint8 alg;
        (registered, alg, pubkey) = abi.decode(ret, (bool, uint8, bytes));
        if (!registered || pubkey.length == 0) revert NoPqcKey(account);
        if (alg != ML_DSA_87) revert WrongAlgorithm(alg);
    }

    function _verify(bytes memory pubkey, bytes calldata sig, bytes memory message) internal view returns (bool) {
        (bool ok, bytes memory ret) = PQC_VERIFY.staticcall(abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pubkey, sig, message));
        if (!ok || ret.length < 32) revert PrecompileFailed(PQC_VERIFY);
        return abi.decode(ret, (bool));
    }
}
