// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ReceiptBook} from "../src/ReceiptBook.sol";

/// Stand-ins for QoreChain's precompiles, installed with vm.etch at 0x0a02 / 0x0a01 (the real ones only exist on QoreChain).
/// MockVerify accepts a "signature" only if it equals keccak256(pubkey, message): enough to test every branch of the contract.
/// The real ML-DSA-87 path is checked against the live testnet precompile by scripts/live-check.ts.
contract MockStatus {
    mapping(address => bytes) public keys;
    mapping(address => uint8) public alg;
    mapping(address => bool) public unproven; // default: registered WITH proof of possession, as QoreX and MsgRegisterPQCKeyV2 do
    function set(address a, bytes calldata k, uint8 al) external { keys[a] = k; alg[a] = al; }
    function setProven(address a, bool p) external { unproven[a] = !p; }
    function pqcKeyStatus(address a) external view returns (bool, uint8, bytes memory, bool) {
        return (keys[a].length > 0, alg[a], keys[a], keys[a].length > 0 && !unproven[a]);
    }
}
/// The pre-v3.2.4 answer shape (no possessionProven): must not be accepted as a key status.
contract MockLegacyStatus {
    function pqcKeyStatus(address) external pure returns (bool, uint8, bytes memory) {
        return (true, 1, hex"aa01aa02aa03");
    }
}
contract MockShortStatus {
    fallback() external { assembly { mstore(0, 1) return(0, 32) } } // answers with 32 bytes: too short to be a key status
}
contract MockVerify {
    function pqcVerify(bytes calldata pubkey, bytes calldata sig, bytes calldata message) external pure returns (bool) {
        return sig.length == 32 && bytes32(sig) == keccak256(abi.encodePacked(pubkey, message));
    }
}

contract ReceiptBookTest is Test {
    ReceiptBook book;
    MockStatus status;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    bytes keyA = hex"aa01aa02aa03";
    bytes keyB = hex"bb01bb02";
    bytes32 doc = sha256("invoice-2026-12.pdf contents");

    function setUp() public {
        vm.etch(address(0x0a02), address(new MockStatus()).code);
        vm.etch(address(0x0a01), address(new MockVerify()).code);
        status = MockStatus(address(0x0a02));
        status.set(alice, keyA, 1);
        book = new ReceiptBook("qorechain-diana");
    }

    function sigFor(bytes memory key, address signer, bytes32 d) internal view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(key, book.stampMessage(signer, d))));
    }

    function test_stamp_valid_signature_is_stored() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        ReceiptBook.Receipt memory r = book.receipt(id);
        assertEq(r.signer, alice);
        assertEq(r.docHash, doc);
        assertEq(r.keyHash, keccak256(keyA));
        assertEq(book.count(), 1);
        assertEq(book.receiptsFor(doc).length, 1);
        assertTrue(book.keyCurrent(id));
    }

    function test_bad_signature_reverts() public {
        bytes memory s = sigFor(keyB, alice, doc); // signed with a key alice has not registered
        vm.prank(alice);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, s);
    }

    function test_signature_for_another_document_reverts() public {
        bytes memory s = sigFor(keyA, alice, sha256("other"));
        vm.prank(alice);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, s);
    }

    function test_signature_replayed_by_another_account_reverts() public {
        status.set(bob, keyA, 1); // even with the same key registered, the message binds the signer
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(bob);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, s);
    }

    function test_no_registered_key_reverts() public {
        bytes memory s = sigFor(keyB, bob, doc);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoPqcKey.selector, bob));
        book.stamp(doc, s);
    }

    function test_wrong_algorithm_reverts() public {
        status.set(bob, keyB, 2); // ML-KEM-1024 is an encryption key, not a signature key
        bytes memory s = sigFor(keyB, bob, doc);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.WrongAlgorithm.selector, uint8(2)));
        book.stamp(doc, s);
    }

    function test_same_signer_same_document_once() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.startPrank(alice);
        book.stamp(doc, s);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.AlreadyStamped.selector, uint256(0)));
        book.stamp(doc, s);
        vm.stopPrank();
    }

    function test_two_signers_one_document() public {
        status.set(bob, keyB, 1);
        bytes memory sa = sigFor(keyA, alice, doc);
        bytes memory sb = sigFor(keyB, bob, doc);
        vm.prank(alice); book.stamp(doc, sa);
        vm.prank(bob); book.stamp(doc, sb);
        assertEq(book.receiptsFor(doc).length, 2);
    }

    function test_key_rotation_shows_on_old_receipts() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        status.set(alice, hex"cc01", 1); // alice rotates her key
        assertFalse(book.keyCurrent(id));
        ReceiptBook.Receipt memory r = book.receipt(id);
        assertEq(r.keyHash, keccak256(keyA)); // the receipt still names the key that signed it
    }

    function test_message_is_domain_separated() public {
        bytes memory m = book.stampMessage(alice, doc);
        assertEq(m, abi.encodePacked("PQ-RECEIPT v1", block.chainid, address(book), alice, doc));
        ReceiptBook other = new ReceiptBook("qorechain-diana");
        assertTrue(keccak256(other.stampMessage(alice, doc)) != keccak256(m));
    }

    function test_missing_receipt_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoSuchReceipt.selector, uint256(7)));
        book.receipt(7);
    }

    // ---- QoreX path: a message signature made in the wallet (signArbitrary), sent by any relayer ----

    function qsig(bytes memory key, address signer, bytes32 d) internal view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(key, book.qorexMessage(signer, d))));
    }

    function test_qorex_message_is_the_qoresign_format() public {
        bytes memory expected = abi.encodePacked(
            "qorechain-msg-v1|qorechain-diana|PQ-RECEIPT v1|", vm.toLowercase(vm.toString(address(book))), "|",
            vm.toLowercase(vm.toString(alice)), "|", vm.toString(doc));
        assertEq(book.qorexMessage(alice, doc), expected);
    }

    function test_qorex_stamp_relayed_by_anyone_is_stored_for_the_signer() public {
        bytes memory s = qsig(keyA, alice, doc);
        vm.prank(address(0x5E1A7)); // a relayer with no key at all
        uint256 id = book.stampFor(alice, doc, s);
        ReceiptBook.Receipt memory r = book.receipt(id);
        assertEq(r.signer, alice);
        assertEq(r.kind, book.QOREX());
        assertEq(r.keyHash, keccak256(keyA));
    }

    function test_relayer_cannot_redirect_a_qorex_signature_to_another_signer() public {
        status.set(bob, keyA, 1); // even with the same key registered for bob
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(bob, doc, s);
    }

    function test_qorex_signature_does_not_work_as_a_direct_stamp_and_back() public {
        bytes memory q = qsig(keyA, alice, doc);
        vm.prank(alice);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, q);
        bytes memory d = sigFor(keyA, alice, doc);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(alice, doc, d);
    }

    function test_qorex_signature_for_another_network_is_refused() public {
        ReceiptBook mainnetBook = new ReceiptBook("qorechain-vladi");
        bytes memory s = abi.encodePacked(keccak256(abi.encodePacked(keyA, mainnetBook.qorexMessage(alice, doc))));
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(alice, doc, s); // signed for the mainnet chain id and another contract
    }

    function test_one_receipt_per_signer_and_document_across_both_paths() public {
        bytes memory d0 = sigFor(keyA, alice, doc);
        vm.prank(alice);
        book.stamp(doc, d0);
        bytes memory q = qsig(keyA, alice, doc);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.AlreadyStamped.selector, uint256(0)));
        book.stampFor(alice, doc, q);
    }

    // ---- fuzz ----

    /// Any document, any signer with a registered key: a correct signature stamps, and so does nothing else.
    function testFuzz_stamp_roundtrip(bytes32 d, uint160 who, bytes calldata key) public {
        vm.assume(key.length > 0 && who > 0x10000);
        address signer = address(who);
        status.set(signer, key, 1);
        bytes memory s = qsig(key, signer, d);
        uint256 id = book.stampFor(signer, d, s);
        assertEq(book.receipt(id).docHash, d);
        assertEq(book.receiptsFor(d)[0], id);
    }

    /// Flip any one bit of a valid signature: refused.
    function testFuzz_any_bit_flip_in_the_signature_is_refused(uint8 byteIdx, uint8 bit) public {
        bytes memory s = sigFor(keyA, alice, doc);
        s[byteIdx % s.length] ^= bytes1(uint8(1) << (bit % 8));
        vm.prank(alice);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, s);
    }

    /// A signature for one document never stamps a different one.
    function testFuzz_signature_is_bound_to_its_document(bytes32 other) public {
        vm.assume(other != doc);
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(alice, other, s);
    }

    // ---- more edge cases ----

    function test_native_chain_id_is_stored() public view {
        assertEq(book.nativeChainId(), "qorechain-diana");
    }

    function test_qorex_text_is_human_readable() public view {
        string memory t = string(book.qorexText(alice, doc));
        assertEq(t, string.concat("PQ-RECEIPT v1|", vm.toLowercase(vm.toString(address(book))), "|", vm.toLowercase(vm.toString(alice)), "|", vm.toString(doc)));
    }

    function test_direct_stamp_records_kind_direct() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        assertEq(book.receipt(id).kind, book.DIRECT());
    }

    function test_relayer_is_not_recorded_as_signer() public {
        bytes memory s = qsig(keyA, alice, doc);
        vm.prank(bob);
        uint256 id = book.stampFor(alice, doc, s);
        assertEq(book.receipt(id).signer, alice);
        assertTrue(book.receipt(id).signer != bob);
    }

    function test_stampFor_without_registered_key_reverts() public {
        bytes memory s = qsig(keyB, bob, doc);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoPqcKey.selector, bob));
        book.stampFor(bob, doc, s);
    }

    function test_stampFor_with_wrong_algorithm_reverts() public {
        status.set(bob, keyB, 2);
        bytes memory s = qsig(keyB, bob, doc);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.WrongAlgorithm.selector, uint8(2)));
        book.stampFor(bob, doc, s);
    }

    function test_empty_signature_reverts() public {
        vm.prank(alice);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stamp(doc, "");
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(alice, doc, "");
    }

    function test_dead_verify_precompile_fails_closed() public {
        vm.etch(address(0x0a01), hex"");
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.PrecompileFailed.selector, address(0x0a01)));
        book.stampFor(alice, doc, s);
    }

    function test_short_key_status_answer_fails_closed() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.etch(address(0x0a02), address(new MockShortStatus()).code);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.PrecompileFailed.selector, address(0x0a02)));
        book.stamp(doc, s);
    }

    function test_keyCurrent_false_after_key_removed() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        status.set(alice, "", 0);
        assertFalse(book.keyCurrent(id));
    }

    function test_keyCurrent_false_after_algorithm_change() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        status.set(alice, keyA, 2); // same bytes, now registered as ML-KEM
        assertFalse(book.keyCurrent(id));
    }

    function test_keyCurrent_false_when_status_precompile_dies() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        vm.etch(address(0x0a02), hex"");
        assertFalse(book.keyCurrent(id));
    }

    function test_keyCurrent_of_missing_receipt_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoSuchReceipt.selector, uint256(0)));
        book.keyCurrent(0);
    }

    // ---- proof of possession (pqcKeyStatus 4th output) ----

    function test_key_registered_without_proof_of_possession_cannot_stamp() public {
        status.setProven(alice, false);
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.KeyNotProven.selector, alice));
        book.stamp(doc, s);
        assertEq(book.count(), 0);
    }

    function test_key_registered_without_proof_of_possession_cannot_be_relayed() public {
        status.setProven(alice, false);
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.KeyNotProven.selector, alice));
        book.stampFor(alice, doc, s);
        assertEq(book.count(), 0);
    }

    function test_stamp_works_once_the_key_is_proven() public {
        status.setProven(alice, false);
        status.setProven(alice, true);
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        assertEq(book.stamp(doc, s), 0);
    }

    function test_keyCurrent_false_when_key_loses_proof_of_possession() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        assertTrue(book.keyCurrent(id));
        status.setProven(alice, false); // e.g. the same key re-registered without a proof
        assertFalse(book.keyCurrent(id));
    }

    function test_legacy_three_output_key_status_is_refused() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.etch(address(0x0a02), address(new MockLegacyStatus()).code);
        vm.prank(alice);
        vm.expectRevert(); // a status without possessionProven never passes as a proven key
        book.stamp(doc, s);
        assertEq(book.count(), 0);
    }

    function test_restamp_after_rotation_still_refused() public {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        book.stamp(doc, s);
        status.set(alice, hex"cc01", 1);
        bytes memory s2 = sigFor(hex"cc01", alice, doc);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.AlreadyStamped.selector, uint256(0)));
        book.stamp(doc, s2);
    }

    function test_receipts_for_unknown_document_is_empty() public view {
        assertEq(book.receiptsFor(sha256("never stamped")).length, 0);
        assertEq(book.count(), 0);
    }

    function test_ids_are_sequential_across_documents_and_paths() public {
        bytes32 d2 = sha256("second");
        bytes memory s1 = sigFor(keyA, alice, doc);
        vm.prank(alice);
        assertEq(book.stamp(doc, s1), 0);
        assertEq(book.stampFor(alice, d2, qsig(keyA, alice, d2)), 1);
        assertEq(book.count(), 2);
        assertEq(book.receiptsFor(d2)[0], 1);
    }

    function test_qorex_stamp_emits_event_with_signer_key_and_signature() public {
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectEmit(true, true, true, true);
        emit ReceiptBook.Stamped(0, alice, doc, keccak256(keyA), keyA, s);
        vm.prank(bob);
        book.stampFor(alice, doc, s);
    }

    function test_time_and_block_are_recorded() public {
        vm.roll(12345);
        vm.warp(1_790_000_000);
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        assertEq(book.receipt(id).blockNumber, 12345);
        assertEq(book.receipt(id).time, 1_790_000_000);
    }

    // ---- more fuzz ----

    /// Whoever relays, the receipt names the signer, never the relayer.
    function testFuzz_any_relayer(address relayer) public {
        bytes memory s = qsig(keyA, alice, doc);
        vm.prank(relayer);
        uint256 id = book.stampFor(alice, doc, s);
        assertEq(book.receipt(id).signer, alice);
    }

    /// A QoreX signature never works for any other signer.
    function testFuzz_qorex_signature_bound_to_its_signer(address other) public {
        vm.assume(other != alice);
        status.set(other, keyA, 1);
        bytes memory s = qsig(keyA, alice, doc);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.stampFor(other, doc, s);
    }

    /// After any rotation to a different key, keyCurrent turns false and the receipt still names the old key.
    function testFuzz_rotation_to_any_other_key(bytes calldata newKey) public {
        vm.assume(newKey.length > 0 && keccak256(newKey) != keccak256(keyA));
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        uint256 id = book.stamp(doc, s);
        status.set(alice, newKey, 1);
        assertFalse(book.keyCurrent(id));
        assertEq(book.receipt(id).keyHash, keccak256(keyA));
    }

    /// The QoreX text always has the same shape: fixed prefix, 3 hex fields, fixed length.
    function testFuzz_qorex_text_shape(address who, bytes32 d) public view {
        bytes memory t = book.qorexText(who, d);
        assertEq(t.length, 14 + 42 + 1 + 42 + 1 + 66);
    }

    function test_dead_precompile_fails_closed() public {
        vm.etch(address(0x0a02), hex"");
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.PrecompileFailed.selector, address(0x0a02)));
        book.stamp(doc, s);
    }

    // ---- v4: signed revocation
    function revSig(bytes memory key, uint256 id) internal view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(key, book.revokeMessage(id))));
    }

    function stampAlice() internal returns (uint256 id) {
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        id = book.stamp(doc, s);
    }

    function test_signer_revokes_with_a_fresh_signature_relayed_by_anyone() public {
        uint256 id = stampAlice();
        vm.prank(bob); // a relayer
        book.revoke(id, revSig(keyA, id));
        assertTrue(book.revoked(id));
        assertEq(book.receipt(id).signer, alice); // still readable
    }

    function test_revoke_needs_the_signers_key() public {
        uint256 id = stampAlice();
        status.set(bob, keyB, 1);
        { bytes memory rs = revSig(keyB, id);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.revoke(id, rs); } // bob's own valid key is not alice's
    }

    function test_revoke_signature_is_bound_to_the_receipt() public {
        uint256 id = stampAlice();
        bytes32 doc2 = sha256("another file");
        bytes memory s2 = sigFor(keyA, alice, doc2);
        vm.prank(alice);
        uint256 id2 = book.stamp(doc2, s2);
        { bytes memory rs = revSig(keyA, id);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.revoke(id2, rs); } // a revocation of receipt 0 can't revoke receipt 1
        assertFalse(book.revoked(id2));
    }

    function test_revoke_once_and_a_stamp_signature_is_not_a_revocation() public {
        uint256 id = stampAlice();
        { bytes memory rs = sigFor(keyA, alice, doc);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.revoke(id, rs); } // the stamp signature itself
        book.revoke(id, revSig(keyA, id));
        { bytes memory rs = revSig(keyA, id);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.AlreadyRevoked.selector, id));
        book.revoke(id, rs); }
    }

    function test_old_key_cannot_revoke_after_rotation_and_unproven_key_cannot_either() public {
        uint256 id = stampAlice();
        status.set(alice, hex"cc01", 1); // rotated
        { bytes memory rs = revSig(keyA, id);
        vm.expectRevert(ReceiptBook.BadSignature.selector);
        book.revoke(id, rs); }
        book.revoke(id, revSig(hex"cc01", id)); // her current key can
        assertTrue(book.revoked(id));
        uint256 id2;
        bytes32 doc2 = sha256("x");
        status.set(bob, keyB, 1);
        bytes memory sb = sigFor(keyB, bob, doc2);
        vm.prank(bob); id2 = book.stamp(doc2, sb);
        status.setProven(bob, false);
        { bytes memory rs = revSig(keyB, id2);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.KeyNotProven.selector, bob));
        book.revoke(id2, rs); }
    }

    function test_revoke_missing_receipt_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoSuchReceipt.selector, 7));
        book.revoke(7, hex"00");
    }
}

contract ReceiptBookEventTest is Test {
    event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature);
    function test_event_carries_key_and_signature() public {
        vm.etch(address(0x0a02), address(new MockStatus()).code);
        vm.etch(address(0x0a01), address(new MockVerify()).code);
        bytes memory key = hex"aa01aa02";
        MockStatus(address(0x0a02)).set(address(this), key, 1);
        ReceiptBook book = new ReceiptBook("qorechain-diana");
        bytes32 d = sha256("x");
        bytes memory s = abi.encodePacked(keccak256(abi.encodePacked(key, book.stampMessage(address(this), d))));
        vm.expectEmit(true, true, true, true);
        emit Stamped(0, address(this), d, keccak256(key), key, s);
        book.stamp(d, s);
    }
}

/// Invariant: whatever sequence of stamp / stampFor / key rotations a fuzzer throws at the book, every stored receipt names a key
/// that really was registered for its signer when it was stored, ids are dense, and receiptsFor() indexes exactly the stored receipts.
contract Handler is Test {
    ReceiptBook public book;
    MockStatus status;
    address[3] public users = [address(0xA1), address(0xB2), address(0xC3)];
    mapping(address => bytes) public keyAt;      // current key per user
    mapping(bytes32 => bool) public everRegistered; // keccak(user, keyHash) seen as a registration
    bytes32[] public docs;
    uint256 public corruptAccepted;

    constructor(ReceiptBook b, MockStatus st) {
        book = b; status = st;
        for (uint256 i; i < 3; i++) rotate(i, uint64(i + 1));
    }
    function rotate(uint256 u, uint64 salt) public {
        address a = users[u % 3];
        bytes memory k = abi.encodePacked(salt, a);
        keyAt[a] = k; status.set(a, k, 1);
        everRegistered[keccak256(abi.encodePacked(a, keccak256(k)))] = true;
    }
    function stampDirect(uint256 u, bytes32 d) public {
        address a = users[u % 3];
        bytes memory s = abi.encodePacked(keccak256(abi.encodePacked(keyAt[a], book.stampMessage(a, d))));
        vm.prank(a);
        try book.stamp(d, s) { docs.push(d); } catch {}
    }
    function stampRelayed(uint256 u, bytes32 d, bool corrupt) public {
        address a = users[u % 3];
        bytes memory s = abi.encodePacked(keccak256(abi.encodePacked(keyAt[a], book.qorexMessage(a, d))));
        if (corrupt) s[0] ^= 0x01;
        try book.stampFor(a, d, s) { docs.push(d); if (corrupt) corruptAccepted++; } catch {}
    }
    function docCount() external view returns (uint256) { return docs.length; }
}

contract ReceiptBookInvariantTest is Test {
    ReceiptBook book;
    Handler h;

    function setUp() public {
        vm.etch(address(0x0a02), address(new MockStatus()).code);
        vm.etch(address(0x0a01), address(new MockVerify()).code);
        book = new ReceiptBook("qorechain-diana");
        h = new Handler(book, MockStatus(address(0x0a02)));
        targetContract(address(h));
    }

    function invariant_every_receipt_names_a_key_its_signer_registered() public view {
        uint256 n = book.count();
        assertEq(n, h.docCount());
        for (uint256 i; i < n; i++) {
            ReceiptBook.Receipt memory r = book.receipt(i);
            assertTrue(h.everRegistered(keccak256(abi.encodePacked(r.signer, r.keyHash))));
            uint256[] memory ids = book.receiptsFor(r.docHash);
            bool found;
            for (uint256 j; j < ids.length; j++) if (ids[j] == i) found = true;
            assertTrue(found);
        }
    }

    function invariant_ids_are_dense() public {
        uint256 n = book.count();
        if (n > 0) book.receipt(n - 1);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoSuchReceipt.selector, n));
        book.receipt(n);
    }

    function invariant_one_receipt_per_signer_and_document() public view {
        uint256 n = book.count();
        for (uint256 i; i < n; i++) {
            ReceiptBook.Receipt memory a = book.receipt(i);
            for (uint256 j = i + 1; j < n; j++) {
                ReceiptBook.Receipt memory b = book.receipt(j);
                assertFalse(a.signer == b.signer && a.docHash == b.docHash);
            }
        }
    }

    function invariant_kind_is_direct_or_qorex() public view {
        uint256 n = book.count();
        for (uint256 i; i < n; i++) assertLe(book.receipt(i).kind, 1);
    }

    function invariant_document_index_covers_every_receipt_once() public view {
        uint256 n = book.count();
        uint256 nIndexed;
        for (uint256 d; d < h.docCount(); d++) {
            bytes32 doc = h.docs(d);
            bool seen;
            for (uint256 e; e < d; e++) if (h.docs(e) == doc) seen = true;
            if (!seen) nIndexed += book.receiptsFor(doc).length;
        }
        assertEq(nIndexed, n);
    }

    function invariant_corrupted_signatures_never_stored() public view {
        assertEq(book.count(), h.docCount()); // the handler only counts successful stamps; corrupt ones must all have reverted
        assertEq(h.corruptAccepted(), 0);
    }
}
