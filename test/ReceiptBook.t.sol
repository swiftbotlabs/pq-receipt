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
    function set(address a, bytes calldata k, uint8 al) external { keys[a] = k; alg[a] = al; }
    function pqcKeyStatus(address a) external view returns (bool, uint8, bytes memory, bool) {
        return (keys[a].length > 0, alg[a], keys[a], true);
    }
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
        book = new ReceiptBook();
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
        ReceiptBook other = new ReceiptBook();
        assertTrue(keccak256(other.stampMessage(alice, doc)) != keccak256(m));
    }

    function test_missing_receipt_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.NoSuchReceipt.selector, uint256(7)));
        book.receipt(7);
    }

    function test_dead_precompile_fails_closed() public {
        vm.etch(address(0x0a02), hex"");
        bytes memory s = sigFor(keyA, alice, doc);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ReceiptBook.PrecompileFailed.selector, address(0x0a02)));
        book.stamp(doc, s);
    }
}

contract ReceiptBookEventTest is Test {
    event Stamped(uint256 indexed id, address indexed signer, bytes32 indexed docHash, bytes32 keyHash, bytes pubkey, bytes signature);
    function test_event_carries_key_and_signature() public {
        vm.etch(address(0x0a02), address(new MockStatus()).code);
        vm.etch(address(0x0a01), address(new MockVerify()).code);
        bytes memory key = hex"aa01aa02";
        MockStatus(address(0x0a02)).set(address(this), key, 1);
        ReceiptBook book = new ReceiptBook();
        bytes32 d = sha256("x");
        bytes memory s = abi.encodePacked(keccak256(abi.encodePacked(key, book.stampMessage(address(this), d))));
        vm.expectEmit(true, true, true, true);
        emit Stamped(0, address(this), d, keccak256(key), key, s);
        book.stamp(d, s);
    }
}
