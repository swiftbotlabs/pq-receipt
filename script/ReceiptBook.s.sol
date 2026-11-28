// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {ReceiptBook} from "../src/ReceiptBook.sol";

/// @notice Deploys ReceiptBook. The sender needs a registered ML-DSA-87 key and a live EVM authorisation window first
///         (`npm run window register`, then `npm run window open`; see README).
contract ReceiptBookScript is Script {
    function run() external returns (ReceiptBook book) {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerKey);
        book = new ReceiptBook(vm.envOr("QORE_NATIVE_CHAIN_ID", string("qorechain-diana")));
        vm.stopBroadcast();
        console.log("ReceiptBook deployed at", address(book));
    }
}
