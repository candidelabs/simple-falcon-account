// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";

import {FalconSimpleAccount} from "./FalconSimpleAccount.sol";
import {IFalconVerifier} from "./interfaces/IFalconVerifier.sol";

/**
 * @title Falcon Simple Account Factory
 * @notice The `SimpleAccountFactory` of the ERC-4337 reference (v0.9) for {FalconSimpleAccount}: the `initCode` of
 * the first user operation of an account names this factory and a call to `createAccount`.
 * @dev EXPERIMENTAL, NOT AUDITED: DO NOT USE IN PRODUCTION.
 */
contract FalconSimpleAccountFactory {
    FalconSimpleAccount public immutable ACCOUNT_IMPLEMENTATION;
    ISenderCreator public immutable SENDER_CREATOR;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint entryPoint, IFalconVerifier verifier) {
        ACCOUNT_IMPLEMENTATION = new FalconSimpleAccount(entryPoint, verifier);
        SENDER_CREATOR = entryPoint.senderCreator();
    }

    /**
     * @notice Creates the account of a public key, and returns its address.
     * @dev Only the EntryPoint (its sender creator) creates accounts, with the `initCode` of a user operation. The
     * address is returned even if the account exists already, so that `entryPoint.getSenderAddress()` works after
     * the creation as before it.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the key (see {FalconSimpleAccount}).
     * @param salt The salt of the account: a public key has an account for each.
     */
    function createAccount(bytes32 publicKeyHash, uint256 salt) public returns (FalconSimpleAccount account) {
        require(msg.sender == address(SENDER_CREATOR), NotSenderCreator(msg.sender, address(this), address(SENDER_CREATOR)));
        address addr = getAddress(publicKeyHash, salt);
        if (addr.code.length > 0) {
            return FalconSimpleAccount(payable(addr));
        }
        account = FalconSimpleAccount(
            payable(new ERC1967Proxy{salt: bytes32(salt)}(
                    address(ACCOUNT_IMPLEMENTATION), abi.encodeCall(FalconSimpleAccount.initialize, (publicKeyHash))
                ))
        );
    }

    /**
     * @notice The address of the account of a public key, created or not.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the key (see {FalconSimpleAccount}).
     * @param salt The salt of the account.
     */
    function getAddress(bytes32 publicKeyHash, uint256 salt) public view virtual returns (address) {
        return Create2.computeAddress(
            bytes32(salt),
            keccak256(
                bytes.concat(
                    type(ERC1967Proxy).creationCode,
                    abi.encode(address(ACCOUNT_IMPLEMENTATION), abi.encodeCall(FalconSimpleAccount.initialize, (publicKeyHash)))
                )
            )
        );
    }
}
