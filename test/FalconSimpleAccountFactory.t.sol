// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {FalconSimpleAccount} from "../contracts/FalconSimpleAccount.sol";
import {FalconSimpleAccountFactory} from "../contracts/FalconSimpleAccountFactory.sol";
import {IFalconVerifier} from "../contracts/interfaces/IFalconVerifier.sol";
import {AccountTest} from "./utils/AccountTest.sol";

contract FalconSimpleAccountFactoryTest is AccountTest {
    bytes32 internal constant KEY_HASH = keccak256("a public key");

    function test_ImplementationNamesTheEntryPointAndTheVerifier() public view {
        FalconSimpleAccount implementation = factory.ACCOUNT_IMPLEMENTATION();
        assertEq(address(implementation.entryPoint()), address(entryPoint));
        assertEq(address(implementation.VERIFIER()), address(verifier));
        assertEq(address(factory.SENDER_CREATOR()), address(entryPoint.senderCreator()));
        assertEq(implementation.MESSAGE_DOMAIN(), keccak256("FalconSimpleAccount"));
    }

    function test_CreatesTheAccountAtItsAddress() public {
        address predicted = factory.getAddress(KEY_HASH, 7);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(predicted);
        emit FalconSimpleAccount.PublicKeyChanged(KEY_HASH);
        vm.expectEmit(predicted);
        emit FalconSimpleAccount.FalconSimpleAccountInitialized(entryPoint, KEY_HASH);
        vm.prank(address(entryPoint.senderCreator()));
        FalconSimpleAccount account = factory.createAccount(KEY_HASH, 7);

        assertEq(address(account), predicted);
        assertEq(account.publicKeyHash(), KEY_HASH);
        assertEq(address(account.entryPoint()), address(entryPoint));
        assertEq(address(account.VERIFIER()), address(verifier));
    }

    function test_ReturnsAnAccountThatExists() public {
        vm.startPrank(address(entryPoint.senderCreator()));
        FalconSimpleAccount account = factory.createAccount(KEY_HASH, 0);
        assertEq(address(factory.createAccount(KEY_HASH, 0)), address(account));
    }

    function test_OnlyTheSenderCreatorCreatesAccounts() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                FalconSimpleAccountFactory.NotSenderCreator.selector, address(this), address(factory), address(entryPoint.senderCreator())
            )
        );
        factory.createAccount(KEY_HASH, 0);
    }

    function testFuzz_AddressDependsOnTheKeyAndTheSalt(bytes32 keyHash, uint256 salt) public view {
        vm.assume(keyHash != KEY_HASH || salt != 0);
        assertNotEq(factory.getAddress(keyHash, salt), factory.getAddress(KEY_HASH, 0));
    }

    function test_RevertsForTheZeroHash() public {
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert();
        factory.createAccount(bytes32(0), 0);
    }

    function test_ImplementationRejectsZeroAddresses() public {
        vm.expectRevert(FalconSimpleAccount.ZeroAddress.selector);
        new FalconSimpleAccount(entryPoint, IFalconVerifier(address(0)));
    }
}
