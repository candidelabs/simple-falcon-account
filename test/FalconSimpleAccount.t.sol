// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {FalconSimpleAccount} from "../contracts/FalconSimpleAccount.sol";
import {IFalconVerifier} from "../contracts/interfaces/IFalconVerifier.sol";
import {AccountTest} from "./utils/AccountTest.sol";

/// A verifier that answers what it is told to.
contract MockVerifier {
    bytes internal _answer;
    bool internal _reverts;

    constructor(bytes memory answer, bool reverts) {
        _answer = answer;
        _reverts = reverts;
    }

    fallback() external {
        bytes memory answer = _answer;
        bool reverts = _reverts;
        assembly {
            if reverts { revert(add(answer, 0x20), mload(answer)) }
            return(add(answer, 0x20), mload(answer))
        }
    }
}

contract FalconSimpleAccountTest is AccountTest {
    Key internal key;
    FalconSimpleAccount internal account;

    function setUp() public override {
        super.setUp();
        key = _key("key");
        account = _createAccount(key);
    }

    // ---- user operations ----

    function test_CreatesTheAccountWithItsFirstUserOperation() public {
        Key memory other = _key("another key");
        address sender = factory.getAddress(other.hash, 1);
        vm.deal(sender, 1 ether);

        _handleOp(_signedUserOp(other, sender, _initCode(other, 1), _execute(recipient, 0.1 ether, "")));

        assertGt(sender.code.length, 0);
        assertEq(FalconSimpleAccount(payable(sender)).publicKeyHash(), other.hash);
        assertEq(recipient.balance, 0.1 ether);
    }

    function test_ExecutesAUserOperation() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        assertEq(userOp.signature.length, SIGNATURE_LENGTH);
        vm.expectEmit(true, true, true, false, address(entryPoint));
        emit IEntryPoint.UserOperationEvent(entryPoint.getUserOpHash(userOp), address(account), address(0), 0, true, 0, 0);
        _handleOp(userOp);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.getNonce(), 1);
    }

    function test_ExecutesABatch() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");
        calls[1] = BaseAccount.Call(address(0xbeef), 2 ether, "");
        _handleOp(_signedUserOp(key, address(account), "", abi.encodeCall(BaseAccount.executeBatch, (calls))));
        assertEq(recipient.balance, 1 ether);
        assertEq(address(0xbeef).balance, 2 ether);
    }

    function test_RefusesAUserOperationTwice() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        _handleOp(userOp);
        _expectFailedOp("AA25 invalid account nonce");
        _handleOp(userOp);
    }

    function test_RefusesTheSignatureOfAnotherKey() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        Key memory other = _key("another key");
        bytes memory signature = _signMessage(other, bytes.concat(MESSAGE_DOMAIN, entryPoint.getUserOpHash(userOp)));
        // with its own key, which is not the one of the account
        userOp.signature = _withKey(other, signature);
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
        // and with the key of the account, which did not sign
        userOp.signature = _withKey(key, signature);
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesAUserOperationChangedAfterItIsSigned() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        userOp.callData = _execute(recipient, 2 ether, "");
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesASignatureWithoutTheDomain() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        bytes32 hash = entryPoint.getUserOpHash(userOp);
        // the same key over the hash alone, as a protocol that signs 32-byte hashes would have it sign
        userOp.signature = _withKey(key, _signMessage(key, abi.encodePacked(hash)));
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
        // and over the hash with another tag
        userOp.signature = _withKey(key, _signMessage(key, bytes.concat(keccak256("another protocol"), hash)));
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesSignaturesOfAnotherLength() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        bytes memory signature = userOp.signature;

        userOp.signature = "";
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);

        userOp.signature = bytes.concat(signature, hex"00");
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);

        assembly {
            mstore(signature, sub(mload(signature), 1))
        }
        userOp.signature = signature;
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesASignatureWithAChangedByte() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        // in the salt, in the low byte of coefficients of s2, and in the public key
        uint256[6] memory positions = [uint256(0), 39, 40 + 31, 1063, 1064, SIGNATURE_LENGTH - 1];
        for (uint256 i = 0; i < positions.length; i++) {
            userOp.signature[positions[i]] ^= 0x01;
            _expectFailedOp("AA24 signature error");
            _handleOp(userOp);
            userOp.signature[positions[i]] ^= 0x01;
        }
        _handleOp(userOp);
    }

    function testFuzz_ValidationFailsWithoutARevertForAnySignature(bytes32 seed, bytes32 userOpHash) public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        bytes memory signature = new bytes(SIGNATURE_LENGTH);
        for (uint256 i = 0; i < SIGNATURE_LENGTH; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(signature, 0x20), i), word)
            }
        }
        // with the key of the account, so that the verifier is called, and without it
        userOp.signature = signature;
        vm.startPrank(address(entryPoint));
        assertEq(account.validateUserOp(userOp, userOpHash, 0), 1);
        for (uint256 i = 0; i < 32; i++) {
            uint256 word = key.publicKey[i];
            assembly {
                mstore(add(add(signature, 0x20), add(1064, mul(i, 0x20))), word)
            }
        }
        userOp.signature = signature;
        assertEq(account.validateUserOp(userOp, userOpHash, 0), 1);
    }

    // ---- the verifier ----

    function test_TheVerifierAcceptsTheSameSignature() public {
        bytes32 hash = keccak256("a user operation hash");
        bytes memory message = bytes.concat(MESSAGE_DOMAIN, hash);
        bytes memory signature = _signMessage(key, message);
        bytes memory salt = new bytes(40);
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory ntth = new uint256[](32);
        for (uint256 i = 0; i < 40; i++) {
            salt[i] = signature[i];
        }
        for (uint256 i = 0; i < 32; i++) {
            uint256 word;
            assembly {
                word := mload(add(add(signature, 0x48), mul(i, 0x20)))
            }
            s2[i] = word;
            ntth[i] = key.publicKey[i];
        }
        assertTrue(verifier.verify(message, salt, s2, ntth));
        assertFalse(verifier.verify(bytes.concat(MESSAGE_DOMAIN, ~hash), salt, s2, ntth));

        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        userOp.signature = _withKey(key, signature);
        vm.startPrank(address(entryPoint));
        assertEq(account.validateUserOp(userOp, hash, 0), 0);
        assertEq(account.validateUserOp(userOp, ~hash, 0), 1);
    }

    function test_AVerifierThatMisbehavesDoesNotAccept() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        userOp.signature = _withKey(key, new bytes(1064));

        assertEq(_validateWith(address(new MockVerifier(abi.encode(1), false)), userOp), 0, "true");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(0), false)), userOp), 1, "false");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(2), false)), userOp), 1, "2");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(1, 1), false)), userOp), 1, "two words");
        assertEq(_validateWith(address(new MockVerifier(hex"01", false)), userOp), 1, "a byte");
        assertEq(_validateWith(address(new MockVerifier("", false)), userOp), 1, "nothing");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(1), true)), userOp), 1, "a revert");
        assertEq(_validateWith(makeAddr("no code"), userOp), 1, "no code");
    }

    function _validateWith(address aVerifier, PackedUserOperation memory userOp) internal returns (uint256 validationData) {
        FalconSimpleAccount implementation = new FalconSimpleAccount(entryPoint, IFalconVerifier(aVerifier));
        vm.prank(address(account));
        account.upgradeToAndCall(address(implementation), "");
        vm.prank(address(entryPoint));
        validationData = account.validateUserOp(userOp, keccak256("hash"), 0);
    }

    // ---- what only the EntryPoint and the account itself do ----

    function test_OnlyTheEntryPointValidatesAndExecutes() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        vm.expectRevert();
        account.validateUserOp(userOp, bytes32(0), 0);

        vm.expectRevert();
        account.execute(recipient, 1 ether, "");

        vm.expectRevert();
        account.executeBatch(new BaseAccount.Call[](0));

        // there is no owner account: not even the account calls its `execute`
        vm.prank(address(account));
        vm.expectRevert();
        account.execute(recipient, 1 ether, "");
    }

    function test_ReplacesTheKeyWithAUserOperation() public {
        Key memory newKey = _key("new key");
        bytes memory setPublicKey = abi.encodeCall(FalconSimpleAccount.setPublicKey, (newKey.hash));

        vm.expectEmit(address(account));
        emit FalconSimpleAccount.PublicKeyChanged(newKey.hash);
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, setPublicKey)));
        assertEq(account.publicKeyHash(), newKey.hash);

        // the key before signs no more, the new one does
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        userOp.signature = _sign(key, userOp);
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
        userOp.signature = _sign(newKey, userOp);
        _handleOp(userOp);
        assertEq(recipient.balance, 1 ether);
    }

    function test_OnlyTheAccountReplacesItsKey() public {
        vm.expectRevert(abi.encodeWithSelector(FalconSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.setPublicKey(keccak256("a key"));

        vm.prank(address(entryPoint));
        vm.expectRevert(abi.encodeWithSelector(FalconSimpleAccount.NotSelf.selector, address(entryPoint), address(account)));
        account.setPublicKey(keccak256("a key"));

        vm.prank(address(account));
        vm.expectRevert(FalconSimpleAccount.InvalidPublicKey.selector);
        account.setPublicKey(bytes32(0));
    }

    function test_DepositsAndWithdraws() public {
        account.addDeposit{value: 2 ether}();
        assertEq(account.getDeposit(), 2 ether);

        vm.expectRevert(abi.encodeWithSelector(FalconSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.withdrawDepositTo(payable(recipient), 1 ether);

        bytes memory withdraw = abi.encodeCall(FalconSimpleAccount.withdrawDepositTo, (payable(recipient), 1 ether));
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, withdraw)));
        assertEq(recipient.balance, 1 ether);
        // the deposit also paid for the user operation
        assertLt(account.getDeposit(), 1 ether);
    }

    function test_UpgradesWithAUserOperation() public {
        address newVerifier = address(new MockVerifier(abi.encode(1), false));
        FalconSimpleAccount implementation = new FalconSimpleAccount(entryPoint, IFalconVerifier(newVerifier));

        vm.expectRevert(abi.encodeWithSelector(FalconSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.upgradeToAndCall(address(implementation), "");

        bytes memory upgrade = abi.encodeCall(account.upgradeToAndCall, (address(implementation), ""));
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, upgrade)));
        assertEq(address(account.VERIFIER()), newVerifier);
        // the key is the account's, not the implementation's
        assertEq(account.publicKeyHash(), key.hash);
    }

    function test_IsInitializedOnce() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(key.hash);

        FalconSimpleAccount implementation = factory.ACCOUNT_IMPLEMENTATION();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(key.hash);
    }

    function test_ReceivesEtherAndTokens() public {
        (bool success,) = address(account).call{value: 1 ether}("");
        assertTrue(success);
        assertEq(account.onERC721Received(address(0), address(0), 0, ""), account.onERC721Received.selector);
        assertTrue(account.supportsInterface(0x01ffc9a7));
    }
}
