// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {FalconSimpleAccount} from "../../contracts/FalconSimpleAccount.sol";
import {FalconSimpleAccountFactory} from "../../contracts/FalconSimpleAccountFactory.sol";
import {IFalconVerifier} from "../../contracts/interfaces/IFalconVerifier.sol";
import {AccountTest} from "../utils/AccountTest.sol";

/**
 * Prepares a user operation of a scenario of the tests against a local bundler (see run.sh): funds the account,
 * signs the operation with a Falcon key, and writes it, as `eth_sendUserOperation` takes it, to
 * build/bundler/userop.json.
 */
contract UserOp is AccountTest {
    address internal constant RECIPIENT = 0x000000000000000000000000000000000000bEEF;

    /// What the user operations pay the bundler for their calldata, 2088 bytes of signature and public key: more
    /// than the bundler asks for.
    uint256 internal constant PRE_VERIFICATION_GAS = 200_000;

    /// Nothing to set up: a script works with what is on the chain.
    function setUp() public override {}

    function run(string calldata scenario) external {
        string memory deployment = vm.readFile("build/bundler/deployment.json");
        entryPoint = IEntryPoint(vm.parseJsonAddress(deployment, ".entryPoint"));
        verifier = IFalconVerifier(vm.parseJsonAddress(deployment, ".verifier"));
        factory = FalconSimpleAccountFactory(vm.parseJsonAddress(deployment, ".factory"));

        Key memory key = _key("bundler: key");
        Key memory newKey = _key("bundler: new key");
        address account = factory.getAddress(key.hash, 0);
        bytes memory transfer = _execute(RECIPIENT, 0.1 ether, "");

        bytes32 name = keccak256(bytes(scenario));
        PackedUserOperation memory userOp;
        if (name == keccak256("new-account")) {
            // an account created by the user operation: nothing exists before but the funds
            vm.broadcast();
            (bool success,) = account.call{value: 1 ether}("");
            require(success);
            userOp = _bundlerUserOp(key, account, _initCode(key, 0), transfer);
        } else if (name == keccak256("existing-account")) {
            userOp = _bundlerUserOp(key, account, "", transfer);
        } else if (name == keccak256("another-key")) {
            // signed with a key that is not the account's
            userOp = _bundlerUserOp(newKey, account, "", transfer);
        } else if (name == keccak256("replace-key")) {
            bytes memory setPublicKey = abi.encodeCall(FalconSimpleAccount.setPublicKey, (newKey.hash));
            userOp = _bundlerUserOp(key, account, "", _execute(account, 0, setPublicKey));
        } else if (name == keccak256("replaced-key")) {
            // signed with the key that the account had before `replace-key`
            userOp = _bundlerUserOp(key, account, "", transfer);
        } else if (name == keccak256("new-key")) {
            userOp = _bundlerUserOp(newKey, account, "", transfer);
        } else {
            revert("unknown scenario");
        }
        _write(userOp);
    }

    function _bundlerUserOp(Key memory key, address sender, bytes memory initCode, bytes memory callData)
        internal
        returns (PackedUserOperation memory userOp)
    {
        require(initCode.length > 0 || sender.code.length > 0, "run the scenario new-account first");
        userOp = _userOp(sender, initCode, callData);
        userOp.preVerificationGas = PRE_VERIFICATION_GAS;
        userOp.signature = _sign(key, userOp);
    }

    // ---------------------------------------------------------------- the user operation, as the RPC takes it

    function _write(PackedUserOperation memory userOp) internal {
        string memory json = string.concat(
            '{"sender":"',
            vm.toString(userOp.sender),
            '","nonce":"',
            _quantity(userOp.nonce),
            '","callData":"',
            vm.toString(userOp.callData),
            '","verificationGasLimit":"',
            _quantity(uint256(userOp.accountGasLimits) >> 128),
            '","callGasLimit":"',
            _quantity(uint128(uint256(userOp.accountGasLimits)))
        );
        json = string.concat(
            json,
            '","preVerificationGas":"',
            _quantity(userOp.preVerificationGas),
            '","maxPriorityFeePerGas":"',
            _quantity(uint256(userOp.gasFees) >> 128),
            '","maxFeePerGas":"',
            _quantity(uint128(uint256(userOp.gasFees))),
            '","signature":"',
            vm.toString(userOp.signature),
            '"'
        );
        if (userOp.initCode.length > 0) {
            bytes memory initCode = userOp.initCode;
            bytes memory factoryData = new bytes(initCode.length - 20);
            for (uint256 i = 0; i < factoryData.length; i++) {
                factoryData[i] = initCode[20 + i];
            }
            // the factory is the first 20 bytes of the `initCode`, which is longer
            // forge-lint: disable-next-line(unsafe-typecast)
            address accountFactory = address(bytes20(initCode));
            json = string.concat(json, ',"factory":"', vm.toString(accountFactory), '","factoryData":"', vm.toString(factoryData), '"');
        }
        vm.writeFile("build/bundler/userop.json", string.concat(json, "}\n"));
        vm.writeFile("build/bundler/account.txt", vm.toString(userOp.sender));
    }

    /// A quantity of the JSON-RPC: hexadecimal, with no leading zero.
    function _quantity(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0x0";
        bytes memory digits = "0123456789abcdef";
        uint256 length;
        for (uint256 v = value; v != 0; v >>= 4) {
            length++;
        }
        bytes memory text = new bytes(2 + length);
        text[0] = "0";
        text[1] = "x";
        for (uint256 i = 0; i < length; i++) {
            text[1 + length - i] = digits[value & 15];
            value >>= 4;
        }
        return string(text);
    }
}
