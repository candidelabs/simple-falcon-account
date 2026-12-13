// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {IFalconVerifier} from "./interfaces/IFalconVerifier.sol";

/**
 * @title Falcon Simple Account
 * @notice The `SimpleAccount` of the ERC-4337 reference (eth-infinitism/account-abstraction v0.9), with a Falcon-512
 * public key in place of its ECDSA owner: a post-quantum, lattice-based signature verifies every user operation.
 * @dev EXPERIMENTAL, NOT AUDITED: DO NOT USE IN PRODUCTION. The verifier (ZKNOX's ETHFALCON) is not audited either.
 *
 * The signatures are ETHFALCON's: Falcon-512 with a Keccak-based hash-to-point, not the Falcon of NIST.
 *
 * The differences from `SimpleAccount`:
 *  - the owner is a Falcon public key, which signs user operations and nothing else. There is no account that could
 *    call `execute` directly: everything goes through the EntryPoint;
 *  - what the owner alone could do (to withdraw the deposit, to upgrade the implementation) and to replace the key
 *    are calls of the account to itself, that is, the `execute` of a signed user operation;
 *  - the account keeps the Keccak-256 hash of its key, one word, and every signature carries the key, 1024 bytes.
 *    Storing the key would take 32 words of storage: more to create an account than a signature costs to verify,
 *    several times that where new state is priced higher (EIP-8037), and 32 reads at every validation, which cost
 *    more than the calldata of the key does. The validation of a user operation reads nothing but the account's
 *    own storage, and the verifier is a pure function.
 */
contract FalconSimpleAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable {
    /**
     * @notice The length in bytes of the signature of a user operation: the 40-byte salt, the 32 words of `s2`, and
     * the 32 words of the public key.
     */
    uint256 public constant SIGNATURE_LENGTH = 2088;

    /**
     * @notice The domain tag of the messages that the key signs: `signedMessage = MESSAGE_DOMAIN || userOpHash`.
     * @dev The verifier binds no domain. With the tag, a signature of a key for this account is never a valid
     * signature of the same key for another protocol that signs 32-byte hashes with ETHFALCON. The user operation
     * hash itself covers the chain, the EntryPoint and the account. Value is `keccak256("FalconSimpleAccount")`.
     */
    bytes32 public constant MESSAGE_DOMAIN = 0x5187965e0f282349d0c7a20281181bd381d19939a2ae277d430ce402d0c26a56;

    uint256 private constant SALT_LENGTH = 40;
    /// @dev The words of `s2`, and of a public key: 16 coefficients of 16 bits each.
    uint256 private constant WORDS = 32;
    /// @dev Where the public key starts in a signature.
    uint256 private constant KEY_OFFSET = 1064;

    /**
     * @notice The Keccak-256 hash of the public key that owns this account.
     * @dev The key is the one in the NTT domain that the verifier takes, 32 words of 16 coefficients of 16 bits: the
     * hash is over its 1024 bytes.
     */
    bytes32 public publicKeyHash;

    IEntryPoint private immutable _ENTRY_POINT;

    /**
     * @notice The ETHFALCON verifier contract.
     * @dev It is part of the implementation: an account moves to another verifier (a precompile, once there is one)
     * by upgrading to an implementation that names it.
     */
    IFalconVerifier public immutable VERIFIER;

    /**
     * @notice Emitted when the account is created.
     */
    event FalconSimpleAccountInitialized(IEntryPoint indexed entryPoint, bytes32 publicKeyHash);

    /**
     * @notice Emitted when the public key of the account is set, at its creation and when it is replaced.
     */
    event PublicKeyChanged(bytes32 publicKeyHash);

    /**
     * @notice The caller is not the account itself.
     */
    error NotSelf(address msgSender, address entity);

    /**
     * @notice The zero hash is not the hash of a public key.
     */
    error InvalidPublicKey();

    /**
     * @notice A constructor argument is the zero address.
     */
    error ZeroAddress();

    modifier onlySelf() {
        _onlySelf();
        _;
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    constructor(IEntryPoint anEntryPoint, IFalconVerifier aVerifier) {
        require(address(anEntryPoint) != address(0) && address(aVerifier) != address(0), ZeroAddress());
        _ENTRY_POINT = anEntryPoint;
        VERIFIER = aVerifier;
        _disableInitializers();
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _ENTRY_POINT;
    }

    /**
     * @notice Sets the public key of a new account.
     * @param aPublicKeyHash The Keccak-256 hash of the 1024 bytes of the key.
     */
    function initialize(bytes32 aPublicKeyHash) public virtual initializer {
        _setPublicKey(aPublicKeyHash);
        emit FalconSimpleAccountInitialized(entryPoint(), aPublicKeyHash);
    }

    /**
     * @notice Replaces the public key that owns the account: signatures of the key before are no longer valid.
     * @dev Nothing on chain can tell that a hash is the hash of a Falcon key, or that its secret key exists: an
     * account whose hash is wrong is lost.
     * @param newPublicKeyHash The Keccak-256 hash of the 1024 bytes of the new key.
     */
    function setPublicKey(bytes32 newPublicKeyHash) external onlySelf {
        _setPublicKey(newPublicKeyHash);
    }

    /**
     * @notice The deposit of the account in the EntryPoint.
     */
    function getDeposit() public view virtual returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    /**
     * @notice Adds to the deposit of the account in the EntryPoint.
     */
    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    /**
     * @notice Withdraws from the deposit of the account.
     * @param withdrawAddress The address to send to.
     * @param amount The amount to withdraw.
     */
    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) public virtual onlySelf {
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    /// @dev The signature of a user operation is the 2088 bytes `salt (40) || s2 (32 words) || public key (32 words)`,
    /// where the public key is the one whose hash the account keeps, and `salt || s2` an ETHFALCON signature of
    /// that key over `MESSAGE_DOMAIN || userOpHash`. Anything else fails the validation, without a revert.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        virtual
        override
        returns (uint256 validationData)
    {
        bytes calldata signature = userOp.signature;
        if (signature.length != SIGNATURE_LENGTH || keccak256(signature[KEY_OFFSET:]) != publicKeyHash) {
            return SIG_VALIDATION_FAILED;
        }
        uint256[] memory s2 = new uint256[](WORDS);
        uint256[] memory key = new uint256[](WORDS);
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            calldatacopy(add(s2, 0x20), add(signature.offset, SALT_LENGTH), mul(WORDS, 0x20))
            calldatacopy(add(key, 0x20), add(signature.offset, KEY_OFFSET), mul(WORDS, 0x20))
        }
        bytes memory input =
            abi.encodeCall(IFalconVerifier.verify, (bytes.concat(MESSAGE_DOMAIN, userOpHash), signature[:SALT_LENGTH], s2, key));
        address verifier = address(VERIFIER);
        bool success;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // A verifier that reverts, has no code, or returns anything but the 32-byte word `1` (an ABI-encoded
            // `true`) does not accept. Yul evaluates the arguments of a call right to left, hence the separate
            // statements.
            if staticcall(gas(), verifier, add(input, 0x20), mload(input), 0, 32) {
                success := and(eq(returndatasize(), 32), eq(mload(0), 1))
            }
        }
        return success ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    function _setPublicKey(bytes32 aPublicKeyHash) internal {
        require(aPublicKeyHash != bytes32(0), InvalidPublicKey());
        publicKeyHash = aPublicKeyHash;
        emit PublicKeyChanged(aPublicKeyHash);
    }

    function _onlySelf() internal view {
        // through the account itself: the `execute` of a user operation that calls the account
        require(msg.sender == address(this), NotSelf(msg.sender, address(this)));
    }

    function _authorizeUpgrade(address newImplementation) internal view override {
        (newImplementation);
        _onlySelf();
    }
}
