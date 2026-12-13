# Falcon Simple Account

An ERC-4337 account whose owner is a post-quantum, lattice-based key. It is the `SimpleAccount` of the ERC-4337
reference ([eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) v0.9) with a
Falcon-512 public key in place of its ECDSA owner, for the EntryPoint v0.9
(`0x433709009B8330FDa32311DF1C2AFA402eD8D009`). Signatures are verified by
[ZKNOX's ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) verifier, the one that the Ethereum Foundation's
[Kohaku](https://github.com/ethereum/kohaku/tree/master/packages/pq-account) account uses.

> **Experimental. Not audited. Do not use in production.** The verifier is not audited either.

**ETHFALCON is not the Falcon of NIST.** It is Falcon-512 with a Keccak-based hash-to-point in place of SHAKE256,
which makes it 2.7 times cheaper in the EVM. Standard Falcon signers, hardware keys and passkeys do not produce its
signatures.

## Contracts

| Contract | |
| --- | --- |
| `contracts/FalconSimpleAccount.sol` | The account: validates a user operation with an ETHFALCON signature |
| `contracts/FalconSimpleAccountFactory.sol` | Creates accounts (ERC-1967 proxies, with CREATE2) from the `initCode` of a user operation |
| `lib/ETHFALCON/src/ZKNOX_ethfalcon.sol` | The verifier, a submodule at commit `16df086`, unchanged |

What differs from `SimpleAccount`:

- **The owner is a public key, not an address.** It signs user operations and nothing else, so everything goes
  through the EntryPoint: no account can call `execute` directly.
- **Administration is a call of the account to itself**, that is, the `execute` of a signed user operation:
  `setPublicKey`, `withdrawDepositTo` and `upgradeToAndCall`.
- **The account keeps the hash of its key, and every signature carries the key** (see below).
- **The key can be replaced** (`setPublicKey`). A Falcon key has no limit of signatures: this is for a key that is
  lost to someone else, not for one that is used up.
- **The verifier is part of the implementation** (an immutable). An account moves to another verifier, such as the
  precompiles of [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) once they exist, by upgrading its
  implementation.

### What is signed, and what a signature is

The key signs the 64 bytes

    MESSAGE_DOMAIN (32 bytes) || userOpHash (32 bytes)

where `userOpHash` is the hash of the EntryPoint (it covers the chain and the EntryPoint), and `MESSAGE_DOMAIN` is
`keccak256("FalconSimpleAccount")`. The verifier binds no domain: the tag keeps a signature for this account from
being one for another protocol that signs 32-byte hashes with the same key.

The signature of a user operation is 2,088 bytes:

    salt (40 bytes) || s2 (32 words) || public key (32 words)

`salt || s2` is the ETHFALCON signature in the encoding of ZKNOX (16 coefficients of 16 bits a word), and the public
key is the key in the NTT domain in the same encoding, whose Keccak-256 hash the account keeps (`publicKeyHash`). An
invalid signature fails the validation without a revert (`SIG_VALIDATION_FAILED`).

### Why the account keeps a hash

A Falcon public key is 1,024 bytes in the form the verifier takes: 32 words of storage. Keeping it in the account
costs 700,000 gas more at the creation of the account, and 32 storage reads (67,000 gas) at every validation, more
than the 1,024 bytes of calldata do. On a chain where new state is priced higher it is worse: on the geth
development chain of the bundler tests (geth 1.17.11, which runs the Amsterdam fork), creating an account with the
key in storage took 3.9 million gas, against 1 million without that pricing. With the hash, an account is one word
of storage beside its proxy.

### Gas

Measured by `make bench` (the call to the EntryPoint, without the 21,000 of the transaction and without its
calldata):

| | Gas |
| --- | --- |
| `validateUserOp` | 1,347,312 |
| `handleOps`, a user operation of an account | 1,407,774 |
| `handleOps`, the user operation that creates the account | 1,656,816 |

A `handleOps` with one such operation is 2,820 bytes of calldata. Nearly all of the gas is the verifier: it is what
a precompile would remove.

## Limits

- The verifier is 1.35 million gas a signature, some 16 times a leanSPHINCS verification. The account is worth its
  cost only if a Falcon precompile arrives.
- Bundlers trace the validation of every operation. Tracing this one with geth's JavaScript tracer takes about 5
  seconds, which is geth's default timeout for a trace (see the bundler tests).
- The account has no ERC-1271 (`isValidSignature`), as `SimpleAccount` has none.
- Signing Falcon safely is hard (it samples Gaussians in floating point). The signer here is a reference in Python,
  for tests.
- Losing the key loses the account: there is no recovery. So does setting a hash that is not the hash of a key.

## Build and test

    git submodule update --init --recursive
    make install-signer      # the Python environment of the ETHFALCON reference, which signs in the tests
    forge build
    forge test

The tests run against the EntryPoint v0.9 of Ethereum mainnet (its creation code, at its address:
`test/fixtures/entrypoint-v0.9.json`), and sign with the Python reference of ETHFALCON through `script/falcon.py`
(`vm.ffi`). Another Python than the one `make install-signer` installs can be named with `FALCON_PYTHON`.

Signatures of `script/falcon.py` were also checked against the ETHFALCON verifier that Kohaku has on Sepolia
(`0x328C56D41FeEA925c718D1ebBEDd5481E363de9C`): it accepts them.

### Against a bundler

    test/bundler/run.sh      # needs Docker, Foundry, curl, python3 and the Python signer

sends user operations to the [Voltaire](https://github.com/candidelabs/voltaire) bundler v3.1.3 on a local geth
chain. The bundler is not in its `--unsafe` mode: it checks the validation rules of ERC-7562 on every operation.
It includes the operation that creates an account and the ones that follow, and refuses the signature of a key
that is not, or is no longer, the account's.

`run.sh` changes two lines of Voltaire v3.1.3 in the container before the tests:

- it fails on every user operation of the EntryPoint v0.9 that creates its account (it compares the address of the
  sender creator in mixed case with lowercase addresses);
- it names no timeout for its trace of the validation, so geth stops it after 5 seconds, which a Falcon verification
  sometimes takes. The trace is given 60 seconds.

## Signing

    python script/falcon.py key <seed> --json                # the public key and its hash
    python script/falcon.py sign <seed> <message> --json     # and the signature of a message

with the Python of `make install-signer` (`lib/ETHFALCON/pythonref/myenv/bin/python`). The seed and the message are
hex; for a user operation the message is `MESSAGE_DOMAIN || userOpHash`, and `userOpSignature` in the output is what
the operation carries. It is for tests: it takes the secret seed on the command line and keeps generated keys in
`build/falcon-keys`.

## Deployment

The contracts are deployed through the deterministic deployment proxy, at the same addresses on every chain, and
those that are deployed already are skipped. Copy `.env.example` to `.env`, fill it in, and:

    source .env
    forge script script/Deploy.s.sol --rpc-url $RPC_URL                                         # a dry run
    forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast  # the deployment

`VERIFIER` names a verifier that is deployed already, such as Kohaku's on Sepolia, in place of deploying the one of
this build.

## Acknowledgements

- **[ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON)**, of ZKNOX: the Falcon-512 verifier with a Keccak-based hash-to-point, and its reference signer.
- **[account-abstraction](https://github.com/eth-infinitism/account-abstraction)**, of eth-infinitism: `SimpleAccount` and its factory, which these contracts follow.

## License

MIT, as `SimpleAccount` and the ETHFALCON verifier.
