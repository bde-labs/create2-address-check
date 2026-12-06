# create2-address-check

Offline checker for EIP-1014 `CREATE2` contract addresses, EIP-55 checksums, common hashing mistakes, and ERC-1167 minimal proxy bytes.

[![Checks](https://github.com/bde-labs/create2-address-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/create2-address-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.9+, standard library only; no network, no subprocess, no file writes):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/create2-address-check create2-address-check path/to/case.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/create2-address-check
create2-address-check [--json] FILE.json...

# Or clone and run on bundled synthetic samples
git clone https://github.com/bde-labs/create2-address-check.git && cd create2-address-check
python3 -B -m create2_address_check samples/eip-example-3.json
bash check
```

Example output on `samples/eip-example-3.json`:

```text
samples/eip-example-3.json address info: CREATE2 address 0x70f2b2914A2a4b783FaEFb75f459A580616Fcb5e (init code hash 0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1) (EIP-1014)
samples/eip-example-3.json hashcost info: gas 32006 = 32000 + 6 x 1 (32-byte words of init code, rounded up) (EIP-1014)
samples/eip-example-3.json address-match info: stated_address is the CREATE2 address (EIP-1014)
not checked: whether code exists at the address, EIP-684 collisions, CREATE (nonce-based) addresses, CREATE3, ERC-1167 clones with immutable arguments, EIP-1967 proxies, memory expansion gas
```

## Input

One JSON object per file. Every value is a string of `0x` followed by an even number of hex digits.

- `deployer` (20 bytes) and `salt` (exactly 32 bytes; the tool never pads a short salt).
- `init_code` (any length) or `init_code_hash` (32 bytes), or both (they must agree).
- Optional `stated_address` (20 bytes).
- Optional `clone`: `implementation` (20 bytes) and optional `stated_runtime`.

Unknown keys, missing keys, non-string values, duplicate keys and invalid JSON are input errors.

## What it checks

- `address = keccak256(0xff ++ deployer ++ salt ++ keccak256(init_code))[12:]`, printed with its EIP-55 spelling.
- The gas line from the EIP-1014 examples: 32000 plus 6 per 32-byte word of init code, rounded up.
- A stated address that differs, and which known mistake gives it: SHA3-256 for the outer hash (`sha3-outer`) or for the code hash (`sha3-inner`), hashing the hex text with or without `0x` (`hex-text-inner`, `hex-text-inner-no-0x`), or leaving out the `0xff` byte (`no-0xff`).
- A mixed-case stated address that fails EIP-55. One-case spelling is accepted with a note.
- ERC-1167 clone bytes: the 45-byte runtime, the 55-byte creation code (the OpenZeppelin `Clones` prefix `3d602d80600a3d3981f3`), its hash and its `CREATE2` address for the same deployer and salt (always for the canonical creation code). A stated runtime may also use the shortened form for an implementation with Z leading zero bytes (1 to 19): 45 - Z bytes, `PUSH(20 - Z)` and jump target `0x2b - Z`.

Keccak-256 is implemented in the package. Python's `hashlib.sha3_256` is a different hash and is used only to reproduce the mistake.

## Output and exit codes

One line per finding: `<file> <check> <severity>: <message> (<source>)`, then a "not checked" line. `--json` prints the same as one JSON object.

- `0`: no error findings
- `1`: at least one finding is an error
- `2`: usage or input errors (input errors go to stderr only, and `--json` leaves those files out of `files`; any argument other than file names and one `--json`, such as a second `--json`, `--help`, or `-x`, is a usage error, so file names must not start with `-`)

## Limits and non-goals

This is an engineering demo on made-up inputs. It computes addresses and never queries a chain, a node or a website. It does not say whether an address is safe, deployed or empty. It is not advice of any kind.

Not checked: whether code exists at the address, EIP-684 collisions, `CREATE` (nonce-based) addresses, `CREATE3`, ERC-1167 clones with immutable arguments, EIP-1967 proxies, and memory expansion gas.

## Sources

EIP-1014 (Skinny CREATE2), ERC-1167 (Minimal Proxy Contract) and EIP-55 (mixed-case checksum address encoding). The samples use the EIP-1014 examples and made-up addresses only.

## Contributing

Bug reports, fixtures, and questions are welcome via [GitHub Issues](https://github.com/bde-labs/create2-address-check/issues) and [GitHub Discussions](https://github.com/bde-labs/create2-address-check/discussions).
