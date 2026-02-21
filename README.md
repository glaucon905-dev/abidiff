# abidiff 🔍

Compare Solidity ABIs and detect breaking changes between contract versions.

Similar to `storagediff` but for ABI compatibility analysis. Detects:

- ➕ **Added** functions, events, errors
- ➖ **Removed** functions, events, errors (BREAKING)
- 🔄 **Changed** signatures, return types, state mutability

## Installation

### From source (requires Rust)

```bash
cargo install --git https://github.com/glaucon905-dev/abidiff
```

### Build locally

```bash
git clone https://github.com/glaucon905-dev/abidiff
cd abidiff
cargo build --release
./target/release/abidiff --help
```

## Usage

### Compare two ABI files

```bash
# Compare JSON ABI files
abidiff v1.json v2.json

# With verbose output (shows signatures)
abidiff v1.json v2.json --verbose

# JSON output for CI/scripts
abidiff v1.json v2.json --json
```

### Compare contracts from Etherscan

```bash
# Set your API key
export ETHERSCAN_API_KEY=your-key-here

# Compare two contracts
abidiff 0x1234...old 0x5678...new

# Different chains
abidiff 0x1234...old 0x5678...new --chain polygon
abidiff 0x1234...old 0x5678...new --chain arbitrum
```

### Exit codes

- `0` - No breaking changes
- `1` - Breaking changes detected

## Example Output

```
══════════════════════════════════════════════════════════════════════
  SOLIDITY ABI DIFF
══════════════════════════════════════════════════════════════════════

  ✗ BREAKING CHANGES DETECTED
  Functions: +2 added, -1 removed, ~0 modified
  Events:    +1 added, -0 removed, ~0 modified
  Errors:    +1 added, -0 removed, ~0 modified

──────────────────────────────────────────────────────────────────────
  FUNCTIONS
──────────────────────────────────────────────────────────────────────

  - approve 0x095ea7b3 [BREAKING]
  + transferFrom 0x23b872dd
  + permit 0xd505accf

──────────────────────────────────────────────────────────────────────
  EVENTS
──────────────────────────────────────────────────────────────────────

  + PermitUsed

══════════════════════════════════════════════════════════════════════
```

## JSON Output

Use `--json` for machine-readable output:

```json
{
  "breaking": true,
  "functions": [
    {
      "change_type": "Removed",
      "name": "approve",
      "old": {
        "selector": "0x095ea7b3",
        "signature": "approve(address,uint256)"
      },
      "new": null
    }
  ],
  "summary": {
    "functions_added": 2,
    "functions_removed": 1,
    "functions_modified": 0
  }
}
```

## Supported Chains

- Ethereum mainnet (`--chain mainnet`)
- Sepolia (`--chain sepolia`)
- Polygon (`--chain polygon`)
- Arbitrum (`--chain arbitrum`)
- Optimism (`--chain optimism`)
- Base (`--chain base`)
- BSC (`--chain bsc`)

## Breaking vs Non-Breaking Changes

### Breaking Changes (exit code 1)
- Removed functions
- Removed events
- Changed function return types
- Changed state mutability (view/pure → nonpayable)
- Changed event indexed parameters

### Non-Breaking Changes
- Added functions
- Added events
- Added errors
- Removed errors (callers don't depend on these)

## ABI Formats Supported

- Raw ABI array: `[{...}]`
- Hardhat/Forge artifacts: `{"abi": [...], "bytecode": "..."}`
- Truffle artifacts: `{"abi": [...], "networks": {...}}`

## License

MIT
