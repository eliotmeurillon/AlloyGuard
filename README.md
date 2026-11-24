# AlloyGuard

**AlloyGuard** is a pre-execution EVM simulation firewall exposed as a **Model Context Protocol (MCP)** server in Rust (`tokio`, `alloy`, `revm`, `rmcp`, `serde_json`).

Before an AI agent signs or broadcasts an Ethereum transaction, AlloyGuard simulates the transaction in an isolated in-memory EVM (`revm` + `CacheDB`), decodes emitted ERC-20 `Transfer` and `Approval` events via `alloy::sol!`, and enforces deterministic security policies loaded from `policy.toml`.

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Host<br/>(OpenCode, Claude, etc.)"]
    MCP["AlloyGuard MCP Server<br/>(rmcp over stdio JSON-RPC)"]
    Sim["EVM Simulator<br/>(revm + cloned CacheDB)"]
    Decoder["ERC-20 Log Decoder<br/>(alloy::sol!)"]
    Policy["PolicyEngine<br/>(policy.toml)"]

    Agent -- "tools/call:<br/>simulate_tx | evaluate_policy | inspect_policy" --> MCP
    MCP --> Sim
    Sim -- "ExecutionResult<br/>(status, gas_used, logs)" --> Decoder
    Decoder -- "SimulationResult<br/>(transfers, approvals)" --> Policy
    Policy -- "ALLOW / DENY + violations" --> MCP
    MCP -- "JSON-RPC Response" --> Agent
```

### Module Layout

- `src/erc20.rs` — `alloy::sol!` ERC-20 ABI & event definitions (`Transfer`, `Approval`), Solidity storage-slot helpers, deterministic sandbox addresses, and minimal real EVM runtime bytecode supporting `transfer`, `approve`, `balanceOf`, and `allowance`.
- `src/simulator.rs` — Pre-seeded `SandboxState` (`revm::database::CacheDB<EmptyDB>`) and `EvmSimulator` that clones state per call (pure, repeatable simulations) and decodes `ExecutionResult` logs.
- `src/policy.rs` — `PolicyConfig` (`policy.toml` parser) and deterministic `PolicyEngine` returning `ALLOW` or `DENY` with structured rule violations.
- `src/mcp.rs` & `src/main.rs` — Official `rmcp` stdio MCP server (`stderr`-only logging to keep `stdout` strictly clean for JSON-RPC framing).

## Pre-Seeded In-Memory Sandbox (Delivery 1)

Delivery 1 requires **no external RPC endpoint**. At startup, AlloyGuard seeds an in-memory `CacheDB` with real ERC-20 bytecode and funded accounts (also inspectable at runtime via `inspect_policy`):

### Contracts

| Symbol | Address | Decimals | Default Whitelisted |
| :--- | :--- | :---: | :---: |
| **USDC** | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | 6 | Yes |
| **WETH** | `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` | 18 | Yes |
| **UNLISTED** | `0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF` | 6 | No *(DENY test target)* |

### Funded Accounts

| Label | Address | ETH Balance | USDC (raw) | WETH (raw) | UNLISTED (raw) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `default_sender` | `0x1111111111111111111111111111111111111111` | `10 ETH` | `10_000_000_000` (10,000 USDC) | `5e18` (5 WETH) | `10_000_000_000` |
| `default_recipient` | `0x2222222222222222222222222222222222222222` | `1 ETH` | `0` | `0` | `0` |

## Security Policy (`policy.toml`)

```toml
allowed_contracts = [
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", # Sandbox Mock USDC
  "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", # Sandbox Mock WETH
]
max_value_wei = "1000000000000000000"      # 1 ETH
max_token_amount = "1000000000"            # 1,000 USDC (raw units)
block_unlimited_approvals = true           # Blocks approve(..., uint256::MAX)
```

Set `ALLOYGUARD_POLICY=/path/to/custom_policy.toml` to override the default `policy.toml` path.

## MCP Tools

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `inspect_policy` | *(none)* | Returns active `policy.toml` rules and pre-seeded sandbox contracts/accounts. |
| `simulate_tx` | `to`, `from?`, `value_wei?`, `data?`, `gas_limit?` | Simulates the transaction in `revm` and returns `status`, `gas_used`, `revert_reason`, `erc20_transfers`, and `erc20_approvals`. |
| `evaluate_policy` | `to`, `from?`, `value_wei?`, `data?`, `gas_limit?` | Simulates the transaction and evaluates `PolicyEngine`, returning `decision` (`ALLOW` or `DENY`), `violations`, and `simulation`. |

## Quickstart

### Build & Run Tests

```bash
cargo build --release
cargo test
```

The Rust test suite covers unit tests for EVM bytecode, `revm` simulation, `PolicyEngine`, and integration tests validating:
1. Nominal `ALLOW` (whitelisted USDC transfer within limits)
2. `DENY` on unauthorized contract (`allowed_contracts`)
3. `DENY` on excessive native ETH or ERC-20 amount (`max_value_wei` / `max_token_amount`)
4. `DENY` on unlimited ERC-20 approval (`uint256::MAX`)
5. End-to-end MCP stdio JSON-RPC handshake and tool invocation

### Connect to OpenCode (`opencode.json`)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "alloyguard": {
      "type": "local",
      "command": [
        "/usr/bin/env",
        "ALLOYGUARD_POLICY=/path/to/AlloyGuard/policy.toml",
        "/path/to/AlloyGuard/target/release/alloyguard"
      ]
    }
  }
}
```
