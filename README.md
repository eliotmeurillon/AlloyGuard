# AlloyGuard

**AlloyGuard** is a pre-execution EVM simulation firewall exposed as a **Model Context Protocol (MCP)** server in Rust (`tokio`, `alloy`, `revm`, `rmcp`, `serde_json`).

Before an AI agent signs or broadcasts an Ethereum transaction, AlloyGuard simulates it inside an isolated `revm` instance (either an offline pre-seeded `CacheDB` sandbox or an optional lazy-loading RPC fork via `AlloyDB`), traces internal `CALL`/`DELEGATECALL` targets with a custom `revm::Inspector`, decodes ERC-20 `Transfer` and `Approval` logs via `alloy::sol!`, enforces deterministic rules from `policy.toml`, and issues a verifiable SHA-256 audit receipt.

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Host<br/>(OpenCode, Claude, etc.)"]
    MCP["AlloyGuard MCP Server<br/>(rmcp over stdio JSON-RPC)"]
    Sim["EVM Simulator + CallTracer<br/>(revm::Inspector + CacheDB / AlloyDB)"]
    Decoder["ERC-20 Log Decoder<br/>(alloy::sol!)"]
    Policy["PolicyEngine + SHA-256 Audit<br/>(policy.toml)"]

    Agent -- "tools/call:<br/>simulate_tx | evaluate_policy | inspect_policy | audit_trail" --> MCP
    MCP --> Sim
    Sim -- "ExecutionResult +<br/>internal CALL/DELEGATECALL trace" --> Decoder
    Decoder -- "SimulationResult<br/>(transfers, approvals, internal_calls)" --> Policy
    Policy -- "ALLOW / DENY + violations +<br/>SHA-256 audit_receipt" --> MCP
    MCP -- "JSON-RPC Response" --> Agent
```

### Module Layout

- `src/erc20.rs` — `alloy::sol!` ERC-20 ABI & event definitions (`Transfer`, `Approval`), Solidity storage-slot helpers, deterministic sandbox addresses, minimal real ERC-20 runtime bytecode, and minimal `CALL`/`DELEGATECALL` proxy forwarder bytecode for deep-inspection testing.
- `src/simulator.rs` — Pre-seeded `SandboxState` (`CacheDB<EmptyDB>`), optional lazy RPC fork mode (`revm::database::AlloyDB` wrapped in an ephemeral in-memory `CacheDB` via `WrapDatabaseAsync`), and `CallTracer` (`revm::Inspector`) recording every internal `CALL` / `DELEGATECALL` target (`bytecode_address`).
- `src/policy.rs` — `PolicyConfig` (`policy.toml` parser + SHA-256 `policy_hash`) and deterministic `PolicyEngine` checking `allowed_contracts`, `inspect_internal_calls`, `max_value_wei`, `max_token_amount`, and `block_unlimited_approvals`, while producing a deterministic SHA-256 `AuditReceipt`.
- `src/mcp.rs` & `src/main.rs` — Official `rmcp` stdio MCP server (`stderr`-only logging) exposing `simulate_tx`, `evaluate_policy`, `inspect_policy`, and `audit_trail`, with `--rpc-url` / `ALLOYGUARD_RPC_URL` and `--policy` / `ALLOYGUARD_POLICY` support.

## Simulation Modes

### 1. Offline Pre-Seeded Sandbox *(Default — No RPC Required)*

At startup (when `--rpc-url` / `ALLOYGUARD_RPC_URL` is not set), AlloyGuard seeds an in-memory `CacheDB` with real ERC-20 bytecode and funded accounts (also inspectable at runtime via `inspect_policy`):

#### Contracts

| Symbol | Address | Decimals | Default Whitelisted |
| :--- | :--- | :---: | :---: |
| **USDC** | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | 6 | Yes |
| **WETH** | `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` | 18 | Yes |
| **UNLISTED** | `0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF` | 6 | No *(DENY test target)* |

#### Funded Accounts

| Label | Address | ETH Balance | USDC (raw) | WETH (raw) | UNLISTED (raw) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `default_sender` | `0x1111111111111111111111111111111111111111` | `10 ETH` | `10_000_000_000` (10,000 USDC) | `5e18` (5 WETH) | `10_000_000_000` |
| `default_recipient` | `0x2222222222222222222222222222222222222222` | `1 ETH` | `0` | `0` | `0` |

### 2. Optional RPC Fork Mode (Base / Arbitrum / Ethereum)

Pass `--rpc-url <URL>` or set `ALLOYGUARD_RPC_URL=<URL>` to lazily load account balances, code, and storage slots from any EVM JSON-RPC endpoint via `revm::database::AlloyDB`, while keeping all writes isolated inside an ephemeral in-memory `CacheDB` per simulation:

```bash
./target/release/alloyguard --rpc-url https://mainnet.base.org --policy policy.toml
# or
ALLOYGUARD_RPC_URL=https://arb1.arbitrum.io/rpc ./target/release/alloyguard
```

## Security Policy (`policy.toml`)

```toml
allowed_contracts = [
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", # Sandbox Mock USDC
  "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", # Sandbox Mock WETH
]
max_value_wei = "1000000000000000000"      # 1 ETH
max_token_amount = "1000000000"            # 1,000 USDC (raw units)
block_unlimited_approvals = true           # Blocks approve(..., uint256::MAX)
inspect_internal_calls = true              # Blocks internal CALL/DELEGATECALL to non-whitelisted contracts
```

## MCP Tools

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `inspect_policy` | *(none)* | Returns active `policy.toml` rules, SHA-256 `policy_hash`, and simulation mode (`in_memory_sandbox` or `rpc_fork`). |
| `simulate_tx` | `to`, `from?`, `value_wei?`, `data?`, `gas_limit?` | Simulates the transaction in `revm` with `CallTracer` and returns `status`, `gas_used`, `revert_reason`, `erc20_transfers`, `erc20_approvals`, and `internal_calls`. |
| `evaluate_policy` | `to`, `from?`, `value_wei?`, `data?`, `gas_limit?` | Simulates, traces internal calls, evaluates `PolicyEngine`, records a deterministic SHA-256 `audit_receipt`, and returns `decision` (`ALLOW` or `DENY`), `violations`, `audit_receipt`, and `simulation`. |
| `audit_trail` | `audit_id?`, `limit?` | Queries recorded SHA-256 audit receipts binding each simulated transaction, the active `policy.toml` hash, and the `ALLOW`/`DENY` verdict. |

## Quickstart

### Build & Run Tests

```bash
cargo build --release
cargo test
```

The offline Rust test suite validates:
1. Nominal `ALLOW` (whitelisted USDC transfer within limits) + deterministic SHA-256 `audit_id`
2. `DENY` on unauthorized contract (`allowed_contracts`)
3. `DENY` on excessive native ETH or ERC-20 amount (`max_value_wei` / `max_token_amount`)
4. `DENY` on unlimited ERC-20 approval (`uint256::MAX`)
5. `DENY` on a whitelisted proxy contract making an internal `CALL` or `DELEGATECALL` to an unauthorized contract (`internal_call_not_allowed`)
6. End-to-end MCP stdio JSON-RPC handshake (`initialize`, `tools/list`, `inspect_policy`, `evaluate_policy`, `audit_trail`)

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
