# AlloyGuard — Delivery 1 Design Spec

**Date:** 2026-11-24  
**Workspace:** `/Users/eliot/Developer/AlloyProject/AlloyGuard`

## 1. Intent & Why

AlloyGuard is a Rust **Model Context Protocol (MCP)** server acting as a pre-execution EVM simulation firewall for AI agents. Before an agent signs or broadcasts an on-chain transaction, AlloyGuard simulates it inside an in-memory EVM (`revm`), extracts execution effects (status, gas used, ERC-20 `Transfer` and `Approval` events), and evaluates deterministic security rules from `policy.toml` to return `ALLOW` or `DENY` with structured reasons.

## 2. Goals, Non-Goals & Anti-Goals

### Goals (Delivery 1)
- **Zero external RPC dependency** for all unit, integration, and live MCP tests.
- **Pre-seeded in-memory EVM sandbox (`CacheDB`)** at startup containing:
  - 2 real ERC-20 contracts (mock **USDC** with 6 decimals, mock **WETH** with 18 decimals) backed by real EVM runtime bytecode emitting standard `Transfer` and `Approval` logs, plus `balanceOf` and `allowance` reads.
  - Pre-funded test accounts (ETH + USDC + WETH balances).
  - Sandbox addresses and initial balances exposed via `inspect_policy` and documented in `README.md`.
- **Simulation engine (`revm`)** executing transactions against a cloned `CacheDB` (pure, side-effect-free per simulation) and extracting:
  - Execution status (`success`, `revert`, `halt`) + optional revert data / halt reason
  - `gas_used`
  - Decoded ERC-20 `Transfer` and `Approval` events via `alloy::sol!` on `ExecutionResult` logs.
- **Deterministic `PolicyEngine`** loaded from `policy.toml` checking:
  1. `allowed_contracts`: target `to` address (and any ERC-20 token emitting logs) must be whitelisted.
  2. `max_value_wei` / `max_token_amount`: native ETH `value` must not exceed `max_value_wei`, and ERC-20 transfer/approval amounts must not exceed `max_token_amount`.
  3. `block_unlimited_approvals`: blocks ERC-20 `Approval` with `value == U256::MAX`.
- **MCP server over `stdio`** using official `rmcp` SDK exposing:
  - `simulate_tx`
  - `evaluate_policy`
  - `inspect_policy`
- **Rust integration test suite** validating nominal `ALLOW` and all 3 `DENY` cases (unauthorized contract, value/token limit exceeded, unlimited ERC-20 approval), plus live end-to-end verification with `opencode` (`deepseek 4.1 fast gcp`).
- **Clear English `README.md`** with architecture diagram, sandbox reference, MCP tool docs, and `opencode` / Claude configuration.

### Non-Goals (Delivery 1)
- Live mainnet/testnet RPC forking (`AlloyDB` / HTTP RPC).
- Transaction signing, broadcasting, or key management.
- Custom `revm::Inspector` opcode tracing for internal reverted subcalls.
- Multi-token per-symbol decimals/USD price oracle policies.

### Anti-Goals
- Never write logs or debug output to `stdout` (corrupts MCP stdio JSON-RPC framing). All logs go to `stderr`.
- Never mutate shared sandbox state across `simulate_tx` / `evaluate_policy` calls (simulations must be deterministic and repeatable).

## 3. Approaches Considered

- **Approach A (Selected):** Official `rmcp` SDK (`server`, `macros`, `transport-io`) + `schemars` + modular library/binary split (`erc20`, `simulator`, `policy`, `mcp` in `src/lib.rs`, thin `src/main.rs`). Log decoding via `alloy::sol!` on `ExecutionResult`.
  - *Trade-off:* Adds `rmcp` and `schemars` dependencies, but ensures strict MCP protocol compliance with `opencode` and other MCP hosts.
- **Approach B (Rejected):** Hand-rolled JSON-RPC 2.0 loop over `tokio::io::stdin/stdout`.
  - *Trade-off:* Fewer crates, but brittle against MCP protocol lifecycle/schema negotiation.

## 4. Architecture & Module Boundaries

```
src/
├── main.rs        # CLI/env config (ALLOYGUARD_POLICY), stderr tracing, rmcp stdio serve
├── lib.rs         # Public module exports
├── erc20.rs       # alloy::sol! ERC-20 ABI/events, minimal real EVM bytecode, sandbox seed constants
├── simulator.rs   # SandboxState (CacheDB), TxRequest, SimulationResult, Erc20Transfer, Erc20Approval
├── policy.rs      # PolicyConfig (policy.toml), PolicyEngine, PolicyDecision (ALLOW/DENY + violations)
└── mcp.rs         # AlloyGuardServer (#[tool_router(server_handler)]) exposing simulate_tx, evaluate_policy, inspect_policy
```

### Sandbox Pre-Seeded Accounts (Deterministic)
- **Agent / Sender (`DEFAULT_SENDER`)**: `0x1111111111111111111111111111111111111111` — 10 ETH, 10,000 USDC (`10_000_000_000`), 5 WETH (`5 * 10^18`)
- **Recipient (`DEFAULT_RECIPIENT`)**: `0x2222222222222222222222222222222222222222` — 1 ETH, 0 USDC, 0 WETH
- **Mock USDC (`USDC_ADDRESS`)**: `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (6 decimals)
- **Mock WETH (`WETH_ADDRESS`)**: `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` (18 decimals)
- **Unlisted Contract (`UNLISTED_TOKEN_ADDRESS`)**: `0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF` (deployed mock ERC-20 NOT in `allowed_contracts` for testing DENY)

### Policy Configuration (`policy.toml`)
```toml
allowed_contracts = [
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", # Mock USDC
  "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", # Mock WETH
]
max_value_wei = "1000000000000000000"      # 1 ETH
max_token_amount = "1000000000"            # 1,000 USDC (6 decimals) in raw units
block_unlimited_approvals = true
```

### MCP Tools
1. **`simulate_tx`**: Accepts `{ from, to, value_wei?, data?, gas_limit? }`. Runs `revm` on a fresh clone of the sandbox `CacheDB`. Returns JSON with `status`, `gas_used`, `revert_reason`, `erc20_transfers`, `erc20_approvals`.
2. **`evaluate_policy`**: Accepts the same transaction fields. Runs `simulate_tx` and evaluates `PolicyEngine`. Returns `{ decision: "ALLOW" | "DENY", violations: [...], simulation: {...} }`.
3. **`inspect_policy`**: No required params. Returns active `policy.toml` rules + pre-seeded sandbox metadata (USDC/WETH addresses, decimals, test accounts, initial balances).
