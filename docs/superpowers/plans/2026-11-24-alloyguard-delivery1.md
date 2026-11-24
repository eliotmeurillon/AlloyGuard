# AlloyGuard Delivery 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build AlloyGuard Delivery 1 — a Rust MCP stdio server using `revm`, `alloy`, and `rmcp` that simulates EVM transactions against a pre-seeded in-memory `CacheDB` sandbox and enforces deterministic `policy.toml` firewall rules.

**Architecture:** Modular Rust crate (`src/lib.rs`) split into `erc20`, `simulator`, `policy`, and `mcp`, with a thin `src/main.rs` stdio entrypoint. Simulations clone the pre-seeded `CacheDB` (USDC + WETH mock ERC-20s + funded test accounts), decode `Transfer`/`Approval` logs via `alloy::sol!`, and evaluate `PolicyEngine` rules.

**Tech Stack:** Rust 1.95+, `tokio`, `revm`, `alloy` (`alloy-primitives`, `alloy-sol-types`), `rmcp` (`server`, `macros`, `transport-io`), `schemars`, `serde`, `serde_json`, `toml`, `thiserror`, `tracing`, `tracing-subscriber`.

**Spec:** `docs/superpowers/specs/2026-11-24-alloyguard-design.md`

## Global Constraints
- Zero external RPC dependency for all tests and default runtime.
- Strict `stdout` isolation: all logs go to `stderr` (`tracing_subscriber::fmt().with_writer(std::io::stderr)`).
- Simulations must never mutate shared sandbox state across calls.
- All numeric uint256 inputs/outputs in JSON/TOML use decimal strings (or `0x`-hex strings) to avoid JSON float precision loss.

## Review Focus
- Invalid hex address or calldata in MCP tool input -> return structured error, never panic.
- Reverted EVM transaction (e.g., ERC-20 transfer exceeding balance) -> `simulate_tx` reports `status: "revert"` with gas used; `evaluate_policy` returns `DENY` with `SimulationReverted` violation.
- Case-insensitive Ethereum address comparison in `allowed_contracts` (parsed as `alloy::primitives::Address`).
- Unlimited approval detection must catch `U256::MAX` even if `max_token_amount` is large or disabled, AND report a dedicated `UnlimitedApproval` violation.
- Calling `simulate_tx` twice with the same transfer produces identical results (no state leakage in `CacheDB`).

---

### Task 1: Project Scaffold, `policy.toml`, and `erc20` Module
**Files:**
- Create: `Cargo.toml`, `policy.toml`, `src/lib.rs`, `src/erc20.rs`

**Interfaces:**
- Produces:
  - `erc20::IERC20` (`sol!` macro with `transfer`, `approve`, `balanceOf`, `allowance`, `Transfer`, `Approval`)
  - `erc20::erc20_runtime_bytecode() -> alloy::primitives::Bytes`
  - `erc20::balance_slot(owner: Address) -> U256`
  - `erc20::allowance_slot(owner: Address, spender: Address) -> U256`
  - `erc20::DEFAULT_SENDER`, `DEFAULT_RECIPIENT`, `USDC_ADDRESS`, `WETH_ADDRESS`, `UNLISTED_TOKEN_ADDRESS`

- [ ] **Step 1:** Initialize `Cargo.toml` with `tokio`, `revm`, `alloy`, `rmcp`, `schemars`, `serde`, `serde_json`, `toml`, `thiserror`, `tracing`, `tracing-subscriber` and default `policy.toml`.
- [ ] **Step 2:** Implement `src/erc20.rs` with `alloy::sol!` definitions, storage slot helpers, deterministic sandbox constants, and minimal real EVM bytecode supporting `transfer`, `approve`, `balanceOf`, `allowance` with `LOG3` event emission and balance-check `REVERT`.
- [ ] **Step 3:** Add unit tests in `src/erc20.rs` verifying ABI encoding, event topic hashes, and bytecode non-emptiness; run `cargo test erc20`.

### Task 2: In-Memory EVM Simulator (`src/simulator.rs`)
**Files:**
- Create: `src/simulator.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `erc20::*`
- Produces:
  - `SandboxState::default_seeded() -> Self`
  - `SandboxState::metadata() -> SandboxMetadata`
  - `TxRequest { from, to, value_wei, data, gas_limit }`
  - `ExecutionStatus` (`Success`, `Revert`, `Halt`)
  - `Erc20Transfer { token, from, to, amount }`
  - `Erc20Approval { token, owner, spender, amount }`
  - `SimulationResult { status, gas_used, revert_reason, erc20_transfers, erc20_approvals }`
  - `EvmSimulator::new(sandbox: SandboxState) -> Self`
  - `EvmSimulator::simulate(&self, tx: &TxRequest) -> Result<SimulationResult, SimulatorError>`

- [ ] **Step 1:** Implement `SandboxState::default_seeded()` populating `revm::database::CacheDB<EmptyDB>` with USDC, WETH, UNLISTED_TOKEN bytecode and pre-funded ETH + ERC-20 storage slots.
- [ ] **Step 2:** Implement `EvmSimulator::simulate()` cloning `CacheDB`, executing `Context::mainnet().with_db(db).build_mainnet().transact(tx_env)`, and decoding `Transfer`/`Approval` logs with `IERC20::Transfer::decode_log_data` / `IERC20::Approval::decode_log_data`.
- [ ] **Step 3:** Add unit tests covering successful USDC `transfer`, `approve`, insufficient-balance `revert`, and state isolation across repeated simulations; run `cargo test simulator`.

### Task 3: Deterministic `PolicyEngine` (`src/policy.rs`)
**Files:**
- Create: `src/policy.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `simulator::{TxRequest, SimulationResult, ExecutionStatus}`
- Produces:
  - `PolicyConfig::from_toml_str(&str) -> Result<Self, PolicyError>`
  - `PolicyConfig::from_file(impl AsRef<Path>) -> Result<Self, PolicyError>`
  - `PolicyDecision` (`Allow`, `Deny`)
  - `PolicyViolation { rule: String, message: String }`
  - `PolicyEvaluation { decision, violations, simulation }`
  - `PolicyEngine::new(config: PolicyConfig) -> Self`
  - `PolicyEngine::evaluate(&self, tx: &TxRequest, sim: &SimulationResult) -> PolicyEvaluation`

- [ ] **Step 1:** Implement `PolicyConfig` TOML parsing (addresses parsed via `Address`, limits via `U256`).
- [ ] **Step 2:** Implement `PolicyEngine::evaluate()` checking: (1) simulation reverted/halted, (2) `allowed_contracts` on `tx.to` and emitted ERC-20 token addresses, (3) `max_value_wei` on `tx.value_wei` and `max_token_amount` on ERC-20 transfers & non-unlimited approvals, (4) `block_unlimited_approvals` on `approval.amount == U256::MAX`.
- [ ] **Step 3:** Add unit tests for `PolicyConfig` parsing and all rules; run `cargo test policy`.

### Task 4: MCP Stdio Server (`src/mcp.rs` & `src/main.rs`)
**Files:**
- Create: `src/mcp.rs`, `src/main.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `simulator::EvmSimulator`, `policy::PolicyEngine`
- Produces:
  - `AlloyGuardServer` implementing `rmcp::ServerHandler` via `#[tool_router(server_handler)]`
  - Tools: `simulate_tx`, `evaluate_policy`, `inspect_policy`
  - Binary `alloyguard` reading `ALLOYGUARD_POLICY` (default `policy.toml`) and serving over `rmcp::transport::stdio()`.

- [ ] **Step 1:** Implement `AlloyGuardServer` with typed `#[derive(Deserialize, JsonSchema)]` params and structured JSON responses for `simulate_tx`, `evaluate_policy`, `inspect_policy`.
- [ ] **Step 2:** Implement `src/main.rs` with `stderr`-only tracing and `server.serve(stdio()).await?.waiting().await?`.
- [ ] **Step 3:** Verify `cargo build` succeeds with zero warnings.

### Task 5: Integration Tests & `README.md`
**Files:**
- Create: `tests/integration_tests.rs`, `README.md`, `opencode.json`

- [ ] **Step 1:** Write `tests/integration_tests.rs` validating:
  1. Nominal `ALLOW` (whitelisted USDC transfer within `max_token_amount` and `max_value_wei`)
  2. `DENY` — contract not in `allowed_contracts` (`UNLISTED_TOKEN_ADDRESS`)
  3. `DENY` — amount exceeds `max_value_wei` and `max_token_amount`
  4. `DENY` — unlimited ERC-20 approval (`approve(spender, U256::MAX)`)
  5. End-to-end MCP stdio JSON-RPC handshake test (`initialize` -> `tools/list` -> `tools/call` for `inspect_policy`, `simulate_tx`, `evaluate_policy`).
- [ ] **Step 2:** Write a clear English `README.md` with Mermaid architecture diagram, sandbox reference table, `policy.toml` guide, MCP tool schemas, and `opencode` / Claude setup.
- [ ] **Step 3:** Run `cargo test` and verify all unit & integration tests pass.

### Task 6: Live End-to-End Verification with `opencode` (`deepseek 4.1 fast gcp`)
- [ ] **Step 1:** Build release binary `cargo build --release` and configure `opencode.json` pointing to `./target/release/alloyguard`.
- [ ] **Step 2:** Check available `deepseek` model ID in `opencode` and run non-interactive `opencode run` prompts exercising `inspect_policy`, `simulate_tx`, and `evaluate_policy` (both ALLOW and DENY cases).
