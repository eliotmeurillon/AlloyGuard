# AlloyGuard

AlloyGuard gives an AI agent a way to check an Ethereum transaction before asking a wallet to sign it. The agent sends a proposed call over the Model Context Protocol (MCP). A Rust server executes it in an isolated `revm` instance, evaluates the observed effects against a TOML policy, and returns `ALLOW` or `DENY` with an audit receipt. The calling application owns the signing decision.

## Run the offline demo

From the repository root, use a current stable Rust toolchain with Cargo. The first build downloads the locked dependencies. The demo uses a funded sender and mock ERC-20 contracts in memory, so it runs without a wallet or RPC credentials.

```sh
cargo test --locked --test integration_tests
```

Two tests make a useful walkthrough. `integration_allow_nominal_usdc_transfer` transfers 250 mock USDC, decodes the transfer log, and checks for `ALLOW`. `integration_mcp_stdio_end_to_end` starts the actual server, discovers its tools, submits an unlimited approval, checks for `DENY` and the `block_unlimited_approvals` violation, then retrieves the matching receipt by ID. [Walk through the assertions](tests/integration_tests.rs).

## Connect an MCP client

```sh
cargo build --release --locked
```

Configure a local **stdio** server in your MCP client. Set the executable to the absolute path of `target/release/alloyguard` and pass `--policy` followed by the absolute path of `policy.toml`. The checked-in [OpenCode configuration](opencode.json) shows the equivalent environment-variable setup. Replace its two machine-specific paths with your checkout paths. The server exchanges JSON-RPC on stdout and writes diagnostic logs to stderr.

| Tool | What to inspect |
| --- | --- |
| `inspect_policy` | Active limits, allowed contracts, policy hash, and simulation backend |
| `simulate_tx` | Execution status, gas used, internal calls, and decoded ERC-20 transfers and approvals |
| `evaluate_policy` | Decision, violated rules, and the SHA-256 audit receipt |
| `audit_trail` | Recent receipts or the receipt matching an `audit_id` |

To try the denial interactively, call `evaluate_policy` with these tool arguments. The calldata requests an unlimited allowance on the seeded mock USDC contract. The server supplies the funded sender when `from` is omitted.

```json
{
  "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "data": "0x095ea7b30000000000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
}
```

## Design decisions

- **Inspect execution effects.** A call to an allowed proxy can reach a second contract. The simulator captures internal `CALL` and `DELEGATECALL` targets and decodes token logs. The policy engine can deny an unlisted target even when the outer call succeeds. [Simulator](src/simulator.rs) · [Policy evaluator](src/policy.rs)
- **Keep amounts explicit.** The sample policy caps native value at 1 ETH and applies one token limit of 1,000,000,000 raw units. That equals 1,000 tokens at six decimals. Its human-readable value changes with token precision. [Default policy](policy.toml)
- **Choose the state source.** The seeded sandbox makes the demo repeatable. Passing `--rpc-url` or setting `ALLOYGUARD_RPC_URL` enables reads from an HTTP Ethereum RPC endpoint at `latest`. Each simulation gets isolated state, and a changing chain head can change a later result. [Server startup](src/main.rs)
- **Keep the receipt boundary visible.** Each evaluation records a deterministic receipt in process memory. An MCP client that needs history across restarts must persist the returned receipts. [MCP handlers](src/mcp.rs)

Run `cargo test --locked` for the full suite, including simulation isolation, ERC-20 decoding, policy decisions, and the stdio exchange.
