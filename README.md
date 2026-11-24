# AlloyWatch

**Low-latency Rust EVM indexer & real-time DeFi telemetry engine with deterministic reorg handling and an IBM Carbon observability console.**

AlloyWatch ingests live EVM block and event streams over WebSocket, maintains a bounded 12-block ring buffer to deterministically roll back chain reorganizations, decodes ERC-20 and Uniswap v3/v4 transactions on the fly, and broadcasts verified state transitions and reversible DeFi signals to NATS JetStream and a high-density IBM Carbon console (`g100`).

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources["1. Block & Log Sources (BlockSource Trait)"]
        RPC["EVM RPC Node<br/>(Alchemy / PublicNode WSS)<br/>newHeads + eth_getLogs"]
        SIM["SimulatedReorgSource /<br/>mock_rpc (E2E Harness)"]
    end

    subgraph Core["2. AlloyWatch Rust Indexer (Tokio + Axum)"]
        DEC["Zero-Alloc ABI Decoder<br/>(alloy-sol-types)<br/>ERC-20 · Uniswap v3/v4"]
        JRN["Deterministic Reorg Engine<br/>12-Block Ring Buffer<br/>Apply / Revert Transitions"]
        SIG["Reversible DeFi Signals<br/>Price Impact · Liquidity · Arb<br/>(Undo Log Rollback)"]
        DB[("SQLite Checkpoint<br/>(ALLOYWATCH_STATE_DIR)")]
        API["Axum HTTP & WS Server<br/>/snapshot · /decoded · /ws/v1"]

        DEC --> JRN
        JRN <--> SIG
        JRN <--> DB
        JRN --> API
    end

    subgraph Delivery["3. Hybrid Streaming & Observability"]
        NATS["NATS JetStream<br/>Stream: ALLOYWATCH<br/>blocks · events.v1 · signals.v1"]
        CONS["IBM Carbon Console (g100)<br/>React + Strict TypeScript<br/>(256-Transition Bounded View)"]
        EXT["Downstream Consumers<br/>(Trading Bots / AlloyGuard)"]

        JRN --> NATS
        NATS --> EXT
        API <--> CONS
    end

    RPC --> DEC
    SIM --> DEC
```

### Core Components

| Layer | Implementation | Verification |
| :--- | :--- | :--- |
| **Async Ingestion & Decoding** | Swappable `BlockSource` trait (`SimulatedReorgSource` & `AlloyWsSource`), `blockHash`-filtered logs, ERC-20 + Uniswap v3/v4 ABI decoding (`alloy-sol-types`), per-block `decode_us` telemetry | `tests/ingestion.rs`, `tests/decode.rs`, `tests/metrics.rs` |
| **Deterministic Reorg Engine** | 12-block canonical ring buffer, parent/height validation, reverse-order orphan rollback (`apply` / `revert` compensating transitions), durable SQLite checkpoint (`ALLOYWATCH_STATE_DIR`), fail-stop protection on deep forks (>12 blocks) | `tests/journal.rs`, `tests/e2e/acceptance.sh` |
| **Reversible DeFi Signals** | Real-time detection of `LiquidityChange`, `PriceImpact` (bps), and cross-pool `ArbitrageSpread` with an undo-log rollback mechanism during chain reorganizations | `tests/signals.rs` |
| **Hybrid Delivery & Console** | NATS JetStream (`ALLOYWATCH` stream: `alloywatch.blocks`, `alloywatch.events.v1`, `alloywatch.signals.v1`), bounded `/snapshot` & `/ws/v1` (256 transitions), strict TypeScript React + IBM Carbon (`g100`) console | `tests/broker.rs`, `tests/e2e/load_recovery.sh`, `console/tests/*` |

---

## Benchmarks & Qualification

Measured in `--release` profile on the versioned load corpus (`tests/fixtures/evm/load_corpus.json`: 35 blocks, 280 events, 318 cumulative transitions across 3 accelerating waves) on Apple M4 (10-core, 24 GB RAM) — full details in [`docs/superpowers/reports/2026-11-24-qualification-report.md`](docs/superpowers/reports/2026-11-24-qualification-report.md):

| Metric | Measured Result |
| :--- | :--- |
| **Block Decode Latency (`p50` / `p95` / `p99`)** | **`13 µs`** / **`31 µs`** / **`36 µs`** |
| **Sustained Event Throughput** | **`230.1 events/s`** (318 transitions in `1,217 ms`) |
| **Indexer Memory Footprint (RSS)** | **`17.9 MB`** |
| **JetStream Consumer Lag (Final / Peak)** | **`0 / 0 messages`** (`seq 318/318`) |
| **Bounded State Windows** | `12` canonical blocks · `256` journal transitions · `50` DOM rows |

---

## Quickstart

### Prerequisites

- **Rust** (Cargo, Edition 2024)
- **.NET 10 SDK** & **.NET Aspire CLI** (`aspire`)
- **Node.js 22.12+** & `npm`
- **Docker** (or compatible container runtime for NATS JetStream)

### 1. Local Simulation Mode (Default)

Runs the deterministic fork scenario (`A100 → A101 → A102`, reorg rollback `A102, A101`, canonical convergence `A100 → B101 → B102`) across NATS JetStream and the IBM Carbon console:

```bash
aspire start
```

Open the **console** HTTP endpoint shown in the Aspire dashboard. Replay the scenario anytime with `aspire resource indexer restart` or stop the stack with `aspire stop`.

### 2. Live EVM RPC Mode (Base Mainnet)

Configure your WebSocket RPC endpoint in Aspire user secrets and point the registry to `config/registry-base.json` (pre-configured with Base Mainnet Uniswap v3 WETH/USDC and USDC/cbBTC pools):

```bash
dotnet user-secrets set "Parameters:evm-ws-url" "wss://[base-mainnet.g.alchemy.com/v2/YOUR_API_KEY](https://base-mainnet.g.alchemy.com/v2/YOUR_API_KEY)"
BLOCK_SOURCE=rpc EVM_CHAIN_ID=8453 EVM_REGISTRY_PATH=config/registry-base.json aspire start
```

### 3. Deep-Fork Recovery (> 12 Blocks)

If an upstream fork exceeds the 12-block canonical window, the indexer halts cleanly (*fail-stop*, `resynchronization required`) without corrupting the last validated SQLite state:

1. Stop the indexer (`aspire resource indexer stop`).
2. Reset or archive `ALLOYWATCH_STATE_DIR` (defaults to `indexer/.alloywatch`).
3. Restart the indexer against a synced RPC node; a fresh `run_id` is issued and connected `/ws/v1` consoles automatically resynchronize via full snapshot.

---

## Verification & Qualification Suite

```bash
# 1. Rust unit & integration tests (engine, ingestion, decoding, journal, signals, metrics)
cargo test --locked --manifest-path indexer/Cargo.toml

# 2. NATS JetStream broker integration test (requires Docker)
cargo test --locked --manifest-path indexer/Cargo.toml --test broker -- --ignored

# 3. Strict TypeScript console: typecheck, unit tests, production build & Playwright UI tests
npm ci --prefix console
npm run typecheck --prefix console
npm test --prefix console
npm run build --prefix console
(cd console && npx playwright test)

# 4. End-to-end acceptance (2 Carbon browsers + JetStream consumer converging across mid-rollback restart)
bash tests/e2e/acceptance.sh

# 5. Load saturation, slow-client snapshot recovery & deep-fork qualification report
bash tests/e2e/load_recovery.sh
```
