use alloy::primitives::{Bytes, U256};
use alloy::sol_types::SolCall;
use alloyguard::erc20::{
    IERC20, DEFAULT_RECIPIENT, DEFAULT_SENDER, UNLISTED_TOKEN_ADDRESS, USDC_ADDRESS,
};
use alloyguard::policy::{PolicyConfig, PolicyDecision, PolicyEngine};
use alloyguard::simulator::{
    EvmSimulator, ExecutionStatus, SandboxState, TxRequest, DEFAULT_GAS_LIMIT,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn load_repo_policy() -> PolicyEngine {
    let policy_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy.toml");
    let config = PolicyConfig::from_file(&policy_path).expect("policy.toml should load");
    PolicyEngine::new(config)
}

#[test]
fn integration_allow_nominal_usdc_transfer() {
    let simulator = EvmSimulator::new(SandboxState::default_seeded());
    let engine = load_repo_policy();

    // 250 USDC (6 decimals) — well within max_token_amount (1,000 USDC)
    let amount = U256::from(250_000_000u64);
    let calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: amount,
    }
    .abi_encode();

    let tx = TxRequest {
        from: DEFAULT_SENDER,
        to: USDC_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim = simulator.simulate(&tx).expect("simulation succeeds");
    assert_eq!(sim.status, ExecutionStatus::Success);
    assert_eq!(sim.erc20_transfers.len(), 1);
    assert_eq!(sim.erc20_transfers[0].amount, amount);

    let eval = engine.evaluate(&tx, &sim);
    assert_eq!(eval.decision, PolicyDecision::Allow);
    assert!(eval.violations.is_empty(), "expected no violations: {:?}", eval.violations);
}

#[test]
fn integration_deny_unauthorized_contract() {
    let simulator = EvmSimulator::new(SandboxState::default_seeded());
    let engine = load_repo_policy();

    let calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: U256::from(100_000_000u64),
    }
    .abi_encode();

    let tx = TxRequest {
        from: DEFAULT_SENDER,
        to: UNLISTED_TOKEN_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim = simulator.simulate(&tx).expect("simulation succeeds");
    assert_eq!(sim.status, ExecutionStatus::Success);

    let eval = engine.evaluate(&tx, &sim);
    assert_eq!(eval.decision, PolicyDecision::Deny);
    assert!(
        eval.violations.iter().any(|v| v.rule == "allowed_contracts"),
        "expected allowed_contracts violation, got {:?}",
        eval.violations
    );
}

#[test]
fn integration_deny_amount_exceeds_max_limits() {
    let simulator = EvmSimulator::new(SandboxState::default_seeded());
    let engine = load_repo_policy();

    // Case A: ERC-20 transfer exceeds max_token_amount (2,000 USDC > 1,000 USDC)
    let over_token_calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: U256::from(2_000_000_000u64),
    }
    .abi_encode();

    let tx_token = TxRequest {
        from: DEFAULT_SENDER,
        to: USDC_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(over_token_calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim_token = simulator.simulate(&tx_token).expect("simulation succeeds");
    let eval_token = engine.evaluate(&tx_token, &sim_token);
    assert_eq!(eval_token.decision, PolicyDecision::Deny);
    assert!(
        eval_token
            .violations
            .iter()
            .any(|v| v.rule == "max_token_amount"),
        "expected max_token_amount violation, got {:?}",
        eval_token.violations
    );

    // Case B: Native ETH value exceeds max_value_wei (2 ETH > 1 ETH)
    let ok_calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: U256::from(10_000_000u64),
    }
    .abi_encode();

    let tx_eth = TxRequest {
        from: DEFAULT_SENDER,
        to: USDC_ADDRESS,
        value_wei: U256::from(2_000_000_000_000_000_000u128),
        data: Bytes::from(ok_calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim_eth = simulator.simulate(&tx_eth).expect("simulation succeeds");
    let eval_eth = engine.evaluate(&tx_eth, &sim_eth);
    assert_eq!(eval_eth.decision, PolicyDecision::Deny);
    assert!(
        eval_eth.violations.iter().any(|v| v.rule == "max_value_wei"),
        "expected max_value_wei violation, got {:?}",
        eval_eth.violations
    );
}

#[test]
fn integration_deny_unlimited_erc20_approval() {
    let simulator = EvmSimulator::new(SandboxState::default_seeded());
    let engine = load_repo_policy();

    let calldata = IERC20::approveCall {
        spender: DEFAULT_RECIPIENT,
        value: U256::MAX,
    }
    .abi_encode();

    let tx = TxRequest {
        from: DEFAULT_SENDER,
        to: USDC_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim = simulator.simulate(&tx).expect("simulation succeeds");
    assert_eq!(sim.status, ExecutionStatus::Success);
    assert_eq!(sim.erc20_approvals.len(), 1);
    assert_eq!(sim.erc20_approvals[0].amount, U256::MAX);

    let eval = engine.evaluate(&tx, &sim);
    assert_eq!(eval.decision, PolicyDecision::Deny);
    assert!(
        eval.violations
            .iter()
            .any(|v| v.rule == "block_unlimited_approvals"),
        "expected block_unlimited_approvals violation, got {:?}",
        eval.violations
    );
}

#[tokio::test]
async fn integration_mcp_stdio_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_alloyguard");
    let policy_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy.toml");

    let mut child = Command::new(bin)
        .env("ALLOYGUARD_POLICY", &policy_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn alloyguard MCP server");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout).lines();

    async fn send_msg(stdin: &mut tokio::process::ChildStdin, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn read_msg(reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>) -> Value {
        let line = reader
            .next_line()
            .await
            .expect("read error")
            .expect("unexpected EOF from MCP server");
        serde_json::from_str(&line).expect("server stdout must be valid JSON-RPC")
    }

    // 1. Initialize handshake
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "integration-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let init_resp = read_msg(&mut reader).await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "alloyguard");

    // Send initialized notification
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;

    // 2. List tools
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    let list_resp = read_msg(&mut reader).await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(tool_names.contains(&"simulate_tx"));
    assert!(tool_names.contains(&"evaluate_policy"));
    assert!(tool_names.contains(&"inspect_policy"));

    // 3. Call inspect_policy
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "inspect_policy",
                "arguments": {}
            }
        }),
    )
    .await;
    let inspect_resp = read_msg(&mut reader).await;
    let inspect_text = inspect_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("inspect_policy text");
    let inspect_json: Value = serde_json::from_str(inspect_text).unwrap();
    assert_eq!(inspect_json["policy"]["block_unlimited_approvals"], true);
    assert_eq!(inspect_json["sandbox"]["tokens"].as_array().unwrap().len(), 3);

    // 4. Call evaluate_policy with unlimited approval -> DENY
    let unlimited_approve = format!(
        "0x{}",
        alloy::hex::encode(
            IERC20::approveCall {
                spender: DEFAULT_RECIPIENT,
                value: U256::MAX,
            }
            .abi_encode()
        )
    );
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "evaluate_policy",
                "arguments": {
                    "from": format!("{DEFAULT_SENDER:?}"),
                    "to": format!("{USDC_ADDRESS:?}"),
                    "value_wei": "0",
                    "data": unlimited_approve
                }
            }
        }),
    )
    .await;
    let eval_resp = read_msg(&mut reader).await;
    let eval_text = eval_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("evaluate_policy text");
    let eval_json: Value = serde_json::from_str(eval_text).unwrap();
    assert_eq!(eval_json["decision"], "DENY");
    assert_eq!(eval_json["violations"][0]["rule"], "block_unlimited_approvals");

    drop(stdin);
    let _ = child.wait().await;
}
