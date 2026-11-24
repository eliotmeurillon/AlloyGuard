use alloy::primitives::{Bytes, U256};
use alloy::sol_types::SolCall;
use alloyguard::erc20::{
    balance_slot, proxy_forwarder_runtime_bytecode, IERC20, DEFAULT_RECIPIENT, DEFAULT_SENDER,
    PROXY_ADDRESS, UNLISTED_TOKEN_ADDRESS, USDC_ADDRESS,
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

fn proxy_policy(inspect_internal_calls: bool) -> PolicyEngine {
    let cfg = PolicyConfig::from_toml_str(&format!(
        r#"
        allowed_contracts = [
            "{USDC_ADDRESS:?}",
            "{PROXY_ADDRESS:?}",
        ]
        max_value_wei = "1000000000000000000"
        max_token_amount = "1000000000"
        block_unlimited_approvals = true
        inspect_internal_calls = {inspect_internal_calls}
        "#
    ))
    .expect("valid proxy policy TOML");
    PolicyEngine::new(cfg)
}

#[test]
fn integration_allow_nominal_usdc_transfer() {
    let simulator = EvmSimulator::new(SandboxState::default_seeded());
    let engine = load_repo_policy();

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
    assert!(
        eval.violations.is_empty(),
        "expected no violations: {:?}",
        eval.violations
    );
    assert_eq!(eval.audit_receipt.audit_id.len(), 64);
    assert_eq!(eval.audit_receipt.policy_hash, engine.policy_hash());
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

#[test]
fn integration_deny_whitelisted_proxy_calling_unlisted_contract() {
    // Offline test: PROXY_ADDRESS is whitelisted in allowed_contracts, but internally executes
    // a CALL to UNLISTED_TOKEN_ADDRESS. Deep inspection must detect the sub-call and DENY.
    let mut sandbox = SandboxState::default_seeded();
    sandbox.deploy_contract(
        PROXY_ADDRESS,
        proxy_forwarder_runtime_bytecode(UNLISTED_TOKEN_ADDRESS, false),
    );
    sandbox.set_storage(
        UNLISTED_TOKEN_ADDRESS,
        balance_slot(PROXY_ADDRESS),
        U256::from(1_000_000u64),
    );

    let simulator = EvmSimulator::new(sandbox);
    let engine = proxy_policy(true);

    let calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: U256::from(100_000u64),
    }
    .abi_encode();

    let tx = TxRequest {
        from: DEFAULT_SENDER,
        to: PROXY_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim = simulator.simulate(&tx).expect("proxy simulation succeeds");
    assert_eq!(sim.status, ExecutionStatus::Success);
    assert_eq!(sim.internal_calls.len(), 1);
    assert_eq!(sim.internal_calls[0].caller, PROXY_ADDRESS);
    assert_eq!(sim.internal_calls[0].target, UNLISTED_TOKEN_ADDRESS);
    assert_eq!(sim.internal_calls[0].call_type, "CALL");

    let eval = engine.evaluate(&tx, &sim);
    assert_eq!(eval.decision, PolicyDecision::Deny);
    assert!(
        eval.violations
            .iter()
            .any(|v| v.rule == "internal_call_not_allowed"),
        "expected internal_call_not_allowed violation, got {:?}",
        eval.violations
    );
}

#[test]
fn integration_deny_whitelisted_proxy_delegatecall_to_unlisted_contract() {
    // Offline test: PROXY_ADDRESS is whitelisted, and uses DELEGATECALL into UNLISTED_TOKEN_ADDRESS.
    // Because logs under DELEGATECALL emit from PROXY_ADDRESS (which IS whitelisted), ONLY the
    // revm::Inspector deep call tracer can catch the unauthorized implementation target!
    let mut sandbox = SandboxState::default_seeded();
    sandbox.deploy_contract(
        PROXY_ADDRESS,
        proxy_forwarder_runtime_bytecode(UNLISTED_TOKEN_ADDRESS, true),
    );
    sandbox.set_storage(
        PROXY_ADDRESS,
        balance_slot(DEFAULT_SENDER),
        U256::from(1_000_000u64),
    );

    let simulator = EvmSimulator::new(sandbox);
    let calldata = IERC20::transferCall {
        to: DEFAULT_RECIPIENT,
        value: U256::from(100_000u64),
    }
    .abi_encode();

    let tx = TxRequest {
        from: DEFAULT_SENDER,
        to: PROXY_ADDRESS,
        value_wei: U256::ZERO,
        data: Bytes::from(calldata),
        gas_limit: DEFAULT_GAS_LIMIT,
    };

    let sim = simulator
        .simulate(&tx)
        .expect("delegatecall proxy simulation succeeds");
    assert_eq!(sim.status, ExecutionStatus::Success);
    assert_eq!(sim.internal_calls.len(), 1);
    assert_eq!(sim.internal_calls[0].target, UNLISTED_TOKEN_ADDRESS);
    assert_eq!(sim.internal_calls[0].call_type, "DELEGATECALL");

    // With inspect_internal_calls = true -> DENIED!
    let strict_engine = proxy_policy(true);
    let strict_eval = strict_engine.evaluate(&tx, &sim);
    assert_eq!(strict_eval.decision, PolicyDecision::Deny);
    assert!(strict_eval
        .violations
        .iter()
        .any(|v| v.rule == "internal_call_not_allowed"));

    // With inspect_internal_calls = false -> ALLOWED (proves the toggle controls deep inspection)
    let permissive_engine = proxy_policy(false);
    let permissive_eval = permissive_engine.evaluate(&tx, &sim);
    assert_eq!(permissive_eval.decision, PolicyDecision::Allow);

    // Audit IDs must differ when policy & verdict differ
    assert_ne!(
        strict_eval.audit_receipt.audit_id,
        permissive_eval.audit_receipt.audit_id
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

    async fn read_msg(
        reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    ) -> Value {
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

    // 2. List tools (must include audit_trail)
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
    assert!(tool_names.contains(&"audit_trail"));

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
    assert_eq!(inspect_json["policy"]["inspect_internal_calls"], true);
    assert_eq!(
        inspect_json["policy"]["policy_hash"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        inspect_json["simulation_mode"]["mode"],
        "in_memory_sandbox"
    );

    // 4. Call evaluate_policy with unlimited approval -> DENY + SHA-256 audit receipt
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
    assert_eq!(
        eval_json["violations"][0]["rule"],
        "block_unlimited_approvals"
    );
    let audit_id = eval_json["audit_receipt"]["audit_id"]
        .as_str()
        .expect("audit_id present");
    assert_eq!(audit_id.len(), 64);

    // 5. Query audit_trail by audit_id and verify receipt matches
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "audit_trail",
                "arguments": {
                    "audit_id": audit_id
                }
            }
        }),
    )
    .await;
    let audit_resp = read_msg(&mut reader).await;
    let audit_text = audit_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("audit_trail text");
    let audit_json: Value = serde_json::from_str(audit_text).unwrap();
    assert_eq!(audit_json["total_recorded"], 1);
    assert_eq!(audit_json["receipts"][0]["audit_id"], audit_id);
    assert_eq!(audit_json["receipts"][0]["decision"], "DENY");

    drop(stdin);
    let _ = child.wait().await;
}
