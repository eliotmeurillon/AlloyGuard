use crate::erc20::DEFAULT_SENDER;
use crate::policy::{parse_u256, AuditReceipt, PolicyEngine};
use crate::simulator::{EvmSimulator, SimulationModeInfo, TxRequest, DEFAULT_GAS_LIMIT};
use alloy::primitives::{Address, Bytes, U256};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Content, Implementation, ServerCapabilities, ServerInfo};
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TxInputParams {
    /// Sender Ethereum address (0x-prefixed hex). Defaults to the pre-funded sandbox sender if omitted.
    pub from: Option<String>,
    /// Target contract or recipient Ethereum address (0x-prefixed hex).
    pub to: String,
    /// Native ETH value in wei (decimal string or 0x-hex). Defaults to "0".
    pub value_wei: Option<String>,
    /// Transaction calldata as a 0x-prefixed hex string. Defaults to "0x".
    pub data: Option<String>,
    /// Gas limit for EVM simulation. Defaults to 1,000,000.
    pub gas_limit: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AuditTrailParams {
    /// Optional SHA-256 audit_id to filter for a specific receipt.
    pub audit_id: Option<String>,
    /// Maximum number of most recent audit receipts to return. Defaults to 50.
    pub limit: Option<usize>,
}

impl TxInputParams {
    pub fn into_tx_request(self) -> Result<TxRequest, McpError> {
        let from = match self.from {
            Some(ref s) if !s.trim().is_empty() => Address::from_str(s.trim()).map_err(|e| {
                McpError::invalid_params(format!("invalid 'from' address '{s}': {e}"), None)
            })?,
            _ => DEFAULT_SENDER,
        };

        let to = Address::from_str(self.to.trim()).map_err(|e| {
            McpError::invalid_params(format!("invalid 'to' address '{}': {e}", self.to), None)
        })?;

        let value_wei = match self.value_wei {
            Some(ref s) if !s.trim().is_empty() => parse_u256(s).map_err(|e| {
                McpError::invalid_params(format!("invalid 'value_wei' '{s}': {e}"), None)
            })?,
            _ => U256::ZERO,
        };

        let data = match self.data {
            Some(ref s) if !s.trim().is_empty() => {
                let cleaned = s
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| s.trim().strip_prefix("0X"))
                    .unwrap_or(s.trim());
                let raw = alloy::hex::decode(cleaned).map_err(|e| {
                    McpError::invalid_params(format!("invalid hex 'data' '{s}': {e}"), None)
                })?;
                Bytes::from(raw)
            }
            _ => Bytes::new(),
        };

        Ok(TxRequest {
            from,
            to,
            value_wei,
            data,
            gas_limit: self.gas_limit.unwrap_or(DEFAULT_GAS_LIMIT),
        })
    }
}

#[derive(Debug, Serialize)]
struct InspectPolicyResponse<'a> {
    policy: &'a crate::policy::PolicyConfig,
    simulation_mode: SimulationModeInfo,
}

#[derive(Debug, Serialize)]
struct AuditTrailResponse {
    policy_hash: String,
    total_recorded: usize,
    receipts: Vec<AuditReceipt>,
}

#[derive(Clone)]
pub struct AlloyGuardServer {
    simulator: Arc<EvmSimulator>,
    policy_engine: Arc<PolicyEngine>,
    audit_log: Arc<RwLock<Vec<AuditReceipt>>>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl AlloyGuardServer {
    pub fn new(simulator: EvmSimulator, policy_engine: PolicyEngine) -> Self {
        Self {
            simulator: Arc::new(simulator),
            policy_engine: Arc::new(policy_engine),
            audit_log: Arc::new(RwLock::new(Vec::new())),
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "simulate_tx",
        description = "Simulate an EVM transaction in an isolated revm instance (in-memory sandbox or RPC fork) and return execution status, gas used, internal CALL/DELEGATECALL trace, and decoded ERC-20 Transfer/Approval events."
    )]
    async fn simulate_tx(
        &self,
        Parameters(params): Parameters<TxInputParams>,
    ) -> Result<CallToolResult, McpError> {
        let tx = params.into_tx_request()?;
        let sim = self.simulator.simulate(&tx).map_err(|e| {
            McpError::internal_error(format!("EVM simulation failed: {e}"), None)
        })?;
        let json = serde_json::to_string_pretty(&sim).map_err(|e| {
            McpError::internal_error(format!("failed to serialize simulation result: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(
        name = "evaluate_policy",
        description = "Simulate an EVM transaction, trace internal CALL/DELEGATECALL targets, and evaluate it against AlloyGuard's deterministic policy.toml firewall rules. Returns ALLOW or DENY, rule violations, and a deterministic SHA-256 audit_receipt recorded in audit_trail."
    )]
    async fn evaluate_policy(
        &self,
        Parameters(params): Parameters<TxInputParams>,
    ) -> Result<CallToolResult, McpError> {
        let tx = params.into_tx_request()?;
        let sim = self.simulator.simulate(&tx).map_err(|e| {
            McpError::internal_error(format!("EVM simulation failed: {e}"), None)
        })?;
        let eval = self.policy_engine.evaluate(&tx, &sim);

        if let Ok(mut log) = self.audit_log.write() {
            log.push(eval.audit_receipt.clone());
        }

        let json = serde_json::to_string_pretty(&eval).map_err(|e| {
            McpError::internal_error(format!("failed to serialize policy evaluation: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(
        name = "inspect_policy",
        description = "Inspect the active AlloyGuard security policy (including its SHA-256 policy_hash, allowed_contracts, limits, and deep internal-call inspection flag) and the active simulation backend (pre-seeded sandbox or RPC fork URL)."
    )]
    async fn inspect_policy(&self) -> Result<CallToolResult, McpError> {
        let payload = InspectPolicyResponse {
            policy: self.policy_engine.config(),
            simulation_mode: self.simulator.mode_info(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| {
            McpError::internal_error(format!("failed to serialize policy inspection: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(
        name = "audit_trail",
        description = "Retrieve deterministic SHA-256 audit receipts recorded by evaluate_policy, binding each simulated transaction, the active policy.toml SHA-256 hash, and the ALLOW/DENY verdict. Optionally filter by audit_id or limit."
    )]
    async fn audit_trail(
        &self,
        Parameters(params): Parameters<AuditTrailParams>,
    ) -> Result<CallToolResult, McpError> {
        let log = self.audit_log.read().map_err(|_| {
            McpError::internal_error("failed to read audit log lock", None)
        })?;
        let total_recorded = log.len();
        let limit = params.limit.unwrap_or(50);

        let receipts: Vec<AuditReceipt> = match params.audit_id {
            Some(ref id) if !id.trim().is_empty() => log
                .iter()
                .filter(|r| r.audit_id.eq_ignore_ascii_case(id.trim()))
                .cloned()
                .collect(),
            _ => log.iter().rev().take(limit).cloned().collect(),
        };

        let payload = AuditTrailResponse {
            policy_hash: self.policy_engine.policy_hash().to_string(),
            total_recorded,
            receipts,
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| {
            McpError::internal_error(format!("failed to serialize audit trail: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }
}

#[tool_handler]
impl ServerHandler for AlloyGuardServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "AlloyGuard is a pre-execution EVM simulation firewall. Call inspect_policy first to see active rules, policy_hash, and simulation mode; use simulate_tx or evaluate_policy before signing transactions; use audit_trail to query deterministic SHA-256 evaluation receipts."
                    .into(),
            ),
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation {
                name: "alloyguard".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}
