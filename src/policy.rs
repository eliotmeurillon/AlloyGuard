use crate::simulator::{ExecutionStatus, SimulationResult, TxRequest};
use alloy::primitives::{Address, U256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid Ethereum address '{0}' in policy")]
    InvalidAddress(String),
    #[error("invalid uint256 value '{0}' in policy")]
    InvalidUint(String),
}

#[derive(Debug, Clone, Deserialize)]
struct RawPolicyConfig {
    allowed_contracts: Vec<String>,
    max_value_wei: String,
    max_token_amount: String,
    #[serde(default = "default_true")]
    block_unlimited_approvals: bool,
    #[serde(default = "default_true")]
    inspect_internal_calls: bool,
}

fn default_true() -> bool {
    true
}

/// Deterministic security policy loaded from `policy.toml`.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyConfig {
    pub allowed_contracts: Vec<Address>,
    pub max_value_wei: U256,
    pub max_token_amount: U256,
    pub block_unlimited_approvals: bool,
    pub inspect_internal_calls: bool,
    pub policy_hash: String,
}

impl PolicyConfig {
    pub fn from_toml_str(content: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicyConfig = toml::from_str(content)?;
        let mut allowed_contracts = Vec::with_capacity(raw.allowed_contracts.len());
        for addr_str in raw.allowed_contracts {
            let addr = Address::from_str(addr_str.trim())
                .map_err(|_| PolicyError::InvalidAddress(addr_str))?;
            allowed_contracts.push(addr);
        }
        let max_value_wei = parse_u256(&raw.max_value_wei)?;
        let max_token_amount = parse_u256(&raw.max_token_amount)?;
        let policy_hash = sha256_hex(content.as_bytes());

        Ok(Self {
            allowed_contracts,
            max_value_wei,
            max_token_amount,
            block_unlimited_approvals: raw.block_unlimited_approvals,
            inspect_internal_calls: raw.inspect_internal_calls,
            policy_hash,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    alloy::hex::encode(hasher.finalize())
}

pub fn parse_u256(s: &str) -> Result<U256, PolicyError> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        U256::from_str_radix(hex, 16).map_err(|_| PolicyError::InvalidUint(s.to_string()))
    } else {
        U256::from_str_radix(trimmed, 10).map_err(|_| PolicyError::InvalidUint(s.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule: String,
    pub message: String,
}

/// Deterministic SHA-256 audit receipt binding the simulated transaction, active policy hash,
/// and resulting ALLOW/DENY verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub audit_id: String,
    pub policy_hash: String,
    pub decision: PolicyDecision,
    pub from: Address,
    pub to: Address,
    pub value_wei: U256,
    pub data_hash: String,
    pub violation_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub decision: PolicyDecision,
    pub violations: Vec<PolicyViolation>,
    pub audit_receipt: AuditReceipt,
    pub simulation: SimulationResult,
}

/// Evaluates simulated EVM transactions against a loaded `PolicyConfig`.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: PolicyConfig,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn policy_hash(&self) -> &str {
        &self.config.policy_hash
    }

    pub fn is_allowed_contract(&self, addr: Address) -> bool {
        self.config.allowed_contracts.contains(&addr)
    }

    pub fn evaluate(&self, tx: &TxRequest, sim: &SimulationResult) -> PolicyEvaluation {
        let mut violations = Vec::new();

        // 1. Check execution status
        if sim.status != ExecutionStatus::Success {
            violations.push(PolicyViolation {
                rule: "simulation_status".to_string(),
                message: format!(
                    "Transaction simulation failed with status {:?}: {}",
                    sim.status,
                    sim.revert_reason
                        .as_deref()
                        .unwrap_or("no revert reason provided")
                ),
            });
        }

        // 2. Check target contract whitelist
        if !self.is_allowed_contract(tx.to) {
            violations.push(PolicyViolation {
                rule: "allowed_contracts".to_string(),
                message: format!(
                    "Target contract {:?} is not in allowed_contracts whitelist",
                    tx.to
                ),
            });
        }

        // 3. Deep-inspect internal CALL / DELEGATECALL targets
        if self.config.inspect_internal_calls {
            for call in &sim.internal_calls {
                if (call.call_type == "CALL" || call.call_type == "DELEGATECALL")
                    && !self.is_allowed_contract(call.target)
                {
                    violations.push(PolicyViolation {
                        rule: "internal_call_not_allowed".to_string(),
                        message: format!(
                            "Internal {} from {:?} to unauthorized contract {:?} (depth {}) is not in allowed_contracts",
                            call.call_type, call.caller, call.target, call.depth
                        ),
                    });
                }
            }
        }

        // 4. Check native ETH value limit
        if tx.value_wei > self.config.max_value_wei {
            violations.push(PolicyViolation {
                rule: "max_value_wei".to_string(),
                message: format!(
                    "Transaction value {} wei exceeds max_value_wei limit of {} wei",
                    tx.value_wei, self.config.max_value_wei
                ),
            });
        }

        // 5. Check emitted ERC-20 Transfer events
        for transfer in &sim.erc20_transfers {
            if transfer.token != tx.to && !self.is_allowed_contract(transfer.token) {
                violations.push(PolicyViolation {
                    rule: "allowed_contracts".to_string(),
                    message: format!(
                        "ERC-20 Transfer emitted by unauthorized token {:?}",
                        transfer.token
                    ),
                });
            }
            if transfer.amount > self.config.max_token_amount {
                violations.push(PolicyViolation {
                    rule: "max_token_amount".to_string(),
                    message: format!(
                        "ERC-20 transfer of {} raw units on {:?} exceeds max_token_amount limit of {}",
                        transfer.amount, transfer.token, self.config.max_token_amount
                    ),
                });
            }
        }

        // 6. Check emitted ERC-20 Approval events
        for approval in &sim.erc20_approvals {
            if approval.token != tx.to && !self.is_allowed_contract(approval.token) {
                violations.push(PolicyViolation {
                    rule: "allowed_contracts".to_string(),
                    message: format!(
                        "ERC-20 Approval emitted by unauthorized token {:?}",
                        approval.token
                    ),
                });
            }
            if self.config.block_unlimited_approvals && approval.amount == U256::MAX {
                violations.push(PolicyViolation {
                    rule: "block_unlimited_approvals".to_string(),
                    message: format!(
                        "Unlimited ERC-20 approval (uint256::MAX) for spender {:?} on token {:?} is blocked",
                        approval.spender, approval.token
                    ),
                });
            } else if approval.amount > self.config.max_token_amount {
                violations.push(PolicyViolation {
                    rule: "max_token_amount".to_string(),
                    message: format!(
                        "ERC-20 approval of {} raw units on {:?} exceeds max_token_amount limit of {}",
                        approval.amount, approval.token, self.config.max_token_amount
                    ),
                });
            }
        }

        let decision = if violations.is_empty() {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny
        };

        let data_hash = sha256_hex(tx.data.as_ref());
        let decision_str = match decision {
            PolicyDecision::Allow => "ALLOW",
            PolicyDecision::Deny => "DENY",
        };
        let preimage = format!(
            "alloyguard:v1|{:?}|{:?}|{}|{}|{}|{}",
            tx.from, tx.to, tx.value_wei, data_hash, self.config.policy_hash, decision_str
        );
        let audit_id = sha256_hex(preimage.as_bytes());

        let audit_receipt = AuditReceipt {
            audit_id,
            policy_hash: self.config.policy_hash.clone(),
            decision: decision.clone(),
            from: tx.from,
            to: tx.to,
            value_wei: tx.value_wei,
            data_hash,
            violation_rules: violations.iter().map(|v| v.rule.clone()).collect(),
        };

        PolicyEvaluation {
            decision,
            violations,
            audit_receipt,
            simulation: sim.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erc20::{
        DEFAULT_RECIPIENT, DEFAULT_SENDER, PROXY_ADDRESS, UNLISTED_TOKEN_ADDRESS, USDC_ADDRESS,
    };
    use crate::simulator::{Erc20Approval, Erc20Transfer, InternalCall, DEFAULT_GAS_LIMIT};
    use alloy::primitives::Bytes;

    fn sample_policy() -> PolicyEngine {
        let cfg = PolicyConfig::from_toml_str(
            r#"
            allowed_contracts = [
                "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                "0x3333333333333333333333333333333333333333",
            ]
            max_value_wei = "1000000000000000000"
            max_token_amount = "1000000000"
            block_unlimited_approvals = true
            inspect_internal_calls = true
            "#,
        )
        .expect("valid TOML");
        PolicyEngine::new(cfg)
    }

    #[test]
    fn allows_valid_whitelisted_transfer_and_emits_deterministic_audit_id() {
        let engine = sample_policy();
        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: USDC_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::new(),
            gas_limit: DEFAULT_GAS_LIMIT,
        };
        let sim = SimulationResult {
            status: ExecutionStatus::Success,
            gas_used: 50_000,
            revert_reason: None,
            erc20_transfers: vec![Erc20Transfer {
                token: USDC_ADDRESS,
                from: DEFAULT_SENDER,
                to: DEFAULT_RECIPIENT,
                amount: U256::from(500_000_000u64),
            }],
            erc20_approvals: vec![],
            internal_calls: vec![],
        };
        let eval1 = engine.evaluate(&tx, &sim);
        let eval2 = engine.evaluate(&tx, &sim);
        assert_eq!(eval1.decision, PolicyDecision::Allow);
        assert!(eval1.violations.is_empty());
        assert_eq!(eval1.audit_receipt.audit_id.len(), 64);
        assert_eq!(eval1.audit_receipt.audit_id, eval2.audit_receipt.audit_id);
        assert_eq!(eval1.audit_receipt.policy_hash, engine.policy_hash());
    }

    #[test]
    fn denies_unlisted_contract() {
        let engine = sample_policy();
        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: UNLISTED_TOKEN_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::new(),
            gas_limit: DEFAULT_GAS_LIMIT,
        };
        let sim = SimulationResult {
            status: ExecutionStatus::Success,
            gas_used: 50_000,
            revert_reason: None,
            erc20_transfers: vec![],
            erc20_approvals: vec![],
            internal_calls: vec![],
        };
        let eval = engine.evaluate(&tx, &sim);
        assert_eq!(eval.decision, PolicyDecision::Deny);
        assert!(eval.violations.iter().any(|v| v.rule == "allowed_contracts"));
    }

    #[test]
    fn denies_unlimited_approval() {
        let engine = sample_policy();
        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: USDC_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::new(),
            gas_limit: DEFAULT_GAS_LIMIT,
        };
        let sim = SimulationResult {
            status: ExecutionStatus::Success,
            gas_used: 45_000,
            revert_reason: None,
            erc20_transfers: vec![],
            erc20_approvals: vec![Erc20Approval {
                token: USDC_ADDRESS,
                owner: DEFAULT_SENDER,
                spender: DEFAULT_RECIPIENT,
                amount: U256::MAX,
            }],
            internal_calls: vec![],
        };
        let eval = engine.evaluate(&tx, &sim);
        assert_eq!(eval.decision, PolicyDecision::Deny);
        assert!(eval
            .violations
            .iter()
            .any(|v| v.rule == "block_unlimited_approvals"));
    }

    #[test]
    fn denies_unauthorized_internal_call_from_whitelisted_proxy() {
        let engine = sample_policy();
        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: PROXY_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::new(),
            gas_limit: DEFAULT_GAS_LIMIT,
        };
        let sim = SimulationResult {
            status: ExecutionStatus::Success,
            gas_used: 60_000,
            revert_reason: None,
            erc20_transfers: vec![],
            erc20_approvals: vec![],
            internal_calls: vec![InternalCall {
                caller: PROXY_ADDRESS,
                target: UNLISTED_TOKEN_ADDRESS,
                call_type: "DELEGATECALL".to_string(),
                depth: 1,
            }],
        };
        let eval = engine.evaluate(&tx, &sim);
        assert_eq!(eval.decision, PolicyDecision::Deny);
        assert!(eval
            .violations
            .iter()
            .any(|v| v.rule == "internal_call_not_allowed"));
    }
}
