use crate::erc20::{
    balance_slot, erc20_runtime_bytecode, IERC20, DEFAULT_RECIPIENT, DEFAULT_SENDER,
    INITIAL_RECIPIENT_ETH_WEI, INITIAL_SENDER_ETH_WEI, INITIAL_SENDER_UNLISTED,
    INITIAL_SENDER_USDC, INITIAL_SENDER_WETH, UNLISTED_TOKEN_ADDRESS, USDC_ADDRESS, WETH_ADDRESS,
};
use alloy::primitives::{Address, Bytes, U256};
use alloy::sol_types::SolEvent;
use revm::context::{Context, TxEnv};
use revm::context_interface::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::TxKind;
use revm::state::{AccountInfo, Bytecode};
use revm::{ExecuteEvm, MainBuilder, MainContext};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_GAS_LIMIT: u64 = 1_000_000;

#[derive(Debug, Error)]
pub enum SimulatorError {
    #[error("failed to build transaction environment: {0}")]
    InvalidTx(String),
    #[error("EVM execution error: {0}")]
    EvmError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMetadata {
    pub symbol: String,
    pub address: String,
    pub decimals: u8,
    pub whitelisted_by_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountMetadata {
    pub label: String,
    pub address: String,
    pub eth_wei: String,
    pub usdc_raw: String,
    pub weth_raw: String,
    pub unlisted_token_raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxMetadata {
    pub tokens: Vec<TokenMetadata>,
    pub accounts: Vec<AccountMetadata>,
}

/// Pre-seeded in-memory EVM sandbox backed by `revm::database::CacheDB`.
#[derive(Debug, Clone)]
pub struct SandboxState {
    db: CacheDB<EmptyDB>,
    metadata: SandboxMetadata,
}

impl SandboxState {
    /// Creates the default Delivery 1 sandbox with Mock USDC, Mock WETH, an unlisted ERC-20
    /// contract, and pre-funded test accounts.
    pub fn default_seeded() -> Self {
        let mut db = CacheDB::new(EmptyDB::default());

        // Seed EOAs with ETH balances
        db.insert_account_info(
            DEFAULT_SENDER,
            AccountInfo::from_balance(U256::from(INITIAL_SENDER_ETH_WEI)),
        );
        db.insert_account_info(
            DEFAULT_RECIPIENT,
            AccountInfo::from_balance(U256::from(INITIAL_RECIPIENT_ETH_WEI)),
        );

        // Deploy real minimal ERC-20 runtime bytecode at USDC, WETH, and UNLISTED_TOKEN
        let erc20_code = Bytecode::new_raw(erc20_runtime_bytecode());
        for token_addr in [USDC_ADDRESS, WETH_ADDRESS, UNLISTED_TOKEN_ADDRESS] {
            db.insert_account_info(
                token_addr,
                AccountInfo::new(U256::ZERO, 1, erc20_code.hash_slow(), erc20_code.clone()),
            );
        }

        // Seed ERC-20 balances for DEFAULT_SENDER
        let sender_slot = balance_slot(DEFAULT_SENDER);
        db.insert_account_storage(USDC_ADDRESS, sender_slot, U256::from(INITIAL_SENDER_USDC))
            .expect("CacheDB<EmptyDB> storage insert is infallible");
        db.insert_account_storage(WETH_ADDRESS, sender_slot, U256::from(INITIAL_SENDER_WETH))
            .expect("CacheDB<EmptyDB> storage insert is infallible");
        db.insert_account_storage(
            UNLISTED_TOKEN_ADDRESS,
            sender_slot,
            U256::from(INITIAL_SENDER_UNLISTED),
        )
        .expect("CacheDB<EmptyDB> storage insert is infallible");

        let metadata = SandboxMetadata {
            tokens: vec![
                TokenMetadata {
                    symbol: "USDC".to_string(),
                    address: format!("{USDC_ADDRESS:?}"),
                    decimals: 6,
                    whitelisted_by_default: true,
                },
                TokenMetadata {
                    symbol: "WETH".to_string(),
                    address: format!("{WETH_ADDRESS:?}"),
                    decimals: 18,
                    whitelisted_by_default: true,
                },
                TokenMetadata {
                    symbol: "UNLISTED".to_string(),
                    address: format!("{UNLISTED_TOKEN_ADDRESS:?}"),
                    decimals: 6,
                    whitelisted_by_default: false,
                },
            ],
            accounts: vec![
                AccountMetadata {
                    label: "default_sender".to_string(),
                    address: format!("{DEFAULT_SENDER:?}"),
                    eth_wei: INITIAL_SENDER_ETH_WEI.to_string(),
                    usdc_raw: INITIAL_SENDER_USDC.to_string(),
                    weth_raw: INITIAL_SENDER_WETH.to_string(),
                    unlisted_token_raw: INITIAL_SENDER_UNLISTED.to_string(),
                },
                AccountMetadata {
                    label: "default_recipient".to_string(),
                    address: format!("{DEFAULT_RECIPIENT:?}"),
                    eth_wei: INITIAL_RECIPIENT_ETH_WEI.to_string(),
                    usdc_raw: "0".to_string(),
                    weth_raw: "0".to_string(),
                    unlisted_token_raw: "0".to_string(),
                },
            ],
        };

        Self { db, metadata }
    }

    pub fn metadata(&self) -> &SandboxMetadata {
        &self.metadata
    }

    pub fn db_clone(&self) -> CacheDB<EmptyDB> {
        self.db.clone()
    }
}

#[derive(Debug, Clone)]
pub struct TxRequest {
    pub from: Address,
    pub to: Address,
    pub value_wei: U256,
    pub data: Bytes,
    pub gas_limit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Success,
    Revert,
    Halt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc20Transfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc20Approval {
    pub token: Address,
    pub owner: Address,
    pub spender: Address,
    pub amount: U256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub status: ExecutionStatus,
    pub gas_used: u64,
    pub revert_reason: Option<String>,
    pub erc20_transfers: Vec<Erc20Transfer>,
    pub erc20_approvals: Vec<Erc20Approval>,
}

/// Pure, stateless-per-call EVM simulator backed by a pre-seeded `SandboxState`.
#[derive(Debug, Clone)]
pub struct EvmSimulator {
    sandbox: SandboxState,
}

impl EvmSimulator {
    pub fn new(sandbox: SandboxState) -> Self {
        Self { sandbox }
    }

    pub fn sandbox_metadata(&self) -> &SandboxMetadata {
        self.sandbox.metadata()
    }

    /// Simulates a transaction on a fresh clone of the sandbox `CacheDB`.
    pub fn simulate(&self, tx: &TxRequest) -> Result<SimulationResult, SimulatorError> {
        let db = self.sandbox.db_clone();
        let tx_env = TxEnv::builder()
            .caller(tx.from)
            .kind(TxKind::Call(tx.to))
            .value(tx.value_wei)
            .data(tx.data.clone())
            .gas_limit(tx.gas_limit)
            .gas_price(0)
            .build()
            .map_err(|e| SimulatorError::InvalidTx(format!("{e:?}")))?;

        let mut evm = Context::mainnet()
            .modify_cfg_chained(|cfg| {
                cfg.disable_nonce_check = true;
            })
            .with_db(db)
            .build_mainnet();

        let result_and_state = evm
            .transact(tx_env)
            .map_err(|e| SimulatorError::EvmError(format!("{e:?}")))?;

        let (status, gas_used, revert_reason, logs) = match result_and_state.result {
            ExecutionResult::Success { gas_used, logs, .. } => {
                (ExecutionStatus::Success, gas_used, None, logs)
            }
            ExecutionResult::Revert {
                gas_used, output, ..
            } => {
                let reason = if output.is_empty() {
                    "execution reverted (empty revert data)".to_string()
                } else {
                    format!("execution reverted: 0x{}", alloy::hex::encode(&output))
                };
                (ExecutionStatus::Revert, gas_used, Some(reason), Vec::new())
            }
            ExecutionResult::Halt {
                reason, gas_used, ..
            } => (
                ExecutionStatus::Halt,
                gas_used,
                Some(format!("execution halted: {reason:?}")),
                Vec::new(),
            ),
        };

        let mut erc20_transfers = Vec::new();
        let mut erc20_approvals = Vec::new();

        for log in &logs {
            if let Ok(transfer) = IERC20::Transfer::decode_log_data(&log.data) {
                erc20_transfers.push(Erc20Transfer {
                    token: log.address,
                    from: transfer.from,
                    to: transfer.to,
                    amount: transfer.value,
                });
            } else if let Ok(approval) = IERC20::Approval::decode_log_data(&log.data) {
                erc20_approvals.push(Erc20Approval {
                    token: log.address,
                    owner: approval.owner,
                    spender: approval.spender,
                    amount: approval.value,
                });
            }
        }

        Ok(SimulationResult {
            status,
            gas_used,
            revert_reason,
            erc20_transfers,
            erc20_approvals,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::SolCall;

    #[test]
    fn simulates_erc20_transfer_and_decodes_log() {
        let sim = EvmSimulator::new(SandboxState::default_seeded());
        let amount = U256::from(500_000_000u64); // 500 USDC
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

        let res = sim.simulate(&tx).expect("simulation succeeds");
        assert_eq!(res.status, ExecutionStatus::Success);
        assert!(res.gas_used > 21_000);
        assert_eq!(res.erc20_transfers.len(), 1);
        assert_eq!(res.erc20_transfers[0].token, USDC_ADDRESS);
        assert_eq!(res.erc20_transfers[0].from, DEFAULT_SENDER);
        assert_eq!(res.erc20_transfers[0].to, DEFAULT_RECIPIENT);
        assert_eq!(res.erc20_transfers[0].amount, amount);
        assert!(res.erc20_approvals.is_empty());
    }

    #[test]
    fn simulates_erc20_approve_and_decodes_log() {
        let sim = EvmSimulator::new(SandboxState::default_seeded());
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

        let res = sim.simulate(&tx).expect("simulation succeeds");
        assert_eq!(res.status, ExecutionStatus::Success);
        assert_eq!(res.erc20_approvals.len(), 1);
        assert_eq!(res.erc20_approvals[0].token, USDC_ADDRESS);
        assert_eq!(res.erc20_approvals[0].owner, DEFAULT_SENDER);
        assert_eq!(res.erc20_approvals[0].spender, DEFAULT_RECIPIENT);
        assert_eq!(res.erc20_approvals[0].amount, U256::MAX);
    }

    #[test]
    fn reverts_when_erc20_balance_insufficient() {
        let sim = EvmSimulator::new(SandboxState::default_seeded());
        let calldata = IERC20::transferCall {
            to: DEFAULT_RECIPIENT,
            value: U256::from(INITIAL_SENDER_USDC + 1),
        }
        .abi_encode();

        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: USDC_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::from(calldata),
            gas_limit: DEFAULT_GAS_LIMIT,
        };

        let res = sim.simulate(&tx).expect("simulation returns revert result");
        assert_eq!(res.status, ExecutionStatus::Revert);
        assert!(res.revert_reason.is_some());
        assert!(res.erc20_transfers.is_empty());
    }

    #[test]
    fn repeated_simulations_do_not_mutate_sandbox_state() {
        let sim = EvmSimulator::new(SandboxState::default_seeded());
        let calldata = IERC20::transferCall {
            to: DEFAULT_RECIPIENT,
            value: U256::from(INITIAL_SENDER_USDC),
        }
        .abi_encode();

        let tx = TxRequest {
            from: DEFAULT_SENDER,
            to: USDC_ADDRESS,
            value_wei: U256::ZERO,
            data: Bytes::from(calldata),
            gas_limit: DEFAULT_GAS_LIMIT,
        };

        let first = sim.simulate(&tx).expect("first simulation");
        let second = sim.simulate(&tx).expect("second simulation");
        assert_eq!(first.status, ExecutionStatus::Success);
        assert_eq!(second.status, ExecutionStatus::Success);
        assert_eq!(first.gas_used, second.gas_used);
    }
}
